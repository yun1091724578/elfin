//! Launch external coding agent CLIs (`icode`, `dsh`, `codex`) headlessly inside the same isolated
//! DeepSWE workspace and translate their outputs into `SweEvalReport` metrics.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use serde_json::Value;

use super::types::compact_excerpt;
use crate::proc_exec::run_command_with_timeout;

pub(crate) struct ExternalRun {
    pub agent: String,
    pub workspace: PathBuf,
    pub model: String,
    pub base_url: String,
    pub prompt: String,
    pub max_wall_time_ms: u64,
    pub artifacts: Option<PathBuf>,
}

#[derive(Default)]
pub(crate) struct ExternalResult {
    pub turns: u32,
    pub calls: u32,
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub status: String,
    pub excerpt: Option<String>,
    pub error: Option<String>,
    pub calls_by_name: BTreeMap<String, u32>,
    pub errors_by_name: BTreeMap<String, u32>,
    pub test_command_requests: u32,
}

impl ExternalRun {
    pub(crate) fn run(self) -> Result<ExternalResult, String> {
        match self.agent.as_str() {
            "icode" => self.run_icode(),
            "dsh" => self.run_dsh(),
            "codex" => self.run_codex(),
            other => Err(format!(
                "unsupported external agent `{other}` (expected `icode`, `dsh`, or `codex`)"
            )),
        }
    }

    fn run_icode(self) -> Result<ExternalResult, String> {
        let model_profile = std::env::var("ELFIN_SWE_ICODE_MODEL")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "icode-talent-dsv4.1".to_string());
        let agent_profile = std::env::var("ELFIN_SWE_ICODE_AGENT")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "Code".to_string());

        let mut cmd = Command::new("icode");
        cmd.current_dir(&self.workspace).args([
            "run",
            "-a",
            &agent_profile,
            "-m",
            &model_profile,
            "-C",
            &self.workspace.to_string_lossy(),
            "--json",
            "-q",
            &self.prompt,
        ]);

        let output = match run_command_with_timeout(
            &mut cmd,
            Duration::from_millis(self.max_wall_time_ms),
            "icode CLI",
        ) {
            Ok(out) => out,
            Err(err) if err.starts_with("icode CLI timed out") => {
                return Ok(ExternalResult {
                    status: "budget_exceeded:wall_time".to_string(),
                    ..Default::default()
                });
            }
            Err(err) => return Err(err),
        };

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        if let Some(dir) = &self.artifacts {
            let _ = std::fs::write(dir.join("stdout.json"), &stdout);
            let _ = std::fs::write(dir.join("stderr.txt"), &stderr);
        }

        let mut res = ExternalResult {
            status: if output.status.success() {
                "completed".to_string()
            } else {
                "error".to_string()
            },
            ..Default::default()
        };

        let parsed: Option<Value> = serde_json::from_str(stdout.trim()).ok().or_else(|| {
            stdout
                .lines()
                .rev()
                .find_map(|line| serde_json::from_str::<Value>(line.trim()).ok())
        });

        if let Some(val) = &parsed {
            if let Some(text) = val.get("result").and_then(Value::as_str) {
                res.excerpt = Some(compact_excerpt(text, 240));
            }
            if let Some(sid) = val.get("session_id").and_then(Value::as_str) {
                if let Some(traj_path) = self
                    .artifacts
                    .as_ref()
                    .map(|d| d.join("trajectory.json"))
                    .or_else(|| Some(self.workspace.with_file_name("icode-traj.json")))
                {
                    let mut tcmd = Command::new("icode");
                    tcmd.args([
                        "trajectory",
                        "--session",
                        sid,
                        "--format",
                        "json",
                        "--out",
                        &traj_path.to_string_lossy(),
                        "--force",
                    ]);
                    if let Ok(tout) = run_command_with_timeout(
                        &mut tcmd,
                        Duration::from_secs(60),
                        "icode trajectory",
                    ) {
                        if tout.status.success() {
                            if let Ok(raw) = std::fs::read_to_string(&traj_path) {
                                if let Ok(tj) = serde_json::from_str::<Value>(&raw) {
                                    extract_icode_trajectory_metrics(&tj, &mut res);
                                }
                            }
                        }
                    }
                }
            }
        }

        if !output.status.success() {
            let msg = if !stderr.trim().is_empty() {
                compact_excerpt(&stderr, 400)
            } else {
                format!("icode exited with status {}", output.status)
            };
            res.error = Some(msg);
        }
        Ok(res)
    }

    fn run_dsh(self) -> Result<ExternalResult, String> {
        let dsh_root = std::env::var("ELFIN_SWE_DSH_ROOT")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| {
                "external `dsh` runner requires `ELFIN_SWE_DSH_ROOT` to be set to the local deepseek-harness checkout directory"
                    .to_string()
            })?;
        let dsh_bin = PathBuf::from(&dsh_root)
            .join("apps")
            .join("cli")
            .join("lib")
            .join("bin.js");
        let patch_path = self.workspace.with_file_name("dsh-patch.yml");
        let context_window = crate::catalog::lookup_known_model(&self.model)
            .map(|s| s.context_window)
            .unwrap_or(400_000);
        let patch_yaml = format!(
            "- id: agent-default-model\n  config:\n    provider: deepseek-official\n    model: {}\n\n- id: llm-deepseek\n  config:\n    baseURL: {}\n    thinking: enabled\n    models:\n      - id: {}\n        contextWindow: {}\n",
            self.model, self.base_url, self.model, context_window
        );
        std::fs::write(&patch_path, patch_yaml)
            .map_err(|e| format!("write dsh patch yaml: {e}"))?;

        let mut cmd = Command::new("node");
        cmd.current_dir(&self.workspace)
            .arg(&dsh_bin)
            .args(["--profile", "headless", "--patch"])
            .arg(&patch_path)
            .args(["--json", &self.prompt]);
        if let Ok(key) = std::env::var("DEEPSEEK_API_KEY") {
            cmd.env("DEEPSEEK_API_KEY", &key);
        }

        let output = match run_command_with_timeout(
            &mut cmd,
            Duration::from_millis(self.max_wall_time_ms),
            "dsh CLI",
        ) {
            Ok(out) => out,
            Err(err) if err.starts_with("dsh CLI timed out") => {
                return Ok(ExternalResult {
                    status: "budget_exceeded:wall_time".to_string(),
                    ..Default::default()
                });
            }
            Err(err) => return Err(err),
        };

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        if let Some(dir) = &self.artifacts {
            let _ = std::fs::write(dir.join("events.jsonl"), &stdout);
            let _ = std::fs::write(dir.join("stderr.txt"), &stderr);
        }

        let mut res = ExternalResult {
            status: if output.status.success() {
                "completed".to_string()
            } else {
                "error".to_string()
            },
            ..Default::default()
        };
        parse_dsh_ndjson(&stdout, &mut res);
        if !output.status.success() && res.error.is_none() {
            let msg = if !stderr.trim().is_empty() {
                compact_excerpt(&stderr, 400)
            } else {
                format!("dsh exited with status {}", output.status)
            };
            res.error = Some(msg);
        }
        Ok(res)
    }

    fn run_codex(self) -> Result<ExternalResult, String> {
        let codex_bin = std::env::var("ELFIN_SWE_CODEX_BIN")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "codex".to_string());
        let mut cmd = Command::new(&codex_bin);
        cmd.current_dir(&self.workspace)
            .args([
                "exec",
                "--json",
                "--skip-git-repo-check",
                "--dangerously-bypass-approvals-and-sandbox",
                "--cd",
            ])
            .arg(&self.workspace);
        if !self.model.trim().is_empty() {
            cmd.args(["--model", &self.model]);
        }
        if let Ok(profile) = std::env::var("ELFIN_SWE_CODEX_PROFILE") {
            let trimmed = profile.trim();
            if !trimmed.is_empty() {
                cmd.args(["--profile", trimmed]);
            }
        }
        cmd.arg(&self.prompt);

        let output = match run_command_with_timeout(
            &mut cmd,
            Duration::from_millis(self.max_wall_time_ms),
            "codex CLI",
        ) {
            Ok(out) => out,
            Err(err) if err.starts_with("codex CLI timed out") => {
                return Ok(ExternalResult {
                    status: "budget_exceeded:wall_time".to_string(),
                    ..Default::default()
                });
            }
            Err(err) => return Err(err),
        };

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        if let Some(dir) = &self.artifacts {
            let _ = std::fs::write(dir.join("events.jsonl"), &stdout);
            let _ = std::fs::write(dir.join("stderr.txt"), &stderr);
        }

        let mut res = ExternalResult {
            status: if output.status.success() {
                "completed".to_string()
            } else {
                "error".to_string()
            },
            ..Default::default()
        };
        parse_codex_jsonl(&stdout, &mut res);
        if !output.status.success() && res.error.is_none() {
            let msg = if !stderr.trim().is_empty() {
                compact_excerpt(&stderr, 400)
            } else {
                format!("codex exited with status {}", output.status)
            };
            res.error = Some(msg);
        }
        Ok(res)
    }
}

fn parse_codex_jsonl(stdout: &str, res: &mut ExternalResult) {
    for line in stdout.lines() {
        let Ok(val) = serde_json::from_str::<Value>(line.trim()) else {
            continue;
        };
        let ty = val.get("type").and_then(Value::as_str).unwrap_or("");
        match ty {
            "turn.completed" => {
                res.turns = res.turns.saturating_add(1);
                if let Some(usage) = val.get("usage") {
                    let total_in = usage
                        .get("input_tokens")
                        .and_then(Value::as_i64)
                        .unwrap_or(0)
                        .max(0) as u64;
                    let cached_in = usage
                        .get("cached_input_tokens")
                        .and_then(Value::as_i64)
                        .unwrap_or(0)
                        .max(0) as u64;
                    let uncached_in = total_in.saturating_sub(cached_in);
                    let out = usage
                        .get("output_tokens")
                        .and_then(Value::as_i64)
                        .unwrap_or(0)
                        .max(0) as u64;
                    res.input = res.input.saturating_add(uncached_in);
                    res.cache_read = res.cache_read.saturating_add(cached_in);
                    res.output = res.output.saturating_add(out);
                }
            }
            "turn.failed" => {
                if let Some(msg) = val
                    .get("error")
                    .and_then(|e| e.get("message"))
                    .and_then(Value::as_str)
                {
                    res.error = Some(compact_excerpt(msg, 400));
                }
            }
            "error" => {
                if let Some(msg) = val.get("message").and_then(Value::as_str) {
                    res.error = Some(compact_excerpt(msg, 400));
                }
            }
            "item.completed" => {
                let Some(item) = val.get("item") else {
                    continue;
                };
                let item_type = item.get("type").and_then(Value::as_str).unwrap_or("");
                match item_type {
                    "agent_message" => {
                        if let Some(text) = item.get("text").and_then(Value::as_str) {
                            if !text.trim().is_empty() {
                                res.excerpt = Some(compact_excerpt(text, 240));
                            }
                        }
                    }
                    "command_execution" => {
                        res.calls = res.calls.saturating_add(1);
                        *res.calls_by_name.entry("shell".to_string()).or_insert(0) += 1;
                        if let Some(cmd) = item.get("command").and_then(Value::as_str) {
                            let lower = cmd.to_ascii_lowercase();
                            if lower.contains("pytest") || lower.contains("cargo test") {
                                res.test_command_requests =
                                    res.test_command_requests.saturating_add(1);
                            }
                        }
                        let failed = item
                            .get("exit_code")
                            .and_then(Value::as_i64)
                            .is_some_and(|c| c != 0)
                            || item
                                .get("status")
                                .and_then(Value::as_str)
                                .is_some_and(|s| s == "failed");
                        if failed {
                            *res.errors_by_name.entry("shell".to_string()).or_insert(0) += 1;
                        }
                    }
                    "file_change" => {
                        res.calls = res.calls.saturating_add(1);
                        *res.calls_by_name
                            .entry("file_change".to_string())
                            .or_insert(0) += 1;
                        if item
                            .get("status")
                            .and_then(Value::as_str)
                            .is_some_and(|s| s == "failed")
                        {
                            *res.errors_by_name
                                .entry("file_change".to_string())
                                .or_insert(0) += 1;
                        }
                    }
                    "mcp_tool_call" => {
                        res.calls = res.calls.saturating_add(1);
                        let name = item
                            .get("tool")
                            .and_then(Value::as_str)
                            .unwrap_or("mcp_tool");
                        *res.calls_by_name.entry(name.to_string()).or_insert(0) += 1;
                        if item
                            .get("status")
                            .and_then(Value::as_str)
                            .is_some_and(|s| s == "failed")
                        {
                            *res.errors_by_name.entry(name.to_string()).or_insert(0) += 1;
                        }
                    }
                    "tool_call" => {
                        res.calls = res.calls.saturating_add(1);
                        let name = item.get("tool").and_then(Value::as_str).unwrap_or("tool");
                        *res.calls_by_name.entry(name.to_string()).or_insert(0) += 1;
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

fn parse_dsh_ndjson(stdout: &str, res: &mut ExternalResult) {
    for line in stdout.lines() {
        let Ok(val) = serde_json::from_str::<Value>(line.trim()) else {
            continue;
        };
        let ty = val.get("type").and_then(Value::as_str).unwrap_or("");
        match ty {
            "status" => {
                let phase = val.get("phase").and_then(Value::as_str).unwrap_or("");
                if phase == "step_end" {
                    res.turns = res.turns.saturating_add(1);
                    if let Some(usage) = val.get("usage") {
                        let uncached_input = usage
                            .get("inputTokens")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        let cache_read = usage
                            .get("cacheReadTokens")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        let out = usage
                            .get("outputTokens")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        res.input = res.input.saturating_add(uncached_input);
                        res.cache_read = res.cache_read.saturating_add(cache_read);
                        res.output = res.output.saturating_add(out);
                    }
                } else if phase == "turn_end" {
                    if let Some(kind) = val
                        .get("reason")
                        .and_then(|r| r.get("kind"))
                        .and_then(Value::as_str)
                    {
                        if kind == "error" {
                            if let Some(msg) = val
                                .get("reason")
                                .and_then(|r| r.get("error"))
                                .and_then(|e| e.get("message"))
                                .and_then(Value::as_str)
                            {
                                res.error = Some(compact_excerpt(msg, 400));
                            }
                        }
                    }
                }
            }
            "tool_call" | "tool_use" | "tool_start" => {
                res.calls = res.calls.saturating_add(1);
                if let Some(name) = val
                    .get("name")
                    .or_else(|| val.get("toolName"))
                    .and_then(Value::as_str)
                {
                    *res.calls_by_name.entry(name.to_string()).or_insert(0) += 1;
                }
            }
            "final" => {
                if let Some(text) = val.get("text").and_then(Value::as_str) {
                    if !text.trim().is_empty() {
                        res.excerpt = Some(compact_excerpt(text, 240));
                    }
                }
            }
            _ => {}
        }
    }
}

fn extract_icode_trajectory_metrics(tj: &Value, res: &mut ExternalResult) {
    if let Some(turns) = tj.get("turns").and_then(Value::as_array) {
        res.turns = turns.len() as u32;
        for turn in turns {
            if let Some(usage) = turn.get("usage").or_else(|| turn.get("token_usage")) {
                res.input = res.input.saturating_add(
                    usage
                        .get("input_tokens")
                        .or_else(|| usage.get("prompt_tokens"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                );
                res.output = res.output.saturating_add(
                    usage
                        .get("output_tokens")
                        .or_else(|| usage.get("completion_tokens"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                );
                res.cache_read = res.cache_read.saturating_add(
                    usage
                        .get("cache_read_tokens")
                        .or_else(|| usage.get("cached_tokens"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                );
            }
            if let Some(tools) = turn.get("tool_calls").and_then(Value::as_array) {
                res.calls = res.calls.saturating_add(tools.len() as u32);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dsh_input_and_cache_read_are_disjoint() {
        let mut result = ExternalResult::default();
        parse_dsh_ndjson(
            r#"{"type":"status","phase":"step_end","usage":{"inputTokens":17,"cacheReadTokens":85,"outputTokens":3}}"#,
            &mut result,
        );
        assert_eq!(
            (result.input, result.cache_read, result.output),
            (17, 85, 3)
        );
    }

    #[test]
    fn codex_jsonl_extracts_disjoint_usage_tools_and_errors() {
        let mut result = ExternalResult::default();
        let stream = "\
{\"type\":\"thread.started\",\"thread_id\":\"t1\"}\n\
{\"type\":\"item.completed\",\"item\":{\"id\":\"i1\",\"type\":\"command_execution\",\"command\":\"pytest -q tests/test_a.py\",\"exit_code\":1,\"status\":\"failed\"}}\n\
{\"type\":\"item.completed\",\"item\":{\"id\":\"i2\",\"type\":\"file_change\",\"status\":\"completed\"}}\n\
{\"type\":\"item.completed\",\"item\":{\"id\":\"i3\",\"type\":\"agent_message\",\"text\":\"Fixed edge case and verified.\"}}\n\
{\"type\":\"turn.completed\",\"usage\":{\"input_tokens\":1000,\"cached_input_tokens\":800,\"output_tokens\":120,\"reasoning_output_tokens\":40}}\n";
        parse_codex_jsonl(stream, &mut result);
        assert_eq!(result.turns, 1);
        assert_eq!(result.calls, 2);
        assert_eq!(
            (result.input, result.cache_read, result.output),
            (200, 800, 120)
        );
        assert_eq!(result.calls_by_name.get("shell"), Some(&1));
        assert_eq!(result.errors_by_name.get("shell"), Some(&1));
        assert_eq!(result.calls_by_name.get("file_change"), Some(&1));
        assert_eq!(result.test_command_requests, 1);
        assert_eq!(
            result.excerpt.as_deref(),
            Some("Fixed edge case and verified.")
        );
    }
}
