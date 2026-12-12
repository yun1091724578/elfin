//! Launch a locally built Pi CLI and translate its JSON events into DeepSWE metrics.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use serde_json::{json, Value};

use super::types::compact_excerpt;
use crate::proc_exec::run_command_with_timeout;

const BUDGET_EXTENSION: &str = r#"
export default function (pi) {
    let turns = 0;
    let calls = 0;
    pi.on("turn_start", (_event, ctx) => {
        if (++turns > MAX_TURNS) {
            process.stderr.write("elfin-eval: turn budget reached\n");
            ctx.abort();
        }
    });
    pi.on("tool_call", () => {
        if (++calls > MAX_CALLS) {
            process.stderr.write("elfin-eval: tool budget reached\n");
            return { block: true, reason: "Tool budget reached", terminate: true };
        }
    });
}
"#;

pub(crate) struct PiRun {
    pub cli: PathBuf,
    pub workspace: PathBuf,
    pub model: String,
    pub base_url: String,
    pub prompt: String,
    pub max_wall_time_ms: u64,
    pub max_turns: u32,
    pub max_tool_calls: u32,
    pub artifacts: Option<PathBuf>,
}

pub(crate) fn is_loopback(base_url: &str) -> bool {
    base_url
        .strip_prefix("http://127.0.0.1:")
        .and_then(|value| value.trim_end_matches('/').strip_suffix("/v1"))
        .is_some_and(|port| {
            port.bytes().all(|byte| byte.is_ascii_digit()) && port.parse::<u16>().is_ok()
        })
}

#[derive(Default)]
pub(crate) struct PiResult {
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
    pub pytest_runs: u32,
}

impl PiRun {
    pub(crate) fn run(self) -> Result<PiResult, String> {
        let profile = self.workspace.with_file_name("pi-profile");
        std::fs::create_dir(&profile).map_err(|e| format!("create Pi profile: {e}"))?;
        let budget = profile.join("budget.mjs");
        let code = BUDGET_EXTENSION
            .replace("MAX_TURNS", &self.max_turns.to_string())
            .replace("MAX_CALLS", &self.max_tool_calls.to_string());
        std::fs::write(&budget, code).map_err(|e| format!("write Pi budget extension: {e}"))?;
        let mut settings = json!({"shellCommandPrefix": "unset DEEPSEEK_API_KEY;"});
        if let Some(shell) = std::env::var_os("ELFIN_SWE_PI_BASH") {
            settings["shellPath"] = json!(PathBuf::from(shell));
        }
        std::fs::write(profile.join("settings.json"), settings.to_string())
            .map_err(|e| format!("write Pi settings: {e}"))?;
        let loopback = is_loopback(&self.base_url);
        let custom_endpoint = self.base_url.trim_end_matches('/') != "https://api.deepseek.com/v1";
        let known = elfin_ir::lookup_known_model(&self.model);
        let is_builtin_pi_deepseek = matches!(
            self.model.as_str(),
            "deepseek-chat" | "deepseek-reasoner" | "deepseek-flash"
        );
        if loopback || custom_endpoint || !is_builtin_pi_deepseek {
            let mut provider = json!({
                "baseUrl": self.base_url,
            });
            if !is_builtin_pi_deepseek {
                let (reasoning, context_window, max_tokens, cost_in, cost_out, cost_cr, cost_cw) =
                    if let Some(spec) = known {
                        (
                            spec.reasoning,
                            spec.context_window,
                            spec.max_tokens,
                            spec.cost.input,
                            spec.cost.output,
                            spec.cost.cache_read,
                            spec.cost.cache_write,
                        )
                    } else {
                        (true, 128_000, 16_384, 0.27, 1.10, 0.07, 0.27)
                    };
                provider["api"] = json!("openai-completions");
                provider["models"] = json!([{
                    "id": self.model,
                    "name": self.model,
                    "reasoning": reasoning,
                    "input": ["text"],
                    "cost": {
                        "input": cost_in,
                        "output": cost_out,
                        "cacheRead": cost_cr,
                        "cacheWrite": cost_cw
                    },
                    "contextWindow": context_window,
                    "maxTokens": max_tokens
                }]);
            }
            let models = json!({"providers": {"deepseek": provider}});
            std::fs::write(profile.join("models.json"), models.to_string())
                .map_err(|e| format!("write Pi model override: {e}"))?;
        }
        let key = if loopback {
            "elfin-local-eval".to_string()
        } else {
            std::env::var("DEEPSEEK_API_KEY").map_err(|_| "missing DeepSeek key")?
        };

        let mut cmd = Command::new("node");
        cmd.current_dir(&self.workspace)
            .env_clear()
            .env("DEEPSEEK_API_KEY", &key)
            .args([
                self.cli.as_os_str(),
                "--agent-dir".as_ref(),
                profile.as_os_str(),
            ])
            .args([
                "--provider",
                "deepseek",
                "--model",
                &self.model,
                "--mode",
                "json",
                "--no-session",
                "--no-extensions",
                "--no-skills",
                "--no-context-files",
                "--no-prompt-templates",
                "--tools",
                "read,bash,edit,write",
            ])
            .arg("-e")
            .arg(budget)
            .arg(&self.prompt);
        for name in [
            "PATH",
            "PATHEXT",
            "SYSTEMROOT",
            "WINDIR",
            "COMSPEC",
            "TEMP",
            "TMP",
            "TMPDIR",
            "HOME",
            "USERPROFILE",
            "HOMEDRIVE",
            "HOMEPATH",
            "LOCALAPPDATA",
            "APPDATA",
            "CARGO_HOME",
            "RUSTUP_HOME",
        ] {
            if let Some(value) = std::env::var_os(name) {
                cmd.env(name, value);
            }
        }

        let output = match run_command_with_timeout(
            &mut cmd,
            Duration::from_millis(self.max_wall_time_ms),
            "Pi CLI",
        ) {
            Ok(output) => output,
            Err(error) if error.starts_with("Pi CLI timed out") => {
                return Ok(PiResult {
                    status: "budget_exceeded:wall_time".to_string(),
                    ..Default::default()
                });
            }
            Err(error) => return Err(error),
        };
        let stderr = String::from_utf8_lossy(&output.stderr).replace(&key, "[REDACTED]");
        let events = String::from_utf8_lossy(&output.stdout).replace(&key, "[REDACTED]");
        if let Some(dir) = self.artifacts {
            std::fs::write(dir.join("events.jsonl"), &events)
                .and_then(|()| std::fs::write(dir.join("stderr.txt"), &stderr))
                .map_err(|e| format!("write Pi artifacts: {e}"))?;
        }
        let mut result = PiResult::default();
        let mut settled = false;
        for line in events.lines().filter(|line| !line.trim().is_empty()) {
            let event: Value =
                serde_json::from_str(line).map_err(|e| format!("decode Pi JSON event: {e}"))?;
            match event["type"].as_str() {
                Some("turn_start") => result.turns += 1,
                Some("tool_execution_start") => {
                    result.calls += 1;
                    if let Some(name) = event["toolName"].as_str() {
                        *result.calls_by_name.entry(name.to_string()).or_default() += 1;
                        if name == "bash"
                            && event["args"]["command"]
                                .as_str()
                                .is_some_and(|command| command.contains("pytest"))
                        {
                            result.pytest_runs += 1;
                        }
                    }
                }
                Some("tool_execution_end") if event["isError"].as_bool() == Some(true) => {
                    if let Some(name) = event["toolName"].as_str() {
                        *result.errors_by_name.entry(name.to_string()).or_default() += 1;
                    }
                }
                Some("message_end") if event["message"]["role"] == "assistant" => {
                    let message = &event["message"];
                    let usage = &message["usage"];
                    result.input += usage["input"].as_u64().unwrap_or(0);
                    result.output += usage["output"].as_u64().unwrap_or(0);
                    result.cache_read += usage["cacheRead"].as_u64().unwrap_or(0);
                    result.error = message["errorMessage"].as_str().map(str::to_string);
                    result.excerpt = message["content"]
                        .as_array()
                        .and_then(|blocks| blocks.iter().find_map(|block| block["text"].as_str()))
                        .map(|text| compact_excerpt(text, 240));
                }
                Some("agent_settled") => settled = event["aborted"].as_bool() == Some(false),
                _ => {}
            }
        }
        result.status = if stderr.contains("elfin-eval: turn budget reached") {
            // Pi emits turn_start before the extension aborts the over-budget turn.
            result.turns = result.turns.min(self.max_turns);
            result.error = None;
            "budget_exceeded:max_turns"
        } else if stderr.contains("elfin-eval: tool budget reached") {
            result.error = None;
            "budget_exceeded:max_tool_calls"
        } else if output.status.success() && settled && result.error.is_none() {
            "completed"
        } else {
            if result.error.is_none() {
                result.error = Some(format!(
                    "Pi exited with {}: {}",
                    output.status,
                    compact_excerpt(&stderr, 500)
                ));
            }
            "error"
        }
        .to_string();
        Ok(result)
    }
}
