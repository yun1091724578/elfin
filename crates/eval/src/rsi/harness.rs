use crate::app::close_on_error;
use corin::core::sync::Mutex;
use corin::core::{App, TraceRecord, TraceSink};
use corin_process::supervisor::WorkerSpec;
use corin_process::{
    sha256_file_hex, JobLimits, MethodIoSchema, ProcessPlugin, ProcessServiceConfig, SandboxPolicy,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

pub(crate) static RSI_WS_SEQ: AtomicU64 = AtomicU64::new(1);

pub(crate) const BASELINE_WORKER_RS: &str = r#"use std::io::{self, BufRead, Write};

fn main() {
    let pid = std::process::id();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let _ = writeln!(
        out,
        "{{\"type\":\"hello\",\"proto\":\"corin-process/1\",\"worker_version\":\"0.1.0\",\"pid\":{pid},\"capabilities\":[]}}"
    );
    let _ = out.flush();

    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let Ok(raw) = line else { break };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let kind = json_str(trimmed, "type").unwrap_or_default();
        match kind.as_str() {
            "configure" => {
                let id = json_u64(trimmed, "id").unwrap_or(1);
                let _ = writeln!(out, "{{\"type\":\"res\",\"id\":{id},\"ok\":{{}}}}");
                let _ = out.flush();
            }
            "ping" => {
                let seq = json_u64(trimmed, "seq").unwrap_or(0);
                let _ = writeln!(out, "{{\"type\":\"pong\",\"seq\":{seq}}}");
                let _ = out.flush();
            }
            "cancel" => {}
            "shutdown" => break,
            "req" => {
                let id = json_u64(trimmed, "id").unwrap_or(0);
                let method = json_str(trimmed, "method").unwrap_or_default();
                if method != "transform" {
                    let _ = writeln!(
                        out,
                        "{{\"type\":\"res\",\"id\":{id},\"err\":{{\"code\":\"text.bad_method\",\"category\":\"business\",\"certainty\":\"not_executed\",\"retry\":\"never\",\"message\":\"unknown method\"}}}}"
                    );
                    let _ = out.flush();
                    continue;
                }
                let op = json_str(trimmed, "op").unwrap_or_default();
                let text = json_str(trimmed, "text").unwrap_or_default();
                match handle_transform(&op, &text) {
                    Ok(result) => {
                        let escaped = json_escape(&result);
                        let _ = writeln!(
                            out,
                            "{{\"type\":\"res\",\"id\":{id},\"ok\":{{\"result\":\"{escaped}\"}}}}"
                        );
                    }
                    Err(msg) => {
                        let escaped = json_escape(msg);
                        let _ = writeln!(
                            out,
                            "{{\"type\":\"res\",\"id\":{id},\"err\":{{\"code\":\"text.bad_op\",\"category\":\"business\",\"certainty\":\"not_executed\",\"retry\":\"never\",\"message\":\"{escaped}\"}}}}"
                        );
                    }
                }
                let _ = out.flush();
            }
            _ => {}
        }
    }
}

fn handle_transform(op: &str, text: &str) -> Result<String, &'static str> {
    match op {
        "upper" => Ok(text.to_uppercase()),
        "reverse" => Ok(text.chars().rev().collect()),
        "trim_upper" => Ok(text.to_uppercase()),
        _ => Err("unsupported transform op"),
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn json_u64(raw: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{key}\":");
    let idx = raw.find(&pat)? + pat.len();
    let rest = raw[idx..].trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse::<u64>().ok()
}

fn json_str(raw: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":\"");
    let start = raw.find(&pat)? + pat.len();
    let mut out = String::new();
    let mut chars = raw[start..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}
"#;

#[derive(Clone, Copy)]
pub(crate) struct EvalWorkloadCase {
    pub(crate) op: &'static str,
    pub(crate) text: &'static str,
    pub(crate) expected: &'static str,
    pub(crate) baseline_passing: bool,
}

pub(crate) const WORKLOAD: &[EvalWorkloadCase] = &[
    EvalWorkloadCase {
        op: "upper",
        text: "hello",
        expected: "HELLO",
        baseline_passing: true,
    },
    EvalWorkloadCase {
        op: "upper",
        text: "Corin",
        expected: "CORIN",
        baseline_passing: true,
    },
    EvalWorkloadCase {
        op: "reverse",
        text: "rust",
        expected: "tsur",
        baseline_passing: true,
    },
    EvalWorkloadCase {
        op: "reverse",
        text: "abc123",
        expected: "321cba",
        baseline_passing: true,
    },
    EvalWorkloadCase {
        op: "trim_upper",
        text: "  hello  ",
        expected: "HELLO",
        baseline_passing: false,
    },
    EvalWorkloadCase {
        op: "trim_upper",
        text: "\t corin \n",
        expected: "CORIN",
        baseline_passing: false,
    },
];

pub(crate) struct TraceCollector(Arc<Mutex<Vec<TraceRecord>>>);

impl TraceSink for TraceCollector {
    fn record(&self, record: TraceRecord) {
        self.0.lock().push(record);
    }
}

pub(crate) fn setup_rsi_workspace_sync() -> std::io::Result<PathBuf> {
    let seq = RSI_WS_SEQ.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("corin_rsi_loop_{}_{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root)?;
    std::fs::write(root.join("worker.rs"), BASELINE_WORKER_RS)?;
    Ok(root)
}

pub(crate) fn compile_worker_sync(
    ws: &Path,
    output_name: &str,
) -> Result<(PathBuf, String), String> {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let src = ws.join("worker.rs");
    let out = ws.join(output_name);
    let mut cmd = Command::new(&rustc);
    cmd.current_dir(ws).arg(&src).arg("-o").arg(&out);
    #[cfg(all(windows, target_env = "gnu"))]
    cmd.args(["-C", "link-self-contained=yes"]);
    let output = crate::proc_exec::run_command_with_timeout(
        &mut cmd,
        std::time::Duration::from_secs(120),
        "compile rsi worker",
    )?;
    if !output.status.success() {
        return Err(format!(
            "`{rustc}` failed ({:?}): {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let sha = sha256_file_hex(&out).map_err(|e| format!("hash `{}` failed: {e}", out.display()))?;
    Ok((out, sha))
}

pub(crate) fn inspect_binary_sha_sync(path: &Path) -> Result<String, String> {
    if !path.is_file() {
        return Err(format!(
            "agent-built binary `{}` does not exist",
            path.display()
        ));
    }
    sha256_file_hex(path).map_err(|e| format!("hash `{}` failed: {e}", path.display()))
}

pub(crate) fn cleanup_rsi_workspace_sync(root: &Path) {
    let _ = std::fs::remove_dir_all(root);
}

pub(super) const PROPOSER_SHELL_ENV: &[&str] = &[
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
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
    "CARGO_HOME",
    "RUSTC",
    // MSVC link.exe uses LIB to locate the Windows SDK and CRT import libraries.
    #[cfg(all(windows, target_env = "msvc"))]
    "LIB",
];

pub fn rustc_shell_command(output_name: &str) -> String {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let quoted_rustc = if rustc.contains(' ') {
        format!("\"{rustc}\"")
    } else {
        rustc
    };
    #[cfg(all(windows, target_env = "gnu"))]
    {
        format!("{quoted_rustc} -C link-self-contained=yes worker.rs -o {output_name}")
    }
    #[cfg(not(all(windows, target_env = "gnu")))]
    {
        format!("{quoted_rustc} worker.rs -o {output_name}")
    }
}

pub fn build_text_transform_schema() -> MethodIoSchema {
    MethodIoSchema {
        input: Some(json!({
            "type": "object",
            "required": ["op", "text"],
            "additionalProperties": false,
            "properties": {
                "op": { "type": "string" },
                "text": { "type": "string" }
            }
        })),
        output: Some(json!({
            "type": "object",
            "required": ["result"],
            "additionalProperties": false,
            "properties": {
                "result": { "type": "string" }
            }
        })),
    }
}

pub(crate) struct MountedWorker {
    pub(crate) app: App,
    pub(crate) traces: Arc<Mutex<Vec<TraceRecord>>>,
    pub(crate) sha256: String,
}

pub(crate) async fn mount_worker_app(
    plugin_name: &str,
    ws: &Path,
    bin_path: &Path,
    expected_sha: String,
) -> Result<MountedWorker, String> {
    let app = App::new();
    let traces = Arc::new(Mutex::new(Vec::new()));
    app.set_trace_sink(Arc::new(TraceCollector(Arc::clone(&traces))));

    let mut spec = WorkerSpec::new(bin_path.to_path_buf(), ws.to_path_buf(), Vec::new());
    spec.expected_sha256 = Some(expected_sha.clone());
    spec.job_limits = JobLimits {
        job_memory_limit_bytes: Some(256 * 1024 * 1024),
        active_process_limit: Some(4),
    };
    spec.sandbox = SandboxPolicy::default()
        .with_deny_privilege_escalation(true)
        .with_deny_ui_access(true);

    let cfg = ProcessServiceConfig::new("text", 1, spec)
        .with_methods(["transform"])
        .with_method_schema("transform", build_text_transform_schema())
        .with_eager_start(true)
        .with_trace_native_calls(true);

    let (app, _) = close_on_error(
        app.plugin(Arc::new(ProcessPlugin::new(plugin_name, cfg)), Value::Null)
            .await
            .map_err(|e| format!("mount `{plugin_name}` failed: {e}")),
        app,
    )
    .await?;

    Ok(MountedWorker {
        app,
        traces,
        sha256: expected_sha,
    })
}

pub(crate) struct WorkerEvalStats {
    pub(crate) passed: usize,
    pub(crate) errors: usize,
    pub(crate) p95_us: u64,
    pub(crate) first_error: Option<String>,
    pub(crate) observed_shas: BTreeSet<String>,
    pub(crate) failure_details: Vec<String>,
}

pub(crate) async fn evaluate_worker_cases(
    worker: &MountedWorker,
    cases: &[EvalWorkloadCase],
) -> WorkerEvalStats {
    let start_idx = worker.traces.lock().len();
    let mut passed = 0usize;
    let mut errors = 0usize;
    let mut latencies_us = Vec::with_capacity(cases.len());
    let mut first_error = None;
    let mut failure_details = Vec::new();

    for c in cases {
        let t0 = Instant::now();
        let res = worker
            .app
            .root
            .call_iface(
                "text@1",
                1,
                "transform",
                json!({ "op": c.op, "text": c.text }),
            )
            .await;
        latencies_us.push(t0.elapsed().as_micros() as u64);
        match res {
            Ok(val) => {
                let got = val.get("result").and_then(|v| v.as_str());
                if got == Some(c.expected) {
                    passed += 1;
                } else {
                    failure_details.push(format!(
                        "op={:?} text={:?}: expected {:?}, got {:?}",
                        c.op,
                        c.text,
                        c.expected,
                        got.unwrap_or("<non-string>")
                    ));
                }
            }
            Err(e) => {
                errors += 1;
                let msg = e.to_string();
                failure_details.push(format!("op={:?} text={:?}: error: {msg}", c.op, c.text));
                if first_error.is_none() {
                    first_error = Some(msg);
                }
            }
        }
    }

    latencies_us.sort_unstable();
    let p95_us = if latencies_us.is_empty() {
        0
    } else {
        let idx = (latencies_us.len().saturating_sub(1)).saturating_mul(95) / 100;
        latencies_us[idx]
    };

    let observed_shas: BTreeSet<String> = worker.traces.lock()[start_idx..]
        .iter()
        .filter_map(|r| r.variant_sha256.as_deref().map(str::to_string))
        .collect();

    WorkerEvalStats {
        passed,
        errors,
        p95_us,
        first_error,
        observed_shas,
        failure_details,
    }
}

pub(crate) struct ShadowDiffResult {
    pub(crate) baseline_errors: usize,
    pub(crate) candidate_errors: usize,
    pub(crate) semantic_regressions: usize,
    pub(crate) candidate_p95_us: u64,
    pub(crate) observed_shas: BTreeSet<String>,
}

pub(crate) async fn run_canary_shadow_diff(
    baseline: &MountedWorker,
    candidate: &MountedWorker,
    cases: &[EvalWorkloadCase],
) -> ShadowDiffResult {
    let base_start = baseline.traces.lock().len();
    let cand_start = candidate.traces.lock().len();

    let mut baseline_errors = 0usize;
    let mut candidate_errors = 0usize;
    let mut semantic_regressions = 0usize;
    let mut cand_latencies_us = Vec::with_capacity(cases.len());

    for c in cases {
        let base_fut = baseline.app.root.call_iface(
            "text@1",
            1,
            "transform",
            json!({ "op": c.op, "text": c.text }),
        );
        let cand_fut = async {
            let t0 = Instant::now();
            let res = candidate
                .app
                .root
                .call_iface(
                    "text@1",
                    1,
                    "transform",
                    json!({ "op": c.op, "text": c.text }),
                )
                .await;
            (res, t0.elapsed().as_micros() as u64)
        };
        let (base_res, (cand_res, cand_us)) = tokio::join!(base_fut, cand_fut);
        cand_latencies_us.push(cand_us);

        match (base_res, cand_res) {
            (Ok(b_val), Ok(c_val)) => {
                if b_val != c_val {
                    semantic_regressions += 1;
                }
            }
            (Err(_), Ok(_)) => {
                baseline_errors += 1;
            }
            (Ok(_), Err(_)) => {
                candidate_errors += 1;
                semantic_regressions += 1;
            }
            (Err(_), Err(_)) => {
                baseline_errors += 1;
                candidate_errors += 1;
            }
        }
    }

    cand_latencies_us.sort_unstable();
    let candidate_p95_us = if cand_latencies_us.is_empty() {
        0
    } else {
        let idx = (cand_latencies_us.len().saturating_sub(1)).saturating_mul(95) / 100;
        cand_latencies_us[idx]
    };

    let mut observed_shas = BTreeSet::new();
    for tr in &baseline.traces.lock()[base_start..] {
        if let Some(sha) = tr.variant_sha256.as_deref() {
            observed_shas.insert(sha.to_string());
        }
    }
    for tr in &candidate.traces.lock()[cand_start..] {
        if let Some(sha) = tr.variant_sha256.as_deref() {
            observed_shas.insert(sha.to_string());
        }
    }

    ShadowDiffResult {
        baseline_errors,
        candidate_errors,
        semantic_regressions,
        candidate_p95_us,
        observed_shas,
    }
}
