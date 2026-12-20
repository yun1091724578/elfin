//! Supervised subprocess runner for user/project hooks built atop `corin-process`.
//!
//! Guarantees:
//! - Filtered environment by default (`default_safe_env_allowlist` + optional `env` overrides);
//! - Windows Job Object / Unix process-group tree kill on timeout, cancel, or drop;
//! - Bounded stdout (`256 KiB`) and stderr (`32 KiB`) capture preventing memory exhaustion;
//! - Industry-standard protocol: stdin JSON, exit `0` optional JSON verdict, exit `2` blocking
//!   stderr feedback, other exit/timeout/parse errors governed by `failure_policy`.

use crate::config::{HookInvocation, HookRule};
use corin::core::CancelToken;
use corin_process::{
    apply_filtered_env, default_safe_env_allowlist, DefaultProcessLauncher, JobLimits,
    SandboxPolicy,
};
use elfin_ir::{
    redact_secrets_in_text, HookDecision, HookEvent, HookExecutionRecord, HookFailurePolicy,
    HookRunRequest,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const MAX_HOOK_STDOUT_BYTES: usize = 256 * 1024;
pub const MAX_HOOK_STDERR_BYTES: usize = 32 * 1024;
pub const MAX_HOOK_TOOL_OUTPUT_BYTES: usize = 64 * 1024;
pub const MAX_HOOK_SUMMARY_CHARS: usize = 240;

/// Optional JSON verdict emitted on stdout by a hook exiting with code `0`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct HookStdoutVerdict {
    #[serde(default)]
    decision: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    updated_input: Option<Value>,
    #[serde(default)]
    additional_context: Option<String>,
}

/// Outcome of executing a single hook rule.
#[derive(Debug)]
pub struct SingleHookOutcome {
    pub decision: HookDecision,
    pub reason: Option<String>,
    pub updated_input: Option<Value>,
    pub additional_context: Option<String>,
    pub record: HookExecutionRecord,
}

fn hook_env_allowlist() -> Vec<String> {
    let mut list = default_safe_env_allowlist();
    if !list.iter().any(|v| v.eq_ignore_ascii_case("SystemDrive")) {
        list.push("SystemDrive".to_string());
    }
    list
}

fn truncate_utf8_bytes(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n[truncated at {max_bytes} bytes]", &raw[..end])
}

fn build_stdin_payload(req: &HookRunRequest, cwd: Option<&Path>) -> Vec<u8> {
    let bounded_output = req
        .tool_output
        .as_deref()
        .map(|s| truncate_utf8_bytes(s, MAX_HOOK_TOOL_OUTPUT_BYTES));
    let payload = json!({
        "event": req.event.display_name(),
        "session_id": req.session_id,
        "run_id": req.run_id,
        "turn": req.turn,
        "cwd": cwd.map(|p| p.to_string_lossy().to_string()),
        "tool_call_id": req.tool_call_id,
        "tool_name": req.tool_name,
        "tool_input": req.tool_input,
        "tool_output": bounded_output,
        "is_error": req.is_error,
        "stop_reason": req.stop_reason,
        "stop_hook_active": req.stop_hook_active,
    });
    serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec())
}

fn build_command(rule: &HookRule, cwd: Option<&Path>) -> Command {
    let mut cmd = match &rule.invocation {
        HookInvocation::Argv(args) => {
            let mut c = Command::new(&args[0]);
            if args.len() > 1 {
                c.args(&args[1..]);
            }
            c
        }
        HookInvocation::Shell(line) => {
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                let mut c = Command::new("cmd.exe");
                c.args(["/D", "/S", "/C"]);
                c.raw_arg(format!("\"{line}\""));
                c
            }
            #[cfg(not(windows))]
            {
                let mut c = Command::new("sh");
                c.args(["-c", line]);
                c
            }
        }
    };
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    apply_filtered_env(&mut cmd, rule.inherit_all_env, &hook_env_allowlist());
    for (k, v) in &rule.env {
        cmd.env(k, v);
    }
    #[cfg(windows)]
    {
        if !rule.inherit_all_env
            && !rule
                .env
                .keys()
                .any(|k| k.eq_ignore_ascii_case("PSModulePath"))
        {
            cmd.env("PSModulePath", "");
        }
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

fn read_bounded(mut reader: impl Read, limit: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while buf.len() < limit {
        let want = (limit - buf.len()).min(chunk.len());
        match reader.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    // Drain any excess bytes without buffering them so the child never blocks on a full pipe.
    let mut sink = [0u8; 4096];
    while matches!(reader.read(&mut sink), Ok(n) if n > 0) {}
    buf
}

fn truncate_summary(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut out = String::new();
    for (idx, ch) in trimmed.chars().enumerate() {
        if idx >= MAX_HOOK_SUMMARY_CHARS {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    Some(out)
}

fn failure_outcome(
    rule: &HookRule,
    status: &'static str,
    elapsed_ms: u64,
    exit_code: Option<i32>,
    reason: String,
) -> SingleHookOutcome {
    let decision = match rule.failure_policy {
        HookFailurePolicy::FailClosed => HookDecision::Deny,
        HookFailurePolicy::FailOpen => HookDecision::Allow,
    };
    let clean_reason = redact_secrets_in_text(&reason);
    SingleHookOutcome {
        decision,
        reason: if decision == HookDecision::Allow {
            None
        } else {
            Some(clean_reason.clone())
        },
        updated_input: None,
        additional_context: if decision == HookDecision::Allow {
            Some(format!("[hook `{}` warning: {clean_reason}]", rule.id))
        } else {
            None
        },
        record: HookExecutionRecord {
            event: rule.event,
            scope: rule.scope,
            id: rule.id.clone(),
            status: status.to_string(),
            elapsed_ms,
            exit_code,
            summary: truncate_summary(&clean_reason),
        },
    }
}

/// Execute a single hook rule synchronously (MUST run inside `corin::core::run_blocking_io`).
pub fn execute_hook_rule_sync(
    rule: &HookRule,
    req: &HookRunRequest,
    cwd: Option<&Path>,
    cancel: &CancelToken,
) -> SingleHookOutcome {
    let started = Instant::now();
    if cancel.is_cancelled() {
        return failure_outcome(
            rule,
            "cancelled",
            0,
            None,
            format!("hook `{}` cancelled before launch", rule.id),
        );
    }

    let mut cmd = build_command(rule, cwd);
    let launcher = DefaultProcessLauncher;
    let policy = SandboxPolicy::default();
    let mut managed = match corin_process::sandbox::launch_managed(
        &mut cmd,
        &launcher,
        &policy,
        JobLimits::default(),
    ) {
        Ok((child, _)) => child,
        Err(err) => {
            let elapsed = started.elapsed().as_millis() as u64;
            return failure_outcome(
                rule,
                "spawn_error",
                elapsed,
                None,
                format!("failed to spawn hook `{}`: {err}", rule.id),
            );
        }
    };

    let (stdin, stdout, stderr) = managed.take_stdio();
    let payload = build_stdin_payload(req, cwd);

    let stdin_handle = stdin.map(|mut pipe| {
        std::thread::spawn(move || {
            let _ = pipe.write_all(&payload);
            let _ = pipe.flush();
        })
    });
    let stdout_handle =
        stdout.map(|pipe| std::thread::spawn(move || read_bounded(pipe, MAX_HOOK_STDOUT_BYTES)));
    let stderr_handle =
        stderr.map(|pipe| std::thread::spawn(move || read_bounded(pipe, MAX_HOOK_STDERR_BYTES)));

    let deadline = started + Duration::from_millis(rule.timeout_ms);
    let exit_status = loop {
        if cancel.is_cancelled() {
            managed.terminate_and_reap();
            join_discard(stdin_handle);
            join_discard(stdout_handle);
            join_discard(stderr_handle);
            let elapsed = started.elapsed().as_millis() as u64;
            return failure_outcome(
                rule,
                "cancelled",
                elapsed,
                None,
                format!("hook `{}` cancelled while running", rule.id),
            );
        }
        match managed.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    managed.terminate_and_reap();
                    join_discard(stdin_handle);
                    join_discard(stdout_handle);
                    join_discard(stderr_handle);
                    let elapsed = started.elapsed().as_millis() as u64;
                    return failure_outcome(
                        rule,
                        "timeout",
                        elapsed,
                        None,
                        format!("hook `{}` timed out after {}ms", rule.id, rule.timeout_ms),
                    );
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => {
                managed.terminate_and_reap();
                join_discard(stdin_handle);
                join_discard(stdout_handle);
                join_discard(stderr_handle);
                let elapsed = started.elapsed().as_millis() as u64;
                return failure_outcome(
                    rule,
                    "wait_error",
                    elapsed,
                    None,
                    format!("failed waiting for hook `{}`: {err}", rule.id),
                );
            }
        }
    };

    // Reap any remaining descendant processes in the Job Object / process group so a detached
    // grandchild inheriting stdout/stderr can never hang pipe draining indefinitely.
    managed.terminate_and_reap();
    join_discard(stdin_handle);
    let stdout_bytes = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let code = exit_status.code();
    let stdout_text = String::from_utf8_lossy(&stdout_bytes).trim().to_owned();
    let stderr_text = String::from_utf8_lossy(&stderr_bytes).trim().to_owned();

    // Exit 2: industry-standard explicit blocking feedback (stderr -> model).
    if code == Some(2) {
        let reason = if stderr_text.is_empty() {
            if stdout_text.is_empty() {
                format!("hook `{}` blocked operation (exit 2)", rule.id)
            } else {
                stdout_text.clone()
            }
        } else {
            stderr_text.clone()
        };
        let clean_reason = redact_secrets_in_text(&reason);
        return SingleHookOutcome {
            decision: HookDecision::Block,
            reason: Some(clean_reason.clone()),
            updated_input: None,
            additional_context: None,
            record: HookExecutionRecord {
                event: rule.event,
                scope: rule.scope,
                id: rule.id.clone(),
                status: "blocked".to_string(),
                elapsed_ms,
                exit_code: code,
                summary: truncate_summary(&clean_reason),
            },
        };
    }

    // Any other non-zero exit code is treated as an unexpected hook failure.
    if code != Some(0) {
        let msg = if stderr_text.is_empty() {
            format!(
                "hook `{}` exited with status {}",
                rule.id,
                code.map_or_else(|| "signal".to_string(), |c| c.to_string())
            )
        } else {
            stderr_text
        };
        return failure_outcome(rule, "error", elapsed_ms, code, msg);
    }

    // Exit 0: parse optional JSON verdict from stdout; empty stdout = Allow.
    if stdout_text.is_empty() {
        return SingleHookOutcome {
            decision: HookDecision::Allow,
            reason: None,
            updated_input: None,
            additional_context: None,
            record: HookExecutionRecord {
                event: rule.event,
                scope: rule.scope,
                id: rule.id.clone(),
                status: "allow".to_string(),
                elapsed_ms,
                exit_code: code,
                summary: None,
            },
        };
    }

    let verdict: HookStdoutVerdict = match serde_json::from_str(&stdout_text) {
        Ok(v) => v,
        Err(err) => {
            return failure_outcome(
                rule,
                "invalid_json",
                elapsed_ms,
                code,
                format!("hook `{}` emitted invalid JSON on stdout: {err}", rule.id),
            );
        }
    };

    let decision = match verdict
        .decision
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        None | Some("") | Some("allow") => HookDecision::Allow,
        Some("deny") => HookDecision::Deny,
        Some("block") => HookDecision::Block,
        Some(other) => {
            return failure_outcome(
                rule,
                "invalid_decision",
                elapsed_ms,
                code,
                format!("hook `{}` returned unknown decision `{other}`", rule.id),
            );
        }
    };

    if let Some(updated) = verdict.updated_input.as_ref() {
        if rule.event != HookEvent::PreToolUse {
            return failure_outcome(
                rule,
                "invalid_updated_input",
                elapsed_ms,
                code,
                format!(
                    "hook `{}` returned `updated_input` on non-PreToolUse event `{}`",
                    rule.id,
                    rule.event.display_name()
                ),
            );
        }
        if !updated.is_object() {
            return failure_outcome(
                rule,
                "invalid_updated_input",
                elapsed_ms,
                code,
                format!("hook `{}` returned non-object `updated_input`", rule.id),
            );
        }
    }

    let status_label = match decision {
        HookDecision::Allow => "allow",
        HookDecision::Deny => "denied",
        HookDecision::Block => "blocked",
    };

    let clean_reason = verdict.reason.as_deref().map(redact_secrets_in_text);
    let clean_ctx = verdict
        .additional_context
        .as_deref()
        .map(redact_secrets_in_text);

    SingleHookOutcome {
        decision,
        reason: clean_reason.clone(),
        updated_input: verdict.updated_input,
        additional_context: clean_ctx,
        record: HookExecutionRecord {
            event: rule.event,
            scope: rule.scope,
            id: rule.id.clone(),
            status: status_label.to_string(),
            elapsed_ms,
            exit_code: code,
            summary: clean_reason.as_deref().and_then(truncate_summary),
        },
    }
}

fn join_discard<T>(handle: Option<std::thread::JoinHandle<T>>) {
    if let Some(h) = handle {
        let _ = h.join();
    }
}
