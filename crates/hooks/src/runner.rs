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
    apply_filtered_env, default_safe_env_allowlist, run_managed_command, BoundedReaper,
    CommandTermination, DefaultProcessLauncher, JobLimits, ManagedCommandOutput,
    ManagedCommandRequest, ReapStatus, SandboxPolicy, UnconfirmedResourcePolicy,
};
use elfin_ir::{
    redact_secrets_in_text, HookDecision, HookEvent, HookExecutionRecord, HookFailurePolicy,
    HookRunRequest,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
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

/// Execute one hook with bounded pipe capture and supervised process-tree cleanup.
pub async fn execute_hook_rule(
    rule: &HookRule,
    req: &HookRunRequest,
    cwd: Option<&Path>,
    reaper: &Arc<BoundedReaper>,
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

    let request = ManagedCommandRequest {
        command: build_command(rule, cwd),
        stdin: Some(build_stdin_payload(req, cwd)),
        limits: JobLimits::default(),
        policy: SandboxPolicy::default(),
        // Unix process groups cannot confirm tree emptiness. These commands hold
        // no sandbox leases, so a normal main exit need not consume a quarantine slot.
        unconfirmed_policy: if cfg!(unix) {
            UnconfirmedResourcePolicy::ReleaseAfterMainExit
        } else {
            UnconfirmedResourcePolicy::QuarantineUntilShutdown
        },
        timeout: Some(Duration::from_millis(rule.timeout_ms)),
        reap_budget: Duration::from_secs(2),
        max_stdout_bytes: MAX_HOOK_STDOUT_BYTES,
        max_stderr_bytes: MAX_HOOK_STDERR_BYTES,
    };
    let result = run_managed_command(request, &DefaultProcessLauncher, reaper, cancel).await;
    let elapsed_ms = started.elapsed().as_millis() as u64;
    match result {
        Ok(output) => interpret_output(rule, elapsed_ms, output),
        Err(err) => failure_outcome(
            rule,
            "spawn_error",
            elapsed_ms,
            None,
            format!("failed to run hook `{}`: {err}", rule.id),
        ),
    }
}

fn interpret_output(
    rule: &HookRule,
    elapsed_ms: u64,
    output: ManagedCommandOutput,
) -> SingleHookOutcome {
    let code = match output.termination {
        CommandTermination::Cancelled => {
            return failure_outcome(
                rule,
                "cancelled",
                elapsed_ms,
                None,
                format!("hook `{}` cancelled while running", rule.id),
            );
        }
        CommandTermination::TimedOut => {
            return failure_outcome(
                rule,
                "timeout",
                elapsed_ms,
                None,
                format!("hook `{}` timed out after {}ms", rule.id, rule.timeout_ms),
            );
        }
        CommandTermination::Exited(code) => code,
    };
    let stdout_text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let stderr_text = String::from_utf8_lossy(&output.stderr).trim().to_owned();

    // An explicit block takes precedence over a fail-open cleanup error.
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

    if let ReapStatus::Failed(reason) = output.reap_status {
        return failure_outcome(
            rule,
            "spawn_error",
            elapsed_ms,
            code,
            format!("failed to reap hook `{}`: {reason}", rule.id),
        );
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

    // Only a complete stream can establish that the verdict was empty or valid JSON.
    if output.stdout_truncated {
        return failure_outcome(
            rule,
            "invalid_json",
            elapsed_ms,
            code,
            format!("hook `{}` stdout was truncated before EOF", rule.id),
        );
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

#[cfg(test)]
mod tests {
    use super::*;
    use elfin_ir::HookScope;

    fn request() -> HookRunRequest {
        serde_json::from_value(json!({
            "event": "post_tool_use", "session_id": "s1", "run_id": "r1",
            "tool_name": "shell", "tool_input": {"command": "echo hello"}
        }))
        .unwrap()
    }

    #[test]
    fn post_tool_use_keeps_output_at_the_limit_before_json_escaping() {
        let mut req = request();
        req.tool_output = Some("\n\"".repeat(MAX_HOOK_TOOL_OUTPUT_BYTES / 2));
        let payload: Value = serde_json::from_slice(&build_stdin_payload(&req, None)).unwrap();
        assert_eq!(payload["event"], "PostToolUse");
        assert_eq!(payload["tool_input"], json!({"command": "echo hello"}));
        assert_eq!(payload["tool_output"].as_str(), req.tool_output.as_deref());
    }

    #[tokio::test]
    async fn large_tool_input_reaches_hook_and_only_tool_output_is_truncated() {
        let mut req = request();
        req.event = HookEvent::PreToolUse;
        req.tool_name = Some("write_file".into());
        req.tool_input = Some(json!({"content": "x".repeat(MAX_HOOK_TOOL_OUTPUT_BYTES + 1)}));
        let prefix = "x".repeat(MAX_HOOK_TOOL_OUTPUT_BYTES - 1);
        req.tool_output = Some(format!("{prefix}雪"));

        // Echo the JSON received on stdin through the PreToolUse verdict.
        let rule = HookRule {
            event: req.event,
            invocation: HookInvocation::Shell(if cfg!(windows) {
                concat!(
                    r#"echo {"updated_input": & powershell -NoProfile -NonInteractive -Command "#,
                    r#""[Console]::OpenStandardInput().CopyTo([Console]::OpenStandardOutput())" & echo }"#,
                )
                .into()
            } else {
                r#"printf '{"updated_input":'; cat; printf '}'"#.into()
            }),
            timeout_ms: 5_000,
            ..test_rule()
        };
        let reaper = BoundedReaper::new(Default::default());
        let outcome = execute_hook_rule(&rule, &req, None, &reaper, &CancelToken::new()).await;
        assert_eq!(outcome.record.status, "allow", "{:?}", outcome.record);
        assert_eq!(outcome.record.exit_code, Some(0));
        let payload = outcome.updated_input.unwrap();
        assert_eq!(payload.get("tool_input"), req.tool_input.as_ref());
        assert_eq!(
            payload["tool_output"],
            format!("{prefix}\n[truncated at {MAX_HOOK_TOOL_OUTPUT_BYTES} bytes]")
        );
    }

    fn test_rule() -> HookRule {
        HookRule {
            event: HookEvent::PostToolUse,
            scope: HookScope::User,
            id: "test".into(),
            matcher: None,
            invocation: HookInvocation::Shell("exit 0".into()),
            timeout_ms: 250,
            failure_policy: HookFailurePolicy::FailOpen,
            env: Default::default(),
            inherit_all_env: false,
        }
    }

    #[test]
    fn explicit_block_survives_cleanup_failure_and_truncated_allow_is_invalid() {
        let mut rule = test_rule();
        let mut output = ManagedCommandOutput {
            termination: CommandTermination::Exited(Some(2)),
            reap_status: ReapStatus::Failed("fixture".into()),
            stdout: b"blocked by policy".to_vec(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        };
        let blocked = interpret_output(&rule, 1, output.clone());
        assert_eq!(blocked.decision, HookDecision::Block);
        assert_eq!(blocked.reason.as_deref(), Some("blocked by policy"));

        rule.failure_policy = HookFailurePolicy::FailClosed;
        output.termination = CommandTermination::Exited(Some(0));
        assert_eq!(
            interpret_output(&rule, 1, output.clone()).record.status,
            "spawn_error"
        );
        output.reap_status = ReapStatus::ConfirmedEmpty;
        output.stdout = br#"{"decision":"allow"}"#.to_vec();
        output.stdout_truncated = true;
        let incomplete = interpret_output(&rule, 1, output);
        assert_eq!(incomplete.decision, HookDecision::Deny);
        assert_eq!(incomplete.record.status, "invalid_json");
    }

    #[tokio::test]
    async fn interrupted_hooks_keep_distinct_status_and_failure_policy() {
        let reaper = BoundedReaper::new(Default::default());
        let mut req = request();
        req.tool_output = Some("x".repeat(MAX_HOOK_TOOL_OUTPUT_BYTES));
        let mut rule = test_rule();
        rule.invocation = HookInvocation::Shell(if cfg!(windows) {
            "ping -n 30 127.0.0.1 >nul".into()
        } else {
            "sleep 30".into()
        });
        let timeout = execute_hook_rule(&rule, &req, None, &reaper, &CancelToken::new()).await;
        assert_eq!(timeout.record.status, "timeout");
        assert_eq!(timeout.decision, HookDecision::Allow);
        assert!(timeout.additional_context.unwrap().contains("timed out"));

        rule.timeout_ms = 10_000;
        rule.failure_policy = HookFailurePolicy::FailClosed;
        let cancel = CancelToken::new();
        let (cancelled, ()) = tokio::join!(
            execute_hook_rule(&rule, &req, None, &reaper, &cancel),
            async {
                tokio::time::sleep(Duration::from_millis(150)).await;
                cancel.cancel();
            }
        );
        assert_eq!(cancelled.record.status, "cancelled");
        assert_eq!(cancelled.decision, HookDecision::Deny);
    }
}
