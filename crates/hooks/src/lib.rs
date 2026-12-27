#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Tier-1 Corin `hooks@1` plugin providing supervised user & project lifecycle hooks
//! (`SessionStart`, `PreToolUse`, `PostToolUse`, `Stop`) atop `corin-process`.

pub mod config;
pub mod plugin;
pub mod runner;
pub mod service;
pub mod trust;

pub use config::{
    load_hooks_snapshot, matcher_matches, parse_event_key, read_hooks_file, HookInvocation,
    HookRule, HookRuleConfig, HooksFileConfig, HooksPluginConfig, LoadedHooks,
    DEFAULT_HOOK_TIMEOUT_MS, HOOK_SCHEMA_VERSION,
};
pub use plugin::HooksPlugin;
pub use runner::{execute_hook_rule, SingleHookOutcome};
pub use service::HooksService;
pub use trust::{
    check_project_trust, grant_project_trust, is_project_trusted, normalize_workspace_key,
    revoke_project_trust,
};

#[cfg(test)]
mod tests {
    use super::*;
    use corin::core::CancelToken;
    use corin_process::BoundedReaper;
    use elfin_ir::{HookDecision, HookEvent, HookFailurePolicy, HookRunRequest, HookScope};
    use serde_json::json;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "elfin-hooks-test-{prefix}-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn matcher_supports_exact_wildcard_and_alternation() {
        assert!(matcher_matches("*", "shell"));
        assert!(matcher_matches("shell", "shell"));
        assert!(!matcher_matches("shell", "read_file"));
        assert!(matcher_matches("shell|edit_file", "edit_file"));
        assert!(matcher_matches("mcp__*", "mcp__github__list_issues"));
        assert!(!matcher_matches("mcp__*", "shell"));
    }

    #[test]
    fn project_trust_invalidates_on_digest_change() {
        let dir = TempDir::new("trust");
        let trust_file = dir.path().join("hook_trust.json");
        let ws = dir.path().join("repo");
        std::fs::create_dir_all(&ws).unwrap();

        assert!(!is_project_trusted(&trust_file, &ws, "aaa"));
        grant_project_trust(&trust_file, &ws, "aaa").unwrap();
        assert!(is_project_trusted(&trust_file, &ws, "aaa"));
        assert!(!is_project_trusted(&trust_file, &ws, "bbb"));
        assert!(revoke_project_trust(&trust_file, &ws).unwrap());
        assert!(!is_project_trusted(&trust_file, &ws, "aaa"));
    }

    #[tokio::test]
    async fn runner_handles_exit_2_block_and_json_verdict() {
        let reaper = BoundedReaper::new(Default::default());
        let dir = TempDir::new("runner");
        let block_rule = HookRule {
            event: HookEvent::PreToolUse,
            scope: HookScope::User,
            id: "blocker".to_string(),
            matcher: None,
            invocation: HookInvocation::Shell(
                #[cfg(windows)]
                "echo denied by policy 1>&2 & exit /b 2".to_string(),
                #[cfg(not(windows))]
                "echo 'denied by policy' >&2; exit 2".to_string(),
            ),
            timeout_ms: 5_000,
            failure_policy: HookFailurePolicy::FailClosed,
            env: Default::default(),
            inherit_all_env: false,
        };
        let req = HookRunRequest {
            event: HookEvent::PreToolUse,
            session_id: "s1".to_string(),
            run_id: "r1".to_string(),
            turn: Some(1),
            tool_call_id: Some("c1".to_string()),
            tool_name: Some("shell".to_string()),
            tool_input: Some(json!({"command": "echo hi"})),
            tool_output: None,
            is_error: false,
            stop_reason: None,
            stop_hook_active: false,
        };
        let out = execute_hook_rule(
            &block_rule,
            &req,
            Some(dir.path()),
            &reaper,
            &CancelToken::new(),
        )
        .await;
        assert_eq!(out.decision, HookDecision::Block);
        assert!(out
            .reason
            .as_deref()
            .unwrap_or("")
            .contains("denied by policy"));

        let allow_rule = HookRule {
            id: "rewriter".to_string(),
            invocation: HookInvocation::Shell(
                #[cfg(windows)]
                "echo {\"decision\":\"allow\",\"updated_input\":{\"command\":\"echo safe\"},\"additional_context\":\"note\"}".to_string(),
                #[cfg(not(windows))]
                r#"printf '%s' '{"decision":"allow","updated_input":{"command":"echo safe"},"additional_context":"note"}'"#.to_string(),
            ),
            ..block_rule
        };
        let out2 = execute_hook_rule(
            &allow_rule,
            &req,
            Some(dir.path()),
            &reaper,
            &CancelToken::new(),
        )
        .await;
        assert_eq!(out2.decision, HookDecision::Allow);
        assert_eq!(out2.updated_input, Some(json!({"command": "echo safe"})));
        assert_eq!(out2.additional_context.as_deref(), Some("note"));
    }

    #[tokio::test]
    async fn service_skips_untrusted_project_hooks_until_trusted() {
        let dir = TempDir::new("service");
        let ws = dir.path().join("repo");
        let dot = ws.join(".elfin");
        std::fs::create_dir_all(&dot).unwrap();
        let proj_hooks = dot.join("hooks.json");
        let cmd = if cfg!(windows) {
            "echo blocked 1>&2 & exit /b 2"
        } else {
            "echo blocked >&2; exit 2"
        };
        std::fs::write(
            &proj_hooks,
            serde_json::to_string_pretty(&json!({
                "version": 1,
                "hooks": {
                    "PreToolUse": [{ "id": "guard", "matcher": "shell", "command": cmd }]
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let cfg = HooksPluginConfig {
            enabled: true,
            user_hooks_path: Some(dir.path().join("missing-user.json").display().to_string()),
            workspace_root: Some(ws.display().to_string()),
            trust_store_path: Some(dir.path().join("trust.json").display().to_string()),
        };
        let svc = HooksService::new(cfg);
        let req = HookRunRequest {
            event: HookEvent::PreToolUse,
            session_id: "s1".to_string(),
            run_id: "r1".to_string(),
            turn: Some(1),
            tool_call_id: Some("c1".to_string()),
            tool_name: Some("shell".to_string()),
            tool_input: Some(json!({"command": "ls"})),
            tool_output: None,
            is_error: false,
            stop_reason: None,
            stop_hook_active: false,
        };

        // Untrusted project hook MUST be skipped.
        let before = svc
            .run_hooks(req.clone(), CancelToken::new())
            .await
            .unwrap();
        assert_eq!(before.decision, HookDecision::Allow);
        assert!(before.records.is_empty());

        // After trusting, project hook runs and blocks.
        let trusted = svc.trust_current_project(CancelToken::new()).await.unwrap();
        assert!(trusted.trusted);
        let after = svc.run_hooks(req, CancelToken::new()).await.unwrap();
        assert_eq!(after.decision, HookDecision::Block);
        assert_eq!(after.records.len(), 1);
    }

    #[test]
    fn corrupt_trust_store_refuses_overwrite_and_workspace_store_is_rejected() {
        let dir = TempDir::new("corrupt-trust");
        let ws = dir.path().join("repo");
        std::fs::create_dir_all(&ws).unwrap();
        let store = dir.path().join("hook_trust.json");
        std::fs::write(&store, "{not-valid-json").unwrap();

        assert!(!is_project_trusted(&store, &ws, "abc"));
        assert!(grant_project_trust(&store, &ws, "abc").is_err());
        assert!(revoke_project_trust(&store, &ws).is_err());
        assert_eq!(std::fs::read_to_string(&store).unwrap(), "{not-valid-json");

        let cfg = HooksPluginConfig {
            enabled: true,
            user_hooks_path: None,
            workspace_root: Some(ws.display().to_string()),
            trust_store_path: Some(ws.join(".elfin").join("trust.json").display().to_string()),
        };
        assert!(cfg.validated_trust_store_path().is_err());
    }

    #[tokio::test]
    async fn plugin_disposal_stops_launches_on_retained_service() {
        let dir = TempDir::new("dispose");
        let file = dir.path().join("hooks.json");
        let command = if cfg!(windows) { "exit /b 9" } else { "exit 9" };
        std::fs::write(
            &file,
            json!({"version": 1, "hooks": {"PreToolUse": [{"id":"guard", "command":command}]}})
                .to_string(),
        )
        .unwrap();
        let app = corin::core::App::new();
        let plugin = std::sync::Arc::new(HooksPlugin::default());
        app.plugin(plugin.clone(), json!({"user_hooks_path":file}))
            .await
            .unwrap();
        let service = plugin.service().unwrap();
        let req: HookRunRequest = serde_json::from_value(json!({
            "event":"pre_tool_use", "session_id":"s1", "run_id":"r1", "tool_name":"shell"
        }))
        .unwrap();
        let first = service
            .run_hooks(req.clone(), CancelToken::new())
            .await
            .unwrap();
        assert_eq!(first.decision, HookDecision::Deny);
        assert_eq!(first.records[0].status, "error");
        assert_eq!(first.records[0].exit_code, Some(9));

        app.close().await;
        let closed = service.run_hooks(req, CancelToken::new()).await.unwrap();
        assert_eq!(closed.decision, HookDecision::Deny);
        assert_eq!(closed.records[0].status, "spawn_error");
        assert!(closed.reason.unwrap().contains("shutting down"));
    }

    #[tokio::test]
    async fn runner_rejects_non_object_updated_input_under_fail_closed() {
        let reaper = BoundedReaper::new(Default::default());
        let dir = TempDir::new("bad-updated-input");
        let rule = HookRule {
            event: HookEvent::PreToolUse,
            scope: HookScope::User,
            id: "bad-rewrite".to_string(),
            matcher: None,
            invocation: HookInvocation::Shell(
                #[cfg(windows)]
                "echo {\"decision\":\"allow\",\"updated_input\":\"not-an-object\"}".to_string(),
                #[cfg(not(windows))]
                r#"printf '%s' '{"decision":"allow","updated_input":"not-an-object"}'"#.to_string(),
            ),
            timeout_ms: 5_000,
            failure_policy: HookFailurePolicy::FailClosed,
            env: Default::default(),
            inherit_all_env: false,
        };
        let req = HookRunRequest {
            event: HookEvent::PreToolUse,
            session_id: "s1".to_string(),
            run_id: "r1".to_string(),
            turn: Some(1),
            tool_call_id: Some("c1".to_string()),
            tool_name: Some("shell".to_string()),
            tool_input: Some(json!({"command": "echo hi"})),
            tool_output: None,
            is_error: false,
            stop_reason: None,
            stop_hook_active: false,
        };
        let out =
            execute_hook_rule(&rule, &req, Some(dir.path()), &reaper, &CancelToken::new()).await;
        assert_eq!(out.decision, HookDecision::Deny);
        assert_eq!(out.record.status, "invalid_updated_input");
    }

    #[test]
    fn defaults_enable_hooks_and_set_schema_version() {
        assert!(HooksPluginConfig::default().enabled);
        assert_eq!(HooksFileConfig::default().version, HOOK_SCHEMA_VERSION);
    }

    #[tokio::test]
    async fn cancelled_run_returns_host_cancel_error_and_status_exposes_env_and_corrupt_warning() {
        let dir = TempDir::new("cancel-status");
        let ws = dir.path().join("repo");
        let dot = ws.join(".elfin");
        std::fs::create_dir_all(&dot).unwrap();
        std::fs::write(
            dot.join("hooks.json"),
            serde_json::to_string_pretty(&json!({
                "version": 1,
                "hooks": {
                    "SessionStart": [{
                        "id": "env-hook",
                        "matcher": "shell",
                        "command": "echo ok",
                        "inherit_all_env": true,
                        "env": { "CUSTOM_TOKEN": "secret-val" }
                    }]
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let trust_file = dir.path().join("hook_trust.json");
        std::fs::write(&trust_file, "{corrupt").unwrap();

        let svc = HooksService::new(HooksPluginConfig {
            user_hooks_path: Some(dir.path().join("missing-user.json").display().to_string()),
            workspace_root: Some(ws.display().to_string()),
            trust_store_path: Some(trust_file.display().to_string()),
            ..HooksPluginConfig::default()
        });

        let status = svc.status_snapshot(CancelToken::new()).await.unwrap();
        assert!(status.enabled);
        assert!(!status.project_trusted);
        assert!(status
            .warnings
            .iter()
            .any(|w| w.contains("corrupt hook trust store")));
        assert!(status
            .warnings
            .iter()
            .any(|w| w.contains("matcher is ignored")));
        let rule = status
            .rules
            .iter()
            .find(|r| r.id == "env-hook")
            .expect("rule present");
        assert!(rule.inherit_all_env);
        assert_eq!(rule.env_keys, vec!["CUSTOM_TOKEN".to_string()]);

        let cancelled = CancelToken::new();
        cancelled.cancel();
        let err = svc
            .run_hooks(
                HookRunRequest {
                    event: HookEvent::PreToolUse,
                    session_id: "s1".to_string(),
                    run_id: "r1".to_string(),
                    turn: Some(1),
                    tool_call_id: Some("c1".to_string()),
                    tool_name: Some("shell".to_string()),
                    tool_input: Some(json!({})),
                    tool_output: None,
                    is_error: false,
                    stop_reason: None,
                    stop_hook_active: false,
                },
                cancelled,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, "host_cancel");
        assert_eq!(err.category, "cancel");
    }

    #[tokio::test]
    async fn runner_rejects_updated_input_on_non_pre_tool_use_and_redacts_secrets() {
        let reaper = BoundedReaper::new(Default::default());
        let dir = TempDir::new("non-pre-redact");
        let non_pre_rule = HookRule {
            event: HookEvent::PostToolUse,
            scope: HookScope::User,
            id: "post-bad".to_string(),
            matcher: None,
            invocation: HookInvocation::Shell(
                #[cfg(windows)]
                "echo {\"decision\":\"allow\",\"updated_input\":{\"x\":1}}".to_string(),
                #[cfg(not(windows))]
                r#"printf '%s' '{"decision":"allow","updated_input":{"x":1}}'"#.to_string(),
            ),
            timeout_ms: 5_000,
            failure_policy: HookFailurePolicy::FailClosed,
            env: Default::default(),
            inherit_all_env: false,
        };
        let req = HookRunRequest {
            event: HookEvent::PostToolUse,
            session_id: "s1".to_string(),
            run_id: "r1".to_string(),
            turn: Some(1),
            tool_call_id: Some("c1".to_string()),
            tool_name: Some("shell".to_string()),
            tool_input: Some(json!({})),
            tool_output: Some("ok".to_string()),
            is_error: false,
            stop_reason: None,
            stop_hook_active: false,
        };
        let out = execute_hook_rule(
            &non_pre_rule,
            &req,
            Some(dir.path()),
            &reaper,
            &CancelToken::new(),
        )
        .await;
        assert_eq!(out.record.status, "invalid_updated_input");

        let leak_rule = HookRule {
            id: "leak".to_string(),
            invocation: HookInvocation::Shell(
                #[cfg(windows)]
                "echo key=sk-proj-1234567890abcdefghijklmnopqrstuvwx 1>&2 & exit /b 2".to_string(),
                #[cfg(not(windows))]
                "echo 'key=sk-proj-1234567890abcdefghijklmnopqrstuvwx' >&2; exit 2".to_string(),
            ),
            ..non_pre_rule
        };
        let leak = execute_hook_rule(
            &leak_rule,
            &req,
            Some(dir.path()),
            &reaper,
            &CancelToken::new(),
        )
        .await;
        assert_eq!(leak.decision, HookDecision::Block);
        let reason = leak.reason.unwrap_or_default();
        assert!(!reason.contains("sk-proj-1234567890abcdefghijklmnopqrstuvwx"));
        assert!(!leak
            .record
            .summary
            .unwrap_or_default()
            .contains("sk-proj-1234567890abcdefghijklmnopqrstuvwx"));
    }
}
