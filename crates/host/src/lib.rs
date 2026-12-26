#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Tier-3 shared host composition crate (`elfin-host`) unifying the 7-layer Elfin security,
//! sandbox, RBAC, approval, permission, tools, context, and session runtime stack across
//! `elfin-cli` and `elfin-eval`.

#[cfg(feature = "driver-experiment")]
pub mod driver_eval;
pub mod engine_stream;
pub mod isolated_driver;
pub mod jsonl_writer;
pub mod lifecycle;
pub mod rbac;
pub mod sandbox_wiring;
pub mod stack;

pub use jsonl_writer::JsonlBatchWriter;
pub use lifecycle::{
    close_app_on_error, close_on_error, format_proxy_summary, resolve_proxy_policy, HostStackError,
};
pub use rbac::{build_default_method_allow_list, install_default_rbac};
pub use sandbox_wiring::{build_mcp_service, configure_remote_tools};
pub use stack::{
    mount_host_stack, HostSandboxSpec, HostStackConfig, HostStackHandle, HostStackReport,
};

#[cfg(test)]
mod tests {
    use super::*;
    use corin::core::{App, BoxFuture, CancelToken, ErrorPayload};
    use elfin_contracts::{
        ApprovalContractClient, ApprovalDecision, ApprovalProvider, ContextContractClient,
        PermissionContractClient, SessionContractClient, ToolsContractClient,
    };
    use elfin_ir::{
        ApprovalRequest, ContextPrepareRequest, PermissionMode, SandboxEnforcementLevel,
        SessionAppendRequest, ToolAnnotations, APPROVAL_SERVICE_KEY, CONTEXT_SERVICE_KEY,
        PERMISSION_SERVICE_KEY, SESSION_SERVICE_KEY, TOOLS_SERVICE_KEY,
    };
    use elfin_permission::ERROR_CODE_APPROVAL_RULES_MOVED;
    use elfin_tools::{McpServerConfig, ToolsPluginConfig};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn unique_temp_dir(label: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "elfin_host_test_{label}_{}_{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    struct AlwaysApproveProvider;
    impl ApprovalProvider for AlwaysApproveProvider {
        fn approve(
            &self,
            _req: ApprovalRequest,
            _cancel: CancelToken,
        ) -> BoxFuture<Result<ApprovalDecision, ErrorPayload>> {
            Box::pin(async { Ok(ApprovalDecision::Approve) })
        }
    }

    #[tokio::test]
    async fn mount_host_stack_wires_full_stack_and_cleans_ephemeral_session_on_close() {
        let ws = unique_temp_dir("ws");
        let sess = unique_temp_dir("ephemeral_sess");
        assert!(sess.is_dir());

        let app = App::new();
        let cfg = HostStackConfig {
            workspace: Some(ws.clone()),
            sandbox: HostSandboxSpec::Unconfined,
            rbac_enforced: true,
            permission_mode: PermissionMode::AcceptEdits,
            approval_provider: Some(Arc::new(AlwaysApproveProvider)),
            tools_config: Some(ToolsPluginConfig {
                enable_shell: false,
                ..ToolsPluginConfig::default()
            }),
            mount_context: true,
            session_dir: Some(sess.clone()),
            ephemeral_session_dir: true,
            ..HostStackConfig::default()
        };

        let handle = mount_host_stack(&app, cfg)
            .await
            .expect("mount_host_stack must succeed");

        assert!(handle.canonical_workspace.is_some());
        assert!(handle.tools_fiber.is_some());
        assert!(app.root.get(TOOLS_SERVICE_KEY).is_some());
        assert!(app.root.get(APPROVAL_SERVICE_KEY).is_some());
        assert!(app.root.get(PERMISSION_SERVICE_KEY).is_some());
        assert!(app.root.get(CONTEXT_SERVICE_KEY).is_some());
        assert!(app.root.get(SESSION_SERVICE_KEY).is_some());

        let report = handle.report();
        assert!(report.rbac_enforced);
        assert_eq!(report.permission_mode, PermissionMode::AcceptEdits);
        assert!(report.context_service_required);
        assert!(report.session_enabled);
        assert_eq!(
            report.sandbox_status.enforcement,
            SandboxEnforcementLevel::Unconfined
        );

        // Verify PermissionPlugin mode matches configured posture.
        let mode = PermissionContractClient::new(&app.root)
            .get_mode()
            .await
            .expect("get_mode");
        assert_eq!(mode, PermissionMode::AcceptEdits);
        let permission = PermissionContractClient::new(&app.root);
        permission.set_mode(PermissionMode::Auto).await.unwrap();
        assert_eq!(handle.report().permission_mode, PermissionMode::Auto);
        permission.set_mode(mode).await.unwrap();

        // Verify ApprovalPlugin is stateless (decide delegates to provider; legacy rule RPC fails explicitly).
        let approval_client = ApprovalContractClient::new(&app.root);
        let resp = approval_client
            .decide(ApprovalRequest {
                session_id: "s1".into(),
                run_id: "r1".into(),
                turn: 1,
                tool_call_id: "tc1".into(),
                tool_name: "shell".into(),
                arguments: serde_json::json!({"command": "echo hi"}),
                read_only: false,
                parallel_safe: false,
                annotations: ToolAnnotations::default(),
                consecutive_identical_calls: 0,
                suggested_rules: Vec::new(),
                current_mode: Some(PermissionMode::AcceptEdits),
                risk_reason: None,
                switchable_modes: Vec::new(),
                sandbox_escalation: None,
            })
            .await
            .expect("approval decide");
        assert!(resp.approved);

        let moved_err = approval_client
            .allow_session_tool("s1".into(), "shell".into())
            .await
            .expect_err("legacy allow_session_tool must fail explicitly");
        assert_eq!(
            corin::core::to_error_payload(moved_err.as_ref()).code,
            ERROR_CODE_APPROVAL_RULES_MOVED
        );

        // Verify ToolsPlugin lists built-in tools.
        let tools = ToolsContractClient::new(&app.root)
            .list()
            .await
            .expect("tools list");
        assert!(tools.iter().any(|t| t.definition.name == "read_file"));

        // Verify ContextPlugin responds.
        let _ctx_res = ContextContractClient::new(&app.root)
            .prepare(ContextPrepareRequest {
                session_id: "s1".into(),
                run_id: "r1".into(),
                turn: 1,
                model_alias: None,
                model_context_window: Some(8_000),
                model_max_output_tokens: Some(1_000),
                model_reasoning: false,
                summarizer_model: None,
                system_prompt: None,
                messages: Vec::new(),
                compaction_checkpoint: None,
                tools: Vec::new(),
                tool_choice: None,
                compaction_level: 0,
                usage_checkpoint: None,
                strip_images: false,
                strip_reasoning: false,
                live_wire_profile: None,
                checkpoint_overlay: None,
                boundary_compaction: false,
            })
            .await
            .expect("context prepare");

        // Verify SessionPlugin persists to ephemeral dir.
        let ver = SessionContractClient::new(&app.root)
            .append(SessionAppendRequest {
                session_id: "s1".into(),
                expected_version: 0,
                delta: elfin_ir::SessionAppend::default(),
            })
            .await
            .expect("session append");
        assert_eq!(ver.version, 1);

        // Teardown disposes SessionPlugin LIFO-first, then removes ephemeral_session_dir cleanly.
        app.close().await;
        assert!(
            !sess.exists(),
            "ephemeral session dir `{}` must be removed on app.close()",
            sess.display()
        );

        let _ = std::fs::remove_dir_all(&ws);
    }

    #[tokio::test]
    async fn no_tools_mode_skips_both_local_tools_and_mcp_servers() {
        let app = App::new();
        let cfg = HostStackConfig {
            tools_config: None,
            mcp_servers: vec![McpServerConfig {
                name: "bad__name".to_string(),
                command: "unused".to_string(),
                ..McpServerConfig::default()
            }],
            mount_context: false,
            ..HostStackConfig::default()
        };

        let handle = mount_host_stack(&app, cfg)
            .await
            .expect("--no-tools must skip both local tools and MCP");
        assert!(handle.tools_fiber.is_none());
        assert!(app.root.get(TOOLS_SERVICE_KEY).is_none());
        assert!(app.root.get(CONTEXT_SERVICE_KEY).is_none());
        assert!(app.root.get(APPROVAL_SERVICE_KEY).is_some());
        assert!(app.root.get(PERMISSION_SERVICE_KEY).is_some());

        // Default approval provider is deny_all (fail-closed).
        let resp = ApprovalContractClient::new(&app.root)
            .decide(ApprovalRequest {
                session_id: "s1".into(),
                run_id: "r1".into(),
                turn: 1,
                tool_call_id: "tc1".into(),
                tool_name: "shell".into(),
                arguments: serde_json::json!({}),
                read_only: false,
                parallel_safe: false,
                annotations: ToolAnnotations::default(),
                consecutive_identical_calls: 0,
                suggested_rules: Vec::new(),
                current_mode: None,
                risk_reason: None,
                switchable_modes: Vec::new(),
                sandbox_escalation: None,
            })
            .await
            .expect("deny_all decide");
        assert!(!resp.approved);

        app.close().await;
    }

    #[tokio::test]
    async fn cleanup_ephemeral_session_can_be_called_explicitly_and_idempotently() {
        let sess = unique_temp_dir("explicit_cleanup");
        assert!(sess.is_dir());

        let app = App::new();
        let handle = mount_host_stack(
            &app,
            HostStackConfig {
                session_dir: Some(sess.clone()),
                ephemeral_session_dir: true,
                mount_context: false,
                ..HostStackConfig::default()
            },
        )
        .await
        .expect("mount");

        app.close().await;
        assert!(!sess.exists());
        // Calling again after app.close() is a clean idempotent no-op.
        handle.cleanup_ephemeral_session().await;
    }
}
