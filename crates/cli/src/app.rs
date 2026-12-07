use crate::config::{build_provider_config, CliArgs};
use crate::io::{TerminalApprovalProvider, TerminalIo};
use crate::plugin::CliPlugin;
use cordis::core::{App, BoxFuture, CancelToken};
use elfin_context::ContextPlugin;
use elfin_engine::{
    ApprovalDecision, ApprovalProvider, EnginePlugin, EngineResult, SessionApprovalPlugin,
    SessionApprovalService, SessionRepairResponse, ToolCallContext,
};
use elfin_provider::ProviderPlugin;
use elfin_session::SessionPlugin;
use elfin_tools::{RemoteToolsPlugin, ToolsPlugin};
use serde_json::json;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Weak};

pub async fn bootstrap_app(args: &CliArgs, io: Arc<dyn TerminalIo>) -> Result<App, String> {
    let app = App::new();

    let _ = app.add_call_auth_hook(Arc::new(|caller, service, method| {
        if service == "tools@1"
            && method == "execute"
            && !(caller.is_root || caller.plugin == "elfin-engine")
        {
            return Err(format!(
                "caller `{}` is not authorized to invoke tools@1::execute",
                caller.plugin
            ));
        }
        Ok(())
    }));

    let provider_cfg = build_provider_config(args);
    app.plugin(Arc::new(ProviderPlugin::new()), provider_cfg)
        .await
        .map_err(|e| format!("mount provider@1: {e}"))?;

    if let Some(ws) = args.workspace.as_deref() {
        let tools_cfg = json!({
            "workspace_root": ws,
            "enable_shell": args.enable_shell,
        });
        if args.isolate_tools {
            app.plugin(Arc::new(RemoteToolsPlugin::new()), tools_cfg)
                .await
                .map_err(|e| format!("mount remote tools@1 (process-isolated): {e}"))?;
        } else {
            app.plugin(Arc::new(ToolsPlugin::new()), tools_cfg)
                .await
                .map_err(|e| format!("mount tools@1: {e}"))?;
        }
    }

    if let Some(sdir) = args.session_dir.as_deref() {
        app.plugin(Arc::new(SessionPlugin::new()), json!({ "data_dir": sdir }))
            .await
            .map_err(|e| format!("mount session@1: {e}"))?;
        if args.repair_session {
            let raw = app
                .root
                .call_iface(
                    "session@1",
                    1,
                    "repair",
                    json!({ "session_id": args.session_id }),
                )
                .await
                .map_err(|e| format!("repair session@1: {e}"))?;
            let report: SessionRepairResponse = serde_json::from_value(raw)
                .map_err(|e| format!("decode session@1::repair response: {e}"))?;
            if !args.json_output {
                io.write_out(&format!(
                    "[session repair] existed={} repaired={} version={} truncated_bytes={}\n",
                    report.existed,
                    report.repaired,
                    report.recovered_version,
                    report.truncated_bytes
                ));
                io.flush();
            }
        }
    }

    let auto_approve = Arc::new(AtomicBool::new(!args.approve_writes));
    let json_mode = args.json_output;

    let io_clone = Arc::clone(&io);
    let auto_clone = Arc::clone(&auto_approve);
    let approval_svc = Arc::new_cyclic(|weak: &Weak<SessionApprovalService>| {
        let weak_clone = weak.clone();
        struct DeferredTerminalApproval {
            svc: Weak<SessionApprovalService>,
            io: Arc<dyn TerminalIo>,
            auto_approve: Arc<AtomicBool>,
            json_mode: bool,
        }
        impl ApprovalProvider for DeferredTerminalApproval {
            fn approve(
                &self,
                req: ToolCallContext,
                cancel: CancelToken,
            ) -> BoxFuture<EngineResult<ApprovalDecision>> {
                if let Some(svc) = self.svc.upgrade() {
                    TerminalApprovalProvider::new_with_auto_approve_and_json(
                        svc,
                        Arc::clone(&self.io),
                        Arc::clone(&self.auto_approve),
                        self.json_mode,
                    )
                    .approve(req, cancel)
                } else {
                    Box::pin(async {
                        Ok(ApprovalDecision::Deny {
                            reason: "approval service dropped".to_string(),
                        })
                    })
                }
            }
        }
        SessionApprovalService::with_fallback(Arc::new(DeferredTerminalApproval {
            svc: weak_clone,
            io: io_clone,
            auto_approve: auto_clone,
            json_mode,
        }))
    });
    app.plugin(
        Arc::new(SessionApprovalPlugin::new(approval_svc)),
        json!({}),
    )
    .await
    .map_err(|e| format!("mount approval@1: {e}"))?;

    app.plugin(Arc::new(ContextPlugin::new()), json!({}))
        .await
        .map_err(|e| format!("mount context@1: {e}"))?;

    let engine_cfg = json!({
        "default_model": args.model,
        "default_system_prompt": args.system_prompt,
        "require_session_service": args.session_dir.is_some(),
        "require_context_service": true,
        "read_only_mode": args.read_only,
        "enable_soft_budget_notices": args.max_turns.is_some() || args.max_tool_calls.is_some(),
        "default_budget": {
            "max_turns": args.max_turns,
            "max_tool_calls": args.max_tool_calls
        },
        "approval_mode": "fail_closed_writes",
    });
    app.plugin(Arc::new(EnginePlugin::new()), engine_cfg)
        .await
        .map_err(|e| format!("mount engine@1: {e}"))?;

    let cli_cfg = serde_json::to_value(args.to_plugin_config())
        .map_err(|e| format!("serialize cli@1 config: {e}"))?;
    let runtime_api_key = args
        .api_key_explicit
        .then(|| args.api_key.clone())
        .flatten();
    app.plugin(
        Arc::new(
            CliPlugin::with_io_and_auto_approve(io, auto_approve)
                .with_runtime_api_key(runtime_api_key),
        ),
        cli_cfg,
    )
    .await
    .map_err(|e| format!("mount cli@1: {e}"))?;

    Ok(app)
}
