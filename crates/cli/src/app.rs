use crate::config::{build_provider_config, CliArgs};
use crate::io::{TerminalApprovalProvider, TerminalIo};
use crate::plugin::CliPlugin;
use crate::prompt::build_dynamic_workspace_system_prompt_with_hints;
use crate::service::{ProviderConfigUpdater, ShellToggleFn};
use corin::core::sync::Mutex as SyncMutex;
use corin::core::{
    run_blocking_io, set_method_allow_list_for, App, CancelToken, Disposable, Outcome, Plugin,
    TraceRecord, TraceSink,
};
use elfin_context::ContextPlugin;
use elfin_contracts::SessionContractClient;
use elfin_engine::{EnginePlugin, SessionApprovalPlugin, SessionApprovalService};
use elfin_ir::SessionRepairRequest;
use elfin_permission::{
    build_default_method_allow_list, PermissionCallInterceptor, PermissionPlugin,
};
use elfin_provider::ProviderPlugin;
use elfin_session::SessionPlugin;
use elfin_tools::{
    validate_mcp_plugin_config, CompositeToolsPlugin, McpToolsPlugin, McpToolsPluginConfig,
    McpToolsService, RemoteToolsConfig, RemoteToolsPlugin, ToolsPlugin, ToolsPluginConfig,
    ToolsService,
};
use serde_json::json;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

const TRACE_CHANNEL_CAPACITY: usize = 2048;

/// Non-blocking, bounded JSONL [`TraceSink`] recording every governed Corin RPC hop when
/// `--trace-jsonl` is set.
///
/// `TraceSink::record` runs synchronously on Tokio worker threads, so it never performs disk I/O
/// inline: it enqueues serialized lines into a bounded channel (`try_send`, fail-bounded drop count
/// on saturation) drained by a fiber-scoped writer task via `run_blocking_io`, and flushes cleanly
/// when `App::close()` drops the sender in its root disposer.
struct JsonlTraceSink {
    tx: SyncMutex<Option<tokio::sync::mpsc::Sender<String>>>,
    dropped: AtomicU64,
}

impl JsonlTraceSink {
    fn attach(app: &App, path: &str) -> Result<Arc<Self>, String> {
        let p = PathBuf::from(path);
        if let Some(parent) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| {
                format!("create trace-jsonl parent dir `{}`: {e}", parent.display())
            })?;
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&p)
            .map_err(|e| format!("open trace-jsonl `{}`: {e}", p.display()))?;
        let writer = Arc::new(SyncMutex::new(std::io::BufWriter::new(file)));
        let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(TRACE_CHANNEL_CAPACITY);
        let sink = Arc::new(Self {
            tx: SyncMutex::new(Some(tx)),
            dropped: AtomicU64::new(0),
        });

        let sink_for_dispose = Arc::clone(&sink);
        app.root.effect(move |_| {
            Disposable::sync(move || {
                let _ = sink_for_dispose.tx.lock().take();
            })
        });

        let writer_task = Arc::clone(&writer);
        app.root_fiber()
            .spawn_scoped(|cancel| async move {
                loop {
                    let first = tokio::select! {
                        biased;
                        msg = rx.recv() => match msg {
                            Some(line) => line,
                            None => break,
                        },
                        _ = cancel.cancelled() => {
                            let mut tail = Vec::new();
                            while let Ok(line) = rx.try_recv() {
                                tail.push(line);
                            }
                            if !tail.is_empty() {
                                let w = Arc::clone(&writer_task);
                                let _ = run_blocking_io(CancelToken::new(), move |_| {
                                    let mut guard = w.lock();
                                    for line in tail {
                                        let _ = writeln!(guard, "{line}");
                                    }
                                    let _ = guard.flush();
                                })
                                .await;
                            }
                            break;
                        }
                    };
                    let mut batch = Vec::with_capacity(32);
                    batch.push(first);
                    while batch.len() < 128 {
                        match rx.try_recv() {
                            Ok(line) => batch.push(line),
                            Err(_) => break,
                        }
                    }
                    let w = Arc::clone(&writer_task);
                    let _ = run_blocking_io(CancelToken::new(), move |_| {
                        let mut guard = w.lock();
                        for line in batch {
                            let _ = writeln!(guard, "{line}");
                        }
                        let _ = guard.flush();
                    })
                    .await;
                }
            })
            .map_err(|e| format!("spawn trace-jsonl writer task: {e}"))?;

        Ok(sink)
    }
}

impl TraceSink for JsonlTraceSink {
    fn record(&self, record: TraceRecord) {
        let (outcome_kind, error_code) = match &record.outcome {
            Outcome::Ok => ("ok", None),
            Outcome::Err(code) => ("err", Some(code.as_ref())),
        };
        let line = json!({
            "ts_ms": record.ts_ms,
            "name": record.name.as_ref(),
            "call_id": record.call_id,
            "parent_call_id": record.parent_call_id,
            "caller_uid": record.caller_uid,
            "callee_uid": record.callee_uid,
            "callee_plugin": record.callee_plugin.as_ref(),
            "correlation_id": record.correlation_id.as_deref(),
            "variant_sha256": record.variant_sha256.as_deref(),
            "elapsed_us": u64::try_from(record.elapsed.as_micros()).unwrap_or(u64::MAX),
            "outcome": outcome_kind,
            "error_code": error_code,
        });
        let Ok(raw) = serde_json::to_string(&line) else {
            return;
        };
        let guard = self.tx.lock();
        if let Some(tx) = guard.as_ref() {
            if tx.try_send(raw).is_err() {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

pub async fn bootstrap_app(args: &CliArgs, io: Arc<dyn TerminalIo>) -> Result<App, String> {
    bootstrap_app_with_provider(args, io, Arc::new(ProviderPlugin::new())).await
}

async fn bootstrap_app_with_provider(
    args: &CliArgs,
    io: Arc<dyn TerminalIo>,
    provider_plugin: Arc<ProviderPlugin>,
) -> Result<App, String> {
    let app = App::new();
    match bootstrap_app_inner(args, io, provider_plugin, &app).await {
        Ok(()) => Ok(app),
        Err(err) => {
            app.close().await;
            Err(err)
        }
    }
}

async fn bootstrap_app_inner(
    args: &CliArgs,
    io: Arc<dyn TerminalIo>,
    provider_plugin: Arc<ProviderPlugin>,
    app: &App,
) -> Result<(), String> {
    if let Some(trace_path) = args.trace_jsonl.as_deref() {
        let sink = JsonlTraceSink::attach(app, trace_path)?;
        app.set_trace_sink(sink);
    }

    // L1: Default-deny service/method RBAC keyed on unforgeable CallerIdentity (ADR 0005).
    set_method_allow_list_for(app, Some(build_default_method_allow_list()));

    let provider_cfg = build_provider_config(args);
    let provider_fiber = app
        .plugin(
            Arc::clone(&provider_plugin) as Arc<dyn Plugin>,
            provider_cfg,
        )
        .await
        .map_err(|e| format!("mount provider@1: {e}"))?;
    let provider_config_updater: Option<ProviderConfigUpdater> = Some(Arc::new(move |cfg| {
        let fiber = Arc::clone(&provider_fiber);
        Box::pin(async move {
            let raw = serde_json::to_value(&cfg)
                .map_err(|e| format!("serialize provider config: {e}"))?;
            fiber.update(raw).await.map_err(|e| e.to_string())
        })
    }));

    if let Some(sdir) = args.session_dir.as_deref() {
        let base = PathBuf::from(sdir);
        let root = args.workspace.as_ref().map(PathBuf::from);
        let dir = run_blocking_io(CancelToken::new(), move |_| {
            elfin_session::workspace::workspace_directory(&base, root.as_deref())
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("resolve session workspace: {e}"))?;
        app.plugin(Arc::new(SessionPlugin::new()), json!({ "data_dir": dir }))
            .await
            .map_err(|e| format!("mount session@1: {e}"))?;
        if let Some(source) = args.import_legacy_session.clone() {
            let base = sdir.to_owned();
            let delta = run_blocking_io(CancelToken::new(), move |_| {
                elfin_session::workspace::legacy_text(&base, &source)
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| format!("read legacy session: {e}"))?;
            SessionContractClient::new(&app.root)
                .append(elfin_ir::SessionAppendRequest {
                    session_id: args.session_id.clone(),
                    expected_version: 0,
                    delta,
                })
                .await
                .map_err(|e| format!("import into a new session: {e}"))?;
        }
        if args.repair_session {
            let report = SessionContractClient::new(&app.root)
                .repair(SessionRepairRequest {
                    session_id: args.session_id.clone(),
                })
                .await
                .map_err(|e| format!("repair session@1: {e}"))?;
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

    let initial_shell_enabled = args.enable_shell && !args.read_only;
    let mut tools_fiber: Option<Arc<corin::core::Fiber>> = None;
    if !args.mcp_servers.is_empty() {
        let mcp_cfg = McpToolsPluginConfig {
            servers: args.mcp_servers.clone(),
        };
        if let Err(issues) = validate_mcp_plugin_config(&mcp_cfg) {
            return Err(format!("invalid mcp_servers config: {}", issues.join("; ")));
        }
        if let Some(ws) = args.workspace.as_deref() {
            let local_cfg = ToolsPluginConfig {
                workspace_root: Some(ws.to_string()),
                extra_read_roots: args.extra_read_dirs.clone(),
                enable_shell: initial_shell_enabled,
                project_instructions: !args.system_explicit,
                ..Default::default()
            };
            let mcp = Arc::new(
                McpToolsService::new(args.mcp_servers.clone())
                    .map_err(|e| format!("init mcp tools@1: {e}"))?,
            );
            let composite = if args.isolate_tools {
                let remote_cfg = RemoteToolsConfig {
                    tools: local_cfg,
                    ..Default::default()
                };
                Arc::new(
                    CompositeToolsPlugin::new(vec![])
                        .with_remote_tools_config(remote_cfg)
                        .with_mcp_service(mcp),
                )
            } else {
                let local = Arc::new(
                    ToolsService::new(local_cfg).map_err(|e| format!("init local tools@1: {e}"))?,
                );
                Arc::new(
                    CompositeToolsPlugin::new(vec![])
                        .with_local_service(local)
                        .with_mcp_service(mcp),
                )
            };
            let fiber = app
                .plugin(
                    Arc::clone(&composite) as Arc<dyn Plugin>,
                    json!({ "enable_shell": initial_shell_enabled }),
                )
                .await
                .map_err(|e| format!("mount composite tools@1: {e}"))?;
            tools_fiber = Some(fiber);
        } else {
            let mcp_val = serde_json::to_value(&mcp_cfg)
                .map_err(|e| format!("serialize mcp_servers config: {e}"))?;
            app.plugin(Arc::new(McpToolsPlugin::new()), mcp_val)
                .await
                .map_err(|e| format!("mount mcp tools@1: {e}"))?;
        }
    } else if let Some(ws) = args.workspace.as_deref() {
        let tools_cfg = json!({
            "workspace_root": ws,
            "extra_read_roots": args.extra_read_dirs,
            "enable_shell": initial_shell_enabled,
            "project_instructions": !args.system_explicit,
        });
        let fiber = if args.isolate_tools {
            app.plugin(Arc::new(RemoteToolsPlugin::new()), tools_cfg)
                .await
                .map_err(|e| format!("mount remote tools@1 (process-isolated): {e}"))?
        } else {
            app.plugin(Arc::new(ToolsPlugin::new()), tools_cfg)
                .await
                .map_err(|e| format!("mount tools@1: {e}"))?
        };
        tools_fiber = Some(fiber);
    }
    let shell_toggle: Option<ShellToggleFn> = tools_fiber.map(|fiber| {
        let toggle: ShellToggleFn = Arc::new(move || {
            let fiber = Arc::clone(&fiber);
            Box::pin(async move {
                let mut cfg = fiber.config();
                let current = cfg
                    .get("enable_shell")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let next = !current;
                if let Some(obj) = cfg.as_object_mut() {
                    obj.insert("enable_shell".to_string(), json!(next));
                } else {
                    cfg = json!({ "enable_shell": next });
                }
                fiber.update(cfg).await.map_err(|e| e.to_string())?;
                Ok(next)
            })
        });
        toggle
    });

    let approval_svc = Arc::new(SessionApprovalService::with_fallback(Arc::new(
        TerminalApprovalProvider::new_with_json(Arc::clone(&io), args.json_output),
    )));
    app.plugin(
        Arc::new(SessionApprovalPlugin::new(approval_svc)),
        json!({}),
    )
    .await
    .map_err(|e| format!("mount approval@1: {e}"))?;

    // Tier-1 permission@1 policy plugin + L2 PermissionCallInterceptor (ADR 0005).
    // Permission state, 3-mode posture (`auto` default / `accept_edits` / `bypass_permissions`),
    // Auto Mode LLM risk classification, and mode switching all live exclusively inside
    // `permission@1`; `cli@1` communicates with it strictly via `PermissionContractClient` RPCs.
    let perm_plugin = Arc::new(PermissionPlugin::new());
    let _ = app.add_call_interceptor(Arc::new(PermissionCallInterceptor::from_handle(
        perm_plugin.service_handle(),
    )));
    app.plugin(
        Arc::clone(&perm_plugin) as Arc<dyn Plugin>,
        json!({
            "mode": args.permission_mode,
            "workspace_root": args.workspace,
        }),
    )
    .await
    .map_err(|e| format!("mount permission@1: {e}"))?;

    app.plugin(Arc::new(ContextPlugin::new()), json!({}))
        .await
        .map_err(|e| format!("mount context@1: {e}"))?;

    let workspace = args.workspace.clone().filter(|_| !args.system_explicit);
    let extras = args.extra_read_dirs.clone();
    let fixed = args.system_prompt.clone();
    let engine = EnginePlugin::new().with_run_prompt(Arc::new(move |tools, read_only| {
        let Some(ws) = workspace.as_deref() else {
            return fixed.clone();
        };
        let shell = tools.iter().any(|spec| spec.definition.name == "shell");
        let hints: Vec<_> = tools
            .into_iter()
            .filter_map(|spec| spec.usage_hint)
            .collect();
        build_dynamic_workspace_system_prompt_with_hints(ws, &extras, &hints, shell, read_only)
    }));
    let engine_cfg = json!({
        "default_model": args.model,
        "require_session_service": args.session_dir.is_some(),
        "require_context_service": true,
        "read_only_mode": args.read_only,
        "spill_dir": args.spill_dir,
        "default_budget": {
            "max_turns": args.max_turns,
            "max_tool_calls": args.max_tool_calls,
            "max_wall_time_ms": args.max_wall_time_ms,
            "max_cost_usd": args.max_cost_usd,
        },
        "approval_mode": "fail_closed_writes",
    });
    app.plugin(Arc::new(engine), engine_cfg)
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
            CliPlugin::with_io(io)
                .with_runtime_api_key(runtime_api_key)
                .with_provider_config_updater(provider_config_updater)
                .with_shell_toggle(shell_toggle),
        ),
        cli_cfg,
    )
    .await
    .map_err(|e| format!("mount cli@1: {e}"))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use corin::core::BoxFuture;
    use elfin_provider::TapeReplayTransport;
    use elfin_tools::McpServerConfig;

    struct TestIo;

    impl TerminalIo for TestIo {
        fn is_tty(&self) -> bool {
            false
        }

        fn write_out(&self, _text: &str) {}

        fn write_err(&self, _text: &str) {}

        fn flush(&self) {}

        fn read_line(&self, _cancel: CancelToken) -> BoxFuture<Result<Option<String>, String>> {
            Box::pin(async { Ok(None) })
        }
    }

    fn provider_plugin() -> Arc<ProviderPlugin> {
        Arc::new(ProviderPlugin::with_transport(Arc::new(
            TapeReplayTransport::new(Vec::new()),
        )))
    }

    #[tokio::test]
    async fn bootstrap_error_after_provider_mount_runs_provider_disposer() {
        let provider = provider_plugin();
        let args = CliArgs {
            workspace: Some(".".to_string()),
            mcp_servers: vec![McpServerConfig {
                name: "bad__name".to_string(),
                command: "unused".to_string(),
                ..McpServerConfig::default()
            }],
            ..CliArgs::default()
        };

        let err = match bootstrap_app_with_provider(&args, Arc::new(TestIo), Arc::clone(&provider))
            .await
        {
            Ok(app) => {
                app.close().await;
                panic!("invalid MCP config must fail bootstrap");
            }
            Err(err) => err,
        };

        assert!(
            err.contains("invalid mcp_servers config"),
            "unexpected error: {err}"
        );
        assert!(
            provider.service().is_none(),
            "provider disposer must clear the mounted service before bootstrap returns the error"
        );
    }

    #[tokio::test]
    async fn bootstrap_trace_jsonl_records_governed_rpc_and_cli_steer_routes_through_engine() {
        let trace_path = std::env::temp_dir().join(format!(
            "elfin_cli_trace_phase1_{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&trace_path);

        let provider = provider_plugin();
        let args = CliArgs {
            workspace: None,
            trace_jsonl: Some(trace_path.to_string_lossy().into_owned()),
            ..CliArgs::default()
        };

        let app = bootstrap_app_with_provider(&args, Arc::new(TestIo), Arc::clone(&provider))
            .await
            .expect("bootstrap with trace_jsonl must succeed");
        let cli = crate::service::CliService::of(&app.root).expect("cli@1 mounted");

        // Invoke a governed RPC through CliService::steer (no active run -> SessionNotFound).
        let err = cli
            .steer("s_trace", "pivot to tests")
            .await
            .expect_err("steer with no active run must return SessionNotFound");
        assert!(err.contains("SessionNotFound"), "unexpected error: {err}");

        app.close().await;

        let raw = std::fs::read_to_string(&trace_path).expect("trace jsonl written");
        let _ = std::fs::remove_file(&trace_path);
        assert!(
            raw.contains("\"name\":\"engine@1.steer\""),
            "expected engine@1.steer in trace JSONL, got: {raw}"
        );
    }

    #[tokio::test]
    async fn bootstrap_success_transfers_live_app_without_closing_it() {
        let provider = provider_plugin();
        let args = CliArgs {
            workspace: None,
            ..CliArgs::default()
        };

        let app = bootstrap_app_with_provider(&args, Arc::new(TestIo), Arc::clone(&provider))
            .await
            .expect("valid bootstrap must succeed");
        let service = provider
            .service()
            .expect("successful bootstrap must retain the mounted provider");
        let lifecycle = service.lifecycle_token();
        assert!(!lifecycle.is_cancelled());
        assert!(!app.root_fiber().is_disposed());

        app.close().await;
        assert!(lifecycle.is_cancelled());
        assert!(provider.service().is_none());
    }
}
