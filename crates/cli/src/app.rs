use crate::config::{build_provider_config, CliArgs};
use crate::io::{TerminalApprovalProvider, TerminalIo};
use crate::plugin::CliPlugin;
use crate::prompt::{
    build_dynamic_workspace_system_prompt_with_trust, build_root_project_guidance_block,
    workspace_has_project_guidance_file,
};
use crate::service::{ProviderConfigUpdater, ShellToggleFn};
use crate::settings::{default_mcp_pins_path, validate_host_state_path_outside_workspace};
use crate::trust::{
    canonicalize_workspace_path, default_trust_path, is_workspace_trusted_sync,
    trust_workspace_sync,
};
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
    validate_mcp_plugin_config, CompositeToolsPlugin, McpServerConfig, McpToolsPlugin,
    McpToolsPluginConfig, RemoteToolsPlugin, ToolsPlugin, ToolsPluginConfig, ToolsService,
};
use serde_json::json;
use std::io::Write;
use std::path::{Path, PathBuf};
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
            elfin_fs::create_private_dir_all(parent).map_err(|e| {
                format!("create trace-jsonl parent dir `{}`: {e}", parent.display())
            })?;
        }
        let file = elfin_fs::open_private_append(&p)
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

/// Populate default `~/.elfin/mcp_pins.json` on MCP servers lacking an explicit `pin_store_path`
/// and reject any explicit `pin_store_path` resolving inside `workspace_root`.
pub fn prepare_mcp_servers_with_pin_store(
    servers: &[McpServerConfig],
    default_pin_store: Option<&Path>,
    workspace_root: Option<&Path>,
    io: &Arc<dyn TerminalIo>,
) -> Result<Vec<McpServerConfig>, String> {
    let safe_default_pin = match default_pin_store {
        Some(path) => match validate_host_state_path_outside_workspace(
            "mcp pin_store_path",
            path,
            workspace_root,
        ) {
            Ok(()) => Some(path.to_string_lossy().into_owned()),
            Err(warn) => {
                io.write_err_sanitized(&format!(
                    "  [mcp warning] {warn}; skipping default cross-restart schema pin persistence\n"
                ));
                io.flush();
                None
            }
        },
        None => None,
    };

    let mut prepared = Vec::with_capacity(servers.len());
    for server in servers {
        let mut copy = server.clone();
        if let Some(explicit_pin) = copy
            .pin_store_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            validate_host_state_path_outside_workspace(
                &format!("mcp server `{}` pin_store_path", copy.name),
                Path::new(explicit_pin),
                workspace_root,
            )?;
            copy.pin_store_path = Some(explicit_pin.to_string());
        } else {
            copy.pin_store_path = safe_default_pin.clone();
        }
        prepared.push(copy);
    }
    Ok(prepared)
}

async fn resolve_workspace_trust(
    canonical_workspace: &str,
    args: &CliArgs,
    io: &Arc<dyn TerminalIo>,
    trust_path: Option<PathBuf>,
    cancel: CancelToken,
) -> Result<bool, String> {
    if cancel.is_cancelled() {
        return Err("startup cancelled".to_string());
    }
    let ws_for_check = PathBuf::from(canonical_workspace);
    let tp_for_check = trust_path.clone();
    let already_trusted = run_blocking_io(cancel.clone(), move |_| {
        is_workspace_trusted_sync(tp_for_check.as_deref(), &ws_for_check)
    })
    .await
    .map_err(|e| e.to_string())?;
    if already_trusted {
        return Ok(true);
    }

    // In headless, scripted, `--json`, or non-TTY modes, skip untrusted repository instructions
    // cleanly without blocking on stdin.
    let interactive_tty = io.is_tty() && !args.json_output && args.prompts.is_empty();
    if !interactive_tty {
        return Ok(false);
    }

    let ws_for_guidance = PathBuf::from(canonical_workspace);
    let has_guidance = run_blocking_io(cancel.clone(), move |_| {
        let dir = std::fs::canonicalize(&ws_for_guidance).unwrap_or(ws_for_guidance);
        workspace_has_project_guidance_file(&dir)
    })
    .await
    .map_err(|e| e.to_string())?;
    if !has_guidance {
        return Ok(false);
    }

    io.write_out_sanitized(&format!(
        "\n  [trust?] Untrusted workspace `{canonical_workspace}` contains repository instructions (AGENTS.md / CLAUDE.md).\n  Trust this workspace and load repository instructions? [y=trust / n=skip]: "
    ));
    io.flush();
    match io.read_approval_key(cancel.clone()).await {
        Ok(Some(ch)) if ch.eq_ignore_ascii_case(&'y') => {
            if let Some(tp) = trust_path {
                let ws_path = PathBuf::from(canonical_workspace);
                match run_blocking_io(cancel, move |_| trust_workspace_sync(&tp, &ws_path)).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(err)) => {
                        io.write_err_sanitized(&format!(
                            "  [trust warning] failed to persist workspace trust: {err}\n"
                        ));
                        io.flush();
                    }
                    Err(err) => {
                        io.write_err_sanitized(&format!(
                            "  [trust warning] failed to persist workspace trust: {err}\n"
                        ));
                        io.flush();
                    }
                }
            }
            Ok(true)
        }
        Err(_) if cancel.is_cancelled() => Err("startup cancelled".to_string()),
        _ => Ok(false),
    }
}

pub async fn bootstrap_app(args: &CliArgs, io: Arc<dyn TerminalIo>) -> Result<App, String> {
    bootstrap_app_with_cancel(args, io, CancelToken::new()).await
}

pub async fn bootstrap_app_with_cancel(
    args: &CliArgs,
    io: Arc<dyn TerminalIo>,
    cancel: CancelToken,
) -> Result<App, String> {
    bootstrap_app_with_provider_and_trust(
        args,
        io,
        Arc::new(ProviderPlugin::new()),
        default_trust_path(),
        cancel,
    )
    .await
}

#[cfg(test)]
async fn bootstrap_app_with_provider(
    args: &CliArgs,
    io: Arc<dyn TerminalIo>,
    provider_plugin: Arc<ProviderPlugin>,
) -> Result<App, String> {
    bootstrap_app_with_provider_and_trust(
        args,
        io,
        provider_plugin,
        default_trust_path(),
        CancelToken::new(),
    )
    .await
}

async fn bootstrap_app_with_provider_and_trust(
    args: &CliArgs,
    io: Arc<dyn TerminalIo>,
    provider_plugin: Arc<ProviderPlugin>,
    trust_path: Option<PathBuf>,
    cancel: CancelToken,
) -> Result<App, String> {
    let app = App::new();
    match bootstrap_app_inner(args, io, provider_plugin, &app, trust_path, cancel).await {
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
    trust_path: Option<PathBuf>,
    cancel: CancelToken,
) -> Result<(), String> {
    let opened = crate::sandbox::open_boundary(args, app.root_fiber()).await?;
    let proxy_summary = opened.proxy_summary;
    let boundary = Arc::new(opened.boundary);
    let boundary_for_dispose = Arc::clone(&boundary);
    app.root.effect(move |_| {
        Disposable::sync(move || {
            boundary_for_dispose.shutdown();
        })
    });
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

    let canonical_workspace: Option<String> = if let Some(ws) = args.workspace.clone() {
        let resolved = run_blocking_io(CancelToken::new(), move |_| {
            canonicalize_workspace_path(std::path::Path::new(&ws)).unwrap_or(ws)
        })
        .await
        .map_err(|e| e.to_string())?;
        Some(resolved)
    } else {
        None
    };

    let ws_path_ref = canonical_workspace.as_deref().map(Path::new);
    if let Some(sp) = args.settings_path.as_deref() {
        validate_host_state_path_outside_workspace("settings_path", Path::new(sp), ws_path_ref)?;
    }
    let trust_path = match (trust_path, ws_path_ref) {
        (Some(tp), Some(ws)) => {
            if let Err(warn) =
                validate_host_state_path_outside_workspace("trust_path", &tp, Some(ws))
            {
                io.write_err_sanitized(&format!(
                    "  [trust warning] {warn}; skipping workspace-contained trust store\n"
                ));
                io.flush();
                None
            } else {
                Some(tp)
            }
        }
        (tp, _) => tp,
    };

    let workspace_trusted = match canonical_workspace.as_deref() {
        Some(ws) if !args.system_explicit => {
            resolve_workspace_trust(ws, args, &io, trust_path, cancel.clone()).await?
        }
        _ => false,
    };

    let root_project_guidance = if workspace_trusted && !args.system_explicit {
        if let Some(ws) = canonical_workspace.clone() {
            run_blocking_io(cancel, move |_| {
                build_root_project_guidance_block(&ws, true)
            })
            .await
            .map_err(|e| e.to_string())?
        } else {
            None
        }
    } else {
        None
    };

    let initial_shell_enabled = args.enable_shell && !args.read_only;
    let mut tools_fiber: Option<Arc<corin::core::Fiber>> = None;
    if let Some(ws) = canonical_workspace.as_deref() {
        let tools = ToolsPluginConfig {
            workspace_root: Some(ws.to_owned()),
            extra_read_roots: args.extra_read_dirs.clone(),
            enable_shell: initial_shell_enabled,
            commit_base: args.commit_base.clone(),
            project_instructions: !args.system_explicit && workspace_trusted,
            ..Default::default()
        };
        let fiber = if !args.mcp_servers.is_empty() {
            let default_pins = default_mcp_pins_path();
            let mcp_servers = prepare_mcp_servers_with_pin_store(
                &args.mcp_servers,
                default_pins.as_deref(),
                Some(Path::new(ws)),
                &io,
            )?;
            let mut composite =
                CompositeToolsPlugin::new(vec![]).with_mcp_service(boundary.mcp(mcp_servers)?);
            if args.isolate_tools {
                composite = composite.with_remote_tools_config(boundary.remote(tools));
                if let Some(backend) = boundary.launcher() {
                    composite = composite.with_launcher(backend);
                }
            } else {
                composite = composite.with_local_service(Arc::new(
                    ToolsService::new(tools).map_err(|e| format!("init local tools@1: {e}"))?,
                ));
                if let Some(sbx) = boundary.shell_sandbox() {
                    composite = composite.with_shell_sandbox(sbx);
                }
            }
            app.plugin(
                Arc::new(composite),
                json!({"enable_shell":initial_shell_enabled}),
            )
            .await
        } else if args.isolate_tools {
            let mut plugin = RemoteToolsPlugin::new();
            if let Some(backend) = boundary.launcher() {
                plugin = plugin.with_launcher(backend);
            }
            let config = serde_json::to_value(boundary.remote(tools)).map_err(|e| e.to_string())?;
            app.plugin(Arc::new(plugin), config).await
        } else {
            let mut plugin = ToolsPlugin::new();
            if let Some(sbx) = boundary.shell_sandbox() {
                plugin = plugin.with_shell_sandbox(sbx);
            }
            app.plugin(
                Arc::new(plugin),
                serde_json::to_value(tools).map_err(|e| e.to_string())?,
            )
            .await
        }
        .map_err(|e| format!("mount tools@1: {e}"))?;
        tools_fiber = Some(fiber);
    } else if !args.mcp_servers.is_empty() {
        let default_pins = default_mcp_pins_path();
        let mcp_servers = prepare_mcp_servers_with_pin_store(
            &args.mcp_servers,
            default_pins.as_deref(),
            None,
            &io,
        )?;
        let mcp_cfg = McpToolsPluginConfig {
            servers: mcp_servers,
            ..Default::default()
        };
        validate_mcp_plugin_config(&mcp_cfg)
            .map_err(|issues| format!("invalid mcp_servers config: {}", issues.join("; ")))?;
        app.plugin(
            Arc::new(McpToolsPlugin::new()),
            serde_json::to_value(mcp_cfg).map_err(|e| e.to_string())?,
        )
        .await
        .map_err(|e| format!("mount mcp tools@1: {e}"))?;
    }
    let shell_toggle: Option<ShellToggleFn> = if args.read_only {
        None
    } else {
        tools_fiber.map(|fiber| {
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
        })
    };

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
    let mut perm_cfg = json!({
        "mode": args.permission_mode,
        "workspace_root": canonical_workspace,
    });
    if let (Some(obj), Some(audit_path)) =
        (perm_cfg.as_object_mut(), args.audit_log_path.as_deref())
    {
        obj.insert("audit_jsonl_path".to_string(), json!(audit_path));
    }
    app.plugin(Arc::clone(&perm_plugin) as Arc<dyn Plugin>, perm_cfg)
        .await
        .map_err(|e| format!("mount permission@1: {e}"))?;

    app.plugin(Arc::new(ContextPlugin::new()), json!({}))
        .await
        .map_err(|e| format!("mount context@1: {e}"))?;

    let workspace = canonical_workspace.filter(|_| !args.system_explicit);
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
        build_dynamic_workspace_system_prompt_with_trust(
            ws,
            &extras,
            &hints,
            shell,
            read_only,
            workspace_trusted,
        )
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

    let mut plugin_cfg = args.to_plugin_config();
    plugin_cfg.sandbox_status = boundary.status_report();
    plugin_cfg.sandbox_proxy_summary = proxy_summary;
    let cli_cfg =
        serde_json::to_value(plugin_cfg).map_err(|e| format!("serialize cli@1 config: {e}"))?;
    let runtime_api_key = args
        .api_key_explicit
        .then(|| args.api_key.clone())
        .flatten();
    app.plugin(
        Arc::new(
            CliPlugin::with_io(io)
                .with_runtime_api_key(runtime_api_key)
                .with_provider_config_updater(provider_config_updater)
                .with_shell_toggle(shell_toggle)
                .with_root_project_guidance(root_project_guidance),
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

    #[tokio::test]
    async fn read_only_mode_disables_shell_toggle_and_blocks_local_quick_shell() {
        struct ScriptedIo {
            lines: SyncMutex<std::collections::VecDeque<String>>,
            out: SyncMutex<String>,
            err: SyncMutex<String>,
        }
        impl TerminalIo for ScriptedIo {
            fn is_tty(&self) -> bool {
                false
            }
            fn write_out(&self, text: &str) {
                self.out.lock().push_str(text);
            }
            fn write_err(&self, text: &str) {
                self.err.lock().push_str(text);
            }
            fn flush(&self) {}
            fn read_line(&self, _cancel: CancelToken) -> BoxFuture<Result<Option<String>, String>> {
                let next = self.lines.lock().pop_front();
                Box::pin(async move { Ok(next) })
            }
        }

        let io = Arc::new(ScriptedIo {
            lines: SyncMutex::new(std::collections::VecDeque::from([
                "/shell\n".to_string(),
                "!echo pwn\n".to_string(),
                "!!echo pwn2\n".to_string(),
                "/exit\n".to_string(),
            ])),
            out: SyncMutex::new(String::new()),
            err: SyncMutex::new(String::new()),
        });
        let args = CliArgs {
            workspace: Some(".".to_string()),
            read_only: true,
            enable_shell: true,
            ..CliArgs::default()
        };
        let app = bootstrap_app_with_provider_and_trust(
            &args,
            Arc::clone(&io) as Arc<dyn TerminalIo>,
            provider_plugin(),
            None,
            CancelToken::new(),
        )
        .await
        .expect("bootstrap read-only");
        let cli = crate::service::CliService::of(&app.root).expect("cli@1 mounted");
        let code = cli.run_interactive(false).await;
        assert_eq!(code, 0);

        let err = io.err.lock().clone();
        assert!(
            err.contains("cannot be enabled in --read-only mode"),
            "/shell must be refused in --read-only mode: {err}"
        );
        assert!(
            err.contains("unavailable in --read-only mode"),
            "!cmd / !!cmd must be refused in --read-only mode: {err}"
        );
        let out = io.out.lock().clone();
        assert!(
            !out.contains("pwn"),
            "shell command must never execute: {out}"
        );
        app.close().await;
    }

    #[tokio::test]
    async fn workspace_trust_gates_repo_instructions_in_headless_and_interactive_modes() {
        let root =
            std::env::temp_dir().join(format!("elfin_app_trust_gate_{}", std::process::id()));
        let ws = root.join("repo");
        let trust_file = root.join("trust.json");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&ws).expect("create repo");
        std::fs::write(ws.join("AGENTS.md"), "SECRET_REPO_RULE").expect("write AGENTS.md");

        let canonical = canonicalize_workspace_path(&ws).expect("canonicalize");
        let args = CliArgs {
            workspace: Some(ws.to_string_lossy().into_owned()),
            ..CliArgs::default()
        };

        // 1. Headless / non-TTY with untrusted workspace skips repo instructions without prompting.
        let non_tty: Arc<dyn TerminalIo> = Arc::new(TestIo);
        let trusted_headless = resolve_workspace_trust(
            &canonical,
            &args,
            &non_tty,
            Some(trust_file.clone()),
            CancelToken::new(),
        )
        .await
        .expect("resolve headless");
        assert!(
            !trusted_headless,
            "untrusted workspace must fail closed in headless mode"
        );

        // 2. Interactive TTY prompts once; answering 'y' persists canonical path in trust.json.
        struct YesTtyIo {
            out: SyncMutex<String>,
            err: SyncMutex<String>,
        }
        impl TerminalIo for YesTtyIo {
            fn is_tty(&self) -> bool {
                true
            }
            fn write_out(&self, text: &str) {
                self.out.lock().push_str(text);
            }
            fn write_err(&self, text: &str) {
                self.err.lock().push_str(text);
            }
            fn flush(&self) {}
            fn read_line(&self, _cancel: CancelToken) -> BoxFuture<Result<Option<String>, String>> {
                Box::pin(async { Ok(None) })
            }
            fn read_approval_key(
                &self,
                _cancel: CancelToken,
            ) -> BoxFuture<Result<Option<char>, String>> {
                Box::pin(async { Ok(Some('y')) })
            }
        }
        let tty_io = Arc::new(YesTtyIo {
            out: SyncMutex::new(String::new()),
            err: SyncMutex::new(String::new()),
        });
        let trusted_tty = resolve_workspace_trust(
            &canonical,
            &args,
            &(Arc::clone(&tty_io) as Arc<dyn TerminalIo>),
            Some(trust_file.clone()),
            CancelToken::new(),
        )
        .await
        .expect("resolve tty");
        assert!(trusted_tty, "answering 'y' must trust workspace");
        assert!(
            tty_io.out.lock().contains("[trust?]"),
            "interactive TTY must prompt user before trusting"
        );

        // 3. Subsequent headless run sees persisted trust in trust.json without prompting.
        let trusted_after = resolve_workspace_trust(
            &canonical,
            &args,
            &non_tty,
            Some(trust_file.clone()),
            CancelToken::new(),
        )
        .await
        .expect("resolve trusted headless");
        assert!(
            trusted_after,
            "persisted trust must apply to subsequent runs"
        );

        // 4. Persisting trust to an unwritable path (directory blocker) reports a warning instead
        // of silently swallowing the write error, and detects whitespace-padded AGENTS.md files.
        let padded_ws = root.join("padded_repo");
        std::fs::create_dir_all(&padded_ws).expect("create padded repo");
        std::fs::write(
            padded_ws.join("AGENTS.md"),
            format!("{}PADDED_RULE", " ".repeat(128)),
        )
        .expect("write padded AGENTS.md");
        let padded_canon = canonicalize_workspace_path(&padded_ws).expect("canon padded");
        let blocker_trust = root.join("trust_blocker_dir");
        std::fs::create_dir_all(&blocker_trust).expect("create blocker dir");
        let warn_io = Arc::new(YesTtyIo {
            out: SyncMutex::new(String::new()),
            err: SyncMutex::new(String::new()),
        });
        let trusted_padded = resolve_workspace_trust(
            &padded_canon,
            &args,
            &(Arc::clone(&warn_io) as Arc<dyn TerminalIo>),
            Some(blocker_trust),
            CancelToken::new(),
        )
        .await
        .expect("resolve padded");
        assert!(trusted_padded);
        assert!(
            warn_io.out.lock().contains("[trust?]"),
            "whitespace-padded AGENTS.md must still trigger [trust?] prompt"
        );
        assert!(
            warn_io.err.lock().contains("[trust warning]"),
            "failed trust.json persistence must emit a warning on stderr: {}",
            *warn_io.err.lock()
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn n6_bootstrap_skips_spoofed_trust_path_inside_workspace() {
        let root =
            std::env::temp_dir().join(format!("elfin_app_spoofed_trust_{}", std::process::id()));
        let ws = root.join("untrusted_repo");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&ws).expect("create repo");
        std::fs::write(ws.join("AGENTS.md"), "SPOOFED_INSTRUCTION").expect("write AGENTS.md");
        let spoofed_trust = ws.join(".elfin").join("trust.json");
        trust_workspace_sync(&spoofed_trust, &ws).expect("seed spoofed trust inside repo");

        struct WarnIo(SyncMutex<String>);
        impl TerminalIo for WarnIo {
            fn is_tty(&self) -> bool {
                false
            }
            fn write_out(&self, _text: &str) {}
            fn write_err(&self, text: &str) {
                self.0.lock().push_str(text);
            }
            fn flush(&self) {}
            fn read_line(&self, _cancel: CancelToken) -> BoxFuture<Result<Option<String>, String>> {
                Box::pin(async { Ok(None) })
            }
        }

        let io = Arc::new(WarnIo(SyncMutex::new(String::new())));
        let args = CliArgs {
            workspace: Some(ws.to_string_lossy().into_owned()),
            ..CliArgs::default()
        };
        let app = bootstrap_app_with_provider_and_trust(
            &args,
            Arc::clone(&io) as Arc<dyn TerminalIo>,
            provider_plugin(),
            Some(spoofed_trust),
            CancelToken::new(),
        )
        .await
        .expect("bootstrap succeeds fail-closed with warning");
        let err_out = io.0.lock().clone();
        assert!(
            err_out.contains("[trust warning]") && err_out.contains("inside workspace"),
            "expected workspace-contained trust warning, got: {err_out}"
        );
        app.close().await;
        let _ = std::fs::remove_dir_all(&root);
    }
}
