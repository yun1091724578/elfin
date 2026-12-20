use crate::config::CliArgs;
use crate::io::{TerminalApprovalProvider, TerminalIo};
use crate::plugin::CliPlugin;
use crate::prompt::{
    build_dynamic_workspace_system_prompt_with_trust, build_root_project_guidance_block,
    workspace_has_project_guidance_file,
};
use crate::provider_config::build_provider_config;
use crate::service::{ProviderConfigUpdater, WebToggleFn};
use crate::settings::{default_mcp_pins_path, validate_host_state_path_outside_workspace};
use crate::trust::{default_trust_path, is_workspace_trusted_sync, trust_workspace_sync};
use corin::core::{run_blocking_io, App, CancelToken, Outcome, Plugin, TraceRecord, TraceSink};
use elfin_contracts::{ApprovalProvider, SessionContractClient};
use elfin_engine::EnginePlugin;
use elfin_host::{close_app_on_error, mount_host_stack, HostStackConfig, JsonlBatchWriter};
use elfin_ir::{SessionAppendRequest, SessionRepairRequest};
use elfin_permission::PermissionPluginConfig;
use elfin_provider::ProviderPlugin;
use elfin_tools::{McpServerConfig, ToolsPluginConfig};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const TRACE_CHANNEL_CAPACITY: usize = 2048;

/// Non-blocking, bounded JSONL [`TraceSink`] recording every governed Corin RPC hop when
/// `--trace-jsonl` is set, backed by [`elfin_host::JsonlBatchWriter`] (`run_tracked_blocking_io`).
struct JsonlTraceSink {
    writer: JsonlBatchWriter,
}

impl JsonlTraceSink {
    async fn attach(app: &App, path: &str) -> Result<Arc<Self>, String> {
        let p = PathBuf::from(path);
        let p_init = p.clone();
        run_blocking_io(CancelToken::new(), move |_| -> Result<(), String> {
            if let Some(parent) = p_init.parent().filter(|d| !d.as_os_str().is_empty()) {
                elfin_fs::create_private_dir_all(parent).map_err(|e| {
                    format!("create trace-jsonl parent dir `{}`: {e}", parent.display())
                })?;
            }
            let _ = elfin_fs::open_private_append(&p_init)
                .map_err(|e| format!("open trace-jsonl `{}`: {e}", p_init.display()))?;
            Ok(())
        })
        .await
        .map_err(|e| format!("init trace-jsonl `{path}`: {e}"))??;

        let writer = JsonlBatchWriter::try_spawn(&app.root_fiber(), p, TRACE_CHANNEL_CAPACITY)
            .map_err(|e| format!("spawn trace-jsonl writer task: {e}"))?;
        Ok(Arc::new(Self { writer }))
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
        if let Ok(raw) = serde_json::to_string(&line) {
            let _ = self.writer.try_send_line(raw);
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
    let settings_path = args.settings_path.clone();
    let (has_guidance, saved_access) = run_blocking_io(cancel.clone(), move |_| {
        let dir = std::fs::canonicalize(&ws_for_guidance).unwrap_or(ws_for_guidance);
        let saved_access = settings_path
            .as_deref()
            .and_then(|path| crate::settings::load_settings_sync(Path::new(path)).ok())
            .and_then(|settings| {
                let key = elfin_fs::strip_verbatim_prefix(&dir);
                let entry = settings.project_access(key.to_str()?)?;
                crate::access::requires_trust(entry).then(|| {
                    format!(
                        "saved access {} and {} extra writable directories",
                        entry.access_profile.unwrap_or_default().label(),
                        entry.extra_write_dirs.len()
                    )
                })
            });
        (workspace_has_project_guidance_file(&dir), saved_access)
    })
    .await
    .map_err(|e| e.to_string())?;
    if !has_guidance && saved_access.is_none() {
        return Ok(false);
    }

    let access = saved_access
        .map(|s| format!(" and permit {s}"))
        .unwrap_or_default();
    io.write_out_sanitized(&format!(
        "\n  [trust?] Untrusted workspace `{canonical_workspace}`.\n  Trust this workspace, load repository instructions (AGENTS.md / CLAUDE.md){access}? [y=trust / n=skip]: "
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

/// Apply only the fields owned by /settings. Keep the mounted transport's
/// certificate and other host options, even when the environment has changed.
pub fn provider_settings_updater(fiber: Arc<corin::core::Fiber>) -> ProviderConfigUpdater {
    Arc::new(move |cfg| {
        let fiber = Arc::clone(&fiber);
        Box::pin(async move {
            let mut raw = fiber.config();
            let next = serde_json::to_value(cfg).map_err(|e| e.to_string())?;
            for key in ["providers", "models", "default_model"] {
                raw[key] = next[key].clone();
            }
            fiber
                .try_update_volatile(&raw)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "provider settings require a restart".to_string())?;
            Ok(())
        })
    })
}

/// Build `engine@1` plugin configuration for CLI startup, aligning `default_tool_timeout_ms`
/// with the mounted `tools@1` ceiling so bounded long `shell`/`proc_poll` calls finish cleanly.
pub fn build_engine_plugin_config(
    args: &CliArgs,
    engine_tool_timeout_ms: Option<u64>,
) -> serde_json::Value {
    let mut engine_cfg = json!({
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
    if let Some(ms) = engine_tool_timeout_ms {
        engine_cfg["default_tool_timeout_ms"] = json!(ms);
    }
    engine_cfg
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
    let res = wait_for_startup(
        bootstrap_app_inner(args, io, provider_plugin, &app, trust_path, cancel.clone()),
        &cancel,
    )
    .await;
    close_app_on_error(app, res).await
}

// Keep the owning App outside the cancellable mount future. Even if a plugin
// ignores cancellation, its predecessors still get their Corin disposers.
async fn wait_for_startup(
    mount: impl std::future::Future<Output = Result<(), String>>,
    cancel: &CancelToken,
) -> Result<(), String> {
    tokio::pin!(mount);
    tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), &mut mount).await;
            Err("startup cancelled".into())
        }
        result = &mut mount => result,
    }
}

fn validate_offline_request(args: &CliArgs) -> Result<(), String> {
    if args.json_output
        && args.no_web
        && args.workspace.is_some()
        && args.access_profile == Some(elfin_ir::AccessProfile::Standard)
        && args.permission_mode == elfin_ir::PermissionMode::Auto
        && args.sandbox_mode == elfin_ir::SandboxModeKind::InPlaceWorkspace
        && matches!(args.sandbox_network, elfin_ir::SandboxNetworkMode::Disabled)
        && args.sandbox_allow_domains.is_empty()
        && args.sandbox_allow_presets.is_empty()
        && args.sandbox_credentials.is_empty()
        && !args.sandbox_allow_advisory_proxy
        && args.extra_write_dirs.is_empty()
        && args.extra_read_dirs.is_empty()
        && args.mcp_servers.is_empty()
    {
        return Ok(());
    }
    Err("--require-offline-tools requires --json --no-web --access standard and no MCP, network or extra roots".into())
}

fn validate_offline_report(report: &elfin_ir::SandboxStatusReport) -> Result<(), String> {
    if report.mode == elfin_ir::SandboxModeKind::InPlaceWorkspace
        && report.enforcement == elfin_ir::SandboxEnforcementLevel::Full
        && report.network_isolated
        && report.sensitive_paths_masked
        && report.gaps.is_empty()
        && !report.backend.is_empty()
        && report.backend != "none"
    {
        return Ok(());
    }
    Err("--require-offline-tools: full OS isolation unavailable".into())
}

async fn bootstrap_app_inner(
    args: &CliArgs,
    io: Arc<dyn TerminalIo>,
    provider_plugin: Arc<ProviderPlugin>,
    app: &App,
    trust_path: Option<PathBuf>,
    cancel: CancelToken,
) -> Result<(), String> {
    if let Some(trace_path) = args.trace_jsonl.as_deref() {
        let sink = JsonlTraceSink::attach(app, trace_path).await?;
        app.set_trace_sink(sink);
    }

    let provider_cfg = build_provider_config(args);
    let provider_fiber = app
        .plugin(
            Arc::clone(&provider_plugin) as Arc<dyn Plugin>,
            provider_cfg,
        )
        .await
        .map_err(|e| format!("mount provider@1: {e}"))?;
    let provider_config_updater = Some(provider_settings_updater(provider_fiber));

    let canonical_workspace: Option<PathBuf> = match args.workspace.clone() {
        Some(ws) => {
            let resolved = run_blocking_io(CancelToken::new(), move |_| {
                let path = std::fs::canonicalize(&ws).unwrap_or_else(|_| PathBuf::from(ws));
                elfin_fs::strip_verbatim_prefix(&path)
            })
            .await
            .map_err(|e| e.to_string())?;
            Some(resolved)
        }
        None => None,
    };
    let canonical_workspace_str = canonical_workspace
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());
    let ws_path_ref = canonical_workspace.as_deref();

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

    let workspace_trusted = match canonical_workspace_str.as_deref() {
        Some(ws) if !args.system_explicit => {
            resolve_workspace_trust(ws, args, &io, trust_path.clone(), cancel.clone()).await?
        }
        _ => false,
    };

    // Apply per-project saved access posture AFTER workspace trust verification (never auto-elevate
    // an untrusted repository, and never override explicit CLI access/sandbox flags).
    let startup_args = args.clone();
    let workspace_key = canonical_workspace_str.clone();
    let (effective_args, notice) = run_blocking_io(cancel.clone(), move |_| {
        crate::access::resolve_startup_access(
            startup_args,
            workspace_key.as_deref(),
            workspace_trusted,
        )
    })
    .await
    .map_err(|e| e.to_string())??;
    let args = &effective_args;
    if args.require_offline_tools {
        validate_offline_request(args)?;
    }
    if let Some(notice) = notice.filter(|_| !args.json_output) {
        io.write_err_sanitized(&format!("  [access] {notice}\n"));
        io.flush();
    }
    let effective_profile = args.access_profile.unwrap_or_default();
    let sandbox_spec = crate::sandbox::build_host_sandbox_spec(args)?;

    let root_project_guidance = if workspace_trusted && !args.system_explicit {
        if let Some(ws) = canonical_workspace_str.clone() {
            run_blocking_io(cancel.clone(), move |_| {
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

    let resolved_session_dir: Option<PathBuf> = if let Some(sdir) = args.session_dir.as_deref() {
        let base = PathBuf::from(sdir);
        let root = canonical_workspace.clone();
        let dir = run_blocking_io(CancelToken::new(), move |_| {
            elfin_session::workspace::workspace_directory(&base, root.as_deref())
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("resolve session workspace: {e}"))?;
        Some(dir)
    } else {
        None
    };

    let initial_shell_enabled = args.enable_shell && !args.read_only;
    let (tools_config, mcp_servers) = if let Some(ws) = canonical_workspace_str.as_deref() {
        let tools = ToolsPluginConfig {
            workspace_root: Some(ws.to_owned()),
            extra_read_roots: args.extra_read_dirs.clone(),
            extra_write_roots: args.extra_write_dirs.clone(),
            host_full_access: effective_profile.allows_host_paths(),
            enable_shell: initial_shell_enabled,
            enable_write: !args.read_only,
            commit_base: args.commit_base.clone(),
            project_instructions: !args.system_explicit && workspace_trusted,
            ..Default::default()
        };
        let servers = if !args.mcp_servers.is_empty() {
            let default_pins = default_mcp_pins_path();
            prepare_mcp_servers_with_pin_store(
                &args.mcp_servers,
                default_pins.as_deref(),
                Some(Path::new(ws)),
                &io,
            )?
        } else {
            Vec::new()
        };
        (Some(tools), servers)
    } else {
        // `--no-tools` passes `tools_config: None`, cleanly skipping both local tools and MCP.
        (None, Vec::new())
    };

    let web_config = if tools_config.is_some() && !args.no_web {
        let mut candidate = args.web_config.clone().unwrap_or_default();
        if candidate.egress.ca_cert_path.is_none() {
            candidate.egress.ca_cert_path =
                crate::config::resolve_ca_cert_path(args.ca_cert_path.as_deref());
        }
        crate::web::apply_cli_default_egress(&mut candidate, cancel.clone()).await;
        match elfin_web::preflight_web_config(&candidate, cancel.clone()).await {
            Ok(()) => Some(candidate),
            Err(err) => {
                io.write_err_sanitized(&format!(
                    "  [web warning] Web tools unavailable and disabled for this session: {err}\n"
                ));
                io.flush();
                None
            }
        }
    } else {
        None
    };

    let permission_config = PermissionPluginConfig {
        mode: args.permission_mode,
        workspace_root: canonical_workspace_str.clone(),
        audit_jsonl_path: args.audit_log_path.clone(),
        ..Default::default()
    };
    let approval_provider = Arc::new(TerminalApprovalProvider::new_with_json(
        Arc::clone(&io),
        args.json_output,
    ));

    let engine_tool_timeout_ms = tools_config
        .as_ref()
        .map(ToolsPluginConfig::recommended_engine_tool_timeout_ms);

    let host_handle = mount_host_stack(
        app,
        HostStackConfig {
            workspace: canonical_workspace.clone(),
            sandbox: sandbox_spec,
            rbac_enforced: true,
            permission_mode: args.permission_mode,
            permission_config,
            approval_provider: Some(Arc::clone(&approval_provider) as Arc<dyn ApprovalProvider>),
            tools_config,
            isolate_tools: args.isolate_tools,
            mcp_servers,
            mcp_pin_store_path: None,
            web_config,
            mount_context: true,
            context_config: json!({}),
            session_dir: resolved_session_dir,
            ephemeral_session_dir: false,
        },
    )
    .await
    .map_err(crate::sandbox::format_host_stack_error)?;
    if args.require_offline_tools {
        validate_offline_report(&host_handle.sandbox_status())?;
    }

    if let Some(sdir) = args.session_dir.as_deref() {
        if let Some(source) = args.import_legacy_session.clone() {
            let base = sdir.to_owned();
            let mut delta = run_blocking_io(CancelToken::new(), move |_| {
                elfin_session::workspace::legacy_text(&base, &source)
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| format!("read legacy session: {e}"))?;
            // The legacy format flattened root guidance into the first
            // content block. Import conversation text, never the old repo's rules.
            for msg in &mut delta.messages {
                if let elfin_ir::Message::User { content, .. } = msg {
                    if content.len() > 1
                        && matches!(content.first(),Some(elfin_ir::UserContent::Text{text}) if crate::prompt::is_root_guidance(text))
                    {
                        content.remove(0);
                    }
                }
            }
            SessionContractClient::new(&app.root)
                .append(SessionAppendRequest {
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

    let web_toggle: Option<WebToggleFn> = host_handle.web_fiber.clone().map(|fiber| {
        let toggle: WebToggleFn = Arc::new(move |action: String| {
            let fiber = Arc::clone(&fiber);
            Box::pin(async move {
                let mut cfg: elfin_web::WebPluginConfig =
                    serde_json::from_value(fiber.config()).unwrap_or_default();
                let summary = crate::web::apply_web_toggle_action(&mut cfg, &action)?;
                let raw = serde_json::to_value(&cfg)
                    .map_err(|e| format!("serialize web@1 config: {e}"))?;
                fiber.update(raw).await.map_err(|e| e.to_string())?;
                Ok(summary)
            })
        });
        toggle
    });

    let workspace = canonical_workspace_str.filter(|_| !args.system_explicit);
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
    let engine_cfg = build_engine_plugin_config(args, engine_tool_timeout_ms);
    let engine = Arc::new(engine);
    let engine_fiber = app
        .plugin(engine.clone(), engine_cfg)
        .await
        .map_err(|e| format!("mount engine@1: {e}"))?;

    let fallback_sandbox_cfg = canonical_workspace
        .as_deref()
        .filter(|_| args.sandbox_root.is_none())
        .map(|ws| crate::sandbox::build_in_place_sandbox_config(args, ws));
    let access_controller = Arc::new(
        crate::access::AccessController::new(crate::access::AccessControllerInit {
            app_root: app.root_fiber(),
            ctx: app.root.clone(),
            initial_profile: effective_profile,
            initial_permission_mode: args.permission_mode,
            initial_boundary: Arc::clone(&host_handle.boundary),
            fallback_sandbox_cfg,
            local_tools: host_handle.local_tools.clone(),
            tools_fiber: host_handle.tools_fiber.clone(),
            isolate_tools: args.isolate_tools,
            extra_read_dirs: args.extra_read_dirs.clone(),
            extra_write_dirs: args.extra_write_dirs.clone(),
        })
        .with_runtime(
            (engine_fiber, engine),
            host_handle.remote_tools.clone(),
            !args.mcp_servers.is_empty(),
            args.no_shell_explicit,
        ),
    );
    let gate = app.add_call_interceptor(access_controller.gate.clone());
    app.root_fiber().effect(move |_| gate);
    access_controller.checked_snapshot().await?;
    approval_provider.attach_access_controller(&access_controller);
    let mut plugin_cfg = args.to_plugin_config();
    plugin_cfg.access_profile = effective_profile;
    plugin_cfg.sandbox_status = host_handle.sandbox_status();
    plugin_cfg.sandbox_proxy_summary = host_handle.proxy_summary.clone();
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
                .with_web_toggle(web_toggle)
                .with_access_controller(Some(access_controller))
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
    use crate::trust::canonicalize_workspace_path;
    use corin::core::sync::Mutex as SyncMutex;
    use corin::core::BoxFuture;
    use elfin_provider::TapeReplayTransport;
    use elfin_tools::McpServerConfig;

    struct TestIo;

    #[test]
    fn offline_eval_requires_auto_and_full_runtime_isolation() {
        let mut args = CliArgs {
            json_output: true,
            no_web: true,
            workspace: Some(".".into()),
            access_profile: Some(elfin_ir::AccessProfile::Standard),
            ..Default::default()
        };
        validate_offline_request(&args).unwrap();
        args.sandbox_allow_domains.push("example.org".into());
        assert!(validate_offline_request(&args).is_err());
        args.sandbox_allow_domains.clear();
        args.permission_mode = elfin_ir::PermissionMode::BypassPermissions;
        assert!(validate_offline_request(&args).is_err());
        let mut report = elfin_ir::SandboxStatusReport {
            mode: elfin_ir::SandboxModeKind::InPlaceWorkspace,
            backend: "windows-appcontainer".into(),
            enforcement: elfin_ir::SandboxEnforcementLevel::Full,
            sensitive_paths_masked: true,
            network_isolated: true,
            ..Default::default()
        };
        validate_offline_report(&report).unwrap();
        report.network_isolated = false;
        assert!(validate_offline_report(&report).is_err());
        report.network_isolated = true;
        report.gaps.push("incomplete".into());
        assert!(validate_offline_report(&report).is_err());
        report.gaps.clear();
        report.enforcement = elfin_ir::SandboxEnforcementLevel::Partial;
        assert!(validate_offline_report(&report).is_err());
    }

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
    async fn interrupted_bootstrap_disposes_once_even_when_mount_finishes_during_cancel() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let app = App::new();
        let count = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&count);
        let _ = app.root.effect(move |_| {
            corin::core::Disposable::sync(move || {
                observed.fetch_add(1, Ordering::SeqCst);
            })
        });
        let cancel = CancelToken::new();
        let mount = async {
            cancel.cancel();
            tokio::task::yield_now().await;
            Ok(())
        };
        let result = wait_for_startup(mount, &cancel).await;
        assert!(close_app_on_error(app, result).await.is_err());
        assert_eq!(count.load(Ordering::SeqCst), 1);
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
