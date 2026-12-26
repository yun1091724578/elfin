mod offline;
use crate::config::CliArgs;
use crate::io::{TerminalApprovalProvider, TerminalIo};
use crate::plugin::CliPlugin;
use crate::prompt::{
    build_dynamic_workspace_system_prompt_with_trust, build_root_project_guidance_block,
    workspace_has_project_guidance_file,
};
use crate::provider_config::build_provider_config_with_options;
use crate::service::{ProviderConfigUpdater, WebToggleFn};
use crate::settings::{default_mcp_pins_path, validate_host_state_path_outside_workspace};
use crate::trust::{default_trust_path, is_workspace_trusted_sync, trust_workspace_sync};
use corin::core::{run_blocking_io, App, CancelToken, Outcome, Plugin, TraceRecord, TraceSink};
use elfin_contracts::{ApprovalProvider, SessionContractClient};
use elfin_engine::EnginePlugin;
use elfin_host::{close_app_on_error, mount_host_stack, HostStackConfig, JsonlBatchWriter};
use elfin_ir::{SessionAppendRequest, SessionRepairRequest};
use elfin_provider::ProviderPlugin;
use elfin_tools::{McpServerConfig, ToolsPluginConfig};
use offline::{validate_offline_report, validate_offline_request};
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
            Ok(valid) => Some(valid.as_path().to_string_lossy().into_owned()),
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
            let valid = validate_host_state_path_outside_workspace(
                &format!("mcp server `{}` pin_store_path", copy.name),
                Path::new(explicit_pin),
                workspace_root,
            )?;
            copy.pin_store_path = Some(valid.as_path().to_string_lossy().into_owned());
        } else {
            copy.pin_store_path = safe_default_pin.clone();
        }
        prepared.push(copy);
    }
    Ok(prepared)
}

#[derive(Debug, Clone, Copy, Default)]
struct WorkspaceTrustDecision {
    trusted: bool,
    has_guidance: bool,
    user_declined: bool,
}

async fn resolve_workspace_trust(
    canonical_workspace: &str,
    args: &CliArgs,
    io: &Arc<dyn TerminalIo>,
    trust_path: Option<PathBuf>,
    cancel: CancelToken,
) -> Result<WorkspaceTrustDecision, String> {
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
        return Ok(WorkspaceTrustDecision {
            trusted: true,
            has_guidance: false,
            user_declined: false,
        });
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

    // In headless, scripted, `--json`, non-TTY, or explicit `--system` modes, skip interactive
    // trust prompts cleanly without blocking on stdin while preserving `has_guidance` so startup
    // access resolution never performs a second racy filesystem scan.
    let interactive_tty = args
        .interactive_startup
        .unwrap_or_else(|| io.is_tty() && !args.json_output && args.prompts.is_empty())
        && !args.system_explicit;
    if !interactive_tty || (!has_guidance && saved_access.is_none()) {
        return Ok(WorkspaceTrustDecision {
            trusted: false,
            has_guidance,
            user_declined: false,
        });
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
            Ok(WorkspaceTrustDecision {
                trusted: true,
                has_guidance,
                user_declined: false,
            })
        }
        Err(_) if cancel.is_cancelled() => Err("startup cancelled".to_string()),
        _ => Ok(WorkspaceTrustDecision {
            trusted: false,
            has_guidance,
            user_declined: true,
        }),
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
        "provide_review_intent": args.approval_routing.as_ref().is_some_and(|r| r.reviewer == elfin_permission::ApprovalsReviewer::AutoReview),
    });
    if let Some(ms) = engine_tool_timeout_ms {
        engine_cfg["default_tool_timeout_ms"] = json!(ms);
    }
    engine_cfg
}

pub async fn bootstrap_app(args: &CliArgs, io: Arc<dyn TerminalIo>) -> Result<App, String> {
    bootstrap_app_with_cancel(args, io, CancelToken::new()).await
}

/// Host/test entrypoint allowing explicit isolation of the persisted workspace trust store
/// path (`None` disables reading or writing `~/.elfin/trust.json`).
pub async fn bootstrap_app_with_trust(
    args: &CliArgs,
    io: Arc<dyn TerminalIo>,
    trust_path: Option<PathBuf>,
) -> Result<App, String> {
    bootstrap_app_with_provider_and_trust(
        args,
        io,
        Arc::new(ProviderPlugin::new()),
        trust_path,
        CancelToken::new(),
    )
    .await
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
    bootstrap_app_with_provider_and_trust(args, io, provider_plugin, None, CancelToken::new()).await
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

    let interactive_startup = args
        .interactive_startup
        .unwrap_or_else(|| io.is_tty() && !args.json_output && args.prompts.is_empty());
    let maintenance_only = (args.repair_session || args.import_legacy_session.is_some())
        && args.prompts.is_empty()
        && !args.resume;
    let provider_cfg =
        build_provider_config_with_options(args, interactive_startup || maintenance_only)?;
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

    let trust = match canonical_workspace_str.as_deref() {
        Some(ws) => {
            resolve_workspace_trust(ws, args, &io, trust_path.clone(), cancel.clone()).await?
        }
        None => WorkspaceTrustDecision::default(),
    };
    let workspace_trusted = trust.trusted;

    // Apply per-project saved access posture AFTER workspace trust verification (never auto-elevate
    // an untrusted repository, never re-scan guidance files after an explicit decline, and never
    // override explicit CLI access/sandbox flags).
    let interactive_default = interactive_startup
        && (trust.trusted
            || (canonical_workspace_str.is_some() && !trust.has_guidance && !trust.user_declined));
    let startup_args = args.clone();
    let workspace_key = canonical_workspace_str.clone();
    let (effective_args, notice) = run_blocking_io(cancel.clone(), move |_| {
        crate::access::resolve_startup_access(
            startup_args,
            workspace_key.as_deref(),
            workspace_trusted,
            interactive_default,
        )
    })
    .await
    .map_err(|e| e.to_string())??;
    let args = &effective_args;
    if let Some(routing) = &args.approval_routing {
        routing.validate(args.permission_mode)?;
    }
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
        if args.system_proxy && candidate.egress.system_proxy.is_none() {
            candidate.egress.system_proxy = Some(true);
        }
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

    let skills_config = match offline::skills_config(args, tools_config.is_some() || args.home_chat)
    {
        Some(mut candidate) => {
            if args.home_chat {
                candidate.workspace_root = None;
            }
            if candidate.workspace_root.is_none() {
                candidate.workspace_root = canonical_workspace_str.clone();
            }
            match crate::skills::preflight_skills_config(&candidate, cancel.clone()).await {
                Ok(()) => Some(candidate),
                Err(err) => {
                    io.write_err_sanitized(&format!(
                        "  [skills warning] Skills unavailable and disabled for this session: {err}\n"
                    ));
                    io.flush();
                    None
                }
            }
        }
        None => None,
    };

    let permission_config = args.permission_config(canonical_workspace_str.clone());
    let approval_provider = Arc::new(
        TerminalApprovalProvider::new_with_json(Arc::clone(&io), args.json_output)
            .with_review_context(
                canonical_workspace_str.clone(),
                args.approval_routing.is_some(),
            ),
    );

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
            skills_config,
            mount_context: true,
            context_config: json!({}),
            hooks_config: offline::hook_config(args),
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
    let offline_eval = args.require_offline_tools;
    let engine = EnginePlugin::new().with_run_prompt(Arc::new(move |tools, read_only| {
        let Some(ws) = workspace.as_deref() else {
            return fixed.clone();
        };
        let shell = tools.iter().any(|spec| spec.definition.name == "shell");
        let mut hints: Vec<_> = tools
            .into_iter()
            .filter_map(|spec| spec.usage_hint)
            .collect();
        if offline_eval && shell {
            hints.push("Tools run offline in a workspace sandbox. Use the supplied source and local tests. Avoid probing remotes, hidden Git state or host caches. If a check lacks a dependency, use a feasible local check and disclose any remaining gap. Repeat a failed command only after relevant changes or new evidence.".into());
        }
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
mod tests;
