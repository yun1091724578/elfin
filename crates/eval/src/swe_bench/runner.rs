use corin::core::run_blocking_io;
use corin::core::{App, CallOptions, CancelToken};
use elfin_contracts::EngineContractClient;
use elfin_engine::{
    AgentEvent, AgentEventEnvelope, AssistantMessageEvent, ContentBlock, EnginePlugin, RunRequest,
    RunResult, SessionApprovalPlugin, SessionApprovalService, TurnBudget,
};
use elfin_ir::ToolResultDetails;
use elfin_provider::ProviderPlugin;
use elfin_tools::ToolsPlugin;
use futures_util::stream::StreamExt;
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::time::Instant;

use super::external::ExternalRun;
use super::observation::{
    classify_swe_failure, extract_final_excerpt, extract_tool_result_excerpt, format_run_status,
    shell_request,
};
use super::pi::{is_loopback, PiRun};
use super::types::{
    compact_excerpt, SweEvalConfig, SweEvalReport, SweSplit, SweTaskAttribution, SweTaskResult,
    SweTaskSpec, VERIFIED_DEEPSWE_TASKS,
};
use super::verify::{
    cleanup_dir_sync, ensure_task_cache_sync, extract_agent_patch_sync, prepare_isolated_ws_sync,
    read_instruction_sync, swe_run_root_dir, venv_python_path, verify_patch_in_pristine_ws_sync,
};
pub(super) fn select_swe_tasks(cfg: &SweEvalConfig) -> Result<Vec<&'static SweTaskSpec>, String> {
    let mut selected: Vec<&'static SweTaskSpec> = VERIFIED_DEEPSWE_TASKS
        .iter()
        .chain(
            super::types::PILOT_TASKS
                .iter()
                .filter(|_| !cfg.task_filter.is_empty()),
        )
        .filter(|spec| match cfg.split {
            SweSplit::All => true,
            SweSplit::Dev => spec.split == "dev",
            SweSplit::Heldout => spec.split == "heldout",
        })
        .filter(|spec| {
            cfg.task_filter.is_empty() || cfg.task_filter.iter().any(|f| f == spec.task_id)
        })
        .collect();
    for requested in &cfg.task_filter {
        if !VERIFIED_DEEPSWE_TASKS
            .iter()
            .chain(super::types::PILOT_TASKS)
            .any(|task| task.task_id == requested)
        {
            return Err(format!("unknown SWE task: {requested}"));
        }
    }
    if cfg.full_manifest && selected.iter().any(|t| t.language != "python") {
        return Err("full manifest verification requires Python tasks with test IDs".into());
    }
    if selected.is_empty() {
        return Err("no matching DeepSWE tasks selected".to_string());
    }
    selected.sort_by_key(|s| s.task_id);
    Ok(selected)
}

#[test]
fn pilot_tasks_require_explicit_selection_and_stay_out_of_heldout() {
    let mut cfg = SweEvalConfig::default();
    let default_tasks = select_swe_tasks(&cfg).unwrap();
    assert_eq!(default_tasks.len(), VERIFIED_DEEPSWE_TASKS.len());
    let unique_ids: std::collections::BTreeSet<&str> =
        VERIFIED_DEEPSWE_TASKS.iter().map(|s| s.task_id).collect();
    assert_eq!(
        unique_ids.len(),
        VERIFIED_DEEPSWE_TASKS.len(),
        "VERIFIED_DEEPSWE_TASKS must not contain duplicate task_ids across splits"
    );
    assert!(default_tasks.iter().all(|s| s.split != "pilot"));
    let pilot = super::types::PILOT_TASKS[0].task_id;
    cfg.task_filter = vec![pilot.into()];
    let selected = select_swe_tasks(&cfg).unwrap();
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].task_id, pilot);
    cfg.split = SweSplit::Heldout;
    assert!(select_swe_tasks(&cfg).is_err());
}

async fn run_single_swe_task(
    spec: &'static SweTaskSpec,
    cfg: &SweEvalConfig,
    api_key_ref: &str,
) -> SweTaskResult {
    let started = Instant::now();
    let run_root = swe_run_root_dir();
    let agent_ws = run_root.join("agent");
    let verify_ws = run_root.join("verify");

    let mut res =
        run_single_swe_task_inner(spec, cfg, api_key_ref, &agent_ws, &verify_ws, started).await;

    res.elapsed_ms = started.elapsed().as_millis() as u64;
    let rr_c = run_root.clone();
    let aws_c = agent_ws.clone();
    let cleanup_acls = cfg.prod_stack.enabled;
    let _ = run_blocking_io(CancelToken::new(), move |_| {
        if cleanup_acls {
            let _ = elfin_sandbox::cleanup_workspace_acls(&aws_c);
        }
        cleanup_dir_sync(&rr_c);
    })
    .await;
    res
}

async fn run_single_swe_task_inner(
    spec: &'static SweTaskSpec,
    cfg: &SweEvalConfig,
    api_key_ref: &str,
    agent_ws: &Path,
    verify_ws: &Path,
    started: Instant,
) -> SweTaskResult {
    let initial = || SweTaskResult {
        task_id: spec.task_id.to_string(),
        split: spec.split.to_string(),
        language: spec.language.to_string(),
        resolved: false,
        f2p_passed: 0,
        f2p_total: 0,
        f2p_pass_rate: 0.0,
        p2p_passed: 0,
        p2p_total: 0,
        p2p_regressed: false,
        verification: "not_run".into(),
        f2p_expected: None,
        p2p_expected: None,
        agent_turns: 0,
        agent_tool_calls: 0,
        input_tokens: 0,
        output_tokens: 0,
        cache_read_tokens: 0,
        llm_cache_hit_rate: 0.0,
        patch_bytes: 0,
        elapsed_ms: started.elapsed().as_millis() as u64,
        top_failures: Vec::new(),
        run_status: "error".to_string(),
        failure_category: "runtime_error".to_string(),
        tool_calls_by_name: BTreeMap::new(),
        tool_errors_by_name: BTreeMap::new(),
        test_command_requests: 0,
        edit_failures: 0,
        edit_multi_hunk_calls: 0,
        shell_error_samples: Vec::new(),
        edit_error_samples: Vec::new(),
        final_assistant_excerpt: None,
        attribution: None,
        prod_stack: None,
        error: None,
    };
    let make_err = |msg: String| SweTaskResult {
        error: Some(msg),
        ..initial()
    };

    let root = cfg.bench_tasks_root.clone();
    let (cached_repo, venv_dir, task_inputs) =
        match run_blocking_io(CancelToken::new(), move |_| {
            super::verify::validate_sample(spec, &root)?;
            let (repo, env) = ensure_task_cache_sync(spec)?;
            let inputs = super::provenance::task_inputs(spec, &root, &env)?;
            Ok((repo, env, inputs))
        })
        .await
        {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => return make_err(e),
            Err(e) => return make_err(format!("cache blocking error: {e}")),
        };

    let task_directory = |dir: &Path| match cfg.split {
        SweSplit::All => dir.join(spec.split).join(spec.task_id),
        _ => dir.join(spec.task_id),
    };
    let replay = cfg.replay_dir.as_deref().map(task_directory);
    let cached_env = venv_dir;
    let native = cfg.external_agent.is_none() && cfg.pi_cli.is_none();
    let (venv_dir, initial_branches) = if replay.is_none() {
        let cr = cached_repo.clone();
        let vd = cached_env.clone();
        let aws = agent_ws.to_path_buf();
        match run_blocking_io(CancelToken::new(), move |_| {
            let env = super::verify::workspace_env(spec.language, &vd, &aws)?;
            prepare_isolated_ws_sync(spec.language, &cr, &env, &aws)?;
            let branches = native
                .then(|| super::observation::local_branches(&aws))
                .transpose()?;
            Ok::<_, String>((env, branches))
        })
        .await
        {
            Ok(Ok(env)) => env,
            Ok(Err(e)) => return make_err(e),
            Err(e) => return make_err(format!("agent ws setup blocking error: {e}")),
        }
    } else {
        (cached_env.clone(), None)
    };

    let tr_root = cfg.bench_tasks_root.clone();
    let tid = spec.task_id.to_string();
    let instruction = match run_blocking_io(CancelToken::new(), move |_| {
        read_instruction_sync(&tr_root, &tid)
    })
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return make_err(e),
        Err(e) => return make_err(format!("read instruction blocking error: {e}")),
    };

    let task_artifacts = cfg.artifact_dir.as_deref().map(task_directory);
    if let Some(dir) = task_artifacts.clone() {
        match run_blocking_io(CancelToken::new(), move |_| std::fs::create_dir_all(dir)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return make_err(format!("create task artifacts: {e}")),
            Err(e) => return make_err(format!("create task artifacts: {e}")),
        }
    }
    let mut trace = (cfg.pi_cli.is_none() && task_artifacts.is_some()).then(Vec::new);
    let shell_tool = if cfg.pi_cli.is_some() {
        "bash"
    } else {
        "shell"
    };
    let shell_platform = if cfg.pi_cli.is_some() {
        "Bash"
    } else if cfg!(windows) {
        "Windows (cmd.exe)"
    } else {
        "Unix (sh)"
    };
    let env_section = if spec.language == "rust" {
        let cmd_hint = if cfg!(windows) && cfg.pi_cli.is_none() {
            format!(
                "set \"CARGO_TARGET_DIR={}\" && cargo {}",
                venv_dir.display(),
                spec.cargo_base_args.join(" ")
            )
        } else {
            format!(
                "CARGO_TARGET_DIR=\"{}\" cargo {}",
                venv_dir.display(),
                spec.cargo_base_args.join(" ")
            )
        };
        format!(
            "- Rust/Cargo target cache dir: `{}`\n- Run existing tests via `{shell_tool}` with: `{cmd_hint}`",
            venv_dir.display()
        )
    } else {
        let py_exe = venv_python_path(&venv_dir);
        format!(
            "- Python interpreter with project dependencies installed: `{}`\n- Run existing tests via `{shell_tool}` with: `\"{}\" -m pytest -q -o addopts=\"\" {}`",
            py_exe.display(),
            py_exe.display(),
            spec.base_test_paths.join(" ")
        )
    };
    let prompt = format!(
        "Task `{}` ({}):\n\n{}\n\nEnvironment & Budget:\n- Initial Git commit: {}\n- OS shell: {}\n- Budget: max_turns={}, max_tool_calls={}\n{}\nImplement the requested changes, keep the git diff clean (source + requested tests only, no stray cache/temp files), and verify existing tests and new behavior pass.",
        spec.task_id,
        spec.language,
        instruction,
        spec.base_commit,
        shell_platform,
        cfg.max_turns,
        cfg.max_tool_calls,
        env_section
    );

    let mut tool_calls_by_name: BTreeMap<String, u32> = BTreeMap::new();
    let mut tool_errors_by_name: BTreeMap<String, u32> = BTreeMap::new();
    let mut test_command_requests: u32 = 0;
    let mut edit_failures: u32 = 0;
    let mut edit_multi_hunk_calls: u32 = 0;
    let mut call_args_by_id: HashMap<String, String> = HashMap::new();
    let mut shell_error_samples: Vec<String> = Vec::new();
    let mut edit_error_samples: Vec<String> = Vec::new();
    let mut attribution = SweTaskAttribution {
        task_inputs,
        initial_branches,
        setup_ms: started.elapsed().as_millis() as u64,
        ..SweTaskAttribution::default()
    };

    let mut prod_stack_report = None;
    let (turns, tool_calls, in_tok, out_tok, cache_tok, run_status, final_excerpt, run_err) =
        if replay.is_some() {
            (0, 0, 0, 0, 0, "replay".to_owned(), None, None)
        } else if let Some(ext) = &cfg.external_agent {
            let request = ExternalRun {
                agent: ext.clone(),
                workspace: agent_ws.to_path_buf(),
                model: cfg.model.clone(),
                base_url: cfg.base_url.clone(),
                prompt,
                max_wall_time_ms: cfg.max_wall_time_ms,
                artifacts: task_artifacts.clone(),
            };
            match run_blocking_io(CancelToken::new(), move |_| request.run()).await {
                Ok(Ok(result)) => {
                    tool_calls_by_name = result.calls_by_name;
                    tool_errors_by_name = result.errors_by_name;
                    test_command_requests = result.test_command_requests;
                    (
                        result.turns,
                        result.calls,
                        result.input,
                        result.output,
                        result.cache_read,
                        result.status,
                        result.excerpt,
                        result.error,
                    )
                }
                Ok(Err(e)) => return make_err(e),
                Err(e) => return make_err(format!("external agent blocking error: {e}")),
            }
        } else if let Some(cli) = &cfg.pi_cli {
            let request = PiRun {
                cli: cli.clone(),
                workspace: agent_ws.to_path_buf(),
                model: cfg.model.clone(),
                base_url: cfg.base_url.clone(),
                prompt,
                max_wall_time_ms: cfg.max_wall_time_ms,
                max_turns: cfg.max_turns,
                max_tool_calls: cfg.max_tool_calls,
                artifacts: task_artifacts.clone(),
            };
            match run_blocking_io(CancelToken::new(), move |_| request.run()).await {
                Ok(Ok(result)) => {
                    tool_calls_by_name = result.calls_by_name;
                    tool_errors_by_name = result.errors_by_name;
                    test_command_requests = result.test_command_requests;
                    edit_failures = tool_errors_by_name.get("edit").copied().unwrap_or(0);
                    (
                        result.turns,
                        result.calls,
                        result.input,
                        result.output,
                        result.cache_read,
                        result.status,
                        result.excerpt,
                        result.error,
                    )
                }
                Ok(Err(e)) => return make_err(e),
                Err(e) => return make_err(format!("Pi blocking error: {e}")),
            }
        } else {
            let app = App::new();
            if let Err(e) = app
                .plugin(
                    Arc::new(ProviderPlugin::new()),
                    crate::runner::build_live_provider_config(
                        &cfg.base_url,
                        &cfg.model,
                        api_key_ref,
                    ),
                )
                .await
            {
                app.close().await;
                return make_err(format!("mount swe provider: {e}"));
            }

            let mut allow_env = vec![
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
            ];
            if spec.language == "rust" {
                allow_env.extend([
                    "RUSTUP_HOME",
                    "RUSTUP_TOOLCHAIN",
                    "CARGO_HOME",
                    "RUSTC",
                    "CARGO",
                    "RUSTFLAGS",
                    "CARGO_TARGET_DIR",
                    "LOCALAPPDATA",
                ]);
            } else {
                allow_env.extend(["PYTHONUTF8", "VIRTUAL_ENV"]);
            }
            let tools_cfg = elfin_tools::ToolsPluginConfig {
                workspace_root: Some(agent_ws.to_string_lossy().into_owned()),
                enable_shell: true,
                shell_env_allowlist: allow_env.into_iter().map(String::from).collect(),
                commit_base: cfg.needs_commit().then(|| spec.base_commit.to_string()),
                default_shell_timeout_ms: cfg.strategy.default_shell_timeout_ms,
                max_shell_timeout_ms: cfg.strategy.max_shell_timeout_ms,
                max_read_lines: cfg.strategy.max_read_lines,
                ..Default::default()
            };
            let prod_guard = if cfg.prod_stack.enabled {
                let sdir = agent_ws.parent().map(|p| p.join("sessions"));
                match crate::prod_stack::mount_prod_stack_on_app(
                    &app,
                    agent_ws,
                    &cfg.prod_stack,
                    tools_cfg,
                    sdir,
                )
                .await
                {
                    Ok(g) => Some(g),
                    Err(e) => {
                        app.close().await;
                        return make_err(format!("mount swe prod-stack: {e}"));
                    }
                }
            } else {
                // Always mount `session@1` backed by the isolated per-task run directory so
                // `context@1` externalizes folded tool outputs with `artifact:` pointers
                // (`emit_artifact_pointers == true`) instead of silently lobotomizing old outputs.
                if let Some(sdir) = agent_ws.parent().map(|p| p.join("sessions")) {
                    if let Err(e) = app
                        .plugin(
                            Arc::new(elfin_session::SessionPlugin::new()),
                            json!({ "data_dir": sdir.to_string_lossy() }),
                        )
                        .await
                    {
                        app.close().await;
                        return make_err(format!("mount swe session: {e}"));
                    }
                }
                let raw_tools = match serde_json::to_value(&tools_cfg) {
                    Ok(v) => v,
                    Err(e) => {
                        app.close().await;
                        return make_err(format!("serialize swe tools: {e}"));
                    }
                };
                if let Err(e) = app.plugin(Arc::new(ToolsPlugin::new()), raw_tools).await {
                    app.close().await;
                    return make_err(format!("mount swe tools: {e}"));
                }
                if let Err(e) = app
                    .plugin(
                        Arc::new(SessionApprovalPlugin::new(Arc::new(
                            SessionApprovalService::new(),
                        ))),
                        json!({}),
                    )
                    .await
                {
                    app.close().await;
                    return make_err(format!("mount swe approval: {e}"));
                }
                if let Err(e) = app
                    .plugin(Arc::new(elfin_context::ContextPlugin::new()), json!({}))
                    .await
                {
                    app.close().await;
                    return make_err(format!("mount swe context: {e}"));
                }
                None
            };

            let shell_platform = if cfg!(windows) {
                "Windows (cmd.exe)"
            } else {
                "Unix (sh)"
            };
            let sys = cfg.strategy.render_system_prompt(shell_platform);
            let mut engine_cfg = json!({
                "default_model": "coder",
                "approval_mode": "allow_all",
                "default_system_prompt": sys,
                "default_tool_timeout_ms": cfg.strategy.max_shell_timeout_ms,
                "enable_soft_budget_notices": cfg.strategy.enable_soft_budget_notices,
                "soft_budget_warn_pct": cfg.strategy.soft_budget_warn_pct,
                "soft_budget_final_pct": cfg.strategy.soft_budget_final_pct
            });
            crate::prod_stack::apply_prod_stack_engine_defaults(&mut engine_cfg, &cfg.prod_stack);
            if let Err(e) = app.plugin(Arc::new(EnginePlugin::new()), engine_cfg).await {
                app.close().await;
                return make_err(format!("mount swe engine: {e}"));
            }

            let engine = EngineContractClient::new(&app.root);

            let mut turn_started_ts: Option<u64> = None;
            let mut tool_phase_started_ts: Option<u64> = None;
            let mut active_tool_calls = 0usize;
            let mut compacted_on_turn: Option<u32> = None;
            let mut saw_successful_edit = false;
            let mut green_after_last_edit = false;

            let mut req = RunRequest::user_text(format!("swe-{}", spec.task_id), prompt);
            req.budget = Some(TurnBudget {
                max_turns: Some(cfg.max_turns),
                max_tool_calls: Some(cfg.max_tool_calls),
                max_wall_time_ms: Some(cfg.max_wall_time_ms),
                max_cost_usd: None,
            });
            let run_res: Result<RunResult, String> = match engine
                .run_stream_with(req, CallOptions::new())
            {
                Ok(mut stream) => {
                    let mut terminal: Option<RunResult> = None;
                    let mut stream_error = None;
                    while let Some(value) = match stream.next().await {
                        Ok(value) => value,
                        Err(err) => {
                            stream_error = Some(format!("engine.run_stream: {err}"));
                            None
                        }
                    } {
                        let env = match serde_json::from_value::<AgentEventEnvelope>(value) {
                            Ok(env) => env,
                            Err(err) => {
                                stream_error = Some(format!("decode engine agent event: {err}"));
                                break;
                            }
                        };
                        if let Some(result) = env.terminal_result() {
                            if terminal.replace(result.clone()).is_some() {
                                stream_error = Some(
                                    "engine run stream emitted multiple terminal results"
                                        .to_string(),
                                );
                                break;
                            }
                        }
                        let skip_trace_delta = matches!(
                            &env.event,
                            AgentEvent::ModelEvent {
                                event: AssistantMessageEvent::TextDelta { .. }
                                    | AssistantMessageEvent::ThinkingDelta { .. }
                                    | AssistantMessageEvent::ToolCallDelta { .. },
                                ..
                            }
                        );
                        if !skip_trace_delta {
                            if let Some(trace) = trace
                                .as_mut()
                                .filter(|trace| trace.len() < 16 * 1024 * 1024)
                            {
                                let _ = serde_json::to_writer(&mut *trace, &env);
                                trace.push(b'\n');
                            }
                        }
                        match env.event {
                            AgentEvent::TurnStarted { .. } => {
                                turn_started_ts = Some(env.ts_ms);
                            }
                            AgentEvent::ContextCompacted { turn, .. } => {
                                attribution.compaction_count =
                                    attribution.compaction_count.saturating_add(1);
                                compacted_on_turn = Some(turn);
                            }
                            AgentEvent::ToolCallStarted { turn, name, .. } => {
                                if active_tool_calls == 0 {
                                    tool_phase_started_ts = Some(env.ts_ms);
                                }
                                active_tool_calls += 1;
                                attribution.shell_calls_started += u32::from(name == "shell");
                                if attribution.first_write_attempt_turn.is_none()
                                    && matches!(
                                        name.as_str(),
                                        "write_file" | "edit_file" | "apply_patch"
                                    )
                                {
                                    attribution.first_write_attempt_turn = Some(turn);
                                }
                            }
                            AgentEvent::ToolCallFinished {
                                turn,
                                result,
                                metadata,
                            } => {
                                let details = ToolResultDetails::from_metadata(metadata.as_ref());
                                let is_budget_rejected =
                                    matches!(details, Some(ToolResultDetails::BudgetRejected));
                                let needs_context =
                                    matches!(details, Some(ToolResultDetails::ContextRequired));
                                attribution.context_required_calls += u32::from(needs_context);
                                if !result.is_error
                                    && matches!(
                                        details,
                                        Some(
                                            ToolResultDetails::EditFile { .. }
                                                | ToolResultDetails::WriteFile { .. }
                                                | ToolResultDetails::DeleteFile { .. }
                                                | ToolResultDetails::ApplyPatch { .. }
                                        )
                                    )
                                {
                                    saw_successful_edit = true;
                                    green_after_last_edit = false;
                                } else if saw_successful_edit
                                    && result.check == Some(elfin_ir::CheckObservation::Reported)
                                {
                                    green_after_last_edit = true;
                                }
                                if let Some(verdict) = metadata
                                    .as_ref()
                                    .and_then(|m| m.get("comparison"))
                                    .and_then(|c| c.get("verdict"))
                                    .and_then(|v| {
                                        serde_json::from_value::<elfin_ir::ContractVerdict>(
                                            v.clone(),
                                        )
                                        .ok()
                                    })
                                {
                                    match verdict {
                                        elfin_ir::ContractVerdict::DiscriminatingPass => {
                                            attribution.discriminating_checks_passed = attribution
                                                .discriminating_checks_passed
                                                .saturating_add(1);
                                        }
                                        elfin_ir::ContractVerdict::Regression => {
                                            attribution.contract_regressions_observed = attribution
                                                .contract_regressions_observed
                                                .saturating_add(1);
                                        }
                                        _ => {}
                                    }
                                }
                                if let Some(ToolResultDetails::Shell {
                                    exit_code,
                                    timed_out,
                                    test_signal,
                                    ..
                                }) = details
                                {
                                    if exit_code == Some(0)
                                        && !timed_out
                                        && test_signal
                                            == Some(elfin_ir::TestOutputSignal::FailureSummary)
                                    {
                                        attribution.exit_zero_with_failure_summary += 1;
                                    }
                                    attribution.shell_exits +=
                                        u32::from(exit_code.is_some() && !timed_out);
                                    attribution.shell_timeouts += u32::from(timed_out);
                                }
                                if is_budget_rejected {
                                    attribution.budget_rejected_tool_calls =
                                        attribution.budget_rejected_tool_calls.saturating_add(1);
                                } else {
                                    active_tool_calls = active_tool_calls.saturating_sub(1);
                                    attribution.shell_calls_finished +=
                                        u32::from(result.tool_name == "shell");
                                    if active_tool_calls == 0 {
                                        if let Some(ts) = tool_phase_started_ts.take() {
                                            attribution.tool_ms = attribution
                                                .tool_ms
                                                .saturating_add(env.ts_ms.saturating_sub(ts));
                                        }
                                    }
                                    if attribution.first_write_attempt_turn.is_some()
                                        && attribution
                                            .first_shell_after_write_attempt_turn
                                            .is_none()
                                        && result.tool_name == "shell"
                                    {
                                        attribution.first_shell_after_write_attempt_turn =
                                            Some(turn);
                                    }
                                }
                                *tool_calls_by_name
                                    .entry(result.tool_name.clone())
                                    .or_insert(0) += 1;
                                if result.is_error && !is_budget_rejected && !needs_context {
                                    *tool_errors_by_name
                                        .entry(result.tool_name.clone())
                                        .or_insert(0) += 1;
                                    let arg = call_args_by_id
                                        .get(&result.tool_call_id)
                                        .map(String::as_str)
                                        .unwrap_or("?");
                                    let excerpt = extract_tool_result_excerpt(&result.content, 220);
                                    if result.tool_name == "shell" && shell_error_samples.len() < 10
                                    {
                                        shell_error_samples
                                            .push(format!("[t{turn}] cmd=`{arg}` -> {excerpt}"));
                                    } else if result.tool_name == "edit_file" {
                                        edit_failures += 1;
                                        if edit_error_samples.len() < 8 {
                                            edit_error_samples
                                                .push(format!("[t{turn}] {arg} -> {excerpt}"));
                                        }
                                    }
                                }
                            }
                            AgentEvent::ModelEvent {
                                turn,
                                event: AssistantMessageEvent::Done { message, .. },
                            } => {
                                if let Some(ts) = turn_started_ts.take() {
                                    attribution.model_ms = attribution
                                        .model_ms
                                        .saturating_add(env.ts_ms.saturating_sub(ts));
                                }
                                if compacted_on_turn == Some(turn) {
                                    attribution.compaction_uncached_tokens = attribution
                                        .compaction_uncached_tokens
                                        .saturating_add(message.usage.input);
                                    compacted_on_turn = None;
                                }
                                for block in &message.content {
                                    if let ContentBlock::ToolCall {
                                        id,
                                        name,
                                        arguments,
                                        ..
                                    } = block
                                    {
                                        if name == "shell" {
                                            if let Some((cmd, test)) = shell_request(arguments) {
                                                test_command_requests += u32::from(test);
                                                call_args_by_id
                                                    .insert(id.clone(), compact_excerpt(&cmd, 140));
                                            }
                                        } else if name == "edit_file" {
                                            let path = arguments
                                                .get("path")
                                                .and_then(|v| v.as_str())
                                                .unwrap_or("?");
                                            let mode = if let Some(hunks) =
                                                arguments.get("edits").and_then(|v| v.as_array())
                                            {
                                                edit_multi_hunk_calls += 1;
                                                format!("edits({})", hunks.len())
                                            } else if arguments
                                                .get("overwrite")
                                                .and_then(|v| v.as_bool())
                                                .unwrap_or(false)
                                            {
                                                "overwrite".to_string()
                                            } else if arguments
                                                .get("create_if_missing")
                                                .and_then(|v| v.as_bool())
                                                .unwrap_or(false)
                                            {
                                                "create".to_string()
                                            } else {
                                                "single".to_string()
                                            };
                                            call_args_by_id
                                                .insert(id.clone(), format!("{path} [{mode}]"));
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    if let Some(err) = stream_error {
                        Err(err)
                    } else {
                        terminal.ok_or_else(|| {
                            "engine run stream closed without a terminal result".to_string()
                        })
                    }
                }
                Err(err) => Err(format!("engine.run_stream: {err}")),
            };
            prod_stack_report = prod_guard
                .as_ref()
                .map(crate::prod_stack::ProdStackGuard::report);
            app.close().await;
            drop(prod_guard);

            match run_res {
                Ok(r) => {
                    let excerpt = extract_final_excerpt(r.final_message.as_ref(), 240);
                    attribution.green_test_after_last_edit = Some(green_after_last_edit);
                    attribution.claimed_completion = Some(
                        excerpt
                            .as_deref()
                            .is_some_and(super::metrics::looks_like_completion_claim),
                    );
                    (
                        r.turns,
                        r.tool_calls,
                        r.usage.input,
                        r.usage.output,
                        r.usage.cache_read,
                        format_run_status(&r),
                        excerpt,
                        r.error.as_ref().map(|e| e.to_string()),
                    )
                }
                Err(e) => (
                    0,
                    0,
                    0,
                    0,
                    0,
                    "error".to_string(),
                    None,
                    Some(e.to_string()),
                ),
            }
        };
    let llm_hit = if in_tok + cache_tok == 0 {
        0.0
    } else {
        cache_tok as f64 / (in_tok + cache_tok) as f64
    };

    // Persist agent trace BEFORE patch extraction so post-run harness errors never lose
    // observability, and build `SweTaskResult` upfront so run telemetry is always preserved.
    if let (Some(dir), Some(trace_bytes)) = (task_artifacts.clone(), trace) {
        let _ = run_blocking_io(CancelToken::new(), move |_| {
            std::fs::write(dir.join("events.jsonl"), trace_bytes)
        })
        .await;
    }

    let mut result = SweTaskResult {
        agent_turns: turns,
        agent_tool_calls: tool_calls,
        input_tokens: in_tok,
        output_tokens: out_tok,
        cache_read_tokens: cache_tok,
        llm_cache_hit_rate: llm_hit,
        patch_bytes: 0,
        run_status,
        tool_calls_by_name,
        tool_errors_by_name,
        test_command_requests,
        edit_failures,
        edit_multi_hunk_calls,
        shell_error_samples,
        edit_error_samples,
        final_assistant_excerpt: final_excerpt,
        attribution: Some(attribution),
        prod_stack: prod_stack_report,
        error: run_err,
        ..initial()
    };

    let require_delivery = cfg.needs_commit();
    let aws_p = agent_ws.to_path_buf();
    let base_sha = spec.base_commit.to_string();
    let extracted = run_blocking_io(CancelToken::new(), move |_| {
        if let Some(dir) = replay {
            let patch = dir.join("agent.patch");
            return std::fs::read_to_string(&patch)
                .map(|patch| (patch, None))
                .map_err(|e| format!("read {}: {e}", patch.display()));
        }
        let delivery = super::observation::delivery_snapshot(&aws_p, &base_sha);
        let patch = if require_delivery {
            let snapshot = delivery
                .as_ref()
                .ok_or("cannot verify final repository state")?;
            super::verify::submitted_patch(&aws_p, &base_sha, &snapshot.head)?
        } else {
            extract_agent_patch_sync(&aws_p, &base_sha)?
        };
        Ok((patch, delivery))
    })
    .await
    .map_err(|e| format!("extract patch blocking error: {e}"))
    .and_then(|res| res);
    let (patch_text, delivery) = match extracted {
        Ok(p) => p,
        Err(e) => {
            record_verdict(&mut result, Err(e));
            return result;
        }
    };
    if let Some(attr) = result.attribution.as_mut() {
        attr.delivery = delivery;
    }
    result.patch_bytes = patch_text.len();
    if let Some(dir) = task_artifacts {
        let patch = patch_text.clone();
        let wrote = run_blocking_io(CancelToken::new(), move |_| {
            std::fs::write(dir.join("agent.patch"), patch)
        })
        .await
        .map_err(|e| format!("write task artifacts: {e}"))
        .and_then(|res| res.map_err(|e| format!("write task artifacts: {e}")));
        if let Err(e) = wrote {
            record_verdict(&mut result, Err(e));
            return result;
        }
    }

    let tr_root_v = cfg.bench_tasks_root.clone();
    let cr_v = cached_repo;
    let vd_v = cached_env;
    let vws = verify_ws.to_path_buf();
    let full = cfg.full_manifest;
    let patch_c = patch_text;
    let verify_started = Instant::now();
    let verify_res = run_blocking_io(CancelToken::new(), move |_| {
        verify_patch_in_pristine_ws_sync(spec, &tr_root_v, &cr_v, &vd_v, &vws, &patch_c, full)
    })
    .await;
    if let Some(attr) = result.attribution.as_mut() {
        attr.verify_ms = verify_started.elapsed().as_millis() as u64;
    }
    let verdict = verify_res
        .map_err(|e| format!("verify blocking error: {e}"))
        .and_then(|v| v);
    record_verdict(&mut result, verdict);
    if full && result.verification == "native_sample" {
        if result.f2p_expected == Some(result.f2p_total)
            && result.p2p_expected == Some(result.p2p_total)
        {
            result.verification = "manifest_complete".into();
        } else {
            result.resolved = false;
            record_verdict(
                &mut result,
                Err("full manifest requested but test IDs were missing".into()),
            );
        }
    }
    result
}

pub(super) fn record_verdict(
    task: &mut SweTaskResult,
    verdict: Result<(super::verify::JunitSummary, super::verify::JunitSummary), String>,
) {
    let (new, base) = match verdict {
        Ok((new, base)) if new.total > 0 && base.total > 0 => (new, base),
        other => {
            let reason = other
                .err()
                .unwrap_or_else(|| "incomplete verification: empty test group".to_owned());
            task.verification = "unknown".into();
            task.failure_category = "runtime_error".into();
            task.top_failures.push(reason.clone());
            task.error = Some(match task.error.take() {
                Some(agent) => format!("{agent} | verification: {reason}"),
                None => reason,
            });
            return;
        }
    };
    task.verification = "native_sample".into();
    if let Some(attr) = &mut task.attribution {
        attr.f2p_selection = new.selection;
        attr.p2p_selection = base.selection;
    }
    task.f2p_expected = new.expected;
    task.p2p_expected = base.expected;
    task.f2p_passed = new.passed;
    task.f2p_total = new.total;
    task.f2p_pass_rate = new.passed as f64 / new.total as f64;
    task.p2p_passed = base.passed;
    task.p2p_total = base.total;
    task.p2p_regressed = base.passed < base.total;
    task.resolved = new.passed == new.total && !task.p2p_regressed;
    task.top_failures = new.failures;
    task.top_failures.extend(base.failures);
    task.failure_category = classify_swe_failure(
        task.resolved,
        &task.run_status,
        task.patch_bytes,
        new.passed,
        task.p2p_regressed,
        task.error.is_some(),
    )
    .into();
}

use std::sync::Arc;

/// Run live DeepSWE task-success-rate evaluation across selected verified tasks.
pub async fn run_swe_eval(mut cfg: SweEvalConfig) -> Result<SweEvalReport, String> {
    if cfg.replay_dir.is_some()
        && (cfg.pi_cli.is_some() || cfg.external_agent.is_some() || cfg.artifact_dir.is_some())
    {
        return Err("replay reads existing artifacts and cannot launch another agent or overwrite artifacts".into());
    }
    if cfg.prod_stack.enabled
        && (cfg.replay_dir.is_some() || cfg.external_agent.is_some() || cfg.pi_cli.is_some())
    {
        return Err("--prod-stack requires the native Elfin SWE runner".into());
    }
    if cfg.needs_commit()
        && (cfg.replay_dir.is_some() || cfg.external_agent.is_some() || cfg.pi_cli.is_some())
    {
        return Err("delivery checks require a live Elfin workspace".into());
    }
    let loopback = cfg.replay_dir.is_some() || is_loopback(&cfg.base_url);
    if let Some(cli) = &cfg.pi_cli {
        let base_trimmed = cfg.base_url.trim();
        if !base_trimmed.starts_with("http://") && !base_trimmed.starts_with("https://") {
            return Err(format!(
                "--swe-pi-cli requires an http:// or https:// --base-url, got `{}`",
                cfg.base_url
            ));
        }
        if !loopback && std::env::var("DEEPSEEK_API_KEY").map_or(true, |key| key.trim().is_empty())
        {
            return Err("--swe-pi-cli requires DEEPSEEK_API_KEY".to_string());
        }
        let cli = cli.clone();
        cfg.pi_cli = Some(
            run_blocking_io(CancelToken::new(), move |_| {
                std::path::absolute(cli).and_then(|path| {
                    std::fs::metadata(&path)?;
                    Ok(path)
                })
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| format!("resolve Pi CLI path: {e}"))?,
        );
    }
    let api_key_ref = if loopback {
        "elfin-local-eval"
    } else {
        crate::runner::resolve_live_api_key_ref(&cfg.base_url, &cfg.model)?
    };
    let started = Instant::now();
    let specs = select_swe_tasks(&cfg)?;

    let concurrency = cfg.concurrency.max(1);
    if concurrency > 1 {
        for spec in &specs {
            let s = *spec;
            let _ = run_blocking_io(CancelToken::new(), move |_| ensure_task_cache_sync(s)).await;
        }
    }
    let cfg_ref = &cfg;
    let results: Vec<SweTaskResult> = futures_util::stream::iter(specs)
        .map(|spec| async move { run_single_swe_task(spec, cfg_ref, api_key_ref).await })
        .buffer_unordered(concurrency)
        .collect()
        .await;
    let binary = run_blocking_io(CancelToken::new(), |_| {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        corin_process::sha256_file_hex(&exe).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())??;
    let elfin_git_commit = run_blocking_io(CancelToken::new(), |_| {
        super::observation::detect_elfin_git_commit_sync()
    })
    .await
    .ok()
    .flatten();
    Ok(super::observation::report(
        cfg,
        binary,
        results,
        started.elapsed().as_millis() as u64,
        elfin_git_commit,
    ))
}
