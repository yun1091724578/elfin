use corin::core::run_blocking_io;
use corin::core::{App, CallOptions, CancelToken};
use elfin_contracts::EngineContractClient;
use elfin_engine::{
    AgentEvent, AgentEventEnvelope, AssistantMessage, AssistantMessageEvent, BudgetExceededReason,
    ContentBlock, EnginePlugin, RunRequest, RunResult, RunStatus, SessionApprovalPlugin,
    SessionApprovalService, TurnBudget, UserContent,
};
use elfin_provider::ProviderPlugin;
use elfin_tools::ToolsPlugin;
use futures_util::stream::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::time::Instant;

use super::external::ExternalRun;
use super::pi::{is_loopback, PiRun};
use super::types::{
    compact_excerpt, SweEvalConfig, SweEvalReport, SweSplit, SweTaskAttribution, SweTaskResult,
    SweTaskSpec, VERIFIED_DEEPSWE_TASKS,
};
use super::verify::{
    cleanup_dir_sync, ensure_task_cache_sync, extract_agent_patch_sync, prepare_isolated_ws_sync,
    read_instruction_sync, swe_run_root_dir, venv_python_path, verify_patch_in_pristine_ws_sync,
};
fn select_swe_tasks(cfg: &SweEvalConfig) -> Result<Vec<&'static SweTaskSpec>, String> {
    let mut selected: Vec<&'static SweTaskSpec> = VERIFIED_DEEPSWE_TASKS
        .iter()
        .filter(|spec| match cfg.split {
            SweSplit::All => true,
            SweSplit::Dev => spec.split == "dev",
            SweSplit::Heldout => spec.split == "heldout",
        })
        .filter(|spec| {
            cfg.task_filter.is_empty() || cfg.task_filter.iter().any(|f| f == spec.task_id)
        })
        .collect();
    if selected.is_empty() {
        return Err("no matching DeepSWE tasks selected".to_string());
    }
    selected.sort_by_key(|s| s.task_id);
    Ok(selected)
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

    let res =
        run_single_swe_task_inner(spec, cfg, api_key_ref, &agent_ws, &verify_ws, started).await;

    let rr_c = run_root.clone();
    let _ = run_blocking_io(CancelToken::new(), move |_| cleanup_dir_sync(&rr_c)).await;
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
    let make_err = |msg: String| SweTaskResult {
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
        shell_pytest_runs: 0,
        edit_failures: 0,
        edit_multi_hunk_calls: 0,
        shell_error_samples: Vec::new(),
        edit_error_samples: Vec::new(),
        final_assistant_excerpt: None,
        attribution: None,
        error: Some(msg),
    };

    let (cached_repo, venv_dir) =
        match run_blocking_io(CancelToken::new(), move |_| ensure_task_cache_sync(spec)).await {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => return make_err(e),
            Err(e) => return make_err(format!("cache blocking error: {e}")),
        };

    let cr = cached_repo.clone();
    let vd = venv_dir.clone();
    let aws = agent_ws.to_path_buf();
    match run_blocking_io(CancelToken::new(), move |_| {
        prepare_isolated_ws_sync(spec.language, &cr, &vd, &aws)
    })
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return make_err(e),
        Err(e) => return make_err(format!("agent ws setup blocking error: {e}")),
    }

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

    let task_artifacts = cfg.artifact_dir.as_ref().map(|dir| match cfg.split {
        SweSplit::All => dir.join(spec.split).join(spec.task_id),
        _ => dir.join(spec.task_id),
    });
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
        "Task `{}` ({}):\n\n{}\n\nEnvironment & Budget:\n- OS shell: {}\n- Budget: max_turns={}, max_tool_calls={}\n{}\nImplement the requested changes, keep the git diff clean (source + requested tests only, no stray cache/temp files), and verify existing tests and new behavior pass.",
        spec.task_id,
        spec.language,
        instruction,
        shell_platform,
        cfg.max_turns,
        cfg.max_tool_calls,
        env_section
    );

    let mut tool_calls_by_name: BTreeMap<String, u32> = BTreeMap::new();
    let mut tool_errors_by_name: BTreeMap<String, u32> = BTreeMap::new();
    let mut shell_pytest_runs: u32 = 0;
    let mut edit_failures: u32 = 0;
    let mut edit_multi_hunk_calls: u32 = 0;
    let mut call_args_by_id: HashMap<String, String> = HashMap::new();
    let mut shell_error_samples: Vec<String> = Vec::new();
    let mut edit_error_samples: Vec<String> = Vec::new();
    let mut attribution = SweTaskAttribution {
        setup_ms: started.elapsed().as_millis() as u64,
        ..SweTaskAttribution::default()
    };

    let (turns, tool_calls, in_tok, out_tok, cache_tok, run_status, final_excerpt, run_err) =
        if let Some(ext) = &cfg.external_agent {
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
                    shell_pytest_runs = result.pytest_runs;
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
                    shell_pytest_runs = result.pytest_runs;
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
            let shell_allowlist = json!(allow_env);
            if let Err(e) = app
                .plugin(
                    Arc::new(ToolsPlugin::new()),
                    json!({
                        "workspace_root": agent_ws.to_string_lossy(),
                        "enable_shell": true,
                        "shell_env_allowlist": shell_allowlist,
                        "default_shell_timeout_ms": cfg.strategy.default_shell_timeout_ms,
                        "max_shell_timeout_ms": cfg.strategy.max_shell_timeout_ms,
                        "max_read_lines": cfg.strategy.max_read_lines
                    }),
                )
                .await
            {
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

            let shell_platform = if cfg!(windows) {
                "Windows (cmd.exe)"
            } else {
                "Unix (sh)"
            };
            let sys = cfg.strategy.render_system_prompt(shell_platform);

            if let Err(e) = app
                .plugin(Arc::new(elfin_context::ContextPlugin::new()), json!({}))
                .await
            {
                app.close().await;
                return make_err(format!("mount swe context: {e}"));
            }

            if let Err(e) = app
                .plugin(
                    Arc::new(EnginePlugin::new()),
                    json!({
                        "default_model": "coder",
                        "approval_mode": "allow_all",
                        "default_system_prompt": sys,
                        "default_tool_timeout_ms": cfg.strategy.max_shell_timeout_ms,
                        "enable_soft_budget_notices": cfg.strategy.enable_soft_budget_notices,
                        "soft_budget_warn_pct": cfg.strategy.soft_budget_warn_pct,
                        "soft_budget_final_pct": cfg.strategy.soft_budget_final_pct
                    }),
                )
                .await
            {
                app.close().await;
                return make_err(format!("mount swe engine: {e}"));
            }

            let engine = EngineContractClient::new(&app.root);

            let mut turn_started_ts: Option<u64> = None;
            let mut tool_phase_started_ts: Option<u64> = None;
            let mut active_tool_calls = 0usize;
            let mut compacted_on_turn: Option<u32> = None;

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
                                if attribution.first_write_attempt_turn.is_none()
                                    && matches!(
                                        name.as_str(),
                                        "write_file" | "edit_file" | "apply_patch"
                                    )
                                {
                                    attribution.first_write_attempt_turn = Some(turn);
                                }
                            }
                            AgentEvent::ToolCallFinished { turn, result, .. } => {
                                let is_budget_rejected = result.is_error
                                    && result.content.iter().any(|c| match c {
                                        UserContent::Text { text } => {
                                            text.starts_with("[TOOL_BUDGET_REJECTED]")
                                        }
                                        _ => false,
                                    });
                                if is_budget_rejected {
                                    attribution.budget_rejected_tool_calls =
                                        attribution.budget_rejected_tool_calls.saturating_add(1);
                                } else {
                                    active_tool_calls = active_tool_calls.saturating_sub(1);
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
                                if result.is_error {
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
                                            if let Some(cmd) =
                                                arguments.get("command").and_then(|v| v.as_str())
                                            {
                                                let lower = cmd.to_ascii_lowercase();
                                                if lower.contains("pytest")
                                                    || lower.contains("cargo test")
                                                {
                                                    shell_pytest_runs += 1;
                                                }
                                                call_args_by_id
                                                    .insert(id.clone(), compact_excerpt(cmd, 140));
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
            app.close().await;

            let (turns, tool_calls, in_tok, out_tok, cache_tok, run_status, final_excerpt, run_err) =
                match run_res {
                    Ok(r) => {
                        let status_str = format_run_status(&r);
                        let excerpt = extract_final_excerpt(r.final_message.as_ref(), 240);
                        let err_str = r.error.as_ref().map(|e| e.to_string());
                        (
                            r.turns,
                            r.tool_calls,
                            r.usage.input,
                            r.usage.output,
                            r.usage.cache_read,
                            status_str,
                            excerpt,
                            err_str,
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
                };
            (
                turns,
                tool_calls,
                in_tok,
                out_tok,
                cache_tok,
                run_status,
                final_excerpt,
                run_err,
            )
        };
    let llm_hit = if in_tok + cache_tok == 0 {
        0.0
    } else {
        cache_tok as f64 / (in_tok + cache_tok) as f64
    };

    let aws_p = agent_ws.to_path_buf();
    let base_sha = spec.base_commit.to_string();
    let patch_text = match run_blocking_io(CancelToken::new(), move |_| {
        extract_agent_patch_sync(&aws_p, &base_sha)
    })
    .await
    {
        Ok(Ok(p)) => p,
        Ok(Err(e)) => return make_err(e),
        Err(e) => return make_err(format!("extract patch blocking error: {e}")),
    };
    let patch_bytes = patch_text.len();
    if let Some(dir) = task_artifacts {
        let patch = patch_text.clone();
        match run_blocking_io(CancelToken::new(), move |_| -> std::io::Result<()> {
            std::fs::write(dir.join("agent.patch"), patch)?;
            if let Some(trace) = trace {
                std::fs::write(dir.join("events.jsonl"), trace)?;
            }
            Ok(())
        })
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return make_err(format!("write task artifacts: {e}")),
            Err(e) => return make_err(format!("write task artifacts: {e}")),
        }
    }

    let tr_root_v = cfg.bench_tasks_root.clone();
    let cr_v = cached_repo.clone();
    let vd_v = venv_dir.clone();
    let vws = verify_ws.to_path_buf();
    let patch_c = patch_text.clone();
    let verify_started = Instant::now();
    let verify_res = run_blocking_io(CancelToken::new(), move |_| {
        verify_patch_in_pristine_ws_sync(spec, &tr_root_v, &cr_v, &vd_v, &vws, &patch_c)
    })
    .await;
    attribution.verify_ms = verify_started.elapsed().as_millis() as u64;

    match verify_res {
        Ok(Ok((f2p, p2p))) => {
            let f2p_rate = if f2p.total == 0 {
                0.0
            } else {
                f2p.passed as f64 / f2p.total as f64
            };
            let p2p_regressed = p2p.total == 0 || p2p.passed < p2p.total;
            let resolved = f2p.total > 0 && f2p.passed == f2p.total && !p2p_regressed;
            let mut failures = f2p.failures;
            if p2p_regressed {
                failures.extend(p2p.failures);
            }
            let failure_category = classify_swe_failure(
                resolved,
                &run_status,
                patch_bytes,
                f2p.passed,
                p2p_regressed,
                run_err.is_some(),
            )
            .to_string();
            SweTaskResult {
                task_id: spec.task_id.to_string(),
                split: spec.split.to_string(),
                language: spec.language.to_string(),
                resolved,
                f2p_passed: f2p.passed,
                f2p_total: f2p.total,
                f2p_pass_rate: f2p_rate,
                p2p_passed: p2p.passed,
                p2p_total: p2p.total,
                p2p_regressed,
                agent_turns: turns,
                agent_tool_calls: tool_calls,
                input_tokens: in_tok,
                output_tokens: out_tok,
                cache_read_tokens: cache_tok,
                llm_cache_hit_rate: llm_hit,
                patch_bytes,
                elapsed_ms: started.elapsed().as_millis() as u64,
                top_failures: failures,
                run_status,
                failure_category,
                tool_calls_by_name,
                tool_errors_by_name,
                shell_pytest_runs,
                edit_failures,
                edit_multi_hunk_calls,
                shell_error_samples,
                edit_error_samples,
                final_assistant_excerpt: final_excerpt,
                attribution: Some(attribution),
                error: run_err,
            }
        }
        Ok(Err(e)) => {
            let failure_category =
                classify_swe_failure(false, &run_status, patch_bytes, 0, true, true).to_string();
            SweTaskResult {
                task_id: spec.task_id.to_string(),
                split: spec.split.to_string(),
                language: spec.language.to_string(),
                resolved: false,
                f2p_passed: 0,
                f2p_total: 0,
                f2p_pass_rate: 0.0,
                p2p_passed: 0,
                p2p_total: 0,
                p2p_regressed: true,
                agent_turns: turns,
                agent_tool_calls: tool_calls,
                input_tokens: in_tok,
                output_tokens: out_tok,
                cache_read_tokens: cache_tok,
                llm_cache_hit_rate: llm_hit,
                patch_bytes,
                elapsed_ms: started.elapsed().as_millis() as u64,
                top_failures: vec![e.clone()],
                run_status,
                failure_category,
                tool_calls_by_name,
                tool_errors_by_name,
                shell_pytest_runs,
                edit_failures,
                edit_multi_hunk_calls,
                shell_error_samples,
                edit_error_samples,
                final_assistant_excerpt: final_excerpt,
                attribution: Some(attribution),
                error: run_err.or(Some(e)),
            }
        }
        Err(e) => make_err(format!("verify blocking error: {e}")),
    }
}

pub(crate) fn format_run_status(res: &RunResult) -> String {
    match res.status {
        RunStatus::Completed => "completed".to_string(),
        RunStatus::Cancelled => "cancelled".to_string(),
        RunStatus::Failed => "failed".to_string(),
        RunStatus::BudgetExceeded => match res.budget_reason {
            Some(BudgetExceededReason::MaxTurns) => "budget_exceeded:max_turns".to_string(),
            Some(BudgetExceededReason::MaxToolCalls) => {
                "budget_exceeded:max_tool_calls".to_string()
            }
            Some(BudgetExceededReason::WallTime) => "budget_exceeded:wall_time".to_string(),
            Some(BudgetExceededReason::MaxCostUsd) => "budget_exceeded:max_cost_usd".to_string(),
            None => "budget_exceeded".to_string(),
        },
    }
}

pub(crate) fn extract_tool_result_excerpt(content: &[UserContent], max_chars: usize) -> String {
    let mut combined = String::new();
    for part in content {
        if let UserContent::Text { text } = part {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                if !combined.is_empty() {
                    combined.push(' ');
                }
                combined.push_str(trimmed);
            }
        }
    }
    compact_excerpt(&combined, max_chars)
}

pub(crate) fn extract_final_excerpt(
    msg: Option<&AssistantMessage>,
    max_chars: usize,
) -> Option<String> {
    let msg = msg?;
    let mut combined = String::new();
    for block in &msg.content {
        if let ContentBlock::Text { text, .. } = block {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                if !combined.is_empty() {
                    combined.push(' ');
                }
                combined.push_str(trimmed);
            }
        }
    }
    let compact = compact_excerpt(&combined, max_chars);
    if compact.is_empty() {
        None
    } else {
        Some(compact)
    }
}

pub(crate) fn classify_swe_failure(
    resolved: bool,
    run_status: &str,
    patch_bytes: usize,
    f2p_passed: usize,
    p2p_regressed: bool,
    has_error: bool,
) -> &'static str {
    if resolved {
        "resolved"
    } else if has_error {
        "runtime_error"
    } else if run_status == "budget_exceeded:max_turns" {
        "budget_exhausted_turns"
    } else if run_status == "budget_exceeded:max_tool_calls" {
        "budget_exhausted_tool_calls"
    } else if run_status == "budget_exceeded:wall_time" {
        "budget_exhausted_wall_time"
    } else if patch_bytes == 0 {
        "empty_patch"
    } else if p2p_regressed {
        "p2p_regression"
    } else if f2p_passed > 0 {
        "partial_f2p"
    } else {
        "zero_f2p"
    }
}

use std::sync::Arc;

/// Run live DeepSWE task-success-rate evaluation across selected verified tasks.
pub async fn run_swe_eval(mut cfg: SweEvalConfig) -> Result<SweEvalReport, String> {
    let loopback = is_loopback(&cfg.base_url);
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
    let mut results: Vec<SweTaskResult> = futures_util::stream::iter(specs)
        .map(|spec| async move { run_single_swe_task(spec, cfg_ref, api_key_ref).await })
        .buffer_unordered(concurrency)
        .collect()
        .await;
    results.sort_by(|a, b| a.task_id.cmp(&b.task_id));

    let n = results.len();
    let resolved_cnt = results.iter().filter(|r| r.resolved).count();
    let resolved_rate = resolved_cnt as f64 / n as f64;
    let mean_f2p = results.iter().map(|r| r.f2p_pass_rate).sum::<f64>() / n as f64;
    let mean_p2p = results
        .iter()
        .map(|r| {
            if r.p2p_total == 0 {
                0.0
            } else {
                r.p2p_passed as f64 / r.p2p_total as f64
            }
        })
        .sum::<f64>()
        / n as f64;
    let p2p_zero_reg = results.iter().all(|r| !r.p2p_regressed);
    let in_tok: u64 = results.iter().map(|r| r.input_tokens).sum();
    let out_tok: u64 = results.iter().map(|r| r.output_tokens).sum();
    let cache_tok: u64 = results.iter().map(|r| r.cache_read_tokens).sum();
    let llm_hit = if in_tok + cache_tok == 0 {
        0.0
    } else {
        cache_tok as f64 / (in_tok + cache_tok) as f64
    };

    Ok(SweEvalReport {
        agent: cfg
            .external_agent
            .clone()
            .unwrap_or_else(|| if cfg.pi_cli.is_some() { "pi" } else { "elfin" }.to_string()),
        split: match cfg.split {
            SweSplit::All => "all".to_string(),
            SweSplit::Dev => "dev".to_string(),
            SweSplit::Heldout => "heldout".to_string(),
        },
        model: cfg.model,
        tasks_total: n,
        tasks_resolved: resolved_cnt,
        resolved_rate,
        mean_f2p_pass_rate: mean_f2p,
        mean_p2p_pass_rate: mean_p2p,
        p2p_zero_regression: p2p_zero_reg,
        total_input_tokens: in_tok,
        total_output_tokens: out_tok,
        total_cache_read_tokens: cache_tok,
        llm_cache_hit_rate: llm_hit,
        total_elapsed_ms: started.elapsed().as_millis() as u64,
        tasks: results,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SweSmokeTaskResult {
    pub task_id: String,
    pub split: String,
    pub language: String,
    pub ok: bool,
    pub p2p_passed: usize,
    pub p2p_total: usize,
    pub f2p_passed: usize,
    pub f2p_total: usize,
    pub elapsed_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SweSmokeReport {
    pub tasks_total: usize,
    pub tasks_passed: usize,
    pub total_elapsed_ms: u64,
    pub tasks: Vec<SweSmokeTaskResult>,
}

/// Zero-LLM environment & baseline smoke validator for selected DeepSWE tasks (`--swe-smoke-cache`).
pub async fn run_swe_smoke_cache(cfg: SweEvalConfig) -> Result<SweSmokeReport, String> {
    let started = Instant::now();
    let specs = select_swe_tasks(&cfg)?;
    let mut results = Vec::with_capacity(specs.len());

    for spec in specs {
        let t0 = Instant::now();
        let tr_root = cfg.bench_tasks_root.clone();
        let res = run_blocking_io(CancelToken::new(), move |_| {
            let _instruction = read_instruction_sync(&tr_root, spec.task_id)?;
            let (cached_repo, env_dir) = ensure_task_cache_sync(spec)?;
            let run_root = swe_run_root_dir();
            let verify_ws = run_root.join("verify");
            let verify_out = verify_patch_in_pristine_ws_sync(
                spec,
                &tr_root,
                &cached_repo,
                &env_dir,
                &verify_ws,
                "",
            );
            cleanup_dir_sync(&run_root);
            verify_out
        })
        .await;

        let task_res = match res {
            Ok(Ok((f2p, p2p))) => {
                let ok = p2p.total > 0
                    && p2p.passed == p2p.total
                    && f2p.total > 0
                    && f2p.passed < f2p.total;
                let err = if ok {
                    None
                } else {
                    Some(format!(
                        "smoke invariant failed: p2p={}/{}, f2p={}/{}, failures={:?}",
                        p2p.passed, p2p.total, f2p.passed, f2p.total, f2p.failures
                    ))
                };
                SweSmokeTaskResult {
                    task_id: spec.task_id.to_string(),
                    split: spec.split.to_string(),
                    language: spec.language.to_string(),
                    ok,
                    p2p_passed: p2p.passed,
                    p2p_total: p2p.total,
                    f2p_passed: f2p.passed,
                    f2p_total: f2p.total,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    error: err,
                }
            }
            Ok(Err(e)) => SweSmokeTaskResult {
                task_id: spec.task_id.to_string(),
                split: spec.split.to_string(),
                language: spec.language.to_string(),
                ok: false,
                p2p_passed: 0,
                p2p_total: 0,
                f2p_passed: 0,
                f2p_total: 0,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                error: Some(e),
            },
            Err(e) => SweSmokeTaskResult {
                task_id: spec.task_id.to_string(),
                split: spec.split.to_string(),
                language: spec.language.to_string(),
                ok: false,
                p2p_passed: 0,
                p2p_total: 0,
                f2p_passed: 0,
                f2p_total: 0,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                error: Some(format!("smoke blocking error: {e}")),
            },
        };
        results.push(task_res);
    }

    let passed = results.iter().filter(|r| r.ok).count();
    Ok(SweSmokeReport {
        tasks_total: results.len(),
        tasks_passed: passed,
        total_elapsed_ms: started.elapsed().as_millis() as u64,
        tasks: results,
    })
}
