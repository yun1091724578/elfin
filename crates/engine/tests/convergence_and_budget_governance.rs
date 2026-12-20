//! Domain contract tests for convergence governance (`detect_convergence_signal`) and default
//! soft-budget reminders in `engine@1`.

mod common;

use common::{
    mount_allow_all_engine, openai_text_tape, openai_tool_calls_tape, provider_cfg_oai, tool_def,
    MockToolsPlugin, MockToolsService,
};
use corin::core::{App, Config};
use elfin_engine::{
    detect_convergence_signal, ConvergenceSignalKind, ConvergenceToolMeta, EnginePluginConfig,
    RunRequest, RunStatus, ToolExecutionOutput, ToolSpec, TurnBudget, CONVERGENCE_NOTICE_PREFIX,
};
use elfin_ir::{
    Api, AssistantMessage, ContentBlock, Message, StopReason, ToolResultMessage, Usage, UserContent,
};
use elfin_provider::{ProviderPlugin, TapeReplayTransport};
use serde_json::{json, Value};
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::time::Duration;

fn call_and_result(
    id: &str,
    name: &str,
    args: serde_json::Value,
    is_error: bool,
) -> (Message, Message) {
    let asst = Message::Assistant(AssistantMessage {
        content: vec![ContentBlock::ToolCall {
            id: id.to_string(),
            name: name.to_string(),
            raw_arguments: args.to_string(),
            arguments: args,
            parse_error: None,
            incomplete: false,
        }],
        api: Api::OpenAiCompletions,
        provider: "p".to_string(),
        model: "m".to_string(),
        usage: Usage::default(),
        stop_reason: StopReason::ToolUse,
        error_message: None,
        response_id: None,
        timestamp: 10,
    });
    let tr = Message::ToolResult(ToolResultMessage::new(
        id,
        name,
        vec![UserContent::text(if is_error { "failed" } else { "ok" })],
        is_error,
        11,
    ));
    (asst, tr)
}

fn sample_meta(name: &str) -> ConvergenceToolMeta {
    match name {
        "inspect_file" | "search_dir" | "list_dir" | "stat_path" => {
            ConvergenceToolMeta::read_only_tool()
        }
        "mutate_file" | "patch_files" => ConvergenceToolMeta::workspace_mutation(),
        _ => ConvergenceToolMeta::open_world_exec(),
    }
}

#[test]
fn command_failure_advice_is_scoped_bounded_and_never_echoes_arguments() {
    let mut history = vec![Message::user_text("verify")];
    let add = |h: &mut Vec<Message>, args, failed| {
        let (a, r) = call_and_result("same-id", "executor", args, failed);
        h.extend([a, r]);
    };
    let args = json!({"argv":["cargo","test","private-argument"]});
    add(&mut history, args.clone(), true);
    assert!(detect_convergence_signal(&history, sample_meta).is_none());
    let baseline = history.clone();
    add(&mut history, json!({"command":"cargo test -q"}), true);
    let signal = detect_convergence_signal(&history, sample_meta).unwrap();
    assert_eq!(signal.kind, ConvergenceSignalKind::RepeatedCommandFailure);
    assert!(!signal.message.contains("private-argument"));
    let Message::ToolResult(last) = history.last_mut().unwrap() else {
        unreachable!()
    };
    last.context_blocks.push(signal.message);
    add(&mut history, args.clone(), true);
    assert!(detect_convergence_signal(&history, sample_meta).is_none());
    for other in [
        json!({"argv":["cargo","build"]}),
        json!({"command":"cargo test", "cwd":"elsewhere"}),
        json!({"path":"src"}),
    ] {
        let mut h = baseline.clone();
        add(&mut h, other, true);
        assert!(detect_convergence_signal(&h, sample_meta).is_none());
    }
    let mut h = baseline.clone();
    add(&mut h, args.clone(), false);
    add(&mut h, args.clone(), true);
    assert!(detect_convergence_signal(&h, sample_meta).is_none());
    for text in ["different failure", "[TOOL_DENIED] protected path"] {
        let mut h = baseline.clone();
        add(&mut h, args.clone(), true);
        if let Some(Message::ToolResult(tr)) = h.last_mut() {
            tr.content = vec![UserContent::text(text)];
        }
        assert!(detect_convergence_signal(&h, sample_meta).is_none());
    }
}

#[test]
fn convergence_distinguishes_queries_and_long_pagination_while_catching_overlapping_rereads() {
    // 1. Progressive distinct slice pagination across 8 pages (2,400+ lines) must NOT false-positive.
    let mut paginated = vec![Message::user_text("read large 2400-line file")];
    for i in 0..8 {
        let (a, tr) = call_and_result(
            &format!("p{i}"),
            "inspect_file",
            json!({ "path": "src/big.py", "offset": i * 300, "limit": 300 }),
            false,
        );
        paginated.push(a);
        paginated.push(tr);
    }
    assert!(
        detect_convergence_signal(&paginated, sample_meta).is_none(),
        "distinct multi-page reads must never trigger repeated_read"
    );

    // 2. Distinct search queries / globs / test_symbols / outline on the SAME directory (`path="src"`)
    //    must NEVER false-positive.
    let mut searches = vec![Message::user_text("search symbols in src")];
    for (i, args) in [
        json!({ "path": "src", "query": "connect" }),
        json!({ "path": "src", "query": "disconnect" }),
        json!({ "path": "src", "query": "retry", "glob": "*.py" }),
        json!({ "path": "src", "test_symbols": ["connect", "close"] }),
        json!({ "path": "src", "outline": true }),
        json!({ "path": "src", "query": "timeout", "max_per_file": 3 }),
    ]
    .into_iter()
    .enumerate()
    {
        let (a, tr) = call_and_result(&format!("s{i}"), "search_dir", args, false);
        searches.push(a);
        searches.push(tr);
    }
    assert!(
        detect_convergence_signal(&searches, sample_meta).is_none(),
        "distinct queries on the same directory must never trigger repeated_read"
    );

    // 2b. Different read-only tools targeting the SAME directory with empty extra args
    //     (`list_dir`, `search_dir`, `inspect_file`, `stat_path` all with `{"path":"src"}`)
    //     must have distinct tool-qualified slice keys and NEVER collide on `""`.
    let mut mixed_tools = vec![Message::user_text("explore src with 4 distinct tools")];
    for (i, tool) in ["list_dir", "search_dir", "inspect_file", "stat_path"]
        .into_iter()
        .enumerate()
    {
        let (a, tr) = call_and_result(&format!("t_{i}"), tool, json!({ "path": "src" }), false);
        mixed_tools.push(a);
        mixed_tools.push(tr);
    }
    assert!(
        detect_convergence_signal(&mixed_tools, sample_meta).is_none(),
        "distinct read-only tools on the same directory must not collide on empty slice key"
    );

    // 3. Overlapping repeated reads (4 reads with identical/empty slice) MUST trigger.
    let mut repeated = vec![Message::user_text("debug daemon")];
    for i in 0..4 {
        let (a, tr) = call_and_result(
            &format!("r{i}"),
            "inspect_file",
            json!({ "path": "mnamer/daemon.py" }),
            false,
        );
        repeated.push(a);
        repeated.push(tr);
    }
    let sig =
        detect_convergence_signal(&repeated, sample_meta).expect("must detect repeated reads");
    assert_eq!(sig.kind, ConvergenceSignalKind::RepeatedTargetRead);
    assert!(sig.message.starts_with(CONVERGENCE_NOTICE_PREFIX));
    assert!(sig.message.contains("mnamer/daemon.py"));

    // 4. Cooldown works when the notice is attached to the trailing ToolResult.context_blocks.
    if let Some(Message::ToolResult(tr)) = repeated.last_mut() {
        tr.context_blocks.push(sig.message);
    }
    let (a_extra, tr_extra) = call_and_result(
        "r_extra",
        "inspect_file",
        json!({ "path": "mnamer/daemon.py" }),
        false,
    );
    repeated.push(a_extra);
    repeated.push(tr_extra);
    assert!(detect_convergence_signal(&repeated, sample_meta).is_none());

    // 5. Once the agent obeys the notice and reads 6 OTHER distinct files (clearing cooldown),
    //    the stale pre-notice reads of `mnamer/daemon.py` MUST NOT re-trigger repeat spam.
    for i in 0..6 {
        let (a, tr) = call_and_result(
            &format!("other_{i}"),
            "inspect_file",
            json!({ "path": format!("other/file_{i}.py") }),
            false,
        );
        repeated.push(a);
        repeated.push(tr);
    }
    assert!(
        detect_convergence_signal(&repeated, sample_meta).is_none(),
        "obeying repeated_read notice must not re-fire on stale pre-notice reads"
    );
}

#[test]
fn convergence_handles_pathless_patches_early_transient_errors_and_duplicate_ids() {
    // Pure exploration without mutations must NOT trigger AllGreenSpin.
    let mut no_edit = vec![Message::user_text("run diagnostics")];
    for i in 0..6 {
        let (a, tr) = call_and_result(
            &format!("d{i}"),
            "run_cmd",
            json!({ "command": format!("check_{i}") }),
            false,
        );
        no_edit.push(a);
        no_edit.push(tr);
    }
    assert!(detect_convergence_signal(&no_edit, sample_meta).is_none());

    // Sequential multi-file pathless mutations (`patch_files`) must NEVER trigger AllGreenSpin.
    let mut multi_patch = vec![Message::user_text("refactor 5 modules")];
    let (ea, etr) = call_and_result(
        "e0",
        "mutate_file",
        json!({ "path": "src/a.py", "content": "a" }),
        false,
    );
    multi_patch.push(ea);
    multi_patch.push(etr);
    for i in 0..5 {
        let (pa, ptr) = call_and_result(
            &format!("patch_{i}"),
            "patch_files",
            json!({ "patch": format!("*** Update File: src/m{i}.py\n+ok") }),
            false,
        );
        multi_patch.push(pa);
        multi_patch.push(ptr);
    }
    assert!(detect_convergence_signal(&multi_patch, sample_meta).is_none());

    // Pathless patch mutation + 1 early transient error (e.g. pytest flag typo) + 4 trailing
    // consecutive green runs -> MUST STILL catch the trailing all-green spin!
    let mut early_err_then_spin = vec![Message::user_text("fix bug with patch")];
    let (pa, ptr) = call_and_result(
        "call_0",
        "patch_files",
        json!({ "patch": "*** Update File: src/lib.py\n+fixed" }),
        false,
    );
    early_err_then_spin.push(pa);
    early_err_then_spin.push(ptr);
    let (typo_a, typo_tr) = call_and_result(
        "call_0",
        "run_cmd",
        json!({ "command": "pytest --bad-flag" }),
        true,
    );
    early_err_then_spin.push(typo_a);
    early_err_then_spin.push(typo_tr);
    for i in 0..4 {
        let (a, tr) = call_and_result(
            "call_0",
            "run_cmd",
            json!({ "command": format!("pytest -k suite_{i}") }),
            false,
        );
        let mut tr = tr;
        if let Message::ToolResult(result) = &mut tr {
            result.check = Some(elfin_ir::CheckObservation::Reported);
        }
        early_err_then_spin.push(a);
        early_err_then_spin.push(tr);
    }
    for observation in [
        None,
        Some(elfin_ir::CheckObservation::Empty),
        Some(elfin_ir::CheckObservation::Failed),
        Some(elfin_ir::CheckObservation::Incomplete),
        Some(elfin_ir::CheckObservation::Pending),
        Some(elfin_ir::CheckObservation::Unverified),
        Some(elfin_ir::CheckObservation::Baseline),
    ] {
        let mut unclear = early_err_then_spin.clone();
        if let Some(Message::ToolResult(result)) = unclear.last_mut() {
            result.check = observation;
        }
        assert!(
            detect_convergence_signal(&unclear, sample_meta).is_none(),
            "{observation:?}"
        );
    }
    let sig = detect_convergence_signal(&early_err_then_spin, sample_meta)
        .expect("trailing 4 green execs after an early typo must still trigger AllGreenSpin");
    assert_eq!(sig.kind, ConvergenceSignalKind::AllGreenSpin);

    // If the agent obeys `AllGreenSpin` (stops running `run_cmd` and only does 6 read_file calls
    // past cooldown), stale pre-notice green execs MUST NOT re-fire AllGreenSpin!
    let mut obeyed_spin = early_err_then_spin.clone();
    if let Some(Message::ToolResult(tr)) = obeyed_spin.last_mut() {
        tr.context_blocks.push(sig.message.clone());
    }
    for i in 0..6 {
        let (a, tr) = call_and_result(
            &format!("read_after_spin_{i}"),
            "inspect_file",
            json!({ "path": format!("src/summary_{i}.py") }),
            false,
        );
        obeyed_spin.push(a);
        obeyed_spin.push(tr);
    }
    assert!(
        detect_convergence_signal(&obeyed_spin, sample_meta).is_none(),
        "obeying AllGreenSpin must clamp scan start at calls_at_last_notice and never re-spam on stale execs"
    );

    // If the LATEST call fails (agent is actively hitting a failure now), must NOT trigger.
    let (fa, ftr) = call_and_result("call_0", "run_cmd", json!({ "command": "pytest" }), true);
    early_err_then_spin.push(fa);
    early_err_then_spin.push(ftr);
    assert!(
        detect_convergence_signal(&early_err_then_spin, sample_meta).is_none(),
        "trailing failure must suppress AllGreenSpin"
    );
}

#[test]
fn engine_config_enables_soft_budget_and_convergence_notices_by_default() {
    let cfg = EnginePluginConfig::default();
    assert!(cfg.enable_soft_budget_notices);
    assert!(cfg.enable_convergence_notices);
}

#[tokio::test(start_paused = true)]
async fn latency_aware_budget_wrapup_reproduces_sqlfmt_and_richlog_timelines() {
    // Timeline A (SQLFmt class): 900s wall-time budget with slow 90s tool cycles.
    // Under static 75%/90% percentages alone, `final` wouldn't fire until 810s (only 90s left =
    // barely 1 tool cycle). With latency-aware wrap-up reserve (`2 * (slow_tool + slow_turn)`),
    // `level="final"` fires early after 720s (180s left, 80% elapsed) reporting observed latency
    // so the agent can finish committing and reply cleanly with RunStatus::Completed!
    let replay_sqlfmt = Arc::new(TapeReplayTransport::new(vec![
        openai_tool_calls_tape(
            &[("c1", "run_slow", r#"{"step":1}"#)],
            "tool_calls",
            100,
            20,
        ),
        openai_tool_calls_tape(
            &[("c2", "run_slow", r#"{"step":2}"#)],
            "tool_calls",
            120,
            20,
        ),
        openai_tool_calls_tape(
            &[("c3", "run_slow", r#"{"step":3}"#)],
            "tool_calls",
            140,
            20,
        ),
        openai_tool_calls_tape(
            &[("c4", "run_slow", r#"{"step":4}"#)],
            "tool_calls",
            160,
            20,
        ),
        openai_text_tape("committed cleanly with headroom", "stop", 180, 40),
    ]));
    let tool_idx = Arc::new(AtomicUsize::new(0));
    let tool_idx_c = Arc::clone(&tool_idx);
    let tools_svc = Arc::new(MockToolsService {
        specs: vec![ToolSpec::serial(tool_def("run_slow"))],
        list_calls: Arc::new(AtomicUsize::new(0)),
        exec: Arc::new(move |_| {
            let idx = tool_idx_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move {
                // Step virtual clock: 210s + 210s + 210s + 95s = 725s elapsed (80.5% < 90%!),
                // with observed slow tool latency 210s -> 175s left <= reserve!
                let secs = if idx < 3 { 210 } else { 95 };
                tokio::time::sleep(Duration::from_secs(secs)).await;
                Ok(ToolExecutionOutput::ok_text(format!("slow_done_{idx}")))
            })
        }),
    });

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(
            Arc::clone(&replay_sqlfmt) as _
        )),
        provider_cfg_oai(),
    )
    .await
    .unwrap();
    app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
        .await
        .unwrap();
    let engine = mount_allow_all_engine(&app).await;

    let mut req = RunRequest::user_text("sqlfmt-sim", "implement and commit");
    req.tool_timeout_ms = Some(300_000);
    req.budget = Some(TurnBudget {
        max_turns: None,
        max_tool_calls: None,
        max_wall_time_ms: Some(900_000),
        max_cost_usd: None,
    });
    let res = engine.run(req, None).await.unwrap();
    assert_eq!(res.status, RunStatus::Completed);
    let snap = engine.get_session("sqlfmt-sim").await.unwrap();
    let notices: Vec<&str> = snap
        .messages
        .iter()
        .filter_map(|m| match m {
            Message::ToolResult(tr) => Some(tr.context_blocks.as_slice()),
            _ => None,
        })
        .flatten()
        .filter(|b| b.contains("<budget_notice"))
        .map(String::as_str)
        .collect();
    assert!(
        notices.iter().any(|n| n.contains("level=\"final\"")),
        "latency-aware wrap-up must emit level=\"final\" BEFORE 90% when remaining wall time (~175s) <= observed wrap-up reserve: {notices:?}"
    );
    app.close().await;

    // Timeline B (RichLog class): 900s wall-time; agent already committed work and then spends
    // time waiting until only ~12s remain (inside critical final-reply reserve). Engine must
    // attach `level="finalize"` AND set `tool_choice="none"` (preserving `tools` array for
    // KV-cache!) so the final turn produces a clean final assistant summary (`RunStatus::Completed`)
    // instead of launching another tool and dying with `BudgetExceeded::WallTime`!
    let replay_richlog = Arc::new(TapeReplayTransport::new(vec![
        openai_tool_calls_tape(&[("r1", "bg_wait", r#"{"step":1}"#)], "tool_calls", 100, 20),
        openai_tool_calls_tape(&[("r2", "bg_wait", r#"{"step":2}"#)], "tool_calls", 120, 20),
        openai_text_tape(
            "final summary delivered before wall-time cutoff",
            "stop",
            140,
            40,
        ),
    ]));
    let r_idx = Arc::new(AtomicUsize::new(0));
    let r_idx_c = Arc::clone(&r_idx);
    let r_tools = Arc::new(MockToolsService {
        specs: vec![ToolSpec::read_only_parallel(tool_def("bg_wait"))],
        list_calls: Arc::new(AtomicUsize::new(0)),
        exec: Arc::new(move |_| {
            let idx = r_idx_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move {
                // 445s + 443s = 888s elapsed -> only 12s left of 900s!
                let secs = if idx == 0 { 445 } else { 443 };
                tokio::time::sleep(Duration::from_secs(secs)).await;
                Ok(ToolExecutionOutput::ok_text("still running"))
            })
        }),
    });

    let app2 = App::new();
    app2.plugin(
        Arc::new(ProviderPlugin::with_transport(
            Arc::clone(&replay_richlog) as _
        )),
        provider_cfg_oai(),
    )
    .await
    .unwrap();
    app2.plugin(Arc::new(MockToolsPlugin { svc: r_tools }), Config::Null)
        .await
        .unwrap();
    let engine2 = mount_allow_all_engine(&app2).await;

    let mut req2 = RunRequest::user_text("richlog-sim", "finish and report");
    req2.tool_timeout_ms = Some(500_000);
    req2.budget = Some(TurnBudget {
        max_turns: None,
        max_tool_calls: None,
        max_wall_time_ms: Some(900_000),
        max_cost_usd: None,
    });
    let res2 = engine2.run(req2, None).await.unwrap();
    assert_eq!(res2.status, RunStatus::Completed);
    assert!(
        res2.final_message.is_some(),
        "richlog-class run must produce a final assistant reply before hard wall-time cutoff"
    );

    let captured = replay_richlog.captured_requests();
    assert_eq!(captured.len(), 3);
    let prev_turn_body: Value = serde_json::from_str(&captured[1].2).unwrap();
    let final_turn_body: Value = serde_json::from_str(&captured[2].2).unwrap();
    assert_eq!(
        final_turn_body.get("tool_choice"),
        prev_turn_body.get("tool_choice"),
        "critical finalize window must keep tool_choice unchanged to preserve KV-cache prefix: {final_turn_body}"
    );
    assert!(
        final_turn_body["tools"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty()),
        "critical finalize turn must keep `tools` array intact to preserve KV-cache prefix"
    );

    let snap2 = engine2.get_session("richlog-sim").await.unwrap();
    let finalize_notices: Vec<&str> = snap2
        .messages
        .iter()
        .filter_map(|m| match m {
            Message::ToolResult(tr) => Some(tr.context_blocks.as_slice()),
            _ => None,
        })
        .flatten()
        .filter(|b| b.contains("level=\"finalize\""))
        .map(String::as_str)
        .collect();
    assert_eq!(
        finalize_notices.len(),
        1,
        "expected exactly one critical finalize notice: {finalize_notices:?}"
    );
    app2.close().await;
}

#[tokio::test(start_paused = true)]
async fn finalize_window_executes_already_generated_tool_calls_before_completing() {
    // Regression: when a turn enters `in_wall_time_finalize_window()` (e.g. 12s left of 900s)
    // and the model finishes generating a fast final write/commit tool call, the engine must
    // execute that already-generated tool call under remaining wall-time budget rather than
    // silently discarding it.
    let replay = Arc::new(TapeReplayTransport::new(vec![
        openai_tool_calls_tape(&[("t1", "bg_wait", r#"{"step":1}"#)], "tool_calls", 100, 20),
        openai_tool_calls_tape(&[("t2", "bg_wait", r#"{"step":2}"#)], "tool_calls", 120, 20),
        openai_tool_calls_tape(
            &[("t3", "write_final", r#"{"path":"convert.py"}"#)],
            "tool_calls",
            140,
            200,
        ),
        openai_text_tape("wrote convert.py and finished", "stop", 160, 20),
    ]));
    let executed_final = Arc::new(AtomicUsize::new(0));
    let executed_final_c = Arc::clone(&executed_final);
    let idx = Arc::new(AtomicUsize::new(0));
    let idx_c = Arc::clone(&idx);
    let tools = Arc::new(MockToolsService {
        specs: vec![
            ToolSpec::read_only_parallel(tool_def("bg_wait")),
            ToolSpec::serial(tool_def("write_final")),
        ],
        list_calls: Arc::new(AtomicUsize::new(0)),
        exec: Arc::new(move |req| {
            let ef = Arc::clone(&executed_final_c);
            let i = Arc::clone(&idx_c);
            Box::pin(async move {
                if req.name == "write_final" {
                    ef.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    return Ok(ToolExecutionOutput::ok_text("written convert.py"));
                }
                let n = i.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let secs = if n == 0 { 445 } else { 443 };
                tokio::time::sleep(Duration::from_secs(secs)).await;
                Ok(ToolExecutionOutput::ok_text("done"))
            })
        }),
    });

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::clone(&replay) as _)),
        provider_cfg_oai(),
    )
    .await
    .unwrap();
    app.plugin(Arc::new(MockToolsPlugin { svc: tools }), Config::Null)
        .await
        .unwrap();
    let engine = mount_allow_all_engine(&app).await;

    let mut req = RunRequest::user_text("finalize-write-sim", "write convert.py");
    req.tool_timeout_ms = Some(500_000);
    req.budget = Some(TurnBudget {
        max_turns: None,
        max_tool_calls: None,
        max_wall_time_ms: Some(900_000),
        max_cost_usd: None,
    });
    let res = engine.run(req, None).await.unwrap();
    assert_eq!(res.status, RunStatus::Completed);
    assert_eq!(
        executed_final.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "already-generated final write_final tool call inside finalize window must execute"
    );
    app.close().await;
}
