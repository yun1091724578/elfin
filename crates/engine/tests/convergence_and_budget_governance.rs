//! Domain contract tests for convergence governance (`detect_convergence_signal`) and default
//! soft-budget reminders in `engine@1`.

use elfin_engine::{
    detect_convergence_signal, ConvergenceSignalKind, ConvergenceToolMeta, EnginePluginConfig,
    CONVERGENCE_NOTICE_PREFIX,
};
use elfin_ir::{
    Api, AssistantMessage, ContentBlock, Message, StopReason, ToolResultMessage, Usage, UserContent,
};
use serde_json::json;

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
