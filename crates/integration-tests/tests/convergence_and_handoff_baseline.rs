//! Falsifiable, generalized combinatorial baseline & convergence tests for:
//! - AC-1: iCode-aligned 4-line compaction budgets, turn-boundary compaction (`BOUNDARY` mode), malformed failed `ToolCall` detox, and DeepSeek `openai-responses` per-turn reasoning replay/estimation alignment;
//! - AC-2: Foreground `shell` timeout auto-promoting into `BackgroundProcessRegistry` (`proc_N`) with partial output preservation, seamless `proc_poll` completion, and full-cap fallback;
//! - AC-3: Live Steer promptly interrupting `proc_poll(wait_for_exit=true)` without killing `proc_N` or producing `[TOOL_OUTCOME_UNKNOWN]`, while keeping mutating tools un-torn;
//! - AC-4: Duplicate JSON key rejection, flag-like `argv[0]` guard, named spawn errors, interleaved schema-error governance, exploration-stall soft notice, and background test-run verification convergence;
//! - AC-5: `edit_file` pure CRLF<->LF external-change resilience while failing closed on real edits.

#[path = "../../engine/tests/common/mod.rs"]
mod common;

use common::*;
use corin::core::{App, CancelToken, Config};
use elfin_context::{
    ContextPlugin, ContextPolicy, ContextPolicyConfig, ContextView, DefaultContextPolicy,
};
use elfin_engine::policy::count_consecutive_identical_calls_with_meta;
use elfin_engine::{
    detect_convergence_signal, AgentEvent, AssistantMessage, CompactionStage, ContentBlock,
    ConvergenceToolMeta, EnginePlugin, Message, RunRequest, RunStatus, SteerRequest, StopReason,
    ToolResultMessage, Usage, UserContent, TOOL_OUTCOME_UNKNOWN_PREFIX,
};
use elfin_ir::{
    catalog, Api, CheckObservation, Context, Model, OpenAiCompat, ThinkingFormat,
    ToolExecutionRequest,
};
use elfin_provider::partial_json::parse_final_tool_args;
use elfin_provider::{
    ApiAdapter, OpenAiResponsesAdapter, ProviderPlugin, StreamOptions, TapeReplayTransport,
};
use elfin_tools::{ToolsPlugin, ToolsPluginConfig, ToolsService};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "elfin_ac_baseline_{tag}_{}_{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp workspace");
        Self(dir)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn text_of(out: &elfin_ir::ToolExecutionOutput) -> String {
    out.content
        .iter()
        .filter_map(|c| match c {
            UserContent::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn exec_req(name: &str, args: Value, sid: Option<&str>) -> ToolExecutionRequest {
    ToolExecutionRequest {
        scope: None,
        tool_call_id: format!("call_{name}_{}", TEMP_SEQ.fetch_add(1, Ordering::Relaxed)),
        name: name.to_string(),
        arguments: args,
        timeout_ms: None,
        session_id: sid.map(str::to_string),
        run_id: Some("run_baseline".to_string()),
    }
}

type ToolCallRow<'a> = (&'a str, &'a str, Value, Option<&'a str>, Option<&'a str>);

fn asst_tool_calls(calls: &[ToolCallRow<'_>]) -> Message {
    Message::Assistant(AssistantMessage {
        content: calls
            .iter()
            .map(
                |(id, name, args, raw_opt, parse_err)| ContentBlock::ToolCall {
                    id: (*id).to_string(),
                    name: (*name).to_string(),
                    arguments: args.clone(),
                    raw_arguments: raw_opt
                        .map(str::to_string)
                        .unwrap_or_else(|| args.to_string()),
                    parse_error: parse_err.map(str::to_string),
                    incomplete: false,
                },
            )
            .collect(),
        api: Api::OpenAiResponses,
        provider: "deepseek".to_string(),
        model: "deepseek-flash".to_string(),
        usage: Usage::default(),
        stop_reason: StopReason::ToolUse,
        error_message: None,
        response_id: None,
        timestamp: 100,
    })
}

fn tool_res(id: &str, name: &str, text: &str, is_error: bool) -> Message {
    Message::ToolResult(ToolResultMessage::new(
        id,
        name,
        vec![UserContent::text(text)],
        is_error,
        101,
    ))
}

// ============================================================================
// AC-1: iCode-aligned turn-boundary compaction, failed-ToolCall detox, and
//       DeepSeek openai-responses per-turn reasoning replay alignment
// ============================================================================

#[tokio::test]
async fn ac1a_turn_boundary_compaction_books_above_force_and_preserves_cache_below_force() {
    // 200K context window, 32K max_output -> iCode budgets:
    // margin = max(5000, ceil(5% * 200K)) = 10_000
    // trigger   = 200_000 - 32_000 - 10_000 = 158_000
    // force     = 7/8 * 158_000 = 138_250
    // satisfied = 6/8 * 158_000 = 118_500
    // target    = 5/8 * 158_000 = 98_750
    //
    // Run 1 ends at 70_000 (<= force) -> Run 2 MUST start 100% verbatim (zero KV-cache churn).
    // Run 2 ends at 142_000 (> force 138_250, < trigger 158_000) -> books turn-boundary pass.
    // Run 3 starts a new user turn -> MUST fire turn-boundary compaction BEFORE hitting trigger,
    // shrinking Run 1's bulky payloads while preserving Run 2's newest completed turn.
    let replay = Arc::new(TapeReplayTransport::new(vec![
        // Run 1: 3 bulky tool calls, finishes at 70_000 (<= force).
        openai_tool_calls_tape(
            &[("r1_c1", "big_read", r#"{"i":1}"#)],
            "tool_calls",
            25_000,
            100,
        ),
        openai_tool_calls_tape(
            &[("r1_c2", "big_read", r#"{"i":2}"#)],
            "tool_calls",
            45_000,
            100,
        ),
        openai_tool_calls_tape(
            &[("r1_c3", "big_read", r#"{"i":3}"#)],
            "tool_calls",
            60_000,
            100,
        ),
        openai_text_tape("Run 1 complete.", "stop", 70_000, 100),
        // Run 2: starts verbatim (no boundary booked after Run 1), adds 3 bulky reads, finishes at 142_000 (> force, < trigger).
        openai_tool_calls_tape(
            &[("r2_c1", "big_read", r#"{"i":4}"#)],
            "tool_calls",
            95_000,
            100,
        ),
        openai_tool_calls_tape(
            &[("r2_c2", "big_read", r#"{"i":5}"#)],
            "tool_calls",
            118_000,
            100,
        ),
        openai_tool_calls_tape(
            &[("r2_c3", "big_read", r#"{"i":6}"#)],
            "tool_calls",
            132_000,
            100,
        ),
        openai_text_tape(
            "Run 2 complete with NEWEST_TURN_FACT.",
            "stop",
            142_000,
            100,
        ),
        // Run 3: new user turn -> expects turn-boundary compaction BEFORE provider call!
        openai_text_tape("Run 3 complete.", "stop", 80_000, 50),
    ]));

    let tools_svc = Arc::new(MockToolsService {
        specs: vec![elfin_engine::ToolSpec::read_only_parallel(tool_def(
            "big_read",
        ))],
        list_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        exec: Arc::new(|req| {
            Box::pin(async move {
                let idx = req.arguments["i"].as_u64().unwrap_or(0);
                Ok(elfin_ir::ToolExecutionOutput::ok_text(format!(
                    "BULK_READ_{idx}_{}",
                    "X".repeat(48_000)
                )))
            })
        }),
    });

    let app = App::new();
    let mut pcfg = provider_cfg_oai();
    pcfg["models"]["m"]["context_window"] = json!(200_000);
    pcfg["models"]["m"]["max_tokens"] = json!(32_000);
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay.clone())),
        pcfg,
    )
    .await
    .unwrap();
    app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
        .await
        .unwrap();
    app.plugin(
        Arc::new(ContextPlugin::new()),
        json!({ "auto_summarize": false }),
    )
    .await
    .unwrap();
    let engine = mount_engine(&app, EnginePlugin::new(), allow_all_cfg()).await;

    // Run 1: finishes below force (70K <= 138.25K).
    let mut s1 = engine
        .run_stream(
            RunRequest::user_text("sess-boundary", "inspect part 1"),
            None,
        )
        .await
        .unwrap();
    let mut compacted_in_run1 = false;
    while let Some(ev) = s1.next().await {
        if matches!(ev.event, AgentEvent::ContextCompacted { .. }) {
            compacted_in_run1 = true;
        }
    }
    assert_eq!(s1.result().await.unwrap().status, RunStatus::Completed);
    assert!(!compacted_in_run1, "Run 1 stayed well below trigger");

    // Run 2: starts below force -> MUST stay verbatim (no compaction!), then ends at 142K (> force).
    let mut req2 = RunRequest::user_text("sess-boundary", "inspect part 2");
    req2.resume = true;
    let mut s2 = engine.run_stream(req2, None).await.unwrap();
    let mut compacted_in_run2 = false;
    while let Some(ev) = s2.next().await {
        if matches!(ev.event, AgentEvent::ContextCompacted { .. }) {
            compacted_in_run2 = true;
        }
    }
    assert_eq!(s2.result().await.unwrap().status, RunStatus::Completed);
    assert!(
        !compacted_in_run2,
        "Run 2 stayed below trigger (158K) and Run 1 ended below force (70K <= 138.25K), so KV cache must remain untouched"
    );

    // Run 3: starts a new user turn after Run 2 ended above force (142K > 138.25K) -> boundary compaction MUST fire!
    let mut req3 = RunRequest::user_text("sess-boundary", "now summarize next step");
    req3.resume = true;
    let mut s3 = engine.run_stream(req3, None).await.unwrap();
    let mut compacted_in_run3 = false;
    while let Some(ev) = s3.next().await {
        if matches!(ev.event, AgentEvent::ContextCompacted { .. }) {
            compacted_in_run3 = true;
        }
    }
    assert_eq!(s3.result().await.unwrap().status, RunStatus::Completed);
    assert!(
        compacted_in_run3,
        "AC-1 failed: Run 3 must execute a turn-boundary compaction pass after Run 2 ended above force line (142K > 138.25K)"
    );
    let captured = replay.captured_requests();
    let last_req = &captured.last().expect("run 3 request").2;
    assert!(
        last_req.contains("NEWEST_TURN_FACT"),
        "AC-1 failed: boundary pass must preserve newest completed turn verbatim"
    );
}

#[tokio::test]
async fn ac1b_compaction_detoxes_poisoned_failed_tool_call_arguments() {
    let policy = DefaultContextPolicy::new(ContextPolicyConfig {
        soft_prune_tokens: 1_500,
        hard_compact_tokens: 4_000,
        keep_recent_tool_results: 1,
        keep_recent_messages: 2,
        folded_result_min_bytes: 256,
        ..Default::default()
    });
    let app = App::new();
    let cancel = CancelToken::new();

    let poisoned_raw = r#"{"argv":["-B","-"],"command":"python","stdin":"print(1)","bogus_param_xyz":"POISON_ATTRACTOR"}"#;
    let msgs = vec![
        Message::user_text("run checks"),
        asst_tool_calls(&[(
            "bad_1",
            "shell",
            json!({"argv":["-B","-"],"command":"python","stdin":"print(1)","bogus_param_xyz":"POISON_ATTRACTOR"}),
            Some(poisoned_raw),
            None,
        )]),
        tool_res(
            "bad_1",
            "shell",
            "invalid shell arguments: unknown field `bogus_param_xyz`, expected one of `command`, `argv`",
            true,
        ),
        asst_tool_calls(&[("ok_1", "read_file", json!({"path":"src/a.rs"}), None, None)]),
        tool_res("ok_1", "read_file", &"L".repeat(8_000), false),
        asst_tool_calls(&[("ok_2", "read_file", json!({"path":"src/b.rs"}), None, None)]),
        tool_res("ok_2", "read_file", "small recent output", false),
    ];

    let prepared = policy
        .prepare_context(ContextView {
            session_id: "s-detox",
            run_id: "r-detox",
            turn: 3,
            model_alias: Some("m"),
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: Some("sys"),
            messages: &msgs,
            compaction_checkpoint: None,
            tools: &[],
            tool_choice: None,
            compaction_level: 0,
            usage_checkpoint: None,
            strip_images: false,
            strip_reasoning: false,
            live_wire_profile: None,
            checkpoint_overlay: None,
            boundary_compaction: false,
            ctx: &app.root,
            cancel: &cancel,
        })
        .await
        .expect("prepare");

    assert_ne!(prepared.decision.stage, CompactionStage::None);
    let serialized = serde_json::to_string(&prepared.context.messages).unwrap();
    assert!(
        !serialized.contains("POISON_ATTRACTOR"),
        "AC-1 failed: compacted/pruned projection still replays poisoned failed ToolCall raw_arguments: {serialized}"
    );
}

#[test]
fn ac1c_deepseek_responses_catalog_and_prior_turn_reasoning_omission() {
    // 1. OpenAiResponsesAdapter must omit prior-turn Thinking for ReasoningContent models
    //    while preserving active-turn Thinking (required by DeepSeek API) AND preserving
    //    cross-turn encrypted Thinking for official OpenAI models.
    let ds_compat = OpenAiCompat {
        supports_store: false,
        supports_developer_role: false,
        supports_strict_tools: false,
        supports_image_input: false,
        thinking_format: ThinkingFormat::ReasoningContent,
        ..OpenAiCompat::default()
    };
    let mut ds_model = Model::openai_responses("deepseek-flash", "https://api.deepseek.com/v1");
    ds_model.provider = "deepseek".to_string();
    ds_model.reasoning = true;
    ds_model.compat = Some(ds_compat);

    let ctx = Context {
        system_prompt: Some("sys".to_string()),
        messages: vec![
            Message::user_text("Turn 1 question"),
            Message::Assistant(AssistantMessage {
                content: vec![
                    ContentBlock::Thinking {
                        thinking: "PRIOR_TURN_REASONING_SHOULD_BE_OMITTED".to_string(),
                        signature: Some("11111111-1111-1111-1111-111111111111-0".to_string()),
                        item_id: Some("rs_prior".to_string()),
                        is_summary: false,
                    },
                    ContentBlock::Text {
                        text: "Turn 1 answer".to_string(),
                        phase: None,
                        item_id: None,
                        is_refusal: false,
                    },
                ],
                api: Api::OpenAiResponses,
                provider: "deepseek".to_string(),
                model: "deepseek-flash".to_string(),
                usage: Usage::default(),
                stop_reason: StopReason::Stop,
                error_message: None,
                response_id: None,
                timestamp: 1,
            }),
            Message::user_text("Turn 2 question"),
            Message::Assistant(AssistantMessage {
                content: vec![
                    ContentBlock::Thinking {
                        thinking: "ACTIVE_TURN_REASONING_MUST_REMAIN".to_string(),
                        signature: Some("22222222-2222-2222-2222-222222222222-0".to_string()),
                        item_id: Some("rs_active".to_string()),
                        is_summary: false,
                    },
                    ContentBlock::ToolCall {
                        id: "call_1".to_string(),
                        name: "ping".to_string(),
                        arguments: json!({}),
                        raw_arguments: "{}".to_string(),
                        parse_error: None,
                        incomplete: false,
                    },
                ],
                api: Api::OpenAiResponses,
                provider: "deepseek".to_string(),
                model: "deepseek-flash".to_string(),
                usage: Usage::default(),
                stop_reason: StopReason::ToolUse,
                error_message: None,
                response_id: None,
                timestamp: 2,
            }),
            tool_res("call_1", "ping", "pong", false),
        ],
        tools: vec![],
        tool_choice: None,
    };

    let adapter = OpenAiResponsesAdapter;
    let built_ds = adapter
        .build_request(&ds_model, &ctx, &StreamOptions::default(), None)
        .expect("build deepseek responses request");
    let ds_body = built_ds.payload.to_string();
    assert!(
        !ds_body.contains("PRIOR_TURN_REASONING_SHOULD_BE_OMITTED"),
        "AC-1 failed: DeepSeek openai-responses must omit prior-turn reasoning items: {ds_body}"
    );
    assert!(
        ds_body.contains("ACTIVE_TURN_REASONING_MUST_REMAIN"),
        "AC-1 failed: DeepSeek openai-responses must preserve active-turn reasoning items: {ds_body}"
    );

    // Negative control: official OpenAI model preserves same-model cross-turn encrypted reasoning.
    let mut oai_model = Model::openai_responses("gpt-5", "https://api.openai.com/v1");
    oai_model.reasoning = true;
    oai_model.compat = Some(OpenAiCompat::default());
    let mut oai_ctx = ctx.clone();
    for msg in &mut oai_ctx.messages {
        if let Message::Assistant(asst) = msg {
            asst.provider = "openai".to_string();
            asst.model = "gpt-5".to_string();
        }
    }
    let built_oai = adapter
        .build_request(&oai_model, &oai_ctx, &StreamOptions::default(), None)
        .expect("build openai responses request");
    let oai_body = built_oai.payload.to_string();
    assert!(
        oai_body.contains("11111111-1111-1111-1111-111111111111-0"),
        "Negative control failed: OpenAI official Responses must keep cross-turn encrypted reasoning: {oai_body}"
    );

    // 2. Catalog must explicitly declare DeepSeek openai-responses compat profile.
    let spec = catalog::lookup_provider_preset("deepseek").expect("deepseek preset");
    let ds_compat_val = spec
        .compat_by_api
        .get("openai-responses")
        .expect("AC-1 failed: deepseek must define compat_by_api[\"openai-responses\"]");
    let cat_compat: OpenAiCompat =
        serde_json::from_value(ds_compat_val.clone()).expect("valid OpenAiCompat");
    assert_eq!(cat_compat.thinking_format, ThinkingFormat::ReasoningContent);
    assert!(cat_compat.supports_store);
    assert!(!cat_compat.supports_strict_tools);
    assert!(!cat_compat.supports_strict_tools);
}

// ============================================================================
// AC-2: Foreground shell timeout auto-promotes to background proc_N
// ============================================================================

#[tokio::test]
async fn ac2_shell_timeout_auto_promotes_to_bg_proc_and_falls_back_when_full() {
    let ws = TempDirGuard::new("ac2_shell_handoff");
    let svc = ToolsService::new(
        ToolsPluginConfig::default()
            .with_workspace_root(ws.path().to_string_lossy())
            .with_shell(true),
    )
    .expect("tools service");

    let sid = Some("sess-ac2");
    let script = r#"import sys, time, pathlib
print("BEFORE_HANDOFF", flush=True)
time.sleep(4.0)
pathlib.Path("completed_in_bg.txt").write_text("OK", encoding="utf-8")
print("AFTER_HANDOFF", flush=True)
"#;

    let t0 = Instant::now();
    let handoff = svc
        .execute(
            exec_req(
                "shell",
                json!({
                    "command": "python",
                    "argv": ["-B", "-"],
                    "stdin": script,
                    "timeout_ms": 2000
                }),
                sid,
            ),
            CancelToken::new(),
        )
        .await;
    let handoff_text = text_of(&handoff);
    assert!(
        t0.elapsed() < Duration::from_secs(6),
        "handoff must return promptly on timeout, took {:?}",
        t0.elapsed()
    );
    assert!(
        !handoff.is_error,
        "AC-2 failed: foreground shell timeout must auto-promote to background with is_error=false, got: {handoff_text}"
    );
    let meta = handoff.metadata.as_ref().expect("background metadata");
    assert_eq!(
        meta["kind"].as_str(),
        Some("background_process"),
        "AC-2 failed: expected background_process metadata, got: {meta}"
    );
    assert_eq!(meta["running"].as_bool(), Some(true));
    let proc_id = meta["proc_id"]
        .as_str()
        .expect("proc_id on auto-promoted shell")
        .to_string();
    assert!(
        handoff_text.contains(&proc_id) && handoff_text.contains("BEFORE_HANDOFF"),
        "AC-2 failed: handoff text must include proc_id and partial pre-handoff stdout: {handoff_text}"
    );

    // Seamless continuation via proc_poll(wait_for_exit=true): completes without killing or duplicating pre-handoff output.
    let polled = svc
        .execute(
            exec_req(
                "proc_poll",
                json!({ "proc_id": proc_id, "wait_for_exit": true, "wait_ms": 10000 }),
                sid,
            ),
            CancelToken::new(),
        )
        .await;
    let poll_text = text_of(&polled);
    assert!(!polled.is_error, "proc_poll failed: {poll_text}");
    assert_eq!(
        polled.metadata.as_ref().unwrap()["exit_code"].as_i64(),
        Some(0),
        "AC-2 failed: auto-promoted process must finish cleanly: {poll_text}"
    );
    assert!(
        poll_text.contains("AFTER_HANDOFF"),
        "AC-2 failed: missing post-handoff output: {poll_text}"
    );
    assert!(
        !poll_text.contains("BEFORE_HANDOFF"),
        "AC-2 failed: pre-handoff output must not be duplicated by proc_poll: {poll_text}"
    );
    assert_eq!(
        std::fs::read_to_string(ws.path().join("completed_in_bg.txt")).unwrap_or_default(),
        "OK",
        "AC-2 failed: in-flight side effect must complete undisturbed in background"
    );

    // Fallback when all 8 session background slots are occupied: kill on timeout cleanly with is_error=true.
    let mut filler_ids = Vec::new();
    for _ in 0..8 {
        let started = svc
            .execute(
                exec_req(
                    "proc_start",
                    json!({
                        "command": "python",
                        "argv": ["-B", "-c", "import time; time.sleep(30)"]
                    }),
                    sid,
                ),
                CancelToken::new(),
            )
            .await;
        assert!(
            !started.is_error,
            "filler start failed: {}",
            text_of(&started)
        );
        filler_ids.push(
            started.metadata.as_ref().unwrap()["proc_id"]
                .as_str()
                .unwrap()
                .to_string(),
        );
    }

    let overflow_timeout = svc
        .execute(
            exec_req(
                "shell",
                json!({
                    "command": "python",
                    "argv": ["-B", "-c", "import time; time.sleep(30)"],
                    "timeout_ms": 150
                }),
                sid,
            ),
            CancelToken::new(),
        )
        .await;
    assert!(
        overflow_timeout.is_error,
        "AC-2 fallback failed: when background slots are full, timeout must kill and return is_error=true"
    );

    // Cleanup filler background processes.
    for pid in filler_ids {
        let _ = svc
            .execute(
                exec_req("proc_kill", json!({ "proc_id": pid }), sid),
                CancelToken::new(),
            )
            .await;
    }
}

// ============================================================================
// AC-3: Live Steer promptly interrupts proc_poll(wait_for_exit=true)
//       without [TOOL_OUTCOME_UNKNOWN] and without killing proc_N
// ============================================================================

#[tokio::test]
async fn ac3_live_steer_interrupts_proc_poll_promptly_and_keeps_bg_proc_alive() {
    let ws = TempDirGuard::new("ac3_steer_proc_poll");
    let tools_cfg = ToolsPluginConfig::default()
        .with_workspace_root(ws.path().to_string_lossy())
        .with_shell(true);

    // End-to-end engine run:
    // Turn 1: start slow background proc_1 (writes sentinel at 0.8s, sleeps 5.0s total).
    // Turn 2: call proc_poll(proc_id="proc_1", wait_for_exit=true, wait_ms=8000).
    // While proc_poll is waiting, send Live Steer -> must wake in < 1.5s (not 5s!),
    // return clean non-error result (NO TOOL_OUTCOME_UNKNOWN), deliver steer on Turn 3,
    // and leave proc_1 alive to write its sentinel file.
    let bg_py = r#"import time, pathlib; time.sleep(0.8); pathlib.Path("alive_after_steer.txt").write_text("ALIVE", encoding="utf-8"); time.sleep(4.2)"#;
    let start_args = json!({
        "command": "python",
        "argv": ["-B", "-c", bg_py]
    })
    .to_string();
    let poll_args = json!({
        "proc_id": "proc_1",
        "wait_for_exit": true,
        "wait_ms": 8000
    })
    .to_string();

    let replay = Arc::new(TapeReplayTransport::new(vec![
        openai_tool_calls_tape(&[("c1", "proc_start", &start_args)], "tool_calls", 10, 5),
        openai_tool_calls_tape(&[("c2", "proc_poll", &poll_args)], "tool_calls", 20, 5),
        openai_text_tape("Acknowledged steer immediately.", "stop", 30, 10),
    ]));

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay.clone())),
        provider_cfg_oai(),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(ToolsPlugin::new()),
        serde_json::to_value(&tools_cfg).unwrap(),
    )
    .await
    .unwrap();
    let engine = mount_engine(&app, EnginePlugin::new(), allow_all_cfg()).await;

    let mut stream = engine
        .run_stream(RunRequest::user_text("sess-ac3", "start and wait"), None)
        .await
        .unwrap();

    let mut steer_sent_at: Option<Instant> = None;
    let mut poll_finished_at: Option<Instant> = None;
    let mut poll_result_text = String::new();
    let mut poll_is_error = false;

    let engine_for_steer = Arc::clone(&engine);
    while let Some(ev) = stream.next().await {
        match ev.event {
            AgentEvent::ToolCallStarted { ref name, .. } if name == "proc_poll" => {
                // Inject Live Steer 120ms after proc_poll enters its 8s wait.
                let eng = Arc::clone(&engine_for_steer);
                steer_sent_at = Some(Instant::now() + Duration::from_millis(120));
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    let _ = eng.steer(SteerRequest::user_text(
                        "sess-ac3",
                        "Hey! Stop waiting and reply now.",
                    ));
                });
            }
            AgentEvent::ToolCallFinished { ref result, .. } if result.tool_name == "proc_poll" => {
                poll_finished_at = Some(Instant::now());
                poll_is_error = result.is_error;
                poll_result_text = result
                    .content
                    .iter()
                    .filter_map(|c| match c {
                        UserContent::Text { text } => Some(text.as_str()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
            }
            _ => {}
        }
    }

    let res = stream.result().await.unwrap();
    assert_eq!(res.status, RunStatus::Completed);
    let sent = steer_sent_at.expect("steer must have been scheduled");
    let finished = poll_finished_at.expect("proc_poll must have finished");
    let wake_latency = finished.saturating_duration_since(sent);
    assert!(
        wake_latency < Duration::from_millis(1_500),
        "AC-3 failed: Live Steer took {:?} to interrupt 8s proc_poll wait (expected < 1.5s)",
        wake_latency
    );
    assert!(
        !poll_is_error,
        "AC-3 failed: steer-interrupted proc_poll must NOT be marked is_error: {poll_result_text}"
    );
    assert!(
        !poll_result_text.contains(TOOL_OUTCOME_UNKNOWN_PREFIX),
        "AC-3 failed: steer-interrupted proc_poll must never emit TOOL_OUTCOME_UNKNOWN: {poll_result_text}"
    );
    let captured = replay.captured_requests();
    assert_eq!(captured.len(), 3);
    assert!(
        captured[2].2.contains("Hey! Stop waiting and reply now."),
        "AC-3 failed: Turn 3 must receive the steer message immediately"
    );

    // Wait briefly to confirm proc_1 was NOT killed when proc_poll was steer-interrupted.
    let sentinel = ws.path().join("alive_after_steer.txt");
    let deadline = Instant::now() + Duration::from_secs(4);
    while !sentinel.exists() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        std::fs::read_to_string(&sentinel).unwrap_or_default(),
        "ALIVE",
        "AC-3 failed: interrupting proc_poll must leave background proc_1 running"
    );

    // Verify proc_poll schema wait_ms maximum is aligned with max_shell_timeout_ms (180_000, not 300_000).
    let check_svc = ToolsService::new(tools_cfg.clone()).expect("tools");
    let poll_spec = check_svc
        .list()
        .into_iter()
        .find(|s| s.definition.name == "proc_poll")
        .expect("proc_poll spec");
    let max_wait = poll_spec.definition.parameters["properties"]["wait_ms"]["maximum"]
        .as_u64()
        .unwrap_or(u64::MAX);
    assert!(
        max_wait <= tools_cfg.max_shell_timeout_ms,
        "AC-3 failed: proc_poll wait_ms maximum ({max_wait}) exceeds max_shell_timeout_ms ({})",
        tools_cfg.max_shell_timeout_ms
    );
}

// ============================================================================
// AC-4: Duplicate JSON keys, flag-like argv[0], interleaved schema errors,
//       exploration-stall soft notice, and background test convergence
// ============================================================================

#[tokio::test]
async fn ac4a_duplicate_json_keys_and_flag_argv_diagnostics() {
    // 1. Generic duplicate JSON key detection across any tool payload.
    let (_, dup_top) =
        parse_final_tool_args(r#"{"argv":["-B","-"],"stdin":"python","stdin":"print(1)"}"#);
    assert!(
        dup_top
            .as_deref()
            .is_some_and(|e| e.to_ascii_lowercase().contains("duplicate") && e.contains("stdin")),
        "AC-4 failed: top-level duplicate JSON key must produce parse_error naming key, got: {dup_top:?}"
    );

    let (_, dup_nested) =
        parse_final_tool_args(r#"{"command":"echo","env":{"FOO":"1","FOO":"2"}}"#);
    assert!(
        dup_nested
            .as_deref()
            .is_some_and(|e| e.to_ascii_lowercase().contains("duplicate") && e.contains("FOO")),
        "AC-4 failed: nested duplicate JSON key must produce parse_error naming key, got: {dup_nested:?}"
    );

    // Negative case: identical key names in sibling objects are valid JSON.
    let (_, valid_nested) = parse_final_tool_args(r#"{"a":{"x":1},"b":{"x":2}}"#);
    assert!(
        valid_nested.is_none(),
        "Negative control failed: sibling objects with same key name must be valid: {valid_nested:?}"
    );

    // 2. Shell must NEVER promote flag-like argv[0] (`-B`) into an executable and must name failed exe.
    let ws = TempDirGuard::new("ac4a_shell_flags");
    let svc = ToolsService::new(
        ToolsPluginConfig::default()
            .with_workspace_root(ws.path().to_string_lossy())
            .with_shell(true),
    )
    .expect("tools");

    let missing_cmd_flag = svc
        .execute(
            exec_req(
                "shell",
                json!({ "argv": ["-B", "-"], "stdin": "print(1)" }),
                None,
            ),
            CancelToken::new(),
        )
        .await;
    assert!(missing_cmd_flag.is_error);
    let flag_txt = text_of(&missing_cmd_flag);
    assert!(
        flag_txt.contains("command") && flag_txt.contains("-B") && !flag_txt.contains("failed to spawn"),
        "AC-4 failed: missing command with flag argv[0] must fail validation clearly (not spawn '-B'), got: {flag_txt}"
    );

    let bad_exe = svc
        .execute(
            exec_req(
                "shell",
                json!({ "command": "nonexistent_elfin_probe_bin_999", "argv": [] }),
                None,
            ),
            CancelToken::new(),
        )
        .await;
    assert!(bad_exe.is_error);
    let bad_txt = text_of(&bad_exe);
    assert!(
        bad_txt.contains("nonexistent_elfin_probe_bin_999"),
        "AC-4 failed: spawn failure must name the executable that failed: {bad_txt}"
    );
}

#[tokio::test]
async fn ac4b_interleaved_schema_errors_exploration_stall_and_bg_test_checks() {
    // 1. Interleaved schema/argument errors (ERR -> OK -> ERR -> OK -> ERR -> OK) MUST be caught.
    let mut interleaved = vec![Message::user_text("submit PR")];
    for i in 0..4 {
        let bad_id = format!("bad_{i}");
        let ok_id = format!("ok_{i}");
        interleaved.push(asst_tool_calls(&[(
            &bad_id,
            "shell",
            json!({"command": "python", "argv": ["-B", "-"], "extra_field_x": ""}),
            None,
            None,
        )]));
        interleaved.push(tool_res(
            &bad_id,
            "shell",
            "invalid shell arguments: unknown field `extra_field_x`, expected one of `command`, `argv`",
            true,
        ));
        interleaved.push(asst_tool_calls(&[(
            &ok_id,
            "shell",
            json!({"command": "git", "argv": ["status", &format!("--step={i}")]}),
            None,
            None,
        )]));
        interleaved.push(tool_res(&ok_id, "shell", "On branch main", false));
    }
    let streak = count_consecutive_identical_calls_with_meta(
        &interleaved,
        "next_bad",
        "shell",
        &json!({"command": "python", "argv": ["-B", "-"], "extra_field_x": ""}),
        |_| false,
    );
    assert!(
        streak >= 3,
        "AC-4 failed: interleaved repeated schema errors must not be reset to 0 by intervening OK calls (got streak={streak})"
    );

    // Negative control: normal TDD (edit -> test fail -> edit -> test pass -> edit -> different test fail) must NOT trigger.
    let tdd_history = vec![
        Message::user_text("fix bug"),
        asst_tool_calls(&[("e1", "edit_file", json!({"path":"src/a.rs"}), None, None)]),
        tool_res("e1", "edit_file", "ok", false),
        asst_tool_calls(&[("t1", "shell", json!({"command":"pytest"}), None, None)]),
        tool_res(
            "t1",
            "shell",
            "FAILED test_one: AssertionError 1 != 2",
            true,
        ),
        asst_tool_calls(&[("e2", "edit_file", json!({"path":"src/a.rs"}), None, None)]),
        tool_res("e2", "edit_file", "ok", false),
        asst_tool_calls(&[("t2", "shell", json!({"command":"pytest"}), None, None)]),
        tool_res("t2", "shell", "1 passed in 0.1s", false),
        asst_tool_calls(&[("e3", "edit_file", json!({"path":"src/b.rs"}), None, None)]),
        tool_res("e3", "edit_file", "ok", false),
        asst_tool_calls(&[("t3", "shell", json!({"command":"pytest"}), None, None)]),
        tool_res("t3", "shell", "FAILED test_two: ValueError", true),
    ];
    let tdd_streak = count_consecutive_identical_calls_with_meta(
        &tdd_history,
        "next_t",
        "shell",
        &json!({"command":"pytest"}),
        |_| false,
    );
    assert!(
        tdd_streak < 3,
        "Negative control failed: normal TDD cycle must stay below threshold (got {tdd_streak})"
    );

    // 2. Non-mutating exploration stall soft notice (>=25 calls without workspace mutation).
    let mut explore = vec![Message::user_text("implement feature")];
    for i in 0..26 {
        let cid = format!("r_{i}");
        explore.push(asst_tool_calls(&[(
            &cid,
            "read_file",
            json!({"path": format!("src/mod_{i}.rs")}),
            None,
            None,
        )]));
        explore.push(tool_res(&cid, "read_file", "fn stub() {}", false));
    }
    let stall_sig = detect_convergence_signal(&explore, |name| match name {
        "read_file" => ConvergenceToolMeta::read_only_tool(),
        "edit_file" => ConvergenceToolMeta::workspace_mutation(),
        _ => ConvergenceToolMeta::open_world_exec(),
    });
    assert!(
        stall_sig
            .as_ref()
            .is_some_and(|s| s.message.contains("exploration_stall")),
        "AC-4 failed: >=25 non-mutating exploration calls without mutation must emit soft exploration_stall notice, got: {stall_sig:?}"
    );

    // Negative control: 12 distinct reads must NOT trigger stall notice.
    let short_sig =
        detect_convergence_signal(&explore[..25], |_| ConvergenceToolMeta::read_only_tool());
    assert!(
        short_sig.is_none(),
        "Negative control failed: 12 distinct reads should not trigger exploration_stall: {short_sig:?}"
    );

    // 3. Exited background test process (`proc_poll`) must classify passing test signal as Reported.
    let ws = TempDirGuard::new("ac4b_bg_check");
    let svc = ToolsService::new(
        ToolsPluginConfig::default()
            .with_workspace_root(ws.path().to_string_lossy())
            .with_shell(true),
    )
    .expect("tools");
    let started = svc
        .execute(
            exec_req(
                "proc_start",
                json!({
                    "command": "python",
                    "argv": ["-B", "-c", "print('12 passed in 0.25s')"]
                }),
                Some("s-bgcheck"),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(!started.is_error);
    let pid = started.metadata.as_ref().unwrap()["proc_id"]
        .as_str()
        .unwrap()
        .to_string();
    let polled = svc
        .execute(
            exec_req(
                "proc_poll",
                json!({ "proc_id": pid, "wait_for_exit": true, "wait_ms": 5000 }),
                Some("s-bgcheck"),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(!polled.is_error);
    assert_eq!(
        polled.check_observation(),
        Some(CheckObservation::Reported),
        "AC-4 failed: cleanly exited direct proc_poll with passing test summary must classify as CheckObservation::Reported, got: {:?}",
        polled.check_observation()
    );
}

// ============================================================================
// AC-5: edit_file pure CRLF<->LF resilience vs real external modification
// ============================================================================

#[tokio::test]
async fn ac5_edit_file_tolerates_pure_eol_flip_and_blocks_real_external_change() {
    let ws = TempDirGuard::new("ac5_eol");
    let file_path = ws.path().join("sample.py");
    std::fs::write(&file_path, "def alpha():\n    return 1\n").unwrap();

    let svc = ToolsService::new(
        ToolsPluginConfig::default()
            .with_workspace_root(ws.path().to_string_lossy())
            .with_write(true),
    )
    .expect("tools");
    let sid = Some("sess-ac5");

    let read_out = svc
        .execute(
            exec_req("read_file", json!({ "path": "sample.py" }), sid),
            CancelToken::new(),
        )
        .await;
    assert!(!read_out.is_error);

    // Pure CRLF rewrite (e.g. Windows git core.autocrlf) without changing any logical text.
    std::fs::write(&file_path, "def alpha():\r\n    return 1\r\n").unwrap();

    let edited = svc
        .execute(
            exec_req(
                "edit_file",
                json!({
                    "path": "sample.py",
                    "old_text": "return 1",
                    "new_text": "return 2"
                }),
                sid,
            ),
            CancelToken::new(),
        )
        .await;
    assert!(
        !edited.is_error,
        "AC-5 failed: pure CRLF<->LF flip must not falsely fail edit_file, got: {}",
        text_of(&edited)
    );
    assert!(std::fs::read_to_string(&file_path)
        .unwrap()
        .contains("return 2"));

    // Real external content modification MUST STILL fail closed.
    std::fs::write(&file_path, "def alpha():\r\n    return 999\r\n").unwrap();
    let conflict = svc
        .execute(
            exec_req(
                "edit_file",
                json!({
                    "path": "sample.py",
                    "old_text": "return 2",
                    "new_text": "return 3"
                }),
                sid,
            ),
            CancelToken::new(),
        )
        .await;
    assert!(
        conflict.is_error && text_of(&conflict).contains("modified externally"),
        "AC-5 negative control failed: genuine external edit must still fail closed, got: {}",
        text_of(&conflict)
    );
}

// ============================================================================
// Adversarial Review Hardening Regressions (P0/P1/P2 Class-Level Guards)
// ============================================================================

#[tokio::test]
async fn review_p0_shell_never_promotes_under_one_shot_unconfined_or_tight_caller_deadline() {
    let ws = TempDirGuard::new("p0_shell_boundaries");
    let mut cfg = ToolsPluginConfig::default()
        .with_workspace_root(ws.path().to_string_lossy())
        .with_shell(true);
    cfg.default_shell_timeout_ms = 200;
    cfg.max_shell_timeout_ms = 5_000;
    let svc = ToolsService::new(cfg).expect("tools");

    let sleep_cmd = if cfg!(windows) {
        "ping -n 6 127.0.0.1 >nul"
    } else {
        "sleep 5"
    };

    // 1. One-shot unconfined grant MUST NOT escape its single authorized tool call into `proc_N`.
    let sid_unconfined = "sess-p0-unconfined";
    let run_id = "run-p0-unconfined";
    let call_id = "call-unconfined-1";
    svc.authorize_one_shot_unconfined(
        sid_unconfined.to_string(),
        run_id.to_string(),
        call_id.to_string(),
        "shell".to_string(),
    );
    let unconfined_out = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: call_id.to_string(),
                name: "shell".to_string(),
                arguments: json!({ "command": sleep_cmd, "timeout_ms": 150 }),
                timeout_ms: None,
                session_id: Some(sid_unconfined.to_string()),
                run_id: Some(run_id.to_string()),
            },
            CancelToken::new(),
        )
        .await;
    assert!(
        unconfined_out.is_error,
        "one_shot_unconfined shell must terminate on timeout rather than promoting to background: {}",
        text_of(&unconfined_out)
    );
    assert!(
        matches!(
            elfin_ir::ToolResultDetails::from_metadata(unconfined_out.metadata.as_ref()),
            Some(elfin_ir::ToolResultDetails::Shell {
                timed_out: true,
                ..
            })
        ),
        "expected Shell(timed_out=true) for one_shot_unconfined, got: {:?}",
        unconfined_out.metadata
    );
    assert!(
        !svc.has_running_background_processes(),
        "one_shot_unconfined timeout must NOT leave a running background process"
    );

    // 2. Tight outer caller deadline (`request_timeout_ms` < shell wait budget, e.g. wall-time)
    //    MUST terminate the process tree cleanly rather than promoting to background.
    let tight_req_out = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "call-tight-req".to_string(),
                name: "shell".to_string(),
                arguments: json!({ "command": sleep_cmd, "timeout_ms": 4_000 }),
                timeout_ms: Some(150),
                session_id: Some("sess-p0-tight".to_string()),
                run_id: Some("run-p0-tight".to_string()),
            },
            CancelToken::new(),
        )
        .await;
    assert!(
        tight_req_out.is_error,
        "tight caller request_timeout_ms must terminate child rather than promoting: {}",
        text_of(&tight_req_out)
    );
    assert!(
        matches!(
            elfin_ir::ToolResultDetails::from_metadata(tight_req_out.metadata.as_ref()),
            Some(elfin_ir::ToolResultDetails::Shell {
                timed_out: true,
                ..
            })
        ),
        "expected Shell(timed_out=true) under tight caller deadline, got: {:?}",
        tight_req_out.metadata
    );
    assert!(
        !svc.has_running_background_processes(),
        "tight caller deadline must NOT leave a running background process"
    );
}

#[tokio::test]
async fn review_p1_compaction_detox_preserves_legitimate_shell_test_stdout_mentioning_unknown_field(
) {
    let policy = DefaultContextPolicy::new(ContextPolicyConfig {
        soft_prune_tokens: 1_500,
        hard_compact_tokens: 4_000,
        keep_recent_tool_results: 1,
        keep_recent_messages: 2,
        folded_result_min_bytes: 256,
        ..Default::default()
    });
    let app = App::new();
    let cancel = CancelToken::new();

    let legit_cmd_raw = r#"{"command":"cargo","argv":["test","--test","UNIQUE_TEST_MARKER_KEEP"]}"#;
    let msgs = vec![
        Message::user_text("run tests"),
        asst_tool_calls(&[(
            "test_1",
            "shell",
            json!({"command":"cargo","argv":["test","--test","UNIQUE_TEST_MARKER_KEEP"]}),
            Some(legit_cmd_raw),
            None,
        )]),
        tool_res(
            "test_1",
            "shell",
            "exit_code: 1\nexit_scope: process\n--- stdout ---\ntest parse_cfg FAILED: unknown field `bogus`, expected `name`",
            true,
        ),
        asst_tool_calls(&[("ok_1", "read_file", json!({"path":"src/a.rs"}), None, None)]),
        tool_res("ok_1", "read_file", &"L".repeat(8_000), false),
        asst_tool_calls(&[("ok_2", "read_file", json!({"path":"src/b.rs"}), None, None)]),
        tool_res("ok_2", "read_file", "recent", false),
    ];

    let prepared = policy
        .prepare_context(ContextView {
            session_id: "s-keep-shell",
            run_id: "r-keep-shell",
            turn: 3,
            model_alias: Some("m"),
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: Some("sys"),
            messages: &msgs,
            compaction_checkpoint: None,
            tools: &[],
            tool_choice: None,
            compaction_level: 0,
            usage_checkpoint: None,
            strip_images: false,
            strip_reasoning: false,
            live_wire_profile: None,
            checkpoint_overlay: None,
            boundary_compaction: false,
            ctx: &app.root,
            cancel: &cancel,
        })
        .await
        .expect("prepare");
    assert_ne!(prepared.decision.stage, CompactionStage::None);
    let serialized = serde_json::to_string(&prepared.context.messages).unwrap();
    assert!(
        serialized.contains("UNIQUE_TEST_MARKER_KEEP"),
        "legitimate shell call whose test stdout mentioned `unknown field` must NOT be detoxed: {serialized}"
    );
}

#[tokio::test]
async fn review_p1_steer_race_preserves_real_proc_poll_business_error_and_metadata() {
    use elfin_ir::{ToolExecutionOutput, ToolResultDetails};
    use tokio::sync::Notify;

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let entered_exec = Arc::clone(&entered);
    let release_exec = Arc::clone(&release);
    let tools_svc = Arc::new(MockToolsService {
        specs: vec![
            elfin_engine::ToolSpec::read_only_parallel(tool_def("proc_poll"))
                .with_steer_interruptible(true),
        ],
        list_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        exec: Arc::new(move |_req| {
            let entered = Arc::clone(&entered_exec);
            let release = Arc::clone(&release_exec);
            Box::pin(async move {
                entered.notify_one();
                release.notified().await;
                // Even though steer cancelled concurrently, the tool finished with a REAL business
                // error (`disk_cap_exceeded: true`, `running: false`), NOT a cancellation!
                Ok(ToolExecutionOutput::err_text(
                    "background process `proc_1` killed: disk cap exceeded",
                )
                .with_details(&ToolResultDetails::BackgroundProcess {
                    proc_id: "proc_1".into(),
                    running: false,
                    killed: true,
                    was_running: Some(true),
                    exit_code: None,
                    duration_ms: Some(50),
                    cwd: None,
                    shell_program: Some("direct".into()),
                    command_preview: Some("spam".into()),
                    stdout_bytes: Some(0),
                    stderr_bytes: Some(0),
                    has_more_output: false,
                    truncated: false,
                    disk_cap_exceeded: true,
                    test_signal: None,
                    promoted_from_shell: false,
                }))
            })
        }),
    });

    let provider_transport = Arc::new(TapeReplayTransport::new(vec![
        openai_tool_calls_tape(
            &[("poll_1", "proc_poll", r#"{"proc_id":"proc_1"}"#)],
            "tool_calls",
            20,
            10,
        ),
        openai_text_tape("Noted that proc_1 hit disk cap.", "stop", 30, 10),
    ]));
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(provider_transport)),
        provider_cfg_oai(),
    )
    .await
    .expect("provider");
    app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
        .await
        .expect("tools");
    let mut eng_cfg = allow_all_cfg();
    eng_cfg["cancel_grace_ms"] = json!(500);
    let eng = mount_engine(&app, EnginePlugin::new(), eng_cfg).await;
    let sid = "sess-steer-race";
    let mut events = eng
        .run_stream(RunRequest::user_text(sid, "poll proc_1"), None)
        .await
        .expect("run");

    let eng_steer = Arc::clone(&eng);
    tokio::spawn(async move {
        entered.notified().await;
        eng_steer
            .steer(SteerRequest::user_text(sid, "hey stop waiting"))
            .expect("steer");
        tokio::time::sleep(Duration::from_millis(20)).await;
        release.notify_one();
    });

    let mut finished_events = Vec::new();
    while let Some(env) = events.next().await {
        if let AgentEvent::ToolCallFinished {
            result, metadata, ..
        } = env.event
        {
            finished_events.push((result, metadata));
        }
    }
    let res = events.result().await.expect("result");
    assert_eq!(res.status, RunStatus::Completed);
    assert_eq!(finished_events.len(), 1);
    let (tr, meta) = &finished_events[0];
    assert!(
        tr.is_error,
        "real disk_cap_exceeded business error must NOT be swallowed into fake non-error steer notice"
    );
    let body = tr.all_text_blocks().collect::<Vec<_>>().join("\n");
    assert!(
        body.contains("disk cap exceeded") && !body.contains("remains running"),
        "expected real error preserved without lying process remains running, got: {body}"
    );
    assert!(
        matches!(
            ToolResultDetails::from_metadata(meta.as_ref()),
            Some(ToolResultDetails::BackgroundProcess {
                running: false,
                disk_cap_exceeded: true,
                ..
            })
        ),
        "real BackgroundProcess(running=false, disk_cap_exceeded=true) metadata must be preserved for CLI telemetry, got: {meta:?}"
    );
    app.close().await;
}

#[tokio::test]
async fn review_p2_boundary_deferred_on_turn2_does_not_suspend_turn3_and_compact_clears_flags() {
    // Verifies three state-machine invariants end-to-end:
    // 1. Custom `ContextPolicyConfig` thresholds are honored by `engine@1` via `CompactionDecision.thresholds` (ADR 0004 SSOT).
    // 2. When Turn 2 receives `boundary_compaction = true` but has no older completed turn yet,
    //    `context@1` reports `boundary_deferred = true` and `engine@1` clears `pending` WITHOUT
    //    setting `suspended`, so Turn 3 CAN compact Turn 1 at the turn boundary!
    // 3. Manual `compact_session` clears any pending/suspended boundary compaction flags.
    let app = App::new();
    let provider_transport = Arc::new(TapeReplayTransport::new(vec![
        // Run 1 (Turn 1): ends at 9_200 prompt tokens (> custom force_tokens = 8_750 on 10_000 trigger)
        openai_text_tape("TURN1_REPLY", "stop", 9_200, 100),
        // Run 2 (Turn 2): boundary_compaction=true, but working has only [User1, Asst1, User2]
        // -> no older turn before User1 -> boundary_deferred=true -> must NOT suspend!
        // Run 2 ends at 9_300 prompt tokens -> re-books pending for Turn 3!
        openai_text_tape("TURN2_REPLY", "stop", 9_300, 100),
        // Run 3 (Turn 3): working has [User1, Asst1, User2, Asst2, User3] -> compacts Turn 1 cleanly!
        openai_text_tape("TURN3_REPLY", "stop", 4_000, 100),
    ]));
    let mut pcfg = provider_cfg_oai();
    pcfg["models"]["m"]["context_window"] = json!(128_000);
    pcfg["models"]["m"]["max_tokens"] = json!(8_192);
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(provider_transport)),
        pcfg,
    )
    .await
    .expect("provider");
    // Custom tight threshold (10_000 << model 128K window's ~96K): engine@1 MUST honor 10_000!
    app.plugin(
        Arc::new(ContextPlugin::new()),
        json!({
            "soft_prune_tokens": 10_000,
            "hard_compact_tokens": 10_000,
            "keep_recent_messages": 2,
            "auto_summarize": false
        }),
    )
    .await
    .expect("context");
    let eng = mount_engine(&app, EnginePlugin::new(), allow_all_cfg()).await;
    let sid = "sess-p2-boundary-defer";

    // Run 1: ~9_000 heuristic tokens (> force_tokens=8_750, < trigger=10_000) so calibration
    // passes plausibility bounds and books boundary compaction for Run 2.
    let r1 = eng
        .run(
            RunRequest::user_text(sid, format!("TURN1_FACT {}", "A ".repeat(17_500))),
            None,
        )
        .await
        .expect("run1");
    assert_eq!(r1.status, RunStatus::Completed);

    // Run 2: boundary_deferred=true (only Turn 1 exists before Turn 2) -> NO HardCompact yet,
    // AND does NOT suspend Turn 3! Keep Turn 2 short so total stays <= 10_000 trigger.
    let mut ev2 = eng
        .run_stream(
            RunRequest::user_text(sid, format!("TURN2_FACT {}", "B".repeat(400))),
            None,
        )
        .await
        .expect("run2");
    let mut compacted_run2 = false;
    while let Some(e) = ev2.next().await {
        if matches!(e.event, AgentEvent::ContextCompacted { .. }) {
            compacted_run2 = true;
        }
    }
    assert_eq!(ev2.result().await.expect("h2").status, RunStatus::Completed);
    assert!(
        !compacted_run2,
        "Run 2 must protect newest completed Turn 1 instead of compacting it"
    );

    // Run 3: MUST compact Turn 1 at the turn boundary (proving Run 2 did NOT lock out Turn 3
    // AND proving custom hard_compact_tokens=10_000 was honored despite 128K model window!).
    let mut ev3 = eng
        .run_stream(RunRequest::user_text(sid, "TURN3_QUESTION"), None)
        .await
        .expect("run3");
    let mut compacted_run3 = false;
    while let Some(e) = ev3.next().await {
        if matches!(
            e.event,
            AgentEvent::ContextCompacted {
                stage: CompactionStage::HardCompact,
                ..
            }
        ) {
            compacted_run3 = true;
        }
    }
    assert_eq!(ev3.result().await.expect("h3").status, RunStatus::Completed);
    assert!(
        compacted_run3,
        "Run 3 must trigger HardCompact at turn boundary under custom 10K threshold (Turn 2 must not have locked suspended=true)"
    );

    // Manual /compact must succeed and clear any boundary scheduling state cleanly.
    let compact_msg = eng.compact_session(sid).await.expect("manual compact");
    assert!(!compact_msg.is_empty());

    app.close().await;
}
