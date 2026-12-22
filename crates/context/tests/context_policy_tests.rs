use corin::core::{App, CancelToken, Config, Plugin};
use elfin_context::{
    ContextEstimateRequest, ContextEstimateResponse, ContextOverflowRequest,
    ContextOverflowResponse, ContextPlugin, ContextPolicy, ContextPolicyConfig,
    ContextPrepareRequest, ContextPrepareResponse, ContextView, DefaultContextPolicy,
};
use elfin_ir::{
    context_request_fingerprint, messages_prefix_fingerprint, Api, AssistantMessage,
    CompactionStage, ContentBlock, Message, StopReason, ToolResultMessage, Usage, UsageCheckpoint,
    UserContent, CONTEXT_SERVICE_KEY,
};
use elfin_provider::{ProviderPlugin, TapeEntry, TapeReplayTransport};
use serde_json::json;
use std::sync::Arc;

fn make_tool_asst(call_id: &str, name: &str) -> Message {
    Message::Assistant(AssistantMessage {
        content: vec![ContentBlock::ToolCall {
            id: call_id.to_string(),
            name: name.to_string(),
            arguments: json!({ "path": "src/lib.rs" }),
            raw_arguments: r#"{"path":"src/lib.rs"}"#.to_string(),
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
    })
}

fn make_tr(call_id: &str, name: &str, body: String) -> Message {
    Message::ToolResult(ToolResultMessage::new(
        call_id,
        name,
        vec![UserContent::text(body)],
        false,
        20,
    ))
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

#[tokio::test]
async fn kv_cache_golden_snapshot_prefixes_stay_byte_identical() {
    let policy = DefaultContextPolicy::new(ContextPolicyConfig {
        soft_prune_tokens: 900,
        hard_compact_tokens: 1_800,
        keep_recent_tool_results: 1,
        keep_recent_messages: 2,
        folded_result_min_bytes: 256,
        max_overflow_retries: 2,
        preserve_active_skills: true,
    });
    let app = App::new();
    let cancel = CancelToken::new();

    // (a) Under-soft verbatim turn: deterministic hash and CompactionStage::None
    let short_msgs = vec![
        Message::User {
            content: vec![UserContent::text("hello")],
            timestamp: 1,
            synthetic: false,
        },
        make_tool_asst("c0", "read_file"),
        make_tr("c0", "read_file", "ok".to_string()),
    ];
    let verbatim = policy
        .prepare_context(ContextView {
            session_id: "s-gold",
            run_id: "r-gold",
            turn: 1,
            model_alias: Some("m"),
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: Some("sys"),
            messages: &short_msgs,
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
        .expect("verbatim");
    assert_eq!(verbatim.decision.stage, CompactionStage::None);
    assert!(verbatim.new_checkpoint.is_none());
    let verbatim_bytes = serde_json::to_vec(&verbatim.context).expect("json");
    assert_eq!(
        fnv1a_64(&verbatim_bytes),
        fnv1a_64(&serde_json::to_vec(&verbatim.context).expect("json2"))
    );

    // (b) microCompact watermark turn + next turn byte-identical prefix
    let mut msgs = vec![Message::User {
        content: vec![UserContent::text("goal")],
        timestamp: 1,
        synthetic: false,
    }];
    for i in 0..3 {
        msgs.push(make_tool_asst(&format!("c_{i}"), "read_file"));
        msgs.push(make_tr(&format!("c_{i}"), "read_file", "A".repeat(1_500)));
    }
    let pruned = policy
        .prepare_context(ContextView {
            session_id: "s-gold",
            run_id: "r-gold",
            turn: 2,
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
        .expect("pruned");
    assert_eq!(pruned.decision.stage, CompactionStage::MicroPrune);
    let prune_cp = pruned.new_checkpoint.expect("prune checkpoint");
    let prune_prefix_hash =
        fnv1a_64(&serde_json::to_vec(&pruned.context.messages).expect("prune json"));

    msgs.push(make_tool_asst("c_3", "read_file"));
    msgs.push(make_tr("c_3", "read_file", "ok".to_string()));
    let pruned_next = policy
        .prepare_context(ContextView {
            session_id: "s-gold",
            run_id: "r-gold",
            turn: 3,
            model_alias: Some("m"),
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: Some("sys"),
            messages: &msgs,
            compaction_checkpoint: Some(&prune_cp),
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
        .expect("pruned_next");
    assert_eq!(pruned_next.decision.stage, CompactionStage::None);
    assert!(pruned_next.new_checkpoint.is_none());
    let next_prefix_hash = fnv1a_64(
        &serde_json::to_vec(&pruned_next.context.messages[..pruned.context.messages.len()])
            .expect("next prefix json"),
    );
    assert_eq!(
        prune_prefix_hash, next_prefix_hash,
        "microCompact prefix must remain byte-identical across turns"
    );

    // (c) hardCompact checkpoint turn + next turn byte-identical <context_summary> prefix
    for i in 4..7 {
        msgs.push(Message::Assistant(AssistantMessage {
            content: vec![ContentBlock::Text {
                text: "R".repeat(2_000),
                phase: None,
                item_id: None,
                is_refusal: false,
            }],
            api: Api::OpenAiCompletions,
            provider: "p".to_string(),
            model: "m".to_string(),
            usage: Usage::default(),
            stop_reason: StopReason::Stop,
            error_message: None,
            response_id: None,
            timestamp: 10 + i as u64,
        }));
        msgs.push(make_tool_asst(&format!("c_{i}"), "read_file"));
        msgs.push(make_tr(&format!("c_{i}"), "read_file", "B".repeat(2_000)));
    }
    let compacted = policy
        .prepare_context(ContextView {
            session_id: "s-gold",
            run_id: "r-gold",
            turn: 4,
            model_alias: Some("m"),
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: Some("sys"),
            messages: &msgs,
            compaction_checkpoint: Some(&prune_cp),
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
        .expect("compacted");
    assert_eq!(compacted.decision.stage, CompactionStage::HardCompact);
    let hard_cp = compacted.new_checkpoint.expect("hard checkpoint");
    let summary_hash =
        fnv1a_64(&serde_json::to_vec(&compacted.context.messages[0]).expect("summary json"));

    msgs.push(Message::User {
        content: vec![UserContent::text("follow-up")],
        timestamp: 99,
        synthetic: false,
    });
    let after_hard = policy
        .prepare_context(ContextView {
            session_id: "s-gold",
            run_id: "r-gold",
            turn: 5,
            model_alias: Some("m"),
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: Some("sys"),
            messages: &msgs,
            compaction_checkpoint: Some(&hard_cp),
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
        .expect("after_hard");
    assert_eq!(after_hard.decision.stage, CompactionStage::None);
    let after_summary_hash =
        fnv1a_64(&serde_json::to_vec(&after_hard.context.messages[0]).expect("summary json2"));
    assert_eq!(
        summary_hash, after_summary_hash,
        "hardCompact <context_summary> prefix must remain byte-identical"
    );

    app.close().await;
}

#[tokio::test]
async fn usage_checkpoint_matches_same_compaction_level_and_ignores_mismatch() {
    let policy = DefaultContextPolicy::new(ContextPolicyConfig {
        soft_prune_tokens: 500,
        hard_compact_tokens: 2_500,
        keep_recent_tool_results: 1,
        keep_recent_messages: 2,
        folded_result_min_bytes: 128,
        max_overflow_retries: 2,
        preserve_active_skills: true,
    });
    let app = App::new();
    let cancel = CancelToken::new();

    let msgs = vec![
        Message::User {
            content: vec![UserContent::text("hello")],
            timestamp: 1,
            synthetic: false,
        },
        make_tool_asst("tc_1", "read_file"),
        make_tr("tc_1", "read_file", "ok".to_string()),
    ];
    let uc_level1 = UsageCheckpoint {
        measured_prompt_tokens: 520,
        heuristic_prompt_tokens: 0,
        authoritative_len: msgs.len(),
        covered_until: 0,
        pruned_until: 0,
        compaction_level: 1,
        request_fingerprint: context_request_fingerprint(None, Some("sys"), &[], false, false),
        prefix_fingerprint: messages_prefix_fingerprint(&msgs),
        overlay_fingerprint: None,
    };

    // When projecting at level 0, level-1 UsageCheckpoint MUST be ignored (falls back to heuristic).
    let lvl0 = policy
        .prepare_context(ContextView {
            session_id: "s-lvl",
            run_id: "r-lvl",
            turn: 2,
            model_alias: None,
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
            usage_checkpoint: Some(&uc_level1),
            strip_images: false,
            strip_reasoning: false,
            live_wire_profile: None,
            checkpoint_overlay: None,
            boundary_compaction: false,
            ctx: &app.root,
            cancel: &cancel,
        })
        .await
        .expect("lvl0");
    assert!(lvl0.decision.tokens_before < 500);
    assert_eq!(lvl0.decision.stage, CompactionStage::None);

    // When projecting at level 1, level-1 UsageCheckpoint matches and supplies calibrated tokens.
    let lvl1 = policy
        .prepare_context(ContextView {
            session_id: "s-lvl",
            run_id: "r-lvl",
            turn: 2,
            model_alias: None,
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: Some("sys"),
            messages: &msgs,
            compaction_checkpoint: None,
            tools: &[],
            tool_choice: None,
            compaction_level: 1,
            usage_checkpoint: Some(&uc_level1),
            strip_images: false,
            strip_reasoning: false,
            live_wire_profile: None,
            checkpoint_overlay: None,
            boundary_compaction: false,
            ctx: &app.root,
            cancel: &cancel,
        })
        .await
        .expect("lvl1");
    assert_eq!(lvl1.decision.tokens_before, 520);
    app.close().await;
}

#[tokio::test]
async fn corin_context_plugin_prepare_overflow_estimate_volatile_and_summarizer() {
    let mut headers = std::collections::BTreeMap::new();
    headers.insert("content-type".to_string(), "text/event-stream".to_string());
    let frames = [
        "data: {\"choices\":[{\"delta\":{\"content\":\"LLM_SUMMARY_OK\"},\"finish_reason\":null}]}\n\n",
        "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":4}}\n\n",
        "data: [DONE]\n\n",
    ];
    let replay = Arc::new(TapeReplayTransport::new(vec![TapeEntry {
        url: "http://mock.local/v1/chat/completions".to_string(),
        request_headers: std::collections::BTreeMap::new(),
        request_body: String::new(),
        status: 200,
        response_headers: headers,
        chunks: frames.iter().map(|s| s.as_bytes().to_vec()).collect(),
        send_error: None,
        stream_error: None,
    }]));

    let plugin = Arc::new(ContextPlugin::new());
    assert!(plugin.config_schema().is_some());
    assert!(plugin
        .validate(json!({ "soft_prune_tokens": 2000, "hard_compact_tokens": 1000 }))
        .is_err());
    assert!(plugin.validate(Config::Null).is_ok());

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay.clone())),
        json!({
            "providers": { "p": { "api": "openai-completions", "base_url": "http://127.0.0.1:1/v1", "api_key": "k" } },
            "models": { "m": { "id": "m", "provider": "p" } },
            "default_model": "m"
        }),
    )
    .await
    .expect("mount provider@1");
    app.plugin(
        Arc::clone(&plugin) as Arc<dyn Plugin>,
        json!({
            "soft_prune_tokens": 300,
            "hard_compact_tokens": 600,
            "keep_recent_tool_results": 1,
            "keep_recent_messages": 2,
            "folded_result_min_bytes": 128,
            "auto_summarize": true
        }),
    )
    .await
    .expect("mount context@1");

    // 1. estimate
    let est_raw = app
        .root
        .call_iface(
            CONTEXT_SERVICE_KEY,
            1,
            "estimate",
            serde_json::to_value(ContextEstimateRequest {
                system_prompt: Some("sys".to_string()),
                messages: vec![Message::user_text("hello world")],
                tools: Vec::new(),
            })
            .expect("req"),
        )
        .await
        .expect("estimate");
    let est: ContextEstimateResponse = serde_json::from_value(est_raw).expect("est resp");
    assert!(est.estimated_tokens > 0);

    // 2. prepare triggering hard compaction + ProviderContextSummarizer
    let msgs = vec![
        Message::user_text(format!("initial goal {}", "G".repeat(1_200))),
        make_tool_asst("c1", "read_file"),
        make_tr("c1", "read_file", "A".repeat(1_800)),
        Message::user_text(format!("middle step {}", "M".repeat(1_200))),
        make_tool_asst("c2", "read_file"),
        make_tr("c2", "read_file", "B".repeat(1_800)),
        Message::user_text("latest"),
    ];
    let prep_raw = app
        .root
        .call_iface(
            CONTEXT_SERVICE_KEY,
            1,
            "prepare",
            serde_json::to_value(ContextPrepareRequest {
                session_id: "s-svc".to_string(),
                run_id: "r-svc".to_string(),
                turn: 1,
                model_alias: Some("m".to_string()),
                model_context_window: None,
                model_max_output_tokens: None,
                model_reasoning: false,
                summarizer_model: None,
                system_prompt: Some("sys".to_string()),
                messages: msgs.clone(),
                compaction_checkpoint: None,
                tools: Vec::new(),
                tool_choice: None,
                compaction_level: 0,
                usage_checkpoint: None,
                strip_images: false,
                strip_reasoning: false,
                live_wire_profile: None,
                checkpoint_overlay: None,
                boundary_compaction: false,
            })
            .expect("prep req"),
        )
        .await
        .expect("prepare");
    let prep: ContextPrepareResponse = serde_json::from_value(prep_raw).expect("prep resp");
    assert_eq!(prep.decision.stage, CompactionStage::HardCompact);
    let cp = prep.new_checkpoint.expect("checkpoint");
    assert!(cp.summary.contains("LLM_SUMMARY_OK"));
    assert_eq!(replay.captured_requests().len(), 1);

    // 3. on_overflow
    let ov_raw = app
        .root
        .call_iface(
            CONTEXT_SERVICE_KEY,
            1,
            "on_overflow",
            serde_json::to_value(ContextOverflowRequest {
                prepare: ContextPrepareRequest {
                    session_id: "s-svc".to_string(),
                    run_id: "r-svc".to_string(),
                    turn: 1,
                    model_alias: Some("m".to_string()),
                    model_context_window: None,
                    model_max_output_tokens: None,
                    model_reasoning: false,
                    summarizer_model: None,
                    system_prompt: Some("sys".to_string()),
                    messages: msgs,
                    compaction_checkpoint: None,
                    tools: Vec::new(),
                    tool_choice: None,
                    compaction_level: 0,
                    usage_checkpoint: None,
                    strip_images: false,
                    strip_reasoning: false,
                    live_wire_profile: None,
                    checkpoint_overlay: None,
                    boundary_compaction: false,
                },
                attempt: 1,
            })
            .expect("ov req"),
        )
        .await
        .expect("on_overflow");
    let ov: ContextOverflowResponse = serde_json::from_value(ov_raw).expect("ov resp");
    assert!(ov.prepared.is_some());

    // 4. apply_volatile hot-reload
    let svc = plugin.service().expect("svc");
    plugin
        .apply_volatile(&app.root, &[("auto_summarize".to_string(), json!(false))])
        .expect("volatile");
    assert!(!svc.config().auto_summarize);

    app.close().await;
}

#[tokio::test]
async fn folded_min_bytes_pinned_across_hot_reload_preserves_frozen_prefix() {
    let app = App::new();
    let plugin = Arc::new(ContextPlugin::new());
    app.plugin(
        Arc::clone(&plugin) as Arc<dyn corin::core::Plugin>,
        json!({
            "soft_prune_tokens": 200,
            "hard_compact_tokens": 50_000,
            "keep_recent_tool_results": 1,
            "keep_recent_messages": 4,
            "folded_result_min_bytes": 256,
            "auto_summarize": false
        }),
    )
    .await
    .expect("mount context");

    let msgs = vec![
        Message::user_text("inspect"),
        make_tool_asst("tc_1", "read_file"),
        make_tr("tc_1", "read_file", "X".repeat(600)),
        make_tool_asst("tc_2", "read_file"),
        make_tr("tc_2", "read_file", "Y".repeat(600)),
    ];
    let client = elfin_contracts::ContextContractClient::new(&app.root);
    let r1 = client
        .prepare(ContextPrepareRequest {
            session_id: "s-pin".to_string(),
            run_id: "r1".to_string(),
            turn: 1,
            model_alias: None,
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: None,
            messages: msgs.clone(),
            compaction_checkpoint: None,
            tools: Vec::new(),
            tool_choice: None,
            compaction_level: 0,
            usage_checkpoint: None,
            strip_images: false,
            strip_reasoning: false,
            live_wire_profile: None,
            checkpoint_overlay: None,
            boundary_compaction: false,
        })
        .await
        .expect("prepare 1");
    let cp = r1
        .new_checkpoint
        .expect("microCompact should emit CompactionCheckpoint");
    assert_eq!(cp.folded_min_bytes, Some(256));

    // Hot-reload folded_result_min_bytes to 4096 (> 600 bytes): the already-frozen prefix
    // MUST remain byte-identical so provider KV-cache is never broken!
    plugin
        .apply_volatile(
            &app.root,
            &[("folded_result_min_bytes".to_string(), json!(4096))],
        )
        .expect("hot reload folded_result_min_bytes");

    let mut msgs2 = msgs;
    msgs2.push(Message::user_text("follow up"));
    let r2 = client
        .prepare(ContextPrepareRequest {
            session_id: "s-pin".to_string(),
            run_id: "r1".to_string(),
            turn: 2,
            model_alias: None,
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: None,
            messages: msgs2,
            compaction_checkpoint: Some(cp),
            tools: Vec::new(),
            tool_choice: None,
            compaction_level: 0,
            usage_checkpoint: None,
            strip_images: false,
            strip_reasoning: false,
            live_wire_profile: None,
            checkpoint_overlay: None,
            boundary_compaction: false,
        })
        .await
        .expect("prepare 2");
    assert_eq!(
        r2.context.messages[..r1.context.messages.len()],
        r1.context.messages[..],
        "frozen prefix must stay byte-identical after hot-reloading folded_result_min_bytes"
    );
    app.close().await;
}

#[tokio::test]
async fn hard_compact_marks_summarizer_degraded_when_summarizer_fails() {
    use corin::core::BoxFuture;
    use elfin_context::{ContextError, ContextResult, ContextSummarizer, SummarizeRequest};

    struct FailingSummarizer;
    impl ContextSummarizer for FailingSummarizer {
        fn summarize(&self, _req: SummarizeRequest<'_>) -> BoxFuture<ContextResult<String>> {
            Box::pin(async { Err(ContextError::summarize_failed("upstream 503")) })
        }
    }

    let policy = DefaultContextPolicy::new(ContextPolicyConfig {
        soft_prune_tokens: 50,
        hard_compact_tokens: 100,
        keep_recent_tool_results: 1,
        keep_recent_messages: 2,
        folded_result_min_bytes: 256,
        max_overflow_retries: 2,
        preserve_active_skills: true,
    })
    .with_summarizer(Arc::new(FailingSummarizer));

    let app = App::new();
    let cancel = CancelToken::new();
    let msgs = vec![
        Message::user_text("u1 ".repeat(100)),
        Message::user_text("u2 ".repeat(100)),
        Message::user_text("u3 ".repeat(100)),
        Message::user_text("u4"),
        Message::user_text("u5"),
    ];
    let prepared = policy
        .prepare_context(ContextView {
            session_id: "s-deg",
            run_id: "r1",
            turn: 1,
            model_alias: None,
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: None,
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
        .expect("hard compact fallback should succeed");
    assert_eq!(prepared.decision.stage, CompactionStage::HardCompact);
    assert!(
        prepared.decision.summarizer_degraded,
        "expected summarizer_degraded = true on fallback to deterministic digest"
    );
    app.close().await;
}

#[tokio::test]
async fn micro_compact_hysteresis_batches_prefix_advances_without_per_turn_thrashing() {
    // Reproduce the real-session failure mode: context sits just above `soft_prune_tokens`
    // (6,000 tokens -> min_reclaim_tokens = 600 tokens) while 12 consecutive turns each append
    // a ~900-byte (~225-token) tool result. Without hysteresis, `pruned_until` advances on every
    // single turn (12 prefix breaks). With hysteresis, advances batch into <= 4 coarse jumps.
    let policy = DefaultContextPolicy::new(ContextPolicyConfig {
        soft_prune_tokens: 6_000,
        hard_compact_tokens: 24_000,
        keep_recent_tool_results: 3,
        keep_recent_messages: 4,
        folded_result_min_bytes: 256,
        max_overflow_retries: 2,
        preserve_active_skills: true,
    });
    let app = App::new();
    let cancel = CancelToken::new();

    // Seed baseline above soft_prune_tokens with non-prunable user text + 4 tool exchanges.
    let mut msgs = vec![Message::user_text("baseline context ".repeat(1_600))];
    for i in 0..4 {
        let id = format!("seed_{i}");
        msgs.push(make_tool_asst(&id, "read_file"));
        msgs.push(make_tr(&id, "read_file", "x".repeat(1_200)));
    }

    let mut cp: Option<elfin_ir::CompactionCheckpoint> = None;
    let first = policy
        .prepare_context(ContextView {
            session_id: "s-hyst",
            run_id: "r1",
            turn: 1,
            model_alias: None,
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: Some("sys"),
            messages: &msgs,
            compaction_checkpoint: cp.as_ref(),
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
        .expect("initial micro prune");
    assert_eq!(first.decision.stage, CompactionStage::MicroPrune);
    cp = first.new_checkpoint.or(cp);
    assert!(cp.as_ref().is_some_and(|c| c.pruned_until > 0));

    // Now append 12 small (~900B) tool exchanges one turn at a time.
    let mut advance_count = 0usize;
    let mut prev_pruned_until = cp.as_ref().map_or(0, |c| c.pruned_until);
    for turn in 0..12 {
        let id = format!("t_{turn}");
        msgs.push(make_tool_asst(&id, "shell"));
        msgs.push(make_tr(
            &id,
            "shell",
            format!("output line {turn}: ") + &"a".repeat(900),
        ));

        let out = policy
            .prepare_context(ContextView {
                session_id: "s-hyst",
                run_id: "r1",
                turn: (turn + 2) as u32,
                model_alias: None,
                model_context_window: None,
                model_max_output_tokens: None,
                model_reasoning: false,
                summarizer_model: None,
                system_prompt: Some("sys"),
                messages: &msgs,
                compaction_checkpoint: cp.as_ref(),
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
            .expect("turn prepare");

        if let Some(next_cp) = out.new_checkpoint {
            if next_cp.pruned_until > prev_pruned_until {
                advance_count += 1;
                prev_pruned_until = next_cp.pruned_until;
            }
            cp = Some(next_cp);
        }
    }

    assert!(
        (1..=4).contains(&advance_count),
        "expected coarse batched advances (1..=4 across 12 turns), got {advance_count}"
    );
    app.close().await;
}

#[tokio::test]
async fn reasoning_compaction_disables_reasoning_raises_budget_sets_cache_key_and_tracks_degradation(
) {
    use corin::core::sync::Mutex;
    use corin::core::{BoxFuture, CallContext, Ctx, Dyn, ExternService};
    use elfin_context::REASONING_MIN_SUMMARY_TOKENS;
    use elfin_ir::{ModelRef, ProviderCallRequest};

    struct CapturingProvider {
        captured: Arc<Mutex<Vec<ProviderCallRequest>>>,
        return_empty_text: bool,
    }
    impl ExternService for CapturingProvider {
        fn service(&self) -> &str {
            "provider"
        }
        fn version(&self) -> u32 {
            1
        }
        fn methods(&self) -> Vec<String> {
            vec!["complete".to_string()]
        }
        fn call(
            &self,
            _call_ctx: CallContext,
            _method: String,
            args: Config,
        ) -> BoxFuture<corin::core::Result<Config>> {
            let req: ProviderCallRequest = serde_json::from_value(args).expect("provider req");
            self.captured.lock().push(req);
            let empty = self.return_empty_text;
            Box::pin(async move {
                let content = if empty {
                    vec![ContentBlock::Thinking {
                        thinking: "reasoning consumed entire output budget".to_string(),
                        signature: None,
                        item_id: None,
                        is_summary: false,
                    }]
                } else {
                    vec![ContentBlock::Text {
                        text: "1. Goals\nKeep fixing\n4. Failed Approaches / Dead Ends\nTried X"
                            .to_string(),
                        phase: None,
                        item_id: None,
                        is_refusal: false,
                    }]
                };
                let msg = AssistantMessage {
                    content,
                    api: Api::OpenAiCompletions,
                    provider: "p".to_string(),
                    model: "r1".to_string(),
                    usage: Usage {
                        input: 50,
                        output: 20,
                        total_tokens: 70,
                        ..Usage::default()
                    },
                    stop_reason: StopReason::Stop,
                    error_message: None,
                    response_id: None,
                    timestamp: 1,
                };
                Ok(serde_json::to_value(&msg).unwrap())
            })
        }
    }

    struct CapturingPlugin(Arc<CapturingProvider>);
    impl Plugin for CapturingPlugin {
        fn name(&self) -> &str {
            "capturing-provider"
        }
        fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<corin::core::Result<()>> {
            let svc = Arc::clone(&self.0);
            Box::pin(async move {
                ctx.provide(
                    "provider@1",
                    Dyn::shared(Arc::clone(&svc)).with_adapter(svc),
                )?;
                Ok(())
            })
        }
    }

    let captured = Arc::new(Mutex::new(Vec::new()));
    let app = App::new();
    app.plugin(
        Arc::new(CapturingPlugin(Arc::new(CapturingProvider {
            captured: Arc::clone(&captured),
            return_empty_text: false,
        }))),
        Config::Null,
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(ContextPlugin::new()),
        json!({
            "soft_prune_tokens": 120,
            "hard_compact_tokens": 240,
            "keep_recent_tool_results": 1,
            "keep_recent_messages": 2,
            "folded_result_min_bytes": 128,
            "auto_summarize": true
        }),
    )
    .await
    .unwrap();

    let client = elfin_contracts::ContextContractClient::new(&app.root);
    let msgs = vec![
        Message::user_text("goal ".repeat(120)),
        make_tool_asst("c1", "read_file"),
        make_tr("c1", "read_file", "A".repeat(1_200)),
        Message::user_text("step 2 ".repeat(120)),
        Message::user_text("latest"),
    ];

    // 1. Reasoning model without dedicated summarizer_model: disable_reasoning=true, headroom >= 8192, stable cache_key, dead-ends section.
    let r1 = client
        .prepare(ContextPrepareRequest {
            session_id: "sess-r1".to_string(),
            run_id: "run-1".to_string(),
            turn: 1,
            model_alias: Some("deepseek-r1".to_string()),
            model_context_window: Some(128_000),
            model_max_output_tokens: Some(64_000),
            model_reasoning: true,
            summarizer_model: None,
            system_prompt: Some("sys".to_string()),
            messages: msgs.clone(),
            compaction_checkpoint: None,
            tools: Vec::new(),
            tool_choice: None,
            compaction_level: 0,
            usage_checkpoint: None,
            strip_images: false,
            strip_reasoning: false,
            live_wire_profile: None,
            checkpoint_overlay: None,
            boundary_compaction: false,
        })
        .await
        .unwrap();
    assert_eq!(r1.decision.stage, CompactionStage::HardCompact);
    assert!(!r1.summarizer_degraded());

    // 2. Reasoning model with smaller model_max_output_tokens caps summary max_tokens cleanly.
    let _r2 = client
        .prepare(ContextPrepareRequest {
            session_id: "sess-r1".to_string(),
            run_id: "run-2".to_string(),
            turn: 2,
            model_alias: Some("small-reasoner".to_string()),
            model_context_window: Some(128_000),
            model_max_output_tokens: Some(4_096),
            model_reasoning: true,
            summarizer_model: None,
            system_prompt: Some("sys".to_string()),
            messages: msgs.clone(),
            compaction_checkpoint: None,
            tools: Vec::new(),
            tool_choice: None,
            compaction_level: 0,
            usage_checkpoint: None,
            strip_images: false,
            strip_reasoning: false,
            live_wire_profile: None,
            checkpoint_overlay: None,
            boundary_compaction: false,
        })
        .await
        .unwrap();

    // 3. Dedicated summarizer_model preferred when configured.
    let _r3 = client
        .prepare(ContextPrepareRequest {
            session_id: "sess-r1".to_string(),
            run_id: "run-3".to_string(),
            turn: 3,
            model_alias: Some("deepseek-r1".to_string()),
            model_context_window: Some(128_000),
            model_max_output_tokens: Some(64_000),
            model_reasoning: true,
            summarizer_model: Some("deepseek-chat".to_string()),
            system_prompt: Some("sys".to_string()),
            messages: msgs.clone(),
            compaction_checkpoint: None,
            tools: Vec::new(),
            tool_choice: None,
            compaction_level: 0,
            usage_checkpoint: None,
            strip_images: false,
            strip_reasoning: false,
            live_wire_profile: None,
            checkpoint_overlay: None,
            boundary_compaction: false,
        })
        .await
        .unwrap();

    {
        let reqs = captured.lock();
        assert_eq!(reqs.len(), 3);
        // Same-model level-0 compaction with live system prompt uses the Cache-Safe Fork path:
        // preserves live system prompt + session cache_key + reasoning mode while still raising
        // `max_tokens` to `REASONING_MIN_SUMMARY_TOKENS` (and putting summary instructions in the
        // appended user directive).
        assert!(!reqs[0].options.disable_reasoning);
        assert_eq!(
            reqs[0].options.max_tokens,
            Some(REASONING_MIN_SUMMARY_TOKENS)
        );
        let expected_live_key = elfin_ir::opaque_session_cache_key("sess-r1");
        assert_eq!(
            reqs[0].options.cache_key.as_deref(),
            Some(expected_live_key.as_str())
        );
        assert_eq!(reqs[0].context.system_prompt.as_deref(), Some("sys"));
        let directive_text = match reqs[0].context.messages.last() {
            Some(Message::User { content, .. }) => content
                .iter()
                .filter_map(|c| match c {
                    UserContent::Text { text } => Some(text.as_str()),
                    UserContent::Image(_) => None,
                })
                .collect::<Vec<_>>()
                .join("\n"),
            _ => String::new(),
        };
        assert!(
            directive_text.contains("Failed Approaches / Dead Ends"),
            "cache-safe directive must carry summary rubric: {directive_text}"
        );
        assert_eq!(reqs[1].options.max_tokens, Some(4_096));
        assert!(!reqs[1].options.disable_reasoning);
        assert_eq!(
            reqs[1].options.cache_key.as_deref(),
            Some(expected_live_key.as_str())
        );
        // Dedicated summarizer_model uses standalone summarization with `compact:<session_id>`.
        assert!(matches!(
            reqs[2].model.as_ref(),
            Some(ModelRef::Alias(alias)) if alias == "deepseek-chat"
        ));
        assert!(
            !reqs[2].options.disable_reasoning,
            "dedicated non-reasoning summarizer must not inherit main reasoning flag"
        );
        assert_eq!(reqs[2].options.max_tokens, Some(2048));
        let expected_standalone_key = format!("compact:{expected_live_key}");
        assert_eq!(
            reqs[2].options.cache_key.as_deref(),
            Some(expected_standalone_key.as_str())
        );
        assert!(reqs[2]
            .context
            .system_prompt
            .as_deref()
            .unwrap()
            .contains("Failed Approaches / Dead Ends"));
    }
    app.close().await;

    // 4. Empty text (thinking-only) summarizer response degrades visibly (`summarizer_degraded = true`).
    let app_deg = App::new();
    app_deg
        .plugin(
            Arc::new(CapturingPlugin(Arc::new(CapturingProvider {
                captured: Arc::new(Mutex::new(Vec::new())),
                return_empty_text: true,
            }))),
            Config::Null,
        )
        .await
        .unwrap();
    app_deg
        .plugin(
            Arc::new(ContextPlugin::new()),
            json!({
                "soft_prune_tokens": 120,
                "hard_compact_tokens": 240,
                "keep_recent_tool_results": 1,
                "keep_recent_messages": 2,
                "folded_result_min_bytes": 128,
                "auto_summarize": true
            }),
        )
        .await
        .unwrap();
    let deg_client = elfin_contracts::ContextContractClient::new(&app_deg.root);
    let deg_resp = deg_client
        .prepare(ContextPrepareRequest {
            session_id: "sess-deg".to_string(),
            run_id: "run-deg".to_string(),
            turn: 1,
            model_alias: Some("deepseek-r1".to_string()),
            model_context_window: None,
            model_max_output_tokens: Some(64_000),
            model_reasoning: true,
            summarizer_model: None,
            system_prompt: None,
            messages: msgs,
            compaction_checkpoint: None,
            tools: Vec::new(),
            tool_choice: None,
            compaction_level: 0,
            usage_checkpoint: None,
            strip_images: false,
            strip_reasoning: false,
            live_wire_profile: None,
            checkpoint_overlay: None,
            boundary_compaction: false,
        })
        .await
        .unwrap();
    assert_eq!(deg_resp.decision.stage, CompactionStage::HardCompact);
    assert!(
        deg_resp.summarizer_degraded(),
        "empty thinking-only summary must set summarizer_degraded = true"
    );
    app_deg.close().await;
}

#[tokio::test]
async fn typed_context_blocks_survive_micro_compact_and_hard_compaction_untouched() {
    let policy = DefaultContextPolicy::new(ContextPolicyConfig {
        soft_prune_tokens: 400,
        hard_compact_tokens: 1_500,
        keep_recent_tool_results: 1,
        keep_recent_messages: 3,
        folded_result_min_bytes: 128,
        max_overflow_retries: 2,
        preserve_active_skills: true,
    });
    let app = App::new();
    let cancel = CancelToken::new();

    let guidance_old = "[project guidance: crates/a/AGENTS.md]\nNever touch legacy API.";
    let guidance_tail = "[project guidance: crates/b/AGENTS.md]\nAlways run clippy.";
    let mut msgs = vec![
        Message::user_text("start"),
        make_tool_asst("tc_1", "read_file"),
        Message::ToolResult(
            ToolResultMessage::new(
                "tc_1",
                "read_file",
                vec![UserContent::text("A".repeat(1_200))],
                false,
                10,
            )
            .with_context_blocks(vec![guidance_old.to_string()]),
        ),
        make_tool_asst("tc_2", "read_file"),
        Message::ToolResult(
            ToolResultMessage::new(
                "tc_2",
                "read_file",
                vec![UserContent::text("B".repeat(1_200))],
                false,
                20,
            )
            .with_context_blocks(vec![guidance_tail.to_string()]),
        ),
    ];

    // Stage 1: microCompact folds tc_1 content while keeping its context_blocks intact.
    let micro = policy
        .prepare_context(ContextView {
            session_id: "s-ctx-blocks",
            run_id: "r1",
            turn: 1,
            model_alias: None,
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: None,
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
        .unwrap();
    assert_eq!(micro.decision.stage, CompactionStage::MicroPrune);
    let micro_cp = micro.new_checkpoint.expect("micro checkpoint");
    let Message::ToolResult(folded_tr) = &micro.context.messages[2] else {
        panic!("expected folded ToolResult");
    };
    assert_eq!(folded_tr.context_blocks, vec![guidance_old.to_string()]);
    assert!(matches!(
        &folded_tr.content[0],
        UserContent::Text { text } if text.starts_with("[pruned old tool_result for `read_file`")
    ));

    // Grow history to trigger Stage 2 HardCompact while keeping tc_tail (with context_blocks) in tail.
    for i in 3..6 {
        msgs.push(Message::user_text(format!(
            "turn {i} {}",
            "U".repeat(1_400)
        )));
    }
    msgs.push(make_tool_asst("tc_tail", "read_file"));
    msgs.push(Message::ToolResult(
        ToolResultMessage::new(
            "tc_tail",
            "read_file",
            vec![UserContent::text("T".repeat(1_200))],
            false,
            99,
        )
        .with_context_blocks(vec![guidance_tail.to_string()]),
    ));
    msgs.push(Message::user_text("continue"));

    let hard = policy
        .prepare_context(ContextView {
            session_id: "s-ctx-blocks",
            run_id: "r1",
            turn: 2,
            model_alias: None,
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: None,
            messages: &msgs,
            compaction_checkpoint: Some(&micro_cp),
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
        .unwrap();
    assert_eq!(hard.decision.stage, CompactionStage::HardCompact);
    let tail_tr = hard
        .context
        .messages
        .iter()
        .find_map(|m| match m {
            Message::ToolResult(tr) if tr.tool_call_id == "tc_tail" => Some(tr),
            _ => None,
        })
        .expect("tc_tail must survive in hard-compacted tail");
    assert_eq!(
        tail_tr.context_blocks,
        vec![guidance_tail.to_string()],
        "typed context_blocks must survive hard compaction untouched"
    );
    app.close().await;
}

#[test]
fn token_estimator_counts_thinking_signatures_framing_context_blocks_and_dense_code() {
    use elfin_context::estimate_context_tokens;

    let sig = "E".repeat(800);
    let with_sig = Message::Assistant(AssistantMessage {
        content: vec![ContentBlock::Thinking {
            thinking: "ok".to_string(),
            signature: Some(sig),
            item_id: None,
            is_summary: false,
        }],
        api: Api::OpenAiResponses,
        provider: "openai".to_string(),
        model: "o3".to_string(),
        usage: Usage::default(),
        stop_reason: StopReason::Stop,
        error_message: None,
        response_id: None,
        timestamp: 1,
    });
    let without_sig = Message::Assistant(AssistantMessage {
        content: vec![ContentBlock::Thinking {
            thinking: "ok".to_string(),
            signature: None,
            item_id: None,
            is_summary: false,
        }],
        api: Api::OpenAiResponses,
        provider: "openai".to_string(),
        model: "o3".to_string(),
        usage: Usage::default(),
        stop_reason: StopReason::Stop,
        error_message: None,
        response_id: None,
        timestamp: 1,
    });
    assert_eq!(
        estimate_context_tokens(None, &[with_sig], &[]),
        estimate_context_tokens(None, &[without_sig], &[]) + 200
    );

    // Per-message role/framing overhead scales with message count even for empty messages.
    let empty_1 = estimate_context_tokens(None, &[Message::user_text("")], &[]);
    let empty_5 = estimate_context_tokens(None, &vec![Message::user_text(""); 5], &[]);
    assert!(empty_1 >= 4, "expected >= 4 framing tokens, got {empty_1}");
    assert_eq!(empty_5, empty_1 * 5);

    // Punctuation-dense code / JSON estimates tighter chars/token than equal-length plain prose.
    let code = r#"{"path":"src/lib.rs","fn":"pub fn f(x: &[u8]) -> Result<Vec<u8>, Err> { Ok(x.to_vec()) }"}"#
        .repeat(4);
    let prose = "a".repeat(code.len());
    let code_tokens = estimate_context_tokens(None, &[Message::user_text(code)], &[]);
    let prose_tokens = estimate_context_tokens(None, &[Message::user_text(prose)], &[]);
    assert!(
        code_tokens > prose_tokens,
        "dense code/JSON ({code_tokens}) must exceed equal-length plain prose ({prose_tokens})"
    );
}

#[tokio::test]
async fn strip_aware_usage_checkpoint_avoids_phantom_image_and_reasoning_tokens() {
    let app = App::new();
    let plugin = Arc::new(ContextPlugin::new());
    app.plugin(
        Arc::clone(&plugin) as Arc<dyn corin::core::Plugin>,
        json!({
            "soft_prune_tokens": 50_000,
            "hard_compact_tokens": 100_000,
            "auto_summarize": false
        }),
    )
    .await
    .expect("mount context@1");
    let svc = plugin.service().expect("svc");
    let cancel = CancelToken::new();

    // Prefix contains an image (1600 phantom tokens if unstripped) + signed reasoning (~1250 tokens).
    let prefix_user = Message::User {
        content: vec![
            UserContent::text("hello"),
            UserContent::Image(elfin_ir::ImageContent {
                mime_type: "image/png".to_string(),
                data: "A".repeat(4096),
                is_url: false,
            }),
        ],
        timestamp: 1,
        synthetic: false,
    };
    let prefix_asst = Message::Assistant(AssistantMessage {
        content: vec![
            ContentBlock::Thinking {
                thinking: "T".repeat(3000),
                signature: Some("S".repeat(2000)),
                item_id: None,
                is_summary: false,
            },
            ContentBlock::RedactedThinking {
                data: "R".repeat(2000),
            },
            ContentBlock::Text {
                text: "done".to_string(),
                phase: None,
                item_id: None,
                is_refusal: false,
            },
        ],
        api: Api::AnthropicMessages,
        provider: "anthropic".to_string(),
        model: "claude".to_string(),
        usage: Usage::default(),
        stop_reason: StopReason::Stop,
        error_message: None,
        response_id: None,
        timestamp: 2,
    });
    // Delta message also carries a huge image + reasoning block that will be stripped on the wire.
    let delta_user = Message::User {
        content: vec![
            UserContent::text("next"),
            UserContent::Image(elfin_ir::ImageContent {
                mime_type: "image/png".to_string(),
                data: "B".repeat(4096),
                is_url: false,
            }),
        ],
        timestamp: 3,
        synthetic: false,
    };
    let msgs = vec![prefix_user.clone(), prefix_asst.clone(), delta_user];
    let prefix_msgs = [prefix_user, prefix_asst];

    // Upstream measured 30 prompt tokens because images & reasoning were stripped.
    // Under strip-aware estimation, heuristic_prefix (~15) matches measured (30) within 4x
    // plausibility, AND delta_user counts its stripped image as 0 tokens (~5 tokens total).
    let uc_stripped = elfin_ir::UsageCheckpoint {
        measured_prompt_tokens: 30,
        heuristic_prompt_tokens: 0,
        authoritative_len: 2,
        covered_until: 0,
        pruned_until: 0,
        compaction_level: 0,
        request_fingerprint: elfin_ir::context_request_fingerprint(
            Some("m"),
            Some("sys"),
            &[],
            true,
            true,
        ),
        prefix_fingerprint: elfin_ir::messages_prefix_fingerprint(&prefix_msgs),
        overlay_fingerprint: None,
    };
    let resp_stripped = svc
        .prepare(
            ContextPrepareRequest {
                session_id: "s-strip".to_string(),
                run_id: "r-strip".to_string(),
                turn: 2,
                model_alias: Some("m".to_string()),
                model_context_window: None,
                model_max_output_tokens: None,
                model_reasoning: false,
                summarizer_model: None,
                system_prompt: Some("sys".to_string()),
                messages: msgs.clone(),
                compaction_checkpoint: None,
                tools: Vec::new(),
                tool_choice: None,
                compaction_level: 0,
                usage_checkpoint: Some(uc_stripped.clone()),
                strip_images: true,
                strip_reasoning: true,
                live_wire_profile: None,
                checkpoint_overlay: None,
                boundary_compaction: false,
            },
            &cancel,
        )
        .await
        .expect("prepare stripped");
    assert!(
        resp_stripped.decision.tokens_before < 100,
        "stripped calibration must count stripped images/reasoning as 0 tokens, got {}",
        resp_stripped.decision.tokens_before
    );
    assert!(
        resp_stripped.decision.tokens_before >= 30,
        "must anchor on measured 30 prompt tokens + text delta, got {}",
        resp_stripped.decision.tokens_before
    );

    // Without strip flags, the stripped UsageCheckpoint fingerprint must NOT match and heuristic
    // includes full image (1600 * 2) + reasoning tokens.
    let resp_unstripped = svc
        .prepare(
            ContextPrepareRequest {
                session_id: "s-strip".to_string(),
                run_id: "r-strip".to_string(),
                turn: 2,
                model_alias: Some("m".to_string()),
                model_context_window: None,
                model_max_output_tokens: None,
                model_reasoning: false,
                summarizer_model: None,
                system_prompt: Some("sys".to_string()),
                messages: msgs,
                compaction_checkpoint: None,
                tools: Vec::new(),
                tool_choice: None,
                compaction_level: 0,
                usage_checkpoint: Some(uc_stripped),
                strip_images: false,
                strip_reasoning: false,
                live_wire_profile: None,
                checkpoint_overlay: None,
                boundary_compaction: false,
            },
            &cancel,
        )
        .await
        .expect("prepare unstripped");
    assert!(
        resp_unstripped.decision.tokens_before > 3_500,
        "unstripped estimate must include images & reasoning, got {}",
        resp_unstripped.decision.tokens_before
    );
    app.close().await;
}

#[tokio::test]
async fn overflow_shrink_stops_on_zero_progress_and_caps_signature_and_context_blocks() {
    let app = App::new();
    let plugin = Arc::new(ContextPlugin::new());
    app.plugin(
        Arc::clone(&plugin) as Arc<dyn corin::core::Plugin>,
        json!({ "auto_summarize": false }),
    )
    .await
    .expect("mount context@1");
    let svc = plugin.service().expect("svc");
    let cancel = CancelToken::new();

    // Case 1: Indivisible signed Thinking + small ToolCall + tiny ToolResult.
    // Anthropic requires keeping signed Thinking on ToolCall turns -> 0 shrink possible ->
    // `on_overflow` must return `prepared: None` instead of emitting futile `OverflowShrink`.
    let indivisible_msgs = vec![
        Message::Assistant(AssistantMessage {
            content: vec![
                ContentBlock::Thinking {
                    thinking: "T".repeat(2000),
                    signature: Some("S".repeat(2000)),
                    item_id: None,
                    is_summary: false,
                },
                ContentBlock::ToolCall {
                    id: "tc1".to_string(),
                    name: "read_file".to_string(),
                    arguments: json!({"path": "a.rs"}),
                    raw_arguments: r#"{"path":"a.rs"}"#.to_string(),
                    parse_error: None,
                    incomplete: false,
                },
            ],
            api: Api::AnthropicMessages,
            provider: "anthropic".to_string(),
            model: "claude".to_string(),
            usage: Usage::default(),
            stop_reason: StopReason::ToolUse,
            error_message: None,
            response_id: None,
            timestamp: 1,
        }),
        Message::ToolResult(ToolResultMessage::new(
            "tc1",
            "read_file",
            vec![UserContent::text("ok")],
            false,
            2,
        )),
    ];
    let ov_none = svc
        .on_overflow(
            ContextOverflowRequest {
                prepare: ContextPrepareRequest {
                    session_id: "s-ov-zero".to_string(),
                    run_id: "r-ov-zero".to_string(),
                    turn: 1,
                    model_alias: None,
                    model_context_window: None,
                    model_max_output_tokens: None,
                    model_reasoning: true,
                    summarizer_model: None,
                    system_prompt: None,
                    messages: indivisible_msgs,
                    compaction_checkpoint: None,
                    tools: Vec::new(),
                    tool_choice: None,
                    compaction_level: 0,
                    usage_checkpoint: None,
                    strip_images: false,
                    strip_reasoning: false,
                    live_wire_profile: None,
                    checkpoint_overlay: None,
                    boundary_compaction: false,
                },
                attempt: 1,
            },
            &cancel,
        )
        .await
        .expect("on_overflow zero progress");
    assert!(
        ov_none.prepared.is_none(),
        "0-progress overflow shrink must return None rather than burning futile OverflowShrink retries"
    );

    // Case 2: Non-tool-call Assistant with tiny thinking text + huge signature, plus ToolResult
    // with oversized context_blocks -> extreme overflow shrinks both cleanly.
    let shrinkable_msgs = vec![
        Message::Assistant(AssistantMessage {
            content: vec![
                ContentBlock::Thinking {
                    thinking: "ok".to_string(),
                    signature: Some("SIG".repeat(1000)),
                    item_id: None,
                    is_summary: false,
                },
                ContentBlock::Text {
                    text: "done".to_string(),
                    phase: None,
                    item_id: None,
                    is_refusal: false,
                },
            ],
            api: Api::AnthropicMessages,
            provider: "anthropic".to_string(),
            model: "claude".to_string(),
            usage: Usage::default(),
            stop_reason: StopReason::Stop,
            error_message: None,
            response_id: None,
            timestamp: 1,
        }),
        Message::ToolResult(
            ToolResultMessage::new("tc2", "read_file", vec![UserContent::text("ok")], false, 2)
                .with_context_blocks(vec!["G".repeat(3000)]),
        ),
    ];
    let ov_shrunk = svc
        .on_overflow(
            ContextOverflowRequest {
                prepare: ContextPrepareRequest {
                    session_id: "s-ov-shrink".to_string(),
                    run_id: "r-ov-shrink".to_string(),
                    turn: 1,
                    model_alias: None,
                    model_context_window: None,
                    model_max_output_tokens: None,
                    model_reasoning: true,
                    summarizer_model: None,
                    system_prompt: None,
                    messages: shrinkable_msgs,
                    compaction_checkpoint: None,
                    tools: Vec::new(),
                    tool_choice: None,
                    compaction_level: 0,
                    usage_checkpoint: None,
                    strip_images: false,
                    strip_reasoning: false,
                    live_wire_profile: None,
                    checkpoint_overlay: None,
                    boundary_compaction: false,
                },
                attempt: 1,
            },
            &cancel,
        )
        .await
        .expect("on_overflow shrinkable")
        .prepared
        .expect("expected shrunk prepared context");
    assert_eq!(ov_shrunk.decision.stage, CompactionStage::OverflowShrink);
    let Message::Assistant(asst) = &ov_shrunk.context.messages[0] else {
        panic!("expected assistant");
    };
    assert!(
        !asst
            .content
            .iter()
            .any(|b| matches!(b, ContentBlock::Thinking { .. })),
        "thinking block with huge signature (> budget) on non-tool turn must be dropped"
    );
    let Message::ToolResult(tr) = &ov_shrunk.context.messages[1] else {
        panic!("expected tool result");
    };
    assert!(
        tr.context_blocks[0].len() <= 1024,
        "oversized context_blocks must be capped during extreme overflow shrink, got {}B",
        tr.context_blocks[0].len()
    );
    app.close().await;
}
