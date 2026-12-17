use corin::core::{
    App, BoxFuture, CallContext, CancelToken, Config, Ctx, Dyn, ExternService, Plugin,
};
use elfin_context::{
    ContextPolicy, ContextPolicyConfig, ContextResult, ContextSummarizer, ContextView,
    DefaultContextPolicy, ProviderContextSummarizer, SummarizeRequest,
};
use elfin_ir::{
    context_request_fingerprint, messages_prefix_fingerprint, Api, AssistantMessage,
    CompactionCheckpoint, CompactionStage, ContentBlock, Message, ProviderCallRequest, StopReason,
    ToolDefinition, ToolResultMessage, Usage, UsageCheckpoint, UserContent,
};
use serde_json::json;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

fn make_tool_asst_with_args(call_id: &str, name: &str, arguments: serde_json::Value) -> Message {
    let raw_arguments = arguments.to_string();
    Message::Assistant(AssistantMessage {
        content: vec![ContentBlock::ToolCall {
            id: call_id.to_string(),
            name: name.to_string(),
            arguments,
            raw_arguments,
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

fn first_tr_text(msg: &Message) -> &str {
    match msg {
        Message::ToolResult(tr) => match tr.content.first() {
            Some(UserContent::Text { text }) => text.as_str(),
            _ => "",
        },
        _ => "",
    }
}

#[tokio::test]
async fn large_window_400k_stays_verbatim_past_160k_and_240k_and_triggers_above_316k() {
    let policy = DefaultContextPolicy::new(ContextPolicyConfig::default());
    let app = App::new();
    let cancel = CancelToken::new();

    // Realistic ~140K-token history so measured checkpoints at 165K / 250K / 320K all pass the 4x
    // plausibility window cleanly (and retain_tokens = 50.4K leaves older prefix compactable).
    let mut msgs = vec![Message::user_text("solve the repo issue")];
    for idx in 0..8 {
        let id = format!("c{idx}");
        msgs.push(make_tool_asst_with_args(
            &id,
            "read_file",
            json!({ "path": format!("src/file_{idx}.rs") }),
        ));
        msgs.push(make_tr(
            &id,
            "read_file",
            format!("line_{idx} ").repeat(10_000),
        ));
    }

    let req_fp = context_request_fingerprint(Some("m"), Some("sys"), &[], false, false);
    let prefix_fp = messages_prefix_fingerprint(&msgs);

    // At 165K and 250K on a 400K/64K window (trigger = 316K), history MUST remain 100% verbatim
    // so provider KV prompt cache is never broken prematurely by the old 160K/240K static caps.
    for measured in [165_000usize, 250_000usize] {
        let uc = UsageCheckpoint {
            measured_prompt_tokens: measured,
            heuristic_prompt_tokens: 0,
            authoritative_len: msgs.len(),
            covered_until: 0,
            pruned_until: 0,
            compaction_level: 0,
            request_fingerprint: req_fp,
            prefix_fingerprint: prefix_fp,
        };
        let res = policy
            .prepare_context(ContextView {
                session_id: "s-400k",
                run_id: "r-400k",
                turn: 10,
                model_alias: Some("m"),
                model_context_window: Some(400_000),
                model_max_output_tokens: Some(64_000),
                model_reasoning: false,
                summarizer_model: None,
                system_prompt: Some("sys"),
                messages: &msgs,
                compaction_checkpoint: None,
                tools: &[],
                tool_choice: None,
                compaction_level: 0,
                usage_checkpoint: Some(&uc),
                strip_images: false,
                strip_reasoning: false,
                ctx: &app.root,
                cancel: &cancel,
            })
            .await
            .expect("prepare 400k below trigger");
        assert_eq!(
            res.decision.stage,
            CompactionStage::None,
            "400K/64K window must stay verbatim at {measured} tokens"
        );
        assert!(res.new_checkpoint.is_none());
        assert_eq!(res.context.messages.len(), msgs.len());
    }

    // Above the 316K model-derived trigger, compaction activates cleanly.
    let uc_high = UsageCheckpoint {
        measured_prompt_tokens: 320_000,
        heuristic_prompt_tokens: 0,
        authoritative_len: msgs.len(),
        covered_until: 0,
        pruned_until: 0,
        compaction_level: 0,
        request_fingerprint: req_fp,
        prefix_fingerprint: prefix_fp,
    };
    let compacted = policy
        .prepare_context(ContextView {
            session_id: "s-400k",
            run_id: "r-400k",
            turn: 11,
            model_alias: Some("m"),
            model_context_window: Some(400_000),
            model_max_output_tokens: Some(64_000),
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: Some("sys"),
            messages: &msgs,
            compaction_checkpoint: None,
            tools: &[],
            tool_choice: None,
            compaction_level: 0,
            usage_checkpoint: Some(&uc_high),
            strip_images: false,
            strip_reasoning: false,
            ctx: &app.root,
            cancel: &cancel,
        })
        .await
        .expect("prepare 400k above trigger");
    assert_ne!(compacted.decision.stage, CompactionStage::None);
    assert!(compacted.new_checkpoint.is_some());
}

#[tokio::test]
async fn gentle_pruning_preserves_under_8kib_keeps_generous_preview_and_protects_retain_tokens() {
    // 32K/8K window -> trigger_tokens = 19,576, satisfied_tokens = 14,682, retain_tokens = 3,686.
    // Default folded_result_min_bytes = 8,192 and preview_bytes = 3,072.
    let policy = DefaultContextPolicy::new(ContextPolicyConfig::default());
    let app = App::new();
    let cancel = CancelToken::new();

    let mut msgs = vec![Message::user_text("inspect codebase")];
    // Old huge read (> 8 KiB) — eligible to fold with a generous head+tail preview (> 1 KiB).
    msgs.push(make_tool_asst_with_args(
        "c0",
        "read_file",
        json!({ "path": "src/big.rs" }),
    ));
    msgs.push(make_tr(
        "c0",
        "read_file",
        format!(
            "HEAD_MARKER {}\n{} TAIL_MARKER",
            "a".repeat(20_000),
            "b".repeat(20_000)
        ),
    ));
    // Old medium read (< 8 KiB, 4 KiB) — MUST stay verbatim (never folded under 8 KiB floor).
    msgs.push(make_tool_asst_with_args(
        "c1",
        "read_file",
        json!({ "path": "src/medium.rs" }),
    ));
    msgs.push(make_tr("c1", "read_file", "M".repeat(4_000)));
    // Second huge old read to push total past 19,576 trigger tokens so Stage 1 pruning activates
    // and can satisfy below 14,682 without hard compaction.
    msgs.push(make_tool_asst_with_args(
        "c2",
        "read_file",
        json!({ "path": "src/big2.rs" }),
    ));
    msgs.push(make_tr("c2", "read_file", "C".repeat(48_000)));
    // 7 recent tool results (exceeding keep_recent_tool_results=6) where `c_tail_big` (16 KiB ≈
    // 4,000 tokens >= 3,686 retain_tokens) satisfies the verbatim tail budget on its own -> MUST
    // stay verbatim while `c0` and `c2` before it fold cleanly below satisfied_tokens (14,682).
    msgs.push(make_tool_asst_with_args(
        "c_tail_big",
        "read_file",
        json!({ "path": "src/recent_tail.rs" }),
    ));
    msgs.push(make_tr("c_tail_big", "read_file", "R".repeat(16_000)));
    for idx in 0..6 {
        let id = format!("c_recent_{idx}");
        msgs.push(make_tool_asst_with_args(
            &id,
            "read_file",
            json!({ "path": format!("src/small_{idx}.rs") }),
        ));
        msgs.push(make_tr(&id, "read_file", format!("ok_{idx}")));
    }

    let res = policy
        .prepare_context(ContextView {
            session_id: "s-gentle",
            run_id: "r-gentle",
            turn: 10,
            model_alias: Some("m"),
            model_context_window: Some(32_768),
            model_max_output_tokens: Some(8_192),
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
            ctx: &app.root,
            cancel: &cancel,
        })
        .await
        .expect("prepare gentle prune");

    assert_eq!(res.decision.stage, CompactionStage::MicroPrune);
    // Index 2 (c0, 40 KiB): folded with generous preview (> 1000B) preserving both HEAD & TAIL.
    let c0_text = first_tr_text(&res.context.messages[2]);
    assert!(
        c0_text.starts_with("[pruned old tool_result for `read_file`"),
        "expected c0 to be pruned, got: {}",
        &c0_text[..c0_text.len().min(120)]
    );
    assert!(
        c0_text.len() > 1_000 && c0_text.contains("HEAD_MARKER") && c0_text.contains("TAIL_MARKER"),
        "gentle preview must keep generous head+tail instead of 160B amnesia cap: len={}",
        c0_text.len()
    );
    // Index 4 (c1, 4 KiB < 8 KiB): preserved verbatim.
    assert_eq!(first_tr_text(&res.context.messages[4]), "M".repeat(4_000));
    // Index 8 (c_tail_big, 16 KiB): protected by retain_tokens even though 6 newer results follow.
    assert_eq!(
        first_tr_text(&res.context.messages[8]),
        "R".repeat(16_000),
        "retain_tokens must protect recent tail tool results from folding"
    );
}

#[tokio::test]
async fn cache_safe_prefix_reusing_summarizer_preserves_cache_key_and_falls_back_on_bad_reply() {
    struct ScriptedProvider {
        captured: Arc<Mutex<Vec<ProviderCallRequest>>>,
        replies: Arc<Mutex<VecDeque<AssistantMessage>>>,
    }

    impl ExternService for ScriptedProvider {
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
            let req: ProviderCallRequest = serde_json::from_value(args).expect("decode req");
            self.captured.lock().expect("lock").push(req);
            let reply = self
                .replies
                .lock()
                .expect("lock")
                .pop_front()
                .expect("scripted reply available");
            Box::pin(async move { Ok(serde_json::to_value(reply).expect("encode reply")) })
        }
    }

    struct ScriptedPlugin(Arc<ScriptedProvider>);
    impl Plugin for ScriptedPlugin {
        fn name(&self) -> &str {
            "scripted-provider"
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

    let make_reply =
        |content: Vec<ContentBlock>, stop_reason: StopReason, input: u64, output: u64| {
            AssistantMessage {
                content,
                api: Api::OpenAiCompletions,
                provider: "p".to_string(),
                model: "deepseek-reasoner".to_string(),
                usage: Usage {
                    input,
                    output,
                    total_tokens: input + output,
                    ..Usage::default()
                },
                stop_reason,
                error_message: None,
                response_id: None,
                timestamp: 1,
            }
        };

    let captured = Arc::new(Mutex::new(Vec::new()));
    let replies = Arc::new(Mutex::new(VecDeque::from([
        // Case A: clean cache-safe summary reply
        make_reply(
            vec![ContentBlock::Text {
                text: "## Goal\nCache-safe summary".to_string(),
                phase: None,
                item_id: None,
                is_refusal: false,
            }],
            StopReason::Stop,
            1_000,
            120,
        ),
        // Case B attempt 1 (cache-safe): truncated Length -> MUST be rejected
        make_reply(
            vec![ContentBlock::Text {
                text: "truncated...".to_string(),
                phase: None,
                item_id: None,
                is_refusal: false,
            }],
            StopReason::Length,
            1_000,
            200,
        ),
        // Case B attempt 2 (standalone fallback): valid Stop text
        make_reply(
            vec![ContentBlock::Text {
                text: "## Goal\nStandalone fallback after Length".to_string(),
                phase: None,
                item_id: None,
                is_refusal: false,
            }],
            StopReason::Stop,
            500,
            90,
        ),
        // Case C attempt 1 (cache-safe): attempted ToolCall -> MUST be rejected
        make_reply(
            vec![ContentBlock::ToolCall {
                id: "tc_bad".to_string(),
                name: "read_file".to_string(),
                arguments: json!({ "path": "src/lib.rs" }),
                raw_arguments: r#"{"path":"src/lib.rs"}"#.to_string(),
                parse_error: None,
                incomplete: false,
            }],
            StopReason::ToolUse,
            900,
            40,
        ),
        // Case C attempt 2 (standalone fallback): valid Stop text
        make_reply(
            vec![ContentBlock::Text {
                text: "## Goal\nStandalone fallback after ToolCall".to_string(),
                phase: None,
                item_id: None,
                is_refusal: false,
            }],
            StopReason::Stop,
            400,
            80,
        ),
    ])));

    let app = App::new();
    app.plugin(
        Arc::new(ScriptedPlugin(Arc::new(ScriptedProvider {
            captured: Arc::clone(&captured),
            replies,
        }))),
        Config::Null,
    )
    .await
    .expect("mount scripted provider");

    let summarizer = ProviderContextSummarizer::new(None);
    let cancel = CancelToken::new();
    let live_tools = vec![ToolDefinition {
        name: "read_file".to_string(),
        description: "Read a file".to_string(),
        parameters: json!({ "type": "object" }),
        strict: None,
    }];
    let prefix = vec![
        Message::user_text("fix parser bug"),
        make_tool_asst_with_args("c1", "read_file", json!({ "path": "src/parser.rs" })),
        make_tr("c1", "read_file", "fn parse() {}".to_string()),
    ];

    // Case A: Cache-Safe primary path succeeds on 1st call.
    let out_a = summarizer
        .summarize_with_usage(SummarizeRequest {
            session_id: "s-cache-safe",
            run_id: "r-a",
            model_alias: Some("deepseek-reasoner"),
            model_max_output_tokens: Some(64_000),
            model_reasoning: true,
            summarizer_model: None,
            live_system_prompt: Some("LIVE_SYSTEM_PROMPT"),
            live_tools: &live_tools,
            compaction_level: 0,
            messages: &prefix,
            ctx: &app.root,
            cancel: &cancel,
        })
        .await
        .expect("case A");
    assert_eq!(out_a.text, "## Goal\nCache-safe summary");

    // Case B: Cache-Safe reply with StopReason::Length falls back to standalone & merges usage.
    let out_b = summarizer
        .summarize_with_usage(SummarizeRequest {
            session_id: "s-cache-safe",
            run_id: "r-b",
            model_alias: Some("deepseek-reasoner"),
            model_max_output_tokens: Some(64_000),
            model_reasoning: true,
            summarizer_model: None,
            live_system_prompt: Some("LIVE_SYSTEM_PROMPT"),
            live_tools: &live_tools,
            compaction_level: 0,
            messages: &prefix,
            ctx: &app.root,
            cancel: &cancel,
        })
        .await
        .expect("case B");
    assert_eq!(out_b.text, "## Goal\nStandalone fallback after Length");
    let usage_b = out_b.usage.expect("merged usage B");
    assert_eq!(usage_b.input, 1_500);
    assert_eq!(usage_b.output, 290);

    // Case C: Cache-Safe reply with ToolCall falls back to standalone & merges usage.
    let out_c = summarizer
        .summarize_with_usage(SummarizeRequest {
            session_id: "s-cache-safe",
            run_id: "r-c",
            model_alias: Some("deepseek-reasoner"),
            model_max_output_tokens: Some(64_000),
            model_reasoning: true,
            summarizer_model: None,
            live_system_prompt: Some("LIVE_SYSTEM_PROMPT"),
            live_tools: &live_tools,
            compaction_level: 0,
            messages: &prefix,
            ctx: &app.root,
            cancel: &cancel,
        })
        .await
        .expect("case C");
    assert_eq!(out_c.text, "## Goal\nStandalone fallback after ToolCall");
    let usage_c = out_c.usage.expect("merged usage C");
    assert_eq!(usage_c.input, 1_300);
    assert_eq!(usage_c.output, 120);

    {
        let reqs = captured.lock().expect("lock");
        assert_eq!(reqs.len(), 5);
        // Verify req[0] (Case A cache-safe fork): identical system prompt, tools, prefix + directive,
        // session cache key, and disable_reasoning == false so KV cache is NOT invalidated.
        assert_eq!(
            reqs[0].context.system_prompt.as_deref(),
            Some("LIVE_SYSTEM_PROMPT")
        );
        assert_eq!(reqs[0].context.tools.len(), 1);
        assert_eq!(reqs[0].context.messages.len(), prefix.len() + 1);
        assert_eq!(reqs[0].options.cache_key.as_deref(), Some("s-cache-safe"));
        assert!(!reqs[0].options.disable_reasoning);

        // Verify req[2] (Case B standalone fallback): empty tools, 1 rendered message, disable_reasoning == true.
        assert!(reqs[2].context.tools.is_empty());
        assert_eq!(reqs[2].context.messages.len(), 1);
        assert!(reqs[2].options.disable_reasoning);
    }

    app.close().await;
}

#[tokio::test]
async fn hard_compact_enforces_strict_shrink_gate_and_tracks_deterministic_file_ops() {
    struct FixedSummarizer(String);
    impl ContextSummarizer for FixedSummarizer {
        fn summarize(&self, _req: SummarizeRequest<'_>) -> BoxFuture<ContextResult<String>> {
            let text = self.0.clone();
            Box::pin(async move { Ok(text) })
        }
    }

    let app = App::new();
    let cancel = CancelToken::new();
    let cfg = ContextPolicyConfig {
        soft_prune_tokens: 400,
        hard_compact_tokens: 800,
        keep_recent_tool_results: 1,
        keep_recent_messages: 2,
        folded_result_min_bytes: 8_192,
        max_overflow_retries: 2,
    };

    // Prefix exceeds 1024 tokens and exercises read_file, edit_file, write_file, and apply_patch
    // via BOTH `patch` and `input` alias keys.
    let msgs = vec![
        Message::user_text("refactor parser and tests"),
        make_tool_asst_with_args("c1", "read_file", json!({ "path": "src/read_only.rs" })),
        make_tr("c1", "read_file", "pub fn alpha() {}\n".repeat(120)),
        make_tool_asst_with_args("c2", "read_file", json!({ "path": "src/edited.rs" })),
        make_tr("c2", "read_file", "pub fn beta() {}\n".repeat(120)),
        make_tool_asst_with_args("c3", "edit_file", json!({ "path": "src/edited.rs" })),
        make_tr("c3", "edit_file", "ok".to_string()),
        make_tool_asst_with_args(
            "c4",
            "apply_patch",
            json!({ "patch": "*** Begin Patch\n*** Update File: src/patched_canonical.rs\n@@\n-a\n+b\n*** End Patch" }),
        ),
        make_tr("c4", "apply_patch", "ok".to_string()),
        make_tool_asst_with_args(
            "c5",
            "apply_patch",
            json!({ "input": "*** Begin Patch\n*** Add File: src/patched_input_alias.rs\n+pub fn x() {}\n*** End Patch" }),
        ),
        make_tr("c5", "apply_patch", "ok".to_string()),
        Message::user_text("keep recent 1"),
        Message::user_text("keep recent 2"),
    ];

    // 1. Concise summary -> deterministic `<read-files>` and `<modified-files>` appended cleanly,
    //    with `src/edited.rs` promoted out of `<read-files>` into `<modified-files>`.
    let concise_policy = DefaultContextPolicy::new(cfg.clone()).with_summarizer(Arc::new(
        FixedSummarizer("## Goal\nRefactored parser".to_string()),
    ));
    let res_ok = concise_policy
        .prepare_context(ContextView {
            session_id: "s-files",
            run_id: "r-files",
            turn: 6,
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
            ctx: &app.root,
            cancel: &cancel,
        })
        .await
        .expect("concise hard compact");
    assert_eq!(res_ok.decision.stage, CompactionStage::HardCompact);
    assert!(!res_ok.decision.summarizer_degraded);
    let cp = res_ok.new_checkpoint.expect("checkpoint");
    assert!(
        cp.summary
            .contains("<read-files>\nsrc/read_only.rs\n</read-files>"),
        "{}",
        cp.summary
    );
    assert!(cp.summary.contains("src/edited.rs"), "{}", cp.summary);
    assert!(
        cp.summary.contains("src/patched_canonical.rs"),
        "{}",
        cp.summary
    );
    assert!(
        cp.summary.contains("src/patched_input_alias.rs"),
        "{}",
        cp.summary
    );
    // `src/edited.rs` was both read and edited, so it must NOT appear in `<read-files>`.
    let read_section = cp
        .summary
        .split("<read-files>")
        .nth(1)
        .and_then(|s| s.split("</read-files>").next())
        .expect("<read-files> block");
    assert!(!read_section.contains("src/edited.rs"));

    // 2. Anti-shrinking bloated summary (>= prefix_tokens) -> strict shrink gate rejects it,
    //    marks `summarizer_degraded = true`, and degrades to smaller deterministic digest.
    let bloated_policy = DefaultContextPolicy::new(cfg).with_summarizer(Arc::new(FixedSummarizer(
        "bloated repetition ".repeat(2_000),
    )));
    let res_degraded = bloated_policy
        .prepare_context(ContextView {
            session_id: "s-shrink",
            run_id: "r-shrink",
            turn: 6,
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
            ctx: &app.root,
            cancel: &cancel,
        })
        .await
        .expect("bloated summary degrades");
    assert_eq!(res_degraded.decision.stage, CompactionStage::HardCompact);
    assert!(res_degraded.decision.summarizer_degraded);
    let degraded_cp = res_degraded.new_checkpoint.expect("degraded checkpoint");
    assert!(
        degraded_cp.summary.len() < 4_000,
        "degraded digest must actually shrink prefix: len={}",
        degraded_cp.summary.len()
    );
    assert!(degraded_cp.summary.contains("<modified-files>"));
}

#[tokio::test]
async fn post_compaction_tier2_drift_calibration_scales_only_under_matching_fingerprint() {
    let policy = DefaultContextPolicy::new(ContextPolicyConfig {
        soft_prune_tokens: 10_000,
        hard_compact_tokens: 20_000,
        keep_recent_tool_results: 2,
        keep_recent_messages: 2,
        folded_result_min_bytes: 8_192,
        max_overflow_retries: 2,
    });
    let app = App::new();
    let cancel = CancelToken::new();

    let msgs = vec![
        Message::user_text("old turn 1"),
        Message::user_text("old turn 2"),
        Message::user_text("post-compaction turn ".repeat(80)),
    ];
    let cp = CompactionCheckpoint {
        covered_until: 2,
        pruned_until: 2,
        summary: "prior summary".to_string(),
        created_at_ms: 100,
        folded_min_bytes: None,
    };
    let req_fp = context_request_fingerprint(Some("m"), Some("sys"), &[], false, false);

    // Baseline raw heuristic tokens without UsageCheckpoint.
    let raw = policy
        .prepare_context(ContextView {
            session_id: "s-t2",
            run_id: "r-t2",
            turn: 3,
            model_alias: Some("m"),
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: Some("sys"),
            messages: &msgs,
            compaction_checkpoint: Some(&cp),
            tools: &[],
            tool_choice: None,
            compaction_level: 0,
            usage_checkpoint: None,
            strip_images: false,
            strip_reasoning: false,
            ctx: &app.root,
            cancel: &cancel,
        })
        .await
        .expect("raw");
    let raw_tokens = raw.decision.tokens_before;
    assert!(raw_tokens >= 100, "raw_tokens={raw_tokens}");
    assert_eq!(raw.decision.heuristic_tokens_after, raw_tokens);

    // Stale pre-compaction UsageCheckpoint (covered_until=0 != 2) with 1.4x measured/heuristic
    // drift and MATCHING request_fingerprint -> Tier-2 scales heuristic by ~1.4x.
    let uc_drift = UsageCheckpoint {
        measured_prompt_tokens: 1_400,
        heuristic_prompt_tokens: 1_000,
        authoritative_len: 2,
        covered_until: 0,
        pruned_until: 0,
        compaction_level: 0,
        request_fingerprint: req_fp,
        prefix_fingerprint: 999,
    };
    let scaled = policy
        .prepare_context(ContextView {
            session_id: "s-t2",
            run_id: "r-t2",
            turn: 3,
            model_alias: Some("m"),
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: Some("sys"),
            messages: &msgs,
            compaction_checkpoint: Some(&cp),
            tools: &[],
            tool_choice: None,
            compaction_level: 0,
            usage_checkpoint: Some(&uc_drift),
            strip_images: false,
            strip_reasoning: false,
            ctx: &app.root,
            cancel: &cancel,
        })
        .await
        .expect("scaled");
    let expected = (raw_tokens * 1_400) / 1_000;
    assert_eq!(scaled.decision.tokens_before, expected);
    // `heuristic_tokens_after` always reports the uncalibrated heuristic so future drift ratios
    // remain unbiased.
    assert_eq!(scaled.decision.heuristic_tokens_after, raw_tokens);

    // Mismatched request_fingerprint (e.g. model switched) MUST NOT scale.
    let uc_mismatch = UsageCheckpoint {
        request_fingerprint: req_fp ^ 1,
        ..uc_drift
    };
    let unscaled = policy
        .prepare_context(ContextView {
            session_id: "s-t2",
            run_id: "r-t2",
            turn: 3,
            model_alias: Some("m"),
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: Some("sys"),
            messages: &msgs,
            compaction_checkpoint: Some(&cp),
            tools: &[],
            tool_choice: None,
            compaction_level: 0,
            usage_checkpoint: Some(&uc_mismatch),
            strip_images: false,
            strip_reasoning: false,
            ctx: &app.root,
            cancel: &cancel,
        })
        .await
        .expect("unscaled");
    assert_eq!(unscaled.decision.tokens_before, raw_tokens);
}
