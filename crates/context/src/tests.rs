use crate::config::{effective_token_thresholds, ContextPolicyConfig};
use crate::estimate::{
    estimate_context_tokens, estimate_text_tokens, measure_messages, IMAGE_TOKEN_ESTIMATE,
    MESSAGE_FRAMING_TOKENS,
};
use crate::policy::{ContextPolicy, ContextView, DefaultContextPolicy};
use crate::prune::{
    deterministic_prefix_digest, find_safe_compaction_cut, prune_old_tool_results,
    render_messages_for_summary, PruneOptions,
};
use corin::core::CancelToken;
use elfin_ir::{
    context_request_fingerprint, messages_prefix_fingerprint, Api, AssistantMessage,
    CompactionCheckpoint, ContentBlock, ImageContent, Message, StopReason, ToolDefinition,
    ToolResultMessage, Usage, UsageCheckpoint, UserContent,
};

fn make_tool_asst(call_id: &str, name: &str) -> Message {
    Message::Assistant(AssistantMessage {
        content: vec![ContentBlock::ToolCall {
            id: call_id.to_string(),
            name: name.to_string(),
            arguments: serde_json::json!({}),
            raw_arguments: "{}".to_string(),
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
        timestamp: 1,
    })
}

fn make_tr(call_id: &str, name: &str, body: String) -> Message {
    Message::ToolResult(ToolResultMessage::new(
        call_id,
        name,
        vec![UserContent::text(body)],
        false,
        2,
    ))
}

fn base_view<'a>(
    msgs: &'a [Message],
    ctx: &'a corin::core::Ctx,
    cancel: &'a CancelToken,
) -> ContextView<'a> {
    ContextView {
        session_id: "s",
        run_id: "r",
        turn: 1,
        model_alias: None,
        model_context_window: None,
        model_max_output_tokens: None,
        model_reasoning: false,
        summarizer_model: None,
        system_prompt: None,
        messages: msgs,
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
        ctx,
        cancel,
    }
}

#[test]
fn safe_compaction_cut_never_splits_tool_call_from_tool_result() {
    let msgs = vec![
        Message::user_text("u1"),
        make_tool_asst("c1", "read_file"),
        make_tr("c1", "read_file", "x".repeat(2000)),
        make_tool_asst("c2", "read_file"),
        make_tr("c2", "read_file", "y".repeat(2000)),
        Message::user_text("u2"),
    ];
    let cut = find_safe_compaction_cut(&msgs, 2, false, 1).unwrap();
    assert_eq!(cut, 3);
    assert!(matches!(msgs[cut], Message::Assistant(_)));
}

#[test]
fn deterministic_pruning_keeps_recent_and_folds_older_tool_results() {
    let mut msgs = vec![
        Message::user_text("start"),
        make_tool_asst("c1", "read_file"),
        make_tr("c1", "read_file", "A".repeat(4000)),
        make_tool_asst("c2", "search_files"),
        make_tr("c2", "search_files", "B".repeat(4000)),
    ];
    let mut totals = measure_messages(&msgs);
    prune_old_tool_results(
        &mut msgs,
        &mut totals,
        PruneOptions {
            keep_recent: 1,
            retain_tokens: 0,
            min_fold_bytes: 512,
            preview_bytes: 64,
            emit_artifact_pointers: false,
            preserve_active_skills: true,
            compaction_level: 0,
            estimate_opts: crate::estimate::EstimateOptions::default(),
        },
    );
    let Message::ToolResult(old_tr) = &msgs[2] else {
        panic!("expected tool result");
    };
    let Message::ToolResult(new_tr) = &msgs[4] else {
        panic!("expected tool result");
    };
    let UserContent::Text { text: old_t } = &old_tr.content[0] else {
        panic!("expected text");
    };
    let UserContent::Text { text: new_t } = &new_tr.content[0] else {
        panic!("expected text");
    };
    assert!(old_t.starts_with("[pruned old tool_result for `read_file`"));
    assert_eq!(new_t.len(), 4000);
    assert_eq!(totals.bytes, elfin_ir::messages_content_byte_size(&msgs));
}

#[test]
fn token_estimator_uses_fixed_image_cost_and_cjk_weighting() {
    let img_msg = Message::User {
        content: vec![UserContent::Image(ImageContent {
            mime_type: "image/png".to_string(),
            data: "A".repeat(500_000),
            is_url: false,
        })],
        timestamp: 1,
        synthetic: false,
    };
    let img_tokens = estimate_context_tokens(None, &[img_msg], &[]);
    assert_eq!(img_tokens, IMAGE_TOKEN_ESTIMATE + MESSAGE_FRAMING_TOKENS);

    let cjk = "中".repeat(100);
    let cjk_tokens = estimate_text_tokens(&cjk);
    assert_eq!(cjk_tokens, 150);

    let (soft, hard) =
        effective_token_thresholds(&ContextPolicyConfig::default(), Some(8_192), Some(2_048));
    assert_eq!((soft, hard), (4_608, 4_608), "soft={soft} hard={hard}");

    // Large-window models scale the unified pressure gate purely from the model window (no static
    // 160K/240K cap), keeping sessions append-only until real window pressure arrives, while
    // explicit caller overrides stay honored.
    let (soft_128k, hard_128k) =
        effective_token_thresholds(&ContextPolicyConfig::default(), Some(128_000), Some(8_192));
    assert_eq!(
        (soft_128k, hard_128k),
        (102_400, 102_400),
        "soft_128k={soft_128k} hard_128k={hard_128k}"
    );
    let (soft_1m, hard_1m) = effective_token_thresholds(
        &ContextPolicyConfig::default(),
        Some(1_048_576),
        Some(16_384),
    );
    assert_eq!(soft_1m, 838_860);
    assert_eq!(hard_1m, 838_860);

    let custom = ContextPolicyConfig {
        soft_prune_tokens: 12_000,
        hard_compact_tokens: 24_000,
        ..ContextPolicyConfig::default()
    };
    let (soft_custom, hard_custom) =
        effective_token_thresholds(&custom, Some(1_048_576), Some(8_192));
    assert_eq!(soft_custom, 12_000);
    assert_eq!(hard_custom, 24_000);

    // Some(0) max_output_tokens must fall back to DEFAULT_RESERVED_OUTPUT_TOKENS (same as None),
    // not collapse reserved output headroom to 0.
    let (soft_zero_out, hard_zero_out) =
        effective_token_thresholds(&ContextPolicyConfig::default(), Some(8_192), Some(0));
    let (soft_none_out, hard_none_out) =
        effective_token_thresholds(&ContextPolicyConfig::default(), Some(8_192), None);
    assert_eq!(
        (soft_zero_out, hard_zero_out),
        (soft_none_out, hard_none_out)
    );

    // Tiny windows (< 1024) must never produce thresholds exceeding the window itself.
    for tiny in [1u32, 2, 64, 512, 1023] {
        let (soft_tiny, hard_tiny) =
            effective_token_thresholds(&ContextPolicyConfig::default(), Some(tiny), None);
        assert!(
            soft_tiny >= 1 && soft_tiny <= hard_tiny && hard_tiny <= tiny as usize,
            "tiny={tiny} soft={soft_tiny} hard={hard_tiny}"
        );
    }
}

#[test]
fn summary_render_and_digest_preserve_initial_goal_and_most_recent_tail() {
    let mut msgs = Vec::new();
    msgs.push(Message::user_text("INITIAL_GOAL_KEEP_ME"));
    for i in 1..=60 {
        msgs.push(Message::user_text(format!(
            "MIDDLE_MSG_{i}_{}",
            "x".repeat(450)
        )));
    }
    msgs.push(Message::user_text("LATEST_CRITICAL_ERROR_KEEP_ME"));

    let rendered = render_messages_for_summary(&msgs, 4_000);
    assert!(rendered.contains("INITIAL_GOAL_KEEP_ME"), "{rendered}");
    assert!(
        rendered.contains("LATEST_CRITICAL_ERROR_KEEP_ME"),
        "{rendered}"
    );
    assert!(rendered.contains("middle message(s) omitted"), "{rendered}");

    let digest = deterministic_prefix_digest(&msgs);
    assert!(digest.contains("INITIAL_GOAL_KEEP_ME"), "{digest}");
    assert!(digest.contains("LATEST_CRITICAL_ERROR_KEEP_ME"), "{digest}");
}

#[tokio::test]
async fn pinned_pruned_until_watermark_prevents_sliding_window_prefix_churn() {
    let policy = DefaultContextPolicy::new(ContextPolicyConfig {
        soft_prune_tokens: 1_200,
        hard_compact_tokens: 2_800,
        keep_recent_tool_results: 2,
        keep_recent_messages: 4,
        folded_result_min_bytes: 256,
        ..ContextPolicyConfig::default()
    });
    let app = corin::core::App::new();
    let cancel = CancelToken::new();

    let mut msgs = vec![Message::user_text("start")];
    for i in 0..4 {
        msgs.push(Message::Assistant(AssistantMessage {
            content: vec![ContentBlock::ToolCall {
                id: format!("tc_{i}"),
                name: "read_file".into(),
                arguments: serde_json::json!({"path": "a.rs"}),
                raw_arguments: String::new(),
                parse_error: None,
                incomplete: false,
            }],
            api: elfin_ir::Api::OpenAiCompletions,
            stop_reason: elfin_ir::StopReason::ToolUse,
            usage: Default::default(),
            model: "m".into(),
            provider: "p".into(),
            response_id: None,
            error_message: None,
            timestamp: i as u64,
        }));
        msgs.push(Message::ToolResult(ToolResultMessage::new(
            format!("tc_{i}"),
            "read_file",
            vec![UserContent::text("A".repeat(1_400))],
            false,
            i as u64,
        )));
    }

    let p1 = policy
        .prepare_context(ContextView {
            system_prompt: Some("sys"),
            ..base_view(&msgs, &app.root, &cancel)
        })
        .await
        .expect("p1");
    let cp = p1.new_checkpoint.expect("soft prune must pin pruned_until");
    assert_eq!(cp.covered_until, 0);
    assert!(cp.pruned_until > 0);
    let mut prev_projected = p1.context.messages;

    for step in 4..7 {
        msgs.push(Message::Assistant(AssistantMessage {
            content: vec![ContentBlock::ToolCall {
                id: format!("tc_{step}"),
                name: "read_file".into(),
                arguments: serde_json::json!({"path": "b.rs"}),
                raw_arguments: String::new(),
                parse_error: None,
                incomplete: false,
            }],
            api: elfin_ir::Api::OpenAiCompletions,
            stop_reason: elfin_ir::StopReason::ToolUse,
            usage: Default::default(),
            model: "m".into(),
            provider: "p".into(),
            response_id: None,
            error_message: None,
            timestamp: step as u64,
        }));
        msgs.push(Message::ToolResult(ToolResultMessage::new(
            format!("tc_{step}"),
            "read_file",
            vec![UserContent::text("ok")],
            false,
            step as u64,
        )));

        let next = policy
            .prepare_context(ContextView {
                turn: step as u32,
                system_prompt: Some("sys"),
                compaction_checkpoint: Some(&cp),
                ..base_view(&msgs, &app.root, &cancel)
            })
            .await
            .expect("next");
        assert!(
            next.new_checkpoint.is_none(),
            "hysteresis should hold without re-pruning under soft_prune_tokens"
        );
        assert_eq!(
            &next.context.messages[..prev_projected.len()],
            prev_projected.as_slice(),
            "historical prefix must stay strictly append-only at step {step}"
        );
        prev_projected = next.context.messages;
    }
    app.close().await;
}

#[tokio::test]
async fn soft_and_hard_thresholds_include_system_and_tools_with_pinned_watermark() {
    let policy = DefaultContextPolicy::new(ContextPolicyConfig {
        soft_prune_tokens: 400,
        hard_compact_tokens: 900,
        keep_recent_tool_results: 1,
        keep_recent_messages: 2,
        folded_result_min_bytes: 128,
        ..ContextPolicyConfig::default()
    });
    let app = corin::core::App::new();
    let cancel = CancelToken::new();

    let msgs = vec![
        Message::user_text("start"),
        make_tool_asst("tc_0", "read_file"),
        make_tr("tc_0", "read_file", "A".repeat(450)),
        make_tool_asst("tc_1", "read_file"),
        make_tr("tc_1", "read_file", "B".repeat(450)),
    ];
    let cp = CompactionCheckpoint {
        covered_until: 0,
        pruned_until: 1,
        summary: String::new(),
        created_at_ms: 0,
        folded_min_bytes: None,
        preserved_skills_frozen: None,
    };
    let sys_prompt = "S".repeat(400);
    let tools = vec![ToolDefinition {
        name: "read_file".to_string(),
        description: "D".repeat(400),
        parameters: serde_json::json!({ "type": "object" }),
        strict: None,
    }];

    let prepared = policy
        .prepare_context(ContextView {
            session_id: "s-overhead",
            run_id: "r-overhead",
            turn: 2,
            system_prompt: Some(&sys_prompt),
            compaction_checkpoint: Some(&cp),
            tools: &tools,
            ..base_view(&msgs, &app.root, &cancel)
        })
        .await
        .expect("prepare_context");

    assert!(
        prepared.new_checkpoint.is_some(),
        "system_prompt + tools overhead must count toward soft_prune_tokens"
    );
    let Message::ToolResult(old_tr) = &prepared.context.messages[2] else {
        panic!("expected ToolResult at index 2");
    };
    let UserContent::Text { text } = &old_tr.content[0] else {
        panic!("expected folded text");
    };
    assert!(text.starts_with("[pruned old tool_result for `read_file`"));
    app.close().await;
}

#[tokio::test]
async fn usage_checkpoint_positive_calibration_and_sanity_bounds() {
    let policy = DefaultContextPolicy::new(ContextPolicyConfig {
        soft_prune_tokens: 500,
        hard_compact_tokens: 2_500,
        keep_recent_tool_results: 1,
        keep_recent_messages: 2,
        folded_result_min_bytes: 128,
        ..ContextPolicyConfig::default()
    });
    let app = corin::core::App::new();
    let cancel = CancelToken::new();

    let prefix = vec![
        Message::user_text("start"),
        make_tool_asst("tc_1", "read_file"),
        make_tr("tc_1", "read_file", "A".repeat(800)),
    ];
    let mut full = prefix.clone();
    full.push(make_tool_asst("tc_2", "read_file"));
    full.push(make_tr("tc_2", "read_file", "ok".into()));

    let req_fp = context_request_fingerprint(None, Some("sys"), &[], false, false);
    let prefix_fp = messages_prefix_fingerprint(&prefix);
    let calibrated_uc = UsageCheckpoint {
        measured_prompt_tokens: 520,
        heuristic_prompt_tokens: 0,
        authoritative_len: prefix.len(),
        covered_until: 0,
        pruned_until: 0,
        compaction_level: 0,
        request_fingerprint: req_fp,
        prefix_fingerprint: prefix_fp,
        overlay_fingerprint: None,
    };
    let calibrated_res = policy
        .prepare_context(ContextView {
            session_id: "s-cal",
            run_id: "r-cal",
            turn: 2,
            system_prompt: Some("sys"),
            usage_checkpoint: Some(&calibrated_uc),
            ..base_view(&full, &app.root, &cancel)
        })
        .await
        .expect("calibrated prepare");
    assert!(
        calibrated_res.new_checkpoint.is_some(),
        "calibrated 520 + delta > 500 must trigger soft prune even when heuristic < 500"
    );

    let huge_msgs = vec![
        Message::user_text("start"),
        make_tool_asst("tc_1", "read_file"),
        make_tr("tc_1", "read_file", "X".repeat(16_000)),
        make_tool_asst("tc_2", "read_file"),
        make_tr("tc_2", "read_file", "ok".into()),
    ];
    let dummy_uc = UsageCheckpoint {
        measured_prompt_tokens: 20,
        heuristic_prompt_tokens: 0,
        authoritative_len: huge_msgs.len(),
        covered_until: 0,
        pruned_until: 0,
        compaction_level: 0,
        request_fingerprint: context_request_fingerprint(None, None, &[], false, false),
        prefix_fingerprint: messages_prefix_fingerprint(&huge_msgs),
        overlay_fingerprint: None,
    };
    let huge_res = policy
        .prepare_context(ContextView {
            session_id: "s-dummy",
            run_id: "r-dummy",
            turn: 2,
            usage_checkpoint: Some(&dummy_uc),
            ..base_view(&huge_msgs, &app.root, &cancel)
        })
        .await
        .expect("dummy prepare");
    assert!(
        huge_res.new_checkpoint.is_some(),
        "sanity bounds must reject implausible dummy measured_prompt_tokens"
    );
    app.close().await;
}

#[test]
fn fold_tool_result_is_idempotent_on_already_pruned_marker() {
    let mut tr = ToolResultMessage::new(
        "tc_1",
        "read_file",
        vec![UserContent::text("A".repeat(512))],
        false,
        1,
    );
    assert!(crate::prune::fold_tool_result_with_artifact(&mut tr, 128, 64, false, true).is_some());
    let folded_once = tr.content.clone();
    assert!(crate::prune::fold_tool_result_with_artifact(&mut tr, 32, 64, false, true).is_none());
    assert_eq!(tr.content, folded_once);
}

#[test]
fn prune_folds_content_while_preserving_typed_context_blocks_and_estimating_their_size() {
    let guidance = "[project guidance: AGENTS.md]\nNever break receipts during microCompact.";
    let mut tr = ToolResultMessage::new(
        "tc_ctx",
        "read_file",
        vec![UserContent::text("A".repeat(1024))],
        false,
        10,
    )
    .with_context_blocks(vec![guidance.to_string()]);

    let msg_with_ctx = Message::ToolResult(tr.clone());
    let msg_without_ctx = Message::ToolResult(ToolResultMessage::new(
        "tc_ctx",
        "read_file",
        vec![UserContent::text("A".repeat(1024))],
        false,
        10,
    ));
    let (bytes_with, toks_with) = crate::estimate::message_len_and_tokens(&msg_with_ctx);
    let (bytes_without, toks_without) = crate::estimate::message_len_and_tokens(&msg_without_ctx);
    assert_eq!(bytes_with, bytes_without + guidance.len());
    assert!(toks_with > toks_without);
    assert_eq!(
        crate::estimate::estimate_message_tokens(&msg_with_ctx),
        toks_with
    );

    // clone_with_fold folds tr.content while keeping tr.context_blocks 100% intact.
    let cloned_folded = crate::prune::clone_with_fold(
        &msg_with_ctx,
        128,
        64,
        false,
        true,
        &std::collections::HashSet::new(),
    );
    let Message::ToolResult(cloned_tr) = &cloned_folded else {
        panic!("expected ToolResult");
    };
    assert_eq!(cloned_tr.context_blocks, vec![guidance.to_string()]);
    assert!(
        matches!(&cloned_tr.content[0], UserContent::Text { text } if text.starts_with("[pruned old tool_result for `read_file`"))
    );

    // In-place fold_tool_result_with_artifact folds tr.content while keeping tr.context_blocks 100% intact.
    assert!(crate::prune::fold_tool_result_with_artifact(&mut tr, 128, 64, false, true).is_some());
    assert_eq!(tr.context_blocks, vec![guidance.to_string()]);
    let scope = elfin_ir::ToolExecutionScope::projected(None, &[Message::ToolResult(tr)]);
    assert!(scope
        .visible
        .contains(&elfin_ir::ToolExecutionScope::fingerprint(guidance)));
}

#[test]
fn effective_token_thresholds_scale_from_model_window_without_static_cap() {
    let default_cfg = ContextPolicyConfig::default();

    // 32K window scales down below default (48K / 80K) and honors output + safety headroom.
    let (soft_32k, hard_32k) = effective_token_thresholds(&default_cfg, Some(32_768), Some(8_192));
    assert_eq!((soft_32k, hard_32k), (19_576, 19_576));

    // 128K/8K scales to 80% of window (102.4K).
    let (soft_128k, hard_128k) =
        effective_token_thresholds(&default_cfg, Some(128_000), Some(8_192));
    assert_eq!((soft_128k, hard_128k), (102_400, 102_400));

    // 400K/64K reserves real output headroom (64K) + 5% safety margin (20K) -> 316K trigger,
    // never prematurely wiping KV cache at 160K/240K.
    let b_400k = crate::config::effective_budgets(&default_cfg, Some(400_000), Some(64_000));
    assert_eq!(b_400k.trigger_tokens, 316_000);
    assert_eq!(b_400k.hard_tokens, 316_000);
    assert_eq!(b_400k.satisfied_tokens, 237_000);
    assert_eq!(b_400k.retain_tokens, 50_400);

    // 1M window scales proportionally to 80% (~838.9K) with no static 160K/240K ceiling.
    let (soft_1m, hard_1m) =
        effective_token_thresholds(&default_cfg, Some(1_048_576), Some(16_384));
    assert_eq!((soft_1m, hard_1m), (838_860, 838_860));

    // Explicit caller override on 1M window is still honored up to model window capacity.
    let large_cfg = ContextPolicyConfig {
        soft_prune_tokens: 120_000,
        hard_compact_tokens: 200_000,
        ..ContextPolicyConfig::default()
    };
    let (soft_custom, hard_custom) =
        effective_token_thresholds(&large_cfg, Some(1_048_576), Some(16_384));
    assert_eq!(soft_custom, 120_000);
    assert_eq!(hard_custom, 200_000);

    // 128K/64K and 200K/64K cap reserved_out at win/4 (32K / 50K) instead of a fixed 20K cap.
    assert_eq!(
        effective_token_thresholds(&default_cfg, Some(128_000), Some(64_000)),
        (89_600, 89_600)
    );
    assert_eq!(
        effective_token_thresholds(&default_cfg, Some(200_000), Some(64_000)),
        (140_000, 140_000)
    );
    // Small window with huge max_output caps reserved_out at win/4 (4K) + safety_margin (3K) -> 9K.
    assert_eq!(
        effective_token_thresholds(&default_cfg, Some(16_000), Some(64_000)),
        (9_000, 9_000)
    );
}

#[tokio::test]
async fn provider_context_summarizer_preserves_usage_and_cost() {
    use crate::policy::{ContextSummarizer, ProviderContextSummarizer, SummarizeRequest};
    use corin::core::{App, BoxFuture, CallContext, Config, Ctx, Dyn, ExternService, Plugin};
    use elfin_ir::UsageCost;
    use std::sync::Arc;

    struct FakeProviderSvc;
    impl ExternService for FakeProviderSvc {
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
            _args: Config,
        ) -> BoxFuture<corin::core::Result<Config>> {
            Box::pin(async move {
                let msg = AssistantMessage {
                    content: vec![ContentBlock::Text {
                        text: "concise summary".to_string(),
                        phase: None,
                        item_id: None,
                        is_refusal: false,
                    }],
                    api: Api::OpenAiCompletions,
                    provider: "p".to_string(),
                    model: "m".to_string(),
                    usage: Usage {
                        input: 120,
                        output: 30,
                        total_tokens: 150,
                        cost: Some(UsageCost {
                            input: 0.02,
                            output: 0.03,
                            cache_read: 0.0,
                            cache_write: 0.0,
                            total: 0.05,
                        }),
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

    struct FakeProviderPlugin;
    impl Plugin for FakeProviderPlugin {
        fn name(&self) -> &str {
            "fake-provider"
        }
        fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<corin::core::Result<()>> {
            Box::pin(async move {
                let svc = Arc::new(FakeProviderSvc);
                ctx.provide(
                    "provider@1",
                    Dyn::shared(Arc::clone(&svc)).with_adapter(svc),
                )?;
                Ok(())
            })
        }
    }

    let app = App::new();
    app.plugin(Arc::new(FakeProviderPlugin), serde_json::json!(null))
        .await
        .unwrap();

    let summarizer = ProviderContextSummarizer::new(Some("m".to_string()));
    let cancel = CancelToken::new();
    let msgs = [Message::user_text("hello world")];
    let out = summarizer
        .summarize_with_usage(SummarizeRequest {
            session_id: "s1",
            run_id: "r1",
            model_alias: Some("m"),
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            live_system_prompt: None,
            live_tools: &[],
            compaction_level: 0,
            strip_images: false,
            strip_reasoning: false,
            live_wire_profile: None,
            messages: &msgs,
            ctx: &app.root,
            cancel: &cancel,
        })
        .await
        .unwrap();
    assert_eq!(out.text, "concise summary");
    let usage = out.usage.expect("usage must be preserved");
    assert_eq!(usage.input, 120);
    assert_eq!(usage.output, 30);
    assert_eq!(usage.total_tokens, 150);
    assert!((usage.cost.unwrap().total - 0.05).abs() < 1e-9);

    app.close().await;
}

#[test]
fn incremental_summary_render_preserves_prior_summary_beyond_600_bytes() {
    let tail_marker = "SECTION_5_PENDING_WORK_MARKER";
    let prior_summary = format!(
        "<context_summary compacted_messages=\"12\">\n{}\n{tail_marker}\n</context_summary>",
        "A".repeat(2000)
    );
    let msgs = [Message::synthetic_user_text(prior_summary, 1)];
    let rendered = crate::prune::render_messages_for_summary(&msgs, 48_000);
    assert!(
        rendered.contains(tail_marker),
        "prior <context_summary compacted_messages=...> beyond 1200 bytes must be preserved: {rendered}"
    );
    let digest = crate::prune::deterministic_prefix_digest(&msgs);
    assert!(
        digest.contains(tail_marker),
        "deterministic_prefix_digest must preserve prior <context_summary> beyond 160 bytes: {digest}"
    );
}

#[test]
fn shrink_extreme_messages_strictly_shrinks_medium_text_tool_calls_and_redacted_thinking() {
    let medium = "M".repeat(1030);
    let mut msgs = vec![
        Message::user_text(medium.clone()),
        Message::Assistant(AssistantMessage {
            content: vec![
                ContentBlock::ToolCall {
                    id: "tc_big".into(),
                    name: "write_file".into(),
                    arguments: serde_json::json!({"path": "a.rs", "content": "X".repeat(5000)}),
                    raw_arguments: format!(r#"{{"path":"a.rs","content":"{}"}}"#, "X".repeat(5000)),
                    parse_error: None,
                    incomplete: false,
                },
                ContentBlock::RedactedThinking {
                    data: "R".repeat(2000),
                },
                ContentBlock::Thinking {
                    thinking: "T".repeat(2000),
                    signature: Some("sig_keep_for_tool_use".to_string()),
                    item_id: None,
                    is_summary: false,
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
        Message::Assistant(AssistantMessage {
            content: vec![ContentBlock::RedactedThinking {
                data: "R".repeat(2000),
            }],
            api: Api::AnthropicMessages,
            provider: "anthropic".to_string(),
            model: "claude".to_string(),
            usage: Usage::default(),
            stop_reason: StopReason::Stop,
            error_message: None,
            response_id: None,
            timestamp: 2,
        }),
    ];
    crate::prune::shrink_extreme_messages(&mut msgs, 1024);
    if let Message::User { content, .. } = &msgs[0] {
        if let UserContent::Text { text } = &content[0] {
            assert!(
                text.len() < medium.len(),
                "1030B text must strictly shrink under 1024B budget, got {}B",
                text.len()
            );
        }
    }
    if let Message::Assistant(asst) = &msgs[1] {
        if let ContentBlock::ToolCall {
            arguments,
            raw_arguments,
            ..
        } = &asst.content[0]
        {
            assert!(raw_arguments.len() < 200);
            assert!(arguments.is_object());
        } else {
            panic!("expected compacted ToolCall");
        }
        // Signed Thinking and RedactedThinking paired with ToolCall must NEVER be dropped.
        assert_eq!(asst.content.len(), 3);
    }
    crate::prune::shrink_extreme_messages(&mut msgs, 512);
    if let Message::Assistant(asst) = &msgs[1] {
        assert_eq!(
            asst.content.len(),
            3,
            "signed Thinking and RedactedThinking paired with ToolCall must stay intact at <=512B"
        );
    }
    if let Message::Assistant(asst) = &msgs[2] {
        assert_eq!(
            asst.content.len(),
            1,
            "non-tool-call assistant emptied by dropping RedactedThinking must keep a non-empty placeholder"
        );
        assert!(matches!(
            &asst.content[0],
            ContentBlock::Text { text, .. } if text == "[omitted oversized assistant content]"
        ));
    }
}

#[test]
fn shrink_extreme_messages_drops_signed_thinking_and_shrinks_folded_tool_results() {
    let mut msgs = vec![
        Message::Assistant(AssistantMessage {
            content: vec![
                ContentBlock::Thinking {
                    thinking: "T".repeat(2000),
                    signature: Some("sig_abc".to_string()),
                    item_id: None,
                    is_summary: false,
                },
                ContentBlock::Thinking {
                    thinking: "U".repeat(2000),
                    signature: None,
                    item_id: None,
                    is_summary: false,
                },
                ContentBlock::Text {
                    text: "answer".to_string(),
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
        Message::ToolResult(ToolResultMessage::new(
            "tc1",
            "read_file",
            vec![UserContent::text(format!(
                "[pruned old tool_result for `read_file`]\n{}",
                "Z".repeat(2000)
            ))],
            false,
            2,
        )),
    ];

    crate::prune::shrink_extreme_messages(&mut msgs, 256);

    let Message::Assistant(asst) = &msgs[0] else {
        panic!("expected assistant");
    };
    assert!(
        !asst.content.iter().any(|b| matches!(
            b,
            ContentBlock::Thinking {
                signature: Some(_),
                ..
            }
        )),
        "signed thinking must be dropped rather than mutated"
    );
    assert!(
        asst.content.iter().any(|b| matches!(
            b,
            ContentBlock::Thinking {
                signature: None,
                thinking,
                ..
            } if thinking.contains("compacted due to context overflow")
        )),
        "unsigned thinking should be truncated"
    );

    let Message::ToolResult(tr) = &msgs[1] else {
        panic!("expected tool result");
    };
    let tr_len: usize = tr
        .content
        .iter()
        .map(|c| match c {
            UserContent::Text { text } => text.len(),
            UserContent::Image(_) => 0,
        })
        .sum();
    assert!(
        tr_len < 400,
        "already-folded tool result must shrink further on overflow, got {tr_len} bytes"
    );
}

#[tokio::test]
async fn calibrated_tokens_trigger_stage2_hard_compaction_when_raw_heuristic_is_below_hard_limit() {
    let app = corin::core::App::new();
    let cfg = ContextPolicyConfig {
        soft_prune_tokens: 200,
        hard_compact_tokens: 400,
        keep_recent_tool_results: 1,
        keep_recent_messages: 2,
        folded_result_min_bytes: 10_000, // nothing gets folded in Stage 1
        ..ContextPolicyConfig::default()
    };
    let policy = DefaultContextPolicy::new(cfg);
    let msgs = vec![
        Message::user_text("u1 ".repeat(30)),
        Message::Assistant(AssistantMessage {
            content: vec![ContentBlock::Text {
                text: "a1 ".repeat(30),
                phase: None,
                item_id: None,
                is_refusal: false,
            }],
            api: Api::OpenAiCompletions,
            provider: "p".into(),
            model: "m".into(),
            usage: Usage::default(),
            stop_reason: StopReason::Stop,
            error_message: None,
            response_id: None,
            timestamp: 1,
        }),
        Message::user_text("u2 ".repeat(30)),
        Message::Assistant(AssistantMessage {
            content: vec![ContentBlock::Text {
                text: "a2 ".repeat(30),
                phase: None,
                item_id: None,
                is_refusal: false,
            }],
            api: Api::OpenAiCompletions,
            provider: "p".into(),
            model: "m".into(),
            usage: Usage::default(),
            stop_reason: StopReason::Stop,
            error_message: None,
            response_id: None,
            timestamp: 2,
        }),
        Message::user_text("u3 ".repeat(30)),
    ];
    let uc = UsageCheckpoint {
        measured_prompt_tokens: 550, // > hard_compact_tokens (400), while raw heuristic is ~120
        heuristic_prompt_tokens: 0,
        authoritative_len: msgs.len(),
        covered_until: 0,
        pruned_until: 0,
        compaction_level: 0,
        request_fingerprint: context_request_fingerprint(None, None, &[], false, false),
        prefix_fingerprint: messages_prefix_fingerprint(&msgs),
        overlay_fingerprint: None,
    };
    let cancel = CancelToken::new();
    let res = policy
        .prepare_context(ContextView {
            session_id: "s-stage2-cal",
            run_id: "r-stage2-cal",
            turn: 2,
            usage_checkpoint: Some(&uc),
            ..base_view(&msgs, &app.root, &cancel)
        })
        .await
        .expect("calibrated hard compact");
    assert_eq!(res.decision.stage, elfin_ir::CompactionStage::HardCompact);
    assert!(res.new_checkpoint.is_some());
    app.close().await;
}

#[tokio::test]
async fn compact_context_preserves_checkpoint_without_magic_run_id() {
    let app = corin::core::App::new();
    let policy = DefaultContextPolicy::new(ContextPolicyConfig {
        keep_recent_messages: 1,
        ..ContextPolicyConfig::default()
    });
    // Short history where deterministic summary wrapper is longer than raw messages.
    let msgs = vec![
        Message::user_text("u1"),
        Message::Assistant(AssistantMessage {
            content: vec![ContentBlock::Text {
                text: "a1".into(),
                phase: None,
                item_id: None,
                is_refusal: false,
            }],
            api: Api::OpenAiCompletions,
            provider: "p".into(),
            model: "m".into(),
            usage: Usage::default(),
            stop_reason: StopReason::Stop,
            error_message: None,
            response_id: None,
            timestamp: 1,
        }),
        Message::user_text("u2"),
    ];
    let cancel = CancelToken::new();
    let prepared = policy
        .compact_context(ContextView {
            session_id: "s-explicit-compact",
            run_id: "arbitrary-caller-id",
            ..base_view(&msgs, &app.root, &cancel)
        })
        .await
        .expect("compact_context")
        .expect("prepared");
    assert!(
        prepared.new_checkpoint.is_some(),
        "explicit compact_context must preserve checkpoint regardless of run_id"
    );
    app.close().await;
}

#[test]
fn summary_render_preserves_tool_result_head_tail_and_parallel_tool_calls() {
    let head = "artifact: art_0123456789abcdef\nStarting pytest suite...";
    let tail = "FAILED tests/test_auth.py::test_token_refresh - AssertionError: expected 200";
    let big_output = format!("{head}\n{}\n{tail}", "middle log line\n".repeat(200));
    let mut calls = Vec::new();
    for i in 1..=5 {
        let path = format!("crates/mod_{i}/src/file_{i}.rs");
        calls.push(ContentBlock::ToolCall {
            id: format!("tc_{i}"),
            name: "edit_file".to_string(),
            arguments: serde_json::json!({ "path": path, "old_string": "foo", "new_string": "bar" }),
            raw_arguments: format!(r#"{{"path":"{path}","old_string":"foo","new_string":"bar"}}"#),
            parse_error: None,
            incomplete: false,
        });
    }
    let mut content = vec![ContentBlock::Text {
        text: "Applying five parallel edits across workspace modules.".to_string(),
        phase: None,
        item_id: None,
        is_refusal: false,
    }];
    content.extend(calls);
    let msgs = vec![
        Message::Assistant(AssistantMessage {
            content,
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
            "tc_1",
            "shell",
            vec![UserContent::text(big_output)],
            true,
            2,
        )),
    ];
    let rendered = render_messages_for_summary(&msgs, 48_000);
    assert!(rendered.contains("art_0123456789abcdef"), "{rendered}");
    assert!(rendered.contains("test_token_refresh"), "{rendered}");
    assert!(rendered.contains("B omitted"), "{rendered}");
    for i in 1..=5 {
        assert!(
            rendered.contains(&format!("crates/mod_{i}/src/file_{i}.rs")),
            "parallel tool call #{i} path dropped: {rendered}"
        );
    }
}
