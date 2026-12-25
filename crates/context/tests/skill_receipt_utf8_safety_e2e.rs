//! End-to-end UTF-8 safety tests for `SkillLoadReceipt::content_sha256` across Stage 1
//! micro-pruning, Stage 2 hard compaction, and `<active-skills>` checkpoint round-trips.

use corin::core::{App, CancelToken};
use elfin_context::{ContextPolicy, ContextPolicyConfig, ContextView, DefaultContextPolicy};
use elfin_ir::{
    parse_active_skills_section, Api, AssistantMessage, CompactionCheckpoint, CompactionStage,
    ContentBlock, Message, SkillLoadReceipt, SkillScope, StopReason, ToolResultMessage, Usage,
    UserContent,
};
use serde_json::json;

fn make_skill_load_exchange(
    call_id: &str,
    skill_id: &str,
    name: &str,
    sha256: &str,
    body_bytes: usize,
) -> (Message, Message) {
    let asst = Message::Assistant(AssistantMessage {
        content: vec![ContentBlock::ToolCall {
            id: call_id.to_string(),
            name: "skill".to_string(),
            arguments: json!({ "action": "load", "name": name }),
            raw_arguments: format!(r#"{{"action":"load","name":"{name}"}}"#),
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
    let mut tr = ToolResultMessage::new(
        call_id,
        "skill",
        vec![UserContent::text("S".repeat(body_bytes))],
        false,
        20,
    );
    tr.skill = Some(Box::new(SkillLoadReceipt {
        skill_id: skill_id.to_string(),
        name: name.to_string(),
        scope: SkillScope::Project,
        content_sha256: sha256.to_string(),
    }));
    (asst, Message::ToolResult(tr))
}

fn make_plain_exchange(call_id: &str, body_bytes: usize) -> (Message, Message) {
    let asst = Message::Assistant(AssistantMessage {
        content: vec![ContentBlock::ToolCall {
            id: call_id.to_string(),
            name: "read_file".to_string(),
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
        timestamp: 30,
    });
    let tr = Message::ToolResult(ToolResultMessage::new(
        call_id,
        "read_file",
        vec![UserContent::text("R".repeat(body_bytes))],
        false,
        40,
    ));
    (asst, tr)
}

/// Business E2E (Target Negative + Stable Positive — P0-4):
/// Stage 1 micro-prune (`prune.rs:469`) and Stage 2 hard-compact (`skill_ops.rs:113`) must:
/// 1. Preserve the exact 12-char prefix for normal 64-char ASCII hex SHA-256 receipts;
/// 2. Never panic when `content_sha256` contains multi-byte UTF-8 characters crossing byte 12.
#[tokio::test]
async fn micro_prune_and_hard_compact_handle_non_ascii_skill_receipt_sha_without_panic() {
    let app = App::new();
    let cancel = CancelToken::new();

    // Byte 12 lands inside a 3-byte CJK char ("abcde" = 5B, "校"=3B -> 8, "验"=3B -> 11, "和"=3B -> 14)
    // and inside a 4-byte emoji ("1234567890" = 10B, "🦀"=4B -> 14).
    let cjk_sha = "abcde校验和摘要值测试";
    let emoji_sha = "1234567890🦀🔥";
    let valid_hex_sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // Build messages large enough that older skill receipts exceed the preserved skill budget and
    // get folded in Stage 1 (`prune.rs`) and then compacted into `<active-skills>` in Stage 2 (`skill_ops.rs`).
    let mut messages = vec![Message::User {
        content: vec![UserContent::text("apply skills and inspect files")],
        timestamp: 1,
        synthetic: false,
    }];
    let (a0, t0) = make_skill_load_exchange("c_valid", "skill:valid", "valid", valid_hex_sha, 600);
    let (a1, t1) = make_skill_load_exchange("c_cjk", "skill:cjk", "cjk", cjk_sha, 70_000);
    let (a2, t2) = make_skill_load_exchange("c_emoji", "skill:emoji", "emoji", emoji_sha, 70_000);
    let (a3, t3) = make_plain_exchange("c_tail", 500);
    messages.extend([a0, t0, a1, t1, a2, t2, a3, t3]);

    // 1. Stage 1 MicroPrune (hits `crates/context/src/prune.rs` folded skill stub rendering).
    let micro_policy = DefaultContextPolicy::new(ContextPolicyConfig {
        soft_prune_tokens: 1_000,
        hard_compact_tokens: 500_000,
        keep_recent_tool_results: 1,
        keep_recent_messages: 2,
        folded_result_min_bytes: 256,
        max_overflow_retries: 2,
        preserve_active_skills: true,
    });
    let micro_out = micro_policy
        .prepare_context(ContextView {
            session_id: "s-utf8-sha",
            run_id: "r-utf8-1",
            turn: 1,
            model_alias: Some("m"),
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: Some("sys"),
            messages: &messages,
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
        .expect("Stage 1 micro-prune must not panic on non-ASCII skill sha256");
    assert_eq!(micro_out.decision.stage, CompactionStage::MicroPrune);

    // Verify valid ASCII receipt kept exact 12-char prefix when folded or preserved, and non-ASCII stubs exist cleanly.
    let tool_texts: Vec<&str> = micro_out
        .context
        .messages
        .iter()
        .filter_map(|m| match m {
            Message::ToolResult(tr) => Some(tr.content.iter().filter_map(|c| match c {
                UserContent::Text { text } => Some(text.as_str()),
                _ => None,
            })),
            _ => None,
        })
        .flatten()
        .collect();
    assert!(
        tool_texts
            .iter()
            .any(|t| t.contains("[folded skill \"cjk\" (skill:cjk, sha256=abcde校验,")),
        "older oversized CJK-sha skill should fold cleanly: {tool_texts:?}"
    );
    assert!(
        tool_texts
            .iter()
            .any(|t| t.contains("[folded skill \"emoji\" (skill:emoji, sha256=1234567890,")),
        "older oversized emoji-sha skill should fold cleanly: {tool_texts:?}"
    );

    // 2. Stage 2 HardCompact (hits `crates/context/src/skill_ops.rs::append_active_skills_section`).
    let hard_policy = DefaultContextPolicy::new(ContextPolicyConfig {
        soft_prune_tokens: 50,
        hard_compact_tokens: 100,
        keep_recent_tool_results: 1,
        keep_recent_messages: 2,
        folded_result_min_bytes: 256,
        max_overflow_retries: 2,
        preserve_active_skills: true,
    });
    let hard_out = hard_policy
        .prepare_context(ContextView {
            session_id: "s-utf8-sha",
            run_id: "r-utf8-2",
            turn: 2,
            model_alias: Some("m"),
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: Some("sys"),
            messages: &messages,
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
        .expect("Stage 2 hard-compact must not panic on non-ASCII skill sha256");
    assert_eq!(hard_out.decision.stage, CompactionStage::HardCompact);
    let cp = hard_out
        .new_checkpoint
        .expect("HardCompact must produce CompactionCheckpoint");
    assert!(
        cp.summary.contains("sha256=0123456789ab)"),
        "valid ASCII hex sha must retain exact 12-char prefix: {}",
        cp.summary
    );
    assert!(
        cp.summary.contains("skill:cjk") && cp.summary.contains("skill:emoji"),
        "non-ASCII skill receipts must survive hard-compact ledger: {}",
        cp.summary
    );
}

/// Non-Functional E2E (Adversarial Persisted Checkpoint Round-Trip):
/// A persisted or LLM-garbled `<active-skills>` checkpoint carrying non-ASCII `sha256=` values
/// must round-trip through `parse_active_skills_section` and subsequent Stage 2 re-compaction
/// without panicking.
#[tokio::test]
async fn malformed_checkpoint_active_skills_non_ascii_sha_round_trips_safely() {
    let summary = concat!(
        "Earlier work summary.\n\n",
        "<active-skills>\n",
        "- project:bad_cjk (name=bad_cjk, scope=project, sha256=abcde校验和摘要值测试)\n",
        "- user:bad_emoji (name=bad_emoji, scope=user, sha256=1234567890🦀🔥)\n",
        "</active-skills>"
    );
    let parsed = parse_active_skills_section(summary);
    assert_eq!(parsed.len(), 2);

    let prior_cp = CompactionCheckpoint {
        covered_until: 1,
        pruned_until: 1,
        folded_min_bytes: Some(256),
        preserved_skills_frozen: Some(true),
        summary: summary.to_string(),
        created_at_ms: 100,
    };

    let mut messages = vec![Message::compacted_tombstone()];
    for i in 0..4 {
        let (a, t) = make_plain_exchange(&format!("c_{i}"), 3_000);
        messages.push(a);
        messages.push(t);
    }

    let app = App::new();
    let cancel = CancelToken::new();
    let policy = DefaultContextPolicy::new(ContextPolicyConfig {
        soft_prune_tokens: 400,
        hard_compact_tokens: 800,
        keep_recent_tool_results: 1,
        keep_recent_messages: 2,
        folded_result_min_bytes: 256,
        max_overflow_retries: 2,
        preserve_active_skills: true,
    });
    let out = policy
        .prepare_context(ContextView {
            session_id: "s-utf8-roundtrip",
            run_id: "r-utf8-rt",
            turn: 3,
            model_alias: Some("m"),
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: Some("sys"),
            messages: &messages,
            compaction_checkpoint: Some(&prior_cp),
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
        .expect("re-compaction carrying non-ASCII prior <active-skills> must not panic");

    let new_cp = out.new_checkpoint.expect("expected new checkpoint");
    assert!(new_cp.summary.contains("project:bad_cjk"));
    assert!(new_cp.summary.contains("user:bad_emoji"));
}
