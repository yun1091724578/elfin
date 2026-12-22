//! Long-horizon working-memory invariants for `context@1`:
//! 1. Tail-weighted Head+Tail `MicroPrune` preserves `pytest`/`shell` verdicts & errors;
//! 2. Batch-aligned folding clears old unsigned `Thinking` and giant old `ToolCall` payloads
//!    before `pruned_until` while preserving Anthropic signed `Thinking` and KV-Cache prefix
//!    byte-identity across subsequent turns;
//! 3. Stage 1 escalates to Stage 2 `HardCompact` once >= 24 tool results are pruned and
//!    post-prune context still exceeds `soft_prune_tokens`.

use corin::core::{App, CancelToken};
use elfin_context::{ContextPolicy, ContextPolicyConfig, ContextView, DefaultContextPolicy};
use elfin_ir::{
    context_request_fingerprint, messages_prefix_fingerprint, Api, AssistantMessage,
    CompactionCheckpoint, CompactionStage, ContentBlock, Message, SkillLoadReceipt, SkillScope,
    StopReason, ToolResultMessage, Usage, UsageCheckpoint, UserContent,
};
use serde_json::json;

fn make_asst_with_thinking_and_call(
    call_id: &str,
    tool_name: &str,
    args: serde_json::Value,
    thinking: Option<(&str, Option<&str>)>,
) -> Message {
    let mut content = Vec::new();
    if let Some((text, sig)) = thinking {
        content.push(ContentBlock::Thinking {
            thinking: text.to_string(),
            signature: sig.map(str::to_string),
            item_id: None,
            is_summary: false,
        });
    }
    let raw_arguments = serde_json::to_string(&args).unwrap();
    content.push(ContentBlock::ToolCall {
        id: call_id.to_string(),
        name: tool_name.to_string(),
        arguments: args,
        raw_arguments,
        parse_error: None,
        incomplete: false,
    });
    Message::Assistant(AssistantMessage {
        content,
        api: Api::OpenAiCompletions,
        provider: "deepseek".to_string(),
        model: "deepseek-reasoner".to_string(),
        usage: Usage::default(),
        stop_reason: StopReason::ToolUse,
        error_message: None,
        response_id: None,
        timestamp: 10,
    })
}

fn make_tr(call_id: &str, name: &str, body: String, is_error: bool) -> Message {
    Message::ToolResult(ToolResultMessage::new(
        call_id,
        name,
        vec![UserContent::text(body)],
        is_error,
        20,
    ))
}

#[tokio::test]
async fn micro_prune_preserves_shell_tail_verdict_and_folds_old_unsigned_thinking_and_big_args() {
    let policy = DefaultContextPolicy::new(ContextPolicyConfig {
        soft_prune_tokens: 1_500,
        hard_compact_tokens: 16_000,
        keep_recent_tool_results: 2,
        keep_recent_messages: 4,
        folded_result_min_bytes: 256,
        max_overflow_retries: 2,
        preserve_active_skills: true,
    });
    let app = App::new();
    let cancel = CancelToken::new();

    let pytest_out = format!(
        "=== test session starts ===\nplatform win32 -- Python 3.12\n{}\nFAILED tests/test_core.py::test_edge_case - AssertionError\n639 passed, 1 failed in 4.12s",
        "collecting ... tests/mod.py\n".repeat(120)
    );
    let giant_file_body = "fn generated_line() -> usize { 42 }\n".repeat(200);
    let old_thinking = "Step-by-step historical chain of thought. ".repeat(120);
    let signed_thinking = "Anthropic signed reasoning block. ".repeat(60);

    let mut msgs = vec![
        Message::user_text("Fix test_edge_case in src/core.rs"),
        // Exchange 0 (old): unsigned thinking + shell pytest output (short command preserved verbatim)
        make_asst_with_thinking_and_call(
            "c0",
            "shell",
            json!({ "command": "pytest" }),
            Some((&old_thinking, None)),
        ),
        make_tr("c0", "shell", pytest_out, true),
        // Exchange 0b (old): giant inline shell script (> 2 KiB) MUST also fold deterministically
        make_asst_with_thinking_and_call(
            "c0b",
            "shell",
            json!({
                "cwd": "src",
                "command": format!("python -c \"{}\"", "print('probe'); ".repeat(220))
            }),
            None,
        ),
        make_tr("c0b", "shell", "probe ok\n".repeat(60), false),
        // Exchange 1 (old): signed thinking + giant write_file payload
        make_asst_with_thinking_and_call(
            "c1",
            "write_file",
            json!({ "path": "src/generated.rs", "content": giant_file_body }),
            Some((&signed_thinking, Some("sig_anthropic_v1"))),
        ),
        make_tr("c1", "write_file", "wrote 7200 bytes".repeat(40), false),
        // Exchange 2 (recent - kept verbatim)
        make_asst_with_thinking_and_call(
            "c2",
            "read_file",
            json!({ "path": "src/core.rs" }),
            Some(("recent reasoning kept verbatim", None)),
        ),
        make_tr("c2", "read_file", "fn core() {}".repeat(30), false),
        // Exchange 3 (recent - kept verbatim)
        make_asst_with_thinking_and_call(
            "c3",
            "shell",
            json!({ "command": "pytest -k edge" }),
            None,
        ),
        make_tr("c3", "shell", "1 passed in 0.10s".to_string(), false),
    ];

    let turn1 = policy
        .prepare_context(ContextView {
            session_id: "s-lh",
            run_id: "r1",
            turn: 4,
            model_alias: Some("coder"),
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: true,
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
        .expect("turn1 micro_prune");

    assert_eq!(turn1.decision.stage, CompactionStage::MicroPrune);
    let cp = turn1
        .new_checkpoint
        .clone()
        .expect("pruned_until checkpoint");

    // 1. Old shell ToolResult MUST preserve trailing pytest verdict (`639 passed, 1 failed`).
    let Message::ToolResult(tr0) = &turn1.context.messages[2] else {
        panic!("expected tr0");
    };
    let UserContent::Text { text: tr0_text } = &tr0.content[0] else {
        panic!("expected text");
    };
    assert!(
        tr0_text.starts_with("[pruned old tool_result for `shell`"),
        "{tr0_text}"
    );
    assert!(
        tr0_text.contains("639 passed, 1 failed in 4.12s"),
        "tail verdict lost in pruned shell preview: {tr0_text}"
    );

    // 2. Old unsigned Thinking MUST be cleared, while signed Thinking is preserved verbatim.
    let Message::Assistant(a0) = &turn1.context.messages[1] else {
        panic!("expected a0");
    };
    match &a0.content[0] {
        ContentBlock::Thinking {
            thinking,
            signature,
            ..
        } => {
            assert!(signature.is_none());
            assert!(
                thinking.is_empty(),
                "old unsigned thinking must be cleared, got {} bytes",
                thinking.len()
            );
        }
        other => panic!("unexpected block: {other:?}"),
    }

    let Message::Assistant(a0b) = &turn1.context.messages[3] else {
        panic!("expected a0b");
    };
    match &a0b.content[0] {
        ContentBlock::ToolCall {
            arguments,
            raw_arguments,
            ..
        } => {
            assert_eq!(arguments["cwd"], "src");
            let cmd_str = arguments["command"].as_str().expect("string");
            assert!(
                cmd_str.starts_with("[pruned old arg ("),
                "giant inline shell command must fold: {cmd_str}"
            );
            assert_eq!(
                raw_arguments,
                &elfin_ir::canonical_json_string(arguments),
                "folded raw_arguments must use canonical JSON key order"
            );
        }
        other => panic!("unexpected block: {other:?}"),
    }

    let Message::Assistant(a1) = &turn1.context.messages[5] else {
        panic!("expected a1");
    };
    match &a1.content[0] {
        ContentBlock::Thinking {
            thinking,
            signature,
            ..
        } => {
            assert_eq!(signature.as_deref(), Some("sig_anthropic_v1"));
            assert_eq!(
                thinking, &signed_thinking,
                "signed Anthropic thinking must never be mutated by MicroPrune"
            );
        }
        other => panic!("unexpected block: {other:?}"),
    }
    // Giant old ToolCall argument `content` MUST be compacted while `path` stays verbatim.
    match &a1.content[1] {
        ContentBlock::ToolCall { arguments, .. } => {
            assert_eq!(arguments["path"], "src/generated.rs");
            let content_str = arguments["content"].as_str().expect("string");
            assert!(
                content_str.starts_with("[pruned old arg ("),
                "giant write_file content must be compacted: {content_str}"
            );
        }
        other => panic!("unexpected block: {other:?}"),
    }

    // 3. Recent exchange 2 unsigned thinking MUST stay verbatim.
    let Message::Assistant(a2) = &turn1.context.messages[7] else {
        panic!("expected a2");
    };
    match &a2.content[0] {
        ContentBlock::Thinking { thinking, .. } => {
            assert_eq!(thinking, "recent reasoning kept verbatim");
        }
        other => panic!("unexpected block: {other:?}"),
    }

    // 4. KV-Cache prefix byte-identity on Turn 2: replaying `..pruned_until` via
    //    `build_working_and_scan` produces bit-for-bit identical JSON bytes.
    msgs.push(make_asst_with_thinking_and_call(
        "c4",
        "shell",
        json!({ "command": "git diff --stat" }),
        None,
    ));
    msgs.push(make_tr("c4", "shell", "1 file changed".to_string(), false));

    let turn2 = policy
        .prepare_context(ContextView {
            session_id: "s-lh",
            run_id: "r1",
            turn: 5,
            model_alias: Some("coder"),
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: true,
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
            live_wire_profile: None,
            checkpoint_overlay: None,
            boundary_compaction: false,
            ctx: &app.root,
            cancel: &cancel,
        })
        .await
        .expect("turn2 replay");

    let frozen_prefix_1 = serde_json::to_vec(&turn1.context.messages[..cp.pruned_until]).unwrap();
    let frozen_prefix_2 = serde_json::to_vec(&turn2.context.messages[..cp.pruned_until]).unwrap();
    assert_eq!(
        frozen_prefix_1, frozen_prefix_2,
        "frozen MicroPrune prefix (including folded assistant thinking/args) must stay byte-identical across turns"
    );

    app.close().await;
}

#[tokio::test]
async fn stage1_escalates_to_hard_compact_after_many_pruned_results_when_still_above_soft() {
    let policy = DefaultContextPolicy::new(ContextPolicyConfig {
        soft_prune_tokens: 4_000,
        hard_compact_tokens: 40_000,
        keep_recent_tool_results: 4,
        keep_recent_messages: 6,
        folded_result_min_bytes: 256,
        max_overflow_retries: 2,
        preserve_active_skills: true,
    });
    let app = App::new();
    let cancel = CancelToken::new();

    // 32 exchanges (28 pruned >= 24 escalation threshold) whose non-prunable assistant narration
    // keeps post-prune tokens > soft_prune_tokens (4k) while remaining well below hard (40k).
    let mut msgs = vec![Message::user_text("Long-horizon debugging goal")];
    for i in 0..32 {
        let mut asst = AssistantMessage {
            content: vec![
                ContentBlock::Text {
                    text: format!(
                        "Turn {i} analysis notes explaining intermediate findings in detail. "
                    )
                    .repeat(6),
                    phase: None,
                    item_id: None,
                    is_refusal: false,
                },
                ContentBlock::ToolCall {
                    id: format!("tc_{i}"),
                    name: "shell".to_string(),
                    arguments: json!({ "command": format!("pytest tests/test_{i}.py") }),
                    raw_arguments: format!(r#"{{"command":"pytest tests/test_{i}.py"}}"#),
                    parse_error: None,
                    incomplete: false,
                },
            ],
            api: Api::OpenAiCompletions,
            provider: "p".to_string(),
            model: "m".to_string(),
            usage: Usage::default(),
            stop_reason: StopReason::ToolUse,
            error_message: None,
            response_id: None,
            timestamp: (i * 2 + 1) as u64,
        };
        asst.timestamp = (i * 2 + 1) as u64;
        msgs.push(Message::Assistant(asst));
        msgs.push(make_tr(
            &format!("tc_{i}"),
            "shell",
            format!("test output {i}: {}", "x".repeat(800)),
            false,
        ));
    }

    let prepared = policy
        .prepare_context(ContextView {
            session_id: "s-escalate",
            run_id: "r1",
            turn: 33,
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
        .expect("hard compact escalation");

    assert_eq!(
        prepared.decision.stage,
        CompactionStage::HardCompact,
        "must escalate to HardCompact when >=24 tool results are pruned and context remains > soft_tokens"
    );
    let cp = prepared.new_checkpoint.expect("summary checkpoint");
    assert!(cp.covered_until > 0);
    // Escalation MUST bypass aggressive `keep_recent = 1` micro-pruning so the preserved recent
    // tail (`keep_recent_messages = 6` = 3 exchanges) stays 100% verbatim after `<context_summary>`.
    assert_eq!(
        cp.pruned_until, cp.covered_until,
        "pruned_until ({}) must not advance into the preserved verbatim tail after covered_until ({})",
        cp.pruned_until, cp.covered_until
    );
    let raw_tail_trs = prepared.context.messages[1..]
        .iter()
        .filter(|m| match m {
            Message::ToolResult(tr) => tr.content.iter().any(|c| match c {
                UserContent::Text { text } => {
                    text.len() >= 800 && !text.starts_with("[pruned old tool_result")
                }
                _ => false,
            }),
            _ => false,
        })
        .count();
    assert_eq!(
        raw_tail_trs, 3,
        "all 3 recent exchanges inside keep_recent_messages=6 must stay verbatim, not folded to keep_recent=1"
    );
    app.close().await;
}

#[tokio::test]
async fn post_vacuum_tombstones_preserve_file_ops_active_skills_and_usage_calibration() {
    let app = App::new();
    let cancel = CancelToken::new();

    // 1. Simulate a session already vacuumed by `session@1`: indices 0..4 are empty tombstones,
    //    and `prior_cp.summary` carries the previously persisted <read-files>, <modified-files>,
    //    and <active-skills> ledgers from the first compaction.
    let tombstone = || Message::User {
        content: Vec::new(),
        timestamp: 0,
        synthetic: true,
    };
    let prior_cp = CompactionCheckpoint {
        covered_until: 4,
        pruned_until: 4,
        summary: "Earlier work summary.\n\n\
<read-files>\nalpha.rs\nkeep_read.rs\n</read-files>\n\n\
<modified-files>\nbeta.rs\n</modified-files>\n\n\
<active-skills>\n- user:prior-skill (name=prior-skill, scope=user, sha256=abcdef123456)\n</active-skills>"
            .to_string(),
        created_at_ms: 100,
        folded_min_bytes: None,
        preserved_skills_frozen: None,
    };

    let mut msgs = vec![tombstone(), tombstone(), tombstone(), tombstone()];
    // Turn A (4..7): reads gamma.rs, modifies alpha.rs (promoting it from read -> modified!),
    // and loads a second skill `user:new-skill`.
    msgs.push(Message::user_text(
        "Continue refactoring alpha.rs and gamma.rs",
    ));
    msgs.push(make_asst_with_thinking_and_call(
        "c_read",
        "read_file",
        json!({ "path": "gamma.rs" }),
        None,
    ));
    msgs.push(make_tr("c_read", "read_file", "g".repeat(1200), false));
    msgs.push(make_asst_with_thinking_and_call(
        "c_edit",
        "edit_file",
        json!({ "path": "alpha.rs" }),
        None,
    ));
    msgs.push(make_tr("c_edit", "edit_file", "ok ".repeat(400), false));
    msgs.push(make_asst_with_thinking_and_call(
        "c_skill",
        "skill",
        json!({ "action": "load", "name": "new-skill" }),
        None,
    ));
    let mut skill_tr = ToolResultMessage::new(
        "c_skill",
        "skill",
        vec![UserContent::text("new skill body ".repeat(100))],
        false,
        30,
    );
    skill_tr.skill = Some(Box::new(SkillLoadReceipt {
        skill_id: "user:new-skill".to_string(),
        name: "new-skill".to_string(),
        scope: SkillScope::User,
        content_sha256: "99887766554433221100".to_string(),
    }));
    msgs.push(Message::ToolResult(skill_tr));
    // Add a couple more exchanges so a second HardCompact cuts past Turn A while keeping recent tail.
    for i in 0..3 {
        msgs.push(Message::user_text(format!(
            "follow up {i}: {}",
            "w".repeat(800)
        )));
        msgs.push(make_asst_with_thinking_and_call(
            &format!("c_more_{i}"),
            "shell",
            json!({ "command": "cargo test" }),
            None,
        ));
        msgs.push(make_tr(
            &format!("c_more_{i}"),
            "shell",
            "out ".repeat(350),
            false,
        ));
    }

    let policy = DefaultContextPolicy::new(ContextPolicyConfig {
        soft_prune_tokens: 900,
        hard_compact_tokens: 1_100,
        keep_recent_messages: 4,
        ..ContextPolicyConfig::default()
    });

    // Part A: Second HardCompact over vacuumed `[0..4]` tombstones MUST preserve prior file ops
    // and prior active skills merged with new delta operations.
    let prepared = policy
        .prepare_context(ContextView {
            session_id: "s-vac-merge",
            run_id: "r1",
            turn: 10,
            model_alias: Some("m"),
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: Some("sys"),
            messages: &msgs,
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
        .expect("second hard compact over vacuumed prefix");
    assert_eq!(prepared.decision.stage, CompactionStage::HardCompact);
    let cp2 = prepared.new_checkpoint.expect("second checkpoint");
    assert!(cp2.covered_until > prior_cp.covered_until);
    assert!(
        cp2.summary.contains("beta.rs") && cp2.summary.contains("alpha.rs"),
        "modified-files must preserve prior beta.rs AND newly modified alpha.rs:\n{}",
        cp2.summary
    );
    let read_section = cp2
        .summary
        .split("<read-files>")
        .nth(1)
        .and_then(|s| s.split("</read-files>").next())
        .unwrap_or("");
    assert!(
        read_section.contains("keep_read.rs") && read_section.contains("gamma.rs"),
        "read-files must preserve prior keep_read.rs AND new gamma.rs:\n{}",
        cp2.summary
    );
    assert!(
        !read_section.contains("alpha.rs"),
        "alpha.rs promoted to modified-files must be omitted from read-files:\n{}",
        cp2.summary
    );
    assert!(
        cp2.summary.contains("user:prior-skill") && cp2.summary.contains("user:new-skill"),
        "active-skills must preserve prior compacted skill AND newly loaded skill:\n{}",
        cp2.summary
    );

    // Part B: Tier 1 UsageCheckpoint calibration MUST remain invariant when `[0..covered_until]`
    // transitions from full historical messages to vacuum tombstones (active-window fingerprint).
    let mut full_prefix_msgs = vec![
        Message::user_text("old heavy pre-compaction msg 0 ".repeat(50)),
        Message::user_text("old heavy pre-compaction msg 1 ".repeat(50)),
        Message::user_text("old heavy pre-compaction msg 2 ".repeat(50)),
        Message::user_text("old heavy pre-compaction msg 3 ".repeat(50)),
    ];
    full_prefix_msgs.push(Message::user_text("active post-compaction message"));
    let mut tombstoned_msgs = vec![tombstone(), tombstone(), tombstone(), tombstone()];
    tombstoned_msgs.push(Message::user_text("active post-compaction message"));

    let cal_policy = DefaultContextPolicy::new(ContextPolicyConfig {
        soft_prune_tokens: 80_000,
        hard_compact_tokens: 90_000,
        ..ContextPolicyConfig::default()
    });
    let req_fp = context_request_fingerprint(Some("m"), Some("sys"), &[], false, false);
    // Anchor recorded from the active window `[4..5]` (invariant under `[0..4]` vacuuming).
    let active_fp = messages_prefix_fingerprint(&full_prefix_msgs[4..]);
    let uc = UsageCheckpoint {
        measured_prompt_tokens: 222,
        heuristic_prompt_tokens: 150,
        authoritative_len: full_prefix_msgs.len(),
        covered_until: 4,
        pruned_until: 4,
        compaction_level: 0,
        request_fingerprint: req_fp,
        prefix_fingerprint: active_fp,
        overlay_fingerprint: None,
    };
    let res_tomb = cal_policy
        .prepare_context(ContextView {
            session_id: "s-cal-vac",
            run_id: "r2",
            turn: 2,
            model_alias: Some("m"),
            model_context_window: None,
            model_max_output_tokens: None,
            model_reasoning: false,
            summarizer_model: None,
            system_prompt: Some("sys"),
            messages: &tombstoned_msgs,
            compaction_checkpoint: Some(&prior_cp),
            tools: &[],
            tool_choice: None,
            compaction_level: 0,
            usage_checkpoint: Some(&uc),
            strip_images: false,
            strip_reasoning: false,
            live_wire_profile: None,
            checkpoint_overlay: None,
            boundary_compaction: false,
            ctx: &app.root,
            cancel: &cancel,
        })
        .await
        .expect("calibrated prepare over tombstoned prefix");
    assert_eq!(
        res_tomb.decision.tokens_before, 222,
        "Tier 1 UsageCheckpoint calibration must match identically after [0..covered_until] vacuuming"
    );

    app.close().await;
}
