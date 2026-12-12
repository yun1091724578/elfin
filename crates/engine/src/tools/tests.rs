use super::*;
use elfin_ir::ImageContent;

#[test]
fn truncate_tool_output_head_tail_respects_utf8_char_boundaries() {
    let mut out = ToolExecutionOutput::ok_text(format!("{}0123456789abcde", "你好世界".repeat(4)));
    truncate_tool_output(&mut out, 48);
    let UserContent::Text { text } = &out.content[0] else {
        panic!("expected text");
    };
    assert!(
        text.len() <= 48,
        "exceeded max_bytes=48: {} ({text})",
        text.len()
    );
    assert!(text.contains("[truncated: "), "{text}");
    assert!(text.starts_with("你"), "{text}");
    assert!(text.ends_with("abcde"), "{text}");

    let mut tiny = ToolExecutionOutput::ok_text("你好世界abcde");
    truncate_tool_output(&mut tiny, 10);
    let UserContent::Text { text: tiny_text } = &tiny.content[0] else {
        panic!("expected text");
    };
    assert!(
        tiny_text.len() <= 10,
        "exceeded max_bytes=10: {}",
        tiny_text.len()
    );
}

#[test]
fn truncate_tool_output_enforces_image_byte_limit() {
    let mut out = ToolExecutionOutput {
        content: vec![
            UserContent::text("caption"),
            UserContent::Image(ImageContent {
                mime_type: "image/png".to_string(),
                data: "a".repeat(2048),
                is_url: false,
            }),
        ],
        is_error: false,
        metadata: None,
    };
    truncate_tool_output_with_limits(&mut out, 1024, 1024);
    assert!(out
        .content
        .iter()
        .all(|c| !matches!(c, UserContent::Image(_))));
    assert!(out.content.iter().any(|c| match c {
        UserContent::Text { text } => text.contains("[image omitted: 2048 bytes"),
        _ => false,
    }));
}

#[test]
fn enforce_turn_budget_water_fills_without_shrinking_small_results() {
    let mut results = vec![
        ToolResultMessage {
            tool_call_id: "c1".to_string(),
            tool_name: "small".to_string(),
            content: vec![UserContent::text("ok")],
            is_error: false,
            timestamp: 1,
        },
        ToolResultMessage {
            tool_call_id: "c2".to_string(),
            tool_name: "big1".to_string(),
            content: vec![UserContent::text(format!(
                "HEAD1_{}_TAIL1",
                "x".repeat(5000)
            ))],
            is_error: false,
            timestamp: 2,
        },
        ToolResultMessage {
            tool_call_id: "c3".to_string(),
            tool_name: "big2".to_string(),
            content: vec![UserContent::text(format!(
                "HEAD2_{}_TAIL2",
                "y".repeat(5000)
            ))],
            is_error: false,
            timestamp: 3,
        },
    ];
    enforce_turn_tool_output_budget(&mut results, 1002);
    let t = |i: usize| match &results[i].content[0] {
        UserContent::Text { text } => text.as_str(),
        _ => panic!("expected text"),
    };
    assert_eq!(t(0), "ok", "small result must remain untouched");
    assert!(t(1).starts_with("HEAD1_") && t(1).ends_with("_TAIL1"));
    assert!(t(1).contains("[truncated:"));
    assert!(t(2).starts_with("HEAD2_") && t(2).ends_with("_TAIL2"));
    assert!(t(2).contains("[truncated:"));
}

#[test]
fn decode_tool_stream_item_handles_tagged_frames_and_bare_output_without_cloning() {
    let delta_val = serde_json::to_value(ToolStreamFrame::Delta {
        stream: ToolOutputStreamKind::Stdout,
        delta: "chunk".to_string(),
    })
    .unwrap();
    match decode_tool_stream_item(delta_val) {
        Some(DecodedToolItem::Delta { stream, delta }) => {
            assert_eq!(stream, ToolOutputStreamKind::Stdout);
            assert_eq!(delta, "chunk");
        }
        _ => panic!("expected Delta"),
    }

    let final_val = serde_json::to_value(ToolStreamFrame::Final {
        output: ToolExecutionOutput::ok_text("done"),
    })
    .unwrap();
    match decode_tool_stream_item(final_val) {
        Some(DecodedToolItem::Final(out)) => {
            assert!(!out.is_error);
            assert_eq!(out.content.len(), 1);
        }
        _ => panic!("expected Final"),
    }

    let bare_val = serde_json::to_value(ToolExecutionOutput::ok_text("legacy")).unwrap();
    match decode_tool_stream_item(bare_val) {
        Some(DecodedToolItem::Final(out)) => {
            assert!(!out.is_error);
            assert_eq!(out.content.len(), 1);
        }
        _ => panic!("expected bare Final"),
    }

    assert!(decode_tool_stream_item(serde_json::json!({"garbage": 1})).is_none());
}

#[test]
fn after_tool_caps_oversized_metadata_without_touching_small_metadata() {
    let small = ToolExecutionOutput::ok_text("ok")
        .with_metadata(serde_json::json!({"kind": "shell", "exit_code": 0}));
    let kept = after_tool(small, 4096, 4096);
    assert_eq!(kept.metadata.as_ref().unwrap()["kind"], "shell");

    let huge = ToolExecutionOutput::ok_text("ok").with_metadata(serde_json::json!({
        "blob": "x".repeat(MAX_TOOL_METADATA_BYTES + 1024),
    }));
    let capped = after_tool(huge, 4096, 4096);
    let meta = capped.metadata.expect("truncation marker");
    assert_eq!(meta["truncated"], true);
    assert_eq!(meta["reason"], "metadata_exceeded_limit");
    assert!(meta["original_bytes"].as_u64().unwrap() > MAX_TOOL_METADATA_BYTES as u64);
}

#[test]
fn small_budgets_deliver_all_guidance_pages_without_acknowledging_truncation() {
    use elfin_ir::{Message, ToolExecutionScope as Scope};
    let pages = Scope::pages(&"中".repeat(1500));
    let mut history = Vec::new();
    for n in 0..pages.len() {
        let seen = Scope::projected(None, &history);
        assert_eq!(seen.visible.len(), n);
        let mut result = ToolResultMessage {
            tool_call_id: n.to_string(),
            tool_name: "edit_file".into(),
            is_error: true,
            timestamp: 0,
            content: vec![UserContent::text("[TOOL_NOT_STARTED] No files changed.")],
        };
        result
            .content
            .extend(pages[n..].iter().map(UserContent::text));
        truncate_content_blocks(&mut result.content, 2048, None);
        enforce_turn_tool_output_budget(std::slice::from_mut(&mut result), 1024);
        assert!(total_text_bytes(&result.content) <= 1024);
        history.push(Message::ToolResult(result));
    }
    let seen = Scope::projected(None, &history);
    assert!(pages
        .iter()
        .all(|p| seen.visible.contains(&Scope::fingerprint(p))));
}
