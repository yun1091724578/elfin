use crate::prune::render_messages_for_summary;
use elfin_ir::{
    Api, AssistantMessage, ContentBlock, Message, StopReason, ToolResultMessage, Usage, UserContent,
};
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
