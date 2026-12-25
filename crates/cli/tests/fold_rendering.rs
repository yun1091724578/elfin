//! End-to-end rendering tests verifying that thinking and tool calls are collapsed by default,
//! tool execution outputs/results are hidden, and intermediate + final model conclusions are shown.

use elfin_cli::config::ResolvedUiMode;
use elfin_cli::io::TerminalIo;
use elfin_cli::render::Renderer;
use elfin_engine::{AgentEvent, AgentEventEnvelope, AssistantMessageEvent};
use std::sync::{Arc, Mutex};

struct CaptureIo(Mutex<String>);

impl TerminalIo for CaptureIo {
    fn is_tty(&self) -> bool {
        false
    }
    fn write_out(&self, text: &str) {
        self.0.lock().expect("lock").push_str(text);
    }
    fn write_err(&self, _text: &str) {}
    fn flush(&self) {}
    fn read_line(
        &self,
        _cancel: corin::core::CancelToken,
    ) -> corin::core::BoxFuture<Result<Option<String>, String>> {
        Box::pin(async { Ok(None) })
    }
}

#[test]
fn turn_renderer_folds_thinking_and_tools_hides_results_and_shows_conclusions() {
    let io = Arc::new(CaptureIo(Mutex::new(String::new())));
    let renderer = Renderer::new(io.clone(), ResolvedUiMode::Cli, false, false, false);
    let mut tr = renderer.start_turn();

    tr.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 1,
        ts_ms: 90,
        session_id: "s".to_string(),
        run_id: "r".to_string(),
        event: AgentEvent::ModelEvent {
            turn: 1,
            event: AssistantMessageEvent::ThinkingDelta {
                content_index: 0,
                delta: "secret internal reasoning".to_string(),
            },
        },
    });
    tr.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 2,
        ts_ms: 95,
        session_id: "s".to_string(),
        run_id: "r".to_string(),
        event: AgentEvent::ModelEvent {
            turn: 1,
            event: AssistantMessageEvent::TextDelta {
                content_index: 1,
                delta: "Let me inspect src/main.rs first.".to_string(),
            },
        },
    });
    tr.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 3,
        ts_ms: 100,
        session_id: "s".to_string(),
        run_id: "r".to_string(),
        event: AgentEvent::ModelEvent {
            turn: 1,
            event: AssistantMessageEvent::ToolCallEnd {
                content_index: 2,
                id: "tc1".to_string(),
                name: "read_file".to_string(),
                arguments: serde_json::json!({ "path": "src/main.rs" }),
                raw_arguments: r#"{"path":"src/main.rs"}"#.to_string(),
                parse_error: None,
            },
        },
    });
    tr.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 4,
        ts_ms: 100,
        session_id: "s".to_string(),
        run_id: "r".to_string(),
        event: AgentEvent::ToolCallStarted {
            turn: 1,
            tool_call_id: "tc1".to_string(),
            name: "read_file".to_string(),
        },
    });
    tr.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 5,
        ts_ms: 100,
        session_id: "s".to_string(),
        run_id: "r".to_string(),
        event: AgentEvent::ToolCallOutputDelta {
            turn: 1,
            tool_call_id: "tc1".to_string(),
            name: "read_file".to_string(),
            stream: elfin_ir::ToolOutputStreamKind::Stdout,
            delta: "streamed tool stdout chunk".to_string(),
        },
    });
    tr.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 6,
        ts_ms: 101,
        session_id: "s".to_string(),
        run_id: "r".to_string(),
        event: AgentEvent::ToolCallFinished {
            turn: 1,
            result: elfin_ir::ToolResultMessage {
                check: None,
                error_kind: None,
                tool_call_id: "tc1".to_string(),
                tool_name: "read_file".to_string(),
                content: vec![elfin_ir::UserContent::text("not found inside workspace")],
                context_blocks: Vec::new(),
                skill: None,
                file_reads: Vec::new(),
                is_error: true,
                timestamp: 101,
            },
            metadata: None,
        },
    });
    tr.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 7,
        ts_ms: 105,
        session_id: "s".to_string(),
        run_id: "r".to_string(),
        event: AgentEvent::ModelEvent {
            turn: 2,
            event: AssistantMessageEvent::TextDelta {
                content_index: 0,
                delta: "Final conclusion: file is missing.".to_string(),
            },
        },
    });
    let _ = tr.finish();

    let out = io.0.lock().expect("lock").clone();
    assert!(out.contains("▸ [#1] thinking (25 chars)"), "{out}");
    assert!(
        !out.contains("secret internal reasoning"),
        "thinking must be collapsed by default: {out}"
    );
    assert!(
        out.contains("Let me inspect src/main.rs first."),
        "intermediate conclusion must be displayed: {out}"
    );
    assert!(
        out.contains("▸ [#2] [tool err] read_file path=src/main.rs"),
        "tool call must be collapsed to one line: {out}"
    );
    assert!(
        !out.contains("streamed tool stdout chunk"),
        "tool output deltas must not be displayed: {out}"
    );
    assert!(
        out.contains("read_file path=src/main.rs: not found inside workspace"),
        "tool error calls must surface a concise single-line failure preview: {out}"
    );
    assert!(
        out.contains("Final conclusion: file is missing."),
        "final conclusion must be displayed: {out}"
    );

    let expanded_think = renderer.folds().get(1).expect("thinking stored");
    assert_eq!(
        expanded_think.detail_lines(),
        vec!["secret internal reasoning"]
    );
    let expanded_tool = renderer.folds().get(2).expect("tool call stored");
    let tool_detail = expanded_tool.detail_lines().join("\n");
    assert!(tool_detail.contains("read_file (tc1) [error]"));
    assert!(tool_detail.contains("src/main.rs"));
    assert!(!tool_detail.contains("not found inside workspace"));
}

#[test]
fn tui_renders_typed_edit_diff_preview_and_fold_details() {
    let io = Arc::new(CaptureIo(Mutex::new(String::new())));
    let renderer = Renderer::new(io.clone(), ResolvedUiMode::Tui, false, false, false);
    let mut tr = renderer.start_turn();

    let meta = elfin_ir::ToolResultDetails::EditFile {
        path: "src/lib.rs".to_string(),
        hunks_applied: 1,
        created: false,
        overwrote: false,
        old_lines: 10,
        new_lines: 11,
        diff_lines: vec!["-let a = 1;".to_string(), "+let a = 2;".to_string()],
    }
    .to_value();

    tr.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 1,
        ts_ms: 100,
        session_id: "s".to_string(),
        run_id: "r".to_string(),
        event: AgentEvent::ToolCallFinished {
            turn: 1,
            result: elfin_ir::ToolResultMessage {
                check: None,
                error_kind: None,
                tool_call_id: "tc_edit".to_string(),
                tool_name: "edit_file".to_string(),
                content: vec![elfin_ir::UserContent::text("raw text hidden")],
                context_blocks: Vec::new(),
                skill: None,
                file_reads: Vec::new(),
                is_error: false,
                timestamp: 100,
            },
            metadata: Some(meta),
        },
    });
    let _ = tr.finish();

    let out = io.0.lock().expect("lock").clone();
    assert!(out.contains("-let a = 1;"), "{out}");
    assert!(out.contains("+let a = 2;"), "{out}");
    assert!(!out.contains("raw text hidden"), "{out}");

    let item = renderer.folds().get(1).expect("edit fold stored");
    let detail = item.detail_lines().join("\n");
    assert!(detail.contains("result: src/lib.rs (1 hunk(s), 10 -> 11 lines)"));
    assert!(detail.contains("diff:"));
    assert!(detail.contains("+let a = 2;"));
}
