use super::*;
use corin::core::sync::Mutex;

#[test]
fn display_width_counts_cjk_wide_chars_as_two_columns() {
    assert_eq!(display_width("hello"), 5);
    assert_eq!(display_width("E:\\code\\新架构\\elfin"), 20);
}

#[test]
fn cache_hit_display_distinguishes_unknown_and_zero_hits() {
    assert_eq!(cache_hit_display(0, 0), "n/a");
    assert_eq!(cache_hit_display(1, 0), "0.0%");
    assert_eq!(cache_hit_display(34_505, 160_384), "82.3%");
}

#[derive(Default)]
struct CaptureIo(Mutex<String>);
impl TerminalIo for CaptureIo {
    fn is_tty(&self) -> bool {
        false
    }
    fn write_out(&self, text: &str) {
        self.0.lock().push_str(text);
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
fn cancelled_turn_keeps_usage_and_does_not_echo_queued_input() {
    let mut result: elfin_ir::RunResult = serde_json::from_value(serde_json::json!({
        "session_id":"s", "run_id":"r", "status":"cancelled",
        "turns":2, "tool_calls":1, "usage":{"input":10,"output":4,"cache_read":7}
    }))
    .unwrap();
    result
        .unconsumed_steers
        .push(vec![elfin_ir::UserContent::text("private")]);
    let io = Arc::new(CaptureIo::default());
    let renderer = Renderer::new(io.clone(), ResolvedUiMode::Cli, false, false, false);
    let mut turn = renderer.start_turn();
    turn.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 1,
        ts_ms: 1,
        session_id: "s".into(),
        run_id: "r".into(),
        event: AgentEvent::RunCancelled {
            result,
            partial: None,
        },
    });
    let (_, stats, err) = turn.finish();
    assert!(err.is_some());
    assert_eq!(
        (
            stats.turns,
            stats.input_tokens,
            stats.output_tokens,
            stats.cache_read_tokens
        ),
        (2, 10, 4, 7)
    );
    assert!(!io.0.lock().contains("private"));
}

#[test]
fn queued_input_prevents_a_clean_cli_completion() {
    let mut result: elfin_ir::RunResult = serde_json::from_value(serde_json::json!({
        "session_id":"s", "run_id":"r", "status":"completed", "stop_reason":"stop",
        "turns":1, "tool_calls":0, "usage":{}
    }))
    .unwrap();
    assert!(incomplete_reason(&result).is_none());
    result
        .unconsumed_steers
        .push(vec![elfin_ir::UserContent::text("pending")]);
    assert!(incomplete_reason(&result).is_some());
}

#[test]
fn proc_poll_collapses_only_consecutive_tui_running_polls_and_marks_nonzero_exit_failed() {
    let io = Arc::new(CaptureIo::default());
    let renderer = Renderer::new(io.clone(), ResolvedUiMode::Tui, false, false, false);
    let mut turn = renderer.start_turn();
    let emit_poll = |turn: &mut TurnRenderer<'_>,
                     seq: u64,
                     call_id: &str,
                     running: bool,
                     exit_code: Option<i32>| {
        let meta = elfin_ir::ToolResultDetails::BackgroundProcess {
            proc_id: "proc_1".into(),
            running,
            killed: false,
            was_running: None,
            exit_code,
            duration_ms: Some(12_000),
            cwd: None,
            shell_program: None,
            command_preview: Some("cargo test".into()),
            stdout_bytes: Some(0),
            stderr_bytes: Some(0),
            has_more_output: false,
            disk_cap_exceeded: false,
        }
        .to_value();
        turn.on_event(&AgentEventEnvelope {
            v: 1,
            seq,
            ts_ms: seq,
            session_id: "s".into(),
            run_id: "r".into(),
            event: AgentEvent::ToolCallFinished {
                result: elfin_ir::ToolResultMessage {
                    check: None,
                    tool_call_id: call_id.into(),
                    tool_name: "proc_poll".into(),
                    content: vec![elfin_ir::UserContent::text("ok")],
                    context_blocks: vec![],
                    is_error: false,
                    timestamp: seq,
                },
                metadata: Some(meta),
                turn: 1,
            },
        });
    };

    emit_poll(&mut turn, 1, "c1", true, None);
    emit_poll(&mut turn, 2, "c2", true, None);
    turn.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 3,
        ts_ms: 3,
        session_id: "s".into(),
        run_id: "r".into(),
        event: AgentEvent::ModelEvent {
            event: AssistantMessageEvent::TextDelta {
                content_index: 0,
                delta: "still waiting".into(),
            },
            turn: 1,
        },
    });
    turn.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 4,
        ts_ms: 4,
        session_id: "s".into(),
        run_id: "r".into(),
        event: AgentEvent::ToolCallStarted {
            tool_call_id: "c3".into(),
            name: "proc_poll".into(),
            turn: 1,
        },
    });
    emit_poll(&mut turn, 5, "c3", false, Some(2));
    let _ = turn.finish();
    let out = io.0.lock().clone();
    assert!(
        out.contains("poll #2"),
        "second poll should collapse: {out}"
    );
    assert!(
        out.contains("\x1b[1A\r\x1b[2K"),
        "second poll should overwrite first: {out}"
    );
    assert_eq!(
        out.matches("\x1b[1A\r\x1b[2K").count(),
        1,
        "assistant text must break poll collapsing: {out}"
    );
    assert!(
        out.contains("exited(2)") && out.contains('✗'),
        "nonzero exit must render failure glyph: {out}"
    );
}
