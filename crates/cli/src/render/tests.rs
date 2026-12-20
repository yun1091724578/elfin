use super::*;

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

use corin::core::sync::Mutex;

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
