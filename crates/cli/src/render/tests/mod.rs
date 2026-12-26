mod phase;

use super::format::cache_hit_display;
use super::*;
use crate::config::ResolvedUiMode;
use crate::editor::display_width;
use crate::io::TerminalIo;
use corin::core::sync::Mutex;
use elfin_engine::{AgentEvent, AgentEventEnvelope, AssistantMessageEvent};
use phase::replay_ansi_screen;
use std::sync::Arc;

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
            truncated: false,
            disk_cap_exceeded: false,
            test_signal: None,
            promoted_from_shell: false,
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
                    error_kind: None,
                    tool_call_id: call_id.into(),
                    tool_name: "proc_poll".into(),
                    content: vec![elfin_ir::UserContent::text("ok")],
                    context_blocks: vec![],
                    skill: None,
                    file_reads: vec![],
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
    assert!(!renderer.take_workspace_mutated());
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
    assert!(renderer.take_workspace_mutated());
    assert!(!renderer.take_workspace_mutated());
    assert!(renderer
        .folds()
        .get(3)
        .unwrap()
        .detail_lines()
        .join("\n")
        .contains("error output:"));
    let _ = turn.finish();
    let out = io.0.lock().clone();
    assert!(
        out.contains("poll #2"),
        "second running poll should coalesce in LiveRegion: {out}"
    );
    let screen = replay_ansi_screen(&out);
    assert!(
        screen.contains("still waiting"),
        "assistant text must remain visible: {screen}"
    );
    assert!(
        !screen.contains("poll #2"),
        "running polls before assistant reply must collapse on reply: {screen}"
    );
    assert!(
        screen
            .lines()
            .any(|line| line.contains("exited(2)") && line.contains('×')),
        "nonzero exit must stay visibly surfaced with failure glyph: {screen}"
    );
}

#[test]
fn read_only_burst_collapses_consecutive_calls_and_preserves_fold_items() {
    let io = Arc::new(CaptureIo::default());
    let renderer = Renderer::new(io.clone(), ResolvedUiMode::Tui, false, false, false);
    renderer.update_status_posture(
        "deepseek-flash",
        Some(elfin_ir::ReasoningSetting::High),
        "standard",
        "auto",
    );
    let mut turn = renderer.start_turn();
    let emit_tool = |turn: &mut TurnRenderer<'_>, seq: u64, name: &str, path: &str, err: bool| {
        turn.on_event(&AgentEventEnvelope {
            v: 1,
            seq,
            ts_ms: seq,
            session_id: "s".into(),
            run_id: "r".into(),
            event: AgentEvent::ModelEvent {
                event: AssistantMessageEvent::ToolCallEnd {
                    id: format!("c{seq}"),
                    name: name.into(),
                    arguments: serde_json::json!({ "path": path }),
                    raw_arguments: String::new(),
                    parse_error: None,
                    content_index: 0,
                },
                turn: 1,
            },
        });
        turn.on_event(&AgentEventEnvelope {
            v: 1,
            seq,
            ts_ms: seq,
            session_id: "s".into(),
            run_id: "r".into(),
            event: AgentEvent::ToolCallFinished {
                result: elfin_ir::ToolResultMessage {
                    check: None,
                    error_kind: None,
                    tool_call_id: format!("c{seq}"),
                    tool_name: name.into(),
                    content: vec![elfin_ir::UserContent::text(if err { "boom" } else { "ok" })],
                    context_blocks: vec![],
                    skill: None,
                    file_reads: vec![],
                    is_error: err,
                    timestamp: seq,
                },
                metadata: None,
                turn: 1,
            },
        });
    };

    emit_tool(&mut turn, 1, "read_file", "src/a.rs", false);
    emit_tool(&mut turn, 2, "search_files", "src/b.rs", false);
    emit_tool(&mut turn, 3, "list_dir", "src", false);
    emit_tool(&mut turn, 4, "read_file", "src/missing.rs", true);
    let _ = turn.finish();

    let out = io.0.lock().clone();
    let compact = format!(
        "{} 1 · {} 1 · {} 1",
        crate::ui_text::action("read_file"),
        crate::ui_text::action("search_files"),
        crate::ui_text::action("list_dir"),
    );
    assert!(
        out.contains("explored: 1 read, 1 search, 1 list") || out.contains(&compact),
        "{out}"
    );
    assert!(out.contains("src/missing.rs: boom"), "{out}");
    assert_eq!(renderer.folds().snapshot().len(), 4);
}

#[test]
fn status_line_tracks_live_speed_reasoning_and_bg_count_across_turn_events() {
    let io = Arc::new(CaptureIo::default());
    let renderer = Renderer::new(io.clone(), ResolvedUiMode::Tui, false, false, false);
    renderer.update_status_posture(
        "deepseek-flash",
        Some(elfin_ir::ReasoningSetting::XHigh),
        "standard",
        "auto",
    );
    let mut turn = renderer.start_turn();
    turn.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 1,
        ts_ms: 1,
        session_id: "s".into(),
        run_id: "r".into(),
        event: AgentEvent::ModelEvent {
            event: AssistantMessageEvent::TextDelta {
                content_index: 0,
                delta: "partial hello".into(),
            },
            turn: 1,
        },
    });
    turn.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 2,
        ts_ms: 2,
        session_id: "s".into(),
        run_id: "r".into(),
        event: AgentEvent::ToolCallFinished {
            result: elfin_ir::ToolResultMessage {
                check: None,
                error_kind: None,
                tool_call_id: "bg1".into(),
                tool_name: "proc_start".into(),
                content: vec![elfin_ir::UserContent::text("started")],
                context_blocks: vec![],
                skill: None,
                file_reads: vec![],
                is_error: false,
                timestamp: 2,
            },
            metadata: Some(
                elfin_ir::ToolResultDetails::BackgroundProcess {
                    proc_id: "proc_7".into(),
                    running: true,
                    killed: false,
                    was_running: None,
                    exit_code: None,
                    duration_ms: Some(10),
                    cwd: None,
                    shell_program: None,
                    command_preview: Some("cargo test".into()),
                    stdout_bytes: Some(0),
                    stderr_bytes: Some(0),
                    has_more_output: false,
                    truncated: false,
                    disk_cap_exceeded: false,
                    test_signal: None,
                    promoted_from_shell: false,
                }
                .to_value(),
            ),
            turn: 1,
        },
    });
    let _ = turn.finish();
    let out = io.0.lock().clone();
    assert!(
        out.contains("partial hello"),
        "live partial line preview missing: {out}"
    );
    assert!(
        out.contains("deepseek-flash(xhigh)"),
        "reasoning missing: {out}"
    );

    let status = renderer.format_status_line(120);
    assert!(status.contains("deepseek-flash(xhigh)"), "{status}");
    assert!(status.contains("bg:1"), "{status}");
    renderer.reset_session_telemetry();
    assert!(!renderer.format_status_line(120).contains("bg:1"));
}

struct TtySteerIo {
    steer_reads: Mutex<usize>,
    out: Mutex<String>,
    steer: Arc<crate::editor::LiveSteerState>,
}

impl TtySteerIo {
    fn new() -> Self {
        Self {
            steer_reads: Mutex::new(0),
            out: Mutex::new(String::new()),
            steer: Arc::new(crate::editor::LiveSteerState::new()),
        }
    }
}

impl TerminalIo for TtySteerIo {
    fn is_tty(&self) -> bool {
        true
    }
    fn write_out(&self, text: &str) {
        self.out.lock().push_str(text);
    }
    fn write_err(&self, _text: &str) {}
    fn flush(&self) {}
    fn read_line(
        &self,
        _cancel: corin::core::CancelToken,
    ) -> corin::core::BoxFuture<Result<Option<String>, String>> {
        Box::pin(async { Ok(None) })
    }
    fn live_steer(&self) -> Option<Arc<crate::editor::LiveSteerState>> {
        *self.steer_reads.lock() += 1;
        Some(Arc::clone(&self.steer))
    }
}

#[test]
fn structured_tool_summaries_and_middle_truncated_burst_labels_are_preserved() {
    let read_meta = elfin_ir::ToolResultDetails::ReadFile {
        path: "observability/tests/unit/diagnostics/feature-history.test.ts".into(),
        offset: 120,
        lines_returned: 270,
        total_lines: Some(2377),
        truncated: false,
        outline: false,
        streamed: false,
        file_bytes: Some(12_000),
    }
    .to_value();
    let read_res = elfin_ir::ToolResultMessage {
        check: None,
        error_kind: None,
        tool_call_id: "r1".into(),
        tool_name: "read_file".into(),
        content: vec![elfin_ir::UserContent::text("ok")],
        context_blocks: vec![],
        skill: None,
        file_reads: vec![],
        is_error: false,
        timestamp: 1,
    };
    let (read_preview, _, _, _) =
        telemetry::compose_tool_preview(&read_res, Some(&read_meta), "path=ignored".into(), 120);
    assert!(read_preview.contains("L120-389/2377"), "{read_preview}");
    assert!(
        read_preview.contains("feature-history.test.ts"),
        "{read_preview}"
    );

    let search_meta = elfin_ir::ToolResultDetails::SearchFiles {
        path: "observability/tests/unit/diagnostics/feature-history.test.ts".into(),
        hits: 14,
        truncated: false,
    }
    .to_value();
    let search_res = elfin_ir::ToolResultMessage {
        check: None,
        error_kind: None,
        tool_call_id: "s1".into(),
        tool_name: "search_files".into(),
        content: vec![elfin_ir::UserContent::text("ok")],
        context_blocks: vec![],
        skill: None,
        file_reads: vec![],
        is_error: false,
        timestamp: 2,
    };
    let raw_search = format::format_tool_arg_preview(
        "search_files",
        &serde_json::json!({
            "path": "observability/tests/unit/diagnostics/feature-history.test.ts",
            "query": "durationMs|durationMax"
        }),
        80,
    );
    assert!(raw_search.starts_with("query="), "{raw_search}");
    let (search_preview, _, _, _) =
        telemetry::compose_tool_preview(&search_res, Some(&search_meta), raw_search, 120);
    assert!(
        search_preview.contains("query=durationMs|durationMax"),
        "{search_preview}"
    );
    assert!(search_preview.contains("14 hit(s)"), "{search_preview}");

    let burst = telemetry::burst_target_label(&read_preview);
    assert!(
        burst.ends_with("feature-history.test.ts"),
        "burst label must keep filename: {burst}"
    );
}

#[test]
fn docked_live_steer_composer_renders_persistently_with_draft_and_queued_badge() {
    let io = Arc::new(TtySteerIo::new());
    io.steer.set_active(true);
    let renderer = Renderer::new(io.clone(), ResolvedUiMode::Tui, false, false, false);
    renderer.update_status_posture(
        "deepseek-flash",
        Some(elfin_ir::ReasoningSetting::High),
        "standard",
        "bypass",
    );
    let mut turn = renderer.start_turn();
    assert!(
        io.out.lock().contains("Type to steer"),
        "docked composer must appear immediately at turn start"
    );

    io.steer.insert_str("先跑单元测试");
    turn.paint_live_input();
    assert!(
        io.out.lock().contains("steer › 先跑单元测试"),
        "live steer draft missing from docked composer: {}",
        *io.out.lock()
    );

    let submitted = io.steer.take_submit().expect("steer text");
    turn.on_steer_feedback(LiveSteerFeedback::Queued(submitted));
    let out_after_queue = io.out.lock().clone();
    assert!(
        out_after_queue.contains("steer queued: 先跑单元测试"),
        "{out_after_queue}"
    );
    assert!(
        out_after_queue.contains("steer[1] › "),
        "queued steer badge missing: {out_after_queue}"
    );

    turn.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 1,
        ts_ms: 1,
        session_id: "s".into(),
        run_id: "r".into(),
        event: AgentEvent::SteerApplied {
            messages: vec![elfin_ir::Message::user_text("先跑单元测试")],
            turn: 1,
        },
    });
    assert_eq!(io.steer.snapshot().queued_steers, 0);
    let _ = turn.finish();
}

fn text_delta(seq: u64, delta: &str) -> AgentEventEnvelope {
    AgentEventEnvelope {
        v: 1,
        seq,
        ts_ms: seq,
        session_id: "s".into(),
        run_id: "r".into(),
        event: AgentEvent::ModelEvent {
            event: AssistantMessageEvent::TextDelta {
                content_index: 0,
                delta: delta.into(),
            },
            turn: 1,
        },
    }
}

#[test]
fn non_immediate_deactivation_clears_inside_throttle_window() {
    let io = Arc::new(TtySteerIo::new());
    io.steer.set_active(true);
    let renderer = Renderer::new(io.clone(), ResolvedUiMode::Tui, false, false, false);
    let mut turn = renderer.start_turn();
    turn.on_event(&text_delta(1, "finished\n"));
    let now = std::time::Instant::now() + std::time::Duration::from_secs(1);
    io.steer.insert_str("draft");
    turn.paint_progress(now);
    assert!(replay_ansi_screen(&io.out.lock()).contains("draft"));
    let before = io.out.lock().len();
    io.steer.set_active(false);
    turn.paint_progress(now + std::time::Duration::from_millis(1));
    assert!(
        io.out.lock()[before..].contains("\x1b[J"),
        "stale region was not erased"
    );
    let screen = replay_ansi_screen(&io.out.lock());
    assert!(
        screen.contains("finished") && !screen.contains("draft"),
        "{screen:?}"
    );
    io.out.lock().clear();
    turn.paint_progress(now + std::time::Duration::from_millis(2));
    assert!(
        io.out.lock().is_empty(),
        "region should only be cleared once"
    );
}

#[test]
fn active_deltas_skip_frame_construction_until_next_render() {
    let io = Arc::new(TtySteerIo::new());
    io.steer.set_active(true);
    let renderer = Renderer::new(io.clone(), ResolvedUiMode::Tui, false, false, false);
    let mut turn = renderer.start_turn();
    // Anchor the throttle ahead of wall time to avoid timing assertions on a busy CI runner.
    let now = std::time::Instant::now() + std::time::Duration::from_secs(1);
    turn.paint_progress(now);
    io.out.lock().clear();
    for seq in 1..=15 {
        turn.on_event(&text_delta(seq, "x"));
        let reads = *io.steer_reads.lock();
        turn.paint_progress(now + std::time::Duration::from_millis(seq));
        // A pending line guarantees a frame. Even the composer snapshot should be skipped.
        assert_eq!(*io.steer_reads.lock(), reads);
    }
    assert!(io.out.lock().is_empty());
    turn.paint_progress(now + std::time::Duration::from_millis(101));
    assert!(io.out.lock().contains(&"x".repeat(15)));
    io.steer.insert_str("immediate");
    turn.paint_live_input();
    assert!(io.out.lock().contains("immediate"));
}

#[test]
fn subline_text_deltas_do_not_clear_docked_composer_and_deactivation_clears_stale_region() {
    let io = Arc::new(TtySteerIo::new());
    io.steer.set_active(true);
    let renderer = Renderer::new(io.clone(), ResolvedUiMode::Tui, false, false, false);
    let mut turn = renderer.start_turn();
    io.out.lock().clear();

    // Two rapid sub-line tokens with no newline must NOT erase the docked LiveRegion (`\x1b[J`).
    for (seq, tok) in [(1, "Hello"), (2, " world")] {
        turn.on_event(&AgentEventEnvelope {
            v: 1,
            seq,
            ts_ms: seq,
            session_id: "s".into(),
            run_id: "r".into(),
            event: AgentEvent::ModelEvent {
                event: AssistantMessageEvent::TextDelta {
                    content_index: 0,
                    delta: tok.into(),
                },
                turn: 1,
            },
        });
    }
    // Force the pending frame even when both deltas fit inside a throttle interval.
    turn.paint_live_input();
    let after_subline = io.out.lock().clone();
    assert!(after_subline.contains("Hello world"), "{after_subline:?}");
    assert!(
        !after_subline.contains("\x1b[J"),
        "sub-line streaming tokens must not wipe the docked composer: {after_subline:?}"
    );

    // Oversized steer draft must stay visually bounded (<= 4 rows) via cursor-centered windowing.
    io.steer.insert_str(&"a".repeat(600));
    let frame = telemetry::build_turn_live_frame(telemetry::LiveFrameDraft {
        term_w_u16: 40,
        term_h_u16: 24,
        truncation: Default::default(),
        max_cols: 39,
        phase_lines: Vec::new(),
        pending_line: "",
        printed_text: false,
        current_thinking_chars: 0,
        thinking_elapsed_ms: None,
        show_thinking: false,
        progress_line: None,
        tail_lines: None,
        steer: Some(io.steer.snapshot()),
        always_show_status: true,
        status_text: "deepseek-flash(high)".into(),
        color_enabled: false,
    })
    .expect("bounded frame");
    let composer_line = &frame.lines[1];
    assert!(
        composer_line.rows <= 4,
        "oversized steer draft must not exceed 4 visual rows: rows={}",
        composer_line.rows
    );
    assert!(composer_line.text.contains('…'), "{}", composer_line.text);

    // Deactivating live_steer with no active progress must clear the stale LiveRegion.
    io.out.lock().clear();
    io.steer.clear();
    io.steer.set_active(false);
    // Clear pending markdown line by emitting newline, then paint_live_input with inactive steer.
    turn.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 3,
        ts_ms: 3,
        session_id: "s".into(),
        run_id: "r".into(),
        event: AgentEvent::ModelEvent {
            event: AssistantMessageEvent::TextDelta {
                content_index: 0,
                delta: "\n".into(),
            },
            turn: 1,
        },
    });
    turn.paint_live_input();
    assert!(
        io.out.lock().contains("\x1b[J"),
        "deactivated composer must erase stale LiveRegion"
    );
    let _ = turn.finish();
}

#[test]
fn multi_path_search_summary_does_not_cross_comma_middle_truncate() {
    let meta = elfin_ir::ToolResultDetails::SearchFiles {
        path: "observability/diagnostics/src, console/web/src, engineering/testing/src".into(),
        hits: 5,
        truncated: false,
    }
    .to_value();
    let res = elfin_ir::ToolResultMessage {
        check: None,
        error_kind: None,
        tool_call_id: "s2".into(),
        tool_name: "search_files".into(),
        content: vec![elfin_ir::UserContent::text("ok")],
        context_blocks: vec![],
        skill: None,
        file_reads: vec![],
        is_error: false,
        timestamp: 1,
    };
    let (preview, _, _, _) =
        telemetry::compose_tool_preview(&res, Some(&meta), "query=roots".into(), 72);
    assert!(
        !preview.contains("/…/src"),
        "multi-path summary must not merge across commas: {preview}"
    );
}

#[test]
fn thinking_to_subline_text_immediately_repaints_docked_composer_and_handles_mid_utf8_cursor() {
    let io = Arc::new(TtySteerIo::new());
    io.steer.set_active(true);
    let renderer = Renderer::new(io.clone(), ResolvedUiMode::Tui, false, false, false);
    let mut turn = renderer.start_turn();

    // Emit thinking then immediately (within throttle window) emit a sub-line TextDelta.
    turn.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 1,
        ts_ms: 1,
        session_id: "s".into(),
        run_id: "r".into(),
        event: AgentEvent::ModelEvent {
            event: AssistantMessageEvent::ThinkingDelta {
                content_index: 0,
                delta: "checking root cause".into(),
            },
            turn: 1,
        },
    });
    io.out.lock().clear();
    turn.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 2,
        ts_ms: 2,
        session_id: "s".into(),
        run_id: "r".into(),
        event: AgentEvent::ModelEvent {
            event: AssistantMessageEvent::TextDelta {
                content_index: 0,
                delta: "I'll".into(),
            },
            turn: 1,
        },
    });
    let out = io.out.lock().clone();
    assert!(out.contains("thinking (19 chars)"), "{out}");
    assert!(
        out.contains("Type to steer"),
        "docked composer must repaint immediately after finish_thinking_block: {out}"
    );

    // Mid-UTF-8 synthetic cursor_byte inside CJK text must never panic in build_turn_live_frame.
    let frame = telemetry::build_turn_live_frame(telemetry::LiveFrameDraft {
        term_w_u16: 40,
        term_h_u16: 24,
        truncation: Default::default(),
        max_cols: 39,
        phase_lines: Vec::new(),
        pending_line: "",
        printed_text: false,
        current_thinking_chars: 0,
        thinking_elapsed_ms: None,
        show_thinking: false,
        progress_line: None,
        tail_lines: None,
        steer: Some(crate::editor::LiveSteerSnapshot {
            text: "中文测试字符串".repeat(40),
            cursor_byte: 5, // inside 3-byte UTF-8 char '文' (bytes 3..6)
            queued_steers: 0,
            active: true,
        }),
        always_show_status: true,
        status_text: "deepseek-flash(high)".into(),
        color_enabled: false,
    })
    .expect("panic-free frame");
    assert!(frame.lines[1].rows <= 4);
    let _ = turn.finish();
}

#[test]
fn failed_shell_retains_only_redacted_arguments_and_bounded_diagnostic() {
    let io = Arc::new(CaptureIo::default());
    let renderer = Renderer::new(io.clone(), ResolvedUiMode::Tui, false, false, false);
    let mut turn = renderer.start_turn();
    let events=[AgentEvent::ModelEvent{turn:1,event:AssistantMessageEvent::ToolCallEnd{
 id:"sh".into(),name:"shell".into(),content_index:0,raw_arguments:String::new(),parse_error:None,
 arguments:serde_json::json!({"command":"cargo test","stdin":"raw input private","env":{"Authorization":"private-value"},"nested":[{"api-key":"nested-key"}]})
 }},AgentEvent::ToolCallFinished{turn:1,metadata:None,result:elfin_ir::ToolResultMessage{
 check:None,error_kind:None,tool_call_id:"sh".into(),tool_name:"shell".into(),
 content:vec![elfin_ir::UserContent::text("exit_code: 101\n--- stdout ---\ninfo\n--- stderr ---\n0 errors\nfatal: compile\n"),elfin_ir::UserContent::text("中".repeat(4096))],
 context_blocks:vec![],skill:None,file_reads:vec![],is_error:true,timestamp:0
 }}];
    for (seq, event) in events.into_iter().enumerate() {
        turn.on_event(&AgentEventEnvelope {
            v: 1,
            seq: seq as u64 + 1,
            ts_ms: 10,
            session_id: "s".into(),
            run_id: "r".into(),
            event,
        });
    }
    let _ = turn.finish();
    assert!(renderer.take_workspace_mutated());
    let item = renderer.folds().get(1).unwrap();
    let details = item.detail_lines().join("\n");
    for value in ["raw input private", "private-value", "nested-key"] {
        assert!(!details.contains(value), "{value}");
    }
    assert!(details.contains("error output:") && details.contains("diagnostic excerpt truncated"));
    assert!(io.0.lock().contains("fatal: compile"));
}

#[test]
fn confirmed_edits_survive_followups_until_an_unresolved_write_or_reset() {
    let io = Arc::new(CaptureIo::default());
    let renderer = Renderer::new(io.clone(), ResolvedUiMode::Tui, false, false, false);
    let event = |event| AgentEventEnvelope {
        v: 1,
        seq: 1,
        ts_ms: 1,
        session_id: "s".into(),
        run_id: "r".into(),
        event,
    };
    let mut turn = renderer.start_turn();
    turn.on_event(&event(AgentEvent::ToolCallFinished {
        turn: 1,
        result: elfin_ir::ToolResultMessage::new("w", "write_file", vec![], false, 1),
        metadata: Some(
            elfin_ir::ToolResultDetails::WriteFile {
                path: "private.txt".into(),
                created: true,
                bytes: 1,
                lines: Some(1),
            }
            .to_value(),
        ),
    }));
    turn.finish();
    renderer.start_turn().finish();
    renderer.start_turn().finish();
    renderer.show_review(None);
    let shown = io.0.lock().clone();
    assert!(
        shown.contains("2 turn(s) ago") && shown.contains("private.txt"),
        "{shown}"
    );
    let mut turn = renderer.start_turn();
    turn.on_event(&event(AgentEvent::ToolCallStarted {
        turn: 1,
        tool_call_id: "pending".into(),
        name: "delete_file".into(),
    }));
    turn.finish();
    assert!(renderer.core.last_review.lock().has_uncertain_writes());
    assert!(!renderer.core.last_review.lock().has_edits());
    renderer.draft_undo();
    assert!(io.0.lock().contains("git status"));
    renderer.reset_session_display();
    assert!(!renderer
        .core
        .last_review
        .lock()
        .should_replace_last_review());
}
