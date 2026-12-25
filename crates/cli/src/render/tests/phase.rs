use super::super::phase::{PhaseToolRecord, ProcessPhase};
use super::super::review::EditPreview;
use super::super::Renderer;
use crate::config::ResolvedUiMode;
use crate::editor::display_width;
use crate::io::TerminalIo;
use corin::core::sync::Mutex;
use elfin_engine::{AgentEvent, AgentEventEnvelope, AssistantMessageEvent};
use std::sync::Arc;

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

struct TtySteerIo {
    out: Mutex<String>,
    steer: Arc<crate::editor::LiveSteerState>,
}

impl TtySteerIo {
    fn new() -> Self {
        Self {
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
        Some(Arc::clone(&self.steer))
    }
}

/// Minimal ANSI terminal screen simulator covering the exact cursor/erase sequences emitted by
/// `LiveRegion` (`\x1b[nA`, `\x1b[nB`, `\x1b[nC`, `\x1b[2K`, `\x1b[J`, `\r`, `\n`, SGR, DEC modes).
pub(super) fn replay_ansi_screen(raw: &str) -> String {
    let mut rows: Vec<Vec<char>> = vec![Vec::new()];
    let mut row = 0usize;
    let mut col = 0usize;
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            i += 2;
            let start = i;
            while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            let params = &raw[start..i];
            let cmd = bytes[i] as char;
            i += 1;
            let n = params.parse::<usize>().unwrap_or(1).max(1);
            match cmd {
                'A' => row = row.saturating_sub(n),
                'B' => {
                    row = row.saturating_add(n);
                    while rows.len() <= row {
                        rows.push(Vec::new());
                    }
                }
                'C' => col = col.saturating_add(n),
                'K' => {
                    if params == "2" {
                        rows[row].clear();
                    } else if col < rows[row].len() {
                        rows[row].truncate(col);
                    }
                }
                'J' => {
                    if col < rows[row].len() {
                        rows[row].truncate(col);
                    }
                    rows.truncate(row + 1);
                }
                _ => {}
            }
            continue;
        }
        let ch = raw[i..].chars().next().unwrap();
        i += ch.len_utf8();
        match ch {
            '\r' => col = 0,
            '\n' => {
                row += 1;
                col = 0;
                while rows.len() <= row {
                    rows.push(Vec::new());
                }
            }
            c => {
                if rows[row].len() < col {
                    rows[row].resize(col, ' ');
                }
                if col == rows[row].len() {
                    rows[row].push(c);
                } else {
                    rows[row][col] = c;
                }
                col += 1;
            }
        }
    }
    rows.into_iter()
        .map(|r| r.into_iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn tui_intermediate_edit_thinking_and_shell_collapse_to_one_line_once_reply_prints() {
    let io = Arc::new(CaptureIo::default());
    let renderer = Renderer::new(io.clone(), ResolvedUiMode::Tui, false, false, false);
    let mut turn = renderer.start_turn();

    // First assistant narration (matches screenshot top line).
    turn.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 1,
        ts_ms: 1,
        session_id: "s".into(),
        run_id: "r".into(),
        event: AgentEvent::ModelEvent {
            turn: 1,
            event: AssistantMessageEvent::TextDelta {
                content_index: 0,
                delta: "现在写定义文档，并批量更新引用。\n".into(),
            },
        },
    });

    // Step 1: write_file creates docs/theorem-63.md with multi-line preview.
    turn.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 2,
        ts_ms: 2,
        session_id: "s".into(),
        run_id: "r".into(),
        event: AgentEvent::ModelEvent {
            turn: 1,
            event: AssistantMessageEvent::ToolCallEnd {
                content_index: 1,
                id: "tc_w1".into(),
                name: "write_file".into(),
                arguments: serde_json::json!({
                    "path": "docs/theorem-63.md",
                    "content": "# Theorem 63\n\n- 状态: 已实施\n- 代码锚点: lifecycle.rs\n- 第五行触发 /diff 1\n"
                }),
                raw_arguments: String::new(),
                parse_error: None,
            },
        },
    });
    turn.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 3,
        ts_ms: 3,
        session_id: "s".into(),
        run_id: "r".into(),
        event: AgentEvent::ToolCallStarted {
            turn: 1,
            tool_call_id: "tc_w1".into(),
            name: "write_file".into(),
        },
    });
    turn.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 4,
        ts_ms: 4,
        session_id: "s".into(),
        run_id: "r".into(),
        event: AgentEvent::ToolCallFinished {
            turn: 1,
            result: elfin_ir::ToolResultMessage {
                check: None,
                error_kind: None,
                tool_call_id: "tc_w1".into(),
                tool_name: "write_file".into(),
                content: vec![elfin_ir::UserContent::text("ok")],
                context_blocks: vec![],
                skill: None,
                file_reads: vec![],
                is_error: false,
                timestamp: 4,
            },
            metadata: Some(
                elfin_ir::ToolResultDetails::WriteFile {
                    path: "docs/theorem-63.md".into(),
                    created: true,
                    bytes: 3192,
                    lines: Some(5),
                }
                .to_value(),
            ),
        },
    });

    // While running mid-phase, the live edit preview MUST be visible on screen in LiveRegion.
    let mid_screen = replay_ansi_screen(&io.0.lock());
    assert!(
        mid_screen.contains("+# Theorem 63") && mid_screen.contains("/diff 1"),
        "live edit preview must be visible while phase is active:\n{mid_screen}"
    );

    // Step 2: thinking block between tools.
    turn.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 5,
        ts_ms: 5,
        session_id: "s".into(),
        run_id: "r".into(),
        event: AgentEvent::ModelEvent {
            turn: 2,
            event: AssistantMessageEvent::ThinkingDelta {
                content_index: 0,
                delta: "Need to fix line endings via python script.".into(),
            },
        },
    });

    // Step 3: shell command (exit=0).
    turn.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 6,
        ts_ms: 6,
        session_id: "s".into(),
        run_id: "r".into(),
        event: AgentEvent::ModelEvent {
            turn: 2,
            event: AssistantMessageEvent::ToolCallEnd {
                content_index: 1,
                id: "tc_sh1".into(),
                name: "shell".into(),
                arguments: serde_json::json!({ "argv": ["python", "-B", "-c", "print('ok')"] }),
                raw_arguments: String::new(),
                parse_error: None,
            },
        },
    });
    turn.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 7,
        ts_ms: 7,
        session_id: "s".into(),
        run_id: "r".into(),
        event: AgentEvent::ToolCallStarted {
            turn: 2,
            tool_call_id: "tc_sh1".into(),
            name: "shell".into(),
        },
    });
    turn.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 8,
        ts_ms: 8,
        session_id: "s".into(),
        run_id: "r".into(),
        event: AgentEvent::ToolCallFinished {
            turn: 2,
            result: elfin_ir::ToolResultMessage {
                check: None,
                error_kind: None,
                tool_call_id: "tc_sh1".into(),
                tool_name: "shell".into(),
                content: vec![elfin_ir::UserContent::text("ok")],
                context_blocks: vec![],
                skill: None,
                file_reads: vec![],
                is_error: false,
                timestamp: 8,
            },
            metadata: None,
        },
    });

    // Next assistant reply prints — the entire intermediate block MUST collapse to 1 summary line.
    turn.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 9,
        ts_ms: 9,
        session_id: "s".into(),
        run_id: "r".into(),
        event: AgentEvent::ModelEvent {
            turn: 3,
            event: AssistantMessageEvent::TextDelta {
                content_index: 0,
                delta: "Now the edits to the referencing docs and the test message.\n".into(),
            },
        },
    });
    let _ = turn.finish();

    let final_screen = replay_ansi_screen(&io.0.lock());
    assert!(
        final_screen.contains("Elfin › 现在写定义文档，并批量更新引用。"),
        "first reply missing:\n{final_screen}"
    );
    assert!(
        final_screen
            .contains("Elfin › Now the edits to the referencing docs and the test message."),
        "second reply missing:\n{final_screen}"
    );
    assert!(
        !final_screen.contains("+# Theorem 63"),
        "multi-line edit preview must be collapsed once reply prints:\n{final_screen}"
    );
    assert!(
        !final_screen.contains("python"),
        "raw shell command args must be collapsed once reply prints:\n{final_screen}"
    );
    assert!(
        final_screen.contains("[#1–#3]") && final_screen.contains("/diff 1"),
        "collapsed phase line must preserve fold range & /diff reference:\n{final_screen}"
    );

    // Count non-empty lines strictly between the two assistant replies: must be EXACTLY 1!
    let lines: Vec<&str> = final_screen.lines().collect();
    let idx1 = lines
        .iter()
        .position(|l| l.contains("现在写定义文档"))
        .expect("reply 1");
    let idx2 = lines
        .iter()
        .position(|l| l.contains("Now the edits"))
        .expect("reply 2");
    let between: Vec<&str> = lines[idx1 + 1..idx2]
        .iter()
        .copied()
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert_eq!(
        between.len(),
        1,
        "intermediate process between two replies must collapse to exactly 1 line, got: {between:?}\nfull screen:\n{final_screen}"
    );
    // All 3 fold items (write_file, thinking, shell) remain inspectable in FoldStore.
    assert_eq!(renderer.folds().snapshot().len(), 3);
}

#[test]
fn process_phase_live_lines_respect_strict_height_and_width_bounds_with_cjk() {
    let mut phase = ProcessPhase::default();
    phase.record_tool(PhaseToolRecord {
        fold_id: 1,
        tool_name: "write_file",
        args_preview: "docs/中文超长路径名称测试.md",
        single_line_summary: "  ✓ write #1\n".into(),
        live_label: "✓ 新建 #1 docs/中文超长路径名称测试.md".into(),
        edit_preview: Some(EditPreview {
            edit_index: Some(1),
            paths: "docs/中文超长路径名称测试.md".into(),
            label: "新建  3192 B".into(),
            lines: (0..10)
                .map(|i| {
                    format!(
                        "+第{i}行：超长中文内容用于验证终端宽度裁剪不会发生自动折行导致LiveRegion行高失步"
                    )
                })
                .collect(),
        }),
        running_poll_pid: None,
    });
    for max_rows in 0..=8 {
        let max_cols = 38;
        let lines = phase.render_live_lines(max_rows, max_cols, false);
        assert!(
            lines.len() <= max_rows,
            "live phase exceeded row budget: {} > {max_rows}",
            lines.len()
        );
        for line in &lines {
            assert_eq!(line.rows, 1);
            assert!(
                display_width(&line.text) <= max_cols,
                "live line overflowed max_cols={max_cols}: width={} text={:?}",
                display_width(&line.text),
                line.text
            );
        }
    }
}

#[test]
fn docked_steer_composer_clears_phase_preview_cleanly_and_surfaces_mid_phase_failure() {
    let io = Arc::new(TtySteerIo::new());
    io.steer.set_active(true);
    let renderer = Renderer::new(io.clone(), ResolvedUiMode::Tui, false, false, false);
    let mut turn = renderer.start_turn();

    let edit_meta = elfin_ir::ToolResultDetails::EditFile {
        path: "src/app.rs".into(),
        hunks_applied: 1,
        created: false,
        overwrote: false,
        old_lines: 10,
        new_lines: 12,
        diff_lines: vec!["-old_line".into(), "+new_line".into()],
    }
    .to_value();
    turn.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 1,
        ts_ms: 1,
        session_id: "s".into(),
        run_id: "r".into(),
        event: AgentEvent::ToolCallFinished {
            turn: 1,
            result: elfin_ir::ToolResultMessage {
                check: None,
                error_kind: None,
                tool_call_id: "e1".into(),
                tool_name: "edit_file".into(),
                content: vec![elfin_ir::UserContent::text("ok")],
                context_blocks: vec![],
                skill: None,
                file_reads: vec![],
                is_error: false,
                timestamp: 1,
            },
            metadata: Some(edit_meta),
        },
    });
    turn.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 2,
        ts_ms: 2,
        session_id: "s".into(),
        run_id: "r".into(),
        event: AgentEvent::ToolCallFinished {
            turn: 1,
            result: elfin_ir::ToolResultMessage {
                check: None,
                error_kind: None,
                tool_call_id: "sh_fail".into(),
                tool_name: "shell".into(),
                content: vec![elfin_ir::UserContent::text("compile error E0425")],
                context_blocks: vec![],
                skill: None,
                file_reads: vec![],
                is_error: true,
                timestamp: 2,
            },
            metadata: None,
        },
    });
    turn.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 3,
        ts_ms: 3,
        session_id: "s".into(),
        run_id: "r".into(),
        event: AgentEvent::ModelEvent {
            turn: 2,
            event: AssistantMessageEvent::TextDelta {
                content_index: 0,
                delta: "Encountered a compile error, fixing now.\n".into(),
            },
        },
    });
    let _ = turn.finish();

    let screen = replay_ansi_screen(&io.out.lock());
    assert!(
        !screen.contains("-old_line"),
        "edit preview leaked:\n{screen}"
    );
    assert!(
        screen.contains("/diff 1"),
        "collapsed edit summary missing:\n{screen}"
    );
    assert!(
        screen.contains("compile error E0425") && screen.contains('×'),
        "failed tool must remain visibly surfaced:\n{screen}"
    );
    assert!(
        screen.contains("Elfin › Encountered a compile error, fixing now."),
        "reply missing:\n{screen}"
    );
}
