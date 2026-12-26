mod sessions;
pub(crate) use sessions::choose_session;
mod fold_inspector;
mod guard;
mod history_edit;
mod live_control;
mod live_region;
mod live_steer;
mod state;
mod terminal;
mod text_util;

pub use fold_inspector::{inspect_folds_crossterm, FoldInspectEntry};
pub(crate) use guard::{
    clear_active_live_region_externally, flush_coordinated, steer_prompt_active,
    write_stderr_coordinated, write_stdout_coordinated,
};
pub use guard::{is_raw_mode_active, restore_terminal_state};
pub use live_control::{
    read_secret_line_crossterm, watch_interrupt_crossterm, watch_interrupt_or_steer_crossterm,
    LiveControlSync, SteerInputOutcome,
};
pub(crate) use live_region::{FrameLine, LiveFrame, LiveRegion};
pub(crate) use live_steer::merge_pending_steer_draft;
pub use live_steer::{
    LiveSteerSnapshot, LiveSteerState, SteerTruncationState, MAX_LIVE_STEER_BYTES,
};
pub(crate) use state::MAX_HISTORY_ENTRIES;
pub use state::{
    default_history_path, load_history_sync, CompletionItem, EditorState, PromptOutcome,
};
pub(crate) use terminal::{measure_wrapped_line, read_prompt_crossterm_with_live_files};
pub use terminal::{
    read_prompt_crossterm, read_prompt_crossterm_with_prefill, read_single_approval_key_crossterm,
    select_menu_crossterm, PromptReadParams,
};
pub use text_util::WorkspaceFileIndex;
pub use text_util::{
    append_history_sync, char_display_width, clamp_banner_line, display_width, format_section_rule,
    mask_sensitive_input, sanitize_terminal_text, scan_workspace_files_cancellable,
    scan_workspace_files_sync, should_record_history,
};
pub(crate) use text_util::{
    sanitize_terminal_text_cow, scan_workspace_files_with_deny_cancellable,
};

#[cfg(test)]
mod tests {
    use super::state::active_at_token;
    use super::*;

    #[test]
    fn format_section_rule_holds_exact_width_and_never_emits_box_corners() {
        for width in [0usize, 4, 7, 8, 16, 48, 80] {
            for label in [
                None,
                Some(""),
                Some("rust"),
                Some("Elfin  v0.1.0"),
                Some("超长中文语言标题名称测试"),
                Some("ts\x1b]0;evil\x07"),
            ] {
                let rule = format_section_rule(label, width);
                assert_eq!(
                    display_width(&rule),
                    width,
                    "rule width mismatch for width={width} label={label:?}: {rule:?}"
                );
                for corner in ['┌', '┐', '└', '┘', '╭', '╮', '╰', '╯'] {
                    assert!(
                        !rule.contains(corner),
                        "section rule must not contain box corner {corner}: {rule:?}"
                    );
                }
                assert!(!rule.contains("evil"), "{rule:?}");
            }
        }
    }

    #[test]
    fn slash_opens_with_getting_started_actions_and_tab_inserts_without_submitting() {
        let mut state = EditorState::new(vec![]);
        state.insert_str("/");
        state.update_completions(crate::commands::SLASH_COMMAND_CATALOG, &[]);
        assert_eq!(
            state
                .completions()
                .iter()
                .map(|x| x.insert.as_str())
                .collect::<Vec<_>>(),
            [
                "/help",
                "/settings setup",
                "/model",
                "/permissions",
                "/resume",
                "/new"
            ]
        );
        state.next_completion();
        assert!(state.accept_completion());
        assert_eq!(state.text(), "/settings setup");
        assert!(state.completions().is_empty());
    }

    #[test]
    fn live_files_generation_boundaries_and_selection() {
        let index = WorkspaceFileIndex::default();
        let old = index.begin_scan();
        let new = index.begin_scan();
        assert!(index.publish_if_current(new, vec!["a".into(), "c".into()]));
        assert!(!index.publish_if_current(old, vec!["stale".into()]));
        assert!(!index.publish_if_current(new, vec!["a".into(), "c".into()]));
        assert_eq!(index.generation(), 1);
        for text in ["alice@example.com", "foo.bar@baz", "@@a", "a+@b"] {
            assert!(active_at_token(text, text.len()).is_none());
        }
        for text in ["帮我看看@README.md", "(@src/lib", "请看@a.rs、@b.rs"] {
            assert_eq!(
                active_at_token(text, text.len()).unwrap().1,
                text.rsplit('@').next().unwrap()
            );
        }
        let mut st = EditorState::new(vec![]);
        st.insert_str("看@");
        assert!(st.refresh_completions_preserving_selection(&[], &index.snapshot().1));
        st.next_completion();
        let files = ["a".into(), "b".into(), "c".into()];
        assert!(st.refresh_completions_preserving_selection(&[], &files));
        assert_eq!(st.completions()[st.completion_idx()].label, "c");
        assert!(!st.refresh_completions_preserving_selection(&[], &files));
        st.start_or_next_reverse_search();
        assert!(!st.refresh_completions_preserving_selection(&[], &[]));
        let mut st = EditorState::new(vec![]);
        st.insert_str("看@README.md");
        for _ in 0..5 {
            st.move_left();
        }
        st.update_completions(&[], &["README.md".into()]);
        assert!(st.accept_completion());
        assert_eq!(st.text(), "看@README.md ");
    }
    #[test]
    fn clipped_hints_fit_wide_character_boundaries() {
        for width in 0..40 {
            let clipped = clamp_banner_line("↑↓ 选择   Tab 补全   Esc 收起", width);
            assert!(display_width(&clipped) <= width, "{clipped}");
        }
    }

    #[test]
    fn sanitize_terminal_text_strips_ansi_csi_and_osc_sequences() {
        let dirty = "hello \x1b[2J\x1b]52;c;YWJj\x07\x1b]0;evil\x1b\\世界\x07!";
        assert_eq!(sanitize_terminal_text(dirty), "hello 世界!");
        assert_eq!(sanitize_terminal_text("clean\ttext\n"), "clean\ttext\n");

        // 8-bit C1 CSI/OSC + bare CR spoofing must also be stripped without C0 bytes.
        let c1_and_cr = "safe\u{9b}2J\u{9d}52;c;YWJj\u{9c}\rspoof\r\nok";
        assert_eq!(sanitize_terminal_text(c1_and_cr), "safespoof\nok");

        // Trojan-Source Bidi overrides/isolates/marks and Unicode Tag chars must be stripped.
        let trojan = concat!(
            "rm ",
            "\u{202E}",
            "safe",
            "\u{202C}",
            "\u{2066}",
            "iso",
            "\u{2069}",
            "\u{200E}\u{200F}\u{061C}",
            "\u{E0001}\u{E0041}\u{E007F}",
            "!"
        );
        assert_eq!(sanitize_terminal_text(trojan), "rm safeiso!");
    }

    #[test]
    fn preserve_steer_draft_retains_partial_input_and_drops_whitespace_only() {
        use super::live_control::preserve_steer_draft;

        assert_eq!(
            preserve_steer_draft("pivot to unit tests".to_string()),
            SteerInputOutcome::Draft("pivot to unit tests".to_string())
        );
        assert_eq!(
            preserve_steer_draft("   \t ".to_string()),
            SteerInputOutcome::Cancelled
        );
    }

    #[test]
    fn editor_state_supports_cjk_multiline_word_delete_and_history_draft() {
        let mut st = EditorState::new(vec!["first cmd".to_string(), "second cmd".to_string()]);
        st.insert_str("你好");
        st.insert_newline();
        st.insert_str("hello world");
        assert_eq!(st.text(), "你好\nhello world");

        st.delete_word_backward();
        assert_eq!(st.text(), "你好\nhello ");

        st.history_prev();
        assert_eq!(st.text(), "second cmd");
        st.history_prev();
        assert_eq!(st.text(), "first cmd");
        st.history_next();
        assert_eq!(st.text(), "second cmd");
        st.history_next();
        assert_eq!(st.text(), "你好\nhello ");

        st.clear();
        st.insert_char('a');
        st.insert_char('b');
        st.move_left();
        st.backspace();
        assert_eq!(st.text(), "b");
    }

    #[test]
    fn editor_state_fuzzy_completes_slash_commands_and_at_files() {
        let cmds = &[
            ("/help", "Show help"),
            ("/settings", "Open settings"),
            ("/exit", "Exit"),
        ];
        let files = vec![
            "crates/cli/src/service.rs".to_string(),
            "README.md".to_string(),
        ];

        let mut st = EditorState::new(Vec::new());
        st.insert_str("/set");
        st.update_completions(cmds, &files);
        assert_eq!(st.completions().len(), 1);
        assert!(st.accept_completion());
        assert_eq!(st.text(), "/settings");

        st.clear();
        st.insert_str("inspect @serv");
        st.update_completions(cmds, &files);
        assert_eq!(st.completions().len(), 1);
        assert!(st.accept_completion());
        assert_eq!(st.text(), "inspect @crates/cli/src/service.rs ");
    }

    #[test]
    fn history_skips_secret_api_key_commands() {
        assert!(!should_record_history("/settings api_key sk-secret"));
        assert!(!should_record_history("/settings   api_key sk-secret"));
        assert!(!should_record_history("/config  KEY sk-secret"));
        assert!(should_record_history("/settings model deepseek-flash"));
        assert!(should_record_history("summarize repo"));
    }

    #[test]
    fn active_at_token_handles_multibyte_unicode_whitespace_without_panic() {
        let mut st = EditorState::new(Vec::new());
        st.insert_str("看看\u{3000}@serv");
        let files = vec!["crates/cli/src/service.rs".to_string()];
        st.update_completions(&[], &files);
        assert_eq!(st.completions().len(), 1);
        assert!(st.accept_completion());
        assert_eq!(st.text(), "看看\u{3000}@crates/cli/src/service.rs ");
        assert_eq!(
            active_at_token("hi\u{00a0}@foo", "hi\u{00a0}@foo".len()),
            Some((4, "foo"))
        );
    }

    #[test]
    fn mask_sensitive_input_masks_api_key_commands_and_preserves_env_placeholders() {
        let (masked, cur) = mask_sensitive_input("/settings api_key sk-secret-1234", 32);
        assert_eq!(masked, "/settings api_key **************");
        assert_eq!(cur, 32);

        let (masked_cfg, cur_cfg) = mask_sensitive_input("  /CONFIG key abc", 15);
        assert_eq!(masked_cfg, "  /CONFIG key ***");
        assert_eq!(cur_cfg, 15);

        let (env_kept, _) = mask_sensitive_input("/settings api_key ${DEEPSEEK_API_KEY}", 25);
        assert_eq!(env_kept, "/settings api_key ${DEEPSEEK_API_KEY}");

        let (other, _) = mask_sensitive_input("/settings model gpt-4o", 10);
        assert_eq!(other, "/settings model gpt-4o");

        let (plain, _) = mask_sensitive_input("hello world", 5);
        assert_eq!(plain, "hello world");
    }

    #[test]
    fn wrapped_line_layout_handles_exact_width_and_cjk_right_edge() {
        use super::terminal::measure_wrapped_line;

        // Exact terminal width stays on 1 visual row (VT100 deferred wrap).
        assert_eq!(measure_wrapped_line(0, "0123456789", 10), (1, 9));
        // 11th ASCII char wraps to row 2, column 1.
        assert_eq!(measure_wrapped_line(0, "0123456789a", 10), (2, 1));
        // Wide CJK char at column 9 (only 1 cell left) wraps whole glyph to row 2, column 2.
        assert_eq!(measure_wrapped_line(0, "012345678中", 10), (2, 2));
        // Prefix + long CJK sentence wraps cleanly to 2 visual rows.
        assert_eq!(measure_wrapped_line(18, "已逐条对照源码核实", 24), (2, 12));
    }

    #[test]
    fn paste_burst_enter_detection_inserts_newline_while_human_enter_submits() {
        use super::terminal::should_treat_enter_as_paste_newline;
        use std::time::Duration;

        // Queued follow-up input right after Enter (multi-line Windows paste) never submits.
        assert!(should_treat_enter_as_paste_newline(true, 1, None));
        // Trailing newline at end of rapid clipboard paste burst never submits.
        assert!(should_treat_enter_as_paste_newline(
            false,
            12,
            Some(Duration::from_millis(2))
        ));
        // Normal human typing + Enter submits immediately.
        assert!(!should_treat_enter_as_paste_newline(
            false,
            1,
            Some(Duration::from_millis(80))
        ));
        assert!(!should_treat_enter_as_paste_newline(
            false,
            10,
            Some(Duration::from_millis(120))
        ));
    }

    #[test]
    fn large_paste_folds_into_atomic_marker_and_expands_losslessly() {
        let mut st = EditorState::new(vec![]);
        st.insert_str("分析下面报错: ");
        let big = "line1\nline2\nline3\nline4\nline5";
        st.insert_pasted(big);
        assert_eq!(st.text(), "分析下面报错: [paste #1 +5 lines]");
        assert_eq!(st.expand_pastes(), format!("分析下面报错: {big}"));

        // Moving left steps over the entire atomic paste marker in one keystroke.
        st.move_left();
        st.insert_str("[prefix] ");
        assert_eq!(st.text(), "分析下面报错: [prefix] [paste #1 +5 lines]");

        // Moving right steps over the entire marker; backspace deletes it atomically.
        st.move_right();
        st.backspace();
        assert_eq!(st.text(), "分析下面报错: [prefix] ");
        assert_eq!(st.expand_pastes(), "分析下面报错: [prefix] ");
    }

    #[test]
    fn multiline_up_down_ctrl_w_paste_and_slash_subcommand_completion() {
        let mut st = EditorState::new(vec!["older".to_string()]);
        st.insert_str("line one\nline two");
        assert!(st.move_line_up());
        assert!(!st.move_line_up());
        assert_eq!(st.cursor_byte(), 8);
        assert!(st.move_line_down());
        assert!(!st.move_line_down());
        assert_eq!(st.cursor_byte(), st.text().len());

        let mut p = EditorState::new(vec![]);
        p.insert_str("check ");
        p.insert_pasted("a\nb\nc\nd");
        assert_eq!(p.text(), "check [paste #1 +4 lines]");
        p.delete_word_backward();
        assert_eq!(p.text(), "check ");
        assert_eq!(p.expand_pastes(), "check ");

        let cmds = &[
            ("/settings", "Settings"),
            ("/settings setup", "Wizard"),
            ("/settings model", "Set model"),
        ];
        let mut s = EditorState::new(vec![]);
        s.insert_str("/settings se");
        s.update_completions(cmds, &[]);
        assert_eq!(s.completions().len(), 1);
        assert_eq!(s.completions()[0].insert, "/settings setup");
        assert!(s.accept_completion());
        assert_eq!(s.text(), "/settings setup");
    }

    #[test]
    fn paste_marker_prunes_orphans_and_snaps_cursor_on_word_and_line_moves() {
        let mut st = EditorState::new(vec![]);
        st.insert_pasted("l1\nl2\nl3\nl4");
        assert_eq!(st.text(), "[paste #1 +4 lines]");
        st.clear_to_line_start();
        assert_eq!(st.text(), "");
        st.insert_str("[paste #1 +4 lines]");
        assert_eq!(st.expand_pastes(), "[paste #1 +4 lines]");

        let mut nav = EditorState::new(vec![]);
        nav.insert_str("12345678\n");
        nav.insert_pasted("a\nb\nc\nd");
        nav.move_word_left();
        assert_eq!(nav.cursor_byte(), "12345678\n".len());
        nav.move_word_right();
        assert_eq!(nav.cursor_byte(), nav.text().len());

        // Moving down from a shorter/different line into the middle of a paste marker snaps out.
        let mut vert = EditorState::new(vec![]);
        vert.insert_str("0123456789\n");
        vert.insert_pasted("a\nb\nc\nd");
        vert.move_line_up();
        vert.move_line_down();
        assert_eq!(vert.cursor_byte(), "0123456789\n".len());
    }

    #[test]
    fn undo_redo_kill_ring_and_reverse_search_preserve_drafts_and_pastes() {
        let mut st = EditorState::new(vec![
            "fix typo in README".to_string(),
            "run cargo test --all".to_string(),
            "check fmt and clippy".to_string(),
        ]);
        st.insert_char('a');
        st.insert_char('b');
        st.insert_char('c');
        st.insert_pasted("p1\np2\np3\np4");
        assert_eq!(st.text(), "abc[paste #1 +4 lines]");

        // Layered Esc clear is undoable including paste payload.
        st.clear_with_undo();
        assert_eq!(st.text(), "");
        assert!(st.undo());
        assert_eq!(st.expand_pastes(), "abcp1\np2\np3\np4");
        assert!(st.redo());
        assert_eq!(st.text(), "");
        assert!(st.undo());

        // KillRing coalesces consecutive kills and expands pastes losslessly.
        st.clear_to_line_start();
        assert_eq!(st.text(), "");
        assert!(st.yank());
        assert_eq!(st.text(), "abcp1\np2\np3\np4");

        // Second kill entry enables Alt+Y yank-pop rotation.
        st.clear_with_undo();
        st.insert_str("second kill");
        st.clear_to_line_start();
        assert!(st.yank());
        assert_eq!(st.text(), "second kill");
        assert!(st.yank_pop());
        assert_eq!(st.text(), "abcp1\np2\np3\np4");

        // Ctrl+R inline reverse search prioritizes literal substring over fuzzy and restores draft on Esc.
        st.start_or_next_reverse_search();
        assert!(st.in_reverse_search());
        for ch in "cargo".chars() {
            st.reverse_search_push_char(ch);
        }
        assert_eq!(st.text(), "run cargo test --all");
        assert!(st.reverse_search_line().unwrap().contains("cargo"));
        assert!(st.cancel_reverse_search());
        assert!(!st.in_reverse_search());
        assert_eq!(st.text(), "abcp1\np2\np3\np4");

        // Accepting a reverse-search hit leaves it editable and undoable.
        st.start_or_next_reverse_search();
        for ch in "fmt".chars() {
            st.reverse_search_push_char(ch);
        }
        st.accept_reverse_search();
        assert_eq!(st.text(), "check fmt and clippy");
        assert!(st.undo());
        assert_eq!(st.text(), "abcp1\np2\np3\np4");
    }
}
