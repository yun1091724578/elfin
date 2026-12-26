mod completion_tests {
    use super::super::*;

    fn reference_score(query: &str, candidate: &str) -> Option<usize> {
        if query.is_empty() {
            return Some(100);
        }
        let q = query.to_ascii_lowercase();
        let c = candidate.to_ascii_lowercase();
        if c.starts_with(&q) {
            return Some(10_000usize.saturating_sub(c.len()));
        }
        if let Some(pos) = c.find(&q) {
            return Some(5_000usize.saturating_sub(pos * 10 + c.len()));
        }
        let mut q_chars = q.chars().peekable();
        for (idx, ch) in c.char_indices() {
            if q_chars.peek() == Some(&ch) {
                q_chars.next();
                if q_chars.peek().is_none() {
                    return Some(1_000usize.saturating_sub(idx));
                }
            }
        }
        None
    }

    #[test]
    fn bounded_completions_match_full_sort_and_original_scores() {
        let mut files: Vec<_> = (0..256)
            .rev()
            .map(|n| format!("Src/{n:03}/模块A🦀.RS"))
            .collect();
        files.extend(
            [
                "src", "SRC", "sRc", "模块a", "a🦀", "S/R/C", "Ä", "ä", "SRC",
            ]
            .map(String::from),
        );
        let mut state = EditorState::new(vec![]);
        for q in [
            "", "sRc", "Rc", "模块A", "s模🦀", "🦀.rs", "Ä", "zz", "SrC1a",
        ] {
            let mut ranked = Vec::new();
            for path in &files {
                let score = reference_score(q, path);
                assert_eq!(fuzzy_score_lower(&q.to_ascii_lowercase(), path), score);
                if let Some(score) = score {
                    ranked.push((std::cmp::Reverse(score), path));
                }
            }
            ranked.sort();
            let expected: Vec<_> = ranked
                .into_iter()
                .take(MAX_COMPLETIONS)
                .map(|(_, path)| CompletionItem {
                    insert: format!("@{path} "),
                    label: path.clone(),
                })
                .collect();
            state.buf = format!("@{q}");
            state.cursor_byte = state.buf.len();
            state.update_completions(&[], &files);
            assert_eq!(state.completions, expected, "{q}");
        }
    }
}

#[cfg(test)]
mod visual_tests {
    use super::super::*;
    #[test]
    fn stops_match_mask_tabs_escapes_and_wide_wrap() {
        for text in [
            "中\tb\n\n尾\n",
            "/settings key 秘密\t\n文",
            "a\x1b[31m中\u{202e}z",
        ] {
            for w in 1..16 {
                for stop in build_visual_cursor_stops(text, &[], 2, w) {
                    let (masked, cursor) = mask_sensitive_input(text, stop.byte);
                    let mut row = 0;
                    for (i, line) in masked[..cursor].split('\n').enumerate() {
                        let clean = crate::editor::text_util::sanitize_terminal_text(line)
                            .replace('\t', "    ");
                        let (h, col) = crate::editor::terminal::measure_wrapped_line(
                            (if i == 0 { 2 } else { 4 }).min(w - 1),
                            &clean,
                            w,
                        );
                        row += usize::from(h);
                        if i == masked[..cursor].matches('\n').count() {
                            assert_eq!(
                                (stop.row, stop.col),
                                (row - 1, usize::from(col)),
                                "{text:?} w={w} {stop:?}"
                            )
                        }
                    }
                }
            }
        }
    }
    #[test]
    fn sticky_column_skips_atomic_paste_and_resets_after_edits() {
        let mut st = EditorState::new(vec![]);
        st.insert_str("12345678\nx\n中文");
        assert!(st.move_visual_up(0, 12));
        assert!(st.move_visual_up(0, 12));
        assert_eq!(st.cursor_byte(), 8);
        st.insert_char('!');
        assert_eq!(st.preferred_visual_col, None);
        st.clear();
        st.insert_str("a");
        st.insert_pasted("1\n2\n3\n4");
        let end = st.cursor_byte();
        st.move_left();
        assert!(st.move_visual_down(0, 5));
        assert_eq!(st.cursor_byte(), end);
        assert!(!st.move_visual_down(0, 5));
        assert!(st.move_visual_up(0, 5));
        assert!(st.cursor_byte() <= 1);
    }
}
