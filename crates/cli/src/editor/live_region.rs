//! Minimal main-screen bottom `LiveRegion` with line-level `FrameDiff`, DEC Mode 2026 sync
//! output (automatically disabled inside `tmux`), and adaptive 16–100ms frame throttling.
//!
//! Finalized conversation lines always go straight to stdout (append-only, preserving native
//! scrollback). Only the active bottom region (live tool tail / partial assistant line / sticky
//! status line / idle prompt editor) is repainted in place.

use super::guard::{note_live_region_state, take_live_region_cleared_externally, SyncOutputGuard};
use std::io::Write;
use std::sync::Arc;
use std::time::{Duration, Instant};

const MIN_FRAME_INTERVAL: Duration = Duration::from_millis(16);
const MAX_FRAME_INTERVAL: Duration = Duration::from_millis(100);
const FRAME_HISTORY_LEN: usize = 5;

/// A single logical line within a [`LiveFrame`], carrying its rendered ANSI text and exact
/// physical terminal row span.
#[derive(Debug, Clone)]
pub(crate) struct FrameLine {
    pub(crate) text: Arc<str>,
    pub(crate) rows: u16,
}

impl FrameLine {
    pub(crate) fn new(text: impl Into<Arc<str>>, rows: u16) -> Self {
        Self {
            text: text.into(),
            rows: rows.max(1),
        }
    }

    fn same_as(&self, other: &Self) -> bool {
        self.rows == other.rows
            && (Arc::ptr_eq(&self.text, &other.text) || self.text.as_ref() == other.text.as_ref())
    }
}

/// Complete desired contents and cursor target of the bottom [`LiveRegion`].
#[derive(Debug, Clone)]
pub(crate) struct LiveFrame {
    pub(crate) lines: Vec<FrameLine>,
    /// Physical row offset from the top row of the region where the cursor should rest.
    pub(crate) cursor_row_from_top: u16,
    /// Terminal column where the cursor should rest (0-based).
    pub(crate) cursor_col: u16,
    /// Hide the cursor on non-input running frames to avoid visual flicker.
    pub(crate) hide_cursor: bool,
    pub(crate) term_w: u16,
}

impl LiveFrame {
    pub(crate) fn total_rows(&self) -> u16 {
        self.lines
            .iter()
            .fold(0u16, |acc, line| acc.saturating_add(line.rows))
    }

    fn line_start_row(&self, line_idx: usize) -> u16 {
        self.lines
            .iter()
            .take(line_idx)
            .fold(0u16, |acc, line| acc.saturating_add(line.rows))
    }
}

/// Adaptive frame pacer (`clamp(2 * median(last 5 render durations), 16ms, 100ms)`).
#[derive(Debug, Default)]
pub(crate) struct AdaptiveThrottle {
    samples: [Duration; FRAME_HISTORY_LEN],
    len: usize,
    next: usize,
    last_render: Option<Instant>,
}

impl AdaptiveThrottle {
    pub(crate) fn interval(&self) -> Duration {
        if self.len == 0 {
            return MIN_FRAME_INTERVAL;
        }
        let mut buf = self.samples;
        buf[..self.len].sort_unstable();
        let median = buf[self.len / 2];
        median
            .saturating_mul(2)
            .clamp(MIN_FRAME_INTERVAL, MAX_FRAME_INTERVAL)
    }

    pub(crate) fn should_render(&self, now: Instant) -> bool {
        match self.last_render {
            None => true,
            Some(prev) => now.saturating_duration_since(prev) >= self.interval(),
        }
    }

    pub(crate) fn record(&mut self, now: Instant, elapsed: Duration) {
        self.last_render = Some(now);
        self.samples[self.next] = elapsed;
        self.next = (self.next + 1) % FRAME_HISTORY_LEN;
        if self.len < FRAME_HISTORY_LEN {
            self.len += 1;
        }
    }
}

#[derive(Debug, Default)]
struct PrevRegion {
    lines: Vec<FrameLine>,
    total_rows: u16,
    cursor_row_from_top: u16,
    cursor_col: u16,
    term_w: u16,
    cursor_hidden: bool,
}

impl PrevRegion {
    fn is_active(&self) -> bool {
        self.total_rows > 0
    }
}

fn push_move_vertical(buf: &mut String, from_row: u16, to_row: u16) {
    if to_row < from_row {
        let up = from_row - to_row;
        buf.push_str(&format!("\x1b[{up}A"));
    } else if to_row > from_row {
        let down = to_row - from_row;
        buf.push_str(&format!("\x1b[{down}B"));
    }
}

fn push_clear_prev(buf: &mut String, prev: &PrevRegion) {
    if !prev.is_active() {
        return;
    }
    if prev.cursor_row_from_top > 0 {
        buf.push_str(&format!("\x1b[{}A", prev.cursor_row_from_top));
    }
    buf.push_str("\r\x1b[J");
}

fn emit_lines(buf: &mut String, lines: &[FrameLine], start_idx: usize, end_idx: usize) {
    let total = lines.len();
    for (idx, line) in lines.iter().enumerate().take(end_idx).skip(start_idx) {
        buf.push_str("\r\x1b[2K");
        buf.push_str(&line.text);
        if idx + 1 < total {
            buf.push_str("\r\n");
        }
    }
}

fn cursor_row_after_emit(lines: &[FrameLine], start_idx: usize, end_idx: usize) -> u16 {
    if end_idx <= start_idx || lines.is_empty() {
        return 0;
    }
    let start_row: u16 = lines
        .iter()
        .take(start_idx)
        .fold(0u16, |acc, l| acc.saturating_add(l.rows));
    let emitted_rows: u16 = lines
        .iter()
        .take(end_idx)
        .skip(start_idx)
        .fold(0u16, |acc, l| acc.saturating_add(l.rows));
    if end_idx < lines.len() {
        // Trailing `\r\n` moved cursor onto the first row of `lines[end_idx]`.
        start_row.saturating_add(emitted_rows)
    } else {
        // Last line has no trailing `\r\n`, so cursor rests on the bottom row of `lines[end_idx - 1]`.
        start_row.saturating_add(emitted_rows.saturating_sub(1))
    }
}

/// Compute minimal ANSI diff bytes to transform `prev` into `next`.
///
/// Implements four fast paths:
/// 1. No-op (identical lines, width, and cursor)
/// 2. Pure shrink (`next` is a prefix of `prev`)
/// 3. Pure append or bounded middle range (same row count per changed line)
/// 4. Full region redraw (first frame or terminal width changed)
fn build_frame_diff(prev: &PrevRegion, next: &LiveFrame) -> String {
    let mut out = String::new();

    if next.lines.is_empty() {
        if prev.is_active() {
            push_clear_prev(&mut out, prev);
            if prev.cursor_hidden {
                out.push_str("\x1b[?25h");
            }
        }
        return out;
    }

    // Fast path 1: identical frame (check cursor separately).
    let same_width = !prev.is_active() || prev.term_w == next.term_w;
    if prev.is_active()
        && same_width
        && prev.lines.len() == next.lines.len()
        && prev
            .lines
            .iter()
            .zip(next.lines.iter())
            .all(|(a, b)| a.same_as(b))
    {
        if prev.cursor_row_from_top != next.cursor_row_from_top
            || prev.cursor_col != next.cursor_col
            || prev.cursor_hidden != next.hide_cursor
        {
            if next.hide_cursor && !prev.cursor_hidden {
                out.push_str("\x1b[?25l");
            }
            push_move_vertical(&mut out, prev.cursor_row_from_top, next.cursor_row_from_top);
            if next.cursor_col == 0 {
                out.push('\r');
            } else {
                out.push_str(&format!("\r\x1b[{}C", next.cursor_col));
            }
            if !next.hide_cursor && prev.cursor_hidden {
                out.push_str("\x1b[?25h");
            }
        }
        return out;
    }

    if next.hide_cursor && !prev.cursor_hidden {
        out.push_str("\x1b[?25l");
    }

    if !prev.is_active() || !same_width {
        // Fast path 4: first render or terminal width changed -> clean redraw.
        if prev.is_active() {
            push_clear_prev(&mut out, prev);
        }
        emit_lines(&mut out, &next.lines, 0, next.lines.len());
        let cur_row = cursor_row_after_emit(&next.lines, 0, next.lines.len());
        push_move_vertical(&mut out, cur_row, next.cursor_row_from_top);
    } else {
        let common = prev.lines.len().min(next.lines.len());
        let first_changed = (0..common)
            .find(|&i| !prev.lines[i].same_as(&next.lines[i]))
            .unwrap_or(common);
        let start_row = next.line_start_row(first_changed);

        if first_changed == next.lines.len() {
            // Fast path 2: pure shrink (`\x1b[J` leaves cursor on `start_row`).
            push_move_vertical(&mut out, prev.cursor_row_from_top, start_row);
            out.push_str("\r\x1b[J");
            push_move_vertical(&mut out, start_row, next.cursor_row_from_top);
        } else {
            // Bounded in-place repaint (`\r\x1b[2K` per line) is ONLY sound when every changed
            // line spans strictly 1 physical row; multi-row wrapped lines (`rows > 1`) require
            // clearing continuation rows (`\r\x1b[J`) so deleted tail characters never linger.
            let same_heights = prev.lines.len() == next.lines.len()
                && prev
                    .lines
                    .iter()
                    .zip(next.lines.iter())
                    .all(|(a, b)| a.rows == b.rows);
            let last_changed = if same_heights {
                (first_changed..next.lines.len())
                    .rev()
                    .find(|&i| !prev.lines[i].same_as(&next.lines[i]))
                    .unwrap_or(first_changed)
            } else {
                0
            };
            let all_changed_single_row = same_heights
                && (first_changed..=last_changed)
                    .all(|i| prev.lines[i].rows == 1 && next.lines[i].rows == 1);
            if all_changed_single_row {
                push_move_vertical(&mut out, prev.cursor_row_from_top, start_row);
                out.push('\r');
                emit_lines(&mut out, &next.lines, first_changed, last_changed + 1);
                let cur_row = cursor_row_after_emit(&next.lines, first_changed, last_changed + 1);
                push_move_vertical(&mut out, cur_row, next.cursor_row_from_top);
            } else {
                // A pending answer inserted above the composer grows the frame.
                // Each new single-row line clears its own row, so the old suffix
                // is overwritten without first erasing the composer.
                let grows_in_place = first_changed < prev.lines.len()
                    && next.lines.len() > prev.lines.len()
                    && prev.lines[first_changed..]
                        .iter()
                        .all(|line| line.rows == 1)
                    && next.lines[first_changed..]
                        .iter()
                        .all(|line| line.rows == 1);
                push_move_vertical(&mut out, prev.cursor_row_from_top, start_row);
                if !grows_in_place {
                    out.push_str("\r\x1b[J");
                }
                emit_lines(&mut out, &next.lines, first_changed, next.lines.len());
                let cur_row = cursor_row_after_emit(&next.lines, first_changed, next.lines.len());
                push_move_vertical(&mut out, cur_row, next.cursor_row_from_top);
            }
        }
    }

    if next.cursor_col == 0 {
        out.push('\r');
    } else {
        out.push_str(&format!("\r\x1b[{}C", next.cursor_col));
    }
    if !next.hide_cursor && prev.cursor_hidden {
        out.push_str("\x1b[?25h");
    }
    out
}

/// Stateful bottom active-region renderer shared between `TurnRenderer` and `redraw_editor`.
#[derive(Debug, Default)]
pub(crate) struct LiveRegion {
    prev: PrevRegion,
    throttle: AdaptiveThrottle,
}

impl LiveRegion {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub(crate) fn is_active(&self) -> bool {
        self.prev.is_active()
    }

    fn sync_external_clear(&mut self) {
        if take_live_region_cleared_externally() {
            self.prev = PrevRegion::default();
            // The later diff check must also allow the first repaint after a clear.
            self.throttle.last_render = None;
        }
    }

    pub(crate) fn can_skip_throttled_frame(&mut self, now: Instant) -> bool {
        self.sync_external_clear();
        !self.throttle.should_render(now)
    }

    /// Build the escape sequence to clear the active region (without touching scrollback).
    pub(crate) fn take_clear_sequence(&mut self) -> String {
        self.sync_external_clear();
        let mut out = String::new();
        if self.prev.is_active() {
            push_clear_prev(&mut out, &self.prev);
            if self.prev.cursor_hidden {
                out.push_str("\x1b[?25h");
            }
            self.prev = PrevRegion::default();
            note_live_region_state(false, 0);
        }
        out
    }

    /// Render a frame directly to an arbitrary `Write` sink (used by `redraw_editor`), bypassing
    /// frame throttling so keystrokes and terminal resizes feel instantaneous.
    pub(crate) fn render_immediate_to(&mut self, out: &mut impl Write, frame: &LiveFrame) {
        self.sync_external_clear();
        let started = Instant::now();
        let diff = build_frame_diff(&self.prev, frame);
        if !diff.is_empty() {
            let mut sync = SyncOutputGuard::begin(out);
            let _ = sync.writer().write_all(diff.as_bytes());
        }
        self.commit_prev(frame);
        self.throttle.record(started, started.elapsed());
    }

    /// Compute the ANSI diff string for a frame while respecting the adaptive throttle (unless
    /// `immediate` is true). Returns `None` when skipped by throttling or when nothing changed.
    pub(crate) fn render_diff_str(
        &mut self,
        frame: &LiveFrame,
        now: Instant,
        immediate: bool,
    ) -> Option<String> {
        self.sync_external_clear();
        if !immediate && !self.throttle.should_render(now) {
            return None;
        }
        let diff = build_frame_diff(&self.prev, frame);
        self.commit_prev(frame);
        self.throttle.record(now, now.elapsed());
        (!diff.is_empty()).then_some(diff)
    }

    /// Emit `chunk` to scrollback safely: clear active region, write `chunk` once (no redraw
    /// here unless the caller invokes `render_diff_str` afterwards).
    pub(crate) fn clear_and_forget(&mut self) -> String {
        self.take_clear_sequence()
    }

    /// Wrap a multi-line diff in DEC 2026 sync markers when supported (disabled in `tmux`).
    pub(crate) fn wrap_sync_if_supported(diff: String) -> String {
        if diff.is_empty() || !super::guard::sync_output_supported() || !diff.contains('\n') {
            return diff;
        }
        format!("\x1b[?2026h{diff}\x1b[?2026l")
    }

    fn commit_prev(&mut self, frame: &LiveFrame) {
        let total_rows = frame.total_rows();
        self.prev = PrevRegion {
            lines: frame.lines.clone(),
            total_rows,
            cursor_row_from_top: frame.cursor_row_from_top,
            cursor_col: frame.cursor_col,
            term_w: frame.term_w,
            cursor_hidden: frame.hide_cursor,
        };
        note_live_region_state(total_rows > 0, frame.cursor_row_from_top);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_frame(lines: &[&str], cursor_row: u16, cursor_col: u16, term_w: u16) -> LiveFrame {
        LiveFrame {
            lines: lines.iter().map(|s| FrameLine::new(*s, 1)).collect(),
            cursor_row_from_top: cursor_row,
            cursor_col,
            hide_cursor: false,
            term_w,
        }
    }

    #[test]
    fn frame_diff_covers_noop_middle_edit_append_shrink_and_resize() {
        let mut region = LiveRegion::new();
        let t0 = Instant::now();

        let f1 = mk_frame(&["line A", "line B", "status 1"], 0, 2, 80);
        let d1 = region.render_diff_str(&f1, t0, true).expect("initial draw");
        assert!(d1.contains("line A") && d1.contains("status 1"));

        // 1. No-op returns None.
        assert!(region.render_diff_str(&f1, t0, true).is_none());

        // 2. Bounded middle edit touches only line B, leaving line A and status 1 untouched.
        let f2 = mk_frame(&["line A", "line B!", "status 1"], 0, 2, 80);
        let d2 = region.render_diff_str(&f2, t0, true).expect("middle edit");
        assert!(d2.contains("line B!"), "{d2:?}");
        assert!(!d2.contains("line A"), "unchanged top line skipped: {d2:?}");
        assert!(
            !d2.contains("status 1"),
            "unchanged status line skipped: {d2:?}"
        );

        // 3. Pure shrink clears trailing row without redrawing preserved prefix.
        let f3 = mk_frame(&["line A"], 0, 1, 80);
        let d3 = region.render_diff_str(&f3, t0, true).expect("shrink");
        assert!(d3.contains("\x1b[J"), "{d3:?}");
        assert!(!d3.contains("line A"), "{d3:?}");

        // 4. Resize triggers full clean redraw.
        let f4 = mk_frame(&["line A"], 0, 1, 60);
        let d4 = region.render_diff_str(&f4, t0, true).expect("resize");
        assert!(d4.contains("line A") && d4.contains("\x1b[J"), "{d4:?}");
    }

    #[test]
    fn adaptive_throttle_clamps_between_16ms_and_100ms() {
        let mut th = AdaptiveThrottle::default();
        let t0 = Instant::now();
        assert!(th.should_render(t0));
        th.record(t0, Duration::from_millis(1));
        assert_eq!(th.interval(), MIN_FRAME_INTERVAL);
        assert!(!th.should_render(t0 + Duration::from_millis(5)));
        assert!(th.should_render(t0 + Duration::from_millis(16)));

        // A partially populated history uses only recorded samples and the upper median.
        th.record(t0, Duration::from_millis(30));
        assert_eq!(th.interval(), Duration::from_millis(60));
        th.record(t0, Duration::from_millis(20));
        assert_eq!(th.interval(), Duration::from_millis(40));

        for _ in 0..5 {
            th.record(t0, Duration::from_millis(80));
        }
        assert_eq!(th.interval(), MAX_FRAME_INTERVAL);
    }

    #[test]
    fn clear_sequence_emits_single_line_clear_for_one_row_region() {
        let mut region = LiveRegion::new();
        let f = mk_frame(&["waiting..."], 0, 0, 80);
        let _ = region.render_diff_str(&f, Instant::now(), true);
        let cleared = region.take_clear_sequence();
        assert_eq!(cleared, "\r\x1b[J");
        assert!(!region.is_active());
    }

    /// Minimal VT100 2D grid interpreter verifying physical screen contents after ANSI diffs.
    struct MiniTerm {
        w: usize,
        rows: Vec<Vec<char>>,
        r: usize,
        c: usize,
        pending_wrap: bool,
    }

    impl MiniTerm {
        fn new(w: usize, h: usize) -> Self {
            Self {
                w,
                rows: vec![vec![' '; w]; h],
                r: 0,
                c: 0,
                pending_wrap: false,
            }
        }

        fn feed(&mut self, s: &str) {
            let mut chars = s.chars().peekable();
            while let Some(ch) = chars.next() {
                match ch {
                    '\r' => {
                        self.c = 0;
                        self.pending_wrap = false;
                    }
                    '\n' => {
                        self.r = (self.r + 1).min(self.rows.len() - 1);
                        self.pending_wrap = false;
                    }
                    '\x1b' => {
                        if chars.peek() == Some(&'[') {
                            chars.next();
                            let mut params = String::new();
                            for esc in chars.by_ref() {
                                if ('\x40'..='\x7e').contains(&esc) {
                                    let n: usize =
                                        params.trim_start_matches('?').parse().unwrap_or(0);
                                    match esc {
                                        'A' => {
                                            self.r = self.r.saturating_sub(n.max(1));
                                            self.pending_wrap = false;
                                        }
                                        'B' => {
                                            self.r = (self.r + n.max(1)).min(self.rows.len() - 1);
                                            self.pending_wrap = false;
                                        }
                                        'C' => {
                                            self.c = (self.c + n.max(1)).min(self.w - 1);
                                            self.pending_wrap = false;
                                        }
                                        'K' => {
                                            if n == 2 {
                                                self.rows[self.r].fill(' ');
                                            }
                                        }
                                        'J' => {
                                            for col in self.c..self.w {
                                                self.rows[self.r][col] = ' ';
                                            }
                                            for row in (self.r + 1)..self.rows.len() {
                                                self.rows[row].fill(' ');
                                            }
                                        }
                                        _ => {}
                                    }
                                    break;
                                }
                                params.push(esc);
                            }
                        }
                    }
                    other => {
                        let cw = super::super::text_util::char_display_width(other);
                        if cw == 0 {
                            continue;
                        }
                        if self.pending_wrap || self.c + cw > self.w {
                            self.r = (self.r + 1).min(self.rows.len() - 1);
                            self.c = 0;
                            self.pending_wrap = false;
                        }
                        self.rows[self.r][self.c] = other;
                        if cw == 2 && self.c + 1 < self.w {
                            self.rows[self.r][self.c + 1] = '\0';
                        }
                        if self.c + cw >= self.w {
                            self.c = self.w - 1;
                            self.pending_wrap = true;
                        } else {
                            self.c += cw;
                        }
                    }
                }
            }
        }

        fn row_text(&self, row: usize) -> String {
            self.rows[row]
                .iter()
                .copied()
                .filter(|&ch| ch != '\0')
                .collect::<String>()
                .trim_end()
                .to_string()
        }
    }

    #[test]
    fn deleting_on_wrapped_multiline_prompt_leaves_no_ghost_characters() {
        let mut term = MiniTerm::new(20, 6);
        let mut region = LiveRegion::new();
        let t0 = Instant::now();

        // Line 0 wraps onto 2 physical rows (width 26 -> rows=2, row 1 has "uvwxyz").
        let f1 = LiveFrame {
            lines: vec![
                FrameLine::new("elfin> abcdefghijklmnopq", 2),
                FrameLine::new("  status", 1),
            ],
            cursor_row_from_top: 1,
            cursor_col: 4,
            hide_cursor: false,
            term_w: 20,
        };
        let d1 = region.render_diff_str(&f1, t0, true).unwrap();
        term.feed(&d1);
        assert_eq!(term.row_text(0), "elfin> abcdefghijklm");
        assert_eq!(term.row_text(1), "nopq");
        assert_eq!(term.row_text(2), "  status");

        // Press Backspace twice while line 0 still spans 2 physical rows ("nopq" -> "no").
        let f2 = LiveFrame {
            lines: vec![
                FrameLine::new("elfin> abcdefghijklmno", 2),
                FrameLine::new("  status", 1),
            ],
            cursor_row_from_top: 1,
            cursor_col: 2,
            hide_cursor: false,
            term_w: 20,
        };
        let d2 = region.render_diff_str(&f2, t0, true).unwrap();
        term.feed(&d2);
        assert_eq!(term.row_text(0), "elfin> abcdefghijklm");
        assert_eq!(
            term.row_text(1),
            "no",
            "deleted tail chars on wrapped row 1 must not linger as ghosts"
        );
        assert_eq!(term.row_text(2), "  status");
        assert_eq!((term.r, term.c), (1, 2));
    }
}
