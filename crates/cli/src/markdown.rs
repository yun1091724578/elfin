pub use crate::editor::sanitize_terminal_text;
use crate::editor::{
    char_display_width, display_width, format_section_rule, sanitize_terminal_text_cow,
};

pub struct MarkdownStreamRenderer {
    color: bool,
    max_width: usize,
    pending_line: String,
    in_code_block: bool,
    table_buf: Vec<String>,
}

impl MarkdownStreamRenderer {
    pub fn new(color: bool) -> Self {
        let width = crossterm::terminal::size()
            .map(|(w, _)| (w as usize).clamp(40, 160))
            .unwrap_or(100);
        Self::with_width(color, width)
    }

    pub fn with_width(color: bool, max_width: usize) -> Self {
        Self {
            color,
            max_width: max_width.max(30),
            pending_line: String::new(),
            in_code_block: false,
            table_buf: Vec::new(),
        }
    }

    pub fn pending_line(&self) -> &str {
        &self.pending_line
    }

    pub fn set_max_width(&mut self, max_width: usize) {
        self.max_width = max_width.max(30);
    }

    pub fn push(&mut self, delta: &str) -> String {
        // Sanitize the entire delta first: an OSC sequence may span line breaks.
        let clean = sanitize_terminal_text_cow(delta);
        let mut rest = clean.as_ref();
        let mut out = String::new();
        while let Some((line, tail)) = rest.split_once('\n') {
            if self.pending_line.is_empty() {
                self.process_line(line, &mut out, true);
            } else {
                let mut pending = std::mem::take(&mut self.pending_line);
                pending.push_str(line);
                self.process_line(&pending, &mut out, true);
                pending.clear();
                self.pending_line = pending;
            }
            rest = tail;
        }
        self.pending_line.push_str(rest);
        out
    }

    fn code_rule_width(&self) -> usize {
        self.max_width.saturating_sub(2).clamp(24, 96)
    }

    pub fn finish(&mut self) -> String {
        let mut out = String::new();
        if !self.pending_line.is_empty() {
            let rem = std::mem::take(&mut self.pending_line);
            self.process_line(&rem, &mut out, false);
        }
        self.flush_table(&mut out);
        if self.in_code_block {
            self.in_code_block = false;
            let rule = format_section_rule(None, self.code_rule_width());
            out.push_str(&self.style("2", &rule));
            out.push('\n');
        }
        out
    }

    fn style(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn process_line(&mut self, line: &str, out: &mut String, trailing_nl: bool) {
        let trimmed = line.trim_start();
        if let Some(fence_rest) = trimmed.strip_prefix("```") {
            self.flush_table(out);
            if !self.in_code_block {
                self.in_code_block = true;
                let lang = fence_rest.trim();
                let header =
                    format_section_rule((!lang.is_empty()).then_some(lang), self.code_rule_width());
                out.push_str(&self.style("2", &header));
                out.push('\n');
            } else {
                self.in_code_block = false;
                let footer = format_section_rule(None, self.code_rule_width());
                out.push_str(&self.style("2", &footer));
                if trailing_nl {
                    out.push('\n');
                }
            }
            return;
        }

        if self.in_code_block {
            if !line.is_empty() {
                out.push_str("  ");
                out.push_str(&self.style("33", line));
            }
            if trailing_nl {
                out.push('\n');
            }
            return;
        }

        if is_table_candidate_line(line) {
            self.table_buf.push(line.to_string());
            return;
        }

        self.flush_table(out);
        self.render_non_table_line(line, out, trailing_nl);
    }

    fn render_non_table_line(&self, line: &str, out: &mut String, trailing_nl: bool) {
        let trimmed = line.trim();
        if is_horizontal_rule(trimmed) {
            let rule = format_section_rule(None, self.code_rule_width());
            out.push_str(&self.style("2", &rule));
            if trailing_nl {
                out.push('\n');
            }
            return;
        }

        if let Some((level, heading_text)) = parse_heading(line) {
            let rendered = strip_inline_markers(heading_text);
            let styled = if level <= 2 {
                self.style("1;36", &rendered)
            } else {
                self.style("1;33", &rendered)
            };
            out.push_str(&styled);
            if trailing_nl {
                out.push('\n');
            }
            return;
        }

        if let Some(quote_body) = line.trim_start().strip_prefix("> ") {
            out.push_str(&self.style("2;36", "┃ "));
            out.push_str(&render_inline(quote_body, self.color));
            if trailing_nl {
                out.push('\n');
            }
            return;
        }

        if let Some((indent, marker, rest)) = parse_list_item(line) {
            out.push_str(indent);
            out.push_str(&self.style("36", marker));
            out.push_str(&render_inline(rest, self.color));
            if trailing_nl {
                out.push('\n');
            }
            return;
        }

        out.push_str(&render_inline(line, self.color));
        if trailing_nl {
            out.push('\n');
        }
    }

    fn flush_table(&mut self, out: &mut String) {
        if self.table_buf.is_empty() {
            return;
        }
        let raw_rows = std::mem::take(&mut self.table_buf);
        if raw_rows.len() < 2 || !is_separator_row(&raw_rows[1]) {
            for r in raw_rows {
                self.render_non_table_line(&r, out, true);
            }
            return;
        }

        let header = split_table_cells(&raw_rows[0]);
        let col_count = header.len();
        if col_count == 0 {
            for r in raw_rows {
                self.render_non_table_line(&r, out, true);
            }
            return;
        }

        let mut rows: Vec<Vec<String>> = Vec::with_capacity(raw_rows.len() - 1);
        rows.push(header);
        for raw in raw_rows.iter().skip(2) {
            if is_separator_row(raw) {
                continue;
            }
            let mut cells = split_table_cells(raw);
            cells.resize(col_count, String::new());
            rows.push(cells);
        }

        let mut col_widths = vec![3usize; col_count];
        for row in &rows {
            for (idx, cell) in row.iter().enumerate() {
                let w = display_width(&strip_inline_markers(cell));
                if w > col_widths[idx] {
                    col_widths[idx] = w;
                }
            }
        }

        let overhead = 3 * col_count + 1;
        let avail = self.max_width.saturating_sub(overhead).max(col_count);
        fit_column_widths(&mut col_widths, avail);

        let top_border = build_border('┌', '┬', '┐', &col_widths);
        let mid_border = build_border('├', '┼', '┤', &col_widths);
        let bot_border = build_border('└', '┴', '┘', &col_widths);

        out.push_str(&self.style("2", &top_border));
        out.push('\n');

        for (row_idx, row) in rows.iter().enumerate() {
            let wrapped_cols: Vec<Vec<String>> = row
                .iter()
                .enumerate()
                .map(|(col_idx, cell)| wrap_markdown_cell(cell, col_widths[col_idx]))
                .collect();
            let row_height = wrapped_cols.iter().map(|c| c.len()).max().unwrap_or(1);

            for line_idx in 0..row_height {
                out.push_str(&self.style("2", "│"));
                for (col_idx, col_lines) in wrapped_cols.iter().enumerate() {
                    let raw_seg = col_lines.get(line_idx).map(String::as_str).unwrap_or("");
                    let plain_w = display_width(&strip_inline_markers(raw_seg));
                    let pad = col_widths[col_idx].saturating_sub(plain_w);
                    let rendered = if row_idx == 0 {
                        self.style("1;36", &strip_inline_markers(raw_seg))
                    } else {
                        render_inline(raw_seg, self.color)
                    };
                    out.push(' ');
                    out.push_str(&rendered);
                    for _ in 0..pad {
                        out.push(' ');
                    }
                    out.push(' ');
                    out.push_str(&self.style("2", "│"));
                }
                out.push('\n');
            }

            if row_idx == 0 && rows.len() > 1 {
                out.push_str(&self.style("2", &mid_border));
                out.push('\n');
            }
        }

        out.push_str(&self.style("2", &bot_border));
        out.push('\n');
    }
}

fn is_table_candidate_line(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.contains('|') && split_table_cells(trimmed).len() >= 2
}

fn is_separator_row(line: &str) -> bool {
    let cells = split_table_cells(line);
    if cells.is_empty() {
        return false;
    }
    cells.iter().all(|c| {
        let t = c.trim();
        !t.is_empty() && t.chars().all(|ch| ch == '-' || ch == ':') && t.chars().any(|ch| ch == '-')
    })
}

fn split_table_cells(line: &str) -> Vec<String> {
    let mut trimmed = line.trim();
    if let Some(rest) = trimmed.strip_prefix('|') {
        trimmed = rest;
    }
    if trimmed.ends_with('|') && !trimmed.ends_with("\\|") {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut in_code = false;
    let mut escaped = false;
    for ch in trimmed.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && !in_code {
            escaped = true;
            cur.push(ch);
            continue;
        }
        if ch == '`' {
            in_code = !in_code;
            cur.push(ch);
            continue;
        }
        if ch == '|' && !in_code {
            cells.push(cur.trim().to_string());
            cur.clear();
            continue;
        }
        cur.push(ch);
    }
    cells.push(cur.trim().to_string());
    cells
}

fn build_border(left: char, mid: char, right: char, widths: &[usize]) -> String {
    let mut s = String::new();
    s.push(left);
    for (idx, &w) in widths.iter().enumerate() {
        for _ in 0..(w + 2) {
            s.push('─');
        }
        if idx + 1 < widths.len() {
            s.push(mid);
        }
    }
    s.push(right);
    s
}

fn fit_column_widths(widths: &mut [usize], avail: usize) {
    let sum: usize = widths.iter().sum();
    if sum <= avail {
        return;
    }
    let min_col = if avail >= widths.len() * 6 {
        6usize
    } else if avail >= widths.len() * 2 {
        2usize
    } else {
        1usize
    };
    let fixed_small: usize = widths.iter().filter(|&&w| w <= 12).sum();
    let shrink_pool: usize = widths.iter().filter(|&&w| w > 12).sum();
    if shrink_pool == 0 || fixed_small >= avail {
        let per = (avail / widths.len().max(1)).max(min_col);
        for w in widths.iter_mut() {
            *w = (*w).min(per);
        }
    } else {
        let budget_for_wide = avail.saturating_sub(fixed_small);
        for w in widths.iter_mut() {
            if *w > 12 {
                let scaled = (*w * budget_for_wide) / shrink_pool;
                *w = scaled.max(min_col);
            }
        }
    }
    // Guarantee `sum(widths) <= avail` unconditionally so closed table borders never wrap.
    while widths.iter().sum::<usize>() > avail {
        let Some((idx, &max_w)) = widths.iter().enumerate().max_by_key(|&(_, w)| *w) else {
            break;
        };
        if max_w <= 1 {
            break;
        }
        widths[idx] -= 1;
    }
}

fn wrap_markdown_cell(raw: &str, max_col_width: usize) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return vec![String::new()];
    }
    let max_w = max_col_width.max(1);
    let mut lines = Vec::new();
    let mut cur = String::new();
    let mut cur_plain_w = 0usize;

    for ch in trimmed.chars() {
        if ch == '\n' {
            lines.push(cur.trim_end().to_string());
            cur.clear();
            cur_plain_w = 0;
            continue;
        }
        let cw = char_display_width(ch);
        let is_marker = matches!(ch, '`' | '*' | '_' | '[' | ']' | '~');
        if !is_marker && cur_plain_w + cw > max_w && !cur.is_empty() {
            // Avoid breaking inside inline ASCII word when a space exists nearby.
            if let Some(space_pos) = cur.rfind(' ') {
                let tail = cur[space_pos + 1..].to_string();
                let head = cur[..space_pos].trim_end().to_string();
                if !head.is_empty() && display_width(&strip_inline_markers(&tail)) < max_w {
                    lines.push(head);
                    cur = tail;
                    cur.push(ch);
                    cur_plain_w = display_width(&strip_inline_markers(&cur));
                    continue;
                }
            }
            lines.push(cur.trim_end().to_string());
            cur.clear();
            if ch != ' ' {
                cur.push(ch);
                cur_plain_w = cw;
            } else {
                cur_plain_w = 0;
            }
        } else {
            cur.push(ch);
            if is_marker {
                cur_plain_w = display_width(&strip_inline_markers(&cur));
            } else {
                cur_plain_w += cw;
            }
        }
    }
    if !cur.is_empty() || lines.is_empty() {
        lines.push(cur.trim_end().to_string());
    }
    lines
}

fn is_horizontal_rule(trimmed: &str) -> bool {
    if trimmed.len() < 3 {
        return false;
    }
    let first = trimmed.chars().next().unwrap_or(' ');
    matches!(first, '-' | '*' | '_') && trimmed.chars().all(|c| c == first || c == ' ')
}

fn parse_heading(line: &str) -> Option<(usize, &str)> {
    let trimmed = line.trim_start();
    let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
    if (1..=6).contains(&hashes) {
        let rest = &trimmed[hashes..];
        if let Some(body) = rest.strip_prefix(' ') {
            return Some((hashes, body.trim()));
        }
    }
    None
}

fn parse_list_item(line: &str) -> Option<(&str, &str, &str)> {
    let trimmed = line.trim_start();
    let indent_len = line.len() - trimmed.len();
    let indent = &line[..indent_len];
    for bullet in ["- ", "* ", "+ "] {
        if let Some(rest) = trimmed.strip_prefix(bullet) {
            return Some((indent, "• ", rest));
        }
    }
    let digits = trimmed.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits > 0 {
        let after = &trimmed[digits..];
        if let Some(rest) = after.strip_prefix(". ") {
            let marker = &trimmed[..digits + 2];
            return Some((indent, marker, rest));
        }
    }
    None
}

/// Returns true when a rendered chunk begins with a block-level element (table, open rule/code
/// fence, blockquote, or list item) that should start on column 0 below the `Elfin › ` prefix.
pub fn starts_with_block_element(stripped: &str) -> bool {
    if stripped.starts_with('┌')
        || stripped.starts_with('─')
        || stripped.starts_with('┃')
        || stripped.starts_with("• ")
    {
        return true;
    }
    let digits = stripped.bytes().take_while(|b| b.is_ascii_digit()).count();
    digits > 0 && stripped[digits..].starts_with(". ")
}

pub fn strip_inline_markers(input: &str) -> String {
    render_inline(input, false)
}

pub fn render_inline(input: &str, color: bool) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let bytes = input.as_bytes();

    while i < input.len() {
        if bytes[i] == b'`' {
            if let Some(rel_end) = input[i + 1..].find('`') {
                let code = &input[i + 1..i + 1 + rel_end];
                if color {
                    out.push_str("\x1b[33m");
                    out.push_str(code);
                    out.push_str("\x1b[0m");
                } else {
                    out.push_str(code);
                }
                i += 1 + rel_end + 1;
                continue;
            }
        }

        if input[i..].starts_with("***") {
            if let Some(rel_end) = input[i + 3..].find("***") {
                let inner = &input[i + 3..i + 3 + rel_end];
                let rendered = render_inline(inner, color);
                if color {
                    out.push_str("\x1b[1;3m");
                    out.push_str(&rendered);
                    out.push_str("\x1b[0m");
                } else {
                    out.push_str(&rendered);
                }
                i += 3 + rel_end + 3;
                continue;
            }
        }

        if input[i..].starts_with("**") {
            if let Some(rel_end) = input[i + 2..].find("**") {
                let inner = &input[i + 2..i + 2 + rel_end];
                if !inner.trim().is_empty() {
                    let rendered = render_inline(inner, color);
                    if color {
                        out.push_str("\x1b[1m");
                        out.push_str(&rendered);
                        out.push_str("\x1b[0m");
                    } else {
                        out.push_str(&rendered);
                    }
                    i += 2 + rel_end + 2;
                    continue;
                }
            }
        }

        if input[i..].starts_with("__") {
            let prev_is_word = input[..i]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
            if !prev_is_word {
                if let Some(rel_end) = input[i + 2..].find("__") {
                    let after_idx = i + 2 + rel_end + 2;
                    let next_is_word = input[after_idx..]
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_alphanumeric() || c == '_');
                    let inner = &input[i + 2..i + 2 + rel_end];
                    let is_dunder_ident = !inner.is_empty()
                        && inner.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
                    if !next_is_word
                        && !inner.trim().is_empty()
                        && !inner.starts_with(char::is_whitespace)
                        && !inner.ends_with(char::is_whitespace)
                        && !is_dunder_ident
                    {
                        let rendered = render_inline(inner, color);
                        if color {
                            out.push_str("\x1b[1m");
                            out.push_str(&rendered);
                            out.push_str("\x1b[0m");
                        } else {
                            out.push_str(&rendered);
                        }
                        i = after_idx;
                        continue;
                    }
                }
            }
        }

        if input[i..].starts_with("~~") {
            if let Some(rel_end) = input[i + 2..].find("~~") {
                let inner = &input[i + 2..i + 2 + rel_end];
                let rendered = render_inline(inner, color);
                if color {
                    out.push_str("\x1b[9m");
                    out.push_str(&rendered);
                    out.push_str("\x1b[0m");
                } else {
                    out.push_str(&rendered);
                }
                i += 2 + rel_end + 2;
                continue;
            }
        }

        if bytes[i] == b'*' && can_open_single_star(input, i) {
            if let Some(rel_end) = find_closing_single_star(&input[i + 1..]) {
                let inner = &input[i + 1..i + 1 + rel_end];
                let rendered = render_inline(inner, color);
                if color {
                    out.push_str("\x1b[3m");
                    // A nested code span or bold run resets attributes on exit.
                    out.push_str(&rendered.replace("\x1b[0m", "\x1b[0m\x1b[3m"));
                    out.push_str("\x1b[0m");
                } else {
                    out.push_str(&rendered);
                }
                i += 1 + rel_end + 1;
                continue;
            }
        }

        if bytes[i] == b'[' {
            if let Some((label, url, total_len)) = parse_markdown_link(&input[i..]) {
                let rendered_label = render_inline(label, color);
                if color {
                    out.push_str("\x1b[4;36m");
                    out.push_str(&rendered_label);
                    out.push_str("\x1b[0m \x1b[2m(");
                    out.push_str(url);
                    out.push_str(")\x1b[0m");
                } else {
                    out.push_str(&rendered_label);
                    out.push_str(" (");
                    out.push_str(url);
                    out.push(')');
                }
                i += total_len;
                continue;
            }
        }

        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

// Developer-terminal emphasis boundaries: preserve globs, paths and ASCII
// multiplication while allowing CJK intraword emphasis and sentence punctuation.
fn is_escaped_at(s: &str, i: usize) -> bool {
    s.as_bytes()[..i]
        .iter()
        .rev()
        .take_while(|&&c| c == b'\\')
        .count()
        % 2
        == 1
}
fn can_open_single_star(s: &str, i: usize) -> bool {
    let prev = s[..i].chars().next_back();
    let Some(next) = s[i + 1..].chars().next() else {
        return false;
    };
    !is_escaped_at(s, i)
        && !next.is_whitespace()
        && !matches!(next, '*' | '/' | '\\' | '.')
        && !matches!(prev, Some('/' | '\\' | '*'))
        && !(next.is_ascii_alphanumeric() && prev.is_some_and(|c| c.is_ascii_alphanumeric()))
        && (!next.is_ascii_punctuation()
            || prev.is_none_or(|c| c.is_whitespace() || c.is_ascii_punctuation()))
}
fn can_close_single_star(s: &str, i: usize) -> bool {
    let Some(prev) = s[..i].chars().next_back() else {
        return false;
    };
    let mut after = s[i + 1..].chars();
    let next = after.next();
    if next == Some('.')
        && prev.is_ascii_alphanumeric()
        && after.next().is_some_and(|c| c.is_ascii_alphanumeric())
    {
        return false;
    }
    !is_escaped_at(s, i)
        && !prev.is_whitespace()
        && !matches!(prev, '*' | '/' | '\\')
        && !matches!(next, Some('/' | '\\' | '*'))
        && !(prev.is_ascii_alphanumeric() && next.is_some_and(|c| c.is_ascii_alphanumeric()))
        && (!prev.is_ascii_punctuation()
            || next.is_none_or(|c| c.is_whitespace() || c.is_ascii_punctuation()))
}
fn find_closing_single_star(s: &str) -> Option<usize> {
    let mut i = 0;
    while i < s.len() {
        if matches!(s.as_bytes()[i], b'*' | b'`') && !is_escaped_at(s, i) {
            if s[i..].starts_with('`') {
                if let Some((j, _)) = s[i + 1..]
                    .match_indices('`')
                    .find(|(j, _)| !is_escaped_at(s, i + 1 + j))
                {
                    i += j + 2;
                    continue;
                }
            } else if s[i..].starts_with("**") {
                i += 2;
                continue;
            } else if s[i..].starts_with('*') && can_close_single_star(s, i) {
                return Some(i);
            }
        }
        i += s[i..].chars().next()?.len_utf8();
    }
    None
}

fn parse_markdown_link(s: &str) -> Option<(&str, &str, usize)> {
    let rest = s.strip_prefix('[')?;
    let close_bracket = rest.find("](")?;
    let label = &rest[..close_bracket];
    if label.contains('[') || label.contains(']') {
        return None;
    }
    let after = &rest[close_bracket + 2..];
    let close_paren = after.find(')')?;
    let url = &after[..close_paren];
    let total_len = 1 + close_bracket + 2 + close_paren + 1;
    Some((label, url, total_len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn developer_emphasis_in_plain_and_ansi() {
        for color in [false, true] {
            for literal in [
                "src/*.rs and tests/*.rs",
                "crates/*/src/*.rs",
                "a*b + c*d",
                "2*x + 3*y",
                "foo*bar*baz",
                "foo*(a) + bar*(b)",
                r"\\*escaped?",
                r"\*escaped*",
                "*foo*.bar",
                "src/**/*.rs",
                r"C:\*.txt",
            ] {
                assert_eq!(render_inline(literal, color), literal);
            }
            for (input, plain) in [
                ("This is *important*.", "This is important."),
                ("*重点*。", "重点。"),
                ("这是*重点*内容", "这是重点内容"),
                ("(*note*)", "(note)"),
                ("*hello `a*b` world*", "hello a*b world"),
                (r"*literal \* star*", r"literal \* star"),
                ("*hello* / *world*", "hello / world"),
                ("**bold**", "bold"),
                ("***both***", "both"),
                ("*hello **bold** world*", "hello bold world"),
            ] {
                let result = render_inline(input, color);
                assert_eq!(sanitize_terminal_text(&result), plain, "{input}");
                assert_eq!(result.contains('\x1b'), color);
            }
        }
        assert!(render_inline("*hello **bold** world*", true).contains("\x1b[0m\x1b[3m world"));
        assert!(is_escaped_at(r"\*", 1));
        assert!(!is_escaped_at(r"\\*", 2));
    }
    #[test]
    fn streaming_preserves_large_blocks_and_long_unfinished_lines() {
        let mut md = MarkdownStreamRenderer::with_width(false, 80);
        let block = "hello 世界\n\n".repeat(4096);
        assert!(matches!(
            sanitize_terminal_text_cow(&block),
            std::borrow::Cow::Borrowed(_)
        ));
        assert_eq!(md.push(&block), block);
        for _ in 0..1024 {
            assert!(md.push("abc中").is_empty());
        }
        assert_eq!(md.pending_line(), "abc中".repeat(1024));
        assert_eq!(md.push("!\nend"), format!("{}!\n", "abc中".repeat(1024)));
        assert_eq!(md.finish(), "end");
    }

    #[test]
    fn chunk_boundaries_preserve_control_sequences_tables_and_fences() {
        let mut actual = MarkdownStreamRenderer::with_width(true, 60);
        let mut reference = MarkdownStreamRenderer::with_width(true, 60);
        for delta in [
            "a\r",
            "\nb\rc\r\nx\x1b]0;hidden\nstill hidden\x07y\n| A",
            " | B |\n| --- | --",
            "- |\n| 中 | 2 |\n\n```rs\nlet x",
            " = 1;\n``",
            "`\nlast",
        ] {
            let mut expected = String::new();
            reference
                .pending_line
                .push_str(&sanitize_terminal_text(delta));
            let combined = std::mem::take(&mut reference.pending_line);
            let mut lines = combined.split('\n');
            reference.pending_line = lines.next_back().unwrap().to_owned();
            for line in lines {
                reference.process_line(line, &mut expected, true);
            }
            assert_eq!(actual.push(delta), expected);
            assert_eq!(actual.pending_line(), reference.pending_line());
        }
        assert_eq!(actual.finish(), reference.finish());
    }

    #[test]
    fn inline_markdown_renders_bold_code_italic_and_preserves_math_stars() {
        let plain = render_inline(
            "**架构治理**与`xtask/src/arch.rs`，计算 a * b 与 *斜体*",
            false,
        );
        assert_eq!(plain, "架构治理与xtask/src/arch.rs，计算 a * b 与 斜体");

        let colored = render_inline("**加粗** `code` [doc](https://example.com)", true);
        assert!(colored.contains("\x1b[1m加粗\x1b[0m"));
        assert!(colored.contains("\x1b[33mcode\x1b[0m"));
        assert!(colored.contains("https://example.com"));
    }

    #[test]
    fn streaming_markdown_renders_headings_lists_and_code_blocks() {
        let mut md = MarkdownStreamRenderer::with_width(false, 80);
        let mut out =
            md.push("## 亮点\n1. **安全**：`fail-closed`\n```rust\nlet x = 2 * 3;\n```\n");
        out.push_str(&md.finish());
        assert!(out.contains("亮点\n"));
        assert!(!out.contains("**"));
        assert!(out.contains("  let x = 2 * 3;\n"), "{out}");
        assert!(
            !out.contains('┌') && !out.contains('└') && !out.contains('│'),
            "streaming code blocks must not emit half-box corners or copy-hostile gutter bars:\n{out}"
        );
        let rule_lines: Vec<&str> = out.lines().filter(|l| l.starts_with("──")).collect();
        assert_eq!(rule_lines.len(), 2, "{out}");
        assert_eq!(
            display_width(rule_lines[0]),
            display_width(rule_lines[1]),
            "code header and footer rules must share identical display width:\n{out}"
        );
        assert!(rule_lines[0].contains("── rust ─"), "{rule_lines:?}");
    }

    #[test]
    fn untagged_and_narrow_code_blocks_keep_matching_rules_and_cjk_labels_bounded() {
        for (term_w, lang) in [(40usize, "typescript"), (64, "状态机定义"), (100, "")] {
            let mut md = MarkdownStreamRenderer::with_width(false, term_w);
            let mut out = md.push(&format!("```{lang}\nTask {{\n  id: 1,\n}}\n```\n"));
            out.push_str(&md.finish());
            let rules: Vec<&str> = out.lines().filter(|l| l.starts_with("──")).collect();
            assert_eq!(rules.len(), 2, "w={term_w} lang={lang}\n{out}");
            assert_eq!(
                display_width(rules[0]),
                display_width(rules[1]),
                "mismatched rule widths for w={term_w} lang={lang}: {rules:?}"
            );
            assert!(
                display_width(rules[0]) <= term_w,
                "rule overflowed term_w={term_w}: {}",
                display_width(rules[0])
            );
        }
    }

    #[test]
    fn tight_multi_column_table_converges_strictly_within_max_width() {
        let input = "\
| 列A | 列B | 列C | 列D | 列E |
|---|---|---|---|---|
| 非常长的第一列说明文字 | 非常长的第二列说明文字 | 非常长的第三列说明文字 | 非常长的第四列说明文字 | 非常长的第五列说明文字 |
";
        let max_w = 50;
        let mut md = MarkdownStreamRenderer::with_width(false, max_w);
        let mut out = md.push(input);
        out.push_str(&md.finish());
        let widths: Vec<usize> = out.lines().map(display_width).collect();
        assert!(widths.len() >= 5, "{out}");
        assert!(
            widths.iter().all(|&w| w == widths[0] && w <= max_w),
            "every closed-box table line must share equal width <= {max_w}, got {widths:?}\n{out}"
        );
    }

    #[test]
    fn starts_with_block_element_detects_all_block_prefixes() {
        assert!(starts_with_block_element("┌───┐"));
        assert!(starts_with_block_element("── rust ──"));
        assert!(starts_with_block_element("┃ quoted"));
        assert!(starts_with_block_element("• item"));
        assert!(starts_with_block_element("1. first"));
        assert!(!starts_with_block_element("普通正文开头"));
    }

    #[test]
    fn cjk_markdown_table_wraps_and_aligns_box_borders() {
        let input = "\
| 优先级 | 问题 | 说明 |
|---|---|---|
| P0 | `.acl-recovery/` 残留 | 根目录有备份 json 和 `798` 行脚本，应移除或忽略 |
| P1 | **巨型文件** | `swe_bench.rs` 3052、`arch.rs` 3594 仍是维护热点 |
";
        let mut md = MarkdownStreamRenderer::with_width(false, 68);
        let mut out = String::new();
        for chunk in input.as_bytes().chunks(17) {
            out.push_str(&md.push(&String::from_utf8_lossy(chunk)));
        }
        out.push_str(&md.finish());

        assert!(out.contains('┌') && out.contains('┬') && out.contains('┐'));
        assert!(out.contains('├') && out.contains('┼') && out.contains('┤'));
        assert!(out.contains('└') && out.contains('┴') && out.contains('┘'));
        assert!(!out.contains("**"));

        let widths: Vec<usize> = out.lines().map(display_width).collect();
        assert!(widths.len() >= 6);
        let first_w = widths[0];
        assert!(
            widths.iter().all(|&w| w == first_w),
            "all table lines must have identical display width ({first_w}): {widths:?}\n{out}"
        );
    }

    #[test]
    fn inline_markdown_preserves_dunder_identifiers_and_nested_brackets() {
        assert_eq!(
            render_inline("call __init__ and foo__bar__baz", false),
            "call __init__ and foo__bar__baz"
        );
        assert_eq!(render_inline("__bold text__", false), "bold text");
        let link = render_inline("[a] and [b](https://example.com)", false);
        assert!(link.contains("[a] and b (https://example.com)"), "{link}");
    }

    #[test]
    fn split_table_cells_respects_inline_code_and_escaped_pipes() {
        assert_eq!(
            split_table_cells(r"| `a|b` | left\|right | plain |"),
            vec!["`a|b`", r"left\|right", "plain"]
        );
    }
}
