use crate::fs_tools::common::truncate_line;
use corin::core::CancelToken;
use std::ops::Range;
pub(super) fn unicode_ci_range(line: &str, needle: &str) -> Option<Range<usize>> {
    // str::to_lowercase also handles contextual Greek sigma. Its byte width
    // agrees with char::to_lowercase, even when the value differs.
    let lower = line.to_lowercase();
    let start = lower.find(needle)?;
    let end = start + needle.len();
    let mut pos = 0;
    let mut first = None;
    for (i, c) in line.char_indices() {
        pos += c.to_lowercase().map(char::len_utf8).sum::<usize>();
        if pos > start && first.is_none() {
            first = Some(i)
        }
        if pos >= end {
            return Some(first?..i + c.len_utf8());
        }
    }
    None
}

pub(super) fn format_search_snippet(text: &str, range: Option<Range<usize>>, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let ell = "…";
    let edge = max.saturating_sub(ell.len());
    let Some(r) = range.filter(|r| r.start >= max / 2 || r.end > edge) else {
        if max < ell.len() {
            return truncate_line(text, max).to_owned();
        }
        return format!("{}{ell}", truncate_line(text, edge));
    };
    if max < 2 * ell.len() + 4 {
        return truncate_line(text, max).to_owned();
    }
    let room = edge - ell.len();
    let context = (room / 3).min(room.saturating_sub(r.len()));
    let start = text.ceil_char_boundary(r.start.saturating_sub(context).min(text.len() - edge));
    if start == 0 {
        return format!("{}{ell}", truncate_line(text, edge));
    }
    if text.len() - start <= edge {
        return format!("{ell}{}", &text[start..]);
    }
    format!("{ell}{}{ell}", truncate_line(&text[start..], room))
}

/// Yield each matching line once. The needle is non-empty and contains no CR or LF.
pub(super) fn literal_matching_lines<'a>(
    body: &'a str,
    finder: &'a memchr::memmem::Finder<'a>,
    mut first: Option<usize>,
    cancel: &'a CancelToken,
) -> impl Iterator<Item = (usize, &'a str, usize)> + 'a {
    let bytes = body.as_bytes();
    let mut search_pos = 0;
    let mut line_idx = 0;
    std::iter::from_fn(move || {
        if cancel.is_cancelled() {
            return None;
        }
        let hit = first
            .take()
            .or_else(|| finder.find(&bytes[search_pos..]).map(|n| search_pos + n))?;
        // search_pos always starts a line, and all earlier newlines have been counted.
        let skipped = &bytes[search_pos..hit];
        for _ in memchr::memchr_iter(b'\n', skipped) {
            line_idx += 1;
            if line_idx % 256 == 0 && cancel.is_cancelled() {
                return None;
            }
        }
        let start = search_pos + memchr::memrchr(b'\n', skipped).map_or(0, |n| n + 1);
        let idx = line_idx;
        let end = if let Some(n) = memchr::memchr(b'\n', &bytes[hit..]) {
            let lf = hit + n;
            search_pos = lf + 1;
            line_idx += 1;
            lf - usize::from(bytes[lf - 1] == b'\r')
        } else {
            search_pos = bytes.len();
            bytes.len()
        };
        Some((idx, &body[start..end], hit - start))
    })
}
