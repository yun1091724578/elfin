use crate::error::{ProviderError, ProviderErrorKind, Result};
use std::sync::Arc;

/// Default maximum byte length of a single SSE line before failing closed with `Protocol`.
pub const MAX_SSE_LINE_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum accumulated byte length of a single SSE event across `data:` lines.
pub const MAX_SSE_EVENT_BYTES: usize = 16 * 1024 * 1024;
/// Default maximum byte length of SSE metadata fields (`id:` and `event:`) to prevent
/// per-event memory amplification when an adversarial `id:` is repeated across every event.
pub const MAX_SSE_META_BYTES: usize = 4 * 1024;

/// Byte-level incremental Server-Sent Events (SSE) parser.
///
/// Correctly handles multi-byte UTF-8 sequences split across arbitrary TCP/HTTP
/// chunk boundaries, `\r\n` / `\n` / `\r` line endings, multi-line `data:` fields,
/// and `: comment` heartbeat frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub data: String,
    pub id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SseItem {
    /// A complete SSE event terminated by a blank line (or EOF).
    Event(SseEvent),
    /// A comment line (`: ...`), e.g. `: OPENROUTER PROCESSING` keep-alive heartbeat.
    Comment(String),
}

#[derive(Debug)]
pub struct SseParser {
    utf8_buf: Vec<u8>,
    line_buf: String,
    /// Previous chunk ended with `\r`; skip a leading `\n` on the next chunk.
    pending_lf: bool,
    /// Tracks whether the first line of the stream has been processed (UTF-8 BOM is stripped
    /// only on the first line per the WHATWG SSE specification).
    seen_first_line: bool,
    event_type: Option<String>,
    /// Single contiguous data buffer for the active event (avoids `Vec<String>` + `join` peak
    /// memory doubling and enforces strict `max_event_bytes` overhead).
    data_buf: String,
    has_data: bool,
    last_id: Option<Arc<str>>,
    max_line_bytes: usize,
    max_event_bytes: usize,
    max_meta_bytes: usize,
}

impl Default for SseParser {
    fn default() -> Self {
        Self::with_all_limits(MAX_SSE_LINE_BYTES, MAX_SSE_EVENT_BYTES, MAX_SSE_META_BYTES)
    }
}

impl SseParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a parser with explicit line and per-event byte limits for `push_checked` / `finish_checked`.
    pub fn with_limits(max_line_bytes: usize, max_event_bytes: usize) -> Self {
        Self::with_all_limits(max_line_bytes, max_event_bytes, MAX_SSE_META_BYTES)
    }

    /// Construct a parser with explicit line, per-event, and metadata (`id:` / `event:`) byte limits.
    pub fn with_all_limits(
        max_line_bytes: usize,
        max_event_bytes: usize,
        max_meta_bytes: usize,
    ) -> Self {
        Self {
            utf8_buf: Vec::new(),
            line_buf: String::new(),
            pending_lf: false,
            seen_first_line: false,
            event_type: None,
            data_buf: String::new(),
            has_data: false,
            last_id: None,
            max_line_bytes,
            max_event_bytes,
            max_meta_bytes,
        }
    }

    /// Feed a raw byte chunk with strict line, event, and metadata caps, delivering each parsed
    /// item directly to `on_item` without allocating an intermediate `Vec<SseItem>`.
    /// Returning `Ok(false)` from `on_item` stops parsing early.
    pub fn push_checked_each<F>(&mut self, chunk: &[u8], mut on_item: F) -> Result<()>
    where
        F: FnMut(SseItem) -> Result<bool>,
    {
        self.push_each(chunk, true, &mut on_item)
    }

    fn push_each<F>(&mut self, chunk: &[u8], enforce_limits: bool, mut on_item: F) -> Result<()>
    where
        F: FnMut(SseItem) -> Result<bool>,
    {
        // Bound the fallback buffer even for a large, malformed chunk.
        const SLICE_CAP: usize = 64 * 1024;
        for slice in chunk.chunks(SLICE_CAP) {
            if self.utf8_buf.is_empty() {
                match std::str::from_utf8(slice) {
                    Ok(valid) => {
                        if !self.consume_decoded_each(valid, enforce_limits, &mut on_item)? {
                            break;
                        }
                        continue;
                    }
                    Err(err) if err.error_len().is_none() => {
                        let (prefix, tail) = slice.split_at(err.valid_up_to());
                        if let Ok(valid) = std::str::from_utf8(prefix) {
                            if !valid.is_empty()
                                && !self.consume_decoded_each(
                                    valid,
                                    enforce_limits,
                                    &mut on_item,
                                )?
                            {
                                break;
                            }
                            self.utf8_buf.extend_from_slice(tail);
                            continue;
                        }
                    }
                    Err(_) => {}
                }
            }
            // Join split code points and preserve replacement characters for invalid bytes.
            self.utf8_buf.extend_from_slice(slice);
            let decoded = self.drain_valid_utf8();
            if !decoded.is_empty()
                && !self.consume_decoded_each(&decoded, enforce_limits, &mut on_item)?
            {
                break;
            }
        }
        Ok(())
    }

    /// Flush any remaining buffered line/event at EOF with strict size checks, delivering items
    /// directly to `on_item`.
    pub fn finish_checked_each<F>(&mut self, mut on_item: F) -> Result<()>
    where
        F: FnMut(SseItem) -> Result<bool>,
    {
        if !self.utf8_buf.is_empty() {
            let lossy = String::from_utf8_lossy(&self.utf8_buf).into_owned();
            self.utf8_buf.clear();
            if self.line_buf.len().saturating_add(lossy.len()) > self.max_line_bytes {
                self.line_buf.clear();
                return Err(ProviderError::new(
                    ProviderErrorKind::Protocol,
                    format!(
                        "SSE line exceeded maximum allowed size of {} bytes",
                        self.max_line_bytes
                    ),
                ));
            }
            self.line_buf.push_str(&lossy);
        }
        if !self.line_buf.is_empty() {
            let line = std::mem::take(&mut self.line_buf);
            if let Some(item) = self.process_line_inner(&line, true)? {
                if !on_item(item)? {
                    return Ok(());
                }
            }
        }
        if let Some(ev) = self.flush_event() {
            let _ = on_item(SseItem::Event(ev))?;
        }
        Ok(())
    }

    /// Feed a raw byte chunk with strict line, event, and metadata size caps, returning `Protocol` error on overflow.
    pub fn push_checked(&mut self, chunk: &[u8]) -> Result<Vec<SseItem>> {
        let mut items = Vec::new();
        self.push_checked_each(chunk, |item| {
            items.push(item);
            Ok(true)
        })?;
        Ok(items)
    }

    /// Flush any remaining buffered line/event at EOF with strict size checks.
    pub fn finish_checked(&mut self) -> Result<Vec<SseItem>> {
        let mut items = Vec::new();
        self.finish_checked_each(|item| {
            items.push(item);
            Ok(true)
        })?;
        Ok(items)
    }

    /// Feed a raw byte chunk and return all complete SSE items parsed so far.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<SseItem> {
        let mut items = Vec::new();
        let _ = self.push_each(chunk, false, |item| {
            items.push(item);
            Ok(true)
        });
        items
    }

    /// Flush any remaining buffered line/event when the underlying stream reaches EOF.
    pub fn finish(&mut self) -> Vec<SseItem> {
        let mut items = Vec::new();
        if !self.utf8_buf.is_empty() {
            let lossy = String::from_utf8_lossy(&self.utf8_buf).into_owned();
            self.utf8_buf.clear();
            self.line_buf.push_str(&lossy);
        }
        if !self.line_buf.is_empty() {
            let line = std::mem::take(&mut self.line_buf);
            if let Ok(Some(item)) = self.process_line_inner(&line, false) {
                items.push(item);
            }
        }
        if let Some(ev) = self.flush_event() {
            items.push(SseItem::Event(ev));
        }
        items
    }

    fn consume_decoded_each<F>(
        &mut self,
        decoded: &str,
        enforce_limits: bool,
        mut on_item: F,
    ) -> Result<bool>
    where
        F: FnMut(SseItem) -> Result<bool>,
    {
        let bytes = decoded.as_bytes();
        let mut pos = usize::from(self.pending_lf && bytes.first() == Some(&b'\n'));
        self.pending_lf = false;
        while pos < bytes.len() {
            let end = bytes[pos..]
                .iter()
                .position(|&b| b == b'\n' || b == b'\r')
                .map_or(bytes.len(), |n| pos + n);
            let segment = &decoded[pos..end];
            // Count raw bytes, including a first-line BOM, before parsing any field.
            if enforce_limits
                && self.line_buf.len().saturating_add(segment.len()) > self.max_line_bytes
            {
                self.line_buf.clear();
                return Err(ProviderError::new(
                    ProviderErrorKind::Protocol,
                    format!(
                        "SSE line exceeded maximum allowed size of {} bytes",
                        self.max_line_bytes
                    ),
                ));
            }
            if end == bytes.len() {
                self.line_buf.push_str(segment);
                break;
            }
            pos = end + 1;
            if bytes[end] == b'\r' {
                self.pending_lf = pos == bytes.len();
                if bytes.get(pos) == Some(&b'\n') {
                    pos += 1;
                }
            }
            let item = if self.line_buf.is_empty() {
                self.process_line_inner(segment, enforce_limits)?
            } else {
                let mut line = std::mem::take(&mut self.line_buf);
                line.push_str(segment);
                let result = self.process_line_inner(&line, enforce_limits);
                line.clear();
                self.line_buf = line;
                result?
            };
            if let Some(item) = item {
                if !on_item(item)? {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    fn drain_valid_utf8(&mut self) -> String {
        let mut out = String::new();
        let mut pos = 0;
        let buf = &self.utf8_buf;
        while pos < buf.len() {
            match std::str::from_utf8(&buf[pos..]) {
                Ok(valid) => {
                    out.push_str(valid);
                    pos = buf.len();
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        if let Ok(valid) = std::str::from_utf8(&buf[pos..pos + valid_up_to]) {
                            out.push_str(valid);
                            pos += valid_up_to;
                        }
                    }
                    match err.error_len() {
                        Some(invalid_len) => {
                            // Truly invalid byte sequence in the middle -> replacement char.
                            out.push('\u{FFFD}');
                            pos += invalid_len;
                        }
                        None => {
                            // Incomplete multi-byte sequence at the end -> keep for next chunk!
                            break;
                        }
                    }
                }
            }
        }
        self.utf8_buf.drain(..pos);
        out
    }

    fn process_line_inner(&mut self, line: &str, enforce_limits: bool) -> Result<Option<SseItem>> {
        // Strip UTF-8 BOM only on the very first line of the stream (WHATWG SSE spec).
        let line = if !self.seen_first_line {
            self.seen_first_line = true;
            line.strip_prefix('\u{FEFF}').unwrap_or(line)
        } else {
            line
        };

        if line.is_empty() {
            return Ok(self.flush_event().map(SseItem::Event));
        }

        if let Some(comment) = line.strip_prefix(':') {
            let trimmed = comment.strip_prefix(' ').unwrap_or(comment);
            return Ok(Some(SseItem::Comment(trimmed.to_string())));
        }

        let (field, value) = match line.find(':') {
            Some(idx) => {
                let f = &line[..idx];
                let v = &line[idx + 1..];
                let v = v.strip_prefix(' ').unwrap_or(v);
                (f, v)
            }
            None => (line, ""),
        };

        match field {
            "event" => {
                if enforce_limits && value.len() > self.max_meta_bytes {
                    self.event_type = None;
                    return Err(ProviderError::new(
                        ProviderErrorKind::Protocol,
                        format!(
                            "SSE event field exceeded maximum allowed size of {} bytes",
                            self.max_meta_bytes
                        ),
                    ));
                }
                self.event_type = Some(value.to_string());
            }
            "data" => {
                let sep = usize::from(self.has_data);
                let next_bytes = self
                    .data_buf
                    .len()
                    .saturating_add(sep)
                    .saturating_add(value.len());
                if enforce_limits && next_bytes > self.max_event_bytes {
                    self.data_buf.clear();
                    self.has_data = false;
                    self.event_type = None;
                    return Err(ProviderError::new(
                        ProviderErrorKind::Protocol,
                        format!(
                            "SSE event exceeded maximum allowed size of {} bytes",
                            self.max_event_bytes
                        ),
                    ));
                }
                if self.has_data {
                    self.data_buf.push('\n');
                }
                self.data_buf.push_str(value);
                self.has_data = true;
            }
            "id" if !value.contains('\0') => {
                if enforce_limits && value.len() > self.max_meta_bytes {
                    return Err(ProviderError::new(
                        ProviderErrorKind::Protocol,
                        format!(
                            "SSE id field exceeded maximum allowed size of {} bytes",
                            self.max_meta_bytes
                        ),
                    ));
                }
                self.last_id = Some(Arc::from(value));
            }
            _ => {}
        }

        Ok(None)
    }

    fn flush_event(&mut self) -> Option<SseEvent> {
        if !self.has_data {
            self.event_type = None;
            return None;
        }
        self.has_data = false;
        let data = std::mem::take(&mut self.data_buf);
        let event = self.event_type.take();
        let id = self.last_id.as_deref().map(str::to_string);
        Some(SseEvent { event, data, id })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(value: &str) -> SseItem {
        SseItem::Event(SseEvent {
            data: value.into(),
            event: None,
            id: None,
        })
    }

    #[test]
    fn fixed_items_across_byte_splits_and_invalid_utf8() {
        let stream = "\u{feff}: ping\r\ndata: 中😀\rdata: next\n\ndata: tail".as_bytes();
        for checked in [true, false] {
            for width in 1..=stream.len() {
                let mut parser = SseParser::new();
                let mut items = Vec::new();
                for chunk in stream.chunks(width) {
                    items.extend(if checked {
                        parser.push_checked(chunk).unwrap()
                    } else {
                        parser.push(chunk)
                    });
                }
                items.extend(if checked {
                    parser.finish_checked().unwrap()
                } else {
                    parser.finish()
                });
                assert_eq!(
                    items,
                    [
                        SseItem::Comment("ping".into()),
                        data("中😀\nnext"),
                        data("tail")
                    ],
                    "width={width}"
                );
            }
            let mut parser = SseParser::new();
            let bad = b"data: a\xffb\xe2\x82!\n\n";
            let items = if checked {
                parser.push_checked(bad).unwrap()
            } else {
                parser.push(bad)
            };
            assert_eq!(items, [data("a�b�!")]);
        }
    }

    #[test]
    fn borrowed_lines_and_incomplete_tail_do_not_buffer_the_chunk() {
        let mut p = SseParser::new();
        assert_eq!(p.push_checked(b"data: ok\r\r").unwrap(), [data("ok")]);
        assert_eq!((p.utf8_buf.capacity(), p.line_buf.capacity()), (0, 0));
        assert!(p.push_checked(b"data: a\r").unwrap().is_empty());
        assert!(p.push_checked(b"").unwrap().is_empty());
        assert!(p.push_checked(b"\ndata: \xf0\x9f\x98").unwrap().is_empty());
        assert_eq!(p.utf8_buf, b"\xf0\x9f\x98");
        assert_eq!(p.push_checked(b"\x80\r\r").unwrap(), [data("a\n😀")]);
    }

    #[test]
    fn borrowed_limits_count_bom_and_event_separators_and_stop_at_callback() {
        let mut p = SseParser::with_limits(6, 2);
        assert!(p.push_checked(b"data:xx\n").is_err());
        assert!(p.push_checked(b"\xef\xbb\xbfdata:x\n").is_err());
        assert!(p.push_checked(b"data:x\ndata:y\n").is_err());
        let mut seen = Vec::new();
        p.push_checked_each(b"data:x\n\n: later\ndata:too long\n\n\xf0", |item| {
            seen.push(item);
            Ok(false)
        })
        .unwrap();
        assert_eq!(seen, [data("x")]);
        assert!(p.utf8_buf.is_empty());
        assert_eq!(p.push_checked(b"data:y\n\n").unwrap(), [data("y")]);
    }
}
