use crate::error::{ProviderError, ProviderErrorKind, Result};

/// Default maximum byte length of a single SSE line before failing closed with `Protocol`.
pub const MAX_SSE_LINE_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum accumulated byte length of a single SSE event across `data:` lines.
pub const MAX_SSE_EVENT_BYTES: usize = 16 * 1024 * 1024;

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
    last_id: Option<String>,
    max_line_bytes: usize,
    max_event_bytes: usize,
}

impl Default for SseParser {
    fn default() -> Self {
        Self::with_limits(MAX_SSE_LINE_BYTES, MAX_SSE_EVENT_BYTES)
    }
}

impl SseParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a parser with explicit line and per-event byte limits for `push_checked` / `finish_checked`.
    pub fn with_limits(max_line_bytes: usize, max_event_bytes: usize) -> Self {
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
        }
    }

    /// Feed a raw byte chunk with strict line and event size caps, returning `Protocol` error on overflow.
    pub fn push_checked(&mut self, chunk: &[u8]) -> Result<Vec<SseItem>> {
        let mut items = Vec::new();
        if chunk.is_empty() {
            return Ok(items);
        }

        // Process in bounded slices so `utf8_buf` never grows unboundedly on huge chunks.
        const SLICE_CAP: usize = 64 * 1024;
        for slice in chunk.chunks(SLICE_CAP) {
            self.utf8_buf.extend_from_slice(slice);
            let decoded = self.drain_valid_utf8();
            if decoded.is_empty() {
                continue;
            }
            self.consume_decoded(&decoded, true, &mut items)?;
        }

        Ok(items)
    }

    /// Flush any remaining buffered line/event at EOF with strict size checks.
    pub fn finish_checked(&mut self) -> Result<Vec<SseItem>> {
        let mut items = Vec::new();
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
                items.push(item);
            }
        }
        if let Some(ev) = self.flush_event() {
            items.push(SseItem::Event(ev));
        }
        Ok(items)
    }

    /// Feed a raw byte chunk and return all complete SSE items parsed so far.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<SseItem> {
        let mut items = Vec::new();
        if chunk.is_empty() {
            return items;
        }

        self.utf8_buf.extend_from_slice(chunk);
        let decoded = self.drain_valid_utf8();
        if decoded.is_empty() {
            return items;
        }
        let _ = self.consume_decoded(&decoded, false, &mut items);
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

    fn consume_decoded(
        &mut self,
        decoded: &str,
        enforce_limits: bool,
        items: &mut Vec<SseItem>,
    ) -> Result<()> {
        let mut chars = decoded.chars().peekable();
        if self.pending_lf {
            self.pending_lf = false;
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
        }

        while let Some(ch) = chars.next() {
            match ch {
                '\n' => {
                    let line = std::mem::take(&mut self.line_buf);
                    if let Some(item) = self.process_line_inner(&line, enforce_limits)? {
                        items.push(item);
                    }
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    } else if chars.peek().is_none() {
                        self.pending_lf = true;
                    }
                    let line = std::mem::take(&mut self.line_buf);
                    if let Some(item) = self.process_line_inner(&line, enforce_limits)? {
                        items.push(item);
                    }
                }
                other => {
                    if enforce_limits
                        && self.line_buf.len().saturating_add(other.len_utf8())
                            > self.max_line_bytes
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
                    self.line_buf.push(other);
                }
            }
        }
        Ok(())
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
                        // Safe because `valid_up_to` is guaranteed valid UTF-8.
                        let valid = std::str::from_utf8(&buf[pos..pos + valid_up_to]).unwrap();
                        out.push_str(valid);
                        pos += valid_up_to;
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
                self.last_id = Some(value.to_string());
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
        let id = self.last_id.clone();
        Some(SseEvent { event, data, id })
    }
}
