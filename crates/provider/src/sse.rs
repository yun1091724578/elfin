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

#[derive(Debug, Default)]
pub struct SseParser {
    utf8_buf: Vec<u8>,
    line_buf: String,
    /// Previous chunk ended with `\r`; skip a leading `\n` on the next chunk.
    pending_lf: bool,
    event_type: Option<String>,
    data_lines: Vec<String>,
    last_id: Option<String>,
}

impl SseParser {
    pub fn new() -> Self {
        Self::default()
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
                    if let Some(item) = self.process_line(&line) {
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
                    if let Some(item) = self.process_line(&line) {
                        items.push(item);
                    }
                }
                other => self.line_buf.push(other),
            }
        }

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
            if let Some(item) = self.process_line(&line) {
                items.push(item);
            }
        }
        if let Some(ev) = self.flush_event() {
            items.push(SseItem::Event(ev));
        }
        items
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

    fn process_line(&mut self, line: &str) -> Option<SseItem> {
        // Strip UTF-8 BOM on the very first line if present.
        let line = line.strip_prefix('\u{FEFF}').unwrap_or(line);

        if line.is_empty() {
            return self.flush_event().map(SseItem::Event);
        }

        if let Some(comment) = line.strip_prefix(':') {
            let trimmed = comment.strip_prefix(' ').unwrap_or(comment);
            return Some(SseItem::Comment(trimmed.to_string()));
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
                self.data_lines.push(value.to_string());
            }
            "id" if !value.contains('\0') => {
                self.last_id = Some(value.to_string());
            }
            _ => {}
        }

        None
    }

    fn flush_event(&mut self) -> Option<SseEvent> {
        if self.data_lines.is_empty() {
            self.event_type = None;
            return None;
        }
        let data = self.data_lines.join("\n");
        self.data_lines.clear();
        let event = self.event_type.take();
        let id = self.last_id.clone();
        Some(SseEvent { event, data, id })
    }
}
