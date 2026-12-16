//! Deterministic, zero-`unsafe`, linear-time charset decoding and HTML->Markdown conversion
//! dedicated exclusively to `web_fetch`.
//!
//! Offloaded off the async event loop via `corin::core::run_blocking_io`.

use crate::error::{WebError, WebResult};
use encoding_rs::Encoding;

/// Codecs that should never be used as web page charsets (quadratic or escape-rewriting).
const REJECTED_CHARSETS: &[&str] = &[
    "punycode",
    "idna",
    "unicode-escape",
    "raw-unicode-escape",
    "undefined",
];

const IGNORED_SUBTREE_TAGS: &[&str] = &[
    "script", "style", "noscript", "iframe", "svg", "form", "template",
];

/// Extract lowercase MIME media type and optional `charset` parameter from a `Content-Type` header.
pub fn parse_content_type(header: &str) -> (String, Option<String>) {
    let mut parts = header.split(';');
    let mime = parts
        .next()
        .unwrap_or("application/octet-stream")
        .trim()
        .to_ascii_lowercase();
    let mut charset = None;
    for param in parts {
        if let Some((k, v)) = param.split_once('=') {
            if k.trim().eq_ignore_ascii_case("charset") {
                let cleaned = v.trim().trim_matches('"').trim_matches('\'').trim();
                if !cleaned.is_empty() {
                    charset = Some(cleaned.to_string());
                }
            }
        }
    }
    (mime, charset)
}

/// Returns `true` for text, JSON, XML, and XHTML media types accepted by `web_fetch`.
pub fn is_supported_fetch_mime(mime: &str) -> bool {
    mime.starts_with("text/")
        || matches!(
            mime,
            "application/json" | "application/xml" | "application/xhtml+xml"
        )
}

/// Decode `raw` bytes using declared charset (falling back to BOM / UTF-8 lossy) and convert HTML
/// or XHTML into clean Markdown while stripping active/noise subtrees.
pub fn convert_fetched_body(raw: &[u8], content_type: &str) -> WebResult<String> {
    let (mime, declared_charset) = parse_content_type(content_type);
    if !is_supported_fetch_mime(&mime) {
        return Err(WebError::new("unsupported_content_type"));
    }
    let decoded = decode_bytes(raw, declared_charset.as_deref());
    if matches!(mime.as_str(), "text/html" | "application/xhtml+xml") {
        Ok(html_to_markdown(&decoded))
    } else {
        Ok(decoded)
    }
}

fn decode_bytes(raw: &[u8], declared: Option<&str>) -> String {
    if let Some((enc, bom_len)) = Encoding::for_bom(raw) {
        let (cow, _) = enc.decode_without_bom_handling(&raw[bom_len..]);
        return cow.into_owned();
    }
    if let Some(label) = declared {
        let lower = label.trim().to_ascii_lowercase();
        if !REJECTED_CHARSETS.contains(&lower.as_str()) {
            if let Some(enc) = Encoding::for_label(lower.as_bytes()) {
                let (cow, _, _) = enc.decode(raw);
                return cow.into_owned();
            }
        }
    }
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.to_string();
    }
    // Heuristic: try GB18030 if valid without replacement errors, else fall back to UTF-8 lossy.
    let (gb_cow, _, gb_had_errors) = encoding_rs::GB18030.decode(raw);
    if !gb_had_errors {
        return gb_cow.into_owned();
    }
    String::from_utf8_lossy(raw).into_owned()
}

#[derive(Debug, Clone)]
enum ListKind {
    Unordered,
    Ordered(usize),
}

struct MdState {
    out: String,
    skip_stack: Vec<String>,
    in_pre: bool,
    in_code: bool,
    blockquote_depth: usize,
    list_stack: Vec<ListKind>,
    active_link_href: Option<String>,
    active_link_text: String,
    in_table_row: bool,
    table_cells_in_row: usize,
    pending_space: bool,
}

impl MdState {
    fn new(cap: usize) -> Self {
        Self {
            out: String::with_capacity(cap.min(256 * 1024)),
            skip_stack: Vec::new(),
            in_pre: false,
            in_code: false,
            blockquote_depth: 0,
            list_stack: Vec::new(),
            active_link_href: None,
            active_link_text: String::new(),
            in_table_row: false,
            table_cells_in_row: 0,
            pending_space: false,
        }
    }

    fn is_skipping(&self) -> bool {
        !self.skip_stack.is_empty()
    }

    fn push_newline_break(&mut self, blank_line: bool) {
        self.pending_space = false;
        let trimmed_len = self.out.trim_end_matches([' ', '\t']).len();
        self.out.truncate(trimmed_len);
        if self.out.is_empty() {
            return;
        }
        let trailing_nl = self.out.bytes().rev().take_while(|&b| b == b'\n').count();
        let needed = if blank_line { 2 } else { 1 };
        for _ in trailing_nl..needed {
            self.out.push('\n');
        }
        if self.blockquote_depth > 0 && !blank_line {
            for _ in 0..self.blockquote_depth {
                self.out.push_str("> ");
            }
        }
    }

    fn emit_raw(&mut self, s: &str) {
        if self.active_link_href.is_some() {
            self.active_link_text.push_str(s);
        } else {
            self.out.push_str(s);
        }
    }

    fn emit_text(&mut self, raw: &str) {
        if self.is_skipping() {
            return;
        }
        let decoded = decode_html_entities(raw);
        if self.in_pre {
            self.emit_raw(&decoded);
            return;
        }
        for ch in decoded.chars() {
            if ch.is_whitespace() {
                self.pending_space = true;
            } else {
                if self.pending_space {
                    let target = if self.active_link_href.is_some() {
                        &self.active_link_text
                    } else {
                        &self.out
                    };
                    let needs_space = target
                        .chars()
                        .last()
                        .is_some_and(|last| !last.is_whitespace() && last != '[' && last != '(');
                    if needs_space {
                        self.emit_raw(" ");
                    }
                    self.pending_space = false;
                }
                if self.active_link_href.is_some() {
                    self.active_link_text.push(ch);
                } else {
                    self.out.push(ch);
                }
            }
        }
    }

    fn handle_start_tag(&mut self, tag: &str, attrs: &str, self_closing: bool) {
        if IGNORED_SUBTREE_TAGS.contains(&tag) {
            if !self_closing {
                self.skip_stack.push(tag.to_string());
            }
            return;
        }
        if self.is_skipping() {
            return;
        }
        match tag {
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                let level = tag.as_bytes()[1].saturating_sub(b'0') as usize;
                self.push_newline_break(true);
                for _ in 0..level {
                    self.out.push('#');
                }
                self.out.push(' ');
            }
            "p" | "div" | "section" | "article" | "main" | "header" | "footer" | "nav"
            | "aside" => {
                self.push_newline_break(true);
            }
            "br" => {
                self.push_newline_break(false);
            }
            "hr" => {
                self.push_newline_break(true);
                self.out.push_str("---");
                self.push_newline_break(true);
            }
            "blockquote" => {
                self.blockquote_depth = self.blockquote_depth.saturating_add(1);
                self.push_newline_break(true);
                for _ in 0..self.blockquote_depth {
                    self.out.push_str("> ");
                }
            }
            "pre" => {
                self.push_newline_break(true);
                self.out.push_str("```\n");
                self.in_pre = true;
            }
            "code" if !self.in_pre => {
                if self.pending_space {
                    self.emit_raw(" ");
                    self.pending_space = false;
                }
                self.emit_raw("`");
                self.in_code = true;
            }
            "strong" | "b" => {
                if self.pending_space {
                    self.emit_raw(" ");
                    self.pending_space = false;
                }
                self.emit_raw("**");
            }
            "em" | "i" => {
                if self.pending_space {
                    self.emit_raw(" ");
                    self.pending_space = false;
                }
                self.emit_raw("*");
            }
            "ul" => {
                self.push_newline_break(false);
                self.list_stack.push(ListKind::Unordered);
            }
            "ol" => {
                self.push_newline_break(false);
                self.list_stack.push(ListKind::Ordered(1));
            }
            "li" => {
                self.push_newline_break(false);
                let indent = self.list_stack.len().saturating_sub(1) * 2;
                for _ in 0..indent {
                    self.out.push(' ');
                }
                match self.list_stack.last_mut() {
                    Some(ListKind::Ordered(n)) => {
                        self.out.push_str(&format!("{n}. "));
                        *n = n.saturating_add(1);
                    }
                    _ => self.out.push_str("- "),
                }
            }
            "a" if self.active_link_href.is_none() => {
                if let Some(href) = extract_attr(attrs, "href") {
                    let href = decode_html_entities(&href).trim().to_string();
                    if !href.is_empty() && !href.to_ascii_lowercase().starts_with("javascript:") {
                        if self.pending_space {
                            self.out.push(' ');
                            self.pending_space = false;
                        }
                        self.active_link_href = Some(href);
                        self.active_link_text.clear();
                    }
                }
            }
            "img" => {
                if let Some(alt) = extract_attr(attrs, "alt") {
                    let alt = decode_html_entities(&alt).trim().to_string();
                    if !alt.is_empty() {
                        self.emit_text(&alt);
                    }
                }
            }
            "tr" => {
                self.push_newline_break(false);
                self.in_table_row = true;
                self.table_cells_in_row = 0;
            }
            "td" | "th" => {
                if self.in_table_row && self.table_cells_in_row > 0 {
                    self.emit_raw(" | ");
                }
                self.table_cells_in_row = self.table_cells_in_row.saturating_add(1);
                self.pending_space = false;
            }
            _ => {}
        }
    }

    fn handle_end_tag(&mut self, tag: &str) {
        if let Some(pos) = self.skip_stack.iter().rposition(|t| t == tag) {
            self.skip_stack.truncate(pos);
            return;
        }
        if self.is_skipping() {
            return;
        }
        match tag {
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "p" | "div" | "section" | "article"
            | "main" => {
                self.push_newline_break(true);
            }
            "blockquote" => {
                self.blockquote_depth = self.blockquote_depth.saturating_sub(1);
                self.push_newline_break(true);
            }
            "pre" => {
                if self.in_pre {
                    self.in_pre = false;
                    if !self.out.ends_with('\n') {
                        self.out.push('\n');
                    }
                    self.out.push_str("```");
                    self.push_newline_break(true);
                }
            }
            "code" if !self.in_pre && self.in_code => {
                self.in_code = false;
                self.emit_raw("`");
            }
            "strong" | "b" => self.emit_raw("**"),
            "em" | "i" => self.emit_raw("*"),
            "ul" | "ol" => {
                self.list_stack.pop();
                self.push_newline_break(true);
            }
            "li" => self.push_newline_break(false),
            "a" => {
                if let Some(href) = self.active_link_href.take() {
                    let label = self.active_link_text.trim().to_string();
                    self.active_link_text.clear();
                    if label.is_empty() {
                        self.out.push_str(&href);
                    } else {
                        self.out.push('[');
                        self.out.push_str(&label);
                        self.out.push_str("](");
                        self.out.push_str(&href);
                        self.out.push(')');
                    }
                }
            }
            "tr" => {
                self.in_table_row = false;
                self.push_newline_break(false);
            }
            _ => {}
        }
    }

    fn finish(mut self) -> String {
        if let Some(href) = self.active_link_href.take() {
            let label = self.active_link_text.trim();
            if !label.is_empty() {
                self.out.push_str(&format!("[{label}]({href})"));
            }
        }
        // Collapse 3+ consecutive blank lines into at most 2 newlines.
        let mut collapsed = String::with_capacity(self.out.len());
        let mut nl_run = 0usize;
        for ch in self.out.chars() {
            if ch == '\n' {
                nl_run += 1;
                if nl_run <= 2 {
                    collapsed.push('\n');
                }
            } else {
                nl_run = 0;
                collapsed.push(ch);
            }
        }
        collapsed.trim().to_string()
    }
}

/// Convert HTML/XHTML to readable Markdown in a single linear pass (no recursion, no DOM bloat).
pub fn html_to_markdown(html: &str) -> String {
    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut state = MdState::new(len / 2);
    let mut i = 0usize;

    while i < len {
        // Inside `<script>` or `<style>`, scan straight to matching closing tag to avoid `<` in JS.
        if let Some(raw_tag) = state
            .skip_stack
            .last()
            .filter(|t| matches!(t.as_str(), "script" | "style"))
            .cloned()
        {
            if let Some(rel) = find_closing_tag_ci(&html[i..], &raw_tag) {
                i += rel;
                let tag_end = find_tag_end(bytes, i);
                state.handle_end_tag(&raw_tag);
                i = tag_end;
            } else {
                break;
            }
            continue;
        }

        let Some(lt_rel) = bytes[i..].iter().position(|&b| b == b'<') else {
            state.emit_text(&html[i..]);
            break;
        };
        if lt_rel > 0 {
            state.emit_text(&html[i..i + lt_rel]);
        }
        let lt = i + lt_rel;

        // HTML comment `<!-- ... -->`
        if html[lt..].starts_with("<!--") {
            if let Some(end_rel) = html[lt + 4..].find("-->") {
                i = lt + 4 + end_rel + 3;
            } else {
                break;
            }
            continue;
        }
        // CDATA `<![CDATA[ ... ]]>`
        if html[lt..].starts_with("<![CDATA[") {
            if let Some(end_rel) = html[lt + 9..].find("]]>") {
                state.emit_text(&html[lt + 9..lt + 9 + end_rel]);
                i = lt + 9 + end_rel + 3;
            } else {
                break;
            }
            continue;
        }
        // DOCTYPE or processing instruction `<!...>` / `<?...>`
        if matches!(bytes.get(lt + 1), Some(b'!' | b'?')) {
            i = find_tag_end(bytes, lt);
            continue;
        }

        let tag_end = find_tag_end(bytes, lt);
        if tag_end == lt + 1 || tag_end > len {
            state.emit_text("<");
            i = lt + 1;
            continue;
        }
        let inner = html[lt + 1..tag_end - 1].trim();
        if let Some(rest) = inner.strip_prefix('/') {
            let name = read_tag_name(rest);
            if !name.is_empty() {
                state.handle_end_tag(&name);
            }
        } else {
            let self_closing = inner.ends_with('/');
            let trimmed = inner.trim_end_matches('/').trim();
            let name = read_tag_name(trimmed);
            if !name.is_empty() {
                let attrs = trimmed.get(name.len()..).unwrap_or("");
                state.handle_start_tag(&name, attrs, self_closing);
            }
        }
        i = tag_end;
    }

    state.finish()
}

fn find_closing_tag_ci(haystack: &str, tag: &str) -> Option<usize> {
    let needle_len = tag.len() + 2;
    let bytes = haystack.as_bytes();
    let tag_bytes = tag.as_bytes();
    let mut pos = 0usize;
    while pos + needle_len <= bytes.len() {
        if bytes[pos] == b'<' && bytes[pos + 1] == b'/' {
            let cand = &bytes[pos + 2..pos + 2 + tag_bytes.len()];
            if cand.eq_ignore_ascii_case(tag_bytes) {
                let next = bytes.get(pos + needle_len).copied();
                if matches!(
                    next,
                    None | Some(b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/')
                ) {
                    return Some(pos);
                }
            }
        }
        pos += 1;
    }
    None
}

fn find_tag_end(bytes: &[u8], start_lt: usize) -> usize {
    let mut i = start_lt + 1;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return i + 1,
            None => {}
        }
        i += 1;
    }
    bytes.len()
}

fn read_tag_name(s: &str) -> String {
    s.bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b':')
        .map(|b| (b as char).to_ascii_lowercase())
        .collect()
}

fn extract_attr(attrs: &str, target: &str) -> Option<String> {
    let bytes = attrs.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let name = &attrs[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let val = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != q {
                i += 1;
            }
            let slice = &attrs[start..i];
            if i < bytes.len() {
                i += 1;
            }
            slice
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            &attrs[start..i]
        };
        if name.eq_ignore_ascii_case(target) {
            return Some(val.to_string());
        }
    }
    None
}

fn decode_html_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let semi_opt = after.bytes().take(12).position(|b| b == b';');
        if let Some(semi) = semi_opt {
            let entity = &after[..semi];
            if let Some(decoded) = decode_single_entity(entity) {
                out.push(decoded);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

fn decode_single_entity(entity: &str) -> Option<char> {
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some(' '),
        "mdash" => Some('—'),
        "ndash" => Some('–'),
        "hellip" => Some('…'),
        "copy" => Some('©'),
        _ => {
            let num_str = entity.strip_prefix('#')?;
            let code = if let Some(hex) = num_str
                .strip_prefix('x')
                .or_else(|| num_str.strip_prefix('X'))
            {
                u32::from_str_radix(hex, 16).ok()?
            } else {
                num_str.parse::<u32>().ok()?
            };
            char::from_u32(code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_active_tags_and_converts_html_to_markdown() {
        let html = br#"<html><head><title>Doc</title><style>body{color:red}</style></head>
        <body>
            <script>if (1 < 2) { alert("xss"); }</script>
            <h1>Hello &amp; Welcome</h1>
            <p>Read <a href="https://example.com/guide">the <strong>guide</strong></a>.</p>
            <ul><li>First</li><li>Second</li></ul>
            <form><input name="secret" value="nope"></form>
            <svg><text>vector</text></svg>
            <pre><code>let x = 1;</code></pre>
        </body></html>"#;
        let md = convert_fetched_body(html, "text/html; charset=utf-8").unwrap();
        assert!(md.contains("# Hello & Welcome"), "{md}");
        assert!(
            md.contains("[the **guide**](https://example.com/guide)"),
            "{md}"
        );
        assert!(md.contains("- First"), "{md}");
        assert!(md.contains("let x = 1;"), "{md}");
        assert!(!md.contains("alert"), "{md}");
        assert!(!md.contains("color:red"), "{md}");
        assert!(!md.contains("vector"), "{md}");
    }

    #[test]
    fn rejects_binary_mime_and_punycode_charset() {
        assert_eq!(
            convert_fetched_body(b"\x89PNG", "image/png")
                .unwrap_err()
                .code,
            "unsupported_content_type"
        );
        // Declared punycode charset is ignored rather than decoded quadratically.
        let out =
            convert_fetched_body(b"plain ascii body", "text/plain; charset=punycode").unwrap();
        assert_eq!(out, "plain ascii body");
    }
}
