use super::common::{
    detect_image_mime, encode_base64, is_binary_bytes, read_regular_file_bounded,
    read_text_file_bounded, truncate_line, ReadBoundedError, ReadTextError, ScopedReadLedger,
    BINARY_PROBE_BYTES, DEFAULT_READ_WINDOW_BYTES, DEFAULT_READ_WINDOW_LINES, MAX_READ_LINE_BYTES,
};
use crate::config::ToolsPluginConfig;
use crate::error::ToolExecOutcome;
use crate::gitignore::GitIgnoreStack;
use crate::sandbox::WorkspaceSandbox;
use corin::core::CancelToken;
use elfin_ir::{
    ImageContent, ToolDefinition, ToolExecutionOutput, ToolResultDetails, ToolSpec, UserContent,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
pub(crate) fn read_file_spec() -> ToolSpec {
    ToolSpec::read_only_parallel(ToolDefinition {
        name: "read_file".to_string(),
        description: "Read UTF-8 text from a workspace file with optional 1-based offset/limit or symbol outline.".to_string(),
        parameters: json!({
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Workspace file path."
                },
                "offset": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "1-based start line (default: 1)."
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Max lines (default: 400; paged at ~24KB, advance via offset)."
                },
                "outline": {
                    "type": "boolean",
                    "description": "Return symbol outline with line numbers instead of raw text."
                }
            },
            "required": ["path"],
            "additionalProperties": false
        }),
        strict: None,
    })
    .with_source("builtin")
}

pub(crate) fn read_image_spec() -> ToolSpec {
    ToolSpec::read_only_parallel(ToolDefinition {
        name: "read_image".to_string(),
        description: "Load a workspace image (PNG/JPEG/GIF/WebP) as a multimodal content block."
            .to_string(),
        parameters: json!({
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Workspace image path."
                }
            },
            "required": ["path"],
            "additionalProperties": false
        }),
        strict: None,
    })
    .with_source("builtin")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadFileArgs {
    path: String,
    #[serde(default, alias = "start_line")]
    offset: Option<usize>,
    #[serde(default, alias = "max_lines")]
    limit: Option<usize>,
    #[serde(default)]
    end_line: Option<usize>,
    #[serde(default)]
    outline: bool,
}

pub(crate) fn exec_read_file(
    sandbox: &WorkspaceSandbox,
    cfg: &ToolsPluginConfig,
    read_ledger: ScopedReadLedger<'_>,
    args: Value,
    cancel: &CancelToken,
) -> ToolExecOutcome {
    if cancel.is_cancelled() {
        return ToolExecOutcome::Cancelled {
            certainty: "not_executed",
            message: "read_file cancelled".to_string(),
        };
    }
    exec_read_file_inner(sandbox, cfg, read_ledger, args, cancel)
}

fn exec_read_file_inner(
    sandbox: &WorkspaceSandbox,
    cfg: &ToolsPluginConfig,
    read_ledger: ScopedReadLedger<'_>,
    args: Value,
    cancel: &CancelToken,
) -> ToolExecOutcome {
    let parsed: ReadFileArgs = match serde_json::from_value(args) {
        Ok(a) => a,
        Err(e) => {
            return ToolExecOutcome::Completed(ToolExecutionOutput::invalid_args_text(format!(
                "invalid read_file arguments: {e}"
            )));
        }
    };
    let path = match sandbox.resolve_existing_for_read(&parsed.path) {
        Ok(p) => p,
        Err(e) => return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(e.to_string())),
    };
    if path.is_dir() {
        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
            "`{}` is a directory; use `search_files` to inspect directory contents",
            sandbox.display_rel(&path)
        )));
    }
    let offset = parsed.offset.unwrap_or(1).max(1);
    let derived_limit = parsed.limit.or_else(|| {
        parsed
            .end_line
            .map(|end| end.saturating_sub(offset).saturating_add(1))
    });
    let limit = derived_limit
        .unwrap_or(DEFAULT_READ_WINDOW_LINES)
        .clamp(1, cfg.max_read_lines.max(1));
    let rel = sandbox.display_rel(&path);

    let (meta, text) = match read_text_file_bounded(&path, cfg.max_file_bytes) {
        Ok(res) => res,
        Err(ReadTextError::NotRegularFile) => {
            return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                "`{rel}` is not a regular file"
            )));
        }
        Err(ReadTextError::TooLarge { len, limit: max_b }) => {
            if !parsed.outline {
                return read_file_streaming_window(&path, &rel, len, offset, limit, cancel);
            }
            return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                "file `{rel}` is {len} bytes, exceeding max_file_bytes ({max_b})"
            )));
        }
        Err(ReadTextError::Binary) => {
            return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                "file `{rel}` appears to be binary (contains NUL byte) and cannot be read as UTF-8 text"
            )));
        }
        Err(ReadTextError::InvalidUtf8) => {
            return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                "file `{rel}` is not valid UTF-8 text"
            )));
        }
        Err(ReadTextError::Io(e)) => {
            return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                "failed to read file: {e}"
            )));
        }
    };

    let (has_bom, body) = match text.strip_prefix('\u{feff}') {
        Some(stripped) => (true, stripped),
        None => (false, text.as_str()),
    };
    let has_crlf = body.contains("\r\n");

    if parsed.outline {
        let lines: Vec<&str> = body.lines().collect();
        if lines.is_empty() {
            return ToolExecOutcome::Completed(
                ToolExecutionOutput::ok_text(format!("[outline: {rel} | empty (0 lines)]"))
                    .with_details(&ToolResultDetails::ReadFile {
                        path: rel,
                        offset,
                        lines_returned: 0,
                        total_lines: Some(0),
                        truncated: false,
                        outline: true,
                        streamed: false,
                        file_bytes: None,
                    }),
            );
        }
        if offset > lines.len() {
            return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                "offset {offset} exceeds total line count ({}) of `{rel}`",
                lines.len()
            )));
        }
        return ToolExecOutcome::Completed(
            render_file_outline(&rel, &path, &lines, offset, limit).with_details(
                &ToolResultDetails::ReadFile {
                    path: rel,
                    offset,
                    lines_returned: 0,
                    total_lines: Some(lines.len()),
                    truncated: false,
                    outline: true,
                    streamed: false,
                    file_bytes: None,
                },
            ),
        );
    }

    // Count the whole file, but keep slices only for the requested page. Once the
    // byte budget is exceeded, later shorter lines must not reopen the window.
    let mut total = 0;
    let mut page = Vec::new();
    let mut page_bytes = 0usize;
    let mut clipped_lines = 0;
    for line in body.lines() {
        total += 1;
        if total < offset || page.len() >= limit || page_bytes > DEFAULT_READ_WINDOW_BYTES {
            continue;
        }
        let (line, clipped) = format_read_line(line, line.len(), MAX_READ_LINE_BYTES);
        page_bytes = page_bytes.saturating_add(line.len() + 8);
        if page.is_empty() || page_bytes <= DEFAULT_READ_WINDOW_BYTES {
            clipped_lines += usize::from(clipped);
            page.push(line);
        }
    }

    if total == 0 {
        let stamp = read_ledger.record(path.clone(), &meta, text.as_bytes());
        let fp = stamp.to_ir_fingerprint(rel.clone());
        let bom_tag = if has_bom { " | BOM" } else { "" };
        return ToolExecOutcome::Completed(
            ToolExecutionOutput::ok_text(format!("[file: {rel} | empty (0 lines){bom_tag}]"))
                .with_details(&ToolResultDetails::ReadFile {
                    path: rel,
                    offset,
                    lines_returned: 0,
                    total_lines: Some(0),
                    truncated: false,
                    outline: false,
                    streamed: false,
                    file_bytes: None,
                })
                .with_file_read_receipts(vec![elfin_ir::FileReadReceipt::Stamp(fp)]),
        );
    }

    if offset > total {
        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
            "offset {offset} exceeds total line count ({total}) of `{rel}`"
        )));
    }

    let stamp = read_ledger.record(path.clone(), &meta, text.as_bytes());
    let fp = stamp.to_ir_fingerprint(rel.clone());

    let end_idx = offset - 1 + page.len();
    let mut tags = String::new();
    if has_crlf {
        tags.push_str(" | CRLF");
    }
    if has_bom {
        tags.push_str(" | BOM");
    }
    let mut out = String::new();
    out.push_str(&format!(
        "[file: {rel} | lines {offset}-{end_idx} of {total}{tags}]\n"
    ));
    for (idx, line) in page.iter().enumerate() {
        out.push_str(&format!("{}: {}\n", offset + idx, line));
    }
    append_clip_note(&mut out, clipped_lines);
    if end_idx < total {
        out.push_str(&format!(
            "[... {} more line(s); pass offset={} to continue]",
            total - end_idx,
            end_idx + 1
        ));
    }
    ToolExecOutcome::Completed(
        ToolExecutionOutput::ok_text(out)
            .with_details(&ToolResultDetails::ReadFile {
                path: rel,
                offset,
                lines_returned: page.len(),
                total_lines: Some(total),
                truncated: end_idx < total || clipped_lines > 0,
                outline: false,
                streamed: false,
                file_bytes: None,
            })
            .with_file_read_receipts(vec![elfin_ir::FileReadReceipt::Stamp(fp)]),
    )
}

fn format_read_line(line: &str, logical_bytes: usize, max_bytes: usize) -> (String, bool) {
    if logical_bytes <= max_bytes && line.len() <= max_bytes {
        return (line.to_owned(), false);
    }
    let shown = truncate_line(line, max_bytes);
    (
        format!(
            "{shown} ... [line truncated: showed {} of {logical_bytes} bytes]",
            shown.len()
        ),
        true,
    )
}

fn append_clip_note(out: &mut String, count: usize) {
    if count > 0 {
        out.push_str(&format!(
            "[note: {count} line(s) exceeded {MAX_READ_LINE_BYTES} bytes and were truncated]\n"
        ));
    }
}

struct BoundedLine {
    logical_bytes: usize,
    ended_with_lf: bool,
    ended_with_crlf: bool,
}

/// Read one line from `reader` in strictly bounded O(1) memory, retaining at most `keep_max_bytes`
/// into `out` and streaming/discarding any excess tail bytes up to `\n` or EOF.
fn read_bounded_line_bytes<R: std::io::BufRead>(
    reader: &mut R,
    keep_max_bytes: usize,
    out: &mut Vec<u8>,
    first: bool,
) -> std::io::Result<Option<BoundedLine>> {
    out.clear();
    let mut total = 0usize;
    let mut prev = None;
    let mut line = BoundedLine {
        logical_bytes: 0,
        ended_with_lf: false,
        ended_with_crlf: false,
    };
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            break;
        }
        let len = memchr::memchr(b'\n', buf).map_or(buf.len(), |i| i + 1);
        let chunk = &buf[..len];
        out.extend_from_slice(&chunk[..len.min(keep_max_bytes.saturating_sub(out.len()))]);
        total = total.saturating_add(len);
        line.ended_with_lf = chunk.last() == Some(&b'\n');
        if line.ended_with_lf {
            line.ended_with_crlf = if len == 1 {
                prev == Some(b'\r')
            } else {
                chunk[len - 2] == b'\r'
            };
        }
        prev = chunk.last().copied();
        reader.consume(len);
        if line.ended_with_lf {
            break;
        }
    }
    if total == 0 {
        return Ok(None);
    }
    line.logical_bytes =
        total - usize::from(line.ended_with_lf) - usize::from(line.ended_with_crlf);
    if out.len() == total {
        out.truncate(line.logical_bytes);
    }
    if first && out.starts_with(b"\xef\xbb\xbf") {
        out.drain(..3);
        line.logical_bytes -= 3;
    }
    Ok(Some(line))
}

/// Stream a bounded line window directly from an oversized UTF-8 file (> `max_file_bytes`)
/// in strictly O(1) line memory with cooperative cancellation.
fn read_file_streaming_window(
    path: &Path,
    rel: &str,
    file_bytes: u64,
    offset: usize,
    limit: usize,
    cancel: &CancelToken,
) -> ToolExecOutcome {
    use std::io::{BufReader, Read, Seek, SeekFrom};

    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => {
            return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                "failed to read file: {e}"
            )));
        }
    };
    let mut probe = Vec::with_capacity(BINARY_PROBE_BYTES);
    if let Err(e) = Read::by_ref(&mut file)
        .take(BINARY_PROBE_BYTES as u64)
        .read_to_end(&mut probe)
    {
        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
            "failed to probe file: {e}"
        )));
    }
    if is_binary_bytes(&probe) {
        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
            "file `{rel}` appears to be binary (contains NUL byte) and cannot be read as UTF-8 text"
        )));
    }
    if let Err(e) = file.seek(SeekFrom::Start(0)) {
        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
            "failed to seek file: {e}"
        )));
    }

    let keep_line_cap = MAX_READ_LINE_BYTES.saturating_add(64);
    let mut reader = BufReader::new(file);
    let mut raw_line = Vec::with_capacity(keep_line_cap.min(4096));
    let mut cur_line = 0usize;
    let mut collected: Vec<(usize, String)> = Vec::new();
    let mut page_bytes = 0usize;
    let mut has_more = false;
    let mut clipped_lines = 0;

    loop {
        if cur_line.is_multiple_of(256) && cancel.is_cancelled() {
            return ToolExecOutcome::Cancelled {
                certainty: "not_executed",
                message: "read_file cancelled".to_string(),
            };
        }
        let line =
            match read_bounded_line_bytes(&mut reader, keep_line_cap, &mut raw_line, cur_line == 0)
            {
                Ok(Some(line)) => line,
                Ok(None) => break,
                Err(e) => {
                    return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                        "failed to read file: {e}"
                    )));
                }
            };
        cur_line += 1;
        if cur_line < offset {
            continue;
        }
        let valid_bytes = match std::str::from_utf8(&raw_line) {
            Ok(s) => s,
            Err(err) if err.error_len().is_none() => {
                std::str::from_utf8(&raw_line[..err.valid_up_to()]).unwrap_or("")
            }
            Err(_) => {
                return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                    "file `{rel}` is not valid UTF-8 text"
                )));
            }
        };
        let (shown, clipped) =
            format_read_line(valid_bytes, line.logical_bytes, MAX_READ_LINE_BYTES);
        let next_bytes = page_bytes.saturating_add(shown.len() + 8);
        if collected.len() >= limit
            || (next_bytes > DEFAULT_READ_WINDOW_BYTES && !collected.is_empty())
        {
            has_more = true;
            break;
        }
        page_bytes = next_bytes;
        clipped_lines += usize::from(clipped);
        collected.push((cur_line, shown));
    }

    if collected.is_empty() {
        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
            "offset {offset} exceeds total line count ({cur_line}) of `{rel}`"
        )));
    }

    let end_line = collected.last().map_or(offset, |(n, _)| *n);
    let mut out =
        format!("[file: {rel} | lines {offset}-{end_line} (streamed, {file_bytes} bytes)]\n");
    for (line_no, text) in &collected {
        out.push_str(&format!("{line_no}: {text}\n"));
    }
    append_clip_note(&mut out, clipped_lines);
    if has_more {
        out.push_str(&format!(
            "[... more lines follow; pass offset={} to continue]",
            end_line + 1
        ));
    }
    ToolExecOutcome::Completed(ToolExecutionOutput::ok_text(out).with_details(
        &ToolResultDetails::ReadFile {
            path: rel.to_string(),
            offset,
            lines_returned: collected.len(),
            total_lines: None,
            truncated: has_more || clipped_lines > 0,
            outline: false,
            streamed: true,
            file_bytes: Some(file_bytes),
        },
    ))
}

#[derive(Clone, Copy)]
enum OutlineLang {
    Python,
    Rust,
    JsTs,
    Go,
    Markdown,
    Generic,
}

fn detect_outline_lang(path: &Path) -> OutlineLang {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("py" | "pyi") => OutlineLang::Python,
        Some("rs") => OutlineLang::Rust,
        Some("js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs") => OutlineLang::JsTs,
        Some("go") => OutlineLang::Go,
        Some("md" | "markdown") => OutlineLang::Markdown,
        _ => OutlineLang::Generic,
    }
}

fn count_triple_quote_delim(line: &str, delim: &str) -> usize {
    let mut count = 0usize;
    let mut rest = line;
    while let Some(pos) = rest.find(delim) {
        count += 1;
        rest = &rest[pos + delim.len()..];
    }
    count
}

fn is_rust_symbol_line(trimmed: &str) -> bool {
    if trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('*') {
        return false;
    }
    let mut rest = trimmed;
    if let Some(after_pub) = rest.strip_prefix("pub") {
        if after_pub.starts_with('(') {
            if let Some(end) = after_pub.find(')') {
                rest = after_pub[end + 1..].trim_start();
            }
        } else if after_pub.starts_with(char::is_whitespace) {
            rest = after_pub.trim_start();
        }
    }
    for kw in ["async ", "unsafe ", "const ", "default "] {
        if let Some(next) = rest.strip_prefix(kw) {
            rest = next.trim_start();
        }
    }
    if let Some(after_extern) = rest.strip_prefix("extern ") {
        let after_extern = after_extern.trim_start();
        if let Some(after_quote) = after_extern.strip_prefix('"') {
            if let Some(end_q) = after_quote.find('"') {
                rest = after_quote[end_q + 1..].trim_start();
            }
        } else {
            rest = after_extern;
        }
    }
    [
        "fn ",
        "struct ",
        "enum ",
        "trait ",
        "impl ",
        "impl<",
        "mod ",
        "type ",
        "macro_rules!",
    ]
    .iter()
    .any(|prefix| rest.starts_with(prefix))
}

fn is_jsts_symbol_line(raw: &str, trimmed: &str) -> bool {
    if trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('*') {
        return false;
    }
    let mut rest = trimmed;
    for kw in ["export ", "default ", "declare ", "abstract ", "async "] {
        if let Some(next) = rest.strip_prefix(kw) {
            rest = next.trim_start();
        }
    }
    if [
        "function ",
        "function*",
        "class ",
        "interface ",
        "type ",
        "enum ",
    ]
    .iter()
    .any(|prefix| rest.starts_with(prefix))
    {
        return true;
    }
    let indent_zero = raw.len() == trimmed.len();
    if indent_zero
        && (rest.starts_with("const ") || rest.starts_with("let ") || rest.starts_with("var "))
    {
        return rest.contains("=>") || rest.contains("= function");
    }
    false
}

fn is_go_symbol_line(trimmed: &str) -> bool {
    if trimmed.starts_with("//") || trimmed.starts_with("/*") {
        return false;
    }
    trimmed.starts_with("func ") || trimmed.starts_with("type ")
}

fn is_markdown_heading(trimmed: &str) -> bool {
    let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
    (1..=6).contains(&hashes) && trimmed.as_bytes().get(hashes) == Some(&b' ')
}

fn is_generic_symbol_line(raw: &str, trimmed: &str) -> bool {
    if raw.len() != trimmed.len() {
        return false;
    }
    [
        "class ",
        "def ",
        "async def ",
        "fn ",
        "pub fn ",
        "struct ",
        "enum ",
        "trait ",
        "impl ",
        "func ",
        "function ",
        "interface ",
    ]
    .iter()
    .any(|prefix| trimmed.starts_with(prefix))
}

fn render_file_outline(
    rel: &str,
    path: &Path,
    lines: &[&str],
    offset: usize,
    limit: usize,
) -> ToolExecutionOutput {
    let total = lines.len();
    let lang = detect_outline_lang(path);
    let mut symbols: Vec<(usize, &str)> = Vec::new();
    let mut py_triple_delim: Option<&'static str> = None;

    for (idx, &raw) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw.trim_start();
        if trimmed.is_empty() {
            continue;
        }
        let matched = match lang {
            OutlineLang::Python => {
                if let Some(delim) = py_triple_delim {
                    if count_triple_quote_delim(raw, delim) % 2 == 1 {
                        py_triple_delim = None;
                    }
                    false
                } else {
                    let is_def = trimmed.starts_with("class ")
                        || trimmed.starts_with("def ")
                        || trimmed.starts_with("async def ");
                    let dq = count_triple_quote_delim(raw, "\"\"\"");
                    let sq = count_triple_quote_delim(raw, "'''");
                    if dq % 2 == 1 {
                        py_triple_delim = Some("\"\"\"");
                    } else if sq % 2 == 1 {
                        py_triple_delim = Some("'''");
                    }
                    is_def
                }
            }
            OutlineLang::Rust => is_rust_symbol_line(trimmed),
            OutlineLang::JsTs => is_jsts_symbol_line(raw, trimmed),
            OutlineLang::Go => is_go_symbol_line(trimmed),
            OutlineLang::Markdown => is_markdown_heading(trimmed),
            OutlineLang::Generic => is_generic_symbol_line(raw, trimmed),
        };
        if matched {
            symbols.push((line_no, raw.trim_end()));
        }
    }

    if symbols.is_empty() {
        return ToolExecutionOutput::ok_text(format!(
            "[outline: {rel} | {total} lines | 0 symbols matched; call read_file without outline]"
        ));
    }

    let total_syms = symbols.len();
    let start_pos = symbols.partition_point(|(ln, _)| *ln < offset);
    if start_pos >= total_syms {
        return ToolExecutionOutput::ok_text(format!(
            "[outline: {rel} | {total} lines | 0 of {total_syms} symbol(s) from line {offset}]"
        ));
    }

    let mut shown: Vec<(usize, &str)> = Vec::new();
    let mut bytes = 0usize;
    for &(ln, text) in symbols[start_pos..].iter().take(limit) {
        let entry_len = text.len().min(160) + 12;
        if bytes.saturating_add(entry_len) > DEFAULT_READ_WINDOW_BYTES && !shown.is_empty() {
            break;
        }
        bytes = bytes.saturating_add(entry_len);
        shown.push((ln, text));
    }

    let mut out = format!(
        "[outline: {rel} | {total} lines | {} of {total_syms} symbol(s) from line {offset}]\n",
        shown.len()
    );
    for (ln, text) in &shown {
        out.push_str(&format!("{ln}: {}\n", truncate_line(text, 160)));
    }
    let next_idx = start_pos + shown.len();
    if next_idx < total_syms {
        let next_ln = symbols[next_idx].0;
        out.push_str(&format!(
            "[... {} more symbol(s); pass offset={next_ln} with outline=true to continue]",
            total_syms - next_idx
        ));
    }
    ToolExecutionOutput::ok_text(out)
}

/// Load a bounded regular image file (PNG, JPEG, GIF, or WebP) into an [`ImageContent`] block.
pub fn load_image_from_path(path: &Path, max_bytes: usize) -> Result<ImageContent, String> {
    let (_meta, bytes) = read_regular_file_bounded(path, max_bytes).map_err(|err| match err {
        ReadBoundedError::NotRegularFile => {
            format!("`{}` is not a regular file", path.display())
        }
        ReadBoundedError::TooLarge { len, limit } => format!(
            "image `{}` is {len} bytes, exceeding max_bytes ({limit})",
            path.display()
        ),
        ReadBoundedError::Io(e) => format!("failed to read `{}`: {e}", path.display()),
    })?;
    let mime = detect_image_mime(&bytes).ok_or_else(|| {
        format!(
            "`{}` is not a supported image (expected PNG, JPEG, GIF, or WebP)",
            path.display()
        )
    })?;
    Ok(ImageContent {
        data: encode_base64(&bytes),
        mime_type: mime.to_string(),
        is_url: false,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadImageArgs {
    path: String,
}

pub(crate) fn exec_read_image(
    sandbox: &WorkspaceSandbox,
    cfg: &ToolsPluginConfig,
    args: Value,
) -> ToolExecutionOutput {
    let parsed: ReadImageArgs = match serde_json::from_value(args) {
        Ok(a) => a,
        Err(e) => {
            return ToolExecutionOutput::invalid_args_text(format!("invalid read_image args: {e}"));
        }
    };
    let canonical = match sandbox.resolve_existing_for_read(&parsed.path) {
        Ok(p) => p,
        Err(e) => return ToolExecutionOutput::err_text(e.to_string()),
    };
    let display = sandbox.display_rel(&canonical);
    let (_meta, bytes) = match read_regular_file_bounded(&canonical, cfg.max_file_bytes) {
        Ok(v) => v,
        Err(ReadBoundedError::NotRegularFile) => {
            return ToolExecutionOutput::err_text(format!("`{display}` is not a regular file"));
        }
        Err(ReadBoundedError::TooLarge { len, limit }) => {
            return ToolExecutionOutput::err_text(format!(
                "image `{display}` is {len} bytes, exceeding max_file_bytes ({limit})"
            ));
        }
        Err(ReadBoundedError::Io(e)) => {
            return ToolExecutionOutput::err_text(format!("failed to read `{display}`: {e}"));
        }
    };
    let Some(mime) = detect_image_mime(&bytes) else {
        return ToolExecutionOutput::err_text(format!(
            "`{display}` is not a supported image (expected PNG, JPEG, GIF, or WebP)"
        ));
    };
    let byte_len = bytes.len();
    let mut out = ToolExecutionOutput::new(
        vec![
            UserContent::text(format!("Loaded image {display} ({mime}, {byte_len} bytes)")),
            UserContent::Image(ImageContent {
                data: encode_base64(&bytes),
                mime_type: mime.to_string(),
                is_url: false,
            }),
        ],
        false,
    );
    out.metadata = Some(json!({ "mime_type": mime, "bytes": byte_len }));
    out
}

pub(crate) fn list_dir_spec() -> ToolSpec {
    ToolSpec::read_only_parallel(ToolDefinition {
        name: "list_dir".to_string(),
        description: "List workspace directory entries (honors .gitignore).".to_string(),
        parameters: json!({
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Workspace dir (default: '.')."
                },
                "max_depth": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 4,
                    "description": "Depth (1..=4, default: 1)."
                },
                "max_entries": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 500,
                    "description": "Max entries (1..=500)."
                },
                "include_hidden": {
                    "type": "boolean",
                    "description": "Include dotfiles."
                }
            },
            "additionalProperties": false
        }),
        strict: None,
    })
    .with_source("builtin")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListDirArgs {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    max_depth: Option<usize>,
    #[serde(default)]
    max_entries: Option<usize>,
    #[serde(default)]
    include_hidden: bool,
}

pub(crate) fn exec_list_dir(
    sandbox: &WorkspaceSandbox,
    cfg: &ToolsPluginConfig,
    args: Value,
    cancel: &CancelToken,
) -> ToolExecOutcome {
    if cancel.is_cancelled() {
        return ToolExecOutcome::Cancelled {
            certainty: "not_executed",
            message: "list_dir cancelled".to_string(),
        };
    }
    let parsed: ListDirArgs = match serde_json::from_value(args) {
        Ok(a) => a,
        Err(e) => {
            return ToolExecOutcome::Completed(ToolExecutionOutput::invalid_args_text(format!(
                "invalid list_dir arguments: {e}"
            )));
        }
    };
    let raw_path = parsed.path.as_deref().unwrap_or(".");
    let start_dir = match sandbox.resolve_existing_for_read(raw_path) {
        Ok(p) => p,
        Err(e) => return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(e.to_string())),
    };
    if !start_dir.is_dir() {
        let rel = sandbox.display_rel(&start_dir);
        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
            "`{rel}` is not a directory"
        )));
    }
    let max_depth = parsed.max_depth.unwrap_or(1).clamp(1, 4);
    let max_entries = parsed.max_entries.unwrap_or(200).clamp(1, 500);
    let ignore_set: HashSet<&str> = cfg.ignore_dirs.iter().map(String::as_str).collect();
    let initial_gitignore = if cfg.respect_gitignore {
        let base_rel = sandbox.rel_to_owning_root(&start_dir);
        super::search::preload_ancestor_gitignore(sandbox, &start_dir)
            .extend_from_dir(&start_dir, &base_rel)
            .into_owned()
    } else {
        GitIgnoreStack::default()
    };

    let list_ctx = ListDirCtx {
        sandbox,
        ignore_dirs: &ignore_set,
        respect_gitignore: cfg.respect_gitignore,
        include_hidden: parsed.include_hidden,
        max_depth,
        max_entries,
        cancel,
    };
    let mut state = ListDirState {
        visited: HashSet::new(),
        out_lines: Vec::new(),
        truncated: false,
    };
    collect_list_dir_entries(&list_ctx, &start_dir, &initial_gitignore, 0, &mut state);
    let lines = state.out_lines;
    let truncated = state.truncated;
    if cancel.is_cancelled() {
        return ToolExecOutcome::Cancelled {
            certainty: "not_executed",
            message: "list_dir cancelled".to_string(),
        };
    }
    let rel = sandbox.display_rel(&start_dir);
    let header = if rel.is_empty() { ".".to_string() } else { rel };
    if lines.is_empty() {
        return ToolExecOutcome::Completed(
            ToolExecutionOutput::ok_text(format!("[{header}: empty directory]")).with_details(
                &ToolResultDetails::ListDir {
                    path: header,
                    entries_returned: 0,
                    truncated: false,
                },
            ),
        );
    }
    let count = lines.len();
    let mut out = format!("[{header}]\n{}", lines.join("\n"));
    if truncated {
        out.push_str(&format!("\n[truncated at max_entries={max_entries}]"));
    }
    ToolExecOutcome::Completed(ToolExecutionOutput::ok_text(out).with_details(
        &ToolResultDetails::ListDir {
            path: header,
            entries_returned: count,
            truncated,
        },
    ))
}

struct ListDirCtx<'a> {
    sandbox: &'a WorkspaceSandbox,
    ignore_dirs: &'a HashSet<&'a str>,
    respect_gitignore: bool,
    include_hidden: bool,
    max_depth: usize,
    max_entries: usize,
    cancel: &'a CancelToken,
}

struct ListDirState {
    visited: HashSet<PathBuf>,
    out_lines: Vec<String>,
    truncated: bool,
}

fn collect_list_dir_entries(
    ctx: &ListDirCtx<'_>,
    dir: &Path,
    parent_gitignore: &GitIgnoreStack,
    depth: usize,
    state: &mut ListDirState,
) {
    let ListDirCtx {
        sandbox,
        ignore_dirs,
        respect_gitignore,
        include_hidden,
        max_depth,
        max_entries,
        cancel,
    } = *ctx;
    if cancel.is_cancelled() || depth >= max_depth || state.truncated {
        return;
    }
    if !state.visited.insert(dir.to_path_buf()) {
        return;
    }
    let dir_gitignore: std::borrow::Cow<'_, GitIgnoreStack> = if respect_gitignore && depth > 0 {
        let base_rel = sandbox.rel_to_owning_root(dir);
        parent_gitignore.extend_from_dir(dir, &base_rel)
    } else {
        std::borrow::Cow::Borrowed(parent_gitignore)
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|d| d.path())).collect();
    children.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    let indent = "  ".repeat(depth);
    for child in children {
        if cancel.is_cancelled() {
            return;
        }
        let Some(name) = child.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !include_hidden && name.starts_with('.') {
            continue;
        }
        let Ok(canon_child) = crate::sandbox::canonicalize(&child) else {
            continue;
        };
        if !sandbox.is_readable_canonical(&canon_child) {
            continue;
        }
        let raw_rel = sandbox.rel_to_owning_root(&child);
        let child_rel = sandbox.rel_to_owning_root(&canon_child);
        if sandbox.is_sensitive_rel(&raw_rel) || sandbox.is_sensitive_canonical(&canon_child) {
            continue;
        }
        let is_dir = canon_child.is_dir();
        if is_dir && ignore_dirs.contains(name) {
            continue;
        }
        if respect_gitignore
            && (dir_gitignore.is_ignored(&raw_rel, is_dir)
                || dir_gitignore.is_ignored(&child_rel, is_dir))
        {
            continue;
        }
        if state.out_lines.len() >= max_entries {
            state.truncated = true;
            return;
        }
        if is_dir {
            state.out_lines.push(format!("{indent}{name}/"));
            collect_list_dir_entries(ctx, &canon_child, dir_gitignore.as_ref(), depth + 1, state);
        } else if let Ok(meta) = std::fs::metadata(&canon_child) {
            state
                .out_lines
                .push(format!("{indent}{name} ({} bytes)", meta.len()));
        }
    }
}

#[cfg(test)]
mod tests;
