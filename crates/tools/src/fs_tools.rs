//! Workspace-confined filesystem tools: `read_file`, `edit_file`, and `search_files`.
//!
//! Hardening invariants:
//! - `read_file` strips leading UTF-8 BOM for display and records a `(len, mtime, content_hash)`
//!   fingerprint in [`ReadLedger`];
//! - `edit_file` enforces read-before-edit & external-modification conflict checks (for existing
//!   files when `require_read_before_edit` is enabled), preserves original UTF-8 BOM and CRLF/LF
//!   line endings across edits, and commits atomically via unique sibling temp file + `sync_data`
//!   + atomic replace (`MoveFileExW` on Windows, `rename` on Unix);
//! - `search_files` honors workspace `.gitignore` rules (including negation `!` and `**` globs)
//!   when `respect_gitignore` is enabled.

use crate::config::ToolsPluginConfig;
use crate::gitignore::{glob_segment_match, GitIgnoreStack};
use crate::sandbox::WorkspaceSandbox;
use cordis::core::CancelToken;
use elfin_ir::{ImageContent, ToolDefinition, ToolExecutionOutput, ToolSpec, UserContent};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::SystemTime;

const BINARY_PROBE_BYTES: usize = 8192;
const MAX_READ_LEDGER_ENTRIES: usize = 4096;
/// Default `read_file` page size in lines when the caller omits `limit`. Paging a medium file in at
/// most a couple of calls keeps within-turn context/tool-output budgets predictable.
const DEFAULT_READ_WINDOW_LINES: usize = 400;
/// Soft per-call byte ceiling for a single `read_file` page (the model pages on via `offset`).
const DEFAULT_READ_WINDOW_BYTES: usize = 24 * 1024;
/// Longest single source line rendered by `read_file` / `search_files` (minified files, lockfiles).
const MAX_READ_LINE_BYTES: usize = 2000;
static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileReadStamp {
    pub len: u64,
    pub modified: Option<SystemTime>,
    pub content_hash: u64,
}

#[derive(Debug, Clone)]
struct ReadLedgerEntry {
    stamp: FileReadStamp,
    seq: u64,
}

/// Tracks files read or created within a [`crate::ToolsService`] instance so `edit_file` can
/// enforce read-before-edit and detect concurrent external modifications.
#[derive(Debug, Default)]
pub(crate) struct ReadLedger {
    state: Mutex<(u64, HashMap<PathBuf, ReadLedgerEntry>)>,
}

impl ReadLedger {
    pub(crate) fn record(&self, canonical_path: PathBuf, meta: &std::fs::Metadata, bytes: &[u8]) {
        let stamp = FileReadStamp {
            len: meta.len(),
            modified: meta.modified().ok(),
            content_hash: fnv1a64(bytes),
        };
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (next_seq, entries) = &mut *guard;
        *next_seq = next_seq.wrapping_add(1);
        let seq = *next_seq;
        if entries.len() >= MAX_READ_LEDGER_ENTRIES && !entries.contains_key(&canonical_path) {
            if let Some(oldest_key) = entries
                .iter()
                .min_by_key(|(_, entry)| entry.seq)
                .map(|(path, _)| path.clone())
            {
                entries.remove(&oldest_key);
            }
        }
        entries.insert(canonical_path, ReadLedgerEntry { stamp, seq });
    }

    pub(crate) fn get(&self, canonical_path: &Path) -> Option<FileReadStamp> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .1
            .get(canonical_path)
            .map(|entry| entry.stamp.clone())
    }

    pub(crate) fn remove(&self, canonical_path: &Path) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .1
            .remove(canonical_path);
    }
}

enum ReadBoundedError {
    NotRegularFile,
    TooLarge { len: u64, limit: usize },
    Io(std::io::Error),
}

fn read_regular_file_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<(std::fs::Metadata, Vec<u8>), ReadBoundedError> {
    use std::io::Read;

    let mut file = std::fs::File::open(path).map_err(ReadBoundedError::Io)?;
    let meta = file.metadata().map_err(ReadBoundedError::Io)?;
    if !meta.is_file() {
        return Err(ReadBoundedError::NotRegularFile);
    }
    if meta.len() > max_bytes as u64 {
        return Err(ReadBoundedError::TooLarge {
            len: meta.len(),
            limit: max_bytes,
        });
    }
    let cap = (meta.len() as usize).min(max_bytes).min(64 * 1024);
    let mut buf = Vec::with_capacity(cap);
    std::io::Read::by_ref(&mut file)
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(ReadBoundedError::Io)?;
    if buf.len() > max_bytes {
        return Err(ReadBoundedError::TooLarge {
            len: buf.len() as u64,
            limit: max_bytes,
        });
    }
    Ok((meta, buf))
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

pub(crate) fn read_file_spec() -> ToolSpec {
    ToolSpec::read_only_parallel(ToolDefinition {
        name: "read_file".to_string(),
        description: "Read UTF-8 text from a file inside the workspace with optional 1-based line offset and line limit.".to_string(),
        parameters: json!({
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative or absolute path inside the workspace."
                },
                "offset": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "1-based starting line number (default: 1)."
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Maximum number of lines to read (default: 400, capped by config; a page is also bounded to ~24KB so use offset to page on)."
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
}

pub(crate) fn edit_file_spec() -> ToolSpec {
    ToolSpec::serial(ToolDefinition {
        name: "edit_file".to_string(),
        description: "Replace exact text in a workspace file (preserves BOM/CRLF), apply atomic multi-hunk edits, overwrite, or create a file.".to_string(),
        parameters: json!({
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Workspace file path."
                },
                "old_text": {
                    "type": "string",
                    "description": "Exact text to replace (unique unless replace_all)."
                },
                "new_text": {
                    "type": "string",
                    "description": "Replacement or full file text."
                },
                "edits": {
                    "type": "array",
                    "description": "Atomic sequential [{old_text, new_text, replace_all?}] hunks.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "old_text": {
                                "type": "string",
                                "description": "Exact text to replace."
                            },
                            "new_text": {
                                "type": "string",
                                "description": "Replacement text."
                            },
                            "replace_all": {
                                "type": "boolean",
                                "description": "Replace all matches."
                            }
                        },
                        "required": ["old_text", "new_text"],
                        "additionalProperties": false
                    }
                },
                "replace_all": {
                    "type": "boolean",
                    "description": "Replace all matches (default: false)."
                },
                "create_if_missing": {
                    "type": "boolean",
                    "description": "Create file if missing (default: false)."
                },
                "overwrite": {
                    "type": "boolean",
                    "description": "Replace full existing file with new_text (default: false)."
                }
            },
            "required": ["path"],
            "additionalProperties": false
        }),
        strict: None,
    })
}

pub(crate) fn read_image_spec() -> ToolSpec {
    ToolSpec::read_only_parallel(ToolDefinition {
        name: "read_image".to_string(),
        description: "Load a workspace image file (PNG, JPEG, GIF, or WebP) as a base64 multimodal content block.".to_string(),
        parameters: json!({
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative or absolute path inside the workspace."
                }
            },
            "required": ["path"],
            "additionalProperties": false
        }),
        strict: None,
    })
}

pub(crate) fn search_files_spec() -> ToolSpec {
    ToolSpec::read_only_parallel(ToolDefinition {
        name: "search_files".to_string(),
        description: "List files or search UTF-8 text in workspace (honors .gitignore)."
            .to_string(),
        parameters: json!({
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Substring to match; omit to list files."
                },
                "path": {
                    "type": "string",
                    "description": "Workspace dir or file (default: '.')."
                },
                "glob": {
                    "type": "string",
                    "description": "Wildcard filter ('*','?'), e.g. '*.rs'."
                },
                "case_sensitive": {
                    "type": "boolean",
                    "description": "Case-sensitive match (default: true)."
                },
                "max_results": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Max hits or paths."
                },
                "context_lines": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 5,
                    "description": "Surrounding context lines (0..=5)."
                }
            },
            "additionalProperties": false
        }),
        strict: None,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadFileArgs {
    path: String,
    #[serde(default)]
    offset: Option<usize>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    outline: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EditHunk {
    old_text: String,
    new_text: String,
    #[serde(default)]
    replace_all: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EditFileArgs {
    path: String,
    #[serde(default)]
    old_text: Option<String>,
    #[serde(default)]
    new_text: Option<String>,
    #[serde(default)]
    edits: Option<Vec<EditHunk>>,
    #[serde(default)]
    replace_all: bool,
    #[serde(default)]
    create_if_missing: bool,
    #[serde(default)]
    overwrite: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SearchFilesArgs {
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    glob: Option<String>,
    #[serde(default = "default_true")]
    case_sensitive: bool,
    #[serde(default)]
    max_results: Option<usize>,
    #[serde(default)]
    context_lines: usize,
}

fn default_true() -> bool {
    true
}

pub(crate) fn exec_read_file(
    sandbox: &WorkspaceSandbox,
    cfg: &ToolsPluginConfig,
    read_ledger: &ReadLedger,
    args: Value,
) -> ToolExecutionOutput {
    let parsed: ReadFileArgs = match serde_json::from_value(args) {
        Ok(a) => a,
        Err(e) => {
            return ToolExecutionOutput::err_text(format!("invalid read_file arguments: {e}"))
        }
    };
    let path = match sandbox.resolve_existing(&parsed.path) {
        Ok(p) => p,
        Err(e) => return ToolExecutionOutput::err_text(e.to_string()),
    };
    if path.is_dir() {
        return ToolExecutionOutput::err_text(format!(
            "`{}` is a directory; use `search_files` to inspect directory contents",
            sandbox.display_rel(&path)
        ));
    }
    let (meta, bytes) = match read_regular_file_bounded(&path, cfg.max_file_bytes) {
        Ok(res) => res,
        Err(ReadBoundedError::NotRegularFile) => {
            return ToolExecutionOutput::err_text(format!(
                "`{}` is not a regular file",
                sandbox.display_rel(&path)
            ));
        }
        Err(ReadBoundedError::TooLarge { len, limit }) => {
            return ToolExecutionOutput::err_text(format!(
                "file `{}` is {len} bytes, exceeding max_file_bytes ({limit})",
                sandbox.display_rel(&path)
            ));
        }
        Err(ReadBoundedError::Io(e)) => {
            return ToolExecutionOutput::err_text(format!("failed to read file: {e}"));
        }
    };
    if is_binary_bytes(&bytes) {
        return ToolExecutionOutput::err_text(format!(
            "file `{}` appears to be binary (contains NUL byte) and cannot be read as UTF-8 text",
            sandbox.display_rel(&path)
        ));
    }
    let text = match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => {
            return ToolExecutionOutput::err_text(format!(
                "file `{}` is not valid UTF-8 text",
                sandbox.display_rel(&path)
            ));
        }
    };

    let (has_bom, body) = match text.strip_prefix('\u{feff}') {
        Some(stripped) => (true, stripped),
        None => (false, text.as_str()),
    };
    let has_crlf = body.contains("\r\n");

    let rel = sandbox.display_rel(&path);
    let lines: Vec<&str> = body.lines().collect();

    let offset = parsed.offset.unwrap_or(1).max(1);
    let limit = parsed
        .limit
        .unwrap_or(DEFAULT_READ_WINDOW_LINES)
        .clamp(1, cfg.max_read_lines.max(1));

    if parsed.outline {
        if lines.is_empty() {
            return ToolExecutionOutput::ok_text(format!("[outline: {rel} | empty (0 lines)]"));
        }
        if offset > lines.len() {
            return ToolExecutionOutput::err_text(format!(
                "offset {offset} exceeds total line count ({}) of `{rel}`",
                lines.len()
            ));
        }
        return render_file_outline(&rel, &path, &lines, offset, limit);
    }

    read_ledger.record(path.clone(), &meta, text.as_bytes());

    if lines.is_empty() {
        let bom_tag = if has_bom { " | BOM" } else { "" };
        return ToolExecutionOutput::ok_text(format!("[file: {rel} | empty (0 lines){bom_tag}]"));
    }

    let total = lines.len();
    if offset > total {
        return ToolExecutionOutput::err_text(format!(
            "offset {offset} exceeds total line count ({total}) of `{rel}`"
        ));
    }

    let start_idx = offset - 1;
    let mut end_idx = start_idx.saturating_add(limit).min(total);
    // Keep a single page compact in bytes so one read cannot consume the whole turn tool-output
    // budget; the model can always page on with `offset`. Only shrink when the page is oversized.
    let mut page_bytes = 0usize;
    for (i, line) in lines[start_idx..end_idx].iter().enumerate() {
        page_bytes = page_bytes.saturating_add(line.len().min(MAX_READ_LINE_BYTES) + 8);
        if page_bytes > DEFAULT_READ_WINDOW_BYTES && i > 0 {
            end_idx = start_idx + i;
            break;
        }
    }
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
    for (idx, line) in lines[start_idx..end_idx].iter().enumerate() {
        out.push_str(&format!(
            "{}: {}\n",
            offset + idx,
            truncate_line(line, MAX_READ_LINE_BYTES)
        ));
    }
    if end_idx < total {
        out.push_str(&format!(
            "[... {} more line(s); pass offset={} to continue]",
            total - end_idx,
            end_idx + 1
        ));
    }
    ToolExecutionOutput::ok_text(out)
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

pub(crate) fn exec_edit_file(
    sandbox: &WorkspaceSandbox,
    cfg: &ToolsPluginConfig,
    read_ledger: &ReadLedger,
    args: Value,
    cancel: &CancelToken,
) -> crate::error::ToolExecOutcome {
    match exec_edit_file_inner(sandbox, cfg, read_ledger, args, cancel) {
        Ok(out) => crate::error::ToolExecOutcome::Completed(out),
        Err(message) => crate::error::ToolExecOutcome::Cancelled {
            certainty: "not_executed",
            message,
        },
    }
}

fn exec_edit_file_inner(
    sandbox: &WorkspaceSandbox,
    cfg: &ToolsPluginConfig,
    read_ledger: &ReadLedger,
    args: Value,
    cancel: &CancelToken,
) -> Result<ToolExecutionOutput, String> {
    if !cfg.enable_write {
        return Ok(ToolExecutionOutput::err_text(
            "edit_file is disabled by workspace configuration",
        ));
    }
    if cancel.is_cancelled() {
        return Err("edit_file cancelled".to_string());
    }
    let parsed: EditFileArgs = match serde_json::from_value(args) {
        Ok(a) => a,
        Err(e) => {
            return Ok(ToolExecutionOutput::err_text(format!(
                "invalid edit_file arguments: {e}"
            )));
        }
    };
    if let Some(hunks) = parsed.edits.as_ref() {
        if hunks.is_empty() {
            return Ok(ToolExecutionOutput::err_text(
                "edits must be non-empty when provided",
            ));
        }
        if parsed.old_text.is_some()
            || parsed.new_text.is_some()
            || parsed.replace_all
            || parsed.create_if_missing
            || parsed.overwrite
        {
            return Ok(ToolExecutionOutput::err_text(
                "cannot combine `edits` with `old_text`, `new_text`, `replace_all`, `create_if_missing`, or `overwrite`",
            ));
        }
    } else if parsed.new_text.is_none() {
        return Ok(ToolExecutionOutput::err_text(
            "missing required field `new_text` (or provide `edits`)",
        ));
    }

    let target = match sandbox.resolve_for_write(&parsed.path) {
        Ok(p) => p,
        Err(e) => return Ok(ToolExecutionOutput::err_text(e.to_string())),
    };
    let rel = sandbox.display_rel(&target);

    if !target.exists() {
        read_ledger.remove(&target);
        if !parsed.create_if_missing {
            return Ok(ToolExecutionOutput::err_text(format!(
                "file `{rel}` does not exist (pass create_if_missing: true to create a new file)"
            )));
        }
        if parsed.old_text.as_deref().is_some_and(|s| !s.is_empty()) {
            return Ok(ToolExecutionOutput::err_text(
                "cannot specify non-empty old_text when creating a new file",
            ));
        }
        let new_text = parsed.new_text.as_deref().unwrap_or("");
        if new_text.len() > cfg.max_file_bytes {
            return Ok(ToolExecutionOutput::err_text(format!(
                "new file `{rel}` content is {} bytes, exceeding max_file_bytes ({})",
                new_text.len(),
                cfg.max_file_bytes
            )));
        }
        if cancel.is_cancelled() {
            return Err("edit_file cancelled".to_string());
        }
        if let Some(parent) = target.parent() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                return Ok(ToolExecutionOutput::err_text(format!(
                    "failed to create parent directory for `{rel}`: {e}"
                )));
            }
        }
        if let Err(e) = atomic_write_file(&target, new_text.as_bytes()) {
            return Ok(ToolExecutionOutput::err_text(format!(
                "failed to create `{rel}`: {e}"
            )));
        }
        if let Ok(meta) = std::fs::metadata(&target) {
            let canon = std::fs::canonicalize(&target).unwrap_or_else(|_| target.clone());
            read_ledger.record(canon, &meta, new_text.as_bytes());
        }
        let line_count = new_text.lines().count();
        return Ok(ToolExecutionOutput::ok_text(format!(
            "[created: {rel} ({} bytes, {line_count} lines)]",
            new_text.len()
        )));
    }

    if target.is_dir() {
        return Ok(ToolExecutionOutput::err_text(format!(
            "cannot edit directory `{rel}`"
        )));
    }

    let (meta, raw_bytes) = match read_regular_file_bounded(&target, cfg.max_file_bytes) {
        Ok(res) => res,
        Err(ReadBoundedError::NotRegularFile) => {
            return Ok(ToolExecutionOutput::err_text(format!(
                "`{rel}` is not a regular file"
            )));
        }
        Err(ReadBoundedError::TooLarge { len, limit }) => {
            return Ok(ToolExecutionOutput::err_text(format!(
                "file `{rel}` is {len} bytes, exceeding max_file_bytes ({limit})"
            )));
        }
        Err(ReadBoundedError::Io(e)) => {
            return Ok(ToolExecutionOutput::err_text(format!(
                "failed to read `{rel}`: {e}"
            )));
        }
    };

    if cfg.require_read_before_edit {
        let Some(stamp) = read_ledger.get(&target) else {
            return Ok(ToolExecutionOutput::err_text(format!(
                "file `{rel}` has not been read yet; call read_file on `{rel}` before editing"
            )));
        };
        if stamp.len != meta.len() || stamp.modified != meta.modified().ok() {
            return Ok(ToolExecutionOutput::err_text(format!(
                "file `{rel}` was modified externally since it was last read (mtime/size conflict); call read_file again before editing"
            )));
        }
        if stamp.content_hash != fnv1a64(&raw_bytes) {
            return Ok(ToolExecutionOutput::err_text(format!(
                "file `{rel}` was modified externally since it was last read (content conflict); call read_file again before editing"
            )));
        }
    }
    if is_binary_bytes(&raw_bytes) {
        return Ok(ToolExecutionOutput::err_text(format!(
            "file `{rel}` appears to be binary and cannot be edited as UTF-8 text"
        )));
    }
    let existing_raw = match String::from_utf8(raw_bytes) {
        Ok(s) => s,
        Err(_) => {
            return Ok(ToolExecutionOutput::err_text(format!(
                "file `{rel}` is not valid UTF-8 text"
            )));
        }
    };

    let (has_bom, body) = match existing_raw.strip_prefix('\u{feff}') {
        Some(stripped) => (true, stripped),
        None => (false, existing_raw.as_str()),
    };
    let use_crlf = body.contains("\r\n");

    let norm_body = normalize_lf(body);
    let old_lines = norm_body.lines().count();

    if parsed.overwrite {
        if parsed.old_text.as_deref().is_some_and(|s| !s.is_empty()) || parsed.replace_all {
            return Ok(ToolExecutionOutput::err_text(
                "cannot specify `old_text` or `replace_all` when `overwrite` is true",
            ));
        }
        let new_text = parsed.new_text.as_deref().unwrap_or("");
        let norm_updated = normalize_lf(new_text);
        if norm_updated.len() > cfg.max_file_bytes {
            return Ok(ToolExecutionOutput::err_text(format!(
                "edited content for `{rel}` would exceed max_file_bytes ({})",
                cfg.max_file_bytes
            )));
        }
        let new_lines = norm_updated.lines().count();
        if let Some(err_out) = finalize_and_write_edit(
            target,
            &rel,
            norm_updated,
            use_crlf,
            has_bom,
            cfg.max_file_bytes,
            read_ledger,
            cancel,
        )? {
            return Ok(err_out);
        }
        return Ok(ToolExecutionOutput::ok_text(format!(
            "[overwrote: {rel} | {old_lines} -> {new_lines} lines]"
        )));
    }

    if let Some(hunks) = parsed.edits {
        let mut working = norm_body;
        let mut total_replaced = 0usize;
        let mut hunk_ranges: Vec<String> = Vec::with_capacity(hunks.len());
        let total_hunks = hunks.len();
        for (idx, hunk) in hunks.into_iter().enumerate() {
            if hunk.old_text.is_empty() {
                return Ok(ToolExecutionOutput::err_text(format!(
                    "[hunk {}/{} failed; no changes written to `{rel}`] old_text must be non-empty",
                    idx + 1,
                    total_hunks
                )));
            }
            let norm_old = normalize_lf(&hunk.old_text);
            let norm_new = normalize_lf(&hunk.new_text);
            let matches = working.matches(&norm_old).count();
            if matches == 0 {
                return Ok(ToolExecutionOutput::err_text(format!(
                    "[hunk {}/{} failed; no changes written to `{rel}`]\n{}",
                    idx + 1,
                    total_hunks,
                    explain_old_text_mismatch(&rel, &working, &norm_old)
                )));
            }
            if matches > 1 && !hunk.replace_all {
                return Ok(ToolExecutionOutput::err_text(format!(
                    "[hunk {}/{} failed; no changes written to `{rel}`]\n{}",
                    idx + 1,
                    total_hunks,
                    format_ambiguous_match(&rel, &working, &norm_old, matches)
                )));
            }
            let replaced_count = if hunk.replace_all { matches } else { 1 };
            if !within_max_file_bytes(
                working.len(),
                norm_old.len(),
                norm_new.len(),
                replaced_count,
                cfg.max_file_bytes,
            ) {
                return Ok(ToolExecutionOutput::err_text(format!(
                    "edited content for `{rel}` would exceed max_file_bytes ({})",
                    cfg.max_file_bytes
                )));
            }
            if let Some((start_l, end_l)) = matched_line_range(&working, &norm_old, &norm_new) {
                hunk_ranges.push(format!("L{start_l}-{end_l}"));
            }
            working = if hunk.replace_all {
                working.replace(&norm_old, &norm_new)
            } else {
                working.replacen(&norm_old, &norm_new, 1)
            };
            total_replaced += matches;
        }
        let new_lines = working.lines().count();
        if let Some(err_out) = finalize_and_write_edit(
            target,
            &rel,
            working,
            use_crlf,
            has_bom,
            cfg.max_file_bytes,
            read_ledger,
            cancel,
        )? {
            return Ok(err_out);
        }
        let range_note = if hunk_ranges.is_empty() {
            String::new()
        } else {
            format!(" ({})", hunk_ranges.join(", "))
        };
        return Ok(ToolExecutionOutput::ok_text(format!(
            "[edited: {rel} | applied {total_hunks} hunk(s), replaced {total_replaced} occurrence(s), {old_lines} -> {new_lines} lines{range_note}]"
        )));
    }

    let old_text = match parsed.old_text.as_deref() {
        Some(s) if !s.is_empty() => s,
        _ => {
            return Ok(ToolExecutionOutput::err_text(
                "old_text must be non-empty when editing an existing file",
            ));
        }
    };
    let new_text = parsed.new_text.as_deref().unwrap_or("");
    let norm_old = normalize_lf(old_text);
    let norm_new = normalize_lf(new_text);

    let matches = norm_body.matches(&norm_old).count();
    if matches == 0 {
        return Ok(ToolExecutionOutput::err_text(explain_old_text_mismatch(
            &rel, &norm_body, &norm_old,
        )));
    }
    if matches > 1 && !parsed.replace_all {
        return Ok(ToolExecutionOutput::err_text(format_ambiguous_match(
            &rel, &norm_body, &norm_old, matches,
        )));
    }

    let replaced_count = if parsed.replace_all { matches } else { 1 };
    if !within_max_file_bytes(
        norm_body.len(),
        norm_old.len(),
        norm_new.len(),
        replaced_count,
        cfg.max_file_bytes,
    ) {
        return Ok(ToolExecutionOutput::err_text(format!(
            "edited content for `{rel}` would exceed max_file_bytes ({})",
            cfg.max_file_bytes
        )));
    }

    let range_note = matched_line_range(&norm_body, &norm_old, &norm_new)
        .map(|(s, e)| format!(" (around L{s}-{e})"))
        .unwrap_or_default();
    let norm_updated = if parsed.replace_all {
        norm_body.replace(&norm_old, &norm_new)
    } else {
        norm_body.replacen(&norm_old, &norm_new, 1)
    };
    let new_lines = norm_updated.lines().count();

    if let Some(err_out) = finalize_and_write_edit(
        target,
        &rel,
        norm_updated,
        use_crlf,
        has_bom,
        cfg.max_file_bytes,
        read_ledger,
        cancel,
    )? {
        return Ok(err_out);
    }

    Ok(ToolExecutionOutput::ok_text(format!(
        "[edited: {rel} | replaced {matches} occurrence(s), {old_lines} -> {new_lines} lines{range_note}]"
    )))
}

fn within_max_file_bytes(
    body_len: usize,
    old_len: usize,
    new_len: usize,
    replaced_count: usize,
    max_file_bytes: usize,
) -> bool {
    old_len
        .checked_mul(replaced_count)
        .and_then(|removed| body_len.checked_sub(removed))
        .and_then(|rem| {
            new_len
                .checked_mul(replaced_count)
                .and_then(|added| rem.checked_add(added))
        })
        .is_some_and(|len| len <= max_file_bytes)
}

fn matched_line_range(haystack: &str, needle: &str, replacement: &str) -> Option<(usize, usize)> {
    let idx = haystack.find(needle)?;
    let start_line = haystack[..idx].bytes().filter(|&b| b == b'\n').count() + 1;
    let rep_lines = replacement.split('\n').count().max(1);
    let end_line = start_line + rep_lines - 1;
    Some((start_line, end_line))
}

fn format_ambiguous_match(rel: &str, norm_body: &str, norm_old: &str, matches: usize) -> String {
    let mut out = format!(
        "old_text matched {matches} locations in `{rel}`; provide more surrounding context or set replace_all: true"
    );
    for (line_no, first_line) in occurrence_line_numbers(norm_body, norm_old)
        .into_iter()
        .take(8)
    {
        out.push_str(&format!(
            "\n- line {line_no}: {}",
            truncate_line(&first_line, 120)
        ));
    }
    if matches > 8 {
        out.push_str(&format!("\n[... {} more occurrence(s)]", matches - 8));
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn finalize_and_write_edit(
    target: PathBuf,
    rel: &str,
    norm_updated: String,
    use_crlf: bool,
    has_bom: bool,
    max_file_bytes: usize,
    read_ledger: &ReadLedger,
    cancel: &CancelToken,
) -> Result<Option<ToolExecutionOutput>, String> {
    let mut final_text = if use_crlf {
        let lf_count = norm_updated.bytes().filter(|&b| b == b'\n').count();
        if norm_updated.len().saturating_add(lf_count) > max_file_bytes {
            return Ok(Some(ToolExecutionOutput::err_text(format!(
                "edited content for `{rel}` would exceed max_file_bytes ({max_file_bytes})"
            ))));
        }
        norm_updated.replace('\n', "\r\n")
    } else {
        norm_updated
    };
    if has_bom {
        if final_text.len().saturating_add(3) > max_file_bytes {
            return Ok(Some(ToolExecutionOutput::err_text(format!(
                "edited content for `{rel}` would exceed max_file_bytes ({max_file_bytes})"
            ))));
        }
        final_text.insert(0, '\u{feff}');
    }
    if final_text.len() > max_file_bytes {
        return Ok(Some(ToolExecutionOutput::err_text(format!(
            "edited content for `{rel}` is {} bytes, exceeding max_file_bytes ({max_file_bytes})",
            final_text.len()
        ))));
    }
    if cancel.is_cancelled() {
        return Err("edit_file cancelled".to_string());
    }
    if let Err(e) = atomic_write_file(&target, final_text.as_bytes()) {
        return Ok(Some(ToolExecutionOutput::err_text(format!(
            "failed to write `{rel}`: {e}"
        ))));
    }
    if let Ok(new_meta) = std::fs::metadata(&target) {
        read_ledger.record(target, &new_meta, final_text.as_bytes());
    }
    Ok(None)
}

fn normalize_lf(s: &str) -> String {
    if s.contains("\r\n") {
        s.replace("\r\n", "\n")
    } else {
        s.to_string()
    }
}

/// 1-based line numbers (plus the first matched line text) of every occurrence of `needle`.
fn occurrence_line_numbers(haystack: &str, needle: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    if needle.is_empty() {
        return out;
    }
    let mut from = 0usize;
    while let Some(pos) = haystack[from..].find(needle) {
        let abs = from + pos;
        let line_no = haystack[..abs].bytes().filter(|&b| b == b'\n').count() + 1;
        let first_line = haystack[abs..]
            .split('\n')
            .next()
            .unwrap_or_default()
            .to_string();
        out.push((line_no, first_line));
        from = abs + needle.len().max(1);
        if from >= haystack.len() {
            break;
        }
    }
    out
}

/// Normalize a single line for fuzzy comparison: trim and collapse internal whitespace runs.
fn squeeze_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut prev_space = false;
    for ch in line.trim().chars() {
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

/// Build an actionable `old_text not found` diagnostic: point at the closest region in the file and
/// render a unified-ish excerpt so the model can copy the exact text instead of re-reading the file.
fn explain_old_text_mismatch(rel: &str, body: &str, old: &str) -> String {
    let body_lines: Vec<&str> = body.split('\n').collect();
    let total = body_lines.len();

    // Probe lines of `old_text`, preferring non-trivial ones (longest first).
    let mut probes: Vec<(&str, usize)> = old
        .split('\n')
        .enumerate()
        .filter(|(_, l)| l.trim().chars().count() >= 4)
        .map(|(idx, l)| (l, idx))
        .collect();
    probes.sort_by_key(|(l, _)| std::cmp::Reverse(l.trim().len()));

    let mut best: Option<(usize, usize, &str)> = None; // (score, body_line_idx, probe)
    for (probe, _) in probes.iter().take(24) {
        let squeezed_probe = squeeze_line(probe);
        if squeezed_probe.is_empty() {
            continue;
        }
        for (idx, cand) in body_lines.iter().enumerate() {
            let squeezed_cand = squeeze_line(cand);
            if squeezed_cand.is_empty() {
                continue;
            }
            let score = {
                let exact = usize::from(squeezed_cand == squeezed_probe) * 1000;
                let contains = usize::from(
                    squeezed_cand.contains(&squeezed_probe)
                        || squeezed_probe.contains(&squeezed_cand),
                ) * 200;
                exact + contains + squeezed_probe.len().min(120)
            };
            if best.is_none_or(|(prev, _, _)| score > prev) {
                best = Some((score, idx, *probe));
            }
        }
    }

    let mut out = format!(
        "old_text not found in `{rel}` ({total} lines); it must match the file byte-for-byte apart from line endings."
    );
    // Trailing-whitespace / indentation diagnostics for the model's own text.
    let old_lines: Vec<&str> = old.split('\n').collect();
    let has_crlf = old.contains("\r\n");
    if has_crlf {
        out.push_str(
            "\n- your old_text contains CRLF line endings; the file section is normalized to LF",
        );
    }
    let tabs = old_lines.iter().filter(|l| l.starts_with('\t')).count();
    let spaces = old_lines
        .iter()
        .filter(|l| l.starts_with("    ") || l.starts_with("  "))
        .count();
    if tabs > 0 || spaces > 0 {
        out.push_str(&format!(
            "\n- indentation detected in your old_text: {tabs} tab-indented line(s), {spaces} space-indented line(s)"
        ));
    }
    let trailing: Vec<usize> = old_lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.len() != l.trim_end().len())
        .map(|(i, _)| i + 1)
        .take(5)
        .collect();
    if !trailing.is_empty() {
        out.push_str(&format!(
            "\n- trailing whitespace on your old_text line(s): {trailing:?} (the file may not have it)"
        ));
    }

    match best {
        Some((_, idx, probe)) => {
            let start = idx.saturating_sub(3);
            let end = (idx + old_lines.len().max(1) + 2).min(total);
            out.push_str(&format!(
                "\n- closest match around line {}: your probe `{}` vs file `{}`",
                idx + 1,
                truncate_line(probe.trim(), 120),
                truncate_line(body_lines[idx].trim(), 120)
            ));
            out.push_str(&format!(
                "\n- exact file text at lines {}-{}:",
                start + 1,
                end
            ));
            for (off, line) in body_lines[start..end].iter().enumerate() {
                out.push_str(&format!("\n{}: {}", start + off + 1, line));
            }
            out.push_str(
                "\n- copy `old_text` verbatim from the excerpt above (or narrow it to a unique shorter snippet)",
            );
        }
        None => out.push_str(
            "\n- no similar line found; call read_file on this region to locate the exact text",
        ),
    }
    if total > 0 {
        out.push_str(&format!(
            "\n[file: {rel} | {total} line(s)] use read_file with offset/limit to page through it"
        ));
    }
    out
}

/// Write `data` to `target` atomically via a unique sibling temporary file + `sync_data` +
/// platform atomic replace.
fn atomic_write_file(target: &Path, data: &[u8]) -> std::io::Result<()> {
    let parent = target.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "target path has no parent directory",
        )
    })?;
    let pid = std::process::id();

    let mut tmp_path = None;
    let mut tmp_file = None;
    for _ in 0..32 {
        let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".elfin_tmp.{pid}.{seq}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => {
                tmp_path = Some(candidate);
                tmp_file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let tmp_path = tmp_path.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique atomic temp file",
        )
    })?;
    let mut tmp_file = tmp_file.expect("file present when path allocated");

    let write_res = (|| -> std::io::Result<()> {
        tmp_file.write_all(data)?;
        tmp_file.flush()?;
        tmp_file.sync_data()?;
        Ok(())
    })();
    drop(tmp_file);

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Ok(existing_meta) = std::fs::metadata(target) {
        let _ = std::fs::set_permissions(&tmp_path, existing_meta.permissions());
    }

    if let Err(e) = replace_file_atomically(&tmp_path, target) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

#[cfg(unix)]
fn replace_file_atomically(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::rename(src, dst)
}

#[cfg(windows)]
fn replace_file_atomically(src: &Path, dst: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;

    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(
            lp_existing_file_name: *const u16,
            lp_new_file_name: *const u16,
            dw_flags: u32,
        ) -> i32;
    }

    let src_w: Vec<u16> = src
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dst_w: Vec<u16> = dst
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: Both pointers are NUL-terminated UTF-16 paths valid for the duration of the call.
    let ok = unsafe {
        MoveFileExW(
            src_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub(crate) fn exec_search_files(
    sandbox: &WorkspaceSandbox,
    cfg: &ToolsPluginConfig,
    args: Value,
    cancel: &CancelToken,
) -> crate::error::ToolExecOutcome {
    match exec_search_files_inner(sandbox, cfg, args, cancel) {
        Ok(out) => crate::error::ToolExecOutcome::Completed(out),
        Err(message) => crate::error::ToolExecOutcome::Cancelled {
            certainty: "not_executed",
            message,
        },
    }
}

fn exec_search_files_inner(
    sandbox: &WorkspaceSandbox,
    cfg: &ToolsPluginConfig,
    args: Value,
    cancel: &CancelToken,
) -> Result<ToolExecutionOutput, String> {
    let parsed: SearchFilesArgs = match serde_json::from_value(args) {
        Ok(a) => a,
        Err(e) => {
            return Ok(ToolExecutionOutput::err_text(format!(
                "invalid search_files arguments: {e}"
            )));
        }
    };
    let start_raw = parsed.path.as_deref().unwrap_or(".");
    let start_path = match sandbox.resolve_existing(start_raw) {
        Ok(p) => p,
        Err(e) => return Ok(ToolExecutionOutput::err_text(e.to_string())),
    };
    let max_results = parsed
        .max_results
        .unwrap_or(cfg.max_search_results)
        .clamp(1, cfg.max_search_results.max(1));
    let ctx_lines = parsed.context_lines.min(5);
    let query = parsed
        .query
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let needle_lower = query.map(|q| q.to_lowercase());
    let glob = parsed
        .glob
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let ignore_set: HashSet<&str> = cfg.ignore_dirs.iter().map(String::as_str).collect();

    let mut files: Vec<PathBuf> = Vec::new();
    let mut visited_dirs: HashSet<PathBuf> = HashSet::new();
    let mut visited_files: HashSet<PathBuf> = HashSet::new();
    if start_path.is_file() {
        files.push(start_path);
    } else {
        let initial_gitignore = if cfg.respect_gitignore {
            preload_ancestor_gitignore(sandbox, &start_path)
        } else {
            GitIgnoreStack::default()
        };
        let early_stop = if query.is_none() && glob.is_none() {
            Some(max_results.saturating_add(1))
        } else {
            None
        };
        walk_workspace_files(
            sandbox,
            &start_path,
            &ignore_set,
            cfg.respect_gitignore,
            &initial_gitignore,
            &mut visited_dirs,
            &mut visited_files,
            &mut files,
            0,
            early_stop,
            cancel,
        );
    }

    if cancel.is_cancelled() {
        return Err("search_files cancelled".to_string());
    }

    let mut hits: Vec<String> = Vec::new();
    let mut match_count = 0usize;
    let mut truncated = false;

    for file in files {
        if cancel.is_cancelled() {
            return Err("search_files cancelled".to_string());
        }
        let rel = sandbox.display_rel(&file);
        if let Some(pat) = glob {
            let file_name = file
                .file_name()
                .map(|s| s.to_string_lossy())
                .unwrap_or_default();
            if !glob_segment_match(pat, &rel) && !glob_segment_match(pat, &file_name) {
                continue;
            }
        }

        let Some(q) = query else {
            if hits.len() >= max_results {
                truncated = true;
                break;
            }
            hits.push(rel);
            continue;
        };

        let Ok((_, bytes)) = read_regular_file_bounded(&file, cfg.max_file_bytes) else {
            continue;
        };
        if is_binary_bytes(&bytes) {
            continue;
        }
        let Ok(text) = String::from_utf8(bytes) else {
            continue;
        };
        let body = text.strip_prefix('\u{feff}').unwrap_or(&text);
        if ctx_lines == 0 {
            for (idx, line) in body.lines().enumerate() {
                let matched = if parsed.case_sensitive {
                    line.contains(q)
                } else {
                    line.to_lowercase()
                        .contains(needle_lower.as_deref().unwrap_or(""))
                };
                if matched {
                    if match_count >= max_results {
                        truncated = true;
                        break;
                    }
                    match_count += 1;
                    let trimmed = truncate_line(line.trim(), 240);
                    hits.push(format!("{rel}:{}: {trimmed}", idx + 1));
                }
            }
        } else {
            let lines: Vec<&str> = body.lines().collect();
            let mut matched_indices: Vec<usize> = Vec::new();
            for (idx, line) in lines.iter().enumerate() {
                let matched = if parsed.case_sensitive {
                    line.contains(q)
                } else {
                    line.to_lowercase()
                        .contains(needle_lower.as_deref().unwrap_or(""))
                };
                if matched {
                    if match_count >= max_results {
                        truncated = true;
                        break;
                    }
                    match_count += 1;
                    matched_indices.push(idx);
                }
            }
            if !matched_indices.is_empty() {
                let last_idx = lines.len() - 1;
                let mut windows: Vec<(usize, usize)> = Vec::new();
                for &m in &matched_indices {
                    let start = m.saturating_sub(ctx_lines);
                    let end = m.saturating_add(ctx_lines).min(last_idx);
                    if let Some((_, prev_end)) = windows.last_mut() {
                        if start <= *prev_end + 1 {
                            *prev_end = (*prev_end).max(end);
                            continue;
                        }
                    }
                    windows.push((start, end));
                }
                let matched_set: HashSet<usize> = matched_indices.into_iter().collect();
                for (w_idx, (start, end)) in windows.into_iter().enumerate() {
                    if w_idx > 0 {
                        hits.push("--".to_string());
                    }
                    for (idx, line) in lines.iter().enumerate().take(end + 1).skip(start) {
                        let sep = if matched_set.contains(&idx) { ':' } else { '-' };
                        let trimmed = truncate_line(line.trim(), 240);
                        hits.push(format!("{rel}:{}{sep} {trimmed}", idx + 1));
                    }
                }
            }
        }
        if truncated {
            break;
        }
    }

    if query.is_none() {
        hits.sort();
    }

    if hits.is_empty() {
        let mut msg = "[search_files: 0 matches]".to_string();
        if let Some(q) = query {
            if parsed.case_sensitive {
                msg.push_str(&format!(
                    " no line contains `{q}`; retry with case_sensitive: false or a shorter substring"
                ));
            }
        }
        if let Some(pat) = glob {
            msg.push_str(&format!(" (glob filter `{pat}` was applied)"));
        }
        return Ok(ToolExecutionOutput::ok_text(msg));
    }
    let mut out = hits.join("\n");
    if truncated {
        out.push_str(&format!("\n[truncated at max_results={max_results}]"));
    }
    Ok(ToolExecutionOutput::ok_text(out))
}

/// Load `.gitignore` files from `sandbox.root()` strictly down to `start_dir.parent()` so searches
/// scoped to a subdirectory still respect root and parent `.gitignore` rules.
fn preload_ancestor_gitignore(sandbox: &WorkspaceSandbox, start_dir: &Path) -> GitIgnoreStack {
    let mut stack = GitIgnoreStack::default();
    let Ok(rel) = start_dir.strip_prefix(sandbox.root()) else {
        return stack;
    };
    let mut ancestors: Vec<PathBuf> = Vec::new();
    let mut cur = sandbox.root().to_path_buf();
    let components: Vec<_> = rel.components().collect();
    if components.is_empty() {
        return stack;
    }
    ancestors.push(cur.clone());
    for comp in &components[..components.len().saturating_sub(1)] {
        cur.push(comp.as_os_str());
        ancestors.push(cur.clone());
    }
    for dir in ancestors {
        let base_rel = if dir == sandbox.root() {
            String::new()
        } else {
            sandbox.display_rel(&dir)
        };
        stack = stack.extend_from_dir(&dir, &base_rel).into_owned();
    }
    stack
}

#[allow(clippy::too_many_arguments)]
fn walk_workspace_files(
    sandbox: &WorkspaceSandbox,
    dir: &Path,
    ignore_dirs: &HashSet<&str>,
    respect_gitignore: bool,
    parent_gitignore: &GitIgnoreStack,
    visited_dirs: &mut HashSet<PathBuf>,
    visited_files: &mut HashSet<PathBuf>,
    out_files: &mut Vec<PathBuf>,
    depth: usize,
    early_stop: Option<usize>,
    cancel: &CancelToken,
) {
    const MAX_SEARCH_DEPTH: usize = 64;
    if cancel.is_cancelled()
        || depth > MAX_SEARCH_DEPTH
        || early_stop.is_some_and(|cap| out_files.len() >= cap)
    {
        return;
    }
    let Ok(canon_dir) = std::fs::canonicalize(dir) else {
        return;
    };
    if !canon_dir.starts_with(sandbox.root()) || !visited_dirs.insert(canon_dir.clone()) {
        return;
    }
    let dir_gitignore: std::borrow::Cow<'_, GitIgnoreStack> = if respect_gitignore {
        let base_rel = if canon_dir == sandbox.root() {
            String::new()
        } else {
            sandbox.display_rel(&canon_dir)
        };
        parent_gitignore.extend_from_dir(&canon_dir, &base_rel)
    } else {
        std::borrow::Cow::Borrowed(parent_gitignore)
    };

    let Ok(entries) = std::fs::read_dir(&canon_dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|d| d.path())).collect();
    children.sort();
    for child in children {
        if cancel.is_cancelled() || early_stop.is_some_and(|cap| out_files.len() >= cap) {
            return;
        }
        let Some(name) = child.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Ok(canon_child) = std::fs::canonicalize(&child) else {
            continue;
        };
        if !canon_child.starts_with(sandbox.root()) {
            continue;
        }
        let child_rel = sandbox.display_rel(&canon_child);
        if canon_child.is_dir() {
            if ignore_dirs.contains(name)
                || (respect_gitignore && dir_gitignore.is_ignored(&child_rel, true))
            {
                continue;
            }
            walk_workspace_files(
                sandbox,
                &canon_child,
                ignore_dirs,
                respect_gitignore,
                dir_gitignore.as_ref(),
                visited_dirs,
                visited_files,
                out_files,
                depth + 1,
                early_stop,
                cancel,
            );
        } else if canon_child.is_file() {
            if respect_gitignore && dir_gitignore.is_ignored(&child_rel, false) {
                continue;
            }
            if visited_files.insert(canon_child.clone()) {
                out_files.push(canon_child);
            }
        }
    }
}

fn is_binary_bytes(bytes: &[u8]) -> bool {
    let probe_len = bytes.len().min(BINARY_PROBE_BYTES);
    bytes[..probe_len].contains(&0)
}

fn truncate_line(line: &str, max_bytes: usize) -> &str {
    if line.len() <= max_bytes {
        return line;
    }
    let mut end = max_bytes;
    while end > 0 && !line.is_char_boundary(end) {
        end -= 1;
    }
    &line[..end]
}

const BASE64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub(crate) fn encode_base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
        let b2 = chunk.get(2).copied().unwrap_or(0) as usize;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(BASE64_TABLE[(triple >> 18) & 0x3F] as char);
        out.push(BASE64_TABLE[(triple >> 12) & 0x3F] as char);
        if chunk.len() > 1 {
            out.push(BASE64_TABLE[(triple >> 6) & 0x3F] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(BASE64_TABLE[triple & 0x3F] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub(crate) fn detect_image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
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
        Err(e) => return ToolExecutionOutput::err_text(format!("invalid read_image args: {e}")),
    };
    let canonical = match sandbox.resolve_existing(&parsed.path) {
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
    ToolExecutionOutput {
        content: vec![
            UserContent::text(format!("Loaded image {display} ({mime}, {byte_len} bytes)")),
            UserContent::Image(ImageContent {
                data: encode_base64(&bytes),
                mime_type: mime.to_string(),
                is_url: false,
            }),
        ],
        is_error: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_matcher_handles_stars_and_questions() {
        assert!(glob_segment_match("*.rs", "main.rs"));
        assert!(glob_segment_match(
            "crates/*/src/*.rs",
            "crates/tools/src/lib.rs"
        ));
        assert!(glob_segment_match("a?c.txt", "abc.txt"));
        assert!(!glob_segment_match("*.rs", "README.md"));
        assert!(!glob_segment_match("a?c.txt", "ac.txt"));
    }

    #[test]
    fn base64_and_image_magic_bytes_match_rfc4648_and_formats() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foob"), "Zm9vYg==");
        assert_eq!(encode_base64(b"fooba"), "Zm9vYmE=");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");

        assert_eq!(detect_image_mime(b"\x89PNG\r\n\x1a\n"), Some("image/png"));
        assert_eq!(
            detect_image_mime(&[0xFF, 0xD8, 0xFF, 0xE0]),
            Some("image/jpeg")
        );
        assert_eq!(detect_image_mime(b"GIF87a..."), Some("image/gif"));
        assert_eq!(detect_image_mime(b"GIF89a..."), Some("image/gif"));
        assert_eq!(
            detect_image_mime(b"RIFF\x00\x00\x00\x00WEBP"),
            Some("image/webp")
        );
        assert_eq!(detect_image_mime(b"plain text"), None);
        assert_eq!(detect_image_mime(b"RIFF1234"), None);
    }
}
