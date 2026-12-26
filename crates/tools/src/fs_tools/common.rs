use base64::Engine as _;
use corin::core::sync::Mutex;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

pub(crate) fn default_true() -> bool {
    true
}
pub(crate) const BINARY_PROBE_BYTES: usize = 8192;
pub(crate) const MAX_READ_LEDGER_ENTRIES: usize = 4096;
/// Default `read_file` page size in lines when the caller omits `limit`. Paging a medium file in at
/// most a couple of calls keeps within-turn context/tool-output budgets predictable.
pub(crate) const DEFAULT_READ_WINDOW_LINES: usize = 400;
/// Soft per-call byte ceiling for a single `read_file` page (the model pages on via `offset`).
pub(crate) const DEFAULT_READ_WINDOW_BYTES: usize = 24 * 1024;
/// Longest single source line rendered by `read_file` / `search_files` (minified files, lockfiles).
pub(crate) const MAX_READ_LINE_BYTES: usize = 2000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileReadStamp {
    pub len: u64,
    pub modified: Option<SystemTime>,
    pub content_hash: u64,
    pub lf_normalized_hash: u64,
}

impl FileReadStamp {
    /// Returns true if `bytes` matches either the exact byte hash or (for non-binary text files)
    /// the CRLF↔LF normalized byte hash, so harmless external line-ending normalization
    /// (e.g. `git config core.autocrlf`) does not trigger false-positive content conflicts while
    /// any genuine content edit still fails closed.
    pub(crate) fn matches_bytes(&self, bytes: &[u8]) -> bool {
        self.matches_bytes_with_hash(bytes, fnv1a64(bytes))
    }

    pub(crate) fn matches_bytes_with_hash(&self, bytes: &[u8], content_hash: u64) -> bool {
        if self.content_hash == content_hash {
            return true;
        }
        !is_binary_bytes(bytes) && self.lf_normalized_hash == fnv1a64_lf_normalized(bytes)
    }

    pub(crate) fn to_ir_fingerprint(&self, path: String) -> elfin_ir::FileReadFingerprint {
        elfin_ir::FileReadFingerprint {
            path,
            len: self.len,
            content_hash: self.content_hash,
            lf_normalized_hash: self.lf_normalized_hash,
        }
    }

    pub(crate) fn from_ir_fingerprint(fp: &elfin_ir::FileReadFingerprint) -> Self {
        Self {
            len: fp.len,
            modified: None,
            content_hash: fp.content_hash,
            lf_normalized_hash: fp.lf_normalized_hash,
        }
    }
}

#[derive(Debug, Clone)]
enum ReadLedgerSlot {
    Stamp(FileReadStamp),
    /// Tombstone recorded when an in-process mutation deletes or invalidates a file, preventing
    /// any subsequent call in the same turn from falling back to a stale turn-start
    /// `ToolExecutionScope::read_fingerprints`.
    Deleted,
}

#[derive(Debug, Clone)]
struct ReadLedgerEntry {
    slot: ReadLedgerSlot,
    seq: u64,
}

type ReadLedgerMap = HashMap<(String, PathBuf), ReadLedgerEntry>;

/// Tracks files read or created within a [`crate::ToolsService`] instance, partitioned by
/// `session_id` so concurrent sessions sharing one `ToolsService` never bleed read-before-edit
/// state across sessions.
#[derive(Debug, Default)]
pub(crate) struct ReadLedger {
    state: Mutex<(u64, ReadLedgerMap)>,
}

/// Per-session borrowed view over [`ReadLedger`], optionally backed by a read-only
/// [`elfin_ir::ToolExecutionScope`] projection for cold `--resume` / `/fork` lookups.
#[derive(Clone, Copy)]
pub(crate) struct ScopedReadLedger<'a> {
    ledger: &'a ReadLedger,
    session: &'a str,
    fallback_scope: Option<(
        &'a elfin_ir::ToolExecutionScope,
        &'a crate::sandbox::WorkspaceSandbox,
    )>,
}

impl ReadLedger {
    pub(crate) fn release_session(&self, id: &str) {
        self.state
            .lock()
            .1
            .retain(|(owner, _), _| !crate::ownership::belongs_to(owner, id));
    }

    #[cfg(test)]
    pub(crate) fn for_session<'a>(&'a self, session_id: Option<&'a str>) -> ScopedReadLedger<'a> {
        ScopedReadLedger {
            ledger: self,
            session: session_id.unwrap_or(""),
            fallback_scope: None,
        }
    }

    pub(crate) fn for_session_with_scope<'a>(
        &'a self,
        session_id: Option<&'a str>,
        scope: &'a elfin_ir::ToolExecutionScope,
        sandbox: &'a crate::sandbox::WorkspaceSandbox,
    ) -> ScopedReadLedger<'a> {
        ScopedReadLedger {
            ledger: self,
            session: session_id.unwrap_or(""),
            fallback_scope: Some((scope, sandbox)),
        }
    }

    fn insert_slot(&self, session: &str, canonical_path: PathBuf, slot: ReadLedgerSlot) {
        let key = (session.to_string(), canonical_path);
        let mut guard = self.state.lock();
        let (next_seq, entries) = &mut *guard;
        *next_seq = next_seq.wrapping_add(1);
        let seq = *next_seq;
        if entries.len() >= MAX_READ_LEDGER_ENTRIES && !entries.contains_key(&key) {
            if let Some(oldest_key) = entries
                .iter()
                .min_by_key(|(_, entry)| entry.seq)
                .map(|(k, _)| k.clone())
            {
                entries.remove(&oldest_key);
            }
        }
        entries.insert(key, ReadLedgerEntry { slot, seq });
    }

    pub(crate) fn record_for(
        &self,
        session: &str,
        canonical_path: PathBuf,
        meta: &std::fs::Metadata,
        bytes: &[u8],
    ) -> FileReadStamp {
        let stamp = FileReadStamp {
            len: meta.len(),
            modified: meta.modified().ok(),
            content_hash: fnv1a64(bytes),
            lf_normalized_hash: fnv1a64_lf_normalized(bytes),
        };
        self.insert_slot(
            session,
            canonical_path,
            ReadLedgerSlot::Stamp(stamp.clone()),
        );
        stamp
    }

    fn get_slot_for(&self, session: &str, canonical_path: &Path) -> Option<ReadLedgerSlot> {
        let key = (session.to_string(), canonical_path.to_path_buf());
        self.state
            .lock()
            .1
            .get(&key)
            .map(|entry| entry.slot.clone())
    }

    pub(crate) fn remove_for(&self, session: &str, canonical_path: &Path) {
        self.insert_slot(
            session,
            canonical_path.to_path_buf(),
            ReadLedgerSlot::Deleted,
        );
    }
}

impl ScopedReadLedger<'_> {
    pub(crate) fn record(
        &self,
        canonical_path: PathBuf,
        meta: &std::fs::Metadata,
        bytes: &[u8],
    ) -> FileReadStamp {
        self.ledger
            .record_for(self.session, canonical_path, meta, bytes)
    }

    pub(crate) fn get(&self, canonical_path: &Path) -> Option<FileReadStamp> {
        match self.ledger.get_slot_for(self.session, canonical_path) {
            Some(ReadLedgerSlot::Stamp(stamp)) => return Some(stamp),
            Some(ReadLedgerSlot::Deleted) => return None,
            None => {}
        }
        let (scope, sandbox) = self.fallback_scope?;
        if scope.read_fingerprints.is_empty() {
            return None;
        }
        // All trusted builtin fs tools record canonical `sandbox.display_rel(&canonical_path)`,
        // so cold lookup is strictly O(1) disk I/O (at most one `resolve_existing` check) instead
        // of scanning every entry on unread targets.
        let rel = sandbox.display_rel(canonical_path);
        for fp in scope.read_fingerprints.iter().rev() {
            #[cfg(windows)]
            let path_matches = fp.path.eq_ignore_ascii_case(&rel);
            #[cfg(not(windows))]
            let path_matches = fp.path == rel;
            if path_matches {
                if sandbox
                    .resolve_existing(&fp.path)
                    .is_ok_and(|resolved| resolved == canonical_path)
                {
                    return Some(FileReadStamp::from_ir_fingerprint(fp));
                }
                return None;
            }
        }
        None
    }

    pub(crate) fn remove(&self, canonical_path: &Path) {
        self.ledger.remove_for(self.session, canonical_path);
    }
}

pub(crate) enum ReadBoundedError {
    NotRegularFile,
    TooLarge { len: u64, limit: usize },
    Io(std::io::Error),
}

pub(crate) enum ReadTextError {
    NotRegularFile,
    TooLarge { len: u64, limit: usize },
    Binary,
    InvalidUtf8,
    Io(std::io::Error),
}

pub(crate) fn read_regular_file_bounded(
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

/// Read bounded raw bytes from a non-binary regular file into a reusable `buf`, rejecting
/// binary files after probing at most [`BINARY_PROBE_BYTES`].
pub(crate) fn read_non_binary_bytes_into(
    path: &Path,
    max_bytes: usize,
    buf: &mut Vec<u8>,
) -> Result<std::fs::Metadata, ReadTextError> {
    use std::io::Read;

    buf.clear();
    let mut file = std::fs::File::open(path).map_err(ReadTextError::Io)?;
    let meta = file.metadata().map_err(ReadTextError::Io)?;
    if !meta.is_file() {
        return Err(ReadTextError::NotRegularFile);
    }
    if meta.len() > max_bytes as u64 {
        return Err(ReadTextError::TooLarge {
            len: meta.len(),
            limit: max_bytes,
        });
    }

    let max_read = max_bytes.saturating_add(1);
    let probe_limit = BINARY_PROBE_BYTES.min(max_read);
    let probe_cap = (meta.len() as usize).min(probe_limit);
    buf.reserve(probe_cap.saturating_sub(buf.capacity()));
    std::io::Read::by_ref(&mut file)
        .take(probe_limit as u64)
        .read_to_end(buf)
        .map_err(ReadTextError::Io)?;
    if buf.len() > max_bytes {
        return Err(ReadTextError::TooLarge {
            len: buf.len() as u64,
            limit: max_bytes,
        });
    }
    if is_binary_bytes(buf) {
        return Err(ReadTextError::Binary);
    }

    if buf.len() == probe_limit {
        let remaining = max_read.saturating_sub(buf.len());
        if remaining > 0 {
            let expected_rest = (meta.len() as usize)
                .min(max_bytes)
                .saturating_sub(buf.len());
            buf.reserve(expected_rest);
            std::io::Read::by_ref(&mut file)
                .take(remaining as u64)
                .read_to_end(buf)
                .map_err(ReadTextError::Io)?;
        }
        if buf.len() > max_bytes {
            return Err(ReadTextError::TooLarge {
                len: buf.len() as u64,
                limit: max_bytes,
            });
        }
    }

    Ok(meta)
}

/// Read a bounded UTF-8 text file, rejecting binary files after probing at most
/// [`BINARY_PROBE_BYTES`] so large binary files are never read into memory in full.
pub(crate) fn read_text_file_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<(std::fs::Metadata, String), ReadTextError> {
    let mut buf = Vec::new();
    let meta = read_non_binary_bytes_into(path, max_bytes, &mut buf)?;
    let text = String::from_utf8(buf).map_err(|_| ReadTextError::InvalidUtf8)?;
    Ok((meta, text))
}

pub(crate) fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// FNV-1a 64-bit hash over `bytes` with `\r\n` folded to `\n` (leaving standalone `\r`, BOM, and
/// all other bytes untouched).
pub(crate) fn fnv1a64_lf_normalized(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
            i += 2;
            b'\n'
        } else {
            let cur = bytes[i];
            i += 1;
            cur
        };
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

pub(crate) fn normalize_lf(s: &str) -> String {
    if s.contains("\r\n") {
        s.replace("\r\n", "\n")
    } else {
        s.to_string()
    }
}

/// Write `data` to `target` atomically via `elfin-fs`, preserving existing file permissions.
pub(crate) fn atomic_write_file(target: &Path, data: &[u8]) -> std::io::Result<()> {
    elfin_fs::atomic_write_preserving_permissions(
        target,
        data,
        elfin_fs::AtomicWriteOptions::durable(),
    )
}

/// Crash-atomic exclusive file creation (`write_file` new-file path) via `elfin-fs`.
pub(crate) fn create_new_file_atomically(target: &Path, data: &[u8]) -> std::io::Result<()> {
    elfin_fs::create_exclusive_file_atomic(target, data, true)
}

pub(crate) fn create_new_file_atomically_with_unix_mode(
    target: &Path,
    data: &[u8],
    mode: Option<u32>,
) -> std::io::Result<()> {
    elfin_fs::create_exclusive_file_atomic_with_unix_mode(target, data, true, mode)
}

pub(crate) fn is_binary_bytes(bytes: &[u8]) -> bool {
    let probe_len = bytes.len().min(BINARY_PROBE_BYTES);
    memchr::memchr(0, &bytes[..probe_len]).is_some()
}

/// Detect supported raster image MIME types (`image/png`, `image/jpeg`, `image/gif`, `image/webp`)
/// from magic-byte headers. Shared by `fs_tools::read` and `mcp::wire`.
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

pub(crate) fn truncate_line(line: &str, max_bytes: usize) -> &str {
    if line.len() <= max_bytes {
        return line;
    }
    let mut end = max_bytes;
    while end > 0 && !line.is_char_boundary(end) {
        end -= 1;
    }
    &line[..end]
}

pub(crate) fn encode_base64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileEol {
    Lf,
    Crlf,
    Mixed { majority_crlf: bool },
}

pub(crate) fn detect_file_eol(body: &str) -> FileEol {
    let crlf_count = body.matches("\r\n").count();
    let lf_total = body.bytes().filter(|&b| b == b'\n').count();
    let lf_only = lf_total.saturating_sub(crlf_count);
    if crlf_count == 0 {
        FileEol::Lf
    } else if lf_only == 0 {
        FileEol::Crlf
    } else {
        FileEol::Mixed {
            majority_crlf: crlf_count >= lf_only,
        }
    }
}

pub(crate) fn splice_mixed_eol(
    orig: &mut String,
    norm_old: &str,
    norm_new: &str,
    replace_all: bool,
    majority_crlf: bool,
    explicit_span: Option<(usize, usize)>,
) {
    let orig_bytes = orig.as_bytes();
    let mut norm = String::with_capacity(orig.len());
    let mut norm_to_orig = Vec::with_capacity(orig.len() + 1);
    let mut i = 0usize;
    while i < orig_bytes.len() {
        if orig_bytes[i] == b'\r' && orig_bytes.get(i + 1) == Some(&b'\n') {
            norm.push('\n');
            norm_to_orig.push(i);
            i += 2;
        } else {
            let Some(ch) = orig[i..].chars().next() else {
                break;
            };
            let clen = ch.len_utf8();
            for offset in 0..clen {
                norm_to_orig.push(i + offset);
            }
            norm.push(ch);
            i += clen;
        }
    }
    norm_to_orig.push(orig_bytes.len());

    let spans: Vec<(usize, usize)> = if let Some((s, e)) = explicit_span {
        if s <= e && e <= norm.len() {
            vec![(s, e)]
        } else {
            Vec::new()
        }
    } else if replace_all {
        norm.match_indices(norm_old)
            .map(|(s, _)| (s, s + norm_old.len()))
            .collect()
    } else if let Some(s) = norm.find(norm_old) {
        vec![(s, s + norm_old.len())]
    } else {
        Vec::new()
    };

    for (ns, ne) in spans.into_iter().rev() {
        let os = norm_to_orig[ns];
        let oe = norm_to_orig[ne];
        let span_crlf = if orig[os..oe].contains('\n') {
            orig[os..oe].contains("\r\n")
        } else {
            majority_crlf
        };
        let encoded_new = if span_crlf {
            norm_new.replace('\n', "\r\n")
        } else {
            norm_new.to_string()
        };
        orig.replace_range(os..oe, &encoded_new);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FuzzyMatchError {
    NotFound,
    /// 0-based starting line indices of every ambiguous match.
    Ambiguous(Vec<usize>),
}

/// Format concise 1-based line numbers and context snippets for ambiguous match sites
/// (shared across `edit_file` and `apply_patch` so models can disambiguate in one turn).
pub(crate) fn format_ambiguous_line_matches(
    lines: &[&str],
    match_starts: &[usize],
    max_examples: usize,
) -> String {
    let mut out = String::new();
    for &start in match_starts.iter().take(max_examples) {
        let matched = lines.get(start).copied().unwrap_or("").trim();
        let display = if matched.is_empty() {
            lines.get(start + 1).copied().unwrap_or("").trim()
        } else {
            matched
        };
        let prev = (0..start).rev().find_map(|i| {
            let t = lines[i].trim();
            (!t.is_empty()).then_some((i + 1, t))
        });
        out.push_str(&format!(
            "\n- line {}: {}",
            start + 1,
            truncate_line(display, 100)
        ));
        if let Some((prev_no, prev_text)) = prev {
            out.push_str(&format!(
                " (after L{prev_no}: {})",
                truncate_line(prev_text, 60)
            ));
        }
    }
    if match_starts.len() > max_examples {
        out.push_str(&format!(
            "\n- ... ({} more matching location(s))",
            match_starts.len() - max_examples
        ));
    }
    out
}

fn normalize_unicode_punct(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}' => out.push('\''),
            '\u{201C}' | '\u{201D}' | '\u{201E}' | '\u{201F}' => out.push('"'),
            '\u{2010}'..='\u{2015}' | '\u{2212}' => out.push('-'),
            '\u{00A0}' | '\u{2000}'..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}' => {
                out.push(' ')
            }
            other => out.push(other),
        }
    }
    out
}

/// Uniform indentation adjustment computed when a fuzzy match succeeds via indentation shift.
///
/// Applying this to replacement lines preserves the file's indentation structure (preventing
/// Python/YAML dedent corruption on single-line or uniformly shifted multi-line edits).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum IndentAdjustment {
    None,
    AddPrefix(String),
    StripPrefix(String),
}

impl IndentAdjustment {
    pub(crate) fn apply_to_line(&self, line: &str) -> String {
        match self {
            Self::None => line.to_string(),
            Self::AddPrefix(prefix) => {
                if line.trim().is_empty() {
                    line.to_string()
                } else {
                    format!("{prefix}{line}")
                }
            }
            Self::StripPrefix(prefix) => line
                .strip_prefix(prefix.as_str())
                .unwrap_or(line)
                .to_string(),
        }
    }

    pub(crate) fn apply_to_text(&self, text: &str) -> String {
        if matches!(self, Self::None) {
            return text.to_string();
        }
        let has_trail_nl = text.ends_with('\n');
        let body = text.strip_suffix('\n').unwrap_or(text);
        let mut out = body
            .split('\n')
            .map(|l| self.apply_to_line(l))
            .collect::<Vec<_>>()
            .join("\n");
        if has_trail_nl {
            out.push('\n');
        }
        out
    }
}

fn leading_ws(s: &str) -> &str {
    let end = s
        .find(|c: char| !matches!(c, ' ' | '\t'))
        .unwrap_or(s.len());
    &s[..end]
}

/// Compute a uniform indentation shift across all non-empty lines in `haystack_slice` vs `needle_lines`.
/// Returns `None` if lines have inconsistent indentation shifts (preventing structural corruption).
fn uniform_indent_adjustment(
    haystack_slice: &[&str],
    needle_lines: &[&str],
) -> Option<IndentAdjustment> {
    let mut adj: Option<IndentAdjustment> = None;
    for (&h, &n) in haystack_slice.iter().zip(needle_lines.iter()) {
        if h.trim().is_empty() && n.trim().is_empty() {
            continue;
        }
        let h_ws = leading_ws(h);
        let n_ws = leading_ws(n);
        let line_adj = if h_ws == n_ws {
            IndentAdjustment::None
        } else if let Some(extra) = h_ws.strip_suffix(n_ws) {
            IndentAdjustment::AddPrefix(extra.to_string())
        } else {
            let extra = n_ws.strip_suffix(h_ws)?;
            IndentAdjustment::StripPrefix(extra.to_string())
        };
        match &adj {
            None => adj = Some(line_adj),
            Some(prev) if prev == &line_adj => {}
            Some(_) => return None,
        }
    }
    Some(adj.unwrap_or(IndentAdjustment::None))
}

/// Try exact, trailing whitespace, punctuation, then uniform indentation
/// fallback independently within each half-open section.
fn find_line_matches_in_range(
    haystack_lines: &[&str],
    needle_lines: &[&str],
    start_min: usize,
    end_exclusive: usize,
) -> Vec<(usize, IndentAdjustment)> {
    if needle_lines.is_empty() || needle_lines.len() > end_exclusive.saturating_sub(start_min) {
        return Vec::new();
    }
    let last_start = end_exclusive - needle_lines.len();
    let mut matches: Vec<(usize, IndentAdjustment)> = (start_min..=last_start)
        .filter(|&start| haystack_lines[start..start + needle_lines.len()] == needle_lines[..])
        .map(|start| (start, IndentAdjustment::None))
        .collect();
    if matches.is_empty() {
        matches = (start_min..=last_start)
            .filter(|&start| {
                haystack_lines[start..start + needle_lines.len()]
                    .iter()
                    .zip(needle_lines.iter())
                    .all(|(a, b)| a.trim_end() == b.trim_end())
            })
            .map(|start| (start, IndentAdjustment::None))
            .collect();
    }
    if matches.is_empty() {
        let norm_needle: Vec<String> = needle_lines
            .iter()
            .map(|l| normalize_unicode_punct(l.trim_end()))
            .collect();
        matches = (start_min..=last_start)
            .filter(|&start| {
                haystack_lines[start..start + needle_lines.len()]
                    .iter()
                    .zip(norm_needle.iter())
                    .all(|(a, b)| normalize_unicode_punct(a.trim_end()) == *b)
            })
            .map(|start| (start, IndentAdjustment::None))
            .collect();
    }
    if matches.is_empty() {
        let norm_needle: Vec<String> = needle_lines
            .iter()
            .map(|l| normalize_unicode_punct(l.trim()))
            .collect();
        matches = (start_min..=last_start)
            .filter_map(|start| {
                let slice = &haystack_lines[start..start + needle_lines.len()];
                let text_matches = slice
                    .iter()
                    .zip(norm_needle.iter())
                    .all(|(a, b)| normalize_unicode_punct(a.trim()) == *b);
                if !text_matches {
                    return None;
                }
                uniform_indent_adjustment(slice, needle_lines).map(|adj| (start, adj))
            })
            .collect();
    }

    matches
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PatchMatchError {
    NotFound,
    Ambiguous(Vec<usize>),
    AnchorNotFound,
    AnchorMismatch,
}

fn declaration_indent(line: &str) -> Option<usize> {
    let mut words = line.split_whitespace();
    let mut word = words.next()?;
    while matches!(
        word,
        "pub"
            | "async"
            | "unsafe"
            | "const"
            | "export"
            | "default"
            | "public"
            | "private"
            | "protected"
            | "static"
    ) || word.starts_with("pub(")
    {
        word = words.next()?;
    }
    (matches!(
        word,
        "fn" | "def"
            | "class"
            | "struct"
            | "enum"
            | "impl"
            | "trait"
            | "func"
            | "function"
            | "interface"
            | "type"
            | "mod"
    ) || word.starts_with("impl<"))
    .then(|| leading_ws(line).len())
}

pub(crate) fn find_patch_line_match(
    lines: &[&str],
    needle: &[&str],
    hint: Option<&str>,
) -> Result<(usize, IndentAdjustment), PatchMatchError> {
    let hint = hint.map(str::trim).filter(|h| !h.is_empty());
    let matches = if let Some(hint) = hint {
        let anchors: Vec<_> = lines
            .iter()
            .enumerate()
            .filter_map(|(i, line)| line.contains(hint).then_some(i))
            .collect();
        if anchors.is_empty() {
            return Err(PatchMatchError::AnchorNotFound);
        }
        let mut hits = Vec::new();
        for (i, &start) in anchors.iter().enumerate() {
            let mut end = anchors.get(i + 1).copied().unwrap_or(lines.len());
            if let Some(indent) = declaration_indent(lines[start]) {
                end = (start + 1..end)
                    .find(|&j| declaration_indent(lines[j]).is_some_and(|n| n <= indent))
                    .unwrap_or(end);
            }
            hits.extend(find_line_matches_in_range(lines, needle, start, end));
        }
        hits
    } else {
        find_line_matches_in_range(lines, needle, 0, lines.len())
    };
    match matches.as_slice() {
        [] if hint.is_some() => Err(PatchMatchError::AnchorMismatch),
        [] => Err(PatchMatchError::NotFound),
        [(pos, adj)] => Ok((*pos, adj.clone())),
        many => Err(PatchMatchError::Ambiguous(
            many.iter().map(|m| m.0).collect(),
        )),
    }
}

/// Find a unique fuzzy line-span match in `haystack` for `needle`, returning exact
/// `(start_byte, end_byte, IndentAdjustment)` in `haystack`.
pub(crate) fn find_unique_fuzzy_text_span(
    haystack: &str,
    needle: &str,
) -> Result<(usize, usize, IndentAdjustment), FuzzyMatchError> {
    if needle.is_empty() || haystack.is_empty() {
        return Err(FuzzyMatchError::NotFound);
    }
    let needle_no_trail = needle.strip_suffix('\n').unwrap_or(needle);
    if needle_no_trail.is_empty() {
        return Err(FuzzyMatchError::NotFound);
    }
    let needle_lines: Vec<&str> = needle_no_trail.split('\n').collect();
    // Strip at most one trailing `\n` from `haystack` so newline-terminated files never expose
    // a phantom empty trailing line at `(haystack.len(), haystack.len())`.
    let hay_no_trail = haystack.strip_suffix('\n').unwrap_or(haystack);
    let mut line_slices: Vec<&str> = Vec::new();
    let mut byte_spans: Vec<(usize, usize)> = Vec::new();
    let mut offset = 0usize;
    for raw in hay_no_trail.split('\n') {
        let len = raw.len();
        line_slices.push(raw);
        byte_spans.push((offset, offset + len));
        offset += len + 1;
    }
    let (pos, indent_adj) =
        match find_line_matches_in_range(&line_slices, &needle_lines, 0, line_slices.len())
            .as_slice()
        {
            [] => return Err(FuzzyMatchError::NotFound),
            [(pos, adj)] => (*pos, adj.clone()),
            many => {
                return Err(FuzzyMatchError::Ambiguous(
                    many.iter().map(|m| m.0).collect(),
                ))
            }
        };
    let start_byte = byte_spans[pos].0;
    let mut end_byte = byte_spans[pos + needle_lines.len() - 1].1;
    if needle.ends_with('\n') && haystack.as_bytes().get(end_byte) == Some(&b'\n') {
        end_byte += 1;
    }
    if start_byte >= end_byte {
        return Err(FuzzyMatchError::NotFound);
    }
    Ok((start_byte, end_byte, indent_adj))
}
