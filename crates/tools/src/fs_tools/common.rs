use corin::core::sync::Mutex;
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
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
pub(crate) static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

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

type ReadLedgerMap = HashMap<(String, PathBuf), ReadLedgerEntry>;

/// Tracks files read or created within a [`crate::ToolsService`] instance, partitioned by
/// `session_id` so concurrent sessions sharing one `ToolsService` never bleed read-before-edit
/// state across sessions.
#[derive(Debug, Default)]
pub(crate) struct ReadLedger {
    state: Mutex<(u64, ReadLedgerMap)>,
}

/// Per-session borrowed view over [`ReadLedger`].
#[derive(Clone, Copy)]
pub(crate) struct ScopedReadLedger<'a> {
    ledger: &'a ReadLedger,
    session: &'a str,
}

impl ReadLedger {
    pub(crate) fn release_session(&self, id: &str) {
        self.state
            .lock()
            .1
            .retain(|(owner, _), _| !crate::ownership::belongs_to(owner, id));
    }

    pub(crate) fn for_session<'a>(&'a self, session_id: Option<&'a str>) -> ScopedReadLedger<'a> {
        ScopedReadLedger {
            ledger: self,
            session: session_id.unwrap_or(""),
        }
    }

    pub(crate) fn record_for(
        &self,
        session: &str,
        canonical_path: PathBuf,
        meta: &std::fs::Metadata,
        bytes: &[u8],
    ) {
        let stamp = FileReadStamp {
            len: meta.len(),
            modified: meta.modified().ok(),
            content_hash: fnv1a64(bytes),
        };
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
        entries.insert(key, ReadLedgerEntry { stamp, seq });
    }

    pub(crate) fn get_for(&self, session: &str, canonical_path: &Path) -> Option<FileReadStamp> {
        let key = (session.to_string(), canonical_path.to_path_buf());
        self.state
            .lock()
            .1
            .get(&key)
            .map(|entry| entry.stamp.clone())
    }

    pub(crate) fn remove_for(&self, session: &str, canonical_path: &Path) {
        let key = (session.to_string(), canonical_path.to_path_buf());
        self.state.lock().1.remove(&key);
    }
}

impl ScopedReadLedger<'_> {
    pub(crate) fn record(&self, canonical_path: PathBuf, meta: &std::fs::Metadata, bytes: &[u8]) {
        self.ledger
            .record_for(self.session, canonical_path, meta, bytes);
    }

    pub(crate) fn get(&self, canonical_path: &Path) -> Option<FileReadStamp> {
        self.ledger.get_for(self.session, canonical_path)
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

/// Read a bounded UTF-8 text file, rejecting binary files after probing at most
/// [`BINARY_PROBE_BYTES`] so large binary files are never read into memory in full.
pub(crate) fn read_text_file_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<(std::fs::Metadata, String), ReadTextError> {
    use std::io::Read;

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
    let mut buf = Vec::with_capacity(probe_cap);
    std::io::Read::by_ref(&mut file)
        .take(probe_limit as u64)
        .read_to_end(&mut buf)
        .map_err(ReadTextError::Io)?;
    if buf.len() > max_bytes {
        return Err(ReadTextError::TooLarge {
            len: buf.len() as u64,
            limit: max_bytes,
        });
    }
    if is_binary_bytes(&buf) {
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
                .read_to_end(&mut buf)
                .map_err(ReadTextError::Io)?;
        }
        if buf.len() > max_bytes {
            return Err(ReadTextError::TooLarge {
                len: buf.len() as u64,
                limit: max_bytes,
            });
        }
    }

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

pub(crate) fn normalize_lf(s: &str) -> String {
    if s.contains("\r\n") {
        s.replace("\r\n", "\n")
    } else {
        s.to_string()
    }
}

/// Write `data` to `target` atomically via a unique sibling temporary file + `sync_data` +
/// platform atomic replace.
pub(crate) fn atomic_write_file(target: &Path, data: &[u8]) -> std::io::Result<()> {
    let parent = target.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "target path has no parent directory",
        )
    })?;
    let pid = std::process::id();

    let mut allocated = None;
    for _ in 0..32 {
        let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".elfin_tmp.{pid}.{seq}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => {
                allocated = Some((candidate, f));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let (tmp_path, mut tmp_file) = allocated.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique atomic temp file",
        )
    })?;

    let write_res = (|| -> std::io::Result<()> {
        tmp_file.write_all(data)?;
        tmp_file.sync_data()?;
        Ok(())
    })();
    drop(tmp_file);

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Ok(existing_meta) = std::fs::metadata(target) {
        if let Err(err) = std::fs::set_permissions(&tmp_path, existing_meta.permissions()) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }
    }

    if let Err(e) = replace_file_atomically(&tmp_path, target) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

/// Crash-atomic exclusive file creation (`write_file` new-file path): writes to a sibling temp
/// file, fsyncs, and publishes via `hard_link` so an existing file or concurrent creator is never
/// silently overwritten (`AlreadyExists`). Falls back to `OpenOptions::create_new(true)` only when
/// the filesystem does not support hard links (`Unsupported` / `PermissionDenied`).
pub(crate) fn create_new_file_atomically(target: &Path, data: &[u8]) -> std::io::Result<()> {
    let parent = target.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "target path has no parent directory",
        )
    })?;
    let pid = std::process::id();

    let mut allocated = None;
    for _ in 0..32 {
        let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".elfin_tmp.{pid}.{seq}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => {
                allocated = Some((candidate, f));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let (tmp_path, mut tmp_file) = allocated.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique atomic temp file",
        )
    })?;

    let write_res = (|| -> std::io::Result<()> {
        tmp_file.write_all(data)?;
        tmp_file.sync_data()?;
        Ok(())
    })();
    drop(tmp_file);

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    match std::fs::hard_link(&tmp_path, target) {
        Ok(()) => {
            let _ = std::fs::remove_file(&tmp_path);
            Ok(())
        }
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::Unsupported | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            let _ = std::fs::remove_file(&tmp_path);
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(target)?;
            if let Err(io_err) = file.write_all(data).and_then(|_| file.sync_data()) {
                drop(file);
                let _ = std::fs::remove_file(target);
                return Err(io_err);
            }
            Ok(())
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp_path);
            Err(e)
        }
    }
}

#[cfg(unix)]
fn replace_file_atomically(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::rename(src, dst)
}

#[cfg(windows)]
#[allow(unsafe_code)]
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

pub(crate) fn is_binary_bytes(bytes: &[u8]) -> bool {
    let probe_len = bytes.len().min(BINARY_PROBE_BYTES);
    memchr::memchr(0, &bytes[..probe_len]).is_some()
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FuzzyMatchError {
    NotFound,
    Ambiguous(usize),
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
        } else if let Some(extra) = n_ws.strip_suffix(h_ws) {
            IndentAdjustment::StripPrefix(extra.to_string())
        } else {
            return None;
        };
        match &adj {
            None => adj = Some(line_adj),
            Some(prev) if prev == &line_adj => {}
            Some(_) => return None,
        }
    }
    Some(adj.unwrap_or(IndentAdjustment::None))
}

/// Find a unique match for `needle_lines` inside `haystack_lines` using progressive fallback:
/// 1) exact slice equality; 2) `trim_end()` equality (preserving indentation);
/// 3) `trim_end()` + Unicode punctuation normalization (preserving indentation);
/// 4) `trim()` + Unicode punctuation normalization ONLY when all matched lines share a uniform
///    leading-whitespace shift, returning the exact [`IndentAdjustment`] for replacement lines.
///
/// When multiple positions match and `anchor_hint` is provided, narrows to the unique candidate
/// closest after a line containing `anchor_hint`.
pub(crate) fn find_unique_fuzzy_line_match(
    haystack_lines: &[&str],
    needle_lines: &[&str],
    anchor_hint: Option<&str>,
) -> Result<(usize, IndentAdjustment), FuzzyMatchError> {
    if needle_lines.is_empty() || needle_lines.len() > haystack_lines.len() {
        return Err(FuzzyMatchError::NotFound);
    }
    let last_start = haystack_lines.len() - needle_lines.len();

    let mut matches: Vec<(usize, IndentAdjustment)> = (0..=last_start)
        .filter(|&start| haystack_lines[start..start + needle_lines.len()] == needle_lines[..])
        .map(|start| (start, IndentAdjustment::None))
        .collect();
    if matches.is_empty() {
        matches = (0..=last_start)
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
        matches = (0..=last_start)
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
        matches = (0..=last_start)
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

    match matches.as_slice() {
        [] => Err(FuzzyMatchError::NotFound),
        [(pos, adj)] => Ok((*pos, adj.clone())),
        many => {
            if let Some(hint) = anchor_hint.map(str::trim).filter(|h| !h.is_empty()) {
                let mut best_dist = usize::MAX;
                let mut best_entry: Option<(usize, IndentAdjustment)> = None;
                let mut tied = false;
                for (pos, adj) in many {
                    if let Some(anchor_idx) = haystack_lines[..*pos]
                        .iter()
                        .rposition(|l| l.contains(hint))
                    {
                        let dist = *pos - anchor_idx;
                        if dist < best_dist {
                            best_dist = dist;
                            best_entry = Some((*pos, adj.clone()));
                            tied = false;
                        } else if dist == best_dist {
                            tied = true;
                        }
                    }
                }
                if let (Some(entry), false) = (best_entry, tied) {
                    return Ok(entry);
                }
            }
            Err(FuzzyMatchError::Ambiguous(many.len()))
        }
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
    let (pos, indent_adj) = find_unique_fuzzy_line_match(&line_slices, &needle_lines, None)?;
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
