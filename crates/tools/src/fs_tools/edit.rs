use super::common::{
    atomic_write_file, create_new_file_atomically, detect_file_eol, find_unique_fuzzy_text_span,
    fnv1a64, is_binary_bytes, normalize_lf, read_regular_file_bounded, splice_mixed_eol,
    truncate_line, FileEol, ReadBoundedError, ScopedReadLedger,
};
use crate::config::ToolsPluginConfig;
use crate::sandbox::WorkspaceSandbox;
use corin::core::CancelToken;
use elfin_ir::{ToolDefinition, ToolExecutionOutput, ToolResultDetails, ToolSpec};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;
pub(crate) fn edit_file_spec() -> ToolSpec {
    ToolSpec::serial(ToolDefinition {
        name: "edit_file".to_string(),
        description: "Targeted text replacements in one workspace file (preserves BOM/CRLF); batch changes in edits[].".to_string(),
        parameters: json!({
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Workspace-relative file path."
                },
                "edits": {
                    "type": "array",
                    "minItems": 1,
                    "description": "Atomic sequential replacements [{old_text, new_text, replace_all?}].",
                    "items": {
                        "type": "object",
                        "properties": {
                            "old_text": {
                                "type": "string",
                                "description": "Exact text to replace (unique unless replace_all=true)."
                            },
                            "new_text": {
                                "type": "string",
                                "description": "Replacement text."
                            },
                            "replace_all": {
                                "type": "boolean",
                                "description": "Replace all occurrences (default: false)."
                            }
                        },
                        "required": ["old_text", "new_text"],
                        "additionalProperties": false
                    }
                }
            },
            "required": ["path", "edits"],
            "additionalProperties": false
        }),
        strict: None,
    })
    .with_source("builtin")
    .with_usage_hint(
        "Use edit_file (batching multiple changes to one file in edits[]) for targeted edits; keep each old_text exact, concise, and unique.",
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EditHunk {
    #[serde(alias = "old_string")]
    old_text: String,
    #[serde(alias = "new_string")]
    new_text: String,
    #[serde(default)]
    replace_all: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EditFileArgs {
    path: String,
    #[serde(default, alias = "old_string")]
    old_text: Option<String>,
    #[serde(default, alias = "new_string")]
    new_text: Option<String>,
    #[serde(default)]
    edits: Option<Vec<EditHunk>>,
    #[serde(default)]
    replace_all: bool,
    #[serde(default, alias = "create_missing")]
    create_if_missing: bool,
    #[serde(default)]
    overwrite: bool,
}

pub(crate) fn exec_edit_file(
    sandbox: &WorkspaceSandbox,
    cfg: &ToolsPluginConfig,
    read_ledger: ScopedReadLedger<'_>,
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
    read_ledger: ScopedReadLedger<'_>,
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
            return Ok(ToolExecutionOutput::invalid_args_text(format!(
                "invalid edit_file arguments: {e}"
            )));
        }
    };
    if let Some(hunks) = parsed.edits.as_ref() {
        if hunks.is_empty() {
            return Ok(ToolExecutionOutput::invalid_args_text(
                "edits must be non-empty when provided",
            ));
        }
        if parsed.old_text.is_some()
            || parsed.new_text.is_some()
            || parsed.replace_all
            || parsed.create_if_missing
            || parsed.overwrite
        {
            return Ok(ToolExecutionOutput::invalid_args_text(
                "cannot combine `edits` with `old_text`, `new_text`, `replace_all`, `create_if_missing`, or `overwrite`",
            ));
        }
    } else if parsed.new_text.is_none() {
        return Ok(ToolExecutionOutput::invalid_args_text(
            "missing required field `edits` (non-empty array of {old_text, new_text})",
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
                "file `{rel}` does not exist (use `write_file` to create a new file, or pass create_if_missing: true)"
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
        if let Err(e) = create_new_file_atomically(&target, new_text.as_bytes()) {
            let msg = if e.kind() == std::io::ErrorKind::AlreadyExists {
                format!(
                    "`{rel}` was created by someone else before it could be written; nothing was overwritten. Call read_file on `{rel}` and edit it instead"
                )
            } else {
                format!("failed to create `{rel}`: {e}")
            };
            return Ok(ToolExecutionOutput::err_text(msg));
        }
        let fingerprint = std::fs::metadata(&target).ok().map(|meta| {
            let canon = crate::sandbox::canonicalize(&target).unwrap_or_else(|_| target.clone());
            read_ledger
                .record(canon, &meta, new_text.as_bytes())
                .to_ir_fingerprint(rel.clone())
        });
        let line_count = new_text.lines().count();
        return Ok(edit_ok_output(
            format!(
                "[created: {rel} ({} bytes, {line_count} lines)]",
                new_text.len()
            ),
            EditOkMeta {
                path: &rel,
                hunks_applied: 0,
                created: true,
                overwrote: false,
                old_lines: 0,
                new_lines: line_count,
                diff_lines: Vec::new(),
                fingerprint,
            },
        ));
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
        let current_hash = fnv1a64(&raw_bytes);
        if !stamp.matches_bytes_with_hash(&raw_bytes, current_hash) {
            return Ok(ToolExecutionOutput::err_text(format!(
                "file `{rel}` was modified externally since it was last read ({} -> {} bytes, content conflict); call read_file again before editing",
                stamp.len,
                meta.len()
            )));
        }
        if stamp.content_hash != current_hash
            || stamp.len != meta.len()
            || stamp.modified != meta.modified().ok()
        {
            read_ledger.record(target.clone(), &meta, &raw_bytes);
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
    let eol = detect_file_eol(body);
    let use_crlf = matches!(
        eol,
        FileEol::Crlf
            | FileEol::Mixed {
                majority_crlf: true
            }
    );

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
        let fingerprint = match finalize_and_write_edit(WriteEditParams {
            target,
            rel: &rel,
            norm_updated,
            use_crlf,
            has_bom,
            max_file_bytes: cfg.max_file_bytes,
            read_ledger,
            cancel,
        })? {
            Ok(stamp) => stamp.map(|s| s.to_ir_fingerprint(rel.clone())),
            Err(err_out) => return Ok(err_out),
        };
        return Ok(edit_ok_output(
            format!("[overwrote: {rel} | {old_lines} -> {new_lines} lines]"),
            EditOkMeta {
                path: &rel,
                hunks_applied: 0,
                created: false,
                overwrote: true,
                old_lines,
                new_lines,
                diff_lines: Vec::new(),
                fingerprint,
            },
        ));
    }

    let (is_batch, hunks) = match parsed.edits {
        Some(hunks) => (true, hunks),
        None => {
            let old_text = match parsed.old_text {
                Some(s) if !s.is_empty() => s,
                _ => {
                    return Ok(ToolExecutionOutput::err_text(
                        "old_text must be non-empty when editing an existing file",
                    ));
                }
            };
            (
                false,
                vec![EditHunk {
                    old_text,
                    new_text: parsed.new_text.unwrap_or_default(),
                    replace_all: parsed.replace_all,
                }],
            )
        }
    };

    let mut working = norm_body;
    let mut working_orig = matches!(eol, FileEol::Mixed { .. }).then(|| body.to_string());
    let mut total_replaced = 0usize;
    let mut hunk_ranges: Vec<(usize, usize)> = Vec::with_capacity(hunks.len());
    let mut diff_collector = CompactDiffCollector::new(MAX_DIFF_PREVIEW_LINES);
    let total_hunks = hunks.len();

    for (idx, hunk) in hunks.into_iter().enumerate() {
        let format_hunk_err = |msg: String| {
            if is_batch {
                format!(
                    "[hunk {}/{} failed; no changes written to `{rel}`]\n{msg}",
                    idx + 1,
                    total_hunks
                )
            } else {
                msg
            }
        };
        if hunk.old_text.is_empty() {
            return Ok(ToolExecutionOutput::err_text(if is_batch {
                format!(
                    "[hunk {}/{} failed; no changes written to `{rel}`] old_text must be non-empty",
                    idx + 1,
                    total_hunks
                )
            } else {
                "old_text must be non-empty when editing an existing file".to_string()
            }));
        }
        let mut norm_old = normalize_lf(&hunk.old_text);
        let mut norm_new = normalize_lf(&hunk.new_text);
        let mut positions = working.match_indices(&norm_old);
        let (mut first_pos, mut matches) = match positions.next() {
            Some((pos, _)) => (pos, 1 + positions.count()),
            None => (0, 0),
        };
        if matches == 0 && !hunk.replace_all {
            match find_unique_fuzzy_text_span(&working, &norm_old) {
                Ok((s, e, indent_adj)) => {
                    first_pos = s;
                    norm_old = working[s..e].to_string();
                    norm_new = indent_adj.apply_to_text(&norm_new);
                    matches = 1;
                }
                Err(crate::fs_tools::common::FuzzyMatchError::Ambiguous(starts)) => {
                    let hay_lines: Vec<&str> = working.split('\n').collect();
                    let locations = crate::fs_tools::common::format_ambiguous_line_matches(
                        &hay_lines, &starts, 8,
                    );
                    return Ok(ToolExecutionOutput::err_text(format_hunk_err(format!(
                        "old_text matched {} locations fuzzily in `{rel}`; provide more surrounding context or set replace_all: true:{locations}",
                        starts.len()
                    ))));
                }
                Err(crate::fs_tools::common::FuzzyMatchError::NotFound) => {}
            }
        }
        if matches == 0 {
            return Ok(ToolExecutionOutput::err_text(format_hunk_err(
                explain_old_text_mismatch(&rel, &working, &norm_old),
            )));
        }
        if matches > 1 && !hunk.replace_all {
            return Ok(ToolExecutionOutput::err_text(format_hunk_err(
                format_ambiguous_match(&rel, &working, &norm_old, matches),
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
        hunk_ranges.push(matched_line_range(&working, first_pos, &norm_new));
        let span = first_pos..first_pos + norm_old.len();
        if let (Some(orig), FileEol::Mixed { majority_crlf }) = (working_orig.as_mut(), eol) {
            splice_mixed_eol(
                orig,
                &norm_old,
                &norm_new,
                hunk.replace_all,
                majority_crlf,
                (!hunk.replace_all).then_some((span.start, span.end)),
            );
        }
        diff_collector.push_hunk(&norm_old, &norm_new);
        if hunk.replace_all {
            working = working.replace(&norm_old, &norm_new);
        } else {
            working.replace_range(span, &norm_new);
        }
        total_replaced += replaced_count;
    }

    let (final_body, convert_crlf) = match working_orig {
        Some(orig) => (orig, false),
        None => (working, use_crlf),
    };
    let new_lines = final_body.lines().count();
    let fingerprint = match finalize_and_write_edit(WriteEditParams {
        target,
        rel: &rel,
        norm_updated: final_body,
        use_crlf: convert_crlf,
        has_bom,
        max_file_bytes: cfg.max_file_bytes,
        read_ledger,
        cancel,
    })? {
        Ok(stamp) => stamp.map(|s| s.to_ir_fingerprint(rel.clone())),
        Err(err_out) => return Ok(err_out),
    };

    let diff_lines = diff_collector.finish();
    if is_batch {
        let range_note = if hunk_ranges.is_empty() {
            String::new()
        } else {
            let formatted: Vec<String> = hunk_ranges
                .iter()
                .map(|(s, e)| format!("L{s}-{e}"))
                .collect();
            format!(" ({})", formatted.join(", "))
        };
        Ok(edit_ok_output(
            format!(
                "[edited: {rel} | applied {total_hunks} hunk(s), replaced {total_replaced} occurrence(s), {old_lines} -> {new_lines} lines{range_note}]"
            ),
            EditOkMeta {
                path: &rel,
                hunks_applied: total_hunks,
                created: false,
                overwrote: false,
                old_lines,
                new_lines,
                diff_lines,
                fingerprint,
            },
        ))
    } else {
        let range_note = hunk_ranges
            .first()
            .map(|(s, e)| format!(" (around L{s}-{e})"))
            .unwrap_or_default();
        let diff_preview = format_compact_diff_from_lines(&diff_lines);
        Ok(edit_ok_output(
            format!(
                "[edited: {rel} | replaced {total_replaced} occurrence(s), {old_lines} -> {new_lines} lines{range_note}]{diff_preview}"
            ),
            EditOkMeta {
                path: &rel,
                hunks_applied: total_replaced,
                created: false,
                overwrote: false,
                old_lines,
                new_lines,
                diff_lines,
                fingerprint,
            },
        ))
    }
}

const MAX_DIFF_PREVIEW_LINES: usize = 24;

struct EditOkMeta<'a> {
    path: &'a str,
    hunks_applied: usize,
    created: bool,
    overwrote: bool,
    old_lines: usize,
    new_lines: usize,
    diff_lines: Vec<String>,
    fingerprint: Option<elfin_ir::FileReadFingerprint>,
}

fn edit_ok_output(text: String, meta: EditOkMeta<'_>) -> ToolExecutionOutput {
    let receipts: Vec<elfin_ir::FileReadReceipt> = meta
        .fingerprint
        .into_iter()
        .map(elfin_ir::FileReadReceipt::Stamp)
        .collect();
    ToolExecutionOutput::ok_text(text)
        .with_details(&ToolResultDetails::EditFile {
            path: meta.path.to_string(),
            hunks_applied: meta.hunks_applied,
            created: meta.created,
            overwrote: meta.overwrote,
            old_lines: meta.old_lines,
            new_lines: meta.new_lines,
            diff_lines: meta.diff_lines,
        })
        .with_file_read_receipts(receipts)
}

struct CompactDiffCollector {
    lines: Vec<String>,
    omitted: usize,
    max_lines: usize,
}

impl CompactDiffCollector {
    fn new(max_lines: usize) -> Self {
        Self {
            lines: Vec::new(),
            omitted: 0,
            max_lines,
        }
    }

    fn push_hunk(&mut self, old: &str, new: &str) {
        for line in old.split('\n') {
            if self.lines.len() < self.max_lines {
                self.lines.push(format!("-{}", truncate_line(line, 200)));
            } else {
                self.omitted += 1;
            }
        }
        for line in new.split('\n') {
            if self.lines.len() < self.max_lines {
                self.lines.push(format!("+{}", truncate_line(line, 200)));
            } else {
                self.omitted += 1;
            }
        }
    }

    fn finish(mut self) -> Vec<String> {
        if self.omitted > 0 {
            self.lines
                .push(format!("... ({} more diff line(s) omitted)", self.omitted));
        }
        self.lines
    }
}

fn format_compact_diff_from_lines(lines: &[String]) -> String {
    let mut out = String::from("\n```diff");
    for line in lines {
        out.push('\n');
        out.push_str(line);
    }
    out.push_str("\n```");
    out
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

fn matched_line_range(haystack: &str, idx: usize, replacement: &str) -> (usize, usize) {
    let start_line = haystack[..idx].bytes().filter(|&b| b == b'\n').count() + 1;
    let rep_lines = replacement.split('\n').count().max(1);
    let end_line = start_line + rep_lines - 1;
    (start_line, end_line)
}

fn format_ambiguous_match(rel: &str, norm_body: &str, norm_old: &str, matches: usize) -> String {
    let mut out = format!(
        "old_text matched {matches} locations in `{rel}`; provide more surrounding context or set replace_all: true"
    );
    for (line_no, first_line) in occurrence_line_numbers(norm_body, norm_old, 8, 480) {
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

pub(crate) struct WriteEditParams<'a> {
    pub target: PathBuf,
    pub rel: &'a str,
    pub norm_updated: String,
    pub use_crlf: bool,
    pub has_bom: bool,
    pub max_file_bytes: usize,
    pub read_ledger: ScopedReadLedger<'a>,
    pub cancel: &'a CancelToken,
}

/// Encode normalized LF text into the exact bytes that will be written (CRLF and BOM restored)
/// and enforce `max_file_bytes` on **those final bytes**. Multi-file callers (`apply_patch`) run
/// this during precheck so no file is touched when any final encoding would exceed the limit.
pub(crate) fn encode_edit_text(
    rel: &str,
    norm_updated: String,
    use_crlf: bool,
    has_bom: bool,
    max_file_bytes: usize,
) -> Result<String, String> {
    let too_big =
        || format!("edited content for `{rel}` would exceed max_file_bytes ({max_file_bytes})");
    let mut final_text = if use_crlf {
        let lf_count = norm_updated.bytes().filter(|&b| b == b'\n').count();
        if norm_updated.len().saturating_add(lf_count) > max_file_bytes {
            return Err(too_big());
        }
        norm_updated.replace('\n', "\r\n")
    } else {
        norm_updated
    };
    if has_bom && !final_text.starts_with('\u{feff}') {
        if final_text.len().saturating_add(3) > max_file_bytes {
            return Err(too_big());
        }
        final_text.insert(0, '\u{feff}');
    }
    if final_text.len() > max_file_bytes {
        return Err(format!(
            "edited content for `{rel}` is {} bytes, exceeding max_file_bytes ({max_file_bytes})",
            final_text.len()
        ));
    }
    Ok(final_text)
}

/// Atomically replace `target` with already-encoded `final_text` and refresh the read ledger.
pub(crate) fn commit_encoded_edit(
    target: PathBuf,
    rel: &str,
    final_text: &str,
    read_ledger: ScopedReadLedger<'_>,
    cancel: &CancelToken,
) -> Result<Result<Option<super::common::FileReadStamp>, ToolExecutionOutput>, String> {
    if cancel.is_cancelled() {
        return Err("edit_file cancelled".to_string());
    }
    if let Err(e) = atomic_write_file(&target, final_text.as_bytes()) {
        return Ok(Err(ToolExecutionOutput::err_text(format!(
            "failed to write `{rel}`: {e}"
        ))));
    }
    let stamp = std::fs::metadata(&target)
        .ok()
        .map(|new_meta| read_ledger.record(target, &new_meta, final_text.as_bytes()));
    Ok(Ok(stamp))
}

pub(crate) fn finalize_and_write_edit(
    params: WriteEditParams<'_>,
) -> Result<Result<Option<super::common::FileReadStamp>, ToolExecutionOutput>, String> {
    let WriteEditParams {
        target,
        rel,
        norm_updated,
        use_crlf,
        has_bom,
        max_file_bytes,
        read_ledger,
        cancel,
    } = params;
    match encode_edit_text(rel, norm_updated, use_crlf, has_bom, max_file_bytes) {
        Ok(final_text) => commit_encoded_edit(target, rel, &final_text, read_ledger, cancel),
        Err(msg) => Ok(Err(ToolExecutionOutput::err_text(msg))),
    }
}

/// Collect at most `limit` `(line_no, excerpt)` pairs for occurrences of `needle`. Line numbers are
/// computed incrementally and each excerpt is bounded to `max_excerpt_bytes`, so diagnosing an
/// ambiguous match inside a huge single-line file stays `O(len)` time and `O(limit)` memory.
fn occurrence_line_numbers(
    haystack: &str,
    needle: &str,
    limit: usize,
    max_excerpt_bytes: usize,
) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    if needle.is_empty() {
        return out;
    }
    let mut line_no = 1usize;
    let mut counted_until = 0usize;
    for (abs, _) in haystack.match_indices(needle).take(limit) {
        line_no += haystack.as_bytes()[counted_until..abs]
            .iter()
            .filter(|&&b| b == b'\n')
            .count();
        counted_until = abs;
        let tail = &haystack[abs..];
        let line_end = tail.find('\n').unwrap_or(tail.len());
        let mut cut = line_end.min(max_excerpt_bytes);
        while !tail.is_char_boundary(cut) {
            cut -= 1;
        }
        out.push((line_no, tail[..cut].to_string()));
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
            for line in &body_lines[start..end] {
                out.push('\n');
                out.push_str(line);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_edits_reuse_normalized_offsets_with_mixed_endings_and_bom() {
        let dir = tempfile::tempdir().unwrap();
        let sandbox = WorkspaceSandbox::new(dir.path()).unwrap();
        let path = sandbox.root().join("mixed.txt");
        let raw = "\u{feff}首行\r\nalpha\nbeta\r\ntail tail\n";
        std::fs::write(&path, raw).unwrap();
        let ledger = crate::fs_tools::common::ReadLedger::default();
        let scoped = ledger.for_session(None);
        let stamp = scoped.record(
            path.clone(),
            &std::fs::metadata(&path).unwrap(),
            raw.as_bytes(),
        );
        for (bytes, expected) in [
            (raw.as_bytes(), true),
            (normalize_lf(raw).as_bytes(), true),
            (b"changed".as_slice(), false),
        ] {
            assert_eq!(
                stamp.matches_bytes_with_hash(bytes, fnv1a64(bytes)),
                expected
            );
        }
        let cfg = ToolsPluginConfig {
            enable_write: true,
            require_read_before_edit: true,
            ..Default::default()
        };
        let out = exec_edit_file_inner(
            &sandbox,
            &cfg,
            scoped,
            json!({
                "path": "mixed.txt",
                "edits": [
                    {"old_text": "alpha\r\nbeta", "new_text": "新\nline\nadded"},
                    {"old_text": "tail", "new_text": "end", "replace_all": true}
                ]
            }),
            &CancelToken::new(),
        )
        .unwrap();
        assert!(!out.is_error);
        assert!(
            matches!(&out.content[0], elfin_ir::UserContent::Text { text } if text.contains("(L2-4, L5-5)"))
        );
        assert_eq!(
            std::fs::read_to_string(path).unwrap(),
            "\u{feff}首行\r\n新\nline\nadded\r\nend end\n"
        );
    }

    #[test]
    fn edit_file_schema_exposes_only_canonical_path_and_edits_while_coercion_handles_quirks() {
        let spec = edit_file_spec();
        let props = spec.definition.parameters["properties"]
            .as_object()
            .expect("properties object");
        let mut keys: Vec<&str> = props.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, vec!["edits", "path"]);
        assert_eq!(
            spec.definition.parameters["required"],
            json!(["path", "edits"])
        );

        let schema = &spec.definition.parameters;
        let stringified = crate::coerce::coerce_arguments_against_schema(
            schema,
            json!({
                "path": "a.rs",
                "edits": r#"[{"old_text":"a","new_text":"b","replace_all":"true"}]"#
            }),
        );
        let parsed: EditFileArgs = serde_json::from_value(stringified).expect("parse stringified");
        assert_eq!(parsed.edits.as_ref().map(Vec::len), Some(1));
        assert!(parsed.edits.as_ref().unwrap()[0].replace_all);

        let single_obj = crate::coerce::coerce_arguments_against_schema(
            schema,
            json!({
                "path": "a.rs",
                "edits": { "old_text": "a", "new_text": "b" }
            }),
        );
        let parsed2: EditFileArgs = serde_json::from_value(single_obj).expect("parse single obj");
        assert_eq!(parsed2.edits.as_ref().map(Vec::len), Some(1));

        // Legacy top-level old_text/new_text still parses at runtime for model fault-tolerance.
        let legacy: EditFileArgs =
            serde_json::from_value(crate::coerce::coerce_arguments_against_schema(
                schema,
                json!({
                    "path": "a.rs",
                    "old_text": "a",
                    "new_text": "b"
                }),
            ))
            .expect("parse legacy");
        assert_eq!(legacy.old_text.as_deref(), Some("a"));
        assert_eq!(legacy.new_text.as_deref(), Some("b"));
    }
}
