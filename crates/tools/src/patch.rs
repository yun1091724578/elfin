//! Atomic multi-file `apply_patch` tool (Codex-compatible patch envelope).
//!
//! Supports creating, updating (multi-hunk), and deleting multiple workspace files in a single
//! tool invocation using a strict two-phase transaction:
//! 1. **Validate & Plan (zero disk writes)**: parse all file operations, verify workspace sandbox
//!    confinement, `max_file_bytes`, `ReadLedger` read-before-edit & external-modification conflict
//!    checks, BOM/CRLF preservation, and exact hunk matching across every file. If any hunk or
//!    file fails validation, zero files are modified on disk.
//! 2. **Commit**: atomically write/create/delete each planned file and synchronize `ReadLedger`.

use crate::config::ToolsPluginConfig;
use crate::error::ToolExecOutcome;
use crate::fs_tools::{
    commit_encoded_edit, create_new_file_atomically, detect_file_eol, encode_edit_text, fnv1a64,
    is_binary_bytes, normalize_lf, read_regular_file_bounded, FileEol, ReadBoundedError,
    ScopedReadLedger,
};
use crate::sandbox::WorkspaceSandbox;
use corin::core::CancelToken;
use elfin_ir::{ToolDefinition, ToolExecutionOutput, ToolResultDetails, ToolSpec};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::PathBuf;

const MAX_PATCH_FILES: usize = 64;
const MAX_PATCH_INPUT_BYTES: usize = 4 * 1024 * 1024;

pub(crate) fn apply_patch_spec() -> ToolSpec {
    ToolSpec::serial(ToolDefinition {
        name: "apply_patch".to_string(),
        description: "Apply an atomic multi-file patch (`*** Begin Patch` ... `*** End Patch`) supporting `*** Add File:`, `*** Update File:`, and `*** Delete File:` operations inside the workspace.".to_string(),
        parameters: json!({
            "type": "object",
            "properties": {
                "patch": {
                    "type": "string",
                    "description": "Patch text delimited by `*** Begin Patch` and `*** End Patch` with `*** Add File: <path>`, `*** Update File: <path>` (`@@` hunks with ` `, `-`, `+` lines), and `*** Delete File: <path>`."
                }
            },
            "required": ["patch"],
            "additionalProperties": false
        }),
        strict: None,
    })
    .with_destructive(true)
    .with_source("builtin")
    .with_usage_hint(
        "Use apply_patch for atomic multi-file additions, updates, and deletions in a single call.",
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyPatchArgs {
    patch: String,
}

#[derive(Debug)]
enum PatchOp {
    Add { path: String, content: String },
    Update { path: String, hunks: Vec<PatchHunk> },
    Delete { path: String },
}

#[derive(Debug)]
struct PatchHunk {
    old_lines: Vec<String>,
    new_lines: Vec<String>,
}

enum PlannedOp {
    Add {
        target: PathBuf,
        rel: String,
        content: String,
    },
    /// `final_text` is the exact encoded output (CRLF/BOM restored, size-checked) and
    /// `expected_hash` the content fingerprint the hunks were applied against.
    Update {
        target: PathBuf,
        rel: String,
        final_text: String,
        expected_hash: u64,
        hunks_applied: usize,
        old_lines: usize,
        new_lines: usize,
    },
    /// `expected_hash` is `None` only for symlinks (the link itself is removed, never its target).
    Delete {
        target: PathBuf,
        ledger_key: PathBuf,
        rel: String,
        expected_hash: Option<u64>,
    },
}

/// Re-read `target` and confirm it still has the content fingerprint the plan was built from.
/// Shared by update and delete so neither can clobber a concurrent user edit.
fn verify_unchanged(
    target: &std::path::Path,
    rel: &str,
    expected_hash: u64,
    max_bytes: usize,
) -> Result<(), String> {
    match read_regular_file_bounded(target, max_bytes) {
        Ok((_, bytes)) if fnv1a64(&bytes) == expected_hash => Ok(()),
        Ok(_) => Err(format!(
            "file `{rel}` was modified externally since last read; call read_file again before patching"
        )),
        Err(ReadBoundedError::TooLarge { len, limit }) => Err(format!(
            "file `{rel}` is {len} bytes, exceeding max_file_bytes ({limit}); cannot verify it is unchanged"
        )),
        Err(ReadBoundedError::NotRegularFile) => Err(format!("`{rel}` is not a regular file")),
        Err(ReadBoundedError::Io(e)) => Err(format!("failed to read `{rel}`: {e}")),
    }
}

enum PatchCancel {
    NotExecuted(String),
    Unknown(String),
}

/// Reuse the real patch grammar for preflight instead of scanning user text for headers.
pub(crate) fn patch_paths(raw: &str) -> Vec<String> {
    if raw.len() > MAX_PATCH_INPUT_BYTES {
        return Vec::new();
    }
    parse_patch(raw)
        .unwrap_or_default()
        .into_iter()
        .map(|op| match op {
            PatchOp::Add { path, .. } | PatchOp::Update { path, .. } | PatchOp::Delete { path } => {
                path
            }
        })
        .collect()
}

fn parse_patch(raw: &str) -> Result<Vec<PatchOp>, String> {
    let norm = normalize_lf(raw);
    let lines: Vec<&str> = norm.split('\n').collect();

    let Some(begin_idx) = lines.iter().position(|l| l.trim() == "*** Begin Patch") else {
        return Err("patch must start with a `*** Begin Patch` line".to_string());
    };
    let Some(end_rel) = lines[begin_idx + 1..]
        .iter()
        .position(|l| l.trim() == "*** End Patch")
    else {
        return Err("patch must end with a `*** End Patch` line".to_string());
    };
    let end_idx = begin_idx + 1 + end_rel;

    let mut ops = Vec::new();
    let mut i = begin_idx + 1;
    while i < end_idx {
        let line = lines[i];
        if line.trim().is_empty() {
            i += 1;
            continue;
        }
        if let Some(raw_path) = line.strip_prefix("*** Add File:") {
            let path = raw_path.trim().to_string();
            if path.is_empty() {
                return Err("`*** Add File:` requires a non-empty file path".to_string());
            }
            i += 1;
            let mut body_lines = Vec::new();
            while i < end_idx && !lines[i].starts_with("*** ") {
                let Some(added) = lines[i].strip_prefix('+') else {
                    return Err(format!(
                        "`*** Add File: {path}` line {} must start with `+`",
                        i + 1
                    ));
                };
                body_lines.push(added);
                i += 1;
            }
            let mut content = body_lines.join("\n");
            if !body_lines.is_empty() {
                content.push('\n');
            }
            ops.push(PatchOp::Add { path, content });
        } else if let Some(raw_path) = line.strip_prefix("*** Delete File:") {
            let path = raw_path.trim().to_string();
            if path.is_empty() {
                return Err("`*** Delete File:` requires a non-empty file path".to_string());
            }
            i += 1;
            ops.push(PatchOp::Delete { path });
        } else if let Some(raw_path) = line.strip_prefix("*** Update File:") {
            let path = raw_path.trim().to_string();
            if path.is_empty() {
                return Err("`*** Update File:` requires a non-empty file path".to_string());
            }
            i += 1;
            let mut hunks = Vec::new();
            while i < end_idx && !lines[i].starts_with("*** ") {
                if lines[i].starts_with("@@") {
                    i += 1;
                } else if lines[i].trim().is_empty() {
                    i += 1;
                    continue;
                } else if !matches!(lines[i].as_bytes().first(), Some(b' ' | b'-' | b'+')) {
                    return Err(format!(
                        "`*** Update File: {path}` unexpected line {} (`{}`): expected `@@`, ` `, `-`, or `+`",
                        i + 1,
                        lines[i]
                    ));
                }
                let mut old_lines = Vec::new();
                let mut new_lines = Vec::new();
                while i < end_idx && !lines[i].starts_with("*** ") && !lines[i].starts_with("@@") {
                    let cur = lines[i];
                    if let Some(rest) = cur.strip_prefix(' ') {
                        old_lines.push(rest.to_string());
                        new_lines.push(rest.to_string());
                    } else if let Some(rest) = cur.strip_prefix('-') {
                        old_lines.push(rest.to_string());
                    } else if let Some(rest) = cur.strip_prefix('+') {
                        new_lines.push(rest.to_string());
                    } else if cur == "\\ No newline at end of file" {
                        // Tolerated unified-diff trailer.
                    } else if cur.is_empty() && i + 1 < end_idx && lines[i + 1].starts_with("*** ")
                    {
                        i += 1;
                        break;
                    } else {
                        return Err(format!(
                            "`*** Update File: {path}` invalid hunk line {} (`{cur}`): expected leading ` `, `-`, or `+`",
                            i + 1
                        ));
                    }
                    i += 1;
                }
                if old_lines.is_empty() && new_lines.is_empty() {
                    continue;
                }
                if old_lines.is_empty() {
                    return Err(format!(
                        "`*** Update File: {path}` hunk must include at least one context (` `) or removed (`-`) line"
                    ));
                }
                hunks.push(PatchHunk {
                    old_lines,
                    new_lines,
                });
            }
            if hunks.is_empty() {
                return Err(format!(
                    "`*** Update File: {path}` contains no modification hunks"
                ));
            }
            ops.push(PatchOp::Update { path, hunks });
        } else {
            return Err(format!(
                "unexpected patch directive at line {}: `{line}`",
                i + 1
            ));
        }
    }

    if ops.is_empty() {
        return Err("patch contains no file operations".to_string());
    }
    if ops.len() > MAX_PATCH_FILES {
        return Err(format!(
            "patch touches {} files, exceeding maximum of {MAX_PATCH_FILES} files per call",
            ops.len()
        ));
    }
    Ok(ops)
}

fn apply_hunk_lines(
    rel: &str,
    hunk_idx: usize,
    total_hunks: usize,
    file_lines: &mut Vec<String>,
    hunk: &PatchHunk,
) -> Result<(), String> {
    let needle = &hunk.old_lines;
    if needle.len() > file_lines.len() {
        return Err(format!(
            "[update `{rel}` hunk {}/{total_hunks} failed; zero files modified] hunk is longer than file ({} > {} lines)",
            hunk_idx + 1,
            needle.len(),
            file_lines.len()
        ));
    }
    let mut matches = Vec::new();
    for start in 0..=(file_lines.len() - needle.len()) {
        if file_lines[start..start + needle.len()] == needle[..] {
            matches.push(start);
            if matches.len() > 1 {
                break;
            }
        }
    }
    match matches.as_slice() {
        [] => Err(format!(
            "[update `{rel}` hunk {}/{total_hunks} failed; zero files modified] context/removed lines not found verbatim in `{rel}`",
            hunk_idx + 1
        )),
        [pos] => {
            let start = *pos;
            file_lines.splice(start..start + needle.len(), hunk.new_lines.iter().cloned());
            Ok(())
        }
        _ => Err(format!(
            "[update `{rel}` hunk {}/{total_hunks} failed; zero files modified] hunk matched multiple locations in `{rel}`; include more surrounding context lines",
            hunk_idx + 1
        )),
    }
}

pub(crate) fn exec_apply_patch(
    sandbox: &WorkspaceSandbox,
    cfg: &ToolsPluginConfig,
    read_ledger: ScopedReadLedger<'_>,
    args: Value,
    cancel: &CancelToken,
) -> ToolExecOutcome {
    match exec_apply_patch_inner(sandbox, cfg, read_ledger, args, cancel) {
        Ok(out) => ToolExecOutcome::Completed(out),
        Err(PatchCancel::NotExecuted(message)) => ToolExecOutcome::Cancelled {
            certainty: "not_executed",
            message,
        },
        Err(PatchCancel::Unknown(message)) => ToolExecOutcome::Cancelled {
            certainty: "unknown",
            message,
        },
    }
}

fn exec_apply_patch_inner(
    sandbox: &WorkspaceSandbox,
    cfg: &ToolsPluginConfig,
    read_ledger: ScopedReadLedger<'_>,
    args: Value,
    cancel: &CancelToken,
) -> Result<ToolExecutionOutput, PatchCancel> {
    if !cfg.enable_write {
        return Ok(ToolExecutionOutput::err_text(
            "apply_patch is disabled (enable_write=false)",
        ));
    }
    if cancel.is_cancelled() {
        return Err(PatchCancel::NotExecuted(
            "apply_patch cancelled".to_string(),
        ));
    }
    let parsed: ApplyPatchArgs = match serde_json::from_value(args) {
        Ok(a) => a,
        Err(e) => {
            return Ok(ToolExecutionOutput::err_text(format!(
                "invalid apply_patch arguments: {e}"
            )));
        }
    };
    if parsed.patch.len() > MAX_PATCH_INPUT_BYTES {
        return Ok(ToolExecutionOutput::err_text(format!(
            "patch input is {} bytes, exceeding maximum ({MAX_PATCH_INPUT_BYTES} bytes)",
            parsed.patch.len()
        )));
    }
    let ops = match parse_patch(&parsed.patch) {
        Ok(o) => o,
        Err(e) => return Ok(ToolExecutionOutput::err_text(e)),
    };

    // Phase 1: Validate every file and compute final buffers before touching disk.
    let mut seen_targets = HashSet::new();
    let mut planned = Vec::with_capacity(ops.len());
    for op in ops {
        if cancel.is_cancelled() {
            return Err(PatchCancel::NotExecuted(
                "apply_patch cancelled".to_string(),
            ));
        }
        match op {
            PatchOp::Add { path, content } => {
                let target = match sandbox.resolve_for_write(&path) {
                    Ok(p) => p,
                    Err(e) => return Ok(ToolExecutionOutput::err_text(e.to_string())),
                };
                let rel = sandbox.display_rel(&target);
                if !seen_targets.insert(target.clone()) {
                    return Ok(ToolExecutionOutput::err_text(format!(
                        "duplicate target path `{rel}` in patch; zero files modified"
                    )));
                }
                if std::fs::symlink_metadata(&target).is_ok() {
                    return Ok(ToolExecutionOutput::err_text(format!(
                        "cannot add `{rel}`: file already exists (use `*** Update File:`); zero files modified"
                    )));
                }
                if content.len() > cfg.max_file_bytes {
                    return Ok(ToolExecutionOutput::err_text(format!(
                        "new file `{rel}` content is {} bytes, exceeding max_file_bytes ({}); zero files modified",
                        content.len(),
                        cfg.max_file_bytes
                    )));
                }
                planned.push(PlannedOp::Add {
                    target,
                    rel,
                    content,
                });
            }
            PatchOp::Delete { path } => {
                let target = match sandbox.resolve_for_delete(&path) {
                    Ok(p) => p,
                    Err(e) => return Ok(ToolExecutionOutput::err_text(e.to_string())),
                };
                if target == sandbox.root() {
                    return Ok(ToolExecutionOutput::err_text(
                        "cannot delete workspace root; zero files modified",
                    ));
                }
                let rel = sandbox.display_rel(&target);
                if !seen_targets.insert(target.clone()) {
                    return Ok(ToolExecutionOutput::err_text(format!(
                        "duplicate target path `{rel}` in patch; zero files modified"
                    )));
                }
                let meta = match std::fs::symlink_metadata(&target) {
                    Ok(m) => m,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return Ok(ToolExecutionOutput::err_text(format!(
                            "cannot delete `{rel}`: file does not exist; zero files modified"
                        )));
                    }
                    Err(e) => {
                        return Ok(ToolExecutionOutput::err_text(format!(
                            "failed to stat `{rel}`: {e}; zero files modified"
                        )));
                    }
                };
                let is_symlink = meta.file_type().is_symlink();
                if meta.is_dir()
                    || (is_symlink && std::fs::metadata(&target).is_ok_and(|m| m.is_dir()))
                {
                    return Ok(ToolExecutionOutput::err_text(format!(
                        "cannot delete directory `{rel}`; zero files modified"
                    )));
                }
                let ledger_key = if is_symlink {
                    target.clone()
                } else {
                    std::fs::canonicalize(&target).unwrap_or_else(|_| target.clone())
                };
                let expected_hash = if is_symlink {
                    None
                } else {
                    let (_, bytes) = match read_regular_file_bounded(&target, cfg.max_file_bytes) {
                        Ok(res) => res,
                        Err(ReadBoundedError::TooLarge { len, limit }) => {
                            return Ok(ToolExecutionOutput::err_text(format!(
                                "file `{rel}` is {len} bytes, exceeding max_file_bytes ({limit}); cannot verify it is unchanged before deleting (zero files modified)"
                            )));
                        }
                        Err(ReadBoundedError::NotRegularFile) => {
                            return Ok(ToolExecutionOutput::err_text(format!(
                                "`{rel}` is not a regular file; zero files modified"
                            )));
                        }
                        Err(ReadBoundedError::Io(e)) => {
                            return Ok(ToolExecutionOutput::err_text(format!(
                                "failed to read `{rel}`: {e}; zero files modified"
                            )));
                        }
                    };
                    let current = fnv1a64(&bytes);
                    if cfg.require_read_before_edit {
                        let Some(stamp) = read_ledger.get(&ledger_key) else {
                            return Ok(ToolExecutionOutput::err_text(format!(
                                "file `{rel}` has not been read yet; call read_file on `{rel}` before deleting (zero files modified)"
                            )));
                        };
                        if stamp.content_hash != current {
                            return Ok(ToolExecutionOutput::err_text(format!(
                                "file `{rel}` was modified externally since last read; call read_file again before deleting (zero files modified)"
                            )));
                        }
                    }
                    Some(current)
                };
                planned.push(PlannedOp::Delete {
                    target,
                    ledger_key,
                    rel,
                    expected_hash,
                });
            }
            PatchOp::Update { path, hunks } => {
                let target = match sandbox.resolve_existing(&path) {
                    Ok(p) => p,
                    Err(e) => return Ok(ToolExecutionOutput::err_text(e.to_string())),
                };
                let rel = sandbox.display_rel(&target);
                if !seen_targets.insert(target.clone()) {
                    return Ok(ToolExecutionOutput::err_text(format!(
                        "duplicate target path `{rel}` in patch; zero files modified"
                    )));
                }
                let (_meta, raw_bytes) = match read_regular_file_bounded(
                    &target,
                    cfg.max_file_bytes,
                ) {
                    Ok(res) => res,
                    Err(ReadBoundedError::NotRegularFile) => {
                        return Ok(ToolExecutionOutput::err_text(format!(
                            "`{rel}` is not a regular file; zero files modified"
                        )));
                    }
                    Err(ReadBoundedError::TooLarge { len, limit }) => {
                        return Ok(ToolExecutionOutput::err_text(format!(
                            "file `{rel}` is {len} bytes, exceeding max_file_bytes ({limit}); zero files modified"
                        )));
                    }
                    Err(ReadBoundedError::Io(e)) => {
                        return Ok(ToolExecutionOutput::err_text(format!(
                            "failed to read `{rel}`: {e}; zero files modified"
                        )));
                    }
                };
                let expected_hash = fnv1a64(&raw_bytes);
                if cfg.require_read_before_edit {
                    let Some(stamp) = read_ledger.get(&target) else {
                        return Ok(ToolExecutionOutput::err_text(format!(
                            "file `{rel}` has not been read yet; call read_file on `{rel}` before patching (zero files modified)"
                        )));
                    };
                    if stamp.content_hash != expected_hash {
                        return Ok(ToolExecutionOutput::err_text(format!(
                            "file `{rel}` was modified externally since last read; call read_file again before patching (zero files modified)"
                        )));
                    }
                }
                if is_binary_bytes(&raw_bytes) {
                    return Ok(ToolExecutionOutput::err_text(format!(
                        "file `{rel}` appears to be binary; zero files modified"
                    )));
                }
                let existing_raw = match String::from_utf8(raw_bytes) {
                    Ok(s) => s,
                    Err(_) => {
                        return Ok(ToolExecutionOutput::err_text(format!(
                            "file `{rel}` is not valid UTF-8 text; zero files modified"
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
                let had_trailing_nl = norm_body.ends_with('\n');
                let trimmed_body = norm_body.strip_suffix('\n').unwrap_or(&norm_body);
                let mut file_lines: Vec<String> = if trimmed_body.is_empty() && !had_trailing_nl {
                    Vec::new()
                } else {
                    trimmed_body.split('\n').map(String::from).collect()
                };
                let old_lines = file_lines.len();
                let total_hunks = hunks.len();
                for (idx, hunk) in hunks.iter().enumerate() {
                    if let Err(msg) =
                        apply_hunk_lines(&rel, idx, total_hunks, &mut file_lines, hunk)
                    {
                        return Ok(ToolExecutionOutput::err_text(msg));
                    }
                }
                let new_lines = file_lines.len();
                let mut norm_updated = file_lines.join("\n");
                if had_trailing_nl && !file_lines.is_empty() {
                    norm_updated.push('\n');
                }
                // Size-check the exact bytes that will hit disk (after CRLF/BOM restoration) during
                // precheck, so a later item can never fail after earlier items were committed.
                let final_text = match encode_edit_text(
                    &rel,
                    norm_updated,
                    use_crlf,
                    has_bom,
                    cfg.max_file_bytes,
                ) {
                    Ok(text) => text,
                    Err(msg) => {
                        return Ok(ToolExecutionOutput::err_text(format!(
                            "{msg}; zero files modified"
                        )));
                    }
                };
                planned.push(PlannedOp::Update {
                    target,
                    rel,
                    final_text,
                    expected_hash,
                    hunks_applied: total_hunks,
                    old_lines,
                    new_lines,
                });
            }
        }
    }

    // Phase 2: Commit all validated operations.
    let mut added = 0usize;
    let mut updated = 0usize;
    let mut deleted = 0usize;
    let mut total_hunks = 0usize;
    let mut summary_lines = Vec::with_capacity(planned.len());
    let mut affected_paths = Vec::with_capacity(planned.len());

    for op in planned {
        if cancel.is_cancelled() {
            return Err(if affected_paths.is_empty() {
                PatchCancel::NotExecuted("apply_patch cancelled before commit".to_string())
            } else {
                PatchCancel::Unknown(format!(
                    "apply_patch cancelled mid-commit (committed so far: {affected_paths:?})"
                ))
            });
        }
        match op {
            PlannedOp::Add {
                target,
                rel,
                content,
            } => {
                if let Some(parent) = target.parent() {
                    if let Err(e) = std::fs::create_dir_all(parent) {
                        return Ok(ToolExecutionOutput::err_text(format!(
                            "failed to create parent directory for `{rel}`: {e} (committed so far: {affected_paths:?})"
                        )));
                    }
                }
                if let Err(e) = create_new_file_atomically(&target, content.as_bytes()) {
                    return Ok(ToolExecutionOutput::err_text(format!(
                        "failed to create `{rel}`: {e} (committed so far: {affected_paths:?})"
                    )));
                }
                if let Ok(meta) = std::fs::metadata(&target) {
                    let canon = std::fs::canonicalize(&target).unwrap_or_else(|_| target.clone());
                    read_ledger.record(canon, &meta, content.as_bytes());
                }
                added += 1;
                summary_lines.push(format!("A {rel} ({} bytes)", content.len()));
                affected_paths.push(rel);
            }
            PlannedOp::Update {
                target,
                rel,
                final_text,
                expected_hash,
                hunks_applied,
                old_lines,
                new_lines,
            } => {
                if let Err(msg) = verify_unchanged(&target, &rel, expected_hash, cfg.max_file_bytes)
                {
                    return Ok(ToolExecutionOutput::err_text(format!(
                        "{msg} (committed so far: {affected_paths:?})"
                    )));
                }
                match commit_encoded_edit(target, &rel, &final_text, read_ledger, cancel) {
                    Ok(Some(err_out)) => return Ok(err_out),
                    Ok(None) => {}
                    Err(msg) => {
                        return Err(if affected_paths.is_empty() {
                            PatchCancel::NotExecuted(msg)
                        } else {
                            PatchCancel::Unknown(format!(
                                "{msg} (committed so far: {affected_paths:?})"
                            ))
                        });
                    }
                }
                updated += 1;
                total_hunks += hunks_applied;
                summary_lines.push(format!(
                    "M {rel} ({hunks_applied} hunk(s), {old_lines} -> {new_lines} lines)"
                ));
                affected_paths.push(rel);
            }
            PlannedOp::Delete {
                target,
                ledger_key,
                rel,
                expected_hash,
            } => {
                if let Some(hash) = expected_hash {
                    if let Err(msg) = verify_unchanged(&target, &rel, hash, cfg.max_file_bytes) {
                        return Ok(ToolExecutionOutput::err_text(format!(
                            "{msg} (committed so far: {affected_paths:?})"
                        )));
                    }
                }
                if let Err(e) = std::fs::remove_file(&target) {
                    return Ok(ToolExecutionOutput::err_text(format!(
                        "failed to delete `{rel}`: {e} (committed so far: {affected_paths:?})"
                    )));
                }
                read_ledger.remove(&ledger_key);
                deleted += 1;
                summary_lines.push(format!("D {rel}"));
                affected_paths.push(rel);
            }
        }
    }

    let out = format!(
        "[apply_patch: +{added} ~{updated} -{deleted} ({total_hunks} hunk(s))]\n{}",
        summary_lines.join("\n")
    );
    Ok(
        ToolExecutionOutput::ok_text(out).with_details(&ToolResultDetails::ApplyPatch {
            files_added: added,
            files_updated: updated,
            files_deleted: deleted,
            total_hunks,
            affected_paths,
        }),
    )
}
