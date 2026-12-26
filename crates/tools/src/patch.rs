//! Validated multi-file `apply_patch` tool (Codex-compatible patch envelope).
//!
//! Supports creating, updating (multi-hunk), and deleting multiple workspace files in a single
//! tool invocation using a preflight and compensating writes:
//! 1. **Validate & Plan (zero disk writes)**: parse all file operations, verify workspace sandbox
//!    confinement, `max_file_bytes`, `ReadLedger` read-before-edit & external-modification conflict
//!    checks, BOM/CRLF preservation, and exact hunk matching across every file. If any hunk or
//!    file fails validation, zero files are modified on disk.
//! 2. **Commit**: compensate earlier writes on failure, then synchronize `ReadLedger`.

use crate::config::ToolsPluginConfig;
use crate::error::ToolExecOutcome;
use crate::fs_tools::patch_commit::{commit, Change};
use crate::fs_tools::{
    detect_file_eol, encode_edit_text, is_binary_bytes, normalize_lf, read_regular_file_bounded,
    FileEol, ReadBoundedError, ScopedReadLedger,
};
use crate::sandbox::WorkspaceSandbox;
use corin::core::CancelToken;
use elfin_ir::{ToolDefinition, ToolExecutionOutput, ToolSpec};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;

const MAX_PATCH_FILES: usize = 64;
const MAX_PATCH_INPUT_BYTES: usize = 4 * 1024 * 1024;

pub(crate) fn apply_patch_spec() -> ToolSpec {
    ToolSpec::serial(ToolDefinition {
        name: "apply_patch".to_string(),
        description: "Apply a validated multi-file patch inside the workspace with preflight and rollback.".to_string(),
        parameters: json!({
            "type": "object",
            "properties": {
                "patch": {
                    "type": "string",
                    "description": "`*** Begin Patch`..`*** End Patch` with `*** Add File:`, `*** Update File:` (`@@` hunks, optional `*** Move to:`), and `*** Delete File:`."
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
        "Use apply_patch for validated multi-file additions, updates, and deletions in a single call.",
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyPatchArgs {
    #[serde(default)]
    patch: Option<String>,
    #[serde(default)]
    input: Option<String>,
}

#[derive(Debug)]
enum PatchOp {
    Add {
        path: String,
        content: String,
    },
    Update {
        path: String,
        move_to: Option<String>,
        hunks: Vec<PatchHunk>,
    },
    Delete {
        path: String,
    },
}

#[derive(Debug)]
struct PatchHunk {
    anchor: Option<String>,
    old_lines: Vec<String>,
    new_lines: Vec<String>,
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
        .flat_map(|op| match op {
            PatchOp::Add { path, .. } | PatchOp::Delete { path } => vec![path],
            PatchOp::Update { path, move_to, .. } => match move_to {
                Some(dest) => vec![path, dest],
                None => vec![path],
            },
        })
        .collect()
}

fn extract_anchor_hint(raw_after_at: &str) -> Option<String> {
    let trimmed = raw_after_at.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Strip unified-diff range prefix `@@ -a,b +c,d @@ optional_hint` when models emit it.
    let hint = if let Some((_, tail)) = trimmed.split_once("@@") {
        tail.trim()
    } else {
        trimmed
    };
    (!hint.is_empty()).then(|| hint.to_string())
}

fn parse_patch(raw: &str) -> Result<Vec<PatchOp>, String> {
    let norm = normalize_lf(raw);
    let lines: Vec<&str> = norm.split('\n').collect();

    // Do not strip leading spaces so context lines like `" *** End Patch"` inside hunks
    // never prematurely terminate the patch envelope.
    let Some(begin_idx) = lines.iter().position(|l| l.trim_end() == "*** Begin Patch") else {
        return Err("patch must start with a `*** Begin Patch` line".to_string());
    };
    let Some(end_rel) = lines[begin_idx + 1..]
        .iter()
        .rposition(|l| l.trim_end() == "*** End Patch")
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
                if lines[i].is_empty() && (i + 1 == end_idx || lines[i + 1].starts_with("*** ")) {
                    i += 1;
                    break;
                }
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
            let mut move_to = None;
            if i < end_idx {
                if let Some(raw_dest) = lines[i].strip_prefix("*** Move to:") {
                    let dest = raw_dest.trim().to_string();
                    if dest.is_empty() {
                        return Err(
                            "`*** Move to:` requires a non-empty destination path".to_string()
                        );
                    }
                    move_to = Some(dest);
                    i += 1;
                }
            }
            let mut hunks = Vec::new();
            while i < end_idx && !lines[i].starts_with("*** ") {
                let anchor = if let Some(raw_anchor) = lines[i].strip_prefix("@@") {
                    i += 1;
                    extract_anchor_hint(raw_anchor)
                } else if lines[i].trim().is_empty() {
                    i += 1;
                    continue;
                } else if !matches!(lines[i].as_bytes().first(), Some(b' ' | b'-' | b'+')) {
                    return Err(format!(
                        "`*** Update File: {path}` unexpected line {} (`{}`): expected `@@`, ` `, `-`, or `+`",
                        i + 1,
                        lines[i]
                    ));
                } else {
                    None
                };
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
                    } else if cur.is_empty()
                        && (i + 1 == end_idx
                            || lines[i + 1].starts_with("*** ")
                            || lines[i + 1].starts_with("@@"))
                    {
                        i += 1;
                        break;
                    } else if cur.is_empty() {
                        // Models frequently omit the single space on blank context lines.
                        old_lines.push(String::new());
                        new_lines.push(String::new());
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
                    anchor,
                    old_lines,
                    new_lines,
                });
            }
            if hunks.is_empty() && move_to.is_none() {
                return Err(format!(
                    "`*** Update File: {path}` contains no modification hunks"
                ));
            }
            ops.push(PatchOp::Update {
                path,
                move_to,
                hunks,
            });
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
    use crate::fs_tools::common::PatchMatchError;
    let haystack_refs: Vec<&str> = file_lines.iter().map(String::as_str).collect();
    let needle_refs: Vec<&str> = hunk.old_lines.iter().map(String::as_str).collect();
    match crate::fs_tools::common::find_patch_line_match(
        &haystack_refs,
        &needle_refs,
        hunk.anchor.as_deref(),
    ) {
        Ok((start, indent_adj)) => {
            file_lines.splice(
                start..start + hunk.old_lines.len(),
                hunk.new_lines.iter().map(|l| indent_adj.apply_to_line(l)),
            );
            Ok(())
        }
        Err(PatchMatchError::Ambiguous(starts)) => {
            let locations =
                crate::fs_tools::common::format_ambiguous_line_matches(&haystack_refs, &starts, 8);
            Err(format!(
                "[update `{rel}` hunk {}/{total_hunks} failed; zero files modified] hunk matched {} locations in `{rel}`; include more surrounding context lines or a `@@ <symbol>` anchor:{locations}",
                hunk_idx + 1,
                starts.len()
            ))
        }
        Err(e @ (PatchMatchError::AnchorMismatch | PatchMatchError::AnchorNotFound)) => {
            let reason = if e == PatchMatchError::AnchorNotFound {
                "anchor not found"
            } else {
                "context did not match within anchored section"
            };
            Err(format!("[update `{rel}` hunk {}/{total_hunks} failed; zero files modified] {reason}: @@ {}", hunk_idx + 1, hunk.anchor.as_deref().unwrap_or_default()))
        }
        Err(PatchMatchError::NotFound) => {
            let probe = hunk
                .old_lines
                .iter()
                .map(|l| l.trim())
                .find(|l| l.len() >= 4)
                .unwrap_or("");
            let hint_excerpt = if !probe.is_empty() {
                file_lines
                    .iter()
                    .position(|l| l.contains(probe))
                    .map(|idx| {
                        let s = idx.saturating_sub(2);
                        let e = (idx + 4).min(file_lines.len());
                        format!(
                            "\nclosest region (lines {}-{}):\n{}",
                            s + 1,
                            e,
                            file_lines[s..e].join("\n")
                        )
                    })
                    .unwrap_or_default()
            } else {
                String::new()
            };
            Err(format!(
                "[update `{rel}` hunk {}/{total_hunks} failed; zero files modified] context/removed lines not found in `{rel}`{hint_excerpt}",
                hunk_idx + 1
            ))
        }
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
            return Ok(ToolExecutionOutput::invalid_args_text(format!(
                "invalid apply_patch arguments: {e}"
            )));
        }
    };
    let patch_body =
        match elfin_ir::select_apply_patch_body(parsed.patch.as_deref(), parsed.input.as_deref()) {
            Ok(body) => body,
            Err(msg) => {
                return Ok(ToolExecutionOutput::invalid_args_text(format!(
                    "invalid apply_patch arguments: {msg}"
                )));
            }
        };
    if patch_body.len() > MAX_PATCH_INPUT_BYTES {
        return Ok(ToolExecutionOutput::err_text(format!(
            "patch input is {} bytes, exceeding maximum ({MAX_PATCH_INPUT_BYTES} bytes)",
            patch_body.len()
        )));
    }
    let ops = match parse_patch(patch_body) {
        Ok(o) => o,
        Err(e) => return Ok(ToolExecutionOutput::err_text(e)),
    };

    // Phase 1: Validate every file and compute final buffers before touching disk.
    let mut seen_targets = HashSet::new();
    let mut planned = Vec::with_capacity(ops.len());
    let single = ops.len() == 1;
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
                planned.push(Change::add(target, rel, content));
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
                if is_symlink {
                    if !single {
                        return Ok(ToolExecutionOutput::err_text(
                            "remove symlinks separately; zero files modified",
                        ));
                    }
                    if cancel.is_cancelled() {
                        return Err(PatchCancel::NotExecuted("patch cancelled".into()));
                    }
                    return Ok(crate::fs_tools::patch_commit::unlink(
                        &target,
                        rel,
                        read_ledger,
                    ));
                }
                let ledger_key =
                    crate::sandbox::canonicalize(&target).unwrap_or_else(|_| target.clone());
                let before = {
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
                    if cfg.require_read_before_edit {
                        let Some(stamp) = read_ledger.get(&ledger_key) else {
                            return Ok(ToolExecutionOutput::err_text(format!(
                                "file `{rel}` has not been read yet; call read_file on `{rel}` before deleting (zero files modified)"
                            )));
                        };
                        if !stamp.matches_bytes(&bytes) {
                            return Ok(ToolExecutionOutput::err_text(format!(
                                "file `{rel}` was modified externally since last read; call read_file again before deleting (zero files modified)"
                            )));
                        }
                    }
                    bytes
                };
                planned.push(Change::delete(ledger_key, rel, before, meta.permissions()));
            }
            PatchOp::Update {
                path,
                move_to,
                hunks,
            } => {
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
                let (meta, raw_bytes) = match read_regular_file_bounded(&target, cfg.max_file_bytes)
                {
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
                if cfg.require_read_before_edit {
                    let Some(stamp) = read_ledger.get(&target) else {
                        return Ok(ToolExecutionOutput::err_text(format!(
                            "file `{rel}` has not been read yet; call read_file on `{rel}` before patching (zero files modified)"
                        )));
                    };
                    if !stamp.matches_bytes(&raw_bytes) {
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
                if let Some(dest_raw) = move_to {
                    let dest = match sandbox.resolve_for_write(&dest_raw) {
                        Ok(p) => p,
                        Err(e) => return Ok(ToolExecutionOutput::err_text(e.to_string())),
                    };
                    let requested_dest = sandbox.resolve_for_delete(&dest_raw).ok();
                    let case_only_rename = dest == target
                        && requested_dest
                            .as_ref()
                            .is_some_and(|req| req.file_name() != target.file_name());
                    let actual_dest = if case_only_rename {
                        requested_dest.unwrap_or(dest)
                    } else {
                        dest
                    };
                    let dest_rel = sandbox.display_rel(&actual_dest);
                    if actual_dest != target {
                        if !seen_targets.insert(actual_dest.clone()) {
                            return Ok(ToolExecutionOutput::err_text(format!(
                                "duplicate target path `{dest_rel}` in patch; zero files modified"
                            )));
                        }
                        if !case_only_rename && std::fs::symlink_metadata(&actual_dest).is_ok() {
                            return Ok(ToolExecutionOutput::err_text(format!(
                                "cannot move `{rel}` to `{dest_rel}`: destination already exists; zero files modified"
                            )));
                        }
                        planned.push(Change::delete(
                            target,
                            rel,
                            existing_raw.into_bytes(),
                            meta.permissions(),
                        ));
                        planned.push(Change::add_with_unix_mode(
                            actual_dest,
                            dest_rel,
                            final_text,
                            Change::unix_mode(&meta.permissions()),
                        ));
                    } else {
                        planned.push(Change::update(
                            target,
                            rel,
                            existing_raw.into_bytes(),
                            meta.permissions(),
                            final_text,
                            total_hunks,
                            (old_lines, new_lines),
                        ));
                    }
                } else {
                    planned.push(Change::update(
                        target,
                        rel,
                        existing_raw.into_bytes(),
                        meta.permissions(),
                        final_text,
                        total_hunks,
                        (old_lines, new_lines),
                    ));
                }
            }
        }
    }
    commit(&planned, read_ledger, || cancel.is_cancelled()).map_err(|(started, msg)| {
        if started {
            PatchCancel::Unknown(msg)
        } else {
            PatchCancel::NotExecuted(msg)
        }
    })
}

#[cfg(test)]
mod anchor_tests {
    use crate::fs_tools::common::{
        find_patch_line_match as locate, IndentAdjustment, PatchMatchError as Error,
    };

    #[test]
    fn anchored_hunks_cannot_escape_their_section() {
        let lines = [
            "fn a()",
            "    old",
            "pub async fn b()",
            "        old",
            "fn c()",
            "    other",
        ];
        assert_eq!(
            locate(&lines, &["    old"], Some("fn b")),
            Ok((3, IndentAdjustment::AddPrefix("    ".into())))
        );
        assert_eq!(
            locate(&lines, &["    other"], Some("fn b")),
            Err(Error::AnchorMismatch)
        );
        assert_eq!(
            locate(&lines, &["        old", "fn c()"], Some("fn b")),
            Err(Error::AnchorMismatch)
        );
        assert_eq!(
            locate(&lines, &lines[2..4], Some("fn b")),
            Ok((2, IndentAdjustment::None))
        );
        assert_eq!(
            locate(&lines, &["    old"], Some("fn ")),
            Err(Error::Ambiguous(vec![1, 3]))
        );
        assert_eq!(
            locate(&lines, &["    other"], Some("fn missing")),
            Err(Error::AnchorNotFound)
        );
    }
}

#[cfg(all(test, unix))]
#[test]
fn move_to_preserves_executable_bits_without_special_bits() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let sandbox = WorkspaceSandbox::new(dir.path()).unwrap();
    let src = dir.path().join("source");
    std::fs::write(&src, "old\n").unwrap();
    std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o7751)).unwrap();
    let cfg = ToolsPluginConfig {
        enable_write: true,
        require_read_before_edit: false,
        ..Default::default()
    };
    let ledger = crate::fs_tools::common::ReadLedger::default();
    let patch="*** Begin Patch\n*** Update File: source\n*** Move to: dest\n@@\n-old\n+new\n*** End Patch";
    let result = exec_apply_patch(
        &sandbox,
        &cfg,
        ledger.for_session(None),
        serde_json::json!({"patch":patch}),
        &CancelToken::new(),
    );
    let ToolExecOutcome::Completed(out) = result else {
        panic!("move cancelled")
    };
    assert!(!out.is_error, "{:?}", out.content);
    let dest = dir.path().join("dest");
    assert!(!src.exists());
    assert_eq!(std::fs::read_to_string(&dest).unwrap(), "new\n");
    assert_eq!(
        dest.metadata().unwrap().permissions().mode() & 0o7777,
        0o751
    );
}
