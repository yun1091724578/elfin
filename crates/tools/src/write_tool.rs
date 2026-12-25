//! Dedicated `write_file` tool for creating new files or atomically overwriting existing ones.
//!
//! Keeps whole-file creation/overwrite separate from `edit_file`'s surgical replacement API while
//! enforcing workspace confinement, `max_file_bytes`, and `ReadLedger` read-before-overwrite /
//! external-modification conflict protection.

use crate::config::ToolsPluginConfig;
use crate::error::ToolExecOutcome;
use crate::fs_tools::{
    create_new_file_atomically, detect_file_eol, finalize_and_write_edit, fnv1a64, is_binary_bytes,
    normalize_lf, read_regular_file_bounded, FileEol, ReadBoundedError, ScopedReadLedger,
    WriteEditParams,
};
use crate::sandbox::WorkspaceSandbox;
use corin::core::CancelToken;
use elfin_ir::{ToolDefinition, ToolExecutionOutput, ToolResultDetails, ToolSpec};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WriteFileArgs {
    path: String,
    content: String,
}

/// Return the [`ToolSpec`] for `write_file`.
pub(crate) fn write_file_spec() -> ToolSpec {
    ToolSpec::serial(ToolDefinition {
        name: "write_file".to_string(),
        description: "Create a new workspace file (auto-creating parent dirs) or overwrite an existing file (read_file first).".to_string(),
        parameters: json!({
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Workspace file path."
                },
                "content": {
                    "type": "string",
                    "description": "Full UTF-8 file content."
                }
            },
            "required": ["path", "content"],
            "additionalProperties": false
        }),
        strict: None,
    })
    .with_idempotent(true)
    .with_source("builtin")
    .with_usage_hint(
        "Use write_file for creating new files or replacing an entire existing file.",
    )
}

/// Execute `write_file` inside the workspace sandbox with cooperative cancellation.
pub(crate) fn exec_write_file(
    sandbox: &WorkspaceSandbox,
    cfg: &ToolsPluginConfig,
    read_ledger: ScopedReadLedger<'_>,
    args: Value,
    cancel: &CancelToken,
) -> crate::error::ToolExecOutcome {
    match exec_write_file_inner(sandbox, cfg, read_ledger, args, cancel) {
        Ok(out) => crate::error::ToolExecOutcome::Completed(out),
        Err(message) => crate::error::ToolExecOutcome::Cancelled {
            certainty: "not_executed",
            message,
        },
    }
}

fn exec_write_file_inner(
    sandbox: &WorkspaceSandbox,
    cfg: &ToolsPluginConfig,
    read_ledger: ScopedReadLedger<'_>,
    args: Value,
    cancel: &CancelToken,
) -> Result<ToolExecutionOutput, String> {
    if !cfg.enable_write {
        return Ok(ToolExecutionOutput::err_text(
            "write_file is disabled by workspace configuration",
        ));
    }
    if cancel.is_cancelled() {
        return Err("write_file cancelled".to_string());
    }
    let parsed: WriteFileArgs = match serde_json::from_value(args) {
        Ok(a) => a,
        Err(e) => {
            return Ok(ToolExecutionOutput::invalid_args_text(format!(
                "invalid write_file arguments: {e}"
            )));
        }
    };

    let target = match sandbox.resolve_for_write(&parsed.path) {
        Ok(p) => p,
        Err(e) => return Ok(ToolExecutionOutput::err_text(e.to_string())),
    };
    let rel = sandbox.display_rel(&target);

    if std::fs::symlink_metadata(&target).is_err() {
        read_ledger.remove(&target);
        if parsed.content.len() > cfg.max_file_bytes {
            return Ok(ToolExecutionOutput::err_text(format!(
                "new file `{rel}` content is {} bytes, exceeding max_file_bytes ({})",
                parsed.content.len(),
                cfg.max_file_bytes
            )));
        }
        if cancel.is_cancelled() {
            return Err("write_file cancelled".to_string());
        }
        if let Some(parent) = target.parent() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                return Ok(ToolExecutionOutput::err_text(format!(
                    "failed to create parent directory for `{rel}`: {e}"
                )));
            }
        }
        if let Err(e) = create_new_file_atomically(&target, parsed.content.as_bytes()) {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                return Ok(ToolExecutionOutput::err_text(format!(
                    "file `{rel}` already exists (created concurrently); call read_file before overwriting"
                )));
            }
            return Ok(ToolExecutionOutput::err_text(format!(
                "failed to create `{rel}`: {e}"
            )));
        }
        let fingerprint = std::fs::metadata(&target).ok().map(|meta| {
            let canon = crate::sandbox::canonicalize(&target).unwrap_or_else(|_| target.clone());
            read_ledger
                .record(canon, &meta, parsed.content.as_bytes())
                .to_ir_fingerprint(rel.clone())
        });
        let line_count = parsed.content.lines().count();
        return Ok(ToolExecutionOutput::ok_text(format!(
            "[created: {rel} ({} bytes, {line_count} lines)]",
            parsed.content.len()
        ))
        .with_details(&ToolResultDetails::WriteFile {
            path: rel,
            created: true,
            bytes: parsed.content.len(),
            lines: Some(line_count),
        })
        .with_file_read_receipts(
            fingerprint
                .into_iter()
                .map(elfin_ir::FileReadReceipt::Stamp)
                .collect(),
        ));
    }

    if target.is_dir() {
        return Ok(ToolExecutionOutput::err_text(format!(
            "cannot overwrite directory `{rel}`"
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
                "file `{rel}` already exists and has not been read yet; call read_file on `{rel}` before overwriting"
            )));
        };
        let current_hash = fnv1a64(&raw_bytes);
        if !stamp.matches_bytes(&raw_bytes) {
            return Ok(ToolExecutionOutput::err_text(format!(
                "file `{rel}` was modified externally since it was last read ({} -> {} bytes, content conflict); call read_file again before overwriting",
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
            "file `{rel}` appears to be binary and cannot be overwritten as UTF-8 text"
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
    let old_lines = normalize_lf(body).lines().count();
    let norm_updated = normalize_lf(&parsed.content);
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

    Ok(ToolExecutionOutput::ok_text(format!(
        "[overwrote: {rel} | {old_lines} -> {new_lines} lines]"
    ))
    .with_details(&ToolResultDetails::WriteFile {
        path: rel,
        created: false,
        bytes: parsed.content.len(),
        lines: Some(new_lines),
    })
    .with_file_read_receipts(
        fingerprint
            .into_iter()
            .map(elfin_ir::FileReadReceipt::Stamp)
            .collect(),
    ))
}

pub(crate) fn delete_file_spec() -> ToolSpec {
    ToolSpec::serial(ToolDefinition {
        name: "delete_file".to_string(),
        description: "Delete a file inside the workspace (not directories).".to_string(),
        parameters: json!({
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Workspace file path."
                }
            },
            "required": ["path"],
            "additionalProperties": false
        }),
        strict: None,
    })
    .with_destructive(true)
    .with_source("builtin")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteFileArgs {
    path: String,
}

pub(crate) fn exec_delete_file(
    sandbox: &WorkspaceSandbox,
    cfg: &ToolsPluginConfig,
    read_ledger: ScopedReadLedger<'_>,
    args: Value,
    cancel: &CancelToken,
) -> ToolExecOutcome {
    if cancel.is_cancelled() {
        return ToolExecOutcome::Cancelled {
            certainty: "not_executed",
            message: "delete_file cancelled".to_string(),
        };
    }
    if !cfg.enable_write {
        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(
            "delete_file is disabled (enable_write=false)",
        ));
    }
    let parsed: DeleteFileArgs = match serde_json::from_value(args) {
        Ok(a) => a,
        Err(e) => {
            return ToolExecOutcome::Completed(ToolExecutionOutput::invalid_args_text(format!(
                "invalid delete_file arguments: {e}"
            )));
        }
    };
    let target = match sandbox.resolve_for_delete(&parsed.path) {
        Ok(p) => p,
        Err(e) => return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(e.to_string())),
    };
    if target == sandbox.root() {
        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(
            "cannot delete workspace root",
        ));
    }
    let rel = sandbox.display_rel(&target);
    let meta = match std::fs::symlink_metadata(&target) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                "file `{rel}` does not exist"
            )));
        }
        Err(e) => {
            return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                "failed to stat `{rel}`: {e}"
            )));
        }
    };
    let is_symlink = meta.file_type().is_symlink();
    if meta.is_dir() {
        let kind = if is_symlink {
            "directory symlink"
        } else {
            "directory"
        };
        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
            "delete_file only deletes files or file symlinks, not {kind} `{rel}`"
        )));
    }
    if cancel.is_cancelled() {
        return ToolExecOutcome::Cancelled {
            certainty: "not_executed",
            message: "delete_file cancelled".to_string(),
        };
    }
    let ledger_key = if is_symlink {
        target.clone()
    } else {
        crate::sandbox::canonicalize(&target).unwrap_or_else(|_| target.clone())
    };
    if let Err(e) = std::fs::remove_file(&target) {
        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
            "failed to delete `{rel}`: {e}"
        )));
    }
    read_ledger.remove(&ledger_key);
    ToolExecOutcome::Completed(
        ToolExecutionOutput::ok_text(format!("deleted `{rel}`"))
            .with_details(&ToolResultDetails::DeleteFile {
                path: rel.clone(),
                deleted_symlink: is_symlink,
            })
            .with_file_read_receipts(vec![elfin_ir::FileReadReceipt::Deleted { path: rel }]),
    )
}
