//! Deterministic cumulative file-operation tracking for compaction checkpoints.
//!
//! Modeled after `pi`'s file-tracking pass, scanning the immutable authoritative prefix
//! `authoritative_messages[..covered_until]` directly so `<read-files>` and `<modified-files>`
//! stay 100% authoritative across repeated compactions with zero LLM token overhead.

use elfin_ir::{
    extract_apply_patch_bodies, extract_apply_patch_header_paths, ContentBlock, Message,
};
use serde_json::Value;
use std::collections::{BTreeSet, HashSet};

const MAX_TRACKED_FILES_PER_SECTION: usize = 64;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct TrackedFileOps {
    pub(crate) read_files: Vec<String>,
    pub(crate) modified_files: Vec<String>,
}

impl TrackedFileOps {
    pub(crate) fn is_empty(&self) -> bool {
        self.read_files.is_empty() && self.modified_files.is_empty()
    }
}

/// Collect cumulative read-only and modified file paths from **succeeded** (`!is_error`) tool calls
/// in `prefix`. Failed, denied, or uncompleted tool calls are ignored so post-compaction turns are
/// never misled into believing a rejected edit took effect. Any path that was modified is omitted
/// from `read_files` to avoid redundant entries.
pub(crate) fn collect_file_ops(prefix: &[Message]) -> TrackedFileOps {
    let succeeded_ids: HashSet<&str> = prefix
        .iter()
        .filter_map(|msg| match msg {
            Message::ToolResult(tr) if !tr.is_error => Some(tr.tool_call_id.as_str()),
            _ => None,
        })
        .collect();

    let mut read_set: BTreeSet<String> = BTreeSet::new();
    let mut modified_set: BTreeSet<String> = BTreeSet::new();

    for msg in prefix {
        let Message::Assistant(asst) = msg else {
            continue;
        };
        for block in &asst.content {
            let ContentBlock::ToolCall {
                id,
                name,
                arguments,
                incomplete: false,
                ..
            } = block
            else {
                continue;
            };
            if !succeeded_ids.contains(id.as_str()) {
                continue;
            }
            match name.as_str() {
                "read_file" | "read" | "view_file" => {
                    if let Some(p) = extract_path_field(arguments) {
                        read_set.insert(p);
                    }
                }
                "edit_file" | "edit" | "write_file" | "write" | "delete_file" => {
                    if let Some(p) = extract_path_field(arguments) {
                        modified_set.insert(p);
                    }
                }
                "apply_patch" => {
                    for body in extract_apply_patch_bodies(arguments) {
                        for raw in extract_apply_patch_header_paths(body) {
                            if let Some(p) = clean_tracked_path(&raw) {
                                modified_set.insert(p);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    for modified in &modified_set {
        read_set.remove(modified);
    }

    TrackedFileOps {
        read_files: read_set
            .into_iter()
            .take(MAX_TRACKED_FILES_PER_SECTION)
            .collect(),
        modified_files: modified_set
            .into_iter()
            .take(MAX_TRACKED_FILES_PER_SECTION)
            .collect(),
    }
}

/// Strip any previously appended `<read-files>` / `<modified-files>` XML blocks.
pub(crate) fn strip_file_tracking_tags(summary: &str) -> String {
    strip_tag_block(
        &strip_tag_block(summary, "<read-files>", "</read-files>"),
        "<modified-files>",
        "</modified-files>",
    )
}

/// Strip any previously appended `<read-files>` / `<modified-files>` tags and attach the fresh
/// deterministic file lists so post-compaction turns never lose exact workspace file paths.
pub(crate) fn append_file_tracking_sections(summary: &str, ops: &TrackedFileOps) -> String {
    let stripped = strip_file_tracking_tags(summary);
    let base = stripped.trim_end();
    if ops.is_empty() {
        return base.to_string();
    }
    let mut out = String::from(base);
    if !ops.read_files.is_empty() {
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        out.push_str("<read-files>\n");
        for path in &ops.read_files {
            out.push_str(path);
            out.push('\n');
        }
        out.push_str("</read-files>");
    }
    if !ops.modified_files.is_empty() {
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        out.push_str("<modified-files>\n");
        for path in &ops.modified_files {
            out.push_str(path);
            out.push('\n');
        }
        out.push_str("</modified-files>");
    }
    out
}

fn extract_path_field(args: &Value) -> Option<String> {
    let raw = args
        .get("path")
        .or_else(|| args.get("file_path"))
        .or_else(|| args.get("target_file"))
        .and_then(Value::as_str)?;
    clean_tracked_path(raw)
}

fn clean_tracked_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim().replace('\\', "/");
    let stripped = trimmed.strip_prefix("./").unwrap_or(&trimmed);
    if stripped.is_empty()
        || stripped == "."
        || stripped
            .chars()
            .any(|c| c.is_control() || matches!(c, '<' | '>'))
    {
        None
    } else {
        Some(stripped.to_string())
    }
}

fn strip_tag_block(input: &str, open_tag: &str, close_tag: &str) -> String {
    let mut current = input.to_string();
    while let Some(start) = current.find(open_tag) {
        let after_open = start + open_tag.len();
        let Some(rel_end) = current[after_open..].find(close_tag) else {
            break;
        };
        let end = after_open + rel_end + close_tag.len();
        let mut next = String::with_capacity(current.len());
        next.push_str(current[..start].trim_end());
        let tail = current[end..].trim_start();
        if !next.is_empty() && !tail.is_empty() {
            next.push_str("\n\n");
        }
        next.push_str(tail);
        current = next;
    }
    current
}
