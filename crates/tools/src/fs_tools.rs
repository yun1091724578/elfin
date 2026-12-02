//! Workspace-sandboxed filesystem tools: `read_file`, `edit_file`, and `search_files`.

use crate::config::ToolsPluginConfig;
use crate::sandbox::WorkspaceSandbox;
use cordis::core::CancelToken;
use cordis_agent_ir::{ToolDefinition, ToolExecutionOutput, ToolSpec};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

const BINARY_PROBE_BYTES: usize = 8192;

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
                    "description": "Maximum number of lines to read (default: 200)."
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
        description: "Deterministically replace exact text in an existing workspace file, or create a new file when create_if_missing is true.".to_string(),
        parameters: json!({
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path inside the workspace to edit or create."
                },
                "old_text": {
                    "type": "string",
                    "description": "Exact existing text to replace (must match uniquely unless replace_all is true). Omit or leave empty only when creating a new file with create_if_missing: true."
                },
                "new_text": {
                    "type": "string",
                    "description": "Replacement text (or full contents when creating a new file)."
                },
                "replace_all": {
                    "type": "boolean",
                    "description": "Replace every occurrence of old_text instead of requiring a unique match (default: false)."
                },
                "create_if_missing": {
                    "type": "boolean",
                    "description": "Create the file (and missing parent dirs inside workspace) if it does not exist yet (default: false)."
                }
            },
            "required": ["path", "new_text"],
            "additionalProperties": false
        }),
        strict: None,
    })
}

pub(crate) fn search_files_spec() -> ToolSpec {
    ToolSpec::read_only_parallel(ToolDefinition {
        name: "search_files".to_string(),
        description: "Recursively list files or search UTF-8 text inside the workspace (skipping .git, target, node_modules).".to_string(),
        parameters: json!({
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Substring to search inside files. Omit or leave empty to list matching file paths."
                },
                "path": {
                    "type": "string",
                    "description": "Optional directory or file path inside the workspace (default: '.')."
                },
                "glob": {
                    "type": "string",
                    "description": "Optional wildcard pattern (supports '*' and '?') matched against filename or relative path, e.g. '*.rs'."
                },
                "case_sensitive": {
                    "type": "boolean",
                    "description": "Whether text search is case-sensitive (default: true)."
                },
                "max_results": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Maximum number of hits or file paths to return."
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
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EditFileArgs {
    path: String,
    #[serde(default)]
    old_text: Option<String>,
    new_text: String,
    #[serde(default)]
    replace_all: bool,
    #[serde(default)]
    create_if_missing: bool,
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
}

fn default_true() -> bool {
    true
}

pub(crate) fn exec_read_file(
    sandbox: &WorkspaceSandbox,
    cfg: &ToolsPluginConfig,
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
        Err(e) => return ToolExecutionOutput::err_text(e),
    };
    if path.is_dir() {
        return ToolExecutionOutput::err_text(format!(
            "`{}` is a directory; use `search_files` to inspect directory contents",
            sandbox.display_rel(&path)
        ));
    }
    let meta = match std::fs::metadata(&path) {
        Ok(m) => m,
        Err(e) => return ToolExecutionOutput::err_text(format!("cannot stat file: {e}")),
    };
    if meta.len() as usize > cfg.max_file_bytes {
        return ToolExecutionOutput::err_text(format!(
            "file `{}` is {} bytes, exceeding max_file_bytes ({})",
            sandbox.display_rel(&path),
            meta.len(),
            cfg.max_file_bytes
        ));
    }
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => return ToolExecutionOutput::err_text(format!("failed to read file: {e}")),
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

    let rel = sandbox.display_rel(&path);
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        return ToolExecutionOutput::ok_text(format!("[file: {rel} | empty (0 lines)]"));
    }

    let offset = parsed.offset.unwrap_or(1).max(1);
    let limit = parsed
        .limit
        .unwrap_or(200)
        .clamp(1, cfg.max_read_lines.max(1));
    let total = lines.len();
    if offset > total {
        return ToolExecutionOutput::err_text(format!(
            "offset {offset} exceeds total line count ({total}) of `{rel}`"
        ));
    }

    let start_idx = offset - 1;
    let end_idx = (start_idx + limit).min(total);
    let mut out = String::new();
    out.push_str(&format!(
        "[file: {rel} | lines {offset}-{end_idx} of {total}]\n"
    ));
    for (idx, line) in lines[start_idx..end_idx].iter().enumerate() {
        out.push_str(&format!("{}: {line}\n", offset + idx));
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

pub(crate) fn exec_edit_file(
    sandbox: &WorkspaceSandbox,
    cfg: &ToolsPluginConfig,
    args: Value,
) -> ToolExecutionOutput {
    if !cfg.enable_write {
        return ToolExecutionOutput::err_text("edit_file is disabled by workspace configuration");
    }
    let parsed: EditFileArgs = match serde_json::from_value(args) {
        Ok(a) => a,
        Err(e) => {
            return ToolExecutionOutput::err_text(format!("invalid edit_file arguments: {e}"))
        }
    };
    let target = match sandbox.resolve_for_write(&parsed.path) {
        Ok(p) => p,
        Err(e) => return ToolExecutionOutput::err_text(e),
    };
    let rel = sandbox.display_rel(&target);

    if !target.exists() {
        if !parsed.create_if_missing {
            return ToolExecutionOutput::err_text(format!(
                "file `{rel}` does not exist (pass create_if_missing: true to create a new file)"
            ));
        }
        if parsed.old_text.as_deref().is_some_and(|s| !s.is_empty()) {
            return ToolExecutionOutput::err_text(
                "cannot specify non-empty old_text when creating a new file",
            );
        }
        if let Some(parent) = target.parent() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                return ToolExecutionOutput::err_text(format!(
                    "failed to create parent directory for `{rel}`: {e}"
                ));
            }
        }
        if let Err(e) = std::fs::write(&target, parsed.new_text.as_bytes()) {
            return ToolExecutionOutput::err_text(format!("failed to create `{rel}`: {e}"));
        }
        let line_count = parsed.new_text.lines().count();
        return ToolExecutionOutput::ok_text(format!(
            "[created: {rel} ({} bytes, {line_count} lines)]",
            parsed.new_text.len()
        ));
    }

    if target.is_dir() {
        return ToolExecutionOutput::err_text(format!("cannot edit directory `{rel}`"));
    }
    let old_text = match parsed.old_text.as_deref() {
        Some(s) if !s.is_empty() => s,
        _ => {
            return ToolExecutionOutput::err_text(
                "old_text must be non-empty when editing an existing file",
            );
        }
    };
    let meta = match std::fs::metadata(&target) {
        Ok(m) => m,
        Err(e) => return ToolExecutionOutput::err_text(format!("cannot stat `{rel}`: {e}")),
    };
    if meta.len() as usize > cfg.max_file_bytes {
        return ToolExecutionOutput::err_text(format!(
            "file `{rel}` is {} bytes, exceeding max_file_bytes ({})",
            meta.len(),
            cfg.max_file_bytes
        ));
    }
    let existing = match std::fs::read_to_string(&target) {
        Ok(s) => s,
        Err(e) => return ToolExecutionOutput::err_text(format!("failed to read `{rel}`: {e}")),
    };

    let matches = existing.matches(old_text).count();
    if matches == 0 {
        return ToolExecutionOutput::err_text(format!(
            "old_text not found in `{rel}`; call read_file to verify exact whitespace and indentation"
        ));
    }
    if matches > 1 && !parsed.replace_all {
        return ToolExecutionOutput::err_text(format!(
            "old_text matched {matches} locations in `{rel}`; provide more surrounding context or set replace_all: true"
        ));
    }

    let updated = if parsed.replace_all {
        existing.replace(old_text, &parsed.new_text)
    } else {
        existing.replacen(old_text, &parsed.new_text, 1)
    };
    let old_lines = existing.lines().count();
    let new_lines = updated.lines().count();
    if let Err(e) = std::fs::write(&target, updated.as_bytes()) {
        return ToolExecutionOutput::err_text(format!("failed to write `{rel}`: {e}"));
    }

    ToolExecutionOutput::ok_text(format!(
        "[edited: {rel} | replaced {matches} occurrence(s), {old_lines} -> {new_lines} lines]"
    ))
}

pub(crate) fn exec_search_files(
    sandbox: &WorkspaceSandbox,
    cfg: &ToolsPluginConfig,
    args: Value,
    cancel: &CancelToken,
) -> ToolExecutionOutput {
    let parsed: SearchFilesArgs = match serde_json::from_value(args) {
        Ok(a) => a,
        Err(e) => {
            return ToolExecutionOutput::err_text(format!("invalid search_files arguments: {e}"));
        }
    };
    let start_raw = parsed.path.as_deref().unwrap_or(".");
    let start_path = match sandbox.resolve_existing(start_raw) {
        Ok(p) => p,
        Err(e) => return ToolExecutionOutput::err_text(e),
    };
    let max_results = parsed
        .max_results
        .unwrap_or(cfg.max_search_results)
        .clamp(1, cfg.max_search_results.max(1));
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
    if start_path.is_file() {
        files.push(start_path);
    } else {
        walk_workspace_files(
            sandbox,
            &start_path,
            &ignore_set,
            &mut visited_dirs,
            &mut files,
            cancel,
        );
    }

    if cancel.is_cancelled() {
        return ToolExecutionOutput::err_text("search_files cancelled");
    }

    let mut hits: Vec<String> = Vec::new();
    let mut truncated = false;

    for file in files {
        if cancel.is_cancelled() {
            return ToolExecutionOutput::err_text("search_files cancelled");
        }
        let rel = sandbox.display_rel(&file);
        if let Some(pat) = glob {
            let file_name = file
                .file_name()
                .map(|s| s.to_string_lossy())
                .unwrap_or_default();
            if !wildcard_match(pat, &rel) && !wildcard_match(pat, &file_name) {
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

        let Ok(meta) = std::fs::metadata(&file) else {
            continue;
        };
        if meta.len() as usize > cfg.max_file_bytes {
            continue;
        }
        let Ok(bytes) = std::fs::read(&file) else {
            continue;
        };
        if is_binary_bytes(&bytes) {
            continue;
        }
        let Ok(text) = String::from_utf8(bytes) else {
            continue;
        };
        for (idx, line) in text.lines().enumerate() {
            let matched = if parsed.case_sensitive {
                line.contains(q)
            } else {
                line.to_lowercase()
                    .contains(needle_lower.as_deref().unwrap_or(""))
            };
            if matched {
                if hits.len() >= max_results {
                    truncated = true;
                    break;
                }
                let trimmed = truncate_line(line.trim(), 240);
                hits.push(format!("{rel}:{}: {trimmed}", idx + 1));
            }
        }
        if truncated {
            break;
        }
    }

    if hits.is_empty() {
        return ToolExecutionOutput::ok_text("[search_files: 0 matches]".to_string());
    }
    let mut out = hits.join("\n");
    if truncated {
        out.push_str(&format!("\n[truncated at max_results={max_results}]"));
    }
    ToolExecutionOutput::ok_text(out)
}

fn walk_workspace_files(
    sandbox: &WorkspaceSandbox,
    dir: &Path,
    ignore_dirs: &HashSet<&str>,
    visited_dirs: &mut HashSet<PathBuf>,
    out_files: &mut Vec<PathBuf>,
    cancel: &CancelToken,
) {
    if cancel.is_cancelled() {
        return;
    }
    let Ok(canon_dir) = std::fs::canonicalize(dir) else {
        return;
    };
    if !canon_dir.starts_with(sandbox.root()) || !visited_dirs.insert(canon_dir.clone()) {
        return;
    }
    let Ok(entries) = std::fs::read_dir(&canon_dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|d| d.path())).collect();
    children.sort();
    for child in children {
        if cancel.is_cancelled() {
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
        if canon_child.is_dir() {
            if ignore_dirs.contains(name) {
                continue;
            }
            walk_workspace_files(
                sandbox,
                &canon_child,
                ignore_dirs,
                visited_dirs,
                out_files,
                cancel,
            );
        } else if canon_child.is_file() {
            out_files.push(canon_child);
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

/// Simple deterministic wildcard matcher supporting `*` and `?` (O(N*M) two-pointer algorithm,
/// zero regex dependency, immune to ReDoS).
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_matcher_handles_stars_and_questions() {
        assert!(wildcard_match("*.rs", "main.rs"));
        assert!(wildcard_match(
            "crates/*/src/*.rs",
            "crates/tools/src/lib.rs"
        ));
        assert!(wildcard_match("a?c.txt", "abc.txt"));
        assert!(!wildcard_match("*.rs", "README.md"));
        assert!(!wildcard_match("a?c.txt", "ac.txt"));
    }
}
