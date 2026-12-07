use super::common::{default_true, is_binary_bytes, read_regular_file_bounded, truncate_line};
use crate::config::ToolsPluginConfig;
use crate::gitignore::{glob_segment_match, GitIgnoreStack};
use crate::sandbox::WorkspaceSandbox;
use cordis::core::CancelToken;
use elfin_ir::{ToolDefinition, ToolExecutionOutput, ToolSpec};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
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
        let raw_rel = sandbox.display_rel(&child);
        let child_rel = sandbox.display_rel(&canon_child);
        if canon_child.is_dir() {
            if ignore_dirs.contains(name)
                || (respect_gitignore
                    && (dir_gitignore.is_ignored(&raw_rel, true)
                        || dir_gitignore.is_ignored(&child_rel, true)))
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
            if respect_gitignore
                && (dir_gitignore.is_ignored(&raw_rel, false)
                    || dir_gitignore.is_ignored(&child_rel, false))
            {
                continue;
            }
            if visited_files.insert(canon_child.clone()) {
                out_files.push(canon_child);
            }
        }
    }
}
