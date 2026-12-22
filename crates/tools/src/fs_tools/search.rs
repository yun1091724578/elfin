use super::common::{
    default_true, read_non_binary_bytes_into, read_text_file_bounded, truncate_line,
};
use super::regex_engine::{contains_ascii_ci, SimpleRegex};
use super::targets::{test_path, Targets};
use crate::config::ToolsPluginConfig;
use crate::gitignore::{glob_matches_path, GitIgnoreStack};
use crate::sandbox::WorkspaceSandbox;
use corin::core::CancelToken;
use elfin_ir::{ToolDefinition, ToolExecutionOutput, ToolResultDetails, ToolSpec};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub(crate) fn search_files_spec() -> ToolSpec {
    ToolSpec::read_only_parallel(ToolDefinition {
        name: "search_files".to_string(),
        description: "List files, search text or rank regression tests by existing API symbols. Honors .gitignore."
            .to_string(),
        parameters: json!({
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Content match (substring, or regex if regex=true). Use glob alone for filenames, test_symbols for related tests."
                },
                "test_symbols": {
                    "type":"array", "items":{"type":"string"}, "minItems":1, "maxItems":8,
                    "description":"Rank focused regression tests by existing case-sensitive identifiers (preferring usage over imports). Use only with path/glob/max_results (default 8, cap 32)."
                },
                "regex": {
                    "type": "boolean",
                    "description": "Treat query as regex (default: false)."
                },
                "path": {
                    "type": "string",
                    "description": "Workspace dir or file (default: '.')."
                },
                "paths": {
                    "type": "array",
                    "items": { "type": "string" },
                    "minItems": 1,
                    "maxItems": 16,
                    "description": "Multiple workspace dirs or files to search in one call (mutually exclusive with path)."
                },
                "glob": {
                    "type": "string",
                    "description": "Glob filter ('*','?','**','{a,b}'), e.g. 'src/**/*.{rs,toml}'."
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
                "max_per_file": {
                    "type": "integer", "minimum": 1,
                    "description": "Cap matches per file and continue scanning other files."
                },
                "context_lines": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 5,
                    "description": "Context lines around hits (0..=5)."
                }
            },
            "additionalProperties": false
        }),
        strict: None,
    })
    .with_source("builtin")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SearchFilesArgs {
    #[serde(default, alias = "pattern")]
    query: Option<String>,
    test_symbols: Option<Vec<String>>,
    #[serde(default)]
    regex: bool,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    paths: Option<Vec<String>>,
    #[serde(default)]
    glob: Option<String>,
    #[serde(default = "default_true")]
    case_sensitive: bool,
    #[serde(default)]
    max_results: Option<usize>,
    max_per_file: Option<usize>,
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
            return Ok(ToolExecutionOutput::invalid_args_text(format!(
                "invalid search_files arguments: {e}"
            )));
        }
    };
    if parsed.path.is_some() && parsed.paths.is_some() {
        return Ok(ToolExecutionOutput::invalid_args_text(
            "invalid search_files arguments: specify either path or paths, not both",
        ));
    }
    let raw_roots: Vec<&str> = match parsed.paths.as_deref() {
        Some([]) => {
            return Ok(ToolExecutionOutput::invalid_args_text(
                "invalid search_files arguments: paths must not be empty",
            ));
        }
        Some(list) if list.len() > 16 => {
            return Ok(ToolExecutionOutput::invalid_args_text(
                "invalid search_files arguments: paths supports at most 16 entries",
            ));
        }
        Some(list) => list.iter().map(String::as_str).collect(),
        None => vec![parsed.path.as_deref().unwrap_or(".")],
    };
    let mut start_paths: Vec<PathBuf> = Vec::with_capacity(raw_roots.len());
    for raw in raw_roots {
        let resolved = match sandbox.resolve_existing_for_read(raw) {
            Ok(p) => p,
            Err(e) => return Ok(ToolExecutionOutput::err_text(e.to_string())),
        };
        if !start_paths.contains(&resolved) {
            start_paths.push(resolved);
        }
    }
    let max_results = parsed
        .max_results
        .unwrap_or(if parsed.test_symbols.is_some() {
            8
        } else {
            cfg.max_search_results
        })
        .clamp(1, cfg.max_search_results.max(1));
    let ctx_lines = parsed.context_lines.min(5);
    let query = parsed.query.as_deref().filter(|s| !s.is_empty());
    if parsed.max_per_file.is_some() && (query.is_none() || parsed.max_per_file == Some(0)) {
        return Ok(ToolExecutionOutput::err_text(
            "max_per_file requires a query and a positive limit",
        ));
    }
    let mut targets = if let Some(symbols) = parsed.test_symbols.as_deref() {
        if parsed.query.is_some()
            || parsed.regex
            || !parsed.case_sensitive
            || parsed.max_per_file.is_some()
            || parsed.context_lines != 0
        {
            return Ok(ToolExecutionOutput::err_text(
                "use test_symbols only with path/paths, glob and max_results",
            ));
        }
        match Targets::new(symbols, max_results) {
            Ok(t) => Some(t),
            Err(msg) => return Ok(ToolExecutionOutput::err_text(msg)),
        }
    } else {
        None
    };
    let compiled_regex = if let (true, Some(q)) = (parsed.regex, query) {
        match SimpleRegex::compile(q, parsed.case_sensitive) {
            Ok(re) => Some(re),
            Err(err) => {
                return Ok(ToolExecutionOutput::err_text(format!(
                    "invalid regex `{q}`: {err}"
                )));
            }
        }
    } else {
        None
    };
    let mut regex_exec = compiled_regex.as_ref().map(SimpleRegex::new_exec_state);
    let literal_cs_finder = (!parsed.regex && parsed.case_sensitive)
        .then(|| query.map(|q| memchr::memmem::Finder::new(q.as_bytes())))
        .flatten();
    let literal_ci_ascii: Option<(Vec<u8>, u8, u8)> = (!parsed.regex && !parsed.case_sensitive)
        .then(|| {
            query.filter(|q| q.is_ascii()).map(|q| {
                let lower: Vec<u8> = q.bytes().map(|b| b.to_ascii_lowercase()).collect();
                let first_lo = lower.first().copied().unwrap_or(0);
                let first_hi = first_lo.to_ascii_uppercase();
                (lower, first_lo, first_hi)
            })
        })
        .flatten();
    let needle_lower = (!parsed.regex && !parsed.case_sensitive && literal_ci_ascii.is_none())
        .then(|| query.map(|q| q.to_lowercase()))
        .flatten();
    let glob = parsed
        .glob
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let ignore_set: HashSet<&str> = cfg.ignore_dirs.iter().map(String::as_str).collect();

    let mut hits: Vec<String> = Vec::new();
    let mut match_count = 0usize;
    let mut truncated = false;
    let mut capped_files = 0usize;

    let mut file_scratch: Vec<u8> = Vec::new();
    let mut visited = WalkVisited {
        dirs: HashSet::new(),
        files: HashSet::new(),
    };
    let start_rels: Vec<String> = start_paths.iter().map(|p| sandbox.display_rel(p)).collect();
    let start_rel = start_rels.join(", ");
    let walk_ctx = WalkWorkspaceCtx {
        sandbox,
        ignore_dirs: &ignore_set,
        respect_gitignore: cfg.respect_gitignore,
        cancel,
    };
    for start_path in &start_paths {
        if cancel.is_cancelled() || truncated {
            break;
        }
        let start_dir_for_glob = start_path.is_dir().then(|| start_path.clone());
        let mut process_file = |file: PathBuf| -> bool {
            if cancel.is_cancelled() {
                return false;
            }
            let rel = sandbox.display_rel(&file);
            if let Some(pat) = glob {
                let file_name = file
                    .file_name()
                    .map(|s| s.to_string_lossy())
                    .unwrap_or_default();
                let own_rel = sandbox.rel_to_owning_root(&file);
                let start_rel = start_dir_for_glob
                    .as_ref()
                    .and_then(|d| file.strip_prefix(d).ok())
                    .map(|p| p.to_string_lossy().replace('\\', "/"));
                let matched = glob_matches_path(pat, &own_rel, &file_name)
                    || start_rel
                        .as_deref()
                        .is_some_and(|sr| !sr.is_empty() && glob_matches_path(pat, sr, &file_name));
                if !matched {
                    return true;
                }
            }

            if let Some(ranking) = targets.as_mut() {
                if test_path(&rel) {
                    if let Ok((_, body)) = read_text_file_bounded(&file, cfg.max_file_bytes) {
                        ranking.consider(rel, body.trim_start_matches('\u{feff}'), cancel);
                    }
                }
                return !cancel.is_cancelled();
            }
            let Some(q) = query else {
                if hits.len() >= max_results {
                    truncated = true;
                    return false;
                }
                hits.push(rel);
                return true;
            };

            if read_non_binary_bytes_into(&file, cfg.max_file_bytes, &mut file_scratch).is_err() {
                return true;
            }
            // Whole-buffer byte pre-filter: skip UTF-8 validation and line splitting on non-matching
            // files (especially large generated fixtures/snapshots).
            if let Some(finder) = &literal_cs_finder {
                if finder.find(&file_scratch).is_none() {
                    return true;
                }
            } else if let Some((ref lower, first_lo, first_hi)) = literal_ci_ascii {
                if !contains_ascii_ci(&file_scratch, lower, first_lo, first_hi) {
                    return true;
                }
            }
            let Ok(text) = std::str::from_utf8(&file_scratch) else {
                return true;
            };
            let body = text.strip_prefix('\u{feff}').unwrap_or(text);
            let mut line_matches = |line: &str| -> bool {
                if let (Some(re), Some(exec)) = (&compiled_regex, &mut regex_exec) {
                    re.is_match(line, exec)
                } else if let Some(finder) = &literal_cs_finder {
                    finder.find(line.as_bytes()).is_some()
                } else if let Some((ref lower, first_lo, first_hi)) = literal_ci_ascii {
                    contains_ascii_ci(line.as_bytes(), lower, first_lo, first_hi)
                } else if parsed.case_sensitive {
                    line.contains(q)
                } else {
                    line.to_lowercase()
                        .contains(needle_lower.as_deref().unwrap_or(""))
                }
            };

            let mut matched_indices = Vec::new();
            for (idx, line) in body.lines().enumerate() {
                if idx % 256 == 0 && cancel.is_cancelled() {
                    return false;
                }
                if !line_matches(line) {
                    continue;
                }
                if match_count >= max_results {
                    truncated = true;
                    break;
                }
                if parsed.max_per_file == Some(matched_indices.len()) {
                    capped_files += 1;
                    break;
                }
                matched_indices.push(idx);
                match_count += 1;
                if ctx_lines == 0 {
                    hits.push(format!(
                        "{rel}:{}: {}",
                        idx + 1,
                        truncate_line(line.trim(), 240)
                    ));
                }
            }
            // Flush retained windows even if a later match exceeded the global cap.
            if ctx_lines > 0 && !matched_indices.is_empty() {
                let lines: Vec<&str> = body.lines().collect();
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
            !truncated
        };

        if start_path.is_file() {
            if !sandbox.is_sensitive_canonical(start_path)
                && visited.files.insert(start_path.clone())
            {
                let _ = process_file(start_path.clone());
            }
        } else {
            let initial_gitignore = if cfg.respect_gitignore {
                preload_ancestor_gitignore(sandbox, start_path)
            } else {
                GitIgnoreStack::default()
            };
            walk_workspace_files_visit(
                &walk_ctx,
                start_path,
                &initial_gitignore,
                0,
                &mut visited,
                &mut process_file,
            );
        }
    }

    if cancel.is_cancelled() {
        return Err("search_files cancelled".to_string());
    }

    if let Some(ranking) = targets {
        let (rows, limited) = ranking.finish();
        let text = if rows.is_empty() {
            "[No test file references found. Try existing caller names, or query the source for inline tests.]".to_owned()
        } else {
            let scope = if limited {
                "Top test candidates, truncated"
            } else {
                "Test candidates"
            };
            format!(
                "[{scope}. Inspect assertions before selecting checks. References do not prove coverage.]\n{}",
                rows.join("\n")
            )
        };
        return Ok(ToolExecutionOutput::ok_text(text).with_details(
            &ToolResultDetails::SearchFiles {
                path: start_rel,
                hits: rows.len(),
                truncated: limited,
            },
        ));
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
        if query.is_some()
            && (start_rels.iter().any(|r| test_path(r)) || glob.is_some_and(test_path))
        {
            msg.push_str("\n[query searches contents. To find filenames use glob alone. To find related tests use test_symbols with existing caller names instead of query.]");
        }
        return Ok(ToolExecutionOutput::ok_text(msg).with_details(
            &ToolResultDetails::SearchFiles {
                path: start_rel,
                hits: 0,
                truncated: false,
            },
        ));
    }
    let hit_count = if query.is_some() {
        match_count
    } else {
        hits.len()
    };
    let mut out = hits.join("\n");
    if capped_files > 0 {
        out.push_str(&format!("\n[per-file limit reached in {capped_files} file(s). Narrow path or increase max_per_file for more.]"));
    }
    if truncated {
        out.push_str(&format!("\n[truncated at max_results={max_results}]"));
    }
    Ok(
        ToolExecutionOutput::ok_text(out).with_details(&ToolResultDetails::SearchFiles {
            path: start_rel,
            hits: hit_count,
            truncated: truncated || capped_files > 0,
        }),
    )
}

/// Load `.gitignore` files from the owning sandbox root strictly down to `start_dir.parent()` so
/// searches scoped to a subdirectory (or an `extra_read_root`) still respect parent `.gitignore` rules.
pub(crate) fn preload_ancestor_gitignore(
    sandbox: &WorkspaceSandbox,
    start_dir: &Path,
) -> GitIgnoreStack {
    let mut stack = GitIgnoreStack::default();
    let Some(owning_root) = sandbox.owning_root_for(start_dir) else {
        return stack;
    };
    let Ok(rel) = start_dir.strip_prefix(owning_root) else {
        return stack;
    };
    let mut ancestors: Vec<PathBuf> = Vec::new();
    let mut cur = owning_root.to_path_buf();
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
        let base_rel = sandbox.rel_to_owning_root(&dir);
        stack = stack.extend_from_dir(&dir, &base_rel).into_owned();
    }
    stack
}

struct WalkWorkspaceCtx<'a> {
    sandbox: &'a WorkspaceSandbox,
    ignore_dirs: &'a HashSet<&'a str>,
    respect_gitignore: bool,
    cancel: &'a CancelToken,
}

struct WalkVisited {
    dirs: HashSet<PathBuf>,
    files: HashSet<PathBuf>,
}

fn is_symlink_or_reparse(ft: &std::fs::FileType) -> bool {
    if ft.is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileTypeExt;
        if ft.is_symlink_dir() || ft.is_symlink_file() {
            return true;
        }
    }
    false
}

/// Walk workspace files starting from an already-canonicalized directory inside `sandbox.root()`.
///
/// Only symlinks (and Windows reparse points) call `std::fs::canonicalize`; regular directory
/// entries under a canonical parent are already canonical and bounded inside `sandbox.root()`.
fn walk_workspace_files_visit(
    ctx: &WalkWorkspaceCtx<'_>,
    canon_dir: &Path,
    parent_gitignore: &GitIgnoreStack,
    depth: usize,
    visited: &mut WalkVisited,
    on_file: &mut impl FnMut(PathBuf) -> bool,
) -> bool {
    let WalkWorkspaceCtx {
        sandbox,
        ignore_dirs,
        respect_gitignore,
        cancel,
    } = *ctx;
    const MAX_SEARCH_DEPTH: usize = 64;
    if cancel.is_cancelled() {
        return false;
    }
    if depth > MAX_SEARCH_DEPTH {
        // Prune only this overly deep branch without aborting sibling directories.
        return true;
    }
    if !sandbox.is_readable_canonical(canon_dir) || !visited.dirs.insert(canon_dir.to_path_buf()) {
        return true;
    }
    let dir_gitignore: std::borrow::Cow<'_, GitIgnoreStack> = if respect_gitignore {
        let base_rel = sandbox.rel_to_owning_root(canon_dir);
        parent_gitignore.extend_from_dir(canon_dir, &base_rel)
    } else {
        std::borrow::Cow::Borrowed(parent_gitignore)
    };

    let Ok(entries) = std::fs::read_dir(canon_dir) else {
        return true;
    };
    let mut children: Vec<(PathBuf, std::fs::FileType)> = entries
        .filter_map(|e| {
            let entry = e.ok()?;
            let ft = entry.file_type().ok()?;
            Some((entry.path(), ft))
        })
        .collect();
    children.sort_by(|a, b| a.0.cmp(&b.0));
    for (child, ft) in children {
        if cancel.is_cancelled() {
            return false;
        }
        let Some(name) = child.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if is_symlink_or_reparse(&ft) {
            let Ok(canon_child) = crate::sandbox::canonicalize(&child) else {
                continue;
            };
            if !sandbox.is_readable_canonical(&canon_child) {
                continue;
            }
            let raw_rel = sandbox.rel_to_owning_root(&child);
            let child_rel = sandbox.rel_to_owning_root(&canon_child);
            if sandbox.is_sensitive_rel(&raw_rel) || sandbox.is_sensitive_canonical(&canon_child) {
                continue;
            }
            if canon_child.is_dir() {
                if ignore_dirs.contains(name)
                    || (respect_gitignore
                        && (dir_gitignore.is_ignored(&raw_rel, true)
                            || dir_gitignore.is_ignored(&child_rel, true)))
                {
                    continue;
                }
                if !walk_workspace_files_visit(
                    ctx,
                    &canon_child,
                    dir_gitignore.as_ref(),
                    depth + 1,
                    visited,
                    on_file,
                ) {
                    return false;
                }
            } else if canon_child.is_file() {
                if respect_gitignore
                    && (dir_gitignore.is_ignored(&raw_rel, false)
                        || dir_gitignore.is_ignored(&child_rel, false))
                {
                    continue;
                }
                if visited.files.insert(canon_child.clone()) && !on_file(canon_child) {
                    return false;
                }
            }
        } else if ft.is_dir() {
            if ignore_dirs.contains(name) || sandbox.is_sensitive_canonical(&child) {
                continue;
            }
            if respect_gitignore {
                let child_rel = sandbox.rel_to_owning_root(&child);
                if dir_gitignore.is_ignored(&child_rel, true) {
                    continue;
                }
            }
            if !walk_workspace_files_visit(
                ctx,
                &child,
                dir_gitignore.as_ref(),
                depth + 1,
                visited,
                on_file,
            ) {
                return false;
            }
        } else if ft.is_file() {
            if sandbox.is_sensitive_canonical(&child) {
                continue;
            }
            if respect_gitignore {
                let child_rel = sandbox.rel_to_owning_root(&child);
                if dir_gitignore.is_ignored(&child_rel, false) {
                    continue;
                }
            }
            if visited.files.insert(child.clone()) && !on_file(child) {
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ToolExecOutcome;

    fn extract_text(out: ToolExecOutcome) -> (bool, String) {
        match out {
            ToolExecOutcome::Completed(res) => {
                let text = res
                    .content
                    .iter()
                    .filter_map(|c| match c {
                        elfin_ir::UserContent::Text { text } => Some(text.as_str()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                (res.is_error, text)
            }
            ToolExecOutcome::Cancelled { message, .. } => (true, message),
        }
    }

    #[test]
    fn search_files_supports_multiple_paths_dedups_overlaps_and_rejects_path_conflict() {
        let base = std::env::temp_dir().join(format!("elfin_search_multi_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("a/sub")).unwrap();
        std::fs::create_dir_all(base.join("b")).unwrap();
        std::fs::create_dir_all(base.join("c")).unwrap();
        std::fs::write(base.join("a/one.ts"), "export const needle = 1;\n").unwrap();
        std::fs::write(base.join("a/sub/two.ts"), "export const needle = 2;\n").unwrap();
        std::fs::write(base.join("b/three.ts"), "export const needle = 3;\n").unwrap();
        std::fs::write(base.join("c/ignored.ts"), "export const needle = 4;\n").unwrap();

        let sbx = WorkspaceSandbox::new(&base).unwrap();
        let cfg = ToolsPluginConfig::default();
        let cancel = CancelToken::new();

        // Search `a`, `a/sub` (overlap), and `b`, excluding `c`.
        let (is_err, text) = extract_text(exec_search_files(
            &sbx,
            &cfg,
            json!({ "query": "needle", "paths": ["a", "a/sub", "b"] }),
            &cancel,
        ));
        assert!(!is_err, "{text}");
        assert!(text.contains("a/one.ts:1:"), "{text}");
        assert_eq!(text.matches("a/sub/two.ts:1:").count(), 1, "{text}");
        assert!(text.contains("b/three.ts:1:"), "{text}");
        assert!(!text.contains("c/ignored.ts"), "{text}");

        // Reject simultaneous `path` and `paths`.
        let (conflict_err, conflict_msg) = extract_text(exec_search_files(
            &sbx,
            &cfg,
            json!({ "query": "needle", "path": "a", "paths": ["b"] }),
            &cancel,
        ));
        assert!(conflict_err);
        assert!(conflict_msg.contains("not both"), "{conflict_msg}");

        // Reject empty `paths`.
        let (empty_err, empty_msg) = extract_text(exec_search_files(
            &sbx,
            &cfg,
            json!({ "query": "needle", "paths": [] }),
            &cancel,
        ));
        assert!(empty_err);
        assert!(empty_msg.contains("must not be empty"), "{empty_msg}");

        let _ = std::fs::remove_dir_all(&base);
    }
}
