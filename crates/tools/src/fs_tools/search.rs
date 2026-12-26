use super::common::{
    default_true, is_binary_bytes, read_non_binary_bytes_into, read_text_file_bounded,
    ReadTextError,
};
use super::regex_engine::{contains_ascii_ci, SimpleRegex};
use super::targets::{test_path, Targets};
use crate::config::ToolsPluginConfig;
use crate::gitignore::{CompiledGlob, GitIgnoreStack};
use crate::sandbox::WorkspaceSandbox;
use corin::core::CancelToken;
use elfin_ir::{ToolDefinition, ToolExecutionOutput, ToolResultDetails, ToolSpec};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;
mod snippet;
use snippet::{format_search_snippet, literal_matching_lines, unicode_ci_range};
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
    let mut range_exec = None;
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
    let compiled_glob = glob.map(CompiledGlob::new);
    let ignore_set: HashSet<&str> = cfg.ignore_dirs.iter().map(String::as_str).collect();

    let mut hits: Vec<String> = Vec::new();
    let mut match_count = 0usize;
    let mut truncated = false;
    let mut capped_files = 0usize;
    let mut skipped = SearchSkips::default();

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
    for (start_path, start_display) in start_paths.iter().zip(&start_rels) {
        if cancel.is_cancelled() || truncated {
            break;
        }
        let start_dir_for_glob = start_path
            .is_dir()
            .then_some((start_path.as_path(), start_display.as_str()));
        let mut process_file = |file: &Path, primary_rel: Option<String>| -> bool {
            if cancel.is_cancelled() {
                return false;
            }
            if compiled_glob.as_ref().is_some_and(|filter| {
                !matches_file_glob(
                    filter,
                    sandbox,
                    file,
                    primary_rel.as_deref(),
                    start_dir_for_glob,
                )
            }) {
                return true;
            }
            let rel = primary_rel.unwrap_or_else(|| sandbox.display_rel(file));

            if let Some(ranking) = targets.as_mut() {
                if test_path(&rel) {
                    match read_text_file_bounded(file, cfg.max_file_bytes) {
                        Ok((_, body)) => {
                            ranking.consider(rel, body.trim_start_matches('\u{feff}'), cancel)
                        }
                        Err(ReadTextError::TooLarge { .. }) => {
                            skipped.record(&rel, cfg.max_file_bytes as u64)
                        }
                        Err(_) => {}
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

            let mut locate = |line: &str, fast: Option<usize>| {
                if let Some(i) = fast {
                    Some(i..i + q.len())
                } else if let Some(re) = &compiled_regex {
                    re.find_first_match_range(
                        line,
                        range_exec.get_or_insert_with(|| re.new_exec_state()),
                    )
                } else if let Some(finder) = &literal_cs_finder {
                    finder.find(line.as_bytes()).map(|i| i..i + q.len())
                } else if let Some((ref lower, lo, hi)) = literal_ci_ascii {
                    super::regex_engine::find_ascii_ci(line.as_bytes(), lower, lo, hi)
                        .map(|i| i..i + q.len())
                } else {
                    needle_lower
                        .as_deref()
                        .and_then(|needle| unicode_ci_range(line, needle))
                }
            };

            match read_non_binary_bytes_into(file, cfg.max_file_bytes, &mut file_scratch) {
                Ok(_) => {}
                Err(ReadTextError::TooLarge { len, .. }) => {
                    if len > STREAM_LIMIT {
                        skipped.record(&rel, STREAM_LIMIT);
                        return true;
                    }
                    let mut scan = StreamSearch {
                        rel: &rel,
                        context: ctx_lines,
                        cancel,
                        max_results,
                        max_per_file: parsed.max_per_file,
                        end_sensitive: parsed.regex && q.contains('$'),
                        hits: &mut hits,
                        match_count: &mut match_count,
                        capped_files: &mut capped_files,
                        truncated: &mut truncated,
                        skipped: &mut skipped,
                    };
                    if scan.run(file, &mut line_matches, &mut locate).is_err() {
                        skipped.unreadable += 1;
                    }
                    return !truncated && !cancel.is_cancelled();
                }
                Err(_) => return true,
            }
            // Whole-buffer byte pre-filter: skip UTF-8 validation and line splitting on non-matching
            // files (especially large generated fixtures/snapshots).
            let literal_hit = if let Some(finder) = &literal_cs_finder {
                let Some(first) = finder.find(&file_scratch) else {
                    return true;
                };
                Some((finder, first))
            } else {
                if let Some(re) = &compiled_regex {
                    if !re.may_match_bytes(&file_scratch) {
                        return true;
                    }
                } else if let Some((ref lower, first_lo, first_hi)) = literal_ci_ascii {
                    if !contains_ascii_ci(&file_scratch, lower, first_lo, first_hi) {
                        return true;
                    }
                }
                None
            };
            let Ok(text) = std::str::from_utf8(&file_scratch) else {
                return true;
            };
            let body = text.strip_prefix('\u{feff}').unwrap_or(text);
            let mut ordinary = body
                .lines()
                .enumerate()
                .take_while(|(idx, _)| idx % 256 != 0 || !cancel.is_cancelled())
                .filter(|(_, line)| line_matches(line))
                .map(|(i, l)| (i, l, None));
            let mut fast = literal_hit
                .filter(|_| ctx_lines == 0 && !q.contains(['\n', '\r']))
                .map(|(finder, first)| {
                    // A query starting with U+FEFF can hit the stripped BOM itself.
                    literal_matching_lines(
                        body,
                        finder,
                        first.checked_sub(text.len() - body.len()),
                        cancel,
                    )
                    .map(|(i, l, at)| (i, l, Some(at)))
                });
            let matches: &mut dyn Iterator<Item = (usize, &str, Option<usize>)> = match &mut fast {
                Some(lines) => lines,
                None => &mut ordinary,
            };
            let mut matched_indices = Vec::new();
            for (idx, line, fast_hit) in matches {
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
                        snippet(line, true, || locate(line, fast_hit))
                    ));
                }
            }
            if cancel.is_cancelled() {
                return false;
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
                        let trimmed = snippet(line, sep == ':', || locate(line, None));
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
                let _ = process_file(start_path, None);
            }
        } else {
            let initial_gitignore = if cfg.respect_gitignore {
                preload_ancestor_gitignore(sandbox, start_path)
            } else {
                GitIgnoreStack::default()
            };
            walk_workspace_files_visit(
                &walk_ctx,
                WalkDirState {
                    canon_dir: start_path,
                    own_rel: &sandbox.rel_to_owning_root(start_path),
                    in_primary_root: start_path.starts_with(sandbox.root()),
                    depth: 0,
                },
                &initial_gitignore,
                &mut visited,
                &mut process_file,
            );
        }
    }

    if cancel.is_cancelled() {
        return Err("search_files cancelled".to_string());
    }

    let notice = skipped.notice();
    let incomplete = !notice.is_empty();
    if incomplete
        && hits.is_empty()
        && (targets.is_none() || (start_paths.len() == 1 && start_paths[0].is_file()))
    {
        return Ok(
            ToolExecutionOutput::ok_text(notice.trim_start()).with_details(
                &ToolResultDetails::SearchFiles {
                    path: start_rel,
                    hits: 0,
                    truncated: true,
                },
            ),
        );
    }
    if let Some(ranking) = targets {
        let (rows, limited) = ranking.finish();
        let text = if rows.is_empty() && incomplete {
            String::new()
        } else if rows.is_empty() {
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
        return Ok(ToolExecutionOutput::ok_text(text + &notice).with_details(
            &ToolResultDetails::SearchFiles {
                path: start_rel,
                hits: rows.len(),
                truncated: limited || incomplete,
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
    out.push_str(&notice);
    Ok(
        ToolExecutionOutput::ok_text(out).with_details(&ToolResultDetails::SearchFiles {
            path: start_rel,
            hits: hit_count,
            truncated: truncated || capped_files > 0 || incomplete,
        }),
    )
}

const STREAM_LIMIT: u64 = 32 * 1024 * 1024;
const LINE_LIMIT: usize = 256 * 1024;

#[derive(Default)]
struct SearchSkips {
    too_large: usize,
    limit: u64,
    examples: Vec<String>,
    clipped_lines: usize,
    unreadable: usize,
}

impl SearchSkips {
    fn record(&mut self, path: &str, limit: u64) {
        self.too_large += 1;
        self.limit = limit;
        if self.examples.len() < 3 {
            self.examples.push(path.to_owned());
        }
    }
    fn notice(&self) -> String {
        let mut note = String::new();
        if self.too_large > 0 {
            note.push_str(&format!(
                "\n[skipped_too_large={}: skipped files exceeding {} bytes. Examples: {}]",
                self.too_large,
                self.limit,
                self.examples.join(", ")
            ));
        }
        if self.clipped_lines > 0 {
            note.push_str(&format!("\n[{} long line(s) truncated to {LINE_LIMIT} bytes. End-anchored patterns skipped on these lines.]",self.clipped_lines));
        }
        if self.unreadable > 0 {
            note.push_str(&format!("\n[read errors in {} file(s)]", self.unreadable));
        }
        note
    }
}

// Keep the short-line path borrowed and defer all range work until needed.
fn snippet(
    line: &str,
    hit: bool,
    locate: impl FnOnce() -> Option<std::ops::Range<usize>>,
) -> std::borrow::Cow<'_, str> {
    let trimmed = line.trim();
    if trimmed.len() <= 240 {
        return std::borrow::Cow::Borrowed(trimmed);
    }
    let range = if hit { locate() } else { None };
    let lead = line.len() - line.trim_start().len();
    let project = |i: usize| i.saturating_sub(lead).min(trimmed.len());
    std::borrow::Cow::Owned(format_search_snippet(
        trimmed,
        range.map(|r| project(r.start)..project(r.end)),
        240,
    ))
}

struct StreamSearch<'a> {
    rel: &'a str,
    context: usize,
    cancel: &'a CancelToken,
    max_results: usize,
    max_per_file: Option<usize>,
    end_sensitive: bool,
    hits: &'a mut Vec<String>,
    match_count: &'a mut usize,
    capped_files: &'a mut usize,
    truncated: &'a mut bool,
    skipped: &'a mut SearchSkips,
}

impl StreamSearch<'_> {
    fn run(
        &mut self,
        path: &Path,
        matches: &mut impl FnMut(&str) -> bool,
        locate: &mut impl FnMut(&str, Option<usize>) -> Option<std::ops::Range<usize>>,
    ) -> std::io::Result<()> {
        use std::io::{BufRead, BufReader, Read};
        let file = std::fs::File::open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Ok(());
        }
        if meta.len() > STREAM_LIMIT {
            self.skipped.record(self.rel, STREAM_LIMIT);
            return Ok(());
        }
        // Replay the probe from memory so it counts only once against the read cap.
        let mut source = file.take(STREAM_LIMIT);
        let mut probe = Vec::new();
        source.by_ref().take(8192).read_to_end(&mut probe)?;
        if is_binary_bytes(&probe) {
            return Ok(());
        }
        let mut reader = BufReader::new(probe.as_slice().chain(source));
        let mut before = std::collections::VecDeque::with_capacity(self.context);
        let mut line = Vec::new();
        let mut count = 0;
        let mut printed_until = 0;
        let mut after = 0;
        let mut capped = false;
        for number in 1usize.. {
            if (number - 1) % 256 == 0 && self.cancel.is_cancelled() {
                break;
            }
            line.clear();
            if reader
                .by_ref()
                .take(LINE_LIMIT as u64 + 1)
                .read_until(b'\n', &mut line)?
                == 0
            {
                break;
            }
            let clipped = line.len() > LINE_LIMIT && !line.ends_with(b"\n");
            if clipped {
                reader.skip_until(b'\n')?;
                line.truncate(LINE_LIMIT);
                self.skipped.clipped_lines += 1;
            } else if line.last() == Some(&b'\n') {
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
            }
            let text = String::from_utf8_lossy(&line);
            let text = if number == 1 {
                text.trim_start_matches('\u{feff}')
            } else {
                &text
            };
            let mut hit = !(capped || clipped && self.end_sensitive) && matches(text);
            if hit && (*self.match_count >= self.max_results || self.max_per_file == Some(count)) {
                if *self.match_count >= self.max_results {
                    *self.truncated = true;
                } else {
                    *self.capped_files += 1;
                }
                capped = true;
                hit = false;
            }
            if capped && number > after {
                break;
            }
            if hit {
                count += 1;
                *self.match_count += 1;
                if self.context > 0
                    && printed_until > 0
                    && number > printed_until + self.context + 1
                {
                    self.hits.push("--".into());
                }
                self.hits.extend(before.drain(..));
                after = number + self.context;
            }
            if number <= after || self.context > 0 {
                let sep = if hit { ':' } else { '-' };
                let suffix = if clipped { " [line truncated]" } else { "" };
                let row = format!(
                    "{}:{number}{sep} {}{suffix}",
                    self.rel,
                    snippet(text, hit, || locate(text, None))
                );
                if number <= after {
                    self.hits.push(row);
                    printed_until = number;
                } else {
                    if before.len() == self.context {
                        before.pop_front();
                    }
                    before.push_back(row);
                }
            }
        }
        Ok(())
    }
}

fn matches_file_glob(
    filter: &CompiledGlob,
    sandbox: &WorkspaceSandbox,
    file: &Path,
    primary_rel: Option<&str>,
    start_dir: Option<(&Path, &str)>,
) -> bool {
    let name = file
        .file_name()
        .map(|s| s.to_string_lossy())
        .unwrap_or_default();
    let own_rel = primary_rel
        .map(std::borrow::Cow::Borrowed)
        .unwrap_or_else(|| std::borrow::Cow::Owned(sandbox.rel_to_owning_root(file)));
    if filter.matches(&own_rel, &name) {
        return true;
    }
    let Some((start, display)) = start_dir else {
        return false;
    };
    // Only an ordinary workspace child has an owner-relative path that also
    // serves as its display path. At the workspace root we already tried it.
    if let Some(rel) = primary_rel {
        if start == sandbox.root() {
            return rel.contains('\\') && filter.matches(&rel.replace('\\', "/"), &name);
        }
    }
    let Ok(path) = file.strip_prefix(start) else {
        return false;
    };
    if let Some(sr) = primary_rel
        .and_then(|rel| rel.strip_prefix(display))
        .and_then(|s| s.strip_prefix('/'))
        .filter(|s| !s.contains('\\'))
    {
        return !sr.is_empty() && filter.matches(sr, &name);
    }
    // Preserve the original start-relative view for links, external roots
    // and Unix names with literal backslashes.
    let sr = path.to_string_lossy().replace('\\', "/");
    !sr.is_empty() && filter.matches(&sr, &name)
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
    let mut dir = owning_root.to_path_buf();
    for component in rel.components() {
        let base_rel = sandbox.rel_to_owning_root(&dir);
        stack = stack.extend_from_dir(&dir, &base_rel).into_owned();
        dir.push(component.as_os_str());
    }
    stack
}

/// Shallow-first, primary-workspace-only completion scan. Never traverse links or reparse points.
pub fn list_workspace_files_cancellable(
    root: &Path,
    max_files: usize,
    extra_ignore_dirs: &[&str],
    extra_deny_paths: &[String],
    cancel: &CancelToken,
) -> Vec<String> {
    use std::collections::VecDeque;
    let mut files = Vec::new();
    if max_files == 0 || cancel.is_cancelled() {
        return files;
    }
    let Ok(sandbox) = WorkspaceSandbox::new(root) else {
        return files;
    };
    let sandbox = sandbox.with_extra_deny_paths(extra_deny_paths.to_vec());
    let cfg = ToolsPluginConfig::default();
    let ignored: HashSet<_> = cfg
        .ignore_dirs
        .iter()
        .map(String::as_str)
        .chain(extra_ignore_dirs.iter().copied())
        .collect();
    let root = sandbox.root();
    let mut queue = VecDeque::from([(root.to_owned(), preload_ancestor_gitignore(&sandbox, root))]);
    while let Some((dir, parent)) = queue.pop_front() {
        if cancel.is_cancelled() {
            return Vec::new();
        }
        if !std::fs::symlink_metadata(&dir).is_ok_and(|m| !crate::sandbox::is_link_or_reparse(&m)) {
            continue;
        }
        let rules = parent.extend_from_dir(&dir, &sandbox.rel_to_owning_root(&dir));
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut children = Vec::new();
        for (i, entry) in entries.enumerate() {
            if i % 64 == 0 && cancel.is_cancelled() {
                return Vec::new();
            }
            let Ok(entry) = entry else { continue };
            let Ok(meta) = entry.metadata() else { continue };
            if crate::sandbox::is_link_or_reparse(&meta) || !(meta.is_file() || meta.is_dir()) {
                continue;
            }
            children.push((entry.path(), meta.is_dir()));
        }
        if cancel.is_cancelled() {
            return Vec::new();
        }
        children.sort_unstable();
        for (path, is_dir) in children {
            if cancel.is_cancelled() {
                return Vec::new();
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if is_dir && ignored.contains(name) {
                continue;
            }
            let rel = sandbox.rel_to_owning_root(&path);
            if rel.is_empty()
                || sandbox.is_sensitive_rel(&rel)
                || sandbox.is_sensitive_canonical(&path)
                || (!extra_deny_paths.is_empty()
                    && sandbox.sensitive_policy().explicitly_denied(
                        &elfin_fs::strip_verbatim_prefix(&path).to_string_lossy(),
                    ))
                || rules.is_ignored(&rel, is_dir)
            {
                continue;
            }
            if is_dir {
                queue.push_back((path, rules.as_ref().clone()));
            } else {
                files.push(rel);
                if files.len() == max_files {
                    return files;
                }
            }
        }
    }
    files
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

struct WalkDirState<'a> {
    canon_dir: &'a Path,
    own_rel: &'a str,
    in_primary_root: bool,
    depth: usize,
}

fn is_symlink_or_reparse(ft: &std::fs::FileType) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileTypeExt;
        ft.is_symlink() || ft.is_symlink_dir() || ft.is_symlink_file()
    }
    #[cfg(not(windows))]
    ft.is_symlink()
}

fn walk_workspace_files_visit(
    ctx: &WalkWorkspaceCtx<'_>,
    state: WalkDirState<'_>,
    parent_gitignore: &GitIgnoreStack,
    visited: &mut WalkVisited,
    on_file: &mut impl FnMut(&Path, Option<String>) -> bool,
) -> bool {
    let WalkDirState {
        canon_dir,
        own_rel,
        in_primary_root,
        depth,
    } = state;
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
        parent_gitignore.extend_from_dir(canon_dir, own_rel)
    } else {
        std::borrow::Cow::Borrowed(parent_gitignore)
    };

    let Ok(entries) = std::fs::read_dir(canon_dir) else {
        return true;
    };
    let mut children: Vec<_> = entries
        .filter_map(|e| {
            let entry = e.ok()?;
            let ft = entry.file_type().ok()?;
            Some((entry.path(), ft, is_symlink_or_reparse(&ft)))
        })
        .collect();
    children.sort_by(|a, b| a.0.cmp(&b.0));
    for (child, ft, link) in children {
        if cancel.is_cancelled() {
            return false;
        }
        let Some(name) = child.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if link {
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
                    WalkDirState {
                        canon_dir: &canon_child,
                        own_rel: &child_rel,
                        in_primary_root: canon_child.starts_with(sandbox.root()),
                        depth: depth + 1,
                    },
                    dir_gitignore.as_ref(),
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
                if visited.files.insert(canon_child.clone()) && !on_file(&canon_child, None) {
                    return false;
                }
            }
            continue;
        }
        if !(ft.is_dir() || ft.is_file()) || (ft.is_dir() && ignore_dirs.contains(name)) {
            continue;
        }
        let child_own_rel = if in_primary_root {
            let mut rel = String::with_capacity(own_rel.len() + 1 + name.len());
            if !own_rel.is_empty() {
                rel.push_str(own_rel);
                rel.push('/');
            }
            rel.push_str(name);
            if sandbox.is_sensitive_rel(&rel) {
                continue;
            }
            rel
        } else {
            // Outside the workspace, absolute deny rules must also be applied.
            if sandbox.is_sensitive_canonical(&child) {
                continue;
            }
            sandbox.rel_to_owning_root(&child)
        };
        if respect_gitignore && dir_gitignore.is_ignored(&child_own_rel, ft.is_dir()) {
            continue;
        }
        if ft.is_dir() {
            if !walk_workspace_files_visit(
                ctx,
                WalkDirState {
                    canon_dir: &child,
                    own_rel: &child_own_rel,
                    in_primary_root: in_primary_root || child.starts_with(sandbox.root()),
                    depth: depth + 1,
                },
                dir_gitignore.as_ref(),
                visited,
                on_file,
            ) {
                return false;
            }
        } else if visited.files.insert(child.clone())
            && !on_file(&child, in_primary_root.then_some(child_own_rel))
        {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests;
