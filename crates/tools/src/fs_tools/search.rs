use super::common::{default_true, is_binary_bytes, read_regular_file_bounded, truncate_line};
use crate::config::ToolsPluginConfig;
use crate::gitignore::{glob_matches_path, GitIgnoreStack};
use crate::sandbox::WorkspaceSandbox;
use corin::core::CancelToken;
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
                    "description": "Substring (or regex when regex=true) to match; omit to list files."
                },
                "regex": {
                    "type": "boolean",
                    "description": "Treat query as a regular expression (default: false)."
                },
                "path": {
                    "type": "string",
                    "description": "Workspace dir or file (default: '.')."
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
    regex: bool,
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

const MAX_NFA_STATES: usize = 512;

#[derive(Clone)]
enum RegexMatcher {
    Any,
    Literal(char),
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
        shorthands: Vec<RegexMatcher>,
    },
    Digit,
    NonDigit,
    Word,
    NonWord,
    Space,
    NonSpace,
}

impl RegexMatcher {
    fn matches(&self, ch: char, case_sensitive: bool) -> bool {
        match self {
            Self::Any => ch != '\n' && ch != '\r',
            Self::Literal(c) => {
                if case_sensitive {
                    ch == *c
                } else {
                    ch.to_lowercase().eq(c.to_lowercase())
                }
            }
            Self::Digit => ch.is_ascii_digit(),
            Self::NonDigit => !ch.is_ascii_digit(),
            Self::Word => ch.is_ascii_alphanumeric() || ch == '_',
            Self::NonWord => !(ch.is_ascii_alphanumeric() || ch == '_'),
            Self::Space => ch.is_whitespace(),
            Self::NonSpace => !ch.is_whitespace(),
            Self::Class {
                negated,
                ranges,
                shorthands,
            } => {
                let mut hit = shorthands.iter().any(|s| s.matches(ch, case_sensitive));
                if !hit {
                    for &(lo, hi) in ranges {
                        if case_sensitive {
                            if ch >= lo && ch <= hi {
                                hit = true;
                                break;
                            }
                        } else {
                            let cl = ch.to_ascii_lowercase();
                            let cu = ch.to_ascii_uppercase();
                            let lo_l = lo.to_ascii_lowercase();
                            let hi_l = hi.to_ascii_lowercase();
                            if (cl >= lo_l && cl <= hi_l) || (cu >= lo && cu <= hi) {
                                hit = true;
                                break;
                            }
                        }
                    }
                }
                if *negated {
                    !hit
                } else {
                    hit
                }
            }
        }
    }
}

enum NfaState {
    Match,
    Split(usize, usize),
    Step(RegexMatcher, usize),
    AnchorStart(usize),
    AnchorEnd(usize),
}

struct NfaFrag {
    start: usize,
    out: Vec<usize>,
}

struct NfaScratch {
    curr: Vec<usize>,
    next: Vec<usize>,
    stack: Vec<usize>,
    seen: Vec<u32>,
    epoch: u32,
}

impl NfaScratch {
    fn new(num_states: usize) -> Self {
        Self {
            curr: Vec::with_capacity(num_states.min(32)),
            next: Vec::with_capacity(num_states.min(32)),
            stack: Vec::with_capacity(num_states.min(32)),
            seen: vec![0; num_states],
            epoch: 0,
        }
    }

    #[inline]
    fn next_epoch(&mut self) -> u32 {
        if self.epoch == u32::MAX {
            self.seen.fill(0);
            self.epoch = 1;
        } else {
            self.epoch += 1;
        }
        self.epoch
    }
}

struct SimpleRegex {
    states: Vec<NfaState>,
    start: usize,
    match_state: usize,
    case_sensitive: bool,
}

impl SimpleRegex {
    fn compile(pattern: &str, case_sensitive: bool) -> Result<Self, String> {
        let chars: Vec<char> = pattern.chars().collect();
        let mut builder = NfaBuilder {
            chars: &chars,
            pos: 0,
            states: Vec::new(),
        };
        let frag = builder.parse_alt()?;
        if builder.pos != chars.len() {
            return Err(format!("unexpected `{}` in regex", chars[builder.pos]));
        }
        let match_state = builder.push_state(NfaState::Match)?;
        builder.patch(&frag.out, match_state);
        Ok(Self {
            states: builder.states,
            start: frag.start,
            match_state,
            case_sensitive,
        })
    }

    fn new_scratch(&self) -> NfaScratch {
        NfaScratch::new(self.states.len())
    }

    #[inline]
    fn epsilon_closure_into_curr(
        &self,
        scratch: &mut NfaScratch,
        at_start: bool,
        at_end: bool,
    ) -> bool {
        let ep = scratch.next_epoch();
        scratch.stack.clear();
        // Seed stack with states already in `curr` plus `self.start` (unanchored match).
        let mut write_idx = 0usize;
        for i in 0..scratch.curr.len() {
            let st = scratch.curr[i];
            if scratch.seen[st] != ep {
                scratch.seen[st] = ep;
                scratch.curr[write_idx] = st;
                write_idx += 1;
                scratch.stack.push(st);
            }
        }
        scratch.curr.truncate(write_idx);
        if scratch.seen[self.start] != ep {
            scratch.seen[self.start] = ep;
            scratch.curr.push(self.start);
            scratch.stack.push(self.start);
        }

        while let Some(idx) = scratch.stack.pop() {
            if idx == self.match_state {
                return true;
            }
            match self.states[idx] {
                NfaState::Split(a, b) => {
                    for target in [a, b] {
                        if scratch.seen[target] != ep {
                            scratch.seen[target] = ep;
                            scratch.curr.push(target);
                            scratch.stack.push(target);
                        }
                    }
                }
                NfaState::AnchorStart(target) if at_start => {
                    if scratch.seen[target] != ep {
                        scratch.seen[target] = ep;
                        scratch.curr.push(target);
                        scratch.stack.push(target);
                    }
                }
                NfaState::AnchorEnd(target) if at_end => {
                    if scratch.seen[target] != ep {
                        scratch.seen[target] = ep;
                        scratch.curr.push(target);
                        scratch.stack.push(target);
                    }
                }
                _ => {}
            }
        }
        false
    }

    fn is_match_with(&self, text: &str, scratch: &mut NfaScratch) -> bool {
        scratch.curr.clear();
        let mut iter = text.chars();
        let mut at_start = true;
        loop {
            let next_ch = iter.next();
            let at_end = next_ch.is_none();
            if self.epsilon_closure_into_curr(scratch, at_start, at_end) {
                return true;
            }
            let Some(ch) = next_ch else {
                break;
            };
            let ep = scratch.next_epoch();
            scratch.next.clear();
            for &idx in &scratch.curr {
                if let NfaState::Step(ref matcher, target) = self.states[idx] {
                    if matcher.matches(ch, self.case_sensitive) && scratch.seen[target] != ep {
                        scratch.seen[target] = ep;
                        scratch.next.push(target);
                    }
                }
            }
            std::mem::swap(&mut scratch.curr, &mut scratch.next);
            at_start = false;
        }
        false
    }
}

#[inline]
fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8], first_lo: u8, first_hi: u8) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.len() < needle_lower.len() {
        return false;
    }
    let last_start = haystack.len() - needle_lower.len();
    let mut pos = 0usize;
    while pos <= last_start {
        let Some(rel) = memchr::memchr2(first_lo, first_hi, &haystack[pos..=last_start]) else {
            return false;
        };
        let idx = pos + rel;
        if haystack[idx..idx + needle_lower.len()].eq_ignore_ascii_case(needle_lower) {
            return true;
        }
        pos = idx + 1;
    }
    false
}

struct NfaBuilder<'a> {
    chars: &'a [char],
    pos: usize,
    states: Vec<NfaState>,
}

impl<'a> NfaBuilder<'a> {
    fn push_state(&mut self, st: NfaState) -> Result<usize, String> {
        if self.states.len() >= MAX_NFA_STATES {
            return Err("regex pattern too complex".to_string());
        }
        let idx = self.states.len();
        self.states.push(st);
        Ok(idx)
    }

    fn patch(&mut self, outs: &[usize], target: usize) {
        for &idx in outs {
            match &mut self.states[idx] {
                NfaState::Step(_, t) | NfaState::AnchorStart(t) | NfaState::AnchorEnd(t) => {
                    *t = target
                }
                NfaState::Split(_, b) => *b = target,
                NfaState::Match => {}
            }
        }
    }

    fn parse_alt(&mut self) -> Result<NfaFrag, String> {
        let mut lhs = self.parse_seq()?;
        while self.pos < self.chars.len() && self.chars[self.pos] == '|' {
            self.pos += 1;
            let rhs = self.parse_seq()?;
            let split = self.push_state(NfaState::Split(lhs.start, rhs.start))?;
            let mut out = lhs.out;
            out.extend(rhs.out);
            lhs = NfaFrag { start: split, out };
        }
        Ok(lhs)
    }

    fn parse_seq(&mut self) -> Result<NfaFrag, String> {
        let mut head: Option<NfaFrag> = None;
        while self.pos < self.chars.len() {
            let ch = self.chars[self.pos];
            if ch == ')' || ch == '|' {
                break;
            }
            let frag = self.parse_rep()?;
            head = Some(match head {
                None => frag,
                Some(mut prev) => {
                    self.patch(&prev.out, frag.start);
                    prev.out = frag.out;
                    prev
                }
            });
        }
        match head {
            Some(f) => Ok(f),
            None => {
                // Empty alternative (e.g. `a|`) matches epsilon.
                let s = self.push_state(NfaState::Split(usize::MAX, usize::MAX))?;
                self.states[s] = NfaState::Split(s, s);
                Ok(NfaFrag {
                    start: s,
                    out: vec![s],
                })
            }
        }
    }

    fn parse_rep(&mut self) -> Result<NfaFrag, String> {
        let atom = self.parse_atom()?;
        if self.pos < self.chars.len() {
            match self.chars[self.pos] {
                '*' => {
                    self.pos += 1;
                    let split = self.push_state(NfaState::Split(atom.start, usize::MAX))?;
                    self.patch(&atom.out, split);
                    return Ok(NfaFrag {
                        start: split,
                        out: vec![split],
                    });
                }
                '+' => {
                    self.pos += 1;
                    let split = self.push_state(NfaState::Split(atom.start, usize::MAX))?;
                    self.patch(&atom.out, split);
                    return Ok(NfaFrag {
                        start: atom.start,
                        out: vec![split],
                    });
                }
                '?' => {
                    self.pos += 1;
                    let split = self.push_state(NfaState::Split(atom.start, usize::MAX))?;
                    let mut out = atom.out;
                    out.push(split);
                    return Ok(NfaFrag { start: split, out });
                }
                _ => {}
            }
        }
        Ok(atom)
    }

    fn parse_atom(&mut self) -> Result<NfaFrag, String> {
        let ch = self.chars[self.pos];
        match ch {
            '*' | '+' | '?' => Err(format!("dangling quantifier `{ch}`")),
            '(' => {
                self.pos += 1;
                let inner = self.parse_alt()?;
                if self.pos >= self.chars.len() || self.chars[self.pos] != ')' {
                    return Err("unclosed `(` in regex".to_string());
                }
                self.pos += 1;
                Ok(inner)
            }
            '^' => {
                self.pos += 1;
                let s = self.push_state(NfaState::AnchorStart(usize::MAX))?;
                Ok(NfaFrag {
                    start: s,
                    out: vec![s],
                })
            }
            '$' => {
                self.pos += 1;
                let s = self.push_state(NfaState::AnchorEnd(usize::MAX))?;
                Ok(NfaFrag {
                    start: s,
                    out: vec![s],
                })
            }
            '.' => {
                self.pos += 1;
                let s = self.push_state(NfaState::Step(RegexMatcher::Any, usize::MAX))?;
                Ok(NfaFrag {
                    start: s,
                    out: vec![s],
                })
            }
            '[' => self.parse_class(),
            '\\' => {
                self.pos += 1;
                if self.pos >= self.chars.len() {
                    return Err("trailing `\\` in regex".to_string());
                }
                let esc = self.chars[self.pos];
                self.pos += 1;
                let matcher = Self::escape_matcher(esc);
                let s = self.push_state(NfaState::Step(matcher, usize::MAX))?;
                Ok(NfaFrag {
                    start: s,
                    out: vec![s],
                })
            }
            other => {
                self.pos += 1;
                let s =
                    self.push_state(NfaState::Step(RegexMatcher::Literal(other), usize::MAX))?;
                Ok(NfaFrag {
                    start: s,
                    out: vec![s],
                })
            }
        }
    }

    fn escape_matcher(esc: char) -> RegexMatcher {
        match esc {
            'd' => RegexMatcher::Digit,
            'D' => RegexMatcher::NonDigit,
            'w' => RegexMatcher::Word,
            'W' => RegexMatcher::NonWord,
            's' => RegexMatcher::Space,
            'S' => RegexMatcher::NonSpace,
            'n' => RegexMatcher::Literal('\n'),
            'r' => RegexMatcher::Literal('\r'),
            't' => RegexMatcher::Literal('\t'),
            other => RegexMatcher::Literal(other),
        }
    }

    fn parse_class(&mut self) -> Result<NfaFrag, String> {
        self.pos += 1; // skip '['
        let negated = if self.pos < self.chars.len() && self.chars[self.pos] == '^' {
            self.pos += 1;
            true
        } else {
            false
        };
        let mut ranges = Vec::new();
        let mut shorthands = Vec::new();
        let mut first = true;
        while self.pos < self.chars.len() {
            let ch = self.chars[self.pos];
            if ch == ']' && !first {
                self.pos += 1;
                let s = self.push_state(NfaState::Step(
                    RegexMatcher::Class {
                        negated,
                        ranges,
                        shorthands,
                    },
                    usize::MAX,
                ))?;
                return Ok(NfaFrag {
                    start: s,
                    out: vec![s],
                });
            }
            first = false;
            if ch == '\\' {
                self.pos += 1;
                if self.pos >= self.chars.len() {
                    return Err("unclosed `[` in regex".to_string());
                }
                let esc = self.chars[self.pos];
                self.pos += 1;
                match Self::escape_matcher(esc) {
                    RegexMatcher::Literal(c) => ranges.push((c, c)),
                    other => shorthands.push(other),
                }
                continue;
            }
            self.pos += 1;
            if self.pos + 1 < self.chars.len()
                && self.chars[self.pos] == '-'
                && self.chars[self.pos + 1] != ']'
            {
                let hi = self.chars[self.pos + 1];
                if hi < ch {
                    return Err(format!("invalid character range `{ch}-{hi}`"));
                }
                self.pos += 2;
                ranges.push((ch, hi));
            } else {
                ranges.push((ch, ch));
            }
        }
        Err("unclosed `[` in regex".to_string())
    }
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
    let mut nfa_scratch = compiled_regex.as_ref().map(SimpleRegex::new_scratch);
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
            if !glob_matches_path(pat, &rel, &file_name) {
                return true;
            }
        }

        let Some(q) = query else {
            if hits.len() >= max_results {
                truncated = true;
                return false;
            }
            hits.push(rel);
            return true;
        };

        let Ok((_, bytes)) = read_regular_file_bounded(&file, cfg.max_file_bytes) else {
            return true;
        };
        if is_binary_bytes(&bytes) {
            return true;
        }
        let Ok(text) = String::from_utf8(bytes) else {
            return true;
        };
        let body = text.strip_prefix('\u{feff}').unwrap_or(&text);
        let mut line_matches = |line: &str| -> bool {
            if let (Some(re), Some(scratch)) = (&compiled_regex, &mut nfa_scratch) {
                re.is_match_with(line, scratch)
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

        if ctx_lines == 0 {
            for (idx, line) in body.lines().enumerate() {
                if line_matches(line) {
                    if match_count >= max_results {
                        truncated = true;
                        return false;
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
                if line_matches(line) {
                    if match_count >= max_results {
                        truncated = true;
                        return false;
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
        !truncated
    };

    if start_path.is_file() {
        let _ = process_file(start_path);
    } else {
        let initial_gitignore = if cfg.respect_gitignore {
            preload_ancestor_gitignore(sandbox, &start_path)
        } else {
            GitIgnoreStack::default()
        };
        let walk_ctx = WalkWorkspaceCtx {
            sandbox,
            ignore_dirs: &ignore_set,
            respect_gitignore: cfg.respect_gitignore,
            cancel,
        };
        let mut visited = WalkVisited {
            dirs: HashSet::new(),
            files: HashSet::new(),
        };
        walk_workspace_files_visit(
            &walk_ctx,
            &start_path,
            &initial_gitignore,
            0,
            &mut visited,
            &mut process_file,
        );
    }

    if cancel.is_cancelled() {
        return Err("search_files cancelled".to_string());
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

fn walk_workspace_files_visit(
    ctx: &WalkWorkspaceCtx<'_>,
    dir: &Path,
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
    if cancel.is_cancelled() || depth > MAX_SEARCH_DEPTH {
        return false;
    }
    let Ok(canon_dir) = std::fs::canonicalize(dir) else {
        return true;
    };
    if !canon_dir.starts_with(sandbox.root()) || !visited.dirs.insert(canon_dir.clone()) {
        return true;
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
        return true;
    };
    let mut children: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|d| d.path())).collect();
    children.sort();
    for child in children {
        if cancel.is_cancelled() {
            return false;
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
    }
    true
}
