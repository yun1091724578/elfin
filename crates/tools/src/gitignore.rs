//! Zero-dependency `.gitignore` rule parser and matcher for `search_files`.
//!
//! Supports standard `.gitignore` semantics:
//! - Blank lines and `#` comments;
//! - Negation (`!pattern`) overriding earlier ignore rules;
//! - Trailing `/` restricting matches to directories;
//! - Leading `/` or internal `/` anchoring patterns relative to the `.gitignore` directory;
//! - Wildcards `*`, `?`, and `**` path globs (O(N*M) bounded matching, immune to ReDoS).

use std::io::Read;
use std::path::Path;

const MAX_GITIGNORE_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone)]
struct GitIgnoreRule {
    /// Relative prefix (POSIX `/` separated, empty for workspace root) where this `.gitignore` lives.
    base_rel: String,
    pattern: String,
    negated: bool,
    dir_only: bool,
    anchored: bool,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct GitIgnoreStack {
    rules: Vec<GitIgnoreRule>,
}

impl GitIgnoreStack {
    /// Parse a `.gitignore` file located at directory `dir_path` (with workspace-relative POSIX
    /// path `base_rel`, empty string `""` for workspace root) and return a new stack extending
    /// `self` with any valid rules found.
    pub(crate) fn extend_from_dir<'a>(
        &'a self,
        dir_path: &Path,
        base_rel: &str,
    ) -> std::borrow::Cow<'a, Self> {
        let ignore_file = dir_path.join(".gitignore");
        let Ok(mut file) = std::fs::File::open(&ignore_file) else {
            return std::borrow::Cow::Borrowed(self);
        };
        let Ok(meta) = file.metadata() else {
            return std::borrow::Cow::Borrowed(self);
        };
        if !meta.is_file() || meta.len() > MAX_GITIGNORE_BYTES as u64 {
            return std::borrow::Cow::Borrowed(self);
        }
        let mut buf = Vec::with_capacity((meta.len() as usize).min(64 * 1024));
        if file
            .by_ref()
            .take((MAX_GITIGNORE_BYTES as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .is_err()
            || buf.len() > MAX_GITIGNORE_BYTES
        {
            return std::borrow::Cow::Borrowed(self);
        }
        let Ok(raw) = String::from_utf8(buf) else {
            return std::borrow::Cow::Borrowed(self);
        };
        let mut next = self.clone();
        next.parse_rules(&raw, base_rel);
        std::borrow::Cow::Owned(next)
    }

    pub(crate) fn parse_rules(&mut self, content: &str, base_rel: &str) {
        let normalized_base = base_rel.trim_matches('/').to_string();
        let content = content.strip_prefix('\u{feff}').unwrap_or(content);
        for raw_line in content.lines() {
            let line = raw_line.trim_end_matches('\r');
            let trimmed = line.trim_end_matches([' ', '\t']);
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let (negated, rest) = if let Some(s) = trimmed.strip_prefix('!') {
                (true, s)
            } else if trimmed.starts_with("\\#") || trimmed.starts_with("\\!") {
                (false, &trimmed[1..])
            } else {
                (false, trimmed)
            };
            if rest.is_empty() {
                continue;
            }
            let (dir_only, rest) = match rest.strip_suffix('/') {
                Some(s) => (true, s),
                None => (false, rest),
            };
            let (leading_slash, rest) = match rest.strip_prefix('/') {
                Some(s) => (true, s),
                None => (false, rest),
            };
            if rest.is_empty() {
                continue;
            }
            let anchored = leading_slash || rest.contains('/');
            self.rules.push(GitIgnoreRule {
                base_rel: normalized_base.clone(),
                pattern: rest.to_string(),
                negated,
                dir_only,
                anchored,
            });
        }
    }

    /// Evaluate whether `rel_path` (POSIX `/` separated, relative to workspace root) is ignored.
    /// Last matching rule wins so `!` negation rules cleanly un-ignore earlier patterns.
    pub(crate) fn is_ignored(&self, rel_path: &str, is_dir: bool) -> bool {
        let rel = rel_path.trim_matches('/');
        if rel.is_empty() {
            return false;
        }
        let mut ignored = false;
        for rule in &self.rules {
            if rule.dir_only && !is_dir {
                continue;
            }
            let sub_rel = if rule.base_rel.is_empty() {
                rel
            } else if let Some(stripped) = rel
                .strip_prefix(&rule.base_rel)
                .and_then(|s| s.strip_prefix('/'))
            {
                stripped
            } else {
                continue;
            };
            if rule_matches(rule, sub_rel) {
                ignored = !rule.negated;
            }
        }
        ignored
    }
}

fn rule_matches(rule: &GitIgnoreRule, sub_rel: &str) -> bool {
    if rule.anchored {
        glob_path_match(&rule.pattern, sub_rel)
    } else {
        let basename = sub_rel.rsplit('/').next().unwrap_or(sub_rel);
        glob_segment_match(&rule.pattern, basename) || glob_path_match(&rule.pattern, sub_rel)
    }
}

/// Match a gitignore path pattern supporting `*` (single segment), `?`, and `**` (zero or more
/// path segments).
pub(crate) fn glob_path_match(pattern: &str, path: &str) -> bool {
    let p_segs: Vec<&str> = pattern.split('/').collect();
    let t_segs: Vec<&str> = path.split('/').collect();
    match_segments(&p_segs, &t_segs)
}

/// Expand non-nested `{a,b,c}` brace groups left-to-right (capped at 64 variants).
pub(crate) fn expand_braces(pattern: &str) -> Vec<String> {
    const MAX_EXPANSIONS: usize = 64;
    let mut results = vec![pattern.to_string()];
    loop {
        let mut expanded_any = false;
        let mut next_results = Vec::new();
        for item in &results {
            if let Some(open) = item.find('{') {
                if let Some(rel_close) = item[open + 1..].find('}') {
                    let close = open + 1 + rel_close;
                    let inner = &item[open + 1..close];
                    if inner.contains(',') && !inner.contains('{') {
                        let prefix = &item[..open];
                        let suffix = &item[close + 1..];
                        for alt in inner.split(',') {
                            if next_results.len() < MAX_EXPANSIONS {
                                next_results.push(format!("{prefix}{alt}{suffix}"));
                            }
                        }
                        expanded_any = true;
                        continue;
                    }
                }
            }
            if next_results.len() < MAX_EXPANSIONS {
                next_results.push(item.clone());
            }
        }
        results = next_results;
        if !expanded_any || results.len() >= MAX_EXPANSIONS {
            break;
        }
    }
    results
}

/// Match a user-supplied glob filter (supporting `*`, `?`, `**`, and `{a,b}`) against a
/// workspace-relative POSIX path or basename.
pub(crate) fn glob_matches_path(pattern: &str, rel_path: &str, file_name: &str) -> bool {
    let mut norm = pattern.trim().replace('\\', "/");
    while let Some(stripped) = norm.strip_prefix("./") {
        norm = stripped.to_string();
    }
    let norm = norm.trim_start_matches('/');
    if norm.is_empty() {
        return true;
    }
    let rel = rel_path.trim_start_matches('/');
    for p in expand_braces(norm) {
        if p.contains('/') || p.contains("**") {
            if glob_path_match(&p, rel)
                || p.strip_prefix("**/").is_some_and(|rest| {
                    glob_path_match(rest, rel) || glob_segment_match(rest, file_name)
                })
            {
                return true;
            }
        } else if glob_segment_match(&p, file_name) || glob_segment_match(&p, rel) {
            return true;
        }
    }
    false
}

fn match_segments(p: &[&str], t: &[&str]) -> bool {
    let mut dp = vec![vec![false; t.len() + 1]; p.len() + 1];
    dp[0][0] = true;
    for i in 1..=p.len() {
        if p[i - 1] == "**" {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for i in 1..=p.len() {
        let is_trailing_globstar = i == p.len() && p.len() > 1 && p[i - 1] == "**";
        for j in 1..=t.len() {
            if p[i - 1] == "**" {
                dp[i][j] = if is_trailing_globstar {
                    dp[i - 1][j - 1] || dp[i][j - 1]
                } else {
                    dp[i - 1][j] || dp[i][j - 1]
                };
            } else if dp[i - 1][j - 1] && glob_segment_match(p[i - 1], t[j - 1]) {
                dp[i][j] = true;
            }
        }
    }
    dp[p.len()][t.len()]
}

/// Deterministic two-pointer wildcard matcher for a single path segment (`*` and `?`).
pub(crate) fn glob_segment_match(pattern: &str, text: &str) -> bool {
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
    fn gitignore_handles_globs_dirs_anchoring_doublestar_and_negation() {
        let mut stack = GitIgnoreStack::default();
        stack.parse_rules(
            "# comment\n*.log\n!important.log\nbuild/\n/root_only.txt\ndist/**/*.js\n",
            "",
        );

        assert!(stack.is_ignored("debug.log", false));
        assert!(stack.is_ignored("sub/debug.log", false));
        assert!(!stack.is_ignored("important.log", false));
        assert!(stack.is_ignored("build", true));
        assert!(!stack.is_ignored("build", false));
        assert!(stack.is_ignored("root_only.txt", false));
        assert!(!stack.is_ignored("sub/root_only.txt", false));
        assert!(stack.is_ignored("dist/a/b/app.js", false));
        assert!(!stack.is_ignored("dist/a/b/app.ts", false));
    }

    #[test]
    fn glob_matches_path_supports_doublestar_and_braces() {
        assert!(glob_matches_path("**/*.rs", "src/main.rs", "main.rs"));
        assert!(glob_matches_path("**/*.rs", "main.rs", "main.rs"));
        assert!(glob_matches_path(
            "src/**/*.{rs,toml}",
            "src/a/b/lib.rs",
            "lib.rs"
        ));
        assert!(glob_matches_path(
            "src/**/*.{rs,toml}",
            "src/Cargo.toml",
            "Cargo.toml"
        ));
        assert!(!glob_matches_path(
            "src/**/*.{rs,toml}",
            "tests/Cargo.toml",
            "Cargo.toml"
        ));
        assert!(glob_matches_path(
            "*.{txt,md}",
            "notes/readme.md",
            "readme.md"
        ));
        assert!(!glob_matches_path("*.{txt,md}", "src/lib.rs", "lib.rs"));
        assert!(glob_matches_path(
            "unclosed_{abc",
            "unclosed_{abc",
            "unclosed_{abc"
        ));
    }
}
