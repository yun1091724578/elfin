//! Zero-dependency `.gitignore` rule parser and matcher for `search_files`.
//!
//! Supports standard `.gitignore` semantics:
//! - Blank lines and `#` comments;
//! - Negation (`!pattern`) overriding earlier ignore rules;
//! - Trailing `/` restricting matches to directories;
//! - Leading `/` or internal `/` anchoring patterns relative to the `.gitignore` directory;
//! - Wildcards `*`, `?`, and `**` path globs (O(N*M) bounded matching, immune to ReDoS).

use elfin_ir::wildcard_match;
use std::borrow::Cow;
use std::io::Read;
use std::path::Path;
use std::rc::Rc;

const MAX_GITIGNORE_BYTES: usize = 256 * 1024;

#[derive(Debug)]
enum RulePattern {
    Basename(CompiledSegment),
    Anchored(CompiledPath),
}

#[derive(Debug)]
struct GitIgnoreRule {
    pattern: RulePattern,
    negated: bool,
    dir_only: bool,
}

#[derive(Debug)]
struct GitIgnoreLayer {
    base_rel: String,
    rules: Vec<GitIgnoreRule>,
    parent: GitIgnoreStack,
}

// The stack lives entirely within a synchronous walk. Descending into a
// directory shares all immutable ancestor layers without copying their rules.
#[derive(Debug, Clone, Default)]
pub(crate) struct GitIgnoreStack(Option<Rc<GitIgnoreLayer>>);

impl GitIgnoreStack {
    /// Parse a `.gitignore` file located at directory `dir_path` (with workspace-relative POSIX
    /// path `base_rel`, empty string `""` for workspace root) and return a new stack extending
    /// `self` with any valid rules found.
    pub(crate) fn extend_from_dir<'a>(&'a self, dir_path: &Path, base_rel: &str) -> Cow<'a, Self> {
        let ignore_file = dir_path.join(".gitignore");
        let Ok(meta) = std::fs::symlink_metadata(&ignore_file) else {
            return Cow::Borrowed(self);
        };
        if !meta.is_file()
            || crate::sandbox::is_link_or_reparse(&meta)
            || meta.len() > MAX_GITIGNORE_BYTES as u64
        {
            return Cow::Borrowed(self);
        }
        let Ok(mut file) = std::fs::File::open(&ignore_file) else {
            return Cow::Borrowed(self);
        };
        let Ok(meta) = file.metadata() else {
            return Cow::Borrowed(self);
        };
        if !meta.is_file() || meta.len() > MAX_GITIGNORE_BYTES as u64 {
            return Cow::Borrowed(self);
        }
        let mut buf = Vec::with_capacity((meta.len() as usize).min(64 * 1024));
        if file
            .by_ref()
            .take((MAX_GITIGNORE_BYTES as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .is_err()
            || buf.len() > MAX_GITIGNORE_BYTES
        {
            return Cow::Borrowed(self);
        }
        let Ok(raw) = String::from_utf8(buf) else {
            return Cow::Borrowed(self);
        };
        let mut next = self.clone();
        next.parse_rules(&raw, base_rel);
        Cow::Owned(next)
    }

    pub(crate) fn parse_rules(&mut self, content: &str, base_rel: &str) {
        let mut rules = Vec::new();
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
            rules.push(GitIgnoreRule {
                pattern: if anchored {
                    RulePattern::Anchored(CompiledPath::new(rest))
                } else {
                    RulePattern::Basename(CompiledSegment::new(rest))
                },
                negated,
                dir_only,
            });
        }
        if !rules.is_empty() {
            self.0 = Some(Rc::new(GitIgnoreLayer {
                base_rel: base_rel.trim_matches('/').to_string(),
                rules,
                parent: Self(self.0.take()),
            }));
        }
    }

    pub(crate) fn is_ignored(&self, rel_path: &str, is_dir: bool) -> bool {
        let rel = rel_path.trim_matches('/');
        if rel.is_empty() {
            return false;
        }
        let basename = rel.rsplit('/').next().unwrap_or(rel);
        let mut current = self.0.as_deref();
        while let Some(layer) = current {
            current = layer.parent.0.as_deref();
            let sub_rel = if layer.base_rel.is_empty() {
                rel
            } else if let Some(sub) = rel
                .strip_prefix(&layer.base_rel)
                .and_then(|r| r.strip_prefix('/'))
            {
                sub
            } else {
                continue;
            };
            for rule in layer.rules.iter().rev() {
                if rule.dir_only && !is_dir {
                    continue;
                }
                let matched = match &rule.pattern {
                    // A bare ** also matched the entire path in the original
                    // matcher, even when a Unix basename contains literal stars.
                    RulePattern::Basename(segment) => {
                        segment.recursive() || segment.matches(basename)
                    }
                    RulePattern::Anchored(path) => path.matches(sub_rel),
                };
                if matched {
                    return !rule.negated;
                }
            }
        }
        false
    }
}

#[derive(Debug)]
enum CompiledSegment {
    Any { recursive: bool },
    Exact(String),
    Prefix(String),
    Suffix(String),
    Wildcard(String),
}

impl CompiledSegment {
    fn new(pattern: &str) -> Self {
        if matches!(pattern, "*" | "**") {
            return Self::Any {
                recursive: pattern == "**",
            };
        }
        if !pattern.contains(['*', '?']) {
            return Self::Exact(pattern.to_owned());
        }
        if let Some(prefix) = pattern
            .strip_suffix('*')
            .filter(|p| !p.contains(['*', '?']))
        {
            return Self::Prefix(prefix.to_owned());
        }
        if pattern.starts_with('*') && !pattern[1..].contains(['*', '?']) {
            return Self::Suffix(pattern.to_owned());
        }
        Self::Wildcard(pattern.to_owned())
    }

    fn recursive(&self) -> bool {
        matches!(self, Self::Any { recursive: true })
    }

    fn matches(&self, text: &str) -> bool {
        // The shared matcher consumes a literal '*' in the input before
        // considering wildcard backtracking. Keep that behavior for Unix names.
        match self {
            Self::Any { recursive } => {
                !text.starts_with('*') || wildcard_match(if *recursive { "**" } else { "*" }, text)
            }
            Self::Exact(value) => text == value,
            Self::Prefix(value) => text
                .strip_prefix(value)
                .is_some_and(|tail| !tail.starts_with('*') || wildcard_match("*", tail)),
            Self::Suffix(pattern) if !text.starts_with('*') => text.ends_with(&pattern[1..]),
            Self::Suffix(pattern) | Self::Wildcard(pattern) => wildcard_match(pattern, text),
        }
    }
}

#[derive(Debug)]
struct CompiledPath {
    segments: Vec<CompiledSegment>,
    recursive: bool,
}

impl CompiledPath {
    fn new(pattern: &str) -> Self {
        let segments: Vec<_> = pattern.split('/').map(CompiledSegment::new).collect();
        let recursive = segments.iter().any(CompiledSegment::recursive);
        Self {
            segments,
            recursive,
        }
    }

    fn matches(&self, path: &str) -> bool {
        if !self.recursive {
            let mut parts = path.split('/');
            return self
                .segments
                .iter()
                .all(|s| parts.next().is_some_and(|part| s.matches(part)))
                && parts.next().is_none();
        }
        let n = self.segments.len() + 1;
        if n <= 64 {
            match_segments(&self.segments, path, &mut [false; 64][..n])
        } else {
            match_segments(&self.segments, path, &mut vec![false; n])
        }
    }
}

// dp[i] matches the first i pattern segments against all path components seen
// so far. Save the previous diagonal before overwriting each cell.
fn match_segments(pattern: &[CompiledSegment], path: &str, dp: &mut [bool]) -> bool {
    dp[0] = true;
    for (i, segment) in pattern.iter().enumerate() {
        dp[i + 1] = dp[i] && segment.recursive();
    }
    for part in path.split('/') {
        let mut diagonal = std::mem::replace(&mut dp[0], false);
        for (i, segment) in pattern.iter().enumerate() {
            let old = dp[i + 1];
            dp[i + 1] = if segment.recursive() {
                // A final /** must consume at least one component.
                old || if i > 0 && i + 1 == pattern.len() {
                    diagonal
                } else {
                    dp[i]
                }
            } else {
                diagonal && segment.matches(part)
            };
            diagonal = old;
        }
    }
    dp[pattern.len()]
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

enum GlobVariant {
    Single(CompiledSegment),
    Path {
        path: CompiledPath,
        fallback: Option<(CompiledPath, CompiledSegment)>,
    },
}

pub(crate) struct CompiledGlob(Vec<GlobVariant>);

impl CompiledGlob {
    pub(crate) fn new(pattern: &str) -> Self {
        let normalized = pattern.trim().replace('\\', "/");
        let norm = normalized.trim_start_matches("./").trim_start_matches('/');
        if norm.is_empty() {
            return Self(Vec::new());
        }
        Self(
            expand_braces(norm)
                .into_iter()
                .map(|p| {
                    if p.contains('/') || p.contains("**") {
                        GlobVariant::Path {
                            path: CompiledPath::new(&p),
                            fallback: p
                                .strip_prefix("**/")
                                .map(|rest| (CompiledPath::new(rest), CompiledSegment::new(rest))),
                        }
                    } else {
                        GlobVariant::Single(CompiledSegment::new(&p))
                    }
                })
                .collect(),
        )
    }

    pub(crate) fn matches(&self, rel_path: &str, file_name: &str) -> bool {
        let rel = rel_path.trim_start_matches('/');
        self.0.is_empty()
            || self.0.iter().any(|variant| match variant {
                GlobVariant::Single(segment) => segment.matches(file_name) || segment.matches(rel),
                GlobVariant::Path { path, fallback } => {
                    path.matches(rel)
                        || fallback.as_ref().is_some_and(|(path, segment)| {
                            path.matches(rel) || segment.matches(file_name)
                        })
                }
            })
    }
}

/// One-shot API for callers that do not keep a compiled filter.
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "Retain the one-shot API alongside CompiledGlob")
)]
pub(crate) fn glob_matches_path(pattern: &str, rel_path: &str, file_name: &str) -> bool {
    CompiledGlob::new(pattern).matches(rel_path, file_name)
}

#[cfg(test)]
pub(crate) use elfin_ir::wildcard_match as glob_segment_match;

#[cfg(test)]
mod tests {
    use super::*;

    // Original two-dimensional recurrence, independent of compiled segments.
    fn reference_path(pattern: &str, path: &str) -> bool {
        let p: Vec<_> = pattern.split('/').collect();
        let t: Vec<_> = path.split('/').collect();
        let mut dp = vec![vec![false; t.len() + 1]; p.len() + 1];
        dp[0][0] = true;
        for i in 1..=p.len() {
            dp[i][0] = p[i - 1] == "**" && dp[i - 1][0];
            for j in 1..=t.len() {
                dp[i][j] = if p[i - 1] == "**" {
                    if i == p.len() && i > 1 {
                        dp[i - 1][j - 1] || dp[i][j - 1]
                    } else {
                        dp[i - 1][j] || dp[i][j - 1]
                    }
                } else {
                    dp[i - 1][j - 1] && wildcard_match(p[i - 1], t[j - 1])
                };
            }
        }
        dp[p.len()][t.len()]
    }

    #[test]
    fn compiled_paths_match_matrix_at_globstar_and_stack_boundaries() {
        for pattern in [
            "sub/**",
            "a/**/**",
            "**/x",
            "**",
            "a/*",
            "a/**/x",
            "a/**/**/x",
            "**/中?/a*",
            "*/**",
            "a/**/b/**",
            "**/**",
        ] {
            let compiled = CompiledPath::new(pattern);
            for path in [
                "",
                "sub",
                "sub/a",
                "a",
                "a/x",
                "x",
                "x/y",
                "a/b/c",
                "a/b",
                "a/中🦀/ab",
                "a//x",
            ] {
                assert_eq!(
                    compiled.matches(path),
                    reference_path(pattern, path),
                    "{pattern} {path}"
                );
            }
        }
        for count in [61, 62, 63, 80] {
            let prefix = "a/".repeat(count);
            let pattern = format!("{prefix}**/x");
            let compiled = CompiledPath::new(&pattern);
            for tail in ["x", "b/c/x", "y"] {
                let path = format!("{prefix}{tail}");
                assert_eq!(compiled.matches(&path), reference_path(&pattern, &path));
            }
        }
    }

    #[test]
    fn segment_specializations_preserve_literal_stars_and_unicode() {
        for pattern in [
            "*", "**", "***", "*.rs", "a*", "?", "?a", "中*", "*🦀", "A", "",
        ] {
            let segment = CompiledSegment::new(pattern);
            for text in [
                "", "*", "*a", "**ab", "a*b", "*a.rs", "a.rs", "中", "中🦀", "A", "🦀a",
            ] {
                assert_eq!(
                    segment.matches(text),
                    wildcard_match(pattern, text),
                    "{pattern} {text}"
                );
            }
        }
    }

    #[test]
    fn compiled_user_globs_keep_both_views_and_prefix_fallback() {
        for (pattern, rel, name, expected) in [
            ("c*.rs", "crate/src/lib.rs", "lib.rs", true),
            ("c*.rs", "src/code.rs", "code.rs", true),
            ("c*.rs", "src/lib.rs", "lib.rs", false),
            (r" .\.\//src\**\*.{rs,toml} ", "/src/lib.rs", "lib.rs", true),
            ("src/**/*.{rs,toml}", "src/a/Cargo.toml", "Cargo.toml", true),
            ("**/a*", "other/path", "abc", true),
            ("**/x", "x", "x", true),
            ("././", "a", "a", true),
        ] {
            assert_eq!(
                glob_matches_path(pattern, rel, name),
                expected,
                "{pattern} {rel}"
            );
        }
        let alternatives = (0..70).map(|n| n.to_string()).collect::<Vec<_>>().join(",");
        let glob = CompiledGlob::new(&format!("{{{alternatives}}}"));
        assert!(glob.matches("63", "63"));
        assert!(!glob.matches("64", "64"));
    }

    #[test]
    fn ignore_layers_share_ancestors_and_resolve_last_match_first() {
        let root = tempfile::tempdir().unwrap();
        let sub = root.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(root.path().join(".gitignore"), "*.log\n/root\n").unwrap();
        std::fs::write(sub.join(".gitignore"), "!*.log\n/private.log\n!keep.log\n").unwrap();
        let outer = GitIgnoreStack::default()
            .extend_from_dir(root.path(), "")
            .into_owned();
        let inner = outer.extend_from_dir(&sub, "sub").into_owned();
        assert!(Rc::ptr_eq(
            outer.0.as_ref().unwrap(),
            inner.0.as_ref().unwrap().parent.0.as_ref().unwrap()
        ));
        assert!(outer.is_ignored("sub/keep.log", false));
        assert!(!inner.is_ignored("sub/keep.log", false));
        assert!(inner.is_ignored("sub/private.log", false));
        assert!(!inner.is_ignored("sub/deeper/private.log", false));
        assert!(inner.is_ignored("sibling/keep.log", false));
        assert!(inner.is_ignored("root", false));
        assert!(!inner.is_ignored("sub/root", false));

        let mut all = GitIgnoreStack::default();
        all.parse_rules("**", "");
        assert!(all.is_ignored("dir/**literal", false));
    }

    #[cfg(unix)]
    #[test]
    fn ignore_file_symlinks_are_not_followed() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("rules"), "*").unwrap();
        std::os::unix::fs::symlink("rules", root.path().join(".gitignore")).unwrap();
        let stack = GitIgnoreStack::default();
        assert!(matches!(
            stack.extend_from_dir(root.path(), ""),
            Cow::Borrowed(_)
        ));
    }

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
