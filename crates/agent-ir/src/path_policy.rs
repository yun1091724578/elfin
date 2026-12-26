//! Tier-0 pure path-safety, lexical normalization, and sensitive-path policy primitives.
//!
//! Strictly zero filesystem I/O, zero async runtime, and zero Corin dependencies — shared as the
//! Single Source of Truth across `elfin-permission`, `elfin-tools`, `elfin-sandbox`, `elfin-engine`,
//! `elfin-provider`, and `elfin-cli`.
//!
//! ## Fail-Safe Matching Asymmetry (Deny-Broad / Allow-Strict)
//!
//! This module intentionally maintains two distinct matchers with fail-safe asymmetry:
//! - **Deny-side** ([`SensitivePathPolicy`] and execution/security deny triggers) uses broad
//!   [`wildcard_match`], where `*` crosses `/` so a pattern such as `secrets/*` blocks nested
//!   subtrees like `secrets/a/b.key`.
//! - **Allow-side** (`PermissionRule.path_glob`) uses strict segment-aware [`path_glob_match`],
//!   where `*` stays within a single path segment and only explicit `**` crosses `/`.

pub use crate::canonical::{canonical_json_string, to_canonical_json_vec, CanonicalJson};
pub use crate::sanitize::escape_xml_tags;
use std::borrow::Cow;

/// Home-directory secret subdirectories that must NEVER be exposed read-only as toolchains or
/// extra roots across Linux, macOS, and Windows sandboxes.
pub const HOME_SECRET_SUBDIRS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".elfin",
    ".kube",
    ".docker",
    ".config/gh",
    ".config/gcloud",
    ".azure",
];

/// Home-directory secret files blocked explicitly across OS sandbox layers.
pub const HOME_SECRET_FILES: &[&str] = &[
    ".netrc",
    ".docker/config.json",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".poetry/auth.toml",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
];

/// Built-in sensitive path patterns denied unconditionally (aligned across permission Hard Deny,
/// workspace search filtering, and sandbox relative-path validation).
pub const BUILTIN_SENSITIVE_PATH_PATTERNS: &[&str] = &[
    ".env",
    ".env.*",
    "*/.env",
    "*/.env.*",
    ".git",
    ".git/*",
    "*/.git",
    "*/.git/*",
    ".ssh",
    ".ssh/*",
    "*/.ssh",
    "*/.ssh/*",
    ".aws",
    ".aws/*",
    "*/.aws",
    "*/.aws/*",
    ".gnupg",
    ".gnupg/*",
    "*/.gnupg",
    "*/.gnupg/*",
    ".elfin",
    ".elfin/*",
    "*/.elfin",
    "*/.elfin/*",
    ".kube",
    ".kube/*",
    "*/.kube",
    "*/.kube/*",
    ".netrc",
    "*/.netrc",
    ".docker/config.json",
    "*/.docker/config.json",
    ".cargo/credentials",
    "*/.cargo/credentials",
    ".cargo/credentials.toml",
    "*/.cargo/credentials.toml",
    ".poetry/auth.toml",
    "*/.poetry/auth.toml",
];

/// Exact lowercase `.env` template filenames exempted from built-in `.env.*` blocking ONLY when
/// they appear as a plain leaf filename (never as an ancestor directory, never with an NTFS ADS
/// `:stream` suffix, and still unconditionally overridable by user-configured `extra_deny_paths`).
pub const SAFE_ENV_TEMPLATE_FILENAMES: &[&str] = &[".env.example", ".env.sample", ".env.template"];

fn strip_prefix_ascii_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len()
        && s.is_char_boundary(prefix.len())
        && s[..prefix.len()].eq_ignore_ascii_case(prefix)
    {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn normalize_lexical_path_once(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let nul_free = if trimmed.contains('\0') {
        trimmed.replace('\0', "")
    } else {
        trimmed.to_string()
    };
    let slash_norm = nul_free.replace('\\', "/");
    if slash_norm.is_empty() {
        return String::new();
    }

    let mut is_abs = false;
    let mut rest = slash_norm.as_str();

    // Strip stacked or slash-prefixed Windows NT/verbatim/UNC/GLOBALROOT prefixes to a fixed point
    // so inputs like `/\??\GLOBALROOT\...`, `///?/C:/...`, or `//?/UNC/...` normalize identically
    // on repeated passes.
    loop {
        if let Some(after_unc) = strip_prefix_ascii_ci(rest, "//?/unc/")
            .or_else(|| strip_prefix_ascii_ci(rest, "//./unc/"))
            .or_else(|| strip_prefix_ascii_ci(rest, "/??/unc/"))
            .or_else(|| strip_prefix_ascii_ci(rest, "//??/unc/"))
        {
            is_abs = true;
            rest = after_unc;
            continue;
        }
        if let Some(after_global) = strip_prefix_ascii_ci(rest, "//?/globalroot/")
            .or_else(|| strip_prefix_ascii_ci(rest, "//./globalroot/"))
            .or_else(|| strip_prefix_ascii_ci(rest, "/??/globalroot/"))
            .or_else(|| strip_prefix_ascii_ci(rest, "//??/globalroot/"))
        {
            is_abs = true;
            rest = after_global;
            continue;
        }
        if let Some(after_pfx) = rest
            .strip_prefix("//?/")
            .or_else(|| rest.strip_prefix("//./"))
            .or_else(|| rest.strip_prefix("/??/"))
            .or_else(|| rest.strip_prefix("//??/"))
        {
            rest = after_pfx;
            continue;
        }
        if rest.starts_with("///") {
            is_abs = true;
            rest = &rest[1..];
            continue;
        }
        if let Some(after_unc) = rest.strip_prefix("//") {
            is_abs = true;
            rest = after_unc;
            continue;
        }
        break;
    }

    let mut drive: Option<&str> = None;
    let rb = rest.as_bytes();
    if rb.len() >= 2 && rb[0].is_ascii_alphabetic() && rb[1] == b':' {
        drive = Some(&rest[..2]);
        let after_drive = &rest[2..];
        if after_drive.starts_with('/') {
            is_abs = true;
            rest = after_drive;
        } else {
            rest = after_drive;
        }
    } else if rest.starts_with('/') {
        is_abs = true;
    }

    let mut stack: Vec<&str> = Vec::new();
    for raw_seg in rest.split('/') {
        let seg = raw_seg.trim_end_matches(' ');
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if let Some(&top) = stack.last() {
                if top != ".." {
                    stack.pop();
                    continue;
                }
            }
            if !is_abs && drive.is_none() {
                stack.push("..");
            }
            continue;
        }
        let cleaned = seg.trim_end_matches(['.', ' ']);
        if !cleaned.is_empty() {
            stack.push(cleaned);
        }
    }

    // Dropping a separator can expose another whitespace-only component.
    // Consume the whole tail in one walk, leaving interior whitespace intact.
    while let Some(last) = stack.last_mut() {
        *last = last.trim_end();
        if !last.is_empty() {
            break;
        }
        stack.pop();
    }

    if let Some(drv) = drive {
        if stack.is_empty() {
            if is_abs {
                format!("{drv}/")
            } else {
                drv.to_string()
            }
        } else {
            format!("{drv}/{}", stack.join("/"))
        }
    } else if is_abs {
        format!("/{}", stack.join("/"))
    } else {
        stack.join("/")
    }
}

/// Lexically normalize a path string into a clean forward-slash representation without performing
/// any filesystem I/O:
/// - strips outer whitespace and embedded NUL (`\0`) bytes;
/// - normalizes `\` separators to `/`;
/// - strips Windows verbatim/device/NT/UNC prefixes (`\\?\`, `\\.\`, `\??\`, `\\?\UNC\`,
///   `\\?\GLOBALROOT\`, `\\server\share`) to a fixed point so even `..`-smuggled or stacked
///   prefixes cannot survive a second normalization pass;
/// - strips Windows trailing dots and spaces per path segment (defeating `.git./config.`,
///   `.netrc. `, `.env. ` canonicalization tricks);
/// - resolves `.` and `..` without popping past root or drive prefixes (`C:`).
///
/// Segment casing is preserved so Unix case-sensitive globs stay accurate; use
/// [`SensitivePathPolicy`] (or `.to_ascii_lowercase()`) for case-insensitive security matching.
pub fn normalize_lexical_path(raw: &str) -> String {
    normalize_lexical_path_cow(raw).into_owned()
}

// Only accept relative paths whose components are already fixed points.
// Empty components also reject absolute paths, trailing slashes and doubled separators.
fn is_clean_lexical_path(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with(char::is_whitespace)
        && !s.contains(['\0', '\\', ':'])
        && s.split('/').all(|part| {
            !part.is_empty() && !part.ends_with('.') && !part.ends_with(char::is_whitespace)
        })
}

fn normalize_lexical_path_cow(raw: &str) -> Cow<'_, str> {
    if is_clean_lexical_path(raw) {
        return Cow::Borrowed(raw);
    }
    let mut cur = normalize_lexical_path_once(raw);
    // The first pass converts separators and drive roots. Later changes
    // only remove newly exposed prefixes, whitespace or dot components.
    loop {
        let next = normalize_lexical_path_once(&cur);
        if next == cur {
            return Cow::Owned(cur);
        }
        cur = next;
    }
}

/// Returns `true` if `component` resolves to a Windows reserved DOS device name (`CON`, `PRN`,
/// `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `COM0`..`COM9`, `LPT0`..`LPT9`, and superscript variants
/// `COM¹`/`²`/`³`, `LPT¹`/`²`/`³`), trimming trailing spaces and dots on the stem *before* the
/// first `.` (and before any NTFS ADS `:`) so names like `CON .txt`, `NUL.rs`, `con.`, and
/// `CON:$DATA` are all blocked uniformly.
pub fn is_windows_reserved_device_name(component: &str) -> bool {
    let before_ads = component.split(':').next().unwrap_or("");
    let stem = before_ads
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches([' ', '.']);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "CONIN$"
            | "CONOUT$"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM0"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "COM\u{00B9}"
            | "COM\u{00B2}"
            | "COM\u{00B3}"
            | "LPT0"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
            | "LPT\u{00B9}"
            | "LPT\u{00B2}"
            | "LPT\u{00B3}"
    )
}

/// Returns `true` if a single path component contains an NTFS Alternate Data Stream colon (such as
/// `file.txt:stream`, `foo.rs::$DATA`, or `:hidden`) while never false-positiving on a bare
/// Windows drive prefix like `C:` or `d:`.
pub fn has_ntfs_ads_colon(component: &str) -> bool {
    if !component.contains(':') {
        return false;
    }
    let bytes = component.as_bytes();
    !(bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
}

/// Returns `true` if `raw` is an absolute path, Windows drive-letter/drive-relative path,
/// UNC/verbatim/device/NT namespace path, or home-directory shorthand (`~`, `~/...`, `~\...`).
///
/// Handles POSIX `/...`, Windows `C:\...` / `C:/...`, drive-relative `C:foo`, UNC `\\...`,
/// verbatim/device/NT `\\?\...` / `\\.\...` / `\??\...`, and `~` / `~/...` / `~\...` cleanly
/// across all platforms without performing filesystem I/O.
pub fn is_absolute_or_home_like_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let cleaned_owned;
    let s = if trimmed.contains('\0') {
        cleaned_owned = trimmed.replace('\0', "");
        cleaned_owned.trim()
    } else {
        trimmed
    };
    if s.is_empty() {
        return false;
    }
    if s.starts_with('/') || s.starts_with('\\') {
        return true;
    }
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    s == "~" || s.starts_with("~/") || s.starts_with("~\\")
}

/// Broad `*` and `?` wildcard matcher (linear-time backtracking-free two-pointer scan).
///
/// **Fail-safe asymmetry (deny-broad)**: `*` matches any sequence of characters **including `/`**.
/// Use this matcher on the **deny-side** ([`SensitivePathPolicy`], execution/security deny
/// triggers) so single-star rules like `secrets/*` fail closed across nested subdirectories
/// (`secrets/a/b.key`). For **allow-side** grants (`PermissionRule.path_glob`), always use
/// strict segment-aware [`path_glob_match`] instead.
fn wildcard_match_bytes(p: &[u8], t: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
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
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    if pattern.is_ascii() && text.is_ascii() {
        return wildcard_match_bytes(pattern.as_bytes(), text.as_bytes());
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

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

/// Strict segment-aware path glob matcher (`L3` SSOT):
/// - normalizes both `pattern` and `path` via [`normalize_lexical_path`];
/// - `*` matches within a single path segment only (never crosses `/`);
/// - `**` matches zero or more path segments (`src/**` matches `src/a.rs` and `src/a/b/c.rs`,
///   whereas `src/*` matches `src/a.rs` ONLY and NOT `src/a/b.rs`);
/// - `?` matches a single non-`/` character.
///
/// **Fail-safe asymmetry (allow-strict)**: use this matcher on the **allow-side**
/// (`PermissionRule.path_glob`) so a single-star grant never leaks into nested subdirectories
/// (`secrets/*` rejects `secrets/a/b.key`), while every single-star match accepted here is
/// guaranteed to also be caught by broad deny-side [`wildcard_match`].
///
/// Runs in linear time without exponential backtracking.
pub fn path_glob_match(pattern: &str, path: &str) -> bool {
    let norm_pat = normalize_lexical_path(pattern);
    let norm_path = normalize_lexical_path(path);
    if norm_pat.is_empty() || norm_path.is_empty() {
        return false;
    }
    if norm_pat.starts_with('/') != norm_path.starts_with('/') {
        return false;
    }
    let pat_body = norm_pat.strip_prefix('/').unwrap_or(&norm_pat);
    let path_body = norm_path.strip_prefix('/').unwrap_or(&norm_path);
    if pat_body.is_empty() && path_body.is_empty() {
        return true;
    }

    let pat_segs: Vec<&str> = if pat_body.is_empty() {
        Vec::new()
    } else {
        pat_body.split('/').collect()
    };
    let path_segs: Vec<&str> = if path_body.is_empty() {
        Vec::new()
    } else {
        path_body.split('/').collect()
    };

    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star_pi, mut star_si) = (None, 0usize);

    while si < path_segs.len() {
        if pi < pat_segs.len() && pat_segs[pi] == "**" {
            star_pi = Some(pi);
            star_si = si;
            pi += 1;
        } else if pi < pat_segs.len() && wildcard_match(pat_segs[pi], path_segs[si]) {
            pi += 1;
            si += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_si += 1;
            si = star_si;
        } else {
            return false;
        }
    }
    while pi < pat_segs.len() && pat_segs[pi] == "**" {
        pi += 1;
    }
    pi == pat_segs.len()
}

/// Classification of a [`SensitivePathPolicy`] match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensitivePathMatchKind {
    Builtin,
    ExtraDeny,
}

/// Detailed result returned when a path matches [`SensitivePathPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensitivePathMatch {
    pub kind: SensitivePathMatchKind,
    pub matched_pattern: String,
    pub normalized_path: String,
}

/// Single authoritative Tier-0 policy matcher for sensitive workspace/system paths (`.git`, `.ssh`,
/// `.aws`, `.gnupg`, `.env`, `.env.*`, `.netrc`) plus caller-configured `extra_deny_paths`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensitivePathPolicy {
    pub builtin_patterns: &'static [&'static str],
    pub extra_deny_paths: Vec<String>,
}

impl Default for SensitivePathPolicy {
    fn default() -> Self {
        Self::builtin()
    }
}

impl SensitivePathPolicy {
    /// Policy enforcing only the built-in sensitive path patterns.
    pub const fn builtin() -> Self {
        Self {
            builtin_patterns: BUILTIN_SENSITIVE_PATH_PATTERNS,
            extra_deny_paths: Vec::new(),
        }
    }

    /// Policy enforcing built-in sensitive path patterns plus additional glob/path deny rules.
    pub fn with_extra_deny_paths(extra_deny_paths: impl Into<Vec<String>>) -> Self {
        Self {
            builtin_patterns: BUILTIN_SENSITIVE_PATH_PATTERNS,
            extra_deny_paths: extra_deny_paths.into(),
        }
    }

    /// Returns `true` if a single path component is a built-in sensitive directory or file
    /// (`.git`, `.ssh`, `.aws`, `.gnupg`, `.elfin`, `.kube`, `.netrc`, `.env`, `.env.*`),
    /// stripping NUL bytes, NTFS ADS suffixes, and Windows trailing dots/spaces first.
    pub fn is_sensitive_component(component: &str) -> bool {
        let stripped_nul = if component.contains('\0') {
            component.replace('\0', "")
        } else {
            component.to_string()
        };
        let base = if has_ntfs_ads_colon(&stripped_nul) {
            stripped_nul.split(':').next().unwrap_or("")
        } else {
            stripped_nul.as_str()
        };
        let seg = base.trim_end_matches([' ', '.']).to_ascii_lowercase();
        if seg.is_empty() {
            return false;
        }
        matches!(
            seg.as_str(),
            ".git" | ".ssh" | ".aws" | ".gnupg" | ".elfin" | ".kube" | ".netrc" | ".env"
        ) || seg.starts_with(".env.")
    }

    /// Returns `true` if `norm` (a lexically normalized path) refers to a plain leaf filename in
    /// [`SAFE_ENV_TEMPLATE_FILENAMES`] with no NTFS ADS suffix, no trailing path separator, and no
    /// sensitive ancestor directory.
    fn is_safe_env_template_path(raw_path: &str, norm: &str) -> bool {
        if raw_path.trim().ends_with(['/', '\\']) {
            return false;
        }
        let mut parts = norm.split('/').filter(|s| !s.is_empty());
        let Some(mut prev) = parts.next() else {
            return false;
        };
        for next in parts {
            // Ancestor directories matching sensitive components (including `.env.example/...`)
            // are NEVER exempted.
            if Self::is_sensitive_component(prev) {
                return false;
            }
            prev = next;
        }
        let leaf = prev;
        if has_ntfs_ads_colon(leaf) {
            return false;
        }
        let lower_leaf = leaf.to_ascii_lowercase();
        SAFE_ENV_TEMPLATE_FILENAMES.contains(&lower_leaf.as_str())
    }

    /// Check a single path (lexical or resolved relative) against built-in and `extra_deny_paths`.
    pub fn check_path(&self, raw_path: &str) -> Option<SensitivePathMatch> {
        let norm = normalize_lexical_path_cow(raw_path);
        if norm.is_empty()
            || (self.extra_deny_paths.is_empty()
                && !norm.contains(':')
                && !norm.starts_with('.')
                && !norm.contains("/."))
        {
            return None;
        }
        let lower = norm.to_ascii_lowercase();
        let ads_stripped = if lower.contains(':') && lower.split('/').any(has_ntfs_ads_colon) {
            Some(
                lower
                    .split('/')
                    .map(|seg| {
                        if has_ntfs_ads_colon(seg) {
                            seg.split(':')
                                .next()
                                .unwrap_or("")
                                .trim_end_matches([' ', '.'])
                        } else {
                            seg
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("/"),
            )
        } else {
            None
        };
        // Every built-in sensitive pattern and sensitive component starts with a dot-segment
        // (`.env*`, `.git`, `.ssh`, `.aws`, `.gnupg`, `.elfin`, `.kube`, `.netrc`, `.docker/...`,
        // `.cargo/...`, `.poetry/...`). Skip the 39-pattern scan when no dot-segment is present.
        let check_builtin = lower.starts_with('.')
            || lower.contains("/.")
            || ads_stripped
                .as_deref()
                .is_some_and(|s| s.starts_with('.') || s.contains("/."));
        if check_builtin {
            let safe_env_template = Self::is_safe_env_template_path(raw_path, &norm);
            for pat in self.builtin_patterns {
                if wildcard_match(pat, &lower)
                    || ads_stripped
                        .as_deref()
                        .is_some_and(|clean| wildcard_match(pat, clean))
                {
                    if safe_env_template && matches!(*pat, ".env.*" | "*/.env.*") {
                        continue;
                    }
                    return Some(SensitivePathMatch {
                        kind: SensitivePathMatchKind::Builtin,
                        matched_pattern: (*pat).to_string(),
                        normalized_path: norm.into_owned(),
                    });
                }
            }
            // Defend against NTFS ADS suffixes appended to a sensitive component (e.g. `.env::$DATA`
            // or `sub/.git:ads/config`), which would otherwise not end right after `.env`/`.git`.
            if !safe_env_template {
                if let Some(comp) = norm
                    .split('/')
                    .find(|seg| Self::is_sensitive_component(seg))
                {
                    let clean_comp = comp
                        .split(':')
                        .next()
                        .unwrap_or(comp)
                        .trim_end_matches([' ', '.'])
                        .to_ascii_lowercase();
                    return Some(SensitivePathMatch {
                        kind: SensitivePathMatchKind::Builtin,
                        matched_pattern: clean_comp,
                        normalized_path: norm.into_owned(),
                    });
                }
            }
        }
        for pat in &self.extra_deny_paths {
            let norm_pat = normalize_lexical_path(pat).to_ascii_lowercase();
            if !norm_pat.is_empty() && wildcard_match(&norm_pat, &lower) {
                return Some(SensitivePathMatch {
                    kind: SensitivePathMatchKind::ExtraDeny,
                    matched_pattern: norm_pat,
                    normalized_path: norm.into_owned(),
                });
            }
        }
        None
    }

    /// Check administrator-specified restrictions even when a built-in
    /// file-tool rule would otherwise be the first matching pattern.
    pub fn explicitly_denied(&self, path: &str) -> bool {
        let normalized = normalize_lexical_path(path).to_ascii_lowercase();
        self.extra_deny_paths.iter().any(|p| {
            let rule = normalize_lexical_path(p).to_ascii_lowercase();
            !rule.is_empty() && wildcard_match(&rule, &normalized)
        })
    }

    /// Returns `true` if `raw_path` matches any built-in or configured deny rule.
    pub fn is_sensitive(&self, raw_path: &str) -> bool {
        self.check_path(raw_path).is_some()
    }

    /// Check both a raw/lexical path AND an optional canonicalized workspace-relative path so
    /// symlink targets and relative/absolute views are evaluated under the same policy.
    pub fn check_lexical_and_relative(
        &self,
        raw_path: &str,
        resolved_relative: Option<&str>,
    ) -> Option<SensitivePathMatch> {
        if let Some(hit) = self.check_path(raw_path) {
            return Some(hit);
        }
        if let Some(rel) = resolved_relative {
            return self.check_path(rel);
        }
        None
    }

    /// Returns `true` if either the lexical path or its optional resolved relative path is denied.
    pub fn is_sensitive_lexical_or_relative(
        &self,
        raw_path: &str,
        resolved_relative: Option<&str>,
    ) -> bool {
        self.check_lexical_and_relative(raw_path, resolved_relative)
            .is_some()
    }
}

/// Extract all candidate `apply_patch` body strings (`patch` and its legacy alias `input`).
///
/// Tier-0 SSOT shared across `elfin-permission`, `elfin-tools`, and `elfin-context` so every
/// security guard, preflight gate, and file-tracking scanner observes all candidate bodies
/// without parser differentials.
pub fn extract_apply_patch_bodies(args: &serde_json::Value) -> Vec<&str> {
    let mut out = Vec::new();
    for key in ["patch", "input"] {
        if let Some(body) = args.get(key).and_then(serde_json::Value::as_str) {
            out.push(body);
        }
    }
    out
}

/// Resolve the single authoritative `apply_patch` body when a model supplies `patch`, `input`, or
/// both (e.g. a real `*** Begin Patch` envelope in `patch` alongside a dummy `"placeholder"` in
/// `input`, common across models trained on both Codex and Elfin schemas).
///
/// Fails closed if both fields contain distinct `*** Begin Patch` envelopes so ambiguous or
/// smuggling payloads are never silently disambiguated.
pub fn select_apply_patch_body<'a>(
    patch: Option<&'a str>,
    input: Option<&'a str>,
) -> std::result::Result<&'a str, &'static str> {
    match (patch, input) {
        (Some(p), None) => Ok(p),
        (None, Some(i)) => Ok(i),
        (None, None) => Err("missing required field `patch`"),
        (Some(p), Some(i)) => {
            if p == i {
                return Ok(p);
            }
            let p_has_env = p.contains("*** Begin Patch");
            let i_has_env = i.contains("*** Begin Patch");
            match (p_has_env, i_has_env) {
                (true, false) => Ok(p),
                (false, true) => Ok(i),
                (true, true) => Err(
                    "ambiguous apply_patch arguments: both `patch` and `input` contain distinct patch bodies",
                ),
                (false, false) => Ok(p),
            }
        }
    }
}

/// Extract raw header target paths from a single `apply_patch` envelope (`*** Add File:`,
/// `*** Update File:`, `*** Delete File:`, `*** Move to:`), normalizing CRLF and bare CR to LF
/// so bare `\r` cannot create a parser differential between permission checks and patch execution.
pub fn extract_apply_patch_header_paths(patch_body: &str) -> Vec<String> {
    let norm = patch_body.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = Vec::new();
    for line in norm.split('\n') {
        let raw = line
            .strip_prefix("*** Add File:")
            .or_else(|| line.strip_prefix("*** Update File:"))
            .or_else(|| line.strip_prefix("*** Delete File:"))
            .or_else(|| line.strip_prefix("*** Move to:"));
        if let Some(p) = raw {
            let trimmed = p.trim();
            if !trimmed.is_empty() && !out.iter().any(|s| s == trimmed) {
                out.push(trimmed.to_string());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_paths_are_borrowed_fixed_points() {
        for raw in [
            "",
            " ",
            "\tfoo",
            "foo\u{2003}",
            "a\0b",
            r"a\b",
            "c:x",
            "a//b",
            "/a",
            "a/",
            ".",
            "..",
            "a/./b",
            "a/../b",
            "a./b",
            "a /b",
            "a\t/b",
            "a\u{2003}/b",
        ] {
            assert!(!is_clean_lexical_path(raw), "{raw:?}");
        }
        for a in [
            "src", ".git", "中 🦀", "./", "a.", "a ", "..", "", r"\\?\C:", "a\0",
        ] {
            for b in ["lib.rs", ".env", " x", "y. ", "..", "z:ads", "a//b", ""] {
                let raw = format!("{a}/{b}");
                let mut expected = normalize_lexical_path_once(&raw);
                loop {
                    let next = normalize_lexical_path_once(&expected);
                    if next == expected {
                        break;
                    }
                    expected = next;
                }
                let norm = normalize_lexical_path_cow(&raw);
                assert_eq!(norm, expected, "{raw:?}");
                assert_eq!(
                    matches!(norm, Cow::Borrowed(_)),
                    is_clean_lexical_path(&raw)
                );
                if is_clean_lexical_path(&raw) {
                    assert_eq!(raw, expected);
                }
            }
        }
        assert!(matches!(
            normalize_lexical_path_cow("src/中.rs"),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn builtin_sensitive_patterns_require_a_dot_segment() {
        for pattern in BUILTIN_SENSITIVE_PATH_PATTERNS {
            assert!(
                pattern.starts_with('.') || pattern.contains("/."),
                "{pattern}"
            );
        }
    }

    #[test]
    fn normalize_lexical_path_handles_windows_prefixes_trailing_dots_and_traversal() {
        assert_eq!(normalize_lexical_path(""), "");
        assert_eq!(normalize_lexical_path("   "), "");
        assert_eq!(normalize_lexical_path(".git/config."), ".git/config");
        assert_eq!(
            normalize_lexical_path(".git/hooks./pre-commit"),
            ".git/hooks/pre-commit"
        );
        assert_eq!(normalize_lexical_path(".netrc. "), ".netrc");
        assert_eq!(normalize_lexical_path(".git/refs/../config"), ".git/config");
        assert_eq!(
            normalize_lexical_path(r"\\?\C:\Users\Alice\.git\refs\..\config."),
            "C:/Users/Alice/.git/config"
        );
        assert_eq!(
            normalize_lexical_path(r"\\.\C:\proj\.env. "),
            "C:/proj/.env"
        );
        assert_eq!(
            normalize_lexical_path(r"\??\C:\proj\.ssh.\id_rsa"),
            "C:/proj/.ssh/id_rsa"
        );
        assert_eq!(
            normalize_lexical_path(r"\\?\UNC\server\share\.env"),
            "/server/share/.env"
        );
        assert_eq!(
            normalize_lexical_path(r"\\server\share\.git\HEAD"),
            "/server/share/.git/HEAD"
        );
        // Drive prefix cannot be popped by `..`.
        assert_eq!(normalize_lexical_path(r"C:\a\..\..\b"), "C:/b");
        // NUL bytes stripped cleanly so they cannot split sensitive names.
        assert_eq!(normalize_lexical_path(".en\0v"), ".env");
        // Relative leading `..` preserved when relative.
        assert_eq!(
            normalize_lexical_path("../outside/file.rs"),
            "../outside/file.rs"
        );
        assert_eq!(normalize_lexical_path("/a/../../b"), "/b");
    }

    #[test]
    fn windows_reserved_device_names_and_ntfs_ads_detection() {
        for dev in [
            "CON",
            "con",
            "CON .txt",
            "NUL.rs",
            "NUL .rs",
            "AUX  .log",
            "PRN.txt",
            "COM1",
            "COM1 .txt",
            "COM9.rs",
            "COM0",
            "LPT0",
            "LPT9 .rs",
            "COM\u{00B2}.txt",
            "LPT\u{00B3}",
            "CONIN$",
            "CONOUT$ .txt",
            "con.",
            "CON:$DATA",
        ] {
            assert!(
                is_windows_reserved_device_name(dev),
                "`{dev}` must be flagged as reserved device name"
            );
        }
        for ok in [
            "console.rs",
            "normal.txt",
            "my_con.rs",
            "null_check.py",
            "com10.txt",
            "",
        ] {
            assert!(
                !is_windows_reserved_device_name(ok),
                "`{ok}` must NOT be flagged as reserved device name"
            );
        }

        // NTFS ADS colons vs Windows drive letters.
        assert!(!has_ntfs_ads_colon("C:"));
        assert!(!has_ntfs_ads_colon("d:"));
        assert!(!has_ntfs_ads_colon("normal.txt"));
        assert!(has_ntfs_ads_colon("file.txt:stream"));
        assert!(has_ntfs_ads_colon("file.txt::$DATA"));
        assert!(has_ntfs_ads_colon(":hidden"));
        assert!(has_ntfs_ads_colon("C:relative.txt"));
        assert!(has_ntfs_ads_colon("C::stream"));
    }

    #[test]
    fn is_absolute_or_home_like_path_covers_posix_windows_unc_and_tilde() {
        for abs_or_home in [
            "/",
            "/etc/passwd",
            " /etc/passwd ",
            "\0/etc/passwd",
            r"C:\Users\alice",
            "C:/Users/alice",
            "C:foo",
            "c:sub\\file.txt",
            "D:",
            r"\Windows\System32",
            r"\\server\share\file",
            r"\\?\C:\Users\alice",
            r"\\.\pipe\name",
            r"\??\C:\Users\alice",
            "~",
            "~/secret",
            r"~\secret",
        ] {
            assert!(
                is_absolute_or_home_like_path(abs_or_home),
                "`{abs_or_home}` must be detected as absolute or home-like"
            );
        }

        for rel in [
            "",
            "   ",
            "src/main.rs",
            "./src/main.rs",
            "../outside.rs",
            "README.md",
            "~backup.txt",
            "~$lock.docx",
            "foo:bar",
            "1:foo",
        ] {
            assert!(
                !is_absolute_or_home_like_path(rel),
                "`{rel}` must NOT be detected as absolute or home-like"
            );
        }
    }
}
