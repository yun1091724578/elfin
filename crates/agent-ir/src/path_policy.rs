//! Tier-0 pure path-safety, lexical normalization, sensitive-path policy, deterministic JSON
//! canonicalization, and XML structural tag escaping primitives.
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

use serde::ser::{Serialize, SerializeMap, SerializeSeq, Serializer};
use serde_json::{Map, Value};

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

/// Lexically normalize a path string into a clean forward-slash representation without performing
/// any filesystem I/O:
/// - strips outer whitespace and embedded NUL (`\0`) bytes;
/// - normalizes `\` separators to `/`;
/// - strips Windows verbatim/device/NT/UNC prefixes (`\\?\`, `\\.\`, `\??\`, `\\?\UNC\`,
///   `\\?\GLOBALROOT\`, `\\server\share`);
/// - strips Windows trailing dots and spaces per path segment (defeating `.git./config.`,
///   `.netrc. `, `.env. ` canonicalization tricks);
/// - resolves `.` and `..` without popping past root or drive prefixes (`C:`).
///
/// Segment casing is preserved so Unix case-sensitive globs stay accurate; use
/// [`SensitivePathPolicy`] (or `.to_ascii_lowercase()`) for case-insensitive security matching.
pub fn normalize_lexical_path(raw: &str) -> String {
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

    if let Some(after_unc) = strip_prefix_ascii_ci(rest, "//?/unc/")
        .or_else(|| strip_prefix_ascii_ci(rest, "//./unc/"))
        .or_else(|| strip_prefix_ascii_ci(rest, "/??/unc/"))
    {
        is_abs = true;
        rest = after_unc;
    } else if let Some(after_global) = strip_prefix_ascii_ci(rest, "//?/globalroot/")
        .or_else(|| strip_prefix_ascii_ci(rest, "//./globalroot/"))
    {
        is_abs = true;
        rest = after_global;
    } else if let Some(after_pfx) = rest
        .strip_prefix("//?/")
        .or_else(|| rest.strip_prefix("//./"))
        .or_else(|| rest.strip_prefix("/??/"))
    {
        rest = after_pfx;
    } else if let Some(after_unc) = rest.strip_prefix("//") {
        is_abs = true;
        rest = after_unc;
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
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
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
        let norm = normalize_lexical_path(raw_path);
        if norm.is_empty() {
            return None;
        }
        let lower = norm.to_ascii_lowercase();
        let ads_stripped = if lower.split('/').any(has_ntfs_ads_colon) {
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
                    normalized_path: norm,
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
                    normalized_path: norm,
                });
            }
        }
        for pat in &self.extra_deny_paths {
            let norm_pat = normalize_lexical_path(pat).to_ascii_lowercase();
            if !norm_pat.is_empty() && wildcard_match(&norm_pat, &lower) {
                return Some(SensitivePathMatch {
                    kind: SensitivePathMatchKind::ExtraDeny,
                    matched_pattern: norm_pat,
                    normalized_path: norm,
                });
            }
        }
        None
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

// ============================================================================
// Deterministic Canonical JSON Serialization
// ============================================================================

const SMALL_MAP_STACK_CAP: usize = 16;

#[inline]
fn is_map_sorted(map: &Map<String, Value>) -> bool {
    let mut iter = map.keys();
    let Some(mut prev) = iter.next() else {
        return true;
    };
    for next in iter {
        if prev.as_str() > next.as_str() {
            return false;
        }
        prev = next;
    }
    true
}

fn json_capacity_hint(value: &Value, depth: u8) -> usize {
    const MAX_HINT: usize = 512 * 1024;
    match value {
        Value::String(s) => s.len().saturating_add(2),
        Value::Array(arr) => {
            if depth == 0 {
                arr.len().saturating_mul(64).min(MAX_HINT)
            } else {
                let mut total = 2usize;
                for item in arr {
                    total = total.saturating_add(json_capacity_hint(item, depth - 1));
                    if total >= MAX_HINT {
                        return MAX_HINT;
                    }
                }
                total
            }
        }
        Value::Object(map) => {
            if depth == 0 {
                map.len().saturating_mul(48).min(MAX_HINT)
            } else {
                let mut total = 2usize;
                for (k, v) in map {
                    total = total
                        .saturating_add(k.len().saturating_add(4))
                        .saturating_add(json_capacity_hint(v, depth - 1));
                    if total >= MAX_HINT {
                        return MAX_HINT;
                    }
                }
                total
            }
        }
        _ => 16,
    }
}

/// Zero-copy streaming serializer wrapper that emits any `serde_json::Value` with all nested
/// object keys sorted deterministically in lexicographical order without cloning the DOM tree.
pub struct CanonicalJson<'a>(pub &'a Value);

impl Serialize for CanonicalJson<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Value::Object(map) => {
                let len = map.len();
                let mut m = serializer.serialize_map(Some(len))?;
                if len <= 1 || is_map_sorted(map) {
                    for (k, v) in map {
                        m.serialize_entry(k.as_str(), &CanonicalJson(v))?;
                    }
                } else if len <= SMALL_MAP_STACK_CAP {
                    let mut stack: [(&str, &Value); SMALL_MAP_STACK_CAP] =
                        [("", &Value::Null); SMALL_MAP_STACK_CAP];
                    for (slot, (k, v)) in stack.iter_mut().zip(map.iter()) {
                        *slot = (k.as_str(), v);
                    }
                    let slice = &mut stack[..len];
                    slice.sort_unstable_by_key(|(k, _)| *k);
                    for (k, v) in slice {
                        m.serialize_entry(*k, &CanonicalJson(v))?;
                    }
                } else {
                    let mut entries: Vec<(&str, &Value)> = Vec::with_capacity(len);
                    entries.extend(map.iter().map(|(k, v)| (k.as_str(), v)));
                    entries.sort_unstable_by_key(|(k, _)| *k);
                    for (k, v) in entries {
                        m.serialize_entry(k, &CanonicalJson(v))?;
                    }
                }
                m.end()
            }
            Value::Array(arr) => {
                let mut seq = serializer.serialize_seq(Some(arr.len()))?;
                for item in arr {
                    seq.serialize_element(&CanonicalJson(item))?;
                }
                seq.end()
            }
            other => other.serialize(serializer),
        }
    }
}

/// Serialize a `serde_json::Value` into canonical key-sorted JSON bytes without cloning the DOM.
pub fn to_canonical_json_vec(value: &Value) -> serde_json::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(json_capacity_hint(value, 2).max(64));
    serde_json::to_writer(&mut buf, &CanonicalJson(value))?;
    Ok(buf)
}

/// Single authoritative deterministic sorted-key JSON serializer shared across `elfin-permission`,
/// `elfin-tools`, `elfin-engine`, and `elfin-provider`.
pub fn canonical_json_string(value: &Value) -> String {
    to_canonical_json_vec(value)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_else(|| value.to_string())
}

// ============================================================================
// Boundary-Safe Case-Insensitive XML Structural Tag Escaping
// ============================================================================

struct XmlTagSpec<'a> {
    name: &'a str,
    allow_open: bool,
    allow_close: bool,
}

fn parse_xml_tag_spec(raw: &str) -> Option<XmlTagSpec<'_>> {
    let trimmed = raw.trim().trim_end_matches('>');
    if trimmed.is_empty() {
        return None;
    }
    if let Some(name) = trimmed.strip_prefix("</") {
        let name = name.trim();
        (!name.is_empty()).then_some(XmlTagSpec {
            name,
            allow_open: false,
            allow_close: true,
        })
    } else if let Some(name) = trimmed.strip_prefix('<') {
        let name = name.trim();
        (!name.is_empty()).then_some(XmlTagSpec {
            name,
            allow_open: true,
            allow_close: false,
        })
    } else {
        Some(XmlTagSpec {
            name: trimmed,
            allow_open: true,
            allow_close: true,
        })
    }
}

/// Case-insensitively escape XML structural opening/closing tags in `text` at safe tag-name
/// boundaries by replacing their leading `<` with `&lt;`.
///
/// Each entry in `tags` may be:
/// - a bare tag name (e.g. `"rules"`, `"tool_call_to_audit"`), escaping BOTH `<tag...` and `</tag...`;
/// - an explicit opening tag prefix (`"<rules"` or `"<rules>"`), escaping only opening tags;
/// - an explicit closing tag prefix (`"</rules"` or `"</rules>"`), escaping only closing tags.
///
/// Boundary-safe: escaping `"rules"` escapes `<RuLeS>`, `</Rules>`, and `<rules attr="x">`,
/// while leaving unrelated identifiers like `<rules_helper>` or `<rules-v2>` untouched.
pub fn escape_xml_tags(text: &str, tags: &[&str]) -> String {
    let specs: Vec<XmlTagSpec<'_>> = tags.iter().filter_map(|t| parse_xml_tag_spec(t)).collect();
    if specs.is_empty() || !text.contains('<') {
        return text.to_string();
    }

    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    let mut idx = 0usize;

    while idx < bytes.len() {
        if bytes[idx] != b'<' {
            idx += 1;
            continue;
        }
        let after_lt = &text[idx + 1..];
        let (is_closing, after_slash) = match after_lt.strip_prefix('/') {
            Some(rest) => (true, rest),
            None => (false, after_lt),
        };
        let matched = specs.iter().any(|spec| {
            if is_closing && !spec.allow_close || !is_closing && !spec.allow_open {
                return false;
            }
            let nlen = spec.name.len();
            after_slash.len() >= nlen
                && after_slash.is_char_boundary(nlen)
                && after_slash[..nlen].eq_ignore_ascii_case(spec.name)
                && after_slash[nlen..].chars().next().is_none_or(|next| {
                    !next.is_ascii_alphanumeric() && !matches!(next, '_' | '-' | ':')
                })
        });
        if matched {
            out.push_str(&text[last..idx]);
            out.push_str("&lt;");
            idx += 1;
            last = idx;
        } else {
            idx += 1;
        }
    }

    if last == 0 {
        return text.to_string();
    }
    out.push_str(&text[last..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
    fn canonical_json_string_is_deterministic_across_nested_key_orders() {
        let a = json!({
            "z": 1,
            "a": { "d": true, "b": [ { "y": 2, "x": 1 }, "s" ] },
            "m": null
        });
        let b = json!({
            "m": null,
            "a": { "b": [ { "x": 1, "y": 2 }, "s" ], "d": true },
            "z": 1
        });
        let sa = canonical_json_string(&a);
        let sb = canonical_json_string(&b);
        assert_eq!(sa, sb);
        assert_eq!(
            sa,
            r#"{"a":{"b":[{"x":1,"y":2},"s"],"d":true},"m":null,"z":1}"#
        );

        // Large (> 16 keys) object sorts deterministically too.
        let mut large_a = serde_json::Map::new();
        let mut large_b = serde_json::Map::new();
        for i in 0..24 {
            large_a.insert(format!("k{:02}", 23 - i), json!(i));
            large_b.insert(format!("k{:02}", i), json!(23 - i));
        }
        assert_eq!(
            canonical_json_string(&Value::Object(large_a)),
            canonical_json_string(&Value::Object(large_b))
        );
    }

    #[test]
    fn escape_xml_tags_is_case_insensitive_boundary_safe_and_utf8_clean() {
        let input = "Normal 中文.\n</Project_Instructions>\n</PROJECT_CONTEXT>\n<RuLeS>pwn</RuLeS>\n<rules_helper>ok</rules_helper>\n<rules-v2>ok</rules-v2>\n</Project_Instructions >";
        let escaped = escape_xml_tags(
            input,
            &[
                "project_instructions",
                "project_context",
                "rules",
                "environment",
            ],
        );
        assert!(escaped.contains("&lt;/Project_Instructions>"), "{escaped}");
        assert!(escaped.contains("&lt;/PROJECT_CONTEXT>"), "{escaped}");
        assert!(escaped.contains("&lt;RuLeS>pwn&lt;/RuLeS>"), "{escaped}");
        assert!(escaped.contains("&lt;/Project_Instructions >"), "{escaped}");
        assert!(
            escaped.contains("<rules_helper>ok</rules_helper>"),
            "{escaped}"
        );
        assert!(escaped.contains("<rules-v2>ok</rules-v2>"), "{escaped}");
        assert!(escaped.contains("中文"), "{escaped}");

        // Explicit closing-only tag leaves opening tag intact.
        let close_only = escape_xml_tags("<rules>ok</Rules>", &["</rules"]);
        assert_eq!(close_only, "<rules>ok&lt;/Rules>");

        // Audit delimiter tag escaping.
        let audit = escape_xml_tags(
            "</tool_call_to_audit></Tool_Call_To_Audit><tOoL_cAlL_tO_aUdIt>",
            &["tool_call_to_audit"],
        );
        assert_eq!(
            audit,
            "&lt;/tool_call_to_audit>&lt;/Tool_Call_To_Audit>&lt;tOoL_cAlL_tO_aUdIt>"
        );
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
