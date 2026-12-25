//! Hook file schema, discovery, validation, and ReDoS-proof tool matcher.

use elfin_fs::{sha256_bytes_hex, user_home_dir};
use elfin_ir::{HookEvent, HookFailurePolicy, HookScope, MAX_SAFE_TIMEOUT_MS};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const DEFAULT_HOOK_TIMEOUT_MS: u64 = 10_000;
pub const MAX_HOOK_FILE_BYTES: u64 = 256 * 1024;
pub const HOOK_SCHEMA_VERSION: u32 = 1;

/// Plugin configuration for [`crate::HooksPlugin`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HooksPluginConfig {
    /// Master enable switch (`--no-hooks` sets this to `false`).
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Optional explicit user-level `hooks.json` path (defaults to `~/.elfin/hooks.json`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_hooks_path: Option<String>,
    /// Optional workspace root for discovering `<workspace>/.elfin/hooks.json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_root: Option<String>,
    /// Optional explicit trust-store path (defaults to `~/.elfin/hook_trust.json`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_store_path: Option<String>,
}

impl Default for HooksPluginConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            user_hooks_path: None,
            workspace_root: None,
            trust_store_path: None,
        }
    }
}

fn default_enabled() -> bool {
    true
}

impl HooksPluginConfig {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }

    pub fn resolved_user_hooks_path(&self) -> Option<PathBuf> {
        if let Some(raw) = self.user_hooks_path.as_deref() {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(PathBuf::from(trimmed));
            }
        }
        user_home_dir().map(|h| h.join(".elfin").join("hooks.json"))
    }

    pub fn resolved_project_hooks_path(&self) -> Option<PathBuf> {
        let ws = self.workspace_root.as_deref()?.trim();
        if ws.is_empty() {
            return None;
        }
        Some(PathBuf::from(ws).join(".elfin").join("hooks.json"))
    }

    pub fn resolved_trust_store_path(&self) -> Option<PathBuf> {
        if let Some(raw) = self.trust_store_path.as_deref() {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(PathBuf::from(trimmed));
            }
        }
        user_home_dir().map(|h| h.join(".elfin").join("hook_trust.json"))
    }

    /// Resolve and validate that `user_hooks_path` stays strictly outside `workspace_root` so an
    /// untrusted repository can never disguise project hooks as implicitly trusted `HookScope::User`.
    pub fn validated_user_hooks_path(&self) -> Result<Option<PathBuf>, String> {
        let Some(path) = self.resolved_user_hooks_path() else {
            return Ok(None);
        };
        if let Some(ws_raw) = self
            .workspace_root
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let ws = Path::new(ws_raw);
            elfin_fs::ensure_path_strictly_outside_root(ws, &path).map_err(|reason| {
                format!(
                    "hook user_hooks_path `{}` must reside outside workspace root `{}` ({reason})",
                    path.display(),
                    ws.display()
                )
            })?;
        } else if path.to_string_lossy().contains('\0') || path.to_string_lossy().starts_with('~') {
            return Err(format!(
                "hook user_hooks_path `{}` is invalid (fail-closed)",
                path.display()
            ));
        }
        Ok(Some(path))
    }

    /// Resolve and validate that the trust store stays strictly outside `workspace_root` so
    /// untrusted repository code can never forge its own hook approval digest.
    pub fn validated_trust_store_path(&self) -> Result<Option<PathBuf>, String> {
        let Some(store) = self.resolved_trust_store_path() else {
            return Ok(None);
        };
        if let Some(ws_raw) = self
            .workspace_root
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let ws = Path::new(ws_raw);
            elfin_fs::ensure_path_strictly_outside_root(ws, &store).map_err(|reason| {
                format!(
                    "hook trust_store_path `{}` must reside outside workspace root `{}` ({reason})",
                    store.display(),
                    ws.display()
                )
            })?;
        } else if store.to_string_lossy().contains('\0') || store.to_string_lossy().starts_with('~')
        {
            return Err(format!(
                "hook trust_store_path `{}` is invalid (fail-closed)",
                store.display()
            ));
        }
        Ok(Some(store))
    }
}

/// On-disk JSON format for `~/.elfin/hooks.json` and `<workspace>/.elfin/hooks.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HooksFileConfig {
    #[serde(default = "default_schema_version")]
    pub version: u32,
    #[serde(default)]
    pub hooks: BTreeMap<String, Vec<HookRuleConfig>>,
}

impl Default for HooksFileConfig {
    fn default() -> Self {
        Self {
            version: HOOK_SCHEMA_VERSION,
            hooks: BTreeMap::new(),
        }
    }
}

fn default_schema_version() -> u32 {
    HOOK_SCHEMA_VERSION
}

/// One hook rule entry inside `hooks.<Event>[]`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HookRuleConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Optional tool name matcher (exact, `*` wildcard, or `|` alternation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matcher: Option<String>,
    /// Recommended direct executable + args array (no shell parsing / injection).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub argv: Vec<String>,
    /// Optional shell command string executed via `cmd /C` (Windows) or `sh -c` (Unix).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default = "default_hook_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_policy: Option<HookFailurePolicy>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub inherit_all_env: bool,
}

fn default_hook_timeout_ms() -> u64 {
    DEFAULT_HOOK_TIMEOUT_MS
}

/// Validated, normalized hook rule ready for execution.
#[derive(Debug, Clone)]
pub struct HookRule {
    pub event: HookEvent,
    pub scope: HookScope,
    pub id: String,
    pub matcher: Option<String>,
    pub invocation: HookInvocation,
    pub timeout_ms: u64,
    pub failure_policy: HookFailurePolicy,
    pub env: BTreeMap<String, String>,
    pub inherit_all_env: bool,
}

impl HookRule {
    pub fn command_preview(&self) -> String {
        match &self.invocation {
            HookInvocation::Argv(args) => args.join(" "),
            HookInvocation::Shell(cmd) => cmd.clone(),
        }
    }

    pub fn matches_tool(&self, tool_name: Option<&str>) -> bool {
        let Some(pattern) = self.matcher.as_deref() else {
            return true;
        };
        let Some(name) = tool_name else {
            return false;
        };
        matcher_matches(pattern, name)
    }
}

/// Concrete process invocation mode for a hook rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookInvocation {
    Argv(Vec<String>),
    Shell(String),
}

/// Snapshot of user + project hook files discovered on disk.
#[derive(Debug, Clone, Default)]
pub struct LoadedHooks {
    pub user_file: Option<PathBuf>,
    pub project_file: Option<PathBuf>,
    pub project_sha256: Option<String>,
    pub rules: Vec<HookRule>,
    pub warnings: Vec<String>,
}

/// Parse an event key accepting both `PascalCase` (`PreToolUse`) and `snake_case` (`pre_tool_use`).
pub fn parse_event_key(raw: &str) -> Option<HookEvent> {
    match raw.trim() {
        "SessionStart" | "session_start" => Some(HookEvent::SessionStart),
        "PreToolUse" | "pre_tool_use" => Some(HookEvent::PreToolUse),
        "PostToolUse" | "post_tool_use" => Some(HookEvent::PostToolUse),
        "Stop" | "stop" => Some(HookEvent::Stop),
        _ => None,
    }
}

/// Match a tool name against a pattern supporting `|` alternation and `*` glob wildcards.
/// Runs in polynomial/bounded time with zero regex compilation or ReDoS risk.
pub fn matcher_matches(pattern: &str, value: &str) -> bool {
    let trimmed = pattern.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return true;
    }
    trimmed
        .split('|')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .any(|part| wildcard_match_bytes(part.as_bytes(), value.as_bytes()))
}

fn wildcard_match_bytes(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;
    while t < text.len() {
        if p < pattern.len() && pattern[p] == text[t] {
            p += 1;
            t += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            star_idx = Some(p);
            match_idx = t;
            p += 1;
        } else if let Some(star) = star_idx {
            p = star + 1;
            match_idx += 1;
            t = match_idx;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }
    p == pattern.len()
}

/// Parsed contents of a single hooks JSON file.
#[derive(Debug, Clone)]
pub struct ParsedHooksFile {
    pub sha256: String,
    pub rules: Vec<HookRule>,
    pub warnings: Vec<String>,
}

/// Load a single hooks file from disk (blocking; call off the async executor).
pub fn read_hooks_file(path: &Path, scope: HookScope) -> Result<Option<ParsedHooksFile>, String> {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot stat hooks file `{}`: {e}", path.display())),
    };
    if !meta.is_file() {
        return Err(format!(
            "hooks path `{}` is not a regular file",
            path.display()
        ));
    }
    if meta.len() > MAX_HOOK_FILE_BYTES {
        return Err(format!(
            "hooks file `{}` exceeds maximum size ({MAX_HOOK_FILE_BYTES} bytes)",
            path.display()
        ));
    }
    let bytes = std::fs::read(path)
        .map_err(|e| format!("failed to read hooks file `{}`: {e}", path.display()))?;
    let sha = sha256_bytes_hex(&bytes);
    let parsed: HooksFileConfig = serde_json::from_slice(&bytes)
        .map_err(|e| format!("invalid JSON in hooks file `{}`: {e}", path.display()))?;
    if parsed.version != HOOK_SCHEMA_VERSION {
        return Err(format!(
            "unsupported hooks schema version {} in `{}` (expected {HOOK_SCHEMA_VERSION})",
            parsed.version,
            path.display()
        ));
    }
    let mut rules = Vec::new();
    let mut warnings = Vec::new();
    for (event_key, entries) in parsed.hooks {
        let Some(event) = parse_event_key(&event_key) else {
            warnings.push(format!(
                "ignored unknown hook event `{event_key}` in `{}`",
                path.display()
            ));
            continue;
        };
        for (idx, entry) in entries.into_iter().enumerate() {
            let id = entry
                .id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| {
                    format!("{}-{}-{}", scope_label(scope), event.as_str(), idx + 1)
                });
            let invocation = match (!entry.argv.is_empty(), entry.command.as_deref()) {
                (true, Some(_)) => {
                    warnings.push(format!(
                        "hook `{id}` specifies both `argv` and `command`; skipped"
                    ));
                    continue;
                }
                (true, None) => {
                    if entry.argv[0].trim().is_empty() {
                        warnings.push(format!("hook `{id}` has empty argv[0]; skipped"));
                        continue;
                    }
                    HookInvocation::Argv(entry.argv)
                }
                (false, Some(cmd)) => {
                    let trimmed = cmd.trim();
                    if trimmed.is_empty() {
                        warnings.push(format!("hook `{id}` has empty command; skipped"));
                        continue;
                    }
                    HookInvocation::Shell(trimmed.to_owned())
                }
                (false, None) => {
                    warnings.push(format!(
                        "hook `{id}` must specify either `argv` or `command`; skipped"
                    ));
                    continue;
                }
            };
            if entry.timeout_ms == 0 || entry.timeout_ms > MAX_SAFE_TIMEOUT_MS {
                warnings.push(format!(
                    "hook `{id}` timeout_ms must be in 1..={MAX_SAFE_TIMEOUT_MS}; skipped"
                ));
                continue;
            }
            let matcher = entry
                .matcher
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            if matcher.is_some() && !matches!(event, HookEvent::PreToolUse | HookEvent::PostToolUse)
            {
                warnings.push(format!(
                    "hook `{id}` sets `matcher` on non-tool event `{}`; matcher is ignored",
                    event.display_name()
                ));
            }
            rules.push(HookRule {
                event,
                scope,
                id,
                matcher,
                invocation,
                timeout_ms: entry.timeout_ms,
                failure_policy: entry
                    .failure_policy
                    .unwrap_or_else(|| event.default_failure_policy()),
                env: entry.env,
                inherit_all_env: entry.inherit_all_env,
            });
        }
    }
    Ok(Some(ParsedHooksFile {
        sha256: sha,
        rules,
        warnings,
    }))
}

fn scope_label(scope: HookScope) -> &'static str {
    match scope {
        HookScope::User => "user",
        HookScope::Project => "project",
    }
}

/// Discover and load both user-level and project-level hooks files (blocking I/O).
pub fn load_hooks_snapshot(cfg: &HooksPluginConfig) -> LoadedHooks {
    let mut loaded = LoadedHooks::default();
    match cfg.validated_user_hooks_path() {
        Ok(Some(user_path)) => match read_hooks_file(&user_path, HookScope::User) {
            Ok(Some(parsed)) => {
                loaded.user_file = Some(user_path);
                loaded.rules.extend(parsed.rules);
                loaded.warnings.extend(parsed.warnings);
            }
            Ok(None) => {}
            Err(err) => loaded.warnings.push(err),
        },
        Ok(None) => {}
        Err(err) => loaded.warnings.push(err),
    }
    if let Some(proj_path) = cfg.resolved_project_hooks_path() {
        match read_hooks_file(&proj_path, HookScope::Project) {
            Ok(Some(parsed)) => {
                loaded.project_file = Some(proj_path);
                loaded.project_sha256 = Some(parsed.sha256);
                loaded.rules.extend(parsed.rules);
                loaded.warnings.extend(parsed.warnings);
            }
            Ok(None) => {}
            Err(err) => loaded.warnings.push(err),
        }
    }
    loaded
}
