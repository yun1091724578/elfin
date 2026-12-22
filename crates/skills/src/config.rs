//! Configuration schema, pure syntactic validation, and fail-closed trust-store path verification
//! for `elfin-skills` (`skills@1`).

use elfin_fs::{ensure_path_strictly_outside_root, user_home_dir};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const DEFAULT_MAX_CATALOG_ENTRIES: usize = 64;
pub const DEFAULT_MAX_CATALOG_BYTES: usize = 8 * 1024;
/// Default L2 body cap aligned with Stage 1/2 16 KiB active-skill preservation budgets and safely
/// below the 24 KiB tool-output spill threshold even with XML framing and L3 resource listings.
pub const DEFAULT_MAX_BODY_BYTES: usize = 16 * 1024;
pub const DEFAULT_MAX_RESOURCE_BYTES: usize = 32 * 1024;
pub const DEFAULT_MAX_RESOURCES_LISTED: usize = 32;

pub const MAX_ALLOWED_CATALOG_ENTRIES: usize = 256;
pub const MAX_ALLOWED_CATALOG_BYTES: usize = 64 * 1024;
pub const MAX_ALLOWED_BODY_BYTES: usize = 128 * 1024;
pub const MAX_ALLOWED_RESOURCE_BYTES: usize = 256 * 1024;
pub const MAX_ALLOWED_RESOURCES_LISTED: usize = 128;

/// Numeric budget paths read live per RPC call and therefore safe for zero-restart `apply_volatile`.
/// Changes to `max_resources_listed` (consumed at discovery snapshot time), directories, trust
/// store, or enablement trigger a full `Fiber::update`.
pub const SKILLS_VOLATILE_PATHS: &[&str] = &[
    "max_catalog_entries",
    "max_catalog_bytes",
    "max_body_bytes",
    "max_resource_bytes",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SkillsPluginConfig {
    /// Master enable switch (`--no-skills` sets `false`).
    pub enabled: bool,
    /// Optional workspace root used to discover `<workspace>/.elfin/skills` and
    /// `<workspace>/.agents/skills`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_root: Option<String>,
    /// Host-configured extra skill directories (trusted at `SkillScope::Extra`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_dirs: Vec<String>,
    /// Optional explicit user skill directories overriding `~/.elfin/skills` and `~/.agents/skills`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_dirs_override: Option<Vec<String>>,
    /// Discover `~/.elfin/skills` and `~/.agents/skills` when `user_dirs_override` is `None`.
    pub include_default_user_dirs: bool,
    /// Discover `<workspace>/.elfin/skills` and `<workspace>/.agents/skills` (gated by SHA-256 trust).
    pub include_project_dirs: bool,
    /// Optional explicit external trust-store path (defaults to `~/.elfin/skill_trust.json`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_store_path: Option<String>,
    /// Maximum L1 catalog entries projected at session start.
    pub max_catalog_entries: usize,
    /// Maximum L1 catalog UTF-8 byte budget.
    pub max_catalog_bytes: usize,
    /// Maximum L2 `SKILL.md` body bytes returned by `skills@1::load`.
    pub max_body_bytes: usize,
    /// Maximum L3 resource bytes returned by `skills@1::read_resource`.
    pub max_resource_bytes: usize,
    /// Maximum L3 resource relative paths listed alongside an L2 load response.
    pub max_resources_listed: usize,
}

impl Default for SkillsPluginConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            workspace_root: None,
            extra_dirs: Vec::new(),
            user_dirs_override: None,
            include_default_user_dirs: true,
            include_project_dirs: true,
            trust_store_path: None,
            max_catalog_entries: DEFAULT_MAX_CATALOG_ENTRIES,
            max_catalog_bytes: DEFAULT_MAX_CATALOG_BYTES,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_resource_bytes: DEFAULT_MAX_RESOURCE_BYTES,
            max_resources_listed: DEFAULT_MAX_RESOURCES_LISTED,
        }
    }
}

impl SkillsPluginConfig {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }

    /// Resolve user-scope discovery roots in priority order.
    pub fn resolved_user_dirs(&self) -> Vec<PathBuf> {
        if let Some(overrides) = &self.user_dirs_override {
            return overrides
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .collect();
        }
        if !self.include_default_user_dirs {
            return Vec::new();
        }
        let Some(home) = user_home_dir() else {
            return Vec::new();
        };
        vec![
            home.join(".elfin").join("skills"),
            home.join(".agents").join("skills"),
        ]
    }

    /// Resolve project-scope discovery roots in priority order (`.elfin/skills` > `.agents/skills`).
    pub fn resolved_project_dirs(&self) -> Vec<PathBuf> {
        if !self.include_project_dirs {
            return Vec::new();
        }
        let Some(ws) = self
            .workspace_root
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Vec::new();
        };
        let root = Path::new(ws);
        vec![
            root.join(".elfin").join("skills"),
            root.join(".agents").join("skills"),
        ]
    }

    pub fn resolved_extra_dirs(&self) -> Vec<PathBuf> {
        self.extra_dirs
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .collect()
    }

    pub fn resolved_trust_store_path(&self) -> Option<PathBuf> {
        if let Some(raw) = self
            .trust_store_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(PathBuf::from(raw));
        }
        user_home_dir().map(|h| h.join(".elfin").join("skill_trust.json"))
    }

    /// Fail-closed blocking-I/O check ensuring the trust store resolves cleanly AND strictly
    /// outside `workspace_root` (rejecting tilde paths, Windows drive-relative paths, NUL bytes,
    /// >8-hop symlink chains, or workspace-contained paths).
    ///
    /// **Blocking I/O**: MUST only be called inside `run_tracked_io` / blocking worker threads,
    /// never on Tokio async executors or while holding `RwLock`.
    pub fn validated_trust_store_path_blocking(&self) -> Result<Option<PathBuf>, String> {
        let Some(store) = self.resolved_trust_store_path() else {
            return Ok(None);
        };
        if let Some(reason) = syntactic_path_rejection(&store.to_string_lossy()) {
            return Err(format!(
                "skill trust_store_path `{}` is invalid: {reason}",
                store.display()
            ));
        }
        if let Some(ws_raw) = self
            .workspace_root
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let ws = Path::new(ws_raw);
            ensure_path_strictly_outside_root(ws, &store).map_err(|err| {
                format!(
                    "skill trust_store_path `{}` must reside strictly outside workspace root `{}` ({err})",
                    store.display(),
                    ws.display()
                )
            })?;
        }
        Ok(Some(store))
    }
}

fn syntactic_path_rejection(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    if trimmed.contains('\0') {
        return Some("contains NUL byte");
    }
    if trimmed == "~" || trimmed.starts_with("~/") || trimmed.starts_with("~\\") {
        return Some("unexpanded home-tilde path is not permitted");
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && !matches!(bytes.get(2), Some(b'/' | b'\\'))
    {
        return Some("Windows drive-relative path is not permitted");
    }
    None
}

/// Pure, non-blocking configuration validation safe to run on async workers and inside
/// `Plugin::validate` / `apply_volatile` (zero filesystem syscalls).
///
/// Filesystem containment of `trust_store_path` relative to `workspace_root` is enforced
/// fail-closed inside blocking I/O during `SkillsService::build` and every project trust check.
pub fn validate_config(cfg: &SkillsPluginConfig) -> Result<(), Vec<String>> {
    let mut issues = Vec::new();
    if cfg.max_catalog_entries == 0 || cfg.max_catalog_entries > MAX_ALLOWED_CATALOG_ENTRIES {
        issues.push(format!(
            "max_catalog_entries must be in 1..={MAX_ALLOWED_CATALOG_ENTRIES}"
        ));
    }
    if cfg.max_catalog_bytes < 512 || cfg.max_catalog_bytes > MAX_ALLOWED_CATALOG_BYTES {
        issues.push(format!(
            "max_catalog_bytes must be in 512..={MAX_ALLOWED_CATALOG_BYTES}"
        ));
    }
    if cfg.max_body_bytes < 512 || cfg.max_body_bytes > MAX_ALLOWED_BODY_BYTES {
        issues.push(format!(
            "max_body_bytes must be in 512..={MAX_ALLOWED_BODY_BYTES}"
        ));
    }
    if cfg.max_resource_bytes < 512 || cfg.max_resource_bytes > MAX_ALLOWED_RESOURCE_BYTES {
        issues.push(format!(
            "max_resource_bytes must be in 512..={MAX_ALLOWED_RESOURCE_BYTES}"
        ));
    }
    if cfg.max_resources_listed == 0 || cfg.max_resources_listed > MAX_ALLOWED_RESOURCES_LISTED {
        issues.push(format!(
            "max_resources_listed must be in 1..={MAX_ALLOWED_RESOURCES_LISTED}"
        ));
    }
    if let Some(raw) = cfg
        .trust_store_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(reason) = syntactic_path_rejection(raw) {
            issues.push(format!("trust_store_path `{raw}` is invalid: {reason}"));
        }
    }
    if let Some(raw) = cfg
        .workspace_root
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(reason) = syntactic_path_rejection(raw) {
            issues.push(format!("workspace_root `{raw}` is invalid: {reason}"));
        }
    }
    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues)
    }
}

pub fn skills_config_schema() -> String {
    serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "SkillsPluginConfig",
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "enabled": { "type": "boolean" },
            "workspace_root": { "type": ["string", "null"] },
            "extra_dirs": { "type": "array", "items": { "type": "string" } },
            "user_dirs_override": { "type": ["array", "null"], "items": { "type": "string" } },
            "include_default_user_dirs": { "type": "boolean" },
            "include_project_dirs": { "type": "boolean" },
            "trust_store_path": { "type": ["string", "null"] },
            "max_catalog_entries": { "type": "integer", "minimum": 1, "maximum": MAX_ALLOWED_CATALOG_ENTRIES },
            "max_catalog_bytes": { "type": "integer", "minimum": 512, "maximum": MAX_ALLOWED_CATALOG_BYTES },
            "max_body_bytes": { "type": "integer", "minimum": 512, "maximum": MAX_ALLOWED_BODY_BYTES },
            "max_resource_bytes": { "type": "integer", "minimum": 512, "maximum": MAX_ALLOWED_RESOURCE_BYTES },
            "max_resources_listed": { "type": "integer", "minimum": 1, "maximum": MAX_ALLOWED_RESOURCES_LISTED }
        }
    })
    .to_string()
}
