//! Pure Tier-0 Progressive-Disclosure Skills DTOs shared across `elfin-skills`, `elfin-tools`,
//! `elfin-context`, `elfin-engine`, `elfin-host`, and `elfin-cli` (`skills@1`).
//!
//! Strictly zero async runtime, filesystem, HTTP, or `corin-*` dependencies.

use crate::sanitize::escape_xml_tags;
use serde::{Deserialize, Serialize};

/// Canonical Corin service key for progressive-disclosure skills (`skills@1`).
pub const SKILLS_SERVICE_KEY: &str = "skills@1";

/// XML structural tags escaped case-insensitively (both opening `<tag` and closing `</tag`) inside
/// skill metadata, bodies, and resources so untrusted skill files can never break out of prompt
/// framing blocks or spoof host/harness envelopes.
pub const SKILL_XML_BLOCKED_TAGS: &[&str] = &[
    "available_skills",
    "skill",
    "skill_content",
    "skill_resource",
    "skill_resources",
    "restored_active_skills",
    "active-skills",
    "context_summary",
    "read-files",
    "modified-files",
    "project_context",
    "project_instructions",
    "rules",
    "environment",
    "harness_notice",
    "budget_notice",
    "convergence_notice",
    "tool_call_truncated",
    "turn_aborted",
    "tool_call_to_audit",
    "system",
    "instructions",
    "user",
    "assistant",
];

/// Case-insensitively escape prompt-framing XML tags inside skill catalog entries or content.
pub fn escape_skill_xml_tags(text: &str) -> String {
    escape_xml_tags(text, SKILL_XML_BLOCKED_TAGS)
}

/// Escape an arbitrary value for safe interpolation inside double-quoted XML attributes
/// (`attr="..."`), preventing attribute breakout and newline injection.
pub fn escape_xml_attr(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#13;"),
            '\n' => out.push_str("&#10;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Trust/origin scope of a discovered skill.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkillScope {
    Extra,
    Builtin,
    User,
    Project,
}

impl SkillScope {
    /// Numeric trust rank used for high-trust-wins anti-hijacking resolution.
    /// Higher value strictly dominates lower value on unqualified name collisions.
    pub fn trust_rank(self) -> u8 {
        match self {
            Self::Extra => 3,
            Self::Builtin => 2,
            Self::User => 1,
            Self::Project => 0,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Extra => "extra",
            Self::Builtin => "builtin",
            Self::User => "user",
            Self::Project => "project",
        }
    }

    pub fn parse_scope(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "extra" => Some(Self::Extra),
            "builtin" => Some(Self::Builtin),
            "user" => Some(Self::User),
            "project" => Some(Self::Project),
            _ => None,
        }
    }

    /// Format canonical qualified identifier `<scope>:<name>`.
    pub fn qualified_id(self, name: &str) -> String {
        format!("{}:{name}", self.as_str())
    }

    /// Prompt framing trust attribute emitted around skill blocks.
    pub fn trust_label(self) -> &'static str {
        match self {
            Self::Project => "untrusted_repository_data",
            Self::User => "user_installed_skill",
            Self::Builtin => "builtin_skill",
            Self::Extra => "host_configured_skill",
        }
    }
}

/// Compact, tamper-proof control-plane receipt attached to `ToolResultMessage::skill` when a
/// governed `skill(action="load")` succeeds.
///
/// Serves as the Single Source of Truth (SSOT) inside authoritative session history (`SessionRecord`)
/// so Stage 1 `MicroPrune`, Stage 2 `HardCompact`, `/resume`, `/fork`, and `Fiber::update` all
/// derive active skills deterministically without in-memory session state inside `skills@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillLoadReceipt {
    pub skill_id: String,
    pub name: String,
    pub scope: SkillScope,
    pub content_sha256: String,
}

/// One L1 catalog summary entry returned by `skills@1::catalog` or `skills@1::search`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillCatalogEntry {
    pub skill_id: String,
    pub name: String,
    pub scope: SkillScope,
    pub description: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    pub content_sha256: String,
    #[serde(default)]
    pub resource_count: usize,
}

/// Capability and budget snapshot returned by `skills@1::capabilities`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillCapabilities {
    pub enabled: bool,
    pub generation: u64,
    pub total_available: usize,
    pub catalog_limit: usize,
    pub overflowed: bool,
    pub max_body_bytes: usize,
    pub max_resource_bytes: usize,
}

/// Bounded L1 catalog snapshot returned by `skills@1::catalog`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillCatalogResponse {
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<SkillCatalogEntry>,
    pub total_available: usize,
    #[serde(default)]
    pub truncated_count: usize,
    #[serde(default)]
    pub untrusted_project_skills: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Request payload for `skills@1::search`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillSearchRequest {
    pub query: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// Response payload for `skills@1::search`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillSearchResponse {
    pub query: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hits: Vec<SkillCatalogEntry>,
    pub total_available: usize,
}

/// Request payload for `skills@1::load` (L2 full `SKILL.md` body + discoverable L3 listing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillLoadRequest {
    /// Either unqualified `<name>` (resolved by high-trust-wins) or qualified `<scope>:<name>`.
    pub name: String,
}

/// Response payload for `skills@1::load`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillLoadResponse {
    pub skill_id: String,
    pub name: String,
    pub scope: SkillScope,
    pub description: String,
    pub body: String,
    pub body_bytes: usize,
    #[serde(default)]
    pub truncated: bool,
    pub content_sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<String>,
    #[serde(default)]
    pub resources_truncated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Request payload for `skills@1::read_resource` (L3 file strictly inside a single skill root).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillResourceRequest {
    pub name: String,
    pub path: String,
}

/// Response payload for `skills@1::read_resource`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillResourceResponse {
    pub skill_id: String,
    pub name: String,
    pub scope: SkillScope,
    pub relative_path: String,
    pub content: String,
    pub bytes: usize,
    #[serde(default)]
    pub truncated: bool,
    pub content_sha256: String,
}

/// Status summary of one discovered skill returned by `skills@1::status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillStatusEntry {
    pub skill_id: String,
    pub name: String,
    pub scope: SkillScope,
    pub description: String,
    pub trusted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadowed_by: Option<SkillScope>,
    pub content_sha256: String,
    pub resource_count: usize,
    pub source_dir: String,
}

/// Full administrative status returned by `skills@1::status` and `skills@1::reload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillStatusReport {
    pub enabled: bool,
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_sha256: Option<String>,
    pub project_trusted: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skills: Vec<SkillStatusEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Outcome returned by `skills@1::trust_project` and `skills@1::revoke_project`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillTrustOutcome {
    pub trusted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub skill_count: usize,
    pub message: String,
}

/// Parse persisted `- <skill_id> (name=<name>, scope=<scope>, sha256=<sha>)` receipts from any
/// `<active-skills>...</active-skills>` block inside a `CompactionCheckpoint::summary`.
///
/// Single Tier-0 SSOT shared by `context@1` (cumulative multi-compaction merge after `session@1`
/// vacuums superseded prefix messages) and `engine` (post-vacuum `/resume` skill restoration).
pub fn parse_active_skills_section(summary: &str) -> Vec<SkillLoadReceipt> {
    let mut receipts = Vec::new();
    let mut rest = summary;
    while let Some(start) = rest.find("<active-skills>") {
        let after_open = &rest[start + "<active-skills>".len()..];
        let Some(end) = after_open.find("</active-skills>") else {
            break;
        };
        let body = &after_open[..end];
        for raw_line in body.lines() {
            let line = raw_line.trim();
            let Some(item) = line.strip_prefix("- ") else {
                continue;
            };
            let Some((skill_id_raw, meta_raw)) = item.split_once(" (") else {
                continue;
            };
            let Some(meta_inner) = meta_raw.strip_suffix(')') else {
                continue;
            };
            let skill_id = skill_id_raw.trim();
            if skill_id.is_empty() {
                continue;
            }
            let mut name = None;
            let mut scope = None;
            let mut sha256 = None;
            for part in meta_inner.split(", ") {
                if let Some(v) = part.strip_prefix("name=") {
                    name = Some(v.trim());
                } else if let Some(v) = part.strip_prefix("scope=") {
                    scope = match v.trim() {
                        "extra" => Some(SkillScope::Extra),
                        "builtin" => Some(SkillScope::Builtin),
                        "user" => Some(SkillScope::User),
                        "project" => Some(SkillScope::Project),
                        _ => None,
                    };
                } else if let Some(v) = part.strip_prefix("sha256=") {
                    sha256 = Some(v.trim());
                }
            }
            if let (Some(name), Some(scope)) = (name, scope) {
                if !name.is_empty() {
                    receipts.push(SkillLoadReceipt {
                        skill_id: skill_id.to_string(),
                        name: name.to_string(),
                        scope,
                        content_sha256: sha256.unwrap_or_default().to_string(),
                    });
                }
            }
        }
        rest = &after_open[end + "</active-skills>".len()..];
    }
    receipts
}
