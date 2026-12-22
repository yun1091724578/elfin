#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Tier-1 Corin `"skills@1"` plugin for progressive-disclosure Agent Skills (`SKILL.md`).
//!
//! Architecture invariants:
//! - Strictly a zero-outbound-RPC Tier-1 leaf service (parallel to `web@1` and `hooks@1`);
//! - Pure read-only with zero subprocess execution and zero permission escalation;
//! - Authoritative session history (`ToolResultMessage::skill`) owns active-skill SSOT, so
//!   `SkillsService` keeps zero per-session mutable state and survives `/resume`, `/fork`, and
//!   `Fiber::update` losslessly;
//! - High-trust-wins anti-hijacking prevents project skills from silently shadowing user/host skills;
//! - Project skill trees are pinned by full-tree SHA-256 digests in an out-of-workspace trust store.

pub mod config;
pub mod discovery;
pub mod error;
pub mod frontmatter;
pub mod plugin;
pub mod security;
pub mod service;
pub mod trust;

pub use config::{
    skills_config_schema, validate_config, SkillsPluginConfig, SKILLS_VOLATILE_PATHS,
};
pub use error::{SkillsError, SkillsResult};
pub use plugin::SkillsPlugin;
pub use service::{SkillsService, SKILLS_SERVICE_KEY};
