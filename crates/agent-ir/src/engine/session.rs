//! Session Store service contract (`session@1`) DTOs and per-model adaptive session state.

use crate::context::CompactionCheckpoint;
use crate::types::Message;
use serde::{Deserialize, Serialize};

/// Canonical Corin service key for persistent/replaceable session storage (`session@1`).
pub const SESSION_SERVICE_KEY: &str = "session@1";

/// Per-session adaptive flags persisted across turns/runs and uniformly scoped to the active
/// `provider:model` key so switching models automatically resets every stale per-model state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionRecoveryState {
    /// Stable execution provenance. Model switches must never discard it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub effects: Vec<Effect>,
    /// Absent on pre-marker tool history. Never infer execution certainty from text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effects_tracked: Option<bool>,
    /// Active `provider:model` key for which image inputs were rejected and must be stripped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strip_images_for: Option<String>,
    /// Active `provider:model` key for which reasoning replay/parameters were rejected and must
    /// be suppressed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strip_reasoning_for: Option<String>,
    /// Active `provider:model` key for which a deferred turn-boundary compaction pass is booked
    /// (set when a completed turn ended above `force_tokens`, consumed on the next turn).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boundary_compaction_pending_for: Option<String>,
    /// Active `provider:model` key for which deferred turn-boundary compaction is suspended
    /// (after a compaction pass remained above `satisfied_tokens`) until usage drops at or below
    /// `satisfied_tokens` again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boundary_compaction_suspended_for: Option<String>,
}

impl SessionRecoveryState {
    pub fn is_empty(&self) -> bool {
        self.effects_tracked.is_none()
            && self.effects.is_empty()
            && self.strip_images_for.is_none()
            && self.strip_reasoning_for.is_none()
            && self.boundary_compaction_pending_for.is_none()
            && self.boundary_compaction_suspended_for.is_none()
    }

    pub fn model_key(provider: &str, model_id: &str) -> String {
        format!("{}:{}", provider.trim(), model_id.trim())
    }

    pub fn should_strip_images(&self, model_key: &str) -> bool {
        !model_key.is_empty() && self.strip_images_for.as_deref() == Some(model_key)
    }

    pub fn should_strip_reasoning(&self, model_key: &str) -> bool {
        !model_key.is_empty() && self.strip_reasoning_for.as_deref() == Some(model_key)
    }

    pub fn is_boundary_compaction_pending(&self, model_key: &str) -> bool {
        !model_key.is_empty() && self.boundary_compaction_pending_for.as_deref() == Some(model_key)
    }

    pub fn is_boundary_compaction_suspended(&self, model_key: &str) -> bool {
        !model_key.is_empty()
            && self.boundary_compaction_suspended_for.as_deref() == Some(model_key)
    }

    pub fn mark_strip_images(&mut self, model_key: impl Into<String>) {
        let key = model_key.into();
        if !key.is_empty() {
            self.strip_images_for = Some(key);
        }
    }

    pub fn mark_strip_reasoning(&mut self, model_key: impl Into<String>) {
        let key = model_key.into();
        if !key.is_empty() {
            self.strip_reasoning_for = Some(key);
        }
    }

    pub fn mark_boundary_compaction_pending(&mut self, model_key: impl Into<String>) {
        let key = model_key.into();
        if !key.is_empty() {
            self.boundary_compaction_pending_for = Some(key);
        }
    }

    pub fn mark_boundary_compaction_suspended(&mut self, model_key: impl Into<String>) {
        let key = model_key.into();
        if !key.is_empty() {
            self.boundary_compaction_pending_for = None;
            self.boundary_compaction_suspended_for = Some(key);
        }
    }

    pub fn clear_boundary_compaction_pending(&mut self) -> bool {
        self.boundary_compaction_pending_for.take().is_some()
    }

    /// Clear both boundary-compaction scheduling flags (e.g. after manual `/compact` or dropping
    /// at or below `satisfied_tokens`). Returns `true` if either flag was previously set.
    pub fn clear_boundary_compaction(&mut self) -> bool {
        let a = self.boundary_compaction_pending_for.take().is_some();
        let b = self.boundary_compaction_suspended_for.take().is_some();
        a || b
    }

    /// Clear any per-model flag recorded for a different `provider:model` key.
    /// Returns `true` if at least one stale flag was cleared.
    pub fn clear_if_model_changed(&mut self, active_model_key: &str) -> bool {
        let mut changed = false;
        for slot in [
            &mut self.strip_images_for,
            &mut self.strip_reasoning_for,
            &mut self.boundary_compaction_pending_for,
            &mut self.boundary_compaction_suspended_for,
        ] {
            if slot.as_deref().is_some_and(|k| k != active_model_key) {
                *slot = None;
                changed = true;
            }
        }
        changed
    }
}

/// Persisted state of a single agent session, versioned for optimistic concurrency control (CAS).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SessionRecord {
    /// Storage incarnation, independent of the reusable user-facing session ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<u64>,
    /// Monotonic revision bumped on every committed mutation (`0` for a brand-new/empty session).
    #[serde(default)]
    pub version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_prompt: Option<String>,
    #[serde(default)]
    pub messages: Vec<Message>,
    /// Optional persisted compaction checkpoint freezing the summarized prefix across turns & runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction: Option<CompactionCheckpoint>,
    /// Optional persisted token-calibration checkpoint anchored by the latest upstream `Usage`,
    /// preserving calibrated context estimates immediately on Turn 1 of a resumed session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_checkpoint: Option<crate::context::UsageCheckpoint>,
    /// Optional persisted per-model adaptive flags keyed by active `provider:model`, surviving
    /// across turns/runs and auto-resetting cleanly on model switches.
    #[serde(default, skip_serializing_if = "SessionRecoveryState::is_empty")]
    pub recovery: SessionRecoveryState,
}

impl SessionRecord {
    pub fn new_instance() -> u64 {
        use std::hash::BuildHasher;
        std::collections::hash_map::RandomState::new().hash_one(std::process::id())
    }
}

fn deserialize_explicit_option<'de, D, T>(
    deserializer: D,
) -> std::result::Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// Incremental append delta written to `SessionStore::append` / `session@1::append` (O(delta)).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SessionAppend {
    /// Proposed on creation, then checked together with expected_version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<u64>,
    /// When `Some(prompt)`, updates the stored session `system_prompt` (`Some(None)` explicitly
    /// clears it, `Some(Some(s))` sets it); `None` (field omitted on wire) leaves it unchanged.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_explicit_option"
    )]
    pub set_system_prompt: Option<Option<String>>,
    /// New messages appended strictly in order.
    #[serde(default)]
    pub messages: Vec<Message>,
    /// When `Some(cp)`, updates the stored compaction checkpoint (`Some(None)` clears it,
    /// `Some(Some(cp))` persists/advances it); `None` leaves the existing checkpoint untouched.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_explicit_option"
    )]
    pub set_compaction: Option<Option<CompactionCheckpoint>>,
    /// When `Some(uc)`, updates the persisted usage calibration checkpoint (`Some(None)` clears
    /// it, `Some(Some(uc))` persists it); `None` leaves the existing value untouched.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_explicit_option"
    )]
    pub set_usage_checkpoint: Option<Option<crate::context::UsageCheckpoint>>,
    /// When `Some(state)`, replaces the persisted per-model adaptive state (`Some(Default)` clears
    /// it); `None` (field omitted on wire) leaves the existing state untouched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_recovery: Option<SessionRecoveryState>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionLoadRequest {
    pub session_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionAppendRequest {
    pub session_id: String,
    pub expected_version: u64,
    pub delta: SessionAppend,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionAppendResponse {
    pub version: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionResetRequest {
    pub session_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionResetResponse {
    pub reset: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionContainsRequest {
    pub session_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionContainsResponse {
    pub exists: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionCountResponse {
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionListResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest: Option<String>,
    pub session_ids: Vec<String>,
    /// Recency-sorted session summaries (newest first). Backward-compatible default empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub summaries: Vec<crate::SessionSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionEvictIdleRequest {
    #[serde(default)]
    pub protected_ids: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionEvictIdleResponse {
    pub evicted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRepairRequest {
    pub session_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRepairResponse {
    pub existed: bool,
    pub repaired: bool,
    pub recovered_version: u64,
    pub truncated_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionDeleteRequest {
    pub session_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionDeleteResponse {
    pub deleted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionForkRequest {
    pub source_session_id: String,
    pub target_session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_to_message_count: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionForkResponse {
    pub version: u64,
    pub message_count: usize,
}

/// Request payload for `session@1::put_artifact` (content-addressed per-session artifact spill).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionPutArtifactRequest {
    pub session_id: String,
    pub tool_name: String,
    pub content: String,
}

/// Response payload for `session@1::put_artifact`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionPutArtifactResponse {
    pub artifact_id: String,
    pub bytes: usize,
}

/// Request payload for `session@1::read_artifact` (UTF-8 bounded paginated read).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionReadArtifactRequest {
    pub session_id: String,
    pub artifact_id: String,
    #[serde(default)]
    pub offset_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
}

/// Response payload for `session@1::read_artifact`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionReadArtifactResponse {
    pub found: bool,
    pub content: String,
    pub total_bytes: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
pub enum ExecutionOrigin {
    Attempt(u64),
    JournalVersion(u64),
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
pub struct EffectId {
    pub source_instance: u64,
    pub origin: ExecutionOrigin,
    pub tool_call_id: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Effect {
    pub id: EffectId,
    pub evidence: Option<String>,
}
