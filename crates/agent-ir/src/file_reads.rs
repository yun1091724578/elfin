//! Pure leaf types for persisted per-session file-read fingerprints (`FileReadFingerprint`,
//! `FileReadReceipt`).
//!
//! Kept in a zero-dependency leaf module inside `elfin-ir` so both `types` and `tool_result`
//! depend strictly downward (`tool_result -> types -> file_reads`, `tool_result -> file_reads`)
//! with zero intra-crate cycles.

use serde::{Deserialize, Serialize};

/// Content fingerprint recorded when a workspace file is read or written by a builtin fs tool.
///
/// Carried in `ToolResultDetails` / `ToolResultMessage::file_reads` so `engine@1` can hydrate
/// `tools@1`'s `ReadLedger` across `--resume` process restarts without bypassing external-change
/// conflict detection (`matches_bytes` still verifies current disk bytes against these hashes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileReadFingerprint {
    pub path: String,
    pub len: u64,
    pub content_hash: u64,
    pub lf_normalized_hash: u64,
}

/// Control-plane file-state transition persisted on a trusted builtin `ToolResultMessage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum FileReadReceipt {
    Stamp(FileReadFingerprint),
    Deleted { path: String },
}
