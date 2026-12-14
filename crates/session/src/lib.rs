#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Tier-1 persistent JSONL Corin session plugin (`session@1`) for `elfin`.
//!
//! Features:
//! - Append-only O(delta) JSONL files (`sess_<slug>_<sha256_prefix>.jsonl`) with schema version
//!   header and strictly sequential `version` lines;
//! - Disk-backed optimistic CAS (`expected_version`) preventing silent overwrites across
//!   concurrent writers and service instances;
//! - Fail-closed backend initialization and corruption detection (zero silent fallback to memory).

pub mod config;
pub mod error;
pub mod jsonl;
mod lock;
pub mod plugin;
pub mod service;
pub mod workspace;

pub use config::{validate_config, SessionPluginConfig};
pub use error::{SessionStoreError, SessionStoreResult};
pub use jsonl::{encode_session_filename, JsonlSessionStore, JSONL_SCHEMA_VERSION};
pub use plugin::SessionPlugin;
pub use service::{
    SessionService, ERROR_CODE_BAD_REQUEST, ERROR_CODE_BUSY, ERROR_CODE_CANCELLED,
    ERROR_CODE_CORRUPT, ERROR_CODE_IO, ERROR_CODE_PROTOCOL,
};

pub use elfin_ir::{
    SessionAppend, SessionAppendRequest, SessionAppendResponse, SessionContainsRequest,
    SessionContainsResponse, SessionCountResponse, SessionEvictIdleRequest,
    SessionEvictIdleResponse, SessionListResponse, SessionLoadRequest, SessionRecord,
    SessionRecoveryState, SessionResetRequest, SessionResetResponse, SESSION_SERVICE_KEY,
};
