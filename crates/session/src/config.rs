use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const DEFAULT_MAX_SESSION_FILE_BYTES: usize = 64 * 1024 * 1024;
pub const MIN_MAX_SESSION_FILE_BYTES: usize = 4 * 1024;
pub const DEFAULT_MAX_SESSION_ARTIFACTS: usize = 256;
pub const MIN_MAX_SESSION_ARTIFACTS: usize = 1;
pub const DEFAULT_MAX_SESSION_ARTIFACT_BYTES: usize = 64 * 1024 * 1024;
pub const MIN_MAX_SESSION_ARTIFACT_BYTES: usize = 1024;

/// Configuration schema for [`crate::SessionPlugin`] (`session@1`).
///
/// `data_dir` is explicitly required (no silent fallback to in-memory storage).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionPluginConfig {
    /// Directory storing per-session append-only `.jsonl` files.
    pub data_dir: String,
    /// Create `data_dir` automatically during `Plugin::apply()` if it does not exist (default: `true`).
    /// When `false` and `data_dir` is missing, activation fails closed.
    #[serde(default = "default_true")]
    pub create_dir_if_missing: bool,
    /// Call `File::sync_data()` after every incremental append (default: `true`).
    #[serde(default = "default_true")]
    pub fsync: bool,
    /// When `false` (default), any corrupt or half-written trailing JSONL line fails closed with
    /// `session.corrupt`. Set `true` only if you explicitly want crash-truncated tail lines
    /// truncated/discarded automatically.
    #[serde(default)]
    pub salvage_truncated_tail: bool,
    /// Hard upper bound on a single session `.jsonl` file size in bytes (default: 64 MiB).
    #[serde(default = "default_max_session_file_bytes")]
    pub max_session_file_bytes: usize,
    /// Maximum number of retained artifact files per session before oldest artifacts are evicted
    /// (default: 256).
    #[serde(default = "default_max_session_artifacts")]
    pub max_session_artifacts: usize,
    /// Maximum total retained artifact bytes per session before oldest artifacts are evicted
    /// (default: 64 MiB).
    #[serde(default = "default_max_session_artifact_bytes")]
    pub max_session_artifact_bytes: usize,
}

fn default_true() -> bool {
    true
}

fn default_max_session_file_bytes() -> usize {
    DEFAULT_MAX_SESSION_FILE_BYTES
}

fn default_max_session_artifacts() -> usize {
    DEFAULT_MAX_SESSION_ARTIFACTS
}

fn default_max_session_artifact_bytes() -> usize {
    DEFAULT_MAX_SESSION_ARTIFACT_BYTES
}

impl SessionPluginConfig {
    pub fn new(data_dir: impl Into<String>) -> Self {
        Self {
            data_dir: data_dir.into(),
            create_dir_if_missing: true,
            fsync: true,
            salvage_truncated_tail: false,
            max_session_file_bytes: DEFAULT_MAX_SESSION_FILE_BYTES,
            max_session_artifacts: DEFAULT_MAX_SESSION_ARTIFACTS,
            max_session_artifact_bytes: DEFAULT_MAX_SESSION_ARTIFACT_BYTES,
        }
    }

    pub fn with_fsync(mut self, fsync: bool) -> Self {
        self.fsync = fsync;
        self
    }

    pub fn with_create_dir_if_missing(mut self, create: bool) -> Self {
        self.create_dir_if_missing = create;
        self
    }

    pub fn with_salvage_truncated_tail(mut self, salvage: bool) -> Self {
        self.salvage_truncated_tail = salvage;
        self
    }

    pub fn with_max_session_file_bytes(mut self, bytes: usize) -> Self {
        self.max_session_file_bytes = bytes;
        self
    }

    pub fn with_max_session_artifacts(mut self, count: usize) -> Self {
        self.max_session_artifacts = count;
        self
    }

    pub fn with_max_session_artifact_bytes(mut self, bytes: usize) -> Self {
        self.max_session_artifact_bytes = bytes;
        self
    }
}

pub fn validate_config(cfg: &SessionPluginConfig) -> Result<(), Vec<String>> {
    let mut issues = Vec::new();
    if cfg.data_dir.trim().is_empty() {
        issues.push("data_dir must be a non-empty directory path".to_string());
    } else if cfg.data_dir.contains('\0') {
        issues.push("data_dir must not contain NUL bytes".to_string());
    } else {
        let path = PathBuf::from(&cfg.data_dir);
        if path.exists() && !path.is_dir() {
            issues.push(format!(
                "data_dir `{}` exists and is not a directory",
                cfg.data_dir
            ));
        } else if !path.exists() && !cfg.create_dir_if_missing {
            issues.push(format!(
                "data_dir `{}` does not exist and create_dir_if_missing is false",
                cfg.data_dir
            ));
        }
    }
    if cfg.max_session_file_bytes < MIN_MAX_SESSION_FILE_BYTES {
        issues.push(format!(
            "max_session_file_bytes must be >= {MIN_MAX_SESSION_FILE_BYTES}"
        ));
    }
    if cfg.max_session_artifacts < MIN_MAX_SESSION_ARTIFACTS {
        issues.push(format!(
            "max_session_artifacts must be >= {MIN_MAX_SESSION_ARTIFACTS}"
        ));
    }
    if cfg.max_session_artifact_bytes < MIN_MAX_SESSION_ARTIFACT_BYTES {
        issues.push(format!(
            "max_session_artifact_bytes must be >= {MIN_MAX_SESSION_ARTIFACT_BYTES}"
        ));
    }
    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues)
    }
}
