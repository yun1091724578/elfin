//! Corin Tier-1 `"session@1"` service exposing persistent JSONL session storage.

use crate::config::SessionPluginConfig;
use crate::error::{run_blocking_io, SessionStoreError, SessionStoreResult};
use crate::jsonl::JsonlSessionStore;
use corin::core::{CancelToken, ErrorPayload};
use corin::CallContext;
use elfin_contracts::SessionContract;
use elfin_ir::{
    SessionAppend, SessionAppendRequest, SessionAppendResponse, SessionContainsRequest,
    SessionContainsResponse, SessionCountResponse, SessionDeleteRequest, SessionDeleteResponse,
    SessionEvictIdleRequest, SessionEvictIdleResponse, SessionForkRequest, SessionForkResponse,
    SessionListResponse, SessionLoadRequest, SessionPutArtifactRequest, SessionPutArtifactResponse,
    SessionReadArtifactRequest, SessionReadArtifactResponse, SessionRecord, SessionRepairRequest,
    SessionRepairResponse, SessionResetRequest, SessionResetResponse,
};
use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;

pub const ERROR_CODE_BAD_REQUEST: &str = "session.bad_request";
pub const ERROR_CODE_BUSY: &str = "session.busy";
pub const ERROR_CODE_CANCELLED: &str = "session.cancelled";
pub const ERROR_CODE_CORRUPT: &str = "session.corrupt";
pub const ERROR_CODE_IO: &str = "session.io";
pub const ERROR_CODE_PROTOCOL: &str = "session.protocol";

/// Tier-1 Corin service providing persistent, OS-lock + CAS-protected JSONL session storage on
/// `"session@1"`.
pub struct SessionService {
    store: Arc<JsonlSessionStore>,
}

impl SessionService {
    pub fn open(config: &SessionPluginConfig) -> SessionStoreResult<Self> {
        let store = JsonlSessionStore::open(config)?;
        Ok(Self {
            store: Arc::new(store),
        })
    }

    pub fn data_dir(&self) -> &Path {
        self.store.data_dir()
    }

    pub fn session_path(&self, session_id: &str) -> std::path::PathBuf {
        self.store.session_path(session_id)
    }

    pub fn load(&self, session_id: &str) -> SessionStoreResult<Option<SessionRecord>> {
        self.store.load(session_id)
    }

    pub fn load_with_cancel(
        &self,
        session_id: &str,
        cancel: &CancelToken,
    ) -> SessionStoreResult<Option<SessionRecord>> {
        self.store.load_with_cancel(session_id, cancel)
    }

    pub fn append(
        &self,
        session_id: &str,
        expected_version: u64,
        delta: SessionAppend,
    ) -> SessionStoreResult<u64> {
        self.store.append(session_id, expected_version, delta)
    }

    pub fn append_with_cancel(
        &self,
        session_id: &str,
        expected_version: u64,
        delta: SessionAppend,
        cancel: &CancelToken,
    ) -> SessionStoreResult<u64> {
        self.store
            .append_with_cancel(session_id, expected_version, delta, cancel)
    }

    pub fn reset(&self, session_id: &str) -> SessionStoreResult<bool> {
        self.store.reset(session_id)
    }

    pub fn contains(&self, session_id: &str) -> SessionStoreResult<bool> {
        self.store.contains(session_id)
    }

    pub fn list_sessions(&self) -> SessionStoreResult<Vec<String>> {
        self.store.list_sessions()
    }

    pub fn session_count(&self) -> SessionStoreResult<usize> {
        self.store.session_count()
    }

    pub fn evict_idle(&self, protected_ids: &HashSet<String>) -> SessionStoreResult<bool> {
        self.store.evict_idle(protected_ids)
    }

    /// Drain recorded non-fatal directory scan warnings from the underlying store.
    pub fn take_scan_warnings(&self) -> Vec<String> {
        self.store.take_scan_warnings()
    }

    /// Cumulative count of corrupt/unreadable session files skipped during directory scans.
    pub fn skipped_corrupt_scans(&self) -> u64 {
        self.store.skipped_corrupt_scans()
    }

    pub fn delete(&self, session_id: &str) -> SessionStoreResult<bool> {
        self.store.delete(session_id)
    }

    pub fn fork(
        &self,
        source_session_id: &str,
        target_session_id: &str,
        up_to_message_count: Option<usize>,
    ) -> SessionStoreResult<elfin_ir::SessionForkResponse> {
        self.store
            .fork(source_session_id, target_session_id, up_to_message_count)
    }

    pub fn put_artifact(
        &self,
        session_id: &str,
        tool_name: &str,
        content: &str,
    ) -> SessionStoreResult<SessionPutArtifactResponse> {
        self.store.put_artifact(session_id, tool_name, content)
    }

    pub fn read_artifact(
        &self,
        session_id: &str,
        artifact_id: &str,
        offset_bytes: usize,
        max_bytes: Option<usize>,
    ) -> SessionStoreResult<SessionReadArtifactResponse> {
        self.store
            .read_artifact(session_id, artifact_id, offset_bytes, max_bytes)
    }
}

fn to_abi_error_payload_with_cancel_certainty(
    err: SessionStoreError,
    mutating_in_flight: bool,
) -> ErrorPayload {
    let (code, category, certainty, retry, msg) = match err {
        SessionStoreError::BadRequest(m) => {
            (ERROR_CODE_BAD_REQUEST, "business", "reported", "never", m)
        }
        SessionStoreError::Busy(m) => (ERROR_CODE_BUSY, "business", "reported", "safe", m),
        SessionStoreError::Cancelled(m) => {
            if mutating_in_flight {
                (ERROR_CODE_CANCELLED, "cancel", "unknown", "unknown", m)
            } else {
                (ERROR_CODE_CANCELLED, "cancel", "not_executed", "safe", m)
            }
        }
        SessionStoreError::Corrupt(m) => (ERROR_CODE_CORRUPT, "protocol", "unknown", "never", m),
        SessionStoreError::Io(m) => (ERROR_CODE_IO, "business", "unknown", "unknown", m),
    };
    ErrorPayload::new(msg)
        .with_code(code)
        .with_category(category)
        .with_certainty(certainty)
        .with_retry(retry)
}

fn to_abi_error_payload(err: SessionStoreError) -> ErrorPayload {
    to_abi_error_payload_with_cancel_certainty(err, false)
}

fn to_abi_error_payload_mutating(err: SessionStoreError, pre_cancelled: bool) -> ErrorPayload {
    to_abi_error_payload_with_cancel_certainty(err, !pre_cancelled)
}

#[corin::service_impl]
impl SessionContract for SessionService {
    async fn load(
        &self,
        call_ctx: CallContext,
        req: SessionLoadRequest,
    ) -> std::result::Result<Option<SessionRecord>, ErrorPayload> {
        let store = Arc::clone(&self.store);
        let cancel = call_ctx.cancel().clone();
        run_blocking_io(cancel, move |c| store.load_with_cancel(&req.session_id, c))
            .await
            .map_err(to_abi_error_payload)
    }

    async fn append(
        &self,
        call_ctx: CallContext,
        req: SessionAppendRequest,
    ) -> std::result::Result<SessionAppendResponse, ErrorPayload> {
        let store = Arc::clone(&self.store);
        let cancel = call_ctx.cancel().clone();
        let pre_cancelled = cancel.is_cancelled();
        let version = run_blocking_io(cancel, move |c| {
            store.append_with_cancel(&req.session_id, req.expected_version, req.delta, c)
        })
        .await
        .map_err(|e| to_abi_error_payload_mutating(e, pre_cancelled))?;
        Ok(SessionAppendResponse { version })
    }

    async fn reset(
        &self,
        call_ctx: CallContext,
        req: SessionResetRequest,
    ) -> std::result::Result<SessionResetResponse, ErrorPayload> {
        let store = Arc::clone(&self.store);
        let cancel = call_ctx.cancel().clone();
        let pre_cancelled = cancel.is_cancelled();
        let reset = run_blocking_io(cancel, move |c| store.reset_with_cancel(&req.session_id, c))
            .await
            .map_err(|e| to_abi_error_payload_mutating(e, pre_cancelled))?;
        Ok(SessionResetResponse { reset })
    }

    async fn contains(
        &self,
        call_ctx: CallContext,
        req: SessionContainsRequest,
    ) -> std::result::Result<SessionContainsResponse, ErrorPayload> {
        let store = Arc::clone(&self.store);
        let cancel = call_ctx.cancel().clone();
        let exists = run_blocking_io(cancel, move |c| {
            store.contains_with_cancel(&req.session_id, c)
        })
        .await
        .map_err(to_abi_error_payload)?;
        Ok(SessionContainsResponse { exists })
    }

    async fn count(
        &self,
        call_ctx: CallContext,
    ) -> std::result::Result<SessionCountResponse, ErrorPayload> {
        let store = Arc::clone(&self.store);
        let cancel = call_ctx.cancel().clone();
        let count = run_blocking_io(cancel, move |c| store.session_count_with_cancel(c))
            .await
            .map_err(to_abi_error_payload)?;
        Ok(SessionCountResponse { count })
    }

    async fn list(
        &self,
        call_ctx: CallContext,
    ) -> std::result::Result<SessionListResponse, ErrorPayload> {
        let store = Arc::clone(&self.store);
        let cancel = call_ctx.cancel().clone();
        let directory = run_blocking_io(cancel, move |c| store.directory(c))
            .await
            .map_err(to_abi_error_payload)?;
        Ok(directory)
    }

    async fn evict_idle(
        &self,
        call_ctx: CallContext,
        req: SessionEvictIdleRequest,
    ) -> std::result::Result<SessionEvictIdleResponse, ErrorPayload> {
        let store = Arc::clone(&self.store);
        let cancel = call_ctx.cancel().clone();
        let pre_cancelled = cancel.is_cancelled();
        let protected: HashSet<String> = req.protected_ids.into_iter().collect();
        let evicted = run_blocking_io(cancel, move |c| store.evict_idle_with_cancel(&protected, c))
            .await
            .map_err(|e| to_abi_error_payload_mutating(e, pre_cancelled))?;
        Ok(SessionEvictIdleResponse { evicted })
    }

    async fn repair(
        &self,
        call_ctx: CallContext,
        req: SessionRepairRequest,
    ) -> std::result::Result<SessionRepairResponse, ErrorPayload> {
        let store = Arc::clone(&self.store);
        let cancel = call_ctx.cancel().clone();
        let pre_cancelled = cancel.is_cancelled();
        run_blocking_io(cancel, move |c| {
            store.repair_with_cancel(&req.session_id, c)
        })
        .await
        .map_err(|e| to_abi_error_payload_mutating(e, pre_cancelled))
    }

    async fn delete(
        &self,
        call_ctx: CallContext,
        req: SessionDeleteRequest,
    ) -> std::result::Result<SessionDeleteResponse, ErrorPayload> {
        let store = Arc::clone(&self.store);
        let cancel = call_ctx.cancel().clone();
        let pre_cancelled = cancel.is_cancelled();
        let deleted = run_blocking_io(cancel, move |c| {
            store.delete_with_cancel(&req.session_id, c)
        })
        .await
        .map_err(|e| to_abi_error_payload_mutating(e, pre_cancelled))?;
        Ok(SessionDeleteResponse { deleted })
    }

    async fn fork(
        &self,
        call_ctx: CallContext,
        req: SessionForkRequest,
    ) -> std::result::Result<SessionForkResponse, ErrorPayload> {
        let store = Arc::clone(&self.store);
        let cancel = call_ctx.cancel().clone();
        let pre_cancelled = cancel.is_cancelled();
        run_blocking_io(cancel, move |c| {
            store.fork_with_cancel(
                &req.source_session_id,
                &req.target_session_id,
                req.up_to_message_count,
                c,
            )
        })
        .await
        .map_err(|e| to_abi_error_payload_mutating(e, pre_cancelled))
    }

    async fn put_artifact(
        &self,
        call_ctx: CallContext,
        req: SessionPutArtifactRequest,
    ) -> std::result::Result<SessionPutArtifactResponse, ErrorPayload> {
        let store = Arc::clone(&self.store);
        let cancel = call_ctx.cancel().clone();
        let pre_cancelled = cancel.is_cancelled();
        run_blocking_io(cancel, move |c| {
            store.put_artifact_with_cancel(&req.session_id, &req.tool_name, &req.content, c)
        })
        .await
        .map_err(|e| to_abi_error_payload_mutating(e, pre_cancelled))
    }

    async fn read_artifact(
        &self,
        call_ctx: CallContext,
        req: SessionReadArtifactRequest,
    ) -> std::result::Result<SessionReadArtifactResponse, ErrorPayload> {
        let store = Arc::clone(&self.store);
        let cancel = call_ctx.cancel().clone();
        run_blocking_io(cancel, move |c| {
            store.read_artifact_with_cancel(
                &req.session_id,
                &req.artifact_id,
                req.offset_bytes,
                req.max_bytes,
                c,
            )
        })
        .await
        .map_err(to_abi_error_payload)
    }
}
