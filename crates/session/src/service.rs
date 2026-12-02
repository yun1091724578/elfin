//! Cordis Tier-1 `"session@1"` service exposing persistent JSONL session storage.

use crate::config::SessionPluginConfig;
use crate::jsonl::{JsonlSessionStore, SessionStoreError, SessionStoreResult};
use cordis::core::{
    BoxFuture, CallContext, Config, Ctx, ErrorPayload, ExternService, ResolveError,
};
use cordis_agent_ir::{
    SessionAppend, SessionAppendRequest, SessionAppendResponse, SessionContainsRequest,
    SessionContainsResponse, SessionCountResponse, SessionEvictIdleRequest,
    SessionEvictIdleResponse, SessionListResponse, SessionLoadRequest, SessionRecord,
    SessionResetRequest, SessionResetResponse, SESSION_SERVICE_KEY,
};
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;

pub const ERROR_CODE_BAD_REQUEST: &str = "session.bad_request";
pub const ERROR_CODE_BUSY: &str = "session.busy";
pub const ERROR_CODE_CORRUPT: &str = "session.corrupt";
pub const ERROR_CODE_IO: &str = "session.io";
pub const ERROR_CODE_PROTOCOL: &str = "session.protocol";

/// Tier-1 Cordis service providing persistent, CAS-protected JSONL session storage on `"session@1"`.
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

    pub fn of(ctx: &Ctx) -> std::result::Result<Arc<Self>, ResolveError> {
        ctx.require_as::<Self>(SESSION_SERVICE_KEY)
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

    pub fn append(
        &self,
        session_id: &str,
        expected_version: u64,
        delta: SessionAppend,
    ) -> SessionStoreResult<u64> {
        self.store.append(session_id, expected_version, delta)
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
}

fn unwrap_wire_args(args: Value) -> Value {
    match args {
        Value::Array(mut arr) if arr.len() == 1 => arr.remove(0),
        other => other,
    }
}

fn to_abi_error(err: SessionStoreError) -> cordis::core::Error {
    let (code, category, certainty, retry, msg) = match err {
        SessionStoreError::BadRequest(m) => {
            (ERROR_CODE_BAD_REQUEST, "business", "reported", "never", m)
        }
        SessionStoreError::Busy(m) => (ERROR_CODE_BUSY, "business", "reported", "safe", m),
        SessionStoreError::Corrupt(m) => (ERROR_CODE_CORRUPT, "protocol", "unknown", "never", m),
        SessionStoreError::Io(m) => (ERROR_CODE_IO, "business", "unknown", "unknown", m),
    };
    Box::new(
        ErrorPayload::new(msg)
            .with_code(code)
            .with_category(category)
            .with_certainty(certainty)
            .with_retry(retry),
    )
}

fn bad_request_err(msg: impl Into<String>) -> cordis::core::Error {
    to_abi_error(SessionStoreError::BadRequest(msg.into()))
}

fn protocol_err(msg: impl Into<String>) -> cordis::core::Error {
    Box::new(
        ErrorPayload::new(msg.into())
            .with_code(ERROR_CODE_PROTOCOL)
            .with_category("protocol")
            .with_certainty("unknown")
            .with_retry("unknown"),
    )
}

impl ExternService for SessionService {
    fn service(&self) -> &str {
        "session"
    }

    fn version(&self) -> u32 {
        1
    }

    fn methods(&self) -> Vec<String> {
        vec![
            "load".to_string(),
            "append".to_string(),
            "reset".to_string(),
            "contains".to_string(),
            "count".to_string(),
            "list".to_string(),
            "evict_idle".to_string(),
        ]
    }

    fn has_method(&self, method: &str) -> bool {
        matches!(
            method,
            "load" | "append" | "reset" | "contains" | "count" | "list" | "evict_idle"
        )
    }

    fn trace_native_calls(&self) -> bool {
        true
    }

    fn call(
        &self,
        _call_ctx: CallContext,
        method: String,
        args: Config,
    ) -> BoxFuture<cordis::core::Result<Config>> {
        let store = Arc::clone(&self.store);
        let wire = unwrap_wire_args(args);
        match method.as_str() {
            "load" => match serde_json::from_value::<SessionLoadRequest>(wire) {
                Ok(req) => Box::pin(async move {
                    let rec = store.load(&req.session_id).map_err(to_abi_error)?;
                    serde_json::to_value(&rec)
                        .map_err(|e| protocol_err(format!("serialize session@1::load failed: {e}")))
                }),
                Err(e) => {
                    let msg = format!("invalid session@1::load request: {e}");
                    Box::pin(async move { Err(bad_request_err(msg)) })
                }
            },
            "append" => match serde_json::from_value::<SessionAppendRequest>(wire) {
                Ok(req) => Box::pin(async move {
                    let version = store
                        .append(&req.session_id, req.expected_version, req.delta)
                        .map_err(to_abi_error)?;
                    serde_json::to_value(SessionAppendResponse { version }).map_err(|e| {
                        protocol_err(format!("serialize session@1::append failed: {e}"))
                    })
                }),
                Err(e) => {
                    let msg = format!("invalid session@1::append request: {e}");
                    Box::pin(async move { Err(bad_request_err(msg)) })
                }
            },
            "reset" => match serde_json::from_value::<SessionResetRequest>(wire) {
                Ok(req) => Box::pin(async move {
                    let reset = store.reset(&req.session_id).map_err(to_abi_error)?;
                    serde_json::to_value(SessionResetResponse { reset }).map_err(|e| {
                        protocol_err(format!("serialize session@1::reset failed: {e}"))
                    })
                }),
                Err(e) => {
                    let msg = format!("invalid session@1::reset request: {e}");
                    Box::pin(async move { Err(bad_request_err(msg)) })
                }
            },
            "contains" => match serde_json::from_value::<SessionContainsRequest>(wire) {
                Ok(req) => Box::pin(async move {
                    let exists = store.contains(&req.session_id).map_err(to_abi_error)?;
                    serde_json::to_value(SessionContainsResponse { exists }).map_err(|e| {
                        protocol_err(format!("serialize session@1::contains failed: {e}"))
                    })
                }),
                Err(e) => {
                    let msg = format!("invalid session@1::contains request: {e}");
                    Box::pin(async move { Err(bad_request_err(msg)) })
                }
            },
            "count" => Box::pin(async move {
                let count = store.session_count().map_err(to_abi_error)?;
                serde_json::to_value(SessionCountResponse { count })
                    .map_err(|e| protocol_err(format!("serialize session@1::count failed: {e}")))
            }),
            "list" => Box::pin(async move {
                let session_ids = store.list_sessions().map_err(to_abi_error)?;
                serde_json::to_value(SessionListResponse { session_ids })
                    .map_err(|e| protocol_err(format!("serialize session@1::list failed: {e}")))
            }),
            "evict_idle" => match serde_json::from_value::<SessionEvictIdleRequest>(wire) {
                Ok(req) => Box::pin(async move {
                    let protected: HashSet<String> = req.protected_ids.into_iter().collect();
                    let evicted = store.evict_idle(&protected).map_err(to_abi_error)?;
                    serde_json::to_value(SessionEvictIdleResponse { evicted }).map_err(|e| {
                        protocol_err(format!("serialize session@1::evict_idle failed: {e}"))
                    })
                }),
                Err(e) => {
                    let msg = format!("invalid session@1::evict_idle request: {e}");
                    Box::pin(async move { Err(bad_request_err(msg)) })
                }
            },
            other => {
                let msg = format!("session@1 has no method `{other}`");
                Box::pin(async move { Err(bad_request_err(msg)) })
            }
        }
    }
}
