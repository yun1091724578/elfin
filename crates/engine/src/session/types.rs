use crate::error::{EngineError, EngineResult};
use corin::core::{BoxFuture, CancelToken};
use elfin_ir::{now_ms, SessionForkResponse, SessionRepairResponse};
pub use elfin_ir::{SessionAppend, SessionRecord, SESSION_SERVICE_KEY};
use std::collections::HashSet;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Bounded timeout for terminal `<turn_aborted>` / budget-exhaustion persistence flushes so a slow
/// or wedged store never stalls `App::close()` or run settlement while still persisting after run
/// cancellation (keyed to `lifecycle_cancel`, not `run_cancel`).
pub(crate) const TERMINAL_STORE_FLUSH_TIMEOUT: Duration = Duration::from_millis(1000);

/// Cooperative cancellation and deadline context propagated to [`SessionStore`] operations.
#[derive(Clone, Debug)]
pub struct StoreCallCtx {
    pub cancel: CancelToken,
    pub timeout: Option<Duration>,
}

impl Default for StoreCallCtx {
    fn default() -> Self {
        Self {
            cancel: CancelToken::new(),
            timeout: None,
        }
    }
}

impl StoreCallCtx {
    pub fn new(cancel: CancelToken, timeout: Option<Duration>) -> Self {
        Self { cancel, timeout }
    }

    pub(crate) fn terminal(lifecycle_cancel: &CancelToken) -> Self {
        Self {
            cancel: lifecycle_cancel.clone(),
            timeout: Some(TERMINAL_STORE_FLUSH_TIMEOUT),
        }
    }
}

pub(crate) async fn run_store_op<T, F>(
    op_name: &'static str,
    call_ctx: &StoreCallCtx,
    fut: F,
) -> EngineResult<T>
where
    F: Future<Output = EngineResult<T>>,
{
    if call_ctx.cancel.is_cancelled() {
        return Err(EngineError::cancelled(format!(
            "session store `{op_name}` cancelled"
        )));
    }
    let sleep_deadline = async {
        match call_ctx.timeout {
            Some(dur) => tokio::time::sleep(dur).await,
            None => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        biased;
        _ = call_ctx.cancel.cancelled() => Err(EngineError::cancelled(format!(
            "session store `{op_name}` cancelled"
        ))),
        _ = sleep_deadline => Err(EngineError::resource_exhausted(format!(
            "session store `{op_name}` timed out after {}ms",
            call_ctx.timeout.map_or(0, |d| d.as_millis())
        ))),
        res = fut => res,
    }
}

// ============================================================================
// Deterministic Clock & Run ID Injectables (ADR 0001 §2 Decision 7)
// ============================================================================

/// Wall-clock millisecond source used for message timestamps (injectable for deterministic replay).
pub trait Clock: Send + Sync + 'static {
    fn now_ms(&self) -> u64;
}

/// Default system clock backed by `elfin_ir::now_ms`.
#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        now_ms()
    }
}

/// Generator for unique run identifiers (injectable for deterministic replay).
pub trait RunIdGenerator: Send + Sync + 'static {
    fn next_run_id(&self) -> String;
}

/// Default monotonic atomic `run-{n}` ID generator.
#[derive(Debug)]
pub struct AtomicRunIdGenerator {
    seq: AtomicU64,
}

impl Default for AtomicRunIdGenerator {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicRunIdGenerator {
    pub fn new() -> Self {
        Self {
            seq: AtomicU64::new(1),
        }
    }
}

impl RunIdGenerator for AtomicRunIdGenerator {
    fn next_run_id(&self) -> String {
        let id = self.seq.fetch_add(1, Ordering::Relaxed);
        format!("run-{id}")
    }
}

// ============================================================================
// Narrow SessionStore Seam (ADR 0001 §2 Decision 2 + ADR 0002 Step C-2)
// ============================================================================

/// Async, incremental, CAS-protected storage seam allowing `elfin-engine` to run with
/// either [`crate::session::InMemorySessionStore`] or a Corin `"session@1"` service
/// ([`crate::session::CorinSessionStore`]).
///
/// Session admission capacity (`max_sessions`) and eviction mode (`session_eviction`) are
/// enforced centrally by `SessionCoordinator` from the active
/// [`crate::config::EnginePluginConfig`] so hot config updates never split-brain against stale
/// store-side settings.
pub trait SessionStore: Send + Sync + 'static {
    /// Only the paired Corin backend can fence ordinary and controlled writes together.
    fn supports_control(&self) -> bool {
        false
    }
    /// Persistent Session backends can fence ordinary operations before side effects.
    /// Custom/in-memory stores do not participate in Goal storage.
    fn check_ordinary(&self, _id: &str, _ctx: &StoreCallCtx) -> BoxFuture<EngineResult<()>> {
        Box::pin(async { Ok(()) })
    }
    /// Load the current session record (including its monotonic `version`).
    fn load(&self, session_id: &str) -> BoxFuture<EngineResult<Option<SessionRecord>>>;

    /// Atomically append `delta` to `session_id` if and only if the stored revision matches
    /// `expected_version` (`0` for a not-yet-created session), returning the new version.
    ///
    /// Must fail closed with [`crate::EngineErrorKind::SessionBusy`] on version mismatch so concurrent
    /// writers sharing a store never silently overwrite each other.
    fn append(
        &self,
        session_id: &str,
        expected_version: u64,
        delta: SessionAppend,
    ) -> BoxFuture<EngineResult<u64>>;

    /// Delete all stored state for `session_id`.
    fn reset(&self, session_id: &str) -> BoxFuture<EngineResult<()>>;

    /// Current number of stored sessions.
    fn session_count(&self) -> BoxFuture<EngineResult<usize>>;

    /// Fast existence check (defaults to `load(...).is_some()`).
    fn contains(&self, session_id: &str) -> BoxFuture<EngineResult<bool>> {
        let fut = self.load(session_id);
        Box::pin(async move { Ok(fut.await?.is_some()) })
    }

    /// Select an idle victim without deleting it. Engine owns retirement and
    /// deletion. Custom ephemeral stores must opt in to coordinated LRU.
    fn idle_candidate(
        &self,
        _protected: &HashSet<String>,
    ) -> BoxFuture<EngineResult<Option<String>>> {
        Box::pin(async { Ok(None) })
    }

    /// Best-effort eviction of one idle session whose ID is NOT in `protected_ids` when
    /// `EvictionPolicy::LruIdle` is enabled and `max_sessions` is reached.
    /// Returns `Ok(true)` if an idle session was evicted, `Ok(false)` if none could be evicted.
    fn evict_idle(&self, _protected_ids: &HashSet<String>) -> BoxFuture<EngineResult<bool>> {
        Box::pin(async { Ok(false) })
    }

    /// Returns `true` when this store persists sessions durably (e.g. disk/DB via `"session@1"`).
    ///
    /// Persistent stores are bounded by active concurrency (`max_concurrent_runs`) rather than
    /// total stored history count (`max_sessions`), preventing historical user sessions from
    /// blocking new conversations or being silently deleted by in-memory LRU eviction.
    fn is_persistent(&self) -> bool {
        false
    }

    fn load_with_ctx(
        &self,
        session_id: &str,
        call_ctx: &StoreCallCtx,
    ) -> BoxFuture<EngineResult<Option<SessionRecord>>> {
        if call_ctx.cancel.is_cancelled() {
            return Box::pin(async {
                Err(EngineError::cancelled(
                    "session store operation `load` cancelled",
                ))
            });
        }
        let fut = self.load(session_id);
        let ctx = call_ctx.clone();
        Box::pin(async move { run_store_op("load", &ctx, fut).await })
    }

    fn append_with_ctx(
        &self,
        session_id: &str,
        expected_version: u64,
        delta: SessionAppend,
        call_ctx: &StoreCallCtx,
    ) -> BoxFuture<EngineResult<u64>> {
        if call_ctx.cancel.is_cancelled() {
            return Box::pin(async {
                Err(EngineError::cancelled(
                    "session store operation `append` cancelled",
                ))
            });
        }
        let fut = self.append(session_id, expected_version, delta);
        let ctx = call_ctx.clone();
        Box::pin(async move { run_store_op("append", &ctx, fut).await })
    }

    fn reset_with_ctx(
        &self,
        session_id: &str,
        call_ctx: &StoreCallCtx,
    ) -> BoxFuture<EngineResult<()>> {
        if call_ctx.cancel.is_cancelled() {
            return Box::pin(async {
                Err(EngineError::cancelled(
                    "session store operation `reset` cancelled",
                ))
            });
        }
        let fut = self.reset(session_id);
        let ctx = call_ctx.clone();
        Box::pin(async move { run_store_op("reset", &ctx, fut).await })
    }

    fn session_count_with_ctx(&self, call_ctx: &StoreCallCtx) -> BoxFuture<EngineResult<usize>> {
        if call_ctx.cancel.is_cancelled() {
            return Box::pin(async {
                Err(EngineError::cancelled(
                    "session store operation `session_count` cancelled",
                ))
            });
        }
        let fut = self.session_count();
        let ctx = call_ctx.clone();
        Box::pin(async move { run_store_op("session_count", &ctx, fut).await })
    }

    fn contains_with_ctx(
        &self,
        session_id: &str,
        call_ctx: &StoreCallCtx,
    ) -> BoxFuture<EngineResult<bool>> {
        if call_ctx.cancel.is_cancelled() {
            return Box::pin(async {
                Err(EngineError::cancelled(
                    "session store operation `contains` cancelled",
                ))
            });
        }
        let fut = self.contains(session_id);
        let ctx = call_ctx.clone();
        Box::pin(async move { run_store_op("contains", &ctx, fut).await })
    }

    fn evict_idle_with_ctx(
        &self,
        protected_ids: &HashSet<String>,
        call_ctx: &StoreCallCtx,
    ) -> BoxFuture<EngineResult<bool>> {
        if call_ctx.cancel.is_cancelled() {
            return Box::pin(async {
                Err(EngineError::cancelled(
                    "session store operation `evict_idle` cancelled",
                ))
            });
        }
        let fut = self.evict_idle(protected_ids);
        let ctx = call_ctx.clone();
        Box::pin(async move { run_store_op("evict_idle", &ctx, fut).await })
    }

    fn repair(
        &self,
        session_id: &str,
        call_ctx: &StoreCallCtx,
    ) -> BoxFuture<EngineResult<SessionRepairResponse>> {
        let fut = self.load_with_ctx(session_id, call_ctx);
        Box::pin(async move {
            let rec = fut.await?;
            Ok(SessionRepairResponse {
                existed: rec.is_some(),
                repaired: false,
                recovered_version: rec.map_or(0, |r| r.version),
                truncated_bytes: 0,
            })
        })
    }

    /// Compatibility for custom stores that have no activity metadata.
    fn directory_with_ctx(
        &self,
        ctx: &StoreCallCtx,
    ) -> BoxFuture<EngineResult<elfin_ir::SessionListResponse>> {
        let future = self.list_sessions_with_ctx(ctx);
        Box::pin(async move {
            Ok(elfin_ir::SessionListResponse {
                session_ids: future.await?,
                latest: None,
                summaries: Vec::new(),
            })
        })
    }

    fn list_sessions_with_ctx(
        &self,
        call_ctx: &StoreCallCtx,
    ) -> BoxFuture<EngineResult<Vec<String>>> {
        if call_ctx.cancel.is_cancelled() {
            return Box::pin(async {
                Err(EngineError::cancelled(
                    "session store operation `list` cancelled",
                ))
            });
        }
        Box::pin(async { Ok(Vec::new()) })
    }

    fn delete_with_ctx(
        &self,
        session_id: &str,
        call_ctx: &StoreCallCtx,
    ) -> BoxFuture<EngineResult<bool>> {
        if call_ctx.cancel.is_cancelled() {
            return Box::pin(async {
                Err(EngineError::cancelled(
                    "session store operation `delete` cancelled",
                ))
            });
        }
        let exists_fut = self.contains_with_ctx(session_id, call_ctx);
        let reset_fut = self.reset_with_ctx(session_id, call_ctx);
        Box::pin(async move {
            let existed = exists_fut.await?;
            if existed {
                reset_fut.await?;
            }
            Ok(existed)
        })
    }

    fn fork_with_ctx(
        &self,
        source_session_id: &str,
        target_session_id: &str,
        up_to_message_count: Option<usize>,
        call_ctx: &StoreCallCtx,
    ) -> BoxFuture<EngineResult<SessionForkResponse>> {
        if call_ctx.cancel.is_cancelled() {
            return Box::pin(async {
                Err(EngineError::cancelled(
                    "session store operation `fork` cancelled",
                ))
            });
        }
        if source_session_id == target_session_id {
            return Box::pin(async {
                Err(EngineError::bad_request(
                    "source_session_id and target_session_id must differ",
                ))
            });
        }
        let _ = up_to_message_count;
        Box::pin(async move {
            Err(EngineError::lifecycle_unavailable(
                "session store does not implement `fork_with_ctx`",
            ))
        })
    }
}
