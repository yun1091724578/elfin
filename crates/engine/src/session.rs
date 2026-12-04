use crate::config::EvictionPolicy;
use crate::error::{EngineError, EngineErrorKind, EngineResult};
use cordis::core::{BoxFuture, CallOptions, CancelToken, Ctx, ErrorPayload};
use cordis_agent_ir::{
    now_ms, CancelOutcome, Message, SessionAppendRequest, SessionAppendResponse,
    SessionContainsRequest, SessionContainsResponse, SessionCountResponse, SessionDeleteRequest,
    SessionDeleteResponse, SessionEvictIdleRequest, SessionEvictIdleResponse, SessionForkRequest,
    SessionForkResponse, SessionListResponse, SessionLoadRequest, SessionRepairRequest,
    SessionRepairResponse, SessionResetRequest, SessionSnapshot, SteerOutcome, UserContent,
};
pub use cordis_agent_ir::{SessionAppend, SessionRecord, SESSION_SERVICE_KEY};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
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

async fn run_store_op<T, F>(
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

/// Default system clock backed by `cordis_agent_ir::now_ms`.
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

/// Async, incremental, CAS-protected storage seam allowing `cordis-agent-engine` to run with
/// either [`InMemorySessionStore`] or a Cordis `"session@1"` service ([`CordisSessionStore`]).
///
/// Session admission capacity (`max_sessions`) and eviction mode (`session_eviction`) are
/// enforced centrally by [`SessionCoordinator`] from the active
/// [`crate::config::EnginePluginConfig`] so hot config updates never split-brain against stale
/// store-side settings.
pub trait SessionStore: Send + Sync + 'static {
    /// Load the current session record (including its monotonic `version`).
    fn load(&self, session_id: &str) -> BoxFuture<EngineResult<Option<SessionRecord>>>;

    /// Atomically append `delta` to `session_id` if and only if the stored revision matches
    /// `expected_version` (`0` for a not-yet-created session), returning the new version.
    ///
    /// Must fail closed with [`EngineErrorKind::SessionBusy`] on version mismatch so concurrent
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
        let load_fut = self.load_with_ctx(source_session_id, call_ctx);
        let src_id = source_session_id.to_string();
        let target_id = target_session_id.to_string();
        let ctx = call_ctx.clone();
        let append_fn = |delta: SessionAppend| self.append_with_ctx(&target_id, 0, delta, &ctx);
        // Note: construct delta before calling append_fn via async block below.
        let _ = append_fn;
        Box::pin(async move {
            let _ = (load_fut, src_id, up_to_message_count);
            Err(EngineError::lifecycle_unavailable(
                "session store does not implement `fork_with_ctx`",
            ))
        })
    }
}

struct StoredSession {
    version: u64,
    system_prompt: Option<String>,
    messages: Vec<Message>,
    compaction: Option<cordis_agent_ir::CompactionCheckpoint>,
    last_access_seq: AtomicU64,
}

/// Poison-safe in-memory [`SessionStore`] with O(delta) append, optimistic CAS (`expected_version`),
/// and read-lock-friendly LRU recency tracking for optional idle eviction.
#[derive(Default)]
pub struct InMemorySessionStore {
    sessions: Arc<RwLock<BTreeMap<String, StoredSession>>>,
    access_seq: Arc<AtomicU64>,
}

impl InMemorySessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn next_access_seq(seq: &AtomicU64) -> u64 {
        seq.fetch_add(1, Ordering::Relaxed).saturating_add(1)
    }
}

impl SessionStore for InMemorySessionStore {
    fn load(&self, session_id: &str) -> BoxFuture<EngineResult<Option<SessionRecord>>> {
        let sessions = Arc::clone(&self.sessions);
        let access_seq = Arc::clone(&self.access_seq);
        let session_id = session_id.to_string();
        Box::pin(async move {
            let map = sessions.read().unwrap_or_else(|e| e.into_inner());
            let rec = map.get(&session_id).map(|entry| {
                entry
                    .last_access_seq
                    .store(Self::next_access_seq(&access_seq), Ordering::Relaxed);
                SessionRecord {
                    version: entry.version,
                    system_prompt: entry.system_prompt.clone(),
                    messages: entry.messages.clone(),
                    compaction: entry.compaction.clone(),
                }
            });
            Ok(rec)
        })
    }

    fn append(
        &self,
        session_id: &str,
        expected_version: u64,
        delta: SessionAppend,
    ) -> BoxFuture<EngineResult<u64>> {
        let sessions = Arc::clone(&self.sessions);
        let access_seq = Arc::clone(&self.access_seq);
        let session_id = session_id.to_string();
        Box::pin(async move {
            let mut map = sessions.write().unwrap_or_else(|e| e.into_inner());
            let seq = Self::next_access_seq(&access_seq);
            match map.get_mut(&session_id) {
                Some(entry) => {
                    if entry.version != expected_version {
                        Err(EngineError::new(
                            EngineErrorKind::SessionBusy,
                            format!(
                                "optimistic concurrency conflict on session `{session_id}`: expected version {expected_version}, actual {}",
                                entry.version
                            ),
                        ))
                    } else {
                        if let Some(prompt) = delta.set_system_prompt {
                            entry.system_prompt = prompt;
                        }
                        if let Some(compaction) = delta.set_compaction {
                            entry.compaction = compaction;
                        }
                        entry.messages.extend(delta.messages);
                        entry.version = entry.version.saturating_add(1);
                        entry.last_access_seq.store(seq, Ordering::Relaxed);
                        Ok(entry.version)
                    }
                }
                None => {
                    if expected_version != 0 {
                        Err(EngineError::new(
                            EngineErrorKind::SessionBusy,
                            format!(
                                "optimistic concurrency conflict on session `{session_id}`: expected version {expected_version}, actual 0"
                            ),
                        ))
                    } else {
                        let system_prompt = delta.set_system_prompt.flatten();
                        let compaction = delta.set_compaction.flatten();
                        map.insert(
                            session_id,
                            StoredSession {
                                version: 1,
                                system_prompt,
                                messages: delta.messages,
                                compaction,
                                last_access_seq: AtomicU64::new(seq),
                            },
                        );
                        Ok(1)
                    }
                }
            }
        })
    }

    fn reset(&self, session_id: &str) -> BoxFuture<EngineResult<()>> {
        let sessions = Arc::clone(&self.sessions);
        let session_id = session_id.to_string();
        Box::pin(async move {
            sessions
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&session_id);
            Ok(())
        })
    }

    fn session_count(&self) -> BoxFuture<EngineResult<usize>> {
        let sessions = Arc::clone(&self.sessions);
        Box::pin(async move { Ok(sessions.read().unwrap_or_else(|e| e.into_inner()).len()) })
    }

    fn contains(&self, session_id: &str) -> BoxFuture<EngineResult<bool>> {
        let sessions = Arc::clone(&self.sessions);
        let session_id = session_id.to_string();
        Box::pin(async move {
            Ok(sessions
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&session_id))
        })
    }

    fn evict_idle(&self, protected_ids: &HashSet<String>) -> BoxFuture<EngineResult<bool>> {
        let sessions = Arc::clone(&self.sessions);
        let protected = protected_ids.clone();
        Box::pin(async move {
            let mut map = sessions.write().unwrap_or_else(|e| e.into_inner());
            let victim = map
                .iter()
                .filter(|(id, _)| !protected.contains(*id))
                .min_by_key(|(_, entry)| entry.last_access_seq.load(Ordering::Relaxed))
                .map(|(id, _)| id.clone());
            let evicted = match victim {
                Some(id) => map.remove(&id).is_some(),
                None => false,
            };
            Ok(evicted)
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
        let sessions = Arc::clone(&self.sessions);
        Box::pin(async move {
            Ok(sessions
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .keys()
                .cloned()
                .collect())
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
        let sessions = Arc::clone(&self.sessions);
        let access_seq = Arc::clone(&self.access_seq);
        let src_id = source_session_id.to_string();
        let target_id = target_session_id.to_string();
        Box::pin(async move {
            let mut map = sessions.write().unwrap_or_else(|e| e.into_inner());
            if map.contains_key(&target_id) {
                return Err(EngineError::new(
                    EngineErrorKind::SessionBusy,
                    format!("target session `{target_id}` already exists"),
                ));
            }
            let (system_prompt, mut messages, src_compaction) = {
                let src = map.get(&src_id).ok_or_else(|| {
                    EngineError::bad_request(format!("source session `{src_id}` does not exist"))
                })?;
                (
                    src.system_prompt.clone(),
                    src.messages.clone(),
                    src.compaction.clone(),
                )
            };
            if let Some(limit) = up_to_message_count {
                messages.truncate(limit);
                cordis_agent_ir::validate_safe_session_prefix(&messages)
                    .map_err(EngineError::bad_request)?;
            }
            let message_count = messages.len();
            let compaction = src_compaction.filter(|cp| {
                (cp.covered_until > 0 || cp.pruned_until > 0)
                    && cp.covered_until <= message_count
                    && cp.pruned_until <= message_count
            });
            let seq = Self::next_access_seq(&access_seq);
            map.insert(
                target_id,
                StoredSession {
                    version: 1,
                    system_prompt,
                    messages,
                    compaction,
                    last_access_seq: AtomicU64::new(seq),
                },
            );
            Ok(SessionForkResponse {
                version: 1,
                message_count,
            })
        })
    }
}

/// Fail-closed [`SessionStore`] adapter delegating every operation to Cordis `"session@1"` via
/// `Ctx::call_iface_with` (zero silent fallback to in-memory storage).
#[derive(Clone)]
pub struct CordisSessionStore {
    ctx: Ctx,
}

impl CordisSessionStore {
    pub fn new(ctx: Ctx) -> Self {
        Self { ctx }
    }

    async fn call_session_with_ctx(
        &self,
        method: &'static str,
        payload: serde_json::Value,
        call_ctx: &StoreCallCtx,
    ) -> EngineResult<serde_json::Value> {
        if self.ctx.get(SESSION_SERVICE_KEY).is_none() {
            return Err(EngineError::lifecycle_unavailable(format!(
                "session@1 service is not available for `{method}` (fail-closed)"
            )));
        }
        let call_opts = CallOptions::new().with_cancel(call_ctx.cancel.clone());
        let call_fut = async {
            self.ctx
                .call_iface_with(SESSION_SERVICE_KEY, 1, method, payload, call_opts)
                .await
                .map_err(|err| classify_session_call_error(method, &err))
        };
        run_store_op(method, call_ctx, call_fut).await
    }
}

fn classify_session_call_error(method: &str, err: &cordis::core::Error) -> EngineError {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err.as_ref());
    while let Some(node) = current {
        if let Some(payload) = node.downcast_ref::<ErrorPayload>() {
            let kind = match payload.code.as_str() {
                "session.busy" => EngineErrorKind::SessionBusy,
                "session.bad_request" => EngineErrorKind::BadRequest,
                "session.cancelled" | "host_cancel" => EngineErrorKind::Cancelled,
                "session.corrupt" | "session.protocol" => EngineErrorKind::Protocol,
                "session.io" => EngineErrorKind::ResourceExhausted,
                _ => EngineErrorKind::LifecycleUnavailable,
            };
            return EngineError::new(kind, payload.error.clone());
        }
        current = node.source();
    }
    EngineError::lifecycle_unavailable(format!("session@1::{method} failed: {err}"))
}

impl SessionStore for CordisSessionStore {
    fn is_persistent(&self) -> bool {
        true
    }

    fn load(&self, session_id: &str) -> BoxFuture<EngineResult<Option<SessionRecord>>> {
        self.load_with_ctx(session_id, &StoreCallCtx::default())
    }

    fn load_with_ctx(
        &self,
        session_id: &str,
        call_ctx: &StoreCallCtx,
    ) -> BoxFuture<EngineResult<Option<SessionRecord>>> {
        let this = self.clone();
        let ctx = call_ctx.clone();
        let req = SessionLoadRequest {
            session_id: session_id.to_string(),
        };
        Box::pin(async move {
            let payload = serde_json::to_value(req)
                .map_err(|e| EngineError::protocol(format!("serialize session load: {e}")))?;
            let raw = this.call_session_with_ctx("load", payload, &ctx).await?;
            serde_json::from_value(raw)
                .map_err(|e| EngineError::protocol(format!("invalid session@1::load reply: {e}")))
        })
    }

    fn append(
        &self,
        session_id: &str,
        expected_version: u64,
        delta: SessionAppend,
    ) -> BoxFuture<EngineResult<u64>> {
        self.append_with_ctx(
            session_id,
            expected_version,
            delta,
            &StoreCallCtx::default(),
        )
    }

    fn append_with_ctx(
        &self,
        session_id: &str,
        expected_version: u64,
        delta: SessionAppend,
        call_ctx: &StoreCallCtx,
    ) -> BoxFuture<EngineResult<u64>> {
        let this = self.clone();
        let ctx = call_ctx.clone();
        let req = SessionAppendRequest {
            session_id: session_id.to_string(),
            expected_version,
            delta,
        };
        Box::pin(async move {
            let payload = serde_json::to_value(req)
                .map_err(|e| EngineError::protocol(format!("serialize session append: {e}")))?;
            let raw = this.call_session_with_ctx("append", payload, &ctx).await?;
            let resp: SessionAppendResponse = serde_json::from_value(raw).map_err(|e| {
                EngineError::protocol(format!("invalid session@1::append reply: {e}"))
            })?;
            Ok(resp.version)
        })
    }

    fn reset(&self, session_id: &str) -> BoxFuture<EngineResult<()>> {
        self.reset_with_ctx(session_id, &StoreCallCtx::default())
    }

    fn reset_with_ctx(
        &self,
        session_id: &str,
        call_ctx: &StoreCallCtx,
    ) -> BoxFuture<EngineResult<()>> {
        let this = self.clone();
        let ctx = call_ctx.clone();
        let req = SessionResetRequest {
            session_id: session_id.to_string(),
        };
        Box::pin(async move {
            let payload = serde_json::to_value(req)
                .map_err(|e| EngineError::protocol(format!("serialize session reset: {e}")))?;
            let _ = this.call_session_with_ctx("reset", payload, &ctx).await?;
            Ok(())
        })
    }

    fn session_count(&self) -> BoxFuture<EngineResult<usize>> {
        self.session_count_with_ctx(&StoreCallCtx::default())
    }

    fn session_count_with_ctx(&self, call_ctx: &StoreCallCtx) -> BoxFuture<EngineResult<usize>> {
        let this = self.clone();
        let ctx = call_ctx.clone();
        Box::pin(async move {
            let raw = this
                .call_session_with_ctx("count", serde_json::json!({}), &ctx)
                .await?;
            let resp: SessionCountResponse = serde_json::from_value(raw).map_err(|e| {
                EngineError::protocol(format!("invalid session@1::count reply: {e}"))
            })?;
            Ok(resp.count)
        })
    }

    fn contains(&self, session_id: &str) -> BoxFuture<EngineResult<bool>> {
        self.contains_with_ctx(session_id, &StoreCallCtx::default())
    }

    fn contains_with_ctx(
        &self,
        session_id: &str,
        call_ctx: &StoreCallCtx,
    ) -> BoxFuture<EngineResult<bool>> {
        let this = self.clone();
        let ctx = call_ctx.clone();
        let req = SessionContainsRequest {
            session_id: session_id.to_string(),
        };
        Box::pin(async move {
            let payload = serde_json::to_value(req)
                .map_err(|e| EngineError::protocol(format!("serialize session contains: {e}")))?;
            let raw = this
                .call_session_with_ctx("contains", payload, &ctx)
                .await?;
            let resp: SessionContainsResponse = serde_json::from_value(raw).map_err(|e| {
                EngineError::protocol(format!("invalid session@1::contains reply: {e}"))
            })?;
            Ok(resp.exists)
        })
    }

    fn evict_idle(&self, protected_ids: &HashSet<String>) -> BoxFuture<EngineResult<bool>> {
        self.evict_idle_with_ctx(protected_ids, &StoreCallCtx::default())
    }

    fn evict_idle_with_ctx(
        &self,
        protected_ids: &HashSet<String>,
        call_ctx: &StoreCallCtx,
    ) -> BoxFuture<EngineResult<bool>> {
        let this = self.clone();
        let ctx = call_ctx.clone();
        let req = SessionEvictIdleRequest {
            protected_ids: protected_ids.iter().cloned().collect(),
        };
        Box::pin(async move {
            let payload = serde_json::to_value(req)
                .map_err(|e| EngineError::protocol(format!("serialize session evict_idle: {e}")))?;
            let raw = this
                .call_session_with_ctx("evict_idle", payload, &ctx)
                .await?;
            let resp: SessionEvictIdleResponse = serde_json::from_value(raw).map_err(|e| {
                EngineError::protocol(format!("invalid session@1::evict_idle reply: {e}"))
            })?;
            Ok(resp.evicted)
        })
    }

    fn repair(
        &self,
        session_id: &str,
        call_ctx: &StoreCallCtx,
    ) -> BoxFuture<EngineResult<SessionRepairResponse>> {
        let this = self.clone();
        let ctx = call_ctx.clone();
        let req = SessionRepairRequest {
            session_id: session_id.to_string(),
        };
        Box::pin(async move {
            let payload = serde_json::to_value(req)
                .map_err(|e| EngineError::protocol(format!("serialize session repair: {e}")))?;
            let raw = this.call_session_with_ctx("repair", payload, &ctx).await?;
            serde_json::from_value(raw)
                .map_err(|e| EngineError::protocol(format!("invalid session@1::repair reply: {e}")))
        })
    }

    fn list_sessions_with_ctx(
        &self,
        call_ctx: &StoreCallCtx,
    ) -> BoxFuture<EngineResult<Vec<String>>> {
        let this = self.clone();
        let ctx = call_ctx.clone();
        Box::pin(async move {
            let raw = this
                .call_session_with_ctx("list", serde_json::json!({}), &ctx)
                .await?;
            let resp: SessionListResponse = serde_json::from_value(raw).map_err(|e| {
                EngineError::protocol(format!("invalid session@1::list reply: {e}"))
            })?;
            Ok(resp.session_ids)
        })
    }

    fn delete_with_ctx(
        &self,
        session_id: &str,
        call_ctx: &StoreCallCtx,
    ) -> BoxFuture<EngineResult<bool>> {
        let this = self.clone();
        let ctx = call_ctx.clone();
        let req = SessionDeleteRequest {
            session_id: session_id.to_string(),
        };
        Box::pin(async move {
            let payload = serde_json::to_value(req)
                .map_err(|e| EngineError::protocol(format!("serialize session delete: {e}")))?;
            let raw = this.call_session_with_ctx("delete", payload, &ctx).await?;
            let resp: SessionDeleteResponse = serde_json::from_value(raw).map_err(|e| {
                EngineError::protocol(format!("invalid session@1::delete reply: {e}"))
            })?;
            Ok(resp.deleted)
        })
    }

    fn fork_with_ctx(
        &self,
        source_session_id: &str,
        target_session_id: &str,
        up_to_message_count: Option<usize>,
        call_ctx: &StoreCallCtx,
    ) -> BoxFuture<EngineResult<SessionForkResponse>> {
        let this = self.clone();
        let ctx = call_ctx.clone();
        let req = SessionForkRequest {
            source_session_id: source_session_id.to_string(),
            target_session_id: target_session_id.to_string(),
            up_to_message_count,
        };
        Box::pin(async move {
            let payload = serde_json::to_value(req)
                .map_err(|e| EngineError::protocol(format!("serialize session fork: {e}")))?;
            let raw = this.call_session_with_ctx("fork", payload, &ctx).await?;
            serde_json::from_value(raw)
                .map_err(|e| EngineError::protocol(format!("invalid session@1::fork reply: {e}")))
        })
    }
}

// ============================================================================
// Per-Session Concurrency, Atomic Steer Queue & RAII Run Guard
// ============================================================================

struct ActiveRunState {
    run_cancel: CancelToken,
    steer_queue: VecDeque<Vec<UserContent>>,
    max_steer_queue: usize,
    /// True while this run's session has not yet been created in `SessionStore`, allowing
    /// O(1) capacity admission without looping `store.contains()` under a synchronous mutex.
    unpersisted: bool,
}

enum SessionSlot {
    Running(ActiveRunState),
    /// Run has reached a terminal decision and is notifying observers before releasing the slot.
    Closing,
    /// Persistent session reset is in flight.
    Resetting,
}

/// Coordinates active per-session runs, bounded steer queues, atomic exit checkpoints,
/// single-source `max_sessions` admission + optional LRU eviction, and RAII slot cleanup so a
/// `session_id` can never become permanently stuck as busy.
pub(crate) struct SessionCoordinator {
    active: Mutex<HashMap<String, SessionSlot>>,
    admission_gate: tokio::sync::Mutex<()>,
}

impl SessionCoordinator {
    pub(crate) fn new() -> Self {
        Self {
            active: Mutex::new(HashMap::new()),
            admission_gate: tokio::sync::Mutex::new(()),
        }
    }

    fn lock_active(&self) -> MutexGuard<'_, HashMap<String, SessionSlot>> {
        self.active.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn active_run_count(active: &HashMap<String, SessionSlot>) -> usize {
        active
            .values()
            .filter(|slot| matches!(slot, SessionSlot::Running(_) | SessionSlot::Closing))
            .count()
    }

    /// Atomically acquire the active run slot for `session_id`:
    /// - For persistent stores (`store.is_persistent() == true`): O(1) synchronous admission under
    ///   `active` mutex enforcing single-run-per-session serialization and `max_concurrent_runs`
    ///   with ZERO global RPC locks and ZERO eviction of historical disk sessions.
    /// - For ephemeral in-memory stores: additionally enforces `max_sessions` capacity + optional
    ///   `EvictionPolicy::LruIdle`, with every store call bounded by `store_ctx`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn try_acquire_run(
        self: &Arc<Self>,
        session_id: &str,
        run_cancel: CancelToken,
        max_steer_queue: usize,
        store: &dyn SessionStore,
        max_sessions: usize,
        max_concurrent_runs: usize,
        eviction: EvictionPolicy,
        store_ctx: &StoreCallCtx,
    ) -> EngineResult<SessionRunGuard> {
        if store.is_persistent() {
            let mut active = self.lock_active();
            if active.contains_key(session_id) {
                return Err(EngineError::session_busy(session_id));
            }
            if Self::active_run_count(&active) >= max_concurrent_runs {
                return Err(EngineError::resource_exhausted(format!(
                    "concurrent run capacity reached (max_concurrent_runs={max_concurrent_runs})"
                )));
            }
            active.insert(
                session_id.to_string(),
                SessionSlot::Running(ActiveRunState {
                    run_cancel,
                    steer_queue: VecDeque::new(),
                    max_steer_queue: max_steer_queue.max(1),
                    unpersisted: false,
                }),
            );
            return Ok(SessionRunGuard {
                coordinator: Arc::clone(self),
                session_id: session_id.to_string(),
                released: false,
            });
        }

        {
            let active = self.lock_active();
            if active.contains_key(session_id) {
                return Err(EngineError::session_busy(session_id));
            }
            if Self::active_run_count(&active) >= max_concurrent_runs {
                return Err(EngineError::resource_exhausted(format!(
                    "concurrent run capacity reached (max_concurrent_runs={max_concurrent_runs})"
                )));
            }
        }

        let _gate = run_store_op("admission_gate", store_ctx, async {
            Ok(self.admission_gate.lock().await)
        })
        .await?;
        {
            let active = self.lock_active();
            if active.contains_key(session_id) {
                return Err(EngineError::session_busy(session_id));
            }
            if Self::active_run_count(&active) >= max_concurrent_runs {
                return Err(EngineError::resource_exhausted(format!(
                    "concurrent run capacity reached (max_concurrent_runs={max_concurrent_runs})"
                )));
            }
        }

        let exists_in_store = store.contains_with_ctx(session_id, store_ctx).await?;
        if !exists_in_store {
            self.ensure_ephemeral_capacity(store, max_sessions, eviction, &[], store_ctx)
                .await?;
        }

        self.lock_active().insert(
            session_id.to_string(),
            SessionSlot::Running(ActiveRunState {
                run_cancel,
                steer_queue: VecDeque::new(),
                max_steer_queue: max_steer_queue.max(1),
                unpersisted: !exists_in_store,
            }),
        );
        Ok(SessionRunGuard {
            coordinator: Arc::clone(self),
            session_id: session_id.to_string(),
            released: false,
        })
    }

    /// Clear the `unpersisted` flag once the session's first delta has been written to the store.
    pub(crate) fn mark_session_persisted(&self, session_id: &str) {
        if let Some(SessionSlot::Running(state)) = self.lock_active().get_mut(session_id) {
            state.unpersisted = false;
        }
    }

    pub(crate) fn is_running(&self, session_id: &str) -> bool {
        matches!(
            self.lock_active().get(session_id),
            Some(SessionSlot::Running(_))
        )
    }

    pub(crate) fn enqueue_steer(
        &self,
        session_id: &str,
        content: Vec<UserContent>,
    ) -> EngineResult<SteerOutcome> {
        let mut active = self.lock_active();
        let Some(SessionSlot::Running(state)) = active.get_mut(session_id) else {
            return Err(EngineError::session_not_found(session_id));
        };
        if state.steer_queue.len() >= state.max_steer_queue {
            return Err(EngineError::queue_full(session_id, state.max_steer_queue));
        }
        state.steer_queue.push_back(content);
        Ok(SteerOutcome {
            accepted: true,
            queued: state.steer_queue.len(),
        })
    }

    pub(crate) fn has_pending_steer(&self, session_id: &str) -> bool {
        matches!(
            self.lock_active().get(session_id),
            Some(SessionSlot::Running(s)) if !s.steer_queue.is_empty()
        )
    }

    pub(crate) fn drain_steers(&self, session_id: &str) -> Vec<Vec<UserContent>> {
        let mut active = self.lock_active();
        match active.get_mut(session_id) {
            Some(SessionSlot::Running(state)) => state.steer_queue.drain(..).collect(),
            _ => Vec::new(),
        }
    }

    /// **Atomic exit checkpoint** (ADR 0001 §2 Decision 5):
    /// Under the same mutex, either drains all pending steer messages (keeping the active slot
    /// in `Running` so the loop continues immediately) or transitions the slot to `Closing`
    /// (blocking new `steer()` calls AND blocking concurrent `run()`/`reset()` until terminal
    /// observers finish and `release_guard` runs).
    pub(crate) fn try_begin_closing_or_drain_steers(
        &self,
        guard: &mut SessionRunGuard,
    ) -> Option<Vec<Vec<UserContent>>> {
        if guard.released {
            return None;
        }
        let mut active = self.lock_active();
        if let Some(SessionSlot::Running(state)) = active.get_mut(&guard.session_id) {
            if !state.steer_queue.is_empty() {
                return Some(state.steer_queue.drain(..).collect());
            }
        }
        active.insert(guard.session_id.clone(), SessionSlot::Closing);
        None
    }

    /// Transition the slot to `Closing` and return any unconsumed steer messages verbatim so the
    /// caller can restore them to the user input box. The slot remains occupied until
    /// [`Self::release_guard`] is called after terminal observers complete.
    pub(crate) fn begin_closing_and_take_unconsumed(
        &self,
        guard: &mut SessionRunGuard,
    ) -> Vec<Vec<UserContent>> {
        if guard.released {
            return Vec::new();
        }
        let mut active = self.lock_active();
        match active.insert(guard.session_id.clone(), SessionSlot::Closing) {
            Some(SessionSlot::Running(state)) => state.steer_queue.into_iter().collect(),
            _ => Vec::new(),
        }
    }

    /// Release the session slot after terminal observers have finished.
    pub(crate) fn release_guard(&self, guard: &mut SessionRunGuard) {
        if guard.released {
            return;
        }
        let mut active = self.lock_active();
        active.remove(&guard.session_id);
        guard.released = true;
    }

    pub(crate) fn cancel_session(&self, session_id: &str) -> CancelOutcome {
        let token = match self.lock_active().get(session_id) {
            Some(SessionSlot::Running(s)) => Some(s.run_cancel.clone()),
            _ => None,
        };
        match token {
            Some(tok) => {
                tok.cancel();
                CancelOutcome { cancelled: true }
            }
            None => CancelOutcome { cancelled: false },
        }
    }

    pub(crate) fn cancel_all(&self) {
        let tokens: Vec<CancelToken> = self
            .lock_active()
            .values()
            .filter_map(|slot| match slot {
                SessionSlot::Running(s) => Some(s.run_cancel.clone()),
                SessionSlot::Closing | SessionSlot::Resetting => None,
            })
            .collect();
        for tok in tokens {
            tok.cancel();
        }
    }

    pub(crate) async fn snapshot(
        &self,
        session_id: &str,
        store: &dyn SessionStore,
        store_ctx: &StoreCallCtx,
    ) -> EngineResult<SessionSnapshot> {
        let is_running = self.is_running(session_id);
        let rec = store
            .load_with_ctx(session_id, store_ctx)
            .await?
            .unwrap_or_default();
        Ok(SessionSnapshot {
            session_id: session_id.to_string(),
            system_prompt: rec.system_prompt,
            messages: rec.messages,
            is_running,
        })
    }

    pub(crate) async fn reset_if_idle(
        self: &Arc<Self>,
        session_id: &str,
        store: &dyn SessionStore,
        store_ctx: &StoreCallCtx,
    ) -> EngineResult<()> {
        if store.is_persistent() {
            // Reserve a per-session `Resetting` slot without touching the global admission gate
            // so slow resets never block runs on unrelated sessions, while concurrent `steer`,
            // `cancel`, `is_running`, and `max_concurrent_runs` treat it strictly as non-running.
            let _guard = {
                let mut active = self.lock_active();
                if active.contains_key(session_id) {
                    return Err(EngineError::session_busy(session_id));
                }
                active.insert(session_id.to_string(), SessionSlot::Resetting);
                SessionRunGuard {
                    coordinator: Arc::clone(self),
                    session_id: session_id.to_string(),
                    released: false,
                }
            };
            return store.reset_with_ctx(session_id, store_ctx).await;
        }

        let _gate = run_store_op("admission_gate", store_ctx, async {
            Ok(self.admission_gate.lock().await)
        })
        .await?;
        if self.lock_active().contains_key(session_id) {
            return Err(EngineError::session_busy(session_id));
        }
        store.reset_with_ctx(session_id, store_ctx).await
    }

    async fn ensure_ephemeral_capacity(
        &self,
        store: &dyn SessionStore,
        max_sessions: usize,
        eviction: EvictionPolicy,
        extra_protected: &[&str],
        store_ctx: &StoreCallCtx,
    ) -> EngineResult<()> {
        let count_active_unpersisted = || -> usize {
            self.lock_active()
                .values()
                .filter(|slot| matches!(slot, SessionSlot::Running(s) if s.unpersisted))
                .count()
        };
        let mut stored_count = store.session_count_with_ctx(store_ctx).await?;
        let mut active_unpersisted = count_active_unpersisted();
        if stored_count.saturating_add(active_unpersisted) < max_sessions {
            return Ok(());
        }
        if eviction != EvictionPolicy::LruIdle {
            return Err(EngineError::resource_exhausted(format!(
                "session capacity reached (max_sessions={max_sessions})"
            )));
        }
        while stored_count.saturating_add(active_unpersisted) >= max_sessions {
            let mut protected: HashSet<String> = self.lock_active().keys().cloned().collect();
            for id in extra_protected {
                protected.insert((*id).to_string());
            }
            if !store.evict_idle_with_ctx(&protected, store_ctx).await? {
                return Err(EngineError::resource_exhausted(format!(
                    "session capacity reached (max_sessions={max_sessions})"
                )));
            }
            stored_count = store.session_count_with_ctx(store_ctx).await?;
            active_unpersisted = count_active_unpersisted();
        }
        Ok(())
    }

    pub(crate) async fn delete_if_idle(
        self: &Arc<Self>,
        session_id: &str,
        store: &dyn SessionStore,
        store_ctx: &StoreCallCtx,
    ) -> EngineResult<bool> {
        if store.is_persistent() {
            let _guard = {
                let mut active = self.lock_active();
                if active.contains_key(session_id) {
                    return Err(EngineError::session_busy(session_id));
                }
                active.insert(session_id.to_string(), SessionSlot::Resetting);
                SessionRunGuard {
                    coordinator: Arc::clone(self),
                    session_id: session_id.to_string(),
                    released: false,
                }
            };
            return store.delete_with_ctx(session_id, store_ctx).await;
        }

        let _gate = run_store_op("admission_gate", store_ctx, async {
            Ok(self.admission_gate.lock().await)
        })
        .await?;
        if self.lock_active().contains_key(session_id) {
            return Err(EngineError::session_busy(session_id));
        }
        store.delete_with_ctx(session_id, store_ctx).await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn fork_if_idle(
        self: &Arc<Self>,
        source_session_id: &str,
        target_session_id: &str,
        up_to_message_count: Option<usize>,
        store: &dyn SessionStore,
        max_sessions: usize,
        eviction: EvictionPolicy,
        store_ctx: &StoreCallCtx,
    ) -> EngineResult<SessionForkResponse> {
        if source_session_id == target_session_id {
            return Err(EngineError::bad_request(
                "source_session_id and target_session_id must differ",
            ));
        }
        if store.is_persistent() {
            let (_src_guard, _dst_guard) = {
                let mut active = self.lock_active();
                if active.contains_key(source_session_id) {
                    return Err(EngineError::session_busy(source_session_id));
                }
                if active.contains_key(target_session_id) {
                    return Err(EngineError::session_busy(target_session_id));
                }
                active.insert(source_session_id.to_string(), SessionSlot::Resetting);
                active.insert(target_session_id.to_string(), SessionSlot::Resetting);
                (
                    SessionRunGuard {
                        coordinator: Arc::clone(self),
                        session_id: source_session_id.to_string(),
                        released: false,
                    },
                    SessionRunGuard {
                        coordinator: Arc::clone(self),
                        session_id: target_session_id.to_string(),
                        released: false,
                    },
                )
            };
            return store
                .fork_with_ctx(
                    source_session_id,
                    target_session_id,
                    up_to_message_count,
                    store_ctx,
                )
                .await;
        }

        let _gate = run_store_op("admission_gate", store_ctx, async {
            Ok(self.admission_gate.lock().await)
        })
        .await?;
        {
            let active = self.lock_active();
            if active.contains_key(source_session_id) {
                return Err(EngineError::session_busy(source_session_id));
            }
            if active.contains_key(target_session_id) {
                return Err(EngineError::session_busy(target_session_id));
            }
        }
        // Validate all read-only preconditions BEFORE touching ephemeral capacity / LRU eviction
        // so failing forks never evict innocent idle sessions.
        if store
            .contains_with_ctx(target_session_id, store_ctx)
            .await?
        {
            return Err(EngineError::new(
                EngineErrorKind::SessionBusy,
                format!("target session `{target_session_id}` already exists"),
            ));
        }
        let Some(mut src) = store.load_with_ctx(source_session_id, store_ctx).await? else {
            return Err(EngineError::bad_request(format!(
                "source session `{source_session_id}` does not exist"
            )));
        };
        if let Some(limit) = up_to_message_count {
            src.messages.truncate(limit);
            cordis_agent_ir::validate_safe_session_prefix(&src.messages)
                .map_err(EngineError::bad_request)?;
        }
        self.ensure_ephemeral_capacity(
            store,
            max_sessions,
            eviction,
            &[source_session_id, target_session_id],
            store_ctx,
        )
        .await?;
        store
            .fork_with_ctx(
                source_session_id,
                target_session_id,
                up_to_message_count,
                store_ctx,
            )
            .await
    }
}

/// RAII guard guaranteeing the active session slot is always released on drop (including
/// unexpected task cancellation or panic).
pub(crate) struct SessionRunGuard {
    coordinator: Arc<SessionCoordinator>,
    session_id: String,
    released: bool,
}

impl Drop for SessionRunGuard {
    fn drop(&mut self) {
        if !self.released {
            let mut active = self.coordinator.lock_active();
            active.remove(&self.session_id);
            self.released = true;
        }
    }
}
