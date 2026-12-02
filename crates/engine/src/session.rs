use crate::error::{EngineError, EngineResult};
use cordis::core::CancelToken;
use cordis_agent_ir::{now_ms, CancelOutcome, Message, SessionSnapshot, SteerOutcome, UserContent};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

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
#[derive(Debug, Default)]
pub struct AtomicRunIdGenerator {
    seq: AtomicU64,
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
// Narrow SessionStore Seam (ADR 0001 §2 Decision 2)
// ============================================================================

/// Persisted state of a single agent session.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SessionRecord {
    pub system_prompt: Option<String>,
    pub messages: Vec<Message>,
}

/// Narrow storage abstraction allowing `cordis-agent-engine` to start with an in-memory store
/// while preserving a zero-rewrite seam for Phase-2 `session@1` / persistent backends.
///
/// Session admission capacity (`max_sessions`) is enforced centrally by [`SessionCoordinator`]
/// from the active [`crate::config::EnginePluginConfig`] so hot config updates never split-brain
/// against a stale store-side cap.
pub trait SessionStore: Send + Sync + 'static {
    fn load(&self, session_id: &str) -> EngineResult<Option<SessionRecord>>;
    fn save(&self, session_id: &str, record: SessionRecord) -> EngineResult<()>;
    fn reset(&self, session_id: &str) -> EngineResult<()>;
    fn session_count(&self) -> usize;

    fn contains(&self, session_id: &str) -> bool {
        self.load(session_id).ok().flatten().is_some()
    }
}

/// Poison-safe in-memory [`SessionStore`].
#[derive(Default)]
pub struct InMemorySessionStore {
    sessions: RwLock<BTreeMap<String, SessionRecord>>,
}

impl InMemorySessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn read_map(&self) -> RwLockReadGuard<'_, BTreeMap<String, SessionRecord>> {
        self.sessions.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write_map(&self) -> RwLockWriteGuard<'_, BTreeMap<String, SessionRecord>> {
        self.sessions.write().unwrap_or_else(|e| e.into_inner())
    }
}

impl SessionStore for InMemorySessionStore {
    fn load(&self, session_id: &str) -> EngineResult<Option<SessionRecord>> {
        Ok(self.read_map().get(session_id).cloned())
    }

    fn save(&self, session_id: &str, record: SessionRecord) -> EngineResult<()> {
        self.write_map().insert(session_id.to_string(), record);
        Ok(())
    }

    fn reset(&self, session_id: &str) -> EngineResult<()> {
        self.write_map().remove(session_id);
        Ok(())
    }

    fn session_count(&self) -> usize {
        self.read_map().len()
    }

    fn contains(&self, session_id: &str) -> bool {
        self.read_map().contains_key(session_id)
    }
}

// ============================================================================
// Per-Session Concurrency, Atomic Steer Queue & RAII Run Guard
// ============================================================================

struct ActiveRunState {
    run_cancel: CancelToken,
    steer_queue: VecDeque<Vec<UserContent>>,
    max_steer_queue: usize,
}

/// Coordinates active per-session runs, bounded steer queues, atomic exit checkpoints,
/// single-source `max_sessions` admission, and RAII slot cleanup so a `session_id` can never
/// become permanently stuck as busy.
pub(crate) struct SessionCoordinator {
    active: Mutex<HashMap<String, ActiveRunState>>,
}

impl SessionCoordinator {
    pub(crate) fn new() -> Self {
        Self {
            active: Mutex::new(HashMap::new()),
        }
    }

    fn lock_active(&self) -> MutexGuard<'_, HashMap<String, ActiveRunState>> {
        self.active.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Atomically acquire the active run slot for `session_id`, enforcing single-run-per-session
    /// serialization and `max_sessions` capacity across both stored and in-flight new sessions.
    pub(crate) fn try_acquire_run(
        self: &Arc<Self>,
        session_id: &str,
        run_cancel: CancelToken,
        max_steer_queue: usize,
        store: &dyn SessionStore,
        max_sessions: usize,
    ) -> EngineResult<SessionRunGuard> {
        let mut active = self.lock_active();
        if active.contains_key(session_id) {
            return Err(EngineError::session_busy(session_id));
        }
        if !store.contains(session_id) {
            let active_unstored = active.keys().filter(|id| !store.contains(id)).count();
            if store.session_count().saturating_add(active_unstored) >= max_sessions {
                return Err(EngineError::resource_exhausted(format!(
                    "session capacity reached (max_sessions={max_sessions})"
                )));
            }
        }
        active.insert(
            session_id.to_string(),
            ActiveRunState {
                run_cancel,
                steer_queue: VecDeque::new(),
                max_steer_queue: max_steer_queue.max(1),
            },
        );
        Ok(SessionRunGuard {
            coordinator: Arc::clone(self),
            session_id: session_id.to_string(),
            released: false,
        })
    }

    pub(crate) fn is_running(&self, session_id: &str) -> bool {
        self.lock_active().contains_key(session_id)
    }

    pub(crate) fn enqueue_steer(
        &self,
        session_id: &str,
        content: Vec<UserContent>,
    ) -> EngineResult<SteerOutcome> {
        let mut active = self.lock_active();
        let Some(state) = active.get_mut(session_id) else {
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
        self.lock_active()
            .get(session_id)
            .is_some_and(|s| !s.steer_queue.is_empty())
    }

    pub(crate) fn drain_steers(&self, session_id: &str) -> Vec<Vec<UserContent>> {
        let mut active = self.lock_active();
        match active.get_mut(session_id) {
            Some(state) => state.steer_queue.drain(..).collect(),
            None => Vec::new(),
        }
    }

    /// **Atomic exit checkpoint** (ADR 0001 §2 Decision 5):
    /// Under the same mutex, either drains all pending steer messages (keeping the active slot
    /// held so the loop continues immediately) or releases the active slot so subsequent
    /// `steer()` calls cleanly observe `SessionNotFound` without any dropped-message window.
    pub(crate) fn try_finish_or_drain_steers(
        &self,
        guard: &mut SessionRunGuard,
    ) -> Option<Vec<Vec<UserContent>>> {
        if guard.released {
            return None;
        }
        let mut active = self.lock_active();
        if let Some(state) = active.get_mut(&guard.session_id) {
            if !state.steer_queue.is_empty() {
                return Some(state.steer_queue.drain(..).collect());
            }
        }
        active.remove(&guard.session_id);
        guard.released = true;
        None
    }

    /// Atomically release the active run slot and return any unconsumed steer messages
    /// verbatim so the caller can restore them to the user input box.
    pub(crate) fn finish_and_take_unconsumed(
        &self,
        guard: &mut SessionRunGuard,
    ) -> Vec<Vec<UserContent>> {
        if guard.released {
            return Vec::new();
        }
        let mut active = self.lock_active();
        guard.released = true;
        active
            .remove(&guard.session_id)
            .map(|state| state.steer_queue.into_iter().collect())
            .unwrap_or_default()
    }

    pub(crate) fn cancel_session(&self, session_id: &str) -> CancelOutcome {
        let token = self
            .lock_active()
            .get(session_id)
            .map(|s| s.run_cancel.clone());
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
            .map(|s| s.run_cancel.clone())
            .collect();
        for tok in tokens {
            tok.cancel();
        }
    }

    pub(crate) fn snapshot(
        &self,
        session_id: &str,
        store: &dyn SessionStore,
    ) -> EngineResult<SessionSnapshot> {
        let is_running = self.is_running(session_id);
        let rec = store.load(session_id)?.unwrap_or_default();
        Ok(SessionSnapshot {
            session_id: session_id.to_string(),
            system_prompt: rec.system_prompt,
            messages: rec.messages,
            is_running,
        })
    }

    pub(crate) fn reset_if_idle(
        &self,
        session_id: &str,
        store: &dyn SessionStore,
    ) -> EngineResult<()> {
        let active = self.lock_active();
        if active.contains_key(session_id) {
            return Err(EngineError::session_busy(session_id));
        }
        store.reset(session_id)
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
