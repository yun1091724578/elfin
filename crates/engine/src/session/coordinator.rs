use super::types::{run_store_op, SessionStore, StoreCallCtx};
use crate::config::EvictionPolicy;
use crate::error::{EngineError, EngineErrorKind, EngineResult};
use corin::core::sync::{Mutex, MutexGuard};
use corin::core::CancelToken;
use elfin_ir::{
    CancelOutcome, SessionForkResponse, SessionSlotState, SessionSnapshot, SteerOutcome,
    UserContent,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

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
pub(crate) struct AcquireRunParams<'a> {
    pub session_id: &'a str,
    pub run_cancel: CancelToken,
    pub max_steer_queue: usize,
    pub store: &'a dyn SessionStore,
    pub max_sessions: usize,
    pub max_concurrent_runs: usize,
    pub eviction: EvictionPolicy,
    pub store_ctx: &'a StoreCallCtx,
}

pub(crate) struct ForkSessionParams<'a> {
    pub source_session_id: &'a str,
    pub target_session_id: &'a str,
    pub up_to_message_count: Option<usize>,
    pub store: &'a dyn SessionStore,
    pub max_sessions: usize,
    pub eviction: EvictionPolicy,
    pub store_ctx: &'a StoreCallCtx,
}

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
        self.active.lock()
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
    pub(crate) async fn try_acquire_run(
        self: &Arc<Self>,
        params: AcquireRunParams<'_>,
    ) -> EngineResult<SessionRunGuard> {
        let AcquireRunParams {
            session_id,
            run_cancel,
            max_steer_queue,
            store,
            max_sessions,
            max_concurrent_runs,
            eviction,
            store_ctx,
        } = params;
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

    pub(crate) fn slot_state(&self, session_id: &str) -> SessionSlotState {
        match self.lock_active().get(session_id) {
            None => SessionSlotState::Idle,
            Some(SessionSlot::Running(_)) => SessionSlotState::Running,
            Some(SessionSlot::Closing) => SessionSlotState::Settling,
            Some(SessionSlot::Resetting) => SessionSlotState::Resetting,
        }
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
        let slot_state = self.slot_state(session_id);
        let rec = store
            .load_with_ctx(session_id, store_ctx)
            .await?
            .unwrap_or_default();
        Ok(SessionSnapshot {
            session_id: session_id.to_string(),
            system_prompt: rec.system_prompt,
            messages: rec.messages,
            is_running: slot_state == SessionSlotState::Running,
            slot_state,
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
        let count_total_sessions = || async {
            // Snapshot active IDs first, then union with persisted store IDs while holding
            // `admission_gate`. Any session transitioning from unpersisted -> persisted in
            // between appears in both sets and is counted exactly once (no under- or double-count).
            let mut ids: HashSet<String> = self
                .lock_active()
                .iter()
                .filter(|(_, slot)| matches!(slot, SessionSlot::Running(_) | SessionSlot::Closing))
                .map(|(id, _)| id.clone())
                .collect();
            for id in store.list_sessions_with_ctx(store_ctx).await? {
                ids.insert(id);
            }
            Ok::<usize, EngineError>(ids.len())
        };
        let mut total_sessions = count_total_sessions().await?;
        if total_sessions < max_sessions {
            return Ok(());
        }
        if eviction != EvictionPolicy::LruIdle {
            return Err(EngineError::resource_exhausted(format!(
                "session capacity reached (max_sessions={max_sessions})"
            )));
        }
        while total_sessions >= max_sessions {
            let mut protected: HashSet<String> = self.lock_active().keys().cloned().collect();
            for id in extra_protected {
                protected.insert((*id).to_string());
            }
            if !store.evict_idle_with_ctx(&protected, store_ctx).await? {
                return Err(EngineError::resource_exhausted(format!(
                    "session capacity reached (max_sessions={max_sessions})"
                )));
            }
            total_sessions = count_total_sessions().await?;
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

    pub(crate) async fn fork_if_idle(
        self: &Arc<Self>,
        params: ForkSessionParams<'_>,
    ) -> EngineResult<SessionForkResponse> {
        let ForkSessionParams {
            source_session_id,
            target_session_id,
            up_to_message_count,
            store,
            max_sessions,
            eviction,
            store_ctx,
        } = params;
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
            elfin_ir::validate_safe_session_prefix(&src.messages)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::stores::InMemorySessionStore;

    #[tokio::test]
    async fn snapshot_exposes_settling_slot_state_distinct_from_idle_and_running() {
        let coord = Arc::new(SessionCoordinator::new());
        let store = InMemorySessionStore::new();
        let store_ctx = StoreCallCtx::new(CancelToken::new(), None);

        let idle = coord.snapshot("s1", &store, &store_ctx).await.unwrap();
        assert_eq!(idle.slot_state, SessionSlotState::Idle);
        assert!(!idle.is_running);
        assert!(idle.can_accept_run());

        let mut guard = coord
            .try_acquire_run(AcquireRunParams {
                session_id: "s1",
                run_cancel: CancelToken::new(),
                max_steer_queue: 4,
                store: &store,
                max_sessions: 8,
                max_concurrent_runs: 4,
                eviction: EvictionPolicy::LruIdle,
                store_ctx: &store_ctx,
            })
            .await
            .unwrap();
        let running = coord.snapshot("s1", &store, &store_ctx).await.unwrap();
        assert_eq!(running.slot_state, SessionSlotState::Running);
        assert!(running.is_running);
        assert!(!running.can_accept_run());

        let _ = coord.begin_closing_and_take_unconsumed(&mut guard);
        let settling = coord.snapshot("s1", &store, &store_ctx).await.unwrap();
        assert_eq!(settling.slot_state, SessionSlotState::Settling);
        assert!(!settling.is_running);
        assert!(!settling.can_accept_run());

        coord.release_guard(&mut guard);
        let after = coord.snapshot("s1", &store, &store_ctx).await.unwrap();
        assert_eq!(after.slot_state, SessionSlotState::Idle);
        assert!(after.can_accept_run());
    }
}
