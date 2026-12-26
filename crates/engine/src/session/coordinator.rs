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
    owner: Option<elfin_ir::goal::Owner>,
    run_cancel: CancelToken,
    steer_queue: VecDeque<Vec<UserContent>>,
    steer_notify: Arc<tokio::sync::Notify>,
    max_steer_queue: usize,
    /// Reserves an ephemeral session until its first commit. Resume-only runs never reserve.
    unpersisted: bool,
}

enum SessionSlot {
    Running(ActiveRunState),
    /// Run has reached a terminal decision and is notifying observers before releasing the slot.
    Closing,
    /// Reserved but not necessarily visible in the store yet.
    ForkTarget,
    Resetting,
}

/// Coordinates active per-session runs, bounded steer queues, atomic exit checkpoints,
/// single-source `max_sessions` admission + optional LRU eviction, and RAII slot cleanup so a
/// `session_id` can never become permanently stuck as busy.
pub(crate) struct AcquireRunParams<'a> {
    pub owner: Option<elfin_ir::goal::Owner>,
    pub session_id: &'a str,
    pub may_create: bool,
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

type Release =
    Arc<dyn Fn(String, StoreCallCtx) -> corin::core::BoxFuture<EngineResult<()>> + Send + Sync>;

/// Cap on per-session cached model metadata maps (matching `SessionMetaCache`) so persistent
/// stores never accumulate unbounded entries across thousands of historical sessions.
const MAX_CACHED_SESSION_ENTRIES: usize = 4096;

fn bounded_insert<V>(map: &mut HashMap<String, V>, key: &str, value: V, cap: usize) {
    if map.len() >= cap && !map.contains_key(key) {
        if let Some(victim) = map.keys().next().cloned() {
            map.remove(&victim);
        }
    }
    map.insert(key.to_string(), value);
}

pub(crate) struct SessionCoordinator {
    release: Release,
    active: Mutex<HashMap<String, SessionSlot>>,
    last_models: Mutex<HashMap<String, String>>,
    last_active_model_keys: Mutex<HashMap<String, (Option<String>, String)>>,
    admission_gate: tokio::sync::Mutex<()>,
}

impl SessionCoordinator {
    pub(crate) fn new(release: Release) -> Self {
        Self {
            release,
            active: Mutex::new(HashMap::new()),
            last_models: Mutex::new(HashMap::new()),
            last_active_model_keys: Mutex::new(HashMap::new()),
            admission_gate: tokio::sync::Mutex::new(()),
        }
    }

    pub(crate) fn record_session_model(&self, session_id: &str, model_alias: &str) {
        if !model_alias.trim().is_empty() {
            let mut guard = self.last_models.lock();
            bounded_insert(
                &mut guard,
                session_id,
                model_alias.to_string(),
                MAX_CACHED_SESSION_ENTRIES,
            );
        }
    }

    pub(crate) fn last_session_model(&self, session_id: &str) -> Option<String> {
        self.last_models.lock().get(session_id).cloned()
    }

    pub(crate) fn record_active_model_key(
        &self,
        session_id: &str,
        model_alias: Option<&str>,
        model_key: &str,
    ) {
        if !model_key.trim().is_empty() {
            let mut guard = self.last_active_model_keys.lock();
            bounded_insert(
                &mut guard,
                session_id,
                (model_alias.map(str::to_string), model_key.to_string()),
                MAX_CACHED_SESSION_ENTRIES,
            );
        }
    }

    pub(crate) fn cached_active_model_key(
        &self,
        session_id: &str,
        model_alias: Option<&str>,
    ) -> Option<String> {
        let guard = self.last_active_model_keys.lock();
        guard.get(session_id).and_then(|(cached_alias, key)| {
            if cached_alias.as_deref() == model_alias {
                Some(key.clone())
            } else {
                None
            }
        })
    }

    pub(crate) fn clear_session_model(&self, session_id: &str) {
        self.last_models.lock().remove(session_id);
        self.last_active_model_keys.lock().remove(session_id);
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
            owner,
            session_id,
            may_create,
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
                    owner,
                    run_cancel,
                    steer_queue: VecDeque::new(),
                    steer_notify: Arc::new(tokio::sync::Notify::new()),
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

        loop {
            let gate = run_store_op("admission_gate", store_ctx, async {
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

            // Resume-only still needs a run slot, but a missing journal must fail in
            // the normal run stream without consuming capacity or retiring a victim.
            let unpersisted = may_create && !store.contains_with_ctx(session_id, store_ctx).await?;
            if unpersisted {
                if let Some(victim) = self
                    .reserve_victim(store, max_sessions, eviction, &[session_id], store_ctx)
                    .await?
                {
                    drop(gate);
                    self.retire_victim(store, victim, store_ctx).await?;
                    continue;
                }
            }

            self.lock_active().insert(
                session_id.to_string(),
                SessionSlot::Running(ActiveRunState {
                    owner,
                    run_cancel,
                    steer_queue: VecDeque::new(),
                    steer_notify: Arc::new(tokio::sync::Notify::new()),
                    max_steer_queue: max_steer_queue.max(1),
                    unpersisted,
                }),
            );
            return Ok(SessionRunGuard {
                coordinator: Arc::clone(self),
                session_id: session_id.to_string(),
                released: false,
            });
        }
    }

    /// Clear the `unpersisted` flag once the session's first delta has been written to the store.
    pub(crate) fn mark_session_persisted(&self, session_id: &str) {
        if let Some(SessionSlot::Running(state)) = self.lock_active().get_mut(session_id) {
            state.unpersisted = false;
        }
    }

    pub(crate) fn completely_idle(&self) -> bool {
        self.lock_active().is_empty()
    }

    pub(crate) fn slot_state(&self, session_id: &str) -> SessionSlotState {
        match self.lock_active().get(session_id) {
            None => SessionSlotState::Idle,
            Some(SessionSlot::Running(_)) => SessionSlotState::Running,
            Some(SessionSlot::Closing) => SessionSlotState::Settling,
            Some(SessionSlot::Resetting | SessionSlot::ForkTarget) => SessionSlotState::Resetting,
        }
    }

    pub(crate) fn enqueue_steer(
        &self,
        session_id: &str,
        content: Vec<UserContent>,
    ) -> EngineResult<SteerOutcome> {
        let (notify, queued) = {
            let mut active = self.lock_active();
            let Some(SessionSlot::Running(state)) = active.get_mut(session_id) else {
                return Err(EngineError::session_not_found(session_id));
            };
            if state.owner.is_some() {
                return Err(EngineError::session_busy(session_id));
            }
            if state.steer_queue.len() >= state.max_steer_queue {
                return Err(EngineError::queue_full(session_id, state.max_steer_queue));
            }
            state.steer_queue.push_back(content);
            (Arc::clone(&state.steer_notify), state.steer_queue.len())
        };
        notify.notify_one();
        Ok(SteerOutcome {
            accepted: true,
            queued,
        })
    }

    pub(crate) fn steer_notify(&self, session_id: &str) -> Option<Arc<tokio::sync::Notify>> {
        match self.lock_active().get(session_id) {
            Some(SessionSlot::Running(state)) => Some(Arc::clone(&state.steer_notify)),
            _ => None,
        }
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
        self.cancel_matching(session_id, None)
    }

    pub(crate) fn cancel_attempt(&self, owner: &elfin_ir::goal::Owner) -> CancelOutcome {
        self.cancel_matching(&owner.session_id, Some(owner))
    }

    fn cancel_matching(
        &self,
        session_id: &str,
        owner: Option<&elfin_ir::goal::Owner>,
    ) -> CancelOutcome {
        let token = match self.lock_active().get(session_id) {
            Some(SessionSlot::Running(s)) if s.owner.as_ref() == owner => {
                Some(s.run_cancel.clone())
            }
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
                SessionSlot::Closing | SessionSlot::Resetting | SessionSlot::ForkTarget => None,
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

    /// Atomically acquire exclusive maintenance ownership (`SessionSlot::Resetting`) for
    /// `session_id`, guaranteeing mutual exclusion against concurrent `run`, `compact`, `reset`,
    /// `delete`, and `fork` operations (and protecting the session from ephemeral LRU eviction)
    /// until the returned RAII [`SessionMaintenanceGuard`] is dropped.
    ///
    /// For ephemeral stores, `admission_gate` is held only during the check-and-insert handshake
    /// to serialize with [`Self::try_acquire_run`], then released immediately so slow maintenance
    /// I/O or RPC cleanup never blocks unrelated sessions.
    pub(crate) async fn acquire_maintenance_guard(
        self: &Arc<Self>,
        session_id: &str,
        store: &dyn SessionStore,
        store_ctx: &StoreCallCtx,
    ) -> EngineResult<SessionMaintenanceGuard> {
        let [guard] = self
            .reserve_maintenance([session_id], store, store_ctx)
            .await?;
        Ok(SessionMaintenanceGuard { _run_guard: guard })
    }

    async fn reserve_maintenance<const N: usize>(
        self: &Arc<Self>,
        ids: [&str; N],
        store: &dyn SessionStore,
        store_ctx: &StoreCallCtx,
    ) -> EngineResult<[SessionRunGuard; N]> {
        let _gate = if store.is_persistent() {
            None
        } else {
            Some(
                run_store_op("admission_gate", store_ctx, async {
                    Ok(self.admission_gate.lock().await)
                })
                .await?,
            )
        };
        {
            let mut active = self.lock_active();
            for id in ids {
                if active.contains_key(id) {
                    return Err(EngineError::session_busy(id));
                }
            }
            Ok(ids.map(|id| {
                active.insert(id.to_owned(), SessionSlot::Resetting);
                SessionRunGuard {
                    coordinator: Arc::clone(self),
                    session_id: id.to_owned(),
                    released: false,
                }
            }))
        }
    }

    pub(crate) async fn release_resources(&self, id: &str, ctx: &StoreCallCtx) -> EngineResult<()> {
        (self.release)(id.to_owned(), ctx.clone()).await
    }

    async fn retire_victim(
        &self,
        store: &dyn SessionStore,
        victim: SessionRunGuard,
        ctx: &StoreCallCtx,
    ) -> EngineResult<()> {
        self.release_resources(&victim.session_id, ctx).await?;
        if !store.delete_with_ctx(&victim.session_id, ctx).await? {
            return Err(EngineError::session_busy(&victim.session_id));
        }
        self.clear_session_model(&victim.session_id);
        Ok(())
    }

    // Select and reserve under the short admission gate. Retire outside it,
    // then recheck all admission preconditions before publishing a new slot.
    async fn reserve_victim(
        self: &Arc<Self>,
        store: &dyn SessionStore,
        max_sessions: usize,
        eviction: EvictionPolicy,
        extra_protected: &[&str],
        store_ctx: &StoreCallCtx,
    ) -> EngineResult<Option<SessionRunGuard>> {
        let count_total_sessions = || async {
            // Only pending creations reserve capacity beyond the store's IDs. Snapshot
            // them first so a concurrent first commit is counted exactly once by the union.
            let mut ids: HashSet<String> = self
                .lock_active()
                .iter()
                .filter(|(_, slot)| match slot {
                    SessionSlot::Running(state) => state.unpersisted,
                    SessionSlot::ForkTarget => true,
                    SessionSlot::Closing | SessionSlot::Resetting => false,
                })
                .map(|(id, _)| id.clone())
                .collect();
            for id in store.list_sessions_with_ctx(store_ctx).await? {
                ids.insert(id);
            }
            Ok::<usize, EngineError>(ids.len())
        };
        if count_total_sessions().await? < max_sessions {
            return Ok(None);
        }
        let full = || {
            EngineError::resource_exhausted(format!(
                "session capacity reached (max_sessions={max_sessions})"
            ))
        };
        if eviction != EvictionPolicy::LruIdle {
            return Err(full());
        }
        let mut protected: HashSet<String> = self.lock_active().keys().cloned().collect();
        protected.extend(extra_protected.iter().map(|id| id.to_string()));
        let id = run_store_op(
            "idle_candidate",
            store_ctx,
            store.idle_candidate(&protected),
        )
        .await?
        .filter(|id| !protected.contains(id))
        .ok_or_else(full)?;
        self.lock_active()
            .insert(id.clone(), SessionSlot::Resetting);
        Ok(Some(SessionRunGuard {
            coordinator: Arc::clone(self),
            session_id: id,
            released: false,
        }))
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
        let _guards = self
            .reserve_maintenance([source_session_id, target_session_id], store, store_ctx)
            .await?;
        if !store.is_persistent() {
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
            loop {
                let gate = run_store_op("admission_gate", store_ctx, async {
                    Ok(self.admission_gate.lock().await)
                })
                .await?;
                // Both IDs are already protected from eviction by the guards.
                let Some(victim) = self
                    .reserve_victim(store, max_sessions, eviction, &[], store_ctx)
                    .await?
                else {
                    self.lock_active()
                        .insert(target_session_id.to_owned(), SessionSlot::ForkTarget);
                    break;
                };
                drop(gate);
                self.retire_victim(store, victim, store_ctx).await?;
            }
        }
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

/// RAII guard guaranteeing a session's maintenance slot (`SessionSlot::Resetting`) stays held
/// across the entire lifecycle of `compact`, `reset`, and `delete` operations (including both
/// storage I/O and downstream authorization rule cleanup) and is always released on drop.
pub(crate) struct SessionMaintenanceGuard {
    _run_guard: SessionRunGuard,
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
        let coord = Arc::new(SessionCoordinator::new(Arc::new(|_, _| {
            Box::pin(async { Ok(()) })
        })));
        let store = InMemorySessionStore::new();
        let store_ctx = StoreCallCtx::new(CancelToken::new(), None);

        let idle = coord.snapshot("s1", &store, &store_ctx).await.unwrap();
        assert_eq!(idle.slot_state, SessionSlotState::Idle);
        assert!(!idle.is_running);
        assert!(idle.can_accept_run());

        let mut guard = coord
            .try_acquire_run(AcquireRunParams {
                owner: None,
                session_id: "s1",
                may_create: true,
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

    #[tokio::test]
    async fn closing_without_a_commit_does_not_evict_idle_history() {
        let coord = Arc::new(SessionCoordinator::new(Arc::new(|_, _| {
            Box::pin(async { Ok(()) })
        })));
        let store = InMemorySessionStore::new();
        let ctx = StoreCallCtx::default();
        store.append("kept", 0, Default::default()).await.unwrap();
        let admit = |session_id| {
            coord.try_acquire_run(AcquireRunParams {
                owner: None,
                session_id,
                may_create: true,
                run_cancel: CancelToken::new(),
                max_steer_queue: 1,
                store: &store,
                max_sessions: 2,
                max_concurrent_runs: 2,
                eviction: EvictionPolicy::LruIdle,
                store_ctx: &ctx,
            })
        };
        let mut failed = admit("failed").await.unwrap();
        // The terminal observer still owns this slot, but no history was committed.
        coord.begin_closing_and_take_unconsumed(&mut failed);
        let _next = admit("new").await.unwrap();
        assert!(store.contains("kept").await.unwrap());
        assert_eq!(coord.slot_state("failed"), SessionSlotState::Settling);
    }

    #[tokio::test]
    async fn pending_fork_reserves_capacity_without_blocking_other_sessions() {
        use crate::session::{SessionAppend, SessionRecord};
        use corin::core::BoxFuture;
        struct Paused(InMemorySessionStore);
        impl SessionStore for Paused {
            fn load(&self, id: &str) -> BoxFuture<EngineResult<Option<SessionRecord>>> {
                self.0.load(id)
            }
            fn append(
                &self,
                id: &str,
                version: u64,
                delta: SessionAppend,
            ) -> BoxFuture<EngineResult<u64>> {
                self.0.append(id, version, delta)
            }
            fn reset(&self, id: &str) -> BoxFuture<EngineResult<()>> {
                self.0.reset(id)
            }
            fn session_count(&self) -> BoxFuture<EngineResult<usize>> {
                self.0.session_count()
            }
            fn list_sessions_with_ctx(
                &self,
                ctx: &StoreCallCtx,
            ) -> BoxFuture<EngineResult<Vec<String>>> {
                self.0.list_sessions_with_ctx(ctx)
            }
            fn fork_with_ctx(
                &self,
                _: &str,
                _: &str,
                _: Option<usize>,
                _: &StoreCallCtx,
            ) -> BoxFuture<EngineResult<SessionForkResponse>> {
                Box::pin(std::future::pending())
            }
        }
        let coord = Arc::new(SessionCoordinator::new(Arc::new(|_, _| {
            Box::pin(async { Ok(()) })
        })));
        let ctx = StoreCallCtx::default();
        let store = Paused(InMemorySessionStore::new());
        store.append("src", 0, Default::default()).await.unwrap();
        let mut fork = Box::pin(coord.fork_if_idle(ForkSessionParams {
            source_session_id: "src",
            target_session_id: "dst",
            up_to_message_count: None,
            store: &store,
            max_sessions: 3,
            eviction: EvictionPolicy::LruIdle,
            store_ctx: &ctx,
        }));
        use std::future::Future;
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(fork.as_mut().poll(&mut cx).is_pending());
        for id in ["src", "dst"] {
            assert_eq!(coord.slot_state(id), SessionSlotState::Resetting);
        }
        assert!(coord.admission_gate.try_lock().is_ok());
        let admit = |session_id| {
            coord.try_acquire_run(AcquireRunParams {
                owner: None,
                session_id,
                may_create: true,
                run_cancel: CancelToken::new(),
                max_steer_queue: 1,
                store: &store,
                max_sessions: 3,
                max_concurrent_runs: 3,
                eviction: EvictionPolicy::LruIdle,
                store_ctx: &ctx,
            })
        };
        let _run = admit("other").await.unwrap();
        assert!(admit("extra").await.is_err());
        drop(fork);
        for id in ["src", "dst"] {
            assert_eq!(coord.slot_state(id), SessionSlotState::Idle);
        }
        let _next = admit("extra").await.unwrap();
    }

    #[tokio::test]
    async fn failed_lru_cleanup_preserves_history_and_releases_reservation() {
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls = count.clone();
        let coord = Arc::new(SessionCoordinator::new(Arc::new(move |id, _| {
            assert_eq!(id, "old");
            let first = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
            Box::pin(async move {
                if first {
                    Err(EngineError::protocol("cleanup failed"))
                } else {
                    Ok(())
                }
            })
        })));
        let store = InMemorySessionStore::new();
        let ctx = StoreCallCtx::default();
        store.append("old", 0, Default::default()).await.unwrap();
        let admit = || {
            coord.try_acquire_run(AcquireRunParams {
                owner: None,
                session_id: "new",
                may_create: true,
                run_cancel: CancelToken::new(),
                max_steer_queue: 1,
                store: &store,
                max_sessions: 1,
                max_concurrent_runs: 1,
                eviction: EvictionPolicy::LruIdle,
                store_ctx: &ctx,
            })
        };
        assert!(admit().await.is_err());
        assert!(store.contains("old").await.unwrap());
        let _run = admit().await.unwrap();
        assert!(!store.contains("old").await.unwrap());
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[test]
    fn model_caches_stay_bounded_at_4096_entries() {
        let coord = SessionCoordinator::new(Arc::new(|_, _| Box::pin(async { Ok(()) })));
        for i in 0..(MAX_CACHED_SESSION_ENTRIES + 256) {
            let sid = format!("sess-{i}");
            coord.record_session_model(&sid, "m1");
            coord.record_active_model_key(&sid, Some("m1"), "p:m1");
        }
        assert_eq!(coord.last_models.lock().len(), MAX_CACHED_SESSION_ENTRIES);
        assert_eq!(
            coord.last_active_model_keys.lock().len(),
            MAX_CACHED_SESSION_ENTRIES
        );
        // Updating an already-cached session must not evict another entry or exceed the cap.
        let latest = format!("sess-{}", MAX_CACHED_SESSION_ENTRIES + 255);
        coord.record_session_model(&latest, "m2");
        coord.record_active_model_key(&latest, Some("m2"), "p:m2");
        assert_eq!(coord.last_models.lock().len(), MAX_CACHED_SESSION_ENTRIES);
        assert_eq!(
            coord.last_active_model_keys.lock().len(),
            MAX_CACHED_SESSION_ENTRIES
        );
        assert_eq!(coord.last_session_model(&latest).as_deref(), Some("m2"));
        assert_eq!(
            coord
                .cached_active_model_key(&latest, Some("m2"))
                .as_deref(),
            Some("p:m2")
        );
    }
}
