use super::types::{run_store_op, SessionStore, StoreCallCtx};
use crate::error::{preserve_remote_error, EngineError, EngineErrorKind, EngineResult};
use corin::core::sync::RwLock;
use corin::core::{BoxFuture, CallOptions, Ctx, ErrorPayload};
use elfin_ir::{
    Message, SessionAppend, SessionAppendRequest, SessionContainsRequest, SessionDeleteRequest,
    SessionEvictIdleRequest, SessionForkRequest, SessionForkResponse, SessionLoadRequest,
    SessionRecord, SessionRepairRequest, SessionRepairResponse, SessionResetRequest,
    SESSION_SERVICE_KEY,
};
use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

pub(crate) fn resolve_session_store(
    ctx: &Ctx,
    config: &crate::config::EnginePluginConfig,
) -> EngineResult<Arc<dyn SessionStore>> {
    use crate::config::SessionBackendMode;
    let required = config.require_session_service
        || config.session_backend == SessionBackendMode::CorinService;
    if required || config.session_backend == SessionBackendMode::Auto {
        if ctx.get(SESSION_SERVICE_KEY).is_some() {
            return Ok(Arc::new(CorinSessionStore::new(ctx.clone())));
        }
        if required {
            return Err(EngineError::config(
                "session_backend=corin_service (or require_session_service=true), but Corin `session@1` service is not mounted (fail-closed)",
            ));
        }
    }
    Ok(Arc::new(InMemorySessionStore::new()))
}

struct StoredSession {
    instance: u64,
    last_write_seq: u64,
    version: u64,
    system_prompt: Option<String>,
    messages: Vec<Message>,
    compaction: Option<elfin_ir::CompactionCheckpoint>,
    usage_checkpoint: Option<elfin_ir::UsageCheckpoint>,
    recovery: elfin_ir::SessionRecoveryState,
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

fn idle_victim(
    map: &BTreeMap<String, StoredSession>,
    protected: &HashSet<String>,
) -> Option<String> {
    map.iter()
        .filter(|(id, _)| !protected.contains(*id))
        .min_by_key(|(_, entry)| entry.last_access_seq.load(Ordering::Relaxed))
        .map(|(id, _)| id.clone())
}

impl SessionStore for InMemorySessionStore {
    fn load(&self, session_id: &str) -> BoxFuture<EngineResult<Option<SessionRecord>>> {
        let sessions = Arc::clone(&self.sessions);
        let access_seq = Arc::clone(&self.access_seq);
        let session_id = session_id.to_string();
        Box::pin(async move {
            let map = sessions.read();
            let rec = map.get(&session_id).map(|entry| {
                entry
                    .last_access_seq
                    .store(Self::next_access_seq(&access_seq), Ordering::Relaxed);
                SessionRecord {
                    instance: Some(entry.instance),
                    version: entry.version,
                    system_prompt: entry.system_prompt.clone(),
                    messages: entry.messages.clone(),
                    compaction: entry.compaction.clone(),
                    usage_checkpoint: entry.usage_checkpoint.clone(),
                    recovery: entry.recovery.clone(),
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
            let mut map = sessions.write();
            let seq = Self::next_access_seq(&access_seq);
            match map.get_mut(&session_id) {
                Some(entry) => {
                    if entry.version != expected_version
                        || delta.instance.is_some_and(|id| id != entry.instance)
                    {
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
                        if let Some(usage_checkpoint) = delta.set_usage_checkpoint {
                            entry.usage_checkpoint = usage_checkpoint;
                        }
                        if let Some(recovery) = delta.set_recovery {
                            entry.recovery = recovery;
                        }
                        if !delta.messages.is_empty() {
                            entry.last_write_seq = seq;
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
                        let usage_checkpoint = delta.set_usage_checkpoint.flatten();
                        let recovery = delta.set_recovery.unwrap_or_default();
                        map.insert(
                            session_id,
                            StoredSession {
                                instance: delta
                                    .instance
                                    .unwrap_or_else(SessionRecord::new_instance),
                                last_write_seq: seq,
                                version: 1,
                                system_prompt,
                                messages: delta.messages,
                                compaction,
                                usage_checkpoint,
                                recovery,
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
            sessions.write().remove(&session_id);
            Ok(())
        })
    }

    fn session_count(&self) -> BoxFuture<EngineResult<usize>> {
        let sessions = Arc::clone(&self.sessions);
        Box::pin(async move { Ok(sessions.read().len()) })
    }

    fn contains(&self, session_id: &str) -> BoxFuture<EngineResult<bool>> {
        let sessions = Arc::clone(&self.sessions);
        let session_id = session_id.to_string();
        Box::pin(async move { Ok(sessions.read().contains_key(&session_id)) })
    }

    fn idle_candidate(
        &self,
        protected_ids: &HashSet<String>,
    ) -> BoxFuture<EngineResult<Option<String>>> {
        let sessions = Arc::clone(&self.sessions);
        let protected = protected_ids.clone();
        Box::pin(async move {
            let map = sessions.read();
            Ok(idle_victim(&map, &protected))
        })
    }

    fn evict_idle(&self, protected_ids: &HashSet<String>) -> BoxFuture<EngineResult<bool>> {
        let sessions = Arc::clone(&self.sessions);
        let protected = protected_ids.clone();
        Box::pin(async move {
            let mut map = sessions.write();
            Ok(idle_victim(&map, &protected).is_some_and(|id| map.remove(&id).is_some()))
        })
    }

    fn list_sessions_with_ctx(&self, ctx: &StoreCallCtx) -> BoxFuture<EngineResult<Vec<String>>> {
        let future = self.directory_with_ctx(ctx);
        Box::pin(async move { Ok(future.await?.session_ids) })
    }

    fn directory_with_ctx(
        &self,
        call_ctx: &StoreCallCtx,
    ) -> BoxFuture<EngineResult<elfin_ir::SessionListResponse>> {
        if call_ctx.cancel.is_cancelled() {
            return Box::pin(async {
                Err(EngineError::cancelled(
                    "session store operation `list` cancelled",
                ))
            });
        }
        let sessions = Arc::clone(&self.sessions);
        Box::pin(async move {
            let map = sessions.read();
            let latest = map
                .iter()
                .max_by_key(|(_, entry)| entry.last_write_seq)
                .map(|(id, _)| id.clone());
            let mut ranked: Vec<(u64, elfin_ir::SessionSummary)> = map
                .iter()
                .map(|(id, entry)| {
                    let updated_at_ms = entry
                        .messages
                        .last()
                        .map(|m| match m {
                            elfin_ir::Message::User { timestamp, .. } => *timestamp,
                            elfin_ir::Message::Assistant(a) => a.timestamp,
                            elfin_ir::Message::ToolResult(t) => t.timestamp,
                        })
                        .unwrap_or(0);
                    (
                        entry.last_write_seq,
                        elfin_ir::SessionSummary {
                            session_id: id.clone(),
                            updated_at_ms,
                            message_count: entry.messages.len(),
                            preview: elfin_ir::extract_session_preview(&entry.messages, 72),
                        },
                    )
                })
                .collect();
            ranked.sort_by(|a, b| {
                b.0.cmp(&a.0)
                    .then_with(|| a.1.session_id.cmp(&b.1.session_id))
            });
            let summaries = ranked.into_iter().map(|(_, s)| s).collect();
            Ok(elfin_ir::SessionListResponse {
                session_ids: map.keys().cloned().collect(),
                latest,
                summaries,
            })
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
            let mut map = sessions.write();
            if map.contains_key(&target_id) {
                return Err(EngineError::new(
                    EngineErrorKind::SessionBusy,
                    format!("target session `{target_id}` already exists"),
                ));
            }
            let (system_prompt, mut messages, src_compaction, src_recovery) = {
                let src = map.get(&src_id).ok_or_else(|| {
                    EngineError::bad_request(format!("source session `{src_id}` does not exist"))
                })?;
                (
                    src.system_prompt.clone(),
                    src.messages.clone(),
                    src.compaction.clone(),
                    src.recovery.clone(),
                )
            };
            if let Some(limit) = up_to_message_count {
                messages.truncate(limit);
                elfin_ir::validate_safe_session_prefix(&messages)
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
                    instance: SessionRecord::new_instance(),
                    last_write_seq: seq,
                    version: 1,
                    system_prompt,
                    messages,
                    compaction,
                    usage_checkpoint: None,
                    recovery: src_recovery,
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

/// Fail-closed [`SessionStore`] adapter delegating every operation to Corin `"session@1"` via
/// [`elfin_contracts::SessionContractClient`] (zero silent fallback to in-memory storage).
#[derive(Clone)]
pub struct CorinSessionStore {
    has_control: bool,
    ctx: Ctx,
}

impl CorinSessionStore {
    pub fn new(ctx: Ctx) -> Self {
        Self {
            has_control: ctx.get(elfin_ir::goal::SERVICE_KEY).is_some(),
            ctx,
        }
    }

    async fn call_session_client<T, F, Fut>(
        &self,
        method: &'static str,
        call_ctx: &StoreCallCtx,
        op: F,
    ) -> EngineResult<T>
    where
        F: FnOnce(elfin_contracts::SessionContractClient) -> Fut,
        Fut: std::future::Future<Output = corin::core::Result<T>>,
    {
        if self.ctx.get(SESSION_SERVICE_KEY).is_none() {
            return Err(EngineError::lifecycle_unavailable(format!(
                "session@1 service is not available for `{method}` (fail-closed)"
            )));
        }
        let client = elfin_contracts::SessionContractClient::new(&self.ctx)
            .with_options(CallOptions::new().with_cancel(call_ctx.cancel.clone()));
        let call_fut = async move {
            op(client)
                .await
                .map_err(|err| classify_session_call_error(method, &err))
        };
        run_store_op(method, call_ctx, call_fut).await
    }
}

pub(crate) fn classify_session_call_error(method: &str, err: &corin::core::Error) -> EngineError {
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
            return preserve_remote_error(EngineError::new(kind, payload.error.clone()), payload);
        }
        current = node.source();
    }
    EngineError::lifecycle_unavailable(format!("session@1::{method} failed: {err}"))
}

impl SessionStore for CorinSessionStore {
    fn supports_control(&self) -> bool {
        self.has_control && self.ctx.get(elfin_ir::goal::SERVICE_KEY).is_some()
    }
    fn check_ordinary(&self, id: &str, ctx: &StoreCallCtx) -> BoxFuture<EngineResult<()>> {
        // Preserve old session@1-only backends. Never silently downgrade a
        // mounted Session when its restricted service becomes unavailable.
        if !self.has_control && self.ctx.get(elfin_ir::goal::SERVICE_KEY).is_none() {
            return Box::pin(async { Ok(()) });
        }
        let req = SessionLoadRequest {
            session_id: id.to_owned(),
        };
        let ctx = ctx.clone();
        let client = elfin_contracts::SessionControlClient::new(&self.ctx)
            .with_options(CallOptions::new().with_cancel(ctx.cancel.clone()));
        Box::pin(async move {
            run_store_op("ordinary", &ctx, async move {
                if client
                    .ordinary(req)
                    .await
                    .map_err(|e| classify_session_call_error("ordinary", &e))?
                {
                    Ok(())
                } else {
                    Err(EngineError::lifecycle_unavailable(
                        "ordinary session access refused",
                    ))
                }
            })
            .await
        })
    }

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
            this.call_session_client(
                "load",
                &ctx,
                move |client| async move { client.load(req).await },
            )
            .await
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
            let resp = this
                .call_session_client("append", &ctx, move |client| async move {
                    client.append(req).await
                })
                .await?;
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
            let _ = this
                .call_session_client("reset", &ctx, move |client| async move {
                    client.reset(req).await
                })
                .await?;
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
            let resp = this
                .call_session_client("count", &ctx, |client| async move { client.count().await })
                .await?;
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
            let resp = this
                .call_session_client("contains", &ctx, move |client| async move {
                    client.contains(req).await
                })
                .await?;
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
            let resp = this
                .call_session_client("evict_idle", &ctx, move |client| async move {
                    client.evict_idle(req).await
                })
                .await?;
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
            this.call_session_client("repair", &ctx, move |client| async move {
                client.repair(req).await
            })
            .await
        })
    }

    fn list_sessions_with_ctx(&self, ctx: &StoreCallCtx) -> BoxFuture<EngineResult<Vec<String>>> {
        let future = self.directory_with_ctx(ctx);
        Box::pin(async move { Ok(future.await?.session_ids) })
    }

    fn directory_with_ctx(
        &self,
        call_ctx: &StoreCallCtx,
    ) -> BoxFuture<EngineResult<elfin_ir::SessionListResponse>> {
        let this = self.clone();
        let ctx = call_ctx.clone();
        Box::pin(async move {
            let resp = this
                .call_session_client("list", &ctx, |client| async move { client.list().await })
                .await?;
            Ok(resp)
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
            let resp = this
                .call_session_client("delete", &ctx, move |client| async move {
                    client.delete(req).await
                })
                .await?;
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
            this.call_session_client(
                "fork",
                &ctx,
                move |client| async move { client.fork(req).await },
            )
            .await
        })
    }
}
