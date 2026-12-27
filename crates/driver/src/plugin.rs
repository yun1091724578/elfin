use crate::{
    api::*,
    domain::{Control, Goal, GoalState, Key, Stop},
    flow,
    runtime::{fault, fresh_id, invalid, owner, same, Calls, Service, Slot},
};
use corin::core::{
    BoxFuture, CallContext, Config, Ctx, ErrorPayload, Inject, ManagedTypedStreamSink, Plugin,
    TypedStreamSink,
};
use elfin_ir::{
    goal::{Change, StopIntent, ENGINE_CONTROL_KEY, SERVICE_KEY},
    SessionLoadRequest,
};
use std::{sync::Arc, time::Duration};

/// No implicit host or checker. The capability must be mounted explicitly.
pub struct DriverPlugin {
    host: Arc<dyn DriverHost>,
}
impl DriverPlugin {
    pub fn new(host: Arc<dyn DriverHost>) -> Self {
        Self { host }
    }
}
impl Plugin for DriverPlugin {
    fn name(&self) -> &str {
        "elfin-driver"
    }
    fn inject(&self) -> Inject {
        Inject::of(&[ENGINE_CONTROL_KEY, SERVICE_KEY])
    }
    fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<corin::core::Result<()>> {
        let host = self.host.clone();
        Box::pin(async move {
            DriverContractService::provide(
                &ctx,
                Arc::new(Service {
                    ctx: ctx.clone(),
                    host,
                    slot: Slot::default(),
                }),
            )?;
            Ok(())
        })
    }
}

type Reply<T> = crate::runtime::Result<T>;
impl Calls {
    async fn get(&self, req: SessionLoadRequest) -> Reply<View> {
        let view = self.load(&req.session_id).await?;
        if let Some(record) = view.goal {
            let g = Goal::try_from(record).map_err(invalid)?;
            Ok(self.view(&g, view.version))
        } else {
            Ok(View {
                goal: None,
                instance: view.instance,
                version: view.version,
                drive_id: None,
            })
        }
    }
    fn idle(&self, id: &str) -> Reply<()> {
        if self.service.slot.current().is_some() || !self.service.host.quiescent(id) {
            return Err(fault("busy"));
        }
        Ok(())
    }
    async fn create(&self, req: Create) -> Reply<View> {
        let _guard = self.service.slot.maintenance()?;
        self.idle(&req.session_id)?;
        if self
            .service
            .host
            .limits(&req.session_id, &req.definition)
            .is_none()
        {
            return Err(fault("binding_invalid"));
        }
        let view = self.load(&req.session_id).await?;
        if view.instance != req.instance || view.version != req.version {
            return Err(fault("conflict"));
        }
        let old = view.goal.map(Goal::try_from).transpose().map_err(invalid)?;
        let (next, change) = match (&old, req.replace) {
            (None, None) => (
                Goal::create(
                    req.session_id,
                    req.instance,
                    fresh_id(),
                    req.version,
                    req.definition,
                )
                .map_err(invalid)?,
                Change::Create,
            ),
            (Some(g), Some(k)) => (
                g.replace(&k, req.version, fresh_id(), req.definition, true)
                    .map_err(invalid)?,
                Change::Replace,
            ),
            _ => return Err(fault("conflict")),
        };
        self.history(next.key(), req.version).await?;
        self.idle(&next.key().session_id)?;
        self.save_manual(old.as_ref(), &next, change).await
    }

    fn selected(&self, req: &StopRequest) -> Reply<Option<u128>> {
        match (self.service.slot.current(), &req.expected_drive_id) {
            (None, None) => Ok(None),
            (Some(a), Some(id))
                if a.id.to_string() == *id
                    && same(&a.key, &req.key)
                    && req.key.revision > a.key.revision =>
            {
                Ok(Some(a.id))
            }
            _ => Err(fault("stale_drive")),
        }
    }
    async fn control(&self, req: StopRequest) -> Reply<View> {
        let selected = self.selected(&req)?;
        let mut last = None;
        for _ in 0..4 {
            self.selected(&req)?;
            let (g, v) = self.read(&req.key).await?;
            let active = self.selected(&req)?;
            if g.key().revision < req.key.revision || (selected.is_none() && *g.key() != req.key) {
                return Err(fault("stale_revision"));
            }
            let next = g
                .control(
                    g.key(),
                    Control {
                        selected,
                        active,
                        action: req.action,
                    },
                )
                .map_err(invalid)?;
            if next != g {
                let change = Change::Stop(match req.action {
                    Stop::Cancel => StopIntent::Cancel,
                    Stop::Pause => StopIntent::Pause,
                });
                self.selected(&req)?;
                if let Err(e) = self.save(Some(&g), &next, change).await {
                    let (after, version) = self.read(&req.key).await?;
                    if after == next {
                        return self.acknowledge(&req, next, version).await;
                    }
                    if selected.is_none() || after.key() == g.key() {
                        return Err(e);
                    }
                    last = Some(e);
                    continue;
                }
            }
            return self.acknowledge(&req, next, v).await;
        }
        Err(last.unwrap_or_else(|| fault("stop_conflict")))
    }
    async fn acknowledge(&self, req: &StopRequest, g: Goal, v: u64) -> Reply<View> {
        if req.action == Stop::Cancel && g.stop() == Some(Stop::Cancel) {
            if let Some(a) = self.service.slot.current() {
                if req.expected_drive_id == Some(a.id.to_string()) && same(g.key(), &a.key) {
                    a.check.cancel();
                    if let Some(p) = g.pending() {
                        // Only signals the Run. Its original stream remains the sole receipt.
                        let _ = self
                            .engine(Duration::from_millis(250))
                            .cancel_attempt(owner(&g, p.attempt))
                            .await;
                    }
                }
            }
        }
        Ok(self.view(&g, v))
    }

    async fn blocked(&self, key: &Key, confirmed: bool, attempt: u64, version: u64) -> Reply<Goal> {
        if !confirmed {
            return Err(fault("confirmation_required"));
        }
        self.idle(&key.session_id)?;
        let (g, v) = self.read(key).await?;
        if key != g.key() || v != version || g.pending().is_none_or(|p| p.attempt != attempt) {
            return Err(fault("conflict"));
        }
        if matches!(g.state(), GoalState::InFlight { .. }) {
            let blocked = g.block(key, attempt, None).map_err(invalid)?;
            self.save(Some(&g), &blocked, Change::Block { attempt })
                .await?;
            // The caller selected the orphan, not a newly revised record.
            return Err(fault("orphan_blocked_refresh_required"));
        }
        Ok(g)
    }
    async fn reconcile(&self, req: Reconcile) -> Reply<View> {
        let _guard = self.service.slot.maintenance()?;
        let proof = req.verification;
        if !req.confirmed {
            return Err(fault("confirmation_required"));
        }
        let (saved, version) = self.read(&req.key).await?;
        if saved.pending().is_none() {
            // Only the exact pre-reconcile key and receipt may be read back.
            saved.reconcile(&req.key, proof).map_err(invalid)?;
            return Ok(self.view(&saved, version));
        }
        let g = self
            .blocked(&req.key, req.confirmed, proof.attempt, proof.version)
            .await?;
        self.history(&req.key, proof.version).await?;
        self.idle(&req.key.session_id)?;
        let next = g.reconcile(&req.key, proof).map_err(invalid)?;
        self.save_manual(
            Some(&g),
            &next,
            Change::Reconcile {
                attempt: proof.attempt,
            },
        )
        .await
    }
    async fn save_manual(&self, old: Option<&Goal>, next: &Goal, change: Change) -> Reply<View> {
        match self.save(old, next, change).await {
            Ok(()) => Ok(self.view(next, next.expected_version())),
            Err(e) => {
                let (saved, v) = self.read(next.key()).await.map_err(|_| e.clone())?;
                if saved != *next {
                    return Err(e);
                }
                Ok(self.view(&saved, v))
            }
        }
    }
    async fn abandon(&self, req: Abandon) -> Reply<View> {
        let _guard = self.service.slot.maintenance()?;
        let g = self
            .blocked(&req.key, req.confirmed, req.attempt, req.version)
            .await?;
        let next = g
            .abandon(&req.key, req.attempt, req.version, true, req.reason)
            .map_err(invalid)?;
        self.save_manual(
            Some(&g),
            &next,
            Change::Abandon {
                attempt: req.attempt,
            },
        )
        .await
    }
}

#[corin::service_impl]
impl DriverContract for Service {
    async fn get(&self, ctx: CallContext, req: SessionLoadRequest) -> Result<View, ErrorPayload> {
        self.calls(ctx, "get")
            .map_err(|e| *e)?
            .get(req)
            .await
            .map_err(|e| *e)
    }
    async fn create(&self, ctx: CallContext, req: Create) -> Result<View, ErrorPayload> {
        self.calls(ctx, "create")
            .map_err(|e| *e)?
            .create(req)
            .await
            .map_err(|e| *e)
    }
    async fn control(&self, ctx: CallContext, req: StopRequest) -> Result<View, ErrorPayload> {
        self.calls(ctx, "control")
            .map_err(|e| *e)?
            .control(req)
            .await
            .map_err(|e| *e)
    }
    async fn reconcile(&self, ctx: CallContext, req: Reconcile) -> Result<View, ErrorPayload> {
        self.calls(ctx, "reconcile")
            .map_err(|e| *e)?
            .reconcile(req)
            .await
            .map_err(|e| *e)
    }
    async fn abandon(&self, ctx: CallContext, req: Abandon) -> Result<View, ErrorPayload> {
        self.calls(ctx, "abandon")
            .map_err(|e| *e)?
            .abandon(req)
            .await
            .map_err(|e| *e)
    }
    async fn drive_stream(
        &self,
        ctx: CallContext,
        req: Start,
        sink: TypedStreamSink<DriverEvent>,
    ) -> Result<(), ErrorPayload> {
        let opened = self
            .calls(ctx, "drive_stream")
            .and_then(|calls| Ok((calls, self.slot.acquire(&req.key)?)));
        let (calls, lease) = match opened {
            Ok(pair) => pair,
            Err(e) => {
                sink.fail_error_payload(*e.clone());
                return Err(*e);
            }
        };
        let cancel = calls.parent.cancel().clone();
        let result = self.ctx.spawn_scoped(move |scope| {
            producer(sink, scope, cancel, async move |sink| {
                flow::drive(calls, lease, req, sink).await
            })
        });
        result.map(|_| ()).map_err(|_| *fault("unloaded"))
    }
}

// Construct both the managed sink and captured lease before the first poll.
fn producer<F>(
    sink: TypedStreamSink<DriverEvent>,
    scope: corin::core::CancelToken,
    cancel: corin::core::CancelToken,
    start: F,
) -> impl std::future::Future<Output = ()>
where
    F: AsyncFnOnce(&ManagedTypedStreamSink<DriverEvent>) -> Reply<()>,
{
    let guard = sink.into_managed(*fault("producer_dropped"));
    async move {
        tokio::select! {biased;
            _=scope.cancelled()=>{},
            _=cancel.cancelled()=>{},
            result=start(&guard)=>{
                match result{
                    Ok(())=>{guard.close();},
                    Err(e)=>{guard.fail_after_drain_payload(*e);}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use corin::core::CancelToken;
    #[tokio::test]
    async fn unpolled_producer_releases_the_lease_and_fails_the_stream() {
        let slot = Slot::default();
        let key = Key {
            session_id: "s".into(),
            instance: 1,
            goal_id: 2,
            revision: 1,
        };
        let lease = slot.acquire(&key).unwrap();
        let (sink, mut stream) = TypedStreamSink::new(1);
        let fut = producer(
            sink,
            CancelToken::new(),
            CancelToken::new(),
            async move |_| {
                drop(lease);
                panic!("unexpected dispatch")
            },
        );
        assert!(slot.current().is_some());
        drop(fut);
        assert!(slot.current().is_none());
        let err = stream.next().await.unwrap_err();
        assert_eq!(
            corin::core::to_error_payload(err.as_ref()).code,
            "driver.producer_dropped"
        );
    }
}
