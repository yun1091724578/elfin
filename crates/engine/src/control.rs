//! Restricted sibling of engine@1. Only the existing loop owns execution.
use crate::error::{EngineError, EngineErrorExt, EngineResult};
use crate::run::ControlledJournal;
use crate::session::classify_session_call_error;
use crate::session::{SessionCoordinator, SessionStore, StoreCallCtx};
use crate::stream_bridge::EngineEventStream;
use corin::core::{CallContext, CancelToken, Ctx, ErrorPayload};
use corin::core::{ManagedStreamSink, PushOutcome};
use elfin_contracts::SessionControlClient;
use elfin_ir::goal::*;
use elfin_ir::RunRequest;
use std::time::Duration;
use tokio::sync::oneshot;

pub(super) struct Opening {
    pub owner: Owner,
    pub version: u64,
    pub ctx: CallContext,
    pub evidence: oneshot::Sender<RunEvidence>,
}

pub(super) fn authorize(ctx: &CallContext, host: bool) -> Result<(), Box<ErrorPayload>> {
    let caller = ctx.caller();
    if (host && caller.is_root) || (!host && !caller.is_root && caller.plugin == "elfin-driver") {
        return Ok(());
    }
    Err(Box::new(
        ErrorPayload::new("restricted Engine operation")
            .with_code("engine.forbidden")
            .with_category("permission")
            .with_certainty("not_executed")
            .with_retry("never"),
    ))
}

pub(super) struct Access<'a> {
    pub ctx: &'a Ctx,
    pub lifecycle_cancel: &'a CancelToken,
    pub coordinator: &'a std::sync::Arc<SessionCoordinator>,
    pub store: &'a dyn SessionStore,
    pub timeout: Duration,
}
impl Access<'_> {
    fn control_client(
        &self,
        ctx: &CallContext,
        timeout: Duration,
    ) -> EngineResult<SessionControlClient> {
        if !self.store.supports_control() || self.lifecycle_cancel.is_cancelled() {
            return Err(EngineError::lifecycle_unavailable(
                "paired Session control unavailable",
            ));
        }
        let cancel = CancelToken::link_all([ctx.cancel(), self.lifecycle_cancel]);
        Ok(SessionControlClient::new(self.ctx).with_options(
            ctx.child_options()
                .with_timeout(timeout)
                .with_cancel(cancel),
        ))
    }

    pub(super) async fn admit_run(
        &self,
        req: &mut RunRequest,
        opening: Opening,
        defaults: elfin_ir::TurnBudget,
    ) -> EngineResult<Result<ControlledJournal, AdmissionRefusal>> {
        let Opening {
            owner,
            version,
            ctx,
            evidence,
        } = opening;
        let target = ControlledRead {
            session_id: owner.session_id.clone(),
            instance: owner.instance,
            goal_id: Some(owner.goal_id.clone()),
            version,
            attempt: Some(owner.attempt),
        };
        let admission = self
            .control_client(&ctx, self.timeout)?
            .controlled_read(target)
            .await
            .map_err(|e| classify_session_call_error("controlled_read", &e))?;
        let (snapshot, synthetic) = match admission {
            Admission::Refused(reason) => return Ok(Err(reason)),
            Admission::Accepted {
                snapshot,
                initial_input_committed,
                initial_input_sha256,
                reserved,
                effects_verified,
            } => {
                if snapshot.instance != Some(owner.instance)
                    || snapshot.version != version
                    || !crate::run::paired(&snapshot.messages)
                {
                    return Ok(Err(AdmissionRefusal::HistoryInvalid));
                }
                if !effects_verified {
                    return Ok(Err(AdmissionRefusal::EffectsUnverified));
                }
                if !initial_input_committed {
                    let [elfin_ir::UserContent::Text { text }] = req.input.as_slice() else {
                        return Ok(Err(AdmissionRefusal::InputMismatch));
                    };
                    if text.len() > 16384
                        || text.trim().is_empty()
                        || initial_input_sha256.as_ref()
                            != Some(&elfin_fs::sha256_bytes_hex(text.as_bytes()))
                    {
                        return Ok(Err(AdmissionRefusal::InputMismatch));
                    }
                }
                let Some(caps) = reserved else {
                    return Ok(Err(AdmissionRefusal::BudgetUnavailable));
                };
                let budget = effective_budget(
                    defaults,
                    req.budget.unwrap_or_default(),
                    caps,
                    ctx.deadline_ms(),
                );
                if budget.validate().is_err() {
                    return Ok(Err(AdmissionRefusal::BudgetUnavailable));
                }
                req.budget = Some(budget);
                (snapshot, initial_input_committed)
            }
        };
        if synthetic != req.input.is_empty() || synthetic != req.resume {
            return Ok(Err(AdmissionRefusal::InputMismatch));
        }
        Ok(Ok(ControlledJournal::new(
            owner,
            ctx,
            self.ctx.clone(),
            *snapshot,
            synthetic,
            evidence,
        )))
    }
    pub(super) async fn check_history(
        &self,
        ctx: CallContext,
        mut req: ControlledRead,
    ) -> Result<HistoryCheck, Box<ErrorPayload>> {
        authorize(&ctx, false)?;
        req.attempt = None;
        req.goal_id = None;
        let client = self
            .control_client(&ctx, self.timeout)
            .map_err(|e| e.to_abi_error_payload())?;
        match client.controlled_read(req).await.map_err(|e| {
            classify_session_call_error("controlled_read", &e).to_abi_error_payload()
        })? {
            Admission::Refused(r) => Ok(HistoryCheck::Refused(r)),
            Admission::Accepted {
                snapshot,
                effects_verified,
                ..
            } => Ok(HistoryCheck::Checked {
                instance: snapshot.instance.ok_or_else(|| {
                    EngineError::protocol("missing instance").to_abi_error_payload()
                })?,
                version: snapshot.version,
                paired: crate::run::paired(&snapshot.messages),
                effects_verified,
            }),
        }
    }
    pub(super) async fn confirm_effect(
        &self,
        ctx: CallContext,
        req: ConfirmEffect,
    ) -> Result<elfin_ir::SessionAppendResponse, Box<ErrorPayload>> {
        authorize(&ctx, true)?;
        if req.evidence.trim().is_empty()
            || req.evidence.len() > 4096
            || req.id.tool_call_id.trim().is_empty()
        {
            return Err(EngineError::bad_request("invalid operator evidence")
                .to_abi_error_payload()
                .into());
        }
        let store_ctx = StoreCallCtx::new(
            CancelToken::link_all([ctx.cancel(), self.lifecycle_cancel]),
            Some(self.timeout),
        );
        let _guard = self
            .coordinator
            .acquire_maintenance_guard(&req.target.session_id, self.store, &store_ctx)
            .await
            .map_err(|e| e.to_abi_error_payload())?;
        let client = self
            .control_client(&ctx, self.timeout)
            .map_err(|e| e.to_abi_error_payload())?;
        client.confirm_effect(req).await.map_err(|e| {
            classify_session_call_error("confirm_effect", &e)
                .to_abi_error_payload()
                .into()
        })
    }
}
async fn send(sink: &ManagedStreamSink, event: ControlledEvent) -> bool {
    match serde_json::to_value(event) {
        Ok(v) => sink.send(v).await == PushOutcome::Sent,
        Err(_) => false,
    }
}

pub(super) async fn forward(
    opened: Result<EngineEventStream, AdmissionRefusal>,
    owner: Owner,
    rx: oneshot::Receiver<RunEvidence>,
    sink: ManagedStreamSink,
) {
    let mut stream = match opened {
        Ok(stream) => stream,
        Err(reason) => {
            if send(&sink, ControlledEvent::Refused { owner, reason }).await {
                sink.close();
            }
            return;
        }
    };
    while let Some(event) = stream.next().await {
        if event.is_terminal() {
            if let Ok(evidence) = rx.await {
                if send(
                    &sink,
                    ControlledEvent::Terminal {
                        event: Box::new(event),
                        evidence,
                    },
                )
                .await
                {
                    sink.close();
                }
                return;
            }
            break;
        }
        if !send(&sink, ControlledEvent::Event(Box::new(event))).await {
            return;
        }
    }
    sink.fail_after_drain_payload(
        EngineError::protocol("controlled run lost its terminal or evidence")
            .to_abi_error_payload(),
    );
}

fn effective_budget(
    defaults: elfin_ir::TurnBudget,
    user: elfin_ir::TurnBudget,
    caps: ReservedLimits,
    deadline: Option<u64>,
) -> elfin_ir::TurnBudget {
    elfin_ir::TurnBudget {
        max_turns: [defaults.max_turns, user.max_turns, caps.turns]
            .into_iter()
            .flatten()
            .min(),
        max_tool_calls: [defaults.max_tool_calls, user.max_tool_calls, caps.tools]
            .into_iter()
            .flatten()
            .min(),
        max_wall_time_ms: [
            defaults.max_wall_time_ms,
            user.max_wall_time_ms,
            caps.active_ms,
            deadline,
        ]
        .into_iter()
        .flatten()
        .min(),
        max_cost_usd: [
            defaults.max_cost_usd,
            user.max_cost_usd,
            caps.cost_microusd.map(|v| v as f64 / 1_000_000.0),
        ]
        .into_iter()
        .flatten()
        .reduce(f64::min),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn per_field_caps_are_monotonic_and_zero_is_not_unlimited() {
        let defaults = elfin_ir::TurnBudget {
            max_turns: Some(4),
            max_tool_calls: None,
            max_wall_time_ms: Some(5000),
            max_cost_usd: Some(1.0),
        };
        let user = elfin_ir::TurnBudget {
            max_turns: Some(6),
            max_tool_calls: Some(3),
            max_wall_time_ms: None,
            max_cost_usd: None,
        };
        let caps = ReservedLimits {
            turns: Some(5),
            tools: Some(6),
            active_ms: Some(2000),
            cost_microusd: Some(125000),
        };
        let budget = effective_budget(defaults, user, caps, Some(1000));
        assert_eq!(budget.max_turns, Some(4));
        assert_eq!(budget.max_tool_calls, Some(3));
        assert_eq!(budget.max_cost_usd, Some(0.125));
        assert_eq!(budget.max_wall_time_ms, Some(1000));
        assert!(effective_budget(defaults, user, caps, Some(0))
            .validate()
            .is_err());
    }
}
