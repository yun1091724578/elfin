use crate::{
    api::*,
    domain::{self, Goal, Key},
};
use corin::core::{sync::Mutex, CallContext, CancelToken, Ctx, ErrorPayload};
use elfin_contracts::{EngineControlClient, SessionControlClient};
use elfin_ir::{goal::*, SessionLoadRequest, SessionRecord};
use std::{sync::Arc, time::Duration};

pub type Result<T> = std::result::Result<T, Box<ErrorPayload>>;
pub fn fault(code: &str) -> Box<ErrorPayload> {
    Box::new(
        ErrorPayload::new(code)
            .with_code(format!("driver.{code}"))
            .with_category("protocol")
            .with_certainty("unknown")
            .with_retry("never"),
    )
}
pub fn remote(e: corin::core::Error) -> Box<ErrorPayload> {
    Box::new(corin::core::to_error_payload(e.as_ref()))
}
pub fn invalid(e: domain::Error) -> Box<ErrorPayload> {
    fault(match e {
        domain::Error::Conflict => "conflict",
        domain::Error::Exhausted => "exhausted",
        domain::Error::Unverified => "unverified",
        _ => "invalid_transition",
    })
}

pub fn fresh_id() -> u128 {
    ((u128::from(SessionRecord::new_instance()) << 64) | u128::from(SessionRecord::new_instance()))
        .max(1)
}
pub fn same(a: &Key, b: &Key) -> bool {
    a.session_id == b.session_id && a.instance == b.instance && a.goal_id == b.goal_id
}
#[derive(Clone)]
pub struct Active {
    pub id: u128,
    pub key: Key,
    pub check: CancelToken,
}
#[derive(Clone, Default)]
pub struct Slot(Arc<Mutex<Activity>>);
#[derive(Default)]
enum Activity {
    #[default]
    Idle,
    Maintenance,
    Driving(Active),
}
// Create, replacement and manual recovery exclude Start across awaits.
// Only the logical reservation survives an RPC, never a lock guard.
pub struct Maintenance {
    slot: Slot,
}
impl Drop for Maintenance {
    fn drop(&mut self) {
        *self.slot.0.lock() = Activity::Idle;
    }
}
pub struct Lease {
    slot: Slot,
    pub active: Active,
}
impl Drop for Lease {
    fn drop(&mut self) {
        // Notify any checker still unwinding on scope loss, outside the slot lock.
        self.active.check.cancel();
        let mut slot = self.slot.0.lock();
        if matches!(&*slot, Activity::Driving(a) if a.id == self.active.id) {
            *slot = Activity::Idle;
        }
    }
}
impl Slot {
    pub fn current(&self) -> Option<Active> {
        match &*self.0.lock() {
            Activity::Driving(a) => Some(a.clone()),
            _ => None,
        }
    }
    pub fn maintenance(&self) -> Result<Maintenance> {
        let mut slot = self.0.lock();
        if !matches!(*slot, Activity::Idle) {
            return Err(fault("busy"));
        }
        *slot = Activity::Maintenance;
        Ok(Maintenance { slot: self.clone() })
    }
    pub fn acquire(&self, key: &Key) -> Result<Lease> {
        let mut slot = self.0.lock();
        if !matches!(*slot, Activity::Idle) {
            return Err(fault("busy"));
        }
        let active = Active {
            id: fresh_id(),
            key: key.clone(),
            check: CancelToken::new(),
        };
        *slot = Activity::Driving(active.clone());
        Ok(Lease {
            slot: self.clone(),
            active,
        })
    }
}

#[derive(Clone)]
pub struct Service {
    pub ctx: Ctx,
    pub host: Arc<dyn DriverHost>,
    pub slot: Slot,
}
pub struct Calls {
    pub service: Service,
    pub parent: CallContext,
    pub revoked: Option<CancelToken>,
}
impl Service {
    pub fn calls(&self, parent: CallContext, method: &str) -> Result<Calls> {
        let caller = parent.caller();
        let name = caller.plugin.as_str();
        if caller.is_root
            || !matches!(name, "elfin-cli" | "elfin-eval" | OPERATOR)
            || (name == OPERATOR && !matches!(method, "get" | "reconcile" | "abandon"))
            || (name == "elfin-eval" && matches!(method, "abandon" | "reconcile"))
            || !self.host.permits(name, method)
        {
            return Err(Box::new(
                ErrorPayload::new("restricted Driver operation")
                    .with_code("driver.forbidden")
                    .with_category("permission")
                    .with_certainty("not_executed")
                    .with_retry("never"),
            ));
        }
        Ok(Calls {
            service: self.clone(),
            parent,
            revoked: None,
        })
    }
}
impl Calls {
    pub fn live(&self) -> Result<()> {
        if self.revoked.as_ref().is_some_and(CancelToken::is_cancelled)
            || self.parent.cancel().is_cancelled()
            || self.service.ctx.generation_cancel_token().is_cancelled()
            || self.parent.deadline_ms() == Some(0)
        {
            Err(fault("interrupted"))
        } else {
            Ok(())
        }
    }
    fn storage(&self) -> SessionControlClient {
        SessionControlClient::new(&self.service.ctx).with_options(
            self.parent
                .child_options()
                .with_timeout(Duration::from_secs(3)),
        )
    }
    pub fn engine(&self, timeout: Duration) -> EngineControlClient {
        EngineControlClient::new(&self.service.ctx)
            .with_options(self.parent.child_options().with_timeout(timeout))
    }
    pub async fn load(&self, id: &str) -> Result<GoalView> {
        self.live()?;
        let view = self
            .storage()
            .goal_load(SessionLoadRequest {
                session_id: id.into(),
            })
            .await
            .map_err(remote)?;
        if let Some(g) = &view.goal {
            if g.key.session_id != id || g.key.instance != view.instance {
                return Err(fault("wrong_session"));
            }
        }
        Ok(view)
    }
    pub async fn read(&self, key: &Key) -> Result<(Goal, u64)> {
        let view = self.load(&key.session_id).await?;
        let goal =
            Goal::try_from(view.goal.ok_or_else(|| fault("missing_goal"))?).map_err(invalid)?;
        if !same(key, goal.key()) {
            return Err(fault("goal_changed"));
        }
        Ok((goal, view.version))
    }
    pub async fn history(&self, key: &Key, version: u64) -> Result<()> {
        let check = self
            .engine(Duration::from_secs(3))
            .check_history(ControlledRead {
                session_id: key.session_id.clone(),
                instance: key.instance,
                goal_id: None,
                attempt: None,
                version,
            })
            .await
            .map_err(remote)?;
        if matches!(check, HistoryCheck::Checked{instance,version:v,paired:true,effects_verified:true} if instance==key.instance && v==version)
        {
            Ok(())
        } else {
            Err(fault("history_unverified"))
        }
    }
    pub async fn save(&self, old: Option<&Goal>, next: &Goal, change: Change) -> Result<()> {
        self.live()?;
        let expected = old
            .map(GoalRecord::try_from)
            .transpose()
            .map_err(invalid)?
            .map(|g| g.key);
        let record = GoalRecord::try_from(next).map_err(invalid)?;
        let saved = self
            .storage()
            .goal_cas(GoalCas {
                expected,
                change,
                next: record.clone(),
            })
            .await
            .map_err(remote)?;
        if saved != record {
            return Err(fault("unconfirmed_cas"));
        }
        Ok(())
    }
    pub fn view(&self, g: &Goal, version: u64) -> View {
        let drive_id = self
            .service
            .slot
            .current()
            .filter(|a| same(&a.key, g.key()) && g.key().revision > a.key.revision)
            .map(|a| a.id.to_string());
        View {
            version,
            instance: g.key().instance,
            goal: Some(g.snapshot()),
            drive_id,
        }
    }
    pub fn caps(&self, g: &Goal) -> Result<domain::Caps> {
        self.service
            .host
            .limits(&g.key().session_id, g.definition())
            .ok_or_else(|| fault("binding_invalid"))
    }
}

pub fn owner(g: &Goal, attempt: u64) -> Owner {
    Owner {
        session_id: g.key().session_id.clone(),
        instance: g.key().instance,
        goal_id: g.key().goal_id.to_string(),
        attempt,
    }
}
