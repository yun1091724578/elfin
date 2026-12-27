//! Driver owns this optional contract together with its public Goal types.
//! Only the isolated host supplies bindings and decisions. No command on the wire.
use crate::domain::{Caps, Check, Definition, GoalSnapshot, Key, Stop, Verification};
use corin::core::{BoxFuture, CancelToken, TypedStreamSink};
use corin::{CallContext, ErrorPayload};
use elfin_ir::{goal::AdmissionRefusal, AgentEventEnvelope, SessionLoadRequest};
use serde::{Deserialize, Serialize};

pub const OPERATOR: &str = "elfin-drive-operator";
pub const DRIVER_SERVICE_KEY: &str = "driver@1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Create {
    pub session_id: String,
    pub instance: u64,
    pub version: u64,
    pub replace: Option<Key>,
    pub definition: Definition,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Start {
    pub key: Key,
    pub version: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StopRequest {
    pub key: Key,
    pub expected_drive_id: Option<String>,
    pub action: Stop,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reconcile {
    pub key: Key,
    pub confirmed: bool,
    pub verification: Verification,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Abandon {
    pub key: Key,
    pub attempt: u64,
    pub version: u64,
    pub confirmed: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct View {
    pub instance: u64,
    pub version: u64,
    pub goal: Option<GoalSnapshot>,
    pub drive_id: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum DriverEvent {
    Started {
        drive_id: String,
        key: Key,
    },
    Engine {
        attempt: u64,
        event: Box<AgentEventEnvelope>,
    },
    Refused {
        attempt: u64,
        reason: AdmissionRefusal,
    },
    RoundSettled {
        attempt: u64,
        goal: Box<GoalSnapshot>,
    },
    Finished {
        goal: Box<GoalSnapshot>,
    },
}

#[corin::service(
    name = "driver",
    version = 1,
    envelope = "object",
    native = true,
    stream_window = 16
)]
pub trait DriverContract {
    async fn get(
        &self,
        ctx: CallContext,
        #[flatten] req: SessionLoadRequest,
    ) -> std::result::Result<View, ErrorPayload>;
    async fn create(
        &self,
        ctx: CallContext,
        #[flatten] req: Create,
    ) -> std::result::Result<View, ErrorPayload>;
    async fn control(
        &self,
        ctx: CallContext,
        #[flatten] req: StopRequest,
    ) -> std::result::Result<View, ErrorPayload>;
    async fn reconcile(
        &self,
        ctx: CallContext,
        #[flatten] req: Reconcile,
    ) -> std::result::Result<View, ErrorPayload>;
    async fn abandon(
        &self,
        ctx: CallContext,
        #[flatten] req: Abandon,
    ) -> std::result::Result<View, ErrorPayload>;
    #[stream(item = DriverEvent)]
    async fn drive_stream(
        &self,
        ctx: CallContext,
        #[flatten] req: Start,
        sink: TypedStreamSink<DriverEvent>,
    ) -> std::result::Result<(), ErrorPayload>;
}

/// Host-only lease. Dropping it ends the admission interval. Revocation is
/// one way and must close the host gate before notifying the running Drive.
pub struct DrivePermit {
    pub revoked: CancelToken,
    _guard: Box<dyn Send + Sync>,
}
impl DrivePermit {
    pub fn new(revoked: CancelToken, guard: impl Send + Sync + 'static) -> Self {
        Self {
            revoked,
            _guard: Box::new(guard),
        }
    }
}

/// A host check observes the committed version, not the Begin snapshot.
/// This Rust capability is never deserialized from the service request.
#[derive(Debug, Clone)]
pub struct CheckRequest {
    pub key: Key,
    pub attempt: u64,
    pub committed_version: u64,
    pub deadline: tokio::time::Instant,
    pub definition: Definition,
}

/// Supplied at plugin construction, never by a drive request. An isolated host
/// owns workspace exclusion, policy, and checker lifetime. Returning None
/// invalidates the binding. A check must only return after its writers exit.
pub trait DriverHost: Send + Sync {
    fn permits(&self, caller: &str, method: &str) -> bool;
    fn limits(&self, session: &str, definition: &Definition) -> Option<Caps>;
    fn quiescent(&self, session: &str) -> bool;
    fn enter(&self, key: &Key) -> Option<DrivePermit>;
    fn check(&self, request: CheckRequest, cancel: CancelToken) -> BoxFuture<Check>;
}
