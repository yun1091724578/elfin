#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Pure `corin` `#[corin::service(envelope = "object")]` service contracts and generated
//! strongly-typed `<Trait>Client`s for `elfin`.
//!
//! Sits immediately above Tier-0 `elfin-ir` with zero async runtime (`tokio`), zero HTTP
//! (`reqwest`), zero T3 process transport (`corin-process`), and zero implementation crate
//! dependencies — allowing Tier-1 implementations and Tier-2 `elfin-engine` to communicate
//! exclusively through governed, carrier-transparent Corin Clients.

pub mod approval;
pub mod config;
pub mod context;
pub mod engine;
pub mod engine_control;
pub use engine_control::{EngineControl, EngineControlClient, EngineControlService};
pub mod hooks;
pub mod permission;
pub mod provider;
pub mod session;
pub mod session_control;
pub use session_control::{SessionControl, SessionControlClient, SessionControlService};
pub mod skills;
pub mod tools;
pub mod web;

pub use approval::{
    approval_cancelled_error, ApprovalContract, ApprovalContractClient, ApprovalContractService,
    ApprovalDecision, ApprovalProvider, APPROVAL_TURN_CANCELLED,
};
pub use context::{ContextContract, ContextContractClient, ContextContractService};
pub use engine::{EngineContract, EngineContractClient, EngineContractService};
pub use hooks::{HookContract, HookContractClient, HookContractService};
pub use permission::{PermissionContract, PermissionContractClient, PermissionContractService};
pub use provider::{ProviderContract, ProviderContractClient, ProviderContractService};
pub use session::{SessionContract, SessionContractClient, SessionContractService};
pub use skills::{SkillsContract, SkillsContractClient, SkillsContractService};
pub use tools::{ToolsContract, ToolsContractClient, ToolsContractService};
pub use web::{WebContract, WebContractClient, WebContractService};

/// Identify malformed wire frames so callers can distinguish them from transport failures.
pub fn wire_decode_error(error: &corin::core::Error) -> Option<&str> {
    error
        .downcast_ref::<corin::core::ErrorPayload>()
        .filter(|payload| payload.code == "host.stream_deserialization_failed")
        .map(|payload| payload.error.as_str())
}
