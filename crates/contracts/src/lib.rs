#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Pure `rust-cordis` `#[cordis::service(envelope = "object")]` service contracts and generated
//! strongly-typed `<Trait>Client`s for `elfin`.
//!
//! Sits immediately above Tier-0 `elfin-ir` with zero async runtime (`tokio`), zero HTTP
//! (`reqwest`), zero T3 process transport (`rust-cordis-process`), and zero implementation crate
//! dependencies — allowing Tier-1 implementations and Tier-2 `elfin-engine` to communicate
//! exclusively through governed, carrier-transparent Cordis Clients.

pub mod approval;
pub mod context;
pub mod engine;
pub mod provider;
pub mod session;
pub mod tools;

pub use approval::{ApprovalContract, ApprovalContractClient, ApprovalContractService};
pub use context::{ContextContract, ContextContractClient, ContextContractService};
pub use engine::{EngineContract, EngineContractClient, EngineContractService};
pub use provider::{ProviderContract, ProviderContractClient, ProviderContractService};
pub use session::{SessionContract, SessionContractClient, SessionContractService};
pub use tools::{ToolsContract, ToolsContractClient, ToolsContractService};
