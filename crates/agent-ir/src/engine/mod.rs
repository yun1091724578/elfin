//! Pure Tier-0 engine, tool-dispatch, budget, and session contract DTOs.
//!
//! Shared across `elfin-provider`, `elfin-engine`, and any T1/T2 `tools@1`
//! provider without introducing runtime or crate-level coupling.

mod service;
mod session;
mod types;

pub use service::*;
pub use session::*;
pub use types::*;
