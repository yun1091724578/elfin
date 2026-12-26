#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Optional Drive orchestration. Goal stays pure and Session owns the CAS.
pub mod api;
pub mod domain;
mod runtime;

mod persistence;

mod flow;
mod plugin;
mod stream;
pub use plugin::DriverPlugin;
