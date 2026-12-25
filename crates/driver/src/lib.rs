#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Pure Goal rules. Session owns the CAS and the host owns live Drive identities.
pub mod domain;
