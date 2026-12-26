//! Immutable proposals. Session compares the original key and journal under its
//! lock. Only an acknowledged Begin gives its caller permission to dispatch.
mod budget;
mod definition;
mod error;
mod failure;
mod goal;
mod identity;
mod observation;
pub use budget::*;
pub use error::Error;
pub use goal::*;
