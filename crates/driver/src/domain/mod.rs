//! Immutable proposals. Session compares the original key and journal under its
//! lock. Only an acknowledged Begin gives its caller permission to dispatch.
mod budget;
mod error;
mod goal;
pub use budget::*;
pub use error::Error;
pub use goal::*;
