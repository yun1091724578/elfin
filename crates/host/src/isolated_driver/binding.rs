use elfin_driver::domain::{Caps, Definition};
use elfin_session::SessionPluginConfig;
use std::path::PathBuf;
/// Paths and limits are supplied by the embedding host, never by an RPC.
pub struct Binding {
    pub workspace: PathBuf,
    pub session: SessionPluginConfig,
    pub session_id: String,
    pub instance: u64,
    pub definition: Definition,
    pub caps: Caps,
    pub cargo: PathBuf,
    pub build_root: PathBuf,
}

/// An empty execution slot does not by itself authorize resource reuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Handoff {
    Released,
    /// Only the original session may return for inspection or maintenance.
    Retained,
    /// No exit or ownership proof. Never use this directory as a fresh target.
    Quarantined,
}
