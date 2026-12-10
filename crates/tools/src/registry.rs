//! Lightweight single-tool registration abstraction (`ToolHandler` + `ToolRegistry`) for
//! [`crate::service::ToolsService`].
//!
//! Enables hosts and plugins to register custom tools in ~15 lines without re-implementing the
//! full `ToolsContract` RPC surface, while preserving fail-closed governance:
//! - Custom tools cannot shadow built-in workspace tools;
//! - Every custom tool automatically inherits schema-aware argument coercion, Corin `CancelToken`
//!   propagation, `permission@1` L1/L2 enforcement, and canonical `tools@1::list` ordering.

use crate::config::ToolsPluginConfig;
use crate::error::{ToolExecOutcome, ToolsError, ToolsResult};
use crate::sandbox::WorkspaceSandbox;
use corin::core::sync::RwLock;
use corin::core::{BoxFuture, CancelToken};
use elfin_ir::ToolSpec;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Canonical set of built-in tool names that custom [`ToolHandler`] registrations may never shadow.
pub(crate) const BUILTIN_TOOL_NAMES: &[&str] = &[
    "apply_patch",
    "delete_file",
    "edit_file",
    "list_dir",
    "proc_kill",
    "proc_poll",
    "proc_start",
    "read_artifact",
    "read_file",
    "read_image",
    "search_files",
    "shell",
    "write_file",
];

/// Execution context supplied to a registered [`ToolHandler`].
#[derive(Clone)]
pub struct ToolHandlerContext {
    pub sandbox: Arc<WorkspaceSandbox>,
    pub config: ToolsPluginConfig,
    pub session_id: Option<String>,
    pub run_id: Option<String>,
    pub timeout_ms: Option<u64>,
}

/// Lightweight extension trait for registering a single custom tool on [`crate::ToolsService`].
pub trait ToolHandler: Send + Sync {
    /// Return the tool's [`ToolSpec`] (name, description, JSON Schema, annotations, usage hint).
    fn spec(&self, cfg: &ToolsPluginConfig) -> ToolSpec;

    /// Execute the tool with already-coerced JSON `args` and cooperative `cancel`.
    fn execute(
        &self,
        ctx: ToolHandlerContext,
        args: Value,
        cancel: CancelToken,
    ) -> BoxFuture<ToolExecOutcome>;
}

/// Thread-safe registry of custom [`ToolHandler`]s owned by [`crate::ToolsService`].
#[derive(Default)]
pub(crate) struct ToolRegistry {
    handlers: RwLock<BTreeMap<String, Arc<dyn ToolHandler>>>,
}

impl ToolRegistry {
    pub(crate) fn register(
        &self,
        cfg: &ToolsPluginConfig,
        handler: Arc<dyn ToolHandler>,
    ) -> ToolsResult<String> {
        let spec = handler.spec(cfg);
        let name = spec.definition.name.trim().to_string();
        if name.is_empty() {
            return Err(ToolsError::Config(
                "custom tool name must be non-empty".to_string(),
            ));
        }
        if BUILTIN_TOOL_NAMES.contains(&name.as_str()) {
            return Err(ToolsError::Config(format!(
                "custom tool `{name}` cannot shadow built-in tool"
            )));
        }
        let mut guard = self.handlers.write();
        if guard.contains_key(&name) {
            return Err(ToolsError::Config(format!(
                "custom tool `{name}` is already registered"
            )));
        }
        guard.insert(name.clone(), handler);
        Ok(name)
    }

    pub(crate) fn get(&self, name: &str) -> Option<Arc<dyn ToolHandler>> {
        self.handlers.read().get(name).cloned()
    }

    pub(crate) fn specs(&self, cfg: &ToolsPluginConfig) -> Vec<ToolSpec> {
        self.handlers.read().values().map(|h| h.spec(cfg)).collect()
    }
}
