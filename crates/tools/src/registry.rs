//! Lightweight single-tool registration abstraction (`ToolHandler`, `TypedTool`, `ToolRegistry`)
//! for [`crate::service::ToolsService`].
//!
//! Enables both built-in tools and host/plugin custom tools to declare their `ToolSpec`,
//! enablement gate, and execution logic in one place — automatically sharing:
//! - Schema-aware argument coercion (`crate::coerce::coerce_arguments_against_schema`);
//! - Strongly-typed `DeserializeOwned` argument decoding via [`TypedTool`] / [`typed_tool`];
//! - Corin `CancelToken` propagation, `permission@1` L1/L2 enforcement, and canonical `tools@1::list`
//!   ordering;
//! - Fail-closed name collision governance (custom registrations can never shadow built-in tools).

use crate::config::ToolsPluginConfig;
use crate::error::{ToolExecOutcome, ToolsError, ToolsResult};
use crate::sandbox::WorkspaceSandbox;
use corin::core::sync::RwLock;
use corin::core::{BoxFuture, CancelToken, StreamSink};
use elfin_ir::{ToolExecutionOutput, ToolSpec};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Execution context supplied to a registered [`ToolHandler`] or [`TypedTool`].
#[derive(Clone)]
pub struct ToolHandlerContext {
    pub scope: Option<elfin_ir::ToolExecutionScope>,
    pub sandbox: Arc<WorkspaceSandbox>,
    pub config: ToolsPluginConfig,
    pub session_id: Option<String>,
    pub run_id: Option<String>,
    pub timeout_ms: Option<u64>,
    pub sink: Option<Arc<StreamSink>>,
    /// Host-authorized single-use unconfined execution permit for an explicitly escalated retry.
    /// Never populated from LLM tool arguments.
    pub one_shot_unconfined: bool,
}

impl ToolHandlerContext {
    /// Stateful resources follow the session incarnation. Artifact RPCs still
    /// address the original journal by logical session ID.
    pub(crate) fn resource_owner(&self) -> Option<String> {
        self.session_id.as_ref().map(|id| {
            crate::ownership::key(id, self.scope.as_ref().and_then(|scope| scope.instance))
        })
    }

    /// Borrow the active Corin [`StreamSink`] when invoked through `tools@1::execute_stream`.
    pub fn sink(&self) -> Option<&StreamSink> {
        self.sink.as_deref()
    }
}

/// Low-level single-tool extension trait accepting already-coerced JSON arguments.
pub trait ToolHandler: Send + Sync {
    /// Return the tool's [`ToolSpec`] (name, description, JSON Schema, annotations, usage hint).
    fn spec(&self, cfg: &ToolsPluginConfig) -> ToolSpec;

    /// Whether this tool should be exposed in `tools@1::list` under `cfg` (default: `true`).
    fn is_enabled(&self, cfg: &ToolsPluginConfig) -> bool {
        let _ = cfg;
        true
    }

    /// Execute the tool with already-coerced JSON `args` and cooperative `cancel`.
    fn execute(
        &self,
        ctx: ToolHandlerContext,
        args: Value,
        cancel: CancelToken,
    ) -> BoxFuture<ToolExecOutcome>;
}

/// Ergonomic strongly-typed single-tool trait; wrap with [`typed_tool`] to register on
/// [`crate::ToolsService`].
///
/// Arguments are automatically schema-coerced and deserialized into `Self::Args` before
/// `execute` runs, eliminating repetitive per-tool JSON decoding boilerplate.
pub trait TypedTool: Send + Sync {
    type Args: DeserializeOwned + Send + 'static;

    fn spec(&self, cfg: &ToolsPluginConfig) -> ToolSpec;

    fn is_enabled(&self, cfg: &ToolsPluginConfig) -> bool {
        let _ = cfg;
        true
    }

    fn execute(
        &self,
        ctx: ToolHandlerContext,
        args: Self::Args,
        cancel: CancelToken,
    ) -> BoxFuture<ToolExecOutcome>;
}

/// Adapter bridging any [`TypedTool`] onto [`ToolHandler`].
pub struct TypedToolAdapter<T: TypedTool>(T);

impl<T: TypedTool> TypedToolAdapter<T> {
    pub fn new(inner: T) -> Self {
        Self(inner)
    }
}

impl<T: TypedTool> ToolHandler for TypedToolAdapter<T> {
    fn spec(&self, cfg: &ToolsPluginConfig) -> ToolSpec {
        self.0.spec(cfg)
    }

    fn is_enabled(&self, cfg: &ToolsPluginConfig) -> bool {
        self.0.is_enabled(cfg)
    }

    fn execute(
        &self,
        ctx: ToolHandlerContext,
        args: Value,
        cancel: CancelToken,
    ) -> BoxFuture<ToolExecOutcome> {
        let parsed: T::Args = match serde_json::from_value(args) {
            Ok(v) => v,
            Err(e) => {
                let name = self.0.spec(&ctx.config).definition.name;
                return Box::pin(async move {
                    ToolExecOutcome::Completed(ToolExecutionOutput::invalid_args_text(format!(
                        "invalid `{name}` arguments: {e}"
                    )))
                });
            }
        };
        self.0.execute(ctx, parsed, cancel)
    }
}

/// Convenience helper wrapping a [`TypedTool`] as an `Arc<dyn ToolHandler>` for registration.
pub fn typed_tool<T: TypedTool + 'static>(tool: T) -> Arc<dyn ToolHandler> {
    Arc::new(TypedToolAdapter::new(tool))
}

/// Thread-safe unified registry of built-in and custom [`ToolHandler`]s owned by
/// [`crate::service::ToolsService`].
#[derive(Default)]
pub(crate) struct ToolRegistry {
    builtins: BTreeMap<String, Arc<dyn ToolHandler>>,
    customs: RwLock<BTreeMap<String, Arc<dyn ToolHandler>>>,
}

impl ToolRegistry {
    pub(crate) fn register_builtin(
        &mut self,
        cfg: &ToolsPluginConfig,
        handler: Arc<dyn ToolHandler>,
    ) {
        let name = handler.spec(cfg).definition.name;
        debug_assert!(
            !self.builtins.contains_key(&name),
            "duplicate built-in tool registration: `{name}`"
        );
        self.builtins.insert(name, handler);
    }

    pub(crate) fn register_custom(
        &self,
        cfg: &ToolsPluginConfig,
        handler: Arc<dyn ToolHandler>,
    ) -> ToolsResult<String> {
        let spec = handler.spec(cfg);
        let name = spec.definition.name;
        if name.is_empty()
            || name != name.trim()
            || name.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(ToolsError::Config(
                "custom tool name must be non-empty and contain no whitespace or control characters"
                    .to_string(),
            ));
        }
        if self.builtins.contains_key(&name) {
            return Err(ToolsError::Config(format!(
                "custom tool `{name}` cannot shadow built-in tool"
            )));
        }
        let mut guard = self.customs.write();
        if guard.contains_key(&name) {
            return Err(ToolsError::Config(format!(
                "custom tool `{name}` is already registered"
            )));
        }
        guard.insert(name.clone(), handler);
        Ok(name)
    }

    pub(crate) fn get(&self, name: &str) -> Option<Arc<dyn ToolHandler>> {
        if let Some(h) = self.builtins.get(name) {
            return Some(Arc::clone(h));
        }
        self.customs.read().get(name).cloned()
    }

    pub(crate) fn specs(&self, cfg: &ToolsPluginConfig) -> Vec<ToolSpec> {
        let mut out: Vec<ToolSpec> = self
            .builtins
            .values()
            .filter(|h| h.is_enabled(cfg))
            .map(|h| h.spec(cfg))
            .collect();
        out.extend(
            self.customs
                .read()
                .values()
                .filter(|h| h.is_enabled(cfg))
                .map(|h| h.spec(cfg)),
        );
        out.sort_by(|a, b| a.definition.name.cmp(&b.definition.name));
        out
    }
}
