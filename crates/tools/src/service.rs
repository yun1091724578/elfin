//! Cordis Tier-1 `"tools@1"` service exposing workspace-sandboxed filesystem & shell tools.

use crate::config::{validate_config, ToolsPluginConfig};
use crate::fs_tools::{
    edit_file_spec, exec_edit_file, exec_read_file, exec_search_files, read_file_spec,
    search_files_spec,
};
use crate::sandbox::WorkspaceSandbox;
use crate::shell::{exec_shell, shell_spec};
use cordis::core::{
    BoxFuture, CallContext, CancelToken, Config, Ctx, ErrorPayload, ExternService, ResolveError,
};
use cordis_agent_ir::{ToolExecutionOutput, ToolExecutionRequest, ToolSpec};
use serde_json::Value;
use std::sync::Arc;

pub const TOOLS_SERVICE_KEY: &str = "tools@1";

/// Concrete Tier-1 `tools@1` service backed by a canonical [`WorkspaceSandbox`].
pub struct ToolsService {
    config: ToolsPluginConfig,
    sandbox: WorkspaceSandbox,
}

impl ToolsService {
    pub fn new(config: ToolsPluginConfig) -> Result<Self, String> {
        validate_config(&config).map_err(|issues| issues.join("; "))?;
        let root = config.resolve_workspace_root()?;
        let sandbox = WorkspaceSandbox::new(root)?;
        Ok(Self { config, sandbox })
    }

    pub fn of(ctx: &Ctx) -> std::result::Result<Arc<Self>, ResolveError> {
        ctx.require_as::<Self>(TOOLS_SERVICE_KEY)
    }

    pub fn sandbox(&self) -> &WorkspaceSandbox {
        &self.sandbox
    }

    pub fn config(&self) -> &ToolsPluginConfig {
        &self.config
    }

    /// Return the deterministic, canonically ordered tool catalog for `tools@1::list`.
    pub fn list(&self) -> Vec<ToolSpec> {
        let mut specs = vec![read_file_spec(), search_files_spec()];
        if self.config.enable_write {
            specs.push(edit_file_spec());
        }
        if self.config.enable_shell {
            specs.push(shell_spec());
        }
        specs.sort_by(|a, b| a.definition.name.cmp(&b.definition.name));
        specs
    }

    /// Execute a single tool invocation with cooperative cancellation.
    pub async fn execute(
        &self,
        req: ToolExecutionRequest,
        cancel: CancelToken,
    ) -> ToolExecutionOutput {
        match req.name.as_str() {
            "read_file" => exec_read_file(&self.sandbox, &self.config, req.arguments),
            "edit_file" => exec_edit_file(&self.sandbox, &self.config, req.arguments),
            "search_files" => {
                exec_search_files(&self.sandbox, &self.config, req.arguments, &cancel)
            }
            "shell" => {
                exec_shell(
                    &self.sandbox,
                    &self.config,
                    req.arguments,
                    req.timeout_ms,
                    &cancel,
                )
                .await
            }
            other => ToolExecutionOutput::err_text(format!("unknown tool `{other}`")),
        }
    }
}

fn unwrap_wire_args(args: Value) -> Value {
    match args {
        Value::Array(mut arr) if arr.len() == 1 => arr.remove(0),
        other => other,
    }
}

fn bad_request_err(msg: impl Into<String>) -> cordis::core::Error {
    Box::new(
        ErrorPayload::new(msg.into())
            .with_code("tools.bad_request")
            .with_category("business")
            .with_certainty("reported")
            .with_retry("never"),
    )
}

fn protocol_err(msg: impl Into<String>) -> cordis::core::Error {
    Box::new(
        ErrorPayload::new(msg.into())
            .with_code("tools.protocol")
            .with_category("protocol")
            .with_certainty("unknown")
            .with_retry("unknown"),
    )
}

impl ExternService for ToolsService {
    fn service(&self) -> &str {
        "tools"
    }

    fn version(&self) -> u32 {
        1
    }

    fn methods(&self) -> Vec<String> {
        vec!["list".to_string(), "execute".to_string()]
    }

    fn has_method(&self, method: &str) -> bool {
        matches!(method, "list" | "execute")
    }

    fn trace_native_calls(&self) -> bool {
        true
    }

    fn call(
        &self,
        call_ctx: CallContext,
        method: String,
        args: Config,
    ) -> BoxFuture<cordis::core::Result<Config>> {
        match method.as_str() {
            "list" => {
                let specs = self.list();
                Box::pin(async move {
                    serde_json::to_value(&specs).map_err(|e| {
                        protocol_err(format!("failed to serialize tools@1::list response: {e}"))
                    })
                })
            }
            "execute" => {
                let req: ToolExecutionRequest = match serde_json::from_value(unwrap_wire_args(args))
                {
                    Ok(r) => r,
                    Err(e) => {
                        let msg = format!("invalid tools@1::execute request: {e}");
                        return Box::pin(async move { Err(bad_request_err(msg)) });
                    }
                };
                let cancel = call_ctx.cancel().clone();
                let sandbox = self.sandbox.clone();
                let cfg = self.config.clone();
                Box::pin(async move {
                    let svc = ToolsService {
                        config: cfg,
                        sandbox,
                    };
                    let out = svc.execute(req, cancel).await;
                    serde_json::to_value(&out).map_err(|e| {
                        protocol_err(format!("failed to serialize tools@1::execute output: {e}"))
                    })
                })
            }
            other => {
                let msg = format!("tools@1 has no method `{other}`");
                Box::pin(async move { Err(bad_request_err(msg)) })
            }
        }
    }
}
