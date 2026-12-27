#![deny(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Tier-1 workspace-confined Corin tool plugin (`tools@1`) for `elfin`.
//!
//! Provides foundational coding-agent tools over the `tools@1` Corin service contract:
//! - `read_file` (`read_only = true`, `parallel_safe = true`)
//! - `read_image` (`read_only = true`, `parallel_safe = true`)
//! - `search_files` (`read_only = true`, `parallel_safe = true`, honors `.gitignore`)
//! - `write_file` (`read_only = false`, `parallel_safe = false`, atomic create/overwrite + read-before-overwrite)
//! - `edit_file` (`read_only = false`, `parallel_safe = false`, read-before-edit + atomic write + CRLF/BOM preservation)
//! - `shell` (`read_only = false`, `parallel_safe = false`, env allowlisting + process-tree termination)
//!
//! Available in two interchangeable carriers implementing the exact same `"tools@1"` contract:
//! - In-process Tier-1 [`ToolsPlugin`] / [`ToolsService`] (default)
//! - Out-of-process Tier-3 [`RemoteToolsPlugin`] / [`RemoteToolsService`] (ADR 0003: fault-domain,
//!   resource-limit, and credential isolation via a supervised `elfin-tools-worker` subprocess)
//! - Stdio MCP client [`McpToolsPlugin`] / [`McpToolsService`] + [`CompositeToolsPlugin`]

mod builtins;
mod checks;
pub mod coerce;
mod comparison;
pub mod composite;
pub mod config;
pub mod error;
mod fs_tools;
mod gitignore;
mod instructions;
mod ownership;
pub use instructions::project_guidance;
#[cfg(windows)]
mod git_view;
pub mod mcp;
mod patch;
pub mod plugin;
pub mod registry;
pub mod remote;
pub mod sandbox;
mod workspace_lease;
pub use workspace_lease::WorkspaceLease;
pub mod service;
mod shell;
mod verification;
#[cfg(windows)]
mod windows_path;
pub use shell::run_terminal_command;
pub use shell::sandbox_seam::{
    DefaultShellLauncher, ShellExecutionBoundary, ShellSandboxLauncher, ShellStdio,
};
pub use verification::{CHECK_GUIDANCE, GIT_CHECK_GUIDANCE};
pub mod skills_bridge;
pub mod web_bridge;
pub(crate) mod wire_dispatch;
mod write_tool;

pub use coerce::coerce_arguments_against_schema;
pub use composite::{CompositeToolsPlugin, CompositeToolsService};
pub use config::{default_shell_env_allowlist, validate_config, ToolsPluginConfig};
pub use corin_process::{
    DefaultProcessLauncher, JobLimits, ProcessLauncher, SandboxCapabilities, SandboxEnforcement,
    SandboxPolicy,
};
#[doc(hidden)]
pub use error::ToolExecOutcome;
pub use error::{ToolsError, ToolsResult};
pub use fs_tools::{list_workspace_files_cancellable, load_image_from_path};
pub use mcp::{
    repin_mcp_server_on_disk, validate_mcp_pin_store_path, validate_mcp_plugin_config,
    validate_mcp_server_config, validate_mcp_server_config_with_workspace, McpClient,
    McpServerConfig, McpToolsPlugin, McpToolsPluginConfig, McpToolsService,
};
pub use plugin::ToolsPlugin;
pub use registry::{typed_tool, ToolHandler, ToolHandlerContext, TypedTool, TypedToolAdapter};
pub use remote::supervisor::{WorkerSpec, WorkerSupervisor};
pub use remote::wire::{
    WireErrorCodes, DEFAULT_MAX_FRAME_BYTES, DEFAULT_WIRE_PROTOCOL_VERSION, MAX_ALLOWED_FRAME_BYTES,
};
pub use remote::{
    resolve_worker_binary, tools_wire_error_codes, validate_remote_config, ConfigureReceipt,
    RemoteToolsConfig, RemoteToolsPlugin, RemoteToolsService, ENV_WORKER_BIN,
    ERROR_CODE_DISCONNECTED, ERROR_CODE_PROTOCOL, ERROR_CODE_UNAVAILABLE, LEGACY_ENV_WORKER_BIN,
    WIRE_PROTOCOL_VERSION, WORKER_BINARY_NAME,
};
pub use sandbox::WorkspaceSandbox;
pub use service::{ToolsService, TOOLS_SERVICE_KEY};
pub use web_bridge::WebToolsDelegate;

pub use elfin_ir::{
    ToolDefinition, ToolExecutionOutput, ToolExecutionRequest, ToolSpec, UserContent,
};
