//! Tier-1 workspace-sandboxed Cordis tool plugin (`tools@1`) for `cordis-agent`.
//!
//! Provides four foundational coding-agent tools over the `tools@1` Cordis service contract:
//! - `read_file` (`read_only = true`, `parallel_safe = true`)
//! - `search_files` (`read_only = true`, `parallel_safe = true`)
//! - `edit_file` (`read_only = false`, `parallel_safe = false`)
//! - `shell` (`read_only = false`, `parallel_safe = false`, cross-platform process-tree cancellation)

pub mod config;
mod fs_tools;
pub mod plugin;
pub mod sandbox;
pub mod service;
mod shell;

pub use config::{validate_config, ToolsPluginConfig};
pub use plugin::ToolsPlugin;
pub use sandbox::WorkspaceSandbox;
pub use service::{ToolsService, TOOLS_SERVICE_KEY};

pub use cordis_agent_ir::{
    ToolDefinition, ToolExecutionOutput, ToolExecutionRequest, ToolSpec, UserContent,
};
