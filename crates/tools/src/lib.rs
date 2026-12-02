//! Tier-1 workspace-confined Cordis tool plugin (`tools@1`) for `cordis-agent`.
//!
//! Provides four foundational coding-agent tools over the `tools@1` Cordis service contract:
//! - `read_file` (`read_only = true`, `parallel_safe = true`)
//! - `search_files` (`read_only = true`, `parallel_safe = true`, honors `.gitignore`)
//! - `edit_file` (`read_only = false`, `parallel_safe = false`, read-before-edit + atomic write + CRLF/BOM preservation)
//! - `shell` (`read_only = false`, `parallel_safe = false`, env allowlisting + process-tree termination)

mod blocking;
pub mod config;
pub mod error;
mod fs_tools;
mod gitignore;
mod os_job;
pub mod plugin;
pub mod sandbox;
pub mod service;
mod shell;

pub use config::{default_shell_env_allowlist, validate_config, ToolsPluginConfig};
pub use error::{ToolsError, ToolsResult};
pub use os_job::JobLimits;
pub use plugin::ToolsPlugin;
pub use sandbox::WorkspaceSandbox;
pub use service::{ToolsService, TOOLS_SERVICE_KEY};

pub use cordis_agent_ir::{
    ToolDefinition, ToolExecutionOutput, ToolExecutionRequest, ToolSpec, UserContent,
};
