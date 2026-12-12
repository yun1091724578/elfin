//! Translate CLI configuration at the host boundary.
use crate::config::CliArgs;
pub use elfin_sandbox::{admin, initialize};
use std::path::Path;

pub(crate) async fn boundary(args: &CliArgs) -> Result<elfin_sandbox::ToolBoundary, String> {
    if let Some(root) = &args.sandbox_root {
        if !args.isolate_tools
            || !args.extra_read_dirs.is_empty()
            || args.workspace.as_deref().map(Path::new) != Some(&Path::new(root).join("work"))
        {
            return Err("invalid sandbox workspace or isolation settings".into());
        }
    }
    elfin_sandbox::ToolBoundary::open(args.sandbox_root.clone()).await
}
