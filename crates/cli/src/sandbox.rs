//! Translate CLI configuration at the host boundary.
use crate::config::CliArgs;
use elfin_ir::{SandboxModeKind, SandboxNetworkMode};
pub use elfin_sandbox::{admin, initialize};
use std::path::{Path, PathBuf};

pub(crate) async fn boundary(args: &CliArgs) -> Result<elfin_sandbox::ToolBoundary, String> {
    if let Some(root) = &args.sandbox_root {
        if !args.isolate_tools
            || !args.extra_read_dirs.is_empty()
            || args.workspace.as_deref().map(Path::new) != Some(&Path::new(root).join("work"))
            || args.sandbox_mode == SandboxModeKind::Off
            || args.sandbox_network != SandboxNetworkMode::Disabled
        {
            return Err("invalid offline sandbox workspace, isolation, or network settings".into());
        }
        return elfin_sandbox::ToolBoundary::open_offline(root.clone()).await;
    }

    if let Some(ws) = args.workspace.as_deref() {
        if args.sandbox_mode == SandboxModeKind::InPlaceWorkspace {
            let cfg = elfin_sandbox::InPlaceSandboxConfig::new(PathBuf::from(ws))
                .with_extra_read_dirs(args.extra_read_dirs.iter().map(PathBuf::from).collect())
                .with_network_mode(args.sandbox_network.clone())
                .with_memory_limit_bytes(Some(args.sandbox_memory_bytes))
                .with_active_process_limit(Some(args.sandbox_max_procs));
            return elfin_sandbox::ToolBoundary::open_in_place(cfg)
                .await
                .map_err(|err| {
                    if err.contains("--sandbox-mode off") || err.contains("--no-sandbox") {
                        err
                    } else {
                        format!(
                            "{err}. Pass `--sandbox-mode off` or `--no-sandbox` to run without OS sandboxing"
                        )
                    }
                });
        }
    }

    Ok(elfin_sandbox::ToolBoundary::unconfined())
}
