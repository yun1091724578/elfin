//! Provision the trusted worker shared by execution and host administration.
use corin_sandbox::WorkspaceLease;
use elfin_tools::WORKER_BINARY_NAME;
use std::path::{Path, PathBuf};

pub(crate) fn trusted_worker() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let worker = exe.with_file_name(WORKER_BINARY_NAME);
    if !worker.is_file() {
        return Err(format!(
            "install {WORKER_BINARY_NAME} alongside elfin first"
        ));
    }
    Ok(worker)
}

pub(crate) fn provision(root: &Path) -> std::io::Result<WorkspaceLease> {
    let source = trusted_worker().map_err(std::io::Error::other)?;
    let lease = WorkspaceLease::provision(root)?;
    std::fs::copy(source, lease.bin().join(WORKER_BINARY_NAME))?;
    Ok(lease)
}

pub fn initialize(root: &Path) -> Result<PathBuf, String> {
    provision(root)
        .map(|lease| lease.workspace().to_owned())
        .map_err(|e| e.to_string())
}
