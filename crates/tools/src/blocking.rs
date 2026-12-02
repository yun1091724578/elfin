//! Single audited blocking-I/O offload boundary for `cordis-agent-tools` (tracked by
//! `xtask arch` in `PRODUCTION_SPAWN_ALLOWLIST`).

use crate::error::{ToolsError, ToolsResult};
use cordis::core::CancelToken;

/// Run a synchronous filesystem or OS subprocess helper on Tokio's blocking thread pool while
/// honoring cooperative cancellation before dispatch and while awaiting completion.
pub(crate) async fn run_blocking_io<T, F>(cancel: CancelToken, op: F) -> ToolsResult<T>
where
    T: Send + 'static,
    F: FnOnce(&CancelToken) -> T + Send + 'static,
{
    if cancel.is_cancelled() {
        return Err(ToolsError::Cancelled(
            "tool operation cancelled before start".to_string(),
        ));
    }
    let task_cancel = cancel.clone();
    let mut handle = tokio::task::spawn_blocking(move || op(&task_cancel));
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(ToolsError::Cancelled("tool operation cancelled".to_string())),
        joined = &mut handle => joined.map_err(|e| {
            ToolsError::Io(format!("tool blocking I/O task panicked or aborted: {e}"))
        }),
    }
}
