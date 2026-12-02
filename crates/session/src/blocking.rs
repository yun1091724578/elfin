//! Single audited blocking-I/O offload boundary for `cordis-agent-session` (tracked by
//! `xtask arch` in `PRODUCTION_SPAWN_ALLOWLIST`).
//!
//! Ensures file reads, JSONL parsing, OS file-lock waits, `fsync`, and directory walks never
//! stall Tokio async worker threads while remaining cooperatively cancellable via `CancelToken`.

use crate::error::{SessionStoreError, SessionStoreResult};
use cordis::core::CancelToken;

/// Execute a blocking session storage closure on Tokio's dedicated blocking thread pool,
/// honoring `cancel` before dispatch, during execution (via passed token), and while awaiting.
pub(crate) async fn run_blocking_io<T, F>(cancel: CancelToken, op: F) -> SessionStoreResult<T>
where
    T: Send + 'static,
    F: FnOnce(&CancelToken) -> SessionStoreResult<T> + Send + 'static,
{
    if cancel.is_cancelled() {
        return Err(SessionStoreError::Cancelled(
            "session operation cancelled before start".to_string(),
        ));
    }

    let task_cancel = cancel.clone();
    let mut handle = tokio::task::spawn_blocking(move || op(&task_cancel));

    tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            Err(SessionStoreError::Cancelled(
                "session operation cancelled".to_string(),
            ))
        }
        joined = &mut handle => match joined {
            Ok(res) => res,
            Err(join_err) => Err(SessionStoreError::Io(format!(
                "session blocking I/O task failed: {join_err}"
            ))),
        }
    }
}
