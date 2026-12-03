//! Single audited blocking-I/O offload boundary for `cordis-agent-tools` (tracked by
//! `xtask arch` in `PRODUCTION_SPAWN_ALLOWLIST`).
//!
//! Intentionally decoupled from `tools@1`-specific error types so both in-process tools and the
//! generic T3 remote carrier (`remote/supervisor.rs`) can share this single audited offload site.

use cordis::core::CancelToken;
use std::fmt;

/// Outcome error of [`run_blocking_io`] distinguishing pre-start cancellation, in-flight
/// cancellation, and task failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BlockingError {
    CancelledBeforeStart(String),
    CancelledInFlight(String),
    Failed(String),
}

impl fmt::Display for BlockingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CancelledBeforeStart(m) | Self::CancelledInFlight(m) | Self::Failed(m) => {
                f.write_str(m)
            }
        }
    }
}

impl std::error::Error for BlockingError {}

/// Run a synchronous filesystem or OS subprocess helper on Tokio's blocking thread pool while
/// honoring cooperative cancellation before dispatch and while awaiting completion.
pub(crate) async fn run_blocking_io<T, F>(
    cancel: CancelToken,
    op: F,
) -> std::result::Result<T, BlockingError>
where
    T: Send + 'static,
    F: FnOnce(&CancelToken) -> T + Send + 'static,
{
    if cancel.is_cancelled() {
        return Err(BlockingError::CancelledBeforeStart(
            "blocking operation cancelled before start".to_string(),
        ));
    }
    let task_cancel = cancel.clone();
    let mut handle = tokio::task::spawn_blocking(move || op(&task_cancel));
    tokio::select! {
        biased;
        joined = &mut handle => joined.map_err(|e| {
            BlockingError::Failed(format!("blocking I/O task panicked or aborted: {e}"))
        }),
        _ = cancel.cancelled() => Err(BlockingError::CancelledInFlight("blocking operation cancelled".to_string())),
    }
}
