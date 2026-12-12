//! Typed storage error hierarchy for `elfin-session` (`session@1`).

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionStoreError {
    BadRequest(String),
    Busy(String),
    Cancelled(String),
    Corrupt(String),
    Io(String),
}

impl fmt::Display for SessionStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadRequest(m) => write!(f, "bad request: {m}"),
            Self::Busy(m) => write!(f, "session busy: {m}"),
            Self::Cancelled(m) => write!(f, "session operation cancelled: {m}"),
            Self::Corrupt(m) => write!(f, "corrupt session file: {m}"),
            Self::Io(m) => write!(f, "session storage I/O error: {m}"),
        }
    }
}

impl std::error::Error for SessionStoreError {}

pub type SessionStoreResult<T> = std::result::Result<T, SessionStoreError>;

/// Single audited blocking-I/O offload boundary for `elfin-session` backed by
/// [`corin::core::run_blocking_io`].
pub(crate) async fn run_blocking_io<T, F>(
    cancel: corin::core::CancelToken,
    op: F,
) -> SessionStoreResult<T>
where
    T: Send + 'static,
    F: FnOnce(&corin::core::CancelToken) -> SessionStoreResult<T> + Send + 'static,
{
    match corin::core::run_tracked_blocking_io(cancel, op).await {
        Ok(res) => res,
        Err(
            corin::core::BlockingError::CancelledBeforeStart(msg)
            | corin::core::BlockingError::CancelledInFlight(msg),
        ) => Err(SessionStoreError::Cancelled(msg)),
        Err(corin::core::BlockingError::Failed(msg)) => Err(SessionStoreError::Io(msg)),
    }
}
