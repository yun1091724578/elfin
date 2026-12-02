//! Typed storage error hierarchy for `cordis-agent-session` (`session@1`).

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
