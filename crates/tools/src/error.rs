//! Typed error hierarchy for `cordis-agent-tools` (`tools@1`).

use cordis_agent_ir::ToolExecutionOutput;
use std::fmt;

#[derive(Debug, Clone)]
pub(crate) enum ToolExecOutcome {
    Completed(ToolExecutionOutput),
    Cancelled {
        certainty: &'static str,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolsError {
    BadRequest(String),
    Config(String),
    SandboxViolation(String),
    Cancelled(String),
    Io(String),
    Protocol(String),
}

impl ToolsError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::BadRequest(_) => "tools.bad_request",
            Self::Config(_) => "tools.config",
            Self::SandboxViolation(_) => "tools.sandbox_violation",
            Self::Cancelled(_) => "tools.cancelled",
            Self::Io(_) => "tools.io",
            Self::Protocol(_) => "tools.protocol",
        }
    }
}

impl fmt::Display for ToolsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadRequest(m)
            | Self::Config(m)
            | Self::SandboxViolation(m)
            | Self::Cancelled(m)
            | Self::Io(m)
            | Self::Protocol(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for ToolsError {}

impl From<crate::blocking::BlockingError> for ToolsError {
    fn from(err: crate::blocking::BlockingError) -> Self {
        match err {
            crate::blocking::BlockingError::CancelledBeforeStart(m)
            | crate::blocking::BlockingError::CancelledInFlight(m) => Self::Cancelled(m),
            crate::blocking::BlockingError::Failed(m) => Self::Io(m),
        }
    }
}

pub type ToolsResult<T> = std::result::Result<T, ToolsError>;
