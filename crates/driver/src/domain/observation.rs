use super::budget::Usage;

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Input {
    NotSubmitted,
    Committed,
    Unknown,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Commit {
    Confirmed { instance: u64, version: u64 },
    NotRequired,
    Unconfirmed,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Facts {
    pub input: Input,
    pub usage: Usage,
    pub cost_complete: bool,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Run {
    NotExecuted,
    Completed,
    BudgetExceeded,
    GuardExhausted,
    NeedsHuman,
    Failed,
    Cancelled,
    UnknownBlocker,
    /// Broken stream, writers still active, unknown effects or required usage.
    Uncertain,
}
