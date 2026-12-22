//! Engine service contract (`engine@1`) requests, run results, streaming events, and prefix validation.

use super::types::{BudgetExceededReason, EngineError, TurnBudget};
use crate::context::CompactionStage;
use crate::tool_result::ToolOutputStreamKind;
use crate::types::{
    AssistantMessage, AssistantMessageEvent, ContentBlock, Message, StopReason, ToolChoice,
    ToolResultMessage, Usage, UserContent, WireStreamOptions,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Request payload for `engine@1::run`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunRequest {
    pub session_id: String,
    /// User input for this run. Must be non-empty unless `resume == true` (which continues an
    /// existing non-empty session without appending a new user turn).
    #[serde(default)]
    pub input: Vec<UserContent>,
    /// Explicitly continue/resume an existing non-empty session when `input` is empty.
    #[serde(default)]
    pub resume: bool,
    /// Optional caller-supplied run identifier for request deduplication / correlation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_run_id: Option<String>,
    /// Optional parent run identifier linking sub-agent runs to their spawning parent run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_run_id: Option<String>,
    /// Registered model alias (inline models with arbitrary `base_url` are intentionally
    /// unsupported over `engine@1` to preserve `provider@1` credential-isolation guarantees).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_prompt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_choice: Option<ToolChoice>,
    #[serde(default)]
    pub provider_options: WireStreamOptions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget: Option<TurnBudget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_timeout_ms: Option<u64>,
    /// When `true`, filters out all non-`read_only` tools from the model's tool catalog and
    /// enforces fail-closed read-only execution for this run (Plan / inspection mode).
    #[serde(default)]
    pub read_only_mode: bool,
}

impl RunRequest {
    pub fn user_text(session_id: impl Into<String>, text: impl Into<String>) -> Self {
        Self {
            session_id: session_id.into(),
            input: vec![UserContent::text(text)],
            resume: false,
            client_run_id: None,
            parent_run_id: None,
            model: None,
            system_prompt: None,
            tool_choice: None,
            provider_options: WireStreamOptions::default(),
            budget: None,
            tool_timeout_ms: None,
            read_only_mode: false,
        }
    }

    pub fn resume(session_id: impl Into<String>) -> Self {
        Self {
            session_id: session_id.into(),
            input: Vec::new(),
            resume: true,
            client_run_id: None,
            parent_run_id: None,
            model: None,
            system_prompt: None,
            tool_choice: None,
            provider_options: WireStreamOptions::default(),
            budget: None,
            tool_timeout_ms: None,
            read_only_mode: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SteerRequest {
    pub session_id: String,
    pub content: Vec<UserContent>,
}

impl SteerRequest {
    pub fn user_text(session_id: impl Into<String>, text: impl Into<String>) -> Self {
        Self {
            session_id: session_id.into(),
            content: vec![UserContent::text(text)],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SteerOutcome {
    pub accepted: bool,
    pub queued: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CancelRequest {
    pub session_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelOutcome {
    pub cancelled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRequest {
    pub session_id: String,
}

/// External visibility of a session's concurrency slot in `engine@1`.
///
/// Distinguishes actively running turns from brief terminal settlement (`Settling`) and
/// maintenance (`Resetting`) windows that still occupy the slot and reject concurrent runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionSlotState {
    #[default]
    Idle,
    Running,
    Settling,
    Resetting,
}

impl SessionSlotState {
    /// Returns `true` when no run, settlement, or reset currently occupies this session slot.
    pub fn can_accept_run(self) -> bool {
        matches!(self, Self::Idle)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionSnapshot {
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_prompt: Option<String>,
    pub messages: Vec<Message>,
    pub is_running: bool,
    #[serde(default)]
    pub slot_state: SessionSlotState,
}

impl SessionSnapshot {
    /// Returns `true` when the session slot is `Idle` and ready to accept a new run or reset.
    pub fn can_accept_run(&self) -> bool {
        self.slot_state.can_accept_run() && !self.is_running
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Completed,
    BudgetExceeded,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunResult {
    pub session_id: String,
    pub run_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_run_id: Option<String>,
    pub status: RunStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<StopReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_reason: Option<BudgetExceededReason>,
    /// Populated when `status == RunStatus::Failed`, carrying the exact engine/provider failure
    /// classification and human-readable message for both value-face and stream-face callers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<EngineError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_message: Option<AssistantMessage>,
    pub turns: u32,
    pub tool_calls: u32,
    pub usage: Usage,
    /// Queued steer inputs that were not consumed before the run terminated (e.g. on
    /// cancellation, failure, or budget exhaustion), returned verbatim so callers can restore
    /// them to the user input box without losing user text.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unconsumed_steers: Vec<Vec<UserContent>>,
    /// First event envelope sequence number emitted for this run (`1` when started, `0` if none).
    #[serde(default)]
    pub event_seq_start: u64,
    /// Last (terminal) event envelope sequence number emitted for this run.
    #[serde(default)]
    pub event_seq_end: u64,
}

/// Wire schema version for [`AgentEventEnvelope`].
pub const AGENT_EVENT_SCHEMA_VERSION: u16 = 1;

/// Versioned, strictly ordered event envelope emitted by `engine@1::run` streaming surfaces.
///
/// Every streamed event (non-terminal and terminal alike) carries a stable schema version `v`,
/// strictly monotonic per-run `seq` (`1..=result.event_seq_end`), timestamp `ts_ms`,
/// `session_id`, and `run_id` without repeating routing metadata inside every enum variant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentEventEnvelope {
    pub v: u16,
    pub seq: u64,
    pub ts_ms: u64,
    pub session_id: String,
    pub run_id: String,
    pub event: AgentEvent,
}

impl AgentEventEnvelope {
    pub fn is_terminal(&self) -> bool {
        self.event.is_terminal()
    }

    pub fn terminal_result(&self) -> Option<&RunResult> {
        self.event.terminal_result()
    }
}

/// Minimal streaming lifecycle events emitted by `engine@1::run` inside [`AgentEventEnvelope`].
///
/// Note: `ModelEvent` forwards raw `provider@1` events (including provider-level `Done`/`Error`),
/// which are **not** terminal engine events. Callers determine run settlement exclusively from
/// the single terminal `RunCompleted` / `RunBudgetExceeded` / `RunCancelled` / `RunFailed` event.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentEvent {
    RunStarted {
        session_id: String,
        run_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_run_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent_run_id: Option<String>,
    },
    TurnStarted {
        turn: u32,
    },
    ModelEvent {
        turn: u32,
        event: AssistantMessageEvent,
    },
    ToolCallStarted {
        turn: u32,
        tool_call_id: String,
        name: String,
    },
    ToolCallOutputDelta {
        turn: u32,
        tool_call_id: String,
        name: String,
        stream: ToolOutputStreamKind,
        delta: String,
    },
    ToolCallFinished {
        turn: u32,
        result: ToolResultMessage,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        metadata: Option<Value>,
    },
    SteerApplied {
        turn: u32,
        messages: Vec<Message>,
    },
    ContextCompacted {
        turn: u32,
        stage: CompactionStage,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cut_at: Option<usize>,
        tokens_before: usize,
        tokens_after: usize,
        compaction_level: u32,
        /// `true` when LLM compaction summarization failed/returned empty and fell back to the
        /// deterministic prefix digest.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        summarizer_degraded: bool,
    },
    /// Emitted when an in-flight turn's unpersisted streamed text is discarded (e.g. due to
    /// cancellation or mid-stream steer), allowing UIs/observers to retract tentative output.
    TurnWithdrawn {
        turn: u32,
        reason: String,
        #[serde(default)]
        withdrawn_chars: usize,
    },
    ContextOverflowRetry {
        turn: u32,
        attempt: u32,
        compaction_level: u32,
    },
    /// Emitted when consecutive turns experience a prompt KV-cache shortfall above threshold,
    /// attributed to compaction/recovery, idle TTL expiry, or an unexpected (`Unknown`) drift.
    PromptCacheMiss {
        turn: u32,
        cause: crate::context::PromptCacheMissCause,
        missed_tokens: u64,
        prompt_tokens: u64,
        previous_prompt_tokens: u64,
        cache_read_tokens: u64,
    },
    /// Emitted when prefix-rewriting compaction fires repeatedly within a short sliding window.
    CompactionThrash {
        turn: u32,
        rewrite_turns: Vec<u32>,
    },
    /// Emitted after a user hook rule runs (read-only observation).
    HookExecuted {
        event: crate::hooks::HookEvent,
        scope: crate::hooks::HookScope,
        id: String,
        status: String,
        elapsed_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        summary: Option<String>,
    },
    RunCompleted {
        result: RunResult,
    },
    RunBudgetExceeded {
        reason: BudgetExceededReason,
        result: RunResult,
    },
    RunCancelled {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        partial: Option<AssistantMessage>,
        result: RunResult,
    },
    RunFailed {
        error: EngineError,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        partial: Option<AssistantMessage>,
        result: RunResult,
    },
    /// Forward-compatibility fallback for event variants added by newer `engine@1` producers.
    #[serde(other)]
    Unknown,
}

impl AgentEvent {
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::RunCompleted { .. }
                | Self::RunBudgetExceeded { .. }
                | Self::RunCancelled { .. }
                | Self::RunFailed { .. }
        )
    }

    pub fn terminal_result(&self) -> Option<&RunResult> {
        match self {
            Self::RunCompleted { result }
            | Self::RunBudgetExceeded { result, .. }
            | Self::RunCancelled { result, .. }
            | Self::RunFailed { result, .. } => Some(result),
            _ => None,
        }
    }
}

/// Validate that a session message prefix never splits a `ToolCall` from its matching
/// `ToolResult`(s), preserving the invariant required by all LLM adapters across `fork`.
pub fn validate_safe_session_prefix(messages: &[Message]) -> std::result::Result<(), String> {
    let mut pending_ids: Vec<String> = Vec::new();
    for msg in messages {
        match msg {
            Message::ToolResult(tr) => {
                let Some(pos) = pending_ids.iter().position(|id| id == &tr.tool_call_id) else {
                    return Err(format!(
                        "unsafe prefix cut: orphan tool_result `{}` without preceding tool_call",
                        tr.tool_call_id
                    ));
                };
                pending_ids.remove(pos);
            }
            other => {
                if !pending_ids.is_empty() {
                    return Err(format!(
                        "unsafe prefix cut leaves {} dangling tool_call(s) without matching tool_result(s)",
                        pending_ids.len()
                    ));
                }
                if let Message::Assistant(assistant) = other {
                    for block in &assistant.content {
                        if let ContentBlock::ToolCall {
                            id,
                            incomplete: false,
                            ..
                        } = block
                        {
                            pending_ids.push(id.clone());
                        }
                    }
                }
            }
        }
    }
    if !pending_ids.is_empty() {
        return Err(format!(
            "unsafe prefix cut leaves {} dangling tool_call(s) without matching tool_result(s)",
            pending_ids.len()
        ));
    }
    Ok(())
}
