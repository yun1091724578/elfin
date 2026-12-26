#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Tier-1 Corin context management plugin (`context@1`).
//!
//! Provides KV-cache-friendly [`CompactionCheckpoint`] prefix projection, deterministic
//! `microCompact` tool-result pruning, head+tail summarization (`provider@1::complete`),
//! bounded `ContextLengthExceeded` escalation, and language/media-aware token estimation.
//! Also exposes [`DefaultContextPolicy`] and [`estimate_context_tokens`] directly for zero-copy
//! offline evaluation harnesses (`elfin-eval`).

mod artifacts;
pub mod config;
mod digest;
pub mod error;
pub mod estimate;
mod file_ops;
mod hard_compact;
pub mod plugin;
pub mod policy;
mod projection;
mod prune;
pub mod service;
mod skill_ops;
pub mod summarizer;
#[cfg(test)]
mod summary_tests;
#[cfg(test)]
mod tests;

pub use config::{
    validate_config, ContextPluginConfig, ContextPolicyConfig, DEFAULT_FOLDED_RESULT_MIN_BYTES,
    DEFAULT_HARD_COMPACT_TOKENS, DEFAULT_KEEP_RECENT_MESSAGES, DEFAULT_KEEP_RECENT_TOOL_RESULTS,
    DEFAULT_MAX_OVERFLOW_RETRIES, DEFAULT_MAX_SUMMARY_TOKENS, DEFAULT_SOFT_PRUNE_TOKENS,
    MAX_OVERFLOW_RETRIES_HARD_CAP, REASONING_MIN_SUMMARY_TOKENS,
};
pub use error::{
    to_abi_error_payload, ContextError, ContextErrorKind, ContextResult, ERROR_CODE_CANCELLED,
    ERROR_CODE_CONFIG, ERROR_CODE_OVERFLOW_UNRECOVERABLE, ERROR_CODE_PROTOCOL,
    ERROR_CODE_SUMMARIZE_FAILED,
};
pub use estimate::estimate_context_tokens;
pub use plugin::ContextPlugin;
pub use policy::{ContextPolicy, ContextView, DefaultContextPolicy, PreparedContext};
pub use service::ContextService;
pub use summarizer::{
    ContextSummarizer, ProviderContextSummarizer, SummarizeRequest, SummaryOutput,
};

pub use elfin_ir::{
    CompactionCheckpoint, CompactionDecision, CompactionStage, ContextEstimateRequest,
    ContextEstimateResponse, ContextOverflowRequest, ContextOverflowResponse,
    ContextPrepareRequest, ContextPrepareResponse, UsageCheckpoint, CONTEXT_SERVICE_KEY,
};
