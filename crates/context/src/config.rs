//! Configuration schema, validation, and model-window threshold scaling for `context@1`.

use serde::{Deserialize, Serialize};

pub const DEFAULT_SOFT_PRUNE_TOKENS: usize = 48_000;
pub const DEFAULT_HARD_COMPACT_TOKENS: usize = 80_000;
pub const MAX_AUTO_SOFT_PRUNE_TOKENS: usize = 160_000;
pub const MAX_AUTO_HARD_COMPACT_TOKENS: usize = 240_000;
pub const DEFAULT_KEEP_RECENT_TOOL_RESULTS: usize = 6;
pub const DEFAULT_KEEP_RECENT_MESSAGES: usize = 8;
pub const DEFAULT_FOLDED_RESULT_MIN_BYTES: usize = 512;
pub const DEFAULT_MAX_OVERFLOW_RETRIES: u32 = 2;
pub const DEFAULT_MAX_SUMMARY_TOKENS: u32 = 2048;
pub const REASONING_MIN_SUMMARY_TOKENS: u32 = 8_192;
pub const MAX_OVERFLOW_RETRIES_HARD_CAP: u32 = 8;

pub(crate) const SOFT_WINDOW_PERCENT: usize = 55;
pub(crate) const HARD_WINDOW_PERCENT: usize = 78;
pub(crate) const DEFAULT_RESERVED_OUTPUT_TOKENS: usize = 8_192;
pub(crate) const MAX_RESERVED_OUTPUT_TOKENS: usize = 20_000;

/// Configuration knobs for [`crate::DefaultContextPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ContextPolicyConfig {
    /// Estimated token threshold above which deterministic pruning folds older tool results
    /// while leaving recent tool results and all non-tool messages intact. Automatically scaled
    /// down when the active model reports a smaller `context_window`.
    pub soft_prune_tokens: usize,
    /// Estimated token threshold above which older atomic conversation exchanges are condensed
    /// into a persisted `CompactionCheckpoint` freezing the `<context_summary>` prefix.
    pub hard_compact_tokens: usize,
    /// Number of most-recent `Message::ToolResult` messages preserved verbatim during soft pruning.
    pub keep_recent_tool_results: usize,
    /// Minimum number of trailing messages preserved verbatim during hard compaction.
    pub keep_recent_messages: usize,
    /// Minimum text byte length for an old `ToolResult` to be folded during pruning.
    pub folded_result_min_bytes: usize,
    /// Maximum automatic compaction retry attempts on `ProviderErrorKind::ContextLengthExceeded`.
    pub max_overflow_retries: u32,
}

impl Default for ContextPolicyConfig {
    fn default() -> Self {
        Self {
            soft_prune_tokens: DEFAULT_SOFT_PRUNE_TOKENS,
            hard_compact_tokens: DEFAULT_HARD_COMPACT_TOKENS,
            keep_recent_tool_results: DEFAULT_KEEP_RECENT_TOOL_RESULTS,
            keep_recent_messages: DEFAULT_KEEP_RECENT_MESSAGES,
            folded_result_min_bytes: DEFAULT_FOLDED_RESULT_MIN_BYTES,
            max_overflow_retries: DEFAULT_MAX_OVERFLOW_RETRIES,
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_max_summary_tokens() -> Option<u32> {
    Some(DEFAULT_MAX_SUMMARY_TOKENS)
}

/// Corin plugin configuration for [`crate::ContextPlugin`] (`context@1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ContextPluginConfig {
    pub soft_prune_tokens: usize,
    pub hard_compact_tokens: usize,
    pub keep_recent_tool_results: usize,
    pub keep_recent_messages: usize,
    pub folded_result_min_bytes: usize,
    pub max_overflow_retries: u32,
    #[serde(default = "default_true")]
    pub auto_summarize: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary_model_alias: Option<String>,
    #[serde(
        default = "default_max_summary_tokens",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_summary_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary_prompt: Option<String>,
}

impl Default for ContextPluginConfig {
    fn default() -> Self {
        let policy = ContextPolicyConfig::default();
        Self {
            soft_prune_tokens: policy.soft_prune_tokens,
            hard_compact_tokens: policy.hard_compact_tokens,
            keep_recent_tool_results: policy.keep_recent_tool_results,
            keep_recent_messages: policy.keep_recent_messages,
            folded_result_min_bytes: policy.folded_result_min_bytes,
            max_overflow_retries: policy.max_overflow_retries,
            auto_summarize: true,
            summary_model_alias: None,
            max_summary_tokens: Some(DEFAULT_MAX_SUMMARY_TOKENS),
            summary_prompt: None,
        }
    }
}

impl ContextPluginConfig {
    pub fn to_policy_config(&self) -> ContextPolicyConfig {
        ContextPolicyConfig {
            soft_prune_tokens: self.soft_prune_tokens,
            hard_compact_tokens: self.hard_compact_tokens,
            keep_recent_tool_results: self.keep_recent_tool_results,
            keep_recent_messages: self.keep_recent_messages,
            folded_result_min_bytes: self.folded_result_min_bytes,
            max_overflow_retries: self.max_overflow_retries,
        }
    }
}

pub fn validate_config(cfg: &ContextPluginConfig) -> Result<(), Vec<String>> {
    let mut issues = Vec::new();
    if cfg.soft_prune_tokens == 0 {
        issues.push("soft_prune_tokens must be >= 1".to_string());
    }
    if cfg.hard_compact_tokens == 0 {
        issues.push("hard_compact_tokens must be >= 1".to_string());
    }
    if cfg.hard_compact_tokens < cfg.soft_prune_tokens {
        issues.push(format!(
            "hard_compact_tokens ({}) must be >= soft_prune_tokens ({})",
            cfg.hard_compact_tokens, cfg.soft_prune_tokens
        ));
    }
    if cfg.folded_result_min_bytes == 0 {
        issues.push("folded_result_min_bytes must be >= 1".to_string());
    }
    if cfg.max_overflow_retries > MAX_OVERFLOW_RETRIES_HARD_CAP {
        issues.push(format!(
            "max_overflow_retries ({}) must be <= {MAX_OVERFLOW_RETRIES_HARD_CAP}",
            cfg.max_overflow_retries
        ));
    }
    if let Some(alias) = &cfg.summary_model_alias {
        if alias.trim().is_empty() {
            issues.push("summary_model_alias must not be empty when set".to_string());
        }
    }
    if cfg.max_summary_tokens == Some(0) {
        issues.push("max_summary_tokens must be >= 1 when set".to_string());
    }
    if let Some(prompt) = &cfg.summary_prompt {
        if prompt.trim().is_empty() {
            issues.push("summary_prompt must not be empty when set".to_string());
        }
    }
    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues)
    }
}

/// Resolve effective `(soft_prune_tokens, hard_compact_tokens)` taking the active model's
/// `context_window` and `max_output_tokens` into account.
///
/// - When `cfg` uses the built-in defaults (`DEFAULT_SOFT_PRUNE_TOKENS` /
///   `DEFAULT_HARD_COMPACT_TOKENS`), thresholds scale both **down** for small windows and **up**
///   (bounded by `MAX_AUTO_SOFT_PRUNE_TOKENS` / `MAX_AUTO_HARD_COMPACT_TOKENS`) for large
///   128k–1M windows, avoiding premature KV-cache-breaking pruning on large-context models.
/// - When the caller sets explicit custom thresholds, those overrides are respected (still capped
///   by the model's usable window percentages so small models never overflow).
pub(crate) fn effective_token_thresholds(
    cfg: &ContextPolicyConfig,
    model_context_window: Option<u32>,
    model_max_output_tokens: Option<u32>,
) -> (usize, usize) {
    let Some(win) = model_context_window.filter(|&w| w > 0) else {
        return (cfg.soft_prune_tokens, cfg.hard_compact_tokens);
    };
    let win_usize = win as usize;
    let reserved_out = model_max_output_tokens
        .filter(|&m| m > 0)
        .map_or(DEFAULT_RESERVED_OUTPUT_TOKENS, |m| m as usize)
        .min(MAX_RESERVED_OUTPUT_TOKENS)
        .min(win_usize / 4);
    let usable = win_usize.saturating_sub(reserved_out).min(win_usize);
    let soft_from_window = ((usable * SOFT_WINDOW_PERCENT) / 100).max(1).min(win_usize);
    let hard_from_window = ((usable * HARD_WINDOW_PERCENT) / 100)
        .max(soft_from_window.saturating_add(1))
        .min(win_usize);

    let soft = if cfg.soft_prune_tokens == DEFAULT_SOFT_PRUNE_TOKENS {
        soft_from_window.min(MAX_AUTO_SOFT_PRUNE_TOKENS)
    } else {
        cfg.soft_prune_tokens.min(soft_from_window)
    };
    let hard = if cfg.hard_compact_tokens == DEFAULT_HARD_COMPACT_TOKENS {
        hard_from_window.min(MAX_AUTO_HARD_COMPACT_TOKENS).max(soft)
    } else {
        cfg.hard_compact_tokens.min(hard_from_window).max(soft)
    };
    (soft, hard)
}

pub(crate) fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut idx = max_bytes;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

pub(crate) fn ceil_char_boundary(s: &str, min_bytes: usize) -> usize {
    if min_bytes >= s.len() {
        return s.len();
    }
    let mut idx = min_bytes;
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}
