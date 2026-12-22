//! Configuration schema, validation, and model-window threshold scaling for `context@1`.

use serde::{Deserialize, Serialize};

pub const DEFAULT_SOFT_PRUNE_TOKENS: usize = 48_000;
pub const DEFAULT_HARD_COMPACT_TOKENS: usize = 80_000;
pub const DEFAULT_KEEP_RECENT_TOOL_RESULTS: usize = 6;
pub const DEFAULT_KEEP_RECENT_MESSAGES: usize = 8;
pub const DEFAULT_FOLDED_RESULT_MIN_BYTES: usize = 8_192;
pub const DEFAULT_MAX_OVERFLOW_RETRIES: u32 = 2;
pub const DEFAULT_MAX_SUMMARY_TOKENS: u32 = 2048;
pub const REASONING_MIN_SUMMARY_TOKENS: u32 = 8_192;
pub const MAX_OVERFLOW_RETRIES_HARD_CAP: u32 = 8;

pub(crate) const RETAIN_USABLE_PERCENT: usize = 15;
pub(crate) const CUSTOM_RETAIN_MIN_HARD_TOKENS: usize = 16_000;
pub(crate) const DEFAULT_MAX_RETAIN_TOKENS: usize = 64_000;
pub(crate) const SATISFIED_TRIGGER_PERCENT: usize = 75;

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
    /// Preserve active skill L2 payloads within bounded Stage 1/Stage 2 compaction budgets.
    #[serde(default = "default_true")]
    pub preserve_active_skills: bool,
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
            preserve_active_skills: true,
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
    #[serde(default = "default_max_summary_tokens")]
    pub max_summary_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary_prompt: Option<String>,
    #[serde(default = "default_true")]
    pub preserve_active_skills: bool,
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
            preserve_active_skills: policy.preserve_active_skills,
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
            preserve_active_skills: self.preserve_active_skills,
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

/// Model-derived compaction budgets controlling when prefix-rewriting compaction starts,
/// when model-free pruning is sufficient, and how many recent tokens remain verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EffectiveBudgets {
    /// Threshold above which mid-turn compaction starts. Below this line (and without a booked
    /// turn-boundary pass), history stays 100% append-only so provider KV prompt caches are never
    /// broken prematurely.
    pub(crate) trigger_tokens: usize,
    /// Turn-boundary high-water mark (`7/8 * trigger` in iCode `budgets.py`): a user turn ending
    /// above this line books a boundary compaction pass for the start of the next user turn.
    pub(crate) force_tokens: usize,
    /// Post-prune satisfaction target (`6/8 * trigger` in iCode `budgets.py`): when Stage 1
    /// model-free pruning brings context at or below `satisfied_tokens`, stop without calling the
    /// LLM summarizer (and re-arm future turn-boundary bookings).
    pub(crate) satisfied_tokens: usize,
    /// Post-compaction stop goal (`5/8 * trigger` in iCode `budgets.py`) once a compaction pass
    /// starts, freeing generous headroom before the next prefix rewrite.
    pub(crate) target_tokens: usize,
    /// Hard compaction escalation threshold (equals `trigger_tokens` for the default single-gate
    /// policy; preserves caller-configured separation when explicit overrides are supplied).
    pub(crate) hard_tokens: usize,
    /// Token budget of trailing messages preserved verbatim during pruning and summarization
    /// (`0` when running without a model window or under tiny explicit test thresholds).
    pub(crate) retain_tokens: usize,
    /// Effective minimum tool-result byte length eligible for Stage 1 pruning (scales down only on
    /// tiny `< 8K`-token windows so a single tool result cannot occupy > 25% of the window while
    /// refusing to fold; stays exact `8_192` on all `>= 16K` windows).
    pub(crate) min_fold_bytes: usize,
}

/// Resolve model-derived [`EffectiveBudgets`] from `(context_window, max_output_tokens)` using
/// the Tier-0 iCode 4-line ladder (`5/8 target`, `6/8 satisfied`, `7/8 force`, `8/8 trigger`).
pub(crate) fn effective_budgets(
    cfg: &ContextPolicyConfig,
    model_context_window: Option<u32>,
    model_max_output_tokens: Option<u32>,
) -> EffectiveBudgets {
    let Some(win) = model_context_window.filter(|&w| w > 0) else {
        let force = ((7 * cfg.hard_compact_tokens + 4) / 8)
            .min(cfg.hard_compact_tokens.saturating_sub(1))
            .max(1);
        let target = ((5 * cfg.soft_prune_tokens + 4) / 8).max(1);
        return EffectiveBudgets {
            trigger_tokens: cfg.soft_prune_tokens,
            force_tokens: force,
            satisfied_tokens: cfg.hard_compact_tokens,
            target_tokens: target,
            hard_tokens: cfg.hard_compact_tokens,
            retain_tokens: 0,
            min_fold_bytes: cfg.folded_result_min_bytes,
        };
    };
    let lines = elfin_ir::derive_model_compaction_lines(win, model_max_output_tokens);
    let auto_trigger = lines.trigger_tokens;
    let auto_retain = ((lines.usable_tokens * RETAIN_USABLE_PERCENT) / 100)
        .min(DEFAULT_MAX_RETAIN_TOKENS)
        .min(auto_trigger / 3)
        .max(1);

    let auto_min_fold_bytes = if cfg.folded_result_min_bytes == DEFAULT_FOLDED_RESULT_MIN_BYTES {
        DEFAULT_FOLDED_RESULT_MIN_BYTES.min(auto_trigger.max(256))
    } else {
        cfg.folded_result_min_bytes
    };

    let using_default_thresholds = cfg.soft_prune_tokens == DEFAULT_SOFT_PRUNE_TOKENS
        && cfg.hard_compact_tokens == DEFAULT_HARD_COMPACT_TOKENS;
    if using_default_thresholds {
        return EffectiveBudgets {
            trigger_tokens: lines.trigger_tokens,
            force_tokens: lines.force_tokens,
            satisfied_tokens: lines.satisfied_tokens,
            target_tokens: lines.target_tokens,
            hard_tokens: lines.trigger_tokens,
            retain_tokens: auto_retain,
            min_fold_bytes: auto_min_fold_bytes,
        };
    }

    // Resolve explicit `hard_compact_tokens` first so setting ONLY a custom hard cap never gets
    // overridden upward by an uncustomized `auto_trigger` (maintaining `1 <= trigger <= hard <= auto_trigger`).
    let hard_tokens = if cfg.hard_compact_tokens == DEFAULT_HARD_COMPACT_TOKENS {
        auto_trigger
    } else {
        cfg.hard_compact_tokens.min(auto_trigger).max(1)
    };
    let trigger_tokens = if cfg.soft_prune_tokens == DEFAULT_SOFT_PRUNE_TOKENS {
        hard_tokens
    } else {
        cfg.soft_prune_tokens.min(hard_tokens).max(1)
    };
    let satisfied_tokens = if hard_tokens > trigger_tokens {
        hard_tokens
    } else {
        ((trigger_tokens * SATISFIED_TRIGGER_PERCENT) / 100).max(1)
    };
    let force_tokens = ((7 * hard_tokens + 4) / 8)
        .min(hard_tokens.saturating_sub(1))
        .max(1);
    let target_tokens = ((5 * trigger_tokens + 4) / 8).min(satisfied_tokens).max(1);
    let retain_tokens = if hard_tokens < CUSTOM_RETAIN_MIN_HARD_TOKENS {
        0
    } else {
        ((hard_tokens * RETAIN_USABLE_PERCENT) / 100)
            .clamp(1, DEFAULT_MAX_RETAIN_TOKENS)
            .min(hard_tokens / 2)
    };
    EffectiveBudgets {
        trigger_tokens,
        force_tokens,
        satisfied_tokens,
        target_tokens,
        hard_tokens,
        retain_tokens,
        min_fold_bytes: auto_min_fold_bytes,
    }
}

/// Resolve effective `(trigger_tokens, hard_tokens)` taking the active model's `context_window`
/// and `max_output_tokens` into account.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn effective_token_thresholds(
    cfg: &ContextPolicyConfig,
    model_context_window: Option<u32>,
    model_max_output_tokens: Option<u32>,
) -> (usize, usize) {
    let b = effective_budgets(cfg, model_context_window, model_max_output_tokens);
    (b.trigger_tokens, b.hard_tokens)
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
