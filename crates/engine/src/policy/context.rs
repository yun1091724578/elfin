//! In-process [`ContextPolicy`] for deterministic tool-output pruning (`microCompact`),
//! optional LLM/custom summarization, and bounded `ContextLengthExceeded` overflow recovery.

use crate::error::{EngineError, EngineResult};
use crate::run::PROVIDER_SERVICE_KEY;
use cordis::core::{BoxFuture, CallOptions, CancelToken, Ctx};
use cordis_agent_ir::{
    AssistantMessage, ContentBlock, Context, Message, ModelRef, ProviderCallRequest, ToolChoice,
    ToolDefinition, ToolResultMessage, UserContent, WireStreamOptions,
};
use std::sync::Arc;

pub const DEFAULT_SOFT_PRUNE_TOKENS: usize = 48_000;
pub const DEFAULT_HARD_COMPACT_TOKENS: usize = 80_000;
pub const DEFAULT_KEEP_RECENT_TOOL_RESULTS: usize = 6;
pub const DEFAULT_KEEP_RECENT_MESSAGES: usize = 8;
pub const DEFAULT_FOLDED_RESULT_MIN_BYTES: usize = 512;
pub const DEFAULT_MAX_OVERFLOW_RETRIES: u32 = 2;

/// Immutable input snapshot handed to [`ContextPolicy`] before each `provider@1` turn.
pub struct ContextView<'a> {
    pub session_id: &'a str,
    pub run_id: &'a str,
    pub turn: u32,
    pub model_alias: Option<&'a str>,
    pub system_prompt: Option<&'a str>,
    pub messages: &'a [Message],
    pub tools: &'a [ToolDefinition],
    pub tool_choice: Option<&'a ToolChoice>,
    /// Cumulative compaction level for this run (`0` = normal; `>= 1` = escalated after
    /// `ProviderErrorKind::ContextLengthExceeded`).
    pub compaction_level: u32,
    pub ctx: &'a Ctx,
    pub cancel: &'a CancelToken,
}

/// Request handed to a [`ContextSummarizer`] when condensing older history prefix messages.
pub struct SummarizeRequest<'a> {
    pub session_id: &'a str,
    pub run_id: &'a str,
    pub model_alias: Option<&'a str>,
    pub messages: &'a [Message],
    pub ctx: &'a Ctx,
    pub cancel: &'a CancelToken,
}

/// Pluggable summarizer used by [`DefaultContextPolicy`] during hard context compaction.
pub trait ContextSummarizer: Send + Sync {
    fn summarize(&self, req: SummarizeRequest<'_>) -> BoxFuture<EngineResult<String>>;
}

/// Built-in summarizer delegating compaction summary generation to Cordis `"provider@1::complete"`
/// (100% Tier-2 decoupled, respecting cooperative cancellation).
#[derive(Debug, Clone, Default)]
pub struct ProviderContextSummarizer {
    /// Optional dedicated cheaper/faster model alias for compaction summaries; falls back to the
    /// active run's model alias when `None`.
    pub model_alias: Option<String>,
    pub max_summary_tokens: Option<u32>,
}

impl ProviderContextSummarizer {
    pub fn new(model_alias: Option<String>) -> Self {
        Self {
            model_alias,
            max_summary_tokens: Some(1024),
        }
    }
}

impl ContextSummarizer for ProviderContextSummarizer {
    fn summarize(&self, req: SummarizeRequest<'_>) -> BoxFuture<EngineResult<String>> {
        let ctx = req.ctx.clone();
        let cancel = req.cancel.clone();
        let model = self
            .model_alias
            .clone()
            .or_else(|| req.model_alias.map(str::to_string))
            .map(ModelRef::Alias);
        let digest_input = render_messages_for_summary(req.messages, 24_000);
        let max_tokens = self.max_summary_tokens;

        Box::pin(async move {
            let call_req = ProviderCallRequest {
                model,
                context: Context {
                    system_prompt: Some(
                        "Summarize the earlier agent conversation concisely for continuation. Preserve user goals, key file paths, decisions, completed tool effects, and unresolved errors. Do not invent facts."
                            .to_string(),
                    ),
                    messages: vec![Message::user_text(digest_input)],
                    tools: Vec::new(),
                    tool_choice: None,
                },
                options: WireStreamOptions {
                    max_tokens,
                    ..WireStreamOptions::default()
                },
            };
            let req_val = serde_json::to_value(&call_req).map_err(|e| {
                EngineError::protocol(format!("failed to serialize compaction request: {e}"))
            })?;
            let raw = ctx
                .call_iface_with(
                    PROVIDER_SERVICE_KEY,
                    1,
                    "complete",
                    req_val,
                    CallOptions::new().with_cancel(cancel),
                )
                .await
                .map_err(|e| {
                    EngineError::protocol(format!("compaction summarizer call failed: {e}"))
                })?;
            let msg: AssistantMessage = serde_json::from_value(raw).map_err(|e| {
                EngineError::protocol(format!(
                    "compaction summarizer returned invalid AssistantMessage: {e}"
                ))
            })?;
            let text = msg.text();
            if text.trim().is_empty() {
                return Err(EngineError::protocol(
                    "compaction summarizer returned empty summary",
                ));
            }
            Ok(text)
        })
    }
}

/// Decision trait controlling how authoritative session history is projected into the per-turn
/// [`Context`] sent to `provider@1` and how `ContextLengthExceeded` overflows are recovered.
pub trait ContextPolicy: Send + Sync {
    /// Build the [`Context`] for an upcoming provider turn.
    fn prepare_context(&self, view: ContextView<'_>) -> BoxFuture<EngineResult<Context>>;

    /// Invoked when `provider@1` rejects an uncommitted turn with `ContextLengthExceeded`.
    /// Returns `Ok(Some(compacted))` to retry the turn with a strictly smaller context, or
    /// `Ok(None)` to stop retrying and surface the error.
    fn on_context_overflow(
        &self,
        view: ContextView<'_>,
        attempt: u32,
    ) -> BoxFuture<EngineResult<Option<Context>>> {
        let _ = (view, attempt);
        Box::pin(async { Ok(None) })
    }
}

/// Configuration knobs for [`DefaultContextPolicy`].
#[derive(Debug, Clone)]
pub struct ContextPolicyConfig {
    /// Estimated token threshold above which deterministic pruning folds older tool results
    /// while leaving recent tool results and all non-tool messages intact.
    pub soft_prune_tokens: usize,
    /// Estimated token threshold above which older atomic conversation exchanges are condensed
    /// into a single `<context_summary>` message (via optional summarizer or deterministic digest).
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

/// Production-ready two-stage context policy (ADR 0002 Step C):
/// 1. Below `soft_prune_tokens` (and `compaction_level == 0`): zero mutation (100% KV-cache hit);
/// 2. Above `soft_prune_tokens`: deterministic `microCompact` folds old `ToolResult` payloads
///    while preserving every `Assistant(ToolCall) -> ToolResult` 1:1 pairing;
/// 3. Above `hard_compact_tokens` or on `ContextLengthExceeded`: cuts cleanly at atomic exchange
///    boundaries and replaces older prefix with a `<context_summary>` (LLM summarizer if attached,
///    otherwise deterministic structured digest).
#[derive(Clone, Default)]
pub struct DefaultContextPolicy {
    config: ContextPolicyConfig,
    summarizer: Option<Arc<dyn ContextSummarizer>>,
}

impl DefaultContextPolicy {
    pub fn new(config: ContextPolicyConfig) -> Self {
        Self {
            config,
            summarizer: None,
        }
    }

    pub fn with_summarizer(mut self, summarizer: Arc<dyn ContextSummarizer>) -> Self {
        self.summarizer = Some(summarizer);
        self
    }

    pub fn config(&self) -> &ContextPolicyConfig {
        &self.config
    }
}

impl ContextPolicy for DefaultContextPolicy {
    fn prepare_context(&self, view: ContextView<'_>) -> BoxFuture<EngineResult<Context>> {
        let cfg = self.config.clone();
        let summarizer = self.summarizer.clone();
        let system_prompt = view.system_prompt.map(str::to_string);
        let messages = view.messages.to_vec();
        let tools = view.tools.to_vec();
        let tool_choice = view.tool_choice.cloned();
        let level = view.compaction_level;
        let session_id = view.session_id.to_string();
        let run_id = view.run_id.to_string();
        let model_alias = view.model_alias.map(str::to_string);
        let ctx = view.ctx.clone();
        let cancel = view.cancel.clone();

        Box::pin(async move {
            let projected = project_messages(
                &cfg,
                summarizer.as_deref(),
                system_prompt.as_deref(),
                messages,
                &tools,
                level,
                &session_id,
                &run_id,
                model_alias.as_deref(),
                &ctx,
                &cancel,
            )
            .await;
            Ok(Context {
                system_prompt,
                messages: projected,
                tools,
                tool_choice,
            })
        })
    }

    fn on_context_overflow(
        &self,
        view: ContextView<'_>,
        attempt: u32,
    ) -> BoxFuture<EngineResult<Option<Context>>> {
        if attempt > self.config.max_overflow_retries {
            return Box::pin(async { Ok(None) });
        }
        let cfg = self.config.clone();
        let summarizer = self.summarizer.clone();
        let system_prompt = view.system_prompt.map(str::to_string);
        let original_messages = view.messages.to_vec();
        let tools = view.tools.to_vec();
        let tool_choice = view.tool_choice.cloned();
        let escalated_level = view.compaction_level.saturating_add(attempt);
        let session_id = view.session_id.to_string();
        let run_id = view.run_id.to_string();
        let model_alias = view.model_alias.map(str::to_string);
        let ctx = view.ctx.clone();
        let cancel = view.cancel.clone();

        Box::pin(async move {
            let projected = project_messages(
                &cfg,
                summarizer.as_deref(),
                system_prompt.as_deref(),
                original_messages,
                &tools,
                escalated_level,
                &session_id,
                &run_id,
                model_alias.as_deref(),
                &ctx,
                &cancel,
            )
            .await;
            Ok(Some(Context {
                system_prompt,
                messages: projected,
                tools,
                tool_choice,
            }))
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn project_messages(
    cfg: &ContextPolicyConfig,
    summarizer: Option<&dyn ContextSummarizer>,
    system_prompt: Option<&str>,
    mut messages: Vec<Message>,
    tools: &[ToolDefinition],
    compaction_level: u32,
    session_id: &str,
    run_id: &str,
    model_alias: Option<&str>,
    ctx: &Ctx,
    cancel: &CancelToken,
) -> Vec<Message> {
    let orig_bytes = messages
        .iter()
        .map(message_byte_len)
        .fold(0usize, usize::saturating_add);
    let est = estimate_context_tokens(system_prompt, &messages, tools);
    if compaction_level == 0 && est <= cfg.soft_prune_tokens {
        return messages;
    }

    // Stage 1: Deterministic pruning (`microCompact`) of older ToolResults, preserving 1:1 pairing.
    let tr_count = messages
        .iter()
        .filter(|m| matches!(m, Message::ToolResult(_)))
        .count();
    let keep_recent_tr = match compaction_level {
        0 => cfg.keep_recent_tool_results,
        // On first overflow, keep at most 1 recent result only when multiple results exist;
        // if a single huge tool result triggered overflow, fold it too so retry strictly shrinks.
        1 => usize::from(tr_count > 1),
        _ => 0,
    };
    let min_fold_bytes = if compaction_level >= 1 {
        cfg.folded_result_min_bytes.min(128)
    } else {
        cfg.folded_result_min_bytes
    };
    let preview_bytes = if compaction_level >= 2 { 64 } else { 160 };
    prune_old_tool_results(&mut messages, keep_recent_tr, min_fold_bytes, preview_bytes);

    let est_after_prune = estimate_context_tokens(system_prompt, &messages, tools);
    if compaction_level == 0 && est_after_prune <= cfg.hard_compact_tokens {
        return messages;
    }

    // Stage 2: Hard compaction at safe atomic-exchange boundaries (never breaking ToolCall->ToolResult).
    let keep_tail = match compaction_level {
        0 => cfg.keep_recent_messages.max(2),
        1 => (cfg.keep_recent_messages / 2).max(2),
        _ => 1,
    };
    if let Some(cut_idx) = find_safe_compaction_cut(&messages, keep_tail, compaction_level >= 1) {
        let prefix = &messages[..cut_idx];
        let summary_text = match summarizer {
            Some(s) if !cancel.is_cancelled() => {
                match s
                    .summarize(SummarizeRequest {
                        session_id,
                        run_id,
                        model_alias,
                        messages: prefix,
                        ctx,
                        cancel,
                    })
                    .await
                {
                    Ok(text) if !text.trim().is_empty() => text,
                    _ => deterministic_prefix_digest(prefix),
                }
            }
            _ => deterministic_prefix_digest(prefix),
        };
        let summary_ts = messages.get(cut_idx).map(message_timestamp).unwrap_or(0);
        let mut compacted = Vec::with_capacity(1 + messages.len() - cut_idx);
        compacted.push(Message::User {
            content: vec![UserContent::text(format!(
                "<context_summary compacted_messages=\"{cut_idx}\">\n{summary_text}\n</context_summary>"
            ))],
            timestamp: summary_ts,
        });
        compacted.extend_from_slice(&messages[cut_idx..]);
        return compacted;
    }

    // Stage 3 (extreme fallback on overflow when a single huge exchange didn't shrink):
    // aggressively trim oversized user/tool blocks so retries strictly shrink.
    let cur_bytes = messages
        .iter()
        .map(message_byte_len)
        .fold(0usize, usize::saturating_add);
    if compaction_level >= 1 && cur_bytes >= orig_bytes {
        shrink_extreme_messages(&mut messages, 1024);
    }
    messages
}

/// Conservative token estimator (~4 UTF-8 bytes per token) across system prompt, messages, and
/// serialized tool schemas. Fast and zero-dependency.
pub fn estimate_context_tokens(
    system_prompt: Option<&str>,
    messages: &[Message],
    tools: &[ToolDefinition],
) -> usize {
    let mut bytes = system_prompt.map_or(0, str::len);
    for msg in messages {
        bytes = bytes.saturating_add(message_byte_len(msg));
    }
    for tool in tools {
        bytes = bytes.saturating_add(tool.name.len());
        bytes = bytes.saturating_add(tool.description.len());
        bytes = bytes.saturating_add(tool.parameters.to_string().len());
    }
    bytes.div_ceil(4)
}

pub(crate) fn context_byte_size(ctx: &Context) -> usize {
    let mut bytes = ctx.system_prompt.as_deref().map_or(0, str::len);
    for msg in &ctx.messages {
        bytes = bytes.saturating_add(message_byte_len(msg));
    }
    bytes
}

fn message_byte_len(msg: &Message) -> usize {
    match msg {
        Message::User { content, .. } => user_content_bytes(content),
        Message::Assistant(asst) => asst
            .content
            .iter()
            .map(|b| match b {
                ContentBlock::Text { text, .. } => text.len(),
                ContentBlock::Thinking { thinking, .. } => thinking.len(),
                ContentBlock::RedactedThinking { data } => data.len(),
                ContentBlock::ToolCall {
                    name,
                    raw_arguments,
                    arguments,
                    ..
                } => name.len() + raw_arguments.len().max(arguments.to_string().len()),
            })
            .fold(0usize, usize::saturating_add),
        Message::ToolResult(tr) => tr.tool_name.len() + user_content_bytes(&tr.content),
    }
}

fn user_content_bytes(content: &[UserContent]) -> usize {
    content
        .iter()
        .map(|c| match c {
            UserContent::Text { text } => text.len(),
            UserContent::Image(img) => img.data.len(),
        })
        .fold(0usize, usize::saturating_add)
}

fn message_timestamp(msg: &Message) -> u64 {
    match msg {
        Message::User { timestamp, .. } => *timestamp,
        Message::Assistant(a) => a.timestamp,
        Message::ToolResult(tr) => tr.timestamp,
    }
}

fn prune_old_tool_results(
    messages: &mut [Message],
    keep_recent: usize,
    min_fold_bytes: usize,
    preview_bytes: usize,
) {
    let tr_indices: Vec<usize> = messages
        .iter()
        .enumerate()
        .filter_map(|(i, m)| matches!(m, Message::ToolResult(_)).then_some(i))
        .collect();
    if tr_indices.len() <= keep_recent {
        return;
    }
    let fold_count = tr_indices.len() - keep_recent;
    for &idx in &tr_indices[..fold_count] {
        if let Message::ToolResult(tr) = &mut messages[idx] {
            fold_tool_result(tr, min_fold_bytes, preview_bytes);
        }
    }
}

fn fold_tool_result(tr: &mut ToolResultMessage, min_fold_bytes: usize, preview_bytes: usize) {
    let orig_bytes = user_content_bytes(&tr.content);
    if orig_bytes < min_fold_bytes {
        return;
    }
    let mut text_buf = String::new();
    let mut image_count = 0usize;
    for item in &tr.content {
        match item {
            UserContent::Text { text } => {
                if !text_buf.is_empty() {
                    text_buf.push('\n');
                }
                text_buf.push_str(text);
            }
            UserContent::Image(_) => image_count += 1,
        }
    }
    let preview = utf8_prefix(text_buf.trim(), preview_bytes).replace('\n', " ");
    let img_note = if image_count > 0 {
        format!(", {image_count} image(s) omitted")
    } else {
        String::new()
    };
    let status = if tr.is_error { "error" } else { "ok" };
    tr.content = vec![UserContent::text(format!(
        "[pruned old tool_result for `{}` ({status}, {orig_bytes} bytes{img_note}): {preview}...]",
        tr.tool_name
    ))];
}

/// Partition `messages` into indivisible atomic exchange groups so compaction NEVER splits an
/// `Assistant(ToolCall)` from its immediately following `ToolResult` messages.
fn find_safe_compaction_cut(
    messages: &[Message],
    keep_recent_messages: usize,
    allow_short_cut: bool,
) -> Option<usize> {
    if !allow_short_cut && messages.len() <= keep_recent_messages {
        return None;
    }
    let mut group_starts: Vec<usize> = Vec::new();
    let mut i = 0usize;
    while i < messages.len() {
        group_starts.push(i);
        match &messages[i] {
            Message::Assistant(_) => {
                i += 1;
                while i < messages.len() && matches!(messages[i], Message::ToolResult(_)) {
                    i += 1;
                }
            }
            _ => {
                i += 1;
            }
        }
    }
    if group_starts.len() <= 1 {
        return None;
    }

    let target_start = messages.len().saturating_sub(keep_recent_messages);
    // Pick the largest group start `<= target_start` that is strictly `> 0`; when overflowing a
    // short history (`allow_short_cut`), fall back to the first safe group boundary (`group_starts[1]`).
    let candidate = group_starts
        .iter()
        .copied()
        .filter(|&s| s > 0 && s <= target_start)
        .max()
        .or_else(|| group_starts.get(1).copied());
    candidate.filter(|&cut| cut > 0 && cut < messages.len())
}

fn deterministic_prefix_digest(prefix: &[Message]) -> String {
    let mut lines = Vec::new();
    let mut tool_counts: std::collections::BTreeMap<&str, usize> =
        std::collections::BTreeMap::new();
    for msg in prefix {
        match msg {
            Message::User { content, .. } => {
                let text = content
                    .iter()
                    .filter_map(|c| match c {
                        UserContent::Text { text } => Some(text.as_str()),
                        UserContent::Image(_) => None,
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                let snippet = utf8_prefix(text.trim(), 160).replace('\n', " ");
                if !snippet.is_empty() && lines.len() < 12 {
                    lines.push(format!("- user: {snippet}"));
                }
            }
            Message::Assistant(asst) => {
                let text = asst.text();
                let snippet = utf8_prefix(text.trim(), 140).replace('\n', " ");
                if !snippet.is_empty() && lines.len() < 12 {
                    lines.push(format!("- assistant: {snippet}"));
                }
            }
            Message::ToolResult(tr) => {
                *tool_counts.entry(tr.tool_name.as_str()).or_insert(0) += 1;
            }
        }
    }
    if !tool_counts.is_empty() {
        let summary: Vec<String> = tool_counts
            .into_iter()
            .map(|(name, count)| format!("{name}×{count}"))
            .collect();
        lines.push(format!("- earlier tools executed: {}", summary.join(", ")));
    }
    if lines.is_empty() {
        format!("Compacted {} earlier message(s).", prefix.len())
    } else {
        lines.join("\n")
    }
}

fn render_messages_for_summary(messages: &[Message], max_bytes: usize) -> String {
    let mut out = String::new();
    for msg in messages {
        if out.len() >= max_bytes {
            out.push_str("\n[... truncated ...]");
            break;
        }
        match msg {
            Message::User { content, .. } => {
                let text = content
                    .iter()
                    .filter_map(|c| match c {
                        UserContent::Text { text } => Some(text.as_str()),
                        UserContent::Image(_) => None,
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                out.push_str("USER: ");
                out.push_str(utf8_prefix(&text, 600));
                out.push('\n');
            }
            Message::Assistant(asst) => {
                let text = asst.text();
                if !text.is_empty() {
                    out.push_str("ASSISTANT: ");
                    out.push_str(utf8_prefix(&text, 600));
                    out.push('\n');
                }
            }
            Message::ToolResult(tr) => {
                let text = tr
                    .content
                    .iter()
                    .filter_map(|c| match c {
                        UserContent::Text { text } => Some(text.as_str()),
                        UserContent::Image(_) => None,
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                out.push_str(&format!("TOOL({}): ", tr.tool_name));
                out.push_str(utf8_prefix(&text, 300));
                out.push('\n');
            }
        }
    }
    out
}

fn shrink_extreme_messages(messages: &mut [Message], max_block_bytes: usize) {
    for msg in messages {
        match msg {
            Message::User { content, .. } => {
                for item in content {
                    if let UserContent::Text { text } = item {
                        if text.len() > max_block_bytes {
                            let prefix = utf8_prefix(text, max_block_bytes).to_string();
                            *text =
                                format!("{prefix}\n[... compacted due to context overflow ...]");
                        }
                    }
                }
            }
            Message::ToolResult(tr) => {
                fold_tool_result(tr, max_block_bytes / 4, 128);
            }
            Message::Assistant(_) => {}
        }
    }
}

fn utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod tests {
    use super::*;
    use cordis_agent_ir::{Api, StopReason, Usage};

    fn make_tool_asst(call_id: &str, name: &str) -> Message {
        Message::Assistant(AssistantMessage {
            content: vec![ContentBlock::ToolCall {
                id: call_id.to_string(),
                name: name.to_string(),
                arguments: serde_json::json!({}),
                raw_arguments: "{}".to_string(),
                parse_error: None,
                incomplete: false,
            }],
            api: Api::OpenAiCompletions,
            provider: "p".to_string(),
            model: "m".to_string(),
            usage: Usage::default(),
            stop_reason: StopReason::ToolUse,
            error_message: None,
            response_id: None,
            timestamp: 1,
        })
    }

    fn make_tr(call_id: &str, name: &str, body: String) -> Message {
        Message::ToolResult(ToolResultMessage {
            tool_call_id: call_id.to_string(),
            tool_name: name.to_string(),
            content: vec![UserContent::text(body)],
            is_error: false,
            timestamp: 2,
        })
    }

    #[test]
    fn safe_compaction_cut_never_splits_tool_call_from_tool_result() {
        let msgs = vec![
            Message::user_text("u1"),
            make_tool_asst("c1", "read_file"),
            make_tr("c1", "read_file", "x".repeat(2000)),
            make_tool_asst("c2", "read_file"),
            make_tr("c2", "read_file", "y".repeat(2000)),
            Message::user_text("u2"),
        ];
        // Asking to keep last 2 messages: index 4 is ToolResult(c2) — MUST snap back to index 3
        // (Assistant c2) so ToolResult(c2) is never orphaned!
        let cut = find_safe_compaction_cut(&msgs, 2, false).unwrap();
        assert_eq!(cut, 3);
        assert!(matches!(msgs[cut], Message::Assistant(_)));
    }

    #[test]
    fn deterministic_pruning_keeps_recent_and_folds_older_tool_results() {
        let mut msgs = vec![
            Message::user_text("start"),
            make_tool_asst("c1", "read_file"),
            make_tr("c1", "read_file", "A".repeat(4000)),
            make_tool_asst("c2", "search_files"),
            make_tr("c2", "search_files", "B".repeat(4000)),
        ];
        prune_old_tool_results(&mut msgs, 1, 512, 64);
        let Message::ToolResult(old_tr) = &msgs[2] else {
            panic!("expected tool result");
        };
        let Message::ToolResult(new_tr) = &msgs[4] else {
            panic!("expected tool result");
        };
        let UserContent::Text { text: old_t } = &old_tr.content[0] else {
            panic!("expected text");
        };
        let UserContent::Text { text: new_t } = &new_tr.content[0] else {
            panic!("expected text");
        };
        assert!(old_t.starts_with("[pruned old tool_result for `read_file`"));
        assert_eq!(
            new_t.len(),
            4000,
            "most recent tool result must stay intact"
        );
    }
}
