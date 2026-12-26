//! Language- and media-aware token/byte estimation and `UsageCheckpoint` calibration.

use elfin_ir::{
    context_request_fingerprint, message_content_byte_size, messages_prefix_fingerprint,
    AssistantMessage, ContentBlock, Message, ToolDefinition, ToolResultMessage, UsageCheckpoint,
    UserContent,
};

/// Fixed conservative token cost per attached image (instead of dividing raw base64 bytes by 4,
/// which falsely turned a single 500 KiB screenshot into ~125k tokens).
pub(crate) const IMAGE_TOKEN_ESTIMATE: usize = 1_600;

/// Per-message role/framing overhead (chat-template markers, role headers, block delimiters).
pub(crate) const MESSAGE_FRAMING_TOKENS: usize = 4;

/// Maximum input budget rendered for LLM summarization (head 20% + tail 80% preserving recent
/// turns and errors rather than dropping the tail).
pub(crate) const SUMMARY_RENDER_MAX_BYTES: usize = 48_000;

/// Strip flags matching wire-level recovery sanitization so `estimate.rs` and `UsageCheckpoint`
/// calibration never count stripped images or reasoning blocks as phantom prompt tokens.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct EstimateOptions {
    pub(crate) strip_images: bool,
    pub(crate) strip_reasoning: bool,
    pub(crate) omit_prior_turn_reasoning: bool,
}

/// Running `(bytes, tokens, tool_result_count)` totals for a message slice.
#[derive(Clone, Copy, Default)]
pub(crate) struct HistoryScan {
    pub(crate) bytes: usize,
    pub(crate) tokens: usize,
    pub(crate) tool_results: usize,
}

#[cfg(test)]
pub(crate) fn measure_messages(messages: &[Message]) -> HistoryScan {
    measure_messages_with_options(messages, EstimateOptions::default())
}

pub(crate) fn measure_messages_with_options(
    messages: &[Message],
    opts: EstimateOptions,
) -> HistoryScan {
    let last_real_user = opts
        .omit_prior_turn_reasoning
        .then(|| {
            messages.iter().rposition(|m| {
                matches!(
                    m,
                    Message::User {
                        synthetic: false,
                        ..
                    }
                )
            })
        })
        .flatten();
    let mut scan = HistoryScan::default();
    for (idx, msg) in messages.iter().enumerate() {
        let msg_opts = if last_real_user.is_some_and(|u| idx < u) {
            EstimateOptions {
                strip_reasoning: true,
                ..opts
            }
        } else {
            opts
        };
        let (bytes, tokens) = message_len_and_tokens_with_options(msg, msg_opts);
        scan.bytes = scan.bytes.saturating_add(bytes);
        scan.tokens = scan.tokens.saturating_add(tokens);
        if matches!(msg, Message::ToolResult(_)) {
            scan.tool_results += 1;
        }
    }
    scan
}

pub(crate) fn tools_tokens(tools: &[ToolDefinition]) -> usize {
    tools
        .iter()
        .map(tool_tokens)
        .fold(0usize, usize::saturating_add)
}

/// Language- and media-aware conservative token estimator:
/// - Plain ASCII prose: ~4 bytes per token; punctuation-dense code & JSON scale tighter (~3.0–3.3
///   bytes/token) to avoid systematic under-estimation on diffs, ASTs, and tool schemas;
/// - Non-ASCII text (CJK, emoji, multi-byte scripts): ~1.5 tokens per Unicode scalar so CJK is
///   never under-estimated by raw UTF-8 byte division;
/// - Images: fixed conservative cost (`IMAGE_TOKEN_ESTIMATE`) instead of raw base64 byte length;
/// - Per-message framing overhead (`MESSAGE_FRAMING_TOKENS`) and opaque thinking signatures /
///   encrypted reasoning blobs are included so turn-dense and reasoning sessions never drift.
pub fn estimate_context_tokens(
    system_prompt: Option<&str>,
    messages: &[Message],
    tools: &[ToolDefinition],
) -> usize {
    let mut tokens = system_prompt.map_or(0, estimate_text_tokens);
    for msg in messages {
        tokens = tokens.saturating_add(estimate_message_tokens(msg));
    }
    for tool in tools {
        tokens = tokens.saturating_add(tool_tokens(tool));
    }
    tokens
}

#[inline]
fn estimate_token_counts(ascii_bytes: usize, ascii_punct: usize, non_ascii_chars: usize) -> usize {
    let weighted_ascii = ascii_bytes.saturating_add(ascii_punct);
    weighted_ascii
        .div_ceil(4)
        .saturating_add(non_ascii_chars.saturating_mul(3).div_ceil(2))
}

pub(crate) fn estimate_text_tokens(text: &str) -> usize {
    if text.is_ascii() {
        let ascii_punct = text.bytes().filter(u8::is_ascii_punctuation).count();
        return estimate_token_counts(text.len(), ascii_punct, 0);
    }
    let mut ascii_bytes = 0usize;
    let mut ascii_punct = 0usize;
    let mut non_ascii_chars = 0usize;
    for &b in text.as_bytes() {
        if b < 0x80 {
            ascii_bytes += 1;
            if b.is_ascii_punctuation() {
                ascii_punct += 1;
            }
        } else if (b & 0xc0) != 0x80 {
            // Each UTF-8 scalar has exactly one leading byte.
            non_ascii_chars += 1;
        }
    }
    estimate_token_counts(ascii_bytes, ascii_punct, non_ascii_chars)
}

#[derive(Default)]
struct JsonTokenByteCounter {
    bytes: usize,
    ascii_bytes: usize,
    ascii_punct: usize,
    non_ascii_chars: usize,
}

impl std::io::Write for JsonTokenByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.bytes = self.bytes.saturating_add(buf.len());
        for &b in buf {
            if b < 0x80 {
                self.ascii_bytes += 1;
                if b.is_ascii_punctuation() {
                    self.ascii_punct += 1;
                }
            } else if (b & 0xC0) != 0x80 {
                self.non_ascii_chars += 1;
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn json_value_len_and_tokens(value: &serde_json::Value) -> (usize, usize) {
    let mut counter = JsonTokenByteCounter::default();
    if serde_json::to_writer(&mut counter, value).is_err() {
        return (0, 0);
    }
    let tokens = estimate_token_counts(
        counter.ascii_bytes,
        counter.ascii_punct,
        counter.non_ascii_chars,
    );
    (counter.bytes, tokens)
}

fn estimate_compact_json_tokens(value: &serde_json::Value) -> usize {
    json_value_len_and_tokens(value).1
}

fn tool_tokens(tool: &ToolDefinition) -> usize {
    estimate_text_tokens(&tool.name)
        .saturating_add(estimate_text_tokens(&tool.description))
        .saturating_add(estimate_compact_json_tokens(&tool.parameters))
}

pub(crate) fn estimate_user_content_tokens_with_options(
    content: &[UserContent],
    opts: EstimateOptions,
) -> usize {
    content
        .iter()
        .map(|c| match c {
            UserContent::Text { text } => estimate_text_tokens(text),
            UserContent::Image(_) if opts.strip_images => 0,
            UserContent::Image(_) => IMAGE_TOKEN_ESTIMATE,
        })
        .fold(0usize, usize::saturating_add)
}

pub(crate) fn estimate_message_tokens(msg: &Message) -> usize {
    message_len_and_tokens(msg).1
}

pub(crate) fn estimate_message_tokens_with_options(msg: &Message, opts: EstimateOptions) -> usize {
    message_len_and_tokens_with_options(msg, opts).1
}

pub(crate) struct CalibrationInput<'a> {
    pub heuristic_total: usize,
    pub usage_checkpoint: Option<&'a UsageCheckpoint>,
    pub covered_until: usize,
    pub pruned_until: usize,
    pub compaction_level: u32,
    pub model_alias: Option<&'a str>,
    pub system_prompt: Option<&'a str>,
    pub tools: &'a [ToolDefinition],
    pub authoritative_messages: &'a [Message],
    pub overlay_fingerprint: Option<&'a str>,
    pub estimate_opts: EstimateOptions,
}

pub(crate) fn resolve_calibrated_tokens(input: &CalibrationInput<'_>) -> usize {
    let CalibrationInput {
        heuristic_total,
        usage_checkpoint,
        covered_until,
        pruned_until,
        compaction_level,
        model_alias,
        system_prompt,
        tools,
        authoritative_messages,
        overlay_fingerprint,
        estimate_opts,
    } = *input;
    let Some(uc) = usage_checkpoint else {
        return heuristic_total;
    };
    if uc.measured_prompt_tokens == 0 {
        return heuristic_total;
    }
    let req_fp = context_request_fingerprint(
        model_alias,
        system_prompt,
        tools,
        estimate_opts.strip_images,
        estimate_opts.strip_reasoning,
    );
    if uc.request_fingerprint != req_fp {
        return heuristic_total;
    }

    // Tier 1: exact active-window prefix anchor (`[covered_until..uc.authoritative_len]`) so
    // calibration stays O(active) and 100% invariant when `session@1` vacuums or `engine`
    // releases `[0..covered_until]` into canonical tombstones.
    if uc.covered_until == covered_until
        && uc.pruned_until == pruned_until
        && uc.compaction_level == compaction_level
        && uc.overlay_fingerprint.as_deref() == overlay_fingerprint
        && uc.authoritative_len <= authoritative_messages.len()
        && covered_until <= uc.authoritative_len
    {
        let prefix_fp = messages_prefix_fingerprint(
            &authoritative_messages[covered_until..uc.authoritative_len],
        );
        if uc.prefix_fingerprint == prefix_fp {
            let delta_tokens = authoritative_messages[uc.authoritative_len..]
                .iter()
                .map(|m| estimate_message_tokens_with_options(m, estimate_opts))
                .fold(0usize, usize::saturating_add);
            let heuristic_prefix = heuristic_total.saturating_sub(delta_tokens);
            let plausible = heuristic_prefix < 64
                || (uc.measured_prompt_tokens.saturating_mul(4) >= heuristic_prefix
                    && uc.measured_prompt_tokens <= heuristic_prefix.saturating_mul(4).max(4096));
            if plausible {
                return uc.measured_prompt_tokens.saturating_add(delta_tokens);
            }
            // Exact prefix matched structurally, yet the provider's usage number failed sanity
            // bounds (e.g. a mock returning a tiny dummy count); fall back straight to heuristic
            // instead of scaling via Tier 2.
            return heuristic_total;
        }
    }

    // Tier 2: post-compaction tokenizer-drift calibration (modeled on iCode `TokenCalibration`).
    // When compaction advances `covered_until` / `pruned_until` under the same request envelope,
    // scale `heuristic_total` by the previously observed `measured / heuristic` drift ratio
    // clamped to [0.50, 1.50] so the first turn after compaction never snaps back to raw drift.
    if heuristic_total > 0 && uc.heuristic_prompt_tokens >= 64 {
        let ratio_plausible = uc.measured_prompt_tokens.saturating_mul(4)
            >= uc.heuristic_prompt_tokens
            && uc.measured_prompt_tokens <= uc.heuristic_prompt_tokens.saturating_mul(4).max(4096);
        if ratio_plausible {
            let num = uc.measured_prompt_tokens as u128;
            let den = uc.heuristic_prompt_tokens as u128;
            let clamped_milli = ((num.saturating_mul(1_000)) / den).clamp(500, 1_500);
            let scaled = (heuristic_total as u128).saturating_mul(clamped_milli) / 1_000;
            return usize::try_from(scaled).unwrap_or(usize::MAX).max(1);
        }
    }

    heuristic_total
}

/// Scale a post-compaction heuristic token count into the same calibrated unit space as
/// `tokens_before` (derived from upstream `UsageCheckpoint` when available), preserving
/// unit consistency across Stage 0/1/2/3 `CompactionDecision.tokens_after` and thresholds.
pub(crate) fn calibrate_token_count(
    raw_tokens: usize,
    initial_heuristic: usize,
    tokens_before: usize,
) -> usize {
    if initial_heuristic > 0 && tokens_before != initial_heuristic {
        let scaled = (raw_tokens as u128).saturating_mul(tokens_before as u128)
            / (initial_heuristic as u128);
        usize::try_from(scaled).unwrap_or(usize::MAX)
    } else {
        raw_tokens
    }
}

pub(crate) fn message_len_and_tokens(msg: &Message) -> (usize, usize) {
    let (_, tokens) = message_len_and_tokens_with_options(msg, EstimateOptions::default());
    (message_content_byte_size(msg), tokens)
}

pub(crate) fn message_len_and_tokens_with_options(
    msg: &Message,
    opts: EstimateOptions,
) -> (usize, usize) {
    match msg {
        Message::User { content, .. } => {
            let mut bytes = 0usize;
            let mut tokens = MESSAGE_FRAMING_TOKENS;
            for item in content {
                match item {
                    UserContent::Text { text } => {
                        bytes = bytes.saturating_add(text.len());
                        tokens = tokens.saturating_add(estimate_text_tokens(text));
                    }
                    UserContent::Image(_) if opts.strip_images => {}
                    UserContent::Image(img) => {
                        bytes = bytes.saturating_add(img.data.len());
                        tokens = tokens.saturating_add(IMAGE_TOKEN_ESTIMATE);
                    }
                }
            }
            (bytes, tokens)
        }
        Message::Assistant(asst) => assistant_len_and_tokens_with_options(asst, opts),
        Message::ToolResult(tr) => tool_result_len_and_tokens(tr, opts),
    }
}

pub(crate) fn assistant_len_and_tokens_with_options(
    asst: &AssistantMessage,
    opts: EstimateOptions,
) -> (usize, usize) {
    let mut bytes = 0usize;
    let mut tokens = MESSAGE_FRAMING_TOKENS;
    for block in &asst.content {
        match block {
            ContentBlock::Text { text, .. } => {
                bytes = bytes.saturating_add(text.len());
                tokens = tokens.saturating_add(estimate_text_tokens(text));
            }
            ContentBlock::Thinking { .. } if opts.strip_reasoning => {}
            ContentBlock::Thinking {
                thinking,
                signature,
                ..
            } => {
                let sig_len = signature.as_deref().map_or(0, str::len);
                bytes = bytes.saturating_add(thinking.len()).saturating_add(sig_len);
                tokens = tokens
                    .saturating_add(estimate_text_tokens(thinking))
                    .saturating_add(sig_len.div_ceil(4));
            }
            ContentBlock::RedactedThinking { .. } if opts.strip_reasoning => {}
            ContentBlock::RedactedThinking { data } => {
                bytes = bytes.saturating_add(data.len());
                tokens = tokens.saturating_add(data.len().div_ceil(4));
            }
            ContentBlock::ToolCall {
                name,
                raw_arguments,
                arguments,
                ..
            } => {
                let (args_len, args_tokens) = if !raw_arguments.is_empty() {
                    (raw_arguments.len(), estimate_text_tokens(raw_arguments))
                } else {
                    json_value_len_and_tokens(arguments)
                };
                bytes = bytes.saturating_add(name.len()).saturating_add(args_len);
                tokens = tokens
                    .saturating_add(estimate_text_tokens(name))
                    .saturating_add(args_tokens);
            }
        }
    }
    (bytes, tokens)
}

pub(crate) fn tool_result_len_and_tokens(
    tr: &ToolResultMessage,
    opts: EstimateOptions,
) -> (usize, usize) {
    let mut bytes = tr.tool_name.len();
    let mut tokens = MESSAGE_FRAMING_TOKENS.saturating_add(estimate_text_tokens(&tr.tool_name));
    for item in &tr.content {
        match item {
            UserContent::Text { text } => {
                bytes = bytes.saturating_add(text.len());
                tokens = tokens.saturating_add(estimate_text_tokens(text));
            }
            UserContent::Image(_) if opts.strip_images => {}
            UserContent::Image(img) => {
                bytes = bytes.saturating_add(img.data.len());
                tokens = tokens.saturating_add(IMAGE_TOKEN_ESTIMATE);
            }
        }
    }
    for block in &tr.context_blocks {
        bytes = bytes.saturating_add(block.len());
        tokens = tokens.saturating_add(estimate_text_tokens(block));
    }
    (bytes, tokens)
}

pub(crate) fn user_content_bytes(content: &[UserContent]) -> usize {
    user_content_bytes_with_options(content, EstimateOptions::default())
}

pub(crate) fn user_content_bytes_with_options(
    content: &[UserContent],
    opts: EstimateOptions,
) -> usize {
    content
        .iter()
        .map(|c| match c {
            UserContent::Text { text } => text.len(),
            UserContent::Image(_) if opts.strip_images => 0,
            UserContent::Image(img) => img.data.len(),
        })
        .fold(0usize, usize::saturating_add)
}

pub(crate) fn message_timestamp(msg: &Message) -> u64 {
    match msg {
        Message::User { timestamp, .. } => *timestamp,
        Message::Assistant(a) => a.timestamp,
        Message::ToolResult(tr) => tr.timestamp,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_estimate_matches_scalar_counts() {
        for text in [
            "",
            "ASCII!?",
            "中文，。",
            "a中?🦀!é",
            "👩‍💻 + e\u{301}\n，Rust!",
        ] {
            let ascii = text.chars().filter(char::is_ascii).count();
            let punct = text.chars().filter(char::is_ascii_punctuation).count();
            assert_eq!(
                estimate_text_tokens(text),
                estimate_token_counts(ascii, punct, text.chars().count() - ascii),
                "{text:?}"
            );
        }
    }
}
