//! Language- and media-aware token/byte estimation and `UsageCheckpoint` calibration.

use elfin_ir::{
    context_request_fingerprint, messages_prefix_fingerprint, ContentBlock, Message,
    ToolDefinition, UsageCheckpoint, UserContent,
};

/// Fixed conservative token cost per attached image (instead of dividing raw base64 bytes by 4,
/// which falsely turned a single 500 KiB screenshot into ~125k tokens).
pub(crate) const IMAGE_TOKEN_ESTIMATE: usize = 1_600;

/// Maximum input budget rendered for LLM summarization (head 20% + tail 80% preserving recent
/// turns and errors rather than dropping the tail).
pub(crate) const SUMMARY_RENDER_MAX_BYTES: usize = 48_000;

/// Running `(bytes, tokens, tool_result_count)` totals for a message slice.
#[derive(Clone, Copy, Default)]
pub(crate) struct HistoryScan {
    pub(crate) bytes: usize,
    pub(crate) tokens: usize,
    pub(crate) tool_results: usize,
}

pub(crate) fn measure_messages(messages: &[Message]) -> HistoryScan {
    let mut scan = HistoryScan::default();
    for msg in messages {
        let (bytes, tokens) = message_len_and_tokens(msg);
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
/// - ASCII text: ~4 bytes per token;
/// - Non-ASCII text (CJK, emoji, multi-byte scripts): ~1.5 tokens per Unicode scalar so CJK is
///   never under-estimated by raw UTF-8 byte division;
/// - Images: fixed conservative cost (`IMAGE_TOKEN_ESTIMATE`) instead of raw base64 byte length.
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

pub(crate) fn estimate_text_tokens(text: &str) -> usize {
    if text.is_ascii() {
        return text.len().div_ceil(4);
    }
    let bytes = text.as_bytes();
    let mut ascii_bytes = 0usize;
    for &b in bytes {
        if b < 0x80 {
            ascii_bytes += 1;
        }
    }
    let non_ascii_chars = text.chars().count().saturating_sub(ascii_bytes);
    ascii_bytes
        .div_ceil(4)
        .saturating_add(non_ascii_chars.saturating_mul(3).div_ceil(2))
}

#[derive(Default)]
struct JsonTokenByteCounter {
    bytes: usize,
    ascii_bytes: usize,
    non_ascii_chars: usize,
}

impl std::io::Write for JsonTokenByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.bytes = self.bytes.saturating_add(buf.len());
        if buf.is_ascii() {
            self.ascii_bytes = self.ascii_bytes.saturating_add(buf.len());
        } else {
            for &b in buf {
                if b < 0x80 {
                    self.ascii_bytes += 1;
                } else if (b & 0xC0) != 0x80 {
                    self.non_ascii_chars += 1;
                }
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
    let tokens = counter
        .ascii_bytes
        .div_ceil(4)
        .saturating_add(counter.non_ascii_chars.saturating_mul(3).div_ceil(2));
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

pub(crate) fn estimate_user_content_tokens(content: &[UserContent]) -> usize {
    content
        .iter()
        .map(|c| match c {
            UserContent::Text { text } => estimate_text_tokens(text),
            UserContent::Image(_) => IMAGE_TOKEN_ESTIMATE,
        })
        .fold(0usize, usize::saturating_add)
}

pub(crate) fn estimate_context_blocks_tokens(context_blocks: &[String]) -> usize {
    context_blocks
        .iter()
        .map(|b| estimate_text_tokens(b))
        .fold(0usize, usize::saturating_add)
}

pub(crate) fn estimate_message_tokens(msg: &Message) -> usize {
    match msg {
        Message::User { content, .. } => estimate_user_content_tokens(content),
        Message::Assistant(asst) => asst
            .content
            .iter()
            .map(|b| match b {
                ContentBlock::Text { text, .. } => estimate_text_tokens(text),
                ContentBlock::Thinking { thinking, .. } => estimate_text_tokens(thinking),
                ContentBlock::RedactedThinking { data } => data.len().div_ceil(4),
                ContentBlock::ToolCall {
                    name,
                    raw_arguments,
                    arguments,
                    ..
                } => {
                    let args_tokens = if !raw_arguments.is_empty() {
                        estimate_text_tokens(raw_arguments)
                    } else {
                        estimate_compact_json_tokens(arguments)
                    };
                    estimate_text_tokens(name).saturating_add(args_tokens)
                }
            })
            .fold(0usize, usize::saturating_add),
        Message::ToolResult(tr) => estimate_text_tokens(&tr.tool_name)
            .saturating_add(estimate_user_content_tokens(&tr.content))
            .saturating_add(estimate_context_blocks_tokens(&tr.context_blocks)),
    }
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
    } = *input;
    let Some(uc) = usage_checkpoint else {
        return heuristic_total;
    };
    if uc.measured_prompt_tokens == 0
        || uc.covered_until != covered_until
        || uc.pruned_until != pruned_until
        || uc.compaction_level != compaction_level
        || uc.authoritative_len > authoritative_messages.len()
    {
        return heuristic_total;
    }
    let req_fp = context_request_fingerprint(model_alias, system_prompt, tools, false, false);
    if uc.request_fingerprint != req_fp {
        return heuristic_total;
    }
    let prefix_fp = messages_prefix_fingerprint(&authoritative_messages[..uc.authoritative_len]);
    if uc.prefix_fingerprint != prefix_fp {
        return heuristic_total;
    }

    let delta_tokens = authoritative_messages[uc.authoritative_len..]
        .iter()
        .map(estimate_message_tokens)
        .fold(0usize, usize::saturating_add);
    let heuristic_prefix = heuristic_total.saturating_sub(delta_tokens);
    let plausible = heuristic_prefix < 64
        || (uc.measured_prompt_tokens.saturating_mul(4) >= heuristic_prefix
            && uc.measured_prompt_tokens <= heuristic_prefix.saturating_mul(4).max(4096));
    if !plausible {
        return heuristic_total;
    }
    uc.measured_prompt_tokens.saturating_add(delta_tokens)
}

pub(crate) fn message_len_and_tokens(msg: &Message) -> (usize, usize) {
    match msg {
        Message::User { content, .. } => {
            let mut bytes = 0usize;
            let mut tokens = 0usize;
            for item in content {
                match item {
                    UserContent::Text { text } => {
                        bytes = bytes.saturating_add(text.len());
                        tokens = tokens.saturating_add(estimate_text_tokens(text));
                    }
                    UserContent::Image(img) => {
                        bytes = bytes.saturating_add(img.data.len());
                        tokens = tokens.saturating_add(IMAGE_TOKEN_ESTIMATE);
                    }
                }
            }
            (bytes, tokens)
        }
        Message::Assistant(asst) => {
            let mut bytes = 0usize;
            let mut tokens = 0usize;
            for block in &asst.content {
                match block {
                    ContentBlock::Text { text, .. } => {
                        bytes = bytes.saturating_add(text.len());
                        tokens = tokens.saturating_add(estimate_text_tokens(text));
                    }
                    ContentBlock::Thinking { thinking, .. } => {
                        bytes = bytes.saturating_add(thinking.len());
                        tokens = tokens.saturating_add(estimate_text_tokens(thinking));
                    }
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
        Message::ToolResult(tr) => {
            let mut bytes = tr.tool_name.len();
            let mut tokens = estimate_text_tokens(&tr.tool_name);
            for item in &tr.content {
                match item {
                    UserContent::Text { text } => {
                        bytes = bytes.saturating_add(text.len());
                        tokens = tokens.saturating_add(estimate_text_tokens(text));
                    }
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
    }
}

pub(crate) fn user_content_bytes(content: &[UserContent]) -> usize {
    content
        .iter()
        .map(|c| match c {
            UserContent::Text { text } => text.len(),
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
