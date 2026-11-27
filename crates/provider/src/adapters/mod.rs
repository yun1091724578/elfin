pub mod anthropic;
pub mod openai_completions;
pub mod openai_responses;

use crate::error::Result;
use crate::secret::SecretString;
use crate::sse::SseEvent;
use crate::transport::{redact_headers, redact_url};
use crate::types::{Api, AssistantMessage, AssistantMessageEvent, Context, Model, StreamOptions};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;

/// Outgoing wire request produced by an `ApiAdapter` before `extra_body` / `on_payload` / serialization.
#[derive(Clone)]
pub struct BuiltRequest {
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub payload: Value,
}

impl fmt::Debug for BuiltRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BuiltRequest")
            .field("url", &redact_url(&self.url))
            .field("headers", &redact_headers(&self.headers))
            .field("payload", &self.payload)
            .finish()
    }
}

/// Default upper bound on content blocks per decoded assistant message.
pub const DEFAULT_MAX_CONTENT_BLOCKS: usize = 1024;

/// Sink passed to `SseDecoder` to collect emitted `AssistantMessageEvent`s.
#[derive(Debug)]
pub struct DecoderSink {
    pub events: Vec<AssistantMessageEvent>,
    max_content_blocks: usize,
}

impl Default for DecoderSink {
    fn default() -> Self {
        Self {
            events: Vec::new(),
            max_content_blocks: DEFAULT_MAX_CONTENT_BLOCKS,
        }
    }
}

impl DecoderSink {
    pub fn with_max_content_blocks(max_content_blocks: usize) -> Self {
        Self {
            events: Vec::new(),
            max_content_blocks,
        }
    }

    pub fn max_content_blocks(&self) -> usize {
        self.max_content_blocks
    }

    pub fn push(&mut self, event: AssistantMessageEvent) {
        self.events.push(event);
    }
}

/// Per-attempt stateful SSE decoder for a specific wire protocol.
pub trait SseDecoder: Send {
    fn on_event(&mut self, event: &SseEvent, sink: &mut DecoderSink) -> Result<()>;

    fn on_eof(&mut self, _sink: &mut DecoderSink) -> Result<()> {
        Ok(())
    }

    /// True once the decoder has received the protocol's final terminal frame
    /// (`[DONE]`, `response.completed`/`incomplete`, `message_stop`) and the
    /// executor may complete immediately without waiting for HTTP keep-alive EOF.
    fn is_done(&self) -> bool {
        false
    }

    /// Estimated total bytes currently accumulated in the decoder's in-progress `AssistantMessage`
    /// (text, thinking, signatures, tool call arguments, IDs, names, redacted payloads).
    fn accumulated_bytes(&self) -> usize {
        0
    }

    /// Number of content blocks accumulated so far.
    fn block_count(&self) -> usize {
        0
    }

    /// Snapshot of partial message accumulated so far (used when an error/cancel occurs mid-stream).
    fn partial_message(&self) -> AssistantMessage;

    /// Consume decoder and return `(final_message, saw_valid_terminal_event)`.
    fn finish(self: Box<Self>) -> (AssistantMessage, bool);
}

/// Compute approximate byte size of all accumulated content blocks on an `AssistantMessage`.
pub(crate) fn message_content_bytes(message: &AssistantMessage) -> usize {
    use crate::types::ContentBlock;
    message
        .content
        .iter()
        .map(|block| match block {
            ContentBlock::Text {
                text,
                phase,
                item_id,
                ..
            } => text
                .len()
                .saturating_add(phase.as_ref().map_or(0, String::len))
                .saturating_add(item_id.as_ref().map_or(0, String::len)),
            ContentBlock::Thinking {
                thinking,
                signature,
                item_id,
            } => thinking
                .len()
                .saturating_add(signature.as_ref().map_or(0, String::len))
                .saturating_add(item_id.as_ref().map_or(0, String::len)),
            ContentBlock::RedactedThinking { data } => data.len(),
            ContentBlock::ToolCall {
                id,
                name,
                raw_arguments,
                parse_error,
                ..
            } => id
                .len()
                .saturating_add(name.len())
                .saturating_add(raw_arguments.len())
                .saturating_add(parse_error.as_ref().map_or(0, String::len)),
        })
        .fold(0usize, usize::saturating_add)
}

/// Extensible protocol adapter trait (built-in: OpenAI Completions, OpenAI Responses, Anthropic Messages).
pub trait ApiAdapter: Send + Sync {
    fn api(&self) -> Api;

    fn build_request(
        &self,
        model: &Model,
        context: &Context,
        options: &StreamOptions,
        api_key: Option<&SecretString>,
    ) -> Result<BuiltRequest>;

    fn new_decoder(&self, model: &Model) -> Box<dyn SseDecoder>;
}

/// Append `path_suffix` to the URL's **path** component only, preserving any query string
/// (e.g. `?api-version=2024-10-21`) and fragment, unless the path already ends with one of
/// `already_present`.
pub(crate) fn join_url_path(base_url: &str, path_suffix: &str, already_present: &[&str]) -> String {
    if let Ok(mut parsed) = reqwest::Url::parse(base_url) {
        let current = parsed.path().trim_end_matches('/').to_string();
        if already_present.iter().any(|suf| current.ends_with(suf)) {
            return parsed.to_string();
        }
        let suffix = path_suffix.trim_start_matches('/');
        let new_path = if current.is_empty() {
            format!("/{suffix}")
        } else {
            format!("{current}/{suffix}")
        };
        parsed.set_path(&new_path);
        return parsed.to_string();
    }
    let base = base_url.trim_end_matches('/');
    if already_present.iter().any(|suf| base.ends_with(suf)) {
        return base_url.to_string();
    }
    let suffix = path_suffix.trim_start_matches('/');
    format!("{base}/{suffix}")
}
