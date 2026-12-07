pub mod anthropic;
pub mod openai_completions;
pub mod openai_responses;

use crate::error::{ProviderError, ProviderErrorKind, Result};
use crate::secret::SecretString;
use crate::sse::SseEvent;
use crate::transport::{redact_headers, redact_url};
use crate::types::{
    Api, AssistantMessage, AssistantMessageEvent, Context, Model, StreamOptions, ToolChoice,
    ToolDefinition,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;

/// Transport-framing and hop-by-hop HTTP headers that callers/configs may never overwrite via
/// custom `headers` maps (prevents Host spoofing, request smuggling, proxy-auth tampering, and
/// breaking SSE content negotiation).
pub(crate) const RESERVED_TRANSPORT_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "te",
    "upgrade",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "content-type",
    "accept",
];

pub(crate) fn is_reserved_transport_header(name: &str) -> bool {
    RESERVED_TRANSPORT_HEADERS
        .iter()
        .any(|reserved| name.eq_ignore_ascii_case(reserved))
}

/// Validate a custom HTTP header name and value without echoing sensitive header values in errors.
pub(crate) fn validate_custom_header(name: &str, value: &str) -> Result<()> {
    if is_reserved_transport_header(name) {
        return Err(ProviderError::new(
            ProviderErrorKind::BadRequest,
            format!("custom header `{name}` cannot overwrite reserved transport header"),
        ));
    }
    reqwest::header::HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
        ProviderError::new(
            ProviderErrorKind::BadRequest,
            format!("invalid HTTP header name `{name}`"),
        )
    })?;
    reqwest::header::HeaderValue::from_str(value).map_err(|_| {
        ProviderError::new(
            ProviderErrorKind::BadRequest,
            format!("invalid HTTP header value for `{name}`"),
        )
    })?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthHeaderScheme {
    Bearer,
    XApiKey,
}

pub(crate) fn clean_cache_key(options: &StreamOptions) -> Option<&str> {
    if options.cache_retention == crate::types::CacheRetention::None {
        return None;
    }
    options
        .cache_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub(crate) fn is_header_value_safe(val: &str) -> bool {
    reqwest::header::HeaderValue::from_str(val).is_ok()
}

/// Centralized request header construction shared by all built-in adapters.
///
/// Precedence (lowest -> highest):
/// 1. Fixed adapter defaults (`content-type`, `accept`, plus adapter-specific defaults)
/// 2. Host/provider/env `resolved_api_key` (when `options.api_key` was not explicitly supplied)
/// 3. `model.headers` (lowercased, validated, non-reserved)
/// 4. Explicit per-request `options.api_key` (takes precedence over `model.headers`!)
/// 5. Explicit per-request `options.headers` (lowercased, validated, non-reserved)
pub(crate) fn build_request_headers(
    scheme: AuthHeaderScheme,
    extra_defaults: &[(&str, &str)],
    model: &Model,
    options: &StreamOptions,
    resolved_api_key: Option<&SecretString>,
) -> Result<BTreeMap<String, String>> {
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    headers.insert("accept".to_string(), "text/event-stream".to_string());
    for &(k, v) in extra_defaults {
        headers.insert(k.to_ascii_lowercase(), v.to_string());
    }

    let formatted_auth = if let Some(key) = resolved_api_key {
        let (header_name, header_val) = match scheme {
            AuthHeaderScheme::Bearer => ("authorization", format!("Bearer {}", key.expose())),
            AuthHeaderScheme::XApiKey => ("x-api-key", key.expose().to_string()),
        };
        reqwest::header::HeaderValue::from_str(&header_val).map_err(|_| {
            ProviderError::new(
                ProviderErrorKind::BadRequest,
                format!("invalid HTTP header value for `{header_name}`"),
            )
        })?;
        Some((header_name, header_val))
    } else {
        None
    };

    let has_explicit_request_key = options.api_key.as_ref().is_some_and(|k| !k.is_empty());
    if !has_explicit_request_key {
        if let Some((k, v)) = &formatted_auth {
            headers.insert((*k).to_string(), v.clone());
        }
    }

    for (k, v) in &model.headers {
        validate_custom_header(k, v)?;
        headers.insert(k.to_ascii_lowercase(), v.clone());
    }

    if has_explicit_request_key {
        if let Some((k, v)) = formatted_auth {
            headers.insert(k.to_string(), v);
        }
    }

    for (k, v) in &options.headers {
        validate_custom_header(k, v)?;
        headers.insert(k.to_ascii_lowercase(), v.clone());
    }

    Ok(headers)
}

/// Centralized `tool_choice` validation shared by all built-in adapters.
///
/// - When `tools` is empty:
///   - `Auto` / `None` is omitted (`Ok(None)`) because upstream APIs reject default `tool_choice`
///     when no `tools` array is sent.
///   - Explicit `Required` / `Tool { .. }` is passed through so callers injecting server-side
///     built-in tools via `on_payload` (or unit tests) are not blocked, while adapter-specific
///     rules (such as Anthropic manual thinking) still enforce constraints.
/// - When `tools` is non-empty:
///   - `Tool { name }` must match a declared tool in `tools`.
pub(crate) fn resolve_tool_choice<'a>(
    tools: &[ToolDefinition],
    choice: Option<&'a ToolChoice>,
) -> Result<Option<&'a ToolChoice>> {
    let Some(choice) = choice else {
        return Ok(None);
    };
    if tools.is_empty() {
        return match choice {
            ToolChoice::Auto | ToolChoice::None => Ok(None),
            ToolChoice::Required | ToolChoice::Tool { .. } => Ok(Some(choice)),
        };
    }
    if let ToolChoice::Tool { name } = choice {
        if !tools.iter().any(|t| t.name == *name) {
            return Err(ProviderError::new(
                ProviderErrorKind::BadRequest,
                format!(
                    "tool_choice references unknown tool `{name}` not present in context.tools"
                ),
            ));
        }
    }
    Ok(Some(choice))
}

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
pub use crate::types::DEFAULT_MAX_CONTENT_BLOCKS;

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

    pub(crate) fn ensure_block_capacity(&self, current_len: usize) -> Result<()> {
        if current_len >= self.max_content_blocks {
            return Err(ProviderError::new(
                ProviderErrorKind::Protocol,
                format!(
                    "stream content blocks exceeded maximum allowed limit of {}",
                    self.max_content_blocks
                ),
            ));
        }
        Ok(())
    }

    pub fn push(&mut self, event: AssistantMessageEvent) {
        self.events.push(event);
    }
}

pub(crate) const TRUNCATED_TOOL_CALL_ERR: &str = "tool call incomplete (response truncated)";

pub(crate) fn mark_tool_call_truncated(content: &mut [elfin_ir::ContentBlock], idx: usize) -> bool {
    if let Some(elfin_ir::ContentBlock::ToolCall {
        arguments,
        parse_error,
        incomplete,
        ..
    }) = content.get_mut(idx)
    {
        *arguments = serde_json::Value::Null;
        *incomplete = true;
        if parse_error.is_none() {
            *parse_error = Some(TRUNCATED_TOOL_CALL_ERR.to_string());
        }
        true
    } else {
        false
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
