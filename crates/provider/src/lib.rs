#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Unified multi-provider LLM plugin for `corin`.
//!
//! Supports:
//! - OpenAI Chat Completions (`openai-completions`) + OpenAI-compatible third-party endpoints
//! - OpenAI Responses API (`openai-responses`) with stateless replay + `reasoning.encrypted_content`
//! - Anthropic Messages API (`anthropic-messages`) with thinking signatures + prompt caching

pub mod adapters;
pub mod config;
pub mod error;
pub mod executor;
mod executor_policy;
pub mod partial_json;
pub mod plugin;
pub mod secret;
pub mod service;
pub mod sse;
pub mod stream;
pub mod transform;
pub mod transport;
pub mod types;

pub use adapters::anthropic::AnthropicAdapter;
pub use adapters::openai_completions::OpenAiCompletionsAdapter;
pub use adapters::openai_responses::OpenAiResponsesAdapter;
pub use adapters::{ApiAdapter, BuiltRequest, DecoderSink, SseDecoder};
pub use config::{
    is_safe_https_default_origin, validate_config_complete, validate_config_static,
    ModelEntryConfig, OpenAiCompatOverride, ProviderEntryConfig, ProviderPluginConfig,
};
pub use error::{
    to_abi_error_payload, EmptyResponseReason, ProviderError, ProviderErrorExt, ProviderErrorKind,
    Result, TimeoutPhase,
};
pub use plugin::ProviderPlugin;
pub use secret::SecretString;
pub use service::{ProviderService, PROVIDER_SERVICE_KEY};
pub use stream::AssistantMessageEventStream;
pub use transform::{
    canonicalize_json, normalize_tool_call_id, to_canonical_json_string, to_canonical_json_vec,
    transform_messages, CanonicalJson,
};
pub use transport::{
    parse_pem_certificates, parse_retry_after, parse_retry_after_headers,
    parse_retry_after_headers_for_status, parse_retry_after_ms, parse_rfc3339_timestamp,
    parse_vendor_duration, resolve_ca_cert_path, resolve_ca_cert_with_source,
    resolve_ca_cert_with_source_from, CaCertSource, HttpRequest, HttpResponse, HttpTransport,
    RecordedError, ReqwestTransport, TapeEntry, TapeRecorder, TapeReplayTransport,
    MAX_CA_CERT_BYTES,
};
pub use types::StreamLimits;
pub use types::{
    Api, AssistantMessage, AssistantMessageEvent, CacheRetention, ContentBlock, Context,
    ImageContent, MaxTokensField, Message, Model, ModelCost, ModelRef, OpenAiCompat, PayloadHook,
    ReasoningEffort, RetryConfig, StopReason, StreamOptions, ThinkingFormat, TimeoutConfig,
    ToolChoice, ToolDefinition, ToolResultMessage, Usage, UsageCost, UserContent,
    WireStreamOptions,
};
