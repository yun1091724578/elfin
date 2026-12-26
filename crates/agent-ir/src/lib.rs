#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Tier-0 pure contract crate for `elfin`.
//!
//! Holds provider-agnostic IR types (`Model`, `Message`, `ContentBlock`, `AssistantMessage`,
//! `AssistantMessageEvent`, `Context`, `ToolDefinition`), error taxonomy (`ProviderError`,
//! `ProviderErrorKind`), and credential-redaction primitives (`SecretString`, `redact_url`,
//! `redact_headers`).
//!
//! Strictly zero async runtime (`tokio`), zero HTTP (`reqwest`), and zero `corin-*`
//! dependencies — enforced by `cargo xtask arch`.

pub mod canonical;
pub mod catalog;
pub mod context;
pub mod engine;
pub mod error;
pub mod file_reads;
pub mod goal;
pub mod hooks;
pub mod net;
pub mod path_policy;
pub mod permission;
pub mod reasoning;
pub mod redact;
pub mod sandbox_types;
pub mod sanitize;
pub mod secret;
pub mod session_summary;
pub mod skills;
pub mod tool_result;
pub mod types;
pub mod web;

pub use canonical::{canonical_json_string, to_canonical_json_vec, CanonicalJson};
pub use catalog::{
    all_known_models, all_provider_presets, catalog, default_max_tokens_for_model,
    lookup_known_model, lookup_provider_by_host, lookup_provider_by_model, lookup_provider_preset,
    matches_official_host, parse_catalog_json, resolve_api_compat, KnownModelSpec, ModelCatalog,
    ProviderPresetSpec,
};
pub use context::{
    compute_artifact_id, context_request_fingerprint, derive_model_compaction_lines,
    messages_prefix_fingerprint, opaque_session_cache_key, sanitize_messages_for_recovery,
    CheckpointOverlay, CompactionDecision, CompactionStage, CompactionThresholds,
    ContextEstimateRequest, ContextEstimateResponse, ContextOverflowRequest,
    ContextOverflowResponse, ContextPrepareRequest, ContextPrepareResponse, ContextWireProfile,
    ModelCompactionLines, PromptCacheMissCause, UsageCheckpoint, CONTEXT_SERVICE_KEY,
};
pub use engine::{
    validate_safe_session_prefix, AgentEvent, AgentEventEnvelope, BudgetExceededReason,
    CancelOutcome, CancelRequest, CompactionCheckpoint, EngineError, EngineErrorKind,
    EngineRemoteError, EngineResult, ProviderCallRequest, RunRequest, RunResult, RunStatus,
    SessionAppend, SessionAppendRequest, SessionAppendResponse, SessionContainsRequest,
    SessionContainsResponse, SessionCountResponse, SessionDeleteRequest, SessionDeleteResponse,
    SessionEvictIdleRequest, SessionEvictIdleResponse, SessionForkRequest, SessionForkResponse,
    SessionListResponse, SessionLoadRequest, SessionPutArtifactRequest, SessionPutArtifactResponse,
    SessionReadArtifactRequest, SessionReadArtifactResponse, SessionRecord, SessionRecoveryState,
    SessionRepairRequest, SessionRepairResponse, SessionRequest, SessionResetRequest,
    SessionResetResponse, SessionSlotState, SessionSnapshot, SteerOutcome, SteerRequest,
    ToolAnnotations, ToolExecutionOutput, ToolExecutionRequest, ToolExecutionScope,
    ToolOutputStreamKind, ToolSpec, ToolStreamFrame, TurnBudget, AGENT_EVENT_SCHEMA_VERSION,
    ENGINE_SERVICE_KEY, MAX_ARTIFACT_BYTES, MAX_SAFE_TIMEOUT_MS, PROVIDER_SERVICE_KEY,
    SESSION_SERVICE_KEY, TOOLS_SERVICE_KEY,
};
pub use error::{
    EmptyResponseReason, ProviderError, ProviderErrorKind, Result, TimeoutPhase, ToolErrorKind,
};
pub use file_reads::{FileReadFingerprint, FileReadReceipt};
pub use hooks::{
    HookDecision, HookEvent, HookExecutionRecord, HookFailurePolicy, HookRuleSummary,
    HookRunOutcome, HookRunRequest, HookScope, HookStatus, HookTrustResult, HOOKS_SERVICE_KEY,
};
pub use net::{
    extract_safe_https_host, host_matches, is_loopback_host, is_loopback_url, is_public_ip,
    is_public_ipv4, is_public_ipv6, is_safe_https_default_origin, is_valid_hostname,
    is_valid_hostname_label, normalize_allow_domain,
};
pub use path_policy::{
    extract_apply_patch_bodies, extract_apply_patch_header_paths, has_ntfs_ads_colon,
    is_absolute_or_home_like_path, is_windows_reserved_device_name, normalize_lexical_path,
    path_glob_match, select_apply_patch_body, wildcard_match, SensitivePathMatch,
    SensitivePathMatchKind, SensitivePathPolicy, BUILTIN_SENSITIVE_PATH_PATTERNS,
    HOME_SECRET_FILES, HOME_SECRET_SUBDIRS, SAFE_ENV_TEMPLATE_FILENAMES,
};
pub use permission::{
    AccessProfile, ApprovalRequest, ApprovalResponse, ClearSessionRulesRequest, GrantRuleRequest,
    PermissionAuditStatus, PermissionCheckRequest, PermissionDecision, PermissionMode,
    PermissionRule, PermissionRuleEffect, PermissionRuleSummary, PermissionScope, ReviewIntent,
    APPROVAL_SERVICE_KEY, PERMISSION_SERVICE_KEY,
};
pub use reasoning::ReasoningSetting;
pub use redact::{
    redact_headers, redact_high_confidence_secrets, redact_known_secrets, redact_secrets_in_text,
    redact_url,
};
pub use sandbox_types::{
    SandboxBlockInfo, SandboxBlockedKind, SandboxEnforcementLevel, SandboxModeKind,
    SandboxNetworkMode, SandboxStatusReport, WORKER_BINARY_NAME,
};
pub use sanitize::{escape_xml_tags, floor_char_boundary, short_sha_prefix};
pub use secret::{serialize_wire_opt, SecretString};
pub use session_summary::{extract_session_preview, SessionSummary};
pub use skills::{
    escape_skill_xml_tags, escape_xml_attr, parse_active_skills_section, SkillCapabilities,
    SkillCatalogEntry, SkillCatalogResponse, SkillLoadReceipt, SkillLoadRequest, SkillLoadResponse,
    SkillResourceRequest, SkillResourceResponse, SkillScope, SkillSearchRequest,
    SkillSearchResponse, SkillStatusEntry, SkillStatusReport, SkillTrustOutcome,
    SKILLS_SERVICE_KEY, SKILL_XML_BLOCKED_TAGS,
};
pub use tool_result::{ContractVerdict, DeliverySnapshot, TestOutputSignal, ToolResultDetails};
pub use types::{
    message_content_byte_size, messages_content_byte_size, now_ms, Api, AssistantMessage,
    AssistantMessageEvent, CacheRetention, CheckObservation, ContentBlock, Context, ImageContent,
    MaxTokensField, Message, Model, ModelCost, ModelRef, OpenAiCompat, ReasoningEffort,
    RetryConfig, StopReason, ThinkingFormat, TimeoutConfig, ToolChoice, ToolDefinition,
    ToolResultMessage, Usage, UsageCost, UserContent, WireModelSummary, WireStreamOptions,
};
pub use web::{
    WebCapabilities, WebFetchRequest, WebFetchResponse, WebProviderSummary, WebSearchHit,
    WebSearchRequest, WebSearchResponse, WebSearchResultRef, WEB_SEARCH_TITLE_MAX_CHARS,
    WEB_SERVICE_KEY,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn only_intact_projected_tool_blocks_count_as_delivered() {
        let block = "workspace rules".to_string();
        let project = |ctx_blocks: Vec<String>, content_body: &str| {
            ToolExecutionScope::projected(
                Some(3),
                &[
                    Message::user_text(&block),
                    Message::ToolResult(ToolResultMessage {
                        check: None,
                        error_kind: None,
                        tool_call_id: "call".into(),
                        tool_name: "read_file".into(),
                        content: vec![UserContent::text(content_body)],
                        context_blocks: ctx_blocks,
                        skill: None,
                        file_reads: Vec::new(),
                        is_error: false,
                        timestamp: 1,
                    }),
                ],
            )
        };
        let digest = ToolExecutionScope::fingerprint(&block);
        assert!(project(vec![block.clone()], "body")
            .visible
            .contains(&digest));
        assert!(!project(vec![block[..block.len() - 1].to_string()], "body")
            .visible
            .contains(&digest));
        // Untrusted content carrying the exact block text must NEVER spoof delivery receipts.
        assert!(!project(Vec::new(), &block).visible.contains(&digest));
        assert!(!project(Vec::new(), "pruned").visible.contains(&digest));
    }

    #[test]
    fn tier0_ir_redaction_and_error_classification_work_without_runtime() {
        let mut headers = BTreeMap::new();
        headers.insert("Authorization".to_string(), "Bearer sk-secret".to_string());
        headers.insert("Content-Type".to_string(), "application/json".to_string());
        let redacted = redact_headers(&headers);
        assert_eq!(
            redacted.get("Authorization").map(String::as_str),
            Some("[REDACTED]")
        );
        assert_eq!(
            redacted.get("Content-Type").map(String::as_str),
            Some("application/json")
        );
        assert_eq!(
            redact_url("https://user:pass@example.com/v1?key=abc#frag"),
            "https://[REDACTED]@example.com/v1?[REDACTED]"
        );
        for sneaky in [
            "http:user:secret@example.com/v1",
            "https:/user:secret@example.com/v1",
            "http:\\\\user:secret@example.com/v1",
            "https://user:secret@example.com\\v1",
            "\u{00A0}https://user:secret@example.com/v1",
            "\u{3000}https://user:secret@example.com/v1\u{00A0}",
            "\u{2003}http://user:secret@example.com/v1",
            "\u{FEFF}https://user:secret@example.com/v1",
            "\u{0085}https://user:secret@example.com/v1",
        ] {
            let out = redact_url(sneaky);
            assert!(
                !out.contains("secret"),
                "password leaked in `{out}` for `{sneaky:?}`"
            );
            assert!(
                out.contains("[REDACTED]@example.com"),
                "expected redaction in `{out}` for `{sneaky:?}`"
            );
        }
        assert_eq!(
            redact_url("https://api.openai.com/v1/models@latest"),
            "https://api.openai.com/v1/models@latest"
        );

        let mut huge_usage = Usage {
            input: u64::MAX,
            output: 10,
            cache_read: 5,
            cache_write: 5,
            total_tokens: 0,
            cost: None,
        };
        huge_usage.compute_cost(&ModelCost::default());
        assert_eq!(huge_usage.total_tokens, u64::MAX);

        let err =
            ProviderError::from_http_status(429, r#"{"error":{"message":"slow down"}}"#, None);
        assert_eq!(err.kind, ProviderErrorKind::RateLimited);
        assert!(err.is_retryable_before_first_chunk(false));
    }

    #[test]
    fn session_append_tri_state_system_prompt_roundtrips_losslessly() {
        for case in [
            SessionAppend {
                instance: None,
                set_system_prompt: None,
                messages: Vec::new(),
                set_compaction: None,
                set_usage_checkpoint: None,
                set_recovery: None,
            },
            SessionAppend {
                instance: None,
                set_system_prompt: Some(None),
                messages: Vec::new(),
                set_compaction: Some(None),
                set_usage_checkpoint: Some(None),
                set_recovery: Some(SessionRecoveryState::default()),
            },
            SessionAppend {
                instance: None,
                set_system_prompt: Some(Some("sys".to_string())),
                messages: vec![Message::user_text("hi")],
                set_compaction: Some(Some(CompactionCheckpoint {
                    covered_until: 4,
                    pruned_until: 0,
                    summary: "compact summary".to_string(),
                    created_at_ms: 123,
                    folded_min_bytes: None,
                    preserved_skills_frozen: None,
                })),
                set_usage_checkpoint: None,
                set_recovery: Some(SessionRecoveryState {
                    strip_images_for: Some("openai:gpt-4o".to_string()),
                    strip_reasoning_for: None,
                    ..SessionRecoveryState::default()
                }),
            },
        ] {
            let json = serde_json::to_string(&case).unwrap();
            let decoded: SessionAppend = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, case, "tri-state mismatch for json={json}");
        }
    }

    #[test]
    fn agent_event_unknown_variant_deserializes_forward_compatibly() {
        let raw = r#"{"type":"future_event_v2","turn":9,"payload":{"ok":true}}"#;
        let ev: AgentEvent = serde_json::from_str(raw).unwrap();
        assert_eq!(ev, AgentEvent::Unknown);
        assert!(!ev.is_terminal());
        assert!(ev.terminal_result().is_none());
    }

    #[test]
    fn provider_error_redacts_echoed_keys_bearer_tokens_and_urls() {
        let body = r#"{"error":{"message":"Incorrect API key provided: sk-proj-1234567890abcdef and Bearer secret_tok_987654 at https://user:pw@proxy.local/v1?api_key=abc"}}"#;
        let err = ProviderError::from_http_status(401, body, None);
        assert!(
            !err.message.contains("sk-proj-1234567890abcdef"),
            "{}",
            err.message
        );
        assert!(
            !err.message.contains("secret_tok_987654"),
            "{}",
            err.message
        );
        assert!(!err.message.contains("pw@"), "{}", err.message);
        assert!(!err.message.contains("api_key=abc"), "{}", err.message);
        assert!(err.message.contains("[REDACTED_KEY]"), "{}", err.message);
        assert!(err.message.contains("Bearer [REDACTED]"), "{}", err.message);

        let sse_val: serde_json::Value = serde_json::from_str(body).unwrap();
        let sse_err = ProviderError::from_sse_error_object(&sse_val, "fallback");
        assert!(!sse_err.message.contains("sk-proj-1234567890abcdef"));
        assert!(!sse_err.message.contains("secret_tok_987654"));
        assert!(!sse_err.message.contains("pw@"));
    }
}
