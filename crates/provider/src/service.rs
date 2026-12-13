use crate::adapters::anthropic::AnthropicAdapter;
use crate::adapters::openai_completions::OpenAiCompletionsAdapter;
use crate::adapters::openai_responses::OpenAiResponsesAdapter;
use crate::adapters::ApiAdapter;
use crate::config::{expand_env_vars, resolve_api_key, ProviderPluginConfig};
use crate::error::{ProviderError, ProviderErrorExt, ProviderErrorKind, Result};
use crate::executor::{run_stream, CancelGroup, RunStreamParams, StreamLimits};
use crate::secret::SecretString;
use crate::stream::AssistantMessageEventStream;
use crate::transport::{HttpTransport, ReqwestTransport};
use crate::types::{
    Api, AssistantMessage, Context, Model, ModelRef, OpenAiCompat, RetryConfig, StreamOptions,
    TimeoutConfig,
};
use corin::core::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use corin::core::{
    App as CorinApp, CancelToken, Ctx, ErrorPayload, Fiber, PushOutcome, SpawnScopedError,
    StreamSink,
};
use corin::CallContext;
use elfin_contracts::ProviderContract;
use elfin_ir::{ProviderCallRequest, WireModelSummary};
use std::collections::BTreeMap;
use std::sync::{Arc, Weak};

pub const PROVIDER_SERVICE_KEY: &str = "provider@1";

fn read_state(lock: &RwLock<RegistryState>) -> RwLockReadGuard<'_, RegistryState> {
    lock.read()
}

fn write_state(lock: &RwLock<RegistryState>) -> RwLockWriteGuard<'_, RegistryState> {
    lock.write()
}

fn lock_batch(lock: &Mutex<CancelToken>) -> MutexGuard<'_, CancelToken> {
    lock.lock()
}

#[derive(Clone)]
struct ProviderKeyEntry {
    secret: Option<SecretString>,
    env_var: Option<String>,
    /// Canonical endpoint (`scheme://host:port/path`) bound when configured via `apply_config`.
    /// `None` only for explicit programmatic `register_api_key`.
    bound_endpoint: Option<String>,
}

#[derive(Default)]
struct RegistryState {
    adapters: BTreeMap<String, Arc<dyn ApiAdapter>>,
    models: BTreeMap<String, Model>,
    /// Model-specific headers declared directly on each model alias (excluding provider-inherited headers),
    /// so rotating or removing provider-level headers cleanly refreshes surviving aliases.
    model_own_headers: BTreeMap<String, BTreeMap<String, String>>,
    /// Model-specific `compat` override declared directly on each model alias (`None` = inherit provider).
    model_own_compat: BTreeMap<String, Option<crate::config::OpenAiCompatOverride>>,
    /// Model-specific `api` override declared directly on each model alias (`None` = inherit provider).
    model_own_api: BTreeMap<String, Option<Api>>,
    /// Model-specific `base_url` override declared directly on each model alias (`None` = inherit provider).
    model_own_base_url: BTreeMap<String, Option<String>>,
    /// Lowercased, env-expanded headers currently configured on each provider.
    provider_headers: BTreeMap<String, BTreeMap<String, String>>,
    /// Compatibility flags currently configured on each provider.
    provider_compat: BTreeMap<String, Option<OpenAiCompat>>,
    /// Wire API currently configured on each provider.
    provider_api: BTreeMap<String, Api>,
    /// Raw `base_url` (preserving query parameters) currently configured on each provider.
    provider_base_urls: BTreeMap<String, String>,
    /// Canonical endpoint (`scheme://host:port/path`) currently configured on each provider,
    /// used to ensure incremental model updates only inherit provider headers for matching endpoints.
    provider_endpoints: BTreeMap<String, String>,
    provider_keys: BTreeMap<String, ProviderKeyEntry>,
    default_model: Option<String>,
    default_timeouts: TimeoutConfig,
    default_retry: RetryConfig,
    default_limits: StreamLimits,
}

/// Unified T1 Provider service exposed on Corin key `"provider@1"` via `ProviderContract`.
///
/// ## Invocation Matrix (`#[corin::service(envelope = "object")]`)
/// - `list_models`:
///   - `call_iface`: returns `Vec<WireModelSummary>` (secrets and URL credentials redacted).
///   - `call_iface_stream`: emits a single JSON array item and closes the stream.
/// - `complete`:
///   - `call_iface`: returns final `AssistantMessage` JSON, or structured `ErrorPayload`.
///   - `call_iface_stream`: emits a single final `AssistantMessage` item and closes the stream.
/// - `stream` (`#[stream]` — stream-only):
///   - `call_iface_stream`: streams `AssistantMessageEvent` items. `Done` closes normally; `Error`
///     carries `partial`, then the transport settles with structured `Err` after buffered events drain.
///     Consumers must continue reading after `Error` to observe that transport terminal state.
///   - `call_iface`: rejected (use `complete` for value-face calls).
///
/// ## Wire Error Contract (ADR 0004 / ADR 0013 / ADR 0015)
/// On failure, `ProviderContract` returns [`corin::core::ErrorPayload`] on both `call_iface` and
/// `call_iface_stream` (via [`StreamSink::fail_error_payload`] /
/// [`StreamSink::fail_after_drain_payload`]), carrying plain human-readable text in
/// `ErrorPayload.error` and structured `code`, `category`, `certainty`, `retry`, and `detail`
/// fields (recognized end-to-end by `to_error_payload`, `AsyncStream::next`, and `TraceSink`).
///
/// ## Cooperative Cancellation (ADR 0013)
/// Both `ProviderContract::complete` and `ProviderContract::stream` bind [`CallContext::cancel`]
/// into `StreamOptions.cancel`, propagating explicit `CallOptions::with_cancel`, Drop-to-Cancel,
/// and cross-carrier cancellation directly to upstream HTTP requests.
///
/// ## Correlation ID Precedence
/// 1. Active Corin host scope (`corin::core::current_correlation_id()`)
/// 2. Explicit `options.correlation_id`
///
/// `caller_meta` is never consulted for correlation IDs.
pub struct ProviderService {
    transport: Arc<dyn HttpTransport>,
    state: Arc<RwLock<RegistryState>>,
    /// Weak reference to the owning Corin `Fiber` so `stream()` spawns tasks via
    /// `Fiber::spawn_scoped` without pinning a `Fiber <-> Service` cycle and without breaking
    /// when a temporary derived `Ctx` (`extend`/`isolate`/`with_correlation`) is dropped.
    owner_fiber: Weak<Fiber>,
    /// Retained only for standalone (`new` / `with_transport`) instances created outside a Corin
    /// `App`; plugin-mounted instances (`with_ctx` / `ProviderPlugin`) set this to `None`.
    owned_app: Option<Arc<Mutex<Option<CorinApp>>>>,
    /// Generation-scoped cancel token obtained directly from [`Ctx::generation_cancel_token`]
    /// (zero effect registrations on long-lived fibers; fail-closed if the fiber is closed,
    /// unloading, disposed, or failed).
    lifecycle_cancel: CancelToken,
    /// Shared per-batch token swapped atomically by `cancel_all()` so cancelling in-flight
    /// requests never permanently disables future calls on this service instance.
    inflight_batch_cancel: Arc<Mutex<CancelToken>>,
}

impl ProviderService {
    /// Create a new standalone `ProviderService` backed by the default `ReqwestTransport` and
    /// pre-registered built-in adapters (`openai-completions`, `openai-responses`, `anthropic-messages`).
    pub fn new() -> Result<Self> {
        let transport: Arc<dyn HttpTransport> = Arc::new(ReqwestTransport::new()?);
        Ok(Self::with_transport(transport))
    }

    /// Create a new standalone `ProviderService` with a custom `HttpTransport` (e.g. `TapeRecorder`,
    /// `TapeReplayTransport`), owning a private Corin fiber for scoped stream task execution.
    pub fn with_transport(transport: Arc<dyn HttpTransport>) -> Self {
        let app = CorinApp::new();
        let mut svc = Self::with_ctx(&app.root, transport);
        svc.owned_app = Some(Arc::new(Mutex::new(Some(app))));
        svc
    }

    /// Create a `ProviderService` bound weakly to the Corin [`Fiber`] of `ctx`.
    ///
    /// All streaming requests spawned by this service run via [`Fiber::spawn_scoped`] on that fiber,
    /// ensuring fiber unload / restart / `App::close()` cancels and awaits every in-flight stream
    /// task even if `ctx` itself was a temporary derived context.
    pub fn with_ctx(ctx: &Ctx, transport: Arc<dyn HttpTransport>) -> Self {
        let mut state = RegistryState::default();
        let oai_chat: Arc<dyn ApiAdapter> = Arc::new(OpenAiCompletionsAdapter);
        let oai_resp: Arc<dyn ApiAdapter> = Arc::new(OpenAiResponsesAdapter);
        let anthropic: Arc<dyn ApiAdapter> = Arc::new(AnthropicAdapter);
        state
            .adapters
            .insert(oai_chat.api().as_str().to_string(), oai_chat);
        state
            .adapters
            .insert(oai_resp.api().as_str().to_string(), oai_resp);
        state
            .adapters
            .insert(anthropic.api().as_str().to_string(), anthropic);
        let lifecycle_cancel = ctx.generation_cancel_token();
        let owner_fiber = ctx
            .fiber_opt()
            .map(|fiber| Arc::downgrade(&fiber))
            .unwrap_or_default();
        Self {
            transport,
            state: Arc::new(RwLock::new(state)),
            owner_fiber,
            owned_app: None,
            lifecycle_cancel,
            inflight_batch_cancel: Arc::new(Mutex::new(CancelToken::new())),
        }
    }

    /// Lifecycle cancel token tied to the owning Corin fiber (`App::close()` / plugin unload).
    pub fn lifecycle_token(&self) -> CancelToken {
        self.lifecycle_cancel.clone()
    }

    /// Deterministically cancel and await all in-flight stream tasks owned by a standalone
    /// `ProviderService` (`new` / `with_transport`).
    ///
    /// For plugin-mounted instances (`with_ctx` / `ProviderPlugin`), the host Corin `Fiber`
    /// owns task drainage via `Fiber::dispose()` / `App::close()`, so this cancels only this
    /// handle's active request batch without tearing down the host `App`.
    pub async fn close(&self) {
        self.cancel_all();
        if let Some(slot) = &self.owned_app {
            let app = slot.lock().take();
            if let Some(app) = app {
                app.close().await;
            }
        }
    }

    /// Cancel all currently in-flight streams managed by this service without permanently
    /// disabling subsequent requests.
    ///
    /// A request belongs to the batch active at the moment `stream()` snapshots the batch token.
    pub fn cancel_all(&self) {
        let prev = {
            let mut guard = lock_batch(&self.inflight_batch_cancel);
            std::mem::replace(&mut *guard, CancelToken::new())
        };
        prev.cancel();
    }

    /// Atomically validate and apply a `ProviderPluginConfig` (expanding `${ENV_VAR}` placeholders).
    /// If any provider or model entry is invalid, no partial changes are committed to the registry.
    pub fn apply_config(&self, cfg: &ProviderPluginConfig) -> Result<()> {
        if let Err(issues) = crate::config::validate_config_static(cfg) {
            return Err(ProviderError::new(
                ProviderErrorKind::Config,
                format!("invalid provider config: {}", issues.join("; ")),
            ));
        }
        let mut staged_keys = BTreeMap::new();
        let mut staged_removed_keys = std::collections::BTreeSet::new();
        let mut staged_provider_endpoints = BTreeMap::new();
        let mut staged_provider_headers = BTreeMap::new();
        let mut staged_provider_compat = BTreeMap::new();
        let mut staged_provider_api = BTreeMap::new();
        let mut staged_provider_base_urls = BTreeMap::new();
        for (prov_name, prov) in &cfg.providers {
            let endpoint = crate::config::canonical_endpoint(&prov.base_url).ok_or_else(|| {
                ProviderError::new(
                    ProviderErrorKind::Config,
                    format!("provider `{prov_name}` has invalid base_url"),
                )
            })?;
            staged_provider_endpoints.insert(prov_name.clone(), endpoint.clone());
            staged_provider_compat.insert(prov_name.clone(), prov.compat.clone());
            staged_provider_api.insert(prov_name.clone(), prov.api.clone());
            staged_provider_base_urls.insert(prov_name.clone(), prov.base_url.clone());
            let mut expanded_headers = BTreeMap::new();
            for (k, v) in &prov.headers {
                let expanded = expand_env_vars(v)?;
                crate::adapters::validate_custom_header(k, &expanded).map_err(|e| {
                    ProviderError::new(
                        ProviderErrorKind::Config,
                        format!("provider `{prov_name}` header error: {}", e.message),
                    )
                })?;
                expanded_headers.insert(k.to_ascii_lowercase(), expanded);
            }
            staged_provider_headers.insert(prov_name.clone(), expanded_headers);
            let secret = if let Some(raw_key) = &prov.api_key {
                let expanded = expand_env_vars(raw_key)?;
                if reqwest::header::HeaderValue::from_str(&expanded).is_err() {
                    return Err(ProviderError::new(
                        ProviderErrorKind::Config,
                        format!("provider `{prov_name}` api_key contains invalid HTTP header characters"),
                    ));
                }
                Some(SecretString::new(expanded))
            } else {
                None
            };
            let env_var = prov
                .api_key_env
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_string);
            if secret.is_some() || env_var.is_some() {
                staged_keys.insert(
                    prov_name.clone(),
                    ProviderKeyEntry {
                        secret,
                        env_var,
                        bound_endpoint: Some(endpoint),
                    },
                );
            } else {
                staged_removed_keys.insert(prov_name.clone());
            }
        }

        let mut staged_models = BTreeMap::new();
        let mut staged_model_own_headers = BTreeMap::new();
        let mut staged_model_own_compat = BTreeMap::new();
        let mut staged_model_own_api = BTreeMap::new();
        let mut staged_model_own_base_url = BTreeMap::new();
        for (alias, m) in &cfg.models {
            let prov = cfg.providers.get(&m.provider);
            let api = m
                .api
                .clone()
                .or_else(|| prov.map(|p| p.api.clone()))
                .ok_or_else(|| {
                    ProviderError::new(
                        ProviderErrorKind::Config,
                        format!(
                            "model `{alias}` references unknown provider `{}` without specifying `api`",
                            m.provider
                        ),
                    )
                })?;
            let base_url = m
                .base_url
                .clone()
                .or_else(|| prov.map(|p| p.base_url.clone()))
                .ok_or_else(|| {
                    ProviderError::new(
                        ProviderErrorKind::Config,
                        format!(
                            "model `{alias}` references unknown provider `{}` without specifying `base_url`",
                            m.provider
                        ),
                    )
                })?;

            let mut own_headers = BTreeMap::new();
            for (k, v) in &m.headers {
                let expanded = expand_env_vars(v)?;
                crate::adapters::validate_custom_header(k, &expanded).map_err(|e| {
                    ProviderError::new(
                        ProviderErrorKind::Config,
                        format!("model `{alias}` header error: {}", e.message),
                    )
                })?;
                own_headers.insert(k.to_ascii_lowercase(), expanded);
            }
            let mut headers = staged_provider_headers
                .get(&m.provider)
                .cloned()
                .unwrap_or_default();
            headers.extend(own_headers.clone());
            staged_model_own_headers.insert(alias.clone(), own_headers);
            staged_model_own_compat.insert(alias.clone(), m.compat.clone());
            staged_model_own_api.insert(alias.clone(), m.api.clone());
            staged_model_own_base_url.insert(alias.clone(), m.base_url.clone());

            let compat = crate::config::OpenAiCompatOverride::resolve(
                m.compat.as_ref(),
                prov.and_then(|p| p.compat.as_ref()),
            );
            let wire_id = m.id.clone().unwrap_or_else(|| alias.clone());
            let name = m.name.clone().unwrap_or_else(|| wire_id.clone());

            let default_reasoning = matches!(api, crate::types::Api::AnthropicMessages);
            let default_ctx_window = match api {
                crate::types::Api::AnthropicMessages => 200_000,
                _ => 128_000,
            };

            let model = Model {
                id: wire_id,
                name,
                api,
                provider: m.provider.clone(),
                base_url,
                reasoning: m.reasoning.unwrap_or(default_reasoning),
                context_window: m.context_window.unwrap_or(default_ctx_window),
                max_tokens: m.max_tokens.unwrap_or(8_192),
                cost: m.cost,
                headers,
                compat,
            };
            staged_models.insert(alias.clone(), model);
        }

        // Validate default_model and credential-to-endpoint binding before committing.
        let mut guard = write_state(&self.state);

        // 1. Existing model aliases that survive this `apply_config` must not point to a different
        //    endpoint than an updated provider entry of the same name (otherwise a rotated provider
        //    credential would be sent to the stale endpoint).
        for (alias, existing) in &guard.models {
            if staged_models.contains_key(alias) {
                continue;
            }
            if let Some(new_endpoint) = staged_provider_endpoints.get(&existing.provider) {
                let existing_ep = crate::config::canonical_endpoint(&existing.base_url);
                if existing_ep.as_deref() != Some(new_endpoint.as_str()) {
                    return Err(ProviderError::new(
                        ProviderErrorKind::Config,
                        format!(
                            "provider `{}` endpoint changed while existing model alias `{alias}` still points to a different endpoint; update `{alias}` in the same config",
                            existing.provider
                        ),
                    ));
                }
            }
        }

        // 2. Staged models that override `base_url` to a different endpoint than their provider's
        //    configured credentials (`api_key` or non-empty provider `headers`) cannot inherit them.
        for (alias, staged) in &staged_models {
            let staged_ep = crate::config::canonical_endpoint(&staged.base_url);
            let effective_key_ep = staged_keys
                .get(&staged.provider)
                .and_then(|k| k.bound_endpoint.as_deref())
                .or_else(|| {
                    if staged_removed_keys.contains(&staged.provider) {
                        None
                    } else {
                        guard
                            .provider_keys
                            .get(&staged.provider)
                            .and_then(|k| k.bound_endpoint.as_deref())
                    }
                });
            let effective_headers_ep = match staged_provider_headers.get(&staged.provider) {
                Some(h) if !h.is_empty() => staged_provider_endpoints
                    .get(&staged.provider)
                    .map(String::as_str),
                Some(_) => None,
                None => guard
                    .provider_headers
                    .get(&staged.provider)
                    .filter(|h| !h.is_empty())
                    .and_then(|_| {
                        guard
                            .provider_endpoints
                            .get(&staged.provider)
                            .map(String::as_str)
                    }),
            };
            if let Some(bound_ep) = effective_key_ep.or(effective_headers_ep) {
                if staged_ep.as_deref() != Some(bound_ep) {
                    return Err(ProviderError::new(
                        ProviderErrorKind::Config,
                        format!(
                            "model alias `{alias}` endpoint differs from provider `{}` credential/header endpoint",
                            staged.provider
                        ),
                    ));
                }
            }
        }

        if let Some(dm) = &cfg.default_model {
            if !staged_models.contains_key(dm) && !guard.models.contains_key(dm) {
                return Err(ProviderError::new(
                    ProviderErrorKind::Config,
                    format!("default_model `{dm}` is not defined in config or registry"),
                ));
            }
        }

        // All entries validated — commit atomically.
        if let Some(t) = cfg.default_timeouts {
            guard.default_timeouts = t;
        }
        if let Some(r) = cfg.default_retry {
            guard.default_retry = r;
        }
        if let Some(l) = cfg.default_limits {
            guard.default_limits = l;
        }
        if let Some(dm) = &cfg.default_model {
            guard.default_model = Some(dm.clone());
        }
        for removed in &staged_removed_keys {
            guard.provider_keys.remove(removed);
        }
        guard.provider_keys.extend(staged_keys);
        guard
            .provider_endpoints
            .extend(staged_provider_endpoints.clone());
        guard
            .provider_headers
            .extend(staged_provider_headers.clone());
        guard.provider_compat.extend(staged_provider_compat.clone());
        guard.provider_api.extend(staged_provider_api.clone());
        guard
            .provider_base_urls
            .extend(staged_provider_base_urls.clone());
        // Inherit previously configured provider-level headers and compat for staged models that
        // reference an existing provider omitted from this incremental `apply_config`, provided endpoints match.
        for (alias, staged) in &mut staged_models {
            if staged_provider_headers.contains_key(&staged.provider) {
                continue;
            }
            let staged_ep = crate::config::canonical_endpoint(&staged.base_url);
            let ep_matches = match guard.provider_endpoints.get(&staged.provider) {
                Some(bound_ep) => staged_ep.as_deref() == Some(bound_ep.as_str()),
                None => true,
            };
            if ep_matches {
                if let Some(existing_prov_headers) = guard.provider_headers.get(&staged.provider) {
                    let mut merged = existing_prov_headers.clone();
                    if let Some(own) = staged_model_own_headers.get(alias) {
                        merged.extend(own.clone());
                    }
                    staged.headers = merged;
                }
                if let Some(existing_compat) = guard.provider_compat.get(&staged.provider) {
                    let own = staged_model_own_compat.get(alias).and_then(|c| c.as_ref());
                    staged.compat =
                        crate::config::OpenAiCompatOverride::resolve(own, existing_compat.as_ref());
                }
            }
        }
        // Refresh inherited provider headers, compat, and api on surviving model aliases whose
        // provider was updated, preserving each alias's own explicit overrides.
        let own_headers_snapshot = guard.model_own_headers.clone();
        let own_compat_snapshot = guard.model_own_compat.clone();
        let own_api_snapshot = guard.model_own_api.clone();
        let own_base_url_snapshot = guard.model_own_base_url.clone();
        for (alias, existing) in &mut guard.models {
            if staged_models.contains_key(alias) {
                continue;
            }
            if let Some(new_prov_headers) = staged_provider_headers.get(&existing.provider) {
                let mut merged = new_prov_headers.clone();
                if let Some(own) = own_headers_snapshot.get(alias) {
                    merged.extend(own.clone());
                }
                existing.headers = merged;
            }
            if let Some(new_prov_compat) = staged_provider_compat.get(&existing.provider) {
                let own_compat = own_compat_snapshot.get(alias).and_then(|c| c.as_ref());
                existing.compat = crate::config::OpenAiCompatOverride::resolve(
                    own_compat,
                    new_prov_compat.as_ref(),
                );
            }
            if let Some(new_prov_api) = staged_provider_api.get(&existing.provider) {
                let own_api = own_api_snapshot.get(alias).and_then(|a| a.clone());
                existing.api = own_api.unwrap_or_else(|| new_prov_api.clone());
            }
            if let Some(new_prov_url) = staged_provider_base_urls.get(&existing.provider) {
                let own_url = own_base_url_snapshot.get(alias).and_then(|u| u.clone());
                existing.base_url = own_url.unwrap_or_else(|| new_prov_url.clone());
            }
        }
        guard.model_own_headers.extend(staged_model_own_headers);
        guard.model_own_compat.extend(staged_model_own_compat);
        guard.model_own_api.extend(staged_model_own_api);
        guard.model_own_base_url.extend(staged_model_own_base_url);
        guard.models.extend(staged_models);

        Ok(())
    }

    /// Dynamically register or override a model alias at runtime.
    pub fn register_model(&self, alias: impl Into<String>, model: Model) {
        let alias = alias.into();
        let own_headers = model
            .headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
            .collect();
        let own_compat = model.compat.clone().map(Into::into);
        let own_api = Some(model.api.clone());
        let mut guard = write_state(&self.state);
        guard.model_own_headers.insert(alias.clone(), own_headers);
        guard.model_own_compat.insert(alias.clone(), own_compat);
        guard.model_own_api.insert(alias.clone(), own_api);
        guard.models.insert(alias, model);
    }

    /// Dynamically register a provider-level API key.
    pub fn register_api_key(&self, provider: impl Into<String>, key: SecretString) {
        write_state(&self.state).provider_keys.insert(
            provider.into(),
            ProviderKeyEntry {
                secret: Some(key),
                env_var: None,
                bound_endpoint: None,
            },
        );
    }

    /// Dynamically register a custom wire protocol adapter.
    pub fn register_adapter(&self, adapter: Arc<dyn ApiAdapter>) {
        write_state(&self.state)
            .adapters
            .insert(adapter.api().as_str().to_string(), adapter);
    }

    /// List all registered model aliases.
    pub fn list_models(&self) -> Vec<(String, Model)> {
        read_state(&self.state)
            .models
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    /// Resolve a `ModelRef` to a concrete `Model`.
    pub fn resolve_model(&self, model_ref: &ModelRef) -> Result<Model> {
        match model_ref {
            ModelRef::Inline(m) => Ok((**m).clone()),
            ModelRef::Alias(alias) => read_state(&self.state)
                .models
                .get(alias)
                .cloned()
                .ok_or_else(|| {
                    ProviderError::new(
                        ProviderErrorKind::ModelNotFound,
                        format!("model alias `{alias}` is not registered"),
                    )
                }),
        }
    }

    /// Start a streaming LLM call and return a typed `AssistantMessageEventStream`.
    ///
    /// Security / credential binding:
    /// - Registered aliases (`ModelRef::Alias`) read model, adapter, and host credentials from a
    ///   single atomic registry snapshot (falling back to standard env vars if not configured).
    /// - Inline models (`ModelRef::Inline`) NEVER read host-configured provider keys or host env
    ///   vars; they only use `options.api_key` explicitly supplied by the caller.
    pub fn stream(
        &self,
        model_ref: impl Into<ModelRef>,
        context: Context,
        options: StreamOptions,
    ) -> Result<AssistantMessageEventStream> {
        let model_ref = model_ref.into();
        let (model, adapter, api_key, default_timeouts, default_retry, default_limits) = {
            let guard = read_state(&self.state);
            let (model, is_registered) = match model_ref {
                ModelRef::Alias(alias) => {
                    let m = guard.models.get(&alias).cloned().ok_or_else(|| {
                        ProviderError::new(
                            ProviderErrorKind::ModelNotFound,
                            format!("model alias `{alias}` is not registered"),
                        )
                    })?;
                    (m, true)
                }
                ModelRef::Inline(m) => (*m, false),
            };
            let adapter = guard
                .adapters
                .get(model.api.as_str())
                .cloned()
                .ok_or_else(|| {
                    ProviderError::new(
                        ProviderErrorKind::Config,
                        format!("no adapter registered for api `{}`", model.api.as_str()),
                    )
                })?;
            let api_key = if is_registered {
                let model_ep = crate::config::canonical_endpoint(&model.base_url);
                let bound_entry = guard.provider_keys.get(&model.provider).filter(|entry| {
                    match entry.bound_endpoint.as_deref() {
                        Some(bound) => model_ep.as_deref() == Some(bound),
                        None => true,
                    }
                });
                let configured_key = bound_entry.and_then(|e| e.secret.as_ref());
                let configured_env = bound_entry.and_then(|e| e.env_var.as_deref());
                resolve_api_key(
                    options.api_key.as_ref(),
                    configured_key,
                    configured_env,
                    &model,
                )
            } else {
                // Inline models only receive explicitly provided credentials; never leak host keys.
                options.api_key.clone().filter(|k| !k.is_empty())
            };
            (
                model,
                adapter,
                api_key,
                guard.default_timeouts,
                guard.default_retry,
                guard.default_limits,
            )
        };

        let timeouts = options.timeouts.unwrap_or(default_timeouts);
        crate::executor_policy::validate_timeouts(timeouts)?;
        let retry = options.retry.unwrap_or(default_retry);
        crate::executor_policy::validate_retry_for_request(retry)?;
        let limits = options.limits.unwrap_or(default_limits);
        crate::executor_policy::validate_limits_for_request(limits)?;
        crate::executor_policy::validate_extra_body(&options.extra_body)?;
        for (k, v) in &options.headers {
            crate::adapters::validate_custom_header(k, v)?;
        }
        if let Some(temp) = options.temperature {
            if !temp.is_finite() {
                return Err(ProviderError::new(
                    ProviderErrorKind::BadRequest,
                    "options.temperature must be a finite number",
                ));
            }
        }
        if options.max_tokens == Some(0) {
            return Err(ProviderError::new(
                ProviderErrorKind::BadRequest,
                "options.max_tokens must be > 0",
            ));
        }

        if self.lifecycle_cancel.is_cancelled() {
            return Err(ProviderError::cancelled(
                "provider service fiber is closed or disposed",
            ));
        }
        let owner_fiber = self.owner_fiber.upgrade().ok_or_else(|| {
            ProviderError::cancelled("provider service fiber is closed or disposed")
        })?;

        // Propagate correlation_id with strict 2-level precedence (ADR 0011):
        // 1. Active Corin host scope (`current_correlation_id()`, inherited by `Fiber::spawn_scoped`)
        // 2. Explicit `options.correlation_id` fallback (never reads `caller_meta` or mount-time `Ctx`)
        let fallback_cid = if corin::core::current_correlation_id().is_none() {
            options
                .correlation_id
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(Arc::<str>::from)
        } else {
            None
        };

        let transport = Arc::clone(&self.transport);
        let (producer, stream, drop_cancel) = AssistantMessageEventStream::channel(64);
        let batch_cancel = lock_batch(&self.inflight_batch_cancel).clone();
        let lifecycle_cancel = self.lifecycle_cancel.clone();
        let user_cancel = options.cancel.clone();

        // Spawn onto the owning Corin fiber via `Fiber::spawn_scoped` so unload / restart /
        // `App::close()` cancels and awaits every in-flight stream task (zero detached raw spawns).
        owner_fiber
            .spawn_scoped(move |scope_cancel| {
                let mut tokens = vec![scope_cancel, lifecycle_cancel, batch_cancel, drop_cancel];
                if let Some(user_cancel) = user_cancel {
                    tokens.push(user_cancel);
                }
                let cancel_group = CancelGroup::new(tokens);
                let fut = async move {
                    run_stream(RunStreamParams {
                        transport,
                        adapter,
                        model,
                        context,
                        options,
                        timeouts,
                        retry,
                        limits,
                        api_key,
                        cancel_group,
                        producer,
                    })
                    .await;
                };
                async move {
                    match fallback_cid {
                        Some(cid) => corin::core::scope_correlation(cid, fut).await,
                        None => fut.await,
                    }
                }
            })
            .map_err(|err| match err {
                SpawnScopedError::NoRuntime => ProviderError::new(
                    ProviderErrorKind::Config,
                    "ProviderService::stream requires an active Tokio runtime (with I/O and time drivers)",
                ),
                SpawnScopedError::InactiveFiber => {
                    ProviderError::cancelled("provider service fiber is closed or disposed")
                }
                other => ProviderError::new(ProviderErrorKind::Config, other.to_string()),
            })?;

        Ok(stream)
    }

    /// Convenience non-streaming entry point that collects the stream into a final `AssistantMessage`.
    pub async fn complete(
        &self,
        model_ref: impl Into<ModelRef>,
        context: Context,
        options: StreamOptions,
    ) -> Result<AssistantMessage> {
        let mut stream = self.stream(model_ref, context, options)?;
        stream.result().await
    }
}

fn wire_model_summary_from_model(
    alias: String,
    model: Model,
    is_default: bool,
) -> WireModelSummary {
    WireModelSummary {
        alias,
        id: model.id,
        name: model.name,
        api: model.api,
        provider: model.provider,
        base_url: crate::transport::redact_url(&model.base_url),
        reasoning: model.reasoning,
        context_window: model.context_window,
        max_tokens: model.max_tokens,
        cost: model.cost,
        is_default,
        compat: model.compat,
    }
}

#[corin::service_impl]
impl ProviderContract for ProviderService {
    async fn list_models(
        &self,
        _call_ctx: CallContext,
    ) -> std::result::Result<Vec<WireModelSummary>, ErrorPayload> {
        let default_alias = read_state(&self.state).default_model.clone();
        Ok(self
            .list_models()
            .into_iter()
            .map(|(alias, model)| {
                let is_default = default_alias.as_deref() == Some(alias.as_str());
                wire_model_summary_from_model(alias, model, is_default)
            })
            .collect())
    }

    async fn complete(
        &self,
        call_ctx: CallContext,
        req: ProviderCallRequest,
    ) -> std::result::Result<AssistantMessage, ErrorPayload> {
        let (model_ref, context, mut options) =
            resolve_wire_request(req, self).map_err(|e| e.to_abi_error_payload())?;
        options.cancel = Some(call_ctx.cancel().clone());
        let mut stream = self
            .stream(model_ref, context, options)
            .map_err(|e| e.to_abi_error_payload())?;
        stream.result().await.map_err(|e| e.to_abi_error_payload())
    }

    async fn stream(
        &self,
        call_ctx: CallContext,
        req: ProviderCallRequest,
        sink: StreamSink,
    ) -> std::result::Result<(), ErrorPayload> {
        let (model_ref, context, mut options) = match resolve_wire_request(req, self) {
            Ok(parsed) => parsed,
            Err(e) => {
                let payload = e.to_abi_error_payload();
                sink.fail_error_payload(payload.clone());
                return Err(payload);
            }
        };
        options.cancel = Some(call_ctx.cancel().clone());
        drive_provider_stream(self, model_ref, context, options, sink)
            .await
            .map_err(|e| *e)
    }
}

async fn drive_provider_stream(
    svc: &ProviderService,
    model_ref: ModelRef,
    context: Context,
    options: StreamOptions,
    sink: StreamSink,
) -> std::result::Result<(), Box<ErrorPayload>> {
    let fallback_model = match &model_ref {
        ModelRef::Alias(alias) => read_state(&svc.state).models.get(alias).cloned(),
        ModelRef::Inline(m) => Some((**m).clone()),
    };
    let mut stream = match svc.stream(model_ref, context, options) {
        Ok(s) => s,
        Err(e) => {
            let payload = e.to_abi_error_payload();
            sink.fail_error_payload(payload.clone());
            return Err(Box::new(payload));
        }
    };
    let mut saw_terminal = false;
    while let Some(ev) = stream.next().await {
        if matches!(
            ev,
            crate::types::AssistantMessageEvent::Done { .. }
                | crate::types::AssistantMessageEvent::Error { .. }
        ) {
            saw_terminal = true;
        }
        let val = match serde_json::to_value(&ev) {
            Ok(v) => v,
            Err(err) => {
                let payload = ProviderError::new(
                    ProviderErrorKind::Protocol,
                    format!("failed to serialize stream event: {err}"),
                )
                .to_abi_error_payload();
                sink.fail_after_drain_payload(payload.clone());
                return Err(Box::new(payload));
            }
        };
        if sink.send(val).await != PushOutcome::Sent {
            // Consumer dropped the stream; `stream` drops immediately and cancels upstream.
            return Ok(());
        }
        if matches!(ev, crate::types::AssistantMessageEvent::Error { .. }) {
            let payload = match stream.result().await {
                Err(err) => err.to_abi_error_payload(),
                Ok(_) => ProviderError::new(
                    ProviderErrorKind::Protocol,
                    "provider stream emitted Error with a successful final result",
                )
                .to_abi_error_payload(),
            };
            sink.fail_after_drain_payload(payload.clone());
            return Err(Box::new(payload));
        }
    }
    if !saw_terminal {
        emit_missing_terminal_fallback(fallback_model.as_ref(), &sink).await?;
    }
    sink.close();
    Ok(())
}

async fn emit_missing_terminal_fallback(
    fallback_model: Option<&Model>,
    sink: &StreamSink,
) -> std::result::Result<(), Box<ErrorPayload>> {
    let mut partial = match fallback_model {
        Some(m) => crate::types::AssistantMessage::empty_for(m),
        None => crate::types::AssistantMessage {
            content: Vec::new(),
            api: crate::types::Api::OpenAiCompletions,
            provider: String::new(),
            model: String::new(),
            usage: crate::types::Usage::default(),
            stop_reason: crate::types::StopReason::Error,
            error_message: None,
            response_id: None,
            timestamp: crate::types::now_ms(),
        },
    };
    let message = "provider stream ended without a terminal Done/Error event";
    partial.stop_reason = crate::types::StopReason::Error;
    partial.error_message = Some(message.to_string());
    let fallback = crate::types::AssistantMessageEvent::Error {
        reason: crate::types::StopReason::Error,
        error: ProviderErrorKind::Protocol,
        message: message.to_string(),
        status: None,
        provider_code: None,
        retry_after_ms: None,
        partial,
    };
    match serde_json::to_value(&fallback) {
        Ok(v) => {
            if sink.send(v).await != PushOutcome::Sent {
                return Ok(());
            }
            let payload =
                ProviderError::new(ProviderErrorKind::Protocol, message).to_abi_error_payload();
            sink.fail_after_drain_payload(payload.clone());
            Err(Box::new(payload))
        }
        Err(err) => {
            let payload = ProviderError::new(
                ProviderErrorKind::Protocol,
                format!("failed to serialize terminal fallback event: {err}"),
            )
            .to_abi_error_payload();
            sink.fail_after_drain_payload(payload.clone());
            Err(Box::new(payload))
        }
    }
}

fn resolve_wire_request(
    req: ProviderCallRequest,
    svc: &ProviderService,
) -> Result<(ModelRef, Context, StreamOptions)> {
    let model_ref = match req.model {
        Some(ModelRef::Alias(alias)) => ModelRef::Alias(alias),
        Some(ModelRef::Inline(_)) => {
            return Err(ProviderError::new(
                ProviderErrorKind::BadRequest,
                "JSON/ExternService calls only accept registered model aliases; inline models with arbitrary base_url are rejected to protect host credentials",
            ));
        }
        None => {
            let default_alias = read_state(&svc.state)
                .default_model
                .clone()
                .ok_or_else(|| {
                    ProviderError::new(
                        ProviderErrorKind::BadRequest,
                        "missing `model` in request and no `default_model` configured",
                    )
                })?;
            ModelRef::Alias(default_alias)
        }
    };
    let options: StreamOptions = req.options.into();
    Ok((model_ref, req.context, options))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{HttpRequest, HttpResponse};
    use async_trait::async_trait;

    struct NoopTransport;
    #[async_trait]
    impl HttpTransport for NoopTransport {
        async fn send(&self, _req: HttpRequest) -> Result<HttpResponse> {
            Err(ProviderError::new(ProviderErrorKind::Network, "noop"))
        }
    }

    #[tokio::test]
    async fn s7_provider_service_recovers_from_poisoned_locks() {
        let svc = ProviderService::with_transport(Arc::new(NoopTransport));

        // Panic while holding `state` RwLock, `inflight_batch_cancel` Mutex, and `owned_app` Mutex.
        let state_arc = Arc::clone(&svc.state);
        assert!(std::thread::spawn(move || {
            let _g = state_arc.write();
            panic!("poison state lock");
        })
        .join()
        .is_err());

        let batch_arc = Arc::clone(&svc.inflight_batch_cancel);
        assert!(std::thread::spawn(move || {
            let _g = batch_arc.lock();
            panic!("poison batch cancel lock");
        })
        .join()
        .is_err());

        let app_arc = Arc::clone(svc.owned_app.as_ref().expect("standalone owns app"));
        assert!(std::thread::spawn(move || {
            let _g = app_arc.lock();
            panic!("poison owned_app lock");
        })
        .join()
        .is_err());

        // `corin::core::sync` locks never propagate poison (ADR 0016).
        assert!(svc.list_models().is_empty());
        svc.register_model(
            "m",
            Model::openai_completions("gpt-4o", "http://127.0.0.1/v1"),
        );
        assert_eq!(svc.list_models().len(), 1);
        assert_eq!(svc.resolve_model(&"m".into()).unwrap().id, "gpt-4o");
        svc.cancel_all();
        svc.close().await;
    }

    #[tokio::test]
    async fn missing_terminal_fallback_delivers_error_then_structured_failure() {
        let (sink, mut outbound) = StreamSink::new(1);
        let returned = emit_missing_terminal_fallback(None, &sink)
            .await
            .expect_err("missing terminal must fail the provider stream");
        assert_eq!(returned.code, "provider.protocol");
        assert_eq!(returned.category, "protocol");
        assert_eq!(returned.certainty, "unknown");
        assert_eq!(returned.retry, "unknown");
        assert_eq!(returned.detail["kind"]["kind"], "protocol");

        let event = outbound
            .next()
            .await
            .unwrap()
            .expect("fallback Error event must drain before the transport failure");
        assert_eq!(event["type"], "error");
        assert_eq!(event["error"]["kind"], "protocol");
        let terminal = outbound.next().await.unwrap_err();
        let payload = terminal
            .downcast_ref::<ErrorPayload>()
            .expect("fallback transport failure must retain ErrorPayload");
        assert_eq!(payload.code, returned.code);
        assert_eq!(payload.detail, returned.detail);
    }

    #[tokio::test]
    async fn missing_terminal_fallback_consumer_abandon_is_not_provider_failure() {
        let (sink, outbound) = StreamSink::new(1);
        drop(outbound);
        assert!(emit_missing_terminal_fallback(None, &sink).await.is_ok());
    }
}
