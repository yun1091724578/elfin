use crate::adapters::anthropic::AnthropicAdapter;
use crate::adapters::openai_completions::OpenAiCompletionsAdapter;
use crate::adapters::openai_responses::OpenAiResponsesAdapter;
use crate::adapters::ApiAdapter;
use crate::config::{expand_env_vars, resolve_api_key, ProviderPluginConfig};
use crate::error::{ProviderError, ProviderErrorExt, ProviderErrorKind, Result};
use crate::executor::{run_stream, CancelGroup, StreamLimits};
use crate::secret::SecretString;
use crate::stream::AssistantMessageEventStream;
use crate::transport::{HttpTransport, ReqwestTransport};
use crate::types::{
    Api, AssistantMessage, Context, Model, ModelRef, OpenAiCompat, RetryConfig, StreamOptions,
    TimeoutConfig,
};
use cordis::core::{
    App as CordisApp, BoxFuture, CallContext, CancelToken, Config, Ctx, ErrorPayload,
    ExternService, Fiber, PushOutcome, ResolveError, SpawnScopedError, StreamSink,
};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak};

pub const PROVIDER_SERVICE_KEY: &str = "provider@1";

fn read_state(lock: &RwLock<RegistryState>) -> RwLockReadGuard<'_, RegistryState> {
    lock.read().unwrap_or_else(|e| e.into_inner())
}

fn write_state(lock: &RwLock<RegistryState>) -> RwLockWriteGuard<'_, RegistryState> {
    lock.write().unwrap_or_else(|e| e.into_inner())
}

fn lock_batch(lock: &Mutex<CancelToken>) -> MutexGuard<'_, CancelToken> {
    lock.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Clone)]
struct ProviderKeyEntry {
    secret: SecretString,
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
    model_own_compat: BTreeMap<String, Option<OpenAiCompat>>,
    /// Model-specific `api` override declared directly on each model alias (`None` = inherit provider).
    model_own_api: BTreeMap<String, Option<Api>>,
    /// Lowercased, env-expanded headers currently configured on each provider.
    provider_headers: BTreeMap<String, BTreeMap<String, String>>,
    /// Compatibility flags currently configured on each provider.
    provider_compat: BTreeMap<String, Option<OpenAiCompat>>,
    /// Wire API currently configured on each provider.
    provider_api: BTreeMap<String, Api>,
    /// Canonical endpoint (`scheme://host:port/path`) currently configured on each provider,
    /// used to ensure incremental model updates only inherit provider headers for matching endpoints.
    provider_endpoints: BTreeMap<String, String>,
    provider_keys: BTreeMap<String, ProviderKeyEntry>,
    default_model: Option<String>,
    default_timeouts: TimeoutConfig,
    default_retry: RetryConfig,
    default_limits: StreamLimits,
}

/// Unified T1 Provider service exposed on Cordis key `"provider@1"`.
///
/// ## Invocation Matrix (`ExternService`)
/// - `list_models`:
///   - `call_iface`: returns `Vec<WireModelSummary>` (secrets and URL credentials redacted).
///   - `call_iface_stream`: emits a single JSON array item and closes the stream.
/// - `complete`:
///   - `call_iface`: returns final `AssistantMessage` JSON, or structured JSON error string.
///   - `call_iface_stream`: emits a single final `AssistantMessage` item and closes the stream.
/// - `stream`:
///   - `call_iface_stream`: streams `AssistantMessageEvent` items, always settling with a single
///     terminal `Done` or `Error` event (with `partial` preserved) before closing the stream.
///     Callers determine business success/failure from `Done` vs `Error`; parameter/open errors
///     are returned directly from the invocation entry point.
///   - `call_iface`: delegates to `complete` and returns the final `AssistantMessage`.
///
/// ## Wire Error Contract (ADR 0004 / ADR 0013)
/// On failure, `ExternService` returns [`cordis::core::ErrorPayload`] (identical `TypeId` to
/// `cordis::abi::ErrorPayload`) on both `call_iface` and `call_iface_stream` (via
/// [`StreamSink::fail_error`]), carrying plain human-readable text in `ErrorPayload.error` and
/// structured `code`, `category`, `certainty`, `retry`, and `detail` fields (recognized end-to-end
/// by Cordis host `payload_of`, `AsyncStream::next`, and T1 `TraceSink`).
///
/// ## Cooperative Cancellation (ADR 0013)
/// Both `ExternService::call` (`complete`/`stream`) and `ExternService::call_stream` (`stream`)
/// bind [`CallContext::cancel`] into `StreamOptions.cancel`, propagating explicit
/// `CallOptions::with_cancel`, Drop-to-Cancel, and cross-ABI `OP_CANCEL` directly to upstream
/// HTTP requests.
///
/// ## Correlation ID Precedence
/// 1. Active Cordis host scope (`cordis::core::current_correlation_id()`)
/// 2. Explicit `options.correlation_id`
///
/// `caller_meta` is never consulted for correlation IDs.
pub struct ProviderService {
    transport: Arc<dyn HttpTransport>,
    state: Arc<RwLock<RegistryState>>,
    /// Weak reference to the owning Cordis `Fiber` so `stream()` spawns tasks via
    /// `Fiber::spawn_scoped` without pinning a `Fiber <-> Service` cycle and without breaking
    /// when a temporary derived `Ctx` (`extend`/`isolate`/`with_correlation`) is dropped.
    owner_fiber: Weak<Fiber>,
    /// Retained only for standalone (`new` / `with_transport`) instances created outside a Cordis
    /// `App`; plugin-mounted instances (`with_ctx` / `ProviderPlugin`) set this to `None`.
    owned_app: Option<Arc<Mutex<Option<CordisApp>>>>,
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
    /// `TapeReplayTransport`), owning a private Cordis fiber for scoped stream task execution.
    pub fn with_transport(transport: Arc<dyn HttpTransport>) -> Self {
        let app = CordisApp::new();
        let mut svc = Self::with_ctx(&app.root, transport);
        svc.owned_app = Some(Arc::new(Mutex::new(Some(app))));
        svc
    }

    /// Create a `ProviderService` bound weakly to the Cordis [`Fiber`] of `ctx`.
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

    fn clone_handle(&self) -> Self {
        Self {
            transport: Arc::clone(&self.transport),
            state: Arc::clone(&self.state),
            owner_fiber: Weak::clone(&self.owner_fiber),
            owned_app: self.owned_app.clone(),
            lifecycle_cancel: self.lifecycle_cancel.clone(),
            inflight_batch_cancel: Arc::clone(&self.inflight_batch_cancel),
        }
    }

    /// Lifecycle cancel token tied to the owning Cordis fiber (`App::close()` / plugin unload).
    pub fn lifecycle_token(&self) -> CancelToken {
        self.lifecycle_cancel.clone()
    }

    /// Deterministically cancel and await all in-flight stream tasks owned by a standalone
    /// `ProviderService` (`new` / `with_transport`).
    ///
    /// For plugin-mounted instances (`with_ctx` / `ProviderPlugin`), the host Cordis `Fiber`
    /// owns task drainage via `Fiber::dispose()` / `App::close()`, so this cancels only this
    /// handle's active request batch without tearing down the host `App`.
    pub async fn close(&self) {
        self.cancel_all();
        if let Some(slot) = &self.owned_app {
            let app = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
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

    /// Retrieve the T1 typed `ProviderService` from a Cordis `Ctx`.
    pub fn of(ctx: &Ctx) -> std::result::Result<Arc<Self>, ResolveError> {
        ctx.require_as::<Self>(PROVIDER_SERVICE_KEY)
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
            if let Some(raw_key) = &prov.api_key {
                let expanded = expand_env_vars(raw_key)?;
                if reqwest::header::HeaderValue::from_str(&expanded).is_err() {
                    return Err(ProviderError::new(
                        ProviderErrorKind::Config,
                        format!("provider `{prov_name}` api_key contains invalid HTTP header characters"),
                    ));
                }
                staged_keys.insert(
                    prov_name.clone(),
                    ProviderKeyEntry {
                        secret: SecretString::new(expanded),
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

            let compat = m
                .compat
                .clone()
                .or_else(|| prov.and_then(|p| p.compat.clone()));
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
                if staged.compat.is_none() {
                    if let Some(existing_compat) = guard.provider_compat.get(&staged.provider) {
                        staged.compat = existing_compat.clone();
                    }
                }
            }
        }
        // Refresh inherited provider headers, compat, and api on surviving model aliases whose
        // provider was updated, preserving each alias's own explicit overrides.
        let own_headers_snapshot = guard.model_own_headers.clone();
        let own_compat_snapshot = guard.model_own_compat.clone();
        let own_api_snapshot = guard.model_own_api.clone();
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
                let own_compat = own_compat_snapshot.get(alias).and_then(|c| c.clone());
                existing.compat = own_compat.or_else(|| new_prov_compat.clone());
            }
            if let Some(new_prov_api) = staged_provider_api.get(&existing.provider) {
                let own_api = own_api_snapshot.get(alias).and_then(|a| a.clone());
                existing.api = own_api.unwrap_or_else(|| new_prov_api.clone());
            }
        }
        guard.model_own_headers.extend(staged_model_own_headers);
        guard.model_own_compat.extend(staged_model_own_compat);
        guard.model_own_api.extend(staged_model_own_api);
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
        let own_compat = model.compat.clone();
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
                secret: key,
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
                let configured_key = guard.provider_keys.get(&model.provider).and_then(|entry| {
                    match entry.bound_endpoint.as_deref() {
                        Some(bound) if model_ep.as_deref() != Some(bound) => None,
                        _ => Some(&entry.secret),
                    }
                });
                resolve_api_key(options.api_key.as_ref(), configured_key, &model)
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
        crate::executor::validate_timeouts(timeouts)?;
        let retry = options.retry.unwrap_or(default_retry);
        crate::executor::validate_retry(retry)?;
        let limits = options.limits.unwrap_or(default_limits);
        crate::executor::validate_limits(limits)?;
        crate::executor::validate_extra_body(&options.extra_body)?;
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
        // 1. Active Cordis host scope (`current_correlation_id()`, inherited by `Fiber::spawn_scoped`)
        // 2. Explicit `options.correlation_id` fallback (never reads `caller_meta` or mount-time `Ctx`)
        let fallback_cid = if cordis::core::current_correlation_id().is_none() {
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

        // Spawn onto the owning Cordis fiber via `Fiber::spawn_scoped` so unload / restart /
        // `App::close()` cancels and awaits every in-flight stream task (zero detached raw spawns).
        owner_fiber
            .spawn_scoped(move |scope_cancel| {
                let mut tokens = vec![scope_cancel, lifecycle_cancel, batch_cancel, drop_cancel];
                if let Some(user_cancel) = user_cancel {
                    tokens.push(user_cancel);
                }
                let cancel_group = CancelGroup::new(tokens);
                let fut = async move {
                    run_stream(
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
                    )
                    .await;
                };
                async move {
                    match fallback_cid {
                        Some(cid) => cordis::core::scope_correlation(cid, fut).await,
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

use cordis_agent_ir::ProviderCallRequest;

#[derive(Debug, Serialize)]
struct WireModelSummary {
    alias: String,
    id: String,
    name: String,
    api: crate::types::Api,
    provider: String,
    base_url: String,
    reasoning: bool,
    context_window: u32,
    max_tokens: u32,
    cost: crate::types::ModelCost,
    #[serde(skip_serializing_if = "Option::is_none")]
    compat: Option<crate::types::OpenAiCompat>,
}

impl WireModelSummary {
    fn from_model(alias: String, model: Model) -> Self {
        Self {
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
            compat: model.compat,
        }
    }
}

impl ExternService for ProviderService {
    fn service(&self) -> &str {
        "provider"
    }

    fn version(&self) -> u32 {
        1
    }

    fn methods(&self) -> Vec<String> {
        vec![
            "complete".to_string(),
            "stream".to_string(),
            "list_models".to_string(),
        ]
    }

    fn has_method(&self, method: &str) -> bool {
        matches!(method, "complete" | "stream" | "list_models")
    }

    fn stream_window(&self) -> usize {
        64
    }

    fn is_async_stream(&self) -> bool {
        true
    }

    fn trace_native_calls(&self) -> bool {
        true
    }

    fn call(
        &self,
        call_ctx: CallContext,
        method: String,
        args: Config,
    ) -> BoxFuture<cordis::core::Result<Config>> {
        match method.as_str() {
            "list_models" => {
                let entries: Vec<WireModelSummary> = self
                    .list_models()
                    .into_iter()
                    .map(|(alias, model)| WireModelSummary::from_model(alias, model))
                    .collect();
                Box::pin(async move {
                    serde_json::to_value(entries).map_err(|e| -> cordis::core::Error {
                        Box::new(
                            ProviderError::new(
                                ProviderErrorKind::Protocol,
                                format!("failed to serialize model list: {e}"),
                            )
                            .to_abi_error_payload(),
                        )
                    })
                })
            }
            "complete" | "stream" => {
                let parsed = parse_wire_request(args, self);
                let svc = self.clone_handle();
                match parsed {
                    Ok((model_ref, context, mut options)) => Box::pin(async move {
                        // Propagate caller cooperative cancellation (explicit `CallOptions::with_cancel`,
                        // Drop-to-Cancel, or T2 `OP_CANCEL`) directly into the upstream stream.
                        options.cancel = Some(call_ctx.cancel().clone());
                        // Start stream inside the polled future so Cordis ScopedCaller's
                        // thread-local correlation_id is active and captured!
                        let mut stream = svc.stream(model_ref, context, options).map_err(
                            |e| -> cordis::core::Error { Box::new(e.to_abi_error_payload()) },
                        )?;
                        let msg = stream.result().await.map_err(|e| -> cordis::core::Error {
                            Box::new(e.to_abi_error_payload())
                        })?;
                        serde_json::to_value(msg).map_err(|e| -> cordis::core::Error {
                            Box::new(
                                ProviderError::new(
                                    ProviderErrorKind::Protocol,
                                    format!("failed to serialize assistant message: {e}"),
                                )
                                .to_abi_error_payload(),
                            )
                        })
                    }),
                    Err(e) => Box::pin(async move {
                        Err(Box::new(e.to_abi_error_payload()) as cordis::core::Error)
                    }),
                }
            }
            other => {
                let payload = ProviderError::new(
                    ProviderErrorKind::BadRequest,
                    format!("provider@1 has no method `{other}`"),
                )
                .to_abi_error_payload();
                Box::pin(async move { Err(Box::new(payload) as cordis::core::Error) })
            }
        }
    }

    fn call_stream(
        &self,
        call_ctx: CallContext,
        method: String,
        args: Config,
        sink: StreamSink,
    ) -> BoxFuture<cordis::core::Result<()>> {
        match method.as_str() {
            "stream" => {
                let parsed = parse_wire_request(args, self);
                let svc = self.clone_handle();
                match parsed {
                    Ok((model_ref, context, mut options)) => {
                        Box::pin(async move {
                            options.cancel = Some(call_ctx.cancel().clone());
                            let fallback_model = match &model_ref {
                                ModelRef::Alias(alias) => {
                                    read_state(&svc.state).models.get(alias).cloned()
                                }
                                ModelRef::Inline(m) => Some((**m).clone()),
                            };
                            let mut stream = match svc.stream(model_ref, context, options) {
                                Ok(s) => s,
                                Err(e) => {
                                    let payload = e.to_abi_error_payload();
                                    sink.fail_error(payload.clone());
                                    return Err(Box::new(payload) as cordis::core::Error);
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
                                        let pe = ProviderError::new(
                                            ProviderErrorKind::Protocol,
                                            format!("failed to serialize stream event: {err}"),
                                        );
                                        let payload = pe.to_abi_error_payload();
                                        sink.fail_after_drain(payload.clone());
                                        return Err(Box::new(payload) as cordis::core::Error);
                                    }
                                };
                                if sink.send(val).await != PushOutcome::Sent {
                                    // Consumer dropped the stream; `stream` drops immediately and cancels upstream.
                                    return Ok(());
                                }
                            }
                            if !saw_terminal {
                                // Defensive settlement: if producer vanished abnormally without a Done
                                // or Error event, emit a Protocol Error event so consumers never
                                // mistake an abnormal termination for a clean completion.
                                let mut partial = match &fallback_model {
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
                                partial.stop_reason = crate::types::StopReason::Error;
                                partial.error_message = Some(
                                    "provider stream ended without a terminal Done/Error event"
                                        .to_string(),
                                );
                                let fallback = crate::types::AssistantMessageEvent::Error {
                                    reason: crate::types::StopReason::Error,
                                    error: ProviderErrorKind::Protocol,
                                    message:
                                        "provider stream ended without a terminal Done/Error event"
                                            .to_string(),
                                    status: None,
                                    provider_code: None,
                                    retry_after_ms: None,
                                    partial,
                                };
                                match serde_json::to_value(&fallback) {
                                    Ok(v) => {
                                        let _ = sink.send(v).await;
                                    }
                                    Err(err) => {
                                        let pe = ProviderError::new(
                                            ProviderErrorKind::Protocol,
                                            format!(
                                                "failed to serialize terminal fallback event: {err}"
                                            ),
                                        );
                                        let payload = pe.to_abi_error_payload();
                                        sink.fail_after_drain(payload.clone());
                                        return Err(Box::new(payload) as cordis::core::Error);
                                    }
                                }
                            }
                            sink.close();
                            Ok(())
                        })
                    }
                    Err(e) => Box::pin(async move {
                        let payload = e.to_abi_error_payload();
                        sink.fail_error(payload.clone());
                        Err(Box::new(payload) as cordis::core::Error)
                    }),
                }
            }
            "complete" | "list_models" => {
                // Restore Cordis SDK default 1-element stream wrapping for value methods,
                // preserving structured ADR 0004 `ErrorPayload` on failure via `fail_error`.
                let fut = self.call(call_ctx, method, args);
                Box::pin(async move {
                    match fut.await {
                        Ok(val) => {
                            let _ = sink.send(val).await;
                            sink.close();
                            Ok(())
                        }
                        Err(e) => {
                            if let Some(payload) = e.downcast_ref::<ErrorPayload>() {
                                sink.fail_error(payload.clone());
                                Err(e)
                            } else {
                                let payload =
                                    ProviderError::new(ProviderErrorKind::Protocol, e.to_string())
                                        .to_abi_error_payload();
                                sink.fail_error(payload.clone());
                                Err(Box::new(payload) as cordis::core::Error)
                            }
                        }
                    }
                })
            }
            other => {
                let payload = ProviderError::new(
                    ProviderErrorKind::BadRequest,
                    format!("provider@1 has no method `{other}`"),
                )
                .to_abi_error_payload();
                Box::pin(async move {
                    sink.fail_error(payload.clone());
                    Err(Box::new(payload) as cordis::core::Error)
                })
            }
        }
    }
}

fn parse_wire_request(
    args: Value,
    svc: &ProviderService,
) -> Result<(ModelRef, Context, StreamOptions)> {
    // Support both single object `{ model, context, options }` and 1-element JSON array `[req]`.
    let raw = match args {
        Value::Array(mut arr) if arr.len() == 1 => arr.remove(0),
        other => other,
    };
    let req: ProviderCallRequest = serde_json::from_value(raw).map_err(|e| {
        ProviderError::new(
            ProviderErrorKind::BadRequest,
            format!("invalid provider wire request: {e}"),
        )
    })?;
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

        // Poison `state` RwLock, `inflight_batch_cancel` Mutex, and `owned_app` Mutex.
        let state_arc = Arc::clone(&svc.state);
        let _ = std::thread::spawn(move || {
            let _g = state_arc.write().unwrap();
            panic!("poison state lock");
        })
        .join();
        assert!(svc.state.read().is_err());

        let batch_arc = Arc::clone(&svc.inflight_batch_cancel);
        let _ = std::thread::spawn(move || {
            let _g = batch_arc.lock().unwrap();
            panic!("poison batch cancel lock");
        })
        .join();
        assert!(svc.inflight_batch_cancel.lock().is_err());

        let app_arc = Arc::clone(svc.owned_app.as_ref().expect("standalone owns app"));
        let _ = std::thread::spawn(move || {
            let _g = app_arc.lock().unwrap();
            panic!("poison owned_app lock");
        })
        .join();
        assert!(svc.owned_app.as_ref().unwrap().lock().is_err());

        // Operations must recover via `into_inner()` without panicking.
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
}
