use crate::adapters::anthropic::AnthropicAdapter;
use crate::adapters::openai_completions::OpenAiCompletionsAdapter;
use crate::adapters::openai_responses::OpenAiResponsesAdapter;
use crate::adapters::ApiAdapter;
use crate::config::{
    merge_header_layers, resolve_api_key, stage_config, ProviderPluginConfig, RegisteredModel,
    RegisteredProvider, StagedConfig,
};
use crate::error::{ProviderError, ProviderErrorExt, ProviderErrorKind, Result};
use crate::executor::{run_stream, CancelGroup, RunStreamParams, StreamLimits};
use crate::secret::SecretString;
use crate::stream::AssistantMessageEventStream;
use crate::transport::{HttpTransport, ReqwestTransport};
use crate::types::{
    AssistantMessage, Context, Model, ModelRef, RetryConfig, StreamOptions, TimeoutConfig,
};
use corin::core::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use corin::core::{
    App as CorinApp, CancelToken, Ctx, ErrorPayload, Fiber, PushOutcome, SpawnScopedError,
    StreamSink,
};
use corin::CallContext;
use elfin_contracts::ProviderContract;
use elfin_ir::{ProviderCallRequest, WireModelSummary};
use std::collections::{BTreeMap, BTreeSet};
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

#[derive(Default)]
struct RegistryState {
    adapters: BTreeMap<String, Arc<dyn ApiAdapter>>,
    providers: BTreeMap<String, RegisteredProvider>,
    models: BTreeMap<String, RegisteredModel>,
    /// Lowercased, env-expanded global extra headers applied at lowest precedence to all models.
    global_extra_headers: BTreeMap<String, String>,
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

    /// Atomically validate and replace the entire provider/model/default registry snapshot from
    /// `cfg` (expanding `${ENV_VAR}` placeholders).
    ///
    /// Unlike [`Self::apply_config`] (which performs additive incremental merges), `replace_config`
    /// completely drops removed providers (including their `SecretString` API keys, `api_key_env`,
    /// headers, and bound endpoints), drops removed model aliases, clears `default_model` when
    /// unset, and resets omitted defaults cleanly while preserving registered wire adapters.
    /// If validation or env expansion fails, no changes are committed.
    pub fn replace_config(&self, cfg: &ProviderPluginConfig) -> Result<()> {
        let StagedConfig {
            global_headers,
            providers,
            models,
        } = stage_config(cfg)?;

        for (alias, staged) in &models {
            if let Some(prov) = providers.get(&staged.model.provider) {
                if let Some(bound_ep) = prov.effective_credential_or_header_endpoint() {
                    let staged_ep = crate::config::canonical_endpoint(&staged.model.base_url);
                    if staged_ep.as_deref() != Some(bound_ep) {
                        return Err(ProviderError::new(
                            ProviderErrorKind::Config,
                            format!(
                                "model alias `{alias}` endpoint differs from provider `{}` credential/header endpoint",
                                staged.model.provider
                            ),
                        ));
                    }
                }
            }
        }
        if let Some(dm) = &cfg.default_model {
            if !models.contains_key(dm) {
                return Err(ProviderError::new(
                    ProviderErrorKind::Config,
                    format!("default_model `{dm}` is not defined in config"),
                ));
            }
        }

        let mut guard = write_state(&self.state);
        guard.providers = providers;
        guard.models = models;
        guard.global_extra_headers = global_headers;
        guard.default_model = cfg.default_model.clone();
        guard.default_timeouts = cfg.default_timeouts.unwrap_or_default();
        guard.default_retry = cfg.default_retry.unwrap_or_default();
        guard.default_limits = cfg.default_limits.unwrap_or_default();
        Ok(())
    }

    /// Atomically validate and apply a `ProviderPluginConfig` (expanding `${ENV_VAR}` placeholders)
    /// as an additive update onto the existing registry.
    /// If any provider or model entry is invalid, no partial changes are committed to the registry.
    pub fn apply_config(&self, cfg: &ProviderPluginConfig) -> Result<()> {
        let StagedConfig {
            global_headers: staged_global_headers,
            providers: staged_providers,
            models: mut staged_models,
        } = stage_config(cfg)?;

        let mut guard = write_state(&self.state);
        // 1. Existing model aliases that survive this `apply_config` must not point to a different
        //    endpoint than an updated provider entry of the same name.
        for (alias, existing) in &guard.models {
            if staged_models.contains_key(alias) {
                continue;
            }
            if let Some(new_ep) = staged_providers
                .get(&existing.model.provider)
                .and_then(|p| p.endpoint.as_deref())
            {
                if crate::config::canonical_endpoint(&existing.model.base_url).as_deref()
                    != Some(new_ep)
                {
                    return Err(ProviderError::new(
                        ProviderErrorKind::Config,
                        format!(
                            "provider `{}` endpoint changed while existing model alias `{alias}` still points to a different endpoint; update `{alias}` in the same config",
                            existing.model.provider
                        ),
                    ));
                }
            }
        }

        // 2. Staged models that override `base_url` to a different endpoint than their provider's
        //    configured credentials (`api_key` / `api_key_env`) or non-empty `headers` cannot inherit them.
        for (alias, staged) in &staged_models {
            let staged_ep = crate::config::canonical_endpoint(&staged.model.base_url);
            let effective_prov = staged_providers
                .get(&staged.model.provider)
                .or_else(|| guard.providers.get(&staged.model.provider));
            if let Some(bound_ep) =
                effective_prov.and_then(RegisteredProvider::effective_credential_or_header_endpoint)
            {
                if staged_ep.as_deref() != Some(bound_ep) {
                    return Err(ProviderError::new(
                        ProviderErrorKind::Config,
                        format!(
                            "model alias `{alias}` endpoint differs from provider `{}` credential/header endpoint",
                            staged.model.provider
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
        guard.global_extra_headers = staged_global_headers;
        let updated_providers: BTreeSet<String> = staged_providers.keys().cloned().collect();
        guard.providers.extend(staged_providers);

        let state = &mut *guard;
        // Inherit previously configured provider-level headers and compat for staged models that
        // reference an existing provider omitted from this incremental `apply_config`, provided endpoints match.
        for staged in staged_models.values_mut() {
            if updated_providers.contains(&staged.model.provider) {
                continue;
            }
            if let Some(existing_prov) = state.providers.get(&staged.model.provider) {
                let staged_ep = crate::config::canonical_endpoint(&staged.model.base_url);
                let ep_matches = match existing_prov.endpoint.as_deref() {
                    Some(bound_ep) => staged_ep.as_deref() == Some(bound_ep),
                    None => true,
                };
                if ep_matches {
                    staged.model.headers = merge_header_layers(
                        &state.global_extra_headers,
                        Some(&existing_prov.headers),
                        Some(&staged.own_headers),
                    );
                    staged.model.compat = crate::config::OpenAiCompatOverride::resolve(
                        staged.own_compat.as_ref(),
                        existing_prov.compat.as_ref(),
                    );
                }
            }
        }

        // Refresh inherited provider headers, compat, api, and base_url on surviving model aliases
        // whose provider was updated, preserving each alias's own explicit overrides.
        for (alias, existing) in &mut state.models {
            if staged_models.contains_key(alias) {
                continue;
            }
            let prov = state.providers.get(&existing.model.provider);
            existing.model.headers = merge_header_layers(
                &state.global_extra_headers,
                prov.map(|p| &p.headers),
                Some(&existing.own_headers),
            );
            if updated_providers.contains(&existing.model.provider) {
                if let Some(p) = prov {
                    existing.model.compat = crate::config::OpenAiCompatOverride::resolve(
                        existing.own_compat.as_ref(),
                        p.compat.as_ref(),
                    );
                    if let Some(new_api) = &p.api {
                        existing.model.api =
                            existing.own_api.clone().unwrap_or_else(|| new_api.clone());
                    }
                    if let Some(new_url) = &p.base_url {
                        existing.model.base_url = existing
                            .own_base_url
                            .clone()
                            .unwrap_or_else(|| new_url.clone());
                    }
                }
            }
        }
        state.models.extend(staged_models);

        Ok(())
    }

    /// Dynamically register or override a model alias at runtime.
    ///
    /// Applies active global `extra_headers` at lowest precedence (overridden by `model.headers`),
    /// matching `apply_config` semantics consistently.
    pub fn register_model(&self, alias: impl Into<String>, mut model: Model) {
        let alias = alias.into();
        let own_headers: BTreeMap<String, String> = model
            .headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
            .collect();
        let own_compat = model.compat.clone().map(Into::into);
        let own_api = Some(model.api.clone());
        let own_base_url = Some(model.base_url.clone());
        let mut guard = write_state(&self.state);
        model.headers = merge_header_layers(&guard.global_extra_headers, None, Some(&own_headers));
        guard.models.insert(
            alias,
            RegisteredModel {
                model,
                own_headers,
                own_compat,
                own_api,
                own_base_url,
            },
        );
    }

    /// Dynamically register a provider-level API key.
    pub fn register_api_key(&self, provider: impl Into<String>, key: SecretString) {
        let mut guard = write_state(&self.state);
        let entry = guard.providers.entry(provider.into()).or_default();
        entry.api_key = Some(key);
        entry.api_key_env = None;
        entry.bound_endpoint = None;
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
            .map(|(k, v)| (k.clone(), v.model.clone()))
            .collect()
    }

    /// Resolve a `ModelRef` to a concrete `Model`.
    pub fn resolve_model(&self, model_ref: &ModelRef) -> Result<Model> {
        match model_ref {
            ModelRef::Inline(m) => Ok((**m).clone()),
            ModelRef::Alias(alias) => read_state(&self.state)
                .models
                .get(alias)
                .map(|entry| entry.model.clone())
                .ok_or_else(|| {
                    ProviderError::new(
                        ProviderErrorKind::ModelNotFound,
                        format!("model alias `{alias}` is not registered"),
                    )
                }),
        }
    }

    #[cfg(test)]
    pub(crate) fn has_provider(&self, provider: &str) -> bool {
        read_state(&self.state).providers.contains_key(provider)
    }

    #[cfg(test)]
    pub(crate) fn has_provider_api_key(&self, provider: &str) -> bool {
        read_state(&self.state)
            .providers
            .get(provider)
            .is_some_and(|p| p.api_key.is_some())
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
                    let m = guard
                        .models
                        .get(&alias)
                        .map(|entry| entry.model.clone())
                        .ok_or_else(|| {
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
                let bound_entry = guard
                    .providers
                    .get(&model.provider)
                    .filter(|entry| match entry.bound_endpoint.as_deref() {
                        Some(bound) => model_ep.as_deref() == Some(bound),
                        None => true,
                    });
                let configured_key = bound_entry.and_then(|e| e.api_key.as_ref());
                let configured_env = bound_entry.and_then(|e| e.api_key_env.as_deref());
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
        ModelRef::Alias(alias) => read_state(&svc.state)
            .models
            .get(alias)
            .map(|entry| entry.model.clone()),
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
        return emit_missing_terminal_fallback(fallback_model.as_ref(), &sink);
    }
    sink.close();
    Ok(())
}

fn emit_missing_terminal_fallback(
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
            let payload =
                ProviderError::new(ProviderErrorKind::Protocol, message).to_abi_error_payload();
            if sink.fail_with_trailing_payload(v, payload.clone()) == PushOutcome::Gone {
                return Ok(());
            }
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
        assert_eq!(sink.push(serde_json::json!("queued")), PushOutcome::Sent);
        let returned = emit_missing_terminal_fallback(None, &sink)
            .expect_err("missing terminal must fail the provider stream");
        assert_eq!(returned.code, "provider.protocol");
        assert_eq!(returned.category, "protocol");
        assert_eq!(returned.certainty, "unknown");
        assert_eq!(returned.retry, "unknown");
        assert_eq!(returned.detail["kind"]["kind"], "protocol");

        assert_eq!(
            outbound.next().await.unwrap(),
            Some(serde_json::json!("queued"))
        );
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
        assert!(emit_missing_terminal_fallback(None, &sink).is_ok());
    }
}
