//! Minimal stdio JSON-RPC 2.0 MCP client and `"tools@1"` service/plugin (`McpToolsPlugin`).
//!
//! Built atop `corin-process` (`ManagedChild`, `JobLimits`, `apply_filtered_env`,
//! `read_bounded_line`, `run_blocking_io`) so MCP subprocesses inherit:
//! - Filtered environment isolation (secrets stripped by default);
//! - Windows Job Object / Unix process-group tree kill on cancel, timeout, or `App::close()`;
//! - Bounded NDJSON frame reads preventing unbounded memory growth;
//! - Conservative `read_only = false` / `parallel_safe = false` defaults unless explicitly opted in.

mod launch;
pub mod wire;

mod client;
use client::DiscoveryFailure;
pub use client::{repin_mcp_server_on_disk, McpClient, MAX_MCP_LIST_PAGES, MCP_PROTOCOL_VERSION};
use launch::McpExecution;
pub use launch::{
    validate_mcp_pin_store_path, validate_mcp_server_config,
    validate_mcp_server_config_with_workspace, McpServerConfig, DEFAULT_MCP_REQUEST_TIMEOUT_MS,
    DEFAULT_MCP_STARTUP_TIMEOUT_MS,
};

use crate::error::{ToolsError, ToolsResult};
use crate::wire_dispatch::{cancel_payload, protocol_payload, send_final_stream_frame};
use corin::core::{
    run_blocking_io, sync::RwLock, BoxFuture, CallContext, CancelToken, Config, Ctx, Disposable,
    Dyn, ErrorPayload, Plugin, StreamSink, ValidationError,
};
use elfin_contracts::{ToolsContract, ToolsContractService};
use elfin_ir::{ToolExecutionOutput, ToolExecutionRequest, ToolSpec};
use futures_util::FutureExt;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{atomic::Ordering, Arc},
    time::Duration,
};
use tokio::{sync::Semaphore, time::Instant};
/// Configuration for [`McpToolsPlugin`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct McpToolsPluginConfig {
    pub servers: Vec<McpServerConfig>,
    /// Optional default path to persist anti-rug-pull schema pins across restarts for servers that
    /// do not set an explicit `pin_store_path` (e.g. `~/.elfin/mcp_pins.json`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin_store_path: Option<String>,
    /// Optional workspace root used to enforce that `pin_store_path` stays outside the workspace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_root: Option<String>,
}

pub fn validate_mcp_plugin_config(
    cfg: &McpToolsPluginConfig,
) -> std::result::Result<(), Vec<String>> {
    let mut issues = Vec::new();
    let ws = cfg.workspace_root.as_deref().map(std::path::Path::new);
    if let Some(pin_path) = cfg.pin_store_path.as_deref() {
        if let Err(msg) = validate_mcp_pin_store_path(pin_path, ws) {
            issues.push(format!("mcp plugin {msg}"));
        }
    }
    let mut names = BTreeSet::new();
    for srv in &cfg.servers {
        if let Err(sub) = validate_mcp_server_config_with_workspace(srv, ws) {
            issues.extend(sub);
        }
        if !srv.name.trim().is_empty() && !names.insert(srv.name.clone()) {
            issues.push(format!("duplicate MCP server name `{}`", srv.name));
        }
    }
    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues)
    }
}

const MAX_STORED_MCP_WARNINGS: usize = 64;

/// Corin `tools@1` service aggregating one or more stdio [`McpClient`] servers.
#[derive(Clone)]
pub struct McpToolsService {
    clients: Arc<BTreeMap<String, Arc<McpClient>>>,
    discovery_sem: Arc<Semaphore>,
    discovery_state: Arc<RwLock<DiscoveryRegistry>>,
    warnings: Arc<RwLock<Vec<String>>>,
}

impl McpToolsService {
    pub fn new(servers: Vec<McpServerConfig>) -> ToolsResult<Self> {
        Self::with_launcher(
            servers,
            Arc::new(corin_process::DefaultProcessLauncher),
            Default::default(),
        )
    }

    pub fn with_launcher(
        servers: Vec<McpServerConfig>,
        launcher: Arc<dyn corin_process::ProcessLauncher>,
        policy: corin_process::SandboxPolicy,
    ) -> ToolsResult<Self> {
        let execution = McpExecution { launcher, policy };
        let cfg = McpToolsPluginConfig {
            servers,
            pin_store_path: None,
            workspace_root: None,
        };
        validate_mcp_plugin_config(&cfg).map_err(|issues| ToolsError::Config(issues.join("; ")))?;
        let mut clients = BTreeMap::new();
        for srv in cfg.servers {
            let name = srv.name.clone();
            let mut client = McpClient::new(srv)?;
            client.execution = execution.clone();
            clients.insert(name, Arc::new(client));
        }
        Ok(Self {
            clients: Arc::new(clients),
            discovery_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_MCP_DISCOVERY)),
            discovery_state: Arc::new(RwLock::new(DiscoveryRegistry::default())),
            warnings: Arc::new(RwLock::new(Vec::new())),
        })
    }

    /// Drain recorded non-fatal MCP warnings (captured without raw `eprintln!` so TUI raw mode
    /// is never corrupted).
    pub fn take_warnings(&self) -> Vec<String> {
        std::mem::take(&mut *self.warnings.write())
    }

    fn record_warning(&self, msg: String) {
        let mut guard = self.warnings.write();
        if guard.len() >= MAX_STORED_MCP_WARNINGS {
            guard.remove(0);
        }
        guard.push(msg);
    }

    pub fn invalidate_discovery_cache(&self) {
        self.discovery_state.write().invalidate();
    }

    pub async fn list_all(&self, cancel: &CancelToken) -> ToolsResult<Vec<ToolSpec>> {
        let (specs, _) = self.list_all_with_warnings(cancel).await?;
        Ok(specs)
    }

    /// List tools across all configured MCP servers, returning both the sorted tool catalog and
    /// any non-fatal server warnings recorded during discovery (without discarding warnings for
    /// later diagnostic surfacing when callers use `list_all` / `ToolsContract::list`).
    pub async fn list_all_with_warnings(
        &self,
        cancel: &CancelToken,
    ) -> ToolsResult<(Vec<ToolSpec>, Vec<String>)> {
        let mut all = Vec::new();
        let mut first_err: Option<ToolsError> = None;
        let mut succeeded = 0usize;
        let mut batch_warnings = Vec::new();
        let cancelled = || ToolsError::Cancelled("MCP discovery cancelled".into());
        if cancel.is_cancelled() {
            return Err(cancelled());
        }
        use futures_util::{stream::FuturesOrdered, StreamExt};
        let mut subscriptions: FuturesOrdered<_> = self
            .clients
            .iter()
            .map(|(name, client)| {
                let work = self.subscribe(client);
                async move { (name, work.await) }
            })
            .collect();
        while let Some((name, result)) = tokio::select!(
            biased;
            _ = cancel.cancelled() => return Err(cancelled()),
            result = subscriptions.next() => result,
        ) {
            match result {
                Ok(specs) => {
                    succeeded += 1;
                    all.extend(specs);
                }
                Err(DiscoveryFailure {
                    error: err,
                    security,
                }) => {
                    if security || self.clients.len() == 1 {
                        return Err(err);
                    }
                    let msg =
                        format!("[elfin-mcp] warning: server `{name}` tools/list failed: {err}");
                    self.record_warning(msg.clone());
                    batch_warnings.push(msg);
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        if succeeded == 0 {
            if let Some(err) = first_err {
                return Err(err);
            }
        }
        all.sort_by(|a, b| a.definition.name.cmp(&b.definition.name));
        Ok((all, batch_warnings))
    }

    pub fn close_all(&self) {
        {
            let mut state = self.discovery_state.write();
            state.closed = true;
            state.invalidate();
        }
        self.discovery_sem.close();
        for client in self.clients.values() {
            client.close();
        }
    }

    pub(crate) fn validate_pin_stores_outside_workspace(
        &self,
        workspace_root: &std::path::Path,
    ) -> ToolsResult<()> {
        for (name, client) in self.clients.iter() {
            if let Some(pin_path) = client.pin_store_path() {
                validate_mcp_pin_store_path(pin_path, Some(workspace_root))
                    .map_err(|msg| ToolsError::Config(format!("mcp server `{name}` {msg}")))?;
            }
        }
        Ok(())
    }

    fn resolve_tool<'a>(&'a self, namespaced: &'a str) -> Option<(&'a Arc<McpClient>, &'a str)> {
        let (server, raw_tool) = namespaced.split_once("__")?;
        if raw_tool.is_empty() {
            return None;
        }
        let client = self.clients.get(server)?;
        Some((client, raw_tool))
    }
}

/// Corin plugin mounting [`McpToolsService`] on `"tools@1"` (or a custom key).
pub struct McpToolsPlugin {
    service_key: String,
    inline_servers: Option<Vec<McpServerConfig>>,
    mounted: Arc<RwLock<Option<Arc<McpToolsService>>>>,
}

impl Default for McpToolsPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl McpToolsPlugin {
    pub fn new() -> Self {
        Self {
            service_key: "tools@1".to_string(),
            inline_servers: None,
            mounted: Arc::new(RwLock::new(None)),
        }
    }

    pub fn with_servers(servers: Vec<McpServerConfig>) -> Self {
        Self {
            service_key: "tools@1".to_string(),
            inline_servers: Some(servers),
            mounted: Arc::new(RwLock::new(None)),
        }
    }

    pub fn with_service_key(mut self, key: impl Into<String>) -> Self {
        self.service_key = key.into();
        self
    }

    /// Host-side control-plane handle to the currently mounted [`McpToolsService`].
    pub fn service(&self) -> Option<Arc<McpToolsService>> {
        self.mounted.read().clone()
    }
}

impl Plugin for McpToolsPlugin {
    fn name(&self) -> &str {
        "elfin-mcp-tools"
    }

    fn version(&self) -> Option<&str> {
        Some(env!("CARGO_PKG_VERSION"))
    }

    fn provision(&self) -> Vec<String> {
        vec![self.service_key.clone()]
    }

    fn validate(&self, raw: Config) -> std::result::Result<Config, ValidationError> {
        if raw.is_null() {
            return Ok(raw);
        }
        let parsed: McpToolsPluginConfig =
            serde_json::from_value(raw.clone()).map_err(|e| ValidationError {
                issues: vec![format!("MCP config schema error: {e}")],
            })?;
        validate_mcp_plugin_config(&parsed).map_err(|issues| ValidationError { issues })?;
        Ok(raw)
    }

    fn apply(&self, ctx: Ctx, config: Config) -> BoxFuture<corin::core::Result<()>> {
        let service_key = self.service_key.clone();
        let inline_servers = self.inline_servers.clone();
        let mounted = Arc::clone(&self.mounted);
        Box::pin(async move {
            let servers = if let Some(srvs) = inline_servers {
                srvs
            } else if config.is_null() {
                Vec::new()
            } else {
                let parsed: McpToolsPluginConfig =
                    serde_json::from_value(config).map_err(|e| -> corin::core::Error {
                        format!("invalid elfin-mcp-tools config: {e}").into()
                    })?;
                let default_pin_path = parsed.pin_store_path;
                let default_ws = parsed.workspace_root;
                parsed
                    .servers
                    .into_iter()
                    .map(|mut s| {
                        if s.pin_store_path.is_none() {
                            s.pin_store_path = default_pin_path.clone();
                        }
                        if s.workspace_root.is_none() {
                            s.workspace_root = default_ws.clone();
                        }
                        s
                    })
                    .collect()
            };
            let svc = Arc::new(
                run_blocking_io(CancelToken::new(), move |_| McpToolsService::new(servers))
                    .await
                    .map_err(|e| -> corin::core::Error { e.to_string().into() })?
                    .map_err(|e| -> corin::core::Error { Box::new(e) })?,
            );
            if service_key == "tools@1" {
                ToolsContractService::provide(&ctx, Arc::clone(&svc))?;
            } else {
                let dyn_service = Dyn::shared(Arc::clone(&svc)).with_adapter(
                    ToolsContractService::adapter(Arc::clone(&svc) as Arc<dyn ToolsContract>),
                );
                ctx.provide(&service_key, dyn_service)?;
            }
            *mounted.write() = Some(Arc::clone(&svc));
            let cleanup_mounted = Arc::clone(&mounted);
            let close_svc = Arc::clone(&svc);
            ctx.effect(move |_| {
                Disposable::new(move || {
                    Box::pin(async move {
                        {
                            let mut guard = cleanup_mounted.write();
                            if guard
                                .as_ref()
                                .is_some_and(|cur| Arc::ptr_eq(cur, &close_svc))
                            {
                                *guard = None;
                            }
                        }
                        let _ = run_blocking_io(CancelToken::new(), move |_| close_svc.close_all())
                            .await;
                    })
                })
            });
            Ok(())
        })
    }
}
const MAX_CONCURRENT_MCP_DISCOVERY: usize = 4;
const MCP_LIST_CACHE_TTL: Duration = Duration::from_secs(15);

type DiscoveryResult = Result<Vec<ToolSpec>, DiscoveryFailure>;
type Work = futures_util::future::BoxFuture<'static, DiscoveryResult>;
type Flight = futures_util::future::Shared<Work>;
struct Stop(CancelToken);
impl Drop for Stop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

enum ServerDiscoveryEntry {
    Cached {
        specs: Vec<ToolSpec>,
        fetched_at: Instant,
        session_gen: u64,
    },
    // ToolsError is Clone and preserves the original kind and message losslessly.
    Cooldown {
        consecutive_failures: u32,
        last_error: ToolsError,
        retry_after: Instant,
    },
}

#[derive(Default)]
struct DiscoveryRegistry {
    closed: bool,
    invalidation_epoch: u64,
    entries: BTreeMap<String, ServerDiscoveryEntry>,
    flights: BTreeMap<String, (Arc<()>, futures_util::future::WeakShared<Work>)>,
}

impl DiscoveryRegistry {
    fn forget(&mut self, name: &str) {
        self.entries.remove(name);
        self.flights.remove(name);
    }
    fn invalidate(&mut self) {
        self.invalidation_epoch = self.invalidation_epoch.wrapping_add(1);
        self.entries.clear();
        self.flights.clear();
    }
}

impl McpToolsService {
    // Each subscriber polls the shared work. Cancelling one request cannot abort a
    // discovery another subscriber still needs. Drop the IPC when all leave.
    fn subscribe(&self, client: &Arc<McpClient>) -> Flight {
        let name = client.name();
        let generation = client.session_generation();
        let mut state = self.discovery_state.write();
        let ready = |result| futures_util::future::ready(result).boxed().shared();
        if state.closed {
            return ready(Err(ToolsError::Io("MCP service is closed".into()).into()));
        }
        let failures = match state.entries.get(name) {
            Some(ServerDiscoveryEntry::Cached {
                specs,
                fetched_at,
                session_gen,
            }) if *session_gen == generation && fetched_at.elapsed() < MCP_LIST_CACHE_TTL => {
                return ready(Ok(specs.clone()))
            }
            Some(ServerDiscoveryEntry::Cooldown {
                retry_after,
                last_error,
                ..
            }) if Instant::now() < *retry_after => return ready(Err(last_error.clone().into())),
            Some(ServerDiscoveryEntry::Cooldown {
                consecutive_failures,
                ..
            }) => *consecutive_failures,
            _ => 0,
        };
        if let Some(work) = state.flights.get(name).and_then(|(_, f)| f.upgrade()) {
            return work;
        }
        let id = Arc::new(());
        let owner = id.clone();
        let epoch = state.invalidation_epoch;
        let service = self.clone();
        let peer = client.clone();
        let flight = async move {
            let client = peer;
            let cancel = Stop(CancelToken::new());
            let result = service.discover(&client, &cancel.0).await;
            let current = client.session_generation();
            let name = client.name();
            let mut registry = service.discovery_state.write();
            if registry.closed
                || epoch != registry.invalidation_epoch
                || !registry
                    .flights
                    .get(name)
                    .is_some_and(|(id, _)| Arc::ptr_eq(id, &owner))
            {
                return Err(ToolsError::Io("MCP discovery invalidated".into()).into());
            }
            registry.flights.remove(name);
            registry.entries.remove(name);
            match result {
                Ok((specs, id))
                    if current == id && id == client.generation.load(Ordering::Acquire) =>
                {
                    registry.entries.insert(
                        name.into(),
                        ServerDiscoveryEntry::Cached {
                            specs: specs.clone(),
                            fetched_at: Instant::now(),
                            session_gen: id,
                        },
                    );
                    Ok(specs)
                }
                Ok(_) => Err(ToolsError::Io("MCP session ended during discovery".into()).into()),
                Err(failure) => {
                    if !failure.security
                        && service.clients.len() > 1
                        && matches!(failure.error, ToolsError::Io(_) | ToolsError::Protocol(_))
                    {
                        let delay = (5u64 << failures.min(3)).min(30);
                        registry.entries.insert(
                            name.into(),
                            ServerDiscoveryEntry::Cooldown {
                                consecutive_failures: failures.saturating_add(1),
                                last_error: failure.error.clone(),
                                retry_after: Instant::now() + Duration::from_secs(delay),
                            },
                        );
                    }
                    Err(failure)
                }
            }
        }
        .boxed()
        .shared();
        if let Some(weak) = flight.downgrade() {
            state.flights.insert(name.into(), (id, weak));
        }
        flight
    }

    async fn discover(
        &self,
        client: &McpClient,
        cancel: &CancelToken,
    ) -> Result<(Vec<ToolSpec>, u64), DiscoveryFailure> {
        let _permit = self
            .discovery_sem
            .acquire()
            .await
            .map_err(|_| ToolsError::Io("MCP discovery closed".into()))?;
        let deadline = (self.clients.len() > 1).then(|| {
            Instant::now() + Duration::from_millis(client.config.request_timeout_ms.min(8000))
        });
        client.list_tools_with_deadline(cancel, deadline).await
    }
}
#[corin::service_impl]
impl ToolsContract for McpToolsService {
    async fn release_session(
        &self,
        _ctx: CallContext,
        _session_id: String,
    ) -> std::result::Result<(), ErrorPayload> {
        Ok(())
    }

    async fn list(
        &self,
        call_ctx: CallContext,
    ) -> std::result::Result<Vec<ToolSpec>, ErrorPayload> {
        self.list_all(call_ctx.cancel())
            .await
            .map_err(|e| protocol_payload(e.to_string(), "not_executed", "unknown"))
    }

    async fn execute(
        &self,
        call_ctx: CallContext,
        req: ToolExecutionRequest,
    ) -> std::result::Result<ToolExecutionOutput, ErrorPayload> {
        let Some((client, raw_tool)) = self.resolve_tool(&req.name) else {
            return Ok(ToolExecutionOutput::err_text(format!(
                "unknown MCP tool `{}`",
                req.name
            )));
        };
        let timeout_ms = match (call_ctx.deadline_ms(), req.timeout_ms) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        match client
            .call_tool(raw_tool, req.arguments, timeout_ms, call_ctx.cancel())
            .await
        {
            Ok(mut out) => {
                let warnings = self.take_warnings();
                if !warnings.is_empty() {
                    out.metadata.get_or_insert_with(|| json!({}))["mcp_warnings"] = json!(warnings);
                }
                Ok(out)
            }
            Err((in_flight, err)) => {
                {
                    let mut state = self.discovery_state.write();
                    state.forget(client.name());
                }
                let certainty = if in_flight { "unknown" } else { "not_executed" };
                if call_ctx.cancel().is_cancelled() {
                    Err(cancel_payload(err.to_string(), certainty))
                } else {
                    Err(protocol_payload(err.to_string(), certainty, "unknown"))
                }
            }
        }
    }

    async fn execute_stream(
        &self,
        call_ctx: CallContext,
        req: ToolExecutionRequest,
        sink: StreamSink,
    ) -> std::result::Result<(), ErrorPayload> {
        let output = ToolsContract::execute(self, call_ctx, req).await?;
        send_final_stream_frame(&sink, output, "unknown", "unknown")
            .await
            .map_err(|e| *e)
    }
}
