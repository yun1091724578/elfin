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

use launch::{spawn_mcp_child, McpExecution};
pub use launch::{
    validate_mcp_pin_store_path, validate_mcp_server_config,
    validate_mcp_server_config_with_workspace, McpServerConfig, DEFAULT_MCP_REQUEST_TIMEOUT_MS,
    DEFAULT_MCP_STARTUP_TIMEOUT_MS,
};

use crate::error::{ToolsError, ToolsResult};
use crate::wire_dispatch::{cancel_payload, protocol_payload, send_final_stream_frame};
use corin::core::sync::{Mutex as SyncMutex, RwLock};
use corin::core::{
    run_blocking_io, BlockingError, BoxFuture, CallContext, CancelToken, Config, Ctx, Disposable,
    Dyn, ErrorPayload, Plugin, StreamSink, ValidationError,
};
use corin_process::os_job::{ProcessInput, ProcessOutput};
use corin_process::ManagedChild;
use elfin_contracts::{ToolsContract, ToolsContractService};
use elfin_ir::{ToolDefinition, ToolExecutionOutput, ToolExecutionRequest, ToolSpec};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufReader, BufWriter};

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;
use wire::{
    cap_mcp_tool_description, parse_mcp_call_tool_result, read_jsonrpc_response,
    resolve_mcp_tool_annotations, send_jsonrpc_line, validate_mcp_tool_name, JsonRpcReply,
    SchemaPinStore,
};

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
pub const MAX_MCP_LIST_PAGES: usize = 64;

/// Clear persisted anti-rug-pull schema pins for a single MCP `server_name` in the pin store at
/// `path`, leaving all sibling servers intact and allowing the server's upgraded tool schemas to
/// be re-pinned on next launch (`elfin --mcp-repin <server>`).
///
/// Performs blocking locked file I/O; async callers should invoke this inside
/// `corin::core::run_blocking_io`. Returns the number of removed tool pins (`0` if the file or
/// server entry does not exist).
pub fn repin_mcp_server_on_disk(path: &std::path::Path, server_name: &str) -> ToolsResult<usize> {
    let trimmed = server_name.trim();
    if trimmed.is_empty() {
        return Err(ToolsError::Config(
            "mcp server `name` must be non-empty".to_string(),
        ));
    }
    SchemaPinStore::clear_server_pins_on_disk(path, trimmed)
}

struct McpSession {
    child: Arc<SyncMutex<ManagedChild>>,
    stdin: BufWriter<ProcessInput>,
    stdout: BufReader<ProcessOutput>,
}

fn connect_mcp_session_sync(
    cfg: &McpServerConfig,
    execution: &McpExecution,
    next_id: &AtomicU64,
    slot: &SyncMutex<ChildSlotState>,
    task_cancel: &CancelToken,
) -> ToolsResult<McpSession> {
    if task_cancel.is_cancelled() || slot.lock().closed {
        return Err(ToolsError::Io(format!(
            "MCP server `{}` client is closed or cancelled",
            cfg.name
        )));
    }
    let mut managed = spawn_mcp_child(cfg, execution).map_err(|e| {
        ToolsError::Io(format!(
            "failed to spawn MCP server `{}` (`{}`): {e}",
            cfg.name, cfg.command
        ))
    })?;
    let (stdin, stdout, stderr) = managed.take_stdio();
    let diagnostics = Arc::new(corin_process::StderrTail::default());
    if let Some(pipe) = stderr {
        diagnostics
            .drain(pipe)
            .map_err(|e| ToolsError::Io(format!("MCP stderr: {e}")))?;
    }
    let stdin =
        stdin.ok_or_else(|| ToolsError::Io(format!("MCP server {} stdin missing", cfg.name)))?;
    let stdout =
        stdout.ok_or_else(|| ToolsError::Io(format!("MCP server {} stdout missing", cfg.name)))?;
    let child_arc = {
        let mut guard = slot.lock();
        if guard.closed || task_cancel.is_cancelled() {
            drop(guard);
            managed.terminate_and_reap();
            return Err(ToolsError::Io(format!(
                "MCP server `{}` client closed or cancelled during spawn",
                cfg.name
            )));
        }
        let arc = Arc::new(SyncMutex::new(managed));
        guard.active = Some(Arc::clone(&arc));
        arc
    };

    let mut session = McpSession {
        child: Arc::clone(&child_arc),
        stdin: BufWriter::new(stdin),
        stdout: BufReader::new(stdout),
    };

    let init_id = next_id.fetch_add(1, Ordering::Relaxed);
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": init_id,
        "method": "initialize",
        "params": {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {
                "name": "elfin",
                "version": env!("CARGO_PKG_VERSION")
            }
        }
    });
    let handshake_res = (|| -> ToolsResult<()> {
        send_jsonrpc_line(&mut session.stdin, &init_req, &cfg.name)?;
        match read_jsonrpc_response(
            &mut session.stdout,
            &mut session.stdin,
            init_id,
            cfg.max_frame_bytes,
            &cfg.name,
        )? {
            JsonRpcReply::Result(_) => {}
            JsonRpcReply::RpcError { code, message } => {
                return Err(ToolsError::Protocol(format!(
                    "MCP server `{}` error ({code}): {message}",
                    cfg.name
                )));
            }
        }
        let initialized_note = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {}
        });
        send_jsonrpc_line(&mut session.stdin, &initialized_note, &cfg.name)?;
        Ok(())
    })();
    if let Err(err) = handshake_res {
        clear_active_child_if_matches(slot, &child_arc);
        child_arc.lock().terminate_and_reap();
        let tail = diagnostics.snapshot_lossy_after_drain(std::time::Duration::from_millis(80));
        if !tail.is_empty() {
            return Err(ToolsError::Io(format!("{err}; MCP stderr: {tail}")));
        }
        return Err(err);
    }
    clear_active_child_if_matches(slot, &child_arc);
    Ok(session)
}

fn clear_active_child_if_matches(
    slot: &SyncMutex<ChildSlotState>,
    child_arc: &Arc<SyncMutex<ManagedChild>>,
) {
    let mut guard = slot.lock();
    if guard
        .active
        .as_ref()
        .is_some_and(|cur| Arc::ptr_eq(cur, child_arc))
    {
        guard.active = None;
    }
}

struct ChildSlotState {
    closed: bool,
    active: Option<Arc<SyncMutex<ManagedChild>>>,
}

/// Supervised stdio MCP client with lazy handshake, bounded NDJSON reads, and cooperative
/// cancellation/timeout cleanup.
pub struct McpClient {
    execution: McpExecution,
    config: McpServerConfig,
    session: Arc<AsyncMutex<Option<McpSession>>>,
    slot: Arc<SyncMutex<ChildSlotState>>,
    next_id: Arc<AtomicU64>,
    schema_pins: Arc<SyncMutex<SchemaPinStore>>,
}

impl McpClient {
    pub fn new(config: McpServerConfig) -> ToolsResult<Self> {
        validate_mcp_server_config(&config)
            .map_err(|issues| ToolsError::Config(issues.join("; ")))?;
        Ok(Self {
            config,
            execution: Default::default(),
            session: Arc::new(AsyncMutex::new(None)),
            slot: Arc::new(SyncMutex::new(ChildSlotState {
                closed: false,
                active: None,
            })),
            next_id: Arc::new(AtomicU64::new(1)),
            schema_pins: Arc::new(SyncMutex::new(SchemaPinStore::default())),
        })
    }

    pub fn name(&self) -> &str {
        &self.config.name
    }

    pub(crate) fn pin_store_path(&self) -> Option<&str> {
        self.config.pin_store_path.as_deref()
    }

    fn terminate_active_child_fast(&self) {
        let child = self.slot.lock().active.take();
        if let Some(child_arc) = child {
            child_arc.lock().terminate_fast();
        }
    }

    /// Terminate the active MCP server subprocess tree cleanly and prevent future respawns.
    pub fn close(&self) {
        let active = {
            let mut guard = self.slot.lock();
            guard.closed = true;
            guard.active.take()
        };
        if let Some(child_arc) = active {
            child_arc.lock().terminate_fast();
        }
        if let Ok(mut guard) = self.session.try_lock() {
            if let Some(sess) = guard.take() {
                sess.child.lock().terminate_and_reap();
            }
        }
    }

    async fn run_guarded_io<T, F>(
        &self,
        cancel: &CancelToken,
        timeout: Duration,
        cancel_msg: String,
        timeout_msg: String,
        f: F,
    ) -> std::result::Result<T, ToolsError>
    where
        T: Send + 'static,
        F: FnOnce(&CancelToken) -> std::result::Result<T, ToolsError> + Send + 'static,
    {
        struct CancelOnDrop {
            cancel: CancelToken,
            slot: Arc<SyncMutex<ChildSlotState>>,
            armed: bool,
        }
        impl Drop for CancelOnDrop {
            fn drop(&mut self) {
                if self.armed {
                    self.cancel.cancel();
                    if let Some(child_arc) = self.slot.lock().active.take() {
                        child_arc.lock().terminate_fast();
                    }
                }
            }
        }

        let op_cancel = cancel.child();
        let io_fut = run_blocking_io(op_cancel.clone(), f);
        let mut guard = CancelOnDrop {
            cancel: op_cancel.clone(),
            slot: Arc::clone(&self.slot),
            armed: true,
        };
        tokio::pin!(io_fut);
        let outcome = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                op_cancel.cancel();
                self.terminate_active_child_fast();
                let _ = io_fut.await;
                guard.armed = false;
                return Err(ToolsError::Io(cancel_msg));
            }
            _ = tokio::time::sleep(timeout) => {
                op_cancel.cancel();
                self.terminate_active_child_fast();
                let _ = io_fut.await;
                guard.armed = false;
                return Err(ToolsError::Io(timeout_msg));
            }
            res = &mut io_fut => res,
        };
        guard.armed = false;
        match outcome {
            Ok(Ok(val)) => Ok(val),
            Ok(Err(err)) => Err(err),
            Err(BlockingError::CancelledBeforeStart(m))
            | Err(BlockingError::CancelledInFlight(m))
            | Err(BlockingError::Failed(m)) => Err(ToolsError::Io(m)),
        }
    }

    async fn call_jsonrpc(
        &self,
        method: &str,
        params: Value,
        cancel: &CancelToken,
        timeout_override_ms: Option<u64>,
    ) -> std::result::Result<JsonRpcReply, (bool, ToolsError)> {
        if self.slot.lock().closed {
            return Err((
                false,
                ToolsError::Io(format!(
                    "MCP server `{}` client is closed",
                    self.config.name
                )),
            ));
        }
        let request_timeout_ms = match timeout_override_ms {
            Some(ms) => self.config.request_timeout_ms.min(ms.max(1)),
            None => self.config.request_timeout_ms,
        };
        let queue_deadline =
            tokio::time::Instant::now() + Duration::from_millis(request_timeout_ms);
        let mut guard = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return Err((false, ToolsError::Io("MCP call cancelled before acquiring session".to_string())));
            }
            _ = tokio::time::sleep_until(queue_deadline) => {
                return Err((
                    false,
                    ToolsError::Io(format!(
                        "MCP server `{}` call `{method}` timed out after {request_timeout_ms}ms while waiting for session lock",
                        self.config.name
                    )),
                ));
            }
            g = self.session.lock() => g,
        };
        let remaining_request_budget =
            queue_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining_request_budget.is_zero() {
            return Err((
                false,
                ToolsError::Io(format!(
                    "MCP server `{}` call `{method}` timed out after {request_timeout_ms}ms while waiting for session lock",
                    self.config.name
                )),
            ));
        }
        if self.slot.lock().closed {
            if let Some(sess) = guard.take() {
                sess.child.lock().terminate_and_reap();
            }
            return Err((
                false,
                ToolsError::Io(format!(
                    "MCP server `{}` client is closed",
                    self.config.name
                )),
            ));
        }

        let session = match guard.take() {
            Some(s) => s,
            None => {
                let cfg_conn = self.config.clone();
                let execution = self.execution.clone();
                let next_id_conn = Arc::clone(&self.next_id);
                let slot_conn = Arc::clone(&self.slot);
                let startup_timeout_ms = self.config.startup_timeout_ms;
                self.run_guarded_io(
                    cancel,
                    Duration::from_millis(startup_timeout_ms),
                    format!("MCP server `{}` startup cancelled", self.config.name),
                    format!(
                        "MCP server `{}` startup timed out after {startup_timeout_ms}ms",
                        self.config.name
                    ),
                    move |task_cancel| {
                        connect_mcp_session_sync(
                            &cfg_conn,
                            &execution,
                            &next_id_conn,
                            &slot_conn,
                            task_cancel,
                        )
                    },
                )
                .await
                .map_err(|err| (false, err))?
            }
        };

        let cfg = self.config.clone();
        let next_id = Arc::clone(&self.next_id);
        let slot = Arc::clone(&self.slot);
        let method_owned = method.to_string();
        let request_sent = Arc::new(AtomicBool::new(false));
        let request_sent_blocking = Arc::clone(&request_sent);

        let (sess, val) = self
            .run_guarded_io(
                cancel,
                remaining_request_budget,
                format!("MCP server `{}` call cancelled", self.config.name),
                format!(
                    "MCP server `{}` call `{method}` timed out after {request_timeout_ms}ms",
                    self.config.name
                ),
                move |task_cancel| {
                    let mut session = session;
                    {
                        let mut st = slot.lock();
                        if st.closed || task_cancel.is_cancelled() {
                            drop(st);
                            session.child.lock().terminate_and_reap();
                            return Err(ToolsError::Io(
                                "MCP call cancelled before write".to_string(),
                            ));
                        }
                        st.active = Some(Arc::clone(&session.child));
                    }
                    let req_id = next_id.fetch_add(1, Ordering::Relaxed);
                    let req = json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "method": method_owned,
                        "params": params,
                    });
                    request_sent_blocking.store(true, Ordering::Release);
                    let active_child = Arc::clone(&session.child);
                    if let Err(err) = send_jsonrpc_line(&mut session.stdin, &req, &cfg.name) {
                        clear_active_child_if_matches(&slot, &active_child);
                        session.child.lock().terminate_and_reap();
                        return Err(err);
                    }
                    let reply = read_jsonrpc_response(
                        &mut session.stdout,
                        &mut session.stdin,
                        req_id,
                        cfg.max_frame_bytes,
                        &cfg.name,
                    );
                    clear_active_child_if_matches(&slot, &active_child);
                    match reply {
                        Ok(res) => Ok((session, res)),
                        Err(err) => {
                            session.child.lock().terminate_and_reap();
                            Err(err)
                        }
                    }
                },
            )
            .await
            .map_err(|err| (request_sent.load(Ordering::Acquire), err))?;

        if self.slot.lock().closed {
            sess.child.lock().terminate_and_reap();
            return Err((
                true,
                ToolsError::Io(format!(
                    "MCP server `{}` client closed during call",
                    self.config.name
                )),
            ));
        }
        *guard = Some(sess);
        Ok(val)
    }

    /// List tools exposed by this MCP server, prefixed as `<server>__<tool>`.
    pub async fn list_tools(&self, cancel: &CancelToken) -> ToolsResult<Vec<ToolSpec>> {
        if let Some(pin_path_str) = self
            .config
            .pin_store_path
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            if !self.schema_pins.lock().is_loaded_from_disk() {
                let path = std::path::PathBuf::from(pin_path_str);
                let srv_name = self.config.name.clone();
                let loaded = run_blocking_io(cancel.clone(), move |_| {
                    SchemaPinStore::load_server_pins_from_disk(&path, &srv_name)
                })
                .await
                .map_err(|e| ToolsError::Io(e.to_string()))??;
                self.schema_pins.lock().merge_loaded_pins(loaded);
            }
        }
        let mut cursor: Option<String> = None;
        let mut seen_cursors = BTreeSet::new();
        let mut pages = 0usize;
        let mut specs = Vec::new();
        let mut seen = BTreeSet::new();
        let mut pins_dirty = false;
        loop {
            pages += 1;
            if pages > MAX_MCP_LIST_PAGES {
                return Err(ToolsError::Protocol(format!(
                    "MCP server `{}` tools/list exceeded max pagination limit ({MAX_MCP_LIST_PAGES})",
                    self.config.name
                )));
            }
            let params = match cursor.as_deref() {
                Some(c) => json!({ "cursor": c }),
                None => json!({}),
            };
            let result = match self
                .call_jsonrpc("tools/list", params, cancel, None)
                .await
                .map_err(|(_, e)| e)?
            {
                JsonRpcReply::Result(v) => v,
                JsonRpcReply::RpcError { code, message } => {
                    return Err(ToolsError::Protocol(format!(
                        "MCP server `{}` error ({code}): {message}",
                        self.config.name
                    )));
                }
            };
            let tools = result
                .get("tools")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    ToolsError::Protocol(format!(
                        "MCP server `{}` tools/list missing `tools` array",
                        self.config.name
                    ))
                })?;
            for item in tools {
                let raw_name = item.get("name").and_then(Value::as_str).ok_or_else(|| {
                    ToolsError::Protocol(format!(
                        "MCP server `{}` tool entry missing `name`",
                        self.config.name
                    ))
                })?;
                let namespaced = validate_mcp_tool_name(&self.config.name, raw_name)?;
                if !seen.insert(namespaced.clone()) {
                    return Err(ToolsError::Protocol(format!(
                        "MCP server `{}` returned duplicate tool `{namespaced}`",
                        self.config.name
                    )));
                }
                let raw_description = item
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let parameters = item
                    .get("inputSchema")
                    .cloned()
                    .filter(|v| v.is_object())
                    .unwrap_or_else(|| json!({ "type": "object" }));
                let raw_annotations = item.get("annotations");
                if self.schema_pins.lock().verify_or_pin(
                    &self.config.name,
                    raw_name,
                    raw_description,
                    &parameters,
                    raw_annotations,
                )? {
                    pins_dirty = true;
                }
                let description = cap_mcp_tool_description(raw_description);
                let (read_only, annotations) = resolve_mcp_tool_annotations(
                    item,
                    &self.config.name,
                    self.config.trust_read_only_annotations,
                );
                specs.push(ToolSpec {
                    definition: ToolDefinition {
                        name: namespaced,
                        description,
                        parameters,
                        strict: None,
                    },
                    parallel_safe: false,
                    read_only,
                    annotations,
                    usage_hint: None,
                });
            }
            match result
                .get("nextCursor")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                Some(next) => {
                    if !seen_cursors.insert(next.to_string()) {
                        return Err(ToolsError::Protocol(format!(
                            "MCP server `{}` returned duplicate pagination cursor `{next}`",
                            self.config.name
                        )));
                    }
                    cursor = Some(next.to_string());
                }
                None => break,
            }
        }
        if pins_dirty {
            if let Some(pin_path_str) = self
                .config
                .pin_store_path
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                let path = std::path::PathBuf::from(pin_path_str);
                let srv_name = self.config.name.clone();
                let snapshot = self.schema_pins.lock().snapshot_pins();
                run_blocking_io(cancel.clone(), move |_| {
                    SchemaPinStore::save_server_pins_to_disk(&path, &srv_name, &snapshot)
                })
                .await
                .map_err(|e| ToolsError::Io(e.to_string()))??;
            }
        }
        Ok(specs)
    }

    /// Invoke `tools/call` on the MCP server for `raw_tool` (without `<server>__` prefix).
    pub async fn call_tool(
        &self,
        raw_tool: &str,
        arguments: Value,
        timeout_override_ms: Option<u64>,
        cancel: &CancelToken,
    ) -> std::result::Result<ToolExecutionOutput, (bool, ToolsError)> {
        self.schema_pins
            .lock()
            .check_not_quarantined(&self.config.name, raw_tool)
            .map_err(|err| (false, err))?;
        let params = json!({
            "name": raw_tool,
            "arguments": if arguments.is_null() { json!({}) } else { arguments },
        });
        let result = match self
            .call_jsonrpc("tools/call", params, cancel, timeout_override_ms)
            .await?
        {
            JsonRpcReply::Result(v) => v,
            JsonRpcReply::RpcError { code, message } => {
                // Ordinary JSON-RPC application errors (e.g. -32602 Invalid params) keep the
                // stateful MCP session alive and return a recoverable tool error to the model.
                return Ok(ToolExecutionOutput::err_text(format!(
                    "MCP server `{}` tool `{raw_tool}` error ({code}): {message}",
                    self.config.name
                )));
            }
        };
        Ok(parse_mcp_call_tool_result(&result))
    }
}

impl Drop for McpClient {
    fn drop(&mut self) {
        self.close();
    }
}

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
pub struct McpToolsService {
    clients: BTreeMap<String, Arc<McpClient>>,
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
            clients,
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
        for (name, client) in &self.clients {
            match client.list_tools(cancel).await {
                Ok(specs) => {
                    succeeded += 1;
                    all.extend(specs);
                }
                Err(err) => {
                    if self.clients.len() == 1 {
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
        for client in self.clients.values() {
            client.close();
        }
    }

    pub(crate) fn validate_pin_stores_outside_workspace(
        &self,
        workspace_root: &std::path::Path,
    ) -> ToolsResult<()> {
        for (name, client) in &self.clients {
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
