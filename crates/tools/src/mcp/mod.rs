//! Minimal stdio JSON-RPC 2.0 MCP client and `"tools@1"` service/plugin (`McpToolsPlugin`).
//!
//! Built atop `corin-process` (`ManagedChild`, `JobLimits`, `apply_filtered_env`,
//! `read_bounded_line`, `run_blocking_io`) so MCP subprocesses inherit:
//! - Filtered environment isolation (secrets stripped by default);
//! - Windows Job Object / Unix process-group tree kill on cancel, timeout, or `App::close()`;
//! - Bounded NDJSON frame reads preventing unbounded memory growth;
//! - Conservative `read_only = false` / `parallel_safe = false` defaults unless explicitly opted in.

mod launch;
mod wire;

use launch::{spawn_mcp_child, McpExecution};
pub use launch::{
    validate_mcp_server_config, McpServerConfig, DEFAULT_MCP_REQUEST_TIMEOUT_MS,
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
use elfin_ir::{ToolDefinition, ToolExecutionOutput, ToolExecutionRequest, ToolSpec, UserContent};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufReader, BufWriter};

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;
use wire::{
    cap_mcp_tool_description, read_jsonrpc_response, resolve_mcp_tool_annotations,
    send_jsonrpc_line, validate_mcp_image, validate_mcp_tool_name, JsonRpcReply, SchemaPinStore,
    MAX_MCP_IMAGE_DECODED_BYTES,
};

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
pub const MAX_MCP_LIST_PAGES: usize = 64;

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
        let mut cursor: Option<String> = None;
        let mut seen_cursors = BTreeSet::new();
        let mut pages = 0usize;
        let mut specs = Vec::new();
        let mut seen = BTreeSet::new();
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
                self.schema_pins.lock().verify_or_pin(
                    &self.config.name,
                    raw_name,
                    raw_description,
                    &parameters,
                )?;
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
        let is_error = result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut content = Vec::new();
        if let Some(items) = result.get("content").and_then(Value::as_array) {
            for item in items {
                let kind = item.get("type").and_then(Value::as_str).unwrap_or("");
                match kind {
                    "text" => {
                        if let Some(txt) = item.get("text").and_then(Value::as_str) {
                            content.push(UserContent::text(txt));
                        }
                    }
                    "image" => {
                        if let (Some(data), Some(mime)) = (
                            item.get("data").and_then(Value::as_str),
                            item.get("mimeType").and_then(Value::as_str),
                        ) {
                            match validate_mcp_image(mime, data, MAX_MCP_IMAGE_DECODED_BYTES) {
                                Ok(img) => content.push(UserContent::Image(img)),
                                Err(reason) => content.push(UserContent::text(format!(
                                    "[MCP image rejected: {reason}]"
                                ))),
                            }
                        }
                    }
                    _ => {
                        content.push(UserContent::text(item.to_string()));
                    }
                }
            }
        }
        if content.is_empty() {
            content.push(UserContent::text(if is_error {
                "MCP tool returned error with empty content".to_string()
            } else {
                result.to_string()
            }));
        }
        Ok(ToolExecutionOutput {
            content,
            is_error,
            metadata: None,
        })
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
}

pub fn validate_mcp_plugin_config(
    cfg: &McpToolsPluginConfig,
) -> std::result::Result<(), Vec<String>> {
    let mut issues = Vec::new();
    let mut names = BTreeSet::new();
    for srv in &cfg.servers {
        if let Err(sub) = validate_mcp_server_config(srv) {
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
        let cfg = McpToolsPluginConfig { servers };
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
        let mut all = Vec::new();
        let mut first_err: Option<ToolsError> = None;
        let mut succeeded = 0usize;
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
                    self.record_warning(format!(
                        "[elfin-mcp] warning: server `{name}` tools/list failed: {err}"
                    ));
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
        Ok(all)
    }

    pub fn close_all(&self) {
        for client in self.clients.values() {
            client.close();
        }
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
            Ok(out) => Ok(out),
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
                parsed.servers
            };
            let svc = Arc::new(
                McpToolsService::new(servers).map_err(|e| -> corin::core::Error { Box::new(e) })?,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_read_jsonrpc_response_replies_to_server_ping_and_rejects_unknown_server_requests() {
        let incoming = concat!(
            r#"{"jsonrpc":"2.0","id":99,"method":"ping","params":{}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":"srv-1","method":"roots/list","params":{}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":42,"result":{"ok":true}}"#,
            "\n"
        );
        let mut reader = std::io::Cursor::new(incoming.as_bytes());
        let mut writer = Vec::<u8>::new();
        let res = read_jsonrpc_response(&mut reader, &mut writer, 42, 64 * 1024, "mock-srv")
            .expect("must complete expected response");
        assert_eq!(res, JsonRpcReply::Result(json!({ "ok": true })));

        // `"error": null` on a successful reply must NOT fail as an RPC error, while a structured
        // JSON-RPC error object returns `JsonRpcReply::RpcError` without closing transport.
        let null_err_frame = r#"{"jsonrpc":"2.0","id":7,"result":{"v":1},"error":null}"#;
        let mut r_null = std::io::Cursor::new(format!("{null_err_frame}\n").into_bytes());
        let mut w_null = Vec::new();
        assert_eq!(
            read_jsonrpc_response(&mut r_null, &mut w_null, 7, 64 * 1024, "mock-srv").unwrap(),
            JsonRpcReply::Result(json!({ "v": 1 }))
        );

        let rpc_err_frame =
            r#"{"jsonrpc":"2.0","id":8,"error":{"code":-32602,"message":"bad arg"}}"#;
        let mut r_err = std::io::Cursor::new(format!("{rpc_err_frame}\n").into_bytes());
        let mut w_err = Vec::new();
        assert_eq!(
            read_jsonrpc_response(&mut r_err, &mut w_err, 8, 64 * 1024, "mock-srv").unwrap(),
            JsonRpcReply::RpcError {
                code: -32602,
                message: "bad arg".to_string()
            }
        );

        let sent = String::from_utf8(writer).unwrap();
        let replies: Vec<Value> = sent
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(replies.len(), 2);
        assert_eq!(replies[0]["id"], json!(99));
        assert_eq!(replies[0]["result"], json!({}));
        assert_eq!(replies[1]["id"], json!("srv-1"));
        assert_eq!(replies[1]["error"]["code"], json!(-32601));
    }
}
