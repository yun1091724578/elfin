use super::launch::{spawn_mcp_child, validate_mcp_server_config, McpExecution, McpServerConfig};
use crate::error::{ToolsError, ToolsResult};
use corin::core::{run_blocking_io, sync::Mutex as SyncMutex, BlockingError, CancelToken};
use corin_process::{
    os_job::{ProcessInput, ProcessOutput},
    ManagedChild,
};
use elfin_ir::{ToolDefinition, ToolExecutionOutput, ToolSpec};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    io::{BufReader, BufWriter},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{sync::Mutex as AsyncMutex, time::Instant};
#[derive(Clone, Debug)]
pub(super) struct DiscoveryFailure {
    pub(super) error: ToolsError,
    pub(super) security: bool,
}
impl DiscoveryFailure {
    pub(super) fn security(error: ToolsError) -> Self {
        Self {
            error,
            security: true,
        }
    }
}
impl From<ToolsError> for DiscoveryFailure {
    fn from(error: ToolsError) -> Self {
        let security = matches!(error, ToolsError::SandboxViolation(_));
        Self { error, security }
    }
}

use super::wire::{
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
    generation: Arc<AtomicU64>,
    id: u64,
    child: Arc<SyncMutex<ManagedChild>>,
    stdin: BufWriter<ProcessInput>,
    stdout: BufReader<ProcessOutput>,
}

impl Drop for McpSession {
    fn drop(&mut self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
    }
}

fn connect_mcp_session_sync(
    generation: Arc<AtomicU64>,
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
        id: generation.fetch_add(1, Ordering::AcqRel) + 1,
        generation,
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
    pub(super) execution: McpExecution,
    pub(super) config: McpServerConfig,
    session: Arc<AsyncMutex<Option<McpSession>>>,
    slot: Arc<SyncMutex<ChildSlotState>>,
    next_id: Arc<AtomicU64>,
    pub(super) generation: Arc<AtomicU64>,
    schema_pins: Arc<SyncMutex<SchemaPinStore>>,
    // A cancelled page or failed disk write must not make a new pin look persisted.
    pin_revision: AtomicU64,
    saved_revision: AtomicU64,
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
            generation: Arc::new(AtomicU64::new(0)),
            next_id: Arc::new(AtomicU64::new(1)),
            pin_revision: AtomicU64::new(0),
            saved_revision: AtomicU64::new(0),
            schema_pins: Arc::new(SyncMutex::new(SchemaPinStore::default())),
        })
    }

    /// Probe idle children without waiting behind an active RPC.
    pub fn session_generation(&self) -> u64 {
        if let Ok(mut guard) = self.session.try_lock() {
            if guard
                .as_ref()
                .is_some_and(|s| !matches!(s.child.lock().try_wait(), Ok(None)))
            {
                guard.take();
            }
        }
        self.generation.load(Ordering::Acquire)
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
            self.generation.fetch_add(1, Ordering::AcqRel);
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
    ) -> std::result::Result<(JsonRpcReply, u64), (bool, ToolsError)> {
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
                let generation = Arc::clone(&self.generation);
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
                            generation,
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
        let id = sess.id;
        *guard = Some(sess);
        Ok((val, id))
    }

    /// List tools exposed by this MCP server, prefixed as `<server>__<tool>`.
    pub async fn list_tools(&self, cancel: &CancelToken) -> ToolsResult<Vec<ToolSpec>> {
        self.list_tools_with_deadline(cancel, None)
            .await
            .map(|(tools, _)| tools)
            .map_err(|failure| failure.error)
    }

    pub(super) async fn list_tools_with_deadline(
        &self,
        cancel: &CancelToken,
        deadline: Option<Instant>,
    ) -> Result<(Vec<ToolSpec>, u64), DiscoveryFailure> {
        let mut generation = None;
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
                .map_err(|e| DiscoveryFailure::security(ToolsError::Io(e.to_string())))?
                .map_err(DiscoveryFailure::security)?;
                self.schema_pins.lock().merge_loaded_pins(loaded);
            }
        }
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
                )).into());
            }
            let params = match cursor.as_deref() {
                Some(c) => json!({ "cursor": c }),
                None => json!({}),
            };
            // Only the owner of the session lock arms the child termination guard.
            // Expiring while queued therefore never kills a concurrent tools/call.
            let call = self.call_jsonrpc("tools/list", params, cancel, None);
            let (reply, id) = match deadline {
                Some(end) => tokio::time::timeout_at(end, call).await.map_err(|_| {
                    ToolsError::Io(format!("MCP server {} discovery timed out", self.name()))
                })?,
                None => call.await,
            }
            .map_err(|(_, e)| e)?;
            if generation
                .replace(id)
                .is_some_and(|previous| previous != id)
            {
                return Err(ToolsError::Io("MCP session changed during pagination".into()).into());
            }
            let result = match reply {
                JsonRpcReply::Result(v) => v,
                JsonRpcReply::RpcError { code, message } => {
                    return Err(ToolsError::Protocol(format!(
                        "MCP server `{}` error ({code}): {message}",
                        self.config.name
                    ))
                    .into());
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
                    ))
                    .into());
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
                if self
                    .schema_pins
                    .lock()
                    .verify_or_pin(
                        &self.config.name,
                        raw_name,
                        raw_description,
                        &parameters,
                        raw_annotations,
                    )
                    .map_err(DiscoveryFailure::security)?
                {
                    self.pin_revision.fetch_add(1, Ordering::AcqRel);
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
                        ))
                        .into());
                    }
                    cursor = Some(next.to_string());
                }
                None => break,
            }
        }
        let revision = self.pin_revision.load(Ordering::Acquire);
        if revision != self.saved_revision.load(Ordering::Acquire) {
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
                .map_err(|e| DiscoveryFailure::security(ToolsError::Io(e.to_string())))?
                .map_err(DiscoveryFailure::security)?;
                self.saved_revision.fetch_max(revision, Ordering::AcqRel);
            }
        }
        Ok((
            specs,
            generation.ok_or_else(|| ToolsError::Protocol("missing MCP session".into()))?,
        ))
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
            .0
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
