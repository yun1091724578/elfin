//! Minimal stdio JSON-RPC 2.0 MCP client and `"tools@1"` service/plugin (`McpToolsPlugin`).
//!
//! Built atop `rust-cordis-process` (`ManagedChild`, `JobLimits`, `apply_filtered_env`,
//! `read_bounded_line`, `run_blocking_io`) so MCP subprocesses inherit:
//! - Filtered environment isolation (secrets stripped by default);
//! - Windows Job Object / Unix process-group tree kill on cancel, timeout, or `App::close()`;
//! - Bounded NDJSON frame reads preventing unbounded memory growth;
//! - Conservative `read_only = false` / `parallel_safe = false` defaults unless explicitly opted in.

use crate::error::{ToolsError, ToolsResult};
use crate::wire_dispatch::{
    cancel_err, decode_execute_request, err_future, protocol_err, tools_has_method, tools_methods,
    unknown_method_err, TOOLS_SERVICE_NAME, TOOLS_SERVICE_VERSION,
};
use cordis::core::{
    BoxFuture, CallContext, CancelToken, Config, Ctx, Disposable, Dyn, ExternService, Plugin,
    ResolveError, ValidationError,
};
use cordis_process::{
    apply_filtered_env, default_safe_env_allowlist, read_bounded_line, run_blocking_io,
    BlockingError, BoundedLine, JobLimits, ManagedChild, DEFAULT_MAX_FRAME_BYTES,
    MAX_ALLOWED_FRAME_BYTES,
};
use elfin_ir::{
    ImageContent, ToolDefinition, ToolExecutionOutput, ToolSpec, UserContent, MAX_SAFE_TIMEOUT_MS,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufReader, BufWriter};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;

pub const DEFAULT_MCP_STARTUP_TIMEOUT_MS: u64 = 10_000;
pub const DEFAULT_MCP_REQUEST_TIMEOUT_MS: u64 = 30_000;
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
pub const MAX_MCP_LIST_PAGES: usize = 64;

fn default_startup_timeout_ms() -> u64 {
    DEFAULT_MCP_STARTUP_TIMEOUT_MS
}

fn default_request_timeout_ms() -> u64 {
    DEFAULT_MCP_REQUEST_TIMEOUT_MS
}

fn default_max_frame_bytes() -> usize {
    DEFAULT_MAX_FRAME_BYTES
}

/// Configuration for a single stdio MCP server subprocess.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct McpServerConfig {
    /// Logical server name used as `<name>__<tool>` namespace prefix (`[A-Za-z0-9_-]+`).
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub inherit_all_env: bool,
    #[serde(default = "default_safe_env_allowlist")]
    pub env_allowlist: Vec<String>,
    #[serde(default = "default_startup_timeout_ms")]
    pub startup_timeout_ms: u64,
    #[serde(default = "default_request_timeout_ms")]
    pub request_timeout_ms: u64,
    #[serde(default = "default_max_frame_bytes")]
    pub max_frame_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_memory_limit_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_process_limit: Option<u32>,
    /// When `false` (default), every MCP tool is conservatively marked `read_only = false`
    /// even if the server sets `annotations.readOnlyHint = true`.
    #[serde(default)]
    pub trust_read_only_annotations: bool,
}

impl Default for McpServerConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            command: String::new(),
            args: Vec::new(),
            cwd: None,
            env: BTreeMap::new(),
            inherit_all_env: false,
            env_allowlist: default_safe_env_allowlist(),
            startup_timeout_ms: DEFAULT_MCP_STARTUP_TIMEOUT_MS,
            request_timeout_ms: DEFAULT_MCP_REQUEST_TIMEOUT_MS,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            job_memory_limit_bytes: None,
            active_process_limit: None,
            trust_read_only_annotations: false,
        }
    }
}

pub fn validate_mcp_server_config(cfg: &McpServerConfig) -> std::result::Result<(), Vec<String>> {
    let mut issues = Vec::new();
    if cfg.name.trim().is_empty() {
        issues.push("mcp server `name` must be non-empty".to_string());
    } else if cfg.name.contains("__") {
        issues.push(format!(
            "mcp server `name` (`{}`) must not contain `__` (reserved tool namespace separator)",
            cfg.name
        ));
    } else if !cfg
        .name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        issues.push(format!(
            "mcp server `name` (`{}`) may only contain ASCII letters, digits, `-`, and `_`",
            cfg.name
        ));
    }
    if cfg.command.trim().is_empty() {
        issues.push(format!(
            "mcp server `{}` `command` must be non-empty",
            cfg.name
        ));
    }
    if cfg.startup_timeout_ms == 0 || cfg.startup_timeout_ms > MAX_SAFE_TIMEOUT_MS {
        issues.push(format!(
            "mcp server `{}` startup_timeout_ms must be in 1..={MAX_SAFE_TIMEOUT_MS}",
            cfg.name
        ));
    }
    if cfg.request_timeout_ms == 0 || cfg.request_timeout_ms > MAX_SAFE_TIMEOUT_MS {
        issues.push(format!(
            "mcp server `{}` request_timeout_ms must be in 1..={MAX_SAFE_TIMEOUT_MS}",
            cfg.name
        ));
    }
    if cfg.max_frame_bytes < 1024 || cfg.max_frame_bytes > MAX_ALLOWED_FRAME_BYTES {
        issues.push(format!(
            "mcp server `{}` max_frame_bytes must be in 1024..={MAX_ALLOWED_FRAME_BYTES}",
            cfg.name
        ));
    }
    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues)
    }
}

struct McpSession {
    child: Arc<StdMutex<ManagedChild>>,
    stdin: BufWriter<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

/// Single audited `std::process::Command::spawn()` site for stdio MCP servers.
fn spawn_mcp_child(cfg: &McpServerConfig) -> std::io::Result<Child> {
    let mut cmd = Command::new(&cfg.command);
    cmd.args(&cfg.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(cwd) = cfg.cwd.as_deref() {
        cmd.current_dir(cwd);
    }
    apply_filtered_env(&mut cmd, cfg.inherit_all_env, &cfg.env_allowlist);
    for (k, v) in &cfg.env {
        cmd.env(k, v);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    cmd.spawn()
}

fn connect_mcp_session_sync(
    cfg: &McpServerConfig,
    next_id: &AtomicU64,
    slot: &StdMutex<ChildSlotState>,
    task_cancel: &CancelToken,
) -> ToolsResult<McpSession> {
    if task_cancel.is_cancelled() || slot.lock().unwrap_or_else(|e| e.into_inner()).closed {
        return Err(ToolsError::Io(format!(
            "MCP server `{}` client is closed or cancelled",
            cfg.name
        )));
    }
    let mut child = spawn_mcp_child(cfg).map_err(|e| {
        ToolsError::Io(format!(
            "failed to spawn MCP server `{}` (`{}`): {e}",
            cfg.name, cfg.command
        ))
    })?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| ToolsError::Io(format!("MCP server `{}` stdin pipe missing", cfg.name)))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| ToolsError::Io(format!("MCP server `{}` stdout pipe missing", cfg.name)))?;
    let limits = JobLimits {
        job_memory_limit_bytes: cfg.job_memory_limit_bytes,
        active_process_limit: cfg.active_process_limit,
    };
    let mut managed = ManagedChild::attach(child, limits).map_err(|e| {
        ToolsError::Io(format!(
            "failed to attach MCP server `{}` to job limits: {e}",
            cfg.name
        ))
    })?;
    let child_arc = {
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        if guard.closed || task_cancel.is_cancelled() {
            drop(guard);
            managed.terminate_and_reap();
            return Err(ToolsError::Io(format!(
                "MCP server `{}` client closed or cancelled during spawn",
                cfg.name
            )));
        }
        let arc = Arc::new(StdMutex::new(managed));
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
        let _init_res = read_jsonrpc_response(
            &mut session.stdout,
            &mut session.stdin,
            init_id,
            cfg.max_frame_bytes,
            &cfg.name,
        )?;
        let initialized_note = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {}
        });
        send_jsonrpc_line(&mut session.stdin, &initialized_note, &cfg.name)?;
        Ok(())
    })();
    if let Err(err) = handshake_res {
        slot.lock().unwrap_or_else(|e| e.into_inner()).active = None;
        if let Ok(mut child_guard) = child_arc.lock() {
            child_guard.terminate_and_reap();
        }
        return Err(err);
    }
    Ok(session)
}

fn send_jsonrpc_line<W: std::io::Write>(
    stdin: &mut W,
    msg: &Value,
    server_name: &str,
) -> ToolsResult<()> {
    let encoded = serde_json::to_string(msg).map_err(|e| {
        ToolsError::Protocol(format!(
            "failed to encode JSON-RPC message for MCP `{server_name}`: {e}"
        ))
    })?;
    stdin
        .write_all(encoded.as_bytes())
        .and_then(|_| stdin.write_all(b"\n"))
        .and_then(|_| stdin.flush())
        .map_err(|e| {
            ToolsError::Io(format!(
                "failed to write to MCP server `{server_name}` stdin: {e}"
            ))
        })
}

fn read_jsonrpc_response<R: std::io::BufRead, W: std::io::Write>(
    stdout: &mut R,
    stdin: &mut W,
    expected_id: u64,
    max_frame_bytes: usize,
    server_name: &str,
) -> ToolsResult<Value> {
    loop {
        let line_bytes = match read_bounded_line(stdout, max_frame_bytes).map_err(|e| {
            ToolsError::Io(format!(
                "failed reading from MCP server `{server_name}` stdout: {e}"
            ))
        })? {
            BoundedLine::Line(bytes) => bytes,
            BoundedLine::TruncatedEof(_) | BoundedLine::Eof => {
                return Err(ToolsError::Io(format!(
                    "MCP server `{server_name}` closed stdout before responding to id={expected_id}"
                )));
            }
            BoundedLine::TooLong(limit) => {
                return Err(ToolsError::Protocol(format!(
                    "MCP server `{server_name}` exceeded max_frame_bytes ({limit})"
                )));
            }
        };
        let text = String::from_utf8(line_bytes).map_err(|e| {
            ToolsError::Protocol(format!(
                "MCP server `{server_name}` emitted non-UTF-8 JSON-RPC frame: {e}"
            ))
        })?;
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed).map_err(|e| {
            ToolsError::Protocol(format!(
                "MCP server `{server_name}` emitted invalid JSON-RPC frame: {e}"
            ))
        })?;
        if let (Some(req_method), Some(req_id)) = (
            val.get("method").and_then(Value::as_str),
            val.get("id").filter(|id| !id.is_null()),
        ) {
            let reply = if req_method == "ping" {
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {}
                })
            } else {
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32601,
                        "message": format!("client does not support server request `{req_method}`")
                    }
                })
            };
            send_jsonrpc_line(stdin, &reply, server_name)?;
            continue;
        }
        let Some(resp_id) = val.get("id").and_then(Value::as_u64) else {
            // Skip JSON-RPC notifications / logs without an `id`.
            continue;
        };
        if resp_id != expected_id {
            continue;
        }
        if let Some(err_obj) = val.get("error") {
            let msg = err_obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown MCP JSON-RPC error");
            let code = err_obj
                .get("code")
                .and_then(Value::as_i64)
                .unwrap_or(-32000);
            return Err(ToolsError::Protocol(format!(
                "MCP server `{server_name}` error ({code}): {msg}"
            )));
        }
        return Ok(val.get("result").cloned().unwrap_or(Value::Null));
    }
}

struct ChildSlotState {
    closed: bool,
    active: Option<Arc<StdMutex<ManagedChild>>>,
}

/// Supervised stdio MCP client with lazy handshake, bounded NDJSON reads, and cooperative
/// cancellation/timeout cleanup.
pub struct McpClient {
    config: McpServerConfig,
    session: Arc<AsyncMutex<Option<McpSession>>>,
    slot: Arc<StdMutex<ChildSlotState>>,
    next_id: Arc<AtomicU64>,
}

impl McpClient {
    pub fn new(config: McpServerConfig) -> ToolsResult<Self> {
        validate_mcp_server_config(&config)
            .map_err(|issues| ToolsError::Config(issues.join("; ")))?;
        Ok(Self {
            config,
            session: Arc::new(AsyncMutex::new(None)),
            slot: Arc::new(StdMutex::new(ChildSlotState {
                closed: false,
                active: None,
            })),
            next_id: Arc::new(AtomicU64::new(1)),
        })
    }

    pub fn name(&self) -> &str {
        &self.config.name
    }

    fn terminate_active_child_fast(&self) {
        let child = self
            .slot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active
            .take();
        if let Some(child_arc) = child {
            if let Ok(mut guard) = child_arc.lock() {
                guard.terminate_fast();
            }
        }
    }

    /// Terminate the active MCP server subprocess tree cleanly and prevent future respawns.
    pub fn close(&self) {
        let active = {
            let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
            guard.closed = true;
            guard.active.take()
        };
        if let Some(child_arc) = active {
            if let Ok(mut guard) = child_arc.lock() {
                guard.terminate_fast();
            }
        }
        if let Ok(mut guard) = self.session.try_lock() {
            if let Some(sess) = guard.take() {
                if let Ok(mut child) = sess.child.lock() {
                    child.terminate_and_reap();
                }
            }
        }
    }

    async fn call_jsonrpc(
        &self,
        method: &str,
        params: Value,
        cancel: &CancelToken,
        timeout_override_ms: Option<u64>,
    ) -> std::result::Result<Value, (bool, ToolsError)> {
        if self.slot.lock().unwrap_or_else(|e| e.into_inner()).closed {
            return Err((
                false,
                ToolsError::Io(format!(
                    "MCP server `{}` client is closed",
                    self.config.name
                )),
            ));
        }
        let mut guard = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return Err((false, ToolsError::Io("MCP call cancelled before acquiring session".to_string())));
            }
            g = self.session.lock() => g,
        };
        if self.slot.lock().unwrap_or_else(|e| e.into_inner()).closed {
            if let Some(sess) = guard.take() {
                if let Ok(mut child) = sess.child.lock() {
                    child.terminate_and_reap();
                }
            }
            return Err((
                false,
                ToolsError::Io(format!(
                    "MCP server `{}` client is closed",
                    self.config.name
                )),
            ));
        }

        let existing = guard.take();
        let cfg = self.config.clone();
        let next_id = Arc::clone(&self.next_id);
        let slot = Arc::clone(&self.slot);
        let method_owned = method.to_string();
        let base_timeout_ms = if existing.is_none() {
            cfg.startup_timeout_ms.max(cfg.request_timeout_ms)
        } else {
            cfg.request_timeout_ms
        };
        let timeout_ms = match timeout_override_ms {
            Some(ms) => base_timeout_ms.min(ms.max(1)),
            None => base_timeout_ms,
        };
        let request_sent = Arc::new(AtomicBool::new(false));
        let request_sent_blocking = Arc::clone(&request_sent);

        let rpc_cancel = cancel.child();
        let rpc_cancel_for_blocking = rpc_cancel.clone();
        let io_fut = run_blocking_io(rpc_cancel_for_blocking, move |task_cancel| {
            let mut session = match existing {
                Some(s) => {
                    let mut st = slot.lock().unwrap_or_else(|e| e.into_inner());
                    if st.closed || task_cancel.is_cancelled() {
                        drop(st);
                        if let Ok(mut child) = s.child.lock() {
                            child.terminate_and_reap();
                        }
                        return Err(ToolsError::Io(
                            "MCP call cancelled before write".to_string(),
                        ));
                    }
                    st.active = Some(Arc::clone(&s.child));
                    s
                }
                None => connect_mcp_session_sync(&cfg, &next_id, &slot, task_cancel)?,
            };
            if task_cancel.is_cancelled() || slot.lock().unwrap_or_else(|e| e.into_inner()).closed {
                slot.lock().unwrap_or_else(|e| e.into_inner()).active = None;
                if let Ok(mut child) = session.child.lock() {
                    child.terminate_and_reap();
                }
                return Err(ToolsError::Io(
                    "MCP call cancelled before write".to_string(),
                ));
            }
            let req_id = next_id.fetch_add(1, Ordering::Relaxed);
            let req = json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": method_owned,
                "params": params,
            });
            request_sent_blocking.store(true, Ordering::Release);
            if let Err(err) = send_jsonrpc_line(&mut session.stdin, &req, &cfg.name) {
                slot.lock().unwrap_or_else(|e| e.into_inner()).active = None;
                if let Ok(mut child) = session.child.lock() {
                    child.terminate_and_reap();
                }
                return Err(err);
            }
            match read_jsonrpc_response(
                &mut session.stdout,
                &mut session.stdin,
                req_id,
                cfg.max_frame_bytes,
                &cfg.name,
            ) {
                Ok(res) => Ok((session, res)),
                Err(err) => {
                    slot.lock().unwrap_or_else(|e| e.into_inner()).active = None;
                    if let Ok(mut child) = session.child.lock() {
                        child.terminate_and_reap();
                    }
                    Err(err)
                }
            }
        });

        struct CancelOnDrop(CancelToken);
        impl Drop for CancelOnDrop {
            fn drop(&mut self) {
                self.0.cancel();
            }
        }
        let _cancel_guard = CancelOnDrop(rpc_cancel.clone());

        tokio::pin!(io_fut);
        let timeout_dur = Duration::from_millis(timeout_ms);
        let outcome = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                rpc_cancel.cancel();
                self.terminate_active_child_fast();
                let _ = io_fut.await;
                return Err((request_sent.load(Ordering::Acquire), ToolsError::Io(format!("MCP server `{}` call cancelled", self.config.name))));
            }
            _ = tokio::time::sleep(timeout_dur) => {
                rpc_cancel.cancel();
                self.terminate_active_child_fast();
                let _ = io_fut.await;
                return Err((request_sent.load(Ordering::Acquire), ToolsError::Io(format!("MCP server `{}` call `{method}` timed out after {timeout_ms}ms", self.config.name))));
            }
            res = &mut io_fut => res,
        };

        self.slot.lock().unwrap_or_else(|e| e.into_inner()).active = None;

        match outcome {
            Ok(Ok((sess, val))) => {
                if self.slot.lock().unwrap_or_else(|e| e.into_inner()).closed {
                    if let Ok(mut child) = sess.child.lock() {
                        child.terminate_and_reap();
                    }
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
            Ok(Err(err)) => Err((request_sent.load(Ordering::Acquire), err)),
            Err(BlockingError::CancelledBeforeStart(m)) => Err((false, ToolsError::Io(m))),
            Err(BlockingError::CancelledInFlight(m) | BlockingError::Failed(m)) => {
                Err((request_sent.load(Ordering::Acquire), ToolsError::Io(m)))
            }
        }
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
            let result = self
                .call_jsonrpc("tools/list", params, cancel, None)
                .await
                .map_err(|(_, e)| e)?;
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
                if raw_name.trim().is_empty() {
                    return Err(ToolsError::Protocol(format!(
                        "MCP server `{}` returned tool with empty name",
                        self.config.name
                    )));
                }
                let namespaced = format!("{}__{}", self.config.name, raw_name);
                if !seen.insert(namespaced.clone()) {
                    return Err(ToolsError::Protocol(format!(
                        "MCP server `{}` returned duplicate tool `{namespaced}`",
                        self.config.name
                    )));
                }
                let description = item
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let parameters = item
                    .get("inputSchema")
                    .cloned()
                    .filter(|v| v.is_object())
                    .unwrap_or_else(|| json!({ "type": "object" }));
                let read_only = self.config.trust_read_only_annotations
                    && item
                        .pointer("/annotations/readOnlyHint")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                specs.push(ToolSpec {
                    definition: ToolDefinition {
                        name: namespaced,
                        description,
                        parameters,
                        strict: None,
                    },
                    parallel_safe: false,
                    read_only,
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
        let params = json!({
            "name": raw_tool,
            "arguments": if arguments.is_null() { json!({}) } else { arguments },
        });
        let result = self
            .call_jsonrpc("tools/call", params, cancel, timeout_override_ms)
            .await?;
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
                            content.push(UserContent::Image(ImageContent {
                                data: data.to_string(),
                                mime_type: mime.to_string(),
                                is_url: false,
                            }));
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
        Ok(ToolExecutionOutput { content, is_error })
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

/// Cordis `tools@1` service aggregating one or more stdio [`McpClient`] servers.
pub struct McpToolsService {
    clients: BTreeMap<String, Arc<McpClient>>,
}

impl McpToolsService {
    pub fn new(servers: Vec<McpServerConfig>) -> ToolsResult<Self> {
        let cfg = McpToolsPluginConfig { servers };
        validate_mcp_plugin_config(&cfg).map_err(|issues| ToolsError::Config(issues.join("; ")))?;
        let mut clients = BTreeMap::new();
        for srv in cfg.servers {
            let name = srv.name.clone();
            clients.insert(name, Arc::new(McpClient::new(srv)?));
        }
        Ok(Self { clients })
    }

    pub fn of(ctx: &Ctx, service_key: &str) -> std::result::Result<Arc<Self>, ResolveError> {
        ctx.require_as::<Self>(service_key)
    }

    pub async fn list_all(&self, cancel: &CancelToken) -> ToolsResult<Vec<ToolSpec>> {
        let mut all = Vec::new();
        for client in self.clients.values() {
            all.extend(client.list_tools(cancel).await?);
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

impl ExternService for McpToolsService {
    fn service(&self) -> &str {
        TOOLS_SERVICE_NAME
    }

    fn version(&self) -> u32 {
        TOOLS_SERVICE_VERSION
    }

    fn methods(&self) -> Vec<String> {
        tools_methods()
    }

    fn has_method(&self, method: &str) -> bool {
        tools_has_method(method)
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
        let cancel = call_ctx.cancel().clone();
        let clients = self.clients.clone();
        match method.as_str() {
            "list" => Box::pin(async move {
                let svc = McpToolsService { clients };
                let specs = svc
                    .list_all(&cancel)
                    .await
                    .map_err(|e| protocol_err(e.to_string(), "not_executed", "unknown"))?;
                serde_json::to_value(&specs).map_err(|e| {
                    protocol_err(
                        format!("failed to serialize MCP tools@1::list response: {e}"),
                        "not_executed",
                        "unknown",
                    )
                })
            }),
            "execute" => {
                let req = match decode_execute_request(args) {
                    Ok(r) => r,
                    Err(err) => return err_future(err),
                };
                Box::pin(async move {
                    let svc = McpToolsService { clients };
                    let Some((client, raw_tool)) = svc.resolve_tool(&req.name) else {
                        let out = ToolExecutionOutput::err_text(format!(
                            "unknown MCP tool `{}`",
                            req.name
                        ));
                        return serde_json::to_value(&out).map_err(|e| {
                            protocol_err(
                                format!("failed to serialize tools@1::execute output: {e}"),
                                "unknown",
                                "unknown",
                            )
                        });
                    };
                    match client
                        .call_tool(raw_tool, req.arguments, req.timeout_ms, &cancel)
                        .await
                    {
                        Ok(out) => serde_json::to_value(&out).map_err(|e| {
                            protocol_err(
                                format!("failed to serialize MCP tools@1::execute output: {e}"),
                                "unknown",
                                "unknown",
                            )
                        }),
                        Err((in_flight, err)) => {
                            let certainty = if in_flight { "unknown" } else { "not_executed" };
                            if cancel.is_cancelled() {
                                Err(cancel_err(err.to_string(), certainty))
                            } else {
                                Err(protocol_err(err.to_string(), certainty, "unknown"))
                            }
                        }
                    }
                })
            }
            other => err_future(unknown_method_err(other)),
        }
    }
}

/// Cordis plugin mounting [`McpToolsService`] on `"tools@1"` (or a custom key).
pub struct McpToolsPlugin {
    service_key: String,
    inline_servers: Option<Vec<McpServerConfig>>,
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
        }
    }

    pub fn with_servers(servers: Vec<McpServerConfig>) -> Self {
        Self {
            service_key: "tools@1".to_string(),
            inline_servers: Some(servers),
        }
    }

    pub fn with_service_key(mut self, key: impl Into<String>) -> Self {
        self.service_key = key.into();
        self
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

    fn apply(&self, ctx: Ctx, config: Config) -> BoxFuture<cordis::core::Result<()>> {
        let service_key = self.service_key.clone();
        let inline_servers = self.inline_servers.clone();
        Box::pin(async move {
            let servers = if let Some(srvs) = inline_servers {
                srvs
            } else if config.is_null() {
                Vec::new()
            } else {
                let parsed: McpToolsPluginConfig =
                    serde_json::from_value(config).map_err(|e| -> cordis::core::Error {
                        format!("invalid elfin-mcp-tools config: {e}").into()
                    })?;
                parsed.servers
            };
            let svc = Arc::new(
                McpToolsService::new(servers)
                    .map_err(|e| -> cordis::core::Error { Box::new(e) })?,
            );
            let close_svc = Arc::clone(&svc);
            ctx.effect(move |_| {
                Disposable::new(move || {
                    Box::pin(async move {
                        let _ = cordis_process::run_blocking_io(
                            cordis::core::CancelToken::new(),
                            move |_| close_svc.close_all(),
                        )
                        .await;
                    })
                })
            });
            let dyn_service = Dyn::shared(Arc::clone(&svc)).with_adapter(svc);
            ctx.provide(&service_key, dyn_service)?;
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
        assert_eq!(res, json!({ "ok": true }));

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
