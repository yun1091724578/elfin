//! Out-of-process T3 `tools@1` worker binary speaking `tools-wire/1` (NDJSON over stdin/stdout).
//!
//! Reuses [`cordis_agent_tools::ToolsService`] verbatim inside an isolated child process:
//! - Emits `Hello` handshake on startup;
//! - Answers `Ping` via a high-priority lane on a dedicated stdout writer OS thread so neither
//!   heartbeats nor Tokio worker threads ever block on pipe `write_all`;
//! - Bounds inbound queue depth, frame size (`--max-frame-bytes`), and concurrent tool tasks;
//! - Fails closed on malformed stdin frames instead of silently dropping requests;
//! - Executes `list` / `execute` concurrently with per-request `CancelToken` cancellation and
//!   exits immediately once `in_flight` drains on `Shutdown` / EOF (via `tokio::sync::Notify`).

use cordis::core::CancelToken;
use cordis_agent_tools::remote::wire::{
    read_bounded_line, BoundedLine, HostToWorker, WireCallerIdentity, WireErrorCodes,
    WireErrorPayload, WorkerToHost, DEFAULT_MAX_FRAME_BYTES, MAX_ALLOWED_FRAME_BYTES,
};
use cordis_agent_tools::{
    tools_wire_error_codes, ToolExecutionRequest, ToolsPluginConfig, ToolsService,
    WIRE_PROTOCOL_VERSION,
};
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::io::{self, BufReader, Write};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;
use tokio::sync::{mpsc, Notify, Semaphore};

const INBOUND_CHANNEL_CAP: usize = 256;
const MAX_CONCURRENT_REQUESTS: usize = 64;
const STDOUT_PONG_QUEUE_CAP: usize = 64;
const STDOUT_FRAME_QUEUE_CAP: usize = 256;

struct StdoutQueue {
    closed: bool,
    pongs: VecDeque<Vec<u8>>,
    frames: VecDeque<Vec<u8>>,
}

/// Non-blocking, priority-queued stdout writer backed by a dedicated OS thread.
/// `Pong` heartbeats always drain ahead of `Res` frames and Tokio worker threads never block on
/// synchronous pipe `write_all`.
struct StdoutWriter {
    queue: Mutex<StdoutQueue>,
    ready: Condvar,
}

impl StdoutWriter {
    fn start() -> io::Result<(Arc<Self>, JoinHandle<()>)> {
        let writer = Arc::new(Self {
            queue: Mutex::new(StdoutQueue {
                closed: false,
                pongs: VecDeque::new(),
                frames: VecDeque::new(),
            }),
            ready: Condvar::new(),
        });
        let w = Arc::clone(&writer);
        let handle = spawn_worker_io_thread("cordis-worker-stdout", move || {
            let stdout = io::stdout();
            let mut out = stdout.lock();
            while let Some(bytes) = w.next_batch() {
                if out.write_all(&bytes).and_then(|_| out.flush()).is_err() {
                    w.close();
                    break;
                }
            }
        })?;
        Ok((writer, handle))
    }

    fn send(&self, frame: &WorkerToHost) -> io::Result<()> {
        let mut bytes =
            serde_json::to_vec(frame).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        bytes.push(b'\n');

        let is_pong = matches!(frame, WorkerToHost::Pong { .. });
        let mut guard = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        if guard.closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "worker stdout writer is closed",
            ));
        }
        if is_pong {
            if guard.pongs.len() >= STDOUT_PONG_QUEUE_CAP {
                guard.pongs.pop_front();
            }
            guard.pongs.push_back(bytes);
        } else {
            if guard.frames.len() >= STDOUT_FRAME_QUEUE_CAP {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "worker stdout response queue full",
                ));
            }
            guard.frames.push_back(bytes);
        }
        self.ready.notify_one();
        Ok(())
    }

    fn close(&self) {
        let mut guard = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        guard.closed = true;
        self.ready.notify_all();
    }

    fn next_batch(&self) -> Option<Vec<u8>> {
        let mut guard = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(pong) = guard.pongs.pop_front() {
                return Some(pong);
            }
            if let Some(frame) = guard.frames.pop_front() {
                return Some(frame);
            }
            if guard.closed {
                return None;
            }
            guard = self.ready.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// Single audited OS I/O thread launcher inside the standalone worker process (tracked by
/// `xtask arch`). Used for the dedicated stdin reader and priority stdout writer threads.
fn spawn_worker_io_thread<F>(name: &str, f: F) -> io::Result<JoinHandle<()>>
where
    F: FnOnce() + Send + 'static,
{
    std::thread::Builder::new().name(name.to_string()).spawn(f)
}

/// Single audited per-request async task launcher inside the isolated worker process (tracked by
/// `xtask arch`). Every task is tracked in `in_flight`, bounded by `Semaphore`, and cancelled on
/// `Cancel` / `Shutdown` / EOF.
fn spawn_worker_request<F>(fut: F)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    drop(tokio::spawn(fut));
}

fn parse_max_frame_bytes() -> usize {
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        if arg == "--max-frame-bytes" {
            if let Some(val) = it.next().and_then(|s| s.parse::<usize>().ok()) {
                return val.clamp(1024, MAX_ALLOWED_FRAME_BYTES);
            }
        }
    }
    DEFAULT_MAX_FRAME_BYTES
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let max_frame_bytes = parse_max_frame_bytes();
    let error_codes = tools_wire_error_codes();

    let Ok((stdout, stdout_thread)) = StdoutWriter::start() else {
        return;
    };
    let hello = WorkerToHost::Hello {
        proto: WIRE_PROTOCOL_VERSION.to_string(),
        worker_version: env!("CARGO_PKG_VERSION").to_string(),
        pid: std::process::id(),
        capabilities: vec![format!("max_frame_bytes={max_frame_bytes}")],
    };
    if stdout.send(&hello).is_err() {
        stdout.close();
        let _ = stdout_thread.join();
        return;
    }

    let (tx, mut rx) = mpsc::channel::<HostToWorker>(INBOUND_CHANNEL_CAP);
    let stdout_for_stdin = Arc::clone(&stdout);
    if spawn_worker_io_thread("cordis-worker-stdin", move || {
        let stdin = io::stdin();
        let mut reader = BufReader::new(stdin.lock());
        loop {
            match read_bounded_line(&mut reader, max_frame_bytes) {
                Ok(BoundedLine::Eof) => break,
                Ok(BoundedLine::TooLong(sz)) => {
                    eprintln!(
                        "[cordis-tools-worker] inbound host frame too large ({sz} > {max_frame_bytes}); closing fail-closed"
                    );
                    break;
                }
                Err(e) => {
                    eprintln!("[cordis-tools-worker] stdin read error: {e}");
                    break;
                }
                Ok(BoundedLine::Line(raw)) => {
                    if raw.is_empty() {
                        continue;
                    }
                    let frame = match serde_json::from_slice::<HostToWorker>(&raw) {
                        Ok(f) => f,
                        Err(e) => {
                            eprintln!(
                                "[cordis-tools-worker] invalid host JSON frame: {e}; closing fail-closed"
                            );
                            break;
                        }
                    };
                    match frame {
                        HostToWorker::Ping { seq } => {
                            // Enqueue on the high-priority pong lane immediately.
                            if stdout_for_stdin.send(&WorkerToHost::Pong { seq }).is_err() {
                                break;
                            }
                        }
                        other => {
                            let is_shutdown = matches!(other, HostToWorker::Shutdown { .. });
                            if tx.blocking_send(other).is_err() || is_shutdown {
                                break;
                            }
                        }
                    }
                }
            }
        }
    })
    .is_err()
    {
        stdout.close();
        let _ = stdout_thread.join();
        return;
    }

    let mut service: Option<Arc<ToolsService>> = None;
    let in_flight: Arc<Mutex<HashMap<u64, CancelToken>>> = Arc::new(Mutex::new(HashMap::new()));
    let idle_notify = Arc::new(Notify::new());
    let concurrency = Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS));
    let mut shutdown_deadline_ms: u64 = 100;

    while let Some(frame) = rx.recv().await {
        match frame {
            HostToWorker::Configure { id, config } => {
                let reply = handle_configure(&mut service, config);
                if let Err(ref err) = reply {
                    eprintln!(
                        "[cordis-tools-worker] configure id={id} failed: {}",
                        err.message
                    );
                }
                let _ = stdout.send(&match reply {
                    Ok(()) => WorkerToHost::Res {
                        id,
                        ok: Some(Value::Null),
                        err: None,
                    },
                    Err(err) => WorkerToHost::Res {
                        id,
                        ok: None,
                        err: Some(err),
                    },
                });
            }
            HostToWorker::Req {
                id,
                method,
                args,
                deadline_ms,
                correlation_id,
                caller,
            } => {
                let Some(svc) = service.as_ref().map(Arc::clone) else {
                    let _ = stdout.send(&WorkerToHost::Res {
                        id,
                        ok: None,
                        err: Some(WireErrorPayload::protocol_not_executed(
                            &error_codes,
                            "worker received request before configure handshake",
                        )),
                    });
                    continue;
                };
                let cancel = CancelToken::new();
                in_flight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(id, cancel.clone());
                let out = Arc::clone(&stdout);
                let map = Arc::clone(&in_flight);
                let notify = Arc::clone(&idle_notify);
                let sem = Arc::clone(&concurrency);
                let codes = error_codes.clone();
                spawn_worker_request(async move {
                    let permit = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => None,
                        p = sem.acquire_owned() => p.ok(),
                    };
                    let res = match permit {
                        Some(_permit) => {
                            dispatch_request(
                                &svc,
                                &codes,
                                &method,
                                args,
                                deadline_ms,
                                correlation_id.as_deref(),
                                caller.as_ref(),
                                cancel,
                            )
                            .await
                        }
                        None => Err(WireErrorPayload::host_cancel(
                            "not_executed",
                            "worker request cancelled before acquiring execution slot",
                        )),
                    };
                    let frame = match res {
                        Ok(val) => WorkerToHost::Res {
                            id,
                            ok: Some(val),
                            err: None,
                        },
                        Err(err) => WorkerToHost::Res {
                            id,
                            ok: None,
                            err: Some(err),
                        },
                    };
                    // Enqueue the final response frame BEFORE marking `in_flight` idle so a
                    // concurrent `Shutdown` drain cannot close stdout ahead of our reply.
                    let _ = out.send(&frame);
                    let became_empty = {
                        let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
                        guard.remove(&id);
                        guard.is_empty()
                    };
                    if became_empty {
                        notify.notify_waiters();
                    }
                });
            }
            HostToWorker::Cancel { id, .. } => {
                if let Some(tok) = in_flight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&id)
                    .cloned()
                {
                    tok.cancel();
                }
            }
            HostToWorker::Ping { seq } => {
                let _ = stdout.send(&WorkerToHost::Pong { seq });
            }
            HostToWorker::Shutdown { deadline_ms } => {
                shutdown_deadline_ms = deadline_ms;
                break;
            }
        }
    }

    cancel_all_in_flight(&in_flight);
    wait_for_drain(
        &in_flight,
        &idle_notify,
        Duration::from_millis(shutdown_deadline_ms.min(500)),
    )
    .await;
    stdout.close();
    let _ = stdout_thread.join();
}

async fn wait_for_drain(
    in_flight: &Mutex<HashMap<u64, CancelToken>>,
    idle_notify: &Notify,
    max_wait: Duration,
) {
    if in_flight
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_empty()
    {
        return;
    }
    let deadline = tokio::time::Instant::now() + max_wait;
    loop {
        let notified = idle_notify.notified();
        if in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
        {
            return;
        }
        if tokio::time::timeout_at(deadline, notified).await.is_err() {
            return;
        }
    }
}

fn handle_configure(
    slot: &mut Option<Arc<ToolsService>>,
    raw_cfg: Value,
) -> Result<(), WireErrorPayload> {
    let parsed: ToolsPluginConfig = serde_json::from_value(raw_cfg).map_err(|e| {
        WireErrorPayload::new(
            "tools.config",
            "business",
            "not_executed",
            "never",
            format!("invalid ToolsPluginConfig: {e}"),
        )
    })?;
    if let Some(existing) = slot.as_ref() {
        existing.apply_config(parsed).map_err(|e| {
            WireErrorPayload::new(e.code(), "business", "not_executed", "never", e.to_string())
        })?;
    } else {
        let created = ToolsService::new(parsed).map_err(|e| {
            WireErrorPayload::new(e.code(), "business", "not_executed", "never", e.to_string())
        })?;
        *slot = Some(Arc::new(created));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_request(
    svc: &ToolsService,
    codes: &WireErrorCodes,
    method: &str,
    args: Value,
    deadline_ms: Option<u64>,
    correlation_id: Option<&str>,
    caller: Option<&WireCallerIdentity>,
    cancel: CancelToken,
) -> Result<Value, WireErrorPayload> {
    match method {
        "list" => {
            let specs = svc.list();
            serde_json::to_value(&specs).map_err(|e| {
                WireErrorPayload::protocol_unknown(codes, format!("serialize tools list: {e}"))
            })
        }
        "execute" => {
            let mut req: ToolExecutionRequest = serde_json::from_value(args).map_err(|e| {
                let caller_name = caller.map(|c| c.plugin.as_str()).unwrap_or("-");
                let corr = correlation_id.unwrap_or("-");
                eprintln!(
                    "[cordis-tools-worker] bad_request caller={caller_name} corr={corr}: {e}"
                );
                WireErrorPayload::new(
                    "tools.bad_request",
                    "business",
                    "not_executed",
                    "never",
                    format!("invalid tools@1::execute request: {e}"),
                )
            })?;
            if req.timeout_ms.is_none() {
                req.timeout_ms = deadline_ms;
            }
            let out = svc.execute(req, cancel).await;
            serde_json::to_value(&out).map_err(|e| {
                WireErrorPayload::protocol_unknown(codes, format!("serialize tool output: {e}"))
            })
        }
        other => Err(WireErrorPayload::new(
            "tools.bad_request",
            "business",
            "not_executed",
            "never",
            format!("tools@1 has no method `{other}`"),
        )),
    }
}

fn cancel_all_in_flight(in_flight: &Mutex<HashMap<u64, CancelToken>>) {
    let tokens: Vec<CancelToken> = in_flight
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .cloned()
        .collect();
    for tok in tokens {
        tok.cancel();
    }
}
