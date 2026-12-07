#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Out-of-process T3 `tools@1` worker binary speaking `tools-wire/1` (NDJSON over stdin/stdout).
//!
//! Reuses [`elfin_tools::ToolsService`] verbatim inside an isolated child process:
//! - Emits `Hello` handshake on startup;
//! - Answers `Ping` via a high-priority lane on a dedicated stdout writer OS thread so neither
//!   heartbeats nor Tokio worker threads ever block on pipe `write_all`;
//! - Bounds inbound queue depth, frame size (`--max-frame-bytes`), and concurrent tool tasks;
//! - Fails closed on malformed stdin frames instead of silently dropping requests;
//! - Executes `list` / `execute` concurrently with per-request `CancelToken` cancellation and
//!   exits immediately once `in_flight` drains on `Shutdown` / EOF (via `tokio::sync::Notify`).

use cordis::core::{
    CallContext, CancelToken, ErrorPayload, ExternService, StreamError, StreamErrorKind, StreamSink,
};
use elfin_tools::remote::wire::{
    read_bounded_line, BoundedLine, HostToWorker, WireCallerIdentity, WireErrorCodes,
    WireErrorPayload, WorkerToHost, CAPABILITY_STREAM, DEFAULT_MAX_FRAME_BYTES,
    MAX_ALLOWED_FRAME_BYTES,
};
use elfin_tools::{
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
const RECENTLY_CANCELLED_CAP: usize = 256;

struct StdoutQueue {
    closed: bool,
    pongs: VecDeque<Vec<u8>>,
    frames: VecDeque<Vec<u8>>,
}

/// Priority-queued stdout writer backed by a dedicated OS thread.
/// `Pong` heartbeats drain ahead of `Res` frames via `send_pong` (non-blocking), while
/// `Res` frames use async `Semaphore` backpressure (`send_frame`) and enforce `max_frame_bytes`
/// so one oversized reply returns a compact error frame rather than killing the worker.
struct StdoutWriter {
    max_frame_bytes: usize,
    error_codes: WireErrorCodes,
    queue: Mutex<StdoutQueue>,
    ready: Condvar,
    frame_slots: Semaphore,
}

impl StdoutWriter {
    fn start(
        max_frame_bytes: usize,
        error_codes: WireErrorCodes,
    ) -> io::Result<(Arc<Self>, JoinHandle<()>)> {
        let writer = Arc::new(Self {
            max_frame_bytes,
            error_codes,
            queue: Mutex::new(StdoutQueue {
                closed: false,
                pongs: VecDeque::new(),
                frames: VecDeque::new(),
            }),
            ready: Condvar::new(),
            frame_slots: Semaphore::new(STDOUT_FRAME_QUEUE_CAP),
        });
        let w = Arc::clone(&writer);
        let handle = spawn_worker_io_thread("cordis-worker-stdout", move || {
            let stdout = io::stdout();
            let mut out = stdout.lock();
            while let Some((bytes, is_frame)) = w.next_batch() {
                if is_frame {
                    w.frame_slots.add_permits(1);
                }
                if out.write_all(&bytes).and_then(|_| out.flush()).is_err() {
                    w.close();
                    break;
                }
            }
        })?;
        Ok((writer, handle))
    }

    fn send_pong(&self, seq: u64) -> io::Result<()> {
        let mut bytes = serde_json::to_vec(&WorkerToHost::Pong { seq })
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        bytes.push(b'\n');
        let mut guard = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        if guard.closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "worker stdout writer is closed",
            ));
        }
        if guard.pongs.len() >= STDOUT_PONG_QUEUE_CAP {
            guard.pongs.pop_front();
        }
        guard.pongs.push_back(bytes);
        self.ready.notify_one();
        Ok(())
    }

    async fn send_frame(&self, frame: &WorkerToHost) -> io::Result<()> {
        let mut bytes = self.encode_bounded_frame(frame)?;
        bytes.push(b'\n');

        let permit = self.frame_slots.acquire().await.map_err(|_| {
            io::Error::new(io::ErrorKind::BrokenPipe, "worker stdout writer is closed")
        })?;

        let mut guard = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        if guard.closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "worker stdout writer is closed",
            ));
        }
        permit.forget();
        guard.frames.push_back(bytes);
        self.ready.notify_one();
        Ok(())
    }

    fn encode_bounded_frame(&self, frame: &WorkerToHost) -> io::Result<Vec<u8>> {
        let bytes =
            serde_json::to_vec(frame).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if bytes.len() <= self.max_frame_bytes {
            return Ok(bytes);
        }
        #[derive(Clone, Copy)]
        enum DowngradeFrame {
            Res(u64),
            StreamEnd(u64),
        }
        let build_downgrade =
            |target: DowngradeFrame, certainty: &str, err_msg: String| -> io::Result<Vec<u8>> {
                let err_payload = WireErrorPayload::new(
                    &self.error_codes.protocol,
                    "protocol",
                    certainty,
                    "never",
                    err_msg,
                );
                match target {
                    DowngradeFrame::Res(id) => serde_json::to_vec(&WorkerToHost::Res {
                        id,
                        ok: None,
                        err: Some(err_payload),
                    }),
                    DowngradeFrame::StreamEnd(id) => serde_json::to_vec(&WorkerToHost::StreamEnd {
                        id,
                        err: Some(err_payload),
                    }),
                }
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
            };
        let downgrade_target = match frame {
            WorkerToHost::Res { id, err, .. } => Some((
                DowngradeFrame::Res(*id),
                err.as_ref()
                    .map(|e| e.certainty.as_str())
                    .unwrap_or("reported"),
            )),
            WorkerToHost::StreamEnd {
                id, err: Some(err), ..
            } => Some((DowngradeFrame::StreamEnd(*id), err.certainty.as_str())),
            _ => None,
        };
        if let Some((target, certainty)) = downgrade_target {
            let msg = format!(
                "tool output frame ({} bytes) exceeded worker max_frame_bytes ({})",
                bytes.len(),
                self.max_frame_bytes
            );
            let compact_bytes = build_downgrade(target, certainty, msg)?;
            if compact_bytes.len() <= self.max_frame_bytes {
                return Ok(compact_bytes);
            }
            let minimal_bytes = build_downgrade(
                target,
                certainty,
                "tool output exceeded max_frame_bytes".to_string(),
            )?;
            if minimal_bytes.len() <= self.max_frame_bytes {
                return Ok(minimal_bytes);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "outbound worker frame ({} bytes) exceeds max_frame_bytes ({})",
                bytes.len(),
                self.max_frame_bytes
            ),
        ))
    }

    fn close(&self) {
        let mut guard = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        guard.closed = true;
        self.frame_slots.close();
        self.ready.notify_all();
    }

    fn next_batch(&self) -> Option<(Vec<u8>, bool)> {
        let mut guard = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(pong) = guard.pongs.pop_front() {
                return Some((pong, false));
            }
            if let Some(frame) = guard.frames.pop_front() {
                return Some((frame, true));
            }
            if guard.closed {
                return None;
            }
            guard = self.ready.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
    }
}

struct InFlightGuard {
    id: u64,
    map: Arc<Mutex<HashMap<u64, CancelToken>>>,
    stream_credits: Arc<Mutex<HashMap<u64, Arc<Semaphore>>>>,
    notify: Arc<Notify>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.stream_credits
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id);
        let became_empty = {
            let mut guard = self.map.lock().unwrap_or_else(|e| e.into_inner());
            guard.remove(&self.id);
            guard.is_empty()
        };
        if became_empty {
            self.notify.notify_waiters();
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
        } else if let Some(val) = arg.strip_prefix("--max-frame-bytes=") {
            if let Ok(n) = val.parse::<usize>() {
                return n.clamp(1024, MAX_ALLOWED_FRAME_BYTES);
            }
        }
    }
    DEFAULT_MAX_FRAME_BYTES
}

fn main() {
    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    else {
        return;
    };
    rt.block_on(worker_main());
    rt.shutdown_timeout(Duration::from_millis(250));
}

async fn worker_main() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default_hook(info);
        eprintln!("[cordis-tools-worker] fatal panic in worker process; aborting fault domain");
        std::process::abort();
    }));

    let max_frame_bytes = parse_max_frame_bytes();
    let error_codes = tools_wire_error_codes();

    let Ok((stdout, stdout_thread)) = StdoutWriter::start(max_frame_bytes, error_codes.clone())
    else {
        return;
    };
    let hello = WorkerToHost::Hello {
        proto: WIRE_PROTOCOL_VERSION.to_string(),
        worker_version: env!("CARGO_PKG_VERSION").to_string(),
        pid: std::process::id(),
        capabilities: vec![
            CAPABILITY_STREAM.to_string(),
            format!("max_frame_bytes={max_frame_bytes}"),
        ],
    };
    if stdout.send_frame(&hello).await.is_err() {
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
                Ok(BoundedLine::Eof) | Ok(BoundedLine::TruncatedEof(_)) => break,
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
                            if stdout_for_stdin.send_pong(seq).is_err() {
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
    let stream_credits: Arc<Mutex<HashMap<u64, Arc<Semaphore>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut recently_cancelled: VecDeque<u64> = VecDeque::new();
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
                let res_frame = match reply {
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
                };
                if stdout.send_frame(&res_frame).await.is_err() {
                    break;
                }
            }
            HostToWorker::Req {
                id,
                method,
                args,
                deadline_ms,
                correlation_id,
                caller,
                ..
            } => {
                if let Some(pos) = recently_cancelled.iter().position(|&cid| cid == id) {
                    recently_cancelled.remove(pos);
                    let res_frame = WorkerToHost::Res {
                        id,
                        ok: None,
                        err: Some(WireErrorPayload::host_cancel(
                            "not_executed",
                            "worker request already cancelled",
                        )),
                    };
                    if stdout.send_frame(&res_frame).await.is_err() {
                        break;
                    }
                    continue;
                }
                let Some(svc) = service.as_ref().map(Arc::clone) else {
                    let res_frame = WorkerToHost::Res {
                        id,
                        ok: None,
                        err: Some(WireErrorPayload::protocol_not_executed(
                            &error_codes,
                            "worker received request before configure handshake",
                        )),
                    };
                    if stdout.send_frame(&res_frame).await.is_err() {
                        break;
                    }
                    continue;
                };
                let cancel = CancelToken::new();
                in_flight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(id, cancel.clone());
                let out = Arc::clone(&stdout);
                let map = Arc::clone(&in_flight);
                let credits_map = Arc::clone(&stream_credits);
                let notify = Arc::clone(&idle_notify);
                let sem = Arc::clone(&concurrency);
                let codes = error_codes.clone();
                spawn_worker_request(async move {
                    let _guard = InFlightGuard {
                        id,
                        map,
                        stream_credits: credits_map,
                        notify,
                    };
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
                    // Enqueue the final response frame BEFORE `_guard` drops and marks `in_flight`
                    // idle so a concurrent `Shutdown` drain cannot close stdout ahead of our reply.
                    if out.send_frame(&frame).await.is_err() {
                        out.close();
                    }
                });
            }
            HostToWorker::ReqStream {
                id,
                method,
                args,
                initial_credits,
                deadline_ms,
                correlation_id,
                caller,
                ..
            } => {
                if let Some(pos) = recently_cancelled.iter().position(|&cid| cid == id) {
                    recently_cancelled.remove(pos);
                    let end_frame = WorkerToHost::StreamEnd {
                        id,
                        err: Some(WireErrorPayload::host_cancel(
                            "not_executed",
                            "worker stream request already cancelled",
                        )),
                    };
                    if stdout.send_frame(&end_frame).await.is_err() {
                        break;
                    }
                    continue;
                }
                let Some(svc) = service.as_ref().map(Arc::clone) else {
                    let end_frame = WorkerToHost::StreamEnd {
                        id,
                        err: Some(WireErrorPayload::protocol_not_executed(
                            &error_codes,
                            "worker received stream request before configure handshake",
                        )),
                    };
                    if stdout.send_frame(&end_frame).await.is_err() {
                        break;
                    }
                    continue;
                };
                let cancel = CancelToken::new();
                in_flight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(id, cancel.clone());
                let credit_sem = Arc::new(Semaphore::new((initial_credits as usize).min(1024)));
                stream_credits
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(id, Arc::clone(&credit_sem));
                let out = Arc::clone(&stdout);
                let map = Arc::clone(&in_flight);
                let credits_map = Arc::clone(&stream_credits);
                let notify = Arc::clone(&idle_notify);
                let sem = Arc::clone(&concurrency);
                let codes = error_codes.clone();
                spawn_worker_request(async move {
                    let _guard = InFlightGuard {
                        id,
                        map,
                        stream_credits: credits_map,
                        notify,
                    };
                    let permit = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => None,
                        p = sem.acquire_owned() => p.ok(),
                    };
                    let Some(_permit) = permit else {
                        let end_frame = WorkerToHost::StreamEnd {
                            id,
                            err: Some(WireErrorPayload::host_cancel(
                                "not_executed",
                                "worker stream request cancelled before acquiring execution slot",
                            )),
                        };
                        if out.send_frame(&end_frame).await.is_err() {
                            out.close();
                        }
                        return;
                    };

                    let effective_args = if method == "execute" {
                        match serde_json::from_value::<ToolExecutionRequest>(args) {
                            Ok(mut req) => {
                                if req.timeout_ms.is_none() {
                                    req.timeout_ms = deadline_ms;
                                }
                                match serde_json::to_value(&req) {
                                    Ok(v) => v,
                                    Err(e) => {
                                        let end_frame = WorkerToHost::StreamEnd {
                                            id,
                                            err: Some(WireErrorPayload::protocol_unknown(
                                                &codes,
                                                format!("serialize tool request: {e}"),
                                            )),
                                        };
                                        if out.send_frame(&end_frame).await.is_err() {
                                            out.close();
                                        }
                                        return;
                                    }
                                }
                            }
                            Err(e) => {
                                let caller_name =
                                    caller.as_ref().map(|c| c.plugin.as_str()).unwrap_or("-");
                                let corr = correlation_id.as_deref().unwrap_or("-");
                                eprintln!(
                                    "[cordis-tools-worker] bad_request caller={caller_name} corr={corr}: {e}"
                                );
                                let end_frame = WorkerToHost::StreamEnd {
                                    id,
                                    err: Some(WireErrorPayload::new(
                                        "tools.bad_request",
                                        "business",
                                        "not_executed",
                                        "never",
                                        format!("invalid tools@1::execute request: {e}"),
                                    )),
                                };
                                if out.send_frame(&end_frame).await.is_err() {
                                    out.close();
                                }
                                return;
                            }
                        }
                    } else {
                        args
                    };

                    let (sink, mut rx_stream) = StreamSink::new(32);
                    let call_ctx = CallContext::detached(
                        correlation_id
                            .as_deref()
                            .map(|id| serde_json::json!({ "correlation_id": id })),
                    )
                    .with_cancel(cancel.clone());
                    let prod_fut =
                        ExternService::call_stream(&*svc, call_ctx, method, effective_args, sink);
                    let mut stream_send_err: Option<WireErrorPayload> = None;
                    let mut stream_read_err: Option<WireErrorPayload> = None;
                    let cons_fut = async {
                        loop {
                            let next_item = tokio::select! {
                                biased;
                                _ = cancel.cancelled() => break,
                                item = rx_stream.next() => item,
                            };
                            match next_item {
                                Ok(Some(chunk)) => {
                                    let credit_permit = tokio::select! {
                                        biased;
                                        _ = cancel.cancelled() => None,
                                        p = credit_sem.acquire() => p.ok(),
                                    };
                                    let Some(permit) = credit_permit else {
                                        break;
                                    };
                                    permit.forget();
                                    if let Err(e) = out
                                        .send_frame(&WorkerToHost::StreamChunk { id, chunk })
                                        .await
                                    {
                                        if e.kind() == io::ErrorKind::BrokenPipe {
                                            out.close();
                                        } else {
                                            stream_send_err =
                                                Some(WireErrorPayload::protocol_unknown(
                                                    &codes,
                                                    format!("stream chunk frame error: {e}"),
                                                ));
                                        }
                                        cancel.cancel();
                                        break;
                                    }
                                }
                                Ok(None) => break,
                                Err(err) => {
                                    stream_read_err =
                                        Some(cordis_err_to_wire(&codes, err.as_ref()));
                                    cancel.cancel();
                                    break;
                                }
                            }
                        }
                    };
                    let (prod_res, ()) = tokio::join!(prod_fut, cons_fut);
                    let final_err = stream_send_err.or(stream_read_err).or_else(|| {
                        prod_res
                            .err()
                            .map(|e| cordis_err_to_wire(&codes, e.as_ref()))
                    });
                    let end_frame = WorkerToHost::StreamEnd { id, err: final_err };
                    if out.send_frame(&end_frame).await.is_err() {
                        out.close();
                    }
                });
            }
            HostToWorker::StreamCredit { id, credits } => {
                if let Some(sem) = stream_credits
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&id)
                    .cloned()
                {
                    sem.add_permits((credits as usize).min(1024));
                }
            }
            HostToWorker::Cancel { id, .. } => {
                if let Some(tok) = in_flight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&id)
                    .cloned()
                {
                    tok.cancel();
                } else {
                    if recently_cancelled.len() >= RECENTLY_CANCELLED_CAP {
                        recently_cancelled.pop_front();
                    }
                    recently_cancelled.push_back(id);
                }
            }
            HostToWorker::Ping { seq } => {
                if stdout.send_pong(seq).is_err() {
                    break;
                }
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
        Duration::from_millis(shutdown_deadline_ms.min(5_000)),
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
            let out = match svc.execute_checked(req, cancel).await {
                elfin_tools::ToolExecOutcome::Completed(out) => out,
                elfin_tools::ToolExecOutcome::Cancelled { certainty, message } => {
                    return Err(WireErrorPayload::new(
                        "host_cancel",
                        "cancel",
                        certainty,
                        "never",
                        message,
                    ));
                }
            };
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

fn cordis_err_to_wire(
    codes: &WireErrorCodes,
    err: &(dyn std::error::Error + 'static),
) -> WireErrorPayload {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(node) = cur {
        if let Some(payload) = node.downcast_ref::<ErrorPayload>() {
            let code = if payload.code.is_empty() {
                codes.protocol.clone()
            } else {
                payload.code.clone()
            };
            let category = if payload.category.is_empty() {
                "business".to_string()
            } else {
                payload.category.clone()
            };
            let certainty = if payload.certainty.is_empty() {
                "unknown".to_string()
            } else {
                payload.certainty.clone()
            };
            let retry = if payload.retry.is_empty() {
                "never".to_string()
            } else {
                payload.retry.clone()
            };
            return WireErrorPayload::new(code, category, certainty, retry, payload.error.clone());
        }
        if let Some(se) = node.downcast_ref::<StreamError>() {
            if se.kind == StreamErrorKind::Cancelled {
                return WireErrorPayload::host_cancel("unknown", se.message.clone());
            }
            return WireErrorPayload::new(
                se.code(),
                se.category(),
                "unknown",
                "never",
                se.message.clone(),
            );
        }
        cur = node.source();
    }
    WireErrorPayload::protocol_unknown(codes, err.to_string())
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
