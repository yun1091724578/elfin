//! Generic NDJSON stdio transport for out-of-process T3 workers:
//! - Single audited blocking I/O thread launcher (`spawn_io_thread`, tracked in `xtask arch`);
//! - Non-blocking priority-queued `FrameWriter` backed by a dedicated stdin writer OS thread so
//!   Tokio worker threads NEVER block on OS pipe `write_all` and `Ping`/`Cancel`/`Shutdown` are
//!   never head-of-line blocked behind queued request payloads;
//! - Bounded stdout line reader routing `Hello`, `Res`, and `Pong` frames to async waiters;
//! - Bounded stderr drain retaining a small diagnostic ring tail (prevents pipe-buffer deadlock);
//! - Multiplexed `PendingTable` that deterministically fails every in-flight request on disconnect.

use crate::remote::wire::{
    read_bounded_line, BoundedLine, HostToWorker, WireErrorCodes, WireErrorPayload, WorkerHello,
    WorkerToHost,
};
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::io::{BufReader, Read, Write};
use std::process::{ChildStderr, ChildStdin, ChildStdout};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use tokio::sync::oneshot;

const STDERR_RING_MAX_BYTES: usize = 8 * 1024;
const WRITER_DATA_QUEUE_CAP: usize = 256;
const WRITER_CONTROL_QUEUE_CAP: usize = 128;

pub(crate) type PendingReply = std::result::Result<Value, WireErrorPayload>;

/// Multiplexed request correlation table shared between host callers and transport I/O threads.
pub(crate) struct PendingTable {
    next_id: AtomicU64,
    next_ping: AtomicU64,
    inner: Mutex<PendingInner>,
}

struct PendingInner {
    closed_error: Option<WireErrorPayload>,
    hello: Option<oneshot::Sender<std::result::Result<WorkerHello, WireErrorPayload>>>,
    requests: HashMap<u64, oneshot::Sender<PendingReply>>,
    pongs: HashMap<u64, oneshot::Sender<()>>,
}

impl PendingTable {
    pub(crate) fn new(
        hello_tx: oneshot::Sender<std::result::Result<WorkerHello, WireErrorPayload>>,
    ) -> Self {
        Self {
            next_id: AtomicU64::new(1),
            next_ping: AtomicU64::new(1),
            inner: Mutex::new(PendingInner {
                closed_error: None,
                hello: Some(hello_tx),
                requests: HashMap::new(),
                pongs: HashMap::new(),
            }),
        }
    }

    pub(crate) fn alloc_req_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn alloc_ping_seq(&self) -> u64 {
        self.next_ping.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn register_request(
        &self,
        id: u64,
    ) -> std::result::Result<oneshot::Receiver<PendingReply>, WireErrorPayload> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(err) = guard.closed_error.clone() {
            return Err(err);
        }
        let (tx, rx) = oneshot::channel();
        guard.requests.insert(id, tx);
        Ok(rx)
    }

    pub(crate) fn remove_request(&self, id: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.requests.remove(&id);
    }

    pub(crate) fn register_ping(
        &self,
        seq: u64,
    ) -> std::result::Result<oneshot::Receiver<()>, WireErrorPayload> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(err) = guard.closed_error.clone() {
            return Err(err);
        }
        let (tx, rx) = oneshot::channel();
        guard.pongs.insert(seq, tx);
        Ok(rx)
    }

    pub(crate) fn remove_ping(&self, seq: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.pongs.remove(&seq);
    }

    pub(crate) fn complete_hello(&self, hello: WorkerHello) -> bool {
        let tx = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.hello.take()
        };
        if let Some(tx) = tx {
            let _ = tx.send(Ok(hello));
            true
        } else {
            false
        }
    }

    pub(crate) fn complete_request(&self, id: u64, reply: PendingReply) {
        let tx = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.requests.remove(&id)
        };
        if let Some(tx) = tx {
            let _ = tx.send(reply);
        }
        // Late replies for already-cancelled or already-settled IDs are silently discarded.
    }

    pub(crate) fn complete_pong(&self, seq: u64) {
        let tx = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.pongs.remove(&seq)
        };
        if let Some(tx) = tx {
            let _ = tx.send(());
        }
    }

    /// Atomically mark this transport closed and settle every waiting handshake, request, and ping.
    pub(crate) fn fail_all(&self, err: WireErrorPayload) {
        let (hello, requests, pongs) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.closed_error.is_some() {
                return;
            }
            guard.closed_error = Some(err.clone());
            (
                guard.hello.take(),
                std::mem::take(&mut guard.requests),
                std::mem::take(&mut guard.pongs),
            )
        };
        if let Some(tx) = hello {
            let _ = tx.send(Err(err.clone()));
        }
        for (_, tx) in requests {
            let _ = tx.send(Err(err.clone()));
        }
        drop(pongs);
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .closed_error
            .is_some()
    }
}

/// Bounded ring buffer capturing the trailing bytes of worker stderr for crash diagnostics.
#[derive(Default)]
pub(crate) struct StderrTail {
    bytes: Mutex<VecDeque<u8>>,
}

impl StderrTail {
    fn push(&self, chunk: &[u8]) {
        let mut guard = self.bytes.lock().unwrap_or_else(|e| e.into_inner());
        for &b in chunk {
            if guard.len() >= STDERR_RING_MAX_BYTES {
                guard.pop_front();
            }
            guard.push_back(b);
        }
    }

    pub(crate) fn snapshot_lossy(&self) -> String {
        let guard = self.bytes.lock().unwrap_or_else(|e| e.into_inner());
        let raw: Vec<u8> = guard.iter().copied().collect();
        String::from_utf8_lossy(&raw).trim().to_string()
    }
}

struct WriterQueue {
    closed: bool,
    queued_bytes: usize,
    control: VecDeque<Vec<u8>>,
    data: VecDeque<(Option<u64>, Vec<u8>)>,
}

/// Non-blocking, priority-queued NDJSON frame writer backed by a dedicated OS pipe writer thread.
///
/// Callers on Tokio worker threads never execute synchronous `ChildStdin::write_all` syscalls or
/// block on a wedged OS pipe buffer. Control frames (`Ping`, `Cancel`, `Shutdown`) drain ahead of
/// queued `Req`/`Configure` payloads.
pub(crate) struct FrameWriter {
    max_frame_bytes: usize,
    error_codes: WireErrorCodes,
    queue: Mutex<WriterQueue>,
    ready: Condvar,
}

impl FrameWriter {
    fn new(max_frame_bytes: usize, error_codes: WireErrorCodes) -> Self {
        Self {
            max_frame_bytes,
            error_codes,
            queue: Mutex::new(WriterQueue {
                closed: false,
                queued_bytes: 0,
                control: VecDeque::new(),
                data: VecDeque::new(),
            }),
            ready: Condvar::new(),
        }
    }

    pub(crate) fn send_frame(
        &self,
        frame: &HostToWorker,
    ) -> std::result::Result<(), WireErrorPayload> {
        let mut encoded = serde_json::to_vec(frame).map_err(|e| {
            WireErrorPayload::protocol_not_executed(
                &self.error_codes,
                format!("failed to encode host wire frame: {e}"),
            )
        })?;
        if encoded.len() > self.max_frame_bytes {
            return Err(WireErrorPayload::protocol_not_executed(
                &self.error_codes,
                format!(
                    "outbound host wire frame ({} bytes) exceeds max_frame_bytes ({})",
                    encoded.len(),
                    self.max_frame_bytes
                ),
            ));
        }
        encoded.push(b'\n');

        let is_control = matches!(
            frame,
            HostToWorker::Ping { .. } | HostToWorker::Cancel { .. } | HostToWorker::Shutdown { .. }
        );
        let cancel_target_id = match frame {
            HostToWorker::Cancel { id, .. } => Some(*id),
            _ => None,
        };
        let req_id = match frame {
            HostToWorker::Req { id, .. } => Some(*id),
            _ => None,
        };

        let mut guard = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        if guard.closed {
            let err = if is_control {
                WireErrorPayload::disconnected(&self.error_codes, "worker stdin pipe is closed")
            } else {
                WireErrorPayload::unavailable(
                    &self.error_codes,
                    "worker stdin pipe is closed before request dispatch",
                )
            };
            return Err(err);
        }
        if let Some(target_id) = cancel_target_id {
            // Causal ordering invariant: if `Req(target_id)` is still queued in `guard.data` and
            // has NOT been written to the pipe yet, excise it in-place so `Cancel` can never
            // overtake `Req` and the worker never executes a cancelled request.
            if let Some(pos) = guard
                .data
                .iter()
                .position(|(queued_id, _)| *queued_id == Some(target_id))
            {
                if let Some((_, removed)) = guard.data.remove(pos) {
                    guard.queued_bytes = guard.queued_bytes.saturating_sub(removed.len());
                }
                return Ok(());
            }
        }
        if is_control {
            if guard.control.len() >= WRITER_CONTROL_QUEUE_CAP {
                return Err(WireErrorPayload::disconnected(
                    &self.error_codes,
                    "worker stdin control queue full (worker unresponsive)",
                ));
            }
            guard.queued_bytes = guard.queued_bytes.saturating_add(encoded.len());
            guard.control.push_back(encoded);
        } else {
            let max_queued_bytes = self.max_frame_bytes.saturating_mul(4).max(4 * 1024 * 1024);
            if guard.data.len() >= WRITER_DATA_QUEUE_CAP
                || guard.queued_bytes.saturating_add(encoded.len()) > max_queued_bytes
            {
                return Err(WireErrorPayload::unavailable(
                    &self.error_codes,
                    "worker stdin write queue full before request dispatch",
                ));
            }
            guard.queued_bytes = guard.queued_bytes.saturating_add(encoded.len());
            guard.data.push_back((req_id, encoded));
        }
        self.ready.notify_one();
        Ok(())
    }

    /// Non-blocking graceful close: drops queued data frames, allows already-enqueued control
    /// frames (e.g. `Shutdown`) to flush, and then wakes the writer thread to drop `ChildStdin`.
    pub(crate) fn close_after_control(&self) {
        let mut guard = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        guard.closed = true;
        let dropped: usize = guard.data.drain(..).map(|(_, d)| d.len()).sum();
        guard.queued_bytes = guard.queued_bytes.saturating_sub(dropped);
        self.ready.notify_all();
    }

    /// Non-blocking emergency close: drops ALL queued frames (control + data) and wakes the
    /// writer thread immediately so no stale frames are written to a dying pipe.
    pub(crate) fn close_immediate(&self) {
        self.mark_broken();
    }

    fn next_batch(&self) -> Option<Vec<u8>> {
        let mut guard = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(ctrl) = guard.control.pop_front() {
                guard.queued_bytes = guard.queued_bytes.saturating_sub(ctrl.len());
                return Some(ctrl);
            }
            if guard.closed {
                return None;
            }
            if let Some((_, data)) = guard.data.pop_front() {
                guard.queued_bytes = guard.queued_bytes.saturating_sub(data.len());
                return Some(data);
            }
            guard = self.ready.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn mark_broken(&self) {
        let mut guard = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        guard.closed = true;
        guard.queued_bytes = 0;
        guard.control.clear();
        guard.data.clear();
        self.ready.notify_all();
    }
}

/// Single audited OS I/O thread launcher for worker stdio pipes (tracked by `xtask arch`).
fn spawn_io_thread<F>(name: &str, f: F) -> std::io::Result<std::thread::JoinHandle<()>>
where
    F: FnOnce() + Send + 'static,
{
    std::thread::Builder::new().name(name.to_string()).spawn(f)
}

pub(crate) struct PipeHandles {
    pub(crate) stdin: ChildStdin,
    pub(crate) stdout: ChildStdout,
    pub(crate) stderr: ChildStderr,
}

/// Launch the dedicated stdin writer, bounded stdout reader, and stderr drain OS threads for a
/// live worker process.
pub(crate) fn start_pipe_io(
    pipes: PipeHandles,
    max_frame_bytes: usize,
    error_codes: WireErrorCodes,
    pending: Arc<PendingTable>,
    stderr_tail: Arc<StderrTail>,
    on_disconnect: Arc<dyn Fn(WireErrorPayload) + Send + Sync>,
) -> std::io::Result<Arc<FrameWriter>> {
    let PipeHandles {
        stdin,
        stdout,
        stderr,
    } = pipes;
    let writer = Arc::new(FrameWriter::new(max_frame_bytes, error_codes.clone()));

    let writer_for_thread = Arc::clone(&writer);
    let pending_for_writer = Arc::clone(&pending);
    let on_disc_writer = Arc::clone(&on_disconnect);
    let codes_for_writer = error_codes.clone();
    let _ = spawn_io_thread("cordis-worker-stdin", move || {
        let mut pipe = stdin;
        while let Some(bytes) = writer_for_thread.next_batch() {
            if let Err(e) = pipe.write_all(&bytes).and_then(|_| pipe.flush()) {
                writer_for_thread.mark_broken();
                let err = WireErrorPayload::disconnected(
                    &codes_for_writer,
                    format!("failed writing frame to worker stdin: {e}"),
                );
                pending_for_writer.fail_all(err.clone());
                on_disc_writer(err);
                break;
            }
        }
        drop(pipe);
    })?;

    let tail_clone = Arc::clone(&stderr_tail);
    if let Err(e) = spawn_io_thread("cordis-worker-stderr", move || {
        let mut reader = stderr;
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => tail_clone.push(&buf[..n]),
            }
        }
    }) {
        writer.close_immediate();
        return Err(e);
    }

    if let Err(e) = spawn_io_thread("cordis-worker-stdout", move || {
        let mut reader = BufReader::new(stdout);
        let mut saw_hello = false;
        let disconnect_err = loop {
            match read_bounded_line(&mut reader, max_frame_bytes) {
                Ok(BoundedLine::Eof) | Ok(BoundedLine::TruncatedEof(_)) => {
                    let diag = stderr_tail.snapshot_lossy();
                    let msg = if diag.is_empty() {
                        "worker process disconnected (stdout EOF)".to_string()
                    } else {
                        format!("worker process disconnected (stdout EOF); stderr: {diag}")
                    };
                    break if saw_hello {
                        WireErrorPayload::disconnected(&error_codes, msg)
                    } else {
                        WireErrorPayload::unavailable(&error_codes, msg)
                    };
                }
                Ok(BoundedLine::TooLong(sz)) => {
                    break if saw_hello {
                        WireErrorPayload::protocol_unknown(
                            &error_codes,
                            format!(
                                "worker emitted oversized frame ({sz} bytes > limit {max_frame_bytes})"
                            ),
                        )
                    } else {
                        WireErrorPayload::protocol_not_executed(
                            &error_codes,
                            format!(
                                "worker emitted oversized hello frame ({sz} bytes > limit {max_frame_bytes})"
                            ),
                        )
                    };
                }
                Err(e) => {
                    let msg = format!("failed reading worker stdout: {e}");
                    break if saw_hello {
                        WireErrorPayload::disconnected(&error_codes, msg)
                    } else {
                        WireErrorPayload::unavailable(&error_codes, msg)
                    };
                }
                Ok(BoundedLine::Line(raw)) => {
                    if raw.is_empty() {
                        continue;
                    }
                    let frame: WorkerToHost = match serde_json::from_slice(&raw) {
                        Ok(f) => f,
                        Err(e) => {
                            break if saw_hello {
                                WireErrorPayload::protocol_unknown(
                                    &error_codes,
                                    format!("worker emitted invalid JSON frame: {e}"),
                                )
                            } else {
                                WireErrorPayload::protocol_not_executed(
                                    &error_codes,
                                    format!("worker emitted invalid JSON hello frame: {e}"),
                                )
                            };
                        }
                    };
                    match frame {
                        WorkerToHost::Hello {
                            proto,
                            worker_version,
                            pid,
                            capabilities,
                        } => {
                            if saw_hello {
                                break WireErrorPayload::protocol_unknown(
                                    &error_codes,
                                    "worker emitted duplicate hello frame",
                                );
                            }
                            saw_hello = true;
                            let _ = pending.complete_hello(WorkerHello {
                                proto,
                                worker_version,
                                pid,
                                capabilities,
                            });
                        }
                        WorkerToHost::Res { id, ok, err } => {
                            if !saw_hello {
                                break WireErrorPayload::protocol_not_executed(
                                    &error_codes,
                                    "worker emitted res frame before hello handshake",
                                );
                            }
                            match (ok, err) {
                                (Some(val), None) => pending.complete_request(id, Ok(val)),
                                (None, Some(e)) => pending.complete_request(id, Err(e)),
                                _ => {
                                    break WireErrorPayload::protocol_unknown(
                                        &error_codes,
                                        format!("worker emitted malformed res frame for id={id}"),
                                    );
                                }
                            }
                        }
                        WorkerToHost::Pong { seq } => {
                            pending.complete_pong(seq);
                        }
                    }
                }
            }
        };

        pending.fail_all(disconnect_err.clone());
        on_disconnect(disconnect_err);
    }) {
        writer.close_immediate();
        return Err(e);
    }

    Ok(writer)
}

#[cfg(test)]
mod tests {
    use super::FrameWriter;
    use crate::remote::wire::{HostToWorker, WireErrorCodes, DEFAULT_MAX_FRAME_BYTES};
    use serde_json::json;

    #[test]
    fn frame_writer_cancel_excises_unsent_req_causally() {
        let writer = FrameWriter::new(DEFAULT_MAX_FRAME_BYTES, WireErrorCodes::default());
        writer
            .send_frame(&HostToWorker::Req {
                id: 7,
                method: "execute".to_string(),
                args: json!({}),
                deadline_ms: None,
                correlation_id: None,
                caller: None,
            })
            .unwrap();
        writer
            .send_frame(&HostToWorker::Cancel {
                id: 7,
                reason: "host_cancel".to_string(),
            })
            .unwrap();
        writer.close_after_control();
        assert!(
            writer.next_batch().is_none(),
            "unsent Req(7) and Cancel(7) must both be excised cleanly"
        );
    }
}
