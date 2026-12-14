//! Shared fiber-scoped, bounded, tracked blocking-I/O JSONL batch writer.
//!
//! Strictly Tier-0 within `elfin-host` (zero intra-crate dependencies). Never performs synchronous
//! directory creation or file opens on async Tokio worker threads: the destination file is opened
//! lazily inside [`corin::core::run_tracked_blocking_io`] on the first batch write and flushed
//! cleanly when closed or when the owning [`corin::core::Fiber`] shuts down.

use corin::core::sync::Mutex as SyncMutex;
use corin::core::{run_tracked_blocking_io, CancelToken, Fiber, SpawnScopedError};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

const MAX_BATCH_LINES: usize = 128;

#[derive(Default)]
struct WriterCounters {
    written: AtomicU64,
    dropped: AtomicU64,
    write_errors: AtomicU64,
}

/// Non-blocking, bounded JSONL line writer backed by a Corin [`Fiber`]-scoped drain task and
/// [`run_tracked_blocking_io`].
///
/// Suitable for `TraceSink` and audit log recording on Tokio worker threads without inline disk
/// I/O or blocking drops.
pub struct JsonlBatchWriter {
    tx: SyncMutex<Option<tokio::sync::mpsc::Sender<String>>>,
    counters: Arc<WriterCounters>,
}

impl JsonlBatchWriter {
    /// Spawn a bounded JSONL batch writer on `fiber`, opening `path` lazily off the Tokio executor
    /// via `elfin_fs::create_private_dir_all` + `elfin_fs::open_private_append`.
    ///
    /// If `fiber` cannot accept scoped tasks (for example, it is already disposed), the returned
    /// handle starts in the closed state (`try_send_line` returns `false` and increments
    /// `dropped_count`). Use [`Self::try_spawn`] to observe spawn errors explicitly.
    pub fn spawn(fiber: &Arc<Fiber>, path: PathBuf, capacity: usize) -> Self {
        match Self::try_spawn(fiber, path, capacity) {
            Ok(writer) => writer,
            Err(_) => Self {
                tx: SyncMutex::new(None),
                counters: Arc::new(WriterCounters::default()),
            },
        }
    }

    /// Fallible variant of [`Self::spawn`] returning [`SpawnScopedError`] if `fiber` is inactive
    /// or no Tokio runtime is active.
    pub fn try_spawn(
        fiber: &Arc<Fiber>,
        path: PathBuf,
        capacity: usize,
    ) -> Result<Self, SpawnScopedError> {
        let (tx, rx) = tokio::sync::mpsc::channel::<String>(capacity.max(1));
        let counters = Arc::new(WriterCounters::default());
        let counters_task = Arc::clone(&counters);

        fiber.spawn_scoped(move |cancel| async move {
            drain_jsonl_loop(rx, path, cancel, counters_task).await;
        })?;

        Ok(Self {
            tx: SyncMutex::new(Some(tx)),
            counters,
        })
    }

    /// Enqueue a single JSONL line (without trailing newline) without blocking.
    ///
    /// Returns `true` if queued, or `false` if the bounded channel is full or closed (incrementing
    /// [`Self::dropped_count`]).
    pub fn try_send_line(&self, line: String) -> bool {
        let guard = self.tx.lock();
        if let Some(tx) = guard.as_ref() {
            if tx.try_send(line).is_ok() {
                return true;
            }
        }
        self.counters.dropped.fetch_add(1, Ordering::Relaxed);
        false
    }

    /// Close the sender channel so the background drain task flushes all remaining queued lines
    /// and exits cleanly.
    pub fn close(&self) {
        let _ = self.tx.lock().take();
    }

    /// Number of lines dropped due to channel saturation or writes after close.
    pub fn dropped_count(&self) -> u64 {
        self.counters.dropped.load(Ordering::Relaxed)
    }

    /// Number of lines written successfully to disk.
    pub fn written_count(&self) -> u64 {
        self.counters.written.load(Ordering::Relaxed)
    }

    /// Number of I/O errors encountered while opening, writing, or flushing the JSONL file.
    pub fn write_error_count(&self) -> u64 {
        self.counters.write_errors.load(Ordering::Relaxed)
    }
}

async fn drain_jsonl_loop(
    mut rx: tokio::sync::mpsc::Receiver<String>,
    path: PathBuf,
    cancel: CancelToken,
    counters: Arc<WriterCounters>,
) {
    let mut file_writer: Option<BufWriter<std::fs::File>> = None;

    loop {
        let first = tokio::select! {
            biased;
            msg = rx.recv() => match msg {
                Some(line) => line,
                None => break,
            },
            _ = cancel.cancelled() => {
                rx.close();
                let mut tail = Vec::new();
                while let Ok(line) = rx.try_recv() {
                    tail.push(line);
                }
                if !tail.is_empty() {
                    let _ = flush_batch_tracked(file_writer, &path, tail, &counters).await;
                }
                break;
            }
        };

        let mut batch = Vec::with_capacity(32);
        batch.push(first);
        while batch.len() < MAX_BATCH_LINES {
            match rx.try_recv() {
                Ok(line) => batch.push(line),
                Err(_) => break,
            }
        }
        file_writer = flush_batch_tracked(file_writer, &path, batch, &counters).await;
    }
}

async fn flush_batch_tracked(
    writer: Option<BufWriter<std::fs::File>>,
    path: &Path,
    batch: Vec<String>,
    counters: &Arc<WriterCounters>,
) -> Option<BufWriter<std::fs::File>> {
    let path_owned = path.to_path_buf();
    let counters_io = Arc::clone(counters);
    let batch_len = batch.len() as u64;
    match run_tracked_blocking_io(CancelToken::new(), move |_| {
        write_batch_sync(writer, &path_owned, batch, &counters_io)
    })
    .await
    {
        Ok(next_writer) => next_writer,
        Err(_) => {
            counters
                .write_errors
                .fetch_add(batch_len.max(1), Ordering::Relaxed);
            None
        }
    }
}

fn write_batch_sync(
    mut writer: Option<BufWriter<std::fs::File>>,
    path: &Path,
    batch: Vec<String>,
    counters: &WriterCounters,
) -> Option<BufWriter<std::fs::File>> {
    if writer.is_none() {
        if let Some(parent) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            if elfin_fs::create_private_dir_all(parent).is_err() {
                counters
                    .write_errors
                    .fetch_add(batch.len() as u64, Ordering::Relaxed);
                return None;
            }
        }
        match elfin_fs::open_private_append(path) {
            Ok(file) => writer = Some(BufWriter::new(file)),
            Err(_) => {
                counters
                    .write_errors
                    .fetch_add(batch.len() as u64, Ordering::Relaxed);
                return None;
            }
        }
    }

    let mut buf = writer?;

    let mut ok_count = 0u64;
    let mut err_count = 0u64;
    for line in batch {
        if writeln!(buf, "{line}").is_ok() {
            ok_count += 1;
        } else {
            err_count += 1;
        }
    }
    if buf.flush().is_err() {
        err_count += 1;
    }
    if ok_count > 0 {
        counters.written.fetch_add(ok_count, Ordering::Relaxed);
    }
    if err_count > 0 {
        counters
            .write_errors
            .fetch_add(err_count, Ordering::Relaxed);
    }
    Some(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use corin::core::App;

    #[tokio::test]
    async fn jsonl_batch_writer_flushes_lazily_on_app_close_and_tracks_drops() {
        let dir =
            std::env::temp_dir().join(format!("elfin_host_jsonl_writer_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("nested").join("events.jsonl");

        let app = App::new();
        let writer = JsonlBatchWriter::spawn(&app.root_fiber(), path.clone(), 16);
        assert!(writer.try_send_line(r#"{"seq":1}"#.to_string()));
        assert!(writer.try_send_line(r#"{"seq":2}"#.to_string()));
        assert_eq!(writer.dropped_count(), 0);

        // Close via App teardown (drains queued lines through run_tracked_blocking_io).
        app.close().await;

        let raw = std::fs::read_to_string(&path).expect("jsonl file flushed on close");
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines, vec![r#"{"seq":1}"#, r#"{"seq":2}"#]);
        assert_eq!(writer.written_count(), 2);
        assert_eq!(writer.write_error_count(), 0);

        // Sending after fiber close fails cleanly without blocking and increments dropped_count.
        assert!(!writer.try_send_line(r#"{"seq":3}"#.to_string()));
        assert_eq!(writer.dropped_count(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
