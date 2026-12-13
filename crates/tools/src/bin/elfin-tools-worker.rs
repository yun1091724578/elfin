#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Out-of-process T3 `tools@1` worker binary speaking `tools-wire/1` (NDJSON over stdin/stdout).
//!
//! Reuses `corin_process::async_worker::ExternServiceWorkerAdapter` directly for all T3
//! streaming, backpressure, cancellation-grace, and shutdown lifecycle mechanics, delegating
//! every RPC to the exact same `ToolsContract` implementation used in-process
//! (`ToolsContractService::adapter`). Only a thin `ToolsWireService` decorator remains to
//! preserve `tools-wire/1` protocol specifics:
//! - streaming alias `req_stream(method="execute") -> execute_stream`;
//! - structured `tools.bad_request / business / not_executed / never` for untyped adapter errors
//!   (malformed JSON requests and unknown methods).

use corin::core::sync::RwLock;
use corin::core::{CallContext, CancelToken, ErrorPayload, ExternService, StreamSink};
use corin_process::async_worker::{
    run_async_stdio_worker_with_config, AsyncWorkerConfig, ExternServiceWorkerAdapter,
};
use corin_process::wire::{WireErrorPayload, DEFAULT_MAX_FRAME_BYTES, MAX_ALLOWED_FRAME_BYTES};
use elfin_contracts::{ToolsContract, ToolsContractService};
use elfin_tools::{
    tools_wire_error_codes, ToolExecutionOutput, ToolExecutionRequest, ToolSpec, ToolsError,
    ToolsPluginConfig, ToolsService, WIRE_PROTOCOL_VERSION,
};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;

const STREAM_CANCEL_GRACE: Duration = Duration::from_secs(2);

fn parse_max_frame_bytes() -> usize {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--max-frame-bytes" {
            if let Some(val) = args.next() {
                if let Ok(n) = val.parse::<usize>() {
                    return n.clamp(1024, MAX_ALLOWED_FRAME_BYTES);
                }
            }
        } else if let Some(val) = arg.strip_prefix("--max-frame-bytes=") {
            if let Ok(n) = val.parse::<usize>() {
                return n.clamp(1024, MAX_ALLOWED_FRAME_BYTES);
            }
        }
    }
    DEFAULT_MAX_FRAME_BYTES
}

fn config_error(err: ToolsError) -> WireErrorPayload {
    WireErrorPayload::new(
        err.code(),
        "business",
        "not_executed",
        "never",
        err.to_string(),
    )
}

/// Holds the configured implementation behind a stable contract object for the worker adapter.
#[derive(Default)]
struct WorkerToolsService {
    service: RwLock<Option<Arc<ToolsService>>>,
}

impl WorkerToolsService {
    #[allow(clippy::result_large_err)] // Corin contract errors intentionally retain full payloads.
    fn get_service(&self) -> Result<Arc<ToolsService>, ErrorPayload> {
        self.service.read().clone().ok_or_else(|| {
            WireErrorPayload::unavailable(
                &tools_wire_error_codes(),
                "tools worker not configured yet",
            )
            .into()
        })
    }

    #[allow(clippy::result_large_err)] // The standard worker configure hook requires this payload.
    fn configure(&self, raw_cfg: Value) -> Result<(), WireErrorPayload> {
        let parsed: ToolsPluginConfig = serde_json::from_value(raw_cfg).map_err(|e| {
            WireErrorPayload::new(
                "tools.config",
                "business",
                "not_executed",
                "never",
                format!("invalid ToolsPluginConfig: {e}"),
            )
        })?;
        let mut slot = self.service.write();
        if let Some(existing) = slot.as_ref() {
            existing.apply_config(parsed).map_err(config_error)?;
        } else {
            let created = ToolsService::new(parsed).map_err(config_error)?;
            *slot = Some(Arc::new(created));
        }
        Ok(())
    }
}

#[corin::service_impl]
impl ToolsContract for WorkerToolsService {
    async fn release_session(
        &self,
        call_ctx: CallContext,
        session_id: String,
    ) -> std::result::Result<(), ErrorPayload> {
        let service = self.get_service()?;
        ToolsContract::release_session(service.as_ref(), call_ctx, session_id).await
    }

    async fn list(&self, call_ctx: CallContext) -> Result<Vec<ToolSpec>, ErrorPayload> {
        let service = self.get_service()?;
        ToolsContract::list(service.as_ref(), call_ctx).await
    }

    async fn execute(
        &self,
        call_ctx: CallContext,
        req: ToolExecutionRequest,
    ) -> Result<ToolExecutionOutput, ErrorPayload> {
        let service = self.get_service()?;
        ToolsContract::execute(service.as_ref(), call_ctx, req).await
    }

    async fn execute_stream(
        &self,
        call_ctx: CallContext,
        req: ToolExecutionRequest,
        sink: StreamSink,
    ) -> Result<(), ErrorPayload> {
        let service = self.get_service()?;
        ToolsContract::execute_stream(service.as_ref(), call_ctx, req, sink).await
    }
}

/// Thin `ExternService` decorator preserving `tools-wire/1` protocol quirks while letting
/// `corin_process::ExternServiceWorkerAdapter` own all T3 streaming and cancellation mechanics.
struct ToolsWireService {
    inner: Arc<dyn ExternService>,
}

impl ToolsWireService {
    fn new(inner: Arc<dyn ExternService>) -> Self {
        Self { inner }
    }

    fn normalize_error(err: corin::core::Error, cancelled: bool) -> corin::core::Error {
        let payload = corin::core::to_error_payload(err.as_ref());
        if (!payload.code.is_empty() && payload.code != "unknown") || cancelled {
            return err;
        }
        Box::new(
            ErrorPayload::new(payload.error)
                .with_code("tools.bad_request")
                .with_category("business")
                .with_certainty("not_executed")
                .with_retry("never"),
        )
    }
}

impl ExternService for ToolsWireService {
    fn service(&self) -> &str {
        self.inner.service()
    }

    fn version(&self) -> u32 {
        self.inner.version()
    }

    fn methods(&self) -> Vec<String> {
        self.inner.methods()
    }

    fn has_method(&self, method: &str) -> bool {
        self.inner.has_method(method)
    }

    fn stream_window(&self) -> usize {
        self.inner.stream_window()
    }

    fn is_async_stream(&self) -> bool {
        self.inner.is_async_stream()
    }

    fn is_method_stream(&self, method: &str) -> bool {
        let mapped = if method == "execute" {
            "execute_stream"
        } else {
            method
        };
        self.inner.is_method_stream(mapped)
    }

    fn trace_native_calls(&self) -> bool {
        self.inner.trace_native_calls()
    }

    fn track_in_flight_calls(&self) -> bool {
        self.inner.track_in_flight_calls()
    }

    fn variant_sha256(&self) -> Option<Arc<str>> {
        self.inner.variant_sha256()
    }

    fn call(
        &self,
        ctx: CallContext,
        method: String,
        args: Value,
    ) -> corin::core::BoxFuture<corin::core::Result<Value>> {
        let cancel = ctx.cancel().clone();
        let fut = self.inner.call(ctx, method, args);
        Box::pin(async move {
            fut.await
                .map_err(|err| Self::normalize_error(err, cancel.is_cancelled()))
        })
    }

    fn call_stream(
        &self,
        ctx: CallContext,
        method: String,
        args: Value,
        sink: StreamSink,
    ) -> corin::core::BoxFuture<corin::core::Result<()>> {
        let cancel = ctx.cancel().clone();
        // Preserve `tools-wire/1` streaming alias: `req_stream("execute")` streams
        // `ToolStreamFrame::{Delta, Final}` via `execute_stream`.
        let method = if method == "execute" {
            "execute_stream".to_string()
        } else {
            method
        };
        let fut = self.inner.call_stream(ctx, method, args, sink);
        Box::pin(async move {
            fut.await
                .map_err(|err| Self::normalize_error(err, cancel.is_cancelled()))
        })
    }
}

fn build_worker_adapter(service: Arc<WorkerToolsService>) -> ExternServiceWorkerAdapter {
    let contract: Arc<dyn ToolsContract> = service.clone();
    let wrapped = Arc::new(ToolsWireService::new(ToolsContractService::adapter(
        contract,
    )));
    ExternServiceWorkerAdapter::new(wrapped)
        .with_capability(elfin_tools::remote::SCOPE_CAPABILITY)
        .with_on_configure(move |raw_cfg| {
            let service = Arc::clone(&service);
            async move { service.configure(raw_cfg) }
        })
        .with_cancel_grace(STREAM_CANCEL_GRACE)
}

fn is_dangerous_loader_env(key: &str) -> bool {
    let bytes = key.as_bytes();
    (bytes.len() >= 3 && bytes[..3].eq_ignore_ascii_case(b"LD_"))
        || (bytes.len() >= 5 && bytes[..5].eq_ignore_ascii_case(b"DYLD_"))
}

/// Strip dangerous dynamic-loader/debugger environment variables (`LD_*`, `DYLD_*`) early in
/// single-threaded `main` before starting the Tokio runtime or spawning any child processes.
fn strip_dangerous_loader_env_vars() {
    let keys: Vec<std::ffi::OsString> = std::env::vars_os()
        .filter_map(|(k, _)| {
            let lossy = k.to_string_lossy();
            is_dangerous_loader_env(&lossy).then_some(k)
        })
        .collect();
    for key in keys {
        std::env::remove_var(key);
    }
}

fn main() {
    strip_dangerous_loader_env_vars();
    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    else {
        return;
    };
    let res = rt.block_on(worker_main());
    rt.shutdown_timeout(Duration::from_millis(250));
    if let Err(err) = res {
        eprintln!("[corin-tools-worker] exiting after worker io/shutdown error: {err}");
        std::process::exit(1);
    }
}

async fn worker_main() -> std::io::Result<()> {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default_hook(info);
        eprintln!("[corin-tools-worker] fatal panic in worker process; aborting fault domain");
        std::process::abort();
    }));

    let max_frame_bytes = parse_max_frame_bytes();
    let service = Arc::new(WorkerToolsService::default());
    let adapter = build_worker_adapter(Arc::clone(&service));
    let cfg = AsyncWorkerConfig {
        protocol_version: WIRE_PROTOCOL_VERSION.to_string(),
        worker_version: env!("CARGO_PKG_VERSION").to_string(),
        max_frame_bytes,
        error_codes: tools_wire_error_codes(),
        ..AsyncWorkerConfig::default()
    };
    // Structured concurrency (no detached spawn): the background-output supervisor is polled
    // alongside the worker loop and is dropped the moment the worker exits.
    tokio::select! {
        res = run_async_stdio_worker_with_config(adapter, cfg) => res,
        () = supervise_worker_background_output(service) => Ok(()),
    }
}

/// Enforce background-process output caps inside the T3 worker, independent of `proc_poll`.
async fn supervise_worker_background_output(service: Arc<WorkerToolsService>) {
    let svc = loop {
        if let Some(svc) = service.service.read().clone() {
            break svc;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    };
    ToolsService::supervise_background_output(Arc::downgrade(&svc), CancelToken::new()).await;
    std::future::pending::<()>().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn real_wire_loop_covers_short_deadline_and_pre_post_eof_cancel_matrix() {
        use corin_process::async_worker::run_async_stdio_worker_io;
        use corin_process::wire::{HostToWorker, WorkerToHost};
        use std::io::{self, BufReader, Read, Write};
        use std::sync::mpsc;

        struct PipeReader {
            rx: mpsc::Receiver<Vec<u8>>,
            buf: Vec<u8>,
            pos: usize,
        }
        impl Read for PipeReader {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                if self.pos >= self.buf.len() {
                    match self.rx.recv() {
                        Ok(chunk) => {
                            self.buf = chunk;
                            self.pos = 0;
                        }
                        Err(_) => return Ok(0),
                    }
                }
                let n = out.len().min(self.buf.len() - self.pos);
                out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }

        struct PipeWriter {
            tx: mpsc::Sender<Vec<u8>>,
        }
        impl Write for PipeWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.tx
                    .send(buf.to_vec())
                    .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "closed"))?;
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        struct Latch(tokio::sync::watch::Sender<bool>);
        impl Latch {
            fn new() -> Self {
                Self(tokio::sync::watch::channel(false).0)
            }
            fn open(&self) {
                let _ = self.0.send(true);
            }
            async fn wait(&self) {
                let mut rx = self.0.subscribe();
                let _ = rx.wait_for(|opened| *opened).await;
            }
        }

        struct ControllableProducer {
            pre_eof_entered: Arc<Latch>,
            post_eof_entered: Arc<Latch>,
            post_eof_release: Arc<Latch>,
        }
        impl ExternService for ControllableProducer {
            fn service(&self) -> &str {
                "tools"
            }
            fn version(&self) -> u32 {
                1
            }
            fn methods(&self) -> Vec<String> {
                vec![
                    "hang_deadline".into(),
                    "pre_eof_cancel".into(),
                    "post_eof_cancel".into(),
                ]
            }
            fn is_async_stream(&self) -> bool {
                true
            }
            fn call(
                &self,
                _ctx: CallContext,
                _method: String,
                _args: Value,
            ) -> corin::core::BoxFuture<corin::core::Result<Value>> {
                Box::pin(async { Ok(Value::Null) })
            }
            fn call_stream(
                &self,
                ctx: CallContext,
                method: String,
                _args: Value,
                sink: StreamSink,
            ) -> corin::core::BoxFuture<corin::core::Result<()>> {
                let pre_eof = Arc::clone(&self.pre_eof_entered);
                let post_eof = Arc::clone(&self.post_eof_entered);
                let post_release = Arc::clone(&self.post_eof_release);
                Box::pin(async move {
                    match method.as_str() {
                        "hang_deadline" => {
                            let _ = sink.send(serde_json::json!({"phase": "running"})).await;
                            std::future::pending::<()>().await;
                            Ok(())
                        }
                        "pre_eof_cancel" => {
                            let _ = sink.send(serde_json::json!({"phase": "partial"})).await;
                            pre_eof.open();
                            ctx.cancel().cancelled().await;
                            Err(Box::new(
                                ErrorPayload::new("domain cancel before eof")
                                    .with_code("tools.cancelled")
                                    .with_category("cancel")
                                    .with_certainty("unknown")
                                    .with_retry("never"),
                            ) as corin::core::Error)
                        }
                        "post_eof_cancel" => {
                            // Close sink first so consumer observes Ok(None) (EOF), then wait on
                            // `post_release` inside the `!prod_done` post-EOF join window while
                            // Cancel arrives, and finally return `Ok(())`.
                            sink.close();
                            post_eof.open();
                            post_release.wait().await;
                            Ok(())
                        }
                        other => Err(format!("unknown method {other}").into()),
                    }
                })
            }
        }

        let pre_eof_entered = Arc::new(Latch::new());
        let post_eof_entered = Arc::new(Latch::new());
        let post_eof_release = Arc::new(Latch::new());
        let adapter = ExternServiceWorkerAdapter::new(Arc::new(ToolsWireService::new(Arc::new(
            ControllableProducer {
                pre_eof_entered: Arc::clone(&pre_eof_entered),
                post_eof_entered: Arc::clone(&post_eof_entered),
                post_eof_release: Arc::clone(&post_eof_release),
            },
        ))))
        .with_cancel_grace(STREAM_CANCEL_GRACE);

        let (host_tx, worker_rx) = mpsc::channel::<Vec<u8>>();
        let (worker_tx, host_rx) = mpsc::channel::<Vec<u8>>();
        let send = |frame: &HostToWorker| {
            let mut line = serde_json::to_string(frame).unwrap();
            line.push('\n');
            host_tx.send(line.into_bytes()).unwrap();
        };
        let recv_until =
            |desc: &str, pred: &dyn Fn(&[WorkerToHost]) -> bool| -> Vec<WorkerToHost> {
                let deadline = std::time::Instant::now() + Duration::from_secs(3);
                let mut frames = Vec::new();
                while !pred(&frames) {
                    let rem = deadline
                        .checked_duration_since(std::time::Instant::now())
                        .unwrap_or_else(|| panic!("timed out waiting for {desc}: {frames:?}"));
                    if let Ok(bytes) = host_rx.recv_timeout(rem.min(Duration::from_millis(100))) {
                        let text = String::from_utf8(bytes).unwrap();
                        for line in text.lines() {
                            if !line.trim().is_empty() {
                                frames.push(serde_json::from_str(line).unwrap());
                            }
                        }
                    }
                }
                frames
            };

        let worker_task = tokio::spawn(async move {
            run_async_stdio_worker_io(
                BufReader::new(PipeReader {
                    rx: worker_rx,
                    buf: Vec::new(),
                    pos: 0,
                }),
                PipeWriter { tx: worker_tx },
                adapter,
                AsyncWorkerConfig::default(),
            )
            .await
        });

        let _hello = recv_until("Hello", &|f| {
            f.iter().any(|x| matches!(x, WorkerToHost::Hello { .. }))
        });

        // 1. Short deadline through real `run_with_deadline` -> unique StreamEnd(host.timeout).
        send(&HostToWorker::ReqStream {
            id: 101,
            method: "hang_deadline".into(),
            args: Value::Null,
            initial_credits: 4,
            deadline_ms: Some(50),
            correlation_id: None,
            caller: None,
            call_id: None,
            parent_call_id: None,
        });
        let f101 = recv_until("StreamEnd(101)", &|f| {
            f.iter()
                .any(|x| matches!(x, WorkerToHost::StreamEnd { id: 101, .. }))
        });
        let end_101: Vec<_> = f101
            .iter()
            .filter(|x| matches!(x, WorkerToHost::StreamEnd { id: 101, .. }))
            .collect();
        assert_eq!(end_101.len(), 1, "expected unique StreamEnd for id=101");
        assert!(
            matches!(
                end_101[0],
                WorkerToHost::StreamEnd { id: 101, err: Some(e) }
                    if e.code == "host.timeout" && e.category == "timeout"
            ),
            "expected host.timeout for id=101, got {:?}",
            end_101[0]
        );

        // 2. Pre-EOF cancel -> unique StreamEnd preserving domain `tools.cancelled`.
        send(&HostToWorker::ReqStream {
            id: 102,
            method: "pre_eof_cancel".into(),
            args: Value::Null,
            initial_credits: 4,
            deadline_ms: None,
            correlation_id: None,
            caller: None,
            call_id: None,
            parent_call_id: None,
        });
        tokio::time::timeout(Duration::from_secs(2), pre_eof_entered.wait())
            .await
            .expect("pre-EOF producer must start");
        send(&HostToWorker::Cancel {
            id: 102,
            reason: "host_cancel".into(),
        });
        let f102 = recv_until("StreamEnd(102)", &|f| {
            f.iter()
                .any(|x| matches!(x, WorkerToHost::StreamEnd { id: 102, .. }))
        });
        let end_102: Vec<_> = f102
            .iter()
            .filter(|x| matches!(x, WorkerToHost::StreamEnd { id: 102, .. }))
            .collect();
        assert_eq!(end_102.len(), 1, "expected unique StreamEnd for id=102");
        assert!(
            matches!(
                end_102[0],
                WorkerToHost::StreamEnd { id: 102, err: Some(e) }
                    if e.code == "tools.cancelled" && e.category == "cancel"
            ),
            "expected tools.cancelled for id=102, got {:?}",
            end_102[0]
        );

        // 3. Post-EOF cancel (Cancel arrives after sink.close() EOF while producer is still
        //    finishing and returns Ok(())) -> unique StreamEnd(host_cancel), NEVER clean EOF!
        send(&HostToWorker::ReqStream {
            id: 103,
            method: "post_eof_cancel".into(),
            args: Value::Null,
            initial_credits: 4,
            deadline_ms: None,
            correlation_id: None,
            caller: None,
            call_id: None,
            parent_call_id: None,
        });
        tokio::time::timeout(Duration::from_secs(2), post_eof_entered.wait())
            .await
            .expect("post-EOF producer must close sink and enter join window");
        tokio::time::sleep(Duration::from_millis(15)).await;
        send(&HostToWorker::Cancel {
            id: 103,
            reason: "host_cancel".into(),
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        post_eof_release.open();

        let f103 = recv_until("StreamEnd(103)", &|f| {
            f.iter()
                .any(|x| matches!(x, WorkerToHost::StreamEnd { id: 103, .. }))
        });
        let end_103: Vec<_> = f103
            .iter()
            .filter(|x| matches!(x, WorkerToHost::StreamEnd { id: 103, .. }))
            .collect();
        assert_eq!(end_103.len(), 1, "expected unique StreamEnd for id=103");
        assert!(
            matches!(
                end_103[0],
                WorkerToHost::StreamEnd { id: 103, err: Some(e) }
                    if e.code == "host_cancel" && e.category == "cancel"
            ),
            "post-EOF cancel must emit StreamEnd(host_cancel), never clean EOF: {:?}",
            end_103[0]
        );

        send(&HostToWorker::Shutdown { deadline_ms: 200 });
        tokio::time::timeout(Duration::from_secs(2), worker_task)
            .await
            .expect("worker shutdown must finish")
            .expect("worker task must not panic")
            .expect("worker io must exit cleanly");
    }

    #[test]
    fn strip_dangerous_loader_env_vars_removes_ld_and_dyld_only() {
        assert!(is_dangerous_loader_env("LD_PRELOAD"));
        assert!(is_dangerous_loader_env("LD_LIBRARY_PATH"));
        assert!(is_dangerous_loader_env("ld_audit"));
        assert!(is_dangerous_loader_env("DYLD_INSERT_LIBRARIES"));
        assert!(is_dangerous_loader_env("DYLD_LIBRARY_PATH"));
        assert!(!is_dangerous_loader_env("PATH"));
        assert!(!is_dangerous_loader_env("HOME"));
        assert!(!is_dangerous_loader_env("MY_LD_VAR"));

        let ld_key = "LD_ELFIN_TEST_PRELOAD_STRIP";
        let dyld_key = "DYLD_ELFIN_TEST_INSERT_STRIP";
        let safe_key = "ELFIN_TEST_SAFE_KEEP";
        std::env::set_var(ld_key, "/tmp/evil.so");
        std::env::set_var(dyld_key, "/tmp/evil.dylib");
        std::env::set_var(safe_key, "keep_me");

        strip_dangerous_loader_env_vars();

        assert!(std::env::var_os(ld_key).is_none());
        assert!(std::env::var_os(dyld_key).is_none());
        assert_eq!(std::env::var(safe_key).as_deref(), Ok("keep_me"));
        std::env::remove_var(safe_key);
    }
}
