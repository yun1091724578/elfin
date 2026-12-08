#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Out-of-process T3 `tools@1` worker binary speaking `tools-wire/1` (NDJSON over stdin/stdout).
//!
//! Delegates every RPC directly to the exact same `ToolsContract` implementation used in-process
//! (`ToolsContractService::adapter`), while preserving `tools-wire/1` wire compatibility:
//! - advertises `"stream"` and `"max_frame_bytes=<N>"` in `Hello.capabilities`;
//! - keeps the `tools-wire/1` streaming alias `req_stream(method="execute") -> execute_stream`;
//! - preserves structured `tools.bad_request / business / not_executed / never` for malformed
//!   requests and unknown methods;
//! - grants a bounded cooperative cancel-drain window on streaming calls so `ToolsService` can
//!   terminate subprocess trees, collect partial stdout/stderr summaries, and return the exact
//!   T1 domain cancel `ErrorPayload`.

use cordis::core::{CallContext, CallerIdentity, ErrorPayload, ExternService, StreamSink};
use cordis_process::async_worker::{
    run_async_stdio_worker_with_config, AsyncStreamSender, AsyncWorkerConfig, AsyncWorkerHandler,
    WorkerCancelToken,
};
use cordis_process::wire::{
    WireErrorPayload, CAPABILITY_STREAM, DEFAULT_MAX_FRAME_BYTES, MAX_ALLOWED_FRAME_BYTES,
};
use cordis_process::worker::WorkerRequest;
use elfin_contracts::{ToolsContract, ToolsContractService};
use elfin_tools::{
    tools_wire_error_codes, ToolExecutionOutput, ToolExecutionRequest, ToolSpec, ToolsError,
    ToolsPluginConfig, ToolsService, WIRE_PROTOCOL_VERSION,
};
use serde_json::Value;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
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
    #[allow(clippy::result_large_err)] // Cordis contract errors intentionally retain full payloads.
    fn get_service(&self) -> Result<Arc<ToolsService>, ErrorPayload> {
        self.service
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| {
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
        let mut slot = self.service.write().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = slot.as_ref() {
            existing.apply_config(parsed).map_err(config_error)?;
        } else {
            let created = ToolsService::new(parsed).map_err(config_error)?;
            *slot = Some(Arc::new(created));
        }
        Ok(())
    }
}

#[cordis::service_impl]
impl ToolsContract for WorkerToolsService {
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

struct ToolsWireWorkerAdapter {
    service: Arc<WorkerToolsService>,
    adapter: Arc<dyn ExternService>,
    max_frame_bytes: usize,
}

impl ToolsWireWorkerAdapter {
    fn new(service: Arc<WorkerToolsService>, max_frame_bytes: usize) -> Self {
        let contract: Arc<dyn ToolsContract> = service.clone();
        let adapter = ToolsContractService::adapter(contract);
        Self {
            service,
            adapter,
            max_frame_bytes,
        }
    }

    #[cfg(test)]
    fn with_test_adapter(adapter: Arc<dyn ExternService>, max_frame_bytes: usize) -> Self {
        Self {
            service: Arc::new(WorkerToolsService::default()),
            adapter,
            max_frame_bytes,
        }
    }

    fn build_call_context(
        req: &WorkerRequest,
        cancel: &WorkerCancelToken,
    ) -> (CallContext, cordis_process::async_worker::CoreCancelBridge) {
        let bridge = cancel.bridge_core_cancel();
        let mut ctx = CallContext::detached(None)
            .with_cancel(bridge.token().clone())
            .with_span_ids(req.call_id.unwrap_or(0), req.parent_call_id.unwrap_or(0));
        if let Some(cid) = req.correlation_id.as_deref() {
            ctx = ctx.with_correlation_id(cid);
        }
        if let Some(ms) = req.deadline_ms {
            ctx = ctx.with_deadline_ms(ms);
        }
        if let Some(caller) = req.caller.as_ref() {
            ctx = ctx.with_caller(CallerIdentity {
                fiber_uid: caller.fiber_uid,
                plugin: caller.plugin.clone(),
                row_label: caller.row_label.clone(),
                is_root: caller.is_root,
            });
        }
        (ctx, bridge)
    }

    fn map_core_error(
        err: &(dyn std::error::Error + 'static),
        cancel: &WorkerCancelToken,
    ) -> WireErrorPayload {
        let payload = cordis::core::to_error_payload(err);
        if !payload.code.is_empty() && payload.code != "unknown" {
            return WireErrorPayload::from(payload);
        }
        if cancel.is_cancelled() {
            return WireErrorPayload::host_cancel("unknown", payload.error);
        }
        WireErrorPayload::new(
            "tools.bad_request",
            "business",
            "not_executed",
            "never",
            payload.error,
        )
    }
}

impl AsyncWorkerHandler for ToolsWireWorkerAdapter {
    fn capabilities(&self) -> Vec<String> {
        let mut caps = self.adapter.methods();
        caps.push(CAPABILITY_STREAM.to_string());
        caps.push(format!("max_frame_bytes={}", self.max_frame_bytes));
        caps
    }

    fn on_configure(
        &self,
        raw_cfg: Value,
    ) -> Pin<Box<dyn Future<Output = Result<(), WireErrorPayload>> + Send + '_>> {
        Box::pin(async move { self.service.configure(raw_cfg) })
    }

    fn handle(
        &self,
        req: WorkerRequest,
        cancel: WorkerCancelToken,
    ) -> Pin<Box<dyn Future<Output = Result<Value, WireErrorPayload>> + Send + '_>> {
        Box::pin(async move {
            let (call_ctx, _bridge) = Self::build_call_context(&req, &cancel);
            self.adapter
                .call(call_ctx, req.method, req.args)
                .await
                .map_err(|err| Self::map_core_error(err.as_ref(), &cancel))
        })
    }

    fn handle_stream(
        &self,
        req: WorkerRequest,
        cancel: WorkerCancelToken,
        sender: AsyncStreamSender,
    ) -> Pin<Box<dyn Future<Output = Result<(), WireErrorPayload>> + Send + '_>> {
        Box::pin(async move {
            fn checked_deadline_after(dur: Duration) -> Option<tokio::time::Instant> {
                tokio::time::Instant::now().checked_add(dur)
            }

            async fn poll_before_deadline<F: Future>(
                deadline: Option<tokio::time::Instant>,
                fut: F,
            ) -> Result<F::Output, ()> {
                let Some(deadline) = deadline else {
                    return Ok(fut.await);
                };
                if tokio::time::Instant::now() >= deadline {
                    return Err(());
                }
                tokio::pin!(fut);
                tokio::select! {
                    biased;
                    _ = tokio::time::sleep_until(deadline) => Err(()),
                    out = &mut fut => Ok(out),
                }
            }

            let req_deadline = req
                .deadline_ms
                .and_then(|ms| checked_deadline_after(Duration::from_millis(ms)));
            let compute_cancel_deadline = || {
                [checked_deadline_after(STREAM_CANCEL_GRACE), req_deadline]
                    .into_iter()
                    .flatten()
                    .min()
            };

            let (call_ctx, bridge) = Self::build_call_context(&req, &cancel);
            let core_cancel = bridge.token().clone();
            // Preserve `tools-wire/1` streaming alias: `req_stream("execute")` streams
            // `ToolStreamFrame::{Delta, Final}` via `execute_stream`.
            let method = if req.method == "execute" {
                "execute_stream".to_string()
            } else {
                req.method
            };
            let window = self.adapter.stream_window().max(1);
            let (sink, mut stream) = StreamSink::new(window);
            let adapter = Arc::clone(&self.adapter);
            let args = req.args;
            let prod_cancel = cancel.clone();

            let prod_fut = async move {
                let res = adapter
                    .call_stream(call_ctx, method, args, sink.clone())
                    .await;
                if let Err(err) = res {
                    let wire = Self::map_core_error(err.as_ref(), &prod_cancel);
                    sink.fail_after_drain_payload(wire.clone().into());
                    return Err(wire);
                }
                sink.close();
                Ok(())
            };

            tokio::pin!(prod_fut);
            let mut prod_done = false;
            let mut prod_res: Result<(), WireErrorPayload> = Ok(());
            let mut cancel_observed = false;
            let mut cancel_deadline: Option<tokio::time::Instant> = None;
            let cons_res = {
                let cons_fut = async {
                    loop {
                        let next = if cancel_observed {
                            match poll_before_deadline(cancel_deadline, stream.next()).await {
                                Ok(item) => item,
                                Err(()) => {
                                    return Err(WireErrorPayload::host_cancel(
                                        "unknown",
                                        "worker stream cancelled",
                                    ));
                                }
                            }
                        } else {
                            tokio::select! {
                                biased;
                                _ = cancel.cancelled() => {
                                    // Grant a bounded cooperative cancel-drain window (capped by
                                    // `req.deadline_ms`) so `ToolsService` kills child processes,
                                    // collects partial stdout/stderr summaries, and delivers its
                                    // exact T1 domain cancel `ErrorPayload`.
                                    cancel_observed = true;
                                    core_cancel.cancel();
                                    cancel_deadline = compute_cancel_deadline();
                                    continue;
                                }
                                item = stream.next() => item,
                            }
                        };
                        match next {
                            Ok(Some(chunk)) => {
                                if cancel_observed {
                                    match poll_before_deadline(
                                        cancel_deadline,
                                        sender.try_send_draining(chunk),
                                    )
                                    .await
                                    {
                                        Ok(Ok(true)) => {}
                                        Ok(Ok(false)) => {
                                            tokio::task::yield_now().await;
                                        }
                                        Ok(Err(err)) => return Err(err),
                                        Err(()) => {
                                            return Err(WireErrorPayload::host_cancel(
                                                "unknown",
                                                "worker stream cancelled",
                                            ));
                                        }
                                    }
                                    continue;
                                }
                                if let Err(err) = sender.send(chunk.clone()).await {
                                    if cancel.is_cancelled() {
                                        cancel_observed = true;
                                        core_cancel.cancel();
                                        cancel_deadline = compute_cancel_deadline();
                                        match poll_before_deadline(
                                            cancel_deadline,
                                            sender.try_send_draining(chunk),
                                        )
                                        .await
                                        {
                                            Ok(Ok(true)) => {}
                                            Ok(Ok(false)) => {
                                                tokio::task::yield_now().await;
                                            }
                                            Ok(Err(drain_err)) => return Err(drain_err),
                                            Err(()) => {
                                                return Err(WireErrorPayload::host_cancel(
                                                    "unknown",
                                                    "worker stream cancelled",
                                                ));
                                            }
                                        }
                                        continue;
                                    }
                                    return Err(err);
                                }
                            }
                            Err(err) => {
                                return Err(Self::map_core_error(err.as_ref(), &cancel));
                            }
                            Ok(None) => return Ok(()),
                        }
                    }
                };
                tokio::pin!(cons_fut);
                loop {
                    tokio::select! {
                        biased;
                        res = &mut cons_fut => break res,
                        res = &mut prod_fut, if !prod_done => {
                            prod_done = true;
                            prod_res = res;
                        }
                    }
                }
            };
            if !prod_done {
                core_cancel.cancel();
                let mut join_deadline =
                    cancel_deadline.or_else(|| checked_deadline_after(Duration::from_millis(250)));
                let join_outcome = loop {
                    if cancel_observed {
                        break poll_before_deadline(join_deadline, &mut prod_fut).await;
                    }
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => {
                            cancel_observed = true;
                            cancel_deadline = compute_cancel_deadline();
                            join_deadline = [join_deadline, cancel_deadline]
                                .into_iter()
                                .flatten()
                                .min();
                        }
                        res = poll_before_deadline(join_deadline, &mut prod_fut) => {
                            break res;
                        }
                    }
                };
                match join_outcome {
                    Ok(res) => prod_res = res,
                    Err(()) if cons_res.is_ok() => {
                        drop(bridge);
                        return Err(WireErrorPayload::host_cancel(
                            "unknown",
                            "worker stream cancelled",
                        ));
                    }
                    Err(()) => {}
                }
            }
            drop(bridge);
            finalize_stream_outcome(cons_res, prod_res, cancel_observed, &cancel)
        })
    }
}

fn finalize_stream_outcome(
    cons_res: Result<(), WireErrorPayload>,
    prod_res: Result<(), WireErrorPayload>,
    cancel_observed: bool,
    cancel: &WorkerCancelToken,
) -> Result<(), WireErrorPayload> {
    cons_res?;
    prod_res?;
    if cancel_observed || cancel.is_cancelled() {
        return Err(WireErrorPayload::host_cancel(
            "unknown",
            "worker stream cancelled",
        ));
    }
    Ok(())
}

fn main() {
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
        eprintln!("[cordis-tools-worker] exiting after worker io/shutdown error: {err}");
        std::process::exit(1);
    }
}

async fn worker_main() -> std::io::Result<()> {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default_hook(info);
        eprintln!("[cordis-tools-worker] fatal panic in worker process; aborting fault domain");
        std::process::abort();
    }));

    let max_frame_bytes = parse_max_frame_bytes();
    let service = Arc::new(WorkerToolsService::default());
    let adapter = ToolsWireWorkerAdapter::new(service, max_frame_bytes);
    let cfg = AsyncWorkerConfig {
        protocol_version: WIRE_PROTOCOL_VERSION.to_string(),
        worker_version: env!("CARGO_PKG_VERSION").to_string(),
        max_frame_bytes,
        error_codes: tools_wire_error_codes(),
        ..AsyncWorkerConfig::default()
    };
    run_async_stdio_worker_with_config(adapter, cfg).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finalize_stream_outcome_never_returns_ok_eof_when_token_is_cancelled() {
        let cancel = WorkerCancelToken::new();
        cancel.cancel();

        // Even if `cancel_observed` stayed `false` (e.g. producer join won a race right as
        // Cancel became ready), authoritative `cancel.is_cancelled()` must prevent clean EOF.
        let err = finalize_stream_outcome(Ok(()), Ok(()), false, &cancel)
            .expect_err("cancelled token must not settle as Ok EOF");
        assert_eq!(err.code, "host_cancel");
        assert_eq!(err.category, "cancel");
        assert_eq!(err.certainty, "unknown");
    }

    #[test]
    fn finalize_stream_outcome_preserves_domain_error_over_generic_host_cancel() {
        let cancel = WorkerCancelToken::new();
        cancel.cancel();

        let domain = WireErrorPayload::new(
            "tools.cancelled",
            "cancel",
            "unknown",
            "never",
            "partial stdout captured",
        );
        let err = finalize_stream_outcome(Ok(()), Err(domain.clone()), true, &cancel)
            .expect_err("domain error must propagate");
        assert_eq!(err.code, "tools.cancelled");
        assert_eq!(err.message, domain.message);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn real_wire_loop_covers_short_deadline_and_pre_post_eof_cancel_matrix() {
        use cordis_process::async_worker::run_async_stdio_worker_io;
        use cordis_process::wire::{HostToWorker, WorkerToHost};
        use std::io::{self, BufReader, Read, Write};
        use std::sync::mpsc;
        use tokio::sync::Notify;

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

        struct ControllableProducer {
            pre_eof_entered: Arc<Notify>,
            post_eof_entered: Arc<Notify>,
            post_eof_release: Arc<Notify>,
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
            ) -> cordis::core::BoxFuture<cordis::core::Result<Value>> {
                Box::pin(async { Ok(Value::Null) })
            }
            fn call_stream(
                &self,
                ctx: CallContext,
                method: String,
                _args: Value,
                sink: StreamSink,
            ) -> cordis::core::BoxFuture<cordis::core::Result<()>> {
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
                            pre_eof.notify_waiters();
                            ctx.cancel().cancelled().await;
                            Err(Box::new(
                                ErrorPayload::new("domain cancel before eof")
                                    .with_code("tools.cancelled")
                                    .with_category("cancel")
                                    .with_certainty("unknown")
                                    .with_retry("never"),
                            ) as cordis::core::Error)
                        }
                        "post_eof_cancel" => {
                            // Close sink first so consumer observes Ok(None) (EOF), then wait on
                            // `post_release` inside the `!prod_done` post-EOF join window while
                            // Cancel arrives, and finally return `Ok(())`.
                            sink.close();
                            post_eof.notify_waiters();
                            post_release.notified().await;
                            Ok(())
                        }
                        other => Err(format!("unknown method {other}").into()),
                    }
                })
            }
        }

        let pre_eof_entered = Arc::new(Notify::new());
        let post_eof_entered = Arc::new(Notify::new());
        let post_eof_release = Arc::new(Notify::new());
        let adapter = ToolsWireWorkerAdapter::with_test_adapter(
            Arc::new(ControllableProducer {
                pre_eof_entered: Arc::clone(&pre_eof_entered),
                post_eof_entered: Arc::clone(&post_eof_entered),
                post_eof_release: Arc::clone(&post_eof_release),
            }),
            DEFAULT_MAX_FRAME_BYTES,
        );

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
        let pre_wait = pre_eof_entered.notified();
        tokio::pin!(pre_wait);
        pre_wait.as_mut().enable();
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
        tokio::time::timeout(Duration::from_secs(2), pre_wait)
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
        let post_wait = post_eof_entered.notified();
        tokio::pin!(post_wait);
        post_wait.as_mut().enable();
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
        tokio::time::timeout(Duration::from_secs(2), post_wait)
            .await
            .expect("post-EOF producer must close sink and enter join window");
        tokio::time::sleep(Duration::from_millis(15)).await;
        send(&HostToWorker::Cancel {
            id: 103,
            reason: "host_cancel".into(),
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        post_eof_release.notify_waiters();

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
}
