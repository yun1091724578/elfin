#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Out-of-process T3 `tools@1` worker binary speaking `tools-wire/1` (NDJSON over stdin/stdout).
//!
//! Delegates wire framing, `Ping`/`Pong` priority lane, concurrency limits, `StreamCredit`
//! backpressure, per-request `CancelToken` propagation, and `Shutdown` draining to
//! `cordis_process::async_worker::run_async_stdio_worker_with_config`.

use cordis::core::{CallContext, CallerIdentity, ExternService, StreamSink};
use cordis_process::async_worker::{
    run_async_stdio_worker_with_config, AsyncStreamSender, AsyncWorkerConfig, AsyncWorkerHandler,
    WorkerCancelToken,
};
use cordis_process::wire::{
    WireErrorCodes, WireErrorPayload, CAPABILITY_STREAM, DEFAULT_MAX_FRAME_BYTES,
    MAX_ALLOWED_FRAME_BYTES,
};
use cordis_process::worker::WorkerRequest;
use elfin_tools::{
    tools_wire_error_codes, ToolExecutionRequest, ToolsPluginConfig, ToolsService,
    WIRE_PROTOCOL_VERSION,
};
use serde_json::Value;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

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

struct ToolsWorkerHandler {
    service: RwLock<Option<Arc<ToolsService>>>,
    max_frame_bytes: usize,
    error_codes: WireErrorCodes,
}

impl ToolsWorkerHandler {
    fn get_service(&self) -> Result<Arc<ToolsService>, Box<WireErrorPayload>> {
        self.service
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| {
                Box::new(WireErrorPayload::unavailable(
                    &self.error_codes,
                    "tools worker not configured yet",
                ))
            })
    }
}

fn build_call_context(req: &WorkerRequest, cancel: cordis::core::CancelToken) -> CallContext {
    let mut ctx = CallContext::detached(None).with_cancel(cancel);
    if let Some(corr) = req.correlation_id.as_deref() {
        ctx = ctx.with_correlation_id(corr);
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
    ctx
}

fn cordis_err_to_wire(
    codes: &WireErrorCodes,
    err: &(dyn std::error::Error + 'static),
) -> WireErrorPayload {
    let payload = cordis::core::to_error_payload(err);
    if !payload.code.is_empty() && payload.code != "unknown" {
        return WireErrorPayload::from(&payload);
    }
    WireErrorPayload::protocol_unknown(codes, err.to_string())
}

impl AsyncWorkerHandler for ToolsWorkerHandler {
    fn capabilities(&self) -> Vec<String> {
        vec![
            CAPABILITY_STREAM.to_string(),
            format!("max_frame_bytes={}", self.max_frame_bytes),
        ]
    }

    fn on_configure(
        &self,
        raw_cfg: Value,
    ) -> Pin<Box<dyn Future<Output = Result<(), WireErrorPayload>> + Send + '_>> {
        Box::pin(async move {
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
                existing.apply_config(parsed).map_err(|e| {
                    WireErrorPayload::new(
                        e.code(),
                        "business",
                        "not_executed",
                        "never",
                        e.to_string(),
                    )
                })?;
            } else {
                let created = ToolsService::new(parsed).map_err(|e| {
                    WireErrorPayload::new(
                        e.code(),
                        "business",
                        "not_executed",
                        "never",
                        e.to_string(),
                    )
                })?;
                *slot = Some(Arc::new(created));
            }
            Ok(())
        })
    }

    fn handle(
        &self,
        req: WorkerRequest,
        cancel: WorkerCancelToken,
    ) -> Pin<Box<dyn Future<Output = Result<Value, WireErrorPayload>> + Send + '_>> {
        Box::pin(async move {
            let svc = self.get_service().map_err(|e| *e)?;
            let cancel_bridge = cancel.bridge_core_cancel();
            let core_cancel = cancel_bridge.token().clone();

            match req.method.as_str() {
                "list" => {
                    let specs = svc.list();
                    serde_json::to_value(&specs).map_err(|e| {
                        WireErrorPayload::protocol_unknown(
                            &self.error_codes,
                            format!("serialize tools list: {e}"),
                        )
                    })
                }
                "execute" => {
                    let mut exec_req: ToolExecutionRequest =
                        serde_json::from_value(req.args).map_err(|e| {
                            let caller_name =
                                req.caller.as_ref().map(|c| c.plugin.as_str()).unwrap_or("-");
                            let corr = req.correlation_id.as_deref().unwrap_or("-");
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
                    if exec_req.timeout_ms.is_none() {
                        exec_req.timeout_ms = req.deadline_ms;
                    }
                    let out = match svc.execute_checked(exec_req, core_cancel).await {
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
                        WireErrorPayload::protocol_unknown(
                            &self.error_codes,
                            format!("serialize tool output: {e}"),
                        )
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
        })
    }

    fn handle_stream(
        &self,
        req: WorkerRequest,
        cancel: WorkerCancelToken,
        sink: AsyncStreamSender,
    ) -> Pin<Box<dyn Future<Output = Result<(), WireErrorPayload>> + Send + '_>> {
        Box::pin(async move {
            let svc = self.get_service().map_err(|e| *e)?;
            let cancel_bridge = cancel.bridge_core_cancel();
            let core_cancel = cancel_bridge.token().clone();

            let effective_args = if req.method == "execute" {
                let mut exec_req: ToolExecutionRequest = serde_json::from_value(req.args.clone())
                    .map_err(|e| {
                    let caller_name = req
                        .caller
                        .as_ref()
                        .map(|c| c.plugin.as_str())
                        .unwrap_or("-");
                    let corr = req.correlation_id.as_deref().unwrap_or("-");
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
                if exec_req.timeout_ms.is_none() {
                    exec_req.timeout_ms = req.deadline_ms;
                }
                serde_json::to_value(&exec_req).map_err(|e| {
                    WireErrorPayload::protocol_unknown(
                        &self.error_codes,
                        format!("re-serialize tools@1::execute request: {e}"),
                    )
                })?
            } else {
                req.args.clone()
            };

            let call_ctx = build_call_context(&req, core_cancel);
            let (core_sink, mut rx_stream) = StreamSink::new(32);
            let prod_fut =
                ExternService::call_stream(&*svc, call_ctx, req.method, effective_args, core_sink);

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
                            if let Err(err) = sink.send(chunk).await {
                                stream_send_err = Some(err);
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(err) => {
                            stream_read_err =
                                Some(cordis_err_to_wire(&self.error_codes, err.as_ref()));
                            break;
                        }
                    }
                }
                drop(rx_stream);
            };

            let (prod_res, ()) = tokio::join!(prod_fut, cons_fut);
            if let Some(err) = stream_send_err.or(stream_read_err) {
                return Err(err);
            }
            if let Err(err) = prod_res {
                return Err(cordis_err_to_wire(&self.error_codes, err.as_ref()));
            }
            Ok(())
        })
    }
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
    let handler = ToolsWorkerHandler {
        service: RwLock::new(None),
        max_frame_bytes,
        error_codes: error_codes.clone(),
    };
    let cfg = AsyncWorkerConfig {
        protocol_version: WIRE_PROTOCOL_VERSION.to_string(),
        worker_version: env!("CARGO_PKG_VERSION").to_string(),
        max_frame_bytes,
        error_codes,
        ..AsyncWorkerConfig::default()
    };
    let _ = run_async_stdio_worker_with_config(handler, cfg).await;
}
