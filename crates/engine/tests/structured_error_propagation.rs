use cordis::core::{
    to_error_payload, App, BoxFuture, CallContext, Config, Ctx, Dyn, ErrorPayload, ExternService,
    Plugin,
};
use elfin_contracts::EngineContractClient;
use elfin_engine::{EnginePlugin, SessionRequest};
use elfin_provider::{ProviderPlugin, TapeReplayTransport};
use serde_json::{json, Value};
use std::sync::Arc;

mod common;
use common::provider_cfg_oai;

struct CorruptSession;

impl ExternService for CorruptSession {
    fn service(&self) -> &str {
        "session"
    }

    fn version(&self) -> u32 {
        1
    }

    fn methods(&self) -> Vec<String> {
        vec!["load".to_string()]
    }

    fn call(&self, _: CallContext, _: String, _: Config) -> BoxFuture<cordis::core::Result<Value>> {
        Box::pin(async {
            Err(Box::new(
                ErrorPayload::new("journal has an invalid header")
                    .with_code("session.corrupt")
                    .with_category("business")
                    .with_certainty("not_executed")
                    .with_retry("never")
                    .with_detail(json!({
                        "path": "session.jsonl",
                        "reason": "invalid header"
                    })),
            ) as cordis::core::Error)
        })
    }
}

struct CorruptSessionPlugin;

impl Plugin for CorruptSessionPlugin {
    fn name(&self) -> &str {
        "corrupt-session"
    }

    fn provision(&self) -> Vec<String> {
        vec!["session@1".to_string()]
    }

    fn apply(&self, ctx: Ctx, _: Config) -> BoxFuture<cordis::core::Result<()>> {
        Box::pin(async move {
            let service = Arc::new(CorruptSession);
            ctx.provide(
                "session@1",
                Dyn::shared(Arc::clone(&service)).with_adapter(service),
            )?;
            Ok(())
        })
    }
}

#[tokio::test]
async fn engine_preserves_structured_session_error_across_rpc_hops() {
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(
            TapeReplayTransport::new(Vec::new()),
        ))),
        provider_cfg_oai(),
    )
    .await
    .expect("mount provider");
    app.plugin(Arc::new(CorruptSessionPlugin), Config::Null)
        .await
        .expect("mount session");
    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({
            "session_backend": "cordis_service",
            "require_session_service": true,
            "context_backend": "passthrough",
            "approval_mode": "allow_all"
        }),
    )
    .await
    .expect("mount engine");

    let err = EngineContractClient::new(&app.root)
        .get_session(SessionRequest {
            session_id: "broken".into(),
        })
        .await
        .expect_err("corrupt session must fail");
    let payload = to_error_payload(err.as_ref());

    assert_eq!(payload.code, "session.corrupt");
    assert_eq!(payload.category, "business");
    assert_eq!(payload.certainty, "not_executed");
    assert_eq!(payload.retry, "never");
    assert!(
        payload.error.contains("journal has an invalid header"),
        "remote error text must survive service/method context wrapping: {}",
        payload.error
    );
    assert_eq!(
        payload.detail,
        json!({"path": "session.jsonl", "reason": "invalid header"})
    );
    app.close().await;
}

#[tokio::test]
async fn engine_plugin_exposes_only_governed_contract_key_on_bus() {
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(
            TapeReplayTransport::new(Vec::new()),
        ))),
        provider_cfg_oai(),
    )
    .await
    .expect("mount provider");

    let engine_plugin = Arc::new(EnginePlugin::new());
    assert_eq!(engine_plugin.provision(), vec!["engine@1".to_string()]);
    assert!(engine_plugin.service().is_none());

    app.plugin(
        Arc::clone(&engine_plugin) as Arc<dyn Plugin>,
        json!({ "approval_mode": "allow_all" }),
    )
    .await
    .expect("mount engine");

    assert!(engine_plugin.service().is_some());
    assert!(
        app.root.get("engine.control@1").is_none(),
        "engine must not mount an ungoverned control backdoor on the Cordis bus"
    );

    app.close().await;
    assert!(
        engine_plugin.service().is_none(),
        "engine disposer must clear host control handle on App::close()"
    );
}

#[tokio::test]
async fn cancel_after_provider_error_event_does_not_double_bill_usage() {
    use cordis::core::{CallOptions, CancelToken, StreamSink};
    use elfin_engine::{
        AssistantMessage, AssistantMessageEvent, ProviderErrorKind, RunRequest, RunStatus,
        StopReason, Usage,
    };
    use elfin_ir::UsageCost;
    use tokio::sync::Notify;

    struct StalledAfterErrorProvider {
        error_sent: Arc<Notify>,
    }

    impl ExternService for StalledAfterErrorProvider {
        fn service(&self) -> &str {
            "provider"
        }
        fn version(&self) -> u32 {
            1
        }
        fn methods(&self) -> Vec<String> {
            vec!["list_models".to_string(), "stream".to_string()]
        }
        fn is_async_stream(&self) -> bool {
            true
        }
        fn is_method_stream(&self, method: &str) -> bool {
            method == "stream"
        }
        fn call(
            &self,
            _ctx: CallContext,
            method: String,
            _args: Config,
        ) -> BoxFuture<cordis::core::Result<Value>> {
            Box::pin(async move {
                if method == "list_models" {
                    Ok(json!([]))
                } else {
                    Err("unsupported".into())
                }
            })
        }
        fn call_stream(
            &self,
            ctx: CallContext,
            method: String,
            _args: Config,
            sink: StreamSink,
        ) -> BoxFuture<cordis::core::Result<()>> {
            let error_sent = Arc::clone(&self.error_sent);
            Box::pin(async move {
                assert_eq!(method, "stream");
                let partial = AssistantMessage {
                    content: Vec::new(),
                    api: elfin_ir::Api::OpenAiCompletions,
                    provider: "mock".to_string(),
                    model: "m".to_string(),
                    usage: Usage {
                        input: 100,
                        output: 50,
                        cache_read: 0,
                        cache_write: 0,
                        total_tokens: 150,
                        cost: Some(UsageCost {
                            input: 0.1,
                            output: 0.15,
                            cache_read: 0.0,
                            cache_write: 0.0,
                            total: 0.25,
                        }),
                    },
                    stop_reason: StopReason::Error,
                    error_message: Some("upstream 500".to_string()),
                    response_id: None,
                    timestamp: 1,
                };
                let ev = AssistantMessageEvent::Error {
                    reason: StopReason::Error,
                    error: ProviderErrorKind::Upstream { status: Some(500) },
                    message: "upstream 500".to_string(),
                    status: Some(500),
                    provider_code: None,
                    retry_after_ms: None,
                    partial,
                };
                let _ = sink.send(serde_json::to_value(&ev).unwrap()).await;
                error_sent.notify_one();
                // Hold stream open until cancelled before transport settlement arrives.
                ctx.cancel().cancelled().await;
                Ok(())
            })
        }
    }

    struct StalledProviderPlugin(Arc<Notify>);
    impl Plugin for StalledProviderPlugin {
        fn name(&self) -> &str {
            "stalled-provider"
        }
        fn provision(&self) -> Vec<String> {
            vec!["provider@1".to_string()]
        }
        fn apply(&self, ctx: Ctx, _cfg: Config) -> BoxFuture<cordis::core::Result<()>> {
            let notify = Arc::clone(&self.0);
            Box::pin(async move {
                let svc = Arc::new(StalledAfterErrorProvider { error_sent: notify });
                ctx.provide(
                    "provider@1",
                    Dyn::shared(Arc::clone(&svc)).with_adapter(svc),
                )?;
                Ok(())
            })
        }
    }

    let app = App::new();
    let error_sent = Arc::new(Notify::new());
    app.plugin(
        Arc::new(StalledProviderPlugin(Arc::clone(&error_sent))),
        Config::Null,
    )
    .await
    .expect("mount provider");
    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({ "approval_mode": "allow_all" }),
    )
    .await
    .expect("mount engine");

    let run_cancel = CancelToken::new();
    let cancel_trigger = run_cancel.clone();
    let waiter = tokio::spawn(async move {
        error_sent.notified().await;
        // Let call_provider_turn consume the Error event and enter pending_error wait.
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        cancel_trigger.cancel();
    });

    let res = EngineContractClient::new(&app.root)
        .run_with(
            RunRequest::user_text("s-no-double-bill", "trigger error"),
            CallOptions::new().with_cancel(run_cancel),
        )
        .await
        .expect("run must settle with RunResult");
    waiter.await.unwrap();

    assert_eq!(res.status, RunStatus::Failed);
    assert_eq!(
        res.usage.input, 100,
        "usage.input must be billed exactly once, got {:?}",
        res.usage
    );
    assert_eq!(
        res.usage.output, 50,
        "usage.output must be billed exactly once, got {:?}",
        res.usage
    );
    assert!((res.usage.cost.expect("usage cost").total - 0.25).abs() < 1e-9);
    app.close().await;
}

#[tokio::test(start_paused = true)]
async fn stalled_provider_after_error_event_settles_without_cancel_or_wall_deadline() {
    use cordis::core::StreamSink;
    use elfin_engine::{
        AssistantMessage, AssistantMessageEvent, ProviderErrorKind, RunRequest, RunStatus,
        StopReason, Usage,
    };
    use elfin_ir::UsageCost;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    struct HangingAfterErrorProvider {
        drop_cancelled: Arc<AtomicBool>,
    }

    impl ExternService for HangingAfterErrorProvider {
        fn service(&self) -> &str {
            "provider"
        }
        fn version(&self) -> u32 {
            1
        }
        fn methods(&self) -> Vec<String> {
            vec!["list_models".to_string(), "stream".to_string()]
        }
        fn is_async_stream(&self) -> bool {
            true
        }
        fn is_method_stream(&self, method: &str) -> bool {
            method == "stream"
        }
        fn call(
            &self,
            _ctx: CallContext,
            method: String,
            _args: Config,
        ) -> BoxFuture<cordis::core::Result<Value>> {
            Box::pin(async move {
                if method == "list_models" {
                    Ok(json!([]))
                } else {
                    Err("unsupported".into())
                }
            })
        }
        fn call_stream(
            &self,
            ctx: CallContext,
            method: String,
            _args: Config,
            sink: StreamSink,
        ) -> BoxFuture<cordis::core::Result<()>> {
            let drop_cancelled = Arc::clone(&self.drop_cancelled);
            Box::pin(async move {
                assert_eq!(method, "stream");
                let partial = AssistantMessage {
                    content: Vec::new(),
                    api: elfin_ir::Api::OpenAiCompletions,
                    provider: "mock".to_string(),
                    model: "m".to_string(),
                    usage: Usage {
                        input: 80,
                        output: 20,
                        cache_read: 0,
                        cache_write: 0,
                        total_tokens: 100,
                        cost: Some(UsageCost {
                            input: 0.08,
                            output: 0.02,
                            cache_read: 0.0,
                            cache_write: 0.0,
                            total: 0.10,
                        }),
                    },
                    stop_reason: StopReason::Error,
                    error_message: Some("upstream 502 bad gateway".to_string()),
                    response_id: None,
                    timestamp: 1,
                };
                let ev = AssistantMessageEvent::Error {
                    reason: StopReason::Error,
                    error: ProviderErrorKind::Upstream { status: Some(502) },
                    message: "upstream 502 bad gateway".to_string(),
                    status: Some(502),
                    provider_code: None,
                    retry_after_ms: None,
                    partial,
                };
                let _ = sink.send(serde_json::to_value(&ev).unwrap()).await;
                struct CancelOnDrop(Arc<AtomicBool>);
                impl Drop for CancelOnDrop {
                    fn drop(&mut self) {
                        self.0.store(true, Ordering::SeqCst);
                    }
                }
                let _drop_guard = CancelOnDrop(drop_cancelled);
                // Broken provider: neither fails nor closes the transport after emitting Error.
                ctx.cancel().cancelled().await;
                Ok(())
            })
        }
    }

    struct HangingProviderPlugin(Arc<AtomicBool>);
    impl Plugin for HangingProviderPlugin {
        fn name(&self) -> &str {
            "hanging-after-error-provider"
        }
        fn provision(&self) -> Vec<String> {
            vec!["provider@1".to_string()]
        }
        fn apply(&self, ctx: Ctx, _cfg: Config) -> BoxFuture<cordis::core::Result<()>> {
            let flag = Arc::clone(&self.0);
            Box::pin(async move {
                let svc = Arc::new(HangingAfterErrorProvider {
                    drop_cancelled: flag,
                });
                ctx.provide(
                    "provider@1",
                    Dyn::shared(Arc::clone(&svc)).with_adapter(svc),
                )?;
                Ok(())
            })
        }
    }

    let real_start = std::time::Instant::now();
    let app = App::new();
    let drop_cancelled = Arc::new(AtomicBool::new(false));
    app.plugin(
        Arc::new(HangingProviderPlugin(Arc::clone(&drop_cancelled))),
        Config::Null,
    )
    .await
    .expect("mount provider");
    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({ "approval_mode": "allow_all" }),
    )
    .await
    .expect("mount engine");

    // No wall deadline and no caller cancel: must still settle cleanly via bounded post-Error
    // transport settlement timeout instead of hanging indefinitely.
    let res = EngineContractClient::new(&app.root)
        .run(RunRequest::user_text(
            "s-stalled-after-error",
            "trigger stalled error",
        ))
        .await
        .expect("run must settle with RunResult instead of hanging");

    assert!(
        real_start.elapsed() < Duration::from_secs(2),
        "paused tokio clock must advance post-Error settle timeout immediately"
    );
    assert_eq!(res.status, RunStatus::Failed);
    let err = res.error.expect("run must preserve original ProviderError");
    assert!(
        err.message.contains("upstream 502 bad gateway"),
        "expected original provider error message, got: {}",
        err.message
    );
    assert_eq!(res.usage.input, 80);
    assert_eq!(res.usage.output, 20);
    assert!((res.usage.cost.expect("usage cost").total - 0.10).abs() < 1e-9);
    // Dropping `provider_stream` after the settle timeout triggers Drop-to-Cancel on provider.
    tokio::task::yield_now().await;
    assert!(
        drop_cancelled.load(Ordering::SeqCst),
        "dropping provider_stream after post-Error settle timeout must cancel hanging provider"
    );
    app.close().await;
}

#[tokio::test]
async fn engine_run_stream_slow_consumer_does_not_hang_app_close() {
    use cordis::core::{Outcome, PushOutcome, StreamSink, TraceRecord, TraceSink};
    use elfin_engine::{AssistantMessageEvent, RunRequest};
    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::sync::Notify;

    struct TraceCollector(Arc<Mutex<Vec<TraceRecord>>>);
    impl TraceSink for TraceCollector {
        fn record(&self, record: TraceRecord) {
            self.0.lock().unwrap().push(record);
        }
    }

    struct FloodingProvider {
        saturated: Arc<Notify>,
    }

    impl ExternService for FloodingProvider {
        fn service(&self) -> &str {
            "provider"
        }
        fn version(&self) -> u32 {
            1
        }
        fn methods(&self) -> Vec<String> {
            vec!["list_models".to_string(), "stream".to_string()]
        }
        fn is_async_stream(&self) -> bool {
            true
        }
        fn is_method_stream(&self, method: &str) -> bool {
            method == "stream"
        }
        fn stream_window(&self) -> usize {
            8
        }
        fn call(
            &self,
            _ctx: CallContext,
            method: String,
            _args: Config,
        ) -> BoxFuture<cordis::core::Result<Value>> {
            Box::pin(async move {
                if method == "list_models" {
                    Ok(json!([]))
                } else {
                    Err("unsupported".into())
                }
            })
        }
        fn call_stream(
            &self,
            ctx: CallContext,
            method: String,
            _args: Config,
            sink: StreamSink,
        ) -> BoxFuture<cordis::core::Result<()>> {
            let saturated = Arc::clone(&self.saturated);
            Box::pin(async move {
                assert_eq!(method, "stream");
                let start =
                    serde_json::to_value(AssistantMessageEvent::TextStart { content_index: 0 })
                        .unwrap();
                if sink.send(start).await != PushOutcome::Sent {
                    return Ok(());
                }
                let mut sent = 0usize;
                let mut notified = false;
                for i in 0..512usize {
                    let ev = serde_json::to_value(AssistantMessageEvent::TextDelta {
                        content_index: 0,
                        delta: format!("chunk-{i}"),
                    })
                    .unwrap();
                    let send_fut = sink.send(ev);
                    tokio::pin!(send_fut);
                    tokio::select! {
                        biased;
                        _ = ctx.cancel().cancelled() => return Ok(()),
                        outcome = &mut send_fut => {
                            if outcome != PushOutcome::Sent {
                                return Ok(());
                            }
                            sent += 1;
                            continue;
                        }
                        _ = tokio::time::sleep(Duration::from_millis(50)), if sent >= 70 && !notified => {
                            // `engine@1.run_stream` (64-item window) + `event_tx` (cap 4) +
                            // `provider@1` (8-item window) are all full and stalled on backpressure.
                            notified = true;
                            saturated.notify_one();
                        }
                    }
                    // Finish waiting on either cancel or send completion.
                    tokio::select! {
                        biased;
                        _ = ctx.cancel().cancelled() => return Ok(()),
                        outcome = &mut send_fut => {
                            if outcome != PushOutcome::Sent {
                                return Ok(());
                            }
                            sent += 1;
                        }
                    }
                }
                if !notified {
                    saturated.notify_one();
                }
                ctx.cancel().cancelled().await;
                Ok(())
            })
        }
    }

    struct FloodingProviderPlugin(Arc<Notify>);
    impl Plugin for FloodingProviderPlugin {
        fn name(&self) -> &str {
            "flooding-provider"
        }
        fn provision(&self) -> Vec<String> {
            vec!["provider@1".to_string()]
        }
        fn apply(&self, ctx: Ctx, _cfg: Config) -> BoxFuture<cordis::core::Result<()>> {
            let notify = Arc::clone(&self.0);
            Box::pin(async move {
                let svc = Arc::new(FloodingProvider { saturated: notify });
                ctx.provide(
                    "provider@1",
                    Dyn::shared(Arc::clone(&svc)).with_adapter(svc),
                )?;
                Ok(())
            })
        }
    }

    let app = App::new();
    let traces = Arc::new(Mutex::new(Vec::new()));
    assert!(app.set_trace_sink(Arc::new(TraceCollector(Arc::clone(&traces)))));

    let saturated = Arc::new(Notify::new());
    app.plugin(
        Arc::new(FloodingProviderPlugin(Arc::clone(&saturated))),
        Config::Null,
    )
    .await
    .expect("mount flooding provider");
    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({
            "approval_mode": "allow_all",
            "event_channel_capacity": 4
        }),
    )
    .await
    .expect("mount engine");

    // Retain the stream consumer WITHOUT ever polling it so the 64-item stream window saturates.
    let _slow_consumer = EngineContractClient::new(&app.root)
        .run_stream(RunRequest::user_text("s-slow-consumer", "flood"))
        .expect("open run_stream");

    tokio::time::timeout(Duration::from_secs(3), saturated.notified())
        .await
        .expect("engine@1.run_stream window must saturate under slow consumer");

    tokio::time::timeout(Duration::from_secs(3), app.close())
        .await
        .expect("App::close() must not hang when a slow run_stream consumer stops reading");

    let recorded = traces.lock().unwrap();
    let run_stream_trace = recorded
        .iter()
        .find(|r| r.name.as_ref() == "engine@1.run_stream")
        .unwrap_or_else(|| {
            panic!(
                "engine@1.run_stream trace record must settle on App::close(); saw {:?}",
                recorded
                    .iter()
                    .map(|r| (r.name.as_ref(), &r.outcome))
                    .collect::<Vec<_>>()
            )
        });
    assert!(
        matches!(&run_stream_trace.outcome, Outcome::Err(code) if code.as_ref() == "engine.cancelled"),
        "expected settled Outcome::Err(engine.cancelled), got {:?}",
        run_stream_trace.outcome
    );
    drop(_slow_consumer);
}

#[tokio::test]
async fn engine_run_stream_pre_poll_cancel_and_empty_window_close_record_cancelled_trace() {
    use cordis::core::{ErrorPayload, Outcome, StreamSink, TraceRecord, TraceSink};
    use elfin_engine::RunRequest;
    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::sync::Notify;

    struct TraceCollector(Arc<Mutex<Vec<TraceRecord>>>);
    impl TraceSink for TraceCollector {
        fn record(&self, record: TraceRecord) {
            self.0.lock().unwrap().push(record);
        }
    }

    struct BlockingProvider {
        entered: Arc<Notify>,
    }
    impl ExternService for BlockingProvider {
        fn service(&self) -> &str {
            "provider"
        }
        fn version(&self) -> u32 {
            1
        }
        fn methods(&self) -> Vec<String> {
            vec!["list_models".to_string(), "stream".to_string()]
        }
        fn is_async_stream(&self) -> bool {
            true
        }
        fn is_method_stream(&self, method: &str) -> bool {
            method == "stream"
        }
        fn call(
            &self,
            _ctx: CallContext,
            method: String,
            _args: Config,
        ) -> BoxFuture<cordis::core::Result<Value>> {
            Box::pin(async move {
                if method == "list_models" {
                    Ok(json!([]))
                } else {
                    Err("unsupported".into())
                }
            })
        }
        fn call_stream(
            &self,
            ctx: CallContext,
            _method: String,
            _args: Config,
            _sink: StreamSink,
        ) -> BoxFuture<cordis::core::Result<()>> {
            let entered = Arc::clone(&self.entered);
            Box::pin(async move {
                entered.notify_waiters();
                ctx.cancel().cancelled().await;
                // Delay briefly after cancel so `engine` fiber's `dispose_native_tasks`
                // cancels `T_driver`'s `scoped_cancel` before `execute_run` can emit
                // a terminal `RunCancelled` event into the empty stream window.
                tokio::time::sleep(Duration::from_millis(50)).await;
                Ok(())
            })
        }
    }

    struct BlockingProviderPlugin(Arc<Notify>);
    impl Plugin for BlockingProviderPlugin {
        fn name(&self) -> &str {
            "blocking-provider"
        }
        fn provision(&self) -> Vec<String> {
            vec!["provider@1".to_string()]
        }
        fn apply(&self, ctx: Ctx, _cfg: Config) -> BoxFuture<cordis::core::Result<()>> {
            let entered = Arc::clone(&self.0);
            Box::pin(async move {
                let svc = Arc::new(BlockingProvider { entered });
                ctx.provide(
                    "provider@1",
                    Dyn::shared(Arc::clone(&svc)).with_adapter(svc),
                )?;
                Ok(())
            })
        }
    }

    // Part 1: Deterministic pre-poll cancellation via real Typed Client:
    // Open `run_stream`, do NOT yield or poll `retained_stream`, synchronously cancel the
    // owner fiber's `scoped_cancel` via `drop(app)` BEFORE the spawned driver task ever runs
    // its first poll, then poll `retained_stream` and verify both stream error & TraceSink
    // settle as `engine.cancelled` (never silent EOF).
    {
        let app = App::new();
        let traces = Arc::new(Mutex::new(Vec::new()));
        assert!(app.set_trace_sink(Arc::new(TraceCollector(Arc::clone(&traces)))));
        let entered = Arc::new(Notify::new());
        app.plugin(Arc::new(BlockingProviderPlugin(entered)), Config::Null)
            .await
            .expect("mount blocking provider");
        app.plugin(
            Arc::new(EnginePlugin::new()),
            json!({ "approval_mode": "allow_all" }),
        )
        .await
        .expect("mount engine");

        let mut retained_stream = EngineContractClient::new(&app.root)
            .run_stream(RunRequest::user_text("s-pre-poll-drop", "hi"))
            .expect("open run_stream");
        drop(app);

        let err = tokio::time::timeout(Duration::from_secs(3), retained_stream.next())
            .await
            .expect("retained stream must settle promptly after pre-poll cancel")
            .expect_err("pre-poll cancelled stream must not produce silent clean EOF");
        let payload = err
            .downcast_ref::<ErrorPayload>()
            .expect("retained stream failure must carry structured ErrorPayload");
        assert_eq!(payload.code, "engine.cancelled");

        let recorded = traces.lock().unwrap();
        let run_stream_trace = recorded
            .iter()
            .find(|r| r.name.as_ref() == "engine@1.run_stream")
            .unwrap_or_else(|| {
                panic!(
                    "engine@1.run_stream trace record must settle on pre-poll cancel; saw {:?}",
                    recorded
                        .iter()
                        .map(|r| (r.name.as_ref(), &r.outcome))
                        .collect::<Vec<_>>()
                )
            });
        assert!(
            matches!(&run_stream_trace.outcome, Outcome::Err(code) if code.as_ref() == "engine.cancelled"),
            "expected Outcome::Err(engine.cancelled), got {:?}",
            run_stream_trace.outcome
        );
    }

    // Part 2: Real `App::close()` while provider is in-flight and the 64-item stream window is
    // NOT saturated (consumer never polls `retained_stream`): must never hang and must never
    // emit a silent clean EOF without a terminal `AgentEvent`.
    {
        let app = App::new();
        let traces = Arc::new(Mutex::new(Vec::new()));
        assert!(app.set_trace_sink(Arc::new(TraceCollector(Arc::clone(&traces)))));
        let entered = Arc::new(Notify::new());
        app.plugin(
            Arc::new(BlockingProviderPlugin(Arc::clone(&entered))),
            Config::Null,
        )
        .await
        .expect("mount blocking provider");
        app.plugin(
            Arc::new(EnginePlugin::new()),
            json!({ "approval_mode": "allow_all" }),
        )
        .await
        .expect("mount engine");

        let entered_fut = entered.notified();
        tokio::pin!(entered_fut);
        entered_fut.as_mut().enable();
        let mut retained_stream = EngineContractClient::new(&app.root)
            .run_stream(RunRequest::user_text("s-close-inflight", "hi"))
            .expect("open run_stream");
        tokio::time::timeout(Duration::from_secs(3), entered_fut)
            .await
            .expect("blocking provider must be entered");

        tokio::time::timeout(Duration::from_secs(3), app.close())
            .await
            .expect("App::close() must complete promptly");

        let recorded = traces.lock().unwrap();
        let run_stream_trace = recorded
            .iter()
            .find(|r| r.name.as_ref() == "engine@1.run_stream")
            .expect("engine@1.run_stream trace must settle on App::close()");

        let mut saw_terminal_event = false;
        let mut saw_cancelled_err = false;
        loop {
            match retained_stream.next().await {
                Ok(Some(raw)) => {
                    let env: elfin_engine::AgentEventEnvelope =
                        serde_json::from_value(raw).expect("valid AgentEventEnvelope");
                    saw_terminal_event |= env.event.is_terminal();
                }
                Ok(None) => break,
                Err(err) => {
                    let payload = err
                        .downcast_ref::<ErrorPayload>()
                        .expect("retained stream failure must carry structured ErrorPayload");
                    assert_eq!(payload.code, "engine.cancelled");
                    saw_cancelled_err = true;
                    break;
                }
            }
        }
        match &run_stream_trace.outcome {
            Outcome::Ok => assert!(
                saw_terminal_event,
                "Outcome::Ok must only occur when a terminal AgentEvent was delivered"
            ),
            Outcome::Err(code) if code.as_ref() == "engine.cancelled" => assert!(
                saw_cancelled_err,
                "Outcome::Err(engine.cancelled) must match retained stream ErrorPayload"
            ),
            other => panic!("unexpected engine@1.run_stream trace outcome: {other:?}"),
        }
    }
}
