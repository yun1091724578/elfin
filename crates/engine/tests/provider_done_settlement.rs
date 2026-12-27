mod common;

use common::{mount_allow_all_engine, tool_def, MockToolsPlugin, MockToolsService};
use corin::core::{App, CallContext, ErrorPayload, TypedStreamSink};
use elfin_contracts::{ProviderContract, ProviderContractService};
use elfin_engine::{
    ProviderErrorKind, RunRequest, RunStatus, ToolExecutionOutput, ToolSpec, TurnBudget,
};
use elfin_ir::{
    Api, AssistantMessage, AssistantMessageEvent, ContentBlock, ProviderCallRequest, StopReason,
    Usage, WireModelSummary,
};
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

#[derive(Clone, Copy, Debug)]
enum Tail {
    Close,
    Duplicate,
    Fail,
    Stall,
}

#[corin::service_impl]
impl ProviderContract for Tail {
    async fn list_models(&self, _ctx: CallContext) -> Result<Vec<WireModelSummary>, ErrorPayload> {
        Ok(vec![])
    }
    async fn complete(
        &self,
        _ctx: CallContext,
        _req: ProviderCallRequest,
    ) -> Result<AssistantMessage, ErrorPayload> {
        unreachable!()
    }
    async fn stream(
        &self,
        ctx: CallContext,
        _req: ProviderCallRequest,
        sink: TypedStreamSink<AssistantMessageEvent>,
    ) -> Result<(), ErrorPayload> {
        let message = AssistantMessage {
            content: vec![ContentBlock::ToolCall {
                id: "c1".into(),
                name: "step".into(),
                arguments: json!({}),
                raw_arguments: "{}".into(),
                parse_error: None,
                incomplete: false,
            }],
            api: Api::OpenAiCompletions,
            provider: "mock".into(),
            model: "m".into(),
            usage: Usage {
                input: 10,
                output: 2,
                total_tokens: 12,
                ..Default::default()
            },
            stop_reason: StopReason::ToolUse,
            error_message: None,
            response_id: None,
            timestamp: 1,
        };
        let done = AssistantMessageEvent::Done {
            reason: message.stop_reason,
            message,
        };
        let _ = sink.send(done.clone()).await;
        match self {
            Tail::Close | Tail::Duplicate => {
                if matches!(self, Tail::Duplicate) {
                    let _ = sink.send(done).await;
                }
                sink.close();
            }
            Tail::Fail => {
                sink.fail_after_drain_payload(
                    ErrorPayload::new("trailing failure")
                        .with_category("transport")
                        .with_certainty("unknown"),
                );
            }
            Tail::Stall => ctx.cancel().cancelled().await,
        };
        Ok(())
    }
}

async fn check(tail: Tail) {
    let app = App::new();
    ProviderContractService::provide(&app.root, Arc::new(tail)).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let svc = Arc::new(MockToolsService {
        specs: vec![ToolSpec::serial(tool_def("step"))],
        list_calls: Arc::new(AtomicUsize::new(0)),
        exec: Arc::new(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(ToolExecutionOutput::ok_text("executed")) })
        }),
    });
    app.plugin(Arc::new(MockToolsPlugin { svc }), json!({}))
        .await
        .unwrap();
    let engine = mount_allow_all_engine(&app).await;
    let mut req = RunRequest::user_text("done-tail", "go");
    req.budget = Some(TurnBudget {
        max_turns: Some(1),
        ..Default::default()
    });
    let res = tokio::time::timeout(std::time::Duration::from_secs(3), engine.run(req, None))
        .await
        .unwrap()
        .unwrap();
    let history = engine.get_session("done-tail").await.unwrap();
    app.close().await;
    assert_eq!(
        res.usage.total_tokens, 12,
        "{tail:?}: usage must be counted once"
    );
    if matches!(tail, Tail::Close) {
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(res.status, RunStatus::BudgetExceeded);
    } else {
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "{tail:?}: unconfirmed tool executed"
        );
        assert_eq!(res.status, RunStatus::Failed);
        assert_eq!(
            res.error.unwrap().provider_kind,
            Some(ProviderErrorKind::Protocol)
        );
        assert!(history.messages.is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn clean_close_confirms_done() {
    check(Tail::Close).await;
}
#[tokio::test(start_paused = true)]
async fn duplicate_done_blocks_tools() {
    check(Tail::Duplicate).await;
}
#[tokio::test(start_paused = true)]
async fn failure_after_done_blocks_tools() {
    check(Tail::Fail).await;
}
#[tokio::test(start_paused = true)]
async fn stalled_done_is_bounded_and_blocks_tools() {
    check(Tail::Stall).await;
}
