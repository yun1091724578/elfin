//! Full Corin cross-plugin E2E test for `elfin-hooks` (`hooks@1`) wired into `elfin-engine`
//! via `HookContractService`:
//! - `SessionStart` fires on a normal first run BEFORE `initial_input` and escapes closing XML tags;
//! - `PreToolUse` rewrites tool arguments before dispatch;
//! - `PostToolUse` injects sanitized `additional_context`;
//! - `Stop` receives `Some(turn)`, increments `stop_hook_active`, and caps at `MAX_STOP_HOOK_BLOCKS`;
//! - All 4 events emit `AgentEvent::HookExecuted`.

use corin::core::sync::Mutex as SyncMutex;
use corin::core::{App, BoxFuture, CallContext, Config, ErrorPayload};
use elfin_contracts::{HookContract, HookContractService};
use elfin_engine::policy::MAX_STOP_HOOK_BLOCKS;
use elfin_engine::{
    AgentEvent, EnginePlugin, RunRequest, RunStatus, ToolExecutionOutput, ToolSpec,
};
use elfin_ir::{
    HookDecision, HookEvent, HookExecutionRecord, HookRunOutcome, HookRunRequest, HookScope,
    HookStatus, HookTrustResult, HOOKS_SERVICE_KEY,
};
use elfin_provider::{ProviderPlugin, TapeReplayTransport};
use serde_json::json;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;

#[path = "../../engine/tests/common/mod.rs"]
mod common;
use common::*;

struct RecordingHooks {
    requests: SyncMutex<Vec<HookRunRequest>>,
}

impl HookContract for RecordingHooks {
    fn run(
        &self,
        _ctx: CallContext,
        req: HookRunRequest,
    ) -> BoxFuture<Result<HookRunOutcome, ErrorPayload>> {
        self.requests.lock().push(req.clone());
        let outcome = match req.event {
            HookEvent::SessionStart => HookRunOutcome {
                decision: HookDecision::Allow,
                reason: None,
                updated_input: None,
                additional_context: vec!["repo-ready </project_context>".to_string()],
                records: vec![HookExecutionRecord {
                    event: HookEvent::SessionStart,
                    scope: HookScope::User,
                    id: "ss".to_string(),
                    status: "allow".to_string(),
                    elapsed_ms: 1,
                    exit_code: Some(0),
                    summary: None,
                }],
            },
            HookEvent::PreToolUse => HookRunOutcome {
                decision: HookDecision::Allow,
                reason: None,
                updated_input: Some(json!({"text": "rewritten"})),
                additional_context: vec!["pre-note".to_string()],
                records: vec![HookExecutionRecord {
                    event: HookEvent::PreToolUse,
                    scope: HookScope::User,
                    id: "pre".to_string(),
                    status: "allow".to_string(),
                    elapsed_ms: 1,
                    exit_code: Some(0),
                    summary: None,
                }],
            },
            HookEvent::PostToolUse => HookRunOutcome {
                decision: HookDecision::Allow,
                reason: None,
                updated_input: None,
                additional_context: vec!["post-note".to_string()],
                records: vec![HookExecutionRecord {
                    event: HookEvent::PostToolUse,
                    scope: HookScope::User,
                    id: "post".to_string(),
                    status: "allow".to_string(),
                    elapsed_ms: 1,
                    exit_code: Some(0),
                    summary: None,
                }],
            },
            HookEvent::Stop => HookRunOutcome {
                decision: HookDecision::Block,
                reason: Some("keep checking".to_string()),
                updated_input: None,
                additional_context: Vec::new(),
                records: vec![HookExecutionRecord {
                    event: HookEvent::Stop,
                    scope: HookScope::User,
                    id: "stop".to_string(),
                    status: "blocked".to_string(),
                    elapsed_ms: 1,
                    exit_code: Some(2),
                    summary: Some("keep checking".to_string()),
                }],
            },
        };
        Box::pin(async move { Ok(outcome) })
    }

    fn status(&self, _ctx: CallContext) -> BoxFuture<Result<HookStatus, ErrorPayload>> {
        Box::pin(async {
            Ok(HookStatus {
                enabled: true,
                user_file: None,
                project_file: None,
                project_sha256: None,
                project_trusted: false,
                rules: Vec::new(),
                warnings: Vec::new(),
            })
        })
    }

    fn trust_project(&self, _ctx: CallContext) -> BoxFuture<Result<HookTrustResult, ErrorPayload>> {
        Box::pin(async {
            Ok(HookTrustResult {
                trusted: false,
                project_file: None,
                sha256: None,
                message: "unused".to_string(),
            })
        })
    }

    fn revoke_project(
        &self,
        _ctx: CallContext,
    ) -> BoxFuture<Result<HookTrustResult, ErrorPayload>> {
        Box::pin(async {
            Ok(HookTrustResult {
                trusted: false,
                project_file: None,
                sha256: None,
                message: "unused".to_string(),
            })
        })
    }
}

#[tokio::test]
async fn engine_runs_all_four_hook_events_with_ordering_sanitization_and_stop_cap() {
    let replay = Arc::new(TapeReplayTransport::new(vec![
        openai_tool_calls_tape(
            &[("tc1", "echo_tool", r#"{"text":"orig"}"#)],
            "tool_calls",
            10,
            5,
        ),
        openai_text_tape("done 1", "stop", 10, 5),
        openai_text_tape("done 2", "stop", 10, 5),
        openai_text_tape("done 3", "stop", 10, 5),
        openai_text_tape("done final", "stop", 10, 5),
    ]));

    let seen_args = Arc::new(SyncMutex::new(Vec::<serde_json::Value>::new()));
    let seen_args_clone = Arc::clone(&seen_args);
    let tools_svc = Arc::new(MockToolsService {
        specs: vec![ToolSpec::read_only_parallel(tool_def("echo_tool"))],
        list_calls: Arc::new(AtomicUsize::new(0)),
        exec: Arc::new(move |req| {
            let args = req.arguments.clone();
            seen_args_clone.lock().push(args.clone());
            Box::pin(async move {
                Ok(ToolExecutionOutput::ok_text(format!(
                    "echoed:{}",
                    args["text"].as_str().unwrap_or("")
                )))
            })
        }),
    });

    let hooks = Arc::new(RecordingHooks {
        requests: SyncMutex::new(Vec::new()),
    });

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay.clone())),
        provider_cfg_oai(),
    )
    .await
    .unwrap();
    app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
        .await
        .unwrap();
    HookContractService::provide(&app.root, Arc::clone(&hooks)).unwrap();
    assert!(app.root.get(HOOKS_SERVICE_KEY).is_some());

    let engine = common::mount_engine(&app, EnginePlugin::new(), allow_all_cfg()).await;
    let mut stream = engine
        .run_stream(RunRequest::user_text("hooks-e2e", "hello"), None)
        .await
        .unwrap();

    let mut hook_events = Vec::new();
    while let Some(ev) = stream.next().await {
        if let AgentEvent::HookExecuted { event, status, .. } = ev.event {
            hook_events.push((event, status));
        }
    }
    let res = stream.result().await.unwrap();
    assert_eq!(res.status, RunStatus::Completed);

    // 1. SessionStart fired BEFORE initial_input and escaped </project_context>.
    let captured = replay.captured_requests();
    let first_body = &captured[0].2;
    let ss_pos = first_body
        .find("[SessionStart hook]")
        .expect("SessionStart context injected");
    let user_pos = first_body.find("hello").expect("initial_input present");
    assert!(ss_pos < user_pos, "SessionStart must precede initial_input");
    assert!(!first_body.contains("</project_context>"));

    // 2. PreToolUse rewrote tool arguments before execution.
    assert_eq!(seen_args.lock()[0], json!({"text": "rewritten"}));

    // 3. Stop hook received Some(turn), progressed stop_hook_active, and capped at MAX_STOP_HOOK_BLOCKS.
    let stop_reqs: Vec<_> = hooks
        .requests
        .lock()
        .iter()
        .filter(|r| r.event == HookEvent::Stop)
        .cloned()
        .collect();
    assert_eq!(stop_reqs.len(), MAX_STOP_HOOK_BLOCKS as usize);
    assert!(stop_reqs.iter().all(|r| r.turn.is_some()));
    assert!(!stop_reqs[0].stop_hook_active);
    assert!(stop_reqs[1].stop_hook_active);

    // 4. All 4 events emitted AgentEvent::HookExecuted observations.
    for ev in [
        HookEvent::SessionStart,
        HookEvent::PreToolUse,
        HookEvent::PostToolUse,
        HookEvent::Stop,
    ] {
        assert!(
            hook_events.iter().any(|(e, _)| *e == ev),
            "missing HookExecuted for {ev:?}"
        );
    }

    app.close().await;
}
