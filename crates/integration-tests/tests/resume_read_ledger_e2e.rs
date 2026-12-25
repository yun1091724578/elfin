//! End-to-end tests for P0-B: cross-`--resume` `ReadLedger` state coherence across
//! `elfin-ir` -> `elfin-session` (JSONL) -> `elfin-engine` -> `elfin-tools` (T1 & T3 worker).
//!
//! Covers:
//! - E2E-B1: Cross-`App` restart (`read_file` in App #1 -> direct `edit_file` & `apply_patch` in App #2)
//! - E2E-B2: External disk modification between restarts fails closed (`modified externally`) for
//!   `edit_file`, `apply_patch`, and `write_file`, then succeeds after fresh `read_file`
//! - E2E-B3: Post-write fingerprint refresh (`write_file` / `edit_file`) & `delete_file` invalidation
//! - E2E-B4: Session `fork` prefix isolation (`a.txt` hydrated, post-fork `b.txt` rejected)
//! - E2E-B5: Tampered JSONL `file_reads` (`../outside.txt`, `.env`, `missing.txt`) rejected fail-closed
//! - E2E-B6: T3 process isolation (`isolate_tools: true` via `elfin-tools-worker`) parity for B1 & B2
//! - E2E-B7: Legacy JSONL without `file_reads` + legacy `tools@1` without `hydrate_read_ledger`
//!   both degrade cleanly without aborting runs

use corin::core::sync::Mutex as SyncMutex;
use corin::core::{
    App, BoxFuture, CallContext, Config, Ctx, Dyn, ErrorPayload, ExternService, Plugin, StreamSink,
};
use elfin_contracts::{
    EngineContractClient, ProviderContract, ProviderContractService, SessionContractClient,
};
use elfin_engine::EnginePlugin;
use elfin_host::{mount_host_stack, HostSandboxSpec, HostStackConfig};
use elfin_ir::{
    Api, AssistantMessage, AssistantMessageEvent, ContentBlock, Context, FileReadFingerprint,
    FileReadReceipt, Message, ModelCost, PermissionMode, ProviderCallRequest, RunRequest,
    RunStatus, SessionForkRequest, StopReason, ToolExecutionOutput, ToolExecutionRequest, ToolSpec,
    Usage, UserContent, WireModelSummary,
};
use elfin_tools::ToolsPluginConfig;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "elfin_resume_ledger_e2e_{tag}_{}_{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn make_assistant(content: Vec<ContentBlock>, stop_reason: StopReason) -> AssistantMessage {
    AssistantMessage {
        content,
        api: Api::OpenAiResponses,
        provider: "mock".to_string(),
        model: "mock-model".to_string(),
        usage: Usage {
            input: 100,
            output: 30,
            cache_read: 0,
            cache_write: 0,
            total_tokens: 130,
            cost: None,
        },
        stop_reason,
        error_message: None,
        response_id: None,
        timestamp: 1,
    }
}

fn tool_call(id: &str, name: &str, args: Value) -> AssistantMessage {
    make_assistant(
        vec![ContentBlock::ToolCall {
            id: id.to_string(),
            name: name.to_string(),
            raw_arguments: args.to_string(),
            arguments: args,
            parse_error: None,
            incomplete: false,
        }],
        StopReason::ToolUse,
    )
}

fn final_text(text: &str) -> AssistantMessage {
    make_assistant(
        vec![ContentBlock::Text {
            text: text.to_string(),
            phase: None,
            item_id: None,
            is_refusal: false,
        }],
        StopReason::Stop,
    )
}

struct ScriptedProvider {
    recorded: Arc<SyncMutex<Vec<Context>>>,
    responses: Arc<SyncMutex<VecDeque<AssistantMessage>>>,
}

impl ScriptedProvider {
    fn new(responses: Vec<AssistantMessage>) -> Self {
        Self {
            recorded: Arc::new(SyncMutex::new(Vec::new())),
            responses: Arc::new(SyncMutex::new(responses.into())),
        }
    }
}

#[corin::service_impl]
impl ProviderContract for ScriptedProvider {
    async fn list_models(
        &self,
        _ctx: CallContext,
    ) -> std::result::Result<Vec<WireModelSummary>, ErrorPayload> {
        Ok(vec![WireModelSummary {
            alias: "mock".to_string(),
            id: "mock-model".to_string(),
            name: "Mock Model".to_string(),
            provider: "mock".to_string(),
            api: Api::OpenAiResponses,
            base_url: "http://127.0.0.1:0".to_string(),
            reasoning: false,
            context_window: 128_000,
            max_tokens: 1024,
            cost: ModelCost::default(),
            compat: None,
            is_default: true,
        }])
    }

    async fn complete(
        &self,
        _ctx: CallContext,
        _req: ProviderCallRequest,
    ) -> std::result::Result<AssistantMessage, ErrorPayload> {
        Ok(final_text("summary"))
    }

    async fn stream(
        &self,
        _ctx: CallContext,
        req: ProviderCallRequest,
        sink: StreamSink,
    ) -> std::result::Result<(), ErrorPayload> {
        self.recorded.lock().push(req.context);
        let msg = self
            .responses
            .lock()
            .pop_front()
            .unwrap_or_else(|| final_text("done"));
        let ev = AssistantMessageEvent::Done {
            reason: msg.stop_reason,
            message: msg,
        };
        let _ = sink
            .send(serde_json::to_value(ev).expect("serialize done"))
            .await;
        sink.close();
        Ok(())
    }
}

struct MockProviderPlugin {
    svc: Arc<ScriptedProvider>,
}

impl Plugin for MockProviderPlugin {
    fn name(&self) -> &str {
        "elfin-provider"
    }

    fn provision(&self) -> Vec<String> {
        vec![elfin_ir::PROVIDER_SERVICE_KEY.to_string()]
    }

    fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<corin::core::Result<()>> {
        let svc = Arc::clone(&self.svc);
        Box::pin(async move {
            ProviderContractService::provide(&ctx, svc)?;
            Ok(())
        })
    }
}

async fn mount_full_app(
    ws: &Path,
    session_dir: &Path,
    responses: Vec<AssistantMessage>,
    isolate_tools: bool,
) -> (App, Arc<elfin_engine::EngineService>) {
    let app = App::new();
    let provider = Arc::new(ScriptedProvider::new(responses));
    app.plugin(Arc::new(MockProviderPlugin { svc: provider }), Config::Null)
        .await
        .expect("mount mock provider");

    let _host = mount_host_stack(
        &app,
        HostStackConfig {
            workspace: Some(ws.to_path_buf()),
            sandbox: HostSandboxSpec::Unconfined,
            rbac_enforced: true,
            permission_mode: PermissionMode::BypassPermissions,
            tools_config: Some(ToolsPluginConfig {
                enable_shell: false,
                ..Default::default()
            }),
            isolate_tools,
            mount_context: false,
            session_dir: Some(session_dir.to_path_buf()),
            ephemeral_session_dir: false,
            ..Default::default()
        },
    )
    .await
    .expect("mount host stack");

    let engine_plugin = Arc::new(EnginePlugin::new());
    app.plugin(
        Arc::clone(&engine_plugin) as Arc<dyn Plugin>,
        json!({
            "session_backend": "corin_service",
            "require_session_service": true,
            "context_backend": "passthrough",
            "approval_mode": "allow_all"
        }),
    )
    .await
    .expect("mount engine");
    let engine = engine_plugin.service().expect("mounted engine");
    (app, engine)
}

async fn close_cleanly(app: App) {
    let report = app.close_with_report(Some(Duration::from_secs(5))).await;
    assert!(
        !report.still_running && report.errors.is_empty(),
        "App must close cleanly without leaks or errors: {report:?}"
    );
}

fn tool_result_texts(messages: &[Message], call_id: &str) -> (bool, String) {
    for msg in messages {
        if let Message::ToolResult(tr) = msg {
            if tr.tool_call_id == call_id {
                let text = tr
                    .content
                    .iter()
                    .filter_map(|c| match c {
                        UserContent::Text { text } => Some(text.as_str()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                return (tr.is_error, text);
            }
        }
    }
    panic!("missing ToolResult for call_id `{call_id}` in {messages:?}");
}

// ============================================================================
// E2E-B1: Cross-App restart preserves ReadLedger for edit_file & apply_patch
// ============================================================================

#[tokio::test]
async fn e2e_b1_cross_app_resume_allows_direct_edit_and_apply_patch_without_reread() {
    let tmp = TempDir::new("b1");
    let ws = tmp.path.join("ws");
    let sessions = tmp.path.join("sessions");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(ws.join("src/a.txt"), "line1\nline2\n").unwrap();

    // App #1: read src/a.txt and finish.
    let (app1, engine1) = mount_full_app(
        &ws,
        &sessions,
        vec![
            tool_call("c1", "read_file", json!({ "path": "src/a.txt" })),
            final_text("read done"),
        ],
        false,
    )
    .await;
    let mut stream1 = engine1
        .run_stream(RunRequest::user_text("s-b1", "read file"), None)
        .await
        .expect("app1 run stream");
    let mut saw_read_finished = false;
    while let Some(env) = stream1.next().await {
        if let elfin_ir::AgentEvent::ToolCallFinished {
            result, metadata, ..
        } = &env.event
        {
            if result.tool_call_id == "c1" {
                saw_read_finished = true;
                assert!(
                    metadata
                        .as_ref()
                        .and_then(|m| m.get("file_reads"))
                        .is_none(),
                    "internal file_reads hashes must be stripped from ToolCallFinished metadata: {metadata:?}"
                );
            }
        }
    }
    let out1 = stream1.result().await.expect("app1 run result");
    assert!(saw_read_finished);
    assert_eq!(out1.status, RunStatus::Completed);

    // Verify JSONL persisted a FileReadReceipt on the ToolResultMessage.
    let sess1 = engine1
        .get_session("s-b1")
        .await
        .expect("session persisted");
    let read_tr = sess1
        .messages
        .iter()
        .find_map(|m| match m {
            Message::ToolResult(tr) if tr.tool_call_id == "c1" => Some(tr),
            _ => None,
        })
        .expect("read_file tool result");
    assert_eq!(read_tr.file_reads.len(), 1);
    close_cleanly(app1).await;

    // App #2 (fresh process/App state): resume and immediately edit_file + apply_patch without read_file.
    let patch_text = "*** Begin Patch\n*** Update File: src/a.txt\n@@\n line1_edited\n-line2\n+line2_patched\n*** End Patch\n";
    let (app2, engine2) = mount_full_app(
        &ws,
        &sessions,
        vec![
            tool_call(
                "c2",
                "edit_file",
                json!({
                    "path": "src/a.txt",
                    "edits": [{ "old_text": "line1", "new_text": "line1_edited" }]
                }),
            ),
            tool_call("c3", "apply_patch", json!({ "patch": patch_text })),
            final_text("edited and patched"),
        ],
        false,
    )
    .await;
    let out2 = engine2
        .run(RunRequest::user_text("s-b1", "now edit and patch"), None)
        .await
        .expect("app2 resume run");
    assert_eq!(out2.status, RunStatus::Completed);

    let sess2 = engine2.get_session("s-b1").await.unwrap();
    let (err2, text2) = tool_result_texts(&sess2.messages, "c2");
    let (err3, text3) = tool_result_texts(&sess2.messages, "c3");
    assert!(!err2, "direct edit_file after resume must succeed: {text2}");
    assert!(
        !err3,
        "direct apply_patch after resume must succeed: {text3}"
    );
    assert_eq!(
        std::fs::read_to_string(ws.join("src/a.txt")).unwrap(),
        "line1_edited\nline2_patched\n"
    );

    close_cleanly(app2).await;
}

// ============================================================================
// E2E-B2: External disk modification between restarts fails closed
// ============================================================================

#[tokio::test]
async fn e2e_b2_external_disk_change_between_restarts_fails_closed_until_reread() {
    let tmp = TempDir::new("b2");
    let ws = tmp.path.join("ws");
    let sessions = tmp.path.join("sessions");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("target.txt"), "original\n").unwrap();

    // App #1: read target.txt.
    let (app1, engine1) = mount_full_app(
        &ws,
        &sessions,
        vec![
            tool_call("c1", "read_file", json!({ "path": "target.txt" })),
            final_text("read done"),
        ],
        false,
    )
    .await;
    let out1 = engine1
        .run(RunRequest::user_text("s-b2", "read"), None)
        .await
        .unwrap();
    assert_eq!(out1.status, RunStatus::Completed);
    close_cleanly(app1).await;

    // External actor mutates target.txt while elfin is down.
    std::fs::write(ws.join("target.txt"), "externally_changed\n").unwrap();

    // App #2: edit_file, apply_patch, and write_file must all fail closed with "modified externally",
    // then after a fresh read_file, edit_file succeeds.
    let patch_text = "*** Begin Patch\n*** Update File: target.txt\n@@\n-externally_changed\n+from_patch\n*** End Patch\n";
    let (app2, engine2) = mount_full_app(
        &ws,
        &sessions,
        vec![
            tool_call(
                "c_edit_stale",
                "edit_file",
                json!({
                    "path": "target.txt",
                    "edits": [{ "old_text": "externally_changed", "new_text": "nope" }]
                }),
            ),
            tool_call(
                "c_patch_stale",
                "apply_patch",
                json!({ "patch": patch_text }),
            ),
            tool_call(
                "c_write_stale",
                "write_file",
                json!({ "path": "target.txt", "content": "clobber\n" }),
            ),
            tool_call("c_reread", "read_file", json!({ "path": "target.txt" })),
            tool_call(
                "c_edit_fresh",
                "edit_file",
                json!({
                    "path": "target.txt",
                    "edits": [{ "old_text": "externally_changed", "new_text": "safely_updated" }]
                }),
            ),
            final_text("recovered safely"),
        ],
        false,
    )
    .await;
    let out2 = engine2
        .run(RunRequest::user_text("s-b2", "update"), None)
        .await
        .unwrap();
    assert_eq!(out2.status, RunStatus::Completed);

    let sess2 = engine2.get_session("s-b2").await.unwrap();
    for cid in ["c_edit_stale", "c_patch_stale", "c_write_stale"] {
        let (is_err, text) = tool_result_texts(&sess2.messages, cid);
        assert!(
            is_err && text.contains("modified externally"),
            "{cid} must fail closed on external disk drift, got is_err={is_err} text={text}"
        );
    }
    let (fresh_err, fresh_text) = tool_result_texts(&sess2.messages, "c_edit_fresh");
    assert!(
        !fresh_err,
        "edit_file after fresh read_file must succeed: {fresh_text}"
    );
    assert_eq!(
        std::fs::read_to_string(ws.join("target.txt")).unwrap(),
        "safely_updated\n"
    );

    close_cleanly(app2).await;
}

// ============================================================================
// E2E-B3: Post-write fingerprint refresh & delete_file invalidation
// ============================================================================

#[tokio::test]
async fn e2e_b3_write_refreshes_fingerprint_and_delete_invalidates_across_resume() {
    let tmp = TempDir::new("b3");
    let ws = tmp.path.join("ws");
    let sessions = tmp.path.join("sessions");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("gone.txt"), "will be deleted\n").unwrap();

    // App #1:
    // - create fresh.txt via write_file (no prior read_file needed, records new fingerprint)
    // - read gone.txt, then delete_file("gone.txt") (records Deleted receipt)
    let (app1, engine1) = mount_full_app(
        &ws,
        &sessions,
        vec![
            tool_call(
                "c_create",
                "write_file",
                json!({ "path": "fresh.txt", "content": "v1\n" }),
            ),
            tool_call("c_read_gone", "read_file", json!({ "path": "gone.txt" })),
            tool_call("c_del_gone", "delete_file", json!({ "path": "gone.txt" })),
            final_text("app1 done"),
        ],
        false,
    )
    .await;
    let out1 = engine1
        .run(RunRequest::user_text("s-b3", "create and delete"), None)
        .await
        .unwrap();
    assert_eq!(out1.status, RunStatus::Completed);
    close_cleanly(app1).await;

    // External actor recreates gone.txt with identical bytes!
    std::fs::write(ws.join("gone.txt"), "will be deleted\n").unwrap();

    // App #2:
    // - direct edit_file("fresh.txt") MUST succeed (fingerprint came from write_file)
    // - direct edit_file("gone.txt") MUST fail as "has not been read yet" (delete invalidated stamp)
    let (app2, engine2) = mount_full_app(
        &ws,
        &sessions,
        vec![
            tool_call(
                "c_edit_fresh",
                "edit_file",
                json!({
                    "path": "fresh.txt",
                    "edits": [{ "old_text": "v1", "new_text": "v2" }]
                }),
            ),
            tool_call(
                "c_edit_gone",
                "edit_file",
                json!({
                    "path": "gone.txt",
                    "edits": [{ "old_text": "will be deleted", "new_text": "hacked" }]
                }),
            ),
            final_text("app2 done"),
        ],
        false,
    )
    .await;
    let out2 = engine2
        .run(RunRequest::user_text("s-b3", "continue"), None)
        .await
        .unwrap();
    assert_eq!(out2.status, RunStatus::Completed);

    let sess2 = engine2.get_session("s-b3").await.unwrap();
    let (fresh_err, fresh_text) = tool_result_texts(&sess2.messages, "c_edit_fresh");
    assert!(
        !fresh_err,
        "edit_file on file created by write_file before resume must succeed: {fresh_text}"
    );
    assert_eq!(
        std::fs::read_to_string(ws.join("fresh.txt")).unwrap(),
        "v2\n"
    );

    let (gone_err, gone_text) = tool_result_texts(&sess2.messages, "c_edit_gone");
    assert!(
        gone_err && gone_text.contains("has not been read yet"),
        "deleted file recreated externally must be invalidated by Deleted receipt, got is_err={gone_err} text={gone_text}"
    );
    assert_eq!(
        std::fs::read_to_string(ws.join("gone.txt")).unwrap(),
        "will be deleted\n"
    );

    close_cleanly(app2).await;
}

// ============================================================================
// E2E-B4: Session fork prefix isolation
// ============================================================================

#[tokio::test]
async fn e2e_b4_session_fork_hydrates_only_prefix_receipts() {
    let tmp = TempDir::new("b4");
    let ws = tmp.path.join("ws");
    let sessions = tmp.path.join("sessions");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("a.txt"), "alpha\n").unwrap();
    std::fs::write(ws.join("b.txt"), "beta\n").unwrap();

    // App #1: Turn 1 reads a.txt; Turn 2 reads b.txt. Fork s2 strictly after Turn 1.
    let (app1, engine1) = mount_full_app(
        &ws,
        &sessions,
        vec![
            tool_call("c_a", "read_file", json!({ "path": "a.txt" })),
            final_text("read a"),
            tool_call("c_b", "read_file", json!({ "path": "b.txt" })),
            final_text("read b"),
        ],
        false,
    )
    .await;
    engine1
        .run(RunRequest::user_text("s1", "turn 1"), None)
        .await
        .unwrap();
    let count_after_turn1 = engine1.get_session("s1").await.unwrap().messages.len();

    engine1
        .run(RunRequest::user_text("s1", "turn 2"), None)
        .await
        .unwrap();

    SessionContractClient::new(&app1.root)
        .fork(SessionForkRequest {
            source_session_id: "s1".to_string(),
            target_session_id: "s2".to_string(),
            up_to_message_count: Some(count_after_turn1),
        })
        .await
        .expect("fork s1 -> s2 at turn 1");
    close_cleanly(app1).await;

    // App #2: Resume s2 -> a.txt edit succeeds, b.txt edit fails closed ("has not been read yet").
    let (app2, engine2) = mount_full_app(
        &ws,
        &sessions,
        vec![
            tool_call(
                "c_edit_a",
                "edit_file",
                json!({
                    "path": "a.txt",
                    "edits": [{ "old_text": "alpha", "new_text": "alpha_fork" }]
                }),
            ),
            tool_call(
                "c_edit_b",
                "edit_file",
                json!({
                    "path": "b.txt",
                    "edits": [{ "old_text": "beta", "new_text": "beta_should_fail" }]
                }),
            ),
            final_text("fork check done"),
        ],
        false,
    )
    .await;
    let out2 = engine2
        .run(RunRequest::user_text("s2", "edit on fork"), None)
        .await
        .unwrap();
    assert_eq!(out2.status, RunStatus::Completed);

    let sess2 = engine2.get_session("s2").await.unwrap();
    let (a_err, a_text) = tool_result_texts(&sess2.messages, "c_edit_a");
    let (b_err, b_text) = tool_result_texts(&sess2.messages, "c_edit_b");
    assert!(!a_err, "a.txt from fork prefix must be editable: {a_text}");
    assert!(
        b_err && b_text.contains("has not been read yet"),
        "b.txt read after fork point must be rejected: is_err={b_err} text={b_text}"
    );
    assert_eq!(
        std::fs::read_to_string(ws.join("a.txt")).unwrap(),
        "alpha_fork\n"
    );
    assert_eq!(std::fs::read_to_string(ws.join("b.txt")).unwrap(), "beta\n");

    close_cleanly(app2).await;
}

// ============================================================================
// E2E-B5: Tampered JSONL file_reads (traversal / sensitive / missing) fail closed
// ============================================================================

#[tokio::test]
async fn e2e_b5_tampered_jsonl_file_reads_rejected_by_sandbox_without_crash() {
    let tmp = TempDir::new("b5");
    let ws = tmp.path.join("ws");
    let sessions = tmp.path.join("sessions");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("ok.txt"), "hello\n").unwrap();
    std::fs::write(ws.join(".env"), "SECRET=123\n").unwrap();
    std::fs::write(tmp.path.join("outside.txt"), "outside\n").unwrap();

    // App #1 creates a normal session with a read_file on ok.txt.
    let (app1, engine1) = mount_full_app(
        &ws,
        &sessions,
        vec![
            tool_call("c1", "read_file", json!({ "path": "ok.txt" })),
            final_text("ok"),
        ],
        false,
    )
    .await;
    engine1
        .run(RunRequest::user_text("s-b5", "seed"), None)
        .await
        .unwrap();
    close_cleanly(app1).await;

    // Tamper with the persisted JSONL on disk to inject forbidden/missing receipts.
    let jsonl_path = std::fs::read_dir(&sessions)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|ext| ext == "jsonl"))
        .expect("session jsonl exists");
    let raw = std::fs::read_to_string(&jsonl_path).unwrap();
    let tampered_receipts = vec![
        FileReadReceipt::Stamp(FileReadFingerprint {
            path: "../outside.txt".to_string(),
            len: 8,
            content_hash: 42,
            lf_normalized_hash: 42,
        }),
        FileReadReceipt::Stamp(FileReadFingerprint {
            path: ".env".to_string(),
            len: 11,
            content_hash: 99,
            lf_normalized_hash: 99,
        }),
        FileReadReceipt::Stamp(FileReadFingerprint {
            path: "missing.txt".to_string(),
            len: 5,
            content_hash: 7,
            lf_normalized_hash: 7,
        }),
    ];
    let mut updated_lines = Vec::new();
    let mut injected = false;
    for line in raw.lines() {
        let mut val: Value = serde_json::from_str(line).unwrap();
        if let Some(msgs) = val.get_mut("messages").and_then(|m| m.as_array_mut()) {
            for m in msgs.iter_mut() {
                if m.get("tool_call_id").and_then(|v| v.as_str()) == Some("c1") {
                    let mut existing: Vec<FileReadReceipt> = m
                        .get("file_reads")
                        .cloned()
                        .map(|v| serde_json::from_value(v).unwrap())
                        .unwrap_or_default();
                    existing.extend(tampered_receipts.clone());
                    m["file_reads"] = serde_json::to_value(&existing).unwrap();
                    injected = true;
                }
            }
        }
        updated_lines.push(serde_json::to_string(&val).unwrap());
    }
    assert!(injected, "must have found tool result in JSONL to tamper");
    std::fs::write(&jsonl_path, updated_lines.join("\n") + "\n").unwrap();

    // App #2 resumes: hydration must NOT crash, ok.txt remains editable, .env & ../outside.txt fail closed.
    let (app2, engine2) = mount_full_app(
        &ws,
        &sessions,
        vec![
            tool_call(
                "c_edit_ok",
                "edit_file",
                json!({
                    "path": "ok.txt",
                    "edits": [{ "old_text": "hello", "new_text": "world" }]
                }),
            ),
            tool_call(
                "c_edit_env",
                "edit_file",
                json!({
                    "path": ".env",
                    "edits": [{ "old_text": "SECRET=123", "new_text": "SECRET=0" }]
                }),
            ),
            tool_call(
                "c_edit_out",
                "edit_file",
                json!({
                    "path": "../outside.txt",
                    "edits": [{ "old_text": "outside", "new_text": "pwned" }]
                }),
            ),
            final_text("safe"),
        ],
        false,
    )
    .await;
    let out2 = engine2
        .run(RunRequest::user_text("s-b5", "resume tampered"), None)
        .await
        .expect("resume must not crash on tampered receipts");
    assert_eq!(out2.status, RunStatus::Completed);

    let sess2 = engine2.get_session("s-b5").await.unwrap();
    let (ok_err, ok_text) = tool_result_texts(&sess2.messages, "c_edit_ok");
    let (env_err, _) = tool_result_texts(&sess2.messages, "c_edit_env");
    let (out_err, _) = tool_result_texts(&sess2.messages, "c_edit_out");
    assert!(!ok_err, "legitimate ok.txt receipt must survive: {ok_text}");
    assert!(env_err, "tampered .env receipt must fail closed");
    assert!(out_err, "tampered ../outside.txt receipt must fail closed");
    assert_eq!(
        std::fs::read_to_string(ws.join("ok.txt")).unwrap(),
        "world\n"
    );
    assert_eq!(
        std::fs::read_to_string(ws.join(".env")).unwrap(),
        "SECRET=123\n"
    );
    assert_eq!(
        std::fs::read_to_string(tmp.path.join("outside.txt")).unwrap(),
        "outside\n"
    );

    close_cleanly(app2).await;
}

// ============================================================================
// E2E-B6: T3 process isolation (`--isolate-tools` / `elfin-tools-worker`) parity
// ============================================================================

#[tokio::test]
async fn e2e_b6_t3_isolated_worker_resume_read_ledger_parity() {
    if elfin_tools::resolve_worker_binary(None).is_err() {
        panic!("elfin-tools-worker binary must be built for E2E-B6 T3 parity verification");
    }

    let tmp = TempDir::new("b6_t3");
    let ws = tmp.path.join("ws");
    let sessions = tmp.path.join("sessions");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("keep.txt"), "keep_v1\n").unwrap();
    std::fs::write(ws.join("drift.txt"), "drift_v1\n").unwrap();

    // App #1 (T3 worker): read keep.txt and drift.txt.
    let (app1, engine1) = mount_full_app(
        &ws,
        &sessions,
        vec![
            tool_call("c1", "read_file", json!({ "path": "keep.txt" })),
            tool_call("c2", "read_file", json!({ "path": "drift.txt" })),
            final_text("t3 read done"),
        ],
        true,
    )
    .await;
    let out1 = engine1
        .run(RunRequest::user_text("s-b6", "read both"), None)
        .await
        .expect("t3 app1 run");
    assert_eq!(out1.status, RunStatus::Completed);
    close_cleanly(app1).await;

    // External modification to drift.txt while worker #1 is shut down.
    std::fs::write(ws.join("drift.txt"), "drift_external\n").unwrap();

    // App #2 (fresh T3 worker process): hydrate_read_ledger crosses tools-wire/1!
    // keep.txt edit succeeds directly; drift.txt edit fails closed ("modified externally").
    let (app2, engine2) = mount_full_app(
        &ws,
        &sessions,
        vec![
            tool_call(
                "c3",
                "edit_file",
                json!({
                    "path": "keep.txt",
                    "edits": [{ "old_text": "keep_v1", "new_text": "keep_v2" }]
                }),
            ),
            tool_call(
                "c4",
                "edit_file",
                json!({
                    "path": "drift.txt",
                    "edits": [{ "old_text": "drift_external", "new_text": "clobber" }]
                }),
            ),
            final_text("t3 resume done"),
        ],
        true,
    )
    .await;
    let out2 = engine2
        .run(RunRequest::user_text("s-b6", "edit both"), None)
        .await
        .expect("t3 app2 run");
    assert_eq!(out2.status, RunStatus::Completed);

    let sess2 = engine2.get_session("s-b6").await.unwrap();
    let (keep_err, keep_text) = tool_result_texts(&sess2.messages, "c3");
    let (drift_err, drift_text) = tool_result_texts(&sess2.messages, "c4");
    assert!(!keep_err, "T3 worker must hydrate keep.txt: {keep_text}");
    assert!(
        drift_err && drift_text.contains("modified externally"),
        "T3 worker must still fail closed on drifted file: is_err={drift_err} text={drift_text}"
    );
    assert_eq!(
        std::fs::read_to_string(ws.join("keep.txt")).unwrap(),
        "keep_v2\n"
    );
    assert_eq!(
        std::fs::read_to_string(ws.join("drift.txt")).unwrap(),
        "drift_external\n"
    );

    close_cleanly(app2).await;
}

// ============================================================================
// E2E-B7: Legacy JSONL (no `file_reads`) & legacy tools@1 (no `hydrate_read_ledger`)
// ============================================================================

struct LegacyToolsWithoutHydrate {
    hydrate_attempts: Arc<AtomicUsize>,
}

impl ExternService for LegacyToolsWithoutHydrate {
    fn service(&self) -> &str {
        "tools"
    }
    fn version(&self) -> u32 {
        1
    }
    fn methods(&self) -> Vec<String> {
        vec!["list".to_string(), "execute".to_string()]
    }
    fn has_method(&self, method: &str) -> bool {
        matches!(method, "list" | "execute")
    }
    fn call(
        &self,
        _ctx: CallContext,
        method: String,
        args: Config,
    ) -> BoxFuture<corin::core::Result<Value>> {
        let attempts = Arc::clone(&self.hydrate_attempts);
        Box::pin(async move {
            match method.as_str() {
                "list" => {
                    let specs = vec![ToolSpec::parallel(elfin_ir::ToolDefinition {
                        name: "read_file".to_string(),
                        description: "legacy read".to_string(),
                        parameters: json!({"type": "object"}),
                        strict: None,
                    })];
                    Ok(serde_json::to_value(specs).unwrap())
                }
                "execute" => {
                    let _req: ToolExecutionRequest = serde_json::from_value(args).unwrap();
                    let out = ToolExecutionOutput::ok_text("legacy content");
                    Ok(serde_json::to_value(out).unwrap())
                }
                "hydrate_read_ledger" => {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    Err(Box::new(
                        ErrorPayload::new("unknown method `hydrate_read_ledger`")
                            .with_code("method_not_found"),
                    ) as corin::core::Error)
                }
                other => Err(format!("unknown method `{other}`").into()),
            }
        })
    }
}

struct LegacyToolsPlugin {
    svc: Arc<LegacyToolsWithoutHydrate>,
}

impl Plugin for LegacyToolsPlugin {
    fn name(&self) -> &str {
        "legacy-tools"
    }
    fn provision(&self) -> Vec<String> {
        vec![elfin_ir::TOOLS_SERVICE_KEY.to_string()]
    }
    fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<corin::core::Result<()>> {
        let svc = Arc::clone(&self.svc);
        Box::pin(async move {
            let dyn_svc = Dyn::shared(Arc::clone(&svc)).with_adapter(svc);
            ctx.provide(elfin_ir::TOOLS_SERVICE_KEY, dyn_svc)?;
            Ok(())
        })
    }
}

#[tokio::test]
async fn e2e_b7_legacy_jsonl_and_legacy_tools_service_degrade_safely() {
    let tmp = TempDir::new("b7");
    let ws = tmp.path.join("ws");
    let sessions = tmp.path.join("sessions");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("legacy.txt"), "old_data\n").unwrap();

    // Part 1: Create a session, strip `file_reads` from JSONL to simulate a pre-P0-B session file,
    // then verify resume deserializes cleanly and fails closed requiring fresh read_file.
    let (app1, engine1) = mount_full_app(
        &ws,
        &sessions,
        vec![
            tool_call("c1", "read_file", json!({ "path": "legacy.txt" })),
            final_text("ok"),
        ],
        false,
    )
    .await;
    engine1
        .run(RunRequest::user_text("s-b7", "read legacy"), None)
        .await
        .unwrap();
    close_cleanly(app1).await;

    let jsonl_path = std::fs::read_dir(&sessions)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|ext| ext == "jsonl"))
        .expect("session jsonl exists");
    let raw = std::fs::read_to_string(&jsonl_path).unwrap();
    let stripped: Vec<String> = raw
        .lines()
        .map(|line| {
            let mut val: Value = serde_json::from_str(line).unwrap();
            if let Some(msgs) = val.get_mut("messages").and_then(|m| m.as_array_mut()) {
                for m in msgs.iter_mut() {
                    if let Some(obj) = m.as_object_mut() {
                        obj.remove("file_reads");
                    }
                }
            }
            serde_json::to_string(&val).unwrap()
        })
        .collect();
    std::fs::write(&jsonl_path, stripped.join("\n") + "\n").unwrap();

    let (app2, engine2) = mount_full_app(
        &ws,
        &sessions,
        vec![
            tool_call(
                "c2",
                "edit_file",
                json!({
                    "path": "legacy.txt",
                    "edits": [{ "old_text": "old_data", "new_text": "new_data" }]
                }),
            ),
            final_text("done"),
        ],
        false,
    )
    .await;
    let out2 = engine2
        .run(RunRequest::user_text("s-b7", "edit legacy"), None)
        .await
        .expect("legacy jsonl without file_reads must deserialize and run cleanly");
    assert_eq!(out2.status, RunStatus::Completed);
    let sess2 = engine2.get_session("s-b7").await.unwrap();
    let (err2, text2) = tool_result_texts(&sess2.messages, "c2");
    assert!(
        err2 && text2.contains("has not been read yet"),
        "legacy session without file_reads must fail closed requiring read_file: is_err={err2} text={text2}"
    );
    close_cleanly(app2).await;

    // Part 2: Engine resuming a session WITH `file_reads` against a legacy tools@1 service
    // that returns `method_not_found` for `hydrate_read_ledger` must NOT abort the run.
    let sessions_legacy_svc = tmp.path.join("sessions_legacy_svc");
    let (app3, engine3) = mount_full_app(
        &ws,
        &sessions_legacy_svc,
        vec![
            tool_call("c1", "read_file", json!({ "path": "legacy.txt" })),
            final_text("seeded"),
        ],
        false,
    )
    .await;
    engine3
        .run(RunRequest::user_text("s-b7-svc", "seed"), None)
        .await
        .unwrap();
    close_cleanly(app3).await;

    let app4 = App::new();
    let provider4 = Arc::new(ScriptedProvider::new(vec![final_text("degraded ok")]));
    app4.plugin(
        Arc::new(MockProviderPlugin { svc: provider4 }),
        Config::Null,
    )
    .await
    .unwrap();
    app4.plugin(
        Arc::new(elfin_session::SessionPlugin::new()),
        json!({ "data_dir": sessions_legacy_svc.to_string_lossy() }),
    )
    .await
    .unwrap();
    let hydrate_attempts = Arc::new(AtomicUsize::new(0));
    app4.plugin(
        Arc::new(LegacyToolsPlugin {
            svc: Arc::new(LegacyToolsWithoutHydrate {
                hydrate_attempts: Arc::clone(&hydrate_attempts),
            }),
        }),
        Config::Null,
    )
    .await
    .unwrap();
    app4.plugin(
        Arc::new(EnginePlugin::new()),
        json!({
            "session_backend": "corin_service",
            "require_session_service": true,
            "context_backend": "passthrough",
            "approval_mode": "allow_all"
        }),
    )
    .await
    .unwrap();

    let out4 = EngineContractClient::new(&app4.root)
        .run(RunRequest::user_text("s-b7-svc", "resume on legacy tools"))
        .await
        .expect("resume against legacy tools@1 with zero extra RPC must succeed cleanly");
    assert_eq!(out4.status, RunStatus::Completed);
    assert_eq!(
        hydrate_attempts.load(Ordering::SeqCst),
        0,
        "projection-scope design must not invoke any extra hydration RPC"
    );
    assert_eq!(
        out4.final_message.as_ref().map(|m| m.text()),
        Some("degraded ok".to_string())
    );
    close_cleanly(app4).await;
}

// ============================================================================
// E2E-B8: Same-turn delete tombstone blocks fallback to turn-start scope
// ============================================================================

#[tokio::test]
async fn e2e_b8_same_turn_delete_tombstone_blocks_stale_scope_fallback() {
    let tmp = TempDir::new("b8");
    let ws = tmp.path.join("ws");
    let sessions = tmp.path.join("sessions");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("ephemeral.txt"), "secret\n").unwrap();

    // App #1: read ephemeral.txt so session JSONL carries its fingerprint.
    let (app1, engine1) = mount_full_app(
        &ws,
        &sessions,
        vec![
            tool_call("c_read", "read_file", json!({ "path": "ephemeral.txt" })),
            final_text("read done"),
        ],
        false,
    )
    .await;
    let out1 = engine1
        .run(RunRequest::user_text("s-b8", "read"), None)
        .await
        .unwrap();
    assert_eq!(out1.status, RunStatus::Completed);
    close_cleanly(app1).await;

    // App #2 (cold resume): in ONE single assistant turn, delete ephemeral.txt and then try to
    // apply_patch updating it (simulating a stale turn-start scope with a Deleted tombstone).
    let same_turn_batch = make_assistant(
        vec![
            ContentBlock::ToolCall {
                id: "c_del".to_string(),
                name: "delete_file".to_string(),
                raw_arguments: json!({ "path": "ephemeral.txt" }).to_string(),
                arguments: json!({ "path": "ephemeral.txt" }),
                parse_error: None,
                incomplete: false,
            },
            ContentBlock::ToolCall {
                id: "c_edit_after_del".to_string(),
                name: "edit_file".to_string(),
                raw_arguments: json!({
                    "path": "ephemeral.txt",
                    "edits": [{ "old_text": "secret", "new_text": "ghost" }]
                })
                .to_string(),
                arguments: json!({
                    "path": "ephemeral.txt",
                    "edits": [{ "old_text": "secret", "new_text": "ghost" }]
                }),
                parse_error: None,
                incomplete: false,
            },
        ],
        StopReason::ToolUse,
    );
    let (app2, engine2) = mount_full_app(
        &ws,
        &sessions,
        vec![same_turn_batch, final_text("done")],
        false,
    )
    .await;
    let out2 = engine2
        .run(RunRequest::user_text("s-b8", "delete then edit"), None)
        .await
        .unwrap();
    assert_eq!(out2.status, RunStatus::Completed);

    let sess2 = engine2.get_session("s-b8").await.unwrap();
    let (del_err, del_text) = tool_result_texts(&sess2.messages, "c_del");
    let (edit_err, _) = tool_result_texts(&sess2.messages, "c_edit_after_del");
    assert!(!del_err, "delete_file should succeed: {del_text}");
    assert!(
        edit_err,
        "edit_file after same-turn delete_file must fail closed and never resurrect file from scope"
    );
    assert!(!ws.join("ephemeral.txt").exists());

    close_cleanly(app2).await;
}
