//! End-to-end key-scenario verification suite covering Phase 1 + Phase 1.5 invariants across
//! the real Corin plugin graph (`ProviderPlugin` + `ContextPlugin` + `SessionPlugin` +
//! `ToolsService` + `EnginePlugin` + `GovernedToolPolicy` + `SessionApprovalPlugin`) with
//! deterministic replay transports and zero paid API calls.

#[path = "../../engine/tests/common/mod.rs"]
mod common;

use async_trait::async_trait;
use bytes::Bytes;
use common::{
    allow_all_cfg, mount_engine, openai_text_tape, openai_tool_calls_tape, tool_def,
    MockToolsPlugin, MockToolsService,
};
use corin::core::{App, BoxFuture, CallContext, Config, Ctx, Dyn, ExternService, Plugin};
use elfin_context::ContextPlugin;
use elfin_contracts::ContextContractClient;
use elfin_engine::{
    AgentEvent, CompactionStage, EnginePlugin, Message, RunRequest, RunStatus,
    SessionApprovalPlugin, SessionApprovalService, SteerRequest, ToolExecutionOutput,
    ToolExecutionRequest, ToolSpec, UserContent, TOOL_DENIED_PREFIX,
};
use elfin_ir::{
    context_request_fingerprint, messages_prefix_fingerprint, AssistantMessage, ContentBlock,
    ContextPrepareRequest, ImageContent, StopReason, ToolResultMessage, Usage, UsageCheckpoint,
};
use elfin_provider::{
    parse_retry_after_headers_for_status, parse_rfc3339_timestamp, HttpRequest, HttpResponse,
    HttpTransport, ProviderError, ProviderErrorKind, ProviderPlugin, TapeEntry,
    TapeReplayTransport,
};
use elfin_session::SessionPlugin;
use elfin_tools::{ToolsPluginConfig, ToolsService};
use futures_util::stream;
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "elfin_p15_scenarios_{prefix}_{}_{}",
            std::process::id(),
            n
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tool_result_text(tr: &ToolResultMessage) -> String {
    tr.content
        .iter()
        .filter_map(|c| match c {
            UserContent::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

// ============================================================================
// Scenario 1: 5-Iteration Realistic TDD Loop vs True Stuck Loop
// ============================================================================

/// Hybrid `tools@1` service delegating real `edit_file` mutations on disk to [`ToolsService`]
/// while providing deterministic cross-platform `shell` test output (identical pytest-style
/// boilerplate header + revision-dependent tail failure, plus `git status`).
struct TddWorkspaceToolsService {
    real_tools: Arc<ToolsService>,
    workspace_root: PathBuf,
    pytest_invocations: Arc<AtomicUsize>,
    git_status_invocations: Arc<AtomicUsize>,
}

const PYTEST_BOILERPLATE_HEADER: &str = concat!(
    "============================= test session starts ==============================\n",
    "platform linux -- Python 3.12.4, pytest-8.3.2, pluggy-1.5.0 -- /usr/bin/python3\n",
    "cachedir: .pytest_cache\n",
    "rootdir: /workspace/project\n",
    "configfile: pyproject.toml\n",
    "plugins: asyncio-0.24.0, cov-5.0.0\n",
    "collecting ... collected 12 items\n",
    "tests/test_core.py F...........                                          [100%]\n",
    "=================================== FAILURES ===================================\n",
);

impl ExternService for TddWorkspaceToolsService {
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
    ) -> BoxFuture<corin::core::Result<Config>> {
        let real_tools = Arc::clone(&self.real_tools);
        let ws = self.workspace_root.clone();
        let pytest_invocations = Arc::clone(&self.pytest_invocations);
        let git_status_invocations = Arc::clone(&self.git_status_invocations);
        Box::pin(async move {
            match method.as_str() {
                "list" => {
                    let mut specs = real_tools.list();
                    specs.push(ToolSpec::serial(elfin_engine::ToolDefinition {
                        name: "shell".to_string(),
                        description: "Run a workspace shell command".to_string(),
                        parameters: json!({
                            "type": "object",
                            "properties": { "command": { "type": "string" } },
                            "required": ["command"]
                        }),
                        strict: None,
                    }));
                    Ok(serde_json::to_value(specs).expect("serialize tool specs"))
                }
                "execute" => {
                    let req: ToolExecutionRequest =
                        serde_json::from_value(args).expect("decode ToolExecutionRequest");
                    if req.name != "shell" {
                        let out = real_tools
                            .execute(req, corin::core::CancelToken::new())
                            .await;
                        return Ok(serde_json::to_value(out).expect("serialize real tool output"));
                    }
                    let cmd = req.arguments["command"].as_str().unwrap_or("");
                    let out = if cmd.trim() == "git status" {
                        git_status_invocations.fetch_add(1, Ordering::SeqCst);
                        ToolExecutionOutput::ok_text(
                            "On branch main\nChanges not staged for commit:\n\tmodified: src/lib.rs",
                        )
                    } else if cmd.contains("pytest") {
                        pytest_invocations.fetch_add(1, Ordering::SeqCst);
                        let src =
                            std::fs::read_to_string(ws.join("src/lib.rs")).unwrap_or_default();
                        if src.contains("pub const REV: u32 = 5;") {
                            ToolExecutionOutput::ok_text(
                                "12 passed in 0.14s\nALL_TESTS_GREEN_REV_5",
                            )
                        } else {
                            let rev = src.trim();
                            ToolExecutionOutput::err_text(format!(
                                "{PYTEST_BOILERPLATE_HEADER}FAILED tests/test_core.py::test_revision_contract - AssertionError: expected REV==5, observed `{rev}`"
                            ))
                        }
                    } else {
                        ToolExecutionOutput::err_text(format!("unexpected command: {cmd}"))
                    };
                    Ok(serde_json::to_value(out).expect("serialize shell output"))
                }
                other => Err(format!("unknown tools@1 method `{other}`").into()),
            }
        })
    }
}

struct TddWorkspaceToolsPlugin {
    svc: Arc<TddWorkspaceToolsService>,
}

impl Plugin for TddWorkspaceToolsPlugin {
    fn name(&self) -> &str {
        "tdd-workspace-tools"
    }
    fn provision(&self) -> Vec<String> {
        vec!["tools@1".to_string()]
    }
    fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<corin::core::Result<()>> {
        let svc = Arc::clone(&self.svc);
        Box::pin(async move {
            ctx.provide("tools@1", Dyn::shared(Arc::clone(&svc)).with_adapter(svc))
                .map_err(|e| -> corin::core::Error { e.to_string().into() })?;
            Ok(())
        })
    }
}

#[tokio::test]
async fn scenario1_realistic_tdd_loop_vs_true_stuck_loop() {
    let ws = TempDirGuard::new("scen1_ws");
    let sess = TempDirGuard::new("scen1_sess");
    std::fs::create_dir_all(ws.path().join("src")).expect("create src dir");
    std::fs::write(ws.path().join("src/lib.rs"), "pub const REV: u32 = 0;\n")
        .expect("seed src/lib.rs");

    // Part A: 5 rounds of edit_file("src/lib.rs") + shell("pytest -q") (rounds 1..4 fail with
    // identical 380B pytest header + distinct tail failure; round 5 passes) + shell("git status").
    let mut part_a_tapes: Vec<TapeEntry> = Vec::new();
    for step in 1..=5u32 {
        let old_str = format!("pub const REV: u32 = {};", step - 1);
        let new_str = format!("pub const REV: u32 = {step};");
        let edit_args = json!({
            "path": "src/lib.rs",
            "old_text": old_str,
            "new_text": new_str,
        })
        .to_string();
        part_a_tapes.push(openai_tool_calls_tape(
            &[(&format!("ed_{step}"), "edit_file", &edit_args)],
            "tool_calls",
            40,
            20,
        ));
        part_a_tapes.push(openai_tool_calls_tape(
            &[(&format!("sh_{step}"), "shell", r#"{"command":"pytest -q"}"#)],
            "tool_calls",
            50,
            15,
        ));
    }
    part_a_tapes.push(openai_tool_calls_tape(
        &[("sh_git", "shell", r#"{"command":"git status"}"#)],
        "tool_calls",
        50,
        15,
    ));
    part_a_tapes.push(openai_text_tape(
        "TDD converged cleanly in 5 iterations with zero false denials.",
        "stop",
        60,
        20,
    ));

    // Part B: 4 consecutive identical failing shell("pytest -q") calls with ZERO edits
    // (calls 1..3 fail; call 4 is caught cleanly by doom-loop!), followed by shell("git status")
    // which MUST still be allowed!
    let part_b_tapes = vec![
        openai_tool_calls_tape(
            &[("stuck_1", "shell", r#"{"command":"pytest -q"}"#)],
            "tool_calls",
            30,
            10,
        ),
        openai_tool_calls_tape(
            &[("stuck_2", "shell", r#"{"command":"pytest -q"}"#)],
            "tool_calls",
            30,
            10,
        ),
        openai_tool_calls_tape(
            &[("stuck_3", "shell", r#"{"command":"pytest -q"}"#)],
            "tool_calls",
            30,
            10,
        ),
        openai_tool_calls_tape(
            &[("stuck_4", "shell", r#"{"command":"pytest -q"}"#)],
            "tool_calls",
            30,
            10,
        ),
        openai_tool_calls_tape(
            &[("inspect_git", "shell", r#"{"command":"git status"}"#)],
            "tool_calls",
            30,
            10,
        ),
        openai_text_tape(
            "Stuck pytest blocked; git status remained allowed.",
            "stop",
            35,
            15,
        ),
    ];

    let mut all_tapes = part_a_tapes;
    all_tapes.extend(part_b_tapes);
    let replay = Arc::new(TapeReplayTransport::new(all_tapes));

    let real_tools = Arc::new(
        ToolsService::new(ToolsPluginConfig {
            workspace_root: Some(ws.path().to_string_lossy().into_owned()),
            enable_write: true,
            enable_shell: false,
            require_read_before_edit: false,
            ..ToolsPluginConfig::default()
        })
        .expect("ToolsService::new"),
    );
    let pytest_invocations = Arc::new(AtomicUsize::new(0));
    let git_status_invocations = Arc::new(AtomicUsize::new(0));
    let hybrid_tools = Arc::new(TddWorkspaceToolsService {
        real_tools,
        workspace_root: ws.path().to_path_buf(),
        pytest_invocations: Arc::clone(&pytest_invocations),
        git_status_invocations: Arc::clone(&git_status_invocations),
    });

    let approval_svc = Arc::new(SessionApprovalService::new());
    approval_svc.allow_session_tool_sync("scen1-tdd", "edit_file");
    approval_svc.allow_session_tool_sync("scen1-tdd", "shell");
    approval_svc.allow_session_tool_sync("scen1-stuck", "shell");

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay)),
        json!({
            "providers": {
                "oai": { "api": "openai-completions", "base_url": "http://mock.local/v1", "api_key": "k" }
            },
            "models": { "m": { "id": "gpt-4o", "provider": "oai" } },
            "default_model": "m"
        }),
    )
    .await
    .expect("mount provider");
    app.plugin(
        Arc::new(SessionPlugin::new()),
        json!({ "data_dir": sess.path().to_string_lossy() }),
    )
    .await
    .expect("mount session");
    app.plugin(Arc::new(ContextPlugin::new()), json!({}))
        .await
        .expect("mount context");
    app.plugin(
        Arc::new(TddWorkspaceToolsPlugin { svc: hybrid_tools }),
        Config::Null,
    )
    .await
    .expect("mount tools");
    app.plugin(
        Arc::new(SessionApprovalPlugin::new(Arc::clone(&approval_svc))),
        json!({}),
    )
    .await
    .expect("mount approval");

    // Default GovernedToolPolicy (max_consecutive_identical_calls = Some(3)) with Corin approval.
    let engine = mount_engine(
        &app,
        EnginePlugin::new(),
        json!({
            "default_model": "m",
            "require_session_service": true,
            "require_context_service": true,
            "approval_mode": "fail_closed_writes"
        }),
    )
    .await;

    // --- Part A execution ---
    let res_a = engine
        .run(
            RunRequest::user_text("scen1-tdd", "Iterate on src/lib.rs until pytest passes."),
            None,
        )
        .await
        .expect("Part A run");
    assert_eq!(res_a.status, RunStatus::Completed);
    assert_eq!(res_a.tool_calls, 11, "5 edits + 5 pytest + 1 git status");

    let snap_a = engine.get_session("scen1-tdd").await.expect("snap A");
    let denied_a: Vec<String> = snap_a
        .messages
        .iter()
        .filter_map(|m| match m {
            Message::ToolResult(tr) => {
                let txt = tool_result_text(tr);
                txt.starts_with(TOOL_DENIED_PREFIX).then_some(txt)
            }
            _ => None,
        })
        .collect();
    assert!(
        denied_a.is_empty(),
        "5-iteration TDD loop MUST have 0 false doom-loop denials, got: {denied_a:?}"
    );
    let final_src = std::fs::read_to_string(ws.path().join("src/lib.rs")).expect("read lib.rs");
    assert!(
        final_src.contains("pub const REV: u32 = 5;"),
        "expected src/lib.rs updated to REV 5 on disk, got: {final_src}"
    );
    assert_eq!(pytest_invocations.load(Ordering::SeqCst), 5);
    assert_eq!(git_status_invocations.load(Ordering::SeqCst), 1);

    // Reset src/lib.rs back to failing REV 1 so Part B's pytest calls deterministically fail.
    std::fs::write(ws.path().join("src/lib.rs"), "pub const REV: u32 = 1;\n")
        .expect("reset src/lib.rs for Part B");

    // --- Part B execution ---
    let res_b = engine
        .run(
            RunRequest::user_text("scen1-stuck", "Retry pytest blindly then check git status."),
            None,
        )
        .await
        .expect("Part B run");
    assert_eq!(res_b.status, RunStatus::Completed);

    let snap_b = engine.get_session("scen1-stuck").await.expect("snap B");
    let trs_b: Vec<&ToolResultMessage> = snap_b
        .messages
        .iter()
        .filter_map(|m| match m {
            Message::ToolResult(tr) => Some(tr),
            _ => None,
        })
        .collect();
    assert_eq!(
        trs_b.len(),
        5,
        "3 failing pytest + 1 blocked pytest + 1 git status"
    );
    for (idx, tr) in trs_b[..3].iter().enumerate() {
        assert!(
            tr.is_error,
            "stuck pytest #{} should fail from test runner",
            idx + 1
        );
        assert!(
            !tool_result_text(tr).starts_with(TOOL_DENIED_PREFIX),
            "first 3 pytest failures execute before doom-loop cutoff"
        );
    }
    let blocked_txt = tool_result_text(trs_b[3]);
    assert!(
        trs_b[3].is_error
            && blocked_txt.starts_with(TOOL_DENIED_PREFIX)
            && blocked_txt.contains("doom-loop"),
        "4th consecutive identical failing shell must be caught by doom-loop, got: {blocked_txt}"
    );
    let git_txt = tool_result_text(trs_b[4]);
    assert!(
        !trs_b[4].is_error && git_txt.contains("On branch main"),
        "distinct command `shell(\"git status\")` must STILL be allowed after stuck pytest, got: {git_txt}"
    );
    assert_eq!(
        pytest_invocations.load(Ordering::SeqCst),
        8,
        "5 from Part A + 3 from Part B (4th blocked before execution)"
    );
    assert_eq!(
        git_status_invocations.load(Ordering::SeqCst),
        2,
        "git status executed in both Part A and Part B"
    );

    app.close().await;
}

// ============================================================================
// Scenario 2: 128K Always-Reasoning Stage-2 Compaction Rescue
// ============================================================================

#[tokio::test]
async fn scenario2_128k_reasoning_stage2_compaction_rescue() {
    let sess = TempDirGuard::new("scen2_sess");

    // Each tool output stays under GovernedToolPolicy's 32 KiB single-call inline cap (~28 KiB).
    // 5 log outputs + 1 test output = ~168 KiB (~47K tokens = ~37% of 128K window, well above the
    // old un-capped 27.5% soft threshold, yet below the fixed 46.4% soft threshold!).
    let log_chunk = "INFO shard-worker: replicated billing ledger block cleanly.\n".repeat(460);
    let test_prefix = "INFO pytest-runner: executing billing integration suite...\n".repeat(450);
    let tail_traceback_1 = "\nTraceback (most recent call last):\n  File \"billing/calc.py\", line 42, in settle\n    return total / count\nZeroDivisionError: TAIL_TRACEBACK_SENTINEL_1\n";
    let t1_tool_output = format!("{test_prefix}{tail_traceback_1}");

    // Turn 2's assistant analysis (~290 KiB ≈ 79.3K tokens) ensures that even after Stage-1
    // micro-pruning folds older logs, remaining context (~87K tokens) exceeds the 128K Stage-2
    // hard threshold (84.2K tokens after reserved_out=20K cap), triggering Stage 2 HardCompact!
    let t2_assistant_analysis = format!(
        "Deep architectural investigation: {}",
        "analysis_segment_xyz ".repeat(13_800)
    );
    let big_policy_output = "POLICY_TRACE_LINE: checking billing invariants...\n".repeat(160);
    let preserved_ctx_block =
        "<project_instructions scope=\"billing\">CONTEXT_BLOCK_SURVIVAL_SENTINEL</project_instructions>";

    // Turn 1 emits parallel edits (edit_a, edit_b), 5 read_log calls, and run_tests (28 KiB with
    // error traceback at its tail).
    let turn1_parallel_tape = openai_tool_calls_tape(
        &[
            ("c1_ed_a", "edit_file", r#"{"path":"billing/a.py"}"#),
            ("c1_ed_b", "edit_file", r#"{"path":"billing/b.py"}"#),
            ("c1_log_1", "read_log", r#"{"shard":1}"#),
            ("c1_log_2", "read_log", r#"{"shard":2}"#),
            ("c1_log_3", "read_log", r#"{"shard":3}"#),
            ("c1_log_4", "read_log", r#"{"shard":4}"#),
            ("c1_log_5", "read_log", r#"{"shard":5}"#),
            ("c1_test", "run_tests", r#"{"suite":"billing"}"#),
        ],
        "tool_calls",
        100,
        40,
    );

    let replay = Arc::new(TapeReplayTransport::new(vec![
        // Request 0 (Run 1, Turn 1): parallel edits + logs + run_tests (~47K tokens total).
        turn1_parallel_tape,
        // Request 1 (Run 1, Turn 2): context is ~47K tokens (~37% of 128K) -> NO premature compaction!
        // Emits ~88K-token analysis and finishes Run 1 cleanly.
        openai_text_tape(&t2_assistant_analysis, "stop", 47_000, 4_000),
        // Request 2 (Run 2, Turn 1 -> Stage 2 HardCompact summarizer call!):
        // Total non-prunable context > 84.2K hard threshold, and c1_test is still the most recent
        // ToolResult so its full 28 KiB body (with TAIL_TRACEBACK_SENTINEL_1) reaches the
        // summarizer head+tail transcript formatter! Bills 1234 in / 321 out tokens.
        openai_text_tape(
            "## Goal\nFix billing ZeroDivisionError.\n## Failed Approaches / Dead Ends\n- Initial test run failed with TAIL_TRACEBACK_SENTINEL_1.\n## Next Steps\nVerify billing/a.py and billing/b.py fixes.",
            "stop",
            1234,
            321,
        ),
        // Request 3 (Run 2, Turn 1 main call with compacted <context_summary>):
        // Calls trusted built-in read_file returning 8 KiB text + typed context_blocks.
        openai_tool_calls_tape(
            &[("c3_pol", "read_file", r#"{"path":"billing/policy.rs"}"#)],
            "tool_calls",
            72_000,
            60,
        ),
        // Request 4 (Run 2, Turn 2): calls verify_fix returning another 8 KiB output so
        // inspect_policy's body is folded by compaction while its context_blocks MUST survive!
        openai_tool_calls_tape(
            &[("c4_ver", "verify_fix", r#"{"suite":"billing"}"#)],
            "tool_calls",
            74_500,
            60,
        ),
        // Request 5 (Run 2, Turn 3): final completion after inspect_policy was pruned/compacted.
        openai_text_tape(
            "Compaction rescued reasoning session and preserved context_blocks cleanly.",
            "stop",
            75_000,
            80,
        ),
    ]));

    let t1_out = t1_tool_output.clone();
    let log_out = log_chunk.clone();
    let pol_out = big_policy_output.clone();
    let mut read_file_spec = ToolSpec::read_only_parallel(tool_def("read_file"));
    read_file_spec.annotations.source = Some("builtin".to_string());
    let tools_svc = Arc::new(MockToolsService {
        specs: vec![
            ToolSpec::read_only_parallel(tool_def("run_tests")),
            ToolSpec::read_only_parallel(tool_def("read_log")),
            ToolSpec::serial(tool_def("edit_file")),
            read_file_spec,
            ToolSpec::read_only_parallel(tool_def("verify_fix")),
        ],
        list_calls: Arc::new(AtomicUsize::new(0)),
        exec: Arc::new(move |req| {
            let t1_out = t1_out.clone();
            let log_out = log_out.clone();
            let pol_out = pol_out.clone();
            Box::pin(async move {
                match req.tool_call_id.as_str() {
                    "c1_test" => Ok(ToolExecutionOutput::err_text(t1_out)),
                    id if id.starts_with("c1_log_") => Ok(ToolExecutionOutput::ok_text(log_out)),
                    "c3_pol" => Ok(ToolExecutionOutput::ok_text(pol_out)
                        .with_context_blocks(vec![preserved_ctx_block.to_string()])),
                    "c4_ver" => Ok(ToolExecutionOutput::ok_text(pol_out)),
                    _ => Ok(ToolExecutionOutput::ok_text("edit applied")),
                }
            })
        }),
    });

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay.clone())),
        json!({
            "providers": {
                "deepseek": {
                    "api": "openai-completions",
                    "base_url": "http://mock.local/v1",
                    "api_key": "k",
                    "compat": {
                        "thinking_format": "reasoning_content",
                        "thinking_enable_param": "thinking",
                        "max_tokens_field": "max_tokens"
                    }
                }
            },
            "models": {
                "reasoner-128k": {
                    "id": "reasoner-128k",
                    "provider": "deepseek",
                    "reasoning": true,
                    "context_window": 128000,
                    "max_tokens": 64000,
                    "cost": { "input": 2.0, "output": 8.0, "cache_read": 0.5, "cache_write": 0.0 }
                }
            },
            "default_model": "reasoner-128k"
        }),
    )
    .await
    .expect("mount provider");
    app.plugin(
        Arc::new(SessionPlugin::new()),
        json!({ "data_dir": sess.path().to_string_lossy() }),
    )
    .await
    .expect("mount session");
    app.plugin(
        Arc::new(ContextPlugin::new()),
        json!({
            "keep_recent_messages": 2,
            "keep_recent_tool_results": 1,
            "auto_summarize": true
        }),
    )
    .await
    .expect("mount context");
    app.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
        .await
        .expect("mount tools");

    let engine = mount_engine(
        &app,
        EnginePlugin::new(),
        json!({
            "default_model": "reasoner-128k",
            "require_session_service": true,
            "require_context_service": true,
            "approval_mode": "allow_all"
        }),
    )
    .await;

    // --- Run 1: reaches ~35% of 128K window on Turn 2; MUST NOT compact prematurely! ---
    let mut stream1 = engine
        .run_stream(
            RunRequest::user_text("scen2-128k", "Investigate and fix billing failures."),
            None,
        )
        .await
        .expect("run_stream 1");
    let mut run1_compactions: Vec<(u32, CompactionStage, bool)> = Vec::new();
    while let Some(env) = stream1.next().await {
        if let AgentEvent::ContextCompacted {
            turn,
            stage,
            summarizer_degraded,
            ..
        } = env.event
        {
            run1_compactions.push((turn, stage, summarizer_degraded));
        }
    }
    let res1 = stream1.result().await.expect("result 1");
    assert_eq!(res1.status, RunStatus::Completed);
    assert_eq!(res1.turns, 2);
    // (a) No premature compaction at ~35% of 128K window (old un-capped reserved_out=64K
    //     would have fired soft at 27.5% and hard at 39%!).
    assert!(
        run1_compactions.is_empty(),
        "compaction must NOT fire prematurely at ~35% of 128K window, got: {run1_compactions:?}"
    );

    // --- Run 2: cumulative context > 84.2K -> Stage 2 HardCompact + context_blocks survival! ---
    let mut stream2 = engine
        .run_stream(
            RunRequest::user_text("scen2-128k", "Continue with billing policy verification."),
            None,
        )
        .await
        .expect("run_stream 2");
    let mut run2_compactions: Vec<(u32, CompactionStage, bool)> = Vec::new();
    while let Some(env) = stream2.next().await {
        if let AgentEvent::ContextCompacted {
            turn,
            stage,
            summarizer_degraded,
            ..
        } = env.event
        {
            run2_compactions.push((turn, stage, summarizer_degraded));
        }
    }
    let res2 = stream2.result().await.expect("result 2");
    let captured = replay.captured_requests();
    let snap_dbg = engine.get_session("scen2-128k").await.expect("snap");
    assert!(
        run2_compactions
            .iter()
            .any(|(turn, stage, degraded)| *turn == 1
                && *stage == CompactionStage::HardCompact
                && !degraded),
        "expected non-degraded HardCompact on Run 2 Turn 1, got compactions={run2_compactions:?}, captured_lens={:?}, msgs={}, res1_len={}, res2_turns={}",
        captured.iter().map(|c| c.2.len()).collect::<Vec<_>>(),
        snap_dbg.messages.len(),
        res1.final_message.as_ref().map(|m| m.text().len()).unwrap_or(0),
        res2.turns
    );
    assert_eq!(res2.status, RunStatus::Completed);
    assert_eq!(res2.turns, 3);

    // Captured HTTP requests:
    // [0]=Run1-T1, [1]=Run1-T2, [2]=Summarizer(HardCompact), [3]=Run2-T1, [4]=Run2-T2, [5]=Run2-T3
    assert_eq!(
        captured.len(),
        6,
        "expected 5 model turns + 1 summarizer call"
    );

    let prev_turn_body: Value =
        serde_json::from_str(&captured[1].2).expect("parse Run 1 Turn 2 JSON body");
    let summarizer_body: Value =
        serde_json::from_str(&captured[2].2).expect("parse summarizer JSON body");
    // (b) Same-model level-0 HardCompact uses Cache-Safe Fork: preserves wire-identical
    //     `thinking.type == "enabled"` and `tools` schema from the preceding turn for KV cache
    //     reuse, while keeping max_tokens >= 8192 + "Failed Approaches / Dead Ends" directive +
    //     full tail traceback text!
    assert_eq!(
        summarizer_body["thinking"]["type"].as_str(),
        Some("enabled"),
        "cache-safe same-model summarizer must preserve reasoning config for KV cache reuse: {summarizer_body}"
    );
    assert_eq!(
        summarizer_body["tools"], prev_turn_body["tools"],
        "cache-safe summarizer must reuse identical live tools schema"
    );
    let sum_max_tokens = summarizer_body["max_tokens"]
        .as_u64()
        .expect("summarizer max_tokens");
    assert!(
        sum_max_tokens >= 8192,
        "reasoning model summarizer max_tokens must be >= 8192, got {sum_max_tokens}"
    );
    assert!(
        captured[2].2.contains("Failed Approaches / Dead Ends"),
        "summarizer prompt must request Failed Approaches / Dead Ends"
    );
    assert!(
        captured[2].2.contains("TAIL_TRACEBACK_SENTINEL_1"),
        "head+tail summarizer transcript must preserve error traceback at tail of long tool output"
    );

    // (c) Verify summarizer_usage (1234 in, 321 out) was billed into Run 2's RunResult.usage!
    // Run 2 main turns: (72000/60) + (74500/60) + (75000/80) = 221500 in / 200 out.
    // With summarizer (1234/321) billed: 222734 in / 521 out!
    assert_eq!(
        res2.usage.input,
        72_000 + 74_500 + 75_000 + 1234,
        "RunResult.usage.input must bill summarizer_usage"
    );
    assert_eq!(
        res2.usage.output,
        60 + 60 + 80 + 321,
        "RunResult.usage.output must bill summarizer_usage"
    );
    assert!(
        res2.usage.cost.as_ref().is_some_and(|c| c.total > 0.0),
        "RunResult.usage.cost must reflect billed tokens including summarizer"
    );

    // (d) Under the unified 89.6K pressure gate for 128K/64K, Run 2 Turn 3 at ~74.5K stays
    //     verbatim without prematurely pruning a file read 1 turn earlier, preserving both its
    //     body and `ToolResultMessage::context_blocks` untouched in wire payload AND session!
    assert!(
        !captured[5]
            .2
            .contains("[pruned old tool_result for `read_file`"),
        "Run 2 Turn 3 (~74.5K < 89.6K trigger) must NOT prematurely prune a just-read file"
    );
    assert!(
        captured[5].2.contains("CONTEXT_BLOCK_SURVIVAL_SENTINEL"),
        "post-compaction Turn 3 wire payload must preserve ToolResultMessage::context_blocks untouched"
    );
    let snap = engine
        .get_session("scen2-128k")
        .await
        .expect("session snap");
    assert!(
        snap.messages.iter().any(|m| matches!(
            m,
            Message::ToolResult(tr)
                if tr.context_blocks.iter().any(|b| b.contains("CONTEXT_BLOCK_SURVIVAL_SENTINEL"))
        )),
        "authoritative session history must retain ToolResultMessage::context_blocks untouched"
    );

    app.close().await;
}

// ============================================================================
// Scenario 3: Provider Resilience & Security Under Stress
// ============================================================================

struct TimedScriptedTransport {
    responses: Mutex<VecDeque<HttpResponse>>,
    timestamps: Mutex<Vec<Instant>>,
    headers: Mutex<Vec<BTreeMap<String, String>>>,
}

impl TimedScriptedTransport {
    fn new(responses: Vec<HttpResponse>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            timestamps: Mutex::new(Vec::new()),
            headers: Mutex::new(Vec::new()),
        }
    }

    fn timestamps(&self) -> Vec<Instant> {
        self.timestamps.lock().expect("lock").clone()
    }

    fn headers(&self) -> Vec<BTreeMap<String, String>> {
        self.headers.lock().expect("lock").clone()
    }
}

#[async_trait]
impl HttpTransport for TimedScriptedTransport {
    async fn send(&self, request: HttpRequest) -> elfin_provider::Result<HttpResponse> {
        self.timestamps.lock().expect("lock").push(Instant::now());
        self.headers.lock().expect("lock").push(request.headers);
        self.responses
            .lock()
            .expect("lock")
            .pop_front()
            .ok_or_else(|| ProviderError::new(ProviderErrorKind::Network, "exhausted script"))
    }
}

fn error_response_with_headers(
    status: u16,
    extra_headers: &[(&str, &str)],
    body: &str,
) -> HttpResponse {
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    for &(k, v) in extra_headers {
        headers.insert(k.to_string(), v.to_string());
    }
    HttpResponse {
        status,
        headers,
        body: Box::pin(stream::iter(vec![Ok(Bytes::from(
            body.as_bytes().to_vec(),
        ))])),
    }
}

fn ok_sse_response(text: &str) -> HttpResponse {
    let f1 = format!(
        "data: {}\n\n",
        json!({
            "id": "chatcmpl-ok",
            "choices": [{
                "index": 0,
                "delta": { "content": text },
                "finish_reason": "stop"
            }],
            "usage": { "prompt_tokens": 12, "completion_tokens": 6, "total_tokens": 18 }
        })
    );
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_string(), "text/event-stream".to_string());
    HttpResponse {
        status: 200,
        headers,
        body: Box::pin(stream::iter(vec![
            Ok(Bytes::from(f1.into_bytes())),
            Ok(Bytes::from(b"data: [DONE]\n\n".to_vec())),
        ])),
    }
}

#[tokio::test]
async fn scenario3_provider_resilience_and_security_under_stress() {
    // 1. Direct contract checks: malformed non-ASCII RFC 3339 header never panics;
    //    429 with 0s vendor reset returns None (falls back to exponential backoff);
    //    503 ignores vendor x-ratelimit-reset-tokens: 60s.
    assert_eq!(parse_rfc3339_timestamp("2026-04-12T10:15:3éZ"), None);
    let now = SystemTime::now();
    let hdr_503 = BTreeMap::from([("x-ratelimit-reset-tokens".to_string(), "60s".to_string())]);
    assert_eq!(
        parse_retry_after_headers_for_status(503, &hdr_503, now),
        None
    );
    let hdr_429_zero =
        BTreeMap::from([("x-ratelimit-reset-requests".to_string(), "0s".to_string())]);
    assert_eq!(
        parse_retry_after_headers_for_status(429, &hdr_429_zero, now),
        None
    );

    // 2. Security: global `extra_headers` attempting to overwrite Authorization / x-api-key
    //    MUST be rejected at ProviderPlugin config validation!
    for forbidden_key in [
        "Authorization",
        "x-api-key",
        "api-key",
        "Proxy-Authorization",
    ] {
        let bad_app = App::new();
        let bad_res = bad_app
            .plugin(
                Arc::new(ProviderPlugin::with_transport(Arc::new(
                    TapeReplayTransport::new(Vec::new()),
                ))),
                json!({
                    "providers": {
                        "oai": {
                            "api": "openai-completions",
                            "base_url": "http://mock.local/v1",
                            "api_key": "sk-real-secret"
                        }
                    },
                    "models": { "m": { "id": "m", "provider": "oai" } },
                    "default_model": "m",
                    "extra_headers": { forbidden_key: "Bearer attacker-spoof" }
                }),
            )
            .await;
        assert!(
            bad_res.is_err(),
            "global extra_headers MUST reject auth header `{forbidden_key}`"
        );
        bad_app.close().await;
    }

    // 3. Full ProviderPlugin + EnginePlugin stress run covering:
    //    (a) HTTP 503 with x-ratelimit-reset-tokens: 60s (while max_retry_after_ms=2000!) -> retries & succeeds;
    //    (b) HTTP 429 with x-ratelimit-reset-requests: 0s -> backs off (>= 20ms, NOT 0ms spin!) & succeeds;
    //    (c) HTTP 429 with malformed non-ASCII RFC 3339 header -> never panics, retries & succeeds;
    //    (d) Global non-auth extra_headers apply alongside intact provider Authorization header.
    let transport = Arc::new(TimedScriptedTransport::new(vec![
        // Run A: 503 with vendor 60s header -> must ignore vendor header on 503 and retry!
        error_response_with_headers(
            503,
            &[("x-ratelimit-reset-tokens", "60s")],
            r#"{"error":{"message":"service temporarily unavailable"}}"#,
        ),
        ok_sse_response("recovered after 503"),
        // Run B: 429 with x-ratelimit-reset-requests: 0s -> must back off (base_delay=40ms), NOT 0ms spin!
        error_response_with_headers(
            429,
            &[("x-ratelimit-reset-requests", "0s")],
            r#"{"error":{"message":"rate limit hit"}}"#,
        ),
        ok_sse_response("backed off after 429 0s"),
        // Run C: 429 with malformed non-ASCII RFC 3339 header -> must never panic!
        error_response_with_headers(
            429,
            &[
                ("anthropic-ratelimit-requests-reset", "2026-04-12T10:15:3éZ"),
                ("retry-after", "2026-04-12T10:15:3éZ"),
            ],
            r#"{"error":{"message":"rate limit with malformed header"}}"#,
        ),
        ok_sse_response("survived malformed non-ascii header"),
    ]));

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(
            Arc::clone(&transport) as Arc<dyn HttpTransport>
        )),
        json!({
            "providers": {
                "oai": {
                    "api": "openai-completions",
                    "base_url": "http://mock.local/v1",
                    "api_key": "sk-real-provider-key"
                }
            },
            "models": { "m": { "id": "m", "provider": "oai" } },
            "default_model": "m",
            "extra_headers": { "x-tenant-trace": "acme-prod" },
            "default_retry": {
                "max_retries": 2,
                "initial_backoff": { "secs": 0, "nanos": 40_000_000 },
                "max_backoff": { "secs": 0, "nanos": 200_000_000 }
            }
        }),
    )
    .await
    .expect("mount provider");
    let engine = mount_engine(&app, EnginePlugin::new(), allow_all_cfg()).await;

    let r1 = engine
        .run(RunRequest::user_text("s3-503", "test 503"), None)
        .await
        .expect("run 503");
    assert_eq!(r1.status, RunStatus::Completed);
    assert_eq!(
        r1.final_message.as_ref().unwrap().text(),
        "recovered after 503"
    );

    let r2 = engine
        .run(RunRequest::user_text("s3-429-0s", "test 429 0s"), None)
        .await
        .expect("run 429 0s");
    assert_eq!(r2.status, RunStatus::Completed);
    assert_eq!(
        r2.final_message.as_ref().unwrap().text(),
        "backed off after 429 0s"
    );

    let r3 = engine
        .run(
            RunRequest::user_text("s3-non-ascii", "test malformed header"),
            None,
        )
        .await
        .expect("run non-ascii");
    assert_eq!(r3.status, RunStatus::Completed);
    assert_eq!(
        r3.final_message.as_ref().unwrap().text(),
        "survived malformed non-ascii header"
    );

    let ts = transport.timestamps();
    assert_eq!(ts.len(), 6, "each of the 3 runs performed 1 retry");
    let backoff_429_0s = ts[3].saturating_duration_since(ts[2]);
    assert!(
        backoff_429_0s >= Duration::from_millis(15),
        "429 with `x-ratelimit-reset-requests: 0s` must back off instead of 0ms spin (elapsed={backoff_429_0s:?})"
    );

    let hdrs = transport.headers();
    for (idx, h) in hdrs.iter().enumerate() {
        let auth = h
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| v.as_str());
        assert_eq!(
            auth,
            Some("Bearer sk-real-provider-key"),
            "request #{idx} must retain provider Authorization header"
        );
        let trace = h
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("x-tenant-trace"))
            .map(|(_, v)| v.as_str());
        assert_eq!(
            trace,
            Some("acme-prod"),
            "request #{idx} must carry legitimate global extra_header"
        );
    }

    app.close().await;
}

// ============================================================================
// Scenario 4: Multi-Turn Recovery Persistence + Strip-Aware UsageCheckpoint +
//             Mid-Stream Steer TurnWithdrawn
// ============================================================================

struct InspectableScriptTransport {
    responses: Mutex<VecDeque<HttpResponse>>,
    bodies: Mutex<Vec<Value>>,
}

impl InspectableScriptTransport {
    fn new(responses: Vec<HttpResponse>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            bodies: Mutex::new(Vec::new()),
        }
    }

    fn bodies(&self) -> Vec<Value> {
        self.bodies.lock().expect("lock").clone()
    }
}

#[async_trait]
impl HttpTransport for InspectableScriptTransport {
    async fn send(&self, request: HttpRequest) -> elfin_provider::Result<HttpResponse> {
        let val: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
        self.bodies.lock().expect("lock").push(val);
        self.responses
            .lock()
            .expect("lock")
            .pop_front()
            .ok_or_else(|| ProviderError::new(ProviderErrorKind::Network, "exhausted"))
    }
}

/// Gated streaming transport for mid-stream steer verification:
/// - Request 0 (Turn 1): completes with text `"Turn 1 committed. "` + tool call `"inspect"`.
/// - Request 1 (Turn 2): emits a first text delta `"Turn 2 tentative draft"` and then blocks
///   until `release_turn2` opens (which NEVER opens during the steer interruption!).
/// - Request 2 (Turn 3 after steer): completes cleanly with `"Turn 3 steered final."`.
struct SteerInterruptTransport {
    call_idx: AtomicUsize,
    release_turn2: Arc<common::Latch>,
    bodies: Mutex<Vec<Value>>,
}

#[async_trait]
impl HttpTransport for SteerInterruptTransport {
    async fn send(&self, request: HttpRequest) -> elfin_provider::Result<HttpResponse> {
        let idx = self.call_idx.fetch_add(1, Ordering::SeqCst);
        let val: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
        self.bodies.lock().expect("lock").push(val);

        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_string(), "text/event-stream".to_string());

        match idx {
            0 => {
                let f1 = format!(
                    "data: {}\n\n",
                    json!({
                        "id": "t1",
                        "choices": [{
                            "index": 0,
                            "delta": {
                                "content": "Turn 1 committed. ",
                                "tool_calls": [{
                                    "index": 0,
                                    "id": "tc_inspect",
                                    "type": "function",
                                    "function": { "name": "inspect", "arguments": "{}" }
                                }]
                            },
                            "finish_reason": "tool_calls"
                        }],
                        "usage": { "prompt_tokens": 20, "completion_tokens": 12 }
                    })
                );
                Ok(HttpResponse {
                    status: 200,
                    headers,
                    body: Box::pin(stream::iter(vec![
                        Ok(Bytes::from(f1.into_bytes())),
                        Ok(Bytes::from(b"data: [DONE]\n\n".to_vec())),
                    ])),
                })
            }
            1 => {
                let gate = Arc::clone(&self.release_turn2);
                let first_chunk = format!(
                    "data: {}\n\n",
                    json!({
                        "id": "t2",
                        "choices": [{
                            "index": 0,
                            "delta": { "content": "Turn 2 tentative draft" }
                        }]
                    })
                );
                let s =
                    stream::unfold((0u8, gate, first_chunk), |(step, gate, chunk)| async move {
                        match step {
                            0 => Some((
                                Ok(Bytes::from(chunk.into_bytes())),
                                (1, gate, String::new()),
                            )),
                            1 => {
                                gate.wait().await;
                                Some((
                                    Ok(Bytes::from(b"data: [DONE]\n\n".to_vec())),
                                    (2, gate, String::new()),
                                ))
                            }
                            _ => None,
                        }
                    });
                Ok(HttpResponse {
                    status: 200,
                    headers,
                    body: Box::pin(s),
                })
            }
            _ => Ok(ok_sse_response("Turn 3 steered final.")),
        }
    }
}

#[tokio::test]
async fn scenario4_recovery_persistence_strip_aware_checkpoint_and_midstream_steer() {
    let sess = TempDirGuard::new("scen4_sess");

    // --- Part A: Image 400 triggers strip_images recovery; retry FAILS with 500;
    //             recovery flag MUST STILL persist across full App reload! ---
    {
        let transport1 = Arc::new(InspectableScriptTransport::new(vec![
            error_response_with_headers(
                400,
                &[],
                r#"{"error":{"code":"invalid_image","message":"Unable to process attached image"}}"#,
            ),
            error_response_with_headers(
                500,
                &[],
                r#"{"error":{"message":"upstream temporary failure during recovery retry"}}"#,
            ),
        ]));
        let app1 = App::new();
        app1.plugin(
            Arc::new(ProviderPlugin::with_transport(
                Arc::clone(&transport1) as Arc<dyn HttpTransport>
            )),
            json!({
                "providers": {
                    "oai": { "api": "openai-completions", "base_url": "http://mock.local/v1", "api_key": "k" }
                },
                "models": { "m": { "id": "m", "provider": "oai" } },
                "default_model": "m",
                "default_retry": {
                    "max_retries": 0,
                    "initial_backoff": { "secs": 0, "nanos": 1_000_000 },
                    "max_backoff": { "secs": 0, "nanos": 1_000_000 }
                }
            }),
        )
        .await
        .expect("mount provider 1");
        app1.plugin(
            Arc::new(SessionPlugin::new()),
            json!({ "data_dir": sess.path().to_string_lossy() }),
        )
        .await
        .expect("mount session 1");
        app1.plugin(Arc::new(ContextPlugin::new()), json!({}))
            .await
            .expect("mount context 1");
        let engine1 = mount_engine(
            &app1,
            EnginePlugin::new(),
            json!({
                "default_model": "m",
                "require_session_service": true,
                "require_context_service": true,
                "approval_mode": "allow_all"
            }),
        )
        .await;

        let req = RunRequest {
            session_id: "scen4-recover".to_string(),
            input: vec![
                UserContent::text("inspect this diagram"),
                UserContent::Image(ImageContent {
                    data: "A".repeat(4000),
                    mime_type: "image/png".to_string(),
                    is_url: false,
                }),
            ],
            ..RunRequest::user_text("scen4-recover", "")
        };
        let res1 = engine1.run(req, None).await.expect("run 1");
        assert_eq!(
            res1.status,
            RunStatus::Failed,
            "recovery retry hit HTTP 500 so run 1 fails"
        );
        assert_eq!(
            transport1.bodies().len(),
            2,
            "initial 400 + failed recovery retry"
        );
        app1.close().await;
    }

    // --- Part B: Boot fresh App #2 against the SAME JSONL session dir!
    //             1) Verify persisted strip_images strips images on the very first attempt (no second 400!).
    //             2) Verify strip-aware UsageCheckpoint avoids phantom stripped-token skew! ---
    {
        let transport2 = Arc::new(InspectableScriptTransport::new(vec![
            ok_sse_response("Reloaded with strip_images active."),
            ok_sse_response("Second turn stayed calibrated without spurious compaction."),
        ]));
        let app2 = App::new();
        app2.plugin(
            Arc::new(ProviderPlugin::with_transport(
                Arc::clone(&transport2) as Arc<dyn HttpTransport>
            )),
            json!({
                "providers": {
                    "oai": { "api": "openai-completions", "base_url": "http://mock.local/v1", "api_key": "k" }
                },
                "models": { "m": { "id": "m", "provider": "oai" } },
                "default_model": "m"
            }),
        )
        .await
        .expect("mount provider 2");
        app2.plugin(
            Arc::new(SessionPlugin::new()),
            json!({ "data_dir": sess.path().to_string_lossy() }),
        )
        .await
        .expect("mount session 2");
        app2.plugin(
            Arc::new(ContextPlugin::new()),
            json!({
                "soft_prune_tokens": 500,
                "hard_compact_tokens": 2000,
                "keep_recent_tool_results": 1,
                "keep_recent_messages": 2,
                "folded_result_min_bytes": 128
            }),
        )
        .await
        .expect("mount context 2");
        let engine2 = mount_engine(
            &app2,
            EnginePlugin::new(),
            json!({
                "default_model": "m",
                "require_session_service": true,
                "require_context_service": true,
                "approval_mode": "allow_all"
            }),
        )
        .await;

        let req_after_reload = RunRequest {
            session_id: "scen4-recover".to_string(),
            input: vec![
                UserContent::text("follow-up with another image"),
                UserContent::Image(ImageContent {
                    data: "B".repeat(4000),
                    mime_type: "image/png".to_string(),
                    is_url: false,
                }),
            ],
            ..RunRequest::user_text("scen4-recover", "")
        };
        let res2 = engine2
            .run(req_after_reload, None)
            .await
            .expect("run 2 after reload");
        assert_eq!(res2.status, RunStatus::Completed);
        assert_eq!(
            transport2.bodies().len(),
            1,
            "persisted strip_images must strip image on first attempt after reload (zero extra 400)"
        );
        let wire_after_reload = serde_json::to_string(&transport2.bodies()[0]).unwrap();
        assert!(
            !wire_after_reload.contains("image_url"),
            "persisted strip_images must prevent image_url from reaching provider: {wire_after_reload}"
        );

        // Verify strip-aware UsageCheckpoint via ContextContractClient::prepare for BOTH
        // strip_images=true AND strip_reasoning=true: huge stripped images/thinking MUST count
        // as 0 delta tokens so calibrated prompt tokens stay < soft_prune_tokens (500)!
        let ctx_client = ContextContractClient::new(&app2.root);
        let prefix = vec![
            Message::user_text("start"),
            Message::Assistant(AssistantMessage {
                content: vec![
                    ContentBlock::Thinking {
                        thinking: "T".repeat(4000),
                        signature: Some("S".repeat(4000)),
                        item_id: None,
                        is_summary: false,
                    },
                    ContentBlock::Text {
                        text: "ok".to_string(),
                        phase: None,
                        item_id: None,
                        is_refusal: false,
                    },
                ],
                api: elfin_ir::Api::OpenAiCompletions,
                provider: "oai".into(),
                model: "m".into(),
                usage: Usage::default(),
                stop_reason: StopReason::Stop,
                error_message: None,
                response_id: None,
                timestamp: 1,
            }),
        ];
        let mut with_stripped_delta = prefix.clone();
        with_stripped_delta.push(Message::User {
            content: vec![
                UserContent::text("short delta"),
                UserContent::Image(ImageContent {
                    data: "C".repeat(8000),
                    mime_type: "image/png".to_string(),
                    is_url: false,
                }),
            ],
            timestamp: 2,
            synthetic: false,
        });
        with_stripped_delta.push(Message::Assistant(AssistantMessage {
            content: vec![
                ContentBlock::Thinking {
                    thinking: "U".repeat(8000),
                    signature: Some("V".repeat(4000)),
                    item_id: None,
                    is_summary: false,
                },
                ContentBlock::Text {
                    text: "done".to_string(),
                    phase: None,
                    item_id: None,
                    is_refusal: false,
                },
            ],
            api: elfin_ir::Api::OpenAiCompletions,
            provider: "oai".into(),
            model: "m".into(),
            usage: Usage::default(),
            stop_reason: StopReason::Stop,
            error_message: None,
            response_id: None,
            timestamp: 3,
        }));

        let uc = UsageCheckpoint {
            measured_prompt_tokens: 180,
            heuristic_prompt_tokens: 0,
            authoritative_len: prefix.len(),
            covered_until: 0,
            pruned_until: 0,
            compaction_level: 0,
            request_fingerprint: context_request_fingerprint(
                Some("m"),
                Some("sys"),
                &[],
                true,
                true,
            ),
            prefix_fingerprint: messages_prefix_fingerprint(&prefix),
            overlay_fingerprint: None,
        };
        let prep_stripped = ctx_client
            .prepare(ContextPrepareRequest {
                session_id: "scen4-cal".to_string(),
                run_id: "r-cal".to_string(),
                turn: 2,
                model_alias: Some("m".to_string()),
                model_context_window: None,
                model_max_output_tokens: None,
                model_reasoning: false,
                summarizer_model: None,
                system_prompt: Some("sys".to_string()),
                messages: with_stripped_delta,
                compaction_checkpoint: None,
                tools: Vec::new(),
                tool_choice: None,
                compaction_level: 0,
                usage_checkpoint: Some(uc),
                strip_images: true,
                strip_reasoning: true,
                live_wire_profile: None,
                checkpoint_overlay: None,
                boundary_compaction: false,
            })
            .await
            .expect("strip-aware prepare");
        assert_eq!(
            prep_stripped.decision.stage,
            CompactionStage::None,
            "strip-aware UsageCheckpoint must NOT inflate with phantom stripped image/reasoning tokens"
        );
        assert!(
            prep_stripped.decision.tokens_before < 300,
            "calibrated tokens_before with stripped images+reasoning should stay ~180+small delta (<300), got {}",
            prep_stripped.decision.tokens_before
        );

        app2.close().await;
    }

    // --- Part C: Mid-stream steer immediately interrupts stalled Turn 2 stream, emits
    //             TurnWithdrawn, preserves Turn 1 committed history, and completes Turn 3! ---
    {
        let release_turn2 = Arc::new(common::Latch::new());
        let steer_transport = Arc::new(SteerInterruptTransport {
            call_idx: AtomicUsize::new(0),
            release_turn2: Arc::clone(&release_turn2),
            bodies: Mutex::new(Vec::new()),
        });
        let tools_svc = Arc::new(MockToolsService {
            specs: vec![ToolSpec::read_only_parallel(tool_def("inspect"))],
            list_calls: Arc::new(AtomicUsize::new(0)),
            exec: Arc::new(|_| Box::pin(async { Ok(ToolExecutionOutput::ok_text("inspected")) })),
        });

        let app3 = App::new();
        app3.plugin(
            Arc::new(ProviderPlugin::with_transport(
                Arc::clone(&steer_transport) as Arc<dyn HttpTransport>
            )),
            json!({
                "providers": {
                    "oai": { "api": "openai-completions", "base_url": "http://mock.local/v1", "api_key": "k" }
                },
                "models": { "m": { "id": "m", "provider": "oai" } },
                "default_model": "m"
            }),
        )
        .await
        .expect("mount provider 3");
        app3.plugin(
            Arc::new(SessionPlugin::new()),
            json!({ "data_dir": sess.path().to_string_lossy() }),
        )
        .await
        .expect("mount session 3");
        app3.plugin(Arc::new(ContextPlugin::new()), json!({}))
            .await
            .expect("mount context 3");
        app3.plugin(Arc::new(MockToolsPlugin { svc: tools_svc }), Config::Null)
            .await
            .expect("mount tools 3");
        let engine3 = mount_engine(
            &app3,
            EnginePlugin::new(),
            json!({
                "default_model": "m",
                "require_session_service": true,
                "require_context_service": true,
                "approval_mode": "allow_all"
            }),
        )
        .await;

        let mut stream = engine3
            .run_stream(
                RunRequest::user_text("scen4-steer", "Inspect workspace and summarize."),
                None,
            )
            .await
            .expect("run_stream steer");

        let mut steered = false;
        let mut withdrawn_event: Option<(u32, String, usize)> = None;
        let mut saw_steer_applied = false;
        let mut turn1_text_seen = false;

        let steer_deadline = Instant::now() + Duration::from_secs(5);
        while let Some(env) = tokio::time::timeout_at(steer_deadline.into(), stream.next())
            .await
            .expect(
                "mid-stream steer must interrupt immediately without waiting for blocked stream",
            )
        {
            match env.event {
                AgentEvent::ModelEvent {
                    turn: 1,
                    event: elfin_engine::AssistantMessageEvent::TextDelta { delta, .. },
                } if delta.contains("Turn 1 committed.") => {
                    turn1_text_seen = true;
                }
                AgentEvent::ModelEvent {
                    turn: 2,
                    event: elfin_engine::AssistantMessageEvent::TextDelta { delta, .. },
                } if delta.contains("Turn 2 tentative draft") && !steered => {
                    steered = true;
                    let outcome = engine3
                        .steer(SteerRequest {
                            session_id: "scen4-steer".to_string(),
                            content: vec![UserContent::text("Pivot immediately to final answer.")],
                        })
                        .expect("enqueue mid-stream steer");
                    assert_eq!(outcome.queued, 1);
                }
                AgentEvent::TurnWithdrawn {
                    turn,
                    reason,
                    withdrawn_chars,
                } => {
                    withdrawn_event = Some((turn, reason, withdrawn_chars));
                }
                AgentEvent::SteerApplied { .. } => {
                    saw_steer_applied = true;
                }
                _ => {}
            }
        }
        let res3 = stream.result().await.expect("steer run result");
        assert_eq!(res3.status, RunStatus::Completed);
        assert!(turn1_text_seen, "expected Turn 1 committed text delta");
        assert!(steered, "expected Turn 2 delta to trigger steer");
        assert!(saw_steer_applied, "expected AgentEvent::SteerApplied");
        let (w_turn, w_reason, w_chars) =
            withdrawn_event.expect("expected AgentEvent::TurnWithdrawn on Turn 2");
        assert_eq!(w_turn, 2);
        assert!(w_reason.contains("steer"), "unexpected reason: {w_reason}");
        assert!(w_chars >= "Turn 2 tentative draft".len());
        assert_eq!(
            res3.final_message.as_ref().unwrap().text(),
            "Turn 3 steered final."
        );

        let snap3 = engine3.get_session("scen4-steer").await.expect("snap 3");
        let all_assistant_text: String = snap3
            .messages
            .iter()
            .filter_map(|m| match m {
                Message::Assistant(a) => Some(a.text()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join(" | ");
        assert!(
            all_assistant_text.contains("Turn 1 committed."),
            "Turn 1 committed message must remain in session history: {all_assistant_text}"
        );
        assert!(
            !all_assistant_text.contains("Turn 2 tentative draft"),
            "withdrawn Turn 2 draft must NOT be committed to session history: {all_assistant_text}"
        );
        assert!(
            all_assistant_text.contains("Turn 3 steered final."),
            "Turn 3 steered answer must be committed: {all_assistant_text}"
        );

        app3.close().await;
    }
}
