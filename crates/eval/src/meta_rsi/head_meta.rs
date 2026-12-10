use crate::app::close_on_error;
use corin::core::run_blocking_io;
use corin::core::{App, CallOptions, CancelToken};
use elfin_context::{
    estimate_context_tokens, ContextPlugin, ContextPolicy, ContextPolicyConfig, ContextView,
    DefaultContextPolicy,
};
use elfin_contracts::EngineContractClient;
use elfin_engine::{
    AssistantMessage, CompactionCheckpoint, ContentBlock, EnginePlugin, Message, RunRequest,
    SessionApprovalPlugin, SessionApprovalService, StopReason, ToolDefinition, ToolResultMessage,
    TurnBudget, Usage, UserContent,
};
use elfin_ir::{Api, ImageContent};
use elfin_provider::{to_canonical_json_vec, ProviderPlugin};
use elfin_tools::ToolsPlugin;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

use crate::rsi::LiveRsiConfig;

use super::kv_bench::run_long_horizon_kv_benchmark;
use super::kv_meta::resolve_live_api_key_ref;
use super::types::{HeadBenchReport, HeadMetaRsiReport, HeadMetaRsiRoundSummary, META_SEQ};
use crate::worktree::{
    check_worktree_scope_sync, cleanup_worktree_sync, commit_worktree_paths_sync,
    create_branch_worktree_sync, delete_branch_sync, find_repo_root_sync, git_head_sha_sync,
    meta_target_dir, run_cargo_in_worktree, run_host_xtask_arch_on_worktree, tail_lines,
};
// ============================================================================
// Clean-HEAD Benchmark (--head-bench) & True HEAD-Baseline Meta-RSI (--meta-rsi-head)
// ============================================================================

fn build_head_bench_tools() -> Vec<ToolDefinition> {
    let names = [
        ("read_file", "Read lines from a workspace file"),
        ("write_file", "Write or overwrite a workspace file"),
        ("edit_file", "Apply an exact text replacement in a file"),
        ("search_files", "Search files matching a glob pattern"),
        ("list_dir", "List directory entries with metadata"),
        ("shell", "Execute a workspace shell command"),
        ("grep", "Search file contents with regex"),
        ("git_status", "Inspect git working tree status"),
        ("git_diff", "Inspect git diff for modified files"),
        ("run_tests", "Run targeted crate unit or integration tests"),
        ("apply_patch", "Apply a unified diff patch"),
        (
            "inspect_symbol",
            "Inspect symbol definitions and call sites",
        ),
    ];
    names
        .iter()
        .map(|(name, desc)| ToolDefinition {
            name: (*name).to_string(),
            description: (*desc).to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Relative workspace path" },
                    "pattern": { "type": "string", "description": "Optional search or filter pattern" },
                    "start_line": { "type": "integer", "minimum": 1, "description": "1-based start line" },
                    "end_line": { "type": "integer", "minimum": 1, "description": "1-based end line" },
                    "include_numbers": { "type": "boolean", "default": true },
                    "mode": { "type": "string", "enum": ["exact", "prefix", "regex"] },
                    "options": {
                        "type": "object",
                        "properties": {
                            "max_results": { "type": "integer" },
                            "context_lines": { "type": "integer" },
                            "tags": { "type": "array", "items": { "type": "string" } }
                        }
                    }
                },
                "required": ["path"]
            }),
            strict: None,
        })
        .collect()
}

fn build_head_bench_messages() -> Vec<Message> {
    let mut msgs = Vec::with_capacity(61);
    msgs.push(Message::user_text(
        "Inspect all 30 modules under crates/engine/src and verify context invariants.",
    ));
    for i in 0..30usize {
        msgs.push(Message::Assistant(AssistantMessage {
            content: vec![ContentBlock::ToolCall {
                id: format!("tc_{i}"),
                name: "read_file".to_string(),
                arguments: json!({
                    "path": format!("crates/engine/src/mod_{i}.rs"),
                    "start_line": 1,
                    "end_line": 120,
                    "include_numbers": true
                }),
                raw_arguments: String::new(),
                parse_error: None,
                incomplete: false,
            }],
            api: Api::OpenAiCompletions,
            provider: "bench".to_string(),
            model: "bench-model".to_string(),
            usage: Usage::default(),
            stop_reason: StopReason::ToolUse,
            error_message: None,
            response_id: None,
            timestamp: (i as u64) * 2 + 1,
        }));

        let mut payload = format!("// file_{i}\npub fn work_{i}() -> usize {{ {i} }}\n");
        while payload.len() < 4096 {
            payload.push_str(&format!(
                "pub fn helper_{i}_line() -> &'static str {{ \"deterministic context fixture\" }}\n"
            ));
        }
        msgs.push(Message::ToolResult(ToolResultMessage {
            tool_call_id: format!("tc_{i}"),
            tool_name: "read_file".to_string(),
            content: vec![UserContent::text(payload)],
            is_error: false,
            timestamp: (i as u64) * 2 + 2,
        }));
    }
    msgs
}

async fn verify_head_bench_semantics(
    policy: &DefaultContextPolicy,
    sys_prompt: &str,
    messages: &[Message],
    tools: &[ToolDefinition],
    checkpoint: &CompactionCheckpoint,
    ctx: &corin::core::Ctx,
    cancel: &CancelToken,
) -> (usize, Result<(), String>) {
    let ascii_tok = estimate_context_tokens(None, &[Message::user_text("a".repeat(400))], &[]);
    if ascii_tok != 100 {
        return (
            0,
            Err(format!(
                "ascii token calibration failed: got {ascii_tok}, expected 100"
            )),
        );
    }

    let cjk_tok = estimate_context_tokens(None, &[Message::user_text("中".repeat(100))], &[]);
    if cjk_tok != 150 {
        return (
            0,
            Err(format!(
                "cjk token calibration failed: got {cjk_tok}, expected 150"
            )),
        );
    }

    let img_msg = Message::User {
        content: vec![UserContent::Image(ImageContent {
            mime_type: "image/png".to_string(),
            data: "A".repeat(500_000),
            is_url: false,
        })],
        timestamp: 1,
        synthetic: false,
    };
    let img_tok = estimate_context_tokens(None, &[img_msg], &[]);
    if img_tok != 1_600 {
        return (
            0,
            Err(format!(
                "image token calibration failed: got {img_tok}, expected 1600"
            )),
        );
    }

    let fixture_tokens = estimate_context_tokens(Some(sys_prompt), messages, tools);
    if !(25_000..=50_000).contains(&fixture_tokens) {
        return (
            fixture_tokens,
            Err(format!(
                "fixture_tokens out of expected [25000, 50000] range: {fixture_tokens}"
            )),
        );
    }

    let prepared = match policy
        .prepare_context(ContextView {
            session_id: "head-bench",
            run_id: "hb-1",
            turn: 30,
            model_alias: Some("bench-model"),
            model_context_window: None,
            model_max_output_tokens: None,
            system_prompt: Some(sys_prompt),
            messages,
            compaction_checkpoint: Some(checkpoint),
            tools,
            tool_choice: None,
            compaction_level: 0,
            usage_checkpoint: None,
            ctx,
            cancel,
        })
        .await
    {
        Ok(p) => p,
        Err(e) => return (fixture_tokens, Err(format!("prepare_context failed: {e}"))),
    };

    if prepared.context.messages.len() != messages.len() {
        return (
            fixture_tokens,
            Err(format!(
                "prepared message len {} != {}",
                prepared.context.messages.len(),
                messages.len()
            )),
        );
    }
    if prepared.new_checkpoint.is_some() {
        return (
            fixture_tokens,
            Err("expected new_checkpoint == None under pinned pruned_until".to_string()),
        );
    }

    for i in 0..24usize {
        let idx = i * 2 + 2;
        let Message::ToolResult(tr) = &prepared.context.messages[idx] else {
            return (
                fixture_tokens,
                Err(format!("expected ToolResult at index {idx}")),
            );
        };
        if tr.content.len() != 1 {
            return (
                fixture_tokens,
                Err(format!(
                    "expected single folded content item at index {idx}"
                )),
            );
        }
        let UserContent::Text { text } = &tr.content[0] else {
            return (
                fixture_tokens,
                Err(format!("expected text content at index {idx}")),
            );
        };
        if !text.starts_with("[pruned old tool_result for `read_file` (ok, ")
            || !text.contains("// file_")
            || !text.contains("bytes")
        {
            return (
                fixture_tokens,
                Err(format!("unexpected folded text at index {idx}: {text}")),
            );
        }
    }

    for i in 24..30usize {
        let idx = i * 2 + 2;
        if prepared.context.messages[idx] != messages[idx] {
            return (
                fixture_tokens,
                Err(format!("recent ToolResult at index {idx} was mutated")),
            );
        }
    }

    let mut extended = messages.to_vec();
    extended.push(Message::Assistant(AssistantMessage {
        content: vec![ContentBlock::ToolCall {
            id: "tc_30".to_string(),
            name: "read_file".to_string(),
            arguments: json!({ "path": "crates/engine/src/mod_30.rs" }),
            raw_arguments: String::new(),
            parse_error: None,
            incomplete: false,
        }],
        api: Api::OpenAiCompletions,
        provider: "bench".to_string(),
        model: "bench-model".to_string(),
        usage: Usage::default(),
        stop_reason: StopReason::ToolUse,
        error_message: None,
        response_id: None,
        timestamp: 61,
    }));
    extended.push(Message::ToolResult(ToolResultMessage {
        tool_call_id: "tc_30".to_string(),
        tool_name: "read_file".to_string(),
        content: vec![UserContent::text("ok")],
        is_error: false,
        timestamp: 62,
    }));

    let next = match policy
        .prepare_context(ContextView {
            session_id: "head-bench",
            run_id: "hb-2",
            turn: 31,
            model_alias: Some("bench-model"),
            model_context_window: None,
            model_max_output_tokens: None,
            system_prompt: Some(sys_prompt),
            messages: &extended,
            compaction_checkpoint: Some(checkpoint),
            tools,
            tool_choice: None,
            compaction_level: 0,
            usage_checkpoint: None,
            ctx,
            cancel,
        })
        .await
    {
        Ok(p) => p,
        Err(e) => {
            return (
                fixture_tokens,
                Err(format!("prepare_context(extended) failed: {e}")),
            )
        }
    };

    if next.new_checkpoint.is_some() {
        return (
            fixture_tokens,
            Err("expected new_checkpoint == None on small append".to_string()),
        );
    }
    if next.context.messages[..prepared.context.messages.len()] != prepared.context.messages[..] {
        return (
            fixture_tokens,
            Err("prefix mutated across append under pinned pruned_until".to_string()),
        );
    }

    (fixture_tokens, Ok(()))
}

/// Run the clean-HEAD semantic + CPU projection/estimation + long-horizon KV benchmark.
pub async fn run_head_benchmark() -> Result<HeadBenchReport, String> {
    let sys_prompt = "You are an autonomous Rust engineering runtime.";
    let tools = build_head_bench_tools();
    let messages = build_head_bench_messages();
    let checkpoint = CompactionCheckpoint {
        covered_until: 0,
        pruned_until: 49,
        summary: String::new(),
        created_at_ms: 0,
        folded_min_bytes: None,
    };
    let policy = DefaultContextPolicy::new(ContextPolicyConfig {
        soft_prune_tokens: 25_000,
        hard_compact_tokens: 45_000,
        keep_recent_tool_results: 6,
        keep_recent_messages: 8,
        folded_result_min_bytes: 256,
        ..ContextPolicyConfig::default()
    });

    let app = App::new();
    let cancel = CancelToken::new();
    let (fixture_tokens, sem_res) = verify_head_bench_semantics(
        &policy,
        sys_prompt,
        &messages,
        &tools,
        &checkpoint,
        &app.root,
        &cancel,
    )
    .await;

    for _ in 0..10 {
        std::hint::black_box(estimate_context_tokens(Some(sys_prompt), &messages, &tools));
        let prepared = match policy
            .prepare_context(ContextView {
                session_id: "head-bench",
                run_id: "hb-warm",
                turn: 30,
                model_alias: Some("bench-model"),
                model_context_window: None,
                model_max_output_tokens: None,
                system_prompt: Some(sys_prompt),
                messages: &messages,
                compaction_checkpoint: Some(&checkpoint),
                tools: &tools,
                tool_choice: None,
                compaction_level: 0,
                usage_checkpoint: None,
                ctx: &app.root,
                cancel: &cancel,
            })
            .await
        {
            Ok(prepared) => prepared,
            Err(err) => {
                app.close().await;
                return Err(format!("warmup prepare_context: {err}"));
            }
        };
        let _ = std::hint::black_box(prepared);
    }

    let mut est_samples = Vec::with_capacity(7);
    for _ in 0..7 {
        let t0 = Instant::now();
        for _ in 0..40 {
            std::hint::black_box(estimate_context_tokens(Some(sys_prompt), &messages, &tools));
        }
        est_samples.push((t0.elapsed().as_micros() as u64) / 40);
    }
    est_samples.sort_unstable();
    let estimate_p50_us = est_samples[3];

    let mut proj_samples = Vec::with_capacity(7);
    for _ in 0..7 {
        let t0 = Instant::now();
        for _ in 0..25 {
            let p = match policy
                .prepare_context(ContextView {
                    session_id: "head-bench",
                    run_id: "hb-bench",
                    turn: 30,
                    model_alias: Some("bench-model"),
                    model_context_window: None,
                    model_max_output_tokens: None,
                    system_prompt: Some(sys_prompt),
                    messages: &messages,
                    compaction_checkpoint: Some(&checkpoint),
                    tools: &tools,
                    tool_choice: None,
                    compaction_level: 0,
                    usage_checkpoint: None,
                    ctx: &app.root,
                    cancel: &cancel,
                })
                .await
            {
                Ok(p) => p,
                Err(err) => {
                    app.close().await;
                    return Err(format!("bench prepare_context: {err}"));
                }
            };
            std::hint::black_box(p);
        }
        proj_samples.push((t0.elapsed().as_micros() as u64) / 25);
    }
    proj_samples.sort_unstable();
    let projection_p50_us = proj_samples[3];

    app.close().await;

    // Benchmark provider canonical wire serialization (including tool schemas & base64 payload)
    // so provider request serialization stays inside the measured performance boundary.
    let provider_payload = json!({
        "model": "bench-model",
        "stream": true,
        "tools": tools,
        "messages": messages,
    });
    let mut canon_samples: Vec<u64> = Vec::with_capacity(7);
    for _ in 0..7 {
        let t0 = Instant::now();
        for _ in 0..10 {
            let bytes = to_canonical_json_vec(&provider_payload)
                .map_err(|e| format!("bench to_canonical_json_vec: {e}"))?;
            std::hint::black_box(bytes);
        }
        canon_samples.push((t0.elapsed().as_micros() as u64) / 10);
    }
    canon_samples.sort_unstable();
    let provider_canonical_json_p50_us = canon_samples[3];

    let long_horizon = run_long_horizon_kv_benchmark().await?;
    let (semantic_checks_passed, failure_reason) = match sem_res {
        Ok(()) => (true, None),
        Err(reason) => (false, Some(reason)),
    };

    Ok(HeadBenchReport {
        semantic_checks_passed,
        projection_p50_us,
        estimate_p50_us,
        provider_canonical_json_p50_us,
        fixture_tokens,
        long_horizon,
        failure_reason,
    })
}

fn meta_worktree_base_dir() -> PathBuf {
    std::env::temp_dir()
}

fn create_clean_head_worktree_sync(repo_root: &Path) -> Result<(PathBuf, String), String> {
    let seq = META_SEQ.fetch_add(1, Ordering::Relaxed);
    let branch = format!("meta-rsi/head-opt-{}-{seq}", std::process::id());
    let wt = meta_worktree_base_dir().join(format!("corin_head_wt_{}_{seq}", std::process::id()));
    create_branch_worktree_sync(repo_root, &branch, &wt)?;
    Ok((wt, branch))
}

fn commit_winning_worktree_sync(wt: &Path, summary: &str) -> Result<(String, String), String> {
    let msg = format!("perf(engine): autonomous Meta-RSI optimization ({summary})");
    commit_worktree_paths_sync(wt, &["crates/context/src", "crates/engine/src"], &msg)
}

struct HeadGateEvalOutput {
    scope_clean: bool,
    arch_passed: bool,
    engine_tests_passed: bool,
    clippy_passed: bool,
    golden_eval_passed: bool,
    head_bench: Option<HeadBenchReport>,
    failure_summary: Option<String>,
}

fn evaluate_head_worktree_gates_sync(
    host_repo_root: &Path,
    wt: &Path,
    target_dir: &Path,
) -> HeadGateEvalOutput {
    if let Err(reason) =
        check_worktree_scope_sync(wt, &["crates/context/src/", "crates/engine/src/"])
    {
        return HeadGateEvalOutput {
            scope_clean: false,
            arch_passed: false,
            engine_tests_passed: false,
            clippy_passed: false,
            golden_eval_passed: false,
            head_bench: None,
            failure_summary: Some(reason),
        };
    }

    let arch_res = run_host_xtask_arch_on_worktree(host_repo_root, target_dir, wt);
    if let Err(e) = arch_res {
        return HeadGateEvalOutput {
            scope_clean: true,
            arch_passed: false,
            engine_tests_passed: false,
            clippy_passed: false,
            golden_eval_passed: false,
            head_bench: None,
            failure_summary: Some(format!(
                "host xtask arch guard failed:\n{}",
                tail_lines(&e, 15)
            )),
        };
    }

    let engine_res = run_cargo_in_worktree(
        wt,
        target_dir,
        &[
            "test",
            "--locked",
            "--offline",
            "-p",
            "elfin-engine",
            "-p",
            "elfin-context",
        ],
        true,
        600,
    );
    if let Err(e) = engine_res {
        return HeadGateEvalOutput {
            scope_clean: true,
            arch_passed: true,
            engine_tests_passed: false,
            clippy_passed: false,
            golden_eval_passed: false,
            head_bench: None,
            failure_summary: Some(format!(
                "engine tests/compile failed:\n{}",
                tail_lines(&e, 30)
            )),
        };
    }

    let clippy_res = run_cargo_in_worktree(
        wt,
        target_dir,
        &[
            "clippy",
            "--locked",
            "--offline",
            "-p",
            "elfin-engine",
            "-p",
            "elfin-context",
            "-p",
            "elfin-eval",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
        true,
        600,
    );
    if let Err(e) = clippy_res {
        return HeadGateEvalOutput {
            scope_clean: true,
            arch_passed: true,
            engine_tests_passed: true,
            clippy_passed: false,
            golden_eval_passed: false,
            head_bench: None,
            failure_summary: Some(format!("clippy failed:\n{}", tail_lines(&e, 25))),
        };
    }

    let golden_res = run_cargo_in_worktree(
        wt,
        target_dir,
        &[
            "run",
            "--locked",
            "--offline",
            "-p",
            "elfin-eval",
            "--",
            "--bench-iters",
            "0",
        ],
        true,
        600,
    );
    let golden_eval_passed = golden_res.is_ok();

    let hb_res = run_cargo_in_worktree(
        wt,
        target_dir,
        &[
            "run",
            "--locked",
            "--offline",
            "-p",
            "elfin-eval",
            "--",
            "--head-bench",
            "--json",
        ],
        true,
        600,
    );
    let head_bench = hb_res
        .as_ref()
        .ok()
        .and_then(|s| serde_json::from_str::<HeadBenchReport>(s.trim()).ok());

    let mut failures = Vec::new();
    if let Err(e) = golden_res {
        failures.push(format!("golden eval failed:\n{}", tail_lines(&e, 12)));
    }
    if let Err(e) = hb_res {
        failures.push(format!("--head-bench failed:\n{}", tail_lines(&e, 12)));
    } else if head_bench.is_none() {
        failures.push("failed parsing HeadBenchReport JSON".to_string());
    }

    HeadGateEvalOutput {
        scope_clean: true,
        arch_passed: true,
        engine_tests_passed: true,
        clippy_passed: true,
        golden_eval_passed,
        head_bench,
        failure_summary: if failures.is_empty() {
            None
        } else {
            Some(failures.join("; "))
        },
    }
}

fn check_head_pareto_improvement(
    base: &HeadBenchReport,
    cand: &HeadBenchReport,
) -> Result<String, String> {
    if !cand.semantic_checks_passed {
        return Err(format!(
            "semantic checks failed: {}",
            cand.failure_reason.as_deref().unwrap_or("unknown")
        ));
    }
    if !cand.long_horizon.task_passed {
        return Err(format!(
            "long_horizon task failed: {}",
            cand.long_horizon
                .failure_reason
                .as_deref()
                .unwrap_or("unknown")
        ));
    }
    if cand.long_horizon.max_turn_tokens > 10_000 {
        return Err(format!(
            "max_turn_tokens {} exceeded 10000",
            cand.long_horizon.max_turn_tokens
        ));
    }
    if cand.long_horizon.prefix_break_turns > base.long_horizon.prefix_break_turns {
        return Err(format!(
            "prefix_break_turns regressed: cand={} > base={}",
            cand.long_horizon.prefix_break_turns, base.long_horizon.prefix_break_turns
        ));
    }
    if cand.long_horizon.cache_hit_rate + 1e-6 < base.long_horizon.cache_hit_rate {
        return Err(format!(
            "cache_hit_rate regressed: cand={:.4} < base={:.4}",
            cand.long_horizon.cache_hit_rate, base.long_horizon.cache_hit_rate
        ));
    }
    if cand.long_horizon.total_uncached_tokens > base.long_horizon.total_uncached_tokens {
        return Err(format!(
            "total_uncached_tokens regressed: cand={} > base={}",
            cand.long_horizon.total_uncached_tokens, base.long_horizon.total_uncached_tokens
        ));
    }
    if cand.projection_p50_us > base.projection_p50_us {
        return Err(format!(
            "projection_p50_us regressed: cand={}us > base={}us",
            cand.projection_p50_us, base.projection_p50_us
        ));
    }

    let cpu_improved = base.projection_p50_us > 0
        && cand.projection_p50_us.saturating_mul(100) <= base.projection_p50_us.saturating_mul(70)
        && cand.estimate_p50_us <= base.estimate_p50_us;
    let kv_improved = cand.long_horizon.prefix_break_turns < base.long_horizon.prefix_break_turns
        && cand.long_horizon.cache_hit_rate > base.long_horizon.cache_hit_rate + 0.01
        && cand.long_horizon.total_uncached_tokens < base.long_horizon.total_uncached_tokens;

    if !cpu_improved && !kv_improved {
        return Err(format!(
            "Pareto threshold not met (need >=30% faster projection_p50_us without estimate regression, OR fewer prefix breaks + >1% higher cache_hit_rate): cand(proj={}us, est={}us, hit={:.2}%, breaks={}) vs base(proj={}us, est={}us, hit={:.2}%, breaks={})",
            cand.projection_p50_us,
            cand.estimate_p50_us,
            cand.long_horizon.cache_hit_rate * 100.0,
            cand.long_horizon.prefix_break_turns,
            base.projection_p50_us,
            base.estimate_p50_us,
            base.long_horizon.cache_hit_rate * 100.0,
            base.long_horizon.prefix_break_turns,
        ));
    }

    Ok(format!(
        "proj_p50 {}us -> {}us, est_p50 {}us -> {}us, kv_hit {:.1}% -> {:.1}%, breaks {} -> {}, uncached {} -> {}",
        base.projection_p50_us,
        cand.projection_p50_us,
        base.estimate_p50_us,
        cand.estimate_p50_us,
        base.long_horizon.cache_hit_rate * 100.0,
        cand.long_horizon.cache_hit_rate * 100.0,
        base.long_horizon.prefix_break_turns,
        cand.long_horizon.prefix_break_turns,
        base.long_horizon.total_uncached_tokens,
        cand.long_horizon.total_uncached_tokens,
    ))
}

/// Live Second-Order Meta-RSI starting directly from clean `HEAD` (zero synthetic regressions)
/// under 5-gate Pareto governance, retaining the verified winning patch on a local git branch.
pub async fn run_meta_rsi_head_live(cfg: LiveRsiConfig) -> Result<HeadMetaRsiReport, String> {
    let api_key_ref = resolve_live_api_key_ref()?;
    let started = Instant::now();
    let repo_root = run_blocking_io(CancelToken::new(), |_| find_repo_root_sync())
        .await
        .map_err(|e| format!("repo root blocking error: {e}"))??;
    let rr_sha = repo_root.clone();
    let base_commit = run_blocking_io(CancelToken::new(), move |_| git_head_sha_sync(&rr_sha))
        .await
        .map_err(|e| format!("head sha blocking error: {e}"))??;

    let rr_wt = repo_root.clone();
    let (wt, branch) = run_blocking_io(CancelToken::new(), move |_| {
        create_clean_head_worktree_sync(&rr_wt)
    })
    .await
    .map_err(|e| format!("clean worktree blocking error: {e}"))??;

    let res = run_meta_rsi_head_live_in_wt(
        &cfg,
        api_key_ref,
        &repo_root,
        &base_commit,
        &wt,
        &branch,
        started,
    )
    .await;

    let rr_c = repo_root.clone();
    let wt_c = wt.clone();
    let branch_c = branch.clone();
    let delete_branch = !res.as_ref().map(|r| r.passed).unwrap_or(false);
    let _ = run_blocking_io(CancelToken::new(), move |_| {
        cleanup_worktree_sync(&rr_c, &wt_c);
        if delete_branch {
            delete_branch_sync(&rr_c, &branch_c);
        }
    })
    .await;

    res
}

async fn run_meta_rsi_head_live_in_wt(
    cfg: &LiveRsiConfig,
    api_key_ref: &str,
    host_repo_root: &Path,
    base_commit: &str,
    wt: &Path,
    branch: &str,
    started: Instant,
) -> Result<HeadMetaRsiReport, String> {
    let target_dir = meta_target_dir();
    let wt_b = wt.to_path_buf();
    let td_b = target_dir.clone();
    let base_bench = run_blocking_io(CancelToken::new(), move |_| {
        let raw = run_cargo_in_worktree(
            &wt_b,
            &td_b,
            &[
                "run",
                "--locked",
                "--offline",
                "-p",
                "elfin-eval",
                "--",
                "--head-bench",
                "--json",
            ],
            true,
            600,
        )?;
        serde_json::from_str::<HeadBenchReport>(raw.trim())
            .map_err(|e| format!("parse baseline HeadBenchReport: {e}"))
    })
    .await
    .map_err(|e| format!("head baseline blocking error: {e}"))??;

    let app = App::new();
    let (app, _) = close_on_error(
        app.plugin(
            Arc::new(ProviderPlugin::new()),
            crate::runner::build_live_provider_config_with_alias(
                &cfg.base_url,
                &cfg.model,
                api_key_ref,
                "proposer",
                4096,
            ),
        )
        .await
        .map_err(|e| format!("mount live provider: {e}")),
        app,
    )
    .await?;
    let (app, _) = close_on_error(
        app.plugin(
            Arc::new(ToolsPlugin::new()),
            json!({
                "workspace_root": wt.to_string_lossy(),
                "enable_shell": true,
                "shell_env_allowlist": [
                    "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR",
                    "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH",
                    "RUSTUP_HOME", "RUSTUP_TOOLCHAIN", "CARGO_HOME", "RUSTC", "CARGO", "RUSTFLAGS",
                    "CARGO_TARGET_DIR", "LOCALAPPDATA"
                ]
            }),
        )
        .await
        .map_err(|e| format!("mount live tools: {e}")),
        app,
    )
    .await?;
    let (app, _) = close_on_error(
        app.plugin(
            Arc::new(SessionApprovalPlugin::new(Arc::new(
                SessionApprovalService::new(),
            ))),
            json!({}),
        )
        .await
        .map_err(|e| format!("mount live approval: {e}")),
        app,
    )
    .await?;

    let sys = "You are an autonomous Rust runtime performance engineer optimizing clean `elfin` HEAD (zero synthetic regressions).\n\
        Rules:\n\
        1. Only modify files under `crates/context/src/` or `crates/engine/src/` (never edit `crates/eval/`, tests, `Cargo.toml`, or `xtask/`).\n\
        2. Read `crates/context/src/policy.rs`, `crates/context/src/estimate.rs`, and `crates/context/src/prune.rs` (`DefaultContextPolicy`, `project_messages`, `estimate_context_tokens`, `estimate_text_tokens`, `message_len_and_tokens`, `fold_tool_result`) to diagnose real hot-path CPU allocations, repeated JSON serialization, and redundant scans/clones.\n\
        3. Prefer simple, stateless, zero-allocation hot-path optimizations (e.g., ASCII fast paths, zero-alloc JSON value traversal, avoiding redundant scans/clones/allocations) over complex stateful caches or global locks.\n\
        4. Keep ALL semantic invariants intact: exact ASCII/CJK/image token calibration, exact `[pruned old tool_result ...]` formatting, `pruned_until` hysteresis watermark, `compaction_level` escalation, and zero `std::fs` / `Command::output()` / `.spawn()` inside `async fn`.\n\
        5. Make clean incremental edits and verify via `shell` with `CARGO_TARGET_DIR` set to the pre-warmed target dir using `cargo test --locked --offline -p elfin-context -p elfin-engine` and `cargo clippy --locked --offline -p elfin-context -p elfin-engine --all-targets -- -D warnings` before finishing.";

    let (app, _) = close_on_error(
        app.plugin(Arc::new(ContextPlugin::new()), json!({}))
            .await
            .map_err(|e| format!("mount live context: {e}")),
        app,
    )
    .await?;
    let (app, _) = close_on_error(
        app.plugin(
            Arc::new(EnginePlugin::new()),
            json!({ "default_model": "proposer", "approval_mode": "allow_all", "default_system_prompt": sys }),
        )
        .await
        .map_err(|e| format!("mount live engine: {e}")),
        app,
    )
    .await?;

    let engine = EngineContractClient::new(&app.root);
    let session_id = "meta-rsi-head";
    let mut rounds = Vec::new();
    let mut promoted = false;
    let mut final_bench = base_bench.clone();
    let mut winning_branch = None;
    let mut winning_commit = None;
    let mut diff_stat = None;

    let est_pct = if base_bench.projection_p50_us > 0 {
        (base_bench.estimate_p50_us as f64 / base_bench.projection_p50_us as f64) * 100.0
    } else {
        0.0
    };
    let mut feedback = format!(
        "Clean HEAD baseline (`{base_commit}`):\n\
         - `projection_p50_us`: {} us\n\
         - `estimate_p50_us`: {} us (~{est_pct:.0}% of `projection_p50_us`)\n\
         - `fixture_tokens`: {}\n\
         - `long_horizon`: task_passed={}, turns={}, cache_hit_rate={:.2}%, prefix_break_turns={}, total_uncached_tokens={}\n\
         Pre-warmed CARGO_TARGET_DIR: `{}`\n\
         Goal: optimize `crates/context/src/` or `crates/engine/src/` so `projection_p50_us` drops by >=30% (with `estimate_p50_us` <= baseline and zero KV-cache regression) OR `long_horizon` improves Pareto cleanly, while passing all 5 gates (`scope`, `xtask arch`, full `elfin-engine` tests, `clippy -D warnings`, golden eval 6/6, and `--head-bench` semantic checks).",
        base_bench.projection_p50_us,
        base_bench.estimate_p50_us,
        base_bench.fixture_tokens,
        base_bench.long_horizon.task_passed,
        base_bench.long_horizon.turns,
        base_bench.long_horizon.cache_hit_rate * 100.0,
        base_bench.long_horizon.prefix_break_turns,
        base_bench.long_horizon.total_uncached_tokens,
        target_dir.display(),
    );

    for round in 1..=cfg.max_rounds.max(1) {
        let mut req = RunRequest::user_text(session_id, feedback.clone());
        req.budget = Some(TurnBudget {
            max_turns: Some(26),
            max_tool_calls: Some(36),
            max_wall_time_ms: Some(240_000),
            max_cost_usd: None,
        });
        let res = engine.run_with(req, CallOptions::new()).await;
        let (turns, tool_calls, in_tok, out_tok, cache_tok) = match res {
            Ok(r) => (
                r.turns,
                r.tool_calls,
                r.usage.input,
                r.usage.output,
                r.usage.cache_read,
            ),
            Err(_) => (0, 0, 0, 0, 0),
        };
        let llm_hit = if in_tok + cache_tok == 0 {
            0.0
        } else {
            cache_tok as f64 / (in_tok + cache_tok) as f64
        };

        let hr_g = host_repo_root.to_path_buf();
        let wt_g = wt.to_path_buf();
        let td_g = target_dir.clone();
        let g = match run_blocking_io(CancelToken::new(), move |_| {
            evaluate_head_worktree_gates_sync(&hr_g, &wt_g, &td_g)
        })
        .await
        .map_err(|e| format!("head gate blocking error: {e}"))
        {
            Ok(g) => g,
            Err(err) => {
                app.close().await;
                return Err(err);
            }
        };

        let pareto_res = g
            .head_bench
            .as_ref()
            .ok_or_else(|| {
                g.failure_summary
                    .clone()
                    .unwrap_or_else(|| "missing head_bench".to_string())
            })
            .and_then(|hb| check_head_pareto_improvement(&base_bench, hb));

        let ok = g.scope_clean
            && g.arch_passed
            && g.engine_tests_passed
            && g.clippy_passed
            && g.golden_eval_passed
            && pareto_res.is_ok();

        let reason = match (ok, pareto_res.as_ref()) {
            (true, Ok(msg)) => msg.clone(),
            _ => g
                .failure_summary
                .clone()
                .or_else(|| pareto_res.as_ref().err().cloned())
                .unwrap_or_else(|| "gate failed".to_string()),
        };

        rounds.push(HeadMetaRsiRoundSummary {
            round,
            round_id: format!("head-live-r{round}"),
            agent_turns: turns,
            agent_tool_calls: tool_calls,
            input_tokens: in_tok,
            output_tokens: out_tok,
            cache_read_tokens: cache_tok,
            llm_cache_hit_rate: llm_hit,
            scope_clean: g.scope_clean,
            arch_passed: g.arch_passed,
            engine_tests_passed: g.engine_tests_passed,
            clippy_passed: g.clippy_passed,
            golden_eval_passed: g.golden_eval_passed,
            head_bench: g.head_bench.clone(),
            pareto_improved: pareto_res.is_ok(),
            decision: if ok {
                "promoted".to_string()
            } else {
                "rejected_at_gate".to_string()
            },
            reason: reason.clone(),
        });

        if ok {
            if let Some(hb) = g.head_bench {
                final_bench = hb;
            }
            let wt_c = wt.to_path_buf();
            let reason_c = reason.clone();
            let commit_result = run_blocking_io(CancelToken::new(), move |_| {
                commit_winning_worktree_sync(&wt_c, &reason_c)
            })
            .await
            .map_err(|e| format!("commit winning blocking error: {e}"))
            .and_then(|result| result);
            let (sha, stat) = match commit_result {
                Ok(committed) => committed,
                Err(err) => {
                    app.close().await;
                    return Err(err);
                }
            };
            winning_branch = Some(branch.to_string());
            winning_commit = Some(sha);
            diff_stat = Some(stat);
            promoted = true;
            break;
        }

        feedback = format!(
            "Round {round} rejected by 5-gate Pareto controller: {reason}\n\
             Inspect and refine your optimization under `crates/context/src/` or `crates/engine/src/` and re-verify."
        );
    }

    app.close().await;
    Ok(HeadMetaRsiReport {
        passed: promoted,
        mode: format!("head_live_{}", cfg.model),
        base_commit: base_commit.to_string(),
        baseline: base_bench,
        final_bench,
        winning_branch,
        winning_commit,
        diff_stat,
        rounds,
        total_elapsed_ms: started.elapsed().as_millis() as u64,
    })
}
