//! Deterministic offline eval & dispatch benchmark runner.
//!
//! All filesystem setup/teardown and assertion reads run via `corin::core::run_blocking_io`
//! so zero blocking I/O occurs on Tokio worker threads.

use crate::app::close_on_error;
use crate::prod_stack::{
    apply_prod_stack_engine_defaults, grant_eval_fail_closed_write_ask_rule,
    mount_prod_stack_on_app, summarize_prod_stack_reports, ProdStackGuard, ProdStackOptions,
    ProdStackReport,
};
use crate::types::{
    percentile_u64, CategorySummary, DispatchBenchResult, EvalAssertion, EvalCase, EvalCaseResult,
    EvalReport, EVAL_REPORT_SCHEMA_VERSION,
};
use bytes::Bytes;
use corin::core::run_blocking_io;
use corin::core::sync::Mutex;
use corin::core::{App, CallOptions, CancelToken, TraceRecord, TraceSink};
use elfin_contracts::EngineContractClient;
use elfin_engine::{
    ContentBlock, EnginePlugin, Message, RunRequest, RunStatus, TurnBudget, UserContent,
};
use elfin_ir::PermissionMode;
use elfin_provider::{
    HttpRequest, HttpResponse, HttpTransport, ProviderError, ProviderErrorKind, ProviderPlugin,
};
use elfin_session::SessionPlugin;
use elfin_tools::{ToolsPlugin, ToolsPluginConfig};
use futures_util::stream;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

static EVAL_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct ScriptedEvalTransport {
    queue: Mutex<VecDeque<String>>,
    first_chunk: Arc<std::sync::OnceLock<Instant>>,
}

#[async_trait::async_trait]
impl HttpTransport for ScriptedEvalTransport {
    async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
        let sse = self.queue.lock().pop_front().ok_or_else(|| {
            ProviderError::new(
                ProviderErrorKind::Protocol,
                "scripted eval SSE queue exhausted",
            )
        })?;
        let bytes = Bytes::from(sse);
        let first_chunk = self.first_chunk.clone();
        Ok(HttpResponse {
            status: 200,
            headers: BTreeMap::from([("content-type".into(), "text/event-stream".into())]),
            body: Box::pin(stream::once(async move {
                first_chunk.get_or_init(Instant::now);
                Ok(bytes)
            })),
        })
    }
}

/// Deterministic, stateless answers for scripted approval prompts. Session
/// rule ownership remains with permission@1 when running the production stack.
struct ScriptedApproval(Vec<String>);

impl elfin_contracts::ApprovalProvider for ScriptedApproval {
    fn approve(
        &self,
        req: elfin_ir::ApprovalRequest,
        cancel: CancelToken,
    ) -> corin::core::BoxFuture<Result<elfin_contracts::ApprovalDecision, corin::ErrorPayload>>
    {
        let allowed = req.session_id == "eval-session"
            && self
                .0
                .iter()
                .any(|name| name == "*" || *name == req.tool_name);
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(elfin_contracts::approval_cancelled_error(
                    "approval cancelled",
                ));
            }
            Ok(if allowed {
                elfin_contracts::ApprovalDecision::Approve
            } else {
                elfin_contracts::ApprovalDecision::Deny {
                    reason: "no approval rule or fallback provider (fail-closed)".into(),
                }
            })
        })
    }
}

struct TraceCollector(Arc<Mutex<Vec<TraceRecord>>>);

impl TraceSink for TraceCollector {
    fn record(&self, record: TraceRecord) {
        self.0.lock().push(record);
    }
}

fn prepare_eval_dirs_sync(
    case_id: &str,
    files: &BTreeMap<String, Vec<u8>>,
    with_session_dir: bool,
) -> std::io::Result<(PathBuf, PathBuf, Option<PathBuf>)> {
    let seq = EVAL_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let safe_id: String = case_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let root =
        std::env::temp_dir().join(format!("elfin_eval_{safe_id}_{}_{seq}", std::process::id()));
    let ws = root.join("workspace");
    std::fs::create_dir_all(&ws)?;
    for (rel, bytes) in files {
        let target = ws.join(rel);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&target, bytes)?;
    }
    let session_dir = if with_session_dir {
        let sd = root.join("sessions");
        std::fs::create_dir_all(&sd)?;
        Some(sd)
    } else {
        None
    };
    Ok((root, ws, session_dir))
}

fn read_workspace_text_sync(ws: &Path, rel: &str) -> std::io::Result<String> {
    std::fs::read_to_string(ws.join(rel))
}

fn cleanup_dir_sync(root: &Path) {
    let _ = std::fs::remove_dir_all(root);
}

#[derive(Debug, Clone, Default)]
pub struct EvalRunner {
    prod_stack: ProdStackOptions,
}

impl EvalRunner {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_prod_stack(prod_stack: ProdStackOptions) -> Self {
        Self { prod_stack }
    }

    pub fn prod_stack(&self) -> &ProdStackOptions {
        &self.prod_stack
    }

    pub async fn run_case(&self, case: &EvalCase) -> EvalCaseResult {
        let started = Instant::now();
        let mut failure_reasons = Vec::new();
        let files = case.workspace_files.clone();
        let case_id = case.id.clone();
        let use_persistent = case.use_persistent_session
            || (self.prod_stack.enabled && self.prod_stack.enable_session);

        let setup_failure = |reason| {
            let elapsed_ms = started.elapsed().as_millis() as u64;
            EvalCaseResult {
                id: case.id.clone(),
                category: case.category.clone(),
                elapsed_ms,
                setup_ms: elapsed_ms,
                failure_reasons: vec![reason],
                ..Default::default()
            }
        };
        let (root_dir, ws_dir, session_dir) = match run_blocking_io(CancelToken::new(), move |_| {
            prepare_eval_dirs_sync(&case_id, &files, use_persistent)
        })
        .await
        {
            Ok(Ok(paths)) => paths,
            Ok(Err(e)) => return setup_failure(format!("workspace setup failed: {e}")),
            Err(e) => return setup_failure(format!("workspace setup blocking error: {e}")),
        };

        let app = App::new();
        let traces = Arc::new(Mutex::new(Vec::new()));
        app.set_trace_sink(Arc::new(TraceCollector(Arc::clone(&traces))));

        let transport = Arc::new(ScriptedEvalTransport {
            queue: Mutex::new(case.scripted_sse.clone().into()),
            first_chunk: Default::default(),
        });
        if let Err(e) = app
            .plugin(
                Arc::new(ProviderPlugin::with_transport(transport.clone())),
                json!({
                    "providers": {
                        "eval": {
                            "api": "openai-completions",
                            "base_url": "https://eval.invalid/v1",
                            "api_key": "sk-eval"
                        }
                    },
                    "models": {
                        "eval-model": {
                            "id": "eval-model",
                            "provider": "eval",
                            "context_window": 128000
                        }
                    },
                    "default_model": "eval-model"
                }),
            )
            .await
        {
            failure_reasons.push(format!("mount provider@1 failed: {e}"));
        }

        let approval = elfin_permission::ApprovalPlugin::new(Arc::new(ScriptedApproval(
            case.pre_allowed_tools.clone(),
        )));
        if let Err(e) = app.plugin(Arc::new(approval), json!({})).await {
            failure_reasons.push(format!("mount approval@1 failed: {e}"));
        }

        let mut engine_cfg = json!({
            "default_model": "eval-model",
            "approval_mode": case.approval_mode
        });
        let mut prod_guard: Option<ProdStackGuard> = None;
        let tools_started = Instant::now();
        let mut tools_mount_ms = 0;
        if self.prod_stack.enabled {
            let mut case_prod_opts = self.prod_stack.clone();
            if case.approval_mode == "fail_closed_writes"
                && case_prod_opts.permission_mode == PermissionMode::BypassPermissions
            {
                case_prod_opts.permission_mode = PermissionMode::AcceptEdits;
            }
            let tools_cfg = ToolsPluginConfig {
                workspace_root: Some(ws_dir.to_string_lossy().into_owned()),
                enable_shell: case.enable_shell,
                ..Default::default()
            };
            match mount_prod_stack_on_app(
                &app,
                &ws_dir,
                &case_prod_opts,
                tools_cfg,
                session_dir.clone(),
            )
            .await
            {
                Ok(guard) => {
                    if case.approval_mode == "fail_closed_writes" {
                        if let Err(e) =
                            grant_eval_fail_closed_write_ask_rule(&app, "eval-session").await
                        {
                            failure_reasons.push(e);
                        }
                    }
                    tools_mount_ms = guard.host_handle().tools_mount_ms;
                    prod_guard = Some(guard);
                }
                Err(e) => {
                    failure_reasons.push(format!("mount prod-stack failed: {e}"));
                }
            }
            apply_prod_stack_engine_defaults(&mut engine_cfg, &case_prod_opts);
        } else {
            if let Err(e) = app
                .plugin(
                    Arc::new(ToolsPlugin::new()),
                    json!({
                        "workspace_root": ws_dir.to_string_lossy(),
                        "enable_shell": case.enable_shell
                    }),
                )
                .await
            {
                failure_reasons.push(format!("mount tools@1 failed: {e}"));
            }
            tools_mount_ms = tools_started.elapsed().as_millis() as u64;

            if let Some(sd) = session_dir.as_ref() {
                if let Err(e) = app
                    .plugin(
                        Arc::new(SessionPlugin::new()),
                        json!({ "data_dir": sd.to_string_lossy() }),
                    )
                    .await
                {
                    failure_reasons.push(format!("mount session@1 failed: {e}"));
                }
            }

            if session_dir.is_some() {
                engine_cfg["session_backend"] = json!("corin_service");
            }
        }
        if let Err(e) = app.plugin(Arc::new(EnginePlugin::new()), engine_cfg).await {
            failure_reasons.push(format!("mount engine@1 failed: {e}"));
        }

        let setup_ms = started.elapsed().as_millis() as u64;
        let mut run_ms = 0;
        let mut first_chunk_ms = None;
        let mut tool_list_ms = 0;
        let mut turns = 0u32;
        let mut tool_calls = 0u32;
        let mut input_tokens = 0u64;
        let mut output_tokens = 0u64;
        let mut cache_read_tokens = 0u64;
        let mut final_output = String::new();
        let mut observed_variant_shas: BTreeSet<String> = BTreeSet::new();

        if failure_reasons.is_empty() {
            let engine = EngineContractClient::new(&app.root);
            {
                let runs_started = Instant::now();
                for prompt in &case.prompts {
                    let mut req = RunRequest::user_text("eval-session", prompt);
                    req.budget = Some(TurnBudget {
                        max_turns: Some(case.max_turns),
                        max_tool_calls: Some(case.max_tool_calls),
                        max_wall_time_ms: Some(15_000),
                        max_cost_usd: None,
                    });
                    match engine.run_with(req, CallOptions::new()).await {
                        Ok(res) => {
                            turns = turns.saturating_add(res.turns);
                            tool_calls = tool_calls.saturating_add(res.tool_calls);
                            input_tokens = input_tokens.saturating_add(res.usage.input);
                            output_tokens = output_tokens.saturating_add(res.usage.output);
                            cache_read_tokens =
                                cache_read_tokens.saturating_add(res.usage.cache_read);
                            if !matches!(res.status, RunStatus::Completed) {
                                failure_reasons.push(format!(
                                    "unexpected run status: {:?}, budget_reason={:?}",
                                    res.status, res.budget_reason
                                ));
                            }
                            if let Some(msg) = res.final_message {
                                for blk in msg.content {
                                    if let ContentBlock::Text { text, .. } = blk {
                                        final_output.push_str(&text);
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            failure_reasons.push(format!("engine.run failed: {e}"));
                        }
                    }
                }

                run_ms = runs_started.elapsed().as_millis() as u64;
                first_chunk_ms = transport
                    .first_chunk
                    .get()
                    .map(|at| at.saturating_duration_since(runs_started).as_millis() as u64);
                let snap = engine
                    .get_session_with(
                        elfin_ir::SessionRequest {
                            session_id: "eval-session".to_string(),
                        },
                        CallOptions::new(),
                    )
                    .await;
                let trace_snapshot = traces.lock().clone();
                tool_list_ms = trace_snapshot
                    .iter()
                    .filter(|tr| tr.name.as_ref() == "tools@1.list")
                    .map(|tr| tr.elapsed)
                    .sum::<std::time::Duration>()
                    .as_millis() as u64;
                for tr in &trace_snapshot {
                    if let Some(sha) = tr.variant_sha256.as_deref() {
                        if !sha.is_empty() {
                            observed_variant_shas.insert(sha.to_string());
                        }
                    }
                }

                for assertion in &case.assertions {
                    match assertion {
                        EvalAssertion::FinalOutputContains(needle) => {
                            if !final_output.contains(needle) {
                                failure_reasons.push(format!(
                                    "final output `{final_output}` missing `{needle}`"
                                ));
                            }
                        }
                        EvalAssertion::WorkspaceFileContains { path, needle } => {
                            let ws_clone = ws_dir.clone();
                            let rel = path.clone();
                            match run_blocking_io(CancelToken::new(), move |_| {
                                read_workspace_text_sync(&ws_clone, &rel)
                            })
                            .await
                            {
                                Ok(Ok(content)) if content.contains(needle) => {}
                                Ok(Ok(content)) => {
                                    failure_reasons.push(format!(
                                            "workspace file `{path}` missing `{needle}` (got `{content}`)"
                                        ));
                                }
                                Ok(Err(e)) => {
                                    failure_reasons.push(format!(
                                        "failed reading workspace file `{path}`: {e}"
                                    ));
                                }
                                Err(e) => {
                                    failure_reasons
                                        .push(format!("blocking read error for `{path}`: {e}"));
                                }
                            }
                        }
                        EvalAssertion::TraceRecorded { name } => {
                            if !trace_snapshot.iter().any(|t| t.name.as_ref() == name) {
                                failure_reasons.push(format!("missing trace span `{name}`"));
                            }
                        }
                        EvalAssertion::ToolResultErrorContains { tool_name, needle } => {
                            let matched = match &snap {
                                Ok(s) => s.messages.iter().any(|m| match m {
                                    Message::ToolResult(tr)
                                        if tr.tool_name == *tool_name && tr.is_error =>
                                    {
                                        tr.content.iter().any(|c| match c {
                                            UserContent::Text { text } => text.contains(needle),
                                            _ => false,
                                        })
                                    }
                                    _ => false,
                                }),
                                Err(_) => false,
                            };
                            if !matched {
                                failure_reasons.push(format!(
                                        "missing error ToolResult for `{tool_name}` containing `{needle}`"
                                    ));
                            }
                        }
                        EvalAssertion::SessionMessageContainsImage => {
                            let has_img = match &snap {
                                Ok(s) => s.messages.iter().any(|m| match m {
                                    Message::ToolResult(tr) => tr
                                        .content
                                        .iter()
                                        .any(|c| matches!(c, UserContent::Image(_))),
                                    Message::User { content, .. } => {
                                        content.iter().any(|c| matches!(c, UserContent::Image(_)))
                                    }
                                    _ => false,
                                }),
                                Err(_) => false,
                            };
                            if !has_img {
                                failure_reasons.push(
                                    "expected session history to contain UserContent::Image"
                                        .to_string(),
                                );
                            }
                        }
                        EvalAssertion::MaxTurnsAtMost(max_t) => {
                            if turns > *max_t {
                                failure_reasons.push(format!(
                                    "turns={turns} exceeded MaxTurnsAtMost({max_t})"
                                ));
                            }
                        }
                        EvalAssertion::SessionForkSafe => {
                            match engine
                                .fork_session_with(
                                    elfin_ir::SessionForkRequest {
                                        source_session_id: "eval-session".to_string(),
                                        target_session_id: "eval-fork".to_string(),
                                        up_to_message_count: None,
                                    },
                                    CallOptions::new(),
                                )
                                .await
                            {
                                Ok(rep) if rep.message_count > 0 => {
                                    if let Err(e) = engine
                                        .delete_session_with(
                                            elfin_ir::SessionDeleteRequest {
                                                session_id: "eval-fork".to_string(),
                                            },
                                            CallOptions::new(),
                                        )
                                        .await
                                    {
                                        failure_reasons
                                            .push(format!("delete_session(eval-fork) failed: {e}"));
                                    }
                                }
                                Ok(rep) => {
                                    failure_reasons.push(format!(
                                        "forked session unexpectedly empty: {rep:?}"
                                    ));
                                }
                                Err(e) => {
                                    failure_reasons.push(format!("fork_session failed: {e}"));
                                }
                            }
                        }
                        EvalAssertion::VariantSha256Recorded => {
                            if observed_variant_shas.is_empty() {
                                failure_reasons.push(
                                    "expected at least one trace span with variant_sha256"
                                        .to_string(),
                                );
                            }
                        }
                    }
                }
            }
        }

        let trace_spans = traces.lock().len();
        let prod_stack_report: Option<ProdStackReport> =
            prod_guard.as_ref().map(ProdStackGuard::report);
        app.close().await;
        drop(prod_guard);
        let cleanup_acls = self.prod_stack.enabled;
        let _ = run_blocking_io(CancelToken::new(), move |_| {
            if cleanup_acls {
                let _ = elfin_sandbox::cleanup_workspace_acls(&ws_dir);
            }
            cleanup_dir_sync(&root_dir);
        })
        .await;

        EvalCaseResult {
            id: case.id.clone(),
            category: case.category.clone(),
            passed: failure_reasons.is_empty(),
            elapsed_ms: started.elapsed().as_millis() as u64,
            setup_ms,
            tools_mount_ms,
            run_ms,
            first_chunk_ms,
            tool_list_ms,
            turns,
            tool_calls,
            input_tokens,
            output_tokens,
            cache_read_tokens,
            trace_spans,
            variant_sha256s: observed_variant_shas.into_iter().collect(),
            prod_stack: prod_stack_report,
            failure_reasons,
        }
    }

    pub async fn run_suite(&self, cases: &[EvalCase]) -> EvalReport {
        let suite_started = Instant::now();
        let mut results = Vec::with_capacity(cases.len());
        for case in cases {
            results.push(self.run_case(case).await);
        }

        let total_cases = results.len();
        let passed_cases = results.iter().filter(|r| r.passed).count();
        let pass_rate = if total_cases == 0 {
            1.0
        } else {
            passed_cases as f64 / total_cases as f64
        };

        let mut latencies: Vec<u64> = results.iter().map(|r| r.elapsed_ms).collect();
        latencies.sort_unstable();
        let p50_ms = percentile_u64(&latencies, 50);
        let p95_ms = percentile_u64(&latencies, 95);

        let mut total_input_tokens = 0u64;
        let mut total_output_tokens = 0u64;
        let mut total_cache_read_tokens = 0u64;
        let mut by_category: BTreeMap<String, CategorySummary> = BTreeMap::new();
        for res in &results {
            total_input_tokens = total_input_tokens.saturating_add(res.input_tokens);
            total_output_tokens = total_output_tokens.saturating_add(res.output_tokens);
            total_cache_read_tokens = total_cache_read_tokens.saturating_add(res.cache_read_tokens);
            let cat = by_category.entry(res.category.clone()).or_default();
            cat.total += 1;
            if res.passed {
                cat.passed += 1;
            }
        }
        for cat in by_category.values_mut() {
            cat.pass_rate = if cat.total == 0 {
                1.0
            } else {
                cat.passed as f64 / cat.total as f64
            };
        }

        let prod_stack =
            summarize_prod_stack_reports(results.iter().filter_map(|r| r.prod_stack.as_ref()));
        EvalReport {
            schema_version: EVAL_REPORT_SCHEMA_VERSION,
            total_cases,
            passed_cases,
            pass_rate,
            total_elapsed_ms: suite_started.elapsed().as_millis() as u64,
            p50_ms,
            p95_ms,
            total_input_tokens,
            total_output_tokens,
            total_cache_read_tokens,
            by_category,
            cases: results,
            bench: None,
            prod_stack,
        }
    }

    pub async fn run_dispatch_bench(
        &self,
        iterations: usize,
    ) -> Result<DispatchBenchResult, String> {
        let iters = iterations.max(1);
        let sse = concat!(
            "data: {\"id\":\"b\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"ok\"},\"finish_reason\":null}]}\n\n",
            "data: {\"id\":\"b\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":4,\"completion_tokens\":1}}\n\n",
            "data: [DONE]\n\n"
        );
        let queue = Mutex::new(VecDeque::from(vec![sse.to_string(); iters]));
        let app = App::new();
        let (app, _) = close_on_error(
            app.plugin(
                Arc::new(ProviderPlugin::with_transport(Arc::new(
                    ScriptedEvalTransport { queue, first_chunk: Default::default() },
                ))),
                json!({
                    "providers": {
                        "eval": { "api": "openai-completions", "base_url": "https://eval.invalid/v1", "api_key": "sk-eval" }
                    },
                    "models": {
                        "eval-model": { "id": "eval-model", "provider": "eval", "context_window": 128000 }
                    },
                    "default_model": "eval-model"
                }),
            )
            .await
            .map_err(|e| format!("mount bench provider: {e}")),
            app,
        )
        .await?;
        let (app, _) = close_on_error(
            app.plugin(
                Arc::new(EnginePlugin::new()),
                json!({ "default_model": "eval-model", "approval_mode": "allow_all" }),
            )
            .await
            .map_err(|e| format!("mount bench engine: {e}")),
            app,
        )
        .await?;
        let engine = EngineContractClient::new(&app.root);

        let total_started = Instant::now();
        let mut samples_us = Vec::with_capacity(iters);
        for i in 0..iters {
            let sid = format!("bench-{i}");
            let t0 = Instant::now();
            if let Err(e) = engine
                .run_with(RunRequest::user_text(&sid, "ping"), CallOptions::new())
                .await
            {
                app.close().await;
                return Err(format!("bench run `{sid}` failed: {e}"));
            }
            samples_us.push(t0.elapsed().as_micros() as u64);
            let _ = engine
                .delete_session_with(
                    elfin_ir::SessionDeleteRequest {
                        session_id: sid.clone(),
                    },
                    CallOptions::new(),
                )
                .await;
        }
        let total_ms = total_started.elapsed().as_millis() as u64;
        app.close().await;

        samples_us.sort_unstable();
        let sum_us: u64 = samples_us.iter().copied().sum();
        Ok(DispatchBenchResult {
            iterations: iters,
            total_ms,
            avg_us_per_run: sum_us as f64 / iters as f64,
            p50_us: percentile_u64(&samples_us, 50),
            p95_us: percentile_u64(&samples_us, 95),
        })
    }
}

fn extract_url_host(base_url: &str) -> String {
    let trimmed = base_url.trim();
    let without_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, rest)| rest)
        .unwrap_or(authority);
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// Resolve the live API key placeholder bound strictly to the target service (`base_url`).
///
/// Known catalog endpoints fail closed if their own credential is missing — one provider's key is
/// never sent to another known provider's host even when multiple keys are present in the env.
pub(crate) fn resolve_live_api_key_ref(
    base_url: &str,
    model: &str,
) -> Result<&'static str, String> {
    resolve_live_api_key_ref_with(base_url, model, |name| std::env::var(name).ok())
}

fn resolve_live_api_key_ref_with<F>(
    base_url: &str,
    model: &str,
    lookup: F,
) -> Result<&'static str, String>
where
    F: Fn(&str) -> Option<String>,
{
    let has_var = |name: &str| lookup(name).map(|v| !v.trim().is_empty()).unwrap_or(false);
    let host = extract_url_host(base_url);
    if let Some(preset) = crate::catalog::lookup_provider_by_host(&host) {
        let env_name = preset.default_api_key_env.as_str();
        let service = if preset.display_name.is_empty() {
            preset.name.as_str()
        } else {
            preset.display_name.as_str()
        };
        return if has_var(env_name) {
            Ok(preset.api_key_placeholder.as_str())
        } else {
            Err(format!(
                "missing {env_name} for {service} endpoint `{base_url}`"
            ))
        };
    }

    // Custom OpenAI-compatible gateway/proxy: bind to model-specific preset key when clearly
    // targeted and present, otherwise fall back to OPENAI_API_KEY.
    if let Some(preset) = crate::catalog::lookup_provider_by_model(model) {
        if has_var(&preset.default_api_key_env) {
            return Ok(preset.api_key_placeholder.as_str());
        }
    }
    if has_var("OPENAI_API_KEY") {
        return Ok("${OPENAI_API_KEY}");
    }
    Err(format!(
        "missing OPENAI_API_KEY for custom endpoint `{base_url}` (model `{model}`)"
    ))
}

pub(crate) fn build_live_provider_config(
    base_url: &str,
    model: &str,
    api_key_ref: &str,
) -> serde_json::Value {
    let max_tokens = crate::catalog::default_max_tokens_for_model(model, false);
    build_live_provider_config_with_alias(base_url, model, api_key_ref, "coder", max_tokens)
}

pub(crate) fn build_live_provider_config_with_alias(
    base_url: &str,
    model: &str,
    api_key_ref: &str,
    model_alias: &str,
    max_tokens: u32,
) -> serde_json::Value {
    let host = extract_url_host(base_url);
    let model_lower = model.to_ascii_lowercase();
    let known = crate::catalog::lookup_known_model(model);
    let host_preset = crate::catalog::lookup_provider_by_host(&host);
    let preset = host_preset.or_else(|| crate::catalog::lookup_provider_by_model(model));
    let is_reasoning = known
        .map(|s| s.reasoning)
        .unwrap_or_else(|| model_lower.contains("reason"));
    let context_window = known
        .map(|s| s.context_window)
        .or_else(|| preset.map(|p| p.default_context_window))
        .unwrap_or(128_000);

    // Live eval defaults to chat-completions for OpenAI-compatible gateways while honoring
    // non-OpenAI wire protocols declared on the preset (e.g. `anthropic-messages`).
    let api_wire = match preset.map(|p| p.default_api.as_str()) {
        Some("anthropic-messages") => "anthropic-messages",
        _ => "openai-completions",
    };

    let mut provider_entry = serde_json::Map::new();
    provider_entry.insert("api".to_string(), json!(api_wire));
    provider_entry.insert("base_url".to_string(), json!(base_url));
    provider_entry.insert("api_key".to_string(), json!(api_key_ref));
    if let Some(compat) = crate::catalog::resolve_api_compat(host_preset, api_wire, base_url, model)
    {
        provider_entry.insert("compat".to_string(), compat);
    }

    let mut model_entry = serde_json::Map::new();
    model_entry.insert("id".to_string(), json!(model));
    model_entry.insert("provider".to_string(), json!("live"));
    model_entry.insert("context_window".to_string(), json!(context_window));
    model_entry.insert("max_tokens".to_string(), json!(max_tokens));
    if is_reasoning {
        model_entry.insert("reasoning".to_string(), json!(true));
    }
    let mut model_compat = serde_json::Map::new();
    if let Some(p) = preset {
        if p.per_model_image_input_compat_apis
            .iter()
            .any(|a| a == api_wire)
        {
            let supports_img = known
                .map(|s| s.supports_image_input)
                .unwrap_or(p.unknown_model_image_input);
            model_compat.insert("supports_image_input".to_string(), json!(supports_img));
        }
    }
    if known.is_some_and(|s| !s.supports_temperature) {
        model_compat.insert("supports_temperature".to_string(), json!(false));
    }
    if !model_compat.is_empty() {
        model_entry.insert(
            "compat".to_string(),
            serde_json::Value::Object(model_compat),
        );
    }
    if let Some(spec) = known {
        model_entry.insert(
            "cost".to_string(),
            json!({
                "input": spec.cost.input,
                "output": spec.cost.output,
                "cache_read": spec.cost.cache_read,
                "cache_write": spec.cost.cache_write,
            }),
        );
    }

    let mut models = serde_json::Map::new();
    models.insert(
        model_alias.to_string(),
        serde_json::Value::Object(model_entry),
    );

    json!({
        "providers": { "live": serde_json::Value::Object(provider_entry) },
        "models": serde_json::Value::Object(models),
        "default_model": model_alias
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_live_provider_config_sets_deepseek_compat_and_reasoning() {
        let ds = build_live_provider_config(
            "https://api.deepseek.com/v1",
            "deepseek-flash",
            "${DEEPSEEK_API_KEY}",
        );
        assert_eq!(
            ds["providers"]["live"]["compat"]["thinking_format"],
            "reasoning_content"
        );
        assert_eq!(ds["models"]["coder"]["reasoning"], true);
        assert_eq!(ds["models"]["coder"]["context_window"], 1_048_576);

        let generic =
            build_live_provider_config("https://api.openai.com/v1", "gpt-4o", "${OPENAI_API_KEY}");
        assert!(generic["providers"]["live"].get("compat").is_none());
        assert!(generic["models"]["coder"].get("reasoning").is_none());
        assert_eq!(generic["models"]["coder"]["context_window"], 128_000);
    }

    #[test]
    fn resolve_live_api_key_binds_strictly_to_target_service() {
        let only_openai = |name: &str| (name == "OPENAI_API_KEY").then(|| "sk-openai".to_string());
        let only_deepseek =
            |name: &str| (name == "DEEPSEEK_API_KEY").then(|| "sk-deepseek".to_string());
        let both = |name: &str| match name {
            "OPENAI_API_KEY" => Some("sk-openai".to_string()),
            "DEEPSEEK_API_KEY" => Some("sk-deepseek".to_string()),
            _ => None,
        };
        let none = |_: &str| None;

        // Default DeepSeek endpoint must reject when only OPENAI_API_KEY is set.
        let err = resolve_live_api_key_ref_with(
            "https://api.deepseek.com/v1",
            "deepseek-chat",
            only_openai,
        )
        .unwrap_err();
        assert!(err.contains("DEEPSEEK_API_KEY"), "{err}");

        // Explicit OpenAI endpoint must choose OPENAI_API_KEY even when DEEPSEEK_API_KEY is set.
        assert_eq!(
            resolve_live_api_key_ref_with("https://api.openai.com/v1", "gpt-4o", both).unwrap(),
            "${OPENAI_API_KEY}"
        );

        // Explicit OpenAI endpoint must reject when only DEEPSEEK_API_KEY is set.
        let err =
            resolve_live_api_key_ref_with("https://api.openai.com/v1", "gpt-4o", only_deepseek)
                .unwrap_err();
        assert!(err.contains("OPENAI_API_KEY"), "{err}");

        // DeepSeek endpoint with both keys chooses DEEPSEEK_API_KEY.
        assert_eq!(
            resolve_live_api_key_ref_with("https://api.deepseek.com/v1", "deepseek-chat", both)
                .unwrap(),
            "${DEEPSEEK_API_KEY}"
        );

        // Missing credentials always fail closed.
        assert!(resolve_live_api_key_ref_with(
            "https://api.deepseek.com/v1",
            "deepseek-chat",
            none
        )
        .is_err());
    }
}
