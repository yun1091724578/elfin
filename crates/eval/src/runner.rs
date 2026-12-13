//! Deterministic offline eval & dispatch benchmark runner.
//!
//! All filesystem setup/teardown and assertion reads run via `corin::core::run_blocking_io`
//! so zero blocking I/O occurs on Tokio worker threads.

use crate::app::close_on_error;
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
    ContentBlock, EnginePlugin, Message, RunRequest, RunStatus, SessionApprovalPlugin,
    SessionApprovalService, TurnBudget, UserContent,
};
use elfin_provider::{
    HttpRequest, HttpResponse, HttpTransport, ProviderError, ProviderErrorKind, ProviderPlugin,
};
use elfin_session::SessionPlugin;
use elfin_tools::ToolsPlugin;
use futures_util::stream;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

static EVAL_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
struct ScriptedEvalTransport(Arc<Mutex<VecDeque<String>>>);

#[async_trait::async_trait]
impl HttpTransport for ScriptedEvalTransport {
    async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
        let sse = self.0.lock().pop_front().ok_or_else(|| {
            ProviderError::new(
                ProviderErrorKind::Protocol,
                "scripted eval SSE queue exhausted",
            )
        })?;
        let bytes = Bytes::from(sse);
        Ok(HttpResponse {
            status: 200,
            headers: BTreeMap::from([("content-type".into(), "text/event-stream".into())]),
            body: Box::pin(stream::once(async move { Ok(bytes) })),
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

#[derive(Default)]
pub struct EvalRunner;

impl EvalRunner {
    pub fn new() -> Self {
        Self
    }

    pub async fn run_case(&self, case: &EvalCase) -> EvalCaseResult {
        let started = Instant::now();
        let mut failure_reasons = Vec::new();
        let files = case.workspace_files.clone();
        let case_id = case.id.clone();
        let use_persistent = case.use_persistent_session;

        let (root_dir, ws_dir, session_dir) = match run_blocking_io(CancelToken::new(), move |_| {
            prepare_eval_dirs_sync(&case_id, &files, use_persistent)
        })
        .await
        {
            Ok(Ok(paths)) => paths,
            Ok(Err(e)) => {
                return EvalCaseResult {
                    id: case.id.clone(),
                    category: case.category.clone(),
                    passed: false,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    turns: 0,
                    tool_calls: 0,
                    input_tokens: 0,
                    output_tokens: 0,
                    cache_read_tokens: 0,
                    trace_spans: 0,
                    variant_sha256s: Vec::new(),
                    failure_reasons: vec![format!("workspace setup failed: {e}")],
                };
            }
            Err(e) => {
                return EvalCaseResult {
                    id: case.id.clone(),
                    category: case.category.clone(),
                    passed: false,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    turns: 0,
                    tool_calls: 0,
                    input_tokens: 0,
                    output_tokens: 0,
                    cache_read_tokens: 0,
                    trace_spans: 0,
                    variant_sha256s: Vec::new(),
                    failure_reasons: vec![format!("workspace setup blocking error: {e}")],
                };
            }
        };

        let app = App::new();
        let traces = Arc::new(Mutex::new(Vec::new()));
        app.set_trace_sink(Arc::new(TraceCollector(Arc::clone(&traces))));

        let transport = Arc::new(ScriptedEvalTransport(Arc::new(Mutex::new(VecDeque::from(
            case.scripted_sse.clone(),
        )))));
        if let Err(e) = app
            .plugin(
                Arc::new(ProviderPlugin::with_transport(transport)),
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

        let approval_svc = Arc::new(SessionApprovalService::new());
        for tool in &case.pre_allowed_tools {
            approval_svc.allow_session_tool_sync("eval-session", tool);
        }
        if let Err(e) = app
            .plugin(
                Arc::new(SessionApprovalPlugin::new(approval_svc)),
                json!({}),
            )
            .await
        {
            failure_reasons.push(format!("mount approval@1 failed: {e}"));
        }

        let mut engine_cfg = json!({
            "default_model": "eval-model",
            "approval_mode": case.approval_mode
        });
        if session_dir.is_some() {
            engine_cfg["session_backend"] = json!("corin_service");
        }
        if let Err(e) = app.plugin(Arc::new(EnginePlugin::new()), engine_cfg).await {
            failure_reasons.push(format!("mount engine@1 failed: {e}"));
        }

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
                            if !matches!(
                                res.status,
                                RunStatus::Completed | RunStatus::BudgetExceeded
                            ) {
                                failure_reasons
                                    .push(format!("unexpected run status: {:?}", res.status));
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

                let snap = engine
                    .get_session_with(
                        elfin_ir::SessionRequest {
                            session_id: "eval-session".to_string(),
                        },
                        CallOptions::new(),
                    )
                    .await;
                let trace_snapshot = traces.lock().clone();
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
                                    let _ = engine
                                        .delete_session_with(
                                            elfin_ir::SessionDeleteRequest {
                                                session_id: "eval-fork".to_string(),
                                            },
                                            CallOptions::new(),
                                        )
                                        .await;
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
        app.close().await;
        let _ = run_blocking_io(CancelToken::new(), move |_| cleanup_dir_sync(&root_dir)).await;

        EvalCaseResult {
            id: case.id.clone(),
            category: case.category.clone(),
            passed: failure_reasons.is_empty(),
            elapsed_ms: started.elapsed().as_millis() as u64,
            turns,
            tool_calls,
            input_tokens,
            output_tokens,
            cache_read_tokens,
            trace_spans,
            variant_sha256s: observed_variant_shas.into_iter().collect(),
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
        let queue = Arc::new(Mutex::new(VecDeque::from(vec![sse.to_string(); iters])));
        let app = App::new();
        let (app, _) = close_on_error(
            app.plugin(
                Arc::new(ProviderPlugin::with_transport(Arc::new(
                    ScriptedEvalTransport(queue),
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

fn host_matches(host: &str, domain: &str) -> bool {
    host == domain
        || (host.len() > domain.len()
            && host.ends_with(domain)
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

/// Resolve the live API key placeholder bound strictly to the target service (`base_url`).
///
/// Known vendor endpoints fail closed if their own credential is missing — an OpenAI key is
/// never sent to DeepSeek, and a DeepSeek key is never sent to OpenAI even when both are set.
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
    let strict_target: Option<(&'static str, &'static str, &'static str)> =
        if host_matches(&host, "deepseek.com") {
            Some(("DEEPSEEK_API_KEY", "${DEEPSEEK_API_KEY}", "DeepSeek"))
        } else if host_matches(&host, "openai.com") {
            Some(("OPENAI_API_KEY", "${OPENAI_API_KEY}", "OpenAI"))
        } else if host_matches(&host, "anthropic.com") {
            Some(("ANTHROPIC_API_KEY", "${ANTHROPIC_API_KEY}", "Anthropic"))
        } else if host_matches(&host, "moonshot.cn") || host_matches(&host, "moonshot.ai") {
            Some(("MOONSHOT_API_KEY", "${MOONSHOT_API_KEY}", "Moonshot"))
        } else if host_matches(&host, "openrouter.ai") {
            Some(("OPENROUTER_API_KEY", "${OPENROUTER_API_KEY}", "OpenRouter"))
        } else {
            None
        };

    if let Some((env_name, placeholder, service)) = strict_target {
        return if has_var(env_name) {
            Ok(placeholder)
        } else {
            Err(format!(
                "missing {env_name} for {service} endpoint `{base_url}`"
            ))
        };
    }

    // Custom OpenAI-compatible gateway/proxy: bind to model-specific key when clearly targeted,
    // otherwise use OPENAI_API_KEY.
    let model_lower = model.trim().to_ascii_lowercase();
    if model_lower.starts_with("deepseek-") && has_var("DEEPSEEK_API_KEY") {
        return Ok("${DEEPSEEK_API_KEY}");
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
    let url_lower = base_url.to_ascii_lowercase();
    let model_lower = model.to_ascii_lowercase();
    let known = crate::catalog::lookup_known_model(model);
    let is_anthropic = url_lower.contains("anthropic.com") || model_lower.starts_with("claude-");
    let is_deepseek = url_lower.contains("deepseek") || model_lower.starts_with("deepseek-");
    let is_reasoning = known
        .map(|s| s.reasoning)
        .unwrap_or_else(|| model_lower.contains("reason"));
    let context_window =
        known
            .map(|s| s.context_window)
            .unwrap_or(if is_anthropic { 200_000 } else { 128_000 });

    let mut provider_entry = serde_json::Map::new();
    let api_wire = if is_anthropic {
        "anthropic-messages"
    } else {
        "openai-completions"
    };
    provider_entry.insert("api".to_string(), json!(api_wire));
    provider_entry.insert("base_url".to_string(), json!(base_url));
    provider_entry.insert("api_key".to_string(), json!(api_key_ref));
    if is_deepseek {
        provider_entry.insert(
            "compat".to_string(),
            json!({
                "supports_store": false,
                "supports_developer_role": false,
                "supports_reasoning_effort": false,
                "supports_usage_in_streaming": true,
                "max_tokens_field": "max_tokens",
                "thinking_format": "reasoning_content",
                "supports_strict_tools": false,
                "supports_image_input": known.map(|s| s.supports_image_input).unwrap_or(false)
            }),
        );
    }

    let mut model_entry = serde_json::Map::new();
    model_entry.insert("id".to_string(), json!(model));
    model_entry.insert("provider".to_string(), json!("live"));
    model_entry.insert("context_window".to_string(), json!(context_window));
    model_entry.insert("max_tokens".to_string(), json!(max_tokens));
    if is_reasoning {
        model_entry.insert("reasoning".to_string(), json!(true));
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
