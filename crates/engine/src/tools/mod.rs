mod output;

pub(crate) use output::{
    after_tool, enforce_turn_tool_output_budget, finalize_tool_output, sanitize_tool_output,
    StreamingDeltaRedactor,
};
#[cfg(test)]
pub(crate) use output::{
    truncate_content_and_context_blocks, truncate_tool_output, truncate_tool_output_with_limits,
    MAX_TOOL_METADATA_BYTES,
};

use crate::error::{EngineError, EngineResult};
use crate::policy::{ToolCallContext, ToolDecision, ToolPolicy, TOOL_DENIED_PREFIX};
use crate::session::Clock;
use corin::core::{CallOptions, CancelToken, Ctx};
use elfin_contracts::{PermissionContractClient, ToolsContractClient};
use elfin_ir::{
    PermissionCheckRequest, PermissionDecision, ToolDefinition, ToolExecutionOutput,
    ToolExecutionRequest, ToolOutputStreamKind, ToolResultMessage, ToolSpec, ToolStreamFrame,
    UserContent, PERMISSION_SERVICE_KEY,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

pub const TOOLS_SERVICE_KEY: &str = "tools@1";
pub const TOOL_NOT_STARTED_PREFIX: &str = "[TOOL_NOT_STARTED]";
pub const TOOL_OUTCOME_UNKNOWN_PREFIX: &str = "[TOOL_OUTCOME_UNKNOWN]";
pub const TOOL_ARGS_REWRITTEN_NOTICE: &str = "[policy: tool arguments rewritten before execution]";

/// Dedicated grace window for `ToolPolicy::after_tool` (e.g. spill-to-disk / redaction) so a tool
/// that finishes right before its per-tool execution timeout is never misclassified as
/// `[TOOL_OUTCOME_UNKNOWN]` due to an already-expired execution deadline.
const AFTER_TOOL_GRACE_WINDOW: Duration = Duration::from_secs(5);

/// Per-run immutable snapshot of registered tools sorted canonically by tool name
/// to preserve KV-cache prefix stability across every turn of a run.
#[derive(Debug, Clone)]
pub(crate) struct FrozenToolCatalog {
    pub(crate) service_available: bool,
    pub(crate) read_only_mode: bool,
    pub(crate) definitions: Vec<ToolDefinition>,
    by_name: BTreeMap<String, ToolSpec>,
    filtered_write_tools: BTreeSet<String>,
}

impl FrozenToolCatalog {
    pub(crate) fn empty(service_available: bool) -> Self {
        Self {
            service_available,
            read_only_mode: false,
            definitions: Vec::new(),
            by_name: BTreeMap::new(),
            filtered_write_tools: BTreeSet::new(),
        }
    }

    pub(crate) fn get(&self, name: &str) -> Option<&ToolSpec> {
        self.by_name.get(name)
    }

    pub(crate) fn is_parallel_safe(&self, name: &str) -> bool {
        self.by_name
            .get(name)
            .is_some_and(|spec| spec.parallel_safe)
    }
}

/// Snapshot `tools@1::list` once at the start of a run, sort deterministically by `name`,
/// optionally hide all non-`read_only` tools when `read_only_mode` is enabled, and fail closed
/// if duplicate or empty tool names are returned.
pub(crate) async fn snapshot_tool_catalog(
    ctx: &Ctx,
    cancel: &CancelToken,
    read_only_mode: bool,
) -> EngineResult<FrozenToolCatalog> {
    if ctx.get(TOOLS_SERVICE_KEY).is_none() {
        let mut empty = FrozenToolCatalog::empty(false);
        empty.read_only_mode = read_only_mode;
        return Ok(empty);
    }
    let specs = ToolsContractClient::new(ctx)
        .with_options(CallOptions::new().with_cancel(cancel.clone()))
        .list()
        .await
        .map_err(|err| {
            crate::error::preserve_remote_error(
                EngineError::protocol(format!("tools@1::list failed: {err}")),
                &corin::core::to_error_payload(err.as_ref()),
            )
        })?;
    let mut seen_names = BTreeSet::new();
    let mut by_name = BTreeMap::new();
    let mut filtered_write_tools = BTreeSet::new();
    for spec in specs {
        let name = spec.definition.name.clone();
        if name.trim().is_empty() {
            return Err(EngineError::protocol(
                "tools@1::list returned a tool with an empty name",
            ));
        }
        if !seen_names.insert(name.clone()) {
            return Err(EngineError::protocol(format!(
                "tools@1::list returned duplicate tool name `{name}`"
            )));
        }
        if read_only_mode && !spec.read_only {
            filtered_write_tools.insert(name);
            continue;
        }
        by_name.insert(name, spec);
    }
    // BTreeMap yields strictly sorted canonical key order for KV-cache prefix stability.
    let definitions: Vec<ToolDefinition> = by_name.values().map(|s| s.definition.clone()).collect();
    Ok(FrozenToolCatalog {
        service_available: true,
        read_only_mode,
        definitions,
        by_name,
        filtered_write_tools,
    })
}

/// Extracted executable tool call from a completed assistant message.
#[derive(Debug, Clone)]
pub(crate) struct PendingCall {
    pub(crate) index: usize,
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) arguments: Value,
    pub(crate) parse_error: Option<String>,
}

/// Contiguous segment of tool calls for barrier-partitioned execution:
/// either a parallel batch of `parallel_safe == true` calls or a single serial barrier call.
#[derive(Debug)]
pub(crate) struct BarrierSegment {
    pub(crate) parallel: bool,
    pub(crate) calls: Vec<PendingCall>,
}

/// Partition calls into contiguous parallel-safe batches separated by serial barriers.
pub(crate) fn partition_barrier_segments(
    calls: &[PendingCall],
    catalog: &FrozenToolCatalog,
) -> Vec<BarrierSegment> {
    let mut segments: Vec<BarrierSegment> = Vec::new();
    for call in calls {
        // Calls that fail pre-validation (parse_error / unknown tool / missing service) are pure
        // synthetic rejections with zero side effects; treating unknown/invalid calls as serial
        // keeps ordering trivial while valid parallel tools group together cleanly.
        let parallel = call.parse_error.is_none()
            && catalog.service_available
            && catalog.is_parallel_safe(&call.name);
        if parallel {
            if let Some(last) = segments.last_mut().filter(|s| s.parallel) {
                last.calls.push(call.clone());
                continue;
            }
        }
        segments.push(BarrierSegment {
            parallel,
            calls: vec![call.clone()],
        });
    }
    segments
}

/// Synchronous pre-dispatch validation seam: validates call arguments, tool existence,
/// `read_only_mode` enforcement, and `tools@1` availability before invoking `ToolPolicy`.
/// Returns `Some(synthetic_error_output)` to short-circuit execution without invoking `tools@1`.
pub(crate) fn before_tool(
    call: &PendingCall,
    catalog: &FrozenToolCatalog,
) -> Option<ToolExecutionOutput> {
    let err = if let Some(parse_err) = &call.parse_error {
        format!(
            "invalid JSON arguments for tool `{}`: {parse_err}",
            call.name
        )
    } else if !catalog.service_available {
        format!(
            "cannot execute tool `{}`: tools@1 service is not available",
            call.name
        )
    } else if catalog.filtered_write_tools.contains(&call.name) {
        format!(
            "{TOOL_DENIED_PREFIX} tool `{}` is disabled in read_only_mode",
            call.name
        )
    } else {
        match catalog.get(&call.name) {
            None => format!("unknown tool `{}`", call.name),
            Some(spec) if catalog.read_only_mode && !spec.read_only => format!(
                "{TOOL_DENIED_PREFIX} tool `{}` is not permitted in read_only_mode",
                call.name
            ),
            Some(_) => return None,
        }
    };
    Some(ToolExecutionOutput::err_text(err))
}

pub(crate) struct ToolInvocationMeta {
    pub(crate) session_id: String,
    pub(crate) run_id: String,
    pub(crate) turn: u32,
    pub(crate) consecutive_identical_calls: u32,
}

/// Dispatch a single validated tool call through [`ToolPolicy`] (`before_tool` / `after_tool`)
/// and `tools@1::execute`, propagating cooperative cancellation (both run-level cancellation and
/// per-tool timeout via `CallOptions::with_cancel` and Drop-to-Cancel) to T1 `CallContext::cancel()`
/// and T2 `OP_CANCEL`, and enforcing kernel output/image truncation safety floors.
pub(crate) type ToolDeltaTx =
    tokio::sync::mpsc::Sender<(String, String, ToolOutputStreamKind, String)>;

pub(crate) struct ToolExecEnv<'a> {
    pub scope: &'a elfin_ir::ToolExecutionScope,
    pub ctx: &'a Ctx,
    pub catalog: &'a FrozenToolCatalog,
    pub tool_policy: &'a dyn ToolPolicy,
    pub effective_timeout: Option<Duration>,
    pub wall_deadline: Option<tokio::time::Instant>,
    pub max_output_bytes: usize,
    pub max_image_bytes: usize,
    pub run_cancel: &'a CancelToken,
    pub clock: &'a dyn Clock,
}

fn compute_clamped_deadline(
    tool_timeout: Option<Duration>,
    wall_deadline: Option<tokio::time::Instant>,
) -> Option<tokio::time::Instant> {
    tool_timeout
        .map(|dur| tokio::time::Instant::now() + dur)
        .into_iter()
        .chain(wall_deadline)
        .min()
}

/// Outcome of a single tool invocation: the canonical [`ToolResultMessage`] persisted to session
/// history and sent to the LLM, paired with optional structured UI/observer `metadata` forwarded
/// solely on [`elfin_ir::AgentEvent::ToolCallFinished`], and `dispatched` indicating whether the
/// call was actually dispatched to `tools@1` (false for policy/permission denials or pre-dispatch
/// rejections so `max_tool_calls` is never burned on non-executed calls).
pub(crate) struct ExecutedToolResult {
    pub message: ToolResultMessage,
    pub metadata: Option<serde_json::Value>,
    pub dispatched: bool,
    pub duration_ms: u64,
    pub hook_records: Vec<elfin_ir::HookExecutionRecord>,
}

impl ExecutedToolResult {
    pub(crate) fn not_dispatched(message: ToolResultMessage) -> Self {
        Self {
            message,
            metadata: None,
            dispatched: false,
            duration_ms: 0,
            hook_records: Vec::new(),
        }
    }

    pub(crate) fn dispatched_without_metadata(
        message: ToolResultMessage,
        duration_ms: u64,
    ) -> Self {
        Self {
            message,
            metadata: None,
            dispatched: true,
            duration_ms,
            hook_records: Vec::new(),
        }
    }
}

/// Immutable authorization snapshot produced before `tools@1` execution begins.
///
/// Binds the final (possibly rewritten) `tool_ctx.arguments`, single-use `permission_token`,
/// and execution `deadline` together so the dispatched arguments always match what was authorized.
struct AuthorizedToolCall {
    tool_ctx: ToolCallContext,
    permission_token: Option<String>,
    deadline: Option<tokio::time::Instant>,
    tool_cancel: CancelToken,
    args_rewritten: bool,
    pre_hook_context: Vec<String>,
    pre_hook_records: Vec<elfin_ir::HookExecutionRecord>,
}

fn not_started_err(call: &PendingCall, reason: &str, clock: &dyn Clock) -> Box<ExecutedToolResult> {
    Box::new(ExecutedToolResult::not_dispatched(make_not_started_result(
        call, reason, clock,
    )))
}

fn deny_before_execution(
    env: &ToolExecEnv<'_>,
    call: &PendingCall,
    reason: String,
) -> Box<ExecutedToolResult> {
    let denied = ToolExecutionOutput::err_text(format!("{TOOL_DENIED_PREFIX} {reason}"));
    let output = after_tool(
        &call.name,
        denied,
        env.max_output_bytes,
        env.max_image_bytes,
    );
    Box::new(build_tool_result(call, output, env.clock, false, 0))
}

async fn authorize_tool_call(
    env: &ToolExecEnv<'_>,
    call: &PendingCall,
    meta: ToolInvocationMeta,
) -> Result<AuthorizedToolCall, Box<ExecutedToolResult>> {
    if let Some(rejected) = before_tool(call, env.catalog) {
        let output = after_tool(
            &call.name,
            rejected,
            env.max_output_bytes,
            env.max_image_bytes,
        );
        return Err(Box::new(build_tool_result(
            call, output, env.clock, false, 0,
        )));
    }

    let spec = env.catalog.get(&call.name);
    let mut tool_ctx = ToolCallContext {
        session_id: meta.session_id,
        run_id: meta.run_id,
        turn: meta.turn,
        tool_call_id: call.id.clone(),
        tool_name: call.name.clone(),
        arguments: call.arguments.clone(),
        read_only: spec.is_some_and(|s| s.read_only),
        parallel_safe: spec.is_some_and(|s| s.parallel_safe),
        annotations: spec.map(|s| s.annotations.clone()).unwrap_or_default(),
        consecutive_identical_calls: meta.consecutive_identical_calls,
        suggested_rules: Vec::new(),
        current_mode: None,
        risk_reason: None,
        switchable_modes: Vec::new(),
        sandbox_escalation: None,
    };

    let tool_cancel = env.run_cancel.child();
    let mut args_rewritten = false;

    // Decouple interactive `before_tool` approval/policy checks from per-tool `effective_timeout`
    // (bound ONLY by `wall_deadline` / `tool_cancel`) so interactive approvals never get killed at
    // 60s when `permission@1` is unmounted. Per-tool execution timeout starts strictly AFTER
    // authorization succeeds.
    let before_fut = env
        .tool_policy
        .before_tool(tool_ctx.clone(), tool_cancel.clone());
    let before_res = match env.wall_deadline {
        Some(dl) => match tokio::time::timeout_at(dl, before_fut).await {
            Ok(res) => res,
            Err(_) => {
                tool_cancel.cancel();
                let msg = format!(
                    "tool `{}` approval/policy timed out before execution",
                    call.name
                );
                return Err(not_started_err(call, &msg, env.clock));
            }
        },
        None => before_fut.await,
    };
    match before_res {
        Ok(ToolDecision::Allow) => {}
        Ok(ToolDecision::AllowWithArgs(new_args)) => {
            args_rewritten = new_args != tool_ctx.arguments;
            tool_ctx.arguments = new_args;
        }
        Ok(ToolDecision::Deny { reason }) => return Err(deny_before_execution(env, call, reason)),
        Err(err) if err.kind == crate::error::EngineErrorKind::Cancelled => {
            let msg = format!(
                "tool `{}` approval/policy cancelled before execution: {err}",
                call.name
            );
            return Err(not_started_err(call, &msg, env.clock));
        }
        Err(err) => {
            return Err(deny_before_execution(
                env,
                call,
                format!("tool policy error (fail-closed): {err}"),
            ));
        }
    }

    let mut pre_hook_context = Vec::new();
    let mut pre_hook_records = Vec::new();
    if env.ctx.get(elfin_ir::HOOKS_SERVICE_KEY).is_some() {
        let hook_req = elfin_ir::HookRunRequest {
            event: elfin_ir::HookEvent::PreToolUse,
            session_id: tool_ctx.session_id.clone(),
            run_id: tool_ctx.run_id.clone(),
            turn: Some(tool_ctx.turn),
            tool_call_id: Some(tool_ctx.tool_call_id.clone()),
            tool_name: Some(tool_ctx.tool_name.clone()),
            tool_input: Some(tool_ctx.arguments.clone()),
            tool_output: None,
            is_error: false,
            stop_reason: None,
            stop_hook_active: false,
        };
        match crate::policy::hooks::run_hooks_if_mounted(env.ctx, hook_req, &tool_cancel).await {
            Ok(outcome) => {
                pre_hook_records = outcome.records;
                if let Some(updated) = outcome.updated_input {
                    if !updated.is_object() {
                        let mut denied = deny_before_execution(
                            env,
                            call,
                            format!(
                                "PreToolUse hook returned non-object `updated_input` for `{}`",
                                call.name
                            ),
                        );
                        denied.message.context_blocks.extend(pre_hook_context);
                        denied.hook_records = pre_hook_records;
                        return Err(denied);
                    }
                    args_rewritten |= updated != tool_ctx.arguments;
                    tool_ctx.arguments = updated;
                }
                pre_hook_context.extend(
                    outcome
                        .additional_context
                        .into_iter()
                        .map(|s| crate::policy::hooks::sanitize_hook_context_block(&s)),
                );
                if outcome.decision != elfin_ir::HookDecision::Allow {
                    let reason = outcome
                        .reason
                        .map(|r| crate::policy::hooks::sanitize_hook_context_block(&r))
                        .unwrap_or_else(|| format!("PreToolUse hook blocked `{}`", call.name));
                    let mut denied = deny_before_execution(env, call, reason);
                    denied.message.context_blocks.extend(pre_hook_context);
                    denied.hook_records = pre_hook_records;
                    return Err(denied);
                }
            }
            Err(crate::policy::hooks::HookCallError::TimedOut(msg)) => {
                tool_cancel.cancel();
                let mut err = not_started_err(
                    call,
                    &format!("tool `{}` PreToolUse hook timed out: {msg}", call.name),
                    env.clock,
                );
                err.hook_records = pre_hook_records;
                return Err(err);
            }
            Err(crate::policy::hooks::HookCallError::Cancelled(msg)) => {
                let mut err = not_started_err(
                    call,
                    &format!(
                        "tool `{}` PreToolUse hook cancelled before execution: {msg}",
                        call.name
                    ),
                    env.clock,
                );
                err.hook_records = pre_hook_records;
                return Err(err);
            }
            Err(crate::policy::hooks::HookCallError::Failed(reason)) => {
                return Err(deny_before_execution(env, call, reason));
            }
        }
    }

    let mut permission_token: Option<String> = None;
    if env.ctx.get(PERMISSION_SERVICE_KEY).is_some() {
        let perm_req = PermissionCheckRequest {
            session_id: tool_ctx.session_id.clone(),
            run_id: tool_ctx.run_id.clone(),
            turn: tool_ctx.turn,
            tool_call_id: tool_ctx.tool_call_id.clone(),
            tool_name: tool_ctx.tool_name.clone(),
            arguments: tool_ctx.arguments.clone(),
            read_only: tool_ctx.read_only,
            parallel_safe: tool_ctx.parallel_safe,
            annotations: tool_ctx.annotations.clone(),
            consecutive_identical_calls: tool_ctx.consecutive_identical_calls,
            sandbox_escalation: None,
        };
        // Human approval wait time is bounded by `tool_cancel` (run cancel + wall_deadline),
        // not by per-tool execution timeout (`effective_timeout`), which starts after approval.
        let perm_client = PermissionContractClient::new(env.ctx)
            .with_options(CallOptions::new().with_cancel(tool_cancel.clone()));
        let perm_fut = perm_client.evaluate(perm_req);
        let perm_res = match env.wall_deadline {
            Some(dl) => match tokio::time::timeout_at(dl, perm_fut).await {
                Ok(res) => res,
                Err(_) => {
                    tool_cancel.cancel();
                    let msg = format!(
                        "tool `{}` permission check timed out before execution",
                        call.name
                    );
                    return Err(not_started_err(call, &msg, env.clock));
                }
            },
            None => perm_fut.await,
        };
        match perm_res {
            Ok(PermissionDecision::Allow { decision_token, .. }) => {
                permission_token = decision_token;
            }
            Ok(PermissionDecision::AllowWithArgs {
                rewritten_args,
                decision_token,
                ..
            }) => {
                args_rewritten |= rewritten_args != tool_ctx.arguments;
                tool_ctx.arguments = rewritten_args;
                permission_token = decision_token;
            }
            Ok(PermissionDecision::Deny { reason, .. }) => {
                let mut denied = deny_before_execution(env, call, reason);
                denied.message.context_blocks.extend(pre_hook_context);
                denied.hook_records = pre_hook_records;
                return Err(denied);
            }
            Err(err) => {
                let payload = corin::core::to_error_payload(err.as_ref());
                if payload.category == "timeout" {
                    tool_cancel.cancel();
                    let msg = format!("tool `{}` permission check timed out", call.name);
                    return Err(not_started_err(call, &msg, env.clock));
                }
                if tool_cancel.is_cancelled()
                    || payload.category == "cancel"
                    || payload.code == "host_cancel"
                {
                    let msg = format!(
                        "tool `{}` permission check cancelled before execution: {}",
                        call.name, payload.error
                    );
                    return Err(not_started_err(call, &msg, env.clock));
                }
                let mut denied = deny_before_execution(
                    env,
                    call,
                    format!("permission@1 error (fail-closed): {}", payload.error),
                );
                denied.message.context_blocks.extend(pre_hook_context);
                denied.hook_records = pre_hook_records;
                return Err(denied);
            }
        }
    }

    let exec_deadline = compute_clamped_deadline(env.effective_timeout, env.wall_deadline);

    Ok(AuthorizedToolCall {
        tool_ctx,
        permission_token,
        deadline: exec_deadline,
        tool_cancel,
        args_rewritten,
        pre_hook_context,
        pre_hook_records,
    })
}

pub(crate) async fn execute_single_tool_with_deltas(
    env: &ToolExecEnv<'_>,
    call: &PendingCall,
    meta: ToolInvocationMeta,
    delta_tx: Option<ToolDeltaTx>,
) -> ExecutedToolResult {
    let auth = match authorize_tool_call(env, call, meta).await {
        Ok(auth) => auth,
        Err(terminal) => return *terminal,
    };

    let scoped_ctx;
    let invoke_ctx = match auth.permission_token {
        Some(tok) => {
            scoped_ctx = env.ctx.intercept(
                TOOLS_SERVICE_KEY,
                serde_json::json!({ "permission_token": tok }),
            );
            &scoped_ctx
        }
        None => env.ctx,
    };

    let exec_started = tokio::time::Instant::now();
    let mut output = match invoke_tools_service(
        invoke_ctx,
        call,
        &auth.tool_ctx,
        auth.deadline,
        &auth.tool_cancel,
        env,
        delta_tx.clone(),
    )
    .await
    {
        Ok(out) => out,
        Err((terminal_result, dispatched)) => {
            let duration_ms = exec_started.elapsed().as_millis() as u64;
            return if dispatched {
                ExecutedToolResult::dispatched_without_metadata(terminal_result, duration_ms)
            } else {
                ExecutedToolResult::not_dispatched(terminal_result)
            };
        }
    };

    // On-demand sandbox escalation & single retry: when a tool fails due to OS sandbox or
    // non-sensitive workspace-boundary confinement (never Hard Deny), ask `permission@1` ->
    // `approval@1` for an explicit user escalation, mint a fresh single-use L2 token, and retry
    // at most once without restarting the session.
    if let Some(block_info) = output.sandbox_blocked() {
        if !auth.tool_cancel.is_cancelled()
            && env.ctx.get(PERMISSION_SERVICE_KEY).is_some()
            && env.ctx.get(elfin_ir::APPROVAL_SERVICE_KEY).is_some()
        {
            if let Some(retry_token) =
                request_sandbox_escalation_token(env, &auth.tool_ctx, &auth.tool_cancel, block_info)
                    .await
            {
                let retry_scoped_ctx;
                let retry_ctx = match retry_token {
                    Some(tok) => {
                        retry_scoped_ctx = env.ctx.intercept(
                            TOOLS_SERVICE_KEY,
                            serde_json::json!({ "permission_token": tok }),
                        );
                        &retry_scoped_ctx
                    }
                    None => env.ctx,
                };
                let retry_deadline =
                    compute_clamped_deadline(env.effective_timeout, env.wall_deadline);
                match invoke_tools_service(
                    retry_ctx,
                    call,
                    &auth.tool_ctx,
                    retry_deadline,
                    &auth.tool_cancel,
                    env,
                    delta_tx,
                )
                .await
                {
                    Ok(retry_out) => output = retry_out,
                    Err((terminal_result, dispatched)) => {
                        let duration_ms = exec_started.elapsed().as_millis() as u64;
                        return if dispatched {
                            ExecutedToolResult::dispatched_without_metadata(
                                terminal_result,
                                duration_ms,
                            )
                        } else {
                            ExecutedToolResult::not_dispatched(terminal_result)
                        };
                    }
                }
            }
        }
    }
    let duration_ms = exec_started.elapsed().as_millis() as u64;

    // Single redaction & trust-boundary choke point strictly BEFORE `ToolPolicy::after_tool`
    // so spill-to-disk and all downstream observers receive already-sanitized outputs.
    sanitize_tool_output(
        &call.name,
        Some(auth.tool_ctx.read_only),
        &auth.tool_ctx.annotations,
        &mut output,
    );

    // Dedicated 5s grace window for `after_tool` instead of reusing the execution deadline so a
    // tool completing right at its timeout boundary — or cleanly finishing inside `cancel_grace` —
    // is never downgraded to `[TOOL_OUTCOME_UNKNOWN]`. `auth.tool_cancel` is still passed into
    // `after_tool` and externally bounded by `spawn_tool_call`'s `cancel_grace`.
    let after_deadline = tokio::time::Instant::now() + AFTER_TOOL_GRACE_WINDOW;
    let after_tool_ctx = auth.tool_ctx.clone();
    let after_fut = env
        .tool_policy
        .after_tool(auth.tool_ctx, output, auth.tool_cancel.clone());
    let after_res = match tokio::time::timeout_at(after_deadline, after_fut).await {
        Ok(res) => res,
        Err(_) => {
            auth.tool_cancel.cancel();
            Ok(ToolExecutionOutput::err_text(format!(
                "{TOOL_OUTCOME_UNKNOWN_PREFIX} tool `{}` already executed, but post-policy timed out (fail-closed); do not blindly repeat side-effecting calls",
                call.name
            )))
        }
    };
    let mut output = match after_res {
        Ok(shaped) => shaped,
        Err(err) => ToolExecutionOutput::err_text(elfin_ir::redact_secrets_in_text(&format!(
            "{TOOL_OUTCOME_UNKNOWN_PREFIX} tool `{}` already executed, but post-policy failed (fail-closed): {err}; do not blindly repeat side-effecting calls",
            call.name
        ))),
    };
    if auth.args_rewritten {
        output.content.insert(
            0,
            UserContent::text(format!("{TOOL_ARGS_REWRITTEN_NOTICE}\n")),
        );
    }
    output.context_blocks.extend(auth.pre_hook_context);
    let mut hook_records = auth.pre_hook_records;
    if env.ctx.get(elfin_ir::HOOKS_SERVICE_KEY).is_some() {
        let out_text = output
            .content
            .iter()
            .filter_map(|c| match c {
                UserContent::Text { text } => Some(text.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n");
        let post_req = elfin_ir::HookRunRequest {
            event: elfin_ir::HookEvent::PostToolUse,
            session_id: after_tool_ctx.session_id.clone(),
            run_id: after_tool_ctx.run_id.clone(),
            turn: Some(after_tool_ctx.turn),
            tool_call_id: Some(after_tool_ctx.tool_call_id.clone()),
            tool_name: Some(after_tool_ctx.tool_name.clone()),
            tool_input: Some(after_tool_ctx.arguments.clone()),
            tool_output: Some(out_text),
            is_error: output.is_error,
            stop_reason: None,
            stop_hook_active: false,
        };
        if let Ok(outcome) =
            crate::policy::hooks::run_hooks_if_mounted(env.ctx, post_req, &auth.tool_cancel).await
        {
            hook_records.extend(outcome.records);
            output.context_blocks.extend(
                outcome
                    .additional_context
                    .into_iter()
                    .map(|s| crate::policy::hooks::sanitize_hook_context_block(&s)),
            );
            if outcome.decision != elfin_ir::HookDecision::Allow {
                output.is_error = true;
                let reason = outcome
                    .reason
                    .map(|r| crate::policy::hooks::sanitize_hook_context_block(&r))
                    .unwrap_or_else(|| format!("PostToolUse hook blocked `{}`", call.name));
                output
                    .content
                    .push(UserContent::text(format!("\n[PostToolUse hook]: {reason}")));
            }
        }
    }
    let output = finalize_tool_output(output, env.max_output_bytes, env.max_image_bytes);
    let mut result = build_tool_result(call, output, env.clock, true, duration_ms);
    result.hook_records = hook_records;
    result
}

/// Ask `permission@1::evaluate` (which enforces Hard Deny and delegates to `approval@1::decide`)
/// whether a sandbox-blocked tool invocation may retry once after user-approved escalation.
/// Returns `Some(decision_token)` when approved, or `None` when denied/timed out/cancelled.
async fn request_sandbox_escalation_token(
    env: &ToolExecEnv<'_>,
    tool_ctx: &ToolCallContext,
    tool_cancel: &CancelToken,
    block_info: elfin_ir::SandboxBlockInfo,
) -> Option<Option<String>> {
    let esc_req = PermissionCheckRequest {
        session_id: tool_ctx.session_id.clone(),
        run_id: tool_ctx.run_id.clone(),
        turn: tool_ctx.turn,
        tool_call_id: tool_ctx.tool_call_id.clone(),
        tool_name: tool_ctx.tool_name.clone(),
        arguments: tool_ctx.arguments.clone(),
        read_only: tool_ctx.read_only,
        parallel_safe: tool_ctx.parallel_safe,
        annotations: tool_ctx.annotations.clone(),
        consecutive_identical_calls: tool_ctx.consecutive_identical_calls,
        sandbox_escalation: Some(block_info),
    };
    let perm_client = PermissionContractClient::new(env.ctx)
        .with_options(CallOptions::new().with_cancel(tool_cancel.clone()));
    let fut = perm_client.evaluate(esc_req);
    let res = match env.wall_deadline {
        Some(dl) => tokio::time::timeout_at(dl, fut).await.ok()?,
        None => fut.await,
    };
    match res {
        Ok(PermissionDecision::Allow { decision_token, .. })
        | Ok(PermissionDecision::AllowWithArgs { decision_token, .. }) => Some(decision_token),
        Ok(PermissionDecision::Deny { .. }) | Err(_) => None,
    }
}

fn find_error_payload<'a>(
    err: &'a (dyn std::error::Error + 'static),
) -> Option<&'a corin::core::ErrorPayload> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(payload) = e.downcast_ref::<corin::core::ErrorPayload>() {
            return Some(payload);
        }
        cur = e.source();
    }
    None
}

async fn invoke_tools_service(
    ctx: &Ctx,
    call: &PendingCall,
    tool_ctx: &ToolCallContext,
    deadline: Option<tokio::time::Instant>,
    tool_cancel: &CancelToken,
    env: &ToolExecEnv<'_>,
    delta_tx: Option<ToolDeltaTx>,
) -> std::result::Result<ToolExecutionOutput, (ToolResultMessage, bool)> {
    let clock = env.clock;
    let remaining = deadline.map(|dl| dl.saturating_duration_since(tokio::time::Instant::now()));
    if remaining.is_some_and(|d| d.is_zero()) {
        tool_cancel.cancel();
        return Err((
            make_not_started_result(
                call,
                &format!("tool `{}` deadline expired before dispatch", call.name),
                clock,
            ),
            false,
        ));
    }
    let timeout_ms = remaining.map(|d| {
        u64::try_from(d.as_nanos().div_ceil(1_000_000))
            .unwrap_or(u64::MAX)
            .max(1)
    });
    let req = ToolExecutionRequest {
        scope: Some(env.scope.clone()),
        tool_call_id: call.id.clone(),
        name: call.name.clone(),
        arguments: tool_ctx.arguments.clone(),
        timeout_ms,
        session_id: Some(tool_ctx.session_id.clone()),
        run_id: Some(tool_ctx.run_id.clone()),
    };

    let mut opts = CallOptions::new().with_cancel(tool_cancel.clone());
    if let Some(rem) = remaining {
        opts = opts.with_timeout(rem);
    }

    let has_execute_stream = ctx
        .get(TOOLS_SERVICE_KEY)
        .and_then(|d| d.adapter())
        .is_some_and(|iface| iface.is_method_stream("execute_stream"));
    // Built-in file mutations only produce a final result. A Corin stream
    // closes on cancellation before the handler can report a completed commit.
    // The unary RPC keeps the same authorization, cancellation and deadline,
    // and lets the engine drain the result during the existing grace period.
    let file_mutation = tool_ctx.annotations.source.as_deref() == Some("builtin")
        && matches!(
            call.name.as_str(),
            "edit_file" | "write_file" | "delete_file" | "apply_patch"
        );
    if file_mutation || !has_execute_stream {
        let client = ToolsContractClient::new(ctx).with_options(opts);
        return match client.execute(req).await {
            Ok(out) => Ok(out),
            Err(err) => map_tools_rpc_error(call, err, clock),
        };
    }

    let mut stream = match ToolsContractClient::new(ctx)
        .with_options(opts)
        .execute_stream(req)
    {
        Ok(s) => s,
        Err(err) => {
            return map_tools_rpc_error(call, err, clock);
        }
    };

    let mut final_output: Option<ToolExecutionOutput> = None;
    let mut stdout_redactor = StreamingDeltaRedactor::new(
        &call.name,
        Some(tool_ctx.read_only),
        Some(&tool_ctx.annotations),
    );
    let mut stderr_redactor = StreamingDeltaRedactor::new(
        &call.name,
        Some(tool_ctx.read_only),
        Some(&tool_ctx.annotations),
    );
    let stream_fut = async {
        while let Some(item) = stream.next().await? {
            match decode_tool_stream_item(item) {
                Some(DecodedToolItem::Delta { stream, delta }) => {
                    if let Some(tx) = delta_tx.as_ref() {
                        let redactor = match stream {
                            ToolOutputStreamKind::Stdout => &mut stdout_redactor,
                            ToolOutputStreamKind::Stderr => &mut stderr_redactor,
                        };
                        if let Some(safe_delta) = redactor.push(&delta) {
                            let _ = tx.try_send((
                                call.id.clone(),
                                call.name.clone(),
                                stream,
                                safe_delta,
                            ));
                        }
                    }
                }
                Some(DecodedToolItem::Final(output)) => final_output = Some(output),
                None => {
                    return Ok::<_, corin::core::Error>(Some(ToolExecutionOutput::err_text(
                        "tools@1::execute returned invalid stream item",
                    )));
                }
            }
        }
        if let Some(tx) = delta_tx.as_ref() {
            for (kind, redactor) in [
                (ToolOutputStreamKind::Stdout, &mut stdout_redactor),
                (ToolOutputStreamKind::Stderr, &mut stderr_redactor),
            ] {
                if let Some(safe_delta) = redactor.flush() {
                    let _ = tx.try_send((call.id.clone(), call.name.clone(), kind, safe_delta));
                }
            }
        }
        Ok(final_output)
    };

    match stream_fut.await {
        Ok(Some(out)) => Ok(out),
        Ok(None) => Ok(ToolExecutionOutput::err_text(
            "tools@1::execute stream ended without a final output",
        )),
        Err(err) => map_tools_rpc_error(call, err, clock),
    }
}

fn map_tools_rpc_error(
    call: &PendingCall,
    err: corin::core::Error,
    clock: &dyn Clock,
) -> std::result::Result<ToolExecutionOutput, (ToolResultMessage, bool)> {
    if let Some(payload) = find_error_payload(err.as_ref()) {
        let is_infra_cat = matches!(
            payload.category.as_str(),
            "transport" | "protocol" | "lifecycle" | "cancel" | "timeout"
        );
        if is_infra_cat && payload.certainty == "unknown" {
            let msg = format!(
                "{TOOL_OUTCOME_UNKNOWN_PREFIX} tool `{}` interrupted or outcome unknown ({err}); side effects may have partially occurred — verify current state before retrying",
                call.name
            );
            return Err((make_error_result(call, msg, clock), true));
        } else if is_infra_cat && payload.certainty == "not_executed" {
            let msg = format!("tool `{}` did not execute ({err})", call.name);
            return Err((make_not_started_result(call, &msg, clock), false));
        }
    }
    Ok(ToolExecutionOutput::err_text(format!(
        "tool `{}` failed: {err}",
        call.name
    )))
}

fn build_tool_result(
    call: &PendingCall,
    output: ToolExecutionOutput,
    clock: &dyn Clock,
    dispatched: bool,
    duration_ms: u64,
) -> ExecutedToolResult {
    let check = output.check_observation();
    let mut message = ToolResultMessage::new(
        call.id.clone(),
        call.name.clone(),
        output.content,
        output.is_error,
        clock.now_ms(),
    )
    .with_context_blocks(output.context_blocks);
    message.check = check;
    ExecutedToolResult {
        message,
        metadata: output.metadata,
        dispatched,
        duration_ms,
        hook_records: Vec::new(),
    }
}

pub(crate) fn make_not_started_result(
    call: &PendingCall,
    reason: &str,
    clock: &dyn Clock,
) -> ToolResultMessage {
    make_error_result(
        call,
        format!("{TOOL_NOT_STARTED_PREFIX} skipped: {reason}"),
        clock,
    )
}

pub(crate) fn make_outcome_unknown_result(
    call: &PendingCall,
    elapsed: Duration,
    reason: &str,
    clock: &dyn Clock,
) -> ToolResultMessage {
    let ms = elapsed.as_millis();
    let msg = format!(
        "{TOOL_OUTCOME_UNKNOWN_PREFIX} tool aborted after {ms}ms ({reason}); side effects may have partially occurred — verify current state before retrying"
    );
    make_error_result(call, msg, clock)
}

fn make_error_result(call: &PendingCall, message: String, clock: &dyn Clock) -> ToolResultMessage {
    ToolResultMessage::new(
        call.id.clone(),
        call.name.clone(),
        vec![UserContent::text(elfin_ir::redact_secrets_in_text(
            &message,
        ))],
        true,
        clock.now_ms(),
    )
}

enum DecodedToolItem {
    Delta {
        stream: ToolOutputStreamKind,
        delta: String,
    },
    Final(ToolExecutionOutput),
}

fn decode_tool_stream_item(item: serde_json::Value) -> Option<DecodedToolItem> {
    if matches!(
        item.get("kind").and_then(Value::as_str),
        Some("delta" | "final")
    ) {
        match serde_json::from_value::<ToolStreamFrame>(item).ok()? {
            ToolStreamFrame::Delta { stream, delta } => {
                Some(DecodedToolItem::Delta { stream, delta })
            }
            ToolStreamFrame::Final { output } => Some(DecodedToolItem::Final(output)),
        }
    } else {
        serde_json::from_value::<ToolExecutionOutput>(item)
            .ok()
            .map(DecodedToolItem::Final)
    }
}

#[cfg(test)]
mod tests;
