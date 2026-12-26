mod barrier;
mod catalog;
mod dispatch;
mod output;
pub(crate) mod timing;
use timing::ShellStage;

pub(crate) use barrier::{partition_barrier_segments, BarrierSegment, PendingCall};
pub(crate) use catalog::FrozenToolCatalog;
#[cfg(test)]
use dispatch::{decode_tool_stream_item, DecodedToolItem};
use dispatch::{invoke_tools_service, request_sandbox_escalation_token, ToolRpcInvokeParams};
pub(crate) use dispatch::{make_not_started_result, make_outcome_unknown_result, ToolDeltaTx};
pub use dispatch::{TOOLS_SERVICE_KEY, TOOL_NOT_STARTED_PREFIX, TOOL_OUTCOME_UNKNOWN_PREFIX};
#[cfg(test)]
use output::StreamingDeltaRedactor;
pub(crate) use output::{
    after_tool, enforce_turn_tool_output_budget, finalize_tool_output, sanitize_tool_output,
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
    ToolResultMessage, UserContent, PERMISSION_SERVICE_KEY,
};
#[cfg(test)]
use elfin_ir::{ToolOutputStreamKind, ToolStreamFrame};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

pub const TOOL_ARGS_REWRITTEN_NOTICE: &str = "[policy: tool arguments rewritten before execution]";

/// Dedicated grace window for `ToolPolicy::after_tool` (e.g. spill-to-disk / redaction) so a tool
/// that finishes right before its per-tool execution timeout is never misclassified as
/// `[TOOL_OUTCOME_UNKNOWN]` due to an already-expired execution deadline.
const AFTER_TOOL_GRACE_WINDOW: Duration = Duration::from_secs(5);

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

/// Synchronous pre-dispatch validation seam: validates call arguments, tool existence,
/// `read_only_mode` enforcement, and `tools@1` availability before invoking `ToolPolicy`.
/// Returns `Some(synthetic_error_output)` to short-circuit execution without invoking `tools@1`.
pub(crate) fn before_tool(
    call: &PendingCall,
    catalog: &FrozenToolCatalog,
) -> Option<ToolExecutionOutput> {
    if let Some(parse_err) = &call.parse_error {
        return Some(ToolExecutionOutput::invalid_args_text(format!(
            "invalid JSON arguments for tool `{}`: {parse_err}",
            call.name
        )));
    }
    let err = if !catalog.service_available {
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

pub(crate) struct ToolExecEnv<'a> {
    pub scope: &'a std::sync::Arc<elfin_ir::ToolExecutionScope>,
    pub ctx: &'a Ctx,
    pub catalog: &'a FrozenToolCatalog,
    pub tool_policy: &'a dyn ToolPolicy,
    pub effective_timeout: Option<Duration>,
    pub wall_deadline: Option<tokio::time::Instant>,
    pub max_output_bytes: usize,
    pub max_image_bytes: usize,
    pub review_intent: Option<elfin_ir::ReviewIntent>,
    pub scoped_cancel: &'a CancelToken,
    /// Only an explicit user request to cancel the run may cancel this parent.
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
    /// `true` strictly when this error result came from token cancellation (e.g. run cancel or
    /// `steer_interruptible` soft wakeup), distinguishing cooperative cancellation from real
    /// completed business errors such as `disk_cap_exceeded` or `not found`.
    pub cancelled: bool,
    pub duration_ms: u64,
    pub hook_records: Vec<elfin_ir::HookExecutionRecord>,
}

impl ExecutedToolResult {
    pub(crate) fn not_dispatched(message: ToolResultMessage) -> Self {
        Self {
            message,
            metadata: None,
            dispatched: false,
            cancelled: false,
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
            cancelled: false,
            duration_ms,
            hook_records: Vec::new(),
        }
    }

    pub(crate) fn cancelled_outcome(
        message: ToolResultMessage,
        dispatched: bool,
        duration_ms: u64,
    ) -> Self {
        Self {
            message,
            metadata: None,
            dispatched,
            cancelled: true,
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

fn cancelled_not_started_err(
    call: &PendingCall,
    reason: &str,
    clock: &dyn Clock,
) -> Box<ExecutedToolResult> {
    Box::new(ExecutedToolResult::cancelled_outcome(
        make_not_started_result(call, reason, clock),
        false,
        0,
    ))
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

    let tool_cancel = env.scoped_cancel.child();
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
            return Err(cancelled_not_started_err(call, &msg, env.clock));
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
                let mut err = cancelled_not_started_err(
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
            review_intent: env.review_intent.clone(),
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
        let mut timing = ShellStage::start(&call.name, &tool_ctx.run_id, &call.id, "permission");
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
        if let (
            Some(timer),
            Ok(PermissionDecision::Allow {
                rule_id: Some(rule),
                ..
            }),
        ) = (&mut timing, &perm_res)
        {
            match rule.as_str() {
                "auto.classifier.safe" => timer.label("permission_classifier"),
                "auto.classifier.cached" => timer.label("permission_cached"),
                _ => {}
            }
        }
        drop(timing);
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
                if payload.code == elfin_contracts::APPROVAL_TURN_CANCELLED {
                    env.run_cancel.cancel();
                }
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
                    return Err(cancelled_not_started_err(call, &msg, env.clock));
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
    let authorization = ShellStage::start(&call.name, &meta.run_id, &call.id, "authorization");
    let auth = match authorize_tool_call(env, call, meta).await {
        Ok(auth) => auth,
        Err(terminal) => return *terminal,
    };

    drop(authorization);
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
    let mut output = match invoke_tools_service(ToolRpcInvokeParams {
        ctx: invoke_ctx,
        scope: env.scope,
        call,
        tool_ctx: &auth.tool_ctx,
        deadline: auth.deadline,
        tool_cancel: &auth.tool_cancel,
        clock: env.clock,
        delta_tx: delta_tx.clone(),
    })
    .await
    {
        Ok(out) => out,
        Err(boxed) => {
            let (terminal_result, dispatched, cancelled) = *boxed;
            let duration_ms = exec_started.elapsed().as_millis() as u64;
            return if cancelled {
                ExecutedToolResult::cancelled_outcome(terminal_result, dispatched, duration_ms)
            } else if dispatched {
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
            if let Some(retry_token) = request_sandbox_escalation_token(
                env.ctx,
                env.wall_deadline,
                env.run_cancel,
                &auth.tool_ctx,
                &auth.tool_cancel,
                block_info,
            )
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
                match invoke_tools_service(ToolRpcInvokeParams {
                    ctx: retry_ctx,
                    scope: env.scope,
                    call,
                    tool_ctx: &auth.tool_ctx,
                    deadline: retry_deadline,
                    tool_cancel: &auth.tool_cancel,
                    clock: env.clock,
                    delta_tx,
                })
                .await
                {
                    Ok(retry_out) => output = retry_out,
                    Err(boxed) => {
                        let (terminal_result, dispatched, cancelled) = *boxed;
                        let duration_ms = exec_started.elapsed().as_millis() as u64;
                        return if cancelled {
                            ExecutedToolResult::cancelled_outcome(
                                terminal_result,
                                dispatched,
                                duration_ms,
                            )
                        } else if dispatched {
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

    let _post = ShellStage::start(&call.name, &auth.tool_ctx.run_id, &call.id, "post");
    // Extract structured `SkillLoadReceipt` from governed `skills` tool metadata BEFORE generic
    // `redact_json_strings` runs inside `sanitize_tool_output` so legitimate schema-validated
    // skill identifiers matching vendor key prefixes (e.g. `sk-code-reviewer`, `npm_package_audit`,
    // `hf_model_eval`) are never corrupted to `[REDACTED_KEY]`.
    let trusted_skills_tool =
        call.name == "skill" && auth.tool_ctx.annotations.source.as_deref() == Some("skills");
    let pre_redaction_skill_receipt = if trusted_skills_tool && !output.is_error {
        output.skill_load_receipt()
    } else {
        None
    };
    let trusted_builtin_fs_tool = auth.tool_ctx.annotations.source.as_deref() == Some("builtin")
        && matches!(
            call.name.as_str(),
            "read_file" | "edit_file" | "write_file" | "apply_patch" | "delete_file"
        );
    // Always strip the internal `file_reads` control key before redaction / frontend event
    // emission so internal FNV-1a fingerprints never leak into `--json` or UI metadata, and only
    // retain receipts produced by trusted builtin fs tools.
    let raw_file_reads = output.take_file_read_receipts();
    let pre_redaction_file_reads = if trusted_builtin_fs_tool && !output.is_error {
        raw_file_reads
    } else {
        Vec::new()
    };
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
    let after_res = tokio::time::timeout_at(after_deadline, after_fut).await;
    let outcome_unknown = !matches!(&after_res, Ok(Ok(_)));
    let mut output = match after_res {
        Ok(Ok(shaped)) => shaped,
        Err(_) => {
            auth.tool_cancel.cancel();
            ToolExecutionOutput::err_text(format!(
                "{TOOL_OUTCOME_UNKNOWN_PREFIX} tool `{}` already executed, but post-policy timed out (fail-closed); do not blindly repeat side-effecting calls",
                call.name
            ))
        }
        Ok(Err(err)) => ToolExecutionOutput::err_text(elfin_ir::redact_secrets_in_text(&format!(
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
    let skill_receipt = if trusted_skills_tool && !output.is_error {
        pre_redaction_skill_receipt
            .or_else(|| output.skill_load_receipt())
            .map(Box::new)
    } else {
        None
    };
    let file_reads = if trusted_builtin_fs_tool && !output.is_error {
        pre_redaction_file_reads
    } else {
        Vec::new()
    };
    let output = finalize_tool_output(output, env.max_output_bytes, env.max_image_bytes);
    let mut result = build_tool_result(call, output, env.clock, true, duration_ms);
    if outcome_unknown {
        result.message.error_kind = Some(elfin_ir::ToolErrorKind::OutcomeUnknown);
    }
    result.message.skill = skill_receipt;
    result.message.file_reads = file_reads;
    result.hook_records = hook_records;
    result
}

fn build_tool_result(
    call: &PendingCall,
    output: ToolExecutionOutput,
    clock: &dyn Clock,
    dispatched: bool,
    duration_ms: u64,
) -> ExecutedToolResult {
    let check = output.check_observation();
    let error_kind = output.error_kind();
    let mut message = ToolResultMessage::new(
        call.id.clone(),
        call.name.clone(),
        output.content,
        output.is_error,
        clock.now_ms(),
    )
    .with_context_blocks(output.context_blocks);
    message.check = check;
    message.error_kind = error_kind;
    ExecutedToolResult {
        message,
        metadata: output.metadata,
        dispatched,
        cancelled: false,
        duration_ms,
        hook_records: Vec::new(),
    }
}

#[cfg(test)]
mod tests;
