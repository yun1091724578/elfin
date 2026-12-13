use crate::config::{ceil_char_boundary, floor_char_boundary};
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
            segments.push(BarrierSegment {
                parallel: true,
                calls: vec![call.clone()],
            });
        } else {
            segments.push(BarrierSegment {
                parallel: false,
                calls: vec![call.clone()],
            });
        }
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
    if let Some(parse_err) = &call.parse_error {
        return Some(ToolExecutionOutput::err_text(format!(
            "invalid JSON arguments for tool `{}`: {parse_err}",
            call.name
        )));
    }
    if !catalog.service_available {
        return Some(ToolExecutionOutput::err_text(format!(
            "cannot execute tool `{}`: tools@1 service is not available",
            call.name
        )));
    }
    if catalog.filtered_write_tools.contains(&call.name) {
        return Some(ToolExecutionOutput::err_text(format!(
            "{TOOL_DENIED_PREFIX} tool `{}` is disabled in read_only_mode",
            call.name
        )));
    }
    let Some(spec) = catalog.get(&call.name) else {
        return Some(ToolExecutionOutput::err_text(format!(
            "unknown tool `{}`",
            call.name
        )));
    };
    if catalog.read_only_mode && !spec.read_only {
        return Some(ToolExecutionOutput::err_text(format!(
            "{TOOL_DENIED_PREFIX} tool `{}` is not permitted in read_only_mode",
            call.name
        )));
    }
    None
}

/// Maximum serialized byte size for `ToolExecutionOutput::metadata` forwarded on
/// `AgentEvent::ToolCallFinished`. Enforced by [`after_tool`] so custom or MCP tools cannot
/// bypass output budgets and bloat event streams.
pub(crate) const MAX_TOOL_METADATA_BYTES: usize = 64 * 1024;

/// Synchronous post-dispatch safety floor: redacts leaked credentials, enforces UTF-8 safe
/// head+tail byte truncation, image payload bounds, and metadata size limits on tool outputs.
pub(crate) fn after_tool(
    mut output: ToolExecutionOutput,
    max_output_bytes: usize,
    max_image_bytes: usize,
) -> ToolExecutionOutput {
    redact_tool_output(&mut output);
    truncate_tool_output_with_limits(&mut output, max_output_bytes, max_image_bytes);
    cap_tool_metadata_bytes(&mut output.metadata, MAX_TOOL_METADATA_BYTES);
    output
}

fn redact_tool_output(output: &mut ToolExecutionOutput) {
    for item in &mut output.content {
        if elfin_ir::ToolExecutionScope::is_context(item) {
            continue;
        }
        if let UserContent::Text { text } = item {
            let redacted = elfin_ir::redact_secrets_in_text(text);
            if redacted != *text {
                *text = redacted;
            }
        }
    }
    if let Some(meta) = output.metadata.as_mut() {
        redact_json_strings(meta);
    }
}

fn redact_json_strings(val: &mut Value) {
    match val {
        Value::String(s) => {
            let redacted = elfin_ir::redact_secrets_in_text(s);
            if redacted != *s {
                *s = redacted;
            }
        }
        Value::Array(arr) => {
            for item in arr {
                redact_json_strings(item);
            }
        }
        Value::Object(map) => {
            for item in map.values_mut() {
                redact_json_strings(item);
            }
        }
        _ => {}
    }
}

fn cap_tool_metadata_bytes(metadata: &mut Option<serde_json::Value>, max_bytes: usize) {
    let Some(val) = metadata.as_ref() else {
        return;
    };
    let encoded_len = serde_json::to_vec(val).map(|b| b.len()).unwrap_or(0);
    if encoded_len > max_bytes {
        *metadata = Some(serde_json::json!({
            "truncated": true,
            "reason": "metadata_exceeded_limit",
            "original_bytes": encoded_len,
            "max_bytes": max_bytes,
        }));
    }
}

/// Truncate total UTF-8 text bytes across `output.content` to at most `max_bytes` using a
/// head+tail strategy (40% head / 60% tail, preserving valid UTF-8 character boundaries and
/// keeping trailing errors/stack traces visible).
#[cfg(test)]
pub(crate) fn truncate_tool_output(output: &mut ToolExecutionOutput, max_bytes: usize) {
    truncate_content_blocks(&mut output.content, max_bytes, None);
}

pub(crate) fn truncate_tool_output_with_limits(
    output: &mut ToolExecutionOutput,
    max_text_bytes: usize,
    max_image_bytes: usize,
) {
    truncate_content_blocks(&mut output.content, max_text_bytes, Some(max_image_bytes));
}

/// Deterministically enforce a turn-level total text byte cap across all `ToolResultMessage`s
/// in model call order via water-filling: small tool outputs stay untouched while oversized
/// outputs are trimmed with head+tail UTF-8 safe truncation.
pub(crate) fn enforce_turn_tool_output_budget(
    results: &mut [ToolResultMessage],
    max_turn_bytes: usize,
) {
    if results.is_empty() {
        return;
    }
    let sizes: Vec<usize> = results
        .iter()
        .map(|r| total_text_bytes(&r.content))
        .collect();
    let total: usize = sizes.iter().copied().fold(0usize, usize::saturating_add);
    if total <= max_turn_bytes {
        return;
    }

    let mut remaining_budget = max_turn_bytes;
    let mut active: Vec<usize> = (0..results.len()).collect();
    let mut over_indices: Vec<usize> = Vec::new();
    let mut final_share = 0usize;
    let mut final_rem = 0usize;

    while !active.is_empty() {
        let fair_share = remaining_budget / active.len();
        let mut next_active = Vec::with_capacity(active.len());
        let mut consumed_by_small = 0usize;
        for idx in &active {
            if sizes[*idx] <= fair_share {
                consumed_by_small = consumed_by_small.saturating_add(sizes[*idx]);
            } else {
                next_active.push(*idx);
            }
        }
        if next_active.len() == active.len() {
            final_share = fair_share;
            final_rem = remaining_budget % active.len();
            over_indices = next_active;
            break;
        }
        remaining_budget = remaining_budget.saturating_sub(consumed_by_small);
        active = next_active;
    }

    for (pos, idx) in over_indices.into_iter().enumerate() {
        let cap = final_share.saturating_add(usize::from(pos < final_rem));
        truncate_content_blocks(&mut results[idx].content, cap, None);
    }
}

fn total_text_bytes(content: &[UserContent]) -> usize {
    content
        .iter()
        .map(|c| match c {
            UserContent::Text { text } => text.len(),
            UserContent::Image(_) => 0,
        })
        .fold(0usize, usize::saturating_add)
}

fn truncate_content_blocks(
    content: &mut Vec<UserContent>,
    max_text_bytes: usize,
    max_image_bytes: Option<usize>,
) {
    if let Some(img_cap) = max_image_bytes {
        let mut used_img = 0usize;
        let mut checked = Vec::with_capacity(content.len());
        for item in content.drain(..) {
            match item {
                UserContent::Image(img) => {
                    let sz = img.data.len();
                    if used_img.saturating_add(sz) <= img_cap {
                        used_img = used_img.saturating_add(sz);
                        checked.push(UserContent::Image(img));
                    } else {
                        checked.push(UserContent::text(format!(
                            "[image omitted: {sz} bytes exceeds max_tool_image_bytes ({img_cap})]"
                        )));
                    }
                }
                other => checked.push(other),
            }
        }
        *content = checked;
    }

    let text_bytes = total_text_bytes(content);
    if text_bytes <= max_text_bytes {
        return;
    }

    // Keep receipts as independent blocks at both the per-call and turn
    // boundaries. An omitted page remains discoverable on the next request.
    let mut reserved = Vec::new();
    let mut max_text_bytes = max_text_bytes;
    let mut omitted_page = false;
    content.retain(|item| {
        if !elfin_ir::ToolExecutionScope::is_context(item) {
            return true;
        }
        if let UserContent::Text { text } = item {
            if !omitted_page && text.len() + 192 <= max_text_bytes {
                max_text_bytes -= text.len();
                reserved.push(item.clone());
            } else {
                omitted_page = true;
            }
        }
        false
    });
    if omitted_page {
        content.push(UserContent::text(
            "\n[Partial guidance. Request remaining pages with a separate file call.]",
        ));
    }
    let text_bytes = total_text_bytes(content);
    if text_bytes <= max_text_bytes {
        content.extend(reserved);
        return;
    }
    let mut all_text = String::with_capacity(text_bytes);
    let mut kept_images = Vec::new();
    for item in content.drain(..) {
        match item {
            UserContent::Text { text } => all_text.push_str(&text),
            UserContent::Image(img) => kept_images.push(UserContent::Image(img)),
        }
    }

    // Reserve budget for the truncation notice so total output stays within `max_text_bytes`.
    let max_notice_bytes = format!("[truncated: {text_bytes} bytes omitted]").len();
    let content_budget = max_text_bytes.saturating_sub(max_notice_bytes.saturating_add(2));
    // Head+Tail split (40% head / 60% tail) keeps command preamble AND trailing errors/stack traces.
    let head_budget = (content_budget / 5).saturating_mul(2);
    let tail_budget = content_budget.saturating_sub(head_budget);
    let head_end = floor_char_boundary(&all_text, head_budget);
    let raw_tail_start = all_text.len().saturating_sub(tail_budget).max(head_end);
    let tail_start = ceil_char_boundary(&all_text, raw_tail_start);
    let kept_bytes = head_end.saturating_add(all_text.len().saturating_sub(tail_start));
    let omitted = text_bytes.saturating_sub(kept_bytes);
    let notice = format!("[truncated: {omitted} bytes omitted]");

    let mut truncated_text = match (head_end > 0, tail_start < all_text.len()) {
        (true, true) => format!(
            "{}\n{notice}\n{}",
            &all_text[..head_end],
            &all_text[tail_start..]
        ),
        (true, false) => format!("{}\n{notice}", &all_text[..head_end]),
        (false, true) => format!("{notice}\n{}", &all_text[tail_start..]),
        (false, false) => notice,
    };
    if truncated_text.len() > max_text_bytes {
        let cut = floor_char_boundary(&truncated_text, max_text_bytes);
        truncated_text.truncate(cut);
    }

    content.push(UserContent::Text {
        text: truncated_text,
    });
    content.extend(reserved);
    content.extend(kept_images);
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
    let tool_dl = tool_timeout.map(|dur| tokio::time::Instant::now() + dur);
    match (tool_dl, wall_deadline) {
        (Some(t), Some(w)) => Some(t.min(w)),
        (Some(t), None) => Some(t),
        (None, Some(w)) => Some(w),
        (None, None) => None,
    }
}

/// Outcome of a single tool invocation: the canonical [`ToolResultMessage`] persisted to session
/// history and sent to the LLM, paired with optional structured UI/observer `metadata` forwarded
/// solely on [`elfin_ir::AgentEvent::ToolCallFinished`].
pub(crate) struct ExecutedToolResult {
    pub message: ToolResultMessage,
    pub metadata: Option<serde_json::Value>,
}

impl ExecutedToolResult {
    pub(crate) fn without_metadata(message: ToolResultMessage) -> Self {
        Self {
            message,
            metadata: None,
        }
    }
}

/// Immutable authorization snapshot produced before `tools@1` execution begins.
///
/// Binds the final (possibly rewritten) `tool_ctx.arguments`, single-use `permission_token`,
/// and remaining `deadline` together so the dispatched arguments always match what was authorized.
struct AuthorizedToolCall {
    tool_ctx: ToolCallContext,
    permission_token: Option<String>,
    deadline: Option<tokio::time::Instant>,
    tool_cancel: CancelToken,
    args_rewritten: bool,
}

fn deny_before_execution(
    env: &ToolExecEnv<'_>,
    call: &PendingCall,
    reason: String,
) -> ExecutedToolResult {
    let denied = ToolExecutionOutput::err_text(format!("{TOOL_DENIED_PREFIX} {reason}"));
    let output = after_tool(denied, env.max_output_bytes, env.max_image_bytes);
    build_tool_result(call, output, env.clock)
}

async fn authorize_tool_call(
    env: &ToolExecEnv<'_>,
    call: &PendingCall,
    meta: ToolInvocationMeta,
) -> Result<AuthorizedToolCall, ExecutedToolResult> {
    if let Some(rejected) = before_tool(call, env.catalog) {
        let output = after_tool(rejected, env.max_output_bytes, env.max_image_bytes);
        return Err(build_tool_result(call, output, env.clock));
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
    };

    let tool_cancel = env.run_cancel.child();
    let deadline = compute_clamped_deadline(env.effective_timeout, env.wall_deadline);
    let mut args_rewritten = false;

    let before_res = match deadline {
        Some(dl) => match tokio::time::timeout_at(
            dl,
            env.tool_policy
                .before_tool(tool_ctx.clone(), tool_cancel.clone()),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => {
                tool_cancel.cancel();
                return Err(ExecutedToolResult::without_metadata(
                    make_not_started_result(
                        call,
                        &format!(
                            "tool `{}` approval/policy timed out before execution",
                            call.name
                        ),
                        env.clock,
                    ),
                ));
            }
        },
        None => {
            env.tool_policy
                .before_tool(tool_ctx.clone(), tool_cancel.clone())
                .await
        }
    };
    match before_res {
        Ok(ToolDecision::Allow) => {}
        Ok(ToolDecision::AllowWithArgs(new_args)) => {
            if new_args != tool_ctx.arguments {
                args_rewritten = true;
            }
            tool_ctx.arguments = new_args;
        }
        Ok(ToolDecision::Deny { reason }) => {
            return Err(deny_before_execution(env, call, reason));
        }
        Err(err) if err.kind == crate::error::EngineErrorKind::Cancelled => {
            return Err(ExecutedToolResult::without_metadata(
                make_not_started_result(
                    call,
                    &format!(
                        "tool `{}` approval/policy cancelled before execution: {err}",
                        call.name
                    ),
                    env.clock,
                ),
            ));
        }
        Err(err) => {
            return Err(deny_before_execution(
                env,
                call,
                format!("tool policy error (fail-closed): {err}"),
            ));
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
        };
        // Human approval wait time is bounded by `tool_cancel` (run cancel + wall_deadline),
        // not by per-tool execution timeout (`effective_timeout`), which starts after approval.
        let perm_opts = CallOptions::new().with_cancel(tool_cancel.clone());
        let perm_client = PermissionContractClient::new(env.ctx).with_options(perm_opts);
        match perm_client.evaluate(perm_req).await {
            Ok(PermissionDecision::Allow { decision_token, .. }) => {
                permission_token = decision_token;
            }
            Ok(PermissionDecision::AllowWithArgs {
                rewritten_args,
                decision_token,
                ..
            }) => {
                if rewritten_args != tool_ctx.arguments {
                    args_rewritten = true;
                }
                tool_ctx.arguments = rewritten_args;
                permission_token = decision_token;
            }
            Ok(PermissionDecision::Deny { reason, .. }) => {
                return Err(deny_before_execution(env, call, reason));
            }
            Err(err) => {
                let payload = corin::core::to_error_payload(err.as_ref());
                if payload.category == "timeout" {
                    tool_cancel.cancel();
                    return Err(ExecutedToolResult::without_metadata(
                        make_not_started_result(
                            call,
                            &format!("tool `{}` permission check timed out", call.name),
                            env.clock,
                        ),
                    ));
                }
                if tool_cancel.is_cancelled()
                    || payload.category == "cancel"
                    || payload.code == "host_cancel"
                {
                    return Err(ExecutedToolResult::without_metadata(
                        make_not_started_result(
                            call,
                            &format!(
                                "tool `{}` permission check cancelled before execution: {}",
                                call.name, payload.error
                            ),
                            env.clock,
                        ),
                    ));
                }
                return Err(deny_before_execution(
                    env,
                    call,
                    format!("permission@1 error (fail-closed): {}", payload.error),
                ));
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
        Err(terminal) => return terminal,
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

    let output = match invoke_tools_service(
        invoke_ctx,
        call,
        &auth.tool_ctx,
        auth.deadline,
        &auth.tool_cancel,
        env,
        delta_tx,
    )
    .await
    {
        Ok(out) => out,
        Err(terminal_result) => return ExecutedToolResult::without_metadata(terminal_result),
    };

    let after_res = match auth.deadline {
        Some(dl) => match tokio::time::timeout_at(
            dl,
            env.tool_policy
                .after_tool(auth.tool_ctx, output, auth.tool_cancel.clone()),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => {
                auth.tool_cancel.cancel();
                Ok(ToolExecutionOutput::err_text(format!(
                    "{TOOL_OUTCOME_UNKNOWN_PREFIX} tool `{}` already executed, but post-policy timed out (fail-closed); do not blindly repeat side-effecting calls",
                    call.name
                )))
            }
        },
        None => {
            env.tool_policy
                .after_tool(auth.tool_ctx, output, auth.tool_cancel)
                .await
        }
    };
    let mut output = match after_res {
        Ok(shaped) => shaped,
        Err(err) => ToolExecutionOutput::err_text(format!(
            "{TOOL_OUTCOME_UNKNOWN_PREFIX} tool `{}` already executed, but post-policy failed (fail-closed): {err}; do not blindly repeat side-effecting calls",
            call.name
        )),
    };
    if auth.args_rewritten {
        output.content.insert(
            0,
            UserContent::text(format!("{TOOL_ARGS_REWRITTEN_NOTICE}\n")),
        );
    }
    let output = after_tool(output, env.max_output_bytes, env.max_image_bytes);
    build_tool_result(call, output, env.clock)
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
) -> std::result::Result<ToolExecutionOutput, ToolResultMessage> {
    let clock = env.clock;
    let remaining = deadline.map(|dl| dl.saturating_duration_since(tokio::time::Instant::now()));
    if remaining.is_some_and(|d| d.is_zero()) {
        tool_cancel.cancel();
        return Err(make_not_started_result(
            call,
            &format!("tool `{}` deadline expired before dispatch", call.name),
            clock,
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
    if !has_execute_stream {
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
    let stream_fut = async {
        while let Some(item) = stream.next().await? {
            match decode_tool_stream_item(item) {
                Some(DecodedToolItem::Delta { stream, delta }) => {
                    if let Some(tx) = delta_tx.as_ref() {
                        let safe_delta = elfin_ir::redact_secrets_in_text(&delta);
                        let _ =
                            tx.try_send((call.id.clone(), call.name.clone(), stream, safe_delta));
                    }
                }
                Some(DecodedToolItem::Final(output)) => {
                    final_output = Some(output);
                }
                None => {
                    return Ok::<_, corin::core::Error>(Some(ToolExecutionOutput::err_text(
                        "tools@1::execute returned invalid stream item",
                    )));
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
) -> std::result::Result<ToolExecutionOutput, ToolResultMessage> {
    if let Some(payload) = find_error_payload(err.as_ref()) {
        let is_infra_cat = matches!(
            payload.category.as_str(),
            "transport" | "protocol" | "lifecycle" | "cancel" | "timeout"
        );
        if is_infra_cat && payload.certainty == "unknown" {
            return Err(make_error_result(
                call,
                format!(
                    "{TOOL_OUTCOME_UNKNOWN_PREFIX} tool `{}` interrupted or outcome unknown ({err}); side effects may have partially occurred — verify current state before retrying",
                    call.name
                ),
                clock,
            ));
        } else if is_infra_cat && payload.certainty == "not_executed" {
            return Err(make_not_started_result(
                call,
                &format!("tool `{}` did not execute ({err})", call.name),
                clock,
            ));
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
) -> ExecutedToolResult {
    ExecutedToolResult {
        message: ToolResultMessage {
            tool_call_id: call.id.clone(),
            tool_name: call.name.clone(),
            content: output.content,
            is_error: output.is_error,
            timestamp: clock.now_ms(),
        },
        metadata: output.metadata,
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
    let elapsed_ms = elapsed.as_millis();
    make_error_result(
        call,
        format!(
            "{TOOL_OUTCOME_UNKNOWN_PREFIX} tool aborted after {elapsed_ms}ms ({reason}); side effects may have partially occurred — verify current state before retrying"
        ),
        clock,
    )
}

fn make_error_result(call: &PendingCall, message: String, clock: &dyn Clock) -> ToolResultMessage {
    ToolResultMessage {
        tool_call_id: call.id.clone(),
        tool_name: call.name.clone(),
        content: vec![UserContent::text(elfin_ir::redact_secrets_in_text(
            &message,
        ))],
        is_error: true,
        timestamp: clock.now_ms(),
    }
}

enum DecodedToolItem {
    Delta {
        stream: ToolOutputStreamKind,
        delta: String,
    },
    Final(ToolExecutionOutput),
}

fn decode_tool_stream_item(item: serde_json::Value) -> Option<DecodedToolItem> {
    let is_stream_frame = matches!(
        item.get("kind").and_then(serde_json::Value::as_str),
        Some("delta" | "final")
    );
    if is_stream_frame {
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

#[cfg(test)]
mod redaction_tests {
    use super::*;

    #[test]
    fn after_tool_redacts_secrets_in_text_and_metadata_while_preserving_tool_context() {
        let ctx_block = format!(
            "{}keep verbatim guidance with OPENAI_API_KEY=realvalue987654321",
            elfin_ir::ToolExecutionScope::PREFIX
        );
        let out = ToolExecutionOutput {
            content: vec![
                UserContent::text(
                    "output: sk-proj-1234567890abcdef AKIAIOSFODNN7EXAMPLE DB_PASSWORD=supersecretpw",
                ),
                UserContent::text(ctx_block.clone()),
            ],
            is_error: false,
            metadata: Some(serde_json::json!({
                "stderr": "Authorization: Bearer my-secret-bearer-token",
                "exit_code": 0
            })),
        };
        let cleaned = after_tool(out, 4096, 4096);
        let UserContent::Text { text: first } = &cleaned.content[0] else {
            panic!("expected text");
        };
        assert!(!first.contains("sk-proj-1234567890abcdef"), "{first}");
        assert!(!first.contains("AKIAIOSFODNN7EXAMPLE"), "{first}");
        assert!(!first.contains("supersecretpw"), "{first}");
        assert!(first.contains("DB_PASSWORD=[REDACTED]"), "{first}");

        let UserContent::Text { text: second } = &cleaned.content[1] else {
            panic!("expected context text");
        };
        assert_eq!(second, &ctx_block, "[tool context] block must stay intact");

        let meta = cleaned.metadata.as_ref().unwrap();
        assert_eq!(meta["stderr"], "Authorization: Bearer [REDACTED]");
        assert_eq!(meta["exit_code"], 0);
    }
}
