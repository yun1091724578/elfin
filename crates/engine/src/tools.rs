use crate::error::{EngineError, EngineResult};
use crate::session::Clock;
use cordis::core::Ctx;
use cordis_agent_ir::{
    ToolDefinition, ToolExecutionOutput, ToolExecutionRequest, ToolResultMessage, ToolSpec,
    UserContent,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::Duration;

pub const TOOLS_SERVICE_KEY: &str = "tools@1";
pub const TOOL_NOT_STARTED_PREFIX: &str = "[TOOL_NOT_STARTED]";
pub const TOOL_OUTCOME_UNKNOWN_PREFIX: &str = "[TOOL_OUTCOME_UNKNOWN]";

/// Per-run immutable snapshot of registered tools sorted canonically by tool name
/// to preserve KV-cache prefix stability across every turn of a run.
#[derive(Debug, Clone)]
pub(crate) struct FrozenToolCatalog {
    pub(crate) service_available: bool,
    pub(crate) definitions: Vec<ToolDefinition>,
    by_name: BTreeMap<String, ToolSpec>,
}

impl FrozenToolCatalog {
    pub(crate) fn empty(service_available: bool) -> Self {
        Self {
            service_available,
            definitions: Vec::new(),
            by_name: BTreeMap::new(),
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
/// and fail closed if duplicate or empty tool names are returned.
pub(crate) async fn snapshot_tool_catalog(ctx: &Ctx) -> EngineResult<FrozenToolCatalog> {
    if ctx.get(TOOLS_SERVICE_KEY).is_none() {
        return Ok(FrozenToolCatalog::empty(false));
    }
    let raw = ctx
        .call_iface(TOOLS_SERVICE_KEY, 1, "list", json!({}))
        .await
        .map_err(|err| EngineError::protocol(format!("tools@1::list failed: {err}")))?;
    let specs: Vec<ToolSpec> = serde_json::from_value(raw).map_err(|err| {
        EngineError::protocol(format!(
            "tools@1::list returned invalid ToolSpec list: {err}"
        ))
    })?;
    let mut by_name = BTreeMap::new();
    for spec in specs {
        let name = spec.definition.name.clone();
        if name.trim().is_empty() {
            return Err(EngineError::protocol(
                "tools@1::list returned a tool with an empty name",
            ));
        }
        if by_name.insert(name.clone(), spec).is_some() {
            return Err(EngineError::protocol(format!(
                "tools@1::list returned duplicate tool name `{name}`"
            )));
        }
    }
    // BTreeMap yields strictly sorted canonical key order for KV-cache prefix stability.
    let definitions: Vec<ToolDefinition> = by_name.values().map(|s| s.definition.clone()).collect();
    Ok(FrozenToolCatalog {
        service_available: true,
        definitions,
        by_name,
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

/// Phase-2 `before_tool` hook seam: validates call arguments, tool existence, and `tools@1`
/// availability before dispatching. Returns `Some(synthetic_error_output)` to short-circuit
/// execution without invoking `tools@1::execute`.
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
    if catalog.get(&call.name).is_none() {
        return Some(ToolExecutionOutput::err_text(format!(
            "unknown tool `{}`",
            call.name
        )));
    }
    None
}

/// Phase-2 `after_tool` hook seam: enforces UTF-8 safe byte truncation on tool outputs so a
/// single oversized log cannot trigger OOM or blow up the context window.
pub(crate) fn after_tool(
    mut output: ToolExecutionOutput,
    max_output_bytes: usize,
) -> ToolExecutionOutput {
    truncate_tool_output(&mut output, max_output_bytes);
    output
}

/// Truncate total UTF-8 text bytes across `output.content` to at most `max_bytes`, preserving
/// valid UTF-8 character boundaries and appending a deterministic truncation notice.
pub(crate) fn truncate_tool_output(output: &mut ToolExecutionOutput, max_bytes: usize) {
    let total_text_bytes: usize = output
        .content
        .iter()
        .map(|c| match c {
            UserContent::Text { text } => text.len(),
            UserContent::Image(_) => 0,
        })
        .sum();
    if total_text_bytes <= max_bytes {
        return;
    }

    let mut remaining = max_bytes;
    let mut kept_bytes = 0usize;
    let mut new_content = Vec::with_capacity(output.content.len() + 1);
    for item in output.content.drain(..) {
        match item {
            UserContent::Image(img) => new_content.push(UserContent::Image(img)),
            UserContent::Text { text } => {
                if remaining == 0 {
                    continue;
                }
                if text.len() <= remaining {
                    remaining -= text.len();
                    kept_bytes += text.len();
                    new_content.push(UserContent::Text { text });
                } else {
                    let cut = floor_char_boundary(&text, remaining);
                    kept_bytes += cut;
                    remaining = 0;
                    if cut > 0 {
                        new_content.push(UserContent::Text {
                            text: text[..cut].to_string(),
                        });
                    }
                }
            }
        }
    }
    let omitted = total_text_bytes.saturating_sub(kept_bytes);
    let notice = format!("\n[truncated: {omitted} bytes omitted]");
    if let Some(UserContent::Text { text }) = new_content.last_mut() {
        text.push_str(&notice);
    } else {
        new_content.push(UserContent::text(notice.trim_start()));
    }
    output.content = new_content;
}

fn floor_char_boundary(s: &str, max_byte: usize) -> usize {
    if max_byte >= s.len() {
        return s.len();
    }
    let mut idx = max_byte;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

/// Dispatch a single validated tool call to `tools@1::execute`, enforcing `effective_timeout`
/// and mapping transport/protocol/timeout failures into structured error outputs.
pub(crate) async fn execute_single_tool(
    ctx: &Ctx,
    call: &PendingCall,
    catalog: &FrozenToolCatalog,
    effective_timeout: Option<Duration>,
    max_output_bytes: usize,
    clock: &dyn Clock,
) -> ToolResultMessage {
    if let Some(rejected) = before_tool(call, catalog) {
        let output = after_tool(rejected, max_output_bytes);
        return ToolResultMessage {
            tool_call_id: call.id.clone(),
            tool_name: call.name.clone(),
            content: output.content,
            is_error: output.is_error,
            timestamp: clock.now_ms(),
        };
    }

    let timeout_ms =
        effective_timeout.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(1));
    let req = ToolExecutionRequest {
        tool_call_id: call.id.clone(),
        name: call.name.clone(),
        arguments: call.arguments.clone(),
        timeout_ms,
    };
    let args_val = match serde_json::to_value(&req) {
        Ok(v) => v,
        Err(err) => {
            return make_error_result(
                call,
                format!("failed to serialize tool execution request: {err}"),
                clock,
            );
        }
    };

    let started = std::time::Instant::now();
    let call_fut = ctx.call_iface(TOOLS_SERVICE_KEY, 1, "execute", args_val);
    let raw_outcome = match effective_timeout {
        Some(dur) => match tokio::time::timeout(dur, call_fut).await {
            Ok(res) => res,
            Err(_) => {
                let elapsed_ms = started.elapsed().as_millis();
                return make_error_result(
                    call,
                    format!(
                        "{TOOL_OUTCOME_UNKNOWN_PREFIX} tool `{}` timed out after {elapsed_ms}ms; side effects may have partially occurred — verify current state before retrying",
                        call.name
                    ),
                    clock,
                );
            }
        },
        None => call_fut.await,
    };

    let output = match raw_outcome {
        Ok(val) => match serde_json::from_value::<ToolExecutionOutput>(val) {
            Ok(out) => out,
            Err(err) => ToolExecutionOutput::err_text(format!(
                "tools@1::execute returned invalid ToolExecutionOutput: {err}"
            )),
        },
        Err(err) => ToolExecutionOutput::err_text(format!("tool `{}` failed: {err}", call.name)),
    };

    let output = after_tool(output, max_output_bytes);
    ToolResultMessage {
        tool_call_id: call.id.clone(),
        tool_name: call.name.clone(),
        content: output.content,
        is_error: output.is_error,
        timestamp: clock.now_ms(),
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
        content: vec![UserContent::text(message)],
        is_error: true,
        timestamp: clock.now_ms(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_tool_output_respects_utf8_char_boundaries() {
        let mut out = ToolExecutionOutput::ok_text("你好世界abcde");
        // "你好" = 6 bytes, "你" = 3 bytes; max_bytes = 5 must cut cleanly at 3 bytes ("你").
        truncate_tool_output(&mut out, 5);
        let UserContent::Text { text } = &out.content[0] else {
            panic!("expected text");
        };
        assert!(text.starts_with("你\n[truncated:"));
        assert!(text.contains("14 bytes omitted"));
    }
}
