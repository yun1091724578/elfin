//! Pure formatting helpers for CLI/TUI turn rendering.

use crate::markdown::sanitize_terminal_text;

pub(crate) fn incomplete_reason(result: &elfin_ir::RunResult) -> Option<String> {
    use elfin_ir::StopReason;
    match result.stop_reason {
        Some(StopReason::Stop) | None if result.unconsumed_steers.is_empty() => None,
        Some(StopReason::Stop) | None => Some("incomplete: pending user input".into()),
        Some(reason) => Some(format!("incomplete answer ({reason:?})")),
    }
}

pub(super) fn cache_hit_display(input_tokens: u64, cache_read_tokens: u64) -> String {
    let prompt = input_tokens.saturating_add(cache_read_tokens);
    if prompt == 0 {
        "n/a".into()
    } else {
        format!("{:.1}%", cache_read_tokens as f64 / prompt as f64 * 100.0)
    }
}

pub(super) fn truncate_chars_clean(s: &str, max_chars: usize) -> String {
    let clean = sanitize_terminal_text(s);
    let single_line = clean.replace(['\r', '\n'], " ");
    let trimmed = single_line.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let head: String = trimmed.chars().take(max_chars.saturating_sub(3)).collect();
        format!("{head}...")
    }
}

pub(super) fn format_tool_arg_preview(
    tool_name: &str,
    args: &serde_json::Value,
    max_chars: usize,
) -> String {
    let limit = max_chars.max(24);
    let Some(obj) = args.as_object() else {
        return truncate_chars_clean(&args.to_string(), limit);
    };
    let keys: &[&str] = match tool_name {
        "search_files" => &["query", "glob", "pattern", "path"],
        "shell" | "proc_start" => &["command", "cwd"],
        _ => &["path", "command", "query", "url", "glob", "pattern"],
    };
    for &key in keys {
        if let Some(val) = obj.get(key).and_then(|v| v.as_str()) {
            let formatted = if key == "path" {
                crate::tool_display::middle_truncate_path(
                    &crate::tool_display::sanitize_line(val),
                    limit,
                )
            } else {
                truncate_chars_clean(val, limit)
            };
            return format!("{key}={formatted}");
        }
    }
    if tool_name == "search_files" {
        if let Some(syms) = obj.get("test_symbols").and_then(|v| v.as_array()) {
            let joined: Vec<&str> = syms.iter().filter_map(|v| v.as_str()).collect();
            if !joined.is_empty() {
                return format!(
                    "test_symbols={}",
                    truncate_chars_clean(&joined.join(","), limit)
                );
            }
        }
        if let Some(paths) = obj.get("paths").and_then(|v| v.as_array()) {
            let joined: Vec<&str> = paths.iter().filter_map(|v| v.as_str()).collect();
            if !joined.is_empty() {
                return format!("paths={}", truncate_chars_clean(&joined.join(","), limit));
            }
        }
    }
    if obj.is_empty() {
        String::new()
    } else {
        truncate_chars_clean(&args.to_string(), limit)
    }
}

pub(super) fn format_engine_error_kind(kind: elfin_engine::EngineErrorKind) -> &'static str {
    use elfin_engine::EngineErrorKind as K;
    match kind {
        K::BadRequest => "invalid request",
        K::Config => "config error",
        K::SessionBusy => "session busy",
        K::SessionNotFound => "session not found",
        K::QueueFull => "queue full",
        K::ResourceExhausted => "resource exhausted",
        K::Cancelled => "cancelled",
        K::ProviderError => "provider error",
        K::Protocol => "protocol error",
        K::LifecycleUnavailable => "service unavailable",
    }
}

pub(super) fn format_budget_reason(reason: elfin_ir::BudgetExceededReason) -> &'static str {
    use elfin_ir::BudgetExceededReason as R;
    match reason {
        R::MaxTurns => "max turns reached",
        R::MaxToolCalls => "max tool calls reached",
        R::WallTime => "wall-time limit reached",
        R::MaxCostUsd => "cost budget reached",
    }
}

pub(super) fn format_compacted_line(
    stage: elfin_engine::CompactionStage,
    tokens_before: usize,
    tokens_after: usize,
    summarizer_degraded: bool,
) -> String {
    use elfin_engine::CompactionStage;
    let stage_label = match stage {
        CompactionStage::MicroPrune => "micro_prune",
        CompactionStage::HardCompact => "hard_compact",
        CompactionStage::OverflowShrink => "overflow_shrink",
        CompactionStage::None => "none",
    };
    let degraded_tag = if summarizer_degraded {
        " (degraded digest fallback)"
    } else {
        ""
    };
    format!("  [context compacted: {stage_label}, {tokens_before} -> {tokens_after} tok{degraded_tag}]\n")
}

pub(super) fn format_run_completed_metrics(
    ttft_ms: u64,
    total_ms: u64,
    total_secs: f64,
    result: &elfin_ir::RunResult,
    tui: bool,
) -> String {
    let tps = if total_secs > 0.0 {
        result.usage.output as f64 / total_secs
    } else {
        0.0
    };
    let cache_hit = cache_hit_display(result.usage.input, result.usage.cache_read);
    let cost_part = result
        .usage
        .cost
        .filter(|c| c.total.is_finite() && c.total > 0.0)
        .map(|c| format!(" cost=${:.4}", c.total))
        .unwrap_or_default();
    if tui {
        return format!(
            "  ttft={ttft_ms}ms  total={total_ms}ms\n  turns={}  {tps:.1} tok/s\n  in={}  out={}\n  cache_read={}  cache_hit={cache_hit}{cost_part}\n",
            result.turns, result.usage.input, result.usage.output, result.usage.cache_read
        );
    }
    format!(
        "  [ok | ttft={ttft_ms}ms total={total_ms}ms tps={tps:.1} tok/s | turns={} | in={} out={} cache_read={} cache_hit={cache_hit}{cost_part}]\n",
        result.turns, result.usage.input, result.usage.output, result.usage.cache_read
    )
}

pub(super) fn format_hook_executed_line(
    event: elfin_ir::HookEvent,
    id: &str,
    status: &str,
    elapsed_ms: u64,
    summary: Option<&str>,
) -> (&'static str, String) {
    let detail = summary
        .map(|s| format!(": {}", sanitize_terminal_text(s)))
        .unwrap_or_default();
    let line = format!(
        "  [hook {} `{}` {} ({elapsed_ms}ms)]{detail}\n",
        event.display_name(),
        sanitize_terminal_text(id),
        sanitize_terminal_text(status)
    );
    let code = if status == "blocked" || status == "denied" {
        "33"
    } else {
        "31"
    };
    (code, line)
}

pub(super) fn serialize_json_envelope(
    envelope: &elfin_engine::AgentEventEnvelope,
    sandbox_status: Option<&elfin_ir::SandboxStatusReport>,
    sandbox_proxy_summary: Option<&str>,
) -> Option<String> {
    if !matches!(envelope.event, elfin_engine::AgentEvent::RunStarted { .. }) {
        return serde_json::to_string(envelope).ok();
    }
    let mut val = serde_json::to_value(envelope).ok()?;
    if let Some(ev) = val
        .get_mut("event")
        .and_then(serde_json::Value::as_object_mut)
    {
        if let Some(status) = sandbox_status {
            if let Ok(status_val) = serde_json::to_value(status) {
                ev.insert("sandbox_status".to_string(), status_val);
            }
        }
        if let Some(summary) = sandbox_proxy_summary
            .filter(|_| sandbox_status.is_some_and(|s| s.mode != elfin_ir::SandboxModeKind::Off))
        {
            ev.insert(
                "sandbox_proxy_summary".to_string(),
                serde_json::Value::String(summary.to_string()),
            );
        }
    }
    serde_json::to_string(&val).ok()
}
