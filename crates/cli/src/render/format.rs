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

pub(super) fn format_tool_arg_preview(args: &serde_json::Value) -> String {
    let Some(obj) = args.as_object() else {
        return truncate_chars_clean(&args.to_string(), 80);
    };
    for key in ["path", "command", "query", "url", "glob", "pattern"] {
        if let Some(val) = obj.get(key).and_then(|v| v.as_str()) {
            return format!("{key}={}", truncate_chars_clean(val, 72));
        }
    }
    if obj.is_empty() {
        String::new()
    } else {
        truncate_chars_clean(&args.to_string(), 80)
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
