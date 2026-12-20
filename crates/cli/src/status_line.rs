//! Zero-subprocess single-line sticky status bar with priority-based narrow-terminal degradation.
//!
//! Surfaces live model identity, active reasoning effort, response speed (TTFT + live estimated
//! `~tok/s` while streaming or exact `tok/s` after `Done`), context utilization, cache hit ratio,
//! accumulated session cost, running background processes, and active access/permission posture.

use crate::editor::{display_width, sanitize_terminal_text};
use crate::tool_display::clamp_banner_line;

const SEP: &str = " · ";

/// Live or last-completed model response speed snapshot for the status bar.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub(crate) struct SpeedSnapshot {
    /// Elapsed waiting time before the first model token arrives (when actively waiting).
    pub(crate) waiting_ms: Option<u64>,
    /// Time-to-first-token (ms) for the active or most recently completed turn.
    pub(crate) ttft_ms: Option<u64>,
    /// Output throughput in tokens/sec (estimated when `estimated == true`, exact otherwise).
    pub(crate) tps: Option<f64>,
    pub(crate) estimated: bool,
}

/// Pure immutable snapshot rendered into one terminal row by [`format_status_line`].
#[derive(Debug, Clone, Default)]
pub(crate) struct StatusLineSnapshot {
    pub(crate) model: String,
    pub(crate) reasoning_label: String,
    pub(crate) speed: SpeedSnapshot,
    pub(crate) last_prompt_tokens: u64,
    pub(crate) context_window: Option<u32>,
    pub(crate) total_in: u64,
    pub(crate) total_cache_read: u64,
    pub(crate) total_cost_usd: f64,
    pub(crate) running_bg: usize,
    pub(crate) access_label: String,
    pub(crate) perm_label: String,
}

struct Segment {
    priority: u8,
    full: String,
    short: String,
}

fn format_compact_tokens(tokens: u64) -> String {
    if tokens >= 1_000_000 {
        format!("{:.1}M", tokens as f64 / 1_000_000.0)
    } else if tokens >= 1_000 {
        format!("{}k", (tokens + 500) / 1_000)
    } else {
        tokens.to_string()
    }
}

fn format_ttft(ms: u64) -> String {
    if ms < 1_000 {
        format!("{ms}ms")
    } else {
        format!("{:.1}s", ms as f64 / 1_000.0)
    }
}

fn short_access_label(label: &str) -> &str {
    match label {
        "standard" => "std",
        "read-only" => "ro",
        "full-bypass" => "fbyp",
        other => other,
    }
}

fn short_perm_label(label: &str) -> &str {
    match label {
        "accept-edits" => "edits",
        "bypass-permissions" => "bypass",
        other => other,
    }
}

fn short_reasoning_label(label: &str) -> &str {
    match label {
        "medium" => "med",
        "minimal" => "min",
        "default" => "auto",
        other => other,
    }
}

fn short_model_name(model: &str) -> String {
    let tail = model.rsplit('/').next().unwrap_or(model);
    if display_width(tail) <= 18 {
        tail.to_string()
    } else {
        clamp_banner_line(tail, 18)
    }
}

fn build_segments(snap: &StatusLineSnapshot) -> Vec<Segment> {
    let mut segs = Vec::with_capacity(7);

    let model_clean = sanitize_terminal_text(snap.model.trim());
    let model = if model_clean.is_empty() {
        "default".to_string()
    } else {
        model_clean
    };
    let r_raw = sanitize_terminal_text(snap.reasoning_label.trim());
    let r_label = if r_raw.is_empty() {
        "default"
    } else {
        r_raw.as_str()
    };
    segs.push(Segment {
        priority: 100,
        full: format!("{model}({r_label})"),
        short: format!(
            "{}({})",
            short_model_name(&model),
            short_reasoning_label(r_label)
        ),
    });

    if let Some(wait_ms) = snap.speed.waiting_ms {
        let wait = format_ttft(wait_ms);
        segs.push(Segment {
            priority: 90,
            full: format!("wait {wait}"),
            short: format!("w:{wait}"),
        });
    } else {
        let mut full_parts = Vec::new();
        let mut short_parts = Vec::new();
        if let Some(ttft_ms) = snap.speed.ttft_ms {
            let t = format_ttft(ttft_ms);
            full_parts.push(format!("ttft {t}"));
            short_parts.push(t);
        }
        if let Some(tps) = snap.speed.tps.filter(|v| v.is_finite() && *v > 0.0) {
            let tilde = if snap.speed.estimated { "~" } else { "" };
            full_parts.push(format!("{tilde}{tps:.1} tok/s"));
            short_parts.push(format!("{tilde}{tps:.0}t/s"));
        }
        if !full_parts.is_empty() {
            segs.push(Segment {
                priority: 90,
                full: full_parts.join(" "),
                short: short_parts.join("·"),
            });
        }
    }

    if snap.running_bg > 0 {
        segs.push(Segment {
            priority: 85,
            full: format!("bg:{}", snap.running_bg),
            short: format!("bg:{}", snap.running_bg),
        });
    }

    if snap.last_prompt_tokens > 0 {
        if let Some(win) = snap.context_window.filter(|&w| w > 0) {
            let pct = (snap.last_prompt_tokens as f64 / win as f64 * 100.0).min(999.0);
            let pct_label = if pct < 1.0 {
                "<1%".to_string()
            } else {
                format!("{pct:.0}%")
            };
            segs.push(Segment {
                priority: 80,
                full: format!("ctx ~{pct_label}"),
                short: format!("c:{pct_label}"),
            });
        } else {
            let tok = format_compact_tokens(snap.last_prompt_tokens);
            segs.push(Segment {
                priority: 80,
                full: format!("ctx ~{tok}"),
                short: format!("~{tok}"),
            });
        }
    }

    let prompt_sum = snap.total_in.saturating_add(snap.total_cache_read);
    if prompt_sum > 0 {
        let hit = snap.total_cache_read as f64 / prompt_sum as f64 * 100.0;
        segs.push(Segment {
            priority: 70,
            full: format!("hit {hit:.1}%"),
            short: format!("h:{hit:.0}%"),
        });
    }

    if snap.total_cost_usd.is_finite() && snap.total_cost_usd > 0.0 {
        segs.push(Segment {
            priority: 60,
            full: format!("${:.3}", snap.total_cost_usd),
            short: format!("${:.2}", snap.total_cost_usd),
        });
    }

    if !snap.access_label.is_empty() || !snap.perm_label.is_empty() {
        let a = sanitize_terminal_text(&snap.access_label);
        let p = sanitize_terminal_text(&snap.perm_label);
        segs.push(Segment {
            priority: 50,
            full: format!("{a}/{p}"),
            short: format!("{}/{}", short_access_label(&a), short_perm_label(&p)),
        });
    }

    segs
}

fn join_segments(segs: &[Segment], active: &[bool], use_short: bool) -> String {
    let mut out = String::new();
    let mut first = true;
    for (seg, &keep) in segs.iter().zip(active.iter()) {
        if !keep {
            continue;
        }
        if !first {
            out.push_str(SEP);
        }
        out.push_str(if use_short { &seg.short } else { &seg.full });
        first = false;
    }
    out
}

/// Format a single-row status line strictly fitting within `max_cols` display cells.
pub(crate) fn format_status_line(snap: &StatusLineSnapshot, max_cols: usize) -> String {
    let budget = max_cols.max(8);
    let segs = build_segments(snap);
    let mut active = vec![true; segs.len()];

    let full = join_segments(&segs, &active, false);
    if display_width(&full) <= budget {
        return full;
    }

    let short = join_segments(&segs, &active, true);
    if display_width(&short) <= budget {
        return short;
    }

    // Drop lowest-priority segments one by one while always keeping index 0 (`model(reasoning)`).
    let mut drop_order: Vec<usize> = (1..segs.len()).collect();
    drop_order.sort_by_key(|&i| segs[i].priority);
    for idx in drop_order {
        active[idx] = false;
        let candidate = join_segments(&segs, &active, true);
        if display_width(&candidate) <= budget {
            return candidate;
        }
    }

    clamp_banner_line(&segs[0].short, budget)
}

/// Format the dim second-line shortcut hint shown during idle prompt input, or `None` when the
/// terminal is too narrow to fit cleanly on one row.
pub(crate) fn format_idle_shortcut_hint(max_cols: usize) -> Option<String> {
    use crate::ui_text::tr;
    if max_cols < 42 {
        return None;
    }
    let mut hint = tr(
        "/ cmds  @ files  Ctrl+N newline",
        "/命令  @文件  Ctrl+N 换行",
    )
    .to_string();
    for extra in [
        tr("  /diff", "  /diff 变更"),
        tr("  Ctrl+O details", "  Ctrl+O 详情"),
        tr("  Ctrl+R history", "  Ctrl+R 历史"),
        tr("  Shift+Tab perm", "  Shift+Tab 权限"),
        tr("  Ctrl+Z undo", "  Ctrl+Z 撤销"),
        tr("  Type to steer", "  输入补充"),
    ] {
        if display_width(&hint) + display_width(extra) > max_cols {
            break;
        }
        hint.push_str(extra);
    }
    Some(hint)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_snapshot() -> StatusLineSnapshot {
        StatusLineSnapshot {
            model: "deepseek-flash".into(),
            reasoning_label: "high".into(),
            speed: SpeedSnapshot {
                waiting_ms: None,
                ttft_ms: Some(1_240),
                tps: Some(48.3),
                estimated: true,
            },
            last_prompt_tokens: 84_000,
            context_window: Some(200_000),
            total_in: 2_000,
            total_cache_read: 98_000,
            total_cost_usd: 0.042,
            running_bg: 2,
            access_label: "standard".into(),
            perm_label: "auto".into(),
        }
    }

    #[test]
    fn wide_status_line_includes_reasoning_live_speed_ctx_hit_cost_bg_and_access() {
        let line = format_status_line(&sample_snapshot(), 140);
        assert!(line.contains("deepseek-flash(high)"), "{line}");
        assert!(line.contains("ttft 1.2s ~48.3 tok/s"), "{line}");
        assert!(line.contains("bg:2"), "{line}");
        assert!(line.contains("ctx ~42%"), "{line}");
        assert!(line.contains("hit 98.0%"), "{line}");
        assert!(line.contains("$0.042"), "{line}");
        assert!(line.contains("standard/auto"), "{line}");
    }

    #[test]
    fn narrow_status_line_degrades_by_priority_and_keeps_model_reasoning_and_speed() {
        let snap = sample_snapshot();
        let line60 = format_status_line(&snap, 60);
        assert!(display_width(&line60) <= 60, "{line60}");
        assert!(line60.contains("deepseek-flash(high)"), "{line60}");
        assert!(line60.contains("~48t/s"), "{line60}");
        assert!(line60.contains("bg:2"), "{line60}");

        let line28 = format_status_line(&snap, 28);
        assert!(display_width(&line28) <= 28, "{line28}");
        assert!(line28.contains("deepseek-flash(high)"), "{line28}");
    }

    #[test]
    fn shortcut_hint_hides_on_narrow_terminals_and_unknown_ctx_avoids_fake_percent() {
        assert!(format_idle_shortcut_hint(40).is_none());
        assert!(format_idle_shortcut_hint(70).is_some());
        let mut snap = sample_snapshot();
        snap.context_window = None;
        snap.speed = SpeedSnapshot {
            waiting_ms: Some(3_400),
            ..Default::default()
        };
        let line = format_status_line(&snap, 140);
        assert!(line.contains("wait 3.4s"), "{line}");
        assert!(line.contains("ctx ~84k"), "{line}");
        assert!(!line.contains("ctx ~42%"), "{line}");
    }
}
