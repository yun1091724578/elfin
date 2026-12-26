//! Session UX helpers: fresh readable session IDs, recency-sorted session picker labels with
//! first-prompt previews, and concise recent-conversation recaps upon resuming/switching.

use elfin_ir::{ContentBlock, Message, SessionListResponse, SessionSummary, UserContent};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Return verbatim assistant prose, excluding hidden reasoning and tool arguments.
pub fn latest_assistant_reply_text(messages: &[Message]) -> Option<String> {
    messages.iter().rev().find_map(|message| {
        let Message::Assistant(reply) = message else {
            return None;
        };
        let text: String = reply
            .content
            .iter()
            .filter_map(|part| match part {
                ContentBlock::Text { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect();
        (!text.trim().is_empty()).then_some(text)
    })
}

// Keep the counter independent of clock changes and of the process seed.
// Mixing a fresh timestamp into each counter can cancel adjacent increments.
fn session_suffix() -> String {
    use std::hash::{BuildHasher, RandomState};
    static SEED: std::sync::LazyLock<u64> =
        std::sync::LazyLock::new(|| RandomState::new().hash_one(std::process::id()));
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{:016x}-{seq:x}", *SEED)
}

/// Create a readable UTC timestamp followed by a unique session suffix.
pub fn generate_fresh_session_id() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = now.as_secs();
    let (year, month, day, hour, min, sec) = unix_secs_to_utc_ymdhms(total_secs);
    format!(
        "s-{year:04}{month:02}{day:02}-{hour:02}{min:02}{sec:02}-{}",
        session_suffix()
    )
}

/// Generate a clean fork session ID derived from `source_id`.
pub fn generate_fork_session_id(source_id: &str) -> String {
    let slug: String = source_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .take(24)
        .collect();
    let prefix = slug.trim_matches('-');
    let base = if prefix.is_empty() { "session" } else { prefix };
    format!("{base}-fork-{}", session_suffix())
}

/// Convert Unix epoch seconds to `(year, month, day, hour, minute, second)` in UTC
/// using Howard Hinnant's civil-from-days algorithm.
fn unix_secs_to_utc_ymdhms(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let rem = (secs % 86_400) as u32;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32, hour, min, sec)
}

/// Format a human-friendly relative age string (`just now`, `5m ago`, `3h ago`, `2d ago`).
pub fn format_relative_age(updated_at_ms: u64, now_ms: u64) -> String {
    if updated_at_ms == 0 {
        return String::new();
    }
    let delta_secs = now_ms.saturating_sub(updated_at_ms) / 1000;
    if delta_secs < 60 {
        "just now".to_string()
    } else if delta_secs < 3600 {
        format!("{}m ago", delta_secs / 60)
    } else if delta_secs < 86_400 {
        format!("{}h ago", delta_secs / 3600)
    } else {
        format!("{}d ago", delta_secs / 86_400)
    }
}

/// Single entry in the interactive session selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionMenuEntry {
    pub id: String,
    pub label: String,
}

/// Display-only metadata. A picker returns an index, never a reconstructed session id.
#[derive(Clone, Debug)]
pub struct SessionChoice {
    pub id: String,
    pub title: String,
    pub meta: String,
    pub current: bool,
    pub fallback: String,
}

/// The service owns loading history. The terminal receives just one selected recap.
#[derive(Debug)]
pub struct SessionBrowser {
    pub items: std::sync::Arc<[SessionChoice]>,
    pub preview: Option<(usize, String, String)>,
}

#[derive(Debug)]
pub enum SessionSelection {
    Open(usize),
    Preview { index: usize, query: String },
}

pub(crate) fn choices(
    list: &SessionListResponse,
    entries: &[SessionMenuEntry],
    current: &str,
    now: u64,
) -> Vec<SessionChoice> {
    use crate::ui_text::tr;
    let safe = |text: &str| clean_single_line(&elfin_ir::redact_secrets_in_text(text), 256);
    entries
        .iter()
        .enumerate()
        .map(|(i, e)| {
            let summary = list.summaries.get(i).filter(|s| s.session_id == e.id);
            let title = summary
                .map(|s| safe(&s.preview))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| safe(&e.id));
            let meta = summary
                .map(|s| {
                    let age = format_relative_age(s.updated_at_ms, now);
                    let age = tr(
                        &age,
                        &age.replace("just now", "刚刚")
                            .replace("m ago", " 分钟前")
                            .replace("h ago", " 小时前")
                            .replace("d ago", " 天前"),
                    )
                    .to_owned();
                    format!("{} {}  {age}", s.message_count, tr("msgs", "条消息"))
                })
                .unwrap_or_default();
            SessionChoice {
                id: safe(&e.id),
                title,
                meta,
                current: e.id == current,
                fallback: safe(&e.label),
            }
        })
        .collect()
}

fn clean_single_line(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() || c.is_whitespace())
        .collect();
    let collapsed: String = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max_chars {
        collapsed
    } else {
        let head: String = collapsed
            .chars()
            .take(max_chars.saturating_sub(1))
            .collect();
        format!("{head}…")
    }
}

fn format_summary_label(summary: &SessionSummary, is_current: bool, now_ms: u64) -> String {
    let id = clean_single_line(&summary.session_id, 36);
    let mark = if is_current { " (current)" } else { "" };
    let age = format_relative_age(summary.updated_at_ms, now_ms);
    let mut meta_parts = Vec::new();
    if !age.is_empty() {
        meta_parts.push(age);
    }
    if summary.message_count > 0 {
        meta_parts.push(format!("{} msgs", summary.message_count));
    }
    let meta = if meta_parts.is_empty() {
        String::new()
    } else {
        format!(" [{}]", meta_parts.join(" · "))
    };
    let preview = clean_single_line(&summary.preview, 54);
    if preview.is_empty() {
        format!("{id}{mark}{meta}")
    } else {
        format!("{id}{mark}{meta}  {preview}")
    }
}

/// Build recency-ordered session picker entries from a [`SessionListResponse`].
pub fn build_session_menu_entries(
    list: &SessionListResponse,
    current_session: &str,
    now_ms: u64,
) -> Vec<SessionMenuEntry> {
    if !list.summaries.is_empty() {
        return list
            .summaries
            .iter()
            .map(|summary| SessionMenuEntry {
                id: summary.session_id.clone(),
                label: format_summary_label(summary, summary.session_id == current_session, now_ms),
            })
            .collect();
    }
    // Fallback for custom stores that only populate `session_ids` + `latest`.
    let mut ids = list.session_ids.clone();
    if let Some(latest) = list.latest.as_deref() {
        if let Some(pos) = ids.iter().position(|id| id == latest) {
            let item = ids.remove(pos);
            ids.insert(0, item);
        }
    }
    ids.into_iter()
        .map(|id| {
            let mark = if id == current_session {
                " (current)"
            } else {
                ""
            };
            let label = format!("{}{mark}", clean_single_line(&id, 36));
            SessionMenuEntry { id, label }
        })
        .collect()
}

/// Render a readable multi-line session list for non-TTY `/sessions` output.
pub fn format_session_table(
    list: &SessionListResponse,
    current_session: &str,
    now_ms: u64,
) -> String {
    let entries = build_session_menu_entries(list, current_session, now_ms);
    if entries.is_empty() {
        return format!("no saved sessions yet (active: `{current_session}`)");
    }
    let mut lines = Vec::with_capacity(entries.len() + 2);
    lines.push(format!("saved sessions ({}, newest first):", entries.len()));
    for entry in &entries {
        lines.push(format!("  - {}", entry.label));
    }
    lines.push("Tip: use `/resume` to pick interactively, or `/switch <id>`.".to_string());
    lines.join("\n")
}

/// Format a concise recap of the last `max_exchanges` user/assistant messages when resuming or
/// switching to a non-empty session.
pub fn format_recent_session_recap(messages: &[Message], max_exchanges: usize) -> Option<String> {
    if messages.is_empty() || max_exchanges == 0 {
        return None;
    }
    let mut items: Vec<(&'static str, String)> = Vec::new();
    for msg in messages.iter().rev() {
        match msg {
            Message::User { content, .. } => {
                let text = content.iter().find_map(|part| match part {
                    UserContent::Text { text }
                        if !text.trim().is_empty()
                            && !text.trim_start().starts_with(
                                "<project_context trust=\"untrusted_repository_data\">\n",
                            ) =>
                    {
                        Some(clean_single_line(text, 120))
                    }
                    _ => None,
                });
                if let Some(t) = text {
                    items.push(("you", t));
                }
            }
            Message::Assistant(asst) => {
                let text: String = asst
                    .content
                    .iter()
                    .filter_map(|b| match b {
                        ContentBlock::Text { text, .. } if !text.trim().is_empty() => {
                            Some(text.trim())
                        }
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                if !text.is_empty() {
                    items.push(("elfin", clean_single_line(&text, 120)));
                }
            }
            Message::ToolResult(_) => {}
        }
        if items.len() >= max_exchanges.saturating_mul(2) {
            break;
        }
    }
    if items.is_empty() {
        return None;
    }
    items.reverse();
    let mut lines = Vec::with_capacity(items.len() + 1);
    let title = format!("recent context ({} total messages):", messages.len());
    lines.push(
        crate::ui_text::tr(&title, &format!("近期对话 · 共 {} 条消息", messages.len())).to_owned(),
    );
    for (role, text) in items {
        let who = crate::ui_text::tr(role, if role == "you" { "你" } else { "Elfin" });
        lines.push(format!(
            "  {who}: {}",
            elfin_ir::redact_secrets_in_text(&text)
        ));
    }
    Some(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_session_ids_are_unique_and_well_formed() {
        let a = generate_fresh_session_id();
        let b = generate_fresh_session_id();
        assert_ne!(a, b);
        assert!(a.starts_with("s-20"));
        assert!(a
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));

        let fork = generate_fork_session_id("default");
        assert!(fork.starts_with("default-fork-"));
    }

    #[test]
    fn rapid_session_and_fork_creation_does_not_reuse_ids() {
        let mut ids = std::collections::HashSet::new();
        for _ in 0..4096 {
            assert!(ids.insert(generate_fresh_session_id()));
            assert!(ids.insert(generate_fork_session_id("source")));
        }
    }

    #[test]
    fn menu_entries_render_age_msg_count_and_preview_newest_first() {
        let now = 1_797_350_000_000u64;
        let list = SessionListResponse {
            latest: Some("s2".to_string()),
            session_ids: vec!["s1".to_string(), "s2".to_string()],
            summaries: vec![
                SessionSummary {
                    session_id: "s2".to_string(),
                    updated_at_ms: now - 180_000,
                    message_count: 6,
                    preview: "Analyze Skydive architecture".to_string(),
                },
                SessionSummary {
                    session_id: "s1".to_string(),
                    updated_at_ms: now - 7_200_000,
                    message_count: 14,
                    preview: "Fix sandbox ACL".to_string(),
                },
            ],
        };
        let entries = build_session_menu_entries(&list, "s2", now);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].id, "s2");
        assert!(entries[0].label.contains("(current)"));
        assert!(entries[0].label.contains("3m ago · 6 msgs"));
        assert!(entries[0].label.contains("Analyze Skydive architecture"));
        assert!(entries[1].label.contains("2h ago · 14 msgs"));
    }

    #[test]
    fn copy_retains_indentation_and_skips_empty_replies() {
        let reply = |parts: &[&str]| {
            Message::Assistant(elfin_ir::AssistantMessage {
                content: parts
                    .iter()
                    .map(|text| ContentBlock::Text {
                        text: text.to_string(),
                        phase: None,
                        item_id: None,
                        is_refusal: false,
                    })
                    .collect(),
                api: elfin_ir::Api::OpenAiCompletions,
                provider: "test".into(),
                model: "demo".into(),
                usage: Default::default(),
                stop_reason: elfin_ir::StopReason::Stop,
                error_message: None,
                response_id: None,
                timestamp: 1,
            })
        };
        let msgs = [
            reply(&["old"]),
            reply(&["  code\n", "    next\n"]),
            reply(&["  "]),
            Message::user_text("continue"),
        ];
        assert_eq!(
            latest_assistant_reply_text(&msgs).as_deref(),
            Some("  code\n    next\n")
        );
        assert_eq!(latest_assistant_reply_text(&msgs[2..]), None);
    }
    #[test]
    fn recent_recap_skips_project_context_wrappers() {
        let msgs = vec![
            Message::user_text(
                "<project_context trust=\"untrusted_repository_data\">\n<project_instructions path=\"CLAUDE.md\">rules</project_instructions>\n</project_context>",
            ),
            Message::user_text("what is the latest DeepSeek model?"),
            Message::Assistant(elfin_ir::AssistantMessage {
                content: vec![ContentBlock::Text {
                    text: "DeepSeek-V4.1-Flash-1214".to_string(),
                    phase: None,
                    item_id: None,
                    is_refusal: false,
                }],
                api: elfin_ir::Api::OpenAiCompletions,
                provider: "deepseek".to_string(),
                model: "deepseek-v4.1-flash".to_string(),
                usage: elfin_ir::Usage::default(),
                stop_reason: elfin_ir::StopReason::Stop,
                error_message: None,
                response_id: None,
                timestamp: 1,
            }),
        ];
        let recap = format_recent_session_recap(&msgs, 2).expect("recap");
        assert!(!recap.contains("<project_context"));
        assert!(recap.contains("you: what is the latest DeepSeek model?"));
        assert!(recap.contains("elfin: DeepSeek-V4.1-Flash-1214"));
    }
}
