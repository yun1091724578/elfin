//! Lightweight session directory summary metadata shared across `session@1`, `engine@1`, and
//! `cli@1`.

use crate::types::{Message, UserContent};
use serde::{Deserialize, Serialize};

/// Lightweight metadata summary for one persisted session, surfaced in [`crate::SessionListResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    pub session_id: String,
    /// Last modification timestamp in Unix milliseconds (`0` if unavailable).
    #[serde(default)]
    pub updated_at_ms: u64,
    /// Total persisted message count (`0` if empty).
    #[serde(default)]
    pub message_count: usize,
    /// Single-line truncated preview of the first non-injected user prompt.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub preview: String,
}

/// Extract a concise single-line preview (`<= max_chars`) from the first non-guidance user prompt.
pub fn extract_session_preview(messages: &[Message], max_chars: usize) -> String {
    for msg in messages {
        let Message::User { content, .. } = msg else {
            continue;
        };
        for part in content {
            let UserContent::Text { text } = part else {
                continue;
            };
            let trimmed = text.trim();
            if trimmed.is_empty()
                || trimmed.starts_with("<project_context trust=\"untrusted_repository_data\">\n")
            {
                continue;
            }
            let collapsed: String = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
            if collapsed.is_empty() {
                continue;
            }
            if collapsed.chars().count() <= max_chars {
                return collapsed;
            }
            let head: String = collapsed
                .chars()
                .take(max_chars.saturating_sub(1))
                .collect();
            return format!("{head}…");
        }
    }
    String::new()
}
