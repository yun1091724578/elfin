//! Disk session namespaces and explicit text-only migration.
use crate::config::SessionPluginConfig;
use crate::error::{SessionStoreError, SessionStoreResult};
use crate::jsonl::{sha256, JsonlSessionStore};
use elfin_ir::{ContentBlock, Message, SessionAppend, StopReason, UserContent};

/// Stable namespace for every session operation, including listing, repair and artifacts.
/// The caller supplies the actual mounted root. Unscoped legacy stores remain untouched.
pub fn workspace_directory(
    base: &std::path::Path,
    workspace: Option<&std::path::Path>,
) -> std::io::Result<std::path::PathBuf> {
    let scopes = base.join("workspaces");
    let Some(root) = workspace else {
        return Ok(scopes.join("chat"));
    };
    let canonical = root.canonicalize()?;
    if !canonical.is_dir() {
        return Err(std::io::Error::other("workspace must be a directory"));
    }
    let digest = sha256(canonical.as_os_str().as_encoded_bytes());
    let key = digest[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join("");
    Ok(scopes.join(key))
}

/// Extract only human and final assistant text from a pre-namespace store.
/// The caller appends through session@1 with expected_version=0.
pub fn legacy_text(base: &str, id: &str) -> SessionStoreResult<SessionAppend> {
    let cfg = SessionPluginConfig::new(base).with_create_dir_if_missing(false);
    let old = JsonlSessionStore::open(&cfg)?
        .load_full(id)?
        .ok_or_else(|| {
            SessionStoreError::BadRequest(format!("legacy session {id} does not exist"))
        })?;
    let mut messages = Vec::new();
    for item in old.messages {
        match item {
            Message::User {
                mut content,
                timestamp,
                synthetic: false,
            } => {
                content.retain(|c| matches!(c, UserContent::Text { .. }));
                if !content.is_empty() {
                    messages.push(Message::User {
                        content,
                        timestamp,
                        synthetic: false,
                    });
                }
            }
            Message::Assistant(mut assistant) if assistant.stop_reason == StopReason::Stop => {
                assistant
                    .content
                    .retain(|c| matches!(c, ContentBlock::Text { .. }));
                assistant.response_id = None;
                assistant.usage = Default::default();
                assistant.error_message = None;
                if !assistant.content.is_empty() {
                    messages.push(Message::Assistant(assistant));
                }
            }
            _ => {}
        }
    }
    if messages.is_empty() {
        return Err(SessionStoreError::BadRequest(
            "no conversation text to import".into(),
        ));
    }
    Ok(SessionAppend {
        instance: None,
        messages,
        set_system_prompt: None,
        set_usage_checkpoint: None,
        set_compaction: None,
        set_recovery: None,
    })
}
