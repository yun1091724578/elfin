//! Best-effort externalization of folded tool-result payloads to `session@1::put_artifact`
//! and rollback of dangling artifact pointers when persistence fails or is cancelled.

use crate::prune::FoldedArtifact;
use corin::core::{CallOptions, CancelToken, Ctx};
use elfin_ir::{Message, SessionPutArtifactRequest, SESSION_SERVICE_KEY};

pub(crate) struct FailedArtifacts {
    pub(crate) ids: Vec<String>,
    pub(crate) earliest_authoritative_idx: Option<usize>,
}

/// Persist newly folded artifacts to `session@1::put_artifact`, returning the deterministic
/// `artifact_id`s and earliest authoritative message index of any entries that failed to persist
/// so callers can strip dangling pointers and preserve retry opportunities on transient I/O errors.
pub(crate) async fn persist_folded_artifacts_best_effort(
    ctx: &Ctx,
    cancel: &CancelToken,
    session_id: &str,
    artifacts: Vec<FoldedArtifact>,
) -> FailedArtifacts {
    if artifacts.is_empty() {
        return FailedArtifacts {
            ids: Vec::new(),
            earliest_authoritative_idx: None,
        };
    }
    if cancel.is_cancelled() || ctx.get(SESSION_SERVICE_KEY).is_none() {
        let earliest = artifacts.iter().map(|a| a.message_idx).min();
        return FailedArtifacts {
            ids: artifacts
                .iter()
                .map(|a| elfin_ir::compute_artifact_id(&a.tool_name, &a.content))
                .collect(),
            earliest_authoritative_idx: earliest,
        };
    }
    let client = elfin_contracts::SessionContractClient::new(ctx);
    let mut ids = Vec::new();
    let mut earliest: Option<usize> = None;
    for art in artifacts {
        let expected_id = elfin_ir::compute_artifact_id(&art.tool_name, &art.content);
        if cancel.is_cancelled() {
            ids.push(expected_id);
            earliest = Some(earliest.map_or(art.message_idx, |cur| cur.min(art.message_idx)));
            continue;
        }
        let res = client
            .clone()
            .with_options(CallOptions::new().with_cancel(cancel.clone()))
            .put_artifact(SessionPutArtifactRequest {
                session_id: session_id.to_string(),
                tool_name: art.tool_name,
                content: art.content,
            })
            .await;
        if res.is_err() {
            ids.push(expected_id);
            earliest = Some(earliest.map_or(art.message_idx, |cur| cur.min(art.message_idx)));
        }
    }
    FailedArtifacts {
        ids,
        earliest_authoritative_idx: earliest,
    }
}

pub(crate) fn strip_failed_artifact_pointers(messages: &mut [Message], failed_ids: &[String]) {
    if failed_ids.is_empty() {
        return;
    }
    for msg in messages {
        if let Message::ToolResult(tr) = msg {
            for item in &mut tr.content {
                if let elfin_ir::UserContent::Text { text } = item {
                    for id in failed_ids {
                        let needle = format!(") -> artifact: {id}; preview: ");
                        if text.contains(&needle) {
                            *text = text.replacen(&needle, "): ", 1);
                        }
                    }
                }
            }
        }
    }
}
