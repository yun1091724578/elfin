//! Deterministic active-skill tracking and Stage 1/Stage 2 compaction preservation for `context@1`.
//!
//! Strictly zero dependency on `skills@1` (reads only Tier-0 `ToolResultMessage::skill` receipts
//! persisted inside authoritative session history), preserving an acyclic plugin DAG and
//! byte-identical KV-cache prefix replay.

use crate::config::floor_char_boundary;
use crate::estimate::user_content_bytes;
use elfin_ir::{Message, SkillLoadReceipt};
use std::collections::HashSet;

/// Default maximum total bytes of active skill L2 bodies exempt from Stage 1 `MicroPrune` folding.
pub(crate) const MAX_PRESERVED_SKILL_BYTES: usize = 16 * 1024;

/// Maximum number of active skill receipts recorded in `<active-skills>` on hard compaction.
const MAX_TRACKED_ACTIVE_SKILLS: usize = 16;

/// Merge newly loaded active skill receipts from `delta_prefix` (`[base_offset..new_covered_until]`,
/// newest first) with previously persisted `<active-skills>` receipts from `prior_summary`,
/// preserving cumulative MRU active-skill identity across `session@1` vacuumed tombstone prefixes.
pub(crate) fn collect_active_skills_with_prior(
    prior_summary: Option<&str>,
    delta_prefix: &[Message],
) -> Vec<SkillLoadReceipt> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut mru: Vec<SkillLoadReceipt> = Vec::new();

    for msg in delta_prefix.iter().rev() {
        let Message::ToolResult(tr) = msg else {
            continue;
        };
        if tr.is_error {
            continue;
        }
        let Some(receipt) = tr.skill.as_deref() else {
            continue;
        };
        if seen.insert(receipt.skill_id.clone()) {
            mru.push(receipt.clone());
            if mru.len() >= MAX_TRACKED_ACTIVE_SKILLS {
                return mru;
            }
        }
    }
    if let Some(summary) = prior_summary {
        for receipt in elfin_ir::parse_active_skills_section(summary) {
            if seen.insert(receipt.skill_id.clone()) {
                mru.push(receipt);
                if mru.len() >= MAX_TRACKED_ACTIVE_SKILLS {
                    break;
                }
            }
        }
    }
    mru
}

/// Deterministically choose which message indices inside the foldable slice `slice` belong to the
/// most-recent load of an active skill within `max_budget_bytes` and must stay unfolded during
/// Stage 1 `MicroPrune`.
///
/// Scanning strictly within the frozen foldable slice guarantees `build_working_and_scan` and
/// `prune_old_tool_results` always produce identical outputs while `pruned_until` is frozen.
pub(crate) fn protected_skill_fold_indices(
    slice: &[Message],
    max_budget_bytes: usize,
) -> HashSet<usize> {
    let mut seen_skills: HashSet<&str> = HashSet::new();
    let mut protected: HashSet<usize> = HashSet::new();
    let mut used_bytes = 0usize;

    for (idx, msg) in slice.iter().enumerate().rev() {
        let Message::ToolResult(tr) = msg else {
            continue;
        };
        if tr.is_error {
            continue;
        }
        let Some(receipt) = tr.skill.as_deref() else {
            continue;
        };
        if !seen_skills.insert(receipt.skill_id.as_str()) {
            // Older duplicate loads of the same skill inside the foldable slice may fold normally.
            continue;
        }
        let bytes = user_content_bytes(&tr.content);
        if used_bytes.saturating_add(bytes) <= max_budget_bytes {
            used_bytes = used_bytes.saturating_add(bytes);
            protected.insert(idx);
        }
    }
    protected
}

/// Strip any `<active-skills>...</active-skills>` block from `summary`.
pub(crate) fn strip_active_skills_tags(summary: &str) -> String {
    strip_tag_block(summary, "<active-skills>", "</active-skills>")
}

/// UTF-8 character-boundary safe 12-byte prefix for `SkillLoadReceipt::content_sha256`.
/// Identical to `&sha[..12]` for valid ASCII hex digests while never panicking on arbitrary
/// non-ASCII input from untrusted or LLM-rewritten checkpoints.
pub(crate) fn short_sha_prefix(sha: &str) -> &str {
    &sha[..floor_char_boundary(sha, 12)]
}

/// Strip any previously appended `<active-skills>...</active-skills>` block and append the fresh
/// deterministic MRU ledger so post-compaction checkpoints never drop active skill identities.
pub(crate) fn append_active_skills_section(summary: &str, active: &[SkillLoadReceipt]) -> String {
    let stripped = strip_active_skills_tags(summary);
    let base = stripped.trim_end();
    if active.is_empty() {
        return base.to_string();
    }
    let mut out = String::from(base);
    if !out.is_empty() {
        out.push_str("\n\n");
    }
    out.push_str("<active-skills>\n");
    for receipt in active {
        let short_sha = short_sha_prefix(&receipt.content_sha256);
        out.push_str(&format!(
            "- {} (name={}, scope={}, sha256={short_sha})\n",
            receipt.skill_id,
            receipt.name,
            receipt.scope.as_str()
        ));
    }
    out.push_str("</active-skills>");
    out
}

fn strip_tag_block(input: &str, open: &str, close: &str) -> String {
    let mut out = input.to_string();
    while let Some(start) = out.find(open) {
        if let Some(rel_end) = out[start..].find(close) {
            let end = start + rel_end + close.len();
            let before = out[..start].trim_end();
            let after = out[end..].trim_start();
            out = match (before.is_empty(), after.is_empty()) {
                (true, true) => String::new(),
                (true, false) => after.to_string(),
                (false, true) => before.to_string(),
                (false, false) => format!("{before}\n\n{after}"),
            };
        } else {
            break;
        }
    }
    out
}
