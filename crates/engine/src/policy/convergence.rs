//! Domain-agnostic convergence & anti-spin governance for `engine@1`.
//!
//! Strictly parameterized by Tier-0 `ToolSpec` capability metadata (`read_only`, `open_world`) and
//! generic argument shapes (never hardcoding Tier-1 tool names). Detects two long-horizon
//! pathologies that traditional error-only doom-loop detectors miss:
//! 1. **Repeated target re-reads**: reading the same target path repeatedly with duplicate or
//!    overlapping read/query signatures without intervening workspace mutations (automatically
//!    distinguishing distinct `query`/`glob`/`test_symbols`/`outline`/`offset`/`limit` parameters
//!    so progressive multi-page reads and distinct searches never false-positive, and resetting
//!    counts after a prior notice so obeying a notice stops spam);
//! 2. **All-green spinning**: after prior successful workspace mutations (including multi-file
//!    pathless patch tools with `read_only = false, open_world = false`), executing a trailing
//!    streak of directly reported checks (recovering even
//!    if an earlier transient error occurred before the trailing green streak).

use super::doom_loop::{
    extract_target_path, is_policy_denial_result, normalize_command_target,
    normalize_tool_error_signature,
};
use elfin_ir::{
    canonical_json_string, CheckObservation, ContentBlock, Message, ToolSpec, UserContent,
};
use serde_json::{Map, Value};

pub const CONVERGENCE_NOTICE_PREFIX: &str = "<convergence_notice";
const CONVERGENCE_WINDOW: usize = 36;
const CONVERGENCE_COOLDOWN_CALLS: usize = 6;
const REPEATED_READ_MIN_TOTAL: usize = 4;
const REPEATED_READ_MIN_DUPLICATES: usize = 2;
const ALL_GREEN_SPIN_MIN_EXECS: usize = 3;
const ALL_GREEN_SPIN_MIN_TOTAL: usize = 5;
const ALL_GREEN_SPIN_HIGH_EXECS: usize = 4;
const EXPLORATION_STALL_MIN_CALLS: usize = 25;
const EXPLORATION_STALL_COOLDOWN_CALLS: usize = 15;

/// Domain-agnostic capability metadata used by [`detect_convergence_signal`] to distinguish
/// read-only inspections, closed-world workspace mutations (including path-less patch tools), and
/// open-world command executions without coupling `elfin-engine` to Tier-1 tool names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConvergenceToolMeta {
    pub read_only: bool,
    pub open_world: bool,
}

impl ConvergenceToolMeta {
    pub const fn read_only_tool() -> Self {
        Self {
            read_only: true,
            open_world: false,
        }
    }

    pub const fn workspace_mutation() -> Self {
        Self {
            read_only: false,
            open_world: false,
        }
    }

    pub const fn open_world_exec() -> Self {
        Self {
            read_only: false,
            open_world: true,
        }
    }
}

impl From<&ToolSpec> for ConvergenceToolMeta {
    fn from(spec: &ToolSpec) -> Self {
        Self {
            read_only: spec.read_only,
            open_world: spec.annotations.open_world,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConvergenceSignalKind {
    RepeatedTargetRead,
    AllGreenSpin,
    RepeatedCommandFailure,
    ExplorationStall,
}

// A hint only. Never cache executions or change the permission / doom-loop decision.
fn command_scope(args: &Value) -> Option<String> {
    let cmd = args
        .get("command")
        .or_else(|| args.get("cmd"))
        .and_then(Value::as_str);
    let argv = args
        .get("argv")
        .and_then(Value::as_array)
        .map(Vec::as_slice);
    normalize_command_target(cmd.unwrap_or_default(), argv)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConvergenceSignal {
    pub kind: ConvergenceSignalKind,
    pub message: String,
}

fn is_convergence_notice_user_message(msg: &Message) -> bool {
    matches!(
        msg,
        Message::User {
            synthetic: true,
            content,
            ..
        } if content.iter().any(|c| matches!(
            c,
            UserContent::Text { text } if text.trim_start().starts_with(CONVERGENCE_NOTICE_PREFIX)
        ))
    )
}

fn tool_result_has_convergence_notice(tr: &elfin_ir::ToolResultMessage) -> bool {
    tr.context_blocks
        .iter()
        .any(|b| b.trim_start().starts_with(CONVERGENCE_NOTICE_PREFIX))
}

/// Build a canonical distinguishing signature from all non-path parameters of a read-only call
/// (`offset`, `limit`, `query`, `glob`, `test_symbols`, `outline`, `max_per_file`, etc.), so
/// distinct searches or sequential pagination slices on the same target never collide.
fn extract_read_slice_key(args: &Value) -> String {
    let Some(obj) = args.as_object() else {
        return String::new();
    };
    let mut filtered = Map::new();
    for (k, v) in obj {
        if matches!(
            k.as_str(),
            "path" | "file_path" | "target_file" | "filename"
        ) || v.is_null()
        {
            continue;
        }
        filtered.insert(k.clone(), v.clone());
    }
    if filtered.is_empty() {
        String::new()
    } else {
        canonical_json_string(&Value::Object(filtered))
    }
}

/// Inspect recent history since the last real non-synthetic user message and return a bounded
/// `<convergence_notice>` when repeated target re-reads or post-mutation trailing all-green
/// spinning is detected (subject to `CONVERGENCE_COOLDOWN_CALLS`).
pub fn detect_convergence_signal<F>(history: &[Message], tool_meta: F) -> Option<ConvergenceSignal>
where
    F: Fn(&str) -> ConvergenceToolMeta,
{
    if history.is_empty() {
        return None;
    }

    let turn_start = history
        .iter()
        .rposition(|msg| {
            matches!(
                msg,
                Message::User {
                    synthetic: false,
                    ..
                }
            )
        })
        .map_or(0, |idx| idx + 1);

    struct ObservedCall<'a> {
        failure: Option<(&'a str, &'a Value, &'a elfin_ir::ToolResultMessage)>,
        read_only: bool,
        is_workspace_mutation: bool,
        is_open_world_exec: bool,
        target_path: Option<String>,
        slice_key: String,
        succeeded: bool,
        is_error: bool,
        is_policy_denied: bool,
    }

    let mut calls: Vec<ObservedCall> = Vec::new();
    let mut calls_at_last_notice: Option<usize> = None;

    // Pair each Assistant's ToolCalls positionally against ONLY its immediately following
    // contiguous ToolResult run so repeated or empty `tool_call_id`s across turns never alias.
    let mut idx = turn_start;
    while idx < history.len() {
        if is_convergence_notice_user_message(&history[idx]) {
            calls_at_last_notice = Some(calls.len());
            idx += 1;
            continue;
        }
        let Message::Assistant(asst) = &history[idx] else {
            idx += 1;
            continue;
        };
        let tr_start = idx + 1;
        let mut tr_end = tr_start;
        while tr_end < history.len() && matches!(history[tr_end], Message::ToolResult(_)) {
            tr_end += 1;
        }
        let mut used = vec![false; tr_end - tr_start];
        let mut saw_notice_in_batch = false;
        for block in &asst.content {
            if let ContentBlock::ToolCall {
                id,
                name,
                arguments,
                incomplete: false,
                ..
            } = block
            {
                let Some((rel_pos, tr)) =
                    history[tr_start..tr_end]
                        .iter()
                        .enumerate()
                        .find_map(|(off, m)| {
                            if used[off] {
                                return None;
                            }
                            match m {
                                Message::ToolResult(tr) if tr.tool_call_id == *id => {
                                    Some((off, tr))
                                }
                                _ => None,
                            }
                        })
                else {
                    continue;
                };
                used[rel_pos] = true;
                if tool_result_has_convergence_notice(tr) {
                    saw_notice_in_batch = true;
                }

                let meta = tool_meta(name);
                let target_path = extract_target_path(arguments);
                let is_policy_denied = is_policy_denial_result(tr);
                let succeeded = !tr.is_error;
                // Reading a successful exit from an open-world tool proves neither
                // test success nor lack of side effects. Legacy results are unknown.
                let reported = tr.check == Some(CheckObservation::Reported);
                let is_error =
                    tr.is_error || (!reported && (meta.open_world || tr.check.is_some()));
                let is_workspace_mutation =
                    !meta.read_only && !meta.open_world && tr.check.is_none();
                let is_open_world_exec = reported;
                calls.push(ObservedCall {
                    failure: (meta.open_world && tr.is_error && !is_policy_denied)
                        .then_some((name, arguments, tr)),
                    read_only: meta.read_only,
                    is_workspace_mutation,
                    is_open_world_exec,
                    target_path,
                    slice_key: if meta.read_only {
                        format!("{name}:{}", extract_read_slice_key(arguments))
                    } else {
                        String::new()
                    },
                    succeeded,
                    is_error,
                    is_policy_denied,
                });
            }
        }
        if saw_notice_in_batch {
            calls_at_last_notice = Some(calls.len());
        }
        idx = tr_end;
    }

    if let Some(at_notice) = calls_at_last_notice {
        if calls.len().saturating_sub(at_notice) < CONVERGENCE_COOLDOWN_CALLS {
            return None;
        }
    }

    let window_start = calls.len().saturating_sub(CONVERGENCE_WINDOW);
    let window = &calls[window_start..];
    let last_mutation_end = window
        .iter()
        .rposition(|c| c.is_workspace_mutation && c.succeeded)
        .map(|pos| window_start + pos + 1);
    let post_mutation_start = last_mutation_end.unwrap_or(window_start);
    let post_notice_start = post_mutation_start.max(calls_at_last_notice.unwrap_or(0));
    let post_notice = &calls[post_notice_start..];

    // Compare only the trailing pair, never replay old results or echo command data.
    if let [.., previous, current] = post_notice {
        if let (Some((name, a, first)), Some((next, b, second))) =
            (previous.failure, current.failure)
        {
            if name == next
                && a.get("cwd") == b.get("cwd")
                && command_scope(a).is_some_and(|key| command_scope(b).as_ref() == Some(&key))
                && normalize_tool_error_signature(first).is_some_and(|sig| {
                    normalize_tool_error_signature(second).as_ref() == Some(&sig)
                })
            {
                return Some(ConvergenceSignal {
                    kind: ConvergenceSignalKind::RepeatedCommandFailure,
                    message: "<convergence_notice kind=\"repeated_command_failure\">Two consecutive attempts reported the same failure pattern. Use the existing diagnostic to identify a missing prerequisite or change the approach before retrying. Preserve all permission boundaries and report checks you could not run.</convergence_notice>".into(),
                });
            }
        }
    }

    // (1) Repeated read-only re-reads of the same target path with duplicate/overlapping query or
    //     slice signatures since the last workspace mutation (and strictly AFTER any prior notice
    //     so obeying a notice never triggers repeat spam). Pure sequential pagination, distinct
    //     search queries, or different read-only tools on the same directory (`duplicate_reads == 0`)
    //     NEVER false-positive regardless of total pages.
    let mut reads_by_path: std::collections::BTreeMap<
        &str,
        (usize, std::collections::HashSet<&str>),
    > = std::collections::BTreeMap::new();
    for call in post_notice {
        if call.read_only && call.succeeded {
            if let Some(ref path) = call.target_path {
                let entry = reads_by_path.entry(path.as_str()).or_default();
                entry.0 += 1;
                entry.1.insert(call.slice_key.as_str());
            }
        }
    }
    if let Some((path, (total_reads, _))) = reads_by_path
        .iter()
        .filter(|(_, (total, slices))| {
            let duplicate_reads = total.saturating_sub(slices.len());
            *total >= REPEATED_READ_MIN_TOTAL && duplicate_reads >= REPEATED_READ_MIN_DUPLICATES
        })
        .max_by_key(|(_, (total, _))| *total)
    {
        return Some(ConvergenceSignal {
            kind: ConvergenceSignalKind::RepeatedTargetRead,
            message: format!(
                "<convergence_notice kind=\"repeated_read\">Target `{path}` has been read {total_reads} times with overlapping queries/slices since the last modification. Reuse prior observations or artifact pointers instead of re-reading the same target, and advance to the next concrete action.</convergence_notice>"
            ),
        });
    }

    // (2) All-green spinning: after a successful workspace mutation, inspect the TRAILING
    //     error-free suffix strictly AFTER any prior convergence notice (so obeying a notice and
    //     stopping redundant shell runs never re-fires on stale pre-notice commands, while an
    //     early transient typo never permanently blinds detection of subsequent green spinning).
    if last_mutation_end.is_some() && !post_notice.is_empty() {
        let trailing_green_start = post_notice
            .iter()
            .rposition(|c| c.is_error)
            .map_or(0, |pos| pos + 1);
        let trailing_green = &post_notice[trailing_green_start..];
        let mut green_total = 0usize;
        let mut green_execs = 0usize;
        for call in trailing_green {
            if call.is_policy_denied {
                continue;
            }
            if call.succeeded {
                green_total += 1;
                if call.is_open_world_exec {
                    green_execs += 1;
                }
            }
        }
        if green_execs >= ALL_GREEN_SPIN_HIGH_EXECS
            || (green_execs >= ALL_GREEN_SPIN_MIN_EXECS && green_total >= ALL_GREEN_SPIN_MIN_TOTAL)
        {
            return Some(ConvergenceSignal {
                kind: ConvergenceSignalKind::AllGreenSpin,
                message: format!(
                    "<convergence_notice kind=\"all_green_spin\">{green_execs} of the last {green_total} calls directly reported tests. Avoid redundant reruns. Check for uncovered requirements, later changes and outstanding work before concluding. These observations do not establish coverage or delivery.</convergence_notice>"
                ),
            });
        }
    }

    // (3) Prolonged non-mutating exploration without progress: emit a soft, non-aborting nudge
    //     after `EXPLORATION_STALL_MIN_CALLS` calls in a user turn with zero workspace mutations
    //     (subject to a generous `EXPLORATION_STALL_COOLDOWN_CALLS` cooldown).
    let has_any_mutation = calls.iter().any(|c| c.is_workspace_mutation && c.succeeded);
    if !has_any_mutation && calls.len() >= EXPLORATION_STALL_MIN_CALLS {
        let since_notice =
            calls_at_last_notice.map_or(calls.len(), |at| calls.len().saturating_sub(at));
        if since_notice >= EXPLORATION_STALL_COOLDOWN_CALLS {
            return Some(ConvergenceSignal {
                kind: ConvergenceSignalKind::ExplorationStall,
                message: format!(
                    "<convergence_notice kind=\"exploration_stall\">You have made {} tool calls in this turn without modifying the workspace or concluding. If you have enough information to act or answer, proceed directly; if blocked or missing a prerequisite, report it concisely instead of continuing exploratory loops.</convergence_notice>",
                    calls.len()
                ),
            });
        }
    }

    None
}
