//! In-process [`ToolPolicy`] & fail-closed [`ApprovalProvider`] for tool governance:
//! - Approval gating based on `ToolSpec.read_only` (strict fail-closed when missing or errored);
//! - O(1) trailing-window doom-loop detection (period-1 identical repeats and period-2 `A→B→A→B`
//!   oscillation) via canonical `(tool_name, arguments)` comparison;
//! - Large-output spill-to-disk with collision-free `{pid}_{seq}` filenames and bounded directory
//!   retention before kernel truncation so full outputs remain retrievable.

use crate::error::{EngineErrorKind, EngineResult};
use corin::core::sync::Mutex;
use corin::core::{BoxFuture, CancelToken};
use elfin_ir::{ContentBlock, Message, ToolExecutionOutput, UserContent};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

pub const TOOL_DENIED_PREFIX: &str = "[TOOL_DENIED]";
const DOOM_LOOP_WINDOW: usize = 24;
const DEFAULT_MAX_SPILL_FILES: usize = 64;
static SPILL_FILE_SEQ: AtomicU64 = AtomicU64::new(1);
static SPILL_PRUNE_LOCK: Mutex<()> = Mutex::const_new(());

/// Context describing an impending or finished tool execution for policy evaluation.
#[derive(Debug, Clone)]
pub struct ToolCallContext {
    pub session_id: String,
    pub run_id: String,
    pub turn: u32,
    pub tool_call_id: String,
    pub tool_name: String,
    pub arguments: Value,
    /// `true` when `tools@1::list` declared `ToolSpec.read_only == true`.
    pub read_only: bool,
    /// `true` when `tools@1::list` declared `ToolSpec.parallel_safe == true`.
    pub parallel_safe: bool,
    /// Extended governance annotations from `ToolSpec.annotations`.
    pub annotations: elfin_ir::ToolAnnotations,
    /// Trailing identical or period-2 oscillating call streak immediately preceding this call.
    pub consecutive_identical_calls: u32,
    /// Optional least-privilege rule suggestions propagated from `permission@1` to `approval@1`.
    pub suggested_rules: Vec<elfin_ir::PermissionRule>,
    /// Active permission mode propagated from `permission@1` to `approval@1`.
    pub current_mode: Option<elfin_ir::PermissionMode>,
    /// Optional concise risk explanation propagated from `permission@1` (e.g. Auto Mode classifier
    /// reason or doom-loop warning).
    pub risk_reason: Option<String>,
    /// Alternative permission modes `permission@1` allows switching into from this prompt.
    pub switchable_modes: Vec<elfin_ir::PermissionMode>,
}

/// Decision returned by [`ToolPolicy::before_tool`].
#[derive(Debug, Clone, PartialEq)]
pub enum ToolDecision {
    /// Proceed with the original tool arguments.
    Allow,
    /// Proceed with sanitized or rewritten tool arguments.
    AllowWithArgs(Value),
    /// Reject execution fail-closed without invoking `tools@1::execute`, returning an error
    /// `ToolResultMessage` carrying `reason` so the model can recover or pivot.
    Deny { reason: String },
}

/// Decision returned by an [`ApprovalProvider`] for side-effecting tool calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalDecision {
    Approve,
    /// Approve this invocation and register a least-privilege session rule with `permission@1`.
    ApproveWithRule(elfin_ir::PermissionRule),
    /// Approve this invocation and ask `permission@1` to atomically switch to `mode`.
    ApproveAndSwitchMode(elfin_ir::PermissionMode),
    Deny {
        reason: String,
    },
}

/// Async approval callback for tools requiring explicit confirmation (e.g. write/shell).
pub trait ApprovalProvider: Send + Sync {
    fn approve(
        &self,
        req: ToolCallContext,
        cancel: CancelToken,
    ) -> BoxFuture<EngineResult<ApprovalDecision>>;
}

/// Corin-service-backed [`ApprovalProvider`] calling `"approval@1"::decide` with cooperative
/// Decision trait governing pre-dispatch validation/approval and post-dispatch output shaping.
pub trait ToolPolicy: Send + Sync {
    fn before_tool(
        &self,
        ctx: ToolCallContext,
        cancel: CancelToken,
    ) -> BoxFuture<EngineResult<ToolDecision>>;

    fn after_tool(
        &self,
        ctx: ToolCallContext,
        output: ToolExecutionOutput,
        cancel: CancelToken,
    ) -> BoxFuture<EngineResult<ToolExecutionOutput>> {
        let _ = (ctx, cancel);
        Box::pin(async move { Ok(output) })
    }
}

/// Permissive policy (direct execution without approval prompts or doom-loop blocking).
#[derive(Debug, Clone, Copy, Default)]
pub struct AllowAllToolPolicy;

impl ToolPolicy for AllowAllToolPolicy {
    fn before_tool(
        &self,
        _ctx: ToolCallContext,
        _cancel: CancelToken,
    ) -> BoxFuture<EngineResult<ToolDecision>> {
        Box::pin(async { Ok(ToolDecision::Allow) })
    }
}

/// Production tool governance policy combining:
/// 1. Doom-loop protection (`max_consecutive_identical_calls`, default `Some(3)`, covering both
///    identical repeats and period-2 `A→B→A→B` oscillation);
/// 2. Fail-closed approval gating for side-effecting (`read_only == false`) tools;
/// 3. Optional spill-to-disk for oversized tool outputs (`spill_dir` + `spill_threshold_bytes` +
///    bounded file count retention).
#[derive(Clone)]
pub struct GovernedToolPolicy {
    require_approval_for_writes: bool,
    approval_provider: Option<Arc<dyn ApprovalProvider>>,
    max_consecutive_identical_calls: Option<u32>,
    spill_dir: Option<PathBuf>,
    spill_threshold_bytes: usize,
    max_spill_files: usize,
}

impl Default for GovernedToolPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl GovernedToolPolicy {
    /// Construct a fail-closed governed policy:
    /// - Side-effecting tools (`read_only == false`) require approval (denied if no
    ///   [`ApprovalProvider`] is attached);
    /// - Blocks more than 3 consecutive identical or oscillating tool calls (`Some(3)`).
    pub fn new() -> Self {
        Self {
            require_approval_for_writes: true,
            approval_provider: None,
            max_consecutive_identical_calls: Some(3),
            spill_dir: None,
            spill_threshold_bytes: 24 * 1024,
            max_spill_files: DEFAULT_MAX_SPILL_FILES,
        }
    }

    pub fn with_require_approval_for_writes(mut self, required: bool) -> Self {
        self.require_approval_for_writes = required;
        self
    }

    pub fn with_approval_provider(mut self, provider: Arc<dyn ApprovalProvider>) -> Self {
        self.approval_provider = Some(provider);
        self
    }

    pub fn with_max_consecutive_identical_calls(mut self, max_calls: Option<u32>) -> Self {
        self.max_consecutive_identical_calls = max_calls;
        self
    }

    pub fn with_spill(mut self, dir: impl Into<PathBuf>, threshold_bytes: usize) -> Self {
        self.spill_dir = Some(dir.into());
        self.spill_threshold_bytes = threshold_bytes.max(1024);
        self
    }

    pub fn with_max_spill_files(mut self, max_files: usize) -> Self {
        self.max_spill_files = max_files.max(1);
        self
    }
}

impl ToolPolicy for GovernedToolPolicy {
    fn before_tool(
        &self,
        ctx: ToolCallContext,
        cancel: CancelToken,
    ) -> BoxFuture<EngineResult<ToolDecision>> {
        if let Some(limit) = self.max_consecutive_identical_calls {
            if limit > 0 && ctx.consecutive_identical_calls >= limit {
                let reason = format!(
                    "doom-loop guard blocked `{}` after {} consecutive repeating/oscillating calls; vary arguments or strategy",
                    ctx.tool_name, ctx.consecutive_identical_calls
                );
                return Box::pin(async move { Ok(ToolDecision::Deny { reason }) });
            }
        }

        if !self.require_approval_for_writes || ctx.read_only {
            return Box::pin(async { Ok(ToolDecision::Allow) });
        }

        let Some(provider) = self.approval_provider.clone() else {
            let reason = format!(
                "tool `{}` is not read_only and requires approval, but no ApprovalProvider is configured (fail-closed)",
                ctx.tool_name
            );
            return Box::pin(async move { Ok(ToolDecision::Deny { reason }) });
        };

        Box::pin(async move {
            match provider.approve(ctx, cancel).await {
                Ok(
                    ApprovalDecision::Approve
                    | ApprovalDecision::ApproveWithRule(_)
                    | ApprovalDecision::ApproveAndSwitchMode(_),
                ) => Ok(ToolDecision::Allow),
                Ok(ApprovalDecision::Deny { reason }) => Ok(ToolDecision::Deny { reason }),
                Err(err) if err.kind == EngineErrorKind::Cancelled => Err(err),
                Err(err) => Ok(ToolDecision::Deny {
                    reason: format!("approval provider failed (fail-closed): {err}"),
                }),
            }
        })
    }

    fn after_tool(
        &self,
        ctx: ToolCallContext,
        mut output: ToolExecutionOutput,
        cancel: CancelToken,
    ) -> BoxFuture<EngineResult<ToolExecutionOutput>> {
        redact_governed_tool_output(&mut output);
        let Some(spill_dir) = self.spill_dir.clone() else {
            return Box::pin(async move { Ok(output) });
        };
        let threshold = self.spill_threshold_bytes;
        let max_spill_files = self.max_spill_files;
        Box::pin(async move {
            let total_text_bytes: usize = output
                .content
                .iter()
                .map(|c| match c {
                    UserContent::Text { text } => text.len(),
                    UserContent::Image(_) => 0,
                })
                .fold(0usize, usize::saturating_add);
            if total_text_bytes <= threshold {
                return Ok(output);
            }

            let mut full_text = String::with_capacity(total_text_bytes);
            let mut retained = Vec::new();
            for item in output.content.drain(..) {
                if elfin_ir::ToolExecutionScope::is_context(&item) {
                    retained.push(item);
                    continue;
                }
                match item {
                    UserContent::Text { text } => full_text.push_str(&text),
                    UserContent::Image(img) => retained.push(UserContent::Image(img)),
                }
            }

            let head_budget = (threshold / 5).min(2048);
            let tail_budget = (threshold / 5).min(2048);
            let head = floor_prefix(&full_text, head_budget).to_string();
            let tail_start = ceil_suffix_start(&full_text, tail_budget).max(head.len());
            let tail = full_text[tail_start..].to_string();

            let pid = std::process::id();
            let seq = SPILL_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
            let file_name = format!(
                "spill_{pid}_{seq:06}_{}_{}.txt",
                sanitize_filename_token(&ctx.run_id),
                sanitize_filename_token(&ctx.tool_call_id)
            );
            let spill_path = spill_dir.join(file_name);
            let spill_path_for_task = spill_path.clone();
            let write_ok = corin::core::run_blocking_io(cancel, move |_| {
                let ok = create_private_dir_all(&spill_dir).is_ok()
                    && open_private_spill_file(&spill_path_for_task)
                        .and_then(|mut f| f.write_all(full_text.as_bytes()))
                        .is_ok();
                if ok {
                    prune_old_spill_files(&spill_dir, max_spill_files, &spill_path_for_task);
                }
                ok
            })
            .await
            .unwrap_or(false);
            let spill_note = if write_ok {
                format!(
                    "[full output ({total_text_bytes} bytes) spilled to: {}]",
                    spill_path.display()
                )
            } else {
                format!("[output spill failed for {total_text_bytes} bytes; showing preview]")
            };

            let preview = format!("{head}\n{spill_note}\n{tail}");

            output.content.push(UserContent::text(preview));
            output.content.extend(retained);
            Ok(output)
        })
    }
}

fn redact_governed_tool_output(output: &mut ToolExecutionOutput) {
    for item in &mut output.content {
        if elfin_ir::ToolExecutionScope::is_context(item) {
            continue;
        }
        if let UserContent::Text { text } = item {
            let redacted = elfin_ir::redact_secrets_in_text(text);
            if redacted != *text {
                *text = redacted;
            }
        }
    }
    if let Some(meta) = output.metadata.as_mut() {
        redact_governed_json_strings(meta);
    }
}

fn redact_governed_json_strings(val: &mut Value) {
    match val {
        Value::String(s) => {
            let redacted = elfin_ir::redact_secrets_in_text(s);
            if redacted != *s {
                *s = redacted;
            }
        }
        Value::Array(arr) => {
            for item in arr {
                redact_governed_json_strings(item);
            }
        }
        Value::Object(map) => {
            for item in map.values_mut() {
                redact_governed_json_strings(item);
            }
        }
        _ => {}
    }
}

fn create_private_dir_all(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

fn open_private_spill_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn prune_old_spill_files(dir: &Path, max_files: usize, keep_path: &Path) {
    let _guard = SPILL_PRUNE_LOCK.lock();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut spill_files: Vec<(std::time::SystemTime, String, PathBuf)> = entries
        .filter_map(|e| e.ok())
        .filter_map(|entry| {
            let path = entry.path();
            let name = path.file_name()?.to_str()?.to_string();
            if !name.starts_with("spill_") || !name.ends_with(".txt") {
                return None;
            }
            let modified = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .unwrap_or(std::time::UNIX_EPOCH);
            Some((modified, name, path))
        })
        .collect();
    if spill_files.len() <= max_files {
        return;
    }
    // Sort oldest first; tie-break by filename (includes monotonic seq).
    spill_files.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let to_remove = spill_files.len().saturating_sub(max_files);
    let mut removed = 0usize;
    for (_, _, path) in spill_files {
        if removed >= to_remove {
            break;
        }
        if path == keep_path {
            continue;
        }
        let _ = std::fs::remove_file(&path);
        removed += 1;
    }
}

/// Produce a deterministic JSON string with recursively sorted object keys so equivalent JSON
/// arguments compare identically regardless of field order.
pub fn canonical_json_string(value: &Value) -> String {
    fn canonicalize(v: &Value) -> Value {
        match v {
            Value::Object(map) => {
                let sorted: BTreeMap<&String, Value> =
                    map.iter().map(|(k, val)| (k, canonicalize(val))).collect();
                let mut out = serde_json::Map::with_capacity(sorted.len());
                for (k, val) in sorted {
                    out.insert(k.clone(), val);
                }
                Value::Object(out)
            }
            Value::Array(arr) => Value::Array(arr.iter().map(canonicalize).collect()),
            other => other.clone(),
        }
    }
    canonicalize(value).to_string()
}

/// O(1) trailing-window doom-loop detector counting consecutive immediately preceding identical
/// calls (`A, A, A -> A`) OR period-2 oscillating cycles (`A, B, A, B, A, B -> A`) strictly prior
/// to `current_call_id` (bounded to the last 24 tool calls since the most recent real non-synthetic
/// user message).
pub fn count_consecutive_identical_calls(
    history: &[Message],
    current_call_id: &str,
    tool_name: &str,
    arguments: &Value,
) -> u32 {
    if history.is_empty() {
        return 0;
    }
    let target = (tool_name.to_string(), canonical_json_string(arguments));

    let mut current_pos: Option<(usize, usize)> = None;
    for (m_idx, msg) in history.iter().enumerate().rev() {
        match msg {
            Message::User {
                synthetic: false, ..
            } => break,
            Message::Assistant(asst) => {
                for (b_idx, block) in asst.content.iter().enumerate().rev() {
                    if let ContentBlock::ToolCall {
                        id,
                        incomplete: false,
                        ..
                    } = block
                    {
                        if id == current_call_id {
                            current_pos = Some((m_idx, b_idx));
                            break;
                        }
                    }
                }
                if current_pos.is_some() {
                    break;
                }
            }
            _ => {}
        }
    }

    let mut rev_prior: Vec<(String, String)> = Vec::with_capacity(DOOM_LOOP_WINDOW);
    let start_msg = current_pos
        .map(|(m, _)| m)
        .unwrap_or_else(|| history.len().saturating_sub(1));
    for m_idx in (0..=start_msg).rev() {
        match &history[m_idx] {
            Message::User {
                synthetic: false, ..
            } => break,
            Message::Assistant(asst) => {
                let max_block = match current_pos {
                    Some((cm, cb)) if cm == m_idx => cb,
                    _ => asst.content.len(),
                };
                for block in asst.content[..max_block].iter().rev() {
                    if let ContentBlock::ToolCall {
                        name,
                        arguments: args,
                        incomplete: false,
                        ..
                    } = block
                    {
                        rev_prior.push((name.clone(), canonical_json_string(args)));
                        if rev_prior.len() >= DOOM_LOOP_WINDOW {
                            break;
                        }
                    }
                }
                if rev_prior.len() >= DOOM_LOOP_WINDOW {
                    break;
                }
            }
            _ => {}
        }
    }

    // Period-1 consecutive identical calls: A, A, A -> A.
    let mut streak_p1 = 0u32;
    for call in &rev_prior {
        if *call == target {
            streak_p1 = streak_p1.saturating_add(1);
        } else {
            break;
        }
    }

    // Period-2 oscillation cycles: (A, B), (A, B), (A, B) -> A (where B != A).
    let mut streak_p2 = 0u32;
    if rev_prior.len() >= 2 && rev_prior[0] != target {
        let other = &rev_prior[0];
        let mut idx = 0;
        while idx + 1 < rev_prior.len() {
            if rev_prior[idx] == *other && rev_prior[idx + 1] == target {
                streak_p2 = streak_p2.saturating_add(1);
                idx += 2;
            } else {
                break;
            }
        }
    }

    streak_p1.max(streak_p2)
}

fn sanitize_filename_token(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "item".to_string()
    } else {
        cleaned
    }
}

fn floor_prefix(s: &str, max_bytes: usize) -> &str {
    &s[..crate::config::floor_char_boundary(s, max_bytes)]
}

fn ceil_suffix_start(s: &str, max_tail_bytes: usize) -> usize {
    crate::config::ceil_char_boundary(s, s.len().saturating_sub(max_tail_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use elfin_ir::{Api, AssistantMessage, StopReason, Usage};
    use serde_json::json;

    fn tool_asst(calls: &[(&str, &str, Value)]) -> Message {
        Message::Assistant(AssistantMessage {
            content: calls
                .iter()
                .map(|(id, name, args)| ContentBlock::ToolCall {
                    id: (*id).to_string(),
                    name: (*name).to_string(),
                    arguments: args.clone(),
                    raw_arguments: args.to_string(),
                    parse_error: None,
                    incomplete: false,
                })
                .collect(),
            api: Api::OpenAiCompletions,
            provider: "p".to_string(),
            model: "m".to_string(),
            usage: Usage::default(),
            stop_reason: StopReason::ToolUse,
            error_message: None,
            response_id: None,
            timestamp: 1,
        })
    }

    #[test]
    fn canonical_json_and_consecutive_identical_call_streak() {
        let history = vec![
            Message::user_text("go"),
            tool_asst(&[("c1", "read_file", json!({ "b": 2, "a": 1 }))]),
            tool_asst(&[("c2", "read_file", json!({ "a": 1, "b": 2 }))]),
            tool_asst(&[("c3", "read_file", json!({ "a": 1, "b": 2 }))]),
        ];
        assert_eq!(
            count_consecutive_identical_calls(
                &history,
                "c3",
                "read_file",
                &json!({ "b": 2, "a": 1 })
            ),
            2
        );
        assert_eq!(
            count_consecutive_identical_calls(
                &history,
                "c2",
                "read_file",
                &json!({ "a": 1, "b": 2 })
            ),
            1
        );
    }

    #[test]
    fn doom_loop_detects_period2_oscillation_and_ignores_synthetic_markers() {
        let history = vec![
            Message::user_text("go"),
            tool_asst(&[("c1", "read_file", json!({ "p": "a" }))]),
            tool_asst(&[("c2", "edit_file", json!({ "p": "b" }))]),
            Message::synthetic_user_text("<tool_call_truncated>note</tool_call_truncated>", 2),
            tool_asst(&[("c3", "read_file", json!({ "p": "a" }))]),
            tool_asst(&[("c4", "edit_file", json!({ "p": "b" }))]),
            tool_asst(&[("c5", "read_file", json!({ "p": "a" }))]),
            tool_asst(&[("c6", "edit_file", json!({ "p": "b" }))]),
            tool_asst(&[("c7", "read_file", json!({ "p": "a" }))]),
        ];
        assert_eq!(
            count_consecutive_identical_calls(&history, "c7", "read_file", &json!({ "p": "a" })),
            3
        );
        assert_eq!(
            count_consecutive_identical_calls(&history, "c5", "read_file", &json!({ "p": "a" })),
            2
        );
    }

    fn dummy_tool_ctx() -> ToolCallContext {
        ToolCallContext {
            session_id: "sess1".into(),
            run_id: "run1".into(),
            turn: 1,
            tool_call_id: "call1".into(),
            tool_name: "shell".into(),
            arguments: json!({}),
            read_only: false,
            parallel_safe: false,
            annotations: elfin_ir::ToolAnnotations::default(),
            consecutive_identical_calls: 0,
            suggested_rules: Vec::new(),
            current_mode: None,
            risk_reason: None,
            switchable_modes: Vec::new(),
        }
    }

    #[tokio::test]
    async fn governed_after_tool_redacts_secrets_before_return_and_spill_file() {
        // Without spill_dir: secrets still redacted, [tool context] preserved.
        let policy_no_spill = GovernedToolPolicy::new();
        let ctx_block = format!(
            "{}OPENAI_API_KEY=realvalue987654321",
            elfin_ir::ToolExecutionScope::PREFIX
        );
        let out = ToolExecutionOutput {
            content: vec![
                UserContent::text("leaked ghp_1234567890abcdef1234 and PASSWORD=my-real-password"),
                UserContent::text(ctx_block.clone()),
            ],
            is_error: false,
            metadata: None,
        };
        let res = policy_no_spill
            .after_tool(dummy_tool_ctx(), out, CancelToken::new())
            .await
            .unwrap();
        let UserContent::Text { text: first } = &res.content[0] else {
            panic!("expected text");
        };
        assert!(!first.contains("ghp_1234567890abcdef1234"), "{first}");
        assert!(!first.contains("my-real-password"), "{first}");
        let UserContent::Text { text: second } = &res.content[1] else {
            panic!("expected context");
        };
        assert_eq!(second, &ctx_block);

        // With spill_dir: spill file on disk is redacted (and 0o600 on Unix).
        let spill_dir = std::env::temp_dir().join(format!(
            "elfin_spill_redact_test_{}_{}",
            std::process::id(),
            SPILL_FILE_SEQ.load(Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&spill_dir);
        let policy_spill = GovernedToolPolicy::new().with_spill(&spill_dir, 1024);
        let payload = format!(
            "HEADER sk-ant-1234567890abcdef {} TAIL_SECRET_TOKEN=tok_supersecret_99999",
            "x".repeat(2048)
        );
        let res = policy_spill
            .after_tool(
                dummy_tool_ctx(),
                ToolExecutionOutput::ok_text(payload),
                CancelToken::new(),
            )
            .await
            .unwrap();
        let UserContent::Text { text: preview } = &res.content[0] else {
            panic!("expected text preview");
        };
        assert!(!preview.contains("sk-ant-1234567890abcdef"), "{preview}");
        assert!(!preview.contains("tok_supersecret_99999"), "{preview}");
        assert!(preview.contains("spilled to:"), "{preview}");

        let entries: Vec<PathBuf> = std::fs::read_dir(&spill_dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|x| x.path()))
            .collect();
        assert_eq!(entries.len(), 1);
        let disk_text = std::fs::read_to_string(&entries[0]).unwrap();
        assert!(!disk_text.contains("sk-ant-1234567890abcdef"));
        assert!(!disk_text.contains("tok_supersecret_99999"));
        assert!(disk_text.contains("[REDACTED_KEY]"));
        assert!(disk_text.contains("TAIL_SECRET_TOKEN=[REDACTED]"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&entries[0]).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o600,
                "spill file must have mode 0o600, got {mode:#o}"
            );
        }
        let _ = std::fs::remove_dir_all(&spill_dir);
    }
}
