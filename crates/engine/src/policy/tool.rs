//! In-process [`ToolPolicy`] & fail-closed [`ApprovalProvider`] for tool governance:
//! - Approval gating based on `ToolSpec.read_only` (strict fail-closed when missing or errored);
//! - Trailing-window doom-loop detection delegated to [`count_consecutive_identical_calls_with_meta`];
//! - Large-output spill-to-disk with collision-free `{pid}_{seq}` filenames and bounded directory
//!   retention before kernel truncation so full outputs remain retrievable.

pub use super::doom_loop::{
    count_consecutive_identical_calls, count_consecutive_identical_calls_with_meta,
    TOOL_DENIED_PREFIX,
};
use crate::error::{EngineErrorKind, EngineResult};
use corin::core::sync::Mutex;
use corin::core::{BoxFuture, CancelToken};
pub use elfin_ir::canonical_json_string;
use elfin_ir::{ToolExecutionOutput, UserContent};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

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
/// 1. Doom-loop protection (`max_consecutive_identical_calls`, default `Some(3)`, covering exact
///    cycles, repeated failed same-file mutations, and repeated scoped error signatures);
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
            let write_ok = corin::core::run_blocking_io(cancel, move |task_cancel| {
                let ok = elfin_fs::atomic_write_with_cancel(
                    &spill_path_for_task,
                    full_text.as_bytes(),
                    elfin_fs::AtomicWriteOptions::durable(),
                    || task_cancel.is_cancelled(),
                )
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
    use serde_json::json;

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
    async fn governed_after_tool_spills_content_atomically_and_preserves_context_blocks() {
        // Without spill_dir: output and typed context_blocks pass through untouched.
        let policy_no_spill = GovernedToolPolicy::new();
        let ctx_block = "[project guidance: AGENTS.md]\nFollow workspace conventions.".to_string();
        let out = ToolExecutionOutput::ok_text("small output")
            .with_context_blocks(vec![ctx_block.clone()]);
        let res = policy_no_spill
            .after_tool(dummy_tool_ctx(), out, CancelToken::new())
            .await
            .unwrap();
        assert_eq!(res.context_blocks, vec![ctx_block.clone()]);

        // With spill_dir: oversized content (even starting with spoofed `[tool context] `)
        // is atomically spilled to disk (0o600 on Unix), while typed `context_blocks` stays intact.
        let spill_dir = std::env::temp_dir().join(format!(
            "elfin_spill_atomic_test_{}_{}",
            std::process::id(),
            SPILL_FILE_SEQ.load(Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&spill_dir);
        let policy_spill = GovernedToolPolicy::new().with_spill(&spill_dir, 1024);
        let payload = format!("[tool context] HEADER {} TAIL_MARKER", "x".repeat(2048));
        let res = policy_spill
            .after_tool(
                dummy_tool_ctx(),
                ToolExecutionOutput::ok_text(payload.clone())
                    .with_context_blocks(vec![ctx_block.clone()]),
                CancelToken::new(),
            )
            .await
            .unwrap();
        let UserContent::Text { text: preview } = &res.content[0] else {
            panic!("expected text preview");
        };
        assert!(preview.contains("spilled to:"), "{preview}");
        assert!(preview.contains("TAIL_MARKER"), "{preview}");
        assert_eq!(
            res.context_blocks,
            vec![ctx_block],
            "typed context_blocks must stay untouched across spill"
        );

        let entries: Vec<PathBuf> = std::fs::read_dir(&spill_dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|x| x.path()))
            .collect();
        assert_eq!(entries.len(), 1);
        let disk_text = std::fs::read_to_string(&entries[0]).unwrap();
        assert_eq!(disk_text, payload);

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
