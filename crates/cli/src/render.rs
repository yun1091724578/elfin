use crate::config::ResolvedUiMode;
use crate::fold::{format_expanded_block, FoldItem, FoldStore};
use crate::io::TerminalIo;
use crate::markdown::sanitize_terminal_text;
use std::sync::Arc;

mod banner;
mod core;
mod format;
mod phase;
mod progress;
mod review;
use crate::ui_text::tr;
mod telemetry;
#[cfg(test)]
mod tests;
mod turn;

pub use crate::help::render_logo;
pub use banner::HeaderState;
pub(crate) use core::LiveSteerFeedback;
pub use core::TurnStats;
pub(crate) use format::incomplete_reason;
pub use turn::TurnRenderer;

pub struct Renderer {
    core: core::RendererCore,
}

impl Renderer {
    pub(crate) fn mark_workspace_mutated(&self) {
        self.core
            .workspace_mutated
            .store(true, std::sync::atomic::Ordering::Release);
    }
    pub(crate) fn take_workspace_mutated(&self) -> bool {
        self.core
            .workspace_mutated
            .swap(false, std::sync::atomic::Ordering::AcqRel)
    }

    pub fn new(
        io: Arc<dyn TerminalIo>,
        mode: ResolvedUiMode,
        color_enabled: bool,
        show_thinking: bool,
        show_metrics: bool,
    ) -> Self {
        Self {
            core: core::RendererCore::new(io, mode, color_enabled, show_thinking, show_metrics),
        }
    }

    pub(crate) fn update_status_posture(
        &self,
        model: &str,
        reasoning: Option<elfin_ir::ReasoningSetting>,
        access_label: &str,
        perm_label: &str,
    ) {
        let mut tel = self.core.telemetry.lock();
        if tel.model != model {
            tel.model = model.to_string();
            tel.context_window = elfin_ir::lookup_known_model(model).map(|m| m.context_window);
        }
        tel.reasoning_label = reasoning.map_or("default", |r| r.as_str()).to_string();
        tel.access_label = access_label.to_string();
        tel.perm_label = perm_label.to_string();
    }

    pub(crate) fn ensure_model_label(&self, model: &str) {
        let mut tel = self.core.telemetry.lock();
        if tel.model.is_empty() && !model.trim().is_empty() {
            tel.model = model.to_string();
            tel.context_window = elfin_ir::lookup_known_model(model).map(|m| m.context_window);
        }
    }

    pub(crate) fn reset_session_telemetry(&self) {
        self.core.telemetry.lock().reset_session();
    }

    pub(crate) fn format_status_line(&self, max_cols: usize) -> String {
        let mut snap = self.core.telemetry.lock().snapshot(None);
        let posture = match (snap.access_label.is_empty(), snap.perm_label.is_empty()) {
            (false, false) => format!("{} · {}", snap.access_label, snap.perm_label),
            _ => return crate::status_line::format_status_line(&snap, max_cols),
        };
        // Idle input always shows the current permission boundary, even at 48 columns.
        snap.access_label.clear();
        snap.perm_label.clear();
        let available = max_cols.saturating_sub(crate::editor::display_width(&posture) + 3);
        let details = crate::status_line::format_status_line(&snap, available);
        if details.is_empty() {
            crate::editor::clamp_banner_line(&posture, max_cols)
        } else {
            format!("{posture} · {details}")
        }
    }

    pub(crate) fn with_access_gate(mut self, gate: Option<Arc<crate::access::AccessGate>>) -> Self {
        self.core.access_gate = gate;
        self
    }

    /// Attach active sandbox posture metadata for `--json` `run_started` events and headless `-p`
    /// degraded-sandbox warnings.
    pub fn with_sandbox_context(
        mut self,
        status: elfin_ir::SandboxStatusReport,
        proxy_summary: Option<String>,
    ) -> Self {
        self.set_sandbox_status(status);
        self.core.sandbox_proxy_summary = proxy_summary;
        self
    }

    pub(crate) fn set_sandbox_status(&self, status: elfin_ir::SandboxStatusReport) {
        *self.core.sandbox_status.lock() = Some(status);
    }

    /// In non-JSON headless `-p` mode, emit a single-line warning on stderr whenever the active
    /// sandbox enforcement is degraded (`Partial` or `Unconfined`).
    pub fn render_headless_sandbox_warning(&self) {
        if self.core.mode == ResolvedUiMode::Json {
            return;
        }
        let report = self.core.sandbox_status.lock().clone();
        let Some(status) = report.as_ref() else {
            return;
        };
        if matches!(
            status.enforcement,
            elfin_ir::SandboxEnforcementLevel::Partial
                | elfin_ir::SandboxEnforcementLevel::Unconfined
        ) {
            let badge = crate::sandbox::format_sandbox_badge(
                status,
                self.core.sandbox_proxy_summary.as_deref(),
            );
            let detail = badge.strip_prefix("sandbox: ").unwrap_or(&badge);
            self.core
                .io
                .write_err_sanitized(&format!("[elfin] warning: sandbox={detail}\n"));
            self.core.io.flush();
        }
    }

    pub fn folds(&self) -> &FoldStore {
        &self.core.folds
    }

    pub fn render_expanded_fold(&self, item: &FoldItem) {
        if self.core.mode == ResolvedUiMode::Json {
            return;
        }
        let block = format_expanded_block(item, self.core.mode, |code, text| {
            self.core.style(code, text)
        });
        self.core.io.write_out(&block);
        self.core.io.flush();
    }

    pub fn mode(&self) -> ResolvedUiMode {
        self.core.mode
    }

    pub fn set_mode(&mut self, mode: ResolvedUiMode) {
        self.core.mode = mode;
    }

    pub fn show_thinking(&self) -> bool {
        self.core.show_thinking
    }

    pub fn set_show_thinking(&mut self, show: bool) {
        self.core.show_thinking = show;
    }

    pub(crate) fn reset_session_display(&self) {
        self.reset_session_telemetry();
        self.core.folds.clear();
        *self.core.last_review.lock() = Default::default();
        *self.core.last_metrics.lock() = None;
    }

    pub(crate) fn render_stats(&self, state: &HeaderState) {
        if self.core.mode == ResolvedUiMode::Json {
            return;
        }
        let id = sanitize_terminal_text(&state.session_id);
        let ws = sanitize_terminal_text(state.workspace.as_deref().unwrap_or("none"));
        if self.core.mode == ResolvedUiMode::Tui {
            let title = tr("Session", "会话");
            let place = tr("Folder", "目录");
            let counts = format!(
                "{} {}  ·  {} {}  ·  {} {}",
                tr("Turns", "轮次"),
                state.total_turns,
                tr("In", "输入"),
                state.total_in,
                tr("Out", "输出"),
                state.total_out
            );
            self.core
                .io
                .write_out(&self.core.style("1;36", &format!("  {title}  {id}\n")));
            self.core.io.write_out(&format!(
                "  {place}  {ws}\n  {counts}\n  {} {}\n",
                tr("Cached", "缓存"),
                state.total_cache_read
            ));
        } else {
            self.core.io.write_out(&format!(
                "  session {id}\n  {ws}\n  {} turns · {} in · {} out · {} cached\n",
                state.total_turns, state.total_in, state.total_out, state.total_cache_read
            ));
        }
        if let Some(metrics) = self.core.last_metrics.lock().clone() {
            if self.core.mode == ResolvedUiMode::Tui {
                self.core
                    .io
                    .write_out(&self.core.style("1;36", tr("  Last task\n", "  上次任务\n")));
            }
            self.core.io.write_out(&metrics);
        }
        self.core.io.flush();
    }

    pub fn render_banner(&self, state: &HeaderState) {
        banner::render_banner(
            self.core.io.as_ref(),
            self.core.mode,
            self.core.color_enabled,
            state,
            |code, text| self.core.style(code, text),
        );
    }

    pub fn prompt_prefix(&self, _session_id: &str) -> String {
        match self.core.mode {
            ResolvedUiMode::Json => String::new(),
            ResolvedUiMode::Cli => "you> ".to_string(),
            ResolvedUiMode::Tui => self.core.style("1;36", "  › "),
        }
    }

    pub fn render_prompt(&self, session_id: &str) {
        let prefix = self.prompt_prefix(session_id);
        if !prefix.is_empty() {
            self.core.io.write_out(&prefix);
            self.core.io.flush();
        }
    }

    pub fn clear_screen(&self, state: &HeaderState) {
        match self.core.mode {
            ResolvedUiMode::Json => {}
            ResolvedUiMode::Cli => {
                self.core.io.write_out("\n---\n");
                self.render_banner(state);
            }
            ResolvedUiMode::Tui => {
                self.core.io.write_out("\x1b[2J\x1b[H");
                self.render_banner(state);
            }
        }
    }

    pub fn render_info(&self, msg: &str) {
        self.core.render_info(msg);
    }

    pub fn render_error(&self, msg: &str) {
        self.core.render_error(msg);
    }

    pub(crate) fn show_review(&self, index: Option<usize>) {
        if self.core.mode != ResolvedUiMode::Tui {
            self.render_info("Use /diff in interactive TUI mode.");
            return;
        }
        let view = self
            .core
            .last_review
            .lock()
            .display(index, &|code, text| self.core.style(code, text));
        match view {
            Ok(out) => {
                self.core.io.write_out(&out);
                self.core.io.flush();
            }
            Err(err) => self.render_error(err),
        }
    }

    pub(crate) fn draft_undo(&self) {
        let (has_edits, uncertain, n) = {
            let review = self.core.last_review.lock();
            (
                review.has_edits(),
                review.has_uncertain_writes(),
                review.turns_ago(),
            )
        };
        if uncertain && !has_edits {
            self.render_info(tr(
                "Unconfirmed writes. Inspect files or run git status before undoing anything.",
                "存在未确认写入，请先人工核对文件或运行 git status，暂不生成撤销草稿。",
            ));
            return;
        }
        if self.core.mode != ResolvedUiMode::Tui || !has_edits {
            self.render_info(tr(
                "No confirmed edits to undo in this view.",
                "当前没有可撤销的已确认修改。",
            ));
            return;
        }
        // Do not interpolate untrusted path strings into instructions. Only the user
        // can submit this draft through the regular engine and permission pipeline.
        self.render_info(tr(
            "Draft only. Review before sending. Ctrl+C clears it.",
            "仅生成草稿，尚未修改文件。确认后按 Enter，Ctrl+C 清空。",
        ));
        let mut draft = undo_request(n);
        if uncertain {
            draft.push_str(tr(
                " Verify unconfirmed writes first.",
                " 请先核对未确认的写入。",
            ));
        }
        self.core.io.set_prompt_prefill(Some(draft));
    }
    pub fn start_turn(&self) -> TurnRenderer<'_> {
        if self.core.mode == ResolvedUiMode::Tui {
            *self.core.last_metrics.lock() = None;
        }
        TurnRenderer::new(&self.core)
    }
}

fn undo_request(n: usize) -> String {
    if n == 0 {
        return tr("Undo only your confirmed edits from the previous task. Check current files first. Preserve other changes. Stop and ask on conflicts or uncertainty. Do not reset the repository.","只撤销你上个任务所做的已确认文件修改。先核对当前文件，保留其他改动。遇到冲突或不确定时停下询问，禁止重置仓库。").into();
    }
    tr(&format!("Undo only your confirmed edits from the most recent editing task ({n} interaction(s) ago). Check current files first and preserve all other changes. If the target edits are unclear, conflicted, or modified by later commands, stop and ask. Do not reset the repository."),
       &format!("只撤销本会话最近一次含已确认文件修改的任务所做的改动（距今 {n} 次交互前）。先核对当前文件，保留其他改动；若目标改动不明确、存在冲突或后续命令改过文件，请停下询问，禁止重置仓库。")).into()
}

#[test]
fn undo_identifies_the_editing_turn_after_followups() {
    let draft = undo_request(3);
    assert!(draft.contains("3 interaction(s) ago") && !draft.contains("previous task"));
    assert!(draft.contains("Do not reset the repository"));
}
