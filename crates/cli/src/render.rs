use crate::config::ResolvedUiMode;
use crate::fold::{format_expanded_block, FoldItem, FoldStore};
use crate::io::TerminalIo;
use crate::markdown::sanitize_terminal_text;
use std::sync::Arc;

mod banner;
mod core;
mod format;
mod progress;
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
        let snap = self.core.telemetry.lock().snapshot(None);
        crate::status_line::format_status_line(&snap, max_cols)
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

    pub fn render_banner(&self, state: &HeaderState) {
        banner::write_banner(
            self.core.io.as_ref(),
            self.core.mode,
            self.core.color_enabled,
            state,
        );
    }

    pub fn prompt_prefix(&self, session_id: &str) -> String {
        match self.core.mode {
            ResolvedUiMode::Json => String::new(),
            ResolvedUiMode::Cli => "you> ".to_string(),
            ResolvedUiMode::Tui => {
                let prefix = self.core.style("1;36", "elfin");
                let clean_sid = sanitize_terminal_text(session_id);
                let sess = self.core.style("2", &format!("[{clean_sid}]"));
                format!("{prefix} {sess} › ")
            }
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

    pub fn start_turn(&self) -> TurnRenderer<'_> {
        TurnRenderer::new(&self.core)
    }
}
