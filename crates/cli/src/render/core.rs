//! Shared lower-layer renderer state (`RendererCore`) and turn telemetry types so `render`
//! and `render::turn` form a strict acyclic DAG without cross-module inherent impls.

use super::telemetry;
use crate::config::ResolvedUiMode;
use crate::fold::FoldStore;
use crate::io::TerminalIo;
use crate::markdown::sanitize_terminal_text;
use std::sync::Arc;

#[derive(Debug, Clone, Default)]
pub struct TurnStats {
    pub ttft_ms: u64,
    pub total_ms: u64,
    pub turns: u32,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub text_deltas: usize,
    pub thinking_deltas: usize,
}

/// Single-writer UI notifications sent from the async steer RPC task to `TurnRenderer` so
/// stdout is never written concurrently with the bottom `LiveRegion`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LiveSteerFeedback {
    Queued(String),
    NotActive,
    Failed(String),
}

pub(in crate::render) struct RendererCore {
    pub(super) workspace_mutated: std::sync::atomic::AtomicBool,
    pub(in crate::render) io: Arc<dyn TerminalIo>,
    pub(in crate::render) mode: ResolvedUiMode,
    pub(in crate::render) color_enabled: bool,
    pub(in crate::render) show_thinking: bool,
    pub(in crate::render) show_metrics: bool,
    pub(in crate::render) sandbox_status:
        corin::core::sync::Mutex<Option<elfin_ir::SandboxStatusReport>>,
    pub(in crate::render) sandbox_proxy_summary: Option<String>,
    pub(in crate::render) folds: FoldStore,
    pub(in crate::render) last_metrics: corin::core::sync::Mutex<Option<String>>,
    pub(in crate::render) last_review: corin::core::sync::Mutex<super::review::Review>,
    pub(in crate::render) access_gate: Option<Arc<crate::access::AccessGate>>,
    pub(in crate::render) telemetry: corin::core::sync::Mutex<telemetry::SessionTelemetry>,
}

impl RendererCore {
    pub(in crate::render) fn new(
        io: Arc<dyn TerminalIo>,
        mode: ResolvedUiMode,
        color_enabled: bool,
        show_thinking: bool,
        show_metrics: bool,
    ) -> Self {
        Self {
            io,
            mode,
            color_enabled,
            show_thinking,
            show_metrics,
            sandbox_status: Default::default(),
            sandbox_proxy_summary: None,
            folds: FoldStore::new(),
            last_metrics: Default::default(),
            last_review: Default::default(),
            access_gate: None,
            telemetry: Default::default(),
            workspace_mutated: Default::default(),
        }
    }

    pub(in crate::render) fn style(&self, code: &str, text: &str) -> String {
        if self.color_enabled {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    pub(in crate::render) fn style_tui(&self, code: &str, text: &str) -> String {
        if self.mode == ResolvedUiMode::Tui {
            self.style(code, text)
        } else {
            text.to_string()
        }
    }

    pub(in crate::render) fn render_info(&self, msg: &str) {
        let clean = sanitize_terminal_text(msg);
        match self.mode {
            ResolvedUiMode::Json => {}
            ResolvedUiMode::Cli => {
                self.io.write_out(&format!("  [{clean}]\n"));
                self.io.flush();
            }
            ResolvedUiMode::Tui => {
                let styled = self.style("36", &format!("  • {clean}\n"));
                self.io.write_out(&styled);
                self.io.flush();
            }
        }
    }

    pub(in crate::render) fn render_error(&self, msg: &str) {
        if self
            .access_gate
            .as_ref()
            .is_some_and(|gate| !gate.should_report(msg))
        {
            return;
        }
        let clean = sanitize_terminal_text(msg);
        match self.mode {
            ResolvedUiMode::Json => {
                let line = serde_json::json!({
                    "type": "cli_error",
                    "message": msg,
                })
                .to_string();
                self.io.write_err(&format!("{line}\n"));
                self.io.flush();
            }
            ResolvedUiMode::Cli => {
                self.io.write_err(&format!("  [error] {clean}\n"));
                self.io.flush();
            }
            ResolvedUiMode::Tui => {
                let styled = self.style("1;31", &format!("  ✖ {clean}\n"));
                self.io.write_err(&styled);
                self.io.flush();
            }
        }
    }
}

impl RendererCore {
    pub(in crate::render) fn format_json_envelope(
        &self,
        envelope: &elfin_ir::AgentEventEnvelope,
    ) -> Option<String> {
        let report = self.sandbox_status.lock().clone();
        super::format::serialize_json_envelope(
            envelope,
            report.as_ref(),
            self.sandbox_proxy_summary.as_deref(),
        )
    }
}
