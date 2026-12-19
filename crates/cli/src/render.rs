use crate::config::ResolvedUiMode;
use crate::editor::display_width;
use crate::fold::{
    format_collapsed_line, format_expanded_block, format_pretty_args, FoldItem, FoldStore,
};
use crate::io::TerminalIo;
use crate::markdown::{sanitize_terminal_text, MarkdownStreamRenderer};
use elfin_engine::{AgentEvent, AgentEventEnvelope, AssistantMessageEvent};
use std::sync::Arc;
use std::time::Instant;

mod banner;
mod format;
mod progress;
mod telemetry;
#[cfg(test)]
mod tests;

pub use crate::help::render_logo;
pub use banner::HeaderState;
pub(crate) use format::incomplete_reason;
use format::{
    format_budget_reason, format_compacted_line, format_engine_error_kind,
    format_hook_executed_line, format_run_completed_metrics, format_tool_arg_preview,
    serialize_json_envelope,
};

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

pub struct Renderer {
    io: Arc<dyn TerminalIo>,
    mode: ResolvedUiMode,
    color_enabled: bool,
    show_thinking: bool,
    show_metrics: bool,
    sandbox_status: corin::core::sync::Mutex<Option<elfin_ir::SandboxStatusReport>>,
    sandbox_proxy_summary: Option<String>,
    folds: FoldStore,
    access_gate: Option<Arc<crate::access::AccessGate>>,
    telemetry: corin::core::sync::Mutex<telemetry::SessionTelemetry>,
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
            io,
            mode,
            color_enabled,
            show_thinking,
            show_metrics,
            sandbox_status: Default::default(),
            sandbox_proxy_summary: None,
            folds: FoldStore::new(),
            access_gate: None,
            telemetry: Default::default(),
        }
    }

    pub(crate) fn update_status_posture(
        &self,
        model: &str,
        reasoning: Option<elfin_ir::ReasoningSetting>,
        access_label: &str,
        perm_label: &str,
    ) {
        let mut tel = self.telemetry.lock();
        if tel.model != model {
            tel.model = model.to_string();
            tel.context_window = elfin_ir::lookup_known_model(model).map(|m| m.context_window);
        }
        tel.reasoning_label = reasoning.map_or("default", |r| r.as_str()).to_string();
        tel.access_label = access_label.to_string();
        tel.perm_label = perm_label.to_string();
    }

    pub(crate) fn ensure_model_label(&self, model: &str) {
        let mut tel = self.telemetry.lock();
        if tel.model.is_empty() && !model.trim().is_empty() {
            tel.model = model.to_string();
            tel.context_window = elfin_ir::lookup_known_model(model).map(|m| m.context_window);
        }
    }

    pub(crate) fn reset_session_telemetry(&self) {
        self.telemetry.lock().reset_session();
    }

    pub(crate) fn format_status_line(&self, max_cols: usize) -> String {
        let snap = self.telemetry.lock().snapshot(None);
        crate::status_line::format_status_line(&snap, max_cols)
    }

    pub(crate) fn with_access_gate(mut self, gate: Option<Arc<crate::access::AccessGate>>) -> Self {
        self.access_gate = gate;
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
        self.sandbox_proxy_summary = proxy_summary;
        self
    }

    pub(crate) fn set_sandbox_status(&self, status: elfin_ir::SandboxStatusReport) {
        *self.sandbox_status.lock() = Some(status);
    }

    /// In non-JSON headless `-p` mode, emit a single-line warning on stderr whenever the active
    /// sandbox enforcement is degraded (`Partial` or `Unconfined`).
    pub fn render_headless_sandbox_warning(&self) {
        if self.mode == ResolvedUiMode::Json {
            return;
        }
        let report = self.sandbox_status.lock().clone();
        let Some(status) = report.as_ref() else {
            return;
        };
        if matches!(
            status.enforcement,
            elfin_ir::SandboxEnforcementLevel::Partial
                | elfin_ir::SandboxEnforcementLevel::Unconfined
        ) {
            let badge =
                crate::sandbox::format_sandbox_badge(status, self.sandbox_proxy_summary.as_deref());
            let detail = badge.strip_prefix("sandbox: ").unwrap_or(&badge);
            self.io
                .write_err_sanitized(&format!("[elfin] warning: sandbox={detail}\n"));
            self.io.flush();
        }
    }

    pub fn folds(&self) -> &FoldStore {
        &self.folds
    }

    pub fn render_expanded_fold(&self, item: &FoldItem) {
        if self.mode == ResolvedUiMode::Json {
            return;
        }
        let block = format_expanded_block(item, self.mode, |code, text| self.style(code, text));
        self.io.write_out(&block);
        self.io.flush();
    }

    pub fn mode(&self) -> ResolvedUiMode {
        self.mode
    }

    pub fn set_mode(&mut self, mode: ResolvedUiMode) {
        self.mode = mode;
    }

    pub fn show_thinking(&self) -> bool {
        self.show_thinking
    }

    pub fn set_show_thinking(&mut self, show: bool) {
        self.show_thinking = show;
    }

    fn style(&self, code: &str, text: &str) -> String {
        if self.color_enabled {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn style_tui(&self, code: &str, text: &str) -> String {
        if self.mode == ResolvedUiMode::Tui {
            self.style(code, text)
        } else {
            text.to_string()
        }
    }

    pub fn render_banner(&self, state: &HeaderState) {
        banner::write_banner(self.io.as_ref(), self.mode, self.color_enabled, state);
    }

    pub fn prompt_prefix(&self, session_id: &str) -> String {
        match self.mode {
            ResolvedUiMode::Json => String::new(),
            ResolvedUiMode::Cli => "you> ".to_string(),
            ResolvedUiMode::Tui => {
                let prefix = self.style("1;36", "elfin");
                let clean_sid = sanitize_terminal_text(session_id);
                let sess = self.style("2", &format!("[{clean_sid}]"));
                format!("{prefix} {sess} › ")
            }
        }
    }

    pub fn render_prompt(&self, session_id: &str) {
        let prefix = self.prompt_prefix(session_id);
        if !prefix.is_empty() {
            self.io.write_out(&prefix);
            self.io.flush();
        }
    }

    pub fn clear_screen(&self, state: &HeaderState) {
        match self.mode {
            ResolvedUiMode::Json => {}
            ResolvedUiMode::Cli => {
                self.io.write_out("\n---\n");
                self.render_banner(state);
            }
            ResolvedUiMode::Tui => {
                self.io.write_out("\x1b[2J\x1b[H");
                self.render_banner(state);
            }
        }
    }

    pub fn render_info(&self, msg: &str) {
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

    pub fn render_error(&self, msg: &str) {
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

    pub fn start_turn(&self) -> TurnRenderer<'_> {
        let md = (self.mode == ResolvedUiMode::Tui)
            .then(|| MarkdownStreamRenderer::new(self.color_enabled));
        let now = Instant::now();
        TurnRenderer {
            renderer: self,
            started: now,
            response_started_at: now,
            first_token_at: None,
            ttft: None,
            streamed_output_bytes: 0,
            active_response_streaming: false,
            stats: TurnStats::default(),
            evidence: Default::default(),
            current_thinking: String::new(),
            current_thinking_chars: 0,
            in_thinking_inline: false,
            live_region: crate::editor::LiveRegion::new(),
            progress: Default::default(),
            printed_text: false,
            turn_saw_text_delta: false,
            turn_text_start: 0,
            assistant_text: String::new(),
            last_error: None,
            md,
            last_term_w: 0,
            pending_tool_args: std::collections::HashMap::new(),
            last_proc_poll: None,
            read_only_burst: None,
        }
    }
}

pub struct TurnRenderer<'a> {
    renderer: &'a Renderer,
    started: Instant,
    response_started_at: Instant,
    first_token_at: Option<Instant>,
    ttft: Option<std::time::Duration>,
    streamed_output_bytes: usize,
    active_response_streaming: bool,
    stats: TurnStats,
    pub(crate) evidence: crate::evidence::RunEvidence,
    current_thinking: String,
    current_thinking_chars: usize,
    in_thinking_inline: bool,
    live_region: crate::editor::LiveRegion,
    progress: progress::Progress,
    printed_text: bool,
    turn_saw_text_delta: bool,
    turn_text_start: usize,
    assistant_text: String,
    last_error: Option<String>,
    md: Option<MarkdownStreamRenderer>,
    last_term_w: usize,
    pending_tool_args: std::collections::HashMap<String, (String, String)>,
    last_proc_poll: Option<(String, u32, bool)>,
    read_only_burst: Option<telemetry::ReadOnlyBurst>,
}

impl<'a> TurnRenderer<'a> {
    pub(crate) fn progress_enabled(&self) -> bool {
        self.renderer.mode != ResolvedUiMode::Json
    }

    pub(crate) fn tick_progress(&mut self) {
        self.paint_progress(Instant::now());
    }

    fn reset_collapse_state(&mut self) {
        self.last_proc_poll = None;
        self.read_only_burst = None;
    }

    fn current_speed(&self, now: Instant) -> crate::status_line::SpeedSnapshot {
        if let Some(wait_start) = self.progress.waiting_for_model() {
            if !self.active_response_streaming {
                let tel = self.renderer.telemetry.lock();
                return crate::status_line::SpeedSnapshot {
                    waiting_ms: Some(now.saturating_duration_since(wait_start).as_millis() as u64),
                    ttft_ms: tel.last_ttft_ms,
                    tps: tel.last_tps,
                    estimated: false,
                };
            }
        }
        if self.active_response_streaming {
            let ttft_ms = self.ttft.map(|d| d.as_millis() as u64);
            let tps = self.first_token_at.and_then(|start| {
                let secs = now.saturating_duration_since(start).as_secs_f64();
                (secs >= 0.2 && self.streamed_output_bytes > 0)
                    .then(|| (self.streamed_output_bytes as f64 / 4.0) / secs)
            });
            return crate::status_line::SpeedSnapshot {
                waiting_ms: None,
                ttft_ms,
                tps,
                estimated: true,
            };
        }
        let tel = self.renderer.telemetry.lock();
        crate::status_line::SpeedSnapshot {
            waiting_ms: None,
            ttft_ms: self.ttft.map(|d| d.as_millis() as u64).or(tel.last_ttft_ms),
            tps: tel.last_tps,
            estimated: false,
        }
    }

    fn note_delta_received(&mut self, delta: &str) {
        let now = Instant::now();
        if self.ttft.is_none() {
            self.ttft = Some(self.started.elapsed());
        }
        if self.first_token_at.is_none() {
            self.first_token_at = Some(now);
        }
        self.active_response_streaming = true;
        self.streamed_output_bytes = self.streamed_output_bytes.saturating_add(delta.len());
    }

    fn paint_progress(&mut self, now: Instant) {
        self.paint_live_region(now, false);
    }

    fn paint_live_region(&mut self, now: Instant, immediate: bool) {
        let io = &self.renderer.io;
        if !self.progress_enabled() || self.in_thinking_inline || io.prompt_active() {
            return;
        }
        let plain = self.renderer.mode != ResolvedUiMode::Tui;
        if plain {
            if self.printed_text {
                return;
            }
            let Some(line) = self.progress.line(now, true) else {
                return;
            };
            io.write_err(&format!("[progress] {line}\n"));
            self.progress.last_print = Some(now);
            io.flush();
            return;
        }

        let (term_w_u16, _) = crossterm::terminal::size().unwrap_or((100, 30));
        let term_w = usize::from(term_w_u16).max(20);
        if self.last_term_w != term_w {
            self.last_term_w = term_w;
            if let Some(md) = self.md.as_mut() {
                md.set_max_width(term_w.clamp(40, 160));
            }
        }
        let max_cols = term_w.saturating_sub(1).max(16);

        let pending_line = self
            .md
            .as_ref()
            .map(MarkdownStreamRenderer::pending_line)
            .unwrap_or("");
        let progress_line = (pending_line.is_empty() && !self.printed_text)
            .then(|| self.progress.line(now, false))
            .flatten();
        let tail_lines = progress_line
            .as_ref()
            .and_then(|_| {
                self.progress
                    .primary_tail_lines(5, max_cols.saturating_sub(6))
            })
            .map(|(_, rows)| rows);
        let speed = self.current_speed(now);
        let status_snap = self.renderer.telemetry.lock().snapshot(Some(speed));
        let status_text = crate::status_line::format_status_line(&status_snap, max_cols);
        let Some(frame) = telemetry::build_turn_live_frame(telemetry::LiveFrameDraft {
            term_w_u16,
            max_cols,
            pending_line,
            printed_text: self.printed_text,
            current_thinking_chars: self.current_thinking_chars,
            show_thinking: self.renderer.show_thinking,
            progress_line,
            tail_lines,
            status_text,
            color_enabled: self.renderer.color_enabled,
        }) else {
            return;
        };
        if let Some(diff) = self.live_region.render_diff_str(&frame, now, immediate) {
            let wrapped = crate::editor::LiveRegion::wrap_sync_if_supported(diff);
            io.write_out(&wrapped);
            io.flush();
        }
    }

    fn clear_live_status(&mut self) {
        let clear = self.live_region.clear_and_forget();
        if !clear.is_empty() {
            self.renderer.io.write_out(&clear);
        }
    }

    fn finish_thinking_block(&mut self) {
        if self.current_thinking.is_empty() && !self.in_thinking_inline {
            return;
        }
        self.clear_live_status();
        let text = std::mem::take(&mut self.current_thinking);
        self.current_thinking_chars = 0;
        if self.in_thinking_inline {
            self.reset_collapse_state();
            self.renderer.io.write_out("\n");
            self.renderer.io.flush();
            self.in_thinking_inline = false;
            if !text.is_empty() {
                let _ = self.renderer.folds.push_thinking(text);
            }
            return;
        }
        if !text.is_empty() {
            let item = self.renderer.folds.push_thinking(text);
            if self.renderer.mode != ResolvedUiMode::Json {
                self.reset_collapse_state();
                let line = format_collapsed_line(&item, self.renderer.mode, |code, s| {
                    self.renderer.style(code, s)
                });
                self.renderer.io.write_out(&line);
                self.renderer.io.flush();
            }
        }
    }

    fn emit_assistant_chunk(&mut self, chunk: &str) {
        if chunk.is_empty() {
            return;
        }
        self.reset_collapse_state();
        if !self.printed_text {
            let prefix = match self.renderer.mode {
                ResolvedUiMode::Tui => self.renderer.style("1;32", "assistant › "),
                _ => "assistant> ".to_string(),
            };
            self.renderer.io.write_out(&prefix);
            let stripped = sanitize_terminal_text(chunk);
            if chunk.contains('\n')
                || stripped.starts_with('┌')
                || stripped.starts_with("• ")
                || stripped.starts_with('─')
            {
                self.renderer.io.write_out("\n");
            }
            self.printed_text = true;
        }
        self.renderer.io.write_out(chunk);
        self.renderer.io.flush();
    }

    fn flush_markdown(&mut self) {
        if let Some(md) = self.md.as_mut() {
            let tail = md.finish();
            self.emit_assistant_chunk(&tail);
        }
    }

    fn emit_text_chunk(&mut self, text: &str) {
        if self.renderer.mode == ResolvedUiMode::Json {
            return;
        }
        self.finish_thinking_block();
        self.clear_live_status();
        let chunk = match self.md.as_mut() {
            Some(md) => md.push(text),
            None => sanitize_terminal_text(text),
        };
        self.emit_assistant_chunk(&chunk);
    }

    fn flush_output_before_block(&mut self) {
        self.finish_thinking_block();
        self.clear_live_status();
        self.flush_markdown();
        if self.printed_text {
            self.renderer.io.write_out("\n");
            self.printed_text = false;
        }
    }

    fn format_json_envelope(&self, envelope: &AgentEventEnvelope) -> Option<String> {
        let report = self.renderer.sandbox_status.lock().clone();
        serialize_json_envelope(
            envelope,
            report.as_ref(),
            self.renderer.sandbox_proxy_summary.as_deref(),
        )
    }

    pub fn on_event(&mut self, envelope: &AgentEventEnvelope) {
        if self.renderer.mode == ResolvedUiMode::Json {
            if let Some(line) = self.format_json_envelope(envelope) {
                self.renderer.io.write_out(&format!("{line}\n"));
                self.renderer.io.flush();
            }
        } else {
            self.progress.observe(&envelope.event, Instant::now());
        }

        if let Some(result) = envelope.terminal_result() {
            let total = self.started.elapsed();
            self.stats.ttft_ms = self.ttft.map(|d| d.as_millis() as u64).unwrap_or(0);
            self.stats.total_ms = total.as_millis() as u64;
            self.stats.turns = result.turns;
            self.stats.input_tokens = result.usage.input;
            self.stats.output_tokens = result.usage.output;
            self.stats.cache_read_tokens = result.usage.cache_read;
            self.renderer
                .telemetry
                .lock()
                .apply_run_usage(&result.usage);
            if let Some(ttft_ms) = self.ttft.map(|d| d.as_millis() as u64) {
                self.renderer.telemetry.lock().last_ttft_ms = Some(ttft_ms);
            }

            if !result.unconsumed_steers.is_empty() && self.renderer.mode != ResolvedUiMode::Json {
                self.renderer.render_error(&format!(
                    "{} steer(s) not applied",
                    result.unconsumed_steers.len()
                ));
            }
        }
        match &envelope.event {
            AgentEvent::SteerApplied { messages, .. }
                if self.renderer.mode != ResolvedUiMode::Json =>
            {
                self.reset_collapse_state();
                self.flush_output_before_block();
                self.renderer
                    .render_info(&format!("{} steer(s) applied", messages.len()));
            }
            AgentEvent::TurnStarted { .. }
            | AgentEvent::ModelEvent {
                event: AssistantMessageEvent::Start { .. },
                ..
            } => {
                self.turn_saw_text_delta = false;
                self.turn_text_start = self.assistant_text.len();
                self.response_started_at = Instant::now();
                self.first_token_at = None;
                self.streamed_output_bytes = 0;
                self.active_response_streaming = false;
            }
            AgentEvent::ModelEvent {
                event: AssistantMessageEvent::ThinkingDelta { delta, .. },
                ..
            } => {
                self.note_delta_received(delta);
                self.stats.thinking_deltas += 1;
                self.current_thinking.push_str(delta);
                self.current_thinking_chars += delta.chars().count();
                if self.renderer.mode != ResolvedUiMode::Json {
                    if self.renderer.show_thinking {
                        self.reset_collapse_state();
                        self.clear_live_status();
                        if !self.in_thinking_inline {
                            self.renderer
                                .io
                                .write_out(&self.renderer.style_tui("2;3", "\n[thinking] "));
                            self.in_thinking_inline = true;
                        }
                        let clean_delta = sanitize_terminal_text(delta);
                        self.renderer
                            .io
                            .write_out(&self.renderer.style_tui("2;3", &clean_delta));
                        self.renderer.io.flush();
                    } else if self.renderer.mode == ResolvedUiMode::Tui {
                        self.paint_live_region(Instant::now(), false);
                    }
                }
            }
            AgentEvent::ModelEvent {
                event: AssistantMessageEvent::TextDelta { delta, .. },
                ..
            } => {
                self.note_delta_received(delta);
                self.stats.text_deltas += 1;
                self.turn_saw_text_delta = true;
                self.assistant_text.push_str(delta);
                self.emit_text_chunk(delta);
                if self.renderer.mode == ResolvedUiMode::Tui
                    && self
                        .md
                        .as_ref()
                        .is_some_and(|md| !md.pending_line().is_empty())
                {
                    self.paint_live_region(Instant::now(), false);
                }
            }
            AgentEvent::ModelEvent {
                event: AssistantMessageEvent::Done { message, .. },
                ..
            } => {
                let prompt_tokens = message.usage.input.saturating_add(message.usage.cache_read);
                let elapsed_secs = self
                    .first_token_at
                    .unwrap_or(self.response_started_at)
                    .elapsed()
                    .as_secs_f64();
                {
                    let mut tel = self.renderer.telemetry.lock();
                    if prompt_tokens > 0 {
                        tel.last_prompt_tokens = prompt_tokens;
                    }
                    if let Some(ttft_ms) = self.ttft.map(|d| d.as_millis() as u64) {
                        tel.last_ttft_ms = Some(ttft_ms);
                    }
                    if message.usage.output > 0 && elapsed_secs > 0.05 {
                        tel.last_tps = Some(message.usage.output as f64 / elapsed_secs);
                    }
                }
                self.active_response_streaming = false;
                if !self.turn_saw_text_delta {
                    let fallback = message.text();
                    if !fallback.is_empty() {
                        if self.ttft.is_none() {
                            self.ttft = Some(self.started.elapsed());
                        }
                        self.assistant_text.push_str(&fallback);
                        self.emit_text_chunk(&fallback);
                    }
                }
                self.turn_saw_text_delta = false;
            }
            AgentEvent::ModelEvent {
                event: AssistantMessageEvent::ToolCallEnd { id, arguments, .. },
                ..
            } => {
                let preview = format_tool_arg_preview(arguments);
                let pretty = format_pretty_args(arguments);
                self.pending_tool_args.insert(id.clone(), (preview, pretty));
            }
            AgentEvent::ToolCallStarted { .. } => {
                if self.progress_enabled() {
                    self.flush_output_before_block();
                    if self.renderer.mode == ResolvedUiMode::Tui {
                        self.paint_live_region(Instant::now(), true);
                    }
                }
            }
            AgentEvent::ToolCallOutputDelta { .. } => {
                if self.renderer.mode == ResolvedUiMode::Tui {
                    self.paint_live_region(Instant::now(), false);
                }
            }
            AgentEvent::ToolCallFinished {
                result, metadata, ..
            } => {
                self.evidence.observe(result, metadata.as_ref());
                self.renderer
                    .telemetry
                    .lock()
                    .apply_bg_metadata(metadata.as_ref());
                self.finish_thinking_block();
                self.clear_live_status();
                let (raw_args_preview, args_pretty) = self
                    .pending_tool_args
                    .remove(&result.tool_call_id)
                    .unwrap_or_default();
                let (mut args_preview, outcome_summary, is_failed) =
                    telemetry::compose_tool_preview(result, metadata.as_ref(), raw_args_preview);
                let mut replace_prev_poll = false;
                let mut next_poll_state: Option<(String, u32)> = None;
                if result.tool_name == "proc_poll" {
                    self.read_only_burst = None;
                    if let Some((pid, running)) =
                        crate::tool_display::background_proc_id(metadata.as_ref())
                    {
                        let next_count = match self.last_proc_poll.as_ref() {
                            Some((prev_pid, count, prev_single_row))
                                if prev_pid == &pid
                                    && *prev_single_row
                                    && self.renderer.mode == ResolvedUiMode::Tui =>
                            {
                                let c = count.saturating_add(1);
                                args_preview = format!("{args_preview} · poll #{c}");
                                replace_prev_poll = true;
                                c
                            }
                            _ => 1,
                        };
                        if running && !is_failed && self.renderer.mode == ResolvedUiMode::Tui {
                            next_poll_state = Some((pid, next_count));
                        }
                    }
                }
                self.last_proc_poll = None;
                let diff_lines = crate::tool_display::extract_edit_diff_lines(metadata.as_ref());
                let item = self.renderer.folds.push_tool_call_with_details(
                    &result.tool_name,
                    &result.tool_call_id,
                    &args_preview,
                    args_pretty,
                    is_failed,
                    crate::fold::ToolCallDetails {
                        outcome_summary,
                        diff_lines: diff_lines.clone(),
                    },
                );
                if self.renderer.mode != ResolvedUiMode::Json {
                    let term_w =
                        crossterm::terminal::size().map_or(80, |(w, _)| usize::from(w).max(20));
                    let collapsible_ro = self.renderer.mode == ResolvedUiMode::Tui
                        && !is_failed
                        && diff_lines.is_empty()
                        && telemetry::ReadOnlyBurst::is_collapsible_tool(&result.tool_name);
                    if collapsible_ro {
                        let latest = telemetry::burst_target_label(&args_preview);
                        let (replace_burst, line) = match self.read_only_burst.as_mut() {
                            Some(burst) if burst.prev_single_row => {
                                burst.record(item.id, &result.tool_name, Some(latest));
                                (true, burst.format_summary())
                            }
                            _ => {
                                let burst = telemetry::ReadOnlyBurst::new(
                                    item.id,
                                    &result.tool_name,
                                    latest,
                                );
                                self.read_only_burst = Some(burst);
                                let single = format_collapsed_line(
                                    &item,
                                    self.renderer.mode,
                                    |code, text| self.renderer.style(code, text),
                                );
                                (false, single)
                            }
                        };
                        if replace_burst {
                            self.renderer.io.write_out("\x1b[1A\r\x1b[2K");
                            let styled = self.renderer.style("2;33", &line);
                            self.renderer.io.write_out(&styled);
                        } else {
                            self.renderer.io.write_out(&line);
                        }
                        if let Some(burst) = self.read_only_burst.as_mut() {
                            let plain_row = if burst.count() >= 2 {
                                burst.format_summary()
                            } else {
                                format!("  ▸ {}", item.header_summary())
                            };
                            burst.prev_single_row =
                                display_width(plain_row.trim_end_matches('\n')) < term_w;
                        }
                        self.renderer.io.flush();
                    } else {
                        self.read_only_burst = None;
                        if let Some((pid, count)) = next_poll_state {
                            let plain_row = format!("  ▸ {}", item.header_summary());
                            if display_width(&plain_row) < term_w {
                                self.last_proc_poll = Some((pid, count, true));
                            }
                        }
                        if replace_prev_poll {
                            self.renderer.io.write_out("\x1b[1A\r\x1b[2K");
                        }
                        let msg = format_collapsed_line(&item, self.renderer.mode, |code, text| {
                            self.renderer.style(code, text)
                        });
                        self.renderer.io.write_out(&msg);
                        if self.renderer.mode == ResolvedUiMode::Tui
                            && !result.is_error
                            && !diff_lines.is_empty()
                        {
                            let preview = crate::tool_display::format_diff_preview(
                                self.renderer.mode,
                                &diff_lines,
                                |code, text| self.renderer.style(code, text),
                            );
                            self.renderer.io.write_out(&preview);
                        }
                        self.renderer.io.flush();
                    }
                }
            }
            AgentEvent::ContextCompacted {
                stage,
                tokens_before,
                tokens_after,
                summarizer_degraded,
                ..
            } => {
                self.renderer.telemetry.lock().last_prompt_tokens = *tokens_after as u64;
                if self.renderer.mode != ResolvedUiMode::Json {
                    self.reset_collapse_state();
                    self.flush_output_before_block();
                    let line = format_compacted_line(
                        *stage,
                        *tokens_before,
                        *tokens_after,
                        *summarizer_degraded,
                    );
                    let code = if *summarizer_degraded { "33" } else { "2" };
                    self.renderer
                        .io
                        .write_out(&self.renderer.style_tui(code, &line));
                    self.renderer.io.flush();
                }
            }
            AgentEvent::HookExecuted {
                event,
                id,
                status,
                elapsed_ms,
                summary,
                ..
            } => {
                if self.renderer.mode != ResolvedUiMode::Json && status != "allow" {
                    self.reset_collapse_state();
                    self.clear_live_status();
                    let (code, line) = format_hook_executed_line(
                        *event,
                        id,
                        status,
                        *elapsed_ms,
                        summary.as_deref(),
                    );
                    self.renderer
                        .io
                        .write_out(&self.renderer.style_tui(code, &line));
                    self.renderer.io.flush();
                }
            }
            AgentEvent::TurnWithdrawn {
                turn,
                reason,
                withdrawn_chars,
            } => {
                self.current_thinking.clear();
                self.pending_tool_args.clear();
                self.turn_saw_text_delta = false;
                self.assistant_text.truncate(self.turn_text_start);
                self.md = (self.renderer.mode == ResolvedUiMode::Tui)
                    .then(|| MarkdownStreamRenderer::new(self.renderer.color_enabled));
                if self.renderer.mode != ResolvedUiMode::Json {
                    self.reset_collapse_state();
                    self.clear_live_status();
                    if self.in_thinking_inline {
                        self.renderer.io.write_out("\n");
                        self.in_thinking_inline = false;
                    }
                    if self.printed_text {
                        self.renderer.io.write_out("\n");
                        self.printed_text = false;
                    }
                    let clean_reason = sanitize_terminal_text(reason);
                    let chars_note = if *withdrawn_chars > 0 {
                        format!(" ({withdrawn_chars} chars)")
                    } else {
                        String::new()
                    };
                    let line = format!("  [withdrawn turn {turn}: {clean_reason}{chars_note}]\n");
                    self.renderer
                        .io
                        .write_out(&self.renderer.style_tui("33", &line));
                    self.renderer.io.flush();
                } else {
                    self.in_thinking_inline = false;
                    self.printed_text = false;
                }
            }
            AgentEvent::ContextOverflowRetry {
                attempt,
                compaction_level,
                ..
            } => {
                if self.renderer.mode != ResolvedUiMode::Json {
                    self.reset_collapse_state();
                    self.flush_output_before_block();
                    let line = format!(
                        "  [context overflow: retry #{attempt} (level {compaction_level})]\n"
                    );
                    self.renderer
                        .io
                        .write_out(&self.renderer.style_tui("33", &line));
                    self.renderer.io.flush();
                }
            }
            AgentEvent::RunCompleted { result } => {
                let total = self.started.elapsed();
                let incomplete = incomplete_reason(result);
                if let Some(reason) = &incomplete {
                    self.last_error = Some(reason.clone());
                }
                if self.renderer.mode != ResolvedUiMode::Json {
                    self.reset_collapse_state();
                    self.flush_output_before_block();
                    if let Some(reason) = incomplete {
                        self.renderer.render_error(&reason);
                    } else if self.renderer.show_metrics {
                        let summary = format_run_completed_metrics(
                            self.stats.ttft_ms,
                            self.stats.total_ms,
                            total.as_secs_f64(),
                            result,
                        );
                        self.renderer
                            .io
                            .write_out(&self.renderer.style_tui("2", &summary));
                    }
                    self.renderer.io.flush();
                }
            }
            AgentEvent::PromptCacheMiss {
                cause,
                missed_tokens,
                prompt_tokens,
                ..
            } => {
                if self.renderer.mode != ResolvedUiMode::Json {
                    self.reset_collapse_state();
                    self.flush_output_before_block();
                    let line = format!(
                        "  [cache miss: {cause:?} · {missed_tokens}/{prompt_tokens} tokens]\n"
                    );
                    self.renderer
                        .io
                        .write_out(&self.renderer.style_tui("33", &line));
                    self.renderer.io.flush();
                }
            }
            AgentEvent::CompactionThrash { rewrite_turns, .. } => {
                if self.renderer.mode != ResolvedUiMode::Json {
                    self.reset_collapse_state();
                    self.flush_output_before_block();
                    let line =
                        format!("  [warning: compaction thrash across turns {rewrite_turns:?}]\n");
                    self.renderer
                        .io
                        .write_out(&self.renderer.style_tui("33", &line));
                    self.renderer.io.flush();
                }
            }
            AgentEvent::RunFailed { error, .. } => {
                self.reset_collapse_state();
                let err_msg = sanitize_terminal_text(&format!(
                    "{}: {}",
                    format_engine_error_kind(error.kind),
                    error.message
                ));
                self.last_error = Some(err_msg.clone());
                if self.renderer.mode != ResolvedUiMode::Json {
                    self.flush_output_before_block();
                    let line = format!("  [failed | {err_msg}]\n");
                    self.renderer
                        .io
                        .write_err(&self.renderer.style_tui("1;31", &line));
                    self.renderer.io.flush();
                }
            }
            AgentEvent::RunCancelled { .. } => {
                self.last_error = Some("run cancelled".to_string());
                if self.renderer.mode != ResolvedUiMode::Json {
                    self.reset_collapse_state();
                    self.finish_thinking_block();
                    self.clear_live_status();
                    self.flush_markdown();
                    self.renderer.io.write_out("\n  [cancelled]\n");
                    self.renderer.io.flush();
                }
            }
            AgentEvent::RunBudgetExceeded { reason, .. } => {
                self.reset_collapse_state();
                let msg = sanitize_terminal_text(&format!(
                    "budget exceeded: {}",
                    format_budget_reason(*reason)
                ));
                self.last_error = Some(msg.clone());
                if self.renderer.mode != ResolvedUiMode::Json {
                    self.finish_thinking_block();
                    self.clear_live_status();
                    self.flush_markdown();
                    self.renderer
                        .io
                        .write_out_sanitized(&format!("\n  [{msg}]\n"));
                    self.renderer.io.flush();
                }
            }
            _ => {}
        }
    }

    pub fn finish(mut self) -> (String, TurnStats, Option<String>) {
        if self.renderer.mode != ResolvedUiMode::Json {
            self.flush_output_before_block();
            self.renderer.io.flush();
        }
        if let Some(summary) = self.evidence.summary() {
            if self.renderer.mode == ResolvedUiMode::Json {
                self.renderer.io.write_err(&format!("[{summary}]\n"));
            } else {
                self.renderer.render_info(&summary);
            }
        }
        (self.assistant_text, self.stats, self.last_error)
    }
}
