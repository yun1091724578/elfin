use crate::config::ResolvedUiMode;
#[cfg(test)]
use crate::editor::display_width;
use crate::fold::{
    format_collapsed_line, format_expanded_block, format_pretty_args, FoldItem, FoldStore,
};
use crate::io::TerminalIo;
use crate::markdown::{sanitize_terminal_text, MarkdownStreamRenderer};
use crate::ui_text::tr;
use elfin_engine::{AgentEvent, AgentEventEnvelope, AssistantMessageEvent, CompactionStage};
use std::sync::Arc;
use std::time::Instant;

mod header;
mod progress;
pub use crate::help::render_logo;

pub(crate) fn incomplete_reason(result: &elfin_ir::RunResult) -> Option<String> {
    use elfin_ir::StopReason;
    match result.stop_reason {
        Some(StopReason::Stop) | None if result.unconsumed_steers.is_empty() => None,
        Some(StopReason::Stop) | None => Some("incomplete: pending user input".into()),
        Some(reason) => Some(format!("incomplete answer ({reason:?})")),
    }
}

fn cache_hit_display(input_tokens: u64, cache_read_tokens: u64) -> String {
    let prompt = input_tokens.saturating_add(cache_read_tokens);
    if prompt == 0 {
        "n/a".into()
    } else {
        format!("{:.1}%", cache_read_tokens as f64 / prompt as f64 * 100.0)
    }
}

pub use header::HeaderState;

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
    last_metrics: corin::core::sync::Mutex<Option<String>>,
    access_gate: Option<Arc<crate::access::AccessGate>>,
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
            last_metrics: Default::default(),
            access_gate: None,
        }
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

    pub(crate) fn reset_session_display(&self) {
        self.folds.clear();
        *self.last_metrics.lock() = None;
    }

    pub(crate) fn render_stats(&self, state: &HeaderState) {
        if self.mode == ResolvedUiMode::Json {
            return;
        }
        let id = sanitize_terminal_text(&state.session_id);
        let ws = sanitize_terminal_text(state.workspace.as_deref().unwrap_or("none"));
        self.io.write_out(&format!(
            "  session {id}\n  {ws}\n  {} turns · {} in · {} out · {} cached\n",
            state.total_turns, state.total_in, state.total_out, state.total_cache_read
        ));
        if let Some(metrics) = self.last_metrics.lock().clone() {
            self.io.write_out(&metrics);
        }
        self.io.flush();
    }

    pub fn render_banner(&self, state: &HeaderState) {
        header::render_banner(self.io.as_ref(), self.mode, state, |code, text| {
            self.style(code, text)
        });
    }

    pub fn prompt_prefix(&self, _session_id: &str) -> String {
        match self.mode {
            ResolvedUiMode::Json => String::new(),
            ResolvedUiMode::Cli => "you> ".to_string(),
            ResolvedUiMode::Tui => self.style("1;36", "  › "),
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
        TurnRenderer {
            renderer: self,
            started: Instant::now(),
            ttft: None,
            stats: TurnStats::default(),
            evidence: Default::default(),
            current_thinking: String::new(),
            current_thinking_chars: 0,
            last_thinking_status_at: None,
            in_thinking_inline: false,
            live_status_active: false,
            progress: Default::default(),
            printed_text: false,
            turn_saw_text_delta: false,
            turn_text_start: 0,
            assistant_text: String::new(),
            last_error: None,
            md,
            pending_tool_args: std::collections::HashMap::new(),
        }
    }
}

fn truncate_chars_clean(s: &str, max_chars: usize) -> String {
    let clean = sanitize_terminal_text(s);
    let single_line = clean.replace(['\r', '\n'], " ");
    let trimmed = single_line.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let head: String = trimmed.chars().take(max_chars.saturating_sub(3)).collect();
        format!("{head}...")
    }
}

fn format_tool_arg_preview(args: &serde_json::Value) -> String {
    let Some(obj) = args.as_object() else {
        return truncate_chars_clean(&args.to_string(), 80);
    };
    for key in ["path", "command", "query", "url", "glob", "pattern"] {
        if let Some(val) = obj.get(key).and_then(|v| v.as_str()) {
            return format!("{key}={}", truncate_chars_clean(val, 72));
        }
    }
    if obj.is_empty() {
        String::new()
    } else {
        truncate_chars_clean(&args.to_string(), 80)
    }
}

pub struct TurnRenderer<'a> {
    renderer: &'a Renderer,
    started: Instant,
    ttft: Option<std::time::Duration>,
    stats: TurnStats,
    pub(crate) evidence: crate::evidence::RunEvidence,
    current_thinking: String,
    current_thinking_chars: usize,
    last_thinking_status_at: Option<Instant>,
    in_thinking_inline: bool,
    live_status_active: bool,
    progress: progress::Progress,
    printed_text: bool,
    turn_saw_text_delta: bool,
    turn_text_start: usize,
    assistant_text: String,
    last_error: Option<String>,
    md: Option<MarkdownStreamRenderer>,
    pending_tool_args: std::collections::HashMap<String, (String, String)>,
}

impl<'a> TurnRenderer<'a> {
    pub(crate) fn progress_enabled(&self) -> bool {
        self.renderer.mode != ResolvedUiMode::Json
    }

    pub(crate) fn tick_progress(&mut self) {
        self.paint_progress(Instant::now());
    }

    fn paint_progress(&mut self, now: Instant) {
        let io = &self.renderer.io;
        if !self.progress_enabled()
            || self.printed_text
            || self.in_thinking_inline
            || io.prompt_active()
        {
            return;
        }
        let plain = self.renderer.mode != ResolvedUiMode::Tui;
        let Some(line) = self.progress.line(now, plain) else {
            return;
        };
        if plain {
            io.write_err(&format!("[progress] {line}\n"));
            self.progress.last_print = Some(now);
        } else {
            let cols = crossterm::terminal::size().map_or(100, |(cols, _)| usize::from(cols));
            let line = crate::tool_display::clamp_banner_line(
                &format!("  … {line}   {}", tr("Esc stop", "Esc 停止")),
                cols.saturating_sub(1),
            );
            let styled = self.renderer.style("36", &line);
            io.write_out(&format!("\r\x1b[2K{styled}"));
            self.live_status_active = true;
        }
        io.flush();
    }

    fn clear_live_status(&mut self) {
        if self.live_status_active {
            self.renderer.io.write_out("\r\x1b[2K");
            self.live_status_active = false;
        }
    }

    fn finish_thinking_block(&mut self) {
        if self.current_thinking.is_empty() && !self.in_thinking_inline {
            return;
        }
        self.clear_live_status();
        let text = std::mem::take(&mut self.current_thinking);
        self.current_thinking_chars = 0;
        self.last_thinking_status_at = None;
        if self.in_thinking_inline {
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
        if !self.printed_text {
            let prefix = match self.renderer.mode {
                ResolvedUiMode::Tui => self.renderer.style("1;32", "  Elfin › "),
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
        if !matches!(envelope.event, AgentEvent::RunStarted { .. }) {
            return serde_json::to_string(envelope).ok();
        }
        let mut val = serde_json::to_value(envelope).ok()?;
        if let Some(ev) = val
            .get_mut("event")
            .and_then(serde_json::Value::as_object_mut)
        {
            let report = self.renderer.sandbox_status.lock().clone();
            if let Some(status) = report.as_ref() {
                if let Ok(status_val) = serde_json::to_value(status) {
                    ev.insert("sandbox_status".to_string(), status_val);
                }
            }
            if let Some(summary) = self.renderer.sandbox_proxy_summary.as_deref().filter(|_| {
                report
                    .as_ref()
                    .is_some_and(|s| s.mode != elfin_ir::SandboxModeKind::Off)
            }) {
                ev.insert(
                    "sandbox_proxy_summary".to_string(),
                    serde_json::Value::String(summary.to_string()),
                );
            }
        }
        serde_json::to_string(&val).ok()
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
                self.renderer
                    .render_info(&format!("{} steer(s) applied", messages.len()));
            }
            AgentEvent::TurnStarted { .. }
            | AgentEvent::ModelEvent {
                event: AssistantMessageEvent::Start { .. },
                ..
            } => {
                if self.renderer.mode == ResolvedUiMode::Tui
                    && matches!(envelope.event, AgentEvent::TurnStarted { .. })
                {
                    self.tick_progress();
                }
                self.turn_saw_text_delta = false;
                self.turn_text_start = self.assistant_text.len();
            }
            AgentEvent::ModelEvent {
                event: AssistantMessageEvent::ThinkingDelta { delta, .. },
                ..
            } => {
                if self.ttft.is_none() {
                    self.ttft = Some(self.started.elapsed());
                }
                self.stats.thinking_deltas += 1;
                self.current_thinking.push_str(delta);
                self.current_thinking_chars += delta.chars().count();
                if self.renderer.mode != ResolvedUiMode::Json {
                    if self.renderer.show_thinking {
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
                        let now = Instant::now();
                        if self.last_thinking_status_at.is_none_or(|t| {
                            now.duration_since(t) >= std::time::Duration::from_millis(60)
                        }) {
                            let chars = self.current_thinking_chars;
                            let status = self.renderer.style(
                                "2;3",
                                &format!(
                                    "  … {} · {chars}   {}",
                                    tr("thinking", "思考中"),
                                    tr("Esc stop", "Esc 停止")
                                ),
                            );
                            self.renderer.io.write_out(&format!("\r\x1b[2K{status}"));
                            self.renderer.io.flush();
                            self.live_status_active = true;
                            self.last_thinking_status_at = Some(now);
                        }
                    }
                }
            }
            AgentEvent::ModelEvent {
                event: AssistantMessageEvent::TextDelta { delta, .. },
                ..
            } => {
                if self.ttft.is_none() {
                    self.ttft = Some(self.started.elapsed());
                }
                self.stats.text_deltas += 1;
                self.turn_saw_text_delta = true;
                self.assistant_text.push_str(delta);
                self.emit_text_chunk(delta);
            }
            AgentEvent::ModelEvent {
                event: AssistantMessageEvent::Done { message, .. },
                ..
            } => {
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
                        self.tick_progress();
                    }
                }
            }
            // Only counts and arrival times are used by the progress indicator.
            AgentEvent::ToolCallOutputDelta { .. } => {}
            AgentEvent::ToolCallFinished {
                result, metadata, ..
            } => {
                self.evidence.observe(result, metadata.as_ref());
                self.finish_thinking_block();
                self.clear_live_status();
                let (args_preview, args_pretty) = self
                    .pending_tool_args
                    .remove(&result.tool_call_id)
                    .unwrap_or_default();
                let outcome_summary =
                    crate::tool_display::summarize_tool_metadata(metadata.as_ref());
                // Keep command context on start, then show process state instead of raw poll options.
                let args_preview = match (result.tool_name.as_str(), outcome_summary.as_deref()) {
                    ("proc_start", Some(state)) if !args_preview.is_empty() => {
                        format!("{state} · {args_preview}")
                    }
                    ("proc_start" | "proc_poll" | "proc_kill", Some(state)) => state.to_owned(),
                    _ => args_preview,
                };
                let diff_lines = crate::tool_display::extract_edit_diff_lines(metadata.as_ref());
                let item = self.renderer.folds.push_tool_call_with_details(
                    &result.tool_name,
                    &result.tool_call_id,
                    &args_preview,
                    args_pretty,
                    result.is_error,
                    crate::fold::ToolCallDetails {
                        outcome_summary,
                        diff_lines: diff_lines.clone(),
                    },
                );
                if self.renderer.mode != ResolvedUiMode::Json {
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
            AgentEvent::ContextCompacted {
                stage,
                tokens_before,
                tokens_after,
                summarizer_degraded,
                ..
            } => {
                if self.renderer.mode != ResolvedUiMode::Json {
                    self.flush_output_before_block();
                    let stage_label = match stage {
                        CompactionStage::MicroPrune => "micro_prune",
                        CompactionStage::HardCompact => "hard_compact",
                        CompactionStage::OverflowShrink => "overflow_shrink",
                        CompactionStage::None => "none",
                    };
                    let degraded_tag = if *summarizer_degraded {
                        " (degraded digest fallback)"
                    } else {
                        ""
                    };
                    let line = format!(
                        "  [context compacted: {stage_label}, {tokens_before} -> {tokens_after} tok{degraded_tag}]\n"
                    );
                    let code = if *summarizer_degraded { "33" } else { "2" };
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
                    self.flush_output_before_block();
                    if let Some(reason) = incomplete {
                        self.renderer.render_error(&reason);
                    } else if self.renderer.show_metrics {
                        let tps = if total.as_secs_f64() > 0.0 {
                            result.usage.output as f64 / total.as_secs_f64()
                        } else {
                            0.0
                        };
                        let cache_hit =
                            cache_hit_display(result.usage.input, result.usage.cache_read);
                        let cost_part = result
                            .usage
                            .cost
                            .filter(|c| c.total.is_finite() && c.total > 0.0)
                            .map(|c| format!(" cost=${:.4}", c.total))
                            .unwrap_or_default();
                        let summary = format!(
                            "  [ok | ttft={}ms total={}ms tps={:.1} tok/s | turns={} | in={} out={} cache_read={} cache_hit={}{cost_part}]\n",
                            self.stats.ttft_ms,
                            self.stats.total_ms,
                            tps,
                            result.turns,
                            result.usage.input,
                            result.usage.output,
                            result.usage.cache_read,
                            cache_hit
                        );
                        if self.renderer.mode == ResolvedUiMode::Tui {
                            let details = format!(
                                "  ttft={}ms  total={}ms\n  turns={}  {:.1} tok/s\n  in={}  out={}\n  cache_read={}  cache_hit={}{cost_part}\n",
                                self.stats.ttft_ms, self.stats.total_ms, result.turns, tps,
                                result.usage.input, result.usage.output, result.usage.cache_read, cache_hit
                            );
                            *self.renderer.last_metrics.lock() = Some(details);
                            let line = format!(
                                "  {:.1}s  ·  {} {}  ·  /stats{cost_part}\n",
                                total.as_secs_f64(),
                                result.tool_calls,
                                tr(
                                    if result.tool_calls == 1 {
                                        "tool call"
                                    } else {
                                        "tool calls"
                                    },
                                    "次工具调用"
                                )
                            );
                            self.renderer
                                .io
                                .write_out(&self.renderer.style("90", &line));
                        } else {
                            self.renderer.io.write_out(&summary);
                        }
                    }
                    self.renderer.io.flush();
                }
            }
            AgentEvent::RunFailed { error, .. } => {
                let err_msg =
                    sanitize_terminal_text(&format!("{:?}: {}", error.kind, error.message));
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
                    self.finish_thinking_block();
                    self.clear_live_status();
                    self.flush_markdown();
                    self.renderer.io.write_out("\n  [cancelled]\n");
                    self.renderer.io.flush();
                }
            }
            AgentEvent::RunBudgetExceeded { reason, .. } => {
                let msg = sanitize_terminal_text(&format!("budget exceeded: {reason:?}"));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_width_counts_cjk_wide_chars_as_two_columns() {
        assert_eq!(display_width("hello"), 5);
        assert_eq!(display_width("E:\\code\\新架构\\elfin"), 20);
    }

    #[test]
    fn cache_hit_display_distinguishes_unknown_and_zero_hits() {
        assert_eq!(cache_hit_display(0, 0), "n/a");
        assert_eq!(cache_hit_display(1, 0), "0.0%");
        assert_eq!(cache_hit_display(34_505, 160_384), "82.3%");
    }

    use std::sync::Mutex;

    #[derive(Default)]
    struct CaptureIo(Mutex<String>);
    impl TerminalIo for CaptureIo {
        fn is_tty(&self) -> bool {
            false
        }
        fn write_out(&self, text: &str) {
            self.0.lock().expect("lock").push_str(text);
        }
        fn write_err(&self, _text: &str) {}
        fn flush(&self) {}
        fn read_line(
            &self,
            _cancel: corin::core::CancelToken,
        ) -> corin::core::BoxFuture<Result<Option<String>, String>> {
            Box::pin(async { Ok(None) })
        }
    }

    #[test]
    fn cancelled_turn_keeps_usage_and_does_not_echo_queued_input() {
        let mut result: elfin_ir::RunResult = serde_json::from_value(serde_json::json!({
            "session_id":"s", "run_id":"r", "status":"cancelled",
            "turns":2, "tool_calls":1, "usage":{"input":10,"output":4,"cache_read":7}
        }))
        .unwrap();
        result
            .unconsumed_steers
            .push(vec![elfin_ir::UserContent::text("private")]);
        let io = Arc::new(CaptureIo::default());
        let renderer = Renderer::new(io.clone(), ResolvedUiMode::Cli, false, false, false);
        let mut turn = renderer.start_turn();
        turn.on_event(&AgentEventEnvelope {
            v: 1,
            seq: 1,
            ts_ms: 1,
            session_id: "s".into(),
            run_id: "r".into(),
            event: AgentEvent::RunCancelled {
                result,
                partial: None,
            },
        });
        let (_, stats, err) = turn.finish();
        assert!(err.is_some());
        assert_eq!(
            (
                stats.turns,
                stats.input_tokens,
                stats.output_tokens,
                stats.cache_read_tokens
            ),
            (2, 10, 4, 7)
        );
        assert!(!io.0.lock().unwrap().contains("private"));
    }

    #[test]
    fn queued_input_prevents_a_clean_cli_completion() {
        let mut result: elfin_ir::RunResult = serde_json::from_value(serde_json::json!({
            "session_id":"s", "run_id":"r", "status":"completed", "stop_reason":"stop",
            "turns":1, "tool_calls":0, "usage":{}
        }))
        .unwrap();
        assert!(incomplete_reason(&result).is_none());
        result
            .unconsumed_steers
            .push(vec![elfin_ir::UserContent::text("pending")]);
        assert!(incomplete_reason(&result).is_some());
    }
}
