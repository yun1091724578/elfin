//! Per-turn streaming state machine (`TurnRenderer`) extracted from `render.rs`.

use super::core::{LiveSteerFeedback, RendererCore, TurnStats};
use super::format::{
    format_budget_reason, format_compacted_line, format_engine_error_kind,
    format_hook_executed_line, format_run_completed_metrics, format_tool_arg_preview,
    incomplete_reason,
};
use super::{phase, progress, review, telemetry};
use crate::config::ResolvedUiMode;
use crate::fold::{format_collapsed_line, format_pretty_args};
use crate::markdown::{sanitize_terminal_text, MarkdownStreamRenderer};
use crate::ui_text::tr;
use elfin_engine::{AgentEvent, AgentEventEnvelope, AssistantMessageEvent};
use std::time::Instant;

pub struct TurnRenderer<'a> {
    renderer: &'a RendererCore,
    review: review::Review,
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
    thinking_started_at: Option<Instant>,
    in_thinking_inline: bool,
    live_region: crate::editor::LiveRegion,
    pub(in crate::render) progress: progress::Progress,
    printed_text: bool,
    last_text_ended_with_nl: bool,
    emitted_any_block: bool,
    turn_finished: bool,
    turn_saw_text_delta: bool,
    turn_text_start: usize,
    assistant_text: String,
    last_error: Option<String>,
    md: Option<MarkdownStreamRenderer>,
    last_term_w: usize,
    pending_tool_args: std::collections::HashMap<String, (String, String)>,
    phase: phase::ProcessPhase,
}

impl<'a> TurnRenderer<'a> {
    pub(super) fn new(renderer: &'a RendererCore) -> Self {
        let md = (renderer.mode == ResolvedUiMode::Tui)
            .then(|| MarkdownStreamRenderer::new(renderer.color_enabled));
        let now = Instant::now();
        let mut turn = Self {
            renderer,
            review: Default::default(),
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
            thinking_started_at: None,
            in_thinking_inline: false,
            live_region: crate::editor::LiveRegion::new(),
            progress: Default::default(),
            printed_text: false,
            last_text_ended_with_nl: true,
            emitted_any_block: false,
            turn_finished: false,
            turn_saw_text_delta: false,
            turn_text_start: 0,
            assistant_text: String::new(),
            last_error: None,
            md,
            last_term_w: 0,
            pending_tool_args: std::collections::HashMap::new(),
            phase: phase::ProcessPhase::default(),
        };
        turn.repaint_docked_if_tty();
        turn
    }

    pub(crate) fn progress_enabled(&self) -> bool {
        self.renderer.mode != ResolvedUiMode::Json
    }

    pub(crate) fn tick_progress(&mut self) {
        self.paint_progress(Instant::now());
    }

    pub(crate) fn paint_live_input(&mut self) {
        self.paint_live_region(Instant::now(), true);
    }

    fn has_active_docked_composer(&self) -> bool {
        !self.turn_finished && self.renderer.io.live_steer().is_some_and(|s| s.is_active())
    }

    fn repaint_docked_if_tty(&mut self) {
        if self.renderer.mode == ResolvedUiMode::Tui && self.has_active_docked_composer() {
            self.paint_live_region(Instant::now(), true);
        }
    }

    pub(crate) fn on_steer_feedback(&mut self, feedback: LiveSteerFeedback) {
        if self.renderer.mode == ResolvedUiMode::Json {
            return;
        }
        self.commit_process_phase();
        self.clear_live_status();
        match feedback {
            LiveSteerFeedback::Queued(msg) => {
                if let Some(live) = self.renderer.io.live_steer() {
                    live.inc_queued();
                }
                let preview = crate::tool_display::clamp_banner_line(
                    &crate::tool_display::sanitize_line(&msg),
                    72,
                );
                self.renderer
                    .render_info(&format!("steer queued: {preview}"));
                self.emitted_any_block = true;
            }
            LiveSteerFeedback::NotActive => {
                self.renderer.render_info("no active run to steer");
                self.emitted_any_block = true;
            }
            LiveSteerFeedback::Failed(err) => {
                self.renderer.render_error(&format!("steer failed: {err}"));
                self.emitted_any_block = true;
            }
        }
        self.repaint_docked_if_tty();
    }

    fn current_max_cols(&self) -> usize {
        let (term_w_u16, _) = crossterm::terminal::size().unwrap_or((100, 30));
        usize::from(term_w_u16).max(20).saturating_sub(1).max(16)
    }

    /// Collapse any accumulated TUI `ProcessPhase` into one permanent scrollback line, clearing
    /// the bottom `LiveRegion` first so no transient preview lines linger in scrollback.
    fn commit_process_phase(&mut self) -> bool {
        if self.renderer.mode != ResolvedUiMode::Tui || self.phase.is_empty() {
            return false;
        }
        self.clear_live_status();
        let max_cols = self.current_max_cols();
        if let Some(line) = self
            .phase
            .take_committed_summary(max_cols, &|code, text| self.renderer.style(code, text))
        {
            self.renderer.io.write_out(&line);
            if !self.has_active_docked_composer() {
                self.renderer.io.flush();
            }
            self.emitted_any_block = true;
            return true;
        }
        false
    }

    fn current_speed(&self, now: Instant) -> crate::status_line::SpeedSnapshot {
        self.renderer.telemetry.lock().speed(
            now,
            self.progress.waiting_for_model(),
            self.active_response_streaming,
            self.ttft,
            self.first_token_at,
            self.streamed_output_bytes,
        )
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

    pub(in crate::render) fn paint_progress(&mut self, now: Instant) {
        self.paint_live_region(now, false);
    }

    fn paint_live_region(&mut self, now: Instant, immediate: bool) {
        let io = &self.renderer.io;
        if self.turn_finished
            || !self.progress_enabled()
            || self.in_thinking_inline
            || io.prompt_active()
        {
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

        // An empty frame must reach clear_live_status even inside the throttle window.
        if !immediate
            && (self
                .md
                .as_ref()
                .is_some_and(|md| !md.pending_line().is_empty())
                || (!self.printed_text
                    && self.current_thinking_chars > 0
                    && !self.renderer.show_thinking)
                || self.has_active_docked_composer())
            && self.live_region.can_skip_throttled_frame(now)
        {
            return;
        }

        let (term_w_u16, term_h_u16) = crossterm::terminal::size().unwrap_or((100, 30));
        let term_w = usize::from(term_w_u16);
        if term_w < 4 || term_h_u16 < 2 {
            self.clear_live_status();
            return;
        }
        if self.last_term_w != term_w {
            self.last_term_w = term_w;
            if let Some(md) = self.md.as_mut() {
                md.set_max_width(term_w.clamp(40, 160));
            }
        }
        let max_cols = term_w.saturating_sub(1).max(1);

        let pending_line = self
            .md
            .as_ref()
            .map(MarkdownStreamRenderer::pending_line)
            .unwrap_or("");
        let progress_line = (pending_line.is_empty() && !self.printed_text)
            .then(|| self.progress.dashboard(now, self.started, max_cols))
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
        let (steer_snap, truncation) = io
            .live_steer()
            .map(|s| {
                let (snap, state) = s.render_snapshot(max_cols);
                (Some(snap), state)
            })
            .unwrap_or_default();
        let always_show_status = steer_snap.as_ref().is_some_and(|s| s.active);
        let thinking_elapsed_ms = self
            .thinking_started_at
            .map(|started| now.saturating_duration_since(started).as_millis() as u64);

        let phase_row_budget = usize::from(term_h_u16)
            .saturating_sub(2 + if always_show_status { 5 } else { 0 })
            .min(8);
        let phase_lines = if pending_line.is_empty() && !self.printed_text {
            self.phase
                .render_live_lines(phase_row_budget, max_cols, self.renderer.color_enabled)
        } else {
            Vec::new()
        };

        let Some(frame) = telemetry::build_turn_live_frame(telemetry::LiveFrameDraft {
            term_w_u16,
            term_h_u16,
            truncation,
            max_cols,
            phase_lines,
            pending_line,
            printed_text: self.printed_text,
            current_thinking_chars: self.current_thinking_chars,
            thinking_elapsed_ms,
            show_thinking: self.renderer.show_thinking,
            progress_line,
            tail_lines,
            steer: steer_snap,
            always_show_status,
            status_text,
            color_enabled: self.renderer.color_enabled,
        }) else {
            self.clear_live_status();
            self.renderer.io.flush();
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

    fn finish_thinking_block(&mut self) -> bool {
        if self.current_thinking.is_empty() && !self.in_thinking_inline {
            return false;
        }
        let text = std::mem::take(&mut self.current_thinking);
        let total_chars = self.current_thinking_chars;
        self.current_thinking_chars = 0;
        let duration_ms = self
            .thinking_started_at
            .take()
            .map(|started| started.elapsed().as_millis() as u64);
        if self.in_thinking_inline {
            self.clear_live_status();
            self.renderer.io.write_out("\n");
            self.renderer.io.flush();
            self.in_thinking_inline = false;
            self.emitted_any_block = true;
            if !text.is_empty() {
                let _ = self
                    .renderer
                    .folds
                    .push_thinking_with_metrics(text, duration_ms);
            }
            return true;
        }
        if !text.is_empty() {
            let item = self
                .renderer
                .folds
                .push_thinking_with_metrics(text, duration_ms);
            match self.renderer.mode {
                ResolvedUiMode::Json => {}
                ResolvedUiMode::Tui => {
                    // Keep collapsed thinking inside the active `ProcessPhase` so it renders in
                    // `LiveRegion` during work and collapses cleanly with surrounding tool steps
                    // as soon as the model starts replying.
                    let single_line =
                        format_collapsed_line(&item, ResolvedUiMode::Tui, |code, s| {
                            self.renderer.style(code, s)
                        });
                    let live_label = format!("▸ {}", item.header_summary());
                    self.phase.record_thinking(
                        item.id,
                        total_chars,
                        duration_ms,
                        single_line,
                        live_label,
                    );
                    return false;
                }
                ResolvedUiMode::Cli => {
                    self.clear_live_status();
                    let line = format_collapsed_line(&item, self.renderer.mode, |code, s| {
                        self.renderer.style(code, s)
                    });
                    self.renderer.io.write_out(&line);
                    self.renderer.io.flush();
                    self.emitted_any_block = true;
                }
            }
        }
        true
    }

    fn emit_assistant_chunk(&mut self, chunk: &str) {
        if chunk.is_empty() {
            return;
        }
        self.commit_process_phase();
        if !self.printed_text {
            if self.renderer.mode == ResolvedUiMode::Tui && self.emitted_any_block {
                self.renderer.io.write_out("\n");
            }
            let prefix = match self.renderer.mode {
                ResolvedUiMode::Tui => self.renderer.style("1;32", "Elfin › "),
                _ => "assistant> ".to_string(),
            };
            self.renderer.io.write_out(&prefix);
            let stripped = sanitize_terminal_text(chunk);
            let body_no_trailing_nl = chunk.strip_suffix('\n').unwrap_or(chunk);
            if body_no_trailing_nl.contains('\n')
                || crate::markdown::starts_with_block_element(&stripped)
            {
                self.renderer.io.write_out("\n");
            }
            self.printed_text = true;
        }
        self.renderer.io.write_out(chunk);
        self.last_text_ended_with_nl = chunk.ends_with('\n');
        self.renderer.io.flush();
    }

    fn flush_markdown(&mut self) {
        if let Some(md) = self.md.as_mut() {
            let tail = md.finish();
            self.emit_assistant_chunk(&tail);
        }
    }

    /// Process an incoming text delta, clearing the bottom `LiveRegion` ONLY when finalized
    /// scrollback lines (or a newly committed `ProcessPhase` summary) are ready to be emitted so
    /// sub-line streaming tokens never flicker or erase the docked composer / status bar.
    fn emit_text_chunk(&mut self, text: &str) -> bool {
        if self.renderer.mode == ResolvedUiMode::Json {
            return false;
        }
        let flushed_thinking = self.finish_thinking_block();
        let committed_phase = if self.renderer.mode == ResolvedUiMode::Tui
            && !self.printed_text
            && !self.phase.is_empty()
            && !text.trim().is_empty()
        {
            self.commit_process_phase()
        } else {
            false
        };
        let chunk = match self.md.as_mut() {
            Some(md) => md.push(text),
            None => sanitize_terminal_text(text),
        };
        if chunk.is_empty() {
            return flushed_thinking || committed_phase;
        }
        self.clear_live_status();
        self.emit_assistant_chunk(&chunk);
        true
    }

    fn flush_output_before_block(&mut self) {
        self.flush_output_with_spacing(false);
    }

    fn flush_assistant_text_before_tool(&mut self) {
        let flushed_inline_thinking = self.finish_thinking_block();
        let has_pending_md = self
            .md
            .as_ref()
            .is_some_and(|md| !md.pending_line().is_empty());
        if self.printed_text || has_pending_md || flushed_inline_thinking {
            self.clear_live_status();
            self.flush_markdown();
            if self.printed_text {
                if !self.last_text_ended_with_nl {
                    self.renderer.io.write_out("\n");
                }
                if self.renderer.mode == ResolvedUiMode::Tui {
                    self.renderer.io.write_out("\n");
                }
                self.printed_text = false;
                self.last_text_ended_with_nl = true;
                self.emitted_any_block = true;
            }
        }
    }

    fn flush_output_with_spacing(&mut self, trailing_blank_in_tui: bool) {
        self.finish_thinking_block();
        self.commit_process_phase();
        self.clear_live_status();
        self.flush_markdown();
        if self.printed_text {
            if !self.last_text_ended_with_nl {
                self.renderer.io.write_out("\n");
            }
            if trailing_blank_in_tui && self.renderer.mode == ResolvedUiMode::Tui {
                self.renderer.io.write_out("\n");
            }
            self.printed_text = false;
            self.last_text_ended_with_nl = true;
            self.emitted_any_block = true;
        }
    }

    pub fn on_event(&mut self, envelope: &AgentEventEnvelope) {
        if self.renderer.mode == ResolvedUiMode::Json {
            if let Some(line) = self.renderer.format_json_envelope(envelope) {
                self.renderer.io.write_out(&format!("{line}\n"));
                self.renderer.io.flush();
            }
        } else {
            self.progress.observe(&envelope.event, Instant::now());
            if self.renderer.mode == ResolvedUiMode::Tui {
                self.review.observe(&envelope.event);
            }
        }

        if let Some(result) = envelope.terminal_result() {
            self.turn_finished = true;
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
                self.flush_output_before_block();
                self.renderer.render_info(&format!(
                    "{} steer(s) not applied",
                    result.unconsumed_steers.len()
                ));
            }
        }
        match &envelope.event {
            AgentEvent::SteerApplied { messages, .. }
                if self.renderer.mode != ResolvedUiMode::Json =>
            {
                if let Some(live) = self.renderer.io.live_steer() {
                    live.dec_queued(messages.len());
                }
                self.flush_output_with_spacing(true);
                self.renderer
                    .render_info(&format!("{} steer(s) applied", messages.len()));
                self.emitted_any_block = true;
                self.repaint_docked_if_tty();
            }
            AgentEvent::TurnStarted { .. }
            | AgentEvent::ModelEvent {
                event: AssistantMessageEvent::Start { .. },
                ..
            } => {
                if matches!(envelope.event, AgentEvent::TurnStarted { .. })
                    && self.renderer.mode != ResolvedUiMode::Json
                {
                    self.flush_assistant_text_before_tool();
                }
                self.turn_saw_text_delta = false;
                self.turn_text_start = self.assistant_text.len();
                self.response_started_at = Instant::now();
                self.first_token_at = None;
                self.streamed_output_bytes = 0;
                self.active_response_streaming = false;
                self.repaint_docked_if_tty();
            }
            AgentEvent::ModelEvent {
                event: AssistantMessageEvent::ThinkingDelta { delta, .. },
                ..
            } => {
                self.note_delta_received(delta);
                self.stats.thinking_deltas += 1;
                if self.thinking_started_at.is_none() {
                    self.thinking_started_at = Some(Instant::now());
                }
                self.current_thinking.push_str(delta);
                self.current_thinking_chars += delta.chars().count();
                if self.renderer.mode != ResolvedUiMode::Json {
                    if self.renderer.show_thinking {
                        self.commit_process_phase();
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
                let emitted = self.emit_text_chunk(delta);
                if self.renderer.mode == ResolvedUiMode::Tui {
                    let has_composer = self.has_active_docked_composer();
                    let has_pending = self
                        .md
                        .as_ref()
                        .is_some_and(|md| !md.pending_line().is_empty());
                    if emitted && (has_composer || has_pending) {
                        self.paint_live_region(Instant::now(), true);
                    } else if has_composer || has_pending {
                        self.paint_live_region(Instant::now(), false);
                    }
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
                        let _ = self.emit_text_chunk(&fallback);
                        self.repaint_docked_if_tty();
                    }
                }
                self.turn_saw_text_delta = false;
            }
            AgentEvent::ModelEvent {
                event:
                    AssistantMessageEvent::ToolCallEnd {
                        id,
                        name,
                        arguments,
                        ..
                    },
                ..
            } => {
                let term_w =
                    crossterm::terminal::size().map_or(100, |(w, _)| usize::from(w).max(20));
                let preview_cols = term_w.saturating_sub(36).clamp(52, 130);
                let mut args = crate::io::redact_args_for_display(arguments);
                if let Some(stdin) = args.get_mut("stdin") {
                    *stdin = serde_json::Value::String("[redacted]".into());
                }
                let preview = format_tool_arg_preview(name, &args, preview_cols);
                let pretty = format_pretty_args(&args);
                self.pending_tool_args.insert(id.clone(), (preview, pretty));
            }
            AgentEvent::ToolCallStarted { .. } => {
                if self.progress_enabled() {
                    self.flush_assistant_text_before_tool();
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
                // Even a failed command or partially applied edit may have changed paths.
                if matches!(
                    result.tool_name.as_str(),
                    "shell"
                        | "proc_start"
                        | "write_file"
                        | "edit_file"
                        | "delete_file"
                        | "apply_patch"
                ) || (result.tool_name == "proc_poll"
                    && crate::tool_display::background_proc_id(metadata.as_ref())
                        .is_some_and(|(_, running)| !running))
                {
                    self.renderer
                        .workspace_mutated
                        .store(true, std::sync::atomic::Ordering::Release);
                }
                self.evidence.observe(result, metadata.as_ref());
                let edited = self.renderer.mode == ResolvedUiMode::Tui
                    && self.review.record(result, metadata.as_ref());
                self.renderer
                    .telemetry
                    .lock()
                    .apply_bg_metadata(metadata.as_ref());
                self.finish_thinking_block();
                let term_w =
                    crossterm::terminal::size().map_or(100, |(w, _)| usize::from(w).max(20));
                let (raw_args_preview, args_pretty) = self
                    .pending_tool_args
                    .remove(&result.tool_call_id)
                    .unwrap_or_default();
                let (args_preview, outcome_summary, error_preview, is_failed) =
                    telemetry::compose_tool_preview(
                        result,
                        metadata.as_ref(),
                        raw_args_preview,
                        term_w,
                    );
                let running_poll_pid = (result.tool_name == "proc_poll" && !is_failed)
                    .then(|| crate::tool_display::background_proc_id(metadata.as_ref()))
                    .flatten()
                    .and_then(|(pid, running)| running.then_some(pid));
                let diff_lines = crate::tool_display::extract_edit_diff_lines(metadata.as_ref());
                let item = self.renderer.folds.push_tool_call_with_details(
                    &result.tool_name,
                    &result.tool_call_id,
                    &args_preview,
                    args_pretty,
                    is_failed,
                    crate::fold::ToolCallDetails {
                        outcome_summary,
                        error_preview,
                        error_excerpt: (is_failed
                            && crate::fold::allows_error_excerpt(&result.tool_name))
                        .then(|| crate::tool_display::result_text(result)),
                        diff_lines: diff_lines.clone(),
                    },
                );
                match self.renderer.mode {
                    ResolvedUiMode::Json => {}
                    ResolvedUiMode::Tui if is_failed => {
                        // Commit any prior successful phase steps first so chronological order
                        // stays intact, then surface the failed tool permanently in scrollback.
                        self.commit_process_phase();
                        self.clear_live_status();
                        let msg =
                            format_collapsed_line(&item, ResolvedUiMode::Tui, |code, text| {
                                self.renderer.style(code, text)
                            });
                        self.renderer.io.write_out(&msg);
                        self.emitted_any_block = true;
                        if !self.has_active_docked_composer() {
                            self.renderer.io.flush();
                        }
                        self.repaint_docked_if_tty();
                    }
                    ResolvedUiMode::Tui => {
                        let edit_preview = if edited {
                            self.review.latest_edit_snapshot()
                        } else if !diff_lines.is_empty() {
                            Some(review::EditPreview {
                                edit_index: None,
                                paths: args_preview.clone(),
                                label: tr("Edited", "修改").into(),
                                lines: diff_lines,
                            })
                        } else {
                            None
                        };
                        let clean_name = crate::tool_display::sanitize_line(&result.tool_name);
                        let action_label = crate::ui_text::action(&clean_name);
                        let clean_preview = crate::tool_display::sanitize_line(&args_preview);
                        let clean_preview = clean_preview
                            .strip_prefix("path=")
                            .unwrap_or(&clean_preview);
                        let live_label = format!("✓ {action_label}  #{}  {clean_preview}", item.id);
                        let single_line_summary =
                            format_collapsed_line(&item, ResolvedUiMode::Tui, |code, text| {
                                self.renderer.style(code, text)
                            });
                        self.phase.record_tool(phase::PhaseToolRecord {
                            fold_id: item.id,
                            tool_name: &result.tool_name,
                            args_preview: &args_preview,
                            single_line_summary,
                            live_label,
                            edit_preview,
                            running_poll_pid,
                        });
                        self.paint_live_region(Instant::now(), true);
                    }
                    ResolvedUiMode::Cli => {
                        self.clear_live_status();
                        let msg = format_collapsed_line(&item, self.renderer.mode, |code, text| {
                            self.renderer.style(code, text)
                        });
                        self.renderer.io.write_out(&msg);
                        self.emitted_any_block = true;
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
                    self.emitted_any_block = true;
                    self.repaint_docked_if_tty();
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
                    self.commit_process_phase();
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
                    self.emitted_any_block = true;
                    self.repaint_docked_if_tty();
                }
            }
            AgentEvent::TurnWithdrawn {
                turn,
                reason,
                withdrawn_chars,
            } => {
                self.current_thinking.clear();
                self.current_thinking_chars = 0;
                self.thinking_started_at = None;
                self.pending_tool_args.clear();
                self.turn_saw_text_delta = false;
                self.assistant_text.truncate(self.turn_text_start);
                self.md = (self.renderer.mode == ResolvedUiMode::Tui)
                    .then(|| MarkdownStreamRenderer::new(self.renderer.color_enabled));
                if self.renderer.mode != ResolvedUiMode::Json {
                    self.commit_process_phase();
                    self.clear_live_status();
                    if self.in_thinking_inline {
                        self.renderer.io.write_out("\n");
                        self.in_thinking_inline = false;
                    }
                    if self.printed_text {
                        self.renderer.io.write_out("\n");
                        self.printed_text = false;
                        self.last_text_ended_with_nl = true;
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
                    self.emitted_any_block = true;
                    self.repaint_docked_if_tty();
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
                    self.emitted_any_block = true;
                    self.repaint_docked_if_tty();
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
                        if !result.unconsumed_steers.is_empty()
                            && result.status == elfin_ir::RunStatus::Completed
                            && matches!(result.stop_reason, None | Some(elfin_ir::StopReason::Stop))
                        {
                            self.renderer.render_info(&reason);
                        } else {
                            self.renderer.render_error(&reason);
                        }
                    } else if self.renderer.show_metrics {
                        let summary = format_run_completed_metrics(
                            self.stats.ttft_ms,
                            self.stats.total_ms,
                            total.as_secs_f64(),
                            result,
                            self.renderer.mode == ResolvedUiMode::Tui,
                        );
                        if self.renderer.mode == ResolvedUiMode::Tui {
                            *self.renderer.last_metrics.lock() = Some(summary);
                            let secs = total.as_secs();
                            let elapsed = if secs >= 60 {
                                format!("{}m{:02}s", secs / 60, secs % 60)
                            } else {
                                format!("{:.1}s", total.as_secs_f64())
                            };
                            let line = format!(
                                "  {elapsed}  ·  {} {}  ·  /stats\n",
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
            AgentEvent::PromptCacheMiss {
                cause,
                missed_tokens,
                prompt_tokens,
                ..
            } => {
                if self.renderer.mode != ResolvedUiMode::Json {
                    self.flush_output_before_block();
                    let line = format!(
                        "  [cache miss: {cause:?} · {missed_tokens}/{prompt_tokens} tokens]\n"
                    );
                    self.renderer
                        .io
                        .write_out(&self.renderer.style_tui("33", &line));
                    self.renderer.io.flush();
                    self.emitted_any_block = true;
                    self.repaint_docked_if_tty();
                }
            }
            AgentEvent::CompactionThrash { rewrite_turns, .. } => {
                if self.renderer.mode != ResolvedUiMode::Json {
                    self.flush_output_before_block();
                    let line =
                        format!("  [warning: compaction thrash across turns {rewrite_turns:?}]\n");
                    self.renderer
                        .io
                        .write_out(&self.renderer.style_tui("33", &line));
                    self.renderer.io.flush();
                    self.emitted_any_block = true;
                    self.repaint_docked_if_tty();
                }
            }
            AgentEvent::RunFailed { error, .. } => {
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
                    self.finish_thinking_block();
                    self.commit_process_phase();
                    self.clear_live_status();
                    self.flush_markdown();
                    self.renderer.io.write_out("\n  [cancelled]\n");
                    self.renderer.io.flush();
                }
            }
            AgentEvent::RunBudgetExceeded { reason, .. } => {
                let msg = sanitize_terminal_text(&format!(
                    "budget exceeded: {}",
                    format_budget_reason(*reason)
                ));
                self.last_error = Some(msg.clone());
                if self.renderer.mode != ResolvedUiMode::Json {
                    self.finish_thinking_block();
                    self.commit_process_phase();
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
        let summary = if self.renderer.mode == ResolvedUiMode::Tui {
            self.evidence.localized_summary()
        } else {
            self.evidence.summary()
        };
        if self.renderer.mode == ResolvedUiMode::Tui {
            if let Some(line) = self.review.finish(
                summary.clone(),
                !self.turn_finished || self.last_error.is_some(),
            ) {
                self.renderer
                    .io
                    .write_out(&self.renderer.style("36", &line));
                self.renderer.io.flush();
            }
            let mut last = self.renderer.last_review.lock();
            if self.review.should_replace_last_review() {
                *last = self.review;
            } else if last.should_replace_last_review() {
                last.bump_turns_ago();
            }
        }
        if let Some(summary) = summary {
            if self.renderer.mode == ResolvedUiMode::Tui {
                self.renderer
                    .io
                    .write_out(&self.renderer.style("90", &format!("  {summary}\n")));
                self.renderer.io.flush();
            } else if self.renderer.mode == ResolvedUiMode::Json {
                self.renderer.io.write_err(&format!("[{summary}]\n"));
            } else {
                self.renderer.render_info(&summary);
            }
        }
        (self.assistant_text, self.stats, self.last_error)
    }
}
