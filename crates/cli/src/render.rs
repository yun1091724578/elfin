use crate::config::ResolvedUiMode;
use crate::editor::display_width;
use crate::io::TerminalIo;
use crate::markdown::{sanitize_terminal_text, MarkdownStreamRenderer};
use elfin_engine::{AgentEvent, AgentEventEnvelope, AssistantMessageEvent, CompactionStage};
use std::sync::Arc;
use std::time::Instant;

const ELFIN_LOGO_ROWS: &[(&str, &str)] = &[
    ("   ⣰⣚⣛⡳⢦⣄     ⣠⢞⠳⣄", "   BBBBBB     BBBB"),
    ("   ⢿ ⠈⠑⠢⡈⠓⢦⡀ ⣰⢇⠈⡆⢹⡄", "   B BBBBBBB BBBBBB"),
    ("   ⠸⣯⡑⠒⠤⣈⠢⡑⠳⣴⠣⡌⠆⢱⢸⡇", "   BBBBBBBGBBBBBBBB"),
    (
        "    ⡿⡏⠉⠒⠮⣑⠜⠮⣜⣆⠘⡞⠉⢧⡇     ⣀⣀⣀⣀⣀⣀ ⠠⣴⡆  ⢀⡴⠒⢶⡆",
        "    BBBBBBGGGBBBBBB     TTTTTT TTT  TTTTT",
    ),
    (
        "   ⢀⡏⣏⠑⠒⠢⢬⣃ ⠈⠞⣧⡇ ⢸⡇     ⠈⣿⡏⠉⠉⢻  ⣿⡇  ⣾⠁  ⢾⠆",
        "   BBBBBBBG GBBB BB     TTTTTT  TT  TT  TT",
    ),
    (
        "    ⢧⢋⠑⠒⠒⠤⢌⣣⡀ ⢻⣽ ⣿⠁⣠⠆⣀   ⣿⣇⣀⣀⡄  ⣿⡇ ⣤⣿⣤⣤⢀⣤⡄⢀⣠⣤⣠⡴⣦⣄",
        "    BBBBBBBGG BB BBBBB   TTTTT  TT TTTTTTTTTTTTTT",
    ),
    (
        "    ⣀⣽⣿⠯⠥⣶⣦⣌⡙⢄⠸⣿⣰⢧⣮⠖⠉⠁   ⣿⡏⠉⠙⠇  ⣿⡇  ⣿   ⣿⡇  ⣿⠁ ⢸⣿",
        "    BBBBBBBBGGGBBBBBBB   TTTTT  TT  T   TT  TT TT",
    ),
    (
        "  ⢀⣞⣝⣉⣉⣉⣑⣲⣤⣉⣻⣮⣦⣿⣿⡾       ⣿⡇  ⢠⡆ ⣿⡇  ⣿   ⣿⡇  ⣿  ⢸⣿",
        "  BBBBBBBBBBBBGBBB       TT  TT TT  T   TT  T  TT",
    ),
    (
        "  ⣾⣭⠤⠤⢒⡖⠉ ⣀⡤⢤⣽⡿⣣⠟       ⠛⠛⠛⠛⠛⠛⠁⠐⠛⠛ ⠚⠛⠛⠂⠐⠛⠛⠂⠚⠛⠓ ⠚⠛⠃",
        "  BBBBBBB BBBBBBB       TTTTTTTTTT TTTTTTTTTTT TTT",
    ),
    (" ⢀⣿⡤⠒⢋⡥⠋⡩⢋⡥⡪⣫⣿⠚⠁", " BBBBBBBBBBBBBBB"),
    ("⠴⠿⠳⣄⠔⠋⣠⠊⡠⢋⡴⣻⡵⠃", "BBBBBBBBBBBBBB"),
    ("   ⠉⠲⣼⣡⡴⠞⠉ ⠈", "   BBBBBBB B"),
];

fn cache_hit_pct(input_tokens: u64, cache_read_tokens: u64) -> f64 {
    let total_prompt = input_tokens.saturating_add(cache_read_tokens);
    if total_prompt == 0 {
        0.0
    } else {
        (cache_read_tokens as f64 / total_prompt as f64) * 100.0
    }
}

pub fn render_logo(color_enabled: bool) -> String {
    let mut out = String::new();
    for &(row, mask) in ELFIN_LOGO_ROWS {
        out.push_str("  ");
        if !color_enabled {
            out.push_str(row);
            out.push('\n');
            continue;
        }
        let mut active: Option<&'static str> = None;
        for (ch, tag) in row.chars().zip(mask.chars()) {
            let next = match tag {
                'B' => Some("36"),
                'G' => Some("33"),
                'T' => Some("1"),
                _ => None,
            };
            if next != active {
                if active.is_some() {
                    out.push_str("\x1b[0m");
                }
                if let Some(code) = next {
                    out.push_str("\x1b[");
                    out.push_str(code);
                    out.push('m');
                }
                active = next;
            }
            out.push(ch);
        }
        if active.is_some() {
            out.push_str("\x1b[0m");
        }
        out.push('\n');
    }
    out
}

#[derive(Debug, Clone)]
pub struct HeaderState {
    pub model: String,
    pub session_id: String,
    pub mode: ResolvedUiMode,
    pub workspace: Option<String>,
    pub isolated_tools: bool,
    pub read_only: bool,
    pub total_turns: u32,
    pub total_in: u64,
    pub total_out: u64,
    pub total_cache_read: u64,
}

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
        }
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

    pub fn render_banner(&self, state: &HeaderState) {
        let model = sanitize_terminal_text(&state.model);
        let session_id = sanitize_terminal_text(&state.session_id);
        let ws = sanitize_terminal_text(state.workspace.as_deref().unwrap_or("none"));
        match self.mode {
            ResolvedUiMode::Json => {}
            ResolvedUiMode::Cli => {
                let iso = if state.isolated_tools {
                    " | tools=isolated"
                } else {
                    ""
                };
                let ro = if state.read_only { " | read-only" } else { "" };
                self.io.write_out(&format!(
                    "elfin cli | model={model} | session={session_id} | workspace={ws}{iso}{ro}\n"
                ));
                self.io.write_out(
                    "Commands: /help | /settings | /model <id> | /thinking | /mode <tui|cli|auto> | /clear | /sessions | /fork <id> | /delete <id> | /reset | /exit\n\n",
                );
                self.io.flush();
            }
            ResolvedUiMode::Tui => {
                let tools_tag = if state.isolated_tools {
                    "isolated"
                } else {
                    "in-process"
                };
                let ro_tag = if state.read_only {
                    "  |  read-only"
                } else {
                    ""
                };
                let title = " elfin ";
                let line1 = format!(
                    "model: {model}  |  session: {session_id}  |  tools: {} ({ws}){ro_tag}",
                    tools_tag
                );
                let hit = cache_hit_pct(state.total_in, state.total_cache_read);
                let line2 = format!(
                    "tokens: in={} out={} cache={} (hit {:.1}%)  |  turns={}",
                    state.total_in, state.total_out, state.total_cache_read, hit, state.total_turns
                );
                let line3 =
                    "cmds: /help  /settings  /model <id>  /clear  /exit  (Esc/Ctrl+C: stop)";
                let width = display_width(&line1)
                    .max(display_width(&line2))
                    .max(display_width(line3))
                    .max(display_width(title))
                    + 2;
                let top_fill = width.saturating_sub(display_width(title));
                let top = format!("╭─{}{}╮\n", title, "─".repeat(top_fill));
                let bot = format!("╰{}╯\n", "─".repeat(width + 1));
                let pad = |s: &str| {
                    let len = display_width(s);
                    format!("│ {s}{}│\n", " ".repeat(width.saturating_sub(len)))
                };
                self.io.write_out(&render_logo(self.color_enabled));
                self.io.write_out("\n");
                self.io.write_out(&self.style("1;36", &top));
                self.io.write_out(&pad(&line1));
                self.io.write_out(&self.style("2", &pad(&line2)));
                self.io.write_out(&self.style("2", &pad(line3)));
                self.io.write_out(&self.style("1;36", &bot));
                self.io.write_out("\n");
                self.io.flush();
            }
        }
    }

    pub fn prompt_prefix(&self, session_id: &str) -> String {
        match self.mode {
            ResolvedUiMode::Json => String::new(),
            ResolvedUiMode::Cli => "you> ".to_string(),
            ResolvedUiMode::Tui => {
                let prefix = self.style("1;36", "elfin");
                let sess = self.style("2", &format!("[{session_id}]"));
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
            in_thinking: false,
            printed_text: false,
            turn_saw_text_delta: false,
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
    for key in ["path", "command", "query", "glob", "pattern"] {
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

fn format_tool_error_preview(result: &elfin_ir::ToolResultMessage) -> String {
    for part in &result.content {
        if let elfin_ir::UserContent::Text { text } = part {
            let line = text.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
            if !line.is_empty() {
                return truncate_chars_clean(line, 120);
            }
        }
    }
    String::new()
}

pub struct TurnRenderer<'a> {
    renderer: &'a Renderer,
    started: Instant,
    ttft: Option<std::time::Duration>,
    stats: TurnStats,
    in_thinking: bool,
    printed_text: bool,
    turn_saw_text_delta: bool,
    assistant_text: String,
    last_error: Option<String>,
    md: Option<MarkdownStreamRenderer>,
    pending_tool_args: std::collections::HashMap<String, String>,
}

impl<'a> TurnRenderer<'a> {
    fn emit_assistant_chunk(&mut self, chunk: &str) {
        if chunk.is_empty() {
            return;
        }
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

    pub fn on_event(&mut self, envelope: &AgentEventEnvelope) {
        if self.renderer.mode == ResolvedUiMode::Json {
            if let Ok(line) = serde_json::to_string(envelope) {
                self.renderer.io.write_out(&format!("{line}\n"));
                self.renderer.io.flush();
            }
        }

        match &envelope.event {
            AgentEvent::ModelEvent {
                event: AssistantMessageEvent::Start { .. },
                ..
            } => {
                self.turn_saw_text_delta = false;
            }
            AgentEvent::ModelEvent {
                event: AssistantMessageEvent::ThinkingDelta { delta, .. },
                ..
            } => {
                if self.ttft.is_none() {
                    self.ttft = Some(self.started.elapsed());
                }
                self.stats.thinking_deltas += 1;
                if self.renderer.mode != ResolvedUiMode::Json && self.renderer.show_thinking {
                    if !self.in_thinking {
                        let hdr = match self.renderer.mode {
                            ResolvedUiMode::Tui => self.renderer.style("2;3", "\n[thinking] "),
                            _ => "\n[thinking] ".to_string(),
                        };
                        self.renderer.io.write_out(&hdr);
                        self.in_thinking = true;
                    }
                    let clean_delta = sanitize_terminal_text(delta);
                    let chunk = match self.renderer.mode {
                        ResolvedUiMode::Tui => self.renderer.style("2;3", &clean_delta),
                        _ => clean_delta,
                    };
                    self.renderer.io.write_out(&chunk);
                    self.renderer.io.flush();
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
                if self.renderer.mode != ResolvedUiMode::Json {
                    if self.in_thinking {
                        self.renderer.io.write_out("\n");
                        self.in_thinking = false;
                    }
                    if let Some(md) = self.md.as_mut() {
                        let chunk = md.push(delta);
                        self.emit_assistant_chunk(&chunk);
                    } else {
                        let clean = sanitize_terminal_text(delta);
                        self.emit_assistant_chunk(&clean);
                    }
                }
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
                        if self.renderer.mode != ResolvedUiMode::Json {
                            if self.in_thinking {
                                self.renderer.io.write_out("\n");
                                self.in_thinking = false;
                            }
                            if let Some(md) = self.md.as_mut() {
                                let chunk = md.push(&fallback);
                                self.emit_assistant_chunk(&chunk);
                            } else {
                                let clean = sanitize_terminal_text(&fallback);
                                self.emit_assistant_chunk(&clean);
                            }
                        }
                    }
                }
                self.turn_saw_text_delta = false;
            }
            AgentEvent::ModelEvent {
                event: AssistantMessageEvent::ToolCallEnd { id, arguments, .. },
                ..
            } => {
                let preview = format_tool_arg_preview(arguments);
                if !preview.is_empty() {
                    self.pending_tool_args.insert(id.clone(), preview);
                }
            }
            AgentEvent::ToolCallStarted {
                name, tool_call_id, ..
            } => {
                if self.renderer.mode != ResolvedUiMode::Json {
                    self.flush_markdown();
                    if self.printed_text || self.in_thinking {
                        self.renderer.io.write_out("\n");
                        self.in_thinking = false;
                        self.printed_text = false;
                    }
                    let clean_name = sanitize_terminal_text(name);
                    let clean_id = sanitize_terminal_text(tool_call_id);
                    let suffix = self
                        .pending_tool_args
                        .remove(tool_call_id)
                        .map(|p| format!(" {p}"))
                        .unwrap_or_default();
                    let msg = match self.renderer.mode {
                        ResolvedUiMode::Tui => self.renderer.style(
                            "33",
                            &format!("  ┌ tool: {clean_name} ({clean_id}){suffix}\n"),
                        ),
                        _ => format!("  [tool start] {clean_name} ({clean_id}){suffix}\n"),
                    };
                    self.renderer.io.write_out(&msg);
                    self.renderer.io.flush();
                }
            }
            AgentEvent::ToolCallOutputDelta { name, delta, .. } => {
                if self.renderer.mode != ResolvedUiMode::Json {
                    let clean_name = sanitize_terminal_text(name);
                    let clean = sanitize_terminal_text(delta);
                    self.renderer
                        .io
                        .write_out(&format!("  [{clean_name}] {clean}"));
                    self.renderer.io.flush();
                }
            }
            AgentEvent::ToolCallFinished { result, .. } => {
                if self.renderer.mode != ResolvedUiMode::Json {
                    let status = if result.is_error { "err" } else { "ok" };
                    let clean_name = sanitize_terminal_text(&result.tool_name);
                    let clean_id = sanitize_terminal_text(&result.tool_call_id);
                    let err_suffix = if result.is_error {
                        let preview = format_tool_error_preview(result);
                        if preview.is_empty() {
                            String::new()
                        } else {
                            format!(": {preview}")
                        }
                    } else {
                        String::new()
                    };
                    let msg = match self.renderer.mode {
                        ResolvedUiMode::Tui => {
                            let code = if result.is_error { "31" } else { "32" };
                            self.renderer.style(
                                code,
                                &format!(
                                    "  └ tool {status}: {clean_name} ({clean_id}){err_suffix}\n"
                                ),
                            )
                        }
                        _ => format!("  [tool {status}] {clean_name} ({clean_id}){err_suffix}\n"),
                    };
                    self.renderer.io.write_out(&msg);
                    self.renderer.io.flush();
                }
            }
            AgentEvent::ContextCompacted {
                stage,
                tokens_before,
                tokens_after,
                ..
            } => {
                if self.renderer.mode != ResolvedUiMode::Json {
                    self.flush_markdown();
                    if self.printed_text || self.in_thinking {
                        self.renderer.io.write_out("\n");
                        self.in_thinking = false;
                        self.printed_text = false;
                    }
                    let stage_label = match stage {
                        CompactionStage::MicroPrune => "micro_prune",
                        CompactionStage::HardCompact => "hard_compact",
                        CompactionStage::OverflowShrink => "overflow_shrink",
                        CompactionStage::None => "none",
                    };
                    let line = format!(
                        "  [context compacted: {stage_label}, {tokens_before} -> {tokens_after} tok]\n"
                    );
                    let out = match self.renderer.mode {
                        ResolvedUiMode::Tui => self.renderer.style("2", &line),
                        _ => line,
                    };
                    self.renderer.io.write_out(&out);
                    self.renderer.io.flush();
                }
            }
            AgentEvent::ContextOverflowRetry {
                attempt,
                compaction_level,
                ..
            } => {
                if self.renderer.mode != ResolvedUiMode::Json {
                    self.flush_markdown();
                    if self.printed_text || self.in_thinking {
                        self.renderer.io.write_out("\n");
                        self.in_thinking = false;
                        self.printed_text = false;
                    }
                    let line = format!(
                        "  [context overflow: retry #{attempt} (level {compaction_level})]\n"
                    );
                    let out = match self.renderer.mode {
                        ResolvedUiMode::Tui => self.renderer.style("33", &line),
                        _ => line,
                    };
                    self.renderer.io.write_out(&out);
                    self.renderer.io.flush();
                }
            }
            AgentEvent::RunCompleted { result } => {
                let total = self.started.elapsed();
                self.stats.ttft_ms = self.ttft.map(|d| d.as_millis() as u64).unwrap_or(0);
                self.stats.total_ms = total.as_millis() as u64;
                self.stats.turns = result.turns;
                self.stats.input_tokens = result.usage.input;
                self.stats.output_tokens = result.usage.output;
                self.stats.cache_read_tokens = result.usage.cache_read;

                if self.renderer.mode != ResolvedUiMode::Json {
                    self.flush_markdown();
                    if self.printed_text || self.in_thinking {
                        self.renderer.io.write_out("\n");
                    }
                    if self.renderer.show_metrics {
                        let tps = if total.as_secs_f64() > 0.0 {
                            result.usage.output as f64 / total.as_secs_f64()
                        } else {
                            0.0
                        };
                        let cache_hit = cache_hit_pct(result.usage.input, result.usage.cache_read);
                        let summary = format!(
                            "  [ok | ttft={}ms total={}ms tps={:.1} tok/s | turns={} | in={} out={} cache_read={} cache_hit={:.1}%]\n",
                            self.stats.ttft_ms,
                            self.stats.total_ms,
                            tps,
                            result.turns,
                            result.usage.input,
                            result.usage.output,
                            result.usage.cache_read,
                            cache_hit
                        );
                        let line = match self.renderer.mode {
                            ResolvedUiMode::Tui => self.renderer.style("2", &summary),
                            _ => summary,
                        };
                        self.renderer.io.write_out(&line);
                    }
                    self.renderer.io.flush();
                }
            }
            AgentEvent::RunFailed { error, .. } => {
                let err_msg =
                    sanitize_terminal_text(&format!("{:?}: {}", error.kind, error.message));
                self.last_error = Some(err_msg.clone());
                if self.renderer.mode != ResolvedUiMode::Json {
                    self.flush_markdown();
                    if self.printed_text || self.in_thinking {
                        self.renderer.io.write_out("\n");
                    }
                    let line = format!("  [failed | {err_msg}]\n");
                    let out = match self.renderer.mode {
                        ResolvedUiMode::Tui => self.renderer.style("1;31", &line),
                        _ => line,
                    };
                    self.renderer.io.write_err(&out);
                    self.renderer.io.flush();
                }
            }
            AgentEvent::RunCancelled { .. } => {
                self.last_error = Some("run cancelled".to_string());
                if self.renderer.mode != ResolvedUiMode::Json {
                    self.flush_markdown();
                    self.renderer.io.write_out("\n  [cancelled]\n");
                    self.renderer.io.flush();
                }
            }
            AgentEvent::RunBudgetExceeded { reason, .. } => {
                let msg = format!("budget exceeded: {reason:?}");
                self.last_error = Some(msg.clone());
                if self.renderer.mode != ResolvedUiMode::Json {
                    self.flush_markdown();
                    self.renderer.io.write_out(&format!("\n  [{msg}]\n"));
                    self.renderer.io.flush();
                }
            }
            _ => {}
        }
    }

    pub fn finish(mut self) -> (String, TurnStats, Option<String>) {
        if self.renderer.mode != ResolvedUiMode::Json {
            self.flush_markdown();
            if self.printed_text || self.in_thinking {
                self.renderer.io.write_out("\n");
                self.renderer.io.flush();
                self.in_thinking = false;
                self.printed_text = false;
            }
        }
        (self.assistant_text, self.stats, self.last_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strip_ansi(s: &str) -> String {
        let mut out = String::new();
        let mut chars = s.chars();
        while let Some(c) = chars.next() {
            if c == '\x1b' {
                for esc in chars.by_ref() {
                    if esc == 'm' {
                        break;
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    #[test]
    fn elfin_logo_rows_align_and_render_cleanly() {
        for &(row, mask) in ELFIN_LOGO_ROWS {
            assert_eq!(row.chars().count(), mask.chars().count());
        }
        let plain = render_logo(false);
        assert!(!plain.contains("\x1b["));
        assert_eq!(plain.lines().count(), 12);

        let colored = render_logo(true);
        assert!(colored.contains("\x1b[36m"));
        assert!(colored.contains("\x1b[33m"));
        assert!(colored.contains("\x1b[1m"));
        assert!(colored.contains("\x1b[0m"));
        assert_eq!(strip_ansi(&colored), plain);
    }

    #[test]
    fn display_width_counts_cjk_wide_chars_as_two_columns() {
        assert_eq!(display_width("hello"), 5);
        assert_eq!(display_width("E:\\code\\新架构\\elfin"), 20);
    }

    #[test]
    fn cache_hit_pct_handles_zero_and_typical_prompt_cache_totals() {
        assert_eq!(cache_hit_pct(0, 0), 0.0);
        let pct = cache_hit_pct(34_505, 160_384);
        assert!((pct - 82.295).abs() < 0.05, "unexpected pct: {pct}");
    }

    #[test]
    fn context_compaction_and_overflow_events_render_subtly_in_cli_and_json() {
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
                _cancel: cordis::core::CancelToken,
            ) -> cordis::core::BoxFuture<Result<Option<String>, String>> {
                Box::pin(async { Ok(None) })
            }
        }

        let compacted_env = AgentEventEnvelope {
            v: 1,
            seq: 1,
            ts_ms: 100,
            session_id: "s".to_string(),
            run_id: "r".to_string(),
            event: AgentEvent::ContextCompacted {
                turn: 2,
                stage: CompactionStage::HardCompact,
                cut_at: Some(4),
                tokens_before: 4200,
                tokens_after: 1100,
                compaction_level: 0,
            },
        };
        let overflow_env = AgentEventEnvelope {
            v: 1,
            seq: 2,
            ts_ms: 101,
            session_id: "s".to_string(),
            run_id: "r".to_string(),
            event: AgentEvent::ContextOverflowRetry {
                turn: 2,
                attempt: 1,
                compaction_level: 1,
            },
        };

        let io = Arc::new(CaptureIo::default());
        let renderer = Renderer::new(io.clone(), ResolvedUiMode::Cli, false, false, false);
        let mut tr = renderer.start_turn();
        tr.on_event(&compacted_env);
        tr.on_event(&overflow_env);
        let out = io.0.lock().expect("lock").clone();
        assert!(out.contains("[context compacted: hard_compact, 4200 -> 1100 tok]"));
        assert!(out.contains("[context overflow: retry #1 (level 1)]"));

        let json_io = Arc::new(CaptureIo::default());
        let json_renderer =
            Renderer::new(json_io.clone(), ResolvedUiMode::Json, false, false, false);
        let mut jtr = json_renderer.start_turn();
        jtr.on_event(&compacted_env);
        let jout = json_io.0.lock().expect("lock").clone();
        assert!(jout.contains("\"context_compacted\""));
    }

    #[test]
    fn turn_renderer_falls_back_to_done_message_when_no_text_delta_emitted() {
        struct CaptureIo(std::sync::Mutex<String>);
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
                _cancel: cordis::core::CancelToken,
            ) -> cordis::core::BoxFuture<Result<Option<String>, String>> {
                Box::pin(async { Ok(None) })
            }
        }

        let make_done = |txt: &str| {
            let mut msg = elfin_ir::AssistantMessage::empty_for(
                &elfin_ir::Model::openai_completions("m", "http://mock.local/v1"),
            );
            msg.content.push(elfin_ir::ContentBlock::Text {
                text: txt.to_string(),
                phase: None,
                item_id: None,
                is_refusal: false,
            });
            AgentEventEnvelope {
                v: 1,
                seq: 1,
                ts_ms: 100,
                session_id: "s".to_string(),
                run_id: "r".to_string(),
                event: AgentEvent::ModelEvent {
                    turn: 1,
                    event: AssistantMessageEvent::Done {
                        reason: elfin_ir::StopReason::Stop,
                        message: msg,
                    },
                },
            }
        };

        let io = Arc::new(CaptureIo(std::sync::Mutex::new(String::new())));
        let renderer = Renderer::new(io.clone(), ResolvedUiMode::Cli, false, false, false);
        let mut tr = renderer.start_turn();
        tr.on_event(&make_done("final answer without delta"));
        let (text, _, _) = tr.finish();
        assert_eq!(text, "final answer without delta");
        let out = io.0.lock().expect("lock").clone();
        assert!(
            out.contains("assistant> final answer without delta"),
            "{out}"
        );

        // When TextDelta was already emitted, Done must NOT duplicate it.
        let io2 = Arc::new(CaptureIo(std::sync::Mutex::new(String::new())));
        let renderer2 = Renderer::new(io2.clone(), ResolvedUiMode::Cli, false, false, false);
        let mut tr2 = renderer2.start_turn();
        tr2.on_event(&AgentEventEnvelope {
            v: 1,
            seq: 1,
            ts_ms: 100,
            session_id: "s".to_string(),
            run_id: "r".to_string(),
            event: AgentEvent::ModelEvent {
                turn: 1,
                event: AssistantMessageEvent::TextDelta {
                    content_index: 0,
                    delta: "streamed".to_string(),
                },
            },
        });
        tr2.on_event(&make_done("streamed"));
        let (text2, _, _) = tr2.finish();
        assert_eq!(text2, "streamed");
    }

    #[test]
    fn turn_renderer_includes_tool_arg_and_error_previews() {
        struct CaptureIo(std::sync::Mutex<String>);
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
                _cancel: cordis::core::CancelToken,
            ) -> cordis::core::BoxFuture<Result<Option<String>, String>> {
                Box::pin(async { Ok(None) })
            }
        }

        let io = Arc::new(CaptureIo(std::sync::Mutex::new(String::new())));
        let renderer = Renderer::new(io.clone(), ResolvedUiMode::Cli, false, false, false);
        let mut tr = renderer.start_turn();
        tr.on_event(&AgentEventEnvelope {
            v: 1,
            seq: 1,
            ts_ms: 100,
            session_id: "s".to_string(),
            run_id: "r".to_string(),
            event: AgentEvent::ModelEvent {
                turn: 1,
                event: AssistantMessageEvent::ToolCallEnd {
                    content_index: 0,
                    id: "tc1".to_string(),
                    name: "read_file".to_string(),
                    arguments: serde_json::json!({ "path": "src/main.rs" }),
                    raw_arguments: r#"{"path":"src/main.rs"}"#.to_string(),
                    parse_error: None,
                },
            },
        });
        tr.on_event(&AgentEventEnvelope {
            v: 1,
            seq: 2,
            ts_ms: 100,
            session_id: "s".to_string(),
            run_id: "r".to_string(),
            event: AgentEvent::ToolCallStarted {
                turn: 1,
                tool_call_id: "tc1".to_string(),
                name: "read_file".to_string(),
            },
        });
        tr.on_event(&AgentEventEnvelope {
            v: 1,
            seq: 2,
            ts_ms: 101,
            session_id: "s".to_string(),
            run_id: "r".to_string(),
            event: AgentEvent::ToolCallFinished {
                turn: 1,
                result: elfin_ir::ToolResultMessage {
                    tool_call_id: "tc1".to_string(),
                    tool_name: "read_file".to_string(),
                    content: vec![elfin_ir::UserContent::text("not found inside workspace")],
                    is_error: true,
                    timestamp: 101,
                },
            },
        });
        let out = io.0.lock().expect("lock").clone();
        assert!(
            out.contains("[tool start] read_file (tc1) path=src/main.rs"),
            "{out}"
        );
        assert!(
            out.contains("[tool err] read_file (tc1): not found inside workspace"),
            "{out}"
        );
    }
}
