//! Startup header state and CLI/TUI banner rendering helpers.

use super::format::cache_hit_display;
use crate::config::ResolvedUiMode;
use crate::editor::display_width;
use crate::help::render_logo;
use crate::io::TerminalIo;
use crate::markdown::sanitize_terminal_text;

#[derive(Debug, Clone)]
pub struct HeaderState {
    pub model: String,
    pub session_id: String,
    pub mode: ResolvedUiMode,
    pub workspace: Option<String>,
    pub isolated_tools: bool,
    pub read_only: bool,
    pub permission_mode: Option<elfin_ir::PermissionMode>,
    pub sandbox_status: elfin_ir::SandboxStatusReport,
    pub sandbox_proxy_summary: Option<String>,
    pub ca_cert: Option<(String, elfin_provider::CaCertSource)>,
    pub total_turns: u32,
    pub total_in: u64,
    pub total_out: u64,
    pub total_cache_read: u64,
}

fn apply_style(color_enabled: bool, code: &str, text: &str) -> String {
    if color_enabled {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

pub(super) fn write_banner(
    io: &dyn TerminalIo,
    mode: ResolvedUiMode,
    color_enabled: bool,
    state: &HeaderState,
) {
    if mode == ResolvedUiMode::Json {
        return;
    }
    let model = sanitize_terminal_text(&state.model);
    let session_id = sanitize_terminal_text(&state.session_id);
    let ws = sanitize_terminal_text(state.workspace.as_deref().unwrap_or("none"));
    let perm = state.permission_mode.map_or("unknown", |mode| mode.label());
    let access = elfin_ir::AccessProfile::from_posture(
        state.read_only,
        state.sandbox_status.mode,
        state.permission_mode.unwrap_or_default(),
    )
    .label();
    let sandbox_badge = sanitize_terminal_text(&crate::sandbox::format_sandbox_badge(
        &state.sandbox_status,
        state.sandbox_proxy_summary.as_deref(),
    ));
    match mode {
        ResolvedUiMode::Json => {}
        ResolvedUiMode::Cli => {
            let iso = if state.isolated_tools {
                " | tools=isolated"
            } else {
                ""
            };
            let ro = if state.read_only { " | read-only" } else { "" };
            io.write_out(&format!(
                "elfin cli | model={model} | session={session_id} | access={access} | perm={perm} | {sandbox_badge} | workspace={ws}{iso}{ro}\n"
            ));
            if let Some((path, src)) = &state.ca_cert {
                let clean_ca = sanitize_terminal_text(path);
                io.write_out(&format!(
                    "  [tls] custom CA: {clean_ca} (source: {})\n",
                    src.label()
                ));
            }
            io.write_out(
                "Commands: /help | /resume | /new | /model | /settings | /permissions | /expand | /web | /fork | /compact | /clear | /exit\n\n",
            );
            io.flush();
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
                "model: {model}  |  session: {session_id}  |  access: {access}  |  perm: {perm}  |  tools: {tools_tag} ({ws}){ro_tag}"
            );
            let hit = cache_hit_display(state.total_in, state.total_cache_read);
            let line2 = format!(
                "tokens: in={} out={} cache={} (hit {})  |  turns={}",
                state.total_in, state.total_out, state.total_cache_read, hit, state.total_turns
            );
            let line3 =
                "cmds: /help  /resume  /new  /model  /settings  /permissions  /expand  /exit  (Ctrl+O: expand, Shift+Tab: perm, Esc: stop)";
            let max_inner = crossterm::terminal::size()
                .map(|(w, _)| usize::from(w).saturating_sub(4).max(16))
                .unwrap_or(usize::MAX);
            let line1 = crate::tool_display::clamp_banner_line(&line1, max_inner);
            let sandbox_line = crate::tool_display::clamp_banner_line(&sandbox_badge, max_inner);
            let line2 = crate::tool_display::clamp_banner_line(&line2, max_inner);
            let line3 = crate::tool_display::clamp_banner_line(line3, max_inner);
            let ca_line = state.ca_cert.as_ref().map(|(path, src)| {
                let clean_ca = sanitize_terminal_text(path);
                crate::tool_display::clamp_banner_line(
                    &format!("custom CA: {clean_ca} (source: {})", src.label()),
                    max_inner,
                )
            });
            let width = display_width(&line1)
                .max(display_width(&sandbox_line))
                .max(display_width(&line2))
                .max(display_width(&line3))
                .max(ca_line.as_deref().map(display_width).unwrap_or(0))
                .max(display_width(title))
                + 2;
            let top_fill = width.saturating_sub(display_width(title));
            let top = format!("╭─{}{}╮\n", title, "─".repeat(top_fill));
            let bot = format!("╰{}╯\n", "─".repeat(width + 1));
            let pad = |s: &str| {
                let len = display_width(s);
                format!("│ {s}{}│\n", " ".repeat(width.saturating_sub(len)))
            };
            let sandbox_color = match state.sandbox_status.enforcement {
                elfin_ir::SandboxEnforcementLevel::Full => "32",
                elfin_ir::SandboxEnforcementLevel::Partial
                | elfin_ir::SandboxEnforcementLevel::Unconfined => "33",
            };
            io.write_out(&render_logo(color_enabled));
            io.write_out("\n");
            io.write_out(&apply_style(color_enabled, "1;36", &top));
            io.write_out(&pad(&line1));
            io.write_out(&apply_style(
                color_enabled,
                sandbox_color,
                &pad(&sandbox_line),
            ));
            if let Some(ca) = &ca_line {
                io.write_out(&apply_style(color_enabled, "33", &pad(ca)));
            }
            io.write_out(&apply_style(color_enabled, "2", &pad(&line2)));
            io.write_out(&apply_style(color_enabled, "2", &pad(&line3)));
            io.write_out(&apply_style(color_enabled, "1;36", &bot));
            io.write_out("\n");
            io.flush();
        }
    }
}
