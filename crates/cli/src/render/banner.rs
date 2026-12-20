use crate::config::ResolvedUiMode;
use crate::io::TerminalIo;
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
use crate::editor::{display_width, sanitize_terminal_text};
use crate::ui_text::tr;

pub(super) fn render_banner(
    io: &dyn TerminalIo,
    mode: ResolvedUiMode,
    state: &HeaderState,
    style: impl Fn(&str, &str) -> String,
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
            let width = crossterm::terminal::size()
                .map(|(w, _)| usize::from(w))
                .unwrap_or(80)
                .saturating_sub(3)
                .clamp(1, 88);
            let clamp = |text: &str| crate::tool_display::clamp_banner_line(text, width);
            let title = format!("Elfin  v{}", env!("CARGO_PKG_VERSION"));
            let rule = "─".repeat(width.saturating_sub(display_width(&title) + 4));
            let brand = style("1;36", &clamp(&format!("◆ {title}")));
            io.write_out(&format!("\n  {brand}  {}\n", style("90", &rule)));
            let field = |label: &str, value: &str| {
                let pad = " ".repeat(10usize.saturating_sub(display_width(label)));
                let key = style("90", &format!("{label}{pad}"));
                io.write_out(&format!("  {key}{value}\n"));
            };
            let available = width.saturating_sub(10).max(1);
            field(
                tr("Model", "模型"),
                &crate::tool_display::clamp_banner_line(&model, available),
            );
            let path = if display_width(&ws) > available {
                let reversed: String = ws.chars().rev().collect();
                crate::tool_display::clamp_banner_line(&reversed, available)
                    .chars()
                    .rev()
                    .collect()
            } else {
                ws
            };
            field(tr("Folder", "目录"), &path);
            let ro = if state.read_only && access != "read-only" {
                " · read-only"
            } else {
                ""
            };
            field(
                tr("Access", "权限"),
                &format!("{access}{ro} · {} {perm}", tr("approval", "审批")),
            );
            let full = state.sandbox_status.enforcement == elfin_ir::SandboxEnforcementLevel::Full;
            if full
                && (display_width(&sandbox_badge) > available || crate::ui_text::chinese())
                && state.sandbox_status.network_isolated
                && state.sandbox_status.gaps.is_empty()
                && state.sandbox_proxy_summary.is_none()
            {
                let scope = state.sandbox_status.mode.badge_label();
                field(
                    tr("Sandbox", "沙箱"),
                    &style(
                        "32",
                        &format!(
                            "{scope} · {}",
                            tr("enforced · net off", "已隔离 · 禁止联网")
                        ),
                    ),
                );
                field(
                    tr("Backend", "后端"),
                    &sanitize_terminal_text(&state.sandbox_status.backend),
                );
            } else {
                field(
                    tr("Policy", "隔离"),
                    &style(if full { "32" } else { "33" }, &sandbox_badge),
                );
            }
            field(
                tr("Tools", "工具"),
                if state.isolated_tools {
                    tr("isolated", "独立进程")
                } else {
                    tr("in-process", "进程内")
                },
            );
            if let Some((path, src)) = &state.ca_cert {
                let ca = format!("{} ({})", sanitize_terminal_text(path), src.label());
                field("Custom CA", &style("33", &ca));
            }
            if state.total_turns > 0 {
                field(
                    "Session",
                    &format!(
                        "{} turns · {} in · {} out · {} cached ({})",
                        state.total_turns,
                        state.total_in,
                        state.total_out,
                        state.total_cache_read,
                        super::format::cache_hit_display(state.total_in, state.total_cache_read)
                    ),
                );
            }
            io.write_out("\n");
            io.flush();
        }
    }
}
