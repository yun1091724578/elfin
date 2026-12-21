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
    color: bool,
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
            let cols = crossterm::terminal::size().map_or(80, |(w, _)| usize::from(w));
            let side = cols >= 112;
            let width = cols.saturating_sub(if side { 57 } else { 3 }).clamp(1, 100);
            let logo = crate::help::startup_logo(color, cols);
            let label_width = if width < 54 { 8 } else { 10 };
            let available = width.saturating_sub(label_width).max(1);
            let mut lines = Vec::new();
            let title = format!("Elfin  v{}", env!("CARGO_PKG_VERSION"));
            lines.push(style(
                "1;36",
                &crate::editor::format_section_rule(Some(&title), width),
            ));
            let mut field = |label: &str, value: &str| {
                let pad = " ".repeat(label_width.saturating_sub(display_width(label)));
                let key = style("1;36", &format!("{label}{pad}"));
                lines.push(format!("{key}{value}"));
            };
            let clamp = |s: &str| crate::editor::clamp_banner_line(s, available);
            field(tr("Model", "模型"), &clamp(&model));
            field(tr("Session", "会话"), &clamp(&session_id));
            let path = if display_width(&ws) > available {
                clamp(&ws.chars().rev().collect::<String>())
                    .chars()
                    .rev()
                    .collect()
            } else {
                ws
            };
            field(tr("Folder", "目录"), &path);
            let tools = if state.isolated_tools {
                tr("isolated", "独立进程")
            } else {
                tr("in-process", "进程内")
            };
            let ro = if state.read_only && access != "read-only" {
                " · read-only"
            } else {
                ""
            };
            let permissions = format!("{access}{ro} · {} {perm}", tr("approval", "审批"));
            let combined = format!("{permissions} · {} {tools}", tr("tools", "工具"));
            if display_width(&combined) <= available {
                field(tr("Access", "权限"), &combined);
            } else {
                field(tr("Access", "权限"), &permissions);
                field(tr("Tools", "工具"), tools);
            }
            let full = state.sandbox_status.enforcement == elfin_ir::SandboxEnforcementLevel::Full;
            if full
                && (display_width(&sandbox_badge) > available || crate::ui_text::chinese())
                && state.sandbox_status.network_isolated
                && state.sandbox_status.gaps.is_empty()
                && state.sandbox_proxy_summary.is_none()
            {
                let policy = format!(
                    "{} · {}",
                    state.sandbox_status.mode.badge_label(),
                    tr("enforced · net off", "已隔离 · 禁止联网")
                );
                field(tr("Sandbox", "沙箱"), &style("32", &policy));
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
            if let Some((path, src)) = &state.ca_cert {
                field(
                    "Custom CA",
                    &style(
                        "33",
                        &format!("{} ({})", sanitize_terminal_text(path), src.label()),
                    ),
                );
            }
            let hit = super::format::cache_hit_display(state.total_in, state.total_cache_read);
            let usage = format!(
                "{} {} · {} {} · {} {} · {} {} ({hit})",
                tr("turns", "轮次"),
                state.total_turns,
                tr("in", "输入"),
                state.total_in,
                tr("out", "输出"),
                state.total_out,
                tr("cached", "缓存"),
                state.total_cache_read
            );
            let usage = if display_width(&usage) > available {
                format!(
                    "{} {}  ↑{}  ↓{}  {} {} ({hit})",
                    tr("turns", "轮次"),
                    state.total_turns,
                    state.total_in,
                    state.total_out,
                    tr("cache", "缓存"),
                    state.total_cache_read
                )
            } else {
                usage
            };
            field("Tokens", &usage);
            if !side && width >= 70 {
                field(
                    tr("Cmds", "命令"),
                    &clamp("/help  /resume  /new  /model  /settings  /permissions  /exit"),
                );
            }
            if side {
                field(
                    tr("Cmds", "命令"),
                    &clamp("/help  /resume  /new  /model  /settings"),
                );
                field("", &clamp("/permissions  /expand  /diff  /stats  /exit"));
                field(
                    tr("Keys", "快捷键"),
                    &clamp(tr(
                        "Ctrl+O expand · Shift+Tab perm · Esc stop",
                        "Ctrl+O 展开 · Shift+Tab 权限 · Esc 停止",
                    )),
                );
            }
            let mut out = String::new();
            if side {
                let plain = crate::help::render_logo(false);
                let mut rows = logo.lines().zip(plain.lines());
                let mut info = lines.iter();
                for _ in 0..lines.len().max(plain.lines().count()) {
                    let (art, raw) = rows.next().unwrap_or_default();
                    let gap = " ".repeat(55usize.saturating_sub(display_width(raw)));
                    let text = info.next().map_or("", String::as_str);
                    out.push_str(&format!("{art}{gap}{text}\n"));
                }
            } else {
                out.push_str(&logo);
                for line in lines {
                    out.push_str(&format!("  {line}\n"));
                }
            }
            io.write_out(&out);
            io.flush();
        }
    }
}
