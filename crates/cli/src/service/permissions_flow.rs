//! Interactive `/permissions` 4-tier access selector, per-project access persistence, and
//! rule/audit inspection extracted from `slash_flow.rs`.

use super::core::{CliService, PermissionMode};
use super::slash_flow::InteractiveState;
use crate::render::{HeaderState, Renderer};
use crate::settings::{update_settings_sync, CliSettings, SettingsPatch};
use crate::ui_text::tr;
use corin::core::run_blocking_io;
use corin::core::CancelToken;
use std::path::Path;

#[derive(Debug, Clone, Copy)]
enum PermissionAction {
    SetAccess(elfin_ir::AccessProfile),
    SetMode(PermissionMode),
    SaveProjectAccess,
    ShowRules,
    ClearSession,
}

impl CliService {
    pub(super) async fn handle_permissions_slash_command(
        &self,
        target: Option<String>,
        state: &mut InteractiveState,
    ) {
        let current_profile = elfin_ir::AccessProfile::from_posture(
            state.header.read_only,
            state.header.sandbox_status.mode,
            state.header.permission_mode.unwrap_or_default(),
        );
        let action = match target {
            Some(raw) => {
                let lower = raw.trim().to_ascii_lowercase();
                match lower.as_str() {
                    "rules" | "list" | "status" => Some(PermissionAction::ShowRules),
                    "clear" | "reset" => Some(PermissionAction::ClearSession),
                    "save" | "remember" => Some(PermissionAction::SaveProjectAccess),
                    _ => match elfin_ir::AccessProfile::parse_cli(&raw) {
                        Some(profile) => Some(PermissionAction::SetAccess(profile)),
                        None => match PermissionMode::parse_cli(&raw) {
                            Some(m) => Some(PermissionAction::SetMode(m)),
                            None => {
                                state.renderer.render_error(&format!(
                                    "unknown /permissions action `{raw}` (use: read-only | standard | full | full-bypass | save | auto | accept-edits | bypass | rules | clear)"
                                ));
                                None
                            }
                        },
                    },
                }
            }
            None => {
                let tui = state.renderer.mode() == crate::config::ResolvedUiMode::Tui;
                let mut items: Vec<String> = elfin_ir::AccessProfile::ALL
                    .into_iter()
                    .map(|p| {
                        let mark = if p == current_profile { " ●" } else { " ○" };
                        if !tui {
                            return format!("{mark} {} — {}", p.display_title(), p.description());
                        }
                        use elfin_ir::AccessProfile::*;
                        let scope = match p {
                            ReadOnly => tr("Sandbox, no edits or shell", "沙箱只读，禁写及 Shell"),
                            Standard => tr("Sandbox, auto review", "工作区沙箱，智能审批"),
                            FullAccess => tr("No sandbox, auto review", "关闭沙箱，保留智能审批"),
                            FullAccessBypass => {
                                tr("No sandbox or normal review", "关闭沙箱，跳过常规审批")
                            }
                        };
                        format!("{mark} {:<12} {scope}", p.label())
                    })
                    .collect();
                if tui {
                    items.push(tr("Save access for project", "记住此项目的访问选择").to_string());
                    items.push(tr("Inspect rules and audit", "查看规则和审计状态").to_string());
                    items.push(tr("Clear session rules", "清除本次会话规则").to_string());
                } else {
                    items.push("记住此项目的访问选择 (/permissions save)".to_string());
                    items.push(
                        "Inspect active rules & audit status (/permissions rules)".to_string(),
                    );
                    items.push("Clear current session rules (/permissions clear)".to_string());
                }
                let tier_len = elfin_ir::AccessProfile::ALL.len();
                match self
                    .io
                    .select_menu(
                        if tui {
                            tr("Permissions & Access   ● current   Shift+Tab cycles perm", "访问权限   ● 当前档位   Shift+Tab 切换")
                        } else {
                            "Permissions & Access (↑/↓ + Enter, Esc to cancel; Shift+Tab cycles perm)"
                        },
                        &items,
                        self.lifecycle_cancel.clone(),
                    )
                    .await
                {
                    Ok(Some(idx)) if idx < tier_len => Some(PermissionAction::SetAccess(
                        elfin_ir::AccessProfile::ALL[idx],
                    )),
                    Ok(Some(idx)) if idx == tier_len => Some(PermissionAction::SaveProjectAccess),
                    Ok(Some(idx)) if idx == tier_len + 1 => Some(PermissionAction::ShowRules),
                    Ok(Some(idx)) if idx == tier_len + 2 => Some(PermissionAction::ClearSession),
                    Ok(_) => None,
                    Err(e) => {
                        state
                            .renderer
                            .render_error(&format!("permission picker error: {e}"));
                        None
                    }
                }
            }
        };
        match action {
            Some(PermissionAction::SetAccess(next_profile)) => {
                if let Some(ctrl) = self.access_controller.as_ref() {
                    match ctrl.set_profile(next_profile).await {
                        Ok(snap) => {
                            let badge = snap.sandbox_status.summary_badge();
                            state.header.permission_mode = Some(snap.permission_mode);
                            state.header.sandbox_status = snap.sandbox_status;
                            state.header.read_only = snap.read_only;
                            state.renderer.render_info(&format!(
                                "access -> {} | {} | perm={} (run `/permissions save` to remember for this project)",
                                snap.profile.display_title(),
                                badge,
                                snap.permission_mode.label()
                            ));
                        }
                        Err(err) => state
                            .renderer
                            .render_error(&format!("failed switching access tier: {err}")),
                    }
                } else {
                    state
                        .renderer
                        .render_error("access switching requires a host access controller");
                }
            }
            Some(PermissionAction::SaveProjectAccess) => {
                self.save_current_project_access(state).await;
            }
            Some(PermissionAction::SetMode(next_mode)) => {
                match self.set_permission_mode(next_mode).await {
                    Ok(applied) => {
                        state.header.permission_mode = Some(applied);
                        if let Some(ctrl) = self.access_controller.as_ref() {
                            let snap = ctrl.snapshot();
                            state.header.sandbox_status = snap.sandbox_status;
                        }
                        state.renderer.render_info(&format!(
                            "permission mode -> {} ({})",
                            applied.label(),
                            applied.description()
                        ));
                    }
                    Err(err) => {
                        state
                            .renderer
                            .render_error(&format!("failed switching permission mode: {err}"));
                    }
                }
            }
            Some(PermissionAction::ShowRules) => {
                self.render_permission_rules_and_audit(
                    &state.renderer,
                    state.header.permission_mode,
                    &state.session_id,
                )
                .await;
            }
            Some(PermissionAction::ClearSession) => {
                match self.clear_session_permission_rules(&state.session_id).await {
                    Ok(true) => state.renderer.render_info(&format!(
                        "cleared session permission rules for `{}`",
                        state.session_id
                    )),
                    Ok(false) => state.renderer.render_info(&format!(
                        "no active session permission rules for `{}`",
                        state.session_id
                    )),
                    Err(err) => state
                        .renderer
                        .render_error(&format!("failed clearing session rules: {err}")),
                }
            }
            None => {}
        }
    }

    pub(super) async fn save_permission_mode(
        &self,
        mode: elfin_ir::PermissionMode,
        active: &mut CliSettings,
        header: &mut HeaderState,
    ) -> Result<String, String> {
        let save = self.config.settings_path.as_deref().map(|p| {
            (
                Path::new(p).to_owned(),
                CliSettings {
                    permission_mode: Some(mode),
                    ..Default::default()
                },
            )
        });
        if let Some(ctrl) = &self.access_controller {
            ctrl.change_mode(Some(mode), save).await?;
        } else {
            // Standalone CLI plugins do not have a host access controller.
            let old = self
                .current_permission_mode()
                .await
                .map_err(|e| e.to_string())?
                .ok_or("permission@1 service is not mounted")?;
            self.set_permission_mode(mode).await?;
            if let Some((path, _)) = save {
                let saved = run_blocking_io(CancelToken::new(), move |_| {
                    update_settings_sync(&path, |disk| {
                        disk.apply_patch(&SettingsPatch::SetPermissionMode(mode))
                    })
                })
                .await
                .map_err(|e| e.to_string())
                .and_then(|s| s);
                if let Err(err) = saved {
                    self.set_permission_mode(old)
                        .await
                        .map_err(|e| format!("{err}; permission rollback failed: {e}"))?;
                    return Err(err);
                }
            }
        }
        header.permission_mode = Some(mode);
        active.permission_mode = Some(mode);
        Ok(self
            .config
            .settings_path
            .clone()
            .unwrap_or_else(|| "in-memory".into()))
    }

    async fn save_current_project_access(&self, state: &mut InteractiveState) {
        let Some(ws_label) = state.header.workspace.as_deref() else {
            state
                .renderer
                .render_error("no workspace mounted; cannot save project access settings");
            return;
        };
        let Some(settings_path) = self.config.settings_path.as_deref() else {
            state
                .renderer
                .render_error("settings.json path unavailable; cannot persist project access");
            return;
        };
        let Some(ctrl) = &self.access_controller else {
            return state
                .renderer
                .render_error("saving project access requires a host access controller");
        };
        match ctrl
            .save_project(ws_label.into(), settings_path.into())
            .await
        {
            Ok((canon, profile, updated)) => {
                state.active_settings.projects = updated.projects;
                state.renderer.render_info(&format!(
                    "saved project access `{}` for `{canon}` -> `{settings_path}`",
                    profile.label()
                ));
            }
            Err(err) => state.renderer.render_error(&err),
        }
    }

    async fn render_permission_rules_and_audit(
        &self,
        renderer: &Renderer,
        active_mode: Option<PermissionMode>,
        current_session_id: &str,
    ) {
        let mode_label = active_mode
            .map(PermissionMode::label)
            .unwrap_or("unmounted");
        let mut lines = vec![format!("Permission mode: {mode_label}")];
        match self.permission_audit_status().await {
            Ok(audit) => {
                if audit.enabled {
                    let path = audit.path.as_deref().unwrap_or("<unknown>");
                    let mut status = format!(
                        "Audit log: {path} (written={}, dropped={}, write_errors={})",
                        audit.written, audit.dropped, audit.write_errors
                    );
                    if audit.dropped > 0 || audit.write_errors > 0 {
                        status.push_str(" [WARNING: audit events lost]");
                    }
                    lines.push(status);
                } else {
                    lines.push("Audit log: disabled".to_string());
                }
            }
            Err(err) => {
                lines.push(format!("Audit log: unavailable ({err})"));
            }
        }
        match self.list_permission_rules().await {
            Ok(rules) => {
                if rules.is_empty() {
                    lines.push("Active rules: none".to_string());
                } else {
                    lines.push(format!("Active rules ({}):", rules.len()));
                    for r in &rules {
                        let mut parts = vec![format!(
                            "  - [{:?} {:?}] {} tool={}",
                            r.effect, r.scope, r.id, r.tool_pattern
                        )];
                        if let Some(prefix) = r.command_prefix.as_deref() {
                            parts.push(format!("prefix=`{prefix}`"));
                        }
                        if let Some(glob) = r.path_glob.as_deref() {
                            parts.push(format!("path=`{glob}`"));
                        }
                        if let Some(src) = r.source_pattern.as_deref() {
                            parts.push(format!("source=`{src}`"));
                        }
                        if let Some(dom) = r.domain_glob.as_deref() {
                            parts.push(format!("domain=`{dom}`"));
                        }
                        if let Some(sid) = r.session_id.as_deref() {
                            let tag = if sid == current_session_id {
                                format!("session={sid} (current)")
                            } else {
                                format!("session={sid}")
                            };
                            parts.push(tag);
                        }
                        lines.push(parts.join(" "));
                    }
                }
            }
            Err(err) => {
                renderer.render_error(&format!("failed listing permission rules: {err}"));
                return;
            }
        }
        renderer.render_info(&lines.join("\n"));
    }
}
