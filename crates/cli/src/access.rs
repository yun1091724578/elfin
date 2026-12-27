//! Host-owned live access controller unifying 4-tier [`AccessProfile`] transitions, OS sandbox
//! attachment/detachment, workspace path boundaries, runtime directory grants, and single-use
//! sandbox escalation permits without restarting the Elfin process.

#[cfg(test)]
mod tests;

#[test]
fn startup_mode_precedence_is_cli_project_global_then_interactive_default() {
    use crate::{apply_settings_to_args, CliArgs, CliSettings, ProjectAccessSettings};
    let startup = |args| {
        resolve_startup_access(args, Some("ws"), true, true)
            .unwrap()
            .0
            .permission_mode
    };
    assert_eq!(
        startup(CliArgs::default()),
        PermissionMode::BypassPermissions
    );
    let mut settings = CliSettings {
        permission_mode: Some(PermissionMode::AcceptEdits),
        ..Default::default()
    };
    let mut args = CliArgs::default();
    apply_settings_to_args(&mut args, &settings).unwrap();
    assert!(args.permission_mode_from_settings && !args.permission_mode_explicit);
    assert_eq!(startup(args.clone()), PermissionMode::AcceptEdits);
    settings.set_project_access(
        "ws",
        ProjectAccessSettings {
            access_profile: Some(AccessProfile::Standard),
            ..Default::default()
        },
    );
    let mut explicit = args.clone();
    explicit.permission_mode = PermissionMode::BypassPermissions;
    explicit.permission_mode_explicit = true;
    apply_settings_to_args(&mut explicit, &settings).unwrap();
    apply_saved_project_access(&mut args, "ws", true, &settings);
    apply_saved_project_access(&mut explicit, "ws", true, &settings);
    assert_eq!(startup(args), PermissionMode::Auto);
    assert_eq!(startup(explicit), PermissionMode::BypassPermissions);
}

use corin::core::sync::Mutex as SyncMutex;
use corin::core::{run_blocking_io, BoxFuture, CancelToken, Ctx, Disposable, Fiber};
use elfin_contracts::PermissionContractClient;
use elfin_ir::{AccessProfile, PermissionMode, SandboxModeKind, SandboxStatusReport};
use elfin_sandbox::{InPlaceSandboxConfig, ToolBoundary};
use elfin_tools::{ConfigureReceipt, ToolsService};
use std::path::PathBuf;
use std::sync::Arc;

/// Live snapshot of the effective access posture rendered in banners, footers, and `/settings`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessStateSnapshot {
    pub profile: AccessProfile,
    pub permission_mode: PermissionMode,
    pub sandbox_status: SandboxStatusReport,
    pub read_only: bool,
    pub extra_read_dirs: Vec<String>,
    pub extra_write_dirs: Vec<String>,
}

/// Interactive choice selected by the user in response to a sandbox-blocked tool call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxEscalationChoice {
    RetryOnceUnconfined {
        session_id: String,
        run_id: String,
        tool_call_id: String,
        tool_name: String,
    },
    GrantDir {
        dir: PathBuf,
        writable: bool,
    },
    SwitchSessionFullAccess,
    SwitchPermissionMode(PermissionMode),
}

pub type SandboxEscalationApplier = Arc<
    dyn Fn(SandboxEscalationChoice) -> BoxFuture<Result<AccessStateSnapshot, String>> + Send + Sync,
>;

#[derive(Clone)]
struct EffectiveAccess {
    state: AccessStateSnapshot,
    roots: Option<Arc<elfin_tools::WorkspaceSandbox>>,
    // Read-only temporarily suppresses Shell without erasing the user's choice.
    shell_requested: bool,
}

impl EffectiveAccess {
    fn set_mode(&mut self, mode: PermissionMode) {
        self.state.permission_mode = mode;
        self.state.profile =
            AccessProfile::from_posture(self.state.read_only, self.state.sandbox_status.mode, mode);
    }

    fn shell_enabled(&self) -> bool {
        self.shell_requested && !self.state.read_only
    }

    fn tools_match(&self, cfg: &elfin_tools::ToolsPluginConfig) -> bool {
        cfg.enable_shell == self.shell_enabled()
            && cfg.enable_write != self.state.read_only
            && cfg.host_full_access == self.state.profile.allows_host_paths()
            && cfg.extra_read_roots == self.state.extra_read_dirs
            && cfg.extra_write_roots == self.state.extra_write_dirs
    }

    fn dirs_changed(&self, other: &Self) -> bool {
        self.state.extra_read_dirs != other.state.extra_read_dirs
            || self.state.extra_write_dirs != other.state.extra_write_dirs
    }
}

enum Change {
    Profile(AccessProfile),
    Mode(Option<PermissionMode>),
    ToggleShell,
    Grant(PathBuf, bool),
    Reset,
}

mod gate;
pub(crate) use gate::AccessGate;

type SettingsSave = (PathBuf, crate::settings::CliSettings);

#[derive(Default)]
struct Applied {
    engine: Option<corin::core::Config>,
    tools: bool,
    tools_config: Option<corin::core::Config>,
    permission: bool,
    dirs: bool,
}

/// Initialization parameters for [`AccessController`].
pub struct AccessControllerInit {
    pub app_root: Arc<Fiber>,
    pub ctx: Ctx,
    pub initial_profile: AccessProfile,
    pub initial_permission_mode: PermissionMode,
    pub initial_boundary: Arc<ToolBoundary>,
    pub fallback_sandbox_cfg: Option<InPlaceSandboxConfig>,
    pub local_tools: Option<Arc<ToolsService>>,
    pub tools_fiber: Option<Arc<Fiber>>,
    pub isolate_tools: bool,
    pub extra_read_dirs: Vec<String>,
    pub extra_write_dirs: Vec<String>,
}

/// The single committed CLI posture. Services retain their own enforcement
/// state, which must agree with this snapshot before any change is published.
#[derive(Clone)]
pub struct AccessController {
    app_root: Arc<Fiber>,
    ctx: Ctx,
    fallback_sandbox_cfg: Option<InPlaceSandboxConfig>,
    local_tools: Option<Arc<ToolsService>>,
    remote_tools: Option<Arc<elfin_tools::RemoteToolsService>>,
    engine: Option<(Arc<Fiber>, Arc<elfin_engine::EnginePlugin>)>,
    tools_fiber: Option<Arc<Fiber>>,
    isolate_tools: bool,
    fixed_launcher: bool,
    transition: Arc<tokio::sync::Mutex<()>>,
    active_session: Arc<tokio::sync::Mutex<Option<String>>>,
    baseline: Arc<SyncMutex<EffectiveAccess>>,
    current: Arc<SyncMutex<EffectiveAccess>>,
    sandbox_boundary: Arc<SyncMutex<Option<Arc<ToolBoundary>>>>,
    pub(crate) gate: Arc<AccessGate>,
}

impl AccessController {
    pub fn new(init: AccessControllerInit) -> Self {
        let initial_status = init.initial_boundary.status_report();
        let boundary =
            (initial_status.mode != SandboxModeKind::Off).then_some(init.initial_boundary);
        let current = EffectiveAccess {
            roots: init.local_tools.as_ref().map(|svc| svc.sandbox()),
            shell_requested: init.initial_profile.is_read_only()
                || init
                    .tools_fiber
                    .as_ref()
                    .and_then(|f| f.resolved().get("enable_shell")?.as_bool())
                    .unwrap_or_else(|| {
                        init.local_tools
                            .as_ref()
                            .is_some_and(|svc| svc.config().enable_shell)
                    }),
            state: AccessStateSnapshot {
                profile: init.initial_profile,
                permission_mode: init.initial_permission_mode,
                sandbox_status: initial_status,
                read_only: init.initial_profile.is_read_only(),
                extra_read_dirs: init.extra_read_dirs,
                extra_write_dirs: init.extra_write_dirs,
            },
        };
        Self {
            app_root: init.app_root,
            ctx: init.ctx,
            fallback_sandbox_cfg: init.fallback_sandbox_cfg,
            local_tools: init.local_tools,
            tools_fiber: init.tools_fiber,
            isolate_tools: init.isolate_tools,
            fixed_launcher: init.isolate_tools,
            engine: None,
            remote_tools: None,
            transition: Default::default(),
            active_session: Default::default(),
            gate: Default::default(),
            baseline: Arc::new(SyncMutex::new(current.clone())),
            current: Arc::new(SyncMutex::new(current)),
            sandbox_boundary: Arc::new(SyncMutex::new(boundary)),
        }
    }

    pub(crate) fn with_runtime(
        mut self,
        engine: (Arc<Fiber>, Arc<elfin_engine::EnginePlugin>),
        remote: Option<Arc<elfin_tools::RemoteToolsService>>,
        fixed_launcher: bool,
        no_shell: bool,
    ) -> Self {
        if no_shell {
            self.current.lock().shell_requested = false;
            self.baseline.lock().shell_requested = false;
        }
        self.engine = Some(engine);
        self.remote_tools = remote;
        self.fixed_launcher |= fixed_launcher;
        self
    }

    pub(crate) fn workspace_deny_paths(&self) -> Vec<String> {
        if let Some(local) = &self.local_tools {
            return local.config().extra_deny_paths;
        }
        if let Some(remote) = &self.remote_tools {
            return remote.config().extra_deny_paths;
        }
        self.tools_fiber
            .as_ref()
            .and_then(|fiber| {
                fiber.resolved()["extra_deny_paths"]
                    .as_array()
                    .map(|values| {
                        values
                            .iter()
                            .filter_map(|v| v.as_str().map(str::to_owned))
                            .collect()
                    })
            })
            .unwrap_or_default()
    }

    /// Last confirmed state. Dispatch and interactive displays use checked_snapshot.
    pub fn snapshot(&self) -> AccessStateSnapshot {
        self.current.lock().state.clone()
    }

    pub async fn checked_snapshot(&self) -> Result<AccessStateSnapshot, String> {
        self.lock_verified().await.map(|(_, state)| state)
    }

    fn freeze(&self, err: String) -> String {
        let reason = format!("access state unconfirmed: {err}; restart required");
        self.gate.freeze(reason.clone());
        reason
    }

    pub(crate) async fn lock_verified(
        &self,
    ) -> Result<(tokio::sync::MutexGuard<'_, ()>, AccessStateSnapshot), String> {
        let guard = self.transition.lock().await;
        self.gate.check()?;
        let mut current = self.current.lock().clone();
        self.verify(&mut current)
            .await
            .map_err(|e| self.freeze(e))?;
        self.current.lock().state = current.state.clone();
        Ok((guard, current.state))
    }

    pub(crate) async fn save_project(
        &self,
        workspace: PathBuf,
        path: PathBuf,
    ) -> Result<(String, AccessProfile, crate::settings::CliSettings), String> {
        let lock = self.transition.clone().lock_owned().await;
        self.gate.check()?;
        let mut current = self.current.lock().clone();
        self.verify(&mut current)
            .await
            .map_err(|err| self.freeze(err))?;
        let baseline = self.baseline.clone();
        // Keep the lock in the tracked write: dropping the UI waiter cannot
        // leave a saved project with a different in-memory session baseline.
        corin::core::run_tracked_blocking_io(CancelToken::new(), move |_| {
            let _lock = lock;
            let canon = crate::trust::canonicalize_workspace_path(&workspace)?;
            let profile = current.state.profile;
            let patch = crate::settings::SettingsPatch::SaveProjectAccess {
                workspace: canon.clone(),
                entry: crate::settings::ProjectAccessSettings {
                    access_profile: Some(profile),
                    extra_read_dirs: canonical_roots(&current.state.extra_read_dirs)?,
                    extra_write_dirs: canonical_roots(&current.state.extra_write_dirs)?,
                },
            };
            let settings =
                crate::settings::update_settings_sync(&path, |disk| disk.apply_patch(&patch))?;
            *baseline.lock() = current;
            Ok((canon, profile, settings))
        })
        .await
        .map_err(|e| format!("failed saving project access: {e}"))?
    }

    fn require_idle(&self) -> Result<(), String> {
        if self
            .local_tools
            .as_ref()
            .is_some_and(|local| local.has_running_background_processes())
        {
            return Err(
                "stop active background processes before reducing access or changing sessions"
                    .into(),
            );
        }
        Ok(())
    }

    /// Never claim a changed boundary for an already-running worker or MCP server.
    async fn boundary_for(&self, next: AccessProfile) -> Result<Option<Arc<ToolBoundary>>, String> {
        let active = self.snapshot().sandbox_status.mode != SandboxModeKind::Off;
        if self.fixed_launcher && next.uses_os_sandbox() != active {
            return Err("worker/MCP execution boundary is fixed; restart Elfin with the desired --access mode".into());
        }
        if !next.uses_os_sandbox() {
            return Ok(None);
        }
        if let Some(boundary) = self.sandbox_boundary.lock().clone() {
            return Ok(Some(boundary));
        }
        let cfg = self
            .fallback_sandbox_cfg
            .clone()
            .ok_or("workspace sandbox unavailable")?;
        let opened = Arc::new(
            ToolBoundary::open_in_place_deferred(cfg)
                .await
                .map_err(crate::sandbox::format_host_stack_error_from_sandbox)?,
        );
        let dispose_ref = Arc::clone(&opened);
        self.app_root.effect(move |_| {
            Disposable::new(move || {
                Box::pin(async move {
                    let _ =
                        run_blocking_io(CancelToken::new(), move |_| dispose_ref.shutdown()).await;
                })
            })
        });
        *self.sandbox_boundary.lock() = Some(Arc::clone(&opened));
        Ok(Some(opened))
    }

    fn permission(&self) -> PermissionContractClient {
        PermissionContractClient::new(&self.ctx.intercept(
            elfin_ir::PERMISSION_SERVICE_KEY,
            serde_json::json!({"access_transition": true}),
        ))
        .with_options(
            corin::core::CallOptions::new().with_timeout(std::time::Duration::from_secs(10)),
        )
    }

    async fn verify(&self, access: &mut EffectiveAccess) -> Result<(), String> {
        let state = &access.state;
        let mode = self
            .permission()
            .get_mode()
            .await
            .map_err(|e| format!("read permission: {e}"))?;
        if mode != state.permission_mode {
            return Err("permission mode differs from the committed mode".into());
        }
        if let Some((fiber, plugin)) = &self.engine {
            if fiber.state() != corin::core::FiberState::Active
                || fiber.resolved()["read_only_mode"].as_bool() != Some(state.read_only)
                || plugin.service().map(|s| s.config().read_only_mode) != Some(state.read_only)
            {
                return Err("engine read-only mode not confirmed".into());
            }
        }
        if let Some(fiber) = &self.tools_fiber {
            let cfg = fiber.resolved();
            if fiber.state() != corin::core::FiberState::Active
                || cfg["enable_write"].as_bool() != Some(!state.read_only)
                || cfg["enable_shell"].as_bool() != Some(access.shell_enabled())
                || cfg["host_full_access"].as_bool() != Some(state.profile.allows_host_paths())
            {
                return Err("tools fiber did not apply the access settings".into());
            }
        }
        let report = if state.sandbox_status.mode == SandboxModeKind::Off {
            SandboxStatusReport::unconfined()
        } else {
            self.sandbox_boundary
                .lock()
                .as_ref()
                .ok_or("missing sandbox boundary")?
                .status_report()
        };
        if report.mode != state.sandbox_status.mode
            || report.gaps.iter().any(|g| g == "sandbox_init_failed")
        {
            return Err("OS sandbox is unavailable".into());
        }
        if let Some(local) = &self.local_tools {
            if !access.tools_match(&local.config()) {
                return Err("local tools configuration differs from the requested access".into());
            }
            let roots = local.sandbox();
            let expected = access.roots.as_ref().ok_or("missing file roots")?;
            if roots.host_full_access() != state.profile.allows_host_paths()
                || roots.root() != expected.root()
                || roots.extra_read_roots() != expected.extra_read_roots()
                || roots.extra_write_roots() != expected.extra_write_roots()
            {
                return Err("file access boundary not confirmed".into());
            }
            if local.shell_sandbox_report() != report {
                return Err("shell sandbox differs from the configured boundary".into());
            }
        } else if let Some(worker) = &self.remote_tools {
            if !access.tools_match(&worker.config()) {
                return Err("isolated tools settings not confirmed".into());
            }
        } else if self.tools_fiber.is_some() {
            return Err("no live tools delegate".into());
        }
        access.state.sandbox_status = report;
        Ok(())
    }

    async fn hot_update(
        fiber: &Arc<Fiber>,
        cfg: serde_json::Value,
        layer: &str,
    ) -> Result<(), String> {
        fiber
            .try_update_volatile(&cfg)
            .await
            .map_err(|e| format!("{layer} access: {e}"))?
            .ok_or_else(|| format!("{layer} is not available for a live update"))?;
        Ok(())
    }

    async fn update_permission(&self, mode: PermissionMode) -> Result<(), String> {
        let applied = self
            .permission()
            .set_mode(mode)
            .await
            .map_err(|e| format!("permission mode: {e}"))?;
        if applied != mode {
            return Err("permission service did not accept the requested mode".into());
        }
        Ok(())
    }

    async fn update_tools(
        &self,
        next: &EffectiveAccess,
        restore: Option<corin::core::Config>,
    ) -> Result<Option<ConfigureReceipt>, String> {
        let host = next.state.profile.allows_host_paths();
        let write = !next.state.read_only;
        let shell = next.shell_enabled();
        let receipt = if let Some(worker) = &self.remote_tools {
            Some(
                worker
                    .configure_access(write, shell, host)
                    .await
                    .map_err(|e| format!("worker access: {e}"))?,
            )
        } else {
            None
        };
        if let Some(fiber) = &self.tools_fiber {
            let cfg = if let Some(saved) = restore {
                saved
            } else {
                let mut cfg = fiber.config();
                let obj = cfg.as_object_mut().ok_or("invalid tools configuration")?;
                obj.insert("enable_shell".into(), serde_json::json!(shell));
                obj.insert("enable_write".into(), serde_json::json!(write));
                obj.insert("host_full_access".into(), serde_json::json!(host));
                cfg
            };
            Self::hot_update(fiber, cfg, "tools").await?;
        } else if let Some(local) = &self.local_tools {
            local
                .set_access_posture(host, write, shell)
                .map_err(|e| e.to_string())?;
        }
        if let Some(local) = &self.local_tools {
            let sandbox = if next.state.sandbox_status.mode != SandboxModeKind::Off {
                self.sandbox_boundary
                    .lock()
                    .as_ref()
                    .and_then(|b| b.shell_sandbox())
            } else {
                None
            };
            local.set_shell_sandbox(sandbox);
        }
        Ok(receipt)
    }

    fn confirm_worker(&self, receipt: Option<ConfigureReceipt>) -> Result<(), String> {
        if let Some(receipt) = receipt {
            let worker = self
                .remote_tools
                .as_ref()
                .ok_or("worker missing before access commit")?;
            worker
                .confirm_receipt(receipt)
                .map_err(|e| format!("worker changed before access commit: {e}"))?;
        }
        Ok(())
    }

    async fn propose(
        &self,
        before: &EffectiveAccess,
        change: &Change,
    ) -> Result<EffectiveAccess, String> {
        let mut next = before.clone();
        match change {
            Change::Profile(profile) => {
                if self.tools_fiber.is_none() && self.local_tools.is_none() {
                    return Err("no workspace tools mounted".into());
                }
                let boundary = self.boundary_for(*profile).await?;
                next.state.sandbox_status =
                    boundary.map_or_else(SandboxStatusReport::unconfined, |b| b.status_report());
                next.state.read_only = profile.is_read_only();
                next.state.profile = *profile;
                next.state.permission_mode = profile.permission_mode();
            }
            Change::Mode(mode) => {
                next.set_mode(mode.unwrap_or_else(|| before.state.permission_mode.next_in_cycle()))
            }
            Change::ToggleShell => {
                if before.state.read_only {
                    return Err("shell tool cannot be enabled in --read-only mode".into());
                }
                if self.tools_fiber.is_none() && self.local_tools.is_none() {
                    return Err("shell toggle requires a workspace tools@1 plugin".into());
                }
                next.shell_requested = !before.shell_requested;
            }
            Change::Grant(dir, writable) => {
                if self.fixed_launcher {
                    return Err("worker/MCP directory grants require a restart with --add-read-dir or --add-write-dir".into());
                }
                let local = self
                    .local_tools
                    .clone()
                    .ok_or("local tools service unavailable")?;
                let path = dir.clone();
                let write = *writable;
                let (canon, roots) = run_blocking_io(CancelToken::new(), move |_| {
                    local.prepare_extra_root(&path, write)
                })
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
                next.roots = Some(Arc::new(roots));
                let list = if write {
                    &mut next.state.extra_write_dirs
                } else {
                    &mut next.state.extra_read_dirs
                };
                let path = canon
                    .to_str()
                    .ok_or("access directory must be valid UTF-8")?
                    .to_owned();
                if !list.contains(&path) {
                    list.push(path);
                }
            }
            Change::Reset => next = self.baseline.lock().clone(),
        }
        Ok(next)
    }

    async fn apply_dirs(&self, access: &EffectiveAccess, reset: bool) -> Result<(), String> {
        let boundary = self.sandbox_boundary.lock().clone();
        if let Some(boundary) = boundary {
            let state = access.state.clone();
            corin::core::run_tracked_blocking_io(CancelToken::new(), move |_| {
                if reset {
                    boundary.reset_session_dirs(&state.extra_read_dirs, &state.extra_write_dirs)?;
                }
                if state.sandbox_status.mode != SandboxModeKind::Off {
                    boundary.confirm_ready()?;
                }
                Ok::<_, std::io::Error>(())
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| format!("sandbox access: {e}"))?;
        }
        if reset {
            if let (Some(local), Some(roots)) = (&self.local_tools, &access.roots) {
                local
                    .restore_access_roots(
                        roots,
                        &access.state.extra_read_dirs,
                        &access.state.extra_write_dirs,
                    )
                    .map_err(|e| format!("restore workspace admission: {e}"))?;
            }
        }
        Ok(())
    }

    // The scoped task owns the transition through rollback even if the UI or
    // approval RPC drops its waiter while a service is applying a change.
    async fn transact(
        &self,
        change: Change,
        save: Option<SettingsSave>,
    ) -> Result<EffectiveAccess, String> {
        let controller = self.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.app_root
            .spawn_scoped(move |cancel| async move {
                let _transition = controller.transition.lock().await;
                let abandoned = || cancel.is_cancelled() || tx.is_closed();
                let result = controller.commit(change, save, abandoned).await;
                let _ = tx.send(result);
            })
            .map_err(|e| format!("cannot start access transaction: {e:?}"))?;
        rx.await
            .map_err(|_| "access transaction interrupted".to_string())?
    }

    async fn commit(
        &self,
        change: Change,
        save: Option<SettingsSave>,
        abandoned: impl Fn() -> bool + Send,
    ) -> Result<EffectiveAccess, String> {
        self.gate.check()?;
        if abandoned() {
            return Err("access change cancelled".into());
        }
        let mut before = self.current.lock().clone();
        self.verify(&mut before).await.map_err(|e| self.freeze(e))?;
        let mut next = self.propose(&before, &change).await?;
        let dirs = before.dirs_changed(&next);
        let engine = before.state.read_only != next.state.read_only;
        let tools = engine
            || before.shell_enabled() != next.shell_enabled()
            || before.state.sandbox_status.mode != next.state.sandbox_status.mode
            || before.state.profile.allows_host_paths() != next.state.profile.allows_host_paths();
        let permission = before.state.permission_mode != next.state.permission_mode;
        let mut touched = Applied::default();
        self.gate.begin()?;
        let result = async {
            if abandoned() {
                return Err("access change cancelled".to_string());
            }
            // No new tool can start between checking background jobs and
            // revoking the old access, including a directory-only change.
            if dirs
                || (before.shell_enabled() && !next.shell_enabled())
                || (before.state.profile.allows_host_paths()
                    && !next.state.profile.allows_host_paths())
                || (!before.state.read_only && next.state.read_only)
            {
                self.require_idle()?;
            }
            if let Some((fiber, _)) = self.engine.as_ref().filter(|_| engine) {
                let mut cfg = fiber.config();
                touched.engine = Some(cfg.clone());
                cfg["read_only_mode"] = serde_json::json!(next.state.read_only);
                Self::hot_update(fiber, cfg, "engine").await?;
            }
            let receipt = if tools {
                touched.tools = true;
                touched.tools_config = self.tools_fiber.as_ref().map(|f| f.config());
                self.update_tools(&next, None).await?
            } else {
                None
            };
            if permission {
                touched.permission = true;
                self.update_permission(next.state.permission_mode).await?;
            }
            if dirs
                || ((tools || matches!(change, Change::Profile(_)))
                    && next.state.sandbox_status.mode != SandboxModeKind::Off)
            {
                touched.dirs = dirs;
                let refresh = dirs
                    || (before.state.sandbox_status.mode == SandboxModeKind::Off
                        && (!next.state.extra_read_dirs.is_empty()
                            || !next.state.extra_write_dirs.is_empty()));
                self.apply_dirs(&next, refresh).await?;
            }
            self.verify(&mut next).await?;
            self.confirm_worker(receipt)?;
            if abandoned() {
                return Err("access change cancelled".to_string());
            }
            if let Some((path, _)) = save {
                let patch =
                    crate::settings::SettingsPatch::SetPermissionMode(next.state.permission_mode);
                corin::core::run_tracked_blocking_io(CancelToken::new(), move |_| {
                    crate::settings::update_settings_sync(&path, |disk| disk.apply_patch(&patch))
                })
                .await
                .map_err(|e| e.to_string())??;
            }
            Ok(())
        }
        .await;
        if let Err(err) = result {
            if let Err(rollback) = self.rollback(before, touched).await {
                return Err(self.freeze(format!("{err}; rollback failed: {rollback}")));
            }
            self.gate.finish();
            return Err(err);
        }
        if matches!(change, Change::Reset) {
            if let Some(local) = &self.local_tools {
                local.clear_session_permits();
            }
        }
        *self.current.lock() = next.clone();
        self.gate.finish();
        Ok(next)
    }

    async fn rollback(&self, mut before: EffectiveAccess, touched: Applied) -> Result<(), String> {
        // Try every participant even when one restoration fails. An RPC error
        // does not imply the participant left its state unchanged.
        let mut errors = Vec::new();
        if touched.dirs {
            errors.extend(self.apply_dirs(&before, true).await.err());
        }
        if touched.permission {
            errors.extend(
                self.update_permission(before.state.permission_mode)
                    .await
                    .err(),
            );
        }
        if touched.tools {
            errors.extend(
                self.update_tools(&before, touched.tools_config)
                    .await
                    .and_then(|receipt| self.confirm_worker(receipt))
                    .err(),
            );
        }
        if let (Some(cfg), Some((fiber, _))) = (touched.engine, &self.engine) {
            errors.extend(Self::hot_update(fiber, cfg, "engine").await.err());
        }
        errors.extend(self.verify(&mut before).await.err());
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    pub async fn set_profile(&self, next: AccessProfile) -> Result<AccessStateSnapshot, String> {
        Ok(self.transact(Change::Profile(next), None).await?.state)
    }

    pub(crate) async fn change_mode(
        &self,
        mode: Option<PermissionMode>,
        save: Option<SettingsSave>,
    ) -> Result<PermissionMode, String> {
        Ok(self
            .transact(Change::Mode(mode), save)
            .await?
            .state
            .permission_mode)
    }

    pub(crate) async fn toggle_shell(&self) -> Result<bool, String> {
        Ok(self
            .transact(Change::ToggleShell, None)
            .await?
            .shell_enabled())
    }

    pub async fn grant_extra_dir(
        &self,
        dir: PathBuf,
        writable: bool,
    ) -> Result<AccessStateSnapshot, String> {
        Ok(self
            .transact(Change::Grant(dir, writable), None)
            .await?
            .state)
    }

    pub async fn reset_session(&self) -> Result<AccessStateSnapshot, String> {
        Ok(self.transact(Change::Reset, None).await?.state)
    }

    /// Keep CLI runs from sharing live grants across session IDs. Holding this
    /// guard for the run still permits its own interactive approvals to update access.
    pub(crate) async fn enter_session(
        &self,
        id: &str,
    ) -> Result<tokio::sync::MutexGuard<'_, Option<String>>, String> {
        let mut active = self
            .active_session
            .try_lock()
            .map_err(|_| "another CLI run is using this access controller".to_string())?;
        if active.as_deref().is_some_and(|old| old != id) {
            self.reset_session().await?;
        } else {
            self.checked_snapshot().await?;
        }
        *active = Some(id.to_owned());
        Ok(active)
    }

    /// Apply a user-selected sandbox escalation action before `engine@1` retries the blocked call.
    pub async fn apply_escalation(
        &self,
        choice: SandboxEscalationChoice,
    ) -> Result<AccessStateSnapshot, String> {
        match choice {
            SandboxEscalationChoice::RetryOnceUnconfined {
                session_id,
                run_id,
                tool_call_id,
                tool_name,
            } => {
                let (_transition, snapshot) = self.lock_verified().await?;
                if self.isolate_tools {
                    return Err(
                        "cannot run unconfined retry under `--isolate-tools` worker isolation"
                            .to_string(),
                    );
                }
                let Some(local) = self.local_tools.as_ref() else {
                    return Err("local tools service unavailable for unconfined retry".to_string());
                };
                local.authorize_one_shot_unconfined(session_id, run_id, tool_call_id, tool_name);
                Ok(snapshot)
            }
            SandboxEscalationChoice::GrantDir { dir, writable } => {
                self.grant_extra_dir(dir, writable).await
            }
            SandboxEscalationChoice::SwitchPermissionMode(mode) => {
                Ok(self.transact(Change::Mode(Some(mode)), None).await?.state)
            }
            SandboxEscalationChoice::SwitchSessionFullAccess => {
                self.set_profile(AccessProfile::FullAccess).await
            }
        }
    }

    /// Build a callback closure suitable for injecting into `TerminalApprovalProvider`.
    pub fn escalation_applier(self: &Arc<Self>) -> SandboxEscalationApplier {
        let controller = Arc::clone(self);
        Arc::new(move |choice| {
            let controller = Arc::clone(&controller);
            Box::pin(async move { controller.apply_escalation(choice).await })
        })
    }
}

/// Canonicalize external roots at the point of selection. A persisted grant must
/// never be reinterpreted using the working directory of a subsequent launch.
pub(crate) fn canonical_roots(paths: &[String]) -> Result<Vec<String>, String> {
    let mut result = Vec::new();
    for raw in paths {
        let dir = std::fs::canonicalize(raw.trim())
            .map_err(|e| format!("cannot resolve access directory `{raw}`: {e}"))?;
        if !dir.is_dir() {
            return Err(format!("access directory `{raw}` is not a directory"));
        }
        let clean = elfin_fs::strip_verbatim_prefix(&dir);
        let path = clean
            .to_str()
            .ok_or("access directory must be valid UTF-8")?
            .to_owned();
        if !result.contains(&path) {
            result.push(path);
        }
    }
    Ok(result)
}

pub(crate) fn resolve_startup_access(
    mut args: crate::config::CliArgs,
    workspace: Option<&str>,
    trusted: bool,
    interactive_default: bool,
) -> Result<(crate::config::CliArgs, Option<String>), String> {
    let mut notice = None;
    if let (Some(ws), Some(path)) = (workspace, args.settings_path.as_deref()) {
        let settings = crate::settings::load_settings_sync(std::path::Path::new(path))?;
        notice = apply_saved_project_access(&mut args, ws, trusted, &settings);
    }
    // Only a live CLI session may use this default. Saved profiles, declined trust,
    // explicit boundaries and automation keep their own access policy.
    if interactive_default
        && notice.is_none()
        && workspace.is_some()
        && args.access_profile.is_none()
        && !args.sandbox_mode_explicit
        && args.sandbox_root.is_none()
        && !args.read_only
        && !args.read_only_explicit
        && !args.require_offline_tools
        && !args.isolate_tools
        && args.extra_read_dirs.is_empty()
        && args.extra_write_dirs.is_empty()
        && args.approval_routing.is_none()
    {
        let preserve_mode = args.permission_mode_explicit || args.permission_mode_from_settings;
        args.apply_access_profile(AccessProfile::FullAccessBypass, !preserve_mode);
    }
    args.extra_read_dirs = canonical_roots(&args.extra_read_dirs)?;
    args.extra_write_dirs = canonical_roots(&args.extra_write_dirs)?;
    if args.commit_base.is_some() && (args.read_only || !args.enable_shell) {
        return Err("--commit-base requires a writable workspace with shell enabled".into());
    }
    // Legacy flags and project defaults must describe the same boundary as the UI.
    args.access_profile = Some(AccessProfile::from_posture(
        args.read_only,
        args.sandbox_mode,
        args.permission_mode,
    ));
    Ok((args, notice))
}

pub(crate) fn requires_trust(saved: &crate::settings::ProjectAccessSettings) -> bool {
    saved
        .access_profile
        .is_some_and(AccessProfile::allows_host_paths)
        || !saved.extra_write_dirs.is_empty()
}

/// Apply per-project persisted access settings from `~/.elfin/settings.json` after workspace trust
/// verification. Never elevates an untrusted workspace to `FullAccess`/`FullAccessBypass` or adds
/// extra writable directories; never overrides explicit CLI flags.
pub(crate) fn apply_saved_project_access(
    args: &mut crate::config::CliArgs,
    canonical_workspace: &str,
    workspace_trusted: bool,
    settings: &crate::settings::CliSettings,
) -> Option<String> {
    let saved = settings.project_access(canonical_workspace)?;
    let wants_elevation = requires_trust(saved);
    if wants_elevation && !workspace_trusted {
        return Some(
            "ignored saved full-access/extra-write project settings for untrusted workspace"
                .to_string(),
        );
    }
    if args.access_profile.is_none()
        && !args.sandbox_mode_explicit
        && !args.read_only_explicit
        && args.sandbox_root.is_none()
    {
        if let Some(profile) = saved.access_profile.filter(|_| !args.read_only) {
            let set_perm = !args.permission_mode_explicit;
            args.apply_access_profile(profile, set_perm);
        }
    }
    let mut ignored_relative = false;
    if args.sandbox_root.is_none() {
        for dir in &saved.extra_read_dirs {
            if !std::path::Path::new(dir).is_absolute() {
                ignored_relative = true;
                continue;
            }
            if std::path::Path::new(dir).is_dir() && !args.extra_read_dirs.iter().any(|d| d == dir)
            {
                args.extra_read_dirs.push(dir.clone());
            }
        }
        if workspace_trusted {
            for dir in &saved.extra_write_dirs {
                if !std::path::Path::new(dir).is_absolute() {
                    ignored_relative = true;
                    continue;
                }
                if std::path::Path::new(dir).is_dir()
                    && !args.extra_write_dirs.iter().any(|d| d == dir)
                {
                    args.extra_write_dirs.push(dir.clone());
                }
            }
        }
    }
    ignored_relative.then(|| {
        "ignored legacy relative project directories; reselect and save absolute paths".to_string()
    })
}
