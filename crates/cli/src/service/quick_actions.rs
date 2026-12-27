use super::core::{engine_error_message, CliService};
use crate::config::{ProviderPreset, ResolvedUiMode};
use crate::editor::FoldInspectEntry;
use crate::render::Renderer;
use crate::settings::{CliSettings, ModelProfile, SettingsPatch};
use corin::core::CancelToken;
use corin_process::{
    run_managed_command, BoundedReaper, BoundedReaperConfig, CommandTermination,
    DefaultProcessLauncher, JobLimits, ManagedCommandRequest, ReapStatus, SandboxPolicy,
    UnconfirmedResourcePolicy,
};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

const CLIPBOARD_TIMEOUT: Duration = Duration::from_secs(10);
static CLIPBOARD_REAPER: LazyLock<Arc<BoundedReaper>> =
    LazyLock::new(|| BoundedReaper::new(BoundedReaperConfig::default()));

/// Outcome of the interactive `/model` selector (supports saved profiles, models, and adding new
/// profiles).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ModelPickOutcome {
    SwitchProfile(String),
    SwitchModel(String),
    AddProfile,
    Cancelled,
}

pub(crate) enum ProfileMenuOutcome {
    Activated(String),
    Added(Box<SettingsPatch>),
    Deleted(String),
    Cancelled,
}

/// Outcome of the interactive `/resume` / `/sessions` picker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SessionPickOutcome {
    Existing(String),
    NewFresh,
    Cancelled,
}

impl CliService {
    /// Validate before transferring ownership of transient UI state.
    pub(crate) async fn validate_session_target(
        &self,
        id: &str,
        must_exist: bool,
    ) -> Result<(), String> {
        if must_exist {
            let list = self
                .engine
                .list_sessions_with(self.engine_call_opts())
                .await
                .map_err(|e| engine_error_message(&e))?;
            if !list.session_ids.iter().any(|s| s == id) {
                return Err(format!("session {id} not found"));
            }
        }
        self.engine
            .get_session_with(
                elfin_ir::SessionRequest {
                    session_id: id.to_owned(),
                },
                self.engine_call_opts(),
            )
            .await
            .map_err(|e| engine_error_message(&e))?;
        Ok(())
    }

    /// Handle `Ctrl+O` or `/expand [id|all]` for inspecting collapsed thinking & tool-call steps.
    pub(crate) async fn handle_expand_command(&self, renderer: &Renderer, arg: Option<String>) {
        let items = renderer.folds().snapshot();
        if items.is_empty() {
            renderer.render_info("no collapsed thinking or tool calls in this session yet");
            return;
        }
        match arg {
            None => {
                if self.io.is_tty() && renderer.mode() != ResolvedUiMode::Json {
                    let entries: Vec<FoldInspectEntry> = items
                        .iter()
                        .map(|item| FoldInspectEntry {
                            header: item.header_summary(),
                            detail_lines: item.detail_lines(),
                        })
                        .collect();
                    if let Err(err) = self
                        .io
                        .inspect_folds(
                            "Thinking & Tool Call Trace",
                            entries,
                            self.lifecycle_cancel.clone(),
                        )
                        .await
                    {
                        renderer.render_error(&format!("fold inspector error: {err}"));
                    }
                } else {
                    for item in &items {
                        self.io
                            .write_out_sanitized(&format!("  ▸ {}\n", item.header_summary()));
                    }
                    self.io.flush();
                    renderer.render_info("use /expand <id> or /expand all to inspect");
                }
            }
            Some(raw) if raw.eq_ignore_ascii_case("all") => {
                for item in &items {
                    renderer.render_expanded_fold(item);
                }
            }
            Some(raw) => {
                let parsed = raw.trim().trim_start_matches('#').parse::<usize>();
                match parsed.ok().and_then(|id| renderer.folds().get(id)) {
                    Some(item) => renderer.render_expanded_fold(&item),
                    None => renderer.render_error(&format!(
                        "no collapsed item `{raw}` (use /expand, /expand <id>, or /expand all)"
                    )),
                }
            }
        }
    }

    /// Collect deduplicated candidate model IDs for the interactive `/model` picker.
    pub(crate) async fn collect_model_picker_candidates(
        &self,
        current_model: &str,
        settings: &CliSettings,
    ) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        let mut push = |id: &str| {
            let trimmed = id.trim();
            if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
                out.push(trimmed.to_string());
            }
        };

        push(current_model);
        if let Some(m) = settings.model.as_deref() {
            push(m);
        }
        if let Some(provider) = &self.provider_client {
            if let Ok(models) = provider.list_models_with(self.engine_call_opts()).await {
                for m in models {
                    push(&m.alias);
                }
            }
        }
        let preset = settings
            .provider
            .as_deref()
            .and_then(|p| ProviderPreset::parse(p).ok())
            .unwrap_or(ProviderPreset::DeepSeek);
        if let Some(spec) = crate::catalog::lookup_provider_preset(preset.name()) {
            for id in &spec.picker_models {
                push(id);
            }
        }
        out
    }

    /// Open interactive `/model` selector menu showing saved profiles, active-provider models,
    /// `+ Add / Save new model profile...`, and `Custom model ID...`.
    pub(crate) async fn pick_model_interactive(
        &self,
        current_model: &str,
        settings: &CliSettings,
        cancel: CancelToken,
    ) -> Result<ModelPickOutcome, String> {
        let profile_names: Vec<String> = settings.profiles.keys().cloned().collect();
        let candidates = self
            .collect_model_picker_candidates(current_model, settings)
            .await;

        let mut labels: Vec<String> =
            Vec::with_capacity(profile_names.len() + candidates.len() + 2);
        for name in &profile_names {
            if let Some(prof) = settings.profiles.get(name) {
                let prov = prof.provider.as_deref().unwrap_or("deepseek");
                let mdl = prof.model.as_deref().unwrap_or("(default)");
                let active_tag = if settings.active_profile.as_deref() == Some(name.as_str()) {
                    " (active)"
                } else {
                    ""
                };
                labels.push(format!("[profile] {name}  ({prov} · {mdl}){active_tag}"));
            }
        }
        for id in &candidates {
            if id == current_model {
                labels.push(format!("{id} (active)"));
            } else {
                labels.push(id.clone());
            }
        }
        let add_profile_idx = labels.len();
        labels.push("+ Add / Save new model profile...".to_string());
        labels.push("Custom model ID...".to_string());

        let selected = self
            .io
            .select_menu(
                "Select model or profile (↑/↓ + Enter, Esc to cancel)",
                &labels,
                cancel.clone(),
            )
            .await?;

        let Some(idx) = selected else {
            return Ok(ModelPickOutcome::Cancelled);
        };
        if idx < profile_names.len() {
            return Ok(ModelPickOutcome::SwitchProfile(profile_names[idx].clone()));
        }
        let model_idx = idx - profile_names.len();
        if model_idx < candidates.len() {
            return Ok(ModelPickOutcome::SwitchModel(candidates[model_idx].clone()));
        }
        if idx == add_profile_idx {
            return Ok(ModelPickOutcome::AddProfile);
        }
        match self
            .prompt_setting_field("Custom model ID", current_model, cancel)
            .await?
        {
            Some(id) => Ok(ModelPickOutcome::SwitchModel(id)),
            None => Ok(ModelPickOutcome::Cancelled),
        }
    }

    /// Query `engine@1::list_sessions` and open interactive recency-sorted session selector
    /// showing relative age, message count, first user prompt preview, plus `+ Start new session`.
    pub(crate) async fn pick_session_interactive(
        &self,
        current_session: &str,
    ) -> Result<SessionPickOutcome, String> {
        let resp = self
            .engine
            .list_sessions_with(self.engine_call_opts())
            .await
            .map_err(|e| engine_error_message(&e))?;
        let entries = crate::session_ux::build_session_menu_entries(
            &resp,
            current_session,
            elfin_ir::now_ms(),
        );
        if entries.is_empty() {
            return Err(
                crate::ui_text::tr("no saved sessions found", "还没有已保存的会话。").to_string(),
            );
        }
        let choices =
            crate::session_ux::choices(&resp, &entries, current_session, elfin_ir::now_ms());
        use crate::session_ux::{SessionBrowser, SessionSelection};
        let items: Arc<[crate::session_ux::SessionChoice]> = choices.into();
        let mut preview = None;
        loop {
            let browser = SessionBrowser {
                items: Arc::clone(&items),
                preview,
            };
            match self
                .io
                .select_session(browser, self.lifecycle_cancel.clone())
                .await?
            {
                Some(SessionSelection::Open(idx)) if idx == entries.len() => {
                    return Ok(SessionPickOutcome::NewFresh)
                }
                Some(SessionSelection::Open(idx)) if idx < entries.len() => {
                    return Ok(SessionPickOutcome::Existing(entries[idx].id.clone()))
                }
                Some(SessionSelection::Preview { index, query }) if index < entries.len() => {
                    let snap = self
                        .engine
                        .get_session_with(
                            elfin_ir::SessionRequest {
                                session_id: entries[index].id.clone(),
                            },
                            self.engine_call_opts(),
                        )
                        .await;
                    let text = match snap {
                        Ok(session) => {
                            crate::session_ux::format_recent_session_recap(&session.messages, 2)
                                .unwrap_or_else(|| {
                                    crate::ui_text::tr("No recent conversation", "暂无对话").into()
                                })
                        }
                        Err(_) => crate::ui_text::tr("Preview unavailable", "无法加载预览").into(),
                    };
                    preview = Some((index, query, text));
                }
                _ => return Ok(SessionPickOutcome::Cancelled),
            }
        }
    }

    /// Print a concise recap of the last 2 exchanges in `session_id` after switching/resuming.
    pub(crate) async fn render_session_recap(
        &self,
        session_id: &str,
        renderer: &Renderer,
    ) -> Option<String> {
        let snap = self
            .engine
            .get_session_with(
                elfin_ir::SessionRequest {
                    session_id: session_id.to_owned(),
                },
                self.engine_call_opts(),
            )
            .await
            .ok()?;
        Self::recap_messages(renderer, &snap.messages, true)
    }

    pub(super) fn recap_messages(
        renderer: &Renderer,
        messages: &[elfin_ir::Message],
        show: bool,
    ) -> Option<String> {
        if show && renderer.mode() != ResolvedUiMode::Json {
            if let Some(recap) = crate::session_ux::format_recent_session_recap(messages, 2) {
                renderer.render_info(&recap);
            }
        }
        crate::session_ux::latest_assistant_reply_text(messages)
    }

    /// Arrow-key selector for provider presets.
    pub(crate) async fn select_provider_menu(
        &self,
        current: ProviderPreset,
        cancel: CancelToken,
    ) -> Result<Option<ProviderPreset>, String> {
        const ALL: &[ProviderPreset] = &[
            ProviderPreset::DeepSeek,
            ProviderPreset::OpenAi,
            ProviderPreset::Anthropic,
            ProviderPreset::OpenRouter,
            ProviderPreset::Moonshot,
        ];
        let labels: Vec<String> = ALL
            .iter()
            .map(|p| {
                let active = if *p == current { " (active)" } else { "" };
                format!("{} — {}{active}", p.name(), p.default_base_url())
            })
            .collect();
        let selected = self
            .io
            .select_menu(
                "Select provider (↑/↓ + Enter, Esc to cancel)",
                &labels,
                cancel,
            )
            .await?;
        Ok(selected.and_then(|idx| ALL.get(idx).copied()))
    }

    /// Arrow-key selector for wire API protocol.
    pub(crate) async fn select_api_menu(
        &self,
        current: &str,
        cancel: CancelToken,
    ) -> Result<Option<String>, String> {
        const APIS: &[&str] = &[
            "openai-completions",
            "openai-responses",
            "anthropic-messages",
        ];
        let labels: Vec<String> = APIS
            .iter()
            .map(|a| {
                if *a == current {
                    format!("{a} (active)")
                } else {
                    (*a).to_string()
                }
            })
            .collect();
        let selected = self
            .io
            .select_menu(
                "Select wire API (↑/↓ + Enter, Esc to cancel)",
                &labels,
                cancel,
            )
            .await?;
        Ok(selected.and_then(|idx| APIS.get(idx).map(|s| (*s).to_string())))
    }

    /// Interactive wizard to add/save a reusable named model profile without clobbering existing
    /// profiles or relays.
    pub(crate) async fn run_add_profile_wizard(
        &self,
        settings: &CliSettings,
        cancel: CancelToken,
    ) -> Result<Option<SettingsPatch>, String> {
        let Some(preset) = self
            .select_provider_menu(ProviderPreset::DeepSeek, cancel.clone())
            .await?
        else {
            return Ok(None);
        };
        let Some(api) = self
            .select_api_menu(preset.default_api(), cancel.clone())
            .await?
        else {
            return Ok(None);
        };
        let base_url = self
            .prompt_setting_field("base_url", preset.default_base_url(), cancel.clone())
            .await?
            .unwrap_or_else(|| preset.default_base_url().to_string());
        let api_key = self
            .prompt_secret_field(
                "api_key (Enter to use env var)",
                &format!("${{{}}}", preset.default_api_key_env()),
                cancel.clone(),
            )
            .await?;
        let model = self
            .prompt_setting_field("model", preset.default_model(), cancel.clone())
            .await?
            .unwrap_or_else(|| preset.default_model().to_string());
        let default_name = settings.suggest_new_profile_name(preset.name(), &model);
        let name = self
            .prompt_setting_field("profile name", &default_name, cancel.clone())
            .await?
            .unwrap_or(default_name);
        let allow_overwrite = settings.profiles.contains_key(&name)
            || settings.untracked_archive_name().as_ref() == Some(&name);
        if allow_overwrite {
            self.io.write_out_sanitized(&format!(
                "Profile `{name}` exists or will be archived. Overwrite? [y/N] "
            ));
            self.io.flush();
            let reply = self
                .io
                .read_line(CancelToken::link_all([&self.lifecycle_cancel, &cancel]))
                .await?;
            if !reply.is_some_and(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "y" | "yes"))
            {
                return Ok(None);
            }
        }
        let profile = ModelProfile {
            provider: Some(preset.name().to_string()),
            api: Some(api),
            base_url: Some(base_url),
            api_key,
            api_key_env: None,
            model: Some(model),
            reasoning: None,
        };
        Ok(Some(SettingsPatch::UpsertProfile {
            name,
            profile,
            activate: true,
            allow_overwrite,
        }))
    }

    /// Arrow-key profile switcher / manager used from `/settings`.
    pub(crate) async fn manage_profiles_menu(
        &self,
        next: &CliSettings,
        cancel: CancelToken,
    ) -> Result<ProfileMenuOutcome, String> {
        use ProfileMenuOutcome::*;
        let names: Vec<String> = next.profiles.keys().cloned().collect();
        let mut labels: Vec<String> = names
            .iter()
            .map(|n| {
                let p = &next.profiles[n];
                let prov = p.provider.as_deref().unwrap_or("deepseek");
                let mdl = p.model.as_deref().unwrap_or("(default)");
                let mark = if next.active_profile.as_deref() == Some(n.as_str()) {
                    " (active)"
                } else {
                    ""
                };
                format!("{n}  ({prov} · {mdl}){mark}")
            })
            .collect();
        let add_idx = labels.len();
        labels.push("+ Add new profile...".to_string());
        let del_idx = if !names.is_empty() {
            let i = labels.len();
            labels.push("- Delete a profile...".to_string());
            Some(i)
        } else {
            None
        };
        let Some(idx) = self
            .io
            .select_menu(
                "Model Profiles (↑/↓ + Enter, Esc to back)",
                &labels,
                cancel.clone(),
            )
            .await?
        else {
            return Ok(Cancelled);
        };
        if idx < names.len() {
            return Ok(Activated(names[idx].clone()));
        }
        if idx == add_idx {
            return Ok(self
                .run_add_profile_wizard(next, cancel)
                .await?
                .map(|patch| Added(Box::new(patch)))
                .unwrap_or(Cancelled));
        }
        if Some(idx) == del_idx {
            if let Some(d_idx) = self
                .io
                .select_menu("Delete which profile?", &names, cancel)
                .await?
            {
                return Ok(Deleted(names[d_idx].clone()));
            }
        }
        Ok(Cancelled)
    }

    /// Copy UTF-8 text to the OS clipboard via a managed child's stdin pipe off the Tokio executor
    /// (zero temporary files on disk).
    pub(crate) async fn copy_to_clipboard(
        &self,
        text: String,
        cancel: CancelToken,
    ) -> Result<(), String> {
        copy_to_clipboard_piped(
            Arc::from(text),
            CancelToken::link_all([&self.lifecycle_cancel, &cancel]),
        )
        .await
    }

    pub(crate) async fn run_local_quick_shell(
        &self,
        cmd: String,
        cancel: CancelToken,
    ) -> Result<String, String> {
        let (_guard, sandboxed, read_only) = if let Some(ctrl) = &self.access_controller {
            let (guard, snap) = ctrl.lock_verified().await?;
            (
                Some(guard),
                snap.sandbox_status.mode == elfin_ir::SandboxModeKind::OfflineSnapshot,
                snap.read_only,
            )
        } else {
            (None, self.config.sandboxed, self.config.read_only)
        };
        if sandboxed {
            return Err("host quick shell is unavailable in sandbox mode".into());
        }
        if read_only {
            return Err("host quick shell is unavailable in --read-only mode".into());
        }
        let cwd = PathBuf::from(self.config.workspace_label.as_deref().unwrap_or("."));
        elfin_tools::run_terminal_command(
            cwd,
            cmd,
            CancelToken::link_all([&self.lifecycle_cancel, &cancel]),
        )
        .await
    }
}

/// Corin drains the pipes independently so a full stdin cannot stall cancellation.
async fn pipe_text_to_command(
    bin: &'static str,
    args: &'static [&'static str],
    text: Arc<str>,
    cancel: CancelToken,
) -> Result<(), String> {
    pipe_text_to_command_with_timeout(bin, args, text, cancel, CLIPBOARD_TIMEOUT).await
}

async fn pipe_text_to_command_with_timeout(
    bin: &'static str,
    args: &'static [&'static str],
    text: Arc<str>,
    cancel: CancelToken,
    timeout: Duration,
) -> Result<(), String> {
    if cancel.is_cancelled() {
        return Err(format!("{bin} cancelled"));
    }
    let mut command = Command::new(bin);
    command.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
        if bin.eq_ignore_ascii_case("powershell") || bin.eq_ignore_ascii_case("pwsh") {
            // Only built-in modules are needed for Set-Clipboard.
            command.env("PSModulePath", "");
        }
    }
    let req = ManagedCommandRequest {
        command,
        stdin: Some(text.as_bytes().to_vec()),
        limits: JobLimits::default(),
        policy: SandboxPolicy::default(),
        // Unix clipboard helpers can leave a background owner after the main process exits.
        unconfirmed_policy: if cfg!(unix) {
            UnconfirmedResourcePolicy::ReleaseAfterMainExit
        } else {
            UnconfirmedResourcePolicy::QuarantineUntilShutdown
        },
        timeout: Some(timeout),
        reap_budget: Duration::from_secs(2),
        max_stdout_bytes: 0,
        max_stderr_bytes: 4096,
    };
    let output = run_managed_command(req, &DefaultProcessLauncher, &CLIPBOARD_REAPER, &cancel)
        .await
        .map_err(|e| format!("invoke {bin}: {e}"))?;
    match output.termination {
        CommandTermination::Cancelled => Err(format!("{bin} cancelled")),
        CommandTermination::TimedOut => {
            Err(format!("{bin} timed out after {}s", timeout.as_secs_f64()))
        }
        CommandTermination::Exited(Some(0)) => match output.reap_status {
            ReapStatus::Failed(reason) => Err(format!("reap {bin}: {reason}")),
            _ => Ok(()),
        },
        CommandTermination::Exited(code) => {
            let status = code.map_or_else(|| "signal".to_string(), |c| c.to_string());
            Err(format!("{bin} failed with status {status}"))
        }
    }
}

#[cfg(windows)]
async fn copy_to_clipboard_piped(text: Arc<str>, cancel: CancelToken) -> Result<(), String> {
    pipe_text_to_command(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; $t = [Console]::In.ReadToEnd(); Set-Clipboard -Value $t",
        ],
        text,
        cancel,
    )
    .await
}

#[cfg(target_os = "macos")]
async fn copy_to_clipboard_piped(text: Arc<str>, cancel: CancelToken) -> Result<(), String> {
    pipe_text_to_command("pbcopy", &[], text, cancel).await
}

#[cfg(all(unix, not(target_os = "macos")))]
async fn copy_to_clipboard_piped(text: Arc<str>, cancel: CancelToken) -> Result<(), String> {
    let mut failures = Vec::new();
    for (bin, args) in [
        ("wl-copy", &[][..]),
        ("xclip", &["-selection", "clipboard"][..]),
        ("xsel", &["--clipboard", "--input"][..]),
    ] {
        match pipe_text_to_command(bin, args, Arc::clone(&text), cancel.clone()).await {
            Ok(()) => return Ok(()),
            Err(err) if cancel.is_cancelled() => return Err(err),
            Err(err) => failures.push(err),
        }
    }
    Err(format!(
        "no clipboard tool succeeded (install wl-copy, xclip, or xsel): {}",
        failures.join("; ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pipe_text_to_command_streams_via_stdin_without_temp_files() {
        let before: BTreeSet<_> = std::fs::read_dir(std::env::temp_dir())
            .expect("read temp_dir")
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("elfin_clip_"))
            .collect();

        // Stream a payload larger than default OS pipe buffers to prove zero deadlock & zero temp files.
        let payload: Arc<str> = Arc::from("secret clipboard payload\n".repeat(4000));
        #[cfg(windows)]
        let res = pipe_text_to_command(
            "powershell",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$null = [Console]::In.ReadToEnd()",
            ],
            payload,
            CancelToken::new(),
        )
        .await;
        #[cfg(not(windows))]
        let res = pipe_text_to_command("cat", &[], payload, CancelToken::new()).await;
        assert!(res.is_ok(), "stdin pipe should succeed: {res:?}");

        let after: BTreeSet<_> = std::fs::read_dir(std::env::temp_dir())
            .expect("read temp_dir")
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("elfin_clip_"))
            .collect();
        assert_eq!(
            before, after,
            "clipboard piping must create zero temp files"
        );
    }

    #[tokio::test]
    async fn clipboard_reports_missing_command_and_nonzero_exit() {
        let missing = "elfin-missing-clipboard-test-command";
        let err = pipe_text_to_command(missing, &[], Arc::from("test"), CancelToken::new())
            .await
            .unwrap_err();
        assert!(
            err.contains(missing) && err.contains("managed spawn failed"),
            "{err}"
        );
        #[cfg(windows)]
        let (bin, args) = ("cmd.exe", &["/D", "/C", "exit", "7"][..]);
        #[cfg(not(windows))]
        let (bin, args) = ("sh", &["-c", "exit 7"][..]);
        let err = pipe_text_to_command(bin, args, Arc::from("test"), CancelToken::new())
            .await
            .unwrap_err();
        assert_eq!(err, format!("{bin} failed with status 7"));
    }

    #[tokio::test]
    async fn full_clipboard_stdin_cannot_block_timeout_or_cancellation() {
        #[cfg(windows)]
        let (bin, args) = (
            "powershell",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-Sleep -Seconds 30",
            ][..],
        );
        #[cfg(not(windows))]
        let (bin, args) = ("sleep", &["30"][..]);
        let payload: Arc<str> = Arc::from("x".repeat(256 * 1024));
        let delay = Duration::from_millis(350);
        for cancel_mid_write in [false, true] {
            let cancel = CancelToken::new();
            let timeout = if cancel_mid_write {
                CLIPBOARD_TIMEOUT
            } else {
                delay
            };
            let write = pipe_text_to_command_with_timeout(
                bin,
                args,
                Arc::clone(&payload),
                cancel.clone(),
                timeout,
            );
            let interrupt = async {
                if cancel_mid_write {
                    tokio::time::sleep(delay).await;
                    cancel.cancel();
                }
            };
            let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(write, interrupt)
            })
            .await
            .expect("full stdin stalled clipboard command cleanup");
            let err = result.unwrap_err();
            if cancel_mid_write {
                assert_eq!(err, format!("{bin} cancelled"));
            } else {
                assert_eq!(err, format!("{bin} timed out after 0.35s"));
            }
        }
    }

    #[tokio::test]
    async fn pipe_text_to_command_enforces_timeout_and_reaps_stalled_child() {
        let payload: Arc<str> = Arc::from("hello");
        #[cfg(windows)]
        let res = pipe_text_to_command_with_timeout(
            "powershell",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$null = [Console]::In.ReadToEnd(); Start-Sleep -Seconds 30",
            ],
            payload,
            CancelToken::new(),
            Duration::from_millis(250),
        )
        .await;
        #[cfg(not(windows))]
        let res = pipe_text_to_command_with_timeout(
            "sh",
            &["-c", "cat >/dev/null; sleep 30"],
            payload,
            CancelToken::new(),
            Duration::from_millis(250),
        )
        .await;
        let err = res.expect_err("stalled clipboard helper must time out and be reaped");
        assert!(err.contains("timed out"), "unexpected error: {err}");
    }
}
