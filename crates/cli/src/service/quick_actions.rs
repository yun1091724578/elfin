use super::core::{engine_error_message, CliService};
use crate::config::{ProviderPreset, ResolvedUiMode};
use crate::editor::FoldInspectEntry;
use crate::render::Renderer;
use crate::settings::CliSettings;
use corin::core::{run_blocking_io, CancelToken};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const MAX_QUICK_SHELL_BYTES: usize = 32 * 1024;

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
                            .write_out(&format!("  ▸ {}\n", item.header_summary()));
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
        match preset {
            ProviderPreset::DeepSeek => {
                push("deepseek-flash");
                push("deepseek-chat");
                push("deepseek-reasoner");
            }
            ProviderPreset::OpenAi => {
                push("gpt-4o");
                push("gpt-4.1");
                push("o3-mini");
            }
            ProviderPreset::Anthropic => {
                push("claude-sonnet-4-20250514");
                push("claude-3-7-sonnet-20250219");
            }
        }
        out
    }

    /// Open interactive `/model` selector menu; returns `Ok(Some(model_id))` when chosen.
    pub(crate) async fn pick_model_interactive(
        &self,
        current_model: &str,
        settings: &CliSettings,
    ) -> Result<Option<String>, String> {
        let candidates = self
            .collect_model_picker_candidates(current_model, settings)
            .await;
        let mut labels: Vec<String> = candidates
            .iter()
            .map(|id| {
                if id == current_model {
                    format!("{id} (active)")
                } else {
                    id.clone()
                }
            })
            .collect();
        labels.push("Custom model ID...".to_string());

        let selected = self
            .io
            .select_menu(
                "Select model (↑/↓ + Enter, Esc to cancel)",
                &labels,
                self.lifecycle_cancel.clone(),
            )
            .await?;

        let Some(idx) = selected else {
            return Ok(None);
        };
        if idx < candidates.len() {
            return Ok(Some(candidates[idx].clone()));
        }
        self.prompt_setting_field("Custom model ID", current_model)
            .await
    }

    /// Query `engine@1::list_sessions` and open interactive `/resume` session selector.
    pub(crate) async fn pick_session_interactive(
        &self,
        current_session: &str,
    ) -> Result<Option<String>, String> {
        let resp = self
            .engine
            .list_sessions_with(self.engine_call_opts())
            .await
            .map_err(|e| engine_error_message(&e))?;
        if resp.session_ids.is_empty() {
            return Err("no saved sessions found".to_string());
        }
        let labels: Vec<String> = resp
            .session_ids
            .iter()
            .map(|id| {
                if id == current_session {
                    format!("{id} (current)")
                } else {
                    id.clone()
                }
            })
            .collect();
        let selected = self
            .io
            .select_menu(
                "Resume session (↑/↓ + Enter, Esc to cancel)",
                &labels,
                self.lifecycle_cancel.clone(),
            )
            .await?;

        Ok(selected.and_then(|idx| resp.session_ids.get(idx).cloned()))
    }

    /// Resolve the most recent saved session ID via `engine@1::list_sessions` for `--continue`.
    pub(crate) async fn resolve_latest_session_id(&self) -> Option<String> {
        let resp = self
            .engine
            .list_sessions_with(self.engine_call_opts())
            .await
            .ok()?;
        resp.session_ids.last().cloned()
    }

    /// Copy UTF-8 text to the OS clipboard off the Tokio executor via `run_blocking_io`.
    pub(crate) async fn copy_to_clipboard(&self, text: String) -> Result<(), String> {
        let cancel = self.lifecycle_cancel.clone();
        run_blocking_io(cancel, move |_| copy_to_clipboard_sync(&text))
            .await
            .map_err(|e| format!("clipboard worker cancelled: {e}"))?
    }

    /// Run a local quick shell command (`!cmd` / `!!cmd`) off the Tokio executor via
    /// `run_blocking_io`, bounded to `MAX_QUICK_SHELL_BYTES`.
    pub(crate) async fn run_local_quick_shell(&self, cmd: String) -> Result<(i32, String), String> {
        let cwd = self.config.workspace_label.as_deref().map(PathBuf::from);
        let cancel = CancelToken::link_all([&self.lifecycle_cancel]);
        run_blocking_io(cancel, move |_| {
            run_local_quick_shell_sync(&cmd, cwd.as_deref())
        })
        .await
        .map_err(|e| format!("local shell worker cancelled: {e}"))?
    }
}

fn copy_to_clipboard_sync(text: &str) -> Result<(), String> {
    let tmp_path = std::env::temp_dir().join(format!(
        "elfin_clip_{}_{}.txt",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::write(&tmp_path, text.as_bytes())
        .map_err(|e| format!("write clipboard temp file: {e}"))?;

    let result = copy_file_to_clipboard(&tmp_path);
    let _ = std::fs::remove_file(&tmp_path);
    result
}

#[cfg(windows)]
fn copy_file_to_clipboard(tmp_path: &std::path::Path) -> Result<(), String> {
    let out = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-Content -LiteralPath $env:ELFIN_CLIP_PATH -Raw -Encoding UTF8 | Set-Clipboard",
        ])
        .env("ELFIN_CLIP_PATH", tmp_path)
        .output()
        .map_err(|e| format!("invoke powershell Set-Clipboard: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "Set-Clipboard failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

#[cfg(target_os = "macos")]
fn copy_file_to_clipboard(tmp_path: &std::path::Path) -> Result<(), String> {
    let file = std::fs::File::open(tmp_path).map_err(|e| format!("open clip tmp: {e}"))?;
    let out = Command::new("pbcopy")
        .stdin(Stdio::from(file))
        .output()
        .map_err(|e| format!("invoke pbcopy: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "pbcopy failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn copy_file_to_clipboard(tmp_path: &std::path::Path) -> Result<(), String> {
    for (bin, args) in [
        ("wl-copy", &[][..]),
        ("xclip", &["-selection", "clipboard"][..]),
        ("xsel", &["--clipboard", "--input"][..]),
    ] {
        let Ok(file) = std::fs::File::open(tmp_path) else {
            return Err("open clip tmp failed".to_string());
        };
        if let Ok(out) = Command::new(bin)
            .args(args)
            .stdin(Stdio::from(file))
            .output()
        {
            if out.status.success() {
                return Ok(());
            }
        }
    }
    Err("no clipboard tool found (install wl-copy, xclip, or xsel)".to_string())
}

fn run_local_quick_shell_sync(
    cmd: &str,
    cwd: Option<&std::path::Path>,
) -> Result<(i32, String), String> {
    #[cfg(windows)]
    let mut command = {
        let mut c = Command::new("cmd");
        c.args(["/C", cmd]);
        c
    };
    #[cfg(not(windows))]
    let mut command = {
        let mut c = Command::new("sh");
        c.args(["-c", cmd]);
        c
    };
    if let Some(dir) = cwd.filter(|d| d.is_dir()) {
        command.current_dir(dir);
    }
    command.stdin(Stdio::null());
    let output = command
        .output()
        .map_err(|e| format!("failed to run `{cmd}`: {e}"))?;
    let code = output.status.code().unwrap_or(-1);
    let mut combined = String::new();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !stdout.is_empty() {
        combined.push_str(&stdout);
    }
    if !stderr.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&stderr);
    }
    if combined.len() > MAX_QUICK_SHELL_BYTES {
        let mut cut = MAX_QUICK_SHELL_BYTES;
        while cut > 0 && !combined.is_char_boundary(cut) {
            cut -= 1;
        }
        combined.truncate(cut);
        combined.push_str("\n[truncated]");
    }
    Ok((code, combined))
}
