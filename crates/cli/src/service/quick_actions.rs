use super::core::{engine_error_message, CliService};
use crate::config::{ProviderPreset, ResolvedUiMode};
use crate::editor::FoldInspectEntry;
use crate::render::Renderer;
use crate::settings::CliSettings;
use corin::core::{run_blocking_io, CancelToken};
use std::collections::BTreeSet;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

const CLIPBOARD_TIMEOUT: Duration = Duration::from_secs(10);
const CLIPBOARD_WRITE_CHUNK_BYTES: usize = 8192;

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

    /// Open interactive `/model` selector menu; returns `Ok(Some(model_id))` when chosen.
    pub(crate) async fn pick_model_interactive(
        &self,
        current_model: &str,
        settings: &CliSettings,
        cancel: CancelToken,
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
                cancel.clone(),
            )
            .await?;

        let Some(idx) = selected else {
            return Ok(None);
        };
        if idx < candidates.len() {
            return Ok(Some(candidates[idx].clone()));
        }
        self.prompt_setting_field("Custom model ID", current_model, cancel)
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
        if self.config.sandboxed {
            return Err("host quick shell is unavailable in sandbox mode".into());
        }
        if self.config.read_only {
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

/// Stream UTF-8 text directly into a clipboard command's stdin inside a single governed blocking
/// task using `corin_process::ManagedChild` (zero raw `Command::spawn`, zero temp files, zero
/// 2-slot blocking-pool deadlock, and `Stdio::null()` on stdout/stderr so forked X11 clipboard
/// daemons like `xclip`/`xsel` exit immediately without hanging).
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
    let join_res = run_blocking_io(cancel, move |task_cancel| -> Result<(), String> {
        if task_cancel.is_cancelled() {
            return Err(format!("{bin} cancelled"));
        }
        let mut cmd = Command::new(bin);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let (mut child, _) = corin_process::sandbox::launch_managed(
            &mut cmd,
            &corin_process::DefaultProcessLauncher,
            &corin_process::SandboxPolicy::default(),
            corin_process::JobLimits::default(),
        )
        .map_err(|e| format!("invoke {bin}: {e}"))?;

        let deadline = Instant::now() + timeout;
        let (mut stdin_opt, _, _) = child.take_stdio();
        let mut write_err: Option<std::io::Error> = None;
        if let Some(mut stdin) = stdin_opt.take() {
            for chunk in text.as_bytes().chunks(CLIPBOARD_WRITE_CHUNK_BYTES) {
                if task_cancel.is_cancelled() {
                    drop(stdin);
                    child.terminate_and_reap();
                    return Err(format!("{bin} cancelled"));
                }
                if Instant::now() >= deadline {
                    drop(stdin);
                    child.terminate_and_reap();
                    return Err(format!("{bin} timed out after {}s", timeout.as_secs()));
                }
                if let Err(err) = stdin.write_all(chunk) {
                    write_err = Some(err);
                    break;
                }
            }
            drop(stdin);
        }

        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    if status.success() {
                        if let Some(err) = write_err {
                            return Err(format!("write stdin to {bin}: {err}"));
                        }
                        return Ok(());
                    }
                    if let Some(err) = write_err {
                        return Err(format!("{bin} failed with status {status} ({err})"));
                    }
                    return Err(format!("{bin} failed with status {status}"));
                }
                Ok(None) => {
                    if task_cancel.is_cancelled() {
                        child.terminate_and_reap();
                        return Err(format!("{bin} cancelled"));
                    }
                    if Instant::now() >= deadline {
                        child.terminate_and_reap();
                        return Err(format!("{bin} timed out after {}s", timeout.as_secs()));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(err) => {
                    child.terminate_and_reap();
                    return Err(format!("wait for {bin}: {err}"));
                }
            }
        }
    })
    .await;

    match join_res {
        Ok(res) => res,
        Err(err) => Err(format!("clipboard worker cancelled: {err}")),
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
    for (bin, args) in [
        ("wl-copy", &[][..]),
        ("xclip", &["-selection", "clipboard"][..]),
        ("xsel", &["--clipboard", "--input"][..]),
    ] {
        if pipe_text_to_command(bin, args, Arc::clone(&text), cancel.clone())
            .await
            .is_ok()
        {
            return Ok(());
        }
    }
    Err("no clipboard tool found (install wl-copy, xclip, or xsel)".to_string())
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
