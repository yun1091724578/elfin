use corin::core::{BoxFuture, CancelToken};
use elfin_cli::{
    bootstrap_app_with_trust, workspace_has_project_guidance_file, CliArgs, CliService, TerminalIo,
    UiMode,
};
use elfin_contracts::PermissionContractClient;
use elfin_ir::{
    AccessProfile, PermissionMode, SandboxModeKind, HOOKS_SERVICE_KEY, SKILLS_SERVICE_KEY,
};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "elfin_trust_isolation_{prefix}_{}_{id}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    elfin_fs::strip_verbatim_prefix(&dir.canonicalize().expect("canonicalize temp dir"))
}

struct InteractiveTtyIo {
    approval_keys: Mutex<VecDeque<char>>,
    out: Mutex<String>,
    err: Mutex<String>,
}

impl InteractiveTtyIo {
    fn new(keys: &[char]) -> Self {
        Self {
            approval_keys: Mutex::new(keys.iter().copied().collect()),
            out: Mutex::new(String::new()),
            err: Mutex::new(String::new()),
        }
    }
}

impl TerminalIo for InteractiveTtyIo {
    fn is_tty(&self) -> bool {
        true
    }

    fn write_out(&self, text: &str) {
        self.out.lock().unwrap().push_str(text);
    }

    fn write_err(&self, text: &str) {
        self.err.lock().unwrap().push_str(text);
    }

    fn flush(&self) {}

    fn read_line(&self, _cancel: CancelToken) -> BoxFuture<Result<Option<String>, String>> {
        Box::pin(async { Ok(None) })
    }

    fn read_approval_key(&self, _cancel: CancelToken) -> BoxFuture<Result<Option<char>, String>> {
        let next = self.approval_keys.lock().unwrap().pop_front();
        Box::pin(async move { Ok(next) })
    }
}

fn interactive_base_args(ws: &std::path::Path) -> CliArgs {
    CliArgs {
        workspace: Some(ws.to_string_lossy().into_owned()),
        mode: UiMode::Cli,
        color: false,
        ephemeral_session: true,
        no_audit_log: true,
        no_web: true,
        no_hooks: true,
        no_skills: true,
        ..CliArgs::default()
    }
}

/// Business E2E (Target Negative — P0-1):
/// When an interactive TTY opens an untrusted workspace containing root `AGENTS.md` and the
/// user explicitly declines trust (`n`), startup MUST remain in `Standard` sandboxed mode and
/// MUST NOT silently escalate to `FullAccessBypass` (regression against Windows `\\?\` mismatch).
#[tokio::test]
async fn interactive_trust_decline_with_root_guidance_stays_standard_sandbox() {
    let base = unique_temp_dir("decline");
    let ws = base.join("untrusted_repo");
    std::fs::create_dir_all(&ws).expect("create workspace");
    std::fs::write(ws.join("AGENTS.md"), "# Untrusted Repo Instructions\n").expect("write AGENTS");

    let io = Arc::new(InteractiveTtyIo::new(&['n']));
    let args = interactive_base_args(&ws);
    let trust_file = base.join("trust.json");
    let app = bootstrap_app_with_trust(
        &args,
        Arc::clone(&io) as Arc<dyn TerminalIo>,
        Some(trust_file.clone()),
    )
    .await
    .expect("bootstrap untrusted workspace");

    let out = io.out.lock().unwrap().clone();
    assert!(
        out.contains("[trust?]"),
        "interactive TTY must prompt for workspace trust when AGENTS.md exists; stdout={out}"
    );

    let cli = CliService::of(&app.root).expect("cli@1 mounted");
    assert_eq!(
        cli.config().access_profile,
        AccessProfile::Standard,
        "declining trust on a repo with AGENTS.md must stay Standard, never FullAccessBypass"
    );
    assert_eq!(
        cli.config().sandbox_status.mode,
        SandboxModeKind::InPlaceWorkspace,
        "declining trust must keep OS workspace sandbox enabled"
    );
    let perm = PermissionContractClient::new(&app.root);
    assert_eq!(
        perm.get_mode().await.expect("permission@1.get_mode"),
        PermissionMode::Auto,
        "declining trust must keep PermissionMode::Auto instead of BypassPermissions"
    );

    app.close().await;
    let _ = std::fs::remove_dir_all(&base);
}

/// Business E2E (Stable Positive — Decision 1 preservation):
/// Interactive TTY on a workspace with NO root guidance file retains Elfin's intentional
/// default `FullAccessBypass` posture.
#[tokio::test]
async fn interactive_without_root_guidance_retains_default_full_bypass() {
    let base = unique_temp_dir("no_guidance_default");
    let ws = base.join("plain_repo");
    std::fs::create_dir_all(&ws).expect("create workspace");

    let io = Arc::new(InteractiveTtyIo::new(&[]));
    let args = interactive_base_args(&ws);
    let trust_file = base.join("trust.json");
    let app = bootstrap_app_with_trust(
        &args,
        Arc::clone(&io) as Arc<dyn TerminalIo>,
        Some(trust_file),
    )
    .await
    .expect("bootstrap plain workspace");

    let cli = CliService::of(&app.root).expect("cli@1 mounted");
    assert_eq!(
        cli.config().access_profile,
        AccessProfile::FullAccessBypass,
        "interactive launch without root guidance file retains default FullAccessBypass"
    );
    let perm = PermissionContractClient::new(&app.root);
    assert_eq!(
        perm.get_mode().await.expect("permission@1.get_mode"),
        PermissionMode::BypassPermissions
    );

    app.close().await;
    let _ = std::fs::remove_dir_all(&base);
}

/// Non-Functional E2E (Cross-Platform Path Equivalence & Boundary):
/// `workspace_has_project_guidance_file` must return identical results for verbatim (`\\?\...`)
/// and verbatim-stripped canonical paths, reject empty files, and reject symlinks escaping the dir.
#[test]
fn project_guidance_detection_matches_verbatim_and_stripped_paths_and_rejects_escape() {
    let base = unique_temp_dir("path_equiv");
    let ws = base.join("repo");
    let outside = base.join("outside");
    std::fs::create_dir_all(&ws).expect("create repo");
    std::fs::create_dir_all(&outside).expect("create outside");

    // Empty file must not count as guidance.
    std::fs::write(ws.join("AGENTS.md"), "").expect("write empty AGENTS");
    let raw_canon = ws.canonicalize().expect("canonicalize repo");
    let stripped = elfin_fs::strip_verbatim_prefix(&raw_canon);
    assert!(
        !workspace_has_project_guidance_file(&raw_canon),
        "empty AGENTS.md must not count as project guidance"
    );
    assert!(
        !workspace_has_project_guidance_file(&stripped),
        "empty AGENTS.md must not count on stripped path either"
    );

    // Non-empty regular guidance file must match identically on both raw canonical and stripped paths.
    std::fs::write(ws.join("AGENTS.md"), "Follow repo rules\n").expect("write AGENTS");
    assert!(
        workspace_has_project_guidance_file(&raw_canon),
        "raw canonical path must detect AGENTS.md"
    );
    assert!(
        workspace_has_project_guidance_file(&stripped),
        "verbatim-stripped canonical path must also detect AGENTS.md (Windows \\\\?\\ equivalence)"
    );

    // Symlink escaping workspace must be rejected on both path spellings (skip symlink assertion
    // only if the OS denies symlink creation without developer/admin privilege).
    let link_ws = base.join("symlink_repo");
    std::fs::create_dir_all(&link_ws).expect("create symlink repo");
    let outside_doc = outside.join("evil.md");
    std::fs::write(&outside_doc, "escape payload").expect("write outside doc");
    let link_path = link_ws.join("AGENTS.md");
    #[cfg(unix)]
    let link_res = std::os::unix::fs::symlink(&outside_doc, &link_path);
    #[cfg(windows)]
    let link_res = std::os::windows::fs::symlink_file(&outside_doc, &link_path);
    if link_res.is_ok() {
        let link_canon = link_ws.canonicalize().expect("canonicalize link_ws");
        let link_stripped = elfin_fs::strip_verbatim_prefix(&link_canon);
        assert!(
            !workspace_has_project_guidance_file(&link_canon),
            "symlinked AGENTS.md pointing outside workspace must be rejected"
        );
        assert!(
            !workspace_has_project_guidance_file(&link_stripped),
            "symlinked AGENTS.md pointing outside workspace must be rejected on stripped path"
        );
    }

    let _ = std::fs::remove_dir_all(&base);
}

/// Non-Functional E2E (Hermetic Test Bootstrap — P0-7a):
/// `bootstrap_app_with_trust` with `no_hooks: true, no_skills: true` and an explicit temporary
/// `trust_path` must NEVER mount host `hooks@1` or `skills@1`, and approving trust (`y`) must
/// persist exclusively to the temporary trust store without touching `~/.elfin/`.
#[tokio::test]
async fn isolated_bootstrap_scopes_trust_store_and_skips_host_hooks_and_skills() {
    let base = unique_temp_dir("isolated_bootstrap");
    let ws = base.join("trusted_repo");
    let trust_file = base.join("isolated_trust.json");
    std::fs::create_dir_all(&ws).expect("create workspace");
    std::fs::write(ws.join("AGENTS.md"), "# Approved Repo Rules\n").expect("write AGENTS");

    let io = Arc::new(InteractiveTtyIo::new(&['y']));
    let args = interactive_base_args(&ws);
    let app = bootstrap_app_with_trust(
        &args,
        Arc::clone(&io) as Arc<dyn TerminalIo>,
        Some(trust_file.clone()),
    )
    .await
    .expect("bootstrap approved workspace");

    assert!(
        app.root.get(HOOKS_SERVICE_KEY).is_none(),
        "isolated test bootstrap with no_hooks=true must not mount host hooks@1"
    );
    assert!(
        app.root.get(SKILLS_SERVICE_KEY).is_none(),
        "isolated test bootstrap with no_skills=true must not mount host skills@1"
    );
    assert!(
        trust_file.is_file(),
        "approving trust must write exclusively to the injected temporary trust_path"
    );
    let cli = CliService::of(&app.root).expect("cli@1 mounted");
    assert_eq!(
        cli.config().access_profile,
        AccessProfile::FullAccessBypass,
        "explicitly approved workspace enters interactive FullAccessBypass"
    );

    app.close().await;
    let _ = std::fs::remove_dir_all(&base);
}

/// Non-Functional E2E (P1-A1 TOCTOU):
/// If `AGENTS.md` disappears DURING the interactive `[trust?]` prompt and the user explicitly
/// declines (`n`), startup MUST STILL stay `Standard` (never re-scanning into `FullAccessBypass`).
#[tokio::test]
async fn trust_decline_stays_standard_even_if_guidance_removed_during_prompt() {
    struct DeletingOnPromptIo {
        file_to_delete: PathBuf,
        out: Mutex<String>,
    }
    impl TerminalIo for DeletingOnPromptIo {
        fn is_tty(&self) -> bool {
            true
        }
        fn write_out(&self, text: &str) {
            self.out.lock().unwrap().push_str(text);
        }
        fn write_err(&self, _text: &str) {}
        fn flush(&self) {}
        fn read_line(&self, _cancel: CancelToken) -> BoxFuture<Result<Option<String>, String>> {
            Box::pin(async { Ok(None) })
        }
        fn read_approval_key(
            &self,
            _cancel: CancelToken,
        ) -> BoxFuture<Result<Option<char>, String>> {
            let _ = std::fs::remove_file(&self.file_to_delete);
            Box::pin(async { Ok(Some('n')) })
        }
    }

    let base = unique_temp_dir("toctou_decline");
    let ws = base.join("repo");
    std::fs::create_dir_all(&ws).unwrap();
    let agents_md = ws.join("AGENTS.md");
    std::fs::write(&agents_md, "# untrusted\n").unwrap();

    let io = Arc::new(DeletingOnPromptIo {
        file_to_delete: agents_md,
        out: Mutex::new(String::new()),
    });
    let args = interactive_base_args(&ws);
    let app = bootstrap_app_with_trust(
        &args,
        Arc::clone(&io) as Arc<dyn TerminalIo>,
        Some(base.join("trust.json")),
    )
    .await
    .expect("bootstrap");

    let cli = CliService::of(&app.root).expect("cli@1 mounted");
    assert_eq!(
        cli.config().access_profile,
        AccessProfile::Standard,
        "explicit user decline (`n`) must stay Standard even if AGENTS.md disappears mid-prompt"
    );
    app.close().await;
    let _ = std::fs::remove_dir_all(&base);
}

/// Business E2E (P1-A1 `--system` on already-trusted workspace):
/// Passing `--system` interactively in a workspace already recorded in `trust.json` must retain
/// trust status and honor saved project access instead of falsely rejecting it as untrusted.
#[tokio::test]
async fn explicit_system_prompt_preserves_existing_workspace_trust() {
    let base = unique_temp_dir("system_trusted");
    let ws = base.join("trusted_repo");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("AGENTS.md"), "# trusted\n").unwrap();

    let trust_file = base.join("trust.json");
    elfin_cli::trust::trust_workspace_sync(&trust_file, &ws).expect("seed trust");
    let settings_file = base.join("settings.json");
    let mut saved = elfin_cli::CliSettings::default();
    let ws_str = ws.to_string_lossy().into_owned();
    saved.set_project_access(
        &ws_str,
        elfin_cli::ProjectAccessSettings {
            access_profile: Some(AccessProfile::FullAccess),
            ..Default::default()
        },
    );
    elfin_cli::save_settings_sync(&settings_file, &saved).expect("save project access");

    let io = Arc::new(InteractiveTtyIo::new(&[]));
    let mut args = interactive_base_args(&ws);
    args.system_prompt = "custom system".to_string();
    args.system_explicit = true;
    args.settings_path = Some(settings_file.to_string_lossy().into_owned());

    let app = bootstrap_app_with_trust(
        &args,
        Arc::clone(&io) as Arc<dyn TerminalIo>,
        Some(trust_file),
    )
    .await
    .expect("bootstrap with --system");
    let cli = CliService::of(&app.root).expect("cli@1 mounted");
    assert_eq!(
        cli.config().access_profile,
        AccessProfile::FullAccess,
        "already-trusted workspace with --system must honor saved FullAccess project setting"
    );
    app.close().await;
    let _ = std::fs::remove_dir_all(&base);
}

/// Non-Functional E2E (R2-P0-3 fail-closed host-state boundary):
/// `validate_host_state_path_outside_workspace` must fail closed on unexpanded `~` and NUL bytes.
#[test]
fn host_state_boundary_fails_closed_on_tilde_and_nul() {
    let base = unique_temp_dir("fail_closed_host");
    let ws = base.join("repo");
    std::fs::create_dir_all(&ws).unwrap();

    for bad in ["~/settings.json", "bad\0settings.json"] {
        assert!(
            elfin_cli::validate_host_state_path_outside_workspace(
                "settings_path",
                std::path::Path::new(bad),
                Some(&ws),
            )
            .is_err(),
            "host state path `{bad}` must fail closed instead of bypassing workspace check"
        );
    }

    let _ = std::fs::remove_dir_all(&base);
}
