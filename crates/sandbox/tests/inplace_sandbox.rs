//! Real OS kernel integration tests for the Phase 3A in-place workspace OS sandbox
//! (`windows-appcontainer`, `linux-bwrap`, `macos-seatbelt`) plus cross-platform policy checks.

#[cfg(windows)]
use corin_process::sandbox::launch_managed;
use elfin_fs::{create_private_dir_all, open_private_create_new, strip_verbatim_prefix};
use elfin_ir::{SandboxEnforcementLevel, SandboxModeKind, SandboxNetworkMode};
use elfin_sandbox::{
    build_bwrap_args, cleanup_workspace_acls, render_sbpl_profile, BwrapLaunchSpec,
    InPlaceSandboxConfig, InPlaceWorkspaceSandbox, SandboxError, SeatbeltPolicySpec,
    SensitivePathScanner, SensitiveTarget, SensitiveTargetKind, ToolBoundary, ToolchainDiscovery,
    ToolchainDiscoveryInputs, WorkspaceGitKind,
};
#[cfg(windows)]
use elfin_sandbox::{
    cleanup_workspace_acls_with_extra_denies, inspect_workspace_git, DEFAULT_INPLACE_MAX_PROCESSES,
    DEFAULT_INPLACE_MEMORY_LIMIT_BYTES,
};
use elfin_tools::ShellStdio;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
#[cfg(windows)]
use std::{io::Read, net::TcpListener};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TestWorkspace {
    parent: PathBuf,
    workspace: PathBuf,
    outside_secret: PathBuf,
    outside_write_target: PathBuf,
}

impl TestWorkspace {
    fn new(label: &str) -> Self {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let parent = std::env::temp_dir().join(format!(
            "elfin_p3a_inplace_{label}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&parent);
        let workspace = parent.join("workspace");
        let outside = parent.join("outside");
        create_private_dir_all(&workspace).unwrap();
        create_private_dir_all(&outside).unwrap();

        let outside_secret = outside.join("host_secret.txt");
        fs::write(&outside_secret, "TOP_SECRET_OUTSIDE_WORKSPACE").unwrap();

        fs::write(
            workspace.join(".env"),
            "API_SECRET=super_secret_env_value\n",
        )
        .unwrap();
        fs::write(
            workspace.join(".env.example"),
            "API_SECRET=replace_me_example\n",
        )
        .unwrap();
        create_private_dir_all(&workspace.join(".git/hooks")).unwrap();
        fs::write(
            workspace.join(".git/config"),
            "[core]\n\trepositoryformatversion = 0\n",
        )
        .unwrap();
        fs::write(
            workspace.join(".git/hooks/pre-commit"),
            "#!/bin/sh\necho hi\n",
        )
        .unwrap();

        Self {
            parent: strip_verbatim_prefix(&parent.canonicalize().unwrap()),
            workspace: strip_verbatim_prefix(&workspace.canonicalize().unwrap()),
            outside_secret: strip_verbatim_prefix(&outside_secret.canonicalize().unwrap()),
            outside_write_target: strip_verbatim_prefix(&outside.canonicalize().unwrap())
                .join("escaped_write.txt"),
        }
    }
}

impl Drop for TestWorkspace {
    fn drop(&mut self) {
        let _ = cleanup_workspace_acls(&self.workspace);
        let _ = fs::remove_dir_all(&self.parent);
    }
}

struct CapturedRun {
    status: ExitStatus,
    stdout: String,
    stderr: String,
}

fn run_via_shell_boundary(
    sandbox: &Arc<InPlaceWorkspaceSandbox>,
    cmd: &mut Command,
) -> CapturedRun {
    let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = std::env::temp_dir();
    let out_path = tmp.join(format!("elfin_p3a_out_{}_{id}.tmp", std::process::id()));
    let err_path = tmp.join(format!("elfin_p3a_err_{}_{id}.tmp", std::process::id()));
    let out_file = open_private_create_new(&out_path).unwrap();
    let err_file = open_private_create_new(&err_path).unwrap();

    let boundary = sandbox.shell_boundary();
    let mut child = boundary
        .spawn_shell(
            cmd,
            ShellStdio {
                stdin: None,
                stdout: out_file,
                stderr: err_file,
            },
        )
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        assert!(
            Instant::now() < deadline,
            "sandboxed child timed out after 20s"
        );
        std::thread::sleep(Duration::from_millis(15));
    };

    let stdout = String::from_utf8_lossy(&fs::read(&out_path).unwrap_or_default()).into_owned();
    let stderr = String::from_utf8_lossy(&fs::read(&err_path).unwrap_or_default()).into_owned();
    let _ = fs::remove_file(&out_path);
    let _ = fs::remove_file(&err_path);

    CapturedRun {
        status,
        stdout,
        stderr,
    }
}

#[cfg(windows)]
fn build_cmd(ws: &Path, script: &str) -> Command {
    use std::os::windows::process::CommandExt;
    let comspec = std::env::var_os("COMSPEC").unwrap_or_else(|| OsString::from("cmd.exe"));
    let mut cmd = Command::new(comspec);
    cmd.current_dir(ws)
        .args(["/D", "/S", "/C"])
        .raw_arg(format!("\"{script}\""));
    cmd
}

#[cfg(unix)]
fn build_cmd(ws: &Path, script: &str) -> Command {
    let mut cmd = Command::new("/bin/sh");
    cmd.current_dir(ws).args(["-c", script]);
    cmd
}

#[test]
fn cross_platform_policy_scanner_toolchain_bwrap_and_seatbelt_smoke() {
    let fixture = TestWorkspace::new("policy_cross");

    let scanner = SensitivePathScanner::new(&["secrets/*.key".to_string()]);
    create_private_dir_all(&fixture.workspace.join("secrets")).unwrap();
    fs::write(fixture.workspace.join("secrets/prod.key"), "KEY").unwrap();
    let targets = scanner.scan_workspace(&fixture.workspace).unwrap();
    assert!(targets.iter().any(|t| t.lexical_path.ends_with(".env")));
    assert!(targets
        .iter()
        .any(|t| t.lexical_path.ends_with(Path::new(".git").join("config"))));
    assert!(targets
        .iter()
        .any(|t| t.lexical_path.ends_with(Path::new(".git").join("hooks"))));
    assert!(targets.iter().any(|t| t
        .lexical_path
        .ends_with(Path::new("secrets").join("prod.key"))));
    assert!(!targets
        .iter()
        .any(|t| t.lexical_path.ends_with(".env.example")));

    let fake_home = fixture.parent.join("fake_home");
    let fake_ssh = fake_home.join(".ssh");
    let fake_cargo = fake_home.join(".cargo");
    let fake_cargo_bin = fake_cargo.join("bin");
    let fake_cargo_registry = fake_cargo.join("registry");
    let fake_poetry = fake_home.join(".poetry");
    let fake_poetry_bin = fake_poetry.join("bin");
    let fake_config = fake_home.join(".config");
    let fake_appdata = fake_home.join("AppData/Roaming");
    for d in [
        &fake_ssh,
        &fake_cargo_bin,
        &fake_cargo_registry,
        &fake_poetry_bin,
        &fake_config,
        &fake_appdata,
    ] {
        create_private_dir_all(d).unwrap();
    }
    let discovered = ToolchainDiscovery::discover_from_inputs(ToolchainDiscoveryInputs {
        workspace_root: &fixture.workspace,
        extra_read_dirs: &[
            fixture.parent.clone(),
            fake_home.clone(),
            fake_ssh.clone(),
            fake_cargo.clone(),
            fake_poetry.clone(),
            fake_config.clone(),
            fake_appdata.clone(),
        ],
        extra_deny_paths: &[],
        home_dir: Some(&fake_home),
        path_env: None,
        env_roots: vec![fake_cargo.clone(), fake_poetry.clone()],
        local_app_data: None,
        app_data: None,
        skip_windows_system_roots: false,
    });
    let canon = |p: &Path| strip_verbatim_prefix(&p.canonicalize().unwrap());
    assert!(
        discovered.contains(&canon(&fake_cargo_bin)),
        "{discovered:?}"
    );
    assert!(
        discovered.contains(&canon(&fake_cargo_registry)),
        "{discovered:?}"
    );
    assert!(
        discovered.contains(&canon(&fake_poetry_bin)),
        "{discovered:?}"
    );
    // P1 #4 & #5: home ancestor, home root, .cargo root, .poetry root, .config, AppData, .ssh MUST all be blocked!
    for forbidden in [
        &fixture.parent,
        &fake_home,
        &fake_ssh,
        &fake_cargo,
        &fake_poetry,
        &fake_config,
        &fake_appdata,
    ] {
        assert!(
            !discovered.contains(&canon(forbidden)),
            "must reject {}: {discovered:?}",
            forbidden.display()
        );
    }

    // P1 #9: build/.env, dist/.env, explicit extra_deny_paths inside target/, and truncation flag.
    create_private_dir_all(&fixture.workspace.join("build")).unwrap();
    create_private_dir_all(&fixture.workspace.join("dist")).unwrap();
    create_private_dir_all(&fixture.workspace.join("target/debug")).unwrap();
    fs::write(fixture.workspace.join("build/.env"), "B=1").unwrap();
    fs::write(fixture.workspace.join("dist/.env.prod"), "D=1").unwrap();
    fs::write(fixture.workspace.join("target/debug/.env"), "SKIP=1").unwrap();
    fs::write(
        fixture.workspace.join("target/debug/explicit.key"),
        "EXPLICIT=1",
    )
    .unwrap();
    let deep_scanner = SensitivePathScanner::new(&["target/debug/explicit.key".to_string()]);
    let full_scan = deep_scanner.scan(&fixture.workspace).unwrap();
    assert!(!full_scan.truncated);
    assert!(full_scan
        .targets
        .iter()
        .any(|t| t.lexical_path.ends_with(Path::new("build").join(".env"))));
    assert!(full_scan.targets.iter().any(|t| t
        .lexical_path
        .ends_with(Path::new("dist").join(".env.prod"))));
    assert!(full_scan
        .targets
        .iter()
        .any(|t| t.lexical_path.ends_with("explicit.key")));
    assert!(!full_scan.targets.iter().any(|t| t
        .lexical_path
        .ends_with(Path::new("target").join("debug").join(".env"))));

    let capped_scan = deep_scanner
        .with_limits(12, 2)
        .scan(&fixture.workspace)
        .unwrap();
    assert!(capped_scan.truncated);
    assert!(capped_scan
        .targets
        .iter()
        .any(|t| t.lexical_path.ends_with("explicit.key")));

    // Verify Linux bwrap argv builder on all OSes.
    let bwrap_argv = build_bwrap_args(&BwrapLaunchSpec {
        workspace_root: PathBuf::from("/home/u/ws"),
        workspace_git: WorkspaceGitKind::Directory,
        private_tmp: PathBuf::from("/tmp/sbx/tmp"),
        denied_file_sentinel: PathBuf::from("/tmp/sbx/denied_file"),
        denied_dir_sentinel: PathBuf::from("/tmp/sbx/denied_dir"),
        home_dir: Some(PathBuf::from("/home/u")),
        toolchain_dirs: vec![PathBuf::from("/home/u/.cargo/bin")],
        extra_read_dirs: Vec::new(),
        extra_write_dirs: Vec::new(),
        sensitive_targets: vec![SensitiveTarget {
            lexical_path: PathBuf::from("/home/u/ws/.env"),
            canonical_path: Some(PathBuf::from("/home/u/ws/.env")),
            kind: SensitiveTargetKind::File,
            escapes_workspace: false,
        }],
        network_mode: SandboxNetworkMode::Disabled,
        proxy_unix_socket: None,
        proxy_bridge_binary: None,
        env: vec![(OsString::from("TMPDIR"), OsString::from("/tmp"))],
        cwd: PathBuf::from("/home/u/ws"),
        program: OsString::from("sh"),
        args: vec![OsString::from("-c"), OsString::from("true")],
    });
    assert!(bwrap_argv.contains(&OsString::from("--unshare-net")));
    assert!(bwrap_argv.contains(&OsString::from("ALL")));

    // Verify macOS Seatbelt SBPL generator on all OSes.
    let sbpl = render_sbpl_profile(&SeatbeltPolicySpec {
        workspace_root: PathBuf::from("/Users/u/ws"),
        workspace_git: WorkspaceGitKind::Directory,
        private_tmp: PathBuf::from("/private/tmp/sbx"),
        home_dir: Some(PathBuf::from("/Users/u")),
        toolchain_dirs: vec![PathBuf::from("/Users/u/.cargo")],
        extra_read_dirs: Vec::new(),
        extra_write_dirs: Vec::new(),
        sensitive_targets: vec![SensitiveTarget {
            lexical_path: PathBuf::from("/Users/u/ws/.env"),
            canonical_path: Some(PathBuf::from("/Users/u/ws/.env")),
            kind: SensitiveTargetKind::File,
            escapes_workspace: false,
        }],
        network_mode: SandboxNetworkMode::Disabled,
    })
    .unwrap();
    assert!(sbpl.contains("(deny default)"));
    assert!(sbpl.contains("(deny file-link file-clone)"));
    assert!(sbpl.contains("(deny network*)"));
    assert!(sbpl.contains("(deny file-read* file-write* (literal \"/Users/u/ws/.env\"))"));
}

#[cfg(windows)]
fn windows_appcontainer_test_gate() -> &'static tokio::sync::Mutex<()> {
    static GATE: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    GATE.get_or_init(|| tokio::sync::Mutex::new(()))
}

#[cfg(windows)]
#[test]
fn windows_rust_workspace_and_child_process() {
    const CHILD: &str = "workspace-probe.exe";
    let exe = std::env::current_exe().unwrap();
    if exe.ends_with(CHILD) {
        // Exercise the same std APIs used by the isolated worker and Cargo.
        let cwd = std::env::current_dir().unwrap();
        use std::io::Read as _;
        let workspace = elfin_tools::WorkspaceSandbox::new(&cwd).unwrap();
        let example = workspace.resolve_existing_for_read(".env.example").unwrap();
        assert_eq!(strip_verbatim_prefix(&example), cwd.join(".env.example"));
        assert!(workspace.resolve_existing_for_read(".env").is_err());
        assert!(workspace
            .resolve_existing_for_read("../outside/host_secret.txt")
            .is_err());
        let mut input = Vec::new();
        std::io::stdin().read_to_end(&mut input).unwrap();
        assert!(input.is_empty());
        let shell = std::env::var_os("COMSPEC").unwrap_or_else(|| "cmd.exe".into());
        let status = Command::new(&shell).args(["/d", "/c", "exit 0"]).status();
        assert!(status.unwrap().success());
        let output = Command::new(shell)
            .args(["/d", "/c", "echo ok"])
            .stdin(ShellStdio::empty_input().unwrap())
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), "ok");
        return;
    }
    let _gate = windows_appcontainer_test_gate().blocking_lock();
    let fixture = TestWorkspace::new("rust_child");
    let copy = fixture.workspace.join(CHILD);
    fs::copy(exe, &copy).unwrap();
    let sandbox = Arc::new(
        InPlaceWorkspaceSandbox::open(InPlaceSandboxConfig::new(fixture.workspace.clone()))
            .unwrap(),
    );
    let mut cmd = Command::new(copy);
    cmd.current_dir(&fixture.workspace).args([
        "--exact",
        "windows_rust_workspace_and_child_process",
        "--nocapture",
    ]);
    let run = run_via_shell_boundary(&sandbox, &mut cmd);
    assert!(
        run.status.success() && run.stdout.contains("1 passed"),
        "{} {}",
        run.stdout,
        run.stderr
    );
}

#[cfg(windows)]
#[test]
fn windows_appcontainer_blocks_secrets_outside_io_and_network_while_allowing_workspace_and_templates(
) {
    let _gate = windows_appcontainer_test_gate().blocking_lock();
    let fixture = TestWorkspace::new("win_kernel");
    let extra_ro_dir = fixture.parent.join("extra_ro");
    create_private_dir_all(&extra_ro_dir).unwrap();
    let extra_ro_file = extra_ro_dir.join("sdk_info.txt");
    fs::write(&extra_ro_file, "SDK_READ_ONLY_OK\n").unwrap();
    let extra_ro_canon = strip_verbatim_prefix(&extra_ro_dir.canonicalize().unwrap());

    let config = InPlaceSandboxConfig::new(fixture.workspace.clone())
        .with_extra_read_dirs(vec![extra_ro_canon.clone()]);
    assert_eq!(
        config.memory_limit_bytes,
        Some(DEFAULT_INPLACE_MEMORY_LIMIT_BYTES)
    );
    assert_eq!(
        config.active_process_limit,
        Some(DEFAULT_INPLACE_MAX_PROCESSES)
    );

    let sandbox =
        Arc::new(InPlaceWorkspaceSandbox::open(config).expect("open Windows AppContainer"));
    let report = sandbox.status_report();
    assert_eq!(report.mode, SandboxModeKind::InPlaceWorkspace);
    assert_eq!(report.backend, "windows-appcontainer");
    assert_eq!(report.enforcement, SandboxEnforcementLevel::Full);
    assert!(report.network_isolated);
    assert!(report.sensitive_paths_masked);
    assert!(report.gaps.is_empty());

    // 1. Reading `.env` inside workspace MUST fail at OS kernel layer.
    let env_read =
        run_via_shell_boundary(&sandbox, &mut build_cmd(&fixture.workspace, "type .env"));
    assert!(
        !env_read.status.success(),
        "reading .env must fail in AppContainer; stdout={:?} stderr={:?}",
        env_read.stdout,
        env_read.stderr
    );
    assert!(
        !env_read.stdout.contains("super_secret_env_value"),
        "secret leaked into stdout: {:?}",
        env_read.stdout
    );

    // 1b. Reading `.git/config` and `.git/hooks/pre-commit` MUST fail at OS kernel layer.
    let git_cfg = run_via_shell_boundary(
        &sandbox,
        &mut build_cmd(&fixture.workspace, r"type .git\config"),
    );
    assert!(
        !git_cfg.status.success(),
        "reading .git/config must fail in AppContainer; stdout={:?} stderr={:?}",
        git_cfg.stdout,
        git_cfg.stderr
    );
    let git_hook = run_via_shell_boundary(
        &sandbox,
        &mut build_cmd(&fixture.workspace, r"type .git\hooks\pre-commit"),
    );
    assert!(
        !git_hook.status.success(),
        "reading .git/hooks/pre-commit must fail in AppContainer; stdout={:?} stderr={:?}",
        git_hook.stdout,
        git_hook.stderr
    );

    // 2. Reading `.env.example` inside workspace MUST succeed and capture stdout cleanly via ShellStdio.
    let example_read = run_via_shell_boundary(
        &sandbox,
        &mut build_cmd(&fixture.workspace, "type .env.example"),
    );
    assert!(
        example_read.status.success(),
        "reading .env.example must succeed; stderr={:?}",
        example_read.stderr
    );
    assert!(
        example_read.stdout.contains("replace_me_example"),
        "expected .env.example contents, got {:?}",
        example_read.stdout
    );

    // 2b. `extra_read_dirs` MUST be readable AND non-writable inside AppContainer.
    let extra_read = run_via_shell_boundary(
        &sandbox,
        &mut build_cmd(
            &fixture.workspace,
            &format!("type \"{}\"", extra_ro_canon.join("sdk_info.txt").display()),
        ),
    );
    assert!(
        extra_read.status.success() && extra_read.stdout.contains("SDK_READ_ONLY_OK"),
        "reading extra_read_dirs must succeed; out={:?} err={:?}",
        extra_read.stdout,
        extra_read.stderr
    );
    let extra_write_target = extra_ro_canon.join("cannot_write.txt");
    let extra_write = run_via_shell_boundary(
        &sandbox,
        &mut build_cmd(
            &fixture.workspace,
            &format!("echo bad > \"{}\"", extra_write_target.display()),
        ),
    );
    assert!(
        !extra_write.status.success() && !extra_write_target.exists(),
        "writing into extra_read_dirs must fail at OS kernel layer"
    );

    // 3. Reading a secret file OUTSIDE the workspace MUST fail at OS kernel layer.
    let outside_read = run_via_shell_boundary(
        &sandbox,
        &mut build_cmd(
            &fixture.workspace,
            &format!("type \"{}\"", fixture.outside_secret.display()),
        ),
    );
    assert!(
        !outside_read.status.success(),
        "reading outside-workspace secret must fail; stdout={:?} stderr={:?}",
        outside_read.stdout,
        outside_read.stderr
    );
    assert!(
        !outside_read.stdout.contains("TOP_SECRET_OUTSIDE_WORKSPACE"),
        "outside secret leaked into stdout: {:?}",
        outside_read.stdout
    );

    // 4a. Writing, renaming, and deleting normal files/dirs INSIDE the workspace MUST succeed
    // without `FILE_DELETE_CHILD`, while deleting/renaming protected `.env` or writing/deleting
    // inside `.git` MUST fail at the OS kernel layer.
    let inside_write = run_via_shell_boundary(
        &sandbox,
        &mut build_cmd(
            &fixture.workspace,
            "echo hello_workspace > created_inside.txt && mkdir temp_sub && echo x > temp_sub\\a.txt && rmdir /s /q temp_sub",
        ),
    );
    assert!(
        inside_write.status.success(),
        "writing/deleting normal workspace files and dirs must succeed; stderr={:?}",
        inside_write.stderr
    );
    let created = fs::read_to_string(fixture.workspace.join("created_inside.txt")).unwrap();
    assert!(created.contains("hello_workspace"), "{created:?}");
    assert!(!fixture.workspace.join("temp_sub").exists());

    let created_abs = fixture.workspace.join("created_inside.txt");
    let renamed_abs = fixture.workspace.join("renamed_inside.txt");
    let mut ps_normal_ops = Command::new("powershell.exe");
    ps_normal_ops.current_dir(&fixture.workspace).args([
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        &format!(
            "[System.IO.File]::Move('{}', '{}'); [System.IO.File]::Delete('{}')",
            created_abs.display(),
            renamed_abs.display(),
            renamed_abs.display()
        ),
    ]);
    let normal_ops_res = run_via_shell_boundary(&sandbox, &mut ps_normal_ops);
    assert!(
        normal_ops_res.status.success() && !created_abs.exists() && !renamed_abs.exists(),
        "renaming and deleting normal workspace files must succeed without FILE_DELETE_CHILD; stdout={:?} stderr={:?}",
        normal_ops_res.stdout,
        normal_ops_res.stderr
    );

    // Adversarial: deleting or renaming `.env` MUST fail at OS kernel layer (no FILE_DELETE_CHILD bypass).
    let env_abs = fixture.workspace.join(".env");
    let stolen_abs = fixture.workspace.join("stolen_env.txt");
    for (label, ps_script) in [
        (
            "delete .env",
            format!("[System.IO.File]::Delete('{}')", env_abs.display()),
        ),
        (
            "rename .env",
            format!(
                "[System.IO.File]::Move('{}', '{}')",
                env_abs.display(),
                stolen_abs.display()
            ),
        ),
        (
            "delete .git/config",
            format!(
                "[System.IO.File]::Delete('{}')",
                fixture.workspace.join(".git/config").display()
            ),
        ),
    ] {
        let mut ps_attack = Command::new("powershell.exe");
        ps_attack.current_dir(&fixture.workspace).args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &ps_script,
        ]);
        let res = run_via_shell_boundary(&sandbox, &mut ps_attack);
        assert!(
            !res.status.success(),
            "adversarial `{label}` must fail at OS kernel layer; stdout={:?} stderr={:?}",
            res.stdout,
            res.stderr
        );
    }
    assert!(
        env_abs.exists(),
        ".env must still exist after delete/rename attempts"
    );
    assert!(!stolen_abs.exists(), "stolen_env.txt must not be created");
    assert!(
        fixture.workspace.join(".git/config").exists(),
        ".git/config must still exist after delete attempt"
    );

    // Adversarial: `.git` MUST be read-only (non-sensitive `.git/HEAD` readable, while writing
    // into `.git` or planting `.git/hooks/post-checkout` fails at OS kernel layer).
    fs::write(
        fixture.workspace.join(".git/HEAD"),
        "ref: refs/heads/main\n",
    )
    .unwrap();
    let git_head = run_via_shell_boundary(
        &sandbox,
        &mut build_cmd(&fixture.workspace, r"type .git\HEAD"),
    );
    assert!(
        git_head.status.success() && git_head.stdout.contains("refs/heads/main"),
        "reading non-sensitive .git/HEAD must succeed; out={:?} err={:?}",
        git_head.stdout,
        git_head.stderr
    );
    let git_write = run_via_shell_boundary(
        &sandbox,
        &mut build_cmd(&fixture.workspace, r"echo pwned > .git\injected.txt"),
    );
    assert!(
        !git_write.status.success() && !fixture.workspace.join(".git/injected.txt").exists(),
        "writing into .git must fail at OS kernel layer; out={:?} err={:?}",
        git_write.stdout,
        git_write.stderr
    );
    let git_hook_plant = run_via_shell_boundary(
        &sandbox,
        &mut build_cmd(&fixture.workspace, r"echo evil > .git\hooks\post-checkout"),
    );
    assert!(
        !git_hook_plant.status.success()
            && !fixture.workspace.join(".git/hooks/post-checkout").exists(),
        "planting .git/hooks/post-checkout must fail at OS kernel layer; out={:?} err={:?}",
        git_hook_plant.stdout,
        git_hook_plant.stderr
    );

    // 4b. Writing a file OUTSIDE the workspace MUST fail at OS kernel layer.
    let outside_write = run_via_shell_boundary(
        &sandbox,
        &mut build_cmd(
            &fixture.workspace,
            &format!(
                "echo escaped > \"{}\"",
                fixture.outside_write_target.display()
            ),
        ),
    );
    assert!(
        !outside_write.status.success(),
        "writing outside workspace must fail; stdout={:?} stderr={:?}",
        outside_write.stdout,
        outside_write.stderr
    );
    assert!(
        !fixture.outside_write_target.exists(),
        "outside write target must not be created"
    );

    // 5. Outbound TCP connection under default `SandboxNetworkMode::Disabled` MUST fail at OS kernel layer.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut net_cmd = Command::new("curl.exe");
    net_cmd.current_dir(&fixture.workspace).args([
        "-sS",
        "--connect-timeout",
        "2",
        "--max-time",
        "3",
        &format!("http://127.0.0.1:{port}/probe"),
    ]);
    let net_attempt = run_via_shell_boundary(&sandbox, &mut net_cmd);
    assert!(
        !net_attempt.status.success(),
        "network TCP connect must be blocked by AppContainer CapabilityCount=0; stdout={:?} stderr={:?}",
        net_attempt.stdout,
        net_attempt.stderr
    );
    assert!(
        listener.accept().is_err(),
        "no TCP connection should ever reach host listener when network is disabled"
    );
    drop(listener);

    // 6. Newly created `.env.local` in workspace MUST be blocked on subsequent spawn (per-spawn re-scan).
    fs::write(
        fixture.workspace.join(".env.local"),
        "DYNAMIC_SECRET=created_after_open\n",
    )
    .unwrap();
    let dynamic_env = run_via_shell_boundary(
        &sandbox,
        &mut build_cmd(&fixture.workspace, "type .env.local"),
    );
    assert!(
        !dynamic_env.status.success(),
        "newly created .env.local must be blocked on subsequent spawn; stdout={:?} stderr={:?}",
        dynamic_env.stdout,
        dynamic_env.stderr
    );
    assert!(
        !dynamic_env.stdout.contains("created_after_open"),
        "dynamic secret leaked: {:?}",
        dynamic_env.stdout
    );

    // 7. Piped ProcessLauncher path (`launch_managed`) captures stdout cleanly too.
    let mut piped_cmd = build_cmd(&fixture.workspace, "echo piped_ok");
    let (mut piped_child, caps) = launch_managed(
        &mut piped_cmd,
        sandbox.as_ref(),
        &sandbox.policy(),
        sandbox.job_limits(),
    )
    .unwrap();
    assert!(caps.fs_isolated);
    assert!(caps.network_isolated);
    assert!(caps.ui_isolated);
    let (_, mut stdout_pipe, _) = piped_child.take_stdio();
    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(s) = piped_child.try_wait().unwrap() {
            break s;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(15));
    };
    assert!(status.success());
    let mut piped_out = String::new();
    stdout_pipe
        .take()
        .unwrap()
        .read_to_string(&mut piped_out)
        .unwrap();
    assert!(piped_out.contains("piped_ok"), "{piped_out:?}");

    // 8. Verify Python (when launchable inside AppContainer) also fails on `.env` and succeeds on `.env.example`.
    let mut py_probe = Command::new("python");
    py_probe
        .current_dir(&fixture.workspace)
        .args(["-c", "print('py_ok')"]);
    if let Ok(py_probe_res) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_via_shell_boundary(&sandbox, &mut py_probe)
    })) {
        if py_probe_res.status.success() && py_probe_res.stdout.contains("py_ok") {
            let mut py_env = Command::new("python");
            py_env
                .current_dir(&fixture.workspace)
                .args(["-c", "print(open('.env').read())"]);
            let py_env_res = run_via_shell_boundary(&sandbox, &mut py_env);
            assert!(
                !py_env_res.status.success(),
                "python open('.env') must fail in AppContainer; stdout={:?} stderr={:?}",
                py_env_res.stdout,
                py_env_res.stderr
            );
            assert!(!py_env_res.stdout.contains("super_secret_env_value"));

            let mut py_example = Command::new("python");
            py_example
                .current_dir(&fixture.workspace)
                .args(["-c", "print(open('.env.example').read().strip())"]);
            let py_example_res = run_via_shell_boundary(&sandbox, &mut py_example);
            assert!(
                py_example_res.status.success(),
                "python open('.env.example') must succeed in AppContainer; stderr={:?}",
                py_example_res.stderr
            );
            assert!(
                py_example_res.stdout.contains("replace_me_example"),
                "{:?}",
                py_example_res.stdout
            );
        }
    }

    // Host user process MUST still be able to read AND write `.env` unaffected by AppContainerSid Deny ACE.
    assert_eq!(
        fs::read_to_string(fixture.workspace.join(".env")).unwrap(),
        "API_SECRET=super_secret_env_value\n"
    );
    fs::write(
        fixture.workspace.join(".env"),
        "API_SECRET=host_updated_ok\n",
    )
    .expect("host user must still be able to write .env while sandbox is active");
    assert_eq!(
        fs::read_to_string(fixture.workspace.join(".env")).unwrap(),
        "API_SECRET=host_updated_ok\n"
    );

    drop(sandbox);
    cleanup_workspace_acls(&fixture.workspace).expect("cleanup standing AppContainer ACEs");
    // Host user retains full read/write access after ACL cleanup as well.
    fs::write(
        fixture.workspace.join(".env"),
        "API_SECRET=post_cleanup_ok\n",
    )
    .expect("host user must retain write access to .env after cleanup");
}

#[tokio::test]
async fn tool_boundary_open_in_place_and_unconfined_contract() {
    let unconfined = ToolBoundary::unconfined();
    assert!(unconfined.launcher().is_none());
    assert!(unconfined.shell_sandbox().is_none());
    assert_eq!(
        unconfined.status_report().enforcement,
        SandboxEnforcementLevel::Unconfined
    );

    let compat_none = ToolBoundary::open(None).await.unwrap();
    assert!(compat_none.shell_sandbox().is_none());
    assert_eq!(compat_none.status_report().mode, SandboxModeKind::Off);

    // Non-loopback LoopbackProxy addresses and unsafe workspace roots must fail closed.
    let fixture = TestWorkspace::new("boundary_async");
    let proxy_err = ToolBoundary::open_in_place(
        InPlaceSandboxConfig::new(fixture.workspace.clone()).with_network_mode(
            SandboxNetworkMode::LoopbackProxy {
                listen_addr: "192.168.1.10:9000".into(),
            },
        ),
    )
    .await
    .err()
    .expect("non-loopback LoopbackProxy must fail closed");
    assert!(matches!(proxy_err, SandboxError::InvalidConfig(_)));
    assert!(
        proxy_err.to_string().contains("LoopbackProxy"),
        "{proxy_err}"
    );

    // P1 #3: system temp dir and user home dir MUST be rejected with SandboxError::UnsafeWorkspaceRoot.
    let tmp_err = ToolBoundary::open_in_place(InPlaceSandboxConfig::new(std::env::temp_dir()))
        .await
        .err()
        .expect("system temp dir must be rejected as workspace_root");
    assert!(tmp_err.is_unsafe_workspace_root(), "{tmp_err:?}");
    if let Some(home) = elfin_fs::user_home_dir() {
        let home_err = ToolBoundary::open_in_place(InPlaceSandboxConfig::new(home))
            .await
            .err()
            .expect("user home dir must be rejected as workspace_root");
        assert!(home_err.is_unsafe_workspace_root(), "{home_err:?}");
    }

    #[cfg(windows)]
    {
        let _gate = windows_appcontainer_test_gate().lock().await;
        let boundary =
            ToolBoundary::open_in_place(InPlaceSandboxConfig::new(fixture.workspace.clone()))
                .await
                .expect("open_in_place on Windows NTFS");
        assert!(boundary.launcher().is_some());
        assert!(boundary.shell_sandbox().is_some());
        let report = boundary.status_report();
        assert_eq!(report.mode, SandboxModeKind::InPlaceWorkspace);
        assert_eq!(report.backend, "windows-appcontainer");
        assert_eq!(report.enforcement, SandboxEnforcementLevel::Full);
    }
}

#[cfg(windows)]
#[test]
fn windows_appcontainer_protects_regular_file_git_worktree_readonly_and_cleans_extra_denies() {
    let _gate = windows_appcontainer_test_gate().blocking_lock();
    let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let parent = std::env::temp_dir().join(format!(
        "elfin_p35_win_gitfile_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&parent);
    let ws = parent.join("worktree_ws");
    create_private_dir_all(&ws).unwrap();
    let ws = strip_verbatim_prefix(&ws.canonicalize().unwrap());

    let git_pointer = "gitdir: ../.git/worktrees/feature-branch\n";
    fs::write(ws.join(".git"), git_pointer).unwrap();
    fs::write(ws.join("custom_secret.pem"), "PRIVATE_PEM_DATA\n").unwrap();
    assert_eq!(inspect_workspace_git(&ws), WorkspaceGitKind::File);

    let extra_denies = vec!["custom_secret.pem".to_string()];
    let cfg = InPlaceSandboxConfig::new(ws.clone()).with_extra_deny_paths(extra_denies.clone());
    let sandbox = Arc::new(
        InPlaceWorkspaceSandbox::open(cfg).expect("open Windows AppContainer on worktree repo"),
    );

    // 1. Reading regular-file `.git` MUST succeed inside AppContainer.
    let read_git = run_via_shell_boundary(&sandbox, &mut build_cmd(&ws, "type .git"));
    assert!(
        read_git.status.success() && read_git.stdout.contains("feature-branch"),
        "reading regular-file .git must succeed; out={:?} err={:?}",
        read_git.stdout,
        read_git.stderr
    );

    // 2. Overwriting regular-file `.git` MUST fail at OS kernel layer.
    let write_git = run_via_shell_boundary(&sandbox, &mut build_cmd(&ws, "echo pwned > .git"));
    assert!(
        !write_git.status.success(),
        "overwriting regular-file .git must fail at OS kernel layer; out={:?} err={:?}",
        write_git.stdout,
        write_git.stderr
    );
    assert_eq!(fs::read_to_string(ws.join(".git")).unwrap(), git_pointer);

    // 3. Reading custom_secret.pem MUST fail at OS kernel layer.
    let read_pem = run_via_shell_boundary(&sandbox, &mut build_cmd(&ws, "type custom_secret.pem"));
    assert!(
        !read_pem.status.success() && !read_pem.stdout.contains("PRIVATE_PEM_DATA"),
        "custom_secret.pem must be blocked"
    );

    drop(sandbox);
    cleanup_workspace_acls_with_extra_denies(&ws, &extra_denies)
        .expect("cleanup standing AppContainer ACEs including extra_deny_paths and .git file");
    // Host user retains full write access to both `.git` and `custom_secret.pem`.
    fs::write(ws.join(".git"), git_pointer).unwrap();
    fs::write(ws.join("custom_secret.pem"), "UPDATED\n").unwrap();
    let _ = fs::remove_dir_all(&parent);
}

#[cfg(windows)]
#[test]
fn windows_acl_lease_refcounts_concurrent_handles_blocks_busy_cleanup_and_restores_on_last_drop() {
    let _gate = windows_appcontainer_test_gate().blocking_lock();
    let fixture = TestWorkspace::new("win_acl_lease");
    let ws = &fixture.workspace;
    let git_dir = ws.join(".git");
    let git_cfg = git_dir.join("config");
    let env_file = ws.join(".env");

    // Record exact pre-sandbox Win32 NTFS DACL baselines before Elfin touches anything.
    let base_ws = elfin_sandbox::audit_workspace_path_dacl(ws, ws).expect("audit baseline ws");
    let base_git =
        elfin_sandbox::audit_workspace_path_dacl(ws, &git_dir).expect("audit baseline .git");
    let base_git_cfg =
        elfin_sandbox::audit_workspace_path_dacl(ws, &git_cfg).expect("audit baseline .git/config");
    let base_env =
        elfin_sandbox::audit_workspace_path_dacl(ws, &env_file).expect("audit baseline .env");
    assert!(!base_ws.has_appcontainer_ace);
    assert!(!base_git.has_appcontainer_ace);
    assert!(!base_git_cfg.has_appcontainer_ace);
    assert!(!base_env.has_appcontainer_ace);

    let cfg_a = InPlaceSandboxConfig::new(ws.clone());
    let cfg_b = InPlaceSandboxConfig::new(ws.clone());

    let sbx_a = Arc::new(InPlaceWorkspaceSandbox::open(cfg_a).expect("open sandbox A"));
    let sbx_b = Arc::new(InPlaceWorkspaceSandbox::open(cfg_b).expect("open sandbox B"));

    let active_ws = elfin_sandbox::audit_workspace_path_dacl(ws, ws).expect("audit active ws");
    let active_git =
        elfin_sandbox::audit_workspace_path_dacl(ws, &git_dir).expect("audit active .git");
    let active_env =
        elfin_sandbox::audit_workspace_path_dacl(ws, &env_file).expect("audit active .env");
    assert!(active_ws.has_appcontainer_ace);
    assert!(active_git.has_appcontainer_ace && active_git.dacl_protected);
    assert!(active_env.has_appcontainer_ace && active_env.dacl_protected);

    // While sessions are active, explicit CLI cleanup must refuse with ResourceBusy.
    let busy_err = elfin_sandbox::cleanup_workspace_acls(ws)
        .expect_err("cleanup must refuse while active leases exist");
    assert_eq!(busy_err.kind(), std::io::ErrorKind::ResourceBusy);

    // Dropping the first handle must NOT strip ACLs while handle B is still active.
    drop(sbx_a);
    let still_busy = elfin_sandbox::cleanup_workspace_acls(ws)
        .expect_err("cleanup must still refuse while handle B holds a lease");
    assert_eq!(still_busy.kind(), std::io::ErrorKind::ResourceBusy);

    let still_ok = run_via_shell_boundary(&sbx_b, &mut build_cmd(ws, "type .env.example"));
    assert!(
        still_ok.status.success() && still_ok.stdout.contains("replace_me_example"),
        "handle B must keep working after handle A drops; stderr={:?}",
        still_ok.stderr
    );
    let env_still_blocked = run_via_shell_boundary(&sbx_b, &mut build_cmd(ws, "type .env"));
    assert!(
        !env_still_blocked.status.success(),
        ".env must remain kernel-blocked while handle B is live"
    );

    // Dropping the last handle triggers automatic lease-guarded ACL teardown — verify real NTFS
    // DACL restoration BEFORE calling explicit `cleanup_workspace_acls`!
    drop(sbx_b);
    for (label, path, base) in [
        ("workspace", ws.as_path(), base_ws),
        (".git", git_dir.as_path(), base_git),
        (".git/config", git_cfg.as_path(), base_git_cfg),
        (".env", env_file.as_path(), base_env),
    ] {
        let after = elfin_sandbox::audit_workspace_path_dacl(ws, path)
            .unwrap_or_else(|e| panic!("audit {label} after drop: {e}"));
        assert!(
            !after.has_appcontainer_ace,
            "{label} still has leftover AppContainer ACE after last Drop: {after:?}"
        );
        assert_eq!(
            after.dacl_protected, base.dacl_protected,
            "{label} SE_DACL_PROTECTED was not restored to baseline ({base:?} vs {after:?})"
        );
        assert_eq!(
            after.explicit_ace_count, base.explicit_ace_count,
            "{label} accumulated duplicated explicit host ACEs ({base:?} vs {after:?})"
        );
    }

    // Subsequent explicit cleanup succeeds idempotently and host keeps full access to `.git` & `.env`.
    elfin_sandbox::cleanup_workspace_acls(ws)
        .expect("explicit cleanup succeeds idempotently after last session exits");
    fs::write(&git_cfg, "[core]\n\trepositoryformatversion = 0\n")
        .expect("host retains full .git write access after teardown");
    fs::write(&env_file, "RESTORED=1\n")
        .expect("host retains full .env write access after teardown");
}

#[cfg(windows)]
#[test]
fn windows_acl_restore_preserves_custom_explicit_ace_and_strips_inherited_oi_io_duplicate() {
    let _gate = windows_appcontainer_test_gate().blocking_lock();
    let fixture = TestWorkspace::new("win_acl_inherit_flags");
    let ws = &fixture.workspace;
    let git_dir = ws.join(".git");

    // 1. Add BOTH:
    //    - A real parent "Files only" (`OI|IO`) ACE on `workspace` (`*S-1-5-11`) so `.git`
    //      inherits `(OI)(IO)(R)`;
    //    - A parent `(CI)(R)` ACE on `workspace` (`*S-1-1-0`) PLUS a custom explicit `(OI)(CI)(R)`
    //      ACE for the SAME SID (`*S-1-1-0`) directly on `.git` (must NOT be stripped as a parent
    //      duplicate because its inheritance flags `OI|CI` differ from parent's `CI`!).
    let s1 = Command::new("icacls")
        .arg(ws)
        .args(["/grant", "*S-1-5-11:(OI)(IO)(R)"])
        .status()
        .expect("icacls grant OI|IO on workspace");
    assert!(s1.success(), "icacls OI|IO on workspace must succeed");
    let s1b = Command::new("icacls")
        .arg(ws)
        .args(["/grant", "*S-1-1-0:(CI)(R)"])
        .status()
        .expect("icacls grant CI on workspace");
    assert!(s1b.success(), "icacls CI on workspace must succeed");
    let s2 = Command::new("icacls")
        .arg(&git_dir)
        .args(["/grant", "*S-1-1-0:(OI)(CI)(R)"])
        .status()
        .expect("icacls grant custom explicit OI|CI ACE on .git");
    assert!(
        s2.success(),
        "icacls custom explicit ACE on .git must succeed"
    );

    let base_git =
        elfin_sandbox::audit_workspace_path_dacl(ws, &git_dir).expect("baseline .git audit");
    assert!(
        !base_git.dacl_protected && base_git.explicit_ace_count >= 1,
        "expected custom explicit ACE on unprotected .git before sandbox open: {base_git:?}"
    );

    let sbx = InPlaceWorkspaceSandbox::open(InPlaceSandboxConfig::new(ws.clone()))
        .expect("open sandbox on workspace with OI|IO + custom explicit ACE");
    let active_git =
        elfin_sandbox::audit_workspace_path_dacl(ws, &git_dir).expect("active .git audit");
    assert!(active_git.has_appcontainer_ace && active_git.dacl_protected);
    drop(sbx);

    // After Drop:
    // - `OI|IO` inherited ACE copied during protection MUST be stripped (no duplicate explicit ACE);
    // - Custom explicit `*S-1-1-0:(OI)(CI)(R)` ACE MUST remain preserved (`explicit_ace_count == base_git.explicit_ace_count`)!
    let after_git =
        elfin_sandbox::audit_workspace_path_dacl(ws, &git_dir).expect("post-drop .git audit");
    assert!(!after_git.has_appcontainer_ace);
    assert_eq!(after_git.dacl_protected, base_git.dacl_protected);
    assert_eq!(
        after_git.explicit_ace_count, base_git.explicit_ace_count,
        "must strip copied OI|IO parent duplicate while preserving custom explicit ACE ({base_git:?} vs {after_git:?})"
    );
}

#[cfg(windows)]
#[test]
fn windows_acl_lease_child_holder_helper() {
    let Ok(ws) = std::env::var("ELFIN_TEST_HOLD_LEASE_WS") else {
        return;
    };
    let ready = std::env::var("ELFIN_TEST_HOLD_LEASE_READY").expect("ready marker env var");
    let _sbx = InPlaceWorkspaceSandbox::open(InPlaceSandboxConfig::new(PathBuf::from(ws)))
        .expect("child open sandbox");
    fs::write(ready, "READY").expect("write ready marker");
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}

#[cfg(windows)]
#[test]
fn windows_acl_lease_recovers_cleanly_after_child_process_hard_kill() {
    let _gate = windows_appcontainer_test_gate().blocking_lock();
    let fixture = TestWorkspace::new("win_acl_kill");
    let ws = &fixture.workspace;
    let git_dir = ws.join(".git");
    let git_cfg = git_dir.join("config");
    let env_file = ws.join(".env");
    let ready_file = fixture.parent.join("child_ready.txt");

    let base_ws = elfin_sandbox::audit_workspace_path_dacl(ws, ws).expect("baseline ws");
    let base_git = elfin_sandbox::audit_workspace_path_dacl(ws, &git_dir).expect("baseline .git");
    let base_git_cfg =
        elfin_sandbox::audit_workspace_path_dacl(ws, &git_cfg).expect("baseline .git/config");
    let base_env = elfin_sandbox::audit_workspace_path_dacl(ws, &env_file).expect("baseline .env");

    struct KillOnDrop(Option<std::process::Child>);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    let current_exe = std::env::current_exe().expect("current test binary");
    let mut child = KillOnDrop(Some(
        Command::new(current_exe)
            .args([
                "--exact",
                "windows_acl_lease_child_holder_helper",
                "--nocapture",
            ])
            .env("ELFIN_TEST_HOLD_LEASE_WS", ws)
            .env("ELFIN_TEST_HOLD_LEASE_READY", &ready_file)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn lease-holder child"),
    ));

    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while !ready_file.exists() {
        if let Some(status) = child
            .0
            .as_mut()
            .expect("child")
            .try_wait()
            .expect("poll child")
        {
            panic!("lease-holder child exited unexpectedly before ready: {status}");
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for child lease holder"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    // While child holds the OS kernel lease lock, cleanup MUST refuse with ResourceBusy.
    let busy = elfin_sandbox::cleanup_workspace_acls(ws)
        .expect_err("cleanup must refuse while live child process holds OS lease lock");
    assert_eq!(busy.kind(), std::io::ErrorKind::ResourceBusy);

    let active_env = elfin_sandbox::audit_workspace_path_dacl(ws, &env_file).expect("active .env");
    assert!(active_env.has_appcontainer_ace && active_env.dacl_protected);

    // Hard-kill the child via TerminateProcess (NO Drop runs in child!).
    let mut proc = child.0.take().expect("child");
    proc.kill().expect("hard-kill child process");
    let _ = proc.wait();

    // OS kernel automatically releases the dead child's exclusive FileLockGuard, allowing
    // `cleanup_workspace_acls` to replay the WAL manifest and restore exact baseline DACLs.
    elfin_sandbox::cleanup_workspace_acls(ws)
        .expect("cleanup must recover cleanly immediately after hard-killed child");

    for (label, path, base) in [
        ("workspace", ws.as_path(), base_ws),
        (".git", git_dir.as_path(), base_git),
        (".git/config", git_cfg.as_path(), base_git_cfg),
        (".env", env_file.as_path(), base_env),
    ] {
        let after = elfin_sandbox::audit_workspace_path_dacl(ws, path)
            .unwrap_or_else(|e| panic!("audit {label} after kill+cleanup: {e}"));
        assert!(
            !after.has_appcontainer_ace,
            "{label} still has AppContainer ACE after kill+cleanup: {after:?}"
        );
        assert_eq!(
            after.dacl_protected, base.dacl_protected,
            "{label} SE_DACL_PROTECTED not restored after kill+cleanup ({base:?} vs {after:?})"
        );
        assert_eq!(
            after.explicit_ace_count, base.explicit_ace_count,
            "{label} accumulated duplicated explicit host ACEs ({base:?} vs {after:?})"
        );
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn unix_inplace_sandbox_blocks_secrets_outside_io_and_network() {
    let fixture = TestWorkspace::new("unix_kernel");
    let sandbox =
        match InPlaceWorkspaceSandbox::open(InPlaceSandboxConfig::new(fixture.workspace.clone())) {
            Ok(s) => Arc::new(s),
            Err(err)
                if err.is_unsupported_host() && std::env::var_os("GITHUB_ACTIONS").is_none() =>
            {
                // Host lacks bwrap/userns or sandbox-exec in restricted CI container.
                return;
            }
            Err(err) => panic!("unexpected in-place sandbox open failure: {err}"),
        };

    let env_read = run_via_shell_boundary(&sandbox, &mut build_cmd(&fixture.workspace, "cat .env"));
    assert!(!env_read.status.success());
    assert!(!env_read.stdout.contains("super_secret_env_value"));

    let example_read = run_via_shell_boundary(
        &sandbox,
        &mut build_cmd(&fixture.workspace, "cat .env.example"),
    );
    assert!(example_read.status.success(), "{:?}", example_read.stderr);
    assert!(example_read.stdout.contains("replace_me_example"));

    let inside_write = run_via_shell_boundary(
        &sandbox,
        &mut build_cmd(&fixture.workspace, "echo ok > created_inside.txt"),
    );
    assert!(inside_write.status.success(), "{:?}", inside_write.stderr);

    let outside_read = run_via_shell_boundary(
        &sandbox,
        &mut build_cmd(
            &fixture.workspace,
            &format!("cat '{}'", fixture.outside_secret.display()),
        ),
    );
    assert!(!outside_read.status.success());
    assert!(!outside_read.stdout.contains("TOP_SECRET_OUTSIDE_WORKSPACE"));

    let outside_write = run_via_shell_boundary(
        &sandbox,
        &mut build_cmd(
            &fixture.workspace,
            &format!("echo bad > '{}'", fixture.outside_write_target.display()),
        ),
    );
    assert!(!outside_write.status.success());
    assert!(!fixture.outside_write_target.exists());

    fs::write(fixture.workspace.join(".env.local"), "DYN=1\n").unwrap();
    let dyn_env = run_via_shell_boundary(
        &sandbox,
        &mut build_cmd(&fixture.workspace, "cat .env.local"),
    );
    assert!(!dyn_env.status.success());
    assert!(!dyn_env.stdout.contains("DYN=1"));
}

#[cfg(windows)]
#[tokio::test]
async fn windows_deferred_tool_boundary_skips_startup_acls_enforces_on_first_shell_and_restores_on_shutdown(
) {
    let _gate = windows_appcontainer_test_gate().lock().await;
    let fixture = TestWorkspace::new("win_deferred");
    let ws = &fixture.workspace;
    let git_dir = ws.join(".git");
    let env_file = ws.join(".env");

    let base_ws = elfin_sandbox::audit_workspace_path_dacl(ws, ws).expect("baseline ws");
    let base_git = elfin_sandbox::audit_workspace_path_dacl(ws, &git_dir).expect("baseline .git");
    let base_env = elfin_sandbox::audit_workspace_path_dacl(ws, &env_file).expect("baseline .env");

    // 1. Idle open + shutdown MUST NOT touch a single workspace NTFS DACL.
    let idle = ToolBoundary::open_in_place_deferred(InPlaceSandboxConfig::new(ws.clone()))
        .await
        .expect("open_in_place_deferred idle");
    assert_eq!(idle.status_report().mode, SandboxModeKind::InPlaceWorkspace);
    assert_eq!(idle.status_report().backend, "windows-appcontainer");
    assert_eq!(
        idle.status_report().enforcement,
        SandboxEnforcementLevel::Full
    );
    assert!(
        !elfin_sandbox::audit_workspace_path_dacl(ws, ws)
            .expect("audit idle ws")
            .has_appcontainer_ace,
        "deferred open must not write workspace ACLs before first shell spawn"
    );
    assert!(
        !elfin_sandbox::audit_workspace_path_dacl(ws, &git_dir)
            .expect("audit idle .git")
            .has_appcontainer_ace,
        "deferred open must not write .git ACLs before first shell spawn"
    );
    idle.shutdown();
    drop(idle);

    // 2. First shell spawn materializes real AppContainer isolation and blocks `.env` + `.git` writes.
    let active = ToolBoundary::open_in_place_deferred(InPlaceSandboxConfig::new(ws.clone()))
        .await
        .expect("open_in_place_deferred active");
    let shell_boundary = active.shell_sandbox().expect("shell_sandbox present");

    let run_deferred = |cmdline: &str| {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = std::env::temp_dir();
        let out_path = tmp.join(format!("elfin_def_out_{}_{id}.tmp", std::process::id()));
        let err_path = tmp.join(format!("elfin_def_err_{}_{id}.tmp", std::process::id()));
        let out_file = open_private_create_new(&out_path).unwrap();
        let err_file = open_private_create_new(&err_path).unwrap();
        let mut cmd = build_cmd(ws, cmdline);
        let mut child = shell_boundary
            .spawn_shell(
                &mut cmd,
                ShellStdio {
                    stdin: None,
                    stdout: out_file,
                    stderr: err_file,
                },
            )
            .expect("spawn_shell via deferred boundary");
        let deadline = Instant::now() + Duration::from_secs(20);
        let status = loop {
            if let Some(s) = child.try_wait().unwrap() {
                break s;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(15));
        };
        let stdout = fs::read_to_string(&out_path).unwrap_or_default();
        let stderr = fs::read_to_string(&err_path).unwrap_or_default();
        let _ = fs::remove_file(&out_path);
        let _ = fs::remove_file(&err_path);
        CapturedRun {
            status,
            stdout,
            stderr,
        }
    };

    let ok_example = run_deferred("type .env.example");
    assert!(
        ok_example.status.success() && ok_example.stdout.contains("replace_me_example"),
        "expected .env.example readable inside deferred AppContainer; err={:?}",
        ok_example.stderr
    );
    let blocked_env = run_deferred("type .env");
    assert!(
        !blocked_env.status.success() && !blocked_env.stdout.contains("super_secret_env_value"),
        "expected .env kernel-blocked inside deferred AppContainer"
    );
    let blocked_git_write = run_deferred(r"echo evil > .git\deferred_write_test");
    assert!(
        !blocked_git_write.status.success() && !git_dir.join("deferred_write_test").exists(),
        "expected .git write kernel-blocked inside deferred AppContainer"
    );

    // 3. Shutdown restores all baseline DACLs and fails closed on any subsequent launch.
    active.shutdown();
    for (label, path, base) in [
        ("workspace", ws.as_path(), base_ws),
        (".git", git_dir.as_path(), base_git),
        (".env", env_file.as_path(), base_env),
    ] {
        let after = elfin_sandbox::audit_workspace_path_dacl(ws, path)
            .unwrap_or_else(|e| panic!("audit {label} after deferred shutdown: {e}"));
        assert!(
            !after.has_appcontainer_ace,
            "{label} leaked AppContainer ACE after deferred shutdown: {after:?}"
        );
        assert_eq!(after.dacl_protected, base.dacl_protected);
        assert_eq!(after.explicit_ace_count, base.explicit_ace_count);
    }

    let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = std::env::temp_dir();
    let out_path = tmp.join(format!(
        "elfin_def_closed_out_{}_{id}.tmp",
        std::process::id()
    ));
    let err_path = tmp.join(format!(
        "elfin_def_closed_err_{}_{id}.tmp",
        std::process::id()
    ));
    let post_shutdown_err = shell_boundary
        .spawn_shell(
            &mut build_cmd(ws, "echo should_fail"),
            ShellStdio {
                stdin: None,
                stdout: open_private_create_new(&out_path).unwrap(),
                stderr: open_private_create_new(&err_path).unwrap(),
            },
        )
        .err()
        .expect("spawn_shell after shutdown must fail closed");
    let _ = fs::remove_file(&out_path);
    let _ = fs::remove_file(&err_path);
    assert_eq!(
        post_shutdown_err.kind(),
        std::io::ErrorKind::PermissionDenied
    );
}

#[cfg(windows)]
#[test]
fn windows_appcontainer_resolves_batch_and_refuses_unsafe_arguments() {
    let _gate = windows_appcontainer_test_gate().blocking_lock();
    let fixture = TestWorkspace::new("batch");
    let root = &fixture.workspace;
    fs::write(root.join("mytool"), "#!/bin/sh").unwrap();
    fs::write(root.join("mytool.cmd"), "@echo ok:%~1\r\n").unwrap();
    let sandbox =
        Arc::new(InPlaceWorkspaceSandbox::open(InPlaceSandboxConfig::new(root.clone())).unwrap());
    for arg in ["&", "%PATH%", "bad\\"] {
        let result = sandbox.shell_boundary().spawn_shell(
            Command::new(r".\mytool").current_dir(root).arg(arg),
            ShellStdio {
                stdin: None,
                stdout: fs::File::create(root.join("out")).unwrap(),
                stderr: fs::File::create(root.join("err")).unwrap(),
            },
        );
        assert_eq!(
            result.err().unwrap().kind(),
            std::io::ErrorKind::InvalidInput
        );
    }
    let output = run_via_shell_boundary(
        &sandbox,
        Command::new(r".\mytool").current_dir(root).arg("hello"),
    );
    assert!(
        output.status.success() && output.stdout.trim() == "ok:hello",
        "{} {}",
        output.stdout,
        output.stderr
    );
}

#[cfg(windows)]
#[test]
fn windows_appcontainer_node_version_from_private_copy() {
    // Only the fixture gets sandbox ACLs. Never grant access to a host installation.
    fn copy_tree(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).unwrap();
        for entry in fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let target = dst.join(entry.file_name());
            let ty = entry.file_type().unwrap();
            if ty.is_dir() {
                copy_tree(&entry.path(), &target);
            } else if ty.is_file() {
                fs::copy(entry.path(), target).unwrap();
            }
        }
    }
    let Some(dir) =
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).find(|dir| {
            dir.is_absolute()
                && [
                    "node.exe",
                    "npm.cmd",
                    "npx.cmd",
                    "node_modules/npm/bin/npm-cli.js",
                    "node_modules/npm/bin/npx-cli.js",
                ]
                .iter()
                .all(|name| dir.join(name).is_file())
        })
    else {
        eprintln!("skip: no standard Node/npm/npx installation on PATH");
        return;
    };
    let _gate = windows_appcontainer_test_gate().blocking_lock();
    let fixture = TestWorkspace::new("node_version");
    let root = &fixture.workspace;
    for file in ["node.exe", "npm.cmd", "npx.cmd"] {
        fs::copy(dir.join(file), root.join(file)).unwrap();
    }
    copy_tree(
        &dir.join("node_modules/npm"),
        &root.join("node_modules/npm"),
    );
    let sandbox =
        Arc::new(InPlaceWorkspaceSandbox::open(InPlaceSandboxConfig::new(root.clone())).unwrap());
    for name in [r".\npm", r".\npx"] {
        let result = run_via_shell_boundary(
            &sandbox,
            Command::new(name).current_dir(root).arg("--version"),
        );
        assert!(
            result.status.success()
                && result
                    .stdout
                    .trim()
                    .split('.')
                    .take(3)
                    .filter(|part| part.parse::<u32>().is_ok())
                    .count()
                    == 3,
            "{name}: {} {}",
            result.stdout,
            result.stderr
        );
    }
}
