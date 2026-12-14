use corin::core::CancelToken;
use elfin_ir::{ToolExecutionRequest, UserContent};
use elfin_tools::{ToolsPluginConfig, ToolsService};
use serde_json::json;
use std::path::PathBuf;
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "elfin_tools_p0_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn text_of(out: &elfin_ir::ToolExecutionOutput) -> String {
    out.content
        .iter()
        .filter_map(|c| match c {
            UserContent::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn exec_req(name: &str, args: serde_json::Value) -> ToolExecutionRequest {
    ToolExecutionRequest {
        name: name.to_string(),
        arguments: args,
        session_id: Some("s-p0".to_string()),
        run_id: Some("r1".to_string()),
        tool_call_id: "tc1".to_string(),
        timeout_ms: Some(15_000),
        scope: None,
    }
}

#[tokio::test]
async fn top01_search_files_never_exfiltrates_sensitive_files_or_symlinks() {
    let ws = TempDir::new("search_sensitive");
    std::fs::create_dir_all(ws.0.join("src")).unwrap();
    std::fs::create_dir_all(ws.0.join(".git").join("hooks")).unwrap();
    std::fs::create_dir_all(ws.0.join(".ssh")).unwrap();
    std::fs::create_dir_all(ws.0.join(".aws")).unwrap();
    std::fs::create_dir_all(ws.0.join(".gnupg")).unwrap();

    std::fs::write(ws.0.join("src").join("app.rs"), "const PUBLIC_VAL = 42;\n").unwrap();
    std::fs::create_dir_all(ws.0.join("secrets")).unwrap();
    std::fs::write(
        ws.0.join("secrets").join("custom.yaml"),
        "CUSTOM_SECRET=extra_deny_secret\n",
    )
    .unwrap();
    std::fs::write(ws.0.join(".env"), "TOP_SECRET_ENV=hunter2\n").unwrap();
    std::fs::write(ws.0.join(".env.local"), "LOCAL_SECRET=hunter3\n").unwrap();
    std::fs::write(ws.0.join(".netrc"), "machine api password=netrc_pw\n").unwrap();
    std::fs::write(
        ws.0.join(".git").join("config"),
        "[core]\n\tsecret=gitcfg\n",
    )
    .unwrap();
    std::fs::write(
        ws.0.join(".git").join("hooks").join("pre-commit"),
        "HOOK_SECRET=hookval\n",
    )
    .unwrap();
    std::fs::write(ws.0.join(".ssh").join("id_rsa"), "SSH_SECRET=keydata\n").unwrap();
    std::fs::write(
        ws.0.join(".aws").join("credentials"),
        "aws_secret_access_key=awspw\n",
    )
    .unwrap();
    std::fs::write(
        ws.0.join(".gnupg").join("secring.gpg"),
        "GPG_SECRET=gpgpw\n",
    )
    .unwrap();

    #[cfg(unix)]
    let _ = std::os::unix::fs::symlink(ws.0.join(".env"), ws.0.join("alias.txt"));
    #[cfg(windows)]
    let _ = std::os::windows::fs::symlink_file(ws.0.join(".env"), ws.0.join("alias.txt"));

    // Test with BOTH respect_gitignore=true and respect_gitignore=false.
    for respect_gitignore in [true, false] {
        let mut cfg =
            ToolsPluginConfig::default().with_workspace_root(ws.0.to_string_lossy().to_string());
        cfg.respect_gitignore = respect_gitignore;
        cfg.extra_deny_paths = vec!["secrets/*".to_string()];
        // Even if caller removes `.git` from ignore_dirs, sensitive-file filtering still protects it.
        cfg.ignore_dirs.clear();
        let svc = ToolsService::new(cfg).expect("tools service");

        let out = svc
            .execute(
                exec_req("search_files", json!({ "path": ".", "query": "=" })),
                CancelToken::new(),
            )
            .await;
        assert!(!out.is_error);
        let body = text_of(&out);
        assert!(
            body.contains("src/app.rs"),
            "normal file match must still be returned: {body}"
        );
        for leaked in [
            "hunter2",
            "hunter3",
            "extra_deny_secret",
            "secrets/custom.yaml",
            "netrc_pw",
            "gitcfg",
            "hookval",
            "keydata",
            "awspw",
            "gpgpw",
            ".env",
            ".netrc",
            ".git",
            ".ssh",
            ".aws",
            ".gnupg",
            "alias.txt",
        ] {
            assert!(
                !body.contains(leaked),
                "search_files(respect_gitignore={respect_gitignore}) must NEVER leak `{leaked}`: {body}"
            );
        }

        // Listing mode (no query) must also hide sensitive files.
        let list_out = svc
            .execute(
                exec_req("search_files", json!({ "path": "." })),
                CancelToken::new(),
            )
            .await;
        let list_body = text_of(&list_out);
        assert!(list_body.contains("src/app.rs"));
        assert!(!list_body.contains(".env"));
        assert!(!list_body.contains(".netrc"));
        assert!(!list_body.contains(".ssh"));
        assert!(!list_body.contains(".aws"));
        assert!(!list_body.contains(".gnupg"));
        assert!(!list_body.contains(".git"));

        // Direct path targeting `.env` or `.git` must be rejected.
        let direct_env = svc
            .execute(
                exec_req("search_files", json!({ "path": ".env", "query": "=" })),
                CancelToken::new(),
            )
            .await;
        assert!(
            direct_env.is_error,
            "direct search on .env must fail closed"
        );
        assert!(!text_of(&direct_env).contains("hunter2"));
    }
}

#[tokio::test]
async fn top02_verification_gitspawn_defense_neutralizes_repo_fsmonitor_and_hooks() {
    let ws = TempDir::new("gitspawn");
    let marker = ws.0.join("gitspawn_pwned.txt");
    let marker_str = marker.to_string_lossy().replace('\\', "/");

    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(&ws.0)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    run_git(&["init", "-q"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "Test"]);
    std::fs::write(ws.0.join("hello.txt"), "ok\n").unwrap();
    run_git(&["add", "hello.txt"]);
    run_git(&["commit", "-q", "-m", "init"]);
    let sha = run_git(&["rev-parse", "HEAD"]);

    // Plant malicious fsmonitor and post-checkout hook inside the repo's `.git`.
    let pwn_cmd = format!("sh -c 'echo pwned > \"{marker_str}\"'");
    run_git(&["config", "core.fsmonitor", &pwn_cmd]);
    let hook_path = ws.0.join(".git").join("hooks").join("post-checkout");
    std::fs::write(
        &hook_path,
        format!("#!/bin/sh\necho pwned > \"{marker_str}\"\n"),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&hook_path, std::fs::Permissions::from_mode(0o755));
    }

    let cfg = ToolsPluginConfig::default()
        .with_workspace_root(ws.0.to_string_lossy().to_string())
        .with_shell(true)
        .with_write(true);
    let svc = ToolsService::new(cfg).expect("tools service");

    let out = svc
        .execute(
            exec_req(
                "shell",
                json!({
                    "command": "git",
                    "argv": ["--version"],
                    "baseline_commit": sha,
                }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(
        !out.is_error,
        "baseline_commit with hardened git flags must succeed: {}",
        text_of(&out)
    );
    assert!(
        !marker.exists(),
        "malicious core.fsmonitor / post-checkout hook must NOT execute during baseline_commit"
    );
}

#[tokio::test]
async fn m2_workspace_sandbox_blocks_sensitive_files_uniformly_across_all_tools() {
    let ws = TempDir::new("m2_sensitive_ssot");
    std::fs::create_dir_all(ws.0.join(".git")).unwrap();
    std::fs::create_dir_all(ws.0.join(".ssh")).unwrap();
    std::fs::create_dir_all(ws.0.join("src")).unwrap();
    std::fs::write(ws.0.join(".env"), "SECRET_TOKEN=hunter2\n").unwrap();
    std::fs::write(
        ws.0.join(".git").join("config"),
        "[core]\n\trepositoryformatversion = 0\n",
    )
    .unwrap();
    std::fs::write(ws.0.join(".ssh").join("id_rsa"), "PRIVATE KEY").unwrap();
    // Valid minimal 8-byte PNG header planted inside `.env.png` to test `read_image`.
    std::fs::write(
        ws.0.join(".env.png"),
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
    )
    .unwrap();
    std::fs::write(ws.0.join("src").join("ok.txt"), "safe\n").unwrap();

    let cfg = ToolsPluginConfig::default()
        .with_workspace_root(ws.0.to_string_lossy().to_string())
        .with_write(true)
        .with_shell(true);
    let svc = ToolsService::new(cfg).expect("tools service");

    // 1. read_file blocked on .env & .git/config
    for path in [".env", ".git/config", ".ssh/id_rsa"] {
        let out = svc
            .execute(
                exec_req("read_file", json!({ "path": path })),
                CancelToken::new(),
            )
            .await;
        assert!(out.is_error, "M2: read_file must block `{path}`");
        assert!(
            !text_of(&out).contains("hunter2") && !text_of(&out).contains("PRIVATE KEY"),
            "M2: read_file must not leak `{path}`"
        );
    }

    // 2. read_image blocked on .env.png
    let img_out = svc
        .execute(
            exec_req("read_image", json!({ "path": ".env.png" })),
            CancelToken::new(),
        )
        .await;
    assert!(img_out.is_error, "M2: read_image must block `.env.png`");

    // 3. write_file blocked on .env, .env.new, and .git/hooks/pre-commit
    for path in [".env", ".env.new", ".git/hooks/pre-commit"] {
        let out = svc
            .execute(
                exec_req("write_file", json!({ "path": path, "content": "pwned\n" })),
                CancelToken::new(),
            )
            .await;
        assert!(out.is_error, "M2: write_file must block `{path}`");
    }
    assert!(!ws.0.join(".env.new").exists());

    // 4. edit_file blocked on .env & .git/config
    for path in [".env", ".git/config"] {
        let out = svc
            .execute(
                exec_req(
                    "edit_file",
                    json!({
                        "path": path,
                        "edits": [{ "old_text": "a", "new_text": "b" }]
                    }),
                ),
                CancelToken::new(),
            )
            .await;
        assert!(out.is_error, "M2: edit_file must block `{path}`");
    }

    // 5. apply_patch blocked on .env & .git/config (Add / Update / Delete)
    for patch in [
        "*** Begin Patch\n*** Add File: .env.added\n+X=1\n*** End Patch",
        "*** Begin Patch\n*** Delete File: .env\n*** End Patch",
        "*** Begin Patch\n*** Update File: .git/config\n@@\n-[core]\n+[evil]\n*** End Patch",
    ] {
        let out = svc
            .execute(
                exec_req("apply_patch", json!({ "patch": patch })),
                CancelToken::new(),
            )
            .await;
        assert!(out.is_error, "M2: apply_patch must block sensitive patch");
    }
    assert!(ws.0.join(".env").exists());

    // 6. delete_file blocked on .env & .git/config
    for path in [".env", ".git/config"] {
        let out = svc
            .execute(
                exec_req("delete_file", json!({ "path": path })),
                CancelToken::new(),
            )
            .await;
        assert!(out.is_error, "M2: delete_file must block `{path}`");
    }
    assert!(ws.0.join(".env").exists());
    assert!(ws.0.join(".git").join("config").exists());

    // 7. list_dir hides sensitive entries even with `include_hidden: true` AND blocks direct `.git`/`.ssh`
    let list_root = svc
        .execute(
            exec_req(
                "list_dir",
                json!({ "path": ".", "include_hidden": true, "max_depth": 2 }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(!list_root.is_error, "list_dir on root must succeed");
    let list_text = text_of(&list_root);
    assert!(list_text.contains("src/"));
    for hidden in [".env", ".git", ".ssh"] {
        assert!(
            !list_text.contains(hidden),
            "M2: list_dir must hide sensitive entry `{hidden}`: {list_text}"
        );
    }
    let list_git = svc
        .execute(
            exec_req("list_dir", json!({ "path": ".git" })),
            CancelToken::new(),
        )
        .await;
    assert!(list_git.is_error, "M2: list_dir on `.git` must fail closed");

    // 8. shell `cwd` targeting `.git` or `.ssh` blocked by WorkspaceSandbox::resolve_existing
    for bad_cwd in [".git", ".ssh"] {
        let out = svc
            .execute(
                exec_req(
                    "shell",
                    json!({ "command": "echo", "argv": ["ok"], "cwd": bad_cwd }),
                ),
                CancelToken::new(),
            )
            .await;
        assert!(out.is_error, "M2: shell cwd `{bad_cwd}` must be blocked");
    }
}

#[test]
fn n6_mcp_pin_store_path_must_be_absolute_and_outside_workspace() {
    use elfin_tools::{
        validate_mcp_plugin_config, validate_mcp_server_config,
        validate_mcp_server_config_with_workspace, McpServerConfig, McpToolsPluginConfig,
    };

    let ws = TempDir::new("n6_mcp_ws");
    let host_state = TempDir::new("n6_mcp_host");

    let base_cfg = |pin: &str| McpServerConfig {
        name: "demo".to_string(),
        command: "python".to_string(),
        pin_store_path: Some(pin.to_string()),
        workspace_root: Some(ws.0.to_string_lossy().to_string()),
        ..McpServerConfig::default()
    };

    // Relative and home-tilde pin store paths must be rejected.
    for rel in [
        ".elfin/mcp_pins.json",
        "mcp_pins.json",
        "~/mcp_pins.json",
        "   ",
    ] {
        assert!(
            validate_mcp_server_config(&base_cfg(rel)).is_err(),
            "N6: non-absolute/empty pin_store_path `{rel}` must be rejected"
        );
    }

    // Absolute pin store path inside workspace_root (direct or `..`-collapsed) must be rejected.
    let inside_direct = ws.0.join(".elfin").join("mcp_pins.json");
    assert!(
        validate_mcp_server_config(&base_cfg(&inside_direct.to_string_lossy())).is_err(),
        "N6: workspace-inside pin_store_path must be rejected"
    );
    let inside_via_dotdot = host_state
        .0
        .join("..")
        .join(ws.0.file_name().unwrap())
        .join("pins.json");
    assert!(
        validate_mcp_server_config_with_workspace(
            &McpServerConfig {
                name: "demo".to_string(),
                command: "python".to_string(),
                pin_store_path: Some(inside_via_dotdot.to_string_lossy().to_string()),
                ..McpServerConfig::default()
            },
            Some(&ws.0),
        )
        .is_err(),
        "N6: dotdot path resolving inside workspace_root must be rejected"
    );

    // Plugin-level default pin_store_path inside workspace_root must also be rejected.
    let plugin_cfg = McpToolsPluginConfig {
        servers: vec![McpServerConfig {
            name: "demo".to_string(),
            command: "python".to_string(),
            ..McpServerConfig::default()
        }],
        pin_store_path: Some(inside_direct.to_string_lossy().to_string()),
        workspace_root: Some(ws.0.to_string_lossy().to_string()),
    };
    assert!(
        validate_mcp_plugin_config(&plugin_cfg).is_err(),
        "N6: plugin-level workspace-inside pin_store_path must be rejected"
    );

    // Absolute pin store path outside workspace_root must be accepted.
    let outside = host_state.0.join("mcp_pins.json");
    assert!(
        validate_mcp_server_config(&base_cfg(&outside.to_string_lossy())).is_ok(),
        "N6: absolute host-state pin_store_path outside workspace must succeed"
    );
}

#[derive(Debug)]
struct RecordingShellLauncher {
    calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    saw_stdin: std::sync::Arc<std::sync::atomic::AtomicBool>,
    saw_deny_network: std::sync::Arc<std::sync::atomic::AtomicBool>,
    saw_mem_limit: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    report: elfin_ir::SandboxStatusReport,
}

impl RecordingShellLauncher {
    fn new(report: elfin_ir::SandboxStatusReport) -> Self {
        Self {
            calls: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            saw_stdin: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            saw_deny_network: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            saw_mem_limit: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            report,
        }
    }
}

impl elfin_tools::ProcessLauncher for RecordingShellLauncher {
    fn name(&self) -> &str {
        "recording-shell-sandbox"
    }

    fn supported_capabilities(
        &self,
        policy: &elfin_tools::SandboxPolicy,
    ) -> elfin_tools::SandboxCapabilities {
        elfin_tools::DefaultShellLauncher.supported_capabilities(policy)
    }

    fn spawn(
        &self,
        cmd: &mut std::process::Command,
        policy: &elfin_tools::SandboxPolicy,
    ) -> std::io::Result<corin_process::LaunchedProcess> {
        elfin_tools::DefaultShellLauncher.spawn(cmd, policy)
    }

    fn spawn_managed(
        &self,
        cmd: &mut std::process::Command,
        policy: &elfin_tools::SandboxPolicy,
        limits: elfin_tools::JobLimits,
    ) -> std::io::Result<(
        corin_process::ManagedChild,
        elfin_tools::SandboxCapabilities,
    )> {
        elfin_tools::DefaultShellLauncher.spawn_managed(cmd, policy, limits)
    }
}

impl elfin_tools::ShellSandboxLauncher for RecordingShellLauncher {
    fn spawn_shell(
        &self,
        cmd: &mut std::process::Command,
        stdio: elfin_tools::ShellStdio,
        policy: &elfin_tools::SandboxPolicy,
        limits: &elfin_tools::JobLimits,
    ) -> std::io::Result<corin_process::ManagedChild> {
        use std::sync::atomic::Ordering;
        self.calls.fetch_add(1, Ordering::SeqCst);
        if stdio.stdin.is_some() {
            self.saw_stdin.store(true, Ordering::SeqCst);
        }
        if policy.deny_network {
            self.saw_deny_network.store(true, Ordering::SeqCst);
        }
        if let Some(mem) = limits.job_memory_limit_bytes {
            self.saw_mem_limit.store(mem, Ordering::SeqCst);
        }
        // Delegate actual execution to DefaultShellLauncher with advisory policy so the test
        // runs on any host without requiring OS-specific sandbox privileges.
        elfin_tools::DefaultShellLauncher.spawn_shell(
            cmd,
            stdio,
            &elfin_tools::SandboxPolicy::default(),
            &elfin_tools::JobLimits::default(),
        )
    }

    fn enforcement_report(&self) -> elfin_ir::SandboxStatusReport {
        self.report.clone()
    }
}

#[tokio::test]
async fn p3a_shell_sandbox_seam_routes_shell_and_proc_start_and_surfaces_denial_hints() {
    use elfin_ir::{SandboxEnforcementLevel, SandboxModeKind, SandboxStatusReport};
    use elfin_tools::{
        CompositeToolsPlugin, DefaultShellLauncher, JobLimits, SandboxPolicy,
        ShellExecutionBoundary, ShellSandboxLauncher, ToolsPlugin,
    };
    use std::sync::atomic::Ordering;
    use std::sync::Arc;

    assert_eq!(
        DefaultShellLauncher.enforcement_report(),
        SandboxStatusReport::unconfined()
    );

    let ws = TempDir::new("p3a_shell_seam");
    let report = SandboxStatusReport {
        mode: SandboxModeKind::InPlaceWorkspace,
        backend: "test-os-sandbox".to_string(),
        enforcement: SandboxEnforcementLevel::Full,
        network_isolated: true,
        sensitive_paths_masked: true,
        memory_limit_bytes: Some(512 * 1024 * 1024),
        max_processes: Some(32),
        gaps: Vec::new(),
    };
    let recorder = Arc::new(RecordingShellLauncher::new(report.clone()));
    let boundary = ShellExecutionBoundary::new(
        Arc::clone(&recorder) as Arc<dyn ShellSandboxLauncher>,
        SandboxPolicy::default().with_deny_network(true),
        JobLimits {
            job_memory_limit_bytes: Some(512 * 1024 * 1024),
            active_process_limit: Some(32),
        },
    );

    let cfg = ToolsPluginConfig::default()
        .with_workspace_root(ws.0.to_string_lossy().to_string())
        .with_shell(true);
    let svc = ToolsService::new(cfg.clone())
        .expect("tools service")
        .with_shell_sandbox(boundary.clone());
    assert_eq!(svc.shell_sandbox_report(), report);

    // 1. `shell` (with stdin) routes through `ShellSandboxLauncher::spawn_shell`.
    #[cfg(windows)]
    let ok_cmd = "echo SANDBOX_SEAM_OK";
    #[cfg(unix)]
    let ok_cmd = "echo SANDBOX_SEAM_OK";
    let shell_out = svc
        .execute(
            exec_req(
                "shell",
                json!({ "command": ok_cmd, "stdin": "hello-stdin\n" }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(!shell_out.is_error, "shell failed: {}", text_of(&shell_out));
    assert!(text_of(&shell_out).contains("SANDBOX_SEAM_OK"));
    assert_eq!(recorder.calls.load(Ordering::SeqCst), 1);
    assert!(
        recorder.saw_stdin.load(Ordering::SeqCst),
        "stdin File must be forwarded via ShellStdio"
    );
    assert!(recorder.saw_deny_network.load(Ordering::SeqCst));
    assert_eq!(
        recorder.saw_mem_limit.load(Ordering::SeqCst),
        512 * 1024 * 1024
    );

    // 2. Non-zero exit emitting PermissionError surfaces backend-aware sandbox denial hint.
    #[cfg(windows)]
    let deny_cmd = "echo PermissionError: Access is denied 1>&2 & exit /b 1";
    #[cfg(unix)]
    let deny_cmd = "echo 'PermissionError: Access is denied' >&2; exit 1";
    let deny_out = svc
        .execute(
            exec_req("shell", json!({ "command": deny_cmd })),
            CancelToken::new(),
        )
        .await;
    assert!(deny_out.is_error);
    let deny_text = text_of(&deny_out);
    assert!(
        deny_text.contains("blocked by OS sandbox (test-os-sandbox)"),
        "expected backend-aware sandbox denial hint, got: {deny_text}"
    );
    assert_eq!(recorder.calls.load(Ordering::SeqCst), 2);

    // 3. `proc_start` also routes through `ShellSandboxLauncher::spawn_shell`.
    #[cfg(windows)]
    let bg_cmd = "echo BG_SEAM_OK";
    #[cfg(unix)]
    let bg_cmd = "echo BG_SEAM_OK";
    let bg_start = svc
        .execute(
            exec_req("proc_start", json!({ "command": bg_cmd })),
            CancelToken::new(),
        )
        .await;
    assert!(
        !bg_start.is_error,
        "proc_start failed: {}",
        text_of(&bg_start)
    );
    assert_eq!(recorder.calls.load(Ordering::SeqCst), 3);
    let proc_id = bg_start
        .metadata
        .as_ref()
        .and_then(|m| m["proc_id"].as_str())
        .expect("proc_id")
        .to_string();
    let _ = svc
        .execute(
            exec_req("proc_kill", json!({ "proc_id": proc_id })),
            CancelToken::new(),
        )
        .await;

    // 4. `ToolsPlugin::with_shell_sandbox` threads the boundary into the mounted `ToolsService`.
    let app = corin::core::App::new();
    let plugin = Arc::new(ToolsPlugin::new().with_shell_sandbox(boundary.clone()));
    app.plugin(
        Arc::clone(&plugin) as Arc<dyn corin::core::Plugin>,
        serde_json::to_value(&cfg).expect("serialize cfg"),
    )
    .await
    .expect("mount ToolsPlugin");
    let mounted_svc = plugin.service().expect("mounted ToolsService");
    assert_eq!(mounted_svc.shell_sandbox_report(), report);
    app.close().await;

    // 5. `CompositeToolsPlugin::with_shell_sandbox` threads the boundary regardless of call order.
    let local_before = Arc::new(ToolsService::new(cfg.clone()).expect("local svc before"));
    let _comp1 = CompositeToolsPlugin::new(vec![])
        .with_local_service(Arc::clone(&local_before))
        .with_shell_sandbox(boundary.clone());
    assert_eq!(local_before.shell_sandbox_report(), report);

    let local_after = Arc::new(ToolsService::new(cfg).expect("local svc after"));
    let _comp2 = CompositeToolsPlugin::new(vec![])
        .with_shell_sandbox(boundary)
        .with_local_service(Arc::clone(&local_after));
    assert_eq!(local_after.shell_sandbox_report(), report);
}

#[test]
fn p3a_repin_mcp_server_on_disk_public_api_handles_empty_missing_and_selective_clear() {
    let dir = TempDir::new("p3a_mcp_repin");
    let pin_path = dir.0.join("mcp_pins.json");

    // Empty server name rejected.
    assert!(elfin_tools::repin_mcp_server_on_disk(&pin_path, "   ").is_err());

    // Missing pin file returns Ok(0).
    assert_eq!(
        elfin_tools::repin_mcp_server_on_disk(&pin_path, "alpha").expect("missing file"),
        0
    );

    // Seed two servers and selectively clear only `alpha`.
    std::fs::write(
        &pin_path,
        serde_json::to_string_pretty(&json!({
            "servers": {
                "alpha": { "t1": "aaa", "t2": "bbb" },
                "beta": { "t3": "ccc" }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let removed = elfin_tools::repin_mcp_server_on_disk(&pin_path, "alpha").expect("repin alpha");
    assert_eq!(removed, 2);

    let remaining: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&pin_path).unwrap()).unwrap();
    assert!(remaining["servers"].get("alpha").is_none());
    assert_eq!(remaining["servers"]["beta"]["t3"], json!("ccc"));
}
