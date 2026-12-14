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
