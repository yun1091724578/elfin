use super::*;
use corin_process::is_allowed_env_name;
use std::ffi::OsStr;

#[test]
fn shell_specs_share_file_and_working_directory_guidance() {
    for (program, marker) in [
        ("cmd", "cmd.exe"),
        ("powershell", "PowerShell"),
        ("pwsh", "PowerShell"),
        ("bash", "bash -c"),
        ("sh", "sh -c"),
    ] {
        let cfg = ToolsPluginConfig {
            shell_program: Some(program.to_string()),
            ..Default::default()
        };
        let definition = shell_spec(&cfg, false).definition;
        let desc = &definition.description;
        for term in [
            marker,
            "list_dir",
            "search_files",
            "read_file",
            "edit_file",
            "apply_patch",
            "Shell and outline reads do not register",
            "read-before-edit ledger",
            "cwd",
            "cd <dir> &&",
            "argv + stdin",
        ] {
            assert!(desc.contains(term), "{program} missing {term}: {desc}");
        }
        let is_windows_shell = matches!(program, "cmd" | "pwsh" | "powershell");
        assert_eq!(desc.contains("Set-Location"), is_windows_shell);
        if is_windows_shell {
            for term in ["& \"...\"", "<< heredocs", "pagers"] {
                assert!(desc.contains(term), "{program} missing {term}: {desc}");
            }
        } else {
            assert!(desc.contains("Use cwd instead of cd <dir> &&."));
        }
        let cwd = definition.parameters["properties"]["cwd"]["description"]
            .as_str()
            .unwrap();
        assert_eq!(cwd.contains("Set-Location"), is_windows_shell);
        for term in ["root", "cwd", "cd <dir> &&"] {
            assert!(cwd.contains(term), "{program} missing {term}: {cwd}");
        }
    }
}

#[test]
fn default_shell_env_allowlist_blocks_secrets_and_allows_safe_vars() {
    let allow = crate::config::default_shell_env_allowlist();
    assert!(is_allowed_env_name(OsStr::new("PATH"), &allow));
    assert!(is_allowed_env_name(OsStr::new("LC_MESSAGES"), &allow));
    assert!(!is_allowed_env_name(OsStr::new("DEEPSEEK_API_KEY"), &allow));
    assert!(!is_allowed_env_name(OsStr::new("OPENAI_API_KEY"), &allow));
    assert!(!is_allowed_env_name(OsStr::new("GITHUB_TOKEN"), &allow));
    assert!(!is_allowed_env_name(
        OsStr::new("AWS_SECRET_ACCESS_KEY"),
        &allow
    ));
    assert!(!is_allowed_env_name(OsStr::new("DB_PASSWORD"), &allow));
}

#[test]
fn split_streamable_chunk_handles_utf8_split_and_gbk_without_stalling() {
    // UTF-8 3-byte char '中' (E4 B8 AD) split after 2 bytes holds back trailing partial bytes.
    let split_utf8 = b"ok\xE4\xB8";
    assert_eq!(split_streamable_chunk(split_utf8), 2);
    // Non-UTF-8 GBK bytes ("你好" = C4 E3 BA C3) advance immediately instead of stalling offset.
    let gbk = b"\xC4\xE3\xBA\xC3";
    assert_eq!(split_streamable_chunk(gbk), 4);
}

#[cfg(windows)]
#[test]
fn win32_gbk_codepage_decoding() {
    // Verify GBK (CP936) bytes for "你好世界" decode losslessly via MultiByteToWideChar.
    let gbk_bytes = b"\xc4\xe3\xba\xc3\xca\xc0\xbd\xe7";
    if let Some(decoded) = platform::win_os::decode_codepage(gbk_bytes, 936, true) {
        assert_eq!(decoded, "你好世界");
    }
}

#[test]
fn shell_exit_hint_covers_windows_cmd_not_found_and_syntax_errors() {
    let en = shell_exit_hint(
        1,
        "",
        "'grep' is not recognized as an internal or external command",
    );
    assert!(en.contains("command not found"), "{en}");
    assert!(en.contains("search_files"), "{en}");

    let zh = shell_exit_hint(1, "", "'ls' 不是内部或外部命令，也不是可运行的程序");
    assert!(zh.contains("command not found"), "{zh}");

    let code_9009 = shell_exit_hint(9009, "", "");
    assert!(code_9009.contains("command not found"), "{code_9009}");

    let syn_en = shell_exit_hint(1, "", "The syntax of the command is incorrect.");
    assert!(syn_en.contains("Windows cmd.exe syntax error"), "{syn_en}");

    let syn_zh = shell_exit_hint(1, "", "命令语法不正确。");
    assert!(syn_zh.contains("Windows cmd.exe syntax error"), "{syn_zh}");

    let py_inline = shell_exit_hint(
        1,
        "",
        "File \"<string>\", line 1\n    @define\\nclass A:\nSyntaxError: invalid syntax",
    );
    assert!(
        py_inline.contains("inline `python -c` syntax error"),
        "{py_inline}"
    );
    assert!(py_inline.contains("write_file"), "{py_inline}");

    let ruff_missing = shell_exit_hint(1, "", "No module named 'ruff'");
    assert!(
        ruff_missing.contains("optional linter/formatter is not installed"),
        "{ruff_missing}"
    );

    let mypy_missing = shell_exit_hint(
        1,
        "",
        "'mypy' is not recognized as an internal or external command",
    );
    assert!(
        mypy_missing.contains("optional linter/formatter is not installed"),
        "{mypy_missing}"
    );
}

#[test]
fn compute_effective_timeout_ms_honors_arg_up_to_max_and_respects_request_cap() {
    assert_eq!(
        compute_effective_timeout_ms(30_000, 180_000, None, None),
        30_000
    );
    assert_eq!(
        compute_effective_timeout_ms(30_000, 180_000, Some(90_000), None),
        90_000
    );
    assert_eq!(
        compute_effective_timeout_ms(30_000, 180_000, Some(300_000), None),
        180_000
    );
    assert_eq!(
        compute_effective_timeout_ms(30_000, 180_000, Some(90_000), Some(60_000)),
        58_500
    );
    assert_eq!(
        compute_effective_timeout_ms(30_000, 180_000, Some(90_000), Some(90_000)),
        88_500
    );
}

#[test]
fn shell_timeout_schema_and_header_advertise_ceiling_and_bg_guidance() {
    let cfg = ToolsPluginConfig {
        default_shell_timeout_ms: 45_000,
        max_shell_timeout_ms: 180_000,
        ..Default::default()
    };
    let spec = shell_spec(&cfg, false);
    let timeout_prop = &spec.definition.parameters["properties"]["timeout_ms"];
    assert_eq!(timeout_prop["maximum"], 180_000);
    let desc = timeout_prop["description"].as_str().unwrap_or("");
    assert!(desc.contains("45000") && desc.contains("180000"), "{desc}");
    assert!(desc.contains("proc_start"), "{desc}");

    let clamped = format_shell_timeout_header(180_000, Some(300_000), 180_000);
    assert!(clamped.contains("requested 300000ms"), "{clamped}");
    assert!(clamped.contains("capped at 180000ms"), "{clamped}");
    assert!(clamped.contains("proc_start"), "{clamped}");

    let at_max = format_shell_timeout_header(180_000, Some(180_000), 180_000);
    assert!(at_max.contains("max shell timeout"), "{at_max}");
    assert!(at_max.contains("proc_start"), "{at_max}");

    let normal = format_shell_timeout_header(30_000, Some(30_000), 180_000);
    assert_eq!(
        normal,
        "[shell timed out after 30000ms; partial output, final effect unknown]"
    );
}

#[cfg(windows)]
#[test]
fn windows_shell_commands_inject_utf8_python_defaults_unless_overridden() {
    let cfg = ToolsPluginConfig {
        shell_env_allowlist: vec!["PATH".to_string(), "PYTHONUTF8".to_string()],
        ..Default::default()
    };
    let cmd_default = command::build_direct_command(
        "python",
        &["-c".to_string(), "print('ok')".to_string()],
        &std::env::temp_dir(),
        &cfg,
        &BTreeMap::new(),
    );
    let get_env = |cmd: &std::process::Command, name: &str| -> Option<String> {
        cmd.get_envs()
            .find(|(k, _)| k.to_str().is_some_and(|s| s.eq_ignore_ascii_case(name)))
            .and_then(|(_, v)| v.map(|val| val.to_string_lossy().into_owned()))
    };
    assert_eq!(get_env(&cmd_default, "PYTHONUTF8").as_deref(), Some("1"));
    assert_eq!(
        get_env(&cmd_default, "PYTHONIOENCODING").as_deref(),
        Some("utf-8")
    );
    assert_eq!(get_env(&cmd_default, "PSModulePath").as_deref(), Some(""));

    let mut override_env = BTreeMap::new();
    override_env.insert("PYTHONUTF8".to_string(), "0".to_string());
    override_env.insert("PSModulePath".to_string(), r"C:\CustomMods".to_string());
    let cmd_override =
        command::build_shell_command("echo ok", &std::env::temp_dir(), &cfg, &override_env);
    assert_eq!(get_env(&cmd_override, "PYTHONUTF8").as_deref(), Some("0"));
    assert_eq!(
        get_env(&cmd_override, "PSModulePath").as_deref(),
        Some(r"C:\CustomMods")
    );
}

fn setup_backpressure_temp_files(dir: &std::path::Path) -> TempOutputFiles {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).unwrap();
    let out_path = dir.join("out.txt");
    let err_path = dir.join("err.txt");
    std::fs::write(&out_path, b"chunk-1-payload").unwrap();
    std::fs::write(&err_path, b"").unwrap();
    TempOutputFiles {
        stdout_path: out_path,
        stderr_path: err_path,
        stdin_path: None,
    }
}

fn remove_test_dir(dir: &std::path::Path) {
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn stream_new_shell_deltas_never_drops_chunks_under_backpressure() {
    let dir = std::env::temp_dir().join(format!("elfin_shell_bp_{}_{}", std::process::id(), 9991));
    let dir_setup = dir.clone();
    let temp_files = run_blocking_io(CancelToken::new(), move |_| {
        setup_backpressure_temp_files(&dir_setup)
    })
    .await
    .unwrap();

    // Fill a 1-slot sink so the next delta hits backpressure.
    let (sink, mut stream) = StreamSink::new(1);
    assert_eq!(
        sink.send(serde_json::json!({ "type": "sentinel" })).await,
        PushOutcome::Sent
    );

    let mut cursor = ShellStreamCursor::new(1024);
    let cancel = CancelToken::new();
    let deadline = Instant::now() + Duration::from_secs(5);

    let progressed =
        stream_new_shell_deltas(&temp_files, &mut cursor, &sink, &cancel, deadline, false).await;
    assert!(
        !progressed,
        "full sink must backpressure instead of dropping"
    );
    assert_eq!(
        cursor.stdout_offset, 0,
        "offset must not advance on backpressure"
    );
    assert_eq!(cursor.streamed_bytes, 0);

    // Drain the sentinel and retry: chunk-1-payload must be delivered intact.
    let _ = stream.next().await.unwrap();
    let progressed_after =
        stream_new_shell_deltas(&temp_files, &mut cursor, &sink, &cancel, deadline, true).await;
    assert!(progressed_after);
    assert_eq!(cursor.stdout_offset, b"chunk-1-payload".len() as u64);
    sink.close();

    let item = stream.next().await.unwrap().expect("delta frame");
    let frame: ToolStreamFrame = serde_json::from_value(item).unwrap();
    match frame {
        ToolStreamFrame::Delta { delta, .. } => assert_eq!(delta, "chunk-1-payload"),
        other => panic!("expected Delta, got {other:?}"),
    }
    let dir_cleanup = dir.clone();
    let _ = run_blocking_io(CancelToken::new(), move |_| remove_test_dir(&dir_cleanup)).await;
}

#[test]
fn h2_path_sanitizer_strips_all_relative_entries_for_direct_and_shell_commands() {
    let sep = if cfg!(windows) { ";" } else { ":" };
    let good_a = if cfg!(windows) {
        r"C:\Windows\System32"
    } else {
        "/usr/bin"
    };
    let good_b = if cfg!(windows) {
        r"C:\Tools\bin"
    } else {
        "/bin"
    };
    let dirty = [
        "",
        ".",
        "./",
        ".\\",
        "./bin",
        "bin",
        "../tools",
        "node_modules/.bin",
        "C:foo",
        "\\bin",
        good_a,
        "",
        good_b,
        "",
    ]
    .join(sep);
    let cleaned = command::sanitize_path_env_value(std::ffi::OsStr::new(&dirty));
    let entries: Vec<std::path::PathBuf> = std::env::split_paths(&cleaned).collect();
    let expected = vec![
        std::path::PathBuf::from(good_a),
        std::path::PathBuf::from(good_b),
    ];
    assert_eq!(entries, expected);

    let cfg = ToolsPluginConfig {
        shell_env_allowlist: vec!["PATH".to_string()],
        ..Default::default()
    };
    let mut extra_env = BTreeMap::new();
    extra_env.insert("PATH".to_string(), dirty);

    let direct_cmd = command::build_direct_command(
        "git",
        &["--version".to_string()],
        &std::env::temp_dir(),
        &cfg,
        &extra_env,
    );
    let shell_cmd =
        command::build_shell_command("echo ok", &std::env::temp_dir(), &cfg, &extra_env);

    for (label, cmd) in [("direct", direct_cmd), ("shell", shell_cmd)] {
        let child_path = cmd
            .get_envs()
            .find(|(k, _)| k.to_str().is_some_and(|s| s.eq_ignore_ascii_case("PATH")))
            .and_then(|(_, v)| v)
            .unwrap_or_else(|| panic!("PATH must remain set on {label} command"));
        let child_entries: Vec<std::path::PathBuf> = std::env::split_paths(child_path).collect();
        assert_eq!(
            child_entries, expected,
            "{label} command must strip all relative PATH entries"
        );
    }
}

#[test]
fn shell_spec_gates_git_verification_fields_on_git_workspace_or_commit_base() {
    let base = std::env::temp_dir().join(format!("elfin_shell_spec_{}", std::process::id()));
    let non_git = base.join("plain");
    let git_ws = base.join("repo");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&non_git).expect("plain dir");
    std::fs::create_dir_all(git_ws.join(".git")).expect("git dir");

    let plain_sbx = WorkspaceSandbox::new(&non_git).expect("plain sandbox");
    assert!(!plain_sbx.is_git_root());
    let plain_spec = shell_spec(&ToolsPluginConfig::default(), plain_sbx.is_git_root());
    let plain_props = plain_spec.definition.parameters["properties"]
        .as_object()
        .expect("properties object");
    for k in ["baseline_commit", "compare_commit", "delivery_base"] {
        assert!(!plain_props.contains_key(k), "plain must omit {k}");
    }
    let git_sbx = WorkspaceSandbox::new(&git_ws).expect("git sandbox");
    assert!(git_sbx.is_git_root());
    let git_spec = shell_spec(&ToolsPluginConfig::default(), git_sbx.is_git_root());
    let git_props = git_spec.definition.parameters["properties"]
        .as_object()
        .expect("properties object");
    for k in ["baseline_commit", "compare_commit", "delivery_base"] {
        assert!(git_props.contains_key(k), "git must expose {k}");
    }
    let cb_spec = shell_spec(
        &ToolsPluginConfig {
            commit_base: Some("a".repeat(40)),
            ..Default::default()
        },
        false,
    );
    assert!(cb_spec.definition.parameters["properties"]["delivery_base"].is_object());
    let _ = std::fs::remove_dir_all(&base);
}
