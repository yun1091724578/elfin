use corin::core::{App, CallOptions, CancelToken, Plugin};
use elfin_tools::{
    ToolExecutionRequest, ToolsPlugin, ToolsPluginConfig, ToolsService, TOOLS_SERVICE_KEY,
};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static P1_WS_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempWorkspace {
    path: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let id = P1_WS_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("corin_tools_p1_{tag}_{}_{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp workspace");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn text_of(out: &elfin_ir::ToolExecutionOutput) -> String {
    out.content
        .iter()
        .filter_map(|c| match c {
            elfin_ir::UserContent::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test]
async fn p1_edit_file_rejects_oversized_new_file_and_replace_all_expansion() {
    let ws = TempWorkspace::new("edit_bounds");
    let target = ws.path().join("expand.txt");
    std::fs::write(&target, "x\n".repeat(20)).expect("seed file");

    let svc = ToolsService::new(ToolsPluginConfig {
        workspace_root: Some(ws.path().to_string_lossy().into_owned()),
        max_file_bytes: 1024,
        require_read_before_edit: false,
        ..ToolsPluginConfig::default()
    })
    .expect("open tools");

    let create_out = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "c1".into(),
                name: "edit_file".into(),
                arguments: json!({
                    "path": "too_big.txt",
                    "create_if_missing": true,
                    "new_text": "a".repeat(2000),
                }),
                timeout_ms: None,
                session_id: None,
                run_id: None,
            },
            CancelToken::new(),
        )
        .await;
    assert!(create_out.is_error);
    assert!(text_of(&create_out).contains("max_file_bytes"));
    assert!(!ws.path().join("too_big.txt").exists());

    let expand_out = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "c2".into(),
                name: "edit_file".into(),
                arguments: json!({
                    "path": "expand.txt",
                    "old_text": "x",
                    "new_text": "y".repeat(200),
                    "replace_all": true,
                }),
                timeout_ms: None,
                session_id: None,
                run_id: None,
            },
            CancelToken::new(),
        )
        .await;
    assert!(expand_out.is_error);
    assert!(text_of(&expand_out).contains("max_file_bytes"));
    assert_eq!(
        std::fs::read_to_string(&target).expect("read original"),
        "x\n".repeat(20)
    );
}

#[tokio::test]
async fn p1_sandbox_rejects_reserved_device_names_and_slash_device_paths() {
    let ws = TempWorkspace::new("sandbox_dev");
    let svc = ToolsService::new(ToolsPluginConfig {
        workspace_root: Some(ws.path().to_string_lossy().into_owned()),
        ..ToolsPluginConfig::default()
    })
    .expect("open tools");

    for bad in [
        "CON",
        "NUL.txt",
        "sub/AUX.log",
        "//./pipe/foo",
        r"\??\C:\Windows",
    ] {
        let out = svc
            .execute(
                ToolExecutionRequest {
                    scope: None,
                    tool_call_id: "dev".into(),
                    name: "read_file".into(),
                    arguments: json!({ "path": bad }),
                    timeout_ms: None,
                    session_id: None,
                    run_id: None,
                },
                CancelToken::new(),
            )
            .await;
        assert!(out.is_error, "expected sandbox rejection for `{bad}`");
    }
}

#[tokio::test]
async fn p1_search_files_respects_gitignore_bom_escapes_and_globstar() {
    let ws = TempWorkspace::new("gitignore");
    std::fs::write(
        ws.path().join(".gitignore"),
        "\u{feff}\\#literal.txt\n\\!bang.txt\nsub/**\n!sub/keep.txt\n",
    )
    .expect("write gitignore");
    std::fs::write(ws.path().join("#literal.txt"), "hash\n").expect("write #literal");
    std::fs::write(ws.path().join("!bang.txt"), "bang\n").expect("write !bang");
    std::fs::write(ws.path().join("normal.txt"), "ok\n").expect("write normal");
    std::fs::create_dir_all(ws.path().join("sub")).expect("mkdir sub");
    std::fs::write(ws.path().join("sub/drop.txt"), "drop\n").expect("write drop");
    std::fs::write(ws.path().join("sub/keep.txt"), "keep\n").expect("write keep");

    let svc = ToolsService::new(ToolsPluginConfig {
        workspace_root: Some(ws.path().to_string_lossy().into_owned()),
        respect_gitignore: true,
        ..ToolsPluginConfig::default()
    })
    .expect("open tools");

    let out = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "s1".into(),
                name: "search_files".into(),
                arguments: json!({}),
                timeout_ms: None,
                session_id: None,
                run_id: None,
            },
            CancelToken::new(),
        )
        .await;
    assert!(!out.is_error);
    let txt = text_of(&out);
    assert!(txt.contains("normal.txt"), "expected normal.txt in:\n{txt}");
    assert!(
        txt.contains("sub/keep.txt"),
        "expected sub/keep.txt in:\n{txt}"
    );
    assert!(
        !txt.contains("#literal.txt"),
        "unexpected #literal.txt in:\n{txt}"
    );
    assert!(
        !txt.contains("!bang.txt"),
        "unexpected !bang.txt in:\n{txt}"
    );
    assert!(
        !txt.contains("sub/drop.txt"),
        "unexpected sub/drop.txt in:\n{txt}"
    );
}

#[tokio::test]
async fn p1_shell_rejects_zero_timeout_and_bounds_arg_timeout_and_preserves_utf8() {
    let ws = TempWorkspace::new("shell");
    let svc = ToolsService::new(ToolsPluginConfig {
        workspace_root: Some(ws.path().to_string_lossy().into_owned()),
        enable_shell: true,
        default_shell_timeout_ms: 150,
        max_shell_timeout_ms: 150,
        max_shell_output_bytes: 1024,
        ..ToolsPluginConfig::default()
    })
    .expect("open tools");

    let zero_out = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "sh0".into(),
                name: "shell".into(),
                arguments: json!({ "command": "echo hi", "timeout_ms": 0 }),
                timeout_ms: None,
                session_id: None,
                run_id: None,
            },
            CancelToken::new(),
        )
        .await;
    assert!(zero_out.is_error);
    assert!(text_of(&zero_out).contains("timeout_ms must be >= 1"));

    #[cfg(windows)]
    let sleep_cmd = "ping -n 4 127.0.0.1 >nul";
    #[cfg(unix)]
    let sleep_cmd = "sleep 3";

    let started = std::time::Instant::now();
    let bounded_out = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "sh1".into(),
                name: "shell".into(),
                arguments: json!({ "command": sleep_cmd, "timeout_ms": 10_000, "kill_on_timeout": true }),
                timeout_ms: None,
                session_id: None,
                run_id: None,
            },
            CancelToken::new(),
        )
        .await;
    assert!(bounded_out.is_error);
    assert!(text_of(&bounded_out).contains("timed out after 150ms"));
    assert!(started.elapsed() < std::time::Duration::from_secs(2));

    // Verify UTF-8 boundary-safe truncation on oversized multi-byte output.
    let svc_utf8 = ToolsService::new(ToolsPluginConfig {
        workspace_root: Some(ws.path().to_string_lossy().into_owned()),
        enable_shell: true,
        default_shell_timeout_ms: 5_000,
        max_shell_output_bytes: 1024,
        ..ToolsPluginConfig::default()
    })
    .expect("open tools utf8");
    let mut big_utf8 = String::new();
    for _ in 0..700 {
        big_utf8.push('中');
    }
    std::fs::write(ws.path().join("utf8.txt"), &big_utf8).expect("write utf8.txt");
    #[cfg(windows)]
    let print_cmd = "cmd /c chcp 65001 >nul && type utf8.txt";
    #[cfg(unix)]
    let print_cmd = "cat utf8.txt";

    let utf8_out = svc_utf8
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "sh2".into(),
                name: "shell".into(),
                arguments: json!({ "command": print_cmd, "timeout_ms": 5_000 }),
                timeout_ms: None,
                session_id: None,
                run_id: None,
            },
            CancelToken::new(),
        )
        .await;
    let txt = text_of(&utf8_out);
    assert!(
        txt.contains("bytes omitted"),
        "expected omission notice:\n{txt}"
    );
    assert!(!txt.contains('\u{FFFD}'), "unexpected U+FFFD in:\n{txt}");
}

#[tokio::test]
async fn p1_tools_service_immutable_root_strict_volatile_and_cancel_parity() {
    let ws = TempWorkspace::new("svc");
    let other_ws = TempWorkspace::new("svc_other");
    let app = App::new();
    let plugin = Arc::new(ToolsPlugin::new());
    app.plugin(
        Arc::clone(&plugin) as Arc<dyn Plugin>,
        json!({
            "workspace_root": ws.path().to_string_lossy(),
            "enable_shell": true,
        }),
    )
    .await
    .expect("mount tools plugin");
    let ctx = &app.root;
    let svc: Arc<ToolsService> = plugin.service().expect("resolve tools");

    let mut bad_cfg = svc.config();
    bad_cfg.workspace_root = Some(other_ws.path().to_string_lossy().into_owned());
    assert!(svc.apply_config(bad_cfg).is_err());

    assert!(plugin
        .apply_volatile(ctx, &[("max_read_lines".into(), Value::Null)])
        .is_err());
    assert!(plugin
        .apply_volatile(ctx, &[("unknown_volatile".into(), json!(1))])
        .is_err());

    #[cfg(windows)]
    let sleep_cmd = "ping -n 4 127.0.0.1 >nul";
    #[cfg(unix)]
    let sleep_cmd = "sleep 3";

    let cancel = CancelToken::new();
    let cancel_trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        cancel_trigger.cancel();
    });
    let err = ctx
        .call_iface_with(
            TOOLS_SERVICE_KEY,
            1,
            "execute",
            json!({
                "tool_call_id": "x1",
                "name": "shell",
                "arguments": { "command": sleep_cmd }
            }),
            CallOptions::new().with_cancel(cancel),
        )
        .await
        .expect_err("cancelled call must return ErrorPayload");
    let payload = err
        .downcast_ref::<corin::core::ErrorPayload>()
        .expect("ErrorPayload");
    assert_eq!(payload.code, "host_cancel");
    assert_eq!(payload.category, "cancel");
    assert_eq!(payload.certainty, "unknown");
}

#[tokio::test]
async fn p1_edit_file_accepts_create_missing_alias_and_benign_mtime_jitter() {
    let ws = TempWorkspace::new("ergonomics");
    let svc = ToolsService::new(ToolsPluginConfig {
        workspace_root: Some(ws.path().to_string_lossy().into_owned()),
        enable_write: true,
        ..ToolsPluginConfig::default()
    })
    .expect("open tools");

    let created = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "e1".into(),
                name: "edit_file".into(),
                arguments: json!({
                    "path": "fresh.txt",
                    "new_text": "hello world\n",
                    "create_missing": true
                }),
                timeout_ms: None,
                session_id: None,
                run_id: None,
            },
            CancelToken::new(),
        )
        .await;
    assert!(!created.is_error, "{}", text_of(&created));

    // Rewrite identical bytes to bump mtime without changing content; edit_file should allow it.
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(ws.path().join("fresh.txt"), "hello world\n").expect("rewrite identical");
    let edited = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "e2".into(),
                name: "edit_file".into(),
                arguments: json!({
                    "path": "fresh.txt",
                    "old_text": "world",
                    "new_text": "elfin"
                }),
                timeout_ms: None,
                session_id: None,
                run_id: None,
            },
            CancelToken::new(),
        )
        .await;
    assert!(!edited.is_error, "{}", text_of(&edited));
    assert_eq!(
        std::fs::read_to_string(ws.path().join("fresh.txt")).unwrap(),
        "hello elfin\n"
    );
}

#[cfg(windows)]
#[tokio::test]
async fn p1_windows_cmd_shell_routes_single_line_to_cmd_and_multiline_to_powershell() {
    let ws = TempWorkspace::new("win_multiline_shell");
    let svc = ToolsService::new(ToolsPluginConfig {
        workspace_root: Some(ws.path().to_string_lossy().into_owned()),
        enable_shell: true,
        ..ToolsPluginConfig::default()
    })
    .expect("open tools");

    let single = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "s1".into(),
                name: "shell".into(),
                arguments: json!({ "command": "echo fast-cmd" }),
                timeout_ms: None,
                session_id: None,
                run_id: None,
            },
            CancelToken::new(),
        )
        .await;
    assert!(!single.is_error, "{}", text_of(&single));
    assert!(
        text_of(&single).contains("fast-cmd"),
        "{}",
        text_of(&single)
    );
    assert_eq!(
        single
            .metadata
            .as_ref()
            .and_then(|m| m.get("shell_program")),
        Some(&json!("cmd"))
    );

    let multi = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "s2".into(),
                name: "shell".into(),
                arguments: json!({
                    "command": "Write-Output \"multi-1\"\nWrite-Output \"multi-2\"\nWrite-Output (\"PSMP=<\" + $env:PSModulePath + \">\")"
                }),
                timeout_ms: None,
                session_id: None,
                run_id: None,
            },
            CancelToken::new(),
        )
        .await;
    assert!(!multi.is_error, "{}", text_of(&multi));
    let out = text_of(&multi);
    assert!(
        out.contains("multi-1") && out.contains("multi-2") && out.contains("PSMP=<>"),
        "expected multiline PowerShell output with isolated empty PSModulePath: {out}"
    );
    assert_eq!(
        multi.metadata.as_ref().and_then(|m| m.get("shell_program")),
        Some(&json!("powershell"))
    );
}

#[tokio::test]
async fn p1_argv_mode_strips_single_outer_quote_pair_and_rejects_embedded_or_batch() {
    let ws = TempWorkspace::new("argv_outer_quotes");
    let svc = ToolsService::new(ToolsPluginConfig {
        workspace_root: Some(ws.path().to_string_lossy().into_owned()),
        enable_shell: true,
        ..ToolsPluginConfig::default()
    })
    .expect("open tools");

    #[cfg(windows)]
    let (quoted_exe, argv, expected_out) = (
        format!(
            "\"{}\"",
            std::env::var("COMSPEC").unwrap_or_else(|_| "C:\\Windows\\System32\\cmd.exe".into())
        ),
        json!(["/C", "echo", "quoted-ok"]),
        "quoted-ok",
    );
    #[cfg(not(windows))]
    let (quoted_exe, argv, expected_out) = (
        "\"/bin/echo\"".to_string(),
        json!(["quoted-ok"]),
        "quoted-ok",
    );

    let ok = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "q1".into(),
                name: "shell".into(),
                arguments: json!({
                    "command": quoted_exe,
                    "argv": argv,
                }),
                timeout_ms: None,
                session_id: None,
                run_id: None,
            },
            CancelToken::new(),
        )
        .await;
    assert!(!ok.is_error, "{}", text_of(&ok));
    assert!(text_of(&ok).contains(expected_out), "{}", text_of(&ok));
    assert_eq!(
        ok.metadata.as_ref().and_then(|m| m.get("shell_program")),
        Some(&json!("direct"))
    );

    for bad in ["\"\"", "\"   \"", "\"echo\" extra", "echo \"arg\""] {
        let rej = svc
            .execute(
                ToolExecutionRequest {
                    scope: None,
                    tool_call_id: "q_bad".into(),
                    name: "shell".into(),
                    arguments: json!({ "command": bad, "argv": [] }),
                    timeout_ms: None,
                    session_id: None,
                    run_id: None,
                },
                CancelToken::new(),
            )
            .await;
        assert!(
            rej.is_error,
            "malformed quoted argv command `{bad}` must still be rejected: {}",
            text_of(&rej)
        );
    }

    #[cfg(windows)]
    for batch in ["\"script.bat\"", "\"script.cmd\"", "\"script.BAT \""] {
        let rej = svc
            .execute(
                ToolExecutionRequest {
                    scope: None,
                    tool_call_id: "q_bat".into(),
                    name: "shell".into(),
                    arguments: json!({ "command": batch, "argv": [] }),
                    timeout_ms: None,
                    session_id: None,
                    run_id: None,
                },
                CancelToken::new(),
            )
            .await;
        assert!(
            rej.is_error,
            "quoted Windows batch script `{batch}` must still be rejected in argv mode: {}",
            text_of(&rej)
        );
    }
}

#[cfg(windows)]
#[tokio::test]
async fn p1_windows_multiline_powershell_preserves_exit_code_and_hints_parser_errors() {
    let ws = TempWorkspace::new("win_ps_exit_and_hint");
    let svc = ToolsService::new(ToolsPluginConfig {
        workspace_root: Some(ws.path().to_string_lossy().into_owned()),
        enable_shell: true,
        ..ToolsPluginConfig::default()
    })
    .expect("open tools");

    let fail_code = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "ps1".into(),
                name: "shell".into(),
                arguments: json!({
                    "command": "Write-Output \"before-fail\" # trailing comment\ncmd /c \"exit 2\""
                }),
                timeout_ms: None,
                session_id: None,
                run_id: None,
            },
            CancelToken::new(),
        )
        .await;
    assert!(fail_code.is_error, "{}", text_of(&fail_code));
    assert_eq!(
        fail_code.metadata.as_ref().and_then(|m| m.get("exit_code")),
        Some(&json!(2)),
        "PowerShell must preserve external non-zero exit code 2 instead of flattening to 1: {}",
        text_of(&fail_code)
    );

    let heredoc = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "ps2".into(),
                name: "shell".into(),
                arguments: json!({
                    "command": "\"cmd.exe\" - <<'PY'\nprint(1)\nPY"
                }),
                timeout_ms: None,
                session_id: None,
                run_id: None,
            },
            CancelToken::new(),
        )
        .await;
    assert!(heredoc.is_error);
    let out = text_of(&heredoc);
    assert!(
        out.contains("PowerShell does not support bash heredocs"),
        "expected targeted heredoc hint: {out}"
    );
}

#[tokio::test]
async fn p1_apply_patch_accepts_input_alias() {
    let ws = TempWorkspace::new("apply_patch_input_alias");
    let svc = ToolsService::new(ToolsPluginConfig {
        workspace_root: Some(ws.path().to_string_lossy().into_owned()),
        enable_write: true,
        ..ToolsPluginConfig::default()
    })
    .expect("open tools");

    let res = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "ap1".into(),
                name: "apply_patch".into(),
                arguments: json!({
                    "input": "*** Begin Patch\n*** Add File: alias_ok.txt\n+hello alias\n*** End Patch\n"
                }),
                timeout_ms: None,
                session_id: None,
                run_id: None,
            },
            CancelToken::new(),
        )
        .await;
    assert!(!res.is_error, "{}", text_of(&res));
    assert_eq!(
        std::fs::read_to_string(ws.path().join("alias_ok.txt")).unwrap(),
        "hello alias\n"
    );
}

#[tokio::test]
async fn p1_apply_patch_input_alias_triggers_project_instructions_preflight() {
    let ws = TempWorkspace::new("apply_patch_input_instructions");
    let sub = ws.path().join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(sub.join("AGENTS.md"), "RULE: always check invariants\n").unwrap();
    let svc = ToolsService::new(ToolsPluginConfig {
        workspace_root: Some(ws.path().to_string_lossy().into_owned()),
        enable_write: true,
        project_instructions: true,
        ..ToolsPluginConfig::default()
    })
    .expect("open tools");

    // Calling `apply_patch` via the serde alias `input` MUST still trigger the project-instructions
    // preflight gate (`ContextRequired` / `[TOOL_NOT_STARTED]`), never bypassing `AGENTS.md`.
    let res = svc
        .execute(
            ToolExecutionRequest {
                scope: Some(elfin_ir::ToolExecutionScope::default()),
                tool_call_id: "ap_instr".into(),
                name: "apply_patch".into(),
                arguments: json!({
                    "input": "*** Begin Patch\n*** Add File: sub/blocked.txt\n+should wait\n*** End Patch\n"
                }),
                timeout_ms: None,
                session_id: Some("s-instr".into()),
                run_id: Some("r-instr".into()),
            },
            CancelToken::new(),
        )
        .await;
    assert!(res.is_error, "expected preflight block: {}", text_of(&res));
    assert!(
        text_of(&res).contains("[TOOL_NOT_STARTED]"),
        "expected [TOOL_NOT_STARTED], got: {}",
        text_of(&res)
    );
    assert!(
        res.context_blocks
            .iter()
            .any(|b| b.contains("always check invariants")),
        "expected sub/AGENTS.md in context_blocks: {:?}",
        res.context_blocks
    );
    assert!(
        !sub.join("blocked.txt").exists(),
        "file must not be written before project instructions are delivered"
    );
}

#[tokio::test]
async fn p1_ambiguous_match_reports_line_numbers_in_both_apply_patch_and_edit_file() {
    let ws = TempWorkspace::new("ambiguous_line_diag");
    let sample = "def first():\n    return None\n\ndef second():\n    return None\n";
    std::fs::write(ws.path().join("dup.py"), sample).unwrap();

    let svc = ToolsService::new(ToolsPluginConfig {
        workspace_root: Some(ws.path().to_string_lossy().into_owned()),
        enable_write: true,
        ..ToolsPluginConfig::default()
    })
    .expect("open tools");

    let _ = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "r1".into(),
                name: "read_file".into(),
                arguments: json!({ "path": "dup.py" }),
                timeout_ms: None,
                session_id: None,
                run_id: None,
            },
            CancelToken::new(),
        )
        .await;

    let patch_err = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "ap_amb".into(),
                name: "apply_patch".into(),
                arguments: json!({
                    "patch": "*** Begin Patch\n*** Update File: dup.py\n@@\n-    return None\n+    return 1\n*** End Patch\n"
                }),
                timeout_ms: None,
                session_id: None,
                run_id: None,
            },
            CancelToken::new(),
        )
        .await;
    assert!(patch_err.is_error);
    let patch_text = text_of(&patch_err);
    assert!(
        patch_text.contains("line 2:")
            && patch_text.contains("line 5:")
            && patch_text.contains("def first()")
            && patch_text.contains("def second()"),
        "apply_patch ambiguous error must list matching line numbers and context: {patch_text}"
    );

    // Fuzzy ambiguous match in edit_file (trailing whitespace breaks exact match so fuzzy fires).
    let edit_err = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "ed_amb".into(),
                name: "edit_file".into(),
                arguments: json!({
                    "path": "dup.py",
                    "old_text": "    return None   ",
                    "new_text": "    return 1"
                }),
                timeout_ms: None,
                session_id: None,
                run_id: None,
            },
            CancelToken::new(),
        )
        .await;
    assert!(edit_err.is_error);
    let edit_text = text_of(&edit_err);
    assert!(
        edit_text.contains("matched 2 locations fuzzily")
            && edit_text.contains("line 2:")
            && edit_text.contains("line 5:"),
        "edit_file must surface fuzzy ambiguous line locations instead of reporting not-found: {edit_text}"
    );
}

#[tokio::test]
async fn p1_shell_accepts_argv_only_and_preserves_security_guards() {
    let ws = TempWorkspace::new("argv_only_shell");
    let svc = ToolsService::new(ToolsPluginConfig {
        workspace_root: Some(ws.path().to_string_lossy().into_owned()),
        enable_shell: true,
        ..ToolsPluginConfig::default()
    })
    .expect("open tools");

    #[cfg(windows)]
    let argv_payload = json!([
        std::env::var("COMSPEC").unwrap_or_else(|_| "C:\\Windows\\System32\\cmd.exe".into()),
        "/C",
        "echo",
        "argv-only-ok"
    ]);
    #[cfg(not(windows))]
    let argv_payload = json!(["/bin/echo", "argv-only-ok"]);

    let ok = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "ao1".into(),
                name: "shell".into(),
                arguments: json!({ "argv": argv_payload }),
                timeout_ms: None,
                session_id: None,
                run_id: None,
            },
            CancelToken::new(),
        )
        .await;
    assert!(!ok.is_error, "{}", text_of(&ok));
    assert!(text_of(&ok).contains("argv-only-ok"), "{}", text_of(&ok));
    assert_eq!(
        ok.metadata.as_ref().and_then(|m| m.get("shell_program")),
        Some(&json!("direct"))
    );

    let empty_rej = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "ao_empty".into(),
                name: "shell".into(),
                arguments: json!({ "argv": [] }),
                timeout_ms: None,
                session_id: None,
                run_id: None,
            },
            CancelToken::new(),
        )
        .await;
    assert!(empty_rej.is_error, "empty argv without command must fail");

    #[cfg(windows)]
    {
        let bat_rej = svc
            .execute(
                ToolExecutionRequest {
                    scope: None,
                    tool_call_id: "ao_bat".into(),
                    name: "shell".into(),
                    arguments: json!({ "argv": ["evil.bat", "arg1"] }),
                    timeout_ms: None,
                    session_id: None,
                    run_id: None,
                },
                CancelToken::new(),
            )
            .await;
        assert!(
            bat_rej.is_error,
            "argv-only Windows batch script must still be rejected: {}",
            text_of(&bat_rej)
        );
    }
}

#[tokio::test]
async fn apply_patch_dual_field_placeholder_tolerated_and_ambiguous_rejected() {
    let dir = tempfile::TempDir::new().unwrap();
    let cfg = ToolsPluginConfig {
        workspace_root: Some(dir.path().to_string_lossy().into_owned()),
        enable_write: true,
        ..ToolsPluginConfig::default()
    };
    let svc = ToolsService::new(cfg).unwrap();

    // 1. Model supplies dummy `input: "placeholder"` alongside real `patch` -> accepted cleanly.
    let ok1 = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "ap_dual_1".into(),
                name: "apply_patch".into(),
                arguments: json!({
                    "input": "placeholder",
                    "patch": "*** Begin Patch\n*** Add File: a.txt\n+from_patch\n*** End Patch"
                }),
                timeout_ms: None,
                session_id: Some("s1".into()),
                run_id: Some("r1".into()),
            },
            CancelToken::new(),
        )
        .await;
    assert!(!ok1.is_error, "{}", text_of(&ok1));
    assert_eq!(
        std::fs::read_to_string(dir.path().join("a.txt")).unwrap(),
        "from_patch\n"
    );

    // 2. Model supplies dummy `patch: "placeholder"` alongside real `input` -> accepted cleanly.
    let ok2 = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "ap_dual_2".into(),
                name: "apply_patch".into(),
                arguments: json!({
                    "patch": "placeholder",
                    "input": "*** Begin Patch\n*** Add File: b.txt\n+from_input\n*** End Patch"
                }),
                timeout_ms: None,
                session_id: Some("s1".into()),
                run_id: Some("r1".into()),
            },
            CancelToken::new(),
        )
        .await;
    assert!(!ok2.is_error, "{}", text_of(&ok2));
    assert_eq!(
        std::fs::read_to_string(dir.path().join("b.txt")).unwrap(),
        "from_input\n"
    );

    // 3. Both fields carry distinct `*** Begin Patch` envelopes -> fail closed, zero writes!
    let ambig = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "ap_dual_ambig".into(),
                name: "apply_patch".into(),
                arguments: json!({
                    "patch": "*** Begin Patch\n*** Add File: c.txt\n+1\n*** End Patch",
                    "input": "*** Begin Patch\n*** Add File: d.txt\n+2\n*** End Patch"
                }),
                timeout_ms: None,
                session_id: Some("s1".into()),
                run_id: Some("r1".into()),
            },
            CancelToken::new(),
        )
        .await;
    assert!(ambig.is_error, "distinct dual patches must fail closed");
    assert!(
        text_of(&ambig).contains("ambiguous"),
        "unexpected error: {}",
        text_of(&ambig)
    );
    assert!(!dir.path().join("c.txt").exists());
    assert!(!dir.path().join("d.txt").exists());
}

#[tokio::test]
async fn shell_injects_non_interactive_env_defaults_without_forcing_ci() {
    let dir = tempfile::TempDir::new().unwrap();
    let cfg = ToolsPluginConfig {
        workspace_root: Some(dir.path().to_string_lossy().into_owned()),
        enable_shell: true,
        shell_inherit_all_env: false,
        ..ToolsPluginConfig::default()
    };
    let svc = ToolsService::new(cfg).unwrap();

    #[cfg(windows)]
    let cmd = "echo GTP=%GIT_TERMINAL_PROMPT% GP=%GIT_PAGER% CP=%COREPACK_ENABLE_DOWNLOAD_PROMPT% CI=%CI%";
    #[cfg(not(windows))]
    let cmd = "printf 'GTP=%s GP=%s CP=%s CI=%s' \"$GIT_TERMINAL_PROMPT\" \"$GIT_PAGER\" \"$COREPACK_ENABLE_DOWNLOAD_PROMPT\" \"$CI\"";

    let out = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "ni_env".into(),
                name: "shell".into(),
                arguments: json!({ "command": cmd }),
                timeout_ms: Some(15_000),
                session_id: Some("s1".into()),
                run_id: Some("r1".into()),
            },
            CancelToken::new(),
        )
        .await;
    assert!(!out.is_error, "{}", text_of(&out));
    let txt = text_of(&out);
    assert!(
        txt.contains("GTP=0"),
        "missing GIT_TERMINAL_PROMPT=0: {txt}"
    );
    assert!(txt.contains("GP=cat"), "missing GIT_PAGER=cat: {txt}");
    assert!(
        txt.contains("CP=0"),
        "missing COREPACK_ENABLE_DOWNLOAD_PROMPT=0: {txt}"
    );
    assert!(
        !txt.contains("CI=true") && !txt.contains("CI=1"),
        "must not force CI env var: {txt}"
    );
}
