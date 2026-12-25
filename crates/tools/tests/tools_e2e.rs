use corin::core::{App, CancelToken, Plugin};
use elfin_contracts::ToolsContractClient;
use elfin_engine::{
    AgentEvent, EnginePlugin, Message, RunRequest, RunStatus, UserContent,
    TOOL_OUTCOME_UNKNOWN_PREFIX,
};
use elfin_provider::{ProviderPlugin, TapeEntry, TapeReplayTransport};
use elfin_tools::{
    ToolExecutionRequest, ToolsPlugin, ToolsPluginConfig, ToolsService, TOOLS_SERVICE_KEY,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

static WS_SEQ: AtomicU64 = AtomicU64::new(1);
static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct EnvVarGuard {
    key: &'static str,
    prev: Option<std::ffi::OsString>,
    _lock: tokio::sync::MutexGuard<'static, ()>,
}

impl EnvVarGuard {
    async fn set(key: &'static str, value: &str) -> Self {
        let lock = ENV_LOCK.lock().await;
        let prev = std::env::var_os(key);
        std::env::set_var(key, value);
        Self {
            key,
            prev,
            _lock: lock,
        }
    }
}

impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        match &self.prev {
            Some(v) => std::env::set_var(self.key, v),
            None => std::env::remove_var(self.key),
        }
    }
}

struct TempWorkspace {
    path: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let id = WS_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = elfin_fs::strip_verbatim_prefix(&std::env::temp_dir().canonicalize().unwrap())
            .join(format!("corin_tools_e2e_{tag}_{}_{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp workspace");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn path_str(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn text_of(out: &elfin_tools::ToolExecutionOutput) -> String {
    out.content
        .iter()
        .filter_map(|c| match c {
            UserContent::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("")
}

fn exec_req(name: &str, arguments: Value) -> ToolExecutionRequest {
    ToolExecutionRequest {
        scope: None,
        tool_call_id: format!("call_{name}"),
        name: name.to_string(),
        arguments,
        timeout_ms: None,
        session_id: None,
        run_id: None,
    }
}

fn sse_tape_entry(frames: &[String]) -> TapeEntry {
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_string(), "text/event-stream".to_string());
    TapeEntry {
        url: "http://mock.local/v1/chat/completions".to_string(),
        request_headers: BTreeMap::new(),
        request_body: String::new(),
        status: 200,
        response_headers: headers,
        chunks: frames.iter().map(|s| s.as_bytes().to_vec()).collect(),
        send_error: None,
        stream_error: None,
    }
}

fn openai_text_tape(text: &str) -> TapeEntry {
    let f1 = format!(
        "data: {}\n\n",
        json!({
            "id": "chatcmpl-1",
            "choices": [{
                "index": 0,
                "delta": { "content": text },
                "finish_reason": "stop"
            }]
        })
    );
    sse_tape_entry(&[f1, "data: [DONE]\n\n".to_string()])
}

fn openai_tool_calls_tape(calls: &[(&str, &str, String)]) -> TapeEntry {
    let tc_json: Vec<Value> = calls
        .iter()
        .enumerate()
        .map(|(idx, (id, name, args))| {
            json!({
                "index": idx,
                "id": id,
                "type": "function",
                "function": { "name": name, "arguments": args }
            })
        })
        .collect();
    let f1 = format!(
        "data: {}\n\n",
        json!({
            "id": "chatcmpl-tools",
            "choices": [{
                "index": 0,
                "delta": { "tool_calls": tc_json },
                "finish_reason": "tool_calls"
            }]
        })
    );
    sse_tape_entry(&[f1, "data: [DONE]\n\n".to_string()])
}

fn slow_sleep_cmd() -> &'static str {
    if cfg!(windows) {
        // `ping -n 30 127.0.0.1` sleeps ~29s reliably in cmd.exe without TTY stdin.
        "ping -n 30 127.0.0.1 >nul"
    } else {
        "sleep 30"
    }
}

#[tokio::test]
async fn t1_tool_catalog_read_only_flags_and_config_toggles() {
    let ws = TempWorkspace::new("catalog");
    let plugin = ToolsPlugin::new();
    assert!(plugin
        .validate(json!({ "workspace_root": "/nonexistent/corin_missing_dir_xyz" }))
        .is_err());
    assert!(plugin.validate(json!({ "max_read_lines": 0 })).is_err());

    let svc = ToolsService::new(
        ToolsPluginConfig::default()
            .with_workspace_root(ws.path_str())
            .with_shell(true),
    )
    .expect("create tools service");
    let specs = svc.list();
    let names: Vec<&str> = specs.iter().map(|s| s.definition.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "apply_patch",
            "delete_file",
            "edit_file",
            "list_dir",
            "proc_kill",
            "proc_poll",
            "proc_start",
            "read_file",
            "read_image",
            "search_files",
            "shell",
            "write_file"
        ]
    );

    for spec in &specs {
        match spec.definition.name.as_str() {
            "list_dir" | "proc_poll" | "read_file" | "read_image" | "search_files" => {
                assert!(spec.read_only && spec.parallel_safe, "{spec:?}");
            }
            "apply_patch" | "delete_file" | "edit_file" | "proc_kill" | "proc_start" | "shell"
            | "write_file" => {
                assert!(!spec.read_only && !spec.parallel_safe, "{spec:?}");
            }
            other => panic!("unexpected tool `{other}`"),
        }
    }

    // Read-only mode: disable shell & write.
    let mut ro_cfg = ToolsPluginConfig::default().with_workspace_root(ws.path_str());
    ro_cfg.enable_shell = false;
    ro_cfg.enable_write = false;
    let ro_svc = ToolsService::new(ro_cfg).unwrap();
    let ro_names: Vec<String> = ro_svc
        .list()
        .into_iter()
        .map(|s| s.definition.name)
        .collect();
    assert_eq!(
        ro_names,
        vec!["list_dir", "read_file", "read_image", "search_files"]
    );

    let denied_edit = ro_svc
        .execute(
            exec_req(
                "edit_file",
                json!({ "path": "a.txt", "new_text": "x", "create_if_missing": true }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(denied_edit.is_error);
    let denied_write = ro_svc
        .execute(
            exec_req("write_file", json!({ "path": "b.txt", "content": "x" })),
            CancelToken::new(),
        )
        .await;
    assert!(denied_write.is_error);
    let denied_delete = ro_svc
        .execute(
            exec_req("delete_file", json!({ "path": "a.txt" })),
            CancelToken::new(),
        )
        .await;
    assert!(denied_delete.is_error);
    let denied_shell = ro_svc
        .execute(
            exec_req("shell", json!({ "command": "echo hi" })),
            CancelToken::new(),
        )
        .await;
    assert!(denied_shell.is_error);
}

#[tokio::test]
async fn t2_read_edit_search_and_sandbox_escape_rejection() {
    let ws = TempWorkspace::new("fs");
    std::fs::create_dir_all(ws.path().join("src")).unwrap();
    std::fs::create_dir_all(ws.path().join(".git")).unwrap();
    std::fs::write(
        ws.path().join("src/main.rs"),
        "fn main() {\n    let msg = \"hello\";\n    println!(\"{msg}\");\n}\n",
    )
    .unwrap();
    std::fs::write(ws.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(ws.path().join("bin.dat"), b"\x00\x01\x02binary").unwrap();

    let svc = ToolsService::new(
        ToolsPluginConfig::default()
            .with_workspace_root(ws.path_str())
            .with_shell(true),
    )
    .unwrap();

    // 1. read_file with offset/limit + binary/directory/escape errors.
    let r1 = svc
        .execute(
            exec_req(
                "read_file",
                json!({ "path": "src/main.rs", "offset": 2, "limit": 2 }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(!r1.is_error, "{}", text_of(&r1));
    let t1 = text_of(&r1);
    assert!(t1.contains("2:     let msg = \"hello\";"), "{t1}");
    assert!(t1.contains("3:     println!(\"{msg}\");"), "{t1}");
    assert!(t1.contains("offset=4"), "{t1}");

    let r_bin = svc
        .execute(
            exec_req("read_file", json!({ "path": "bin.dat" })),
            CancelToken::new(),
        )
        .await;
    assert!(r_bin.is_error && text_of(&r_bin).contains("binary"));

    let r_esc = svc
        .execute(
            exec_req("read_file", json!({ "path": "../../etc/passwd" })),
            CancelToken::new(),
        )
        .await;
    assert!(r_esc.is_error);

    // 2. edit_file: create new nested file, reject ambiguous replacement, then replace uniquely & all.
    let c1 = svc
        .execute(
            exec_req(
                "edit_file",
                json!({
                    "path": "notes/todo.txt",
                    "new_text": "alpha\nbeta\nalpha\n",
                    "create_if_missing": true
                }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(!c1.is_error, "{}", text_of(&c1));

    let ambig = svc
        .execute(
            exec_req(
                "edit_file",
                json!({ "path": "notes/todo.txt", "old_text": "alpha", "new_text": "gamma" }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(ambig.is_error && text_of(&ambig).contains("matched 2 locations"));

    let rep_all = svc
        .execute(
            exec_req(
                "edit_file",
                json!({
                    "path": "notes/todo.txt",
                    "old_text": "alpha",
                    "new_text": "gamma",
                    "replace_all": true
                }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(!rep_all.is_error, "{}", text_of(&rep_all));
    assert_eq!(
        std::fs::read_to_string(ws.path().join("notes/todo.txt")).unwrap(),
        "gamma\nbeta\ngamma\n"
    );

    let esc_write = svc
        .execute(
            exec_req(
                "edit_file",
                json!({
                    "path": "../../outside_evil.txt",
                    "new_text": "bad",
                    "create_if_missing": true
                }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(esc_write.is_error && text_of(&esc_write).contains("escapes workspace sandbox"));

    // 3. search_files: skips .git, respects glob & case-insensitivity.
    let list_rs = svc
        .execute(
            exec_req("search_files", json!({ "glob": "*.rs" })),
            CancelToken::new(),
        )
        .await;
    assert!(!list_rs.is_error);
    assert_eq!(text_of(&list_rs).trim(), "src/main.rs");

    let grep_ci = svc
        .execute(
            exec_req(
                "search_files",
                json!({ "query": "HELLO", "case_sensitive": false }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(!grep_ci.is_error);
    assert!(
        text_of(&grep_ci).contains("src/main.rs:2:"),
        "{}",
        text_of(&grep_ci)
    );
    assert!(!text_of(&grep_ci).contains(".git"));
}

#[tokio::test]
async fn t3_shell_execution_timeout_large_output_and_cancel_process_tree() {
    let ws = TempWorkspace::new("shell");
    let mut cfg = ToolsPluginConfig::default()
        .with_workspace_root(ws.path_str())
        .with_shell(true);
    cfg.max_shell_output_bytes = 2048;
    let svc = ToolsService::new(cfg).unwrap();

    // 1. Basic success + non-zero exit code.
    let ok = svc
        .execute(
            exec_req("shell", json!({ "command": "echo hello_corin_tools" })),
            CancelToken::new(),
        )
        .await;
    assert!(!ok.is_error, "{}", text_of(&ok));
    assert!(text_of(&ok).contains("exit_code: 0"));
    assert!(text_of(&ok).contains("hello_corin_tools"));

    let fail = svc
        .execute(
            exec_req("shell", json!({ "command": "exit 7" })),
            CancelToken::new(),
        )
        .await;
    assert!(fail.is_error);
    assert!(
        text_of(&fail).contains("exit_code: 7"),
        "{}",
        text_of(&fail)
    );

    // 2. Large output exceeding OS pipe buffer / max_shell_output_bytes (zero pipe deadlock!).
    let big_cmd = if cfg!(windows) {
        "for /L %i in (1,1,400) do @echo LINE_%i_0123456789abcdefghijklmnopqrstuvwxyz"
    } else {
        "i=1; while [ $i -le 400 ]; do echo LINE_${i}_0123456789abcdefghijklmnopqrstuvwxyz; i=$((i+1)); done"
    };
    let big = svc
        .execute(
            exec_req("shell", json!({ "command": big_cmd })),
            CancelToken::new(),
        )
        .await;
    assert!(!big.is_error, "{}", text_of(&big));
    assert_eq!(big.metadata.as_ref().unwrap()["truncated"], true);
    let big_txt = text_of(&big);
    assert!(big_txt.contains("LINE_1_"), "{big_txt}");
    assert!(big_txt.contains("bytes omitted"), "{big_txt}");
    assert!(big_txt.contains("LINE_400_"), "{big_txt}");

    // 3. Explicit kill_on_timeout kills sleeping process promptly.
    let t0 = Instant::now();
    let timed_out = svc
        .execute(
            exec_req(
                "shell",
                json!({ "command": slow_sleep_cmd(), "timeout_ms": 150, "kill_on_timeout": true }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(timed_out.is_error);
    assert!(
        text_of(&timed_out).contains("timed out"),
        "{}",
        text_of(&timed_out)
    );
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "timeout must kill process promptly (took {:?})",
        t0.elapsed()
    );

    // 4. Cooperative CancelToken kills sleeping process promptly.
    let cancel = CancelToken::new();
    let cancel_bg = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        cancel_bg.cancel();
    });
    let t1 = Instant::now();
    let cancelled = svc
        .execute(
            exec_req("shell", json!({ "command": slow_sleep_cmd() })),
            cancel,
        )
        .await;
    assert!(cancelled.is_error);
    assert!(
        text_of(&cancelled).contains("cancelled"),
        "{}",
        text_of(&cancelled)
    );
    assert!(
        t1.elapsed() < Duration::from_secs(5),
        "cancel must kill process promptly (took {:?})",
        t1.elapsed()
    );
}

#[tokio::test]
async fn t4_full_corin_app_provider_tools_engine_end_to_end_and_cancel() {
    let ws = TempWorkspace::new("full_app");
    std::fs::write(
        ws.path().join("README.md"),
        "# Corin Agent\nStatus: draft\n",
    )
    .unwrap();

    let replay = Arc::new(TapeReplayTransport::new(vec![
        // Run 1 Turn 1: parallel read + search, then serial edit + shell!
        openai_tool_calls_tape(&[
            (
                "c_read",
                "read_file",
                json!({ "path": "README.md" }).to_string(),
            ),
            (
                "c_search",
                "search_files",
                json!({ "query": "draft" }).to_string(),
            ),
            (
                "c_edit",
                "edit_file",
                json!({
                    "path": "README.md",
                    "old_text": "Status: draft",
                    "new_text": "Status: ready"
                })
                .to_string(),
            ),
            (
                "c_sh",
                "shell",
                json!({ "command": "echo e2e_shell_ok" }).to_string(),
            ),
        ]),
        // Run 1 Turn 2: final answer.
        openai_text_tape("updated README.md and verified shell"),
        // Run 2 Turn 1: long-running shell command that gets cancelled via engine.cancel().
        openai_tool_calls_tape(&[(
            "c_hang",
            "shell",
            json!({ "command": slow_sleep_cmd() }).to_string(),
        )]),
    ]));

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay)),
        json!({
            "providers": {
                "oai": { "api": "openai-completions", "base_url": "http://mock.local/v1" }
            },
            "models": { "m": { "id": "gpt-4o", "provider": "oai" } },
            "default_model": "m"
        }),
    )
    .await
    .unwrap();
    let tools_plugin = Arc::new(ToolsPlugin::new());
    app.plugin(
        Arc::clone(&tools_plugin) as Arc<dyn Plugin>,
        json!({ "workspace_root": ws.path_str(), "enable_shell": true }),
    )
    .await
    .unwrap();
    let engine_plugin = Arc::new(EnginePlugin::new());
    app.plugin(
        Arc::clone(&engine_plugin) as Arc<dyn Plugin>,
        json!({ "cancel_grace_ms": 1000, "approval_mode": "allow_all" }),
    )
    .await
    .unwrap();

    // Verify mounted control-plane handle and contract bus key.
    assert!(tools_plugin.service().is_some());
    assert_eq!(TOOLS_SERVICE_KEY, "tools@1");

    let engine = engine_plugin.service().unwrap();

    // Run 1: full multi-tool ReAct loop with real filesystem & shell side effects.
    let r1 = engine
        .run(RunRequest::user_text("coding-1", "update status"), None)
        .await
        .unwrap();
    assert_eq!(r1.status, RunStatus::Completed);
    assert_eq!(r1.turns, 2);
    assert_eq!(r1.tool_calls, 4);
    assert_eq!(
        std::fs::read_to_string(ws.path().join("README.md")).unwrap(),
        "# Corin Agent\nStatus: ready\n"
    );

    // Run 2: engine.cancel() propagates down to real OS shell subprocess and kills it cleanly!
    let mut st = engine
        .run_stream(RunRequest::user_text("coding-cancel", "run long cmd"), None)
        .await
        .unwrap();
    while let Some(env) = st.next().await {
        if matches!(
            env.event,
            AgentEvent::ToolCallStarted { ref name, .. } if name == "shell"
        ) {
            tokio::time::sleep(Duration::from_millis(80)).await;
            assert!(engine.cancel("coding-cancel").unwrap().cancelled);
            break;
        }
    }
    let t_cancel = Instant::now();
    let r2 = tokio::time::timeout(Duration::from_secs(5), st.result())
        .await
        .expect("cancelling real shell tool via engine.cancel must settle promptly")
        .unwrap();
    assert_eq!(r2.status, RunStatus::Cancelled);
    assert!(t_cancel.elapsed() < Duration::from_secs(4));

    let snap = engine.get_session("coding-cancel").await.unwrap();
    let has_unknown = snap.messages.iter().any(|m| match m {
        Message::ToolResult(tr) => tr.content.iter().any(|c| match c {
            UserContent::Text { text } => text.starts_with(TOOL_OUTCOME_UNKNOWN_PREFIX),
            _ => false,
        }),
        _ => false,
    });
    assert!(
        has_unknown,
        "cancelled in-flight shell must be marked TOOL_OUTCOME_UNKNOWN"
    );

    app.close().await;
}

#[tokio::test]
async fn t5_phase3_shell_env_isolation_quoting_and_job_object_grandchild_kill() {
    let ws = TempWorkspace::new("shell_hardening");
    let svc = ToolsService::new(
        ToolsPluginConfig::default()
            .with_workspace_root(ws.path_str())
            .with_shell(true),
    )
    .unwrap();

    // 1. Secret env vars in the parent process must NEVER leak into `shell` under default allowlist.
    let _secret_env =
        EnvVarGuard::set("CORIN_TEST_DEEPSEEK_API_KEY", "sk-super-secret-value-999").await;
    let env_cmd = if cfg!(windows) {
        "echo KEY=[%CORIN_TEST_DEEPSEEK_API_KEY%]"
    } else {
        "echo \"KEY=[$CORIN_TEST_DEEPSEEK_API_KEY]\""
    };
    let env_out = svc
        .execute(
            exec_req("shell", json!({ "command": env_cmd })),
            CancelToken::new(),
        )
        .await;
    assert!(!env_out.is_error, "{}", text_of(&env_out));
    let env_txt = text_of(&env_out);
    assert!(
        !env_txt.contains("sk-super-secret-value-999"),
        "parent API key leaked into shell child: {env_txt}"
    );
    drop(_secret_env);

    // 2. Quoted compound shell command with metacharacters executes cleanly (no MSVCRT quote bug).
    let quoted_cmd = r#"echo "alpha & beta" && echo "gamma | delta""#;
    let quoted = svc
        .execute(
            exec_req("shell", json!({ "command": quoted_cmd })),
            CancelToken::new(),
        )
        .await;
    assert!(!quoted.is_error, "{}", text_of(&quoted));
    let q_txt = text_of(&quoted);
    assert!(q_txt.contains("alpha & beta"), "{q_txt}");
    assert!(q_txt.contains("gamma | delta"), "{q_txt}");

    // 3. Detached background grandchild process is terminated by Job Object / process group on timeout.
    let marker = ws.path().join("grandchild_survived.txt");
    let detached_cmd = if cfg!(windows) {
        r#"start /b cmd /c "ping -n 2 127.0.0.1 >nul && echo ALIVE > grandchild_survived.txt" && ping -n 30 127.0.0.1 >nul"#
    } else {
        r#"(sleep 1 && echo ALIVE > grandchild_survived.txt) & sleep 30"#
    };
    let timed = svc
        .execute(
            exec_req(
                "shell",
                json!({ "command": detached_cmd, "timeout_ms": 250, "kill_on_timeout": true }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(timed.is_error && text_of(&timed).contains("timed out"));
    tokio::time::sleep(Duration::from_millis(1400)).await;
    assert!(
        !marker.exists(),
        "detached grandchild process survived timeout and wrote {}",
        marker.display()
    );
}

#[tokio::test]
async fn t6_phase3_fs_crlf_bom_read_before_edit_conflict_and_gitignore() {
    let ws = TempWorkspace::new("fs_hardening");
    let crlf_bom_path = ws.path().join("win_doc.txt");
    std::fs::write(
        &crlf_bom_path,
        "\u{feff}first line\r\nsecond line\r\nthird line\r\n",
    )
    .unwrap();

    let svc = ToolsService::new(
        ToolsPluginConfig::default()
            .with_workspace_root(ws.path_str())
            .with_shell(true),
    )
    .unwrap();

    // 1. Editing an unread pre-existing file is rejected when require_read_before_edit is true.
    let unread = svc
        .execute(
            exec_req(
                "edit_file",
                json!({
                    "path": "win_doc.txt",
                    "old_text": "first line\nsecond line",
                    "new_text": "FIRST\nSECOND"
                }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(
        unread.is_error && text_of(&unread).contains("has not been read yet"),
        "{}",
        text_of(&unread)
    );

    // 2. read_file strips BOM for display, reports CRLF | BOM, and records ReadLedger stamp.
    let read_out = svc
        .execute(
            exec_req("read_file", json!({ "path": "win_doc.txt" })),
            CancelToken::new(),
        )
        .await;
    assert!(!read_out.is_error, "{}", text_of(&read_out));
    let rt = text_of(&read_out);
    assert!(rt.contains("CRLF") && rt.contains("BOM"), "{rt}");
    assert!(rt.contains("1: first line"), "{rt}");

    // 3. Multi-line edit with LF old_text/new_text succeeds and preserves both UTF-8 BOM & CRLF.
    let edited = svc
        .execute(
            exec_req(
                "edit_file",
                json!({
                    "path": "win_doc.txt",
                    "old_text": "first line\nsecond line",
                    "new_text": "FIRST LINE\nSECOND LINE"
                }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(!edited.is_error, "{}", text_of(&edited));
    let on_disk = std::fs::read_to_string(&crlf_bom_path).unwrap();
    assert_eq!(
        on_disk,
        "\u{feff}FIRST LINE\r\nSECOND LINE\r\nthird line\r\n"
    );

    // 4. External modification (even identical byte length) triggers conflict rejection until re-read.
    std::fs::write(
        &crlf_bom_path,
        "\u{feff}EXACT_SAME\r\nSECOND LINE\r\nthird line\r\n",
    )
    .unwrap();
    let stale = svc
        .execute(
            exec_req(
                "edit_file",
                json!({
                    "path": "win_doc.txt",
                    "old_text": "third line",
                    "new_text": "THIRD LINE"
                }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(
        stale.is_error && text_of(&stale).contains("modified externally"),
        "{}",
        text_of(&stale)
    );

    // Re-reading refreshes the ledger and allows the subsequent edit.
    let reread = svc
        .execute(
            exec_req("read_file", json!({ "path": "win_doc.txt" })),
            CancelToken::new(),
        )
        .await;
    assert!(!reread.is_error);
    let edit_after_reread = svc
        .execute(
            exec_req(
                "edit_file",
                json!({
                    "path": "win_doc.txt",
                    "old_text": "third line",
                    "new_text": "THIRD LINE"
                }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(
        !edit_after_reread.is_error,
        "{}",
        text_of(&edit_after_reread)
    );

    // 5. search_files honors nested .gitignore rules including directory rules and `!` negation.
    std::fs::create_dir_all(ws.path().join("ignored_dir")).unwrap();
    std::fs::create_dir_all(ws.path().join("sub")).unwrap();
    std::fs::write(
        ws.path().join(".gitignore"),
        "*.log\n!keep.log\nignored_dir/\n",
    )
    .unwrap();
    std::fs::write(ws.path().join("sub/.gitignore"), "secret.txt\n").unwrap();
    std::fs::write(ws.path().join("debug.log"), "needle\n").unwrap();
    std::fs::write(ws.path().join("keep.log"), "needle\n").unwrap();
    std::fs::write(ws.path().join("ignored_dir/hidden.txt"), "needle\n").unwrap();
    std::fs::write(ws.path().join("sub/secret.txt"), "needle\n").unwrap();
    std::fs::write(ws.path().join("sub/public.txt"), "needle\n").unwrap();

    let found = svc
        .execute(
            exec_req("search_files", json!({ "query": "needle" })),
            CancelToken::new(),
        )
        .await;
    assert!(!found.is_error, "{}", text_of(&found));
    let ft = text_of(&found);
    assert!(ft.contains("keep.log:1:"), "{ft}");
    assert!(ft.contains("sub/public.txt:1:"), "{ft}");
    assert!(!ft.contains("debug.log"), "{ft}");
    assert!(!ft.contains("ignored_dir"), "{ft}");
    assert!(!ft.contains("secret.txt"), "{ft}");
}

#[tokio::test]
async fn t7_phase4_config_schema_and_volatile_hot_update() {
    let ws = TempWorkspace::new("volatile");
    std::fs::write(ws.path().join("lines.txt"), "l1\nl2\nl3\nl4\nl5\n").unwrap();

    let plugin = Arc::new(ToolsPlugin::new());
    let schema: Value =
        serde_json::from_str(&plugin.config_schema().expect("tools config_schema")).unwrap();
    assert_eq!(schema["type"], "object");
    corin::core::validate_volatile_paths(&plugin.volatile_paths())
        .expect("tools volatile paths must be valid and non-nested");

    let app = App::new();
    let fiber = app
        .plugin(
            Arc::clone(&plugin) as Arc<dyn Plugin>,
            json!({ "workspace_root": ws.path_str() }),
        )
        .await
        .unwrap();
    let svc = plugin.service().unwrap();
    assert_eq!(svc.config().max_read_lines, 500);

    // Invalid volatile value rejected atomically.
    assert!(plugin
        .apply_volatile(&fiber.ctx(), &[("max_read_lines".to_string(), json!(0))])
        .is_err());
    assert_eq!(svc.config().max_read_lines, 500);

    // Valid volatile update takes effect live without remounting.
    plugin
        .apply_volatile(
            &fiber.ctx(),
            &[
                ("max_read_lines".to_string(), json!(2)),
                ("require_read_before_edit".to_string(), json!(false)),
            ],
        )
        .unwrap();
    assert_eq!(svc.config().max_read_lines, 2);
    assert!(!svc.config().require_read_before_edit);

    let out = svc
        .execute(
            exec_req("read_file", json!({ "path": "lines.txt", "limit": 10 })),
            CancelToken::new(),
        )
        .await;
    assert!(!out.is_error);
    let txt = text_of(&out);
    assert!(txt.contains("lines 1-2 of 5"), "{txt}");

    app.close().await;
}

#[tokio::test]
async fn t8_edit_file_atomic_multi_hunk_and_overwrite() {
    let ws = TempWorkspace::new("multi_hunk");
    let file_path = ws.path().join("sample.txt");
    let initial = "\u{feff}alpha = 1\r\nbeta = 2\r\ngamma = 3\r\n";
    std::fs::write(&file_path, initial).unwrap();

    let svc = ToolsService::new(ToolsPluginConfig::default().with_workspace_root(ws.path_str()))
        .expect("create tools service");

    // Must read before editing or overwriting.
    let read_out = svc
        .execute(
            exec_req("read_file", json!({ "path": "sample.txt" })),
            CancelToken::new(),
        )
        .await;
    assert!(!read_out.is_error);

    // Atomic multi-hunk rollback when hunk 2 fails: file must remain byte-for-byte unchanged.
    let rollback_out = svc
        .execute(
            exec_req(
                "edit_file",
                json!({
                    "path": "sample.txt",
                    "edits": [
                        { "old_text": "alpha = 1", "new_text": "alpha = 10" },
                        { "old_text": "nonexistent = 99", "new_text": "nope = 0" }
                    ]
                }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(rollback_out.is_error);
    assert!(text_of(&rollback_out).contains("[hunk 2/2 failed; no changes written"));
    assert_eq!(std::fs::read_to_string(&file_path).unwrap(), initial);

    // Atomic 3-hunk edit preserves BOM + CRLF and updates ReadLedger so subsequent edit succeeds.
    let ok_multi = svc
        .execute(
            exec_req(
                "edit_file",
                json!({
                    "path": "sample.txt",
                    "edits": [
                        { "old_text": "alpha = 1", "new_text": "alpha = 10" },
                        { "old_text": "beta = 2", "new_text": "beta = 20" },
                        { "old_text": "gamma = 3", "new_text": "gamma = 30" }
                    ]
                }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(!ok_multi.is_error, "{}", text_of(&ok_multi));
    assert!(text_of(&ok_multi).contains("applied 3 hunk(s)"));
    assert_eq!(
        std::fs::read_to_string(&file_path).unwrap(),
        "\u{feff}alpha = 10\r\nbeta = 20\r\ngamma = 30\r\n"
    );

    // Overwrite mode replaces entire body while preserving BOM + CRLF.
    let ok_overwrite = svc
        .execute(
            exec_req(
                "edit_file",
                json!({
                    "path": "sample.txt",
                    "overwrite": true,
                    "new_text": "fresh = 1\nsecond = 2\n"
                }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(!ok_overwrite.is_error, "{}", text_of(&ok_overwrite));
    assert!(text_of(&ok_overwrite).contains("[overwrote: sample.txt"));
    assert_eq!(
        std::fs::read_to_string(&file_path).unwrap(),
        "\u{feff}fresh = 1\r\nsecond = 2\r\n"
    );

    // Overwrite alone on missing file is rejected unless create_if_missing: true.
    let missing_overwrite = svc
        .execute(
            exec_req(
                "edit_file",
                json!({
                    "path": "missing.txt",
                    "overwrite": true,
                    "new_text": "hello\n"
                }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(missing_overwrite.is_error);
}

#[path = "tools_e2e/search.rs"]
mod search;

#[tokio::test]
async fn t10_read_file_outline_and_shell_max_timeout() {
    let ws = TempWorkspace::new("outline_and_timeout");
    std::fs::write(
        ws.path().join("sample.py"),
        "\"\"\"\ndef fake_in_docstring():\n    pass\n\"\"\"\n\nclass Engine:\n    def start(self):\n        pass\n\n    async def run(self):\n        pass\n\ndef helper():\n    return 1\n",
    )
    .unwrap();
    std::fs::write(
        ws.path().join("lib.rs"),
        "pub mod inner {\n    pub struct Config;\n}\npub(crate) async fn execute() {}\nimpl Default for inner::Config {\n    fn default() -> Self { Self }\n}\n",
    )
    .unwrap();

    let svc = ToolsService::new(ToolsPluginConfig {
        workspace_root: Some(ws.path_str()),
        enable_shell: true,
        default_shell_timeout_ms: 150,
        max_shell_timeout_ms: 2_500,
        ..ToolsPluginConfig::default()
    })
    .expect("create tools service");

    // 1. Python outline finds class/def/async def and skips docstring fake def.
    let py_outline = svc
        .execute(
            exec_req("read_file", json!({ "path": "sample.py", "outline": true })),
            CancelToken::new(),
        )
        .await;
    assert!(!py_outline.is_error, "{}", text_of(&py_outline));
    let py_txt = text_of(&py_outline);
    assert!(py_txt.contains("6: class Engine:"), "{py_txt}");
    assert!(py_txt.contains("7:     def start(self):"), "{py_txt}");
    assert!(py_txt.contains("10:     async def run(self):"), "{py_txt}");
    assert!(py_txt.contains("13: def helper():"), "{py_txt}");
    assert!(!py_txt.contains("fake_in_docstring"), "{py_txt}");

    // 2. Outline-only read must NOT satisfy require_read_before_edit.
    let edit_before_full_read = svc
        .execute(
            exec_req(
                "edit_file",
                json!({
                    "path": "sample.py",
                    "old_text": "return 1",
                    "new_text": "return 2"
                }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(edit_before_full_read.is_error);
    assert!(text_of(&edit_before_full_read).contains("has not been read yet"));

    // 3. Outline supports offset/limit pagination and Rust symbols.
    let py_page = svc
        .execute(
            exec_req(
                "read_file",
                json!({ "path": "sample.py", "outline": true, "offset": 7, "limit": 2 }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(!py_page.is_error);
    let page_txt = text_of(&py_page);
    assert!(
        page_txt.contains("2 of 4 symbol(s) from line 7"),
        "{page_txt}"
    );
    assert!(
        page_txt.contains("offset=13 with outline=true"),
        "{page_txt}"
    );

    let rs_outline = svc
        .execute(
            exec_req("read_file", json!({ "path": "lib.rs", "outline": true })),
            CancelToken::new(),
        )
        .await;
    assert!(!rs_outline.is_error, "{}", text_of(&rs_outline));
    let rs_txt = text_of(&rs_outline);
    assert!(rs_txt.contains("1: pub mod inner"), "{rs_txt}");
    assert!(rs_txt.contains("2:     pub struct Config;"), "{rs_txt}");
    assert!(
        rs_txt.contains("4: pub(crate) async fn execute()"),
        "{rs_txt}"
    );
    assert!(
        rs_txt.contains("5: impl Default for inner::Config"),
        "{rs_txt}"
    );

    // 4. shell honors arg timeout_ms > default_shell_timeout_ms up to max_shell_timeout_ms.
    #[cfg(windows)]
    let sleep_cmd = "ping -n 2 127.0.0.1 >nul";
    #[cfg(unix)]
    let sleep_cmd = "sleep 0.35";

    let extended_out = svc
        .execute(
            exec_req(
                "shell",
                json!({ "command": sleep_cmd, "timeout_ms": 2_000 }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(!extended_out.is_error, "{}", text_of(&extended_out));
}

#[tokio::test]
async fn t_write_file_create_read_ledger_and_conflict_guards() {
    let ws = TempWorkspace::new("write_file");
    let svc = ToolsService::new(ToolsPluginConfig::default().with_workspace_root(ws.path_str()))
        .expect("create tools service");

    // 1. Creating a nested file auto-creates parent directories and records it in ReadLedger.
    let created = svc
        .execute(
            exec_req(
                "write_file",
                json!({
                    "path": "nested/mod.py",
                    "content": "def greet():\n    return 'hi'\n"
                }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(!created.is_error, "{}", text_of(&created));
    assert!(text_of(&created).contains("[created: nested/mod.py"));

    // Immediate edit_file succeeds without a separate read_file because write_file updated ReadLedger.
    let edited = svc
        .execute(
            exec_req(
                "edit_file",
                json!({
                    "path": "nested/mod.py",
                    "old_text": "'hi'",
                    "new_text": "'hello'"
                }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(!edited.is_error, "{}", text_of(&edited));
    assert_eq!(
        std::fs::read_to_string(ws.path().join("nested/mod.py")).unwrap(),
        "def greet():\n    return 'hello'\n"
    );

    // 2. Overwriting an unread existing file fails closed when require_read_before_edit is true.
    std::fs::write(ws.path().join("existing.txt"), "\u{feff}line1\r\nline2\r\n").unwrap();
    let unread_overwrite = svc
        .execute(
            exec_req(
                "write_file",
                json!({ "path": "existing.txt", "content": "replaced\n" }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(unread_overwrite.is_error);
    assert!(
        text_of(&unread_overwrite).contains("has not been read yet"),
        "{}",
        text_of(&unread_overwrite)
    );

    // 3. Reading existing BOM+CRLF file then calling write_file succeeds and preserves BOM+CRLF.
    let read_existing = svc
        .execute(
            exec_req("read_file", json!({ "path": "existing.txt" })),
            CancelToken::new(),
        )
        .await;
    assert!(!read_existing.is_error, "{}", text_of(&read_existing));

    let valid_overwrite = svc
        .execute(
            exec_req(
                "write_file",
                json!({ "path": "existing.txt", "content": "replaced\nsecond\n" }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(!valid_overwrite.is_error, "{}", text_of(&valid_overwrite));
    assert!(text_of(&valid_overwrite).contains("[overwrote: existing.txt"));
    let raw_bytes = std::fs::read(ws.path().join("existing.txt")).unwrap();
    assert!(raw_bytes.starts_with(&[0xEF, 0xBB, 0xBF]));
    assert_eq!(
        String::from_utf8(raw_bytes).unwrap(),
        "\u{feff}replaced\r\nsecond\r\n"
    );

    // 4. External modification after read_file triggers content conflict on write_file.
    std::fs::write(
        ws.path().join("existing.txt"),
        "\u{feff}external\r\nchange\r\n",
    )
    .unwrap();
    let conflict = svc
        .execute(
            exec_req(
                "write_file",
                json!({ "path": "existing.txt", "content": "stale overwrite\n" }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(conflict.is_error);
    assert!(
        text_of(&conflict).contains("content conflict"),
        "{}",
        text_of(&conflict)
    );
}

#[tokio::test]
async fn t11_search_regex_glob_list_dir_and_delete_file() {
    let ws = TempWorkspace::new("e_opt_3");
    std::fs::create_dir_all(ws.path().join("src/nested")).unwrap();
    std::fs::create_dir_all(ws.path().join(".hidden_dir")).unwrap();
    std::fs::write(
        ws.path().join("src/main.rs"),
        "fn alpha_1() {}\nfn beta_2() {}\nfn gamma_3() {}\n",
    )
    .unwrap();
    std::fs::write(
        ws.path().join("src/nested/Cargo.toml"),
        "name = \"alpha_pkg\"\n",
    )
    .unwrap();
    std::fs::write(ws.path().join(".hidden_dir/secret.txt"), "secret\n").unwrap();
    std::fs::write(ws.path().join("temp.txt"), "delete me\n").unwrap();

    let svc =
        ToolsService::new(ToolsPluginConfig::default().with_workspace_root(ws.path_str())).unwrap();

    // 1. search_files with regex: true and glob: "src/**/*.{rs,toml}" + max_results early-stop.
    let re_hit = svc
        .execute(
            exec_req(
                "search_files",
                json!({
                    "query": "^fn (alpha|beta)_[0-9]+",
                    "regex": true,
                    "glob": "src/**/*.{rs,toml}",
                    "max_results": 1
                }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(!re_hit.is_error, "{}", text_of(&re_hit));
    let re_txt = text_of(&re_hit);
    assert!(re_txt.contains("src/main.rs:1: fn alpha_1()"), "{re_txt}");
    assert!(re_txt.contains("[truncated at max_results=1]"), "{re_txt}");

    let bad_re = svc
        .execute(
            exec_req(
                "search_files",
                json!({ "query": "(unclosed", "regex": true }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(bad_re.is_error, "{}", text_of(&bad_re));
    assert!(text_of(&bad_re).contains("invalid regex"));

    // 2. list_dir hides dotfiles by default and respects max_depth.
    let list_out = svc
        .execute(
            exec_req("list_dir", json!({ "max_depth": 2 })),
            CancelToken::new(),
        )
        .await;
    assert!(!list_out.is_error, "{}", text_of(&list_out));
    let list_txt = text_of(&list_out);
    assert!(list_txt.contains("src/"), "{list_txt}");
    assert!(list_txt.contains("  main.rs ("), "{list_txt}");
    assert!(!list_txt.contains(".hidden_dir"), "{list_txt}");

    // 3. delete_file deletes regular file, rejects directory & workspace escape.
    let del_dir = svc
        .execute(
            exec_req("delete_file", json!({ "path": "src" })),
            CancelToken::new(),
        )
        .await;
    assert!(del_dir.is_error, "{}", text_of(&del_dir));

    let del_escape = svc
        .execute(
            exec_req("delete_file", json!({ "path": "../outside.txt" })),
            CancelToken::new(),
        )
        .await;
    assert!(del_escape.is_error, "{}", text_of(&del_escape));

    let del_ok = svc
        .execute(
            exec_req("delete_file", json!({ "path": "temp.txt" })),
            CancelToken::new(),
        )
        .await;
    assert!(!del_ok.is_error, "{}", text_of(&del_ok));
    assert!(!ws.path().join("temp.txt").exists());
}

#[tokio::test]
async fn step1_session_ledger_streaming_read_ancestor_gitignore_diff_and_shell_env() {
    let ws = TempWorkspace::new("step1_tools_hardening");
    std::fs::write(ws.path().join(".gitignore"), "*.ignored\n").unwrap();
    std::fs::create_dir_all(ws.path().join("sub")).unwrap();
    std::fs::write(ws.path().join("sub/keep.txt"), "hello\nworld\n").unwrap();
    std::fs::write(ws.path().join("sub/skip.ignored"), "secret\n").unwrap();
    // Create an oversized file (> max_file_bytes = 2048) for streaming read_file verification.
    let big_log: String = (1..=150)
        .map(|i| format!("log-entry-{i:04}: payload-xxxxxxxxxxxxxxxxxxxxxxxx\n"))
        .collect();
    assert!(big_log.len() > 2048);
    std::fs::write(ws.path().join("big.log"), &big_log).unwrap();

    let cfg = ToolsPluginConfig {
        workspace_root: Some(ws.path().to_string_lossy().into_owned()),
        enable_shell: true,
        enable_write: true,
        max_file_bytes: 2048,
        ..Default::default()
    };
    let svc = ToolsService::new(cfg).unwrap();

    // 1. Per-session ReadLedger isolation: Session A reads `sub/keep.txt`, Session B cannot edit it.
    let mut read_a = exec_req("read_file", json!({ "path": "sub/keep.txt" }));
    read_a.session_id = Some("sess-A".to_string());
    let read_a_out = svc.execute(read_a, CancelToken::new()).await;
    assert!(!read_a_out.is_error, "{}", text_of(&read_a_out));
    assert_eq!(
        read_a_out
            .metadata
            .as_ref()
            .and_then(|m| m["total_lines"].as_u64()),
        Some(2)
    );

    let mut edit_b = exec_req(
        "edit_file",
        json!({ "path": "sub/keep.txt", "old_text": "hello", "new_text": "hi" }),
    );
    edit_b.session_id = Some("sess-B".to_string());
    let edit_b_out = svc.execute(edit_b, CancelToken::new()).await;
    assert!(
        edit_b_out.is_error && text_of(&edit_b_out).contains("read_file"),
        "Session B must not inherit Session A's ReadLedger: {}",
        text_of(&edit_b_out)
    );

    // Session A edits cleanly and receives compact diff + structured metadata.
    let mut edit_a = exec_req(
        "edit_file",
        json!({ "path": "sub/keep.txt", "old_text": "hello", "new_text": "hi" }),
    );
    edit_a.session_id = Some("sess-A".to_string());
    let edit_a_out = svc.execute(edit_a, CancelToken::new()).await;
    assert!(!edit_a_out.is_error, "{}", text_of(&edit_a_out));
    let edit_txt = text_of(&edit_a_out);
    assert!(edit_txt.contains("```diff"), "{edit_txt}");
    assert!(edit_txt.contains("-hello"), "{edit_txt}");
    assert!(edit_txt.contains("+hi"), "{edit_txt}");
    assert_eq!(
        edit_a_out
            .metadata
            .as_ref()
            .and_then(|m| m["hunks_applied"].as_u64()),
        Some(1)
    );

    // 2. Streaming read_file reads a window from an oversized file (> max_file_bytes).
    let stream_read = svc
        .execute(
            exec_req(
                "read_file",
                json!({ "path": "big.log", "offset": 100, "limit": 3 }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(!stream_read.is_error, "{}", text_of(&stream_read));
    let stream_txt = text_of(&stream_read);
    assert!(stream_txt.contains("100: log-entry-0100:"), "{stream_txt}");
    assert!(stream_txt.contains("102: log-entry-0102:"), "{stream_txt}");
    assert_eq!(
        stream_read
            .metadata
            .as_ref()
            .and_then(|m| m["streamed"].as_bool()),
        Some(true)
    );

    // 3. list_dir on subdirectory honors ancestor root `.gitignore`.
    let list_sub = svc
        .execute(
            exec_req("list_dir", json!({ "path": "sub" })),
            CancelToken::new(),
        )
        .await;
    assert!(!list_sub.is_error, "{}", text_of(&list_sub));
    let list_txt = text_of(&list_sub);
    assert!(list_txt.contains("keep.txt"), "{list_txt}");
    assert!(!list_txt.contains("skip.ignored"), "{list_txt}");
    assert_eq!(
        list_sub
            .metadata
            .as_ref()
            .and_then(|m| m["entries_returned"].as_u64()),
        Some(1)
    );

    // 4. shell controlled per-call env + protected env rejection + structured metadata.
    let bad_env = svc
        .execute(
            exec_req(
                "shell",
                json!({ "command": "echo hi", "env": { "PATH": "/evil" } }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(bad_env.is_error, "{}", text_of(&bad_env));
    assert!(
        text_of(&bad_env).contains("protected"),
        "{}",
        text_of(&bad_env)
    );

    // Unallowlisted custom var is rejected by default positive allowlist.
    let unallowlisted = svc
        .execute(
            exec_req(
                "shell",
                json!({ "command": "echo hi", "env": { "ELFIN_STEP1_TEST": "ok_value_42" } }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(unallowlisted.is_error, "{}", text_of(&unallowlisted));

    let env_cmd = if cfg!(windows) {
        "echo %RUST_LOG%"
    } else {
        "echo $RUST_LOG"
    };
    let ok_env = svc
        .execute(
            exec_req(
                "shell",
                json!({ "command": env_cmd, "env": { "RUST_LOG": "ok_value_42" } }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(!ok_env.is_error, "{}", text_of(&ok_env));
    assert!(
        text_of(&ok_env).contains("ok_value_42"),
        "{}",
        text_of(&ok_env)
    );
    let meta = ok_env.metadata.as_ref().expect("shell metadata");
    assert_eq!(meta["exit_code"].as_i64(), Some(0));
    assert_eq!(meta["timed_out"].as_bool(), Some(false));
    assert!(meta["duration_ms"].as_u64().is_some());
    assert!(meta["shell_program"].as_str().is_some());

    // 5. Toolchain hijack env vars (e.g. RUSTC_WRAPPER) are blocked.
    let hijack_env = svc
        .execute(
            exec_req(
                "shell",
                json!({ "command": "echo hi", "env": { "RUSTC_WRAPPER": "evil" } }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(hijack_env.is_error, "{}", text_of(&hijack_env));

    // 6. Streaming read_file handles an oversized single-line file in O(1) memory & honors cancel.
    let huge_one_liner = format!("START_{}_END", "A".repeat(4096));
    std::fs::write(ws.path().join("oneline.json"), &huge_one_liner).unwrap();
    let one_line_read = svc
        .execute(
            exec_req(
                "read_file",
                json!({ "path": "oneline.json", "offset": 1, "limit": 5 }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(!one_line_read.is_error, "{}", text_of(&one_line_read));
    assert!(text_of(&one_line_read).contains("1: START_"));
    assert_eq!(
        one_line_read
            .metadata
            .as_ref()
            .and_then(|m| m["streamed"].as_bool()),
        Some(true)
    );
    let pre_cancelled = svc
        .execute_checked(
            exec_req("read_file", json!({ "path": "oneline.json" })),
            CancelToken::already_cancelled(),
        )
        .await;
    assert!(matches!(
        pre_cancelled,
        elfin_tools::ToolExecOutcome::Cancelled { .. }
    ));

    // 7. shell_spec dynamically reflects configured shell_program (pwsh).
    let pwsh_svc = ToolsService::new(ToolsPluginConfig {
        workspace_root: Some(ws.path().to_string_lossy().into_owned()),
        enable_shell: true,
        shell_program: Some("pwsh".to_string()),
        ..Default::default()
    })
    .unwrap();
    let shell_tool = pwsh_svc
        .list()
        .into_iter()
        .find(|t| t.definition.name == "shell")
        .expect("shell tool");
    assert!(
        shell_tool.definition.description.contains("PowerShell"),
        "{}",
        shell_tool.definition.description
    );
}

#[tokio::test]
async fn step2a_apply_patch_atomic_multi_file_and_rollback() {
    let ws = TempWorkspace::new("step2a_apply_patch");
    std::fs::write(
        ws.path().join("keep.txt"),
        "\u{feff}alpha\r\nbeta\r\ngamma\r\n",
    )
    .unwrap();
    std::fs::write(ws.path().join("remove_me.txt"), "obsolete\n").unwrap();

    let svc = ToolsService::new(ToolsPluginConfig::default().with_workspace_root(ws.path_str()))
        .expect("create tools service");

    // 1. Atomic rollback: first op adds a new file, second op fails ReadLedger -> ZERO files touched.
    let unread_patch = "\
*** Begin Patch
*** Add File: created_should_not_exist.txt
+hello
*** Update File: keep.txt
@@
 alpha
-beta
+BETA
 gamma
*** End Patch";
    let failed = svc
        .execute(
            exec_req("apply_patch", json!({ "patch": unread_patch })),
            CancelToken::new(),
        )
        .await;
    assert!(failed.is_error, "{}", text_of(&failed));
    assert!(text_of(&failed).contains("has not been read yet"));
    assert!(
        !ws.path().join("created_should_not_exist.txt").exists(),
        "atomic validation must not create partial files on failure"
    );

    // 2. Read existing files into session ReadLedger, then test bad hunk rollback.
    for path in ["keep.txt", "remove_me.txt"] {
        let r = svc
            .execute(
                exec_req("read_file", json!({ "path": path })),
                CancelToken::new(),
            )
            .await;
        assert!(!r.is_error, "{}", text_of(&r));
    }

    let bad_hunk_patch = "\
*** Begin Patch
*** Add File: created_should_not_exist.txt
+hello
*** Update File: keep.txt
@@
-nonexistent_line
+replacement
*** End Patch";
    let bad_hunk = svc
        .execute(
            exec_req("apply_patch", json!({ "patch": bad_hunk_patch })),
            CancelToken::new(),
        )
        .await;
    assert!(bad_hunk.is_error, "{}", text_of(&bad_hunk));
    assert!(!ws.path().join("created_should_not_exist.txt").exists());

    // 3. Valid multi-file atomic patch: Add + Update (BOM+CRLF preserved) + Delete.
    let good_patch = "\
*** Begin Patch
*** Add File: nested/added.rs
+pub fn answer() -> u32 {
+    42
+}
*** Update File: keep.txt
@@
 alpha
-beta
+BETA
 gamma
*** Delete File: remove_me.txt
*** End Patch";
    let applied = svc
        .execute(
            exec_req("apply_patch", json!({ "patch": good_patch })),
            CancelToken::new(),
        )
        .await;
    assert!(!applied.is_error, "{}", text_of(&applied));
    assert_eq!(
        std::fs::read_to_string(ws.path().join("nested/added.rs")).unwrap(),
        "pub fn answer() -> u32 {\n    42\n}\n"
    );
    assert_eq!(
        std::fs::read_to_string(ws.path().join("keep.txt")).unwrap(),
        "\u{feff}alpha\r\nBETA\r\ngamma\r\n"
    );
    assert!(!ws.path().join("remove_me.txt").exists());

    let meta = applied.metadata.as_ref().expect("apply_patch metadata");
    assert_eq!(meta["files_added"].as_u64(), Some(1));
    assert_eq!(meta["files_updated"].as_u64(), Some(1));
    assert_eq!(meta["files_deleted"].as_u64(), Some(1));
    assert_eq!(meta["total_hunks"].as_u64(), Some(1));
    assert_eq!(meta["affected_paths"].as_array().map(|a| a.len()), Some(3));

    // 4. apply_patch spec honestly declares destructive=true.
    let patch_spec = svc
        .list()
        .into_iter()
        .find(|s| s.definition.name == "apply_patch")
        .expect("apply_patch spec");
    assert!(patch_spec.annotations.destructive);
}

#[tokio::test]
async fn step2a_bg_process_start_poll_kill_session_isolation_and_close_reap() {
    let ws = TempWorkspace::new("step2a_bg_proc");
    let app = App::new();
    let plugin = Arc::new(ToolsPlugin::new());
    app.plugin(
        plugin,
        json!({
            "workspace_root": ws.path_str(),
            "enable_shell": true
        }),
    )
    .await
    .expect("mount ToolsPlugin");

    let client = ToolsContractClient::new(&app.root);
    #[cfg(windows)]
    let bg_cmd = "echo BG_READY_LINE & ping -n 30 127.0.0.1 >nul";
    #[cfg(unix)]
    let bg_cmd = "echo BG_READY_LINE; sleep 30";

    // 1. Start background process in session A.
    let mut start_req = exec_req("proc_start", json!({ "command": bg_cmd }));
    start_req.session_id = Some("sess-a".to_string());
    let started = client.execute(start_req).await.expect("proc_start rpc");
    assert!(!started.is_error, "{}", text_of(&started));
    let proc_id = started
        .metadata
        .as_ref()
        .and_then(|m| m["proc_id"].as_str())
        .expect("proc_id in metadata")
        .to_string();

    // 2. Poll from session A with wait_ms -> receives incremental stdout and sees running=true.
    let mut poll_req = exec_req("proc_poll", json!({ "proc_id": proc_id, "wait_ms": 3_000 }));
    poll_req.session_id = Some("sess-a".to_string());
    let polled = client.execute(poll_req).await.expect("proc_poll rpc");
    assert!(!polled.is_error, "{}", text_of(&polled));
    assert!(
        text_of(&polled).contains("BG_READY_LINE"),
        "{}",
        text_of(&polled)
    );
    assert_eq!(
        polled
            .metadata
            .as_ref()
            .and_then(|m| m["running"].as_bool()),
        Some(true)
    );

    // Second immediate poll returns no duplicate output.
    let mut poll2_req = exec_req("proc_poll", json!({ "proc_id": proc_id, "wait_ms": 0 }));
    poll2_req.session_id = Some("sess-a".to_string());
    let polled2 = client.execute(poll2_req).await.expect("proc_poll 2 rpc");
    assert!(!polled2.is_error, "{}", text_of(&polled2));
    assert!(text_of(&polled2).contains("(no new output)"));

    // 3. Cross-session isolation: session B cannot poll or kill session A's process.
    let mut cross_poll = exec_req("proc_poll", json!({ "proc_id": proc_id }));
    cross_poll.session_id = Some("sess-b".to_string());
    let cross_res = client
        .execute(cross_poll)
        .await
        .expect("cross-session poll rpc");
    assert!(cross_res.is_error);
    assert!(text_of(&cross_res).contains("not found"));

    // 4. Kill from session A terminates and reaps the process.
    let mut kill_req = exec_req("proc_kill", json!({ "proc_id": proc_id }));
    kill_req.session_id = Some("sess-a".to_string());
    let killed = client.execute(kill_req).await.expect("proc_kill rpc");
    assert!(!killed.is_error, "{}", text_of(&killed));
    assert_eq!(
        killed.metadata.as_ref().and_then(|m| m["killed"].as_bool()),
        Some(true)
    );

    // Releasing a logical ID retires all its instances and leaves unrelated sessions alone.
    let scope = elfin_ir::ToolExecutionScope {
        instance: Some(42),
        ..Default::default()
    };
    let mut req = exec_req("proc_start", json!({ "command": bg_cmd }));
    req.session_id = Some("scoped".into());
    req.scope = Some(scope.clone());
    let running = client.execute(req).await.unwrap();
    let id = running.metadata.as_ref().unwrap()["proc_id"]
        .as_str()
        .unwrap();
    let mut poll = exec_req("proc_poll", json!({"proc_id":id, "wait_ms":0}));
    poll.session_id = Some("scoped".into());
    poll.scope = Some(scope);
    client.release_session("other".into()).await.unwrap();
    assert!(!client.execute(poll.clone()).await.unwrap().is_error);
    client.release_session("scoped".into()).await.unwrap();
    client.release_session("scoped".into()).await.unwrap();
    assert!(text_of(&client.execute(poll).await.unwrap()).contains("not found"));

    // App::close also reaps the remaining process without hanging.
    let mut start2_req = exec_req("proc_start", json!({ "command": bg_cmd }));
    start2_req.session_id = Some("sess-a".to_string());
    let started2 = client.execute(start2_req).await.expect("proc_start 2 rpc");
    assert!(!started2.is_error, "{}", text_of(&started2));

    tokio::time::timeout(Duration::from_secs(5), app.close())
        .await
        .expect("App::close must reap background processes without hanging");
}

#[tokio::test]
async fn extra_read_roots_allow_readonly_inspection_and_block_all_mutations() {
    let ws = TempWorkspace::new("extra_read_primary");
    let ref_repo = TempWorkspace::new("extra_read_ref_repo");
    let forbidden_dir = TempWorkspace::new("extra_read_forbidden");

    std::fs::write(ws.path().join("local.rs"), "fn local() {}\n").unwrap();
    std::fs::create_dir_all(ref_repo.path().join("src")).unwrap();
    std::fs::write(ref_repo.path().join(".gitignore"), "ignored.log\n").unwrap();
    std::fs::write(
        ref_repo.path().join("src/ref_lib.rs"),
        "pub fn ref_symbol() -> u32 { 7 }\n",
    )
    .unwrap();
    std::fs::write(ref_repo.path().join("ignored.log"), "ref_symbol_hidden\n").unwrap();
    std::fs::write(forbidden_dir.path().join("secret.txt"), "top secret\n").unwrap();

    let svc = ToolsService::new(
        ToolsPluginConfig::default()
            .with_workspace_root(ws.path_str())
            .with_extra_read_roots(vec![ref_repo.path_str()])
            .with_shell(true),
    )
    .expect("create tools service with extra_read_roots");

    let ref_file = ref_repo
        .path()
        .join("src/ref_lib.rs")
        .to_string_lossy()
        .into_owned();
    let ref_root = ref_repo.path_str();

    // 1. read_file, list_dir, and search_files succeed on extra_read_root (and respect its .gitignore).
    let read_out = svc
        .execute(
            exec_req("read_file", json!({ "path": ref_file })),
            CancelToken::new(),
        )
        .await;
    assert!(!read_out.is_error, "{}", text_of(&read_out));
    assert!(text_of(&read_out).contains("pub fn ref_symbol()"));

    let list_out = svc
        .execute(
            exec_req("list_dir", json!({ "path": ref_root })),
            CancelToken::new(),
        )
        .await;
    assert!(!list_out.is_error, "{}", text_of(&list_out));
    assert!(
        text_of(&list_out).contains("src/"),
        "{}",
        text_of(&list_out)
    );
    assert!(
        !text_of(&list_out).contains("ignored.log"),
        "extra_read_root .gitignore must be respected: {}",
        text_of(&list_out)
    );

    let search_out = svc
        .execute(
            exec_req(
                "search_files",
                json!({ "path": ref_root, "query": "ref_symbol" }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(!search_out.is_error, "{}", text_of(&search_out));
    assert!(text_of(&search_out).contains("ref_lib.rs"));
    assert!(!text_of(&search_out).contains("ignored.log"));

    // 2. ALL mutating tools and shell cwd MUST fail closed on extra_read_root!
    for (tool, args) in [
        (
            "edit_file",
            json!({ "path": ref_file, "edits": [{ "old_text": "7", "new_text": "8" }] }),
        ),
        (
            "write_file",
            json!({ "path": ref_repo.path().join("new.txt").to_string_lossy(), "content": "nope" }),
        ),
        ("delete_file", json!({ "path": ref_file })),
        (
            "apply_patch",
            json!({ "patch": format!("*** Begin Patch\n*** Delete File: {ref_file}\n*** End Patch") }),
        ),
        ("shell", json!({ "command": "echo hi", "cwd": ref_root })),
    ] {
        let out = svc.execute(exec_req(tool, args), CancelToken::new()).await;
        assert!(
            out.is_error,
            "{tool} MUST fail closed on extra_read_root, got: {}",
            text_of(&out)
        );
    }

    // 3. Paths outside BOTH workspace_root and extra_read_roots still fail closed on read_file.
    let forbidden_read = svc
        .execute(
            exec_req(
                "read_file",
                json!({ "path": forbidden_dir.path().join("secret.txt").to_string_lossy() }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(forbidden_read.is_error, "{}", text_of(&forbidden_read));
}

#[tokio::test]
async fn legacy_request_cannot_silently_skip_local_guidance() {
    let ws = TempWorkspace::new("legacy-guidance");
    let dir = ws.path().join("sub");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("AGENTS.md"), "read these rules").unwrap();
    let svc = ToolsService::new(ToolsPluginConfig {
        workspace_root: Some(ws.path_str()),
        project_instructions: true,
        ..Default::default()
    })
    .unwrap();
    let mut request = exec_req("write_file", json!({"path":"sub/new.txt","content":"ok"}));
    request.session_id = Some("s".into());
    request.run_id = Some("r".into());
    let result = svc.execute(request.clone(), CancelToken::new()).await;
    assert!(result.is_error && text_of(&result).contains("execution scope"));
    assert!(!dir.join("new.txt").exists());
    let mut scope = elfin_ir::ToolExecutionScope::default();
    assert!(
        !result.context_blocks.is_empty(),
        "project guidance must be returned in typed context_blocks"
    );
    for block in &result.context_blocks {
        scope
            .visible
            .insert(elfin_ir::ToolExecutionScope::fingerprint(block));
    }
    request.scope = Some(scope);
    assert!(!svc.execute(request, CancelToken::new()).await.is_error);
    assert_eq!(std::fs::read(dir.join("new.txt")).unwrap(), b"ok");
}

#[tokio::test]
async fn repeated_writes_make_progress_only_while_guidance_is_arriving() {
    let ws = TempWorkspace::new("paged-rules");
    let dir = ws.path().join("sub");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("AGENTS.md"), "review\n".repeat(580)).unwrap();
    let mut tape = Vec::new();
    for i in 0..7 {
        let id = format!("write-{i}");
        tape.push(openai_tool_calls_tape(&[(
            &id,
            "write_file",
            json!({"path":"sub/result.txt","content":"done"}).to_string(),
        )]));
    }
    tape.push(openai_text_tape("finished"));
    let app = App::new();
    let replay = Arc::new(TapeReplayTransport::new(tape));
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay)),
        json!({
            "providers":{"oai":{"api":"openai-completions","base_url":"http://mock.local/v1"}},
            "models":{"m":{"id":"gpt-4o","provider":"oai"}},"default_model":"m"
        }),
    )
    .await
    .unwrap();
    app.plugin(
        Arc::new(ToolsPlugin::new()),
        json!({"workspace_root":ws.path_str(),"project_instructions":true}),
    )
    .await
    .unwrap();
    let engine = Arc::new(EnginePlugin::new());
    app.plugin(engine.clone(),json!({"approval_mode":"allow_all","max_tool_output_bytes":1024,"max_turn_tool_output_bytes":1024})).await.unwrap();
    let result = engine
        .service()
        .unwrap()
        .run(RunRequest::user_text("pages", "write result"), None)
        .await
        .unwrap();
    assert_eq!(result.status, RunStatus::Completed);
    assert_eq!(std::fs::read(dir.join("result.txt")).unwrap(), b"done");
    app.close().await;
}
#[path = "tools_e2e/verification.rs"]
mod verification;
