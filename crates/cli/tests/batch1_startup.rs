use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

struct Home(PathBuf);

impl Home {
    fn new() -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "elfin-batch1-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(path.join(".elfin")).unwrap();
        Self(path)
    }

    fn run(&self, flags: &[&str], input: &[u8]) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_elfin"))
            .current_dir(&self.0)
            .env("HOME", &self.0)
            .env("USERPROFILE", &self.0)
            .env_remove("ELFIN_SETTINGS_PATH")
            .env_remove("DEEPSEEK_API_KEY")
            .env_remove("ELFIN_BATCH1_MISSING_KEY")
            .env("NO_PROXY", "127.0.0.1")
            .args(["--no-web", "--no-hooks", "--no-audit-log", "--no-color"])
            .args(flags)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        child.wait_with_output().unwrap()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn scripted_usage_errors_precede_bootstrap() {
    let home = Home::new();
    for (flags, bytes, expected) in [
        (vec!["--resume"], vec![], "--resume=<id>"),
        (vec!["--json"], vec![], "no input"),
        (vec![], b"  \n ".to_vec(), "no input"),
        (vec!["-p", "check"], vec![b'a'; 512 * 1024 + 1], "512 KiB"),
        (
            vec!["--api-key", "${ELFIN_BATCH1_MISSING_KEY}"],
            b"hello".to_vec(),
            "ELFIN_BATCH1_MISSING_KEY",
        ),
    ] {
        let output = home.run(&flags, &bytes);
        let err = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{err}");
        assert!(err.contains(expected), "{err}");
    }
}

#[test]
fn home_chat_reads_global_settings_and_allows_empty_repair() {
    let home = Home::new();
    let path = home.0.join(".elfin/settings.json");
    std::fs::write(&path, r#"{"api_key":"${ELFIN_BATCH1_MISSING_KEY}"}"#).unwrap();
    let output = home.run(&[], b"hello");
    let err = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{err}");
    assert!(
        err.contains("Home directory chat mode") && err.contains("ELFIN_BATCH1_MISSING_KEY"),
        "{err}"
    );
    let output = home.run(
        &[
            "--repair-session",
            "--session-dir",
            ".elfin/sessions",
            "--session-id",
            "repair",
        ],
        b"",
    );
    assert!(output.status.success(), "{output:?}");
    let legacy = home.0.join(".elfin/sessions");
    let store = elfin_session::JsonlSessionStore::open(&elfin_session::SessionPluginConfig::new(
        legacy.to_string_lossy(),
    ))
    .unwrap();
    store
        .append(
            "old",
            0,
            elfin_session::SessionAppend {
                messages: vec![elfin_ir::Message::user_text("import me")],
                ..Default::default()
            },
        )
        .unwrap();
    drop(store);
    let output = home.run(
        &[
            "--import-legacy-session",
            "old",
            "--session-dir",
            ".elfin/sessions",
            "--session-id",
            "restored",
        ],
        b"",
    );
    assert!(output.status.success(), "{output:?}");
    let chat = elfin_session::workspace::workspace_directory(&legacy, None).unwrap();
    let store = elfin_session::JsonlSessionStore::open(&elfin_session::SessionPluginConfig::new(
        chat.to_string_lossy(),
    ))
    .unwrap();
    assert_eq!(store.load("restored").unwrap().unwrap().messages.len(), 1);
    let output = home.run(
        &["--workspace", ".", "--settings", ".elfin/settings.json"],
        b"hello",
    );
    let err = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        err.contains("inside workspace") && !err.contains("chat mode"),
        "{err}"
    );
}

// Read the request body at a local, single-use OpenAI-compatible endpoint.
fn receive_prompt(listener: TcpListener) -> serde_json::Value {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut stream = loop {
        match listener.accept() {
            Ok((sock, _)) => break sock,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10))
            }
            Err(e) => panic!("no provider request: {e}"),
        }
    };
    // Accepted sockets can inherit the listener's nonblocking mode on Windows.
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let mut reader = BufReader::new(&stream);
    let mut len = 0;
    loop {
        let mut line = String::new();
        assert_ne!(reader.read_line(&mut line).unwrap(), 0);
        if line.trim().is_empty() {
            break;
        }
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            len = value.trim().parse().unwrap();
        }
    }
    let mut body = vec![0; len];
    reader.read_exact(&mut body).unwrap();
    let reply = concat!(
        "data: {\"id\":\"test\",\"model\":\"deepseek-chat\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"done\"},\"finish_reason\":null}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len()).unwrap();
    serde_json::from_slice(&body).unwrap()
}

#[test]
fn pipe_is_one_literal_prompt_never_a_shell_or_repl() {
    let home = Home::new();
    for with_prompt in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/v1", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || receive_prompt(listener));
        let mut flags = vec![
            "--base-url",
            &url,
            "--api-key",
            "fixture",
            "--max-turns",
            "2",
        ];
        if with_prompt {
            flags.extend(["-p", "review"]);
        }
        let input = "!echo pwned > marker.txt\n/exit\n  + 私有 diff\n";
        let output = home.run(&flags, input.as_bytes());
        assert!(!home.0.join("marker.txt").exists());
        assert!(output.status.success(), "{output:?}");
        let request = server.join().unwrap();
        let user = request["messages"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|m| m["role"] == "user")
            .collect::<Vec<_>>();
        assert_eq!(user.len(), 1, "{request}");
        let expected = if with_prompt {
            format!("review\n\n--- stdin ---\n{input}")
        } else {
            input.to_string()
        };
        let content = &user[0]["content"];
        assert!(
            content == &expected || content[0]["text"] == expected,
            "{request}"
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let prefix = if with_prompt {
            "user> review\n"
        } else {
            "user> "
        };
        assert!(
            stdout.contains(&format!("{prefix}[stdin: {} bytes]", input.len()))
                && !stdout.contains("私有 diff"),
            "{stdout}"
        );
    }
}
