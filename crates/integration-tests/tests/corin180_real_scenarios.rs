//! Cross-plugin pressure and real process lifetime checks for Corin 1.8.
#![forbid(unsafe_code)]

use corin::core::{
    sync::Mutex, to_error_payload, App, BoxFuture, CallContext, CallOptions, CancelToken, Ctx,
    ErrorPayload, PushOutcome, TypedStreamSink,
};
use elfin_context::ContextPlugin;
use elfin_contracts::{
    EngineContractClient, HookContractClient, ProviderContract, ProviderContractService,
};
use elfin_engine::{EnginePlugin, RunObserver};
use elfin_hooks::HooksPlugin;
use elfin_ir::{
    AgentEventEnvelope, AssistantMessage, AssistantMessageEvent, CancelRequest, HookEvent,
    HookRunRequest, ProviderCallRequest, RunRequest, RunStatus, SessionRecord, WireModelSummary,
};
use elfin_session::SessionPlugin;
use elfin_tools::{
    DefaultShellLauncher, JobLimits, SandboxPolicy, ShellSandboxLauncher, ShellStdio,
};
use serde_json::json;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::{interval, sleep, timeout};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("elfin-r3-{}", SessionRecord::new_instance()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn close_cleanly(app: App) {
    let report = app.close_with_report(Some(Duration::from_secs(5))).await;
    assert!(
        !report.still_running && report.errors.is_empty(),
        "{report:?}"
    );
}

const WINDOW: usize = 64;
const EVENT_CAPACITY: usize = 4;
const FRAMES: usize = 256;

#[derive(Default)]
struct Flood {
    entered: Notify,
    start: Notify,
    sent_frames: AtomicUsize,
    blocked: Notify,
    exited: Notify,
    terminals: Mutex<Vec<RunStatus>>,
    settled: Notify,
}

// Also observes a future dropped by the native dispatcher's cancellation path.
struct ProducerExit<'a>(&'a Notify);

impl Drop for ProducerExit<'_> {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

impl RunObserver for Flood {
    fn on_event(&self, _: &Ctx, event: &AgentEventEnvelope) -> BoxFuture<()> {
        if let Some(result) = event.terminal_result() {
            self.terminals.lock().push(result.status);
            self.settled.notify_one();
        }
        Box::pin(std::future::ready(()))
    }
}

#[corin::service_impl]
impl ProviderContract for Flood {
    async fn list_models(&self, _ctx: CallContext) -> Result<Vec<WireModelSummary>, ErrorPayload> {
        Ok(vec![])
    }

    async fn complete(
        &self,
        _ctx: CallContext,
        _req: ProviderCallRequest,
    ) -> Result<AssistantMessage, ErrorPayload> {
        unreachable!("streaming only")
    }

    async fn stream(
        &self,
        _ctx: CallContext,
        _req: ProviderCallRequest,
        sink: TypedStreamSink<AssistantMessageEvent>,
    ) -> Result<(), ErrorPayload> {
        let _exit = ProducerExit(&self.exited);
        assert_eq!(sink.window(), WINDOW);
        self.entered.notify_one();
        self.start.notified().await;
        for i in 0..FRAMES {
            // Same-block text can coalesce into a single pending delta. Distinct
            // blocks force the engine to flush before accepting another one.
            let send = sink.send(AssistantMessageEvent::TextDelta {
                content_index: i,
                delta: format!("frame-{i}"),
            });
            tokio::pin!(send);
            // Only the in-memory flood runs on paused Tokio time. This timer
            // advances automatically when no task can make further progress.
            let outcome = match timeout(Duration::from_millis(100), &mut send).await {
                Ok(outcome) => outcome,
                Err(_) => {
                    assert_eq!(sink.buffered(), WINDOW);
                    assert_eq!(self.sent_frames.load(Ordering::SeqCst), i);
                    self.blocked.notify_one();
                    send.await
                }
            };
            if outcome != PushOutcome::Sent {
                return Ok(());
            }
            self.sent_frames.fetch_add(1, Ordering::SeqCst);
        }
        panic!("producer exhausted all frames without backpressure");
    }
}

#[tokio::test]
async fn r3_slow_consumer_backpressure_and_mid_stream_cancel() {
    for drop_consumer in [false, true] {
        let dir = TempDir::new();
        let app = App::new();
        let flood = Arc::new(Flood::default());
        ProviderContractService::provide(&app.root, flood.clone()).unwrap();
        app.plugin(Arc::new(SessionPlugin::new()), json!({"data_dir": dir.0}))
            .await
            .unwrap();
        app.plugin(Arc::new(ContextPlugin::new()), json!({}))
            .await
            .unwrap();
        app.plugin(
            Arc::new(EnginePlugin::new().with_observer(flood.clone())),
            json!({
                "event_channel_capacity": EVENT_CAPACITY,
                "require_session_service": true,
                "require_context_service": true
            }),
        )
        .await
        .unwrap();
        let client = EngineContractClient::new(&app.root);
        let mut stream = client
            .run_stream(RunRequest::user_text("pressure", "stream"))
            .unwrap();
        timeout(Duration::from_secs(5), flood.entered.notified())
            .await
            .expect("provider did not start");
        tokio::time::pause();
        flood.start.notify_one();
        // No poll of the consumer before both 64-frame windows back up.
        timeout(Duration::from_secs(5), flood.blocked.notified())
            .await
            .expect("no backpressure");
        let plateau = flood.sent_frames.load(Ordering::SeqCst);
        // Besides the two windows and event channel, one envelope is held
        // by the bridge. The pending and incoming deltas offset the two
        // startup envelopes (RunStarted and TurnStarted) in the output queue.
        assert_eq!(plateau, 2 * WINDOW + EVENT_CAPACITY + 1);
        // Returning exactly four credits must advance the producer by four,
        // then leave it suspended again on a full sink.
        timeout(Duration::from_secs(3), async {
            for _ in 0..4 {
                assert!(!stream.next().await.unwrap().unwrap().is_terminal());
            }
            flood.blocked.notified().await;
        })
        .await
        .expect("producer did not resume and stall again");
        assert_eq!(flood.sent_frames.load(Ordering::SeqCst), plateau + 4);
        tokio::time::resume();
        timeout(Duration::from_secs(3), async {
            let retained = if drop_consumer {
                drop(stream);
                None
            } else {
                assert!(
                    client
                        .cancel(CancelRequest {
                            session_id: "pressure".into()
                        })
                        .await
                        .unwrap()
                        .cancelled
                );
                Some(stream)
            };
            // Settlement must not require freeing another consumer credit.
            flood.exited.notified().await;
            flood.settled.notified().await;
            if let Some(mut stream) = retained {
                let mut terminals = Vec::new();
                while let Some(event) = stream.next().await.unwrap() {
                    if let Some(result) = event.terminal_result() {
                        terminals.push(result.status);
                    }
                }
                assert_eq!(terminals, [RunStatus::Cancelled]);
            }
        })
        .await
        .expect("cancellation stalled under backpressure");
        close_cleanly(app).await;
        assert_eq!(*flood.terminals.lock(), [RunStatus::Cancelled]);
    }
}

// The wrapper waits for a separate process that owns both the readiness signal
// and the delayed write. Killing only the wrapper therefore fails this test.
fn delayed_tree(dir: &Path, sentinel: &str) -> Vec<&'static str> {
    #[cfg(windows)]
    {
        fs::write(dir.join("tree.cmd"), format!(
            "@powershell.exe -NoProfile -NonInteractive -Command \"Set-Content ready 1; Start-Sleep -Milliseconds 1500; Set-Content {sentinel} alive\"\r\n"
        )).unwrap();
        vec!["cmd.exe", "/D", "/C", "tree.cmd"]
    }
    #[cfg(not(windows))]
    {
        fs::write(
            dir.join("tree.sh"),
            format!("sh -c 'echo 1 > ready; sleep 1.5; echo alive > {sentinel}'\nexit $?\n"),
        )
        .unwrap();
        vec!["/bin/sh", "tree.sh"]
    }
}

async fn cancellation_point(dir: &Path) {
    let ready = dir.join("ready");
    timeout(Duration::from_secs(10), async {
        let mut tick = interval(Duration::from_millis(10));
        while !ready.try_exists().unwrap() {
            tick.tick().await;
        }
    })
    .await
    .expect("grandchild did not signal readiness");
    sleep(Duration::from_millis(250)).await;
}

async fn assert_no_delayed_write(path: PathBuf) {
    // Keep the workspace alive beyond the child's 1.5 s deadline.
    sleep(Duration::from_secs(2)).await;
    assert!(
        !path.try_exists().unwrap(),
        "orphan wrote {}",
        path.display()
    );
}

#[tokio::test]
async fn r3_blocking_stdin_hook_cancel_and_delayed_write_sentinel() {
    for dispose in [false, true] {
        let dir = TempDir::new();
        let ws = dir.0.join("ws");
        fs::create_dir(&ws).unwrap();
        let hook = dir.0.join("hooks.json");
        let argv = delayed_tree(&ws, "sentinel_hook.txt");
        fs::write(
            &hook,
            json!({"version":1, "hooks":{"PreToolUse":[{
                "id":"blocked-stdin", "argv":argv, "timeout_ms":15000
            }]}})
            .to_string(),
        )
        .unwrap();
        let app = App::new();
        app.plugin(
            Arc::new(HooksPlugin::default()),
            json!({
                "workspace_root": ws,
                "user_hooks_path": hook,
                "trust_store_path": dir.0.join("trust.json")
            }),
        )
        .await
        .unwrap();
        let cancel = CancelToken::new();
        let client = HookContractClient::new(&app.root);
        let request = HookRunRequest {
            event: HookEvent::PreToolUse,
            session_id: "r3".into(),
            run_id: "blocked".into(),
            turn: Some(1),
            tool_call_id: Some("edit".into()),
            tool_name: Some("edit_file".into()),
            tool_input: Some(json!({"new_text": "x".repeat(128 * 1024)})),
            tool_output: None,
            is_error: false,
            stop_reason: None,
            stop_hook_active: false,
        };
        let call = client.run_with(request, CallOptions::new().with_cancel(cancel.clone()));
        tokio::pin!(call);
        tokio::select! {
            result = &mut call => panic!("hook exited before cancellation: {result:?}"),
            _ = cancellation_point(&ws) => {}
        }
        let (result, open_app) = timeout(Duration::from_secs(2), async {
            if dispose {
                let (result, ()) = tokio::join!(call, close_cleanly(app));
                (result, None)
            } else {
                cancel.cancel();
                (call.await, Some(app))
            }
        })
        .await
        .expect("blocked hook or its disposer did not settle promptly");
        let err = result.unwrap_err();
        assert_eq!(to_error_payload(err.as_ref()).code, "host_cancel", "{err}");
        // In the explicit cancel case, disposal must not mask a leaked hook.
        assert_no_delayed_write(ws.join("sentinel_hook.txt")).await;
        if let Some(app) = open_app {
            close_cleanly(app).await;
        }
    }
}

#[cfg(windows)]
fn stdio_command(with_input: bool) -> Command {
    let mut cmd = Command::new("powershell.exe");
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        if with_input {
            "[Console]::Out.Write([Console]::In.ReadToEnd()); [Console]::Error.Write('err'); exit 0"
        } else {
            "if ([Console]::In.Read() -ne -1) { exit 8 }; [Console]::Out.Write('eof'); exit 7"
        },
    ]);
    cmd
}

#[cfg(not(windows))]
fn stdio_command(with_input: bool) -> Command {
    let mut cmd = Command::new("/bin/sh");
    cmd.args([
        "-c",
        if with_input {
            "cat; printf err >&2; exit 0"
        } else {
            "if read -r input || [ -n \"$input\" ]; then exit 8; fi; printf eof; exit 7"
        },
    ]);
    cmd
}

#[tokio::test]
async fn r3_default_shell_launcher_stdio_contract_and_cancel_sentinel() {
    let dir = TempDir::new();
    let input = dir.0.join("input");
    let stdout = dir.0.join("stdout");
    let stderr = dir.0.join("stderr");
    let spawn = |cmd: &mut Command, stdin| {
        let stdio = ShellStdio {
            stdin,
            stdout: File::create(&stdout).unwrap(),
            stderr: File::create(&stderr).unwrap(),
        };
        DefaultShellLauncher
            .spawn_shell(
                cmd.current_dir(&dir.0),
                stdio,
                &SandboxPolicy::default(),
                &JobLimits::default(),
            )
            .unwrap()
    };
    fs::write(&input, b"from-stdin").unwrap();
    for (stdin, code, out, err) in [
        (Some(File::open(input).unwrap()), 0, "from-stdin", "err"),
        (None, 7, "eof", ""),
    ] {
        let mut child = spawn(&mut stdio_command(stdin.is_some()), stdin);
        let status = timeout(Duration::from_secs(5), async {
            let mut tick = interval(Duration::from_millis(10));
            loop {
                tick.tick().await;
                if let Some(status) = child.try_wait().unwrap() {
                    break status;
                }
            }
        })
        .await
        .expect("child did not see EOF");
        assert_eq!(status.code(), Some(code));
        assert_eq!(fs::read_to_string(&stdout).unwrap(), out);
        assert_eq!(fs::read_to_string(&stderr).unwrap(), err);
    }

    let argv = delayed_tree(&dir.0, "sentinel_shell.txt");
    let mut child = spawn(Command::new(argv[0]).args(&argv[1..]), None);
    cancellation_point(&dir.0).await;
    assert!(child.try_wait().unwrap().is_none());
    child.terminate_and_reap();
    assert!(child.is_reaped());
    assert_no_delayed_write(dir.0.join("sentinel_shell.txt")).await;
}
