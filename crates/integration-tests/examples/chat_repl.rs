#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Interactive / scripted multi-turn DeepSeek chat REPL powered by `elfin-engine`
//! (`engine@1`) + `elfin-provider` (`provider@1`) on `corin 0.3.0`.
//!
//! Usage (Windows GNU):
//!   $env:DEEPSEEK_API_KEY = "sk-..."
//!   .\cargo.cmd run --locked -p elfin-integration-tests --example chat_repl
//!
//! Optional flags:
//!   --model <deepseek-chat|deepseek-reasoner>  (default: deepseek-chat)
//!   --system "<system prompt>"
//!   --workspace <dir>      (mount real `tools@1` confined at `<dir>` for read/edit/search/shell)
//!   --isolate-tools        (run `tools@1` out-of-process via T3 RemoteToolsPlugin / worker subprocess)
//!   --enable-shell         (opt in to the `shell` tool when `--workspace` is enabled; off by default)
//!   --no-shell             (keep `shell` disabled; default)
//!   --read-only            (hide write/shell tools and run engine in read-only inspection mode)
//!   --approve-writes       (prompt on stdin before executing non-read_only tools; default)
//!   --dangerously-allow-all (dev opt-in: skip write/shell approval prompts)
//!   --session-dir <dir>    (mount persistent JSONL `session@1` storing history under `<dir>`)
//!   --session-id <id>      (session ID to use/resume; default: cli-chat)
//!   --repair-session       (explicitly repair a torn trailing JSONL line before running)
//!   --resume               (resume the existing persisted session without sending a new user turn)
//!   --prompt "<message>"   (repeatable; runs scripted multi-turn chat and exits)

use corin::core::{App, BoxFuture, CancelToken};
use elfin_contracts::{EngineContractClient, SessionContractClient};
use elfin_engine::{
    AgentEvent, ApprovalDecision, ApprovalProvider, AssistantMessageEvent, EnginePlugin,
    EngineResult, RunRequest, RunStatus, SessionApprovalPlugin, SessionApprovalService,
    SessionForkRequest, ToolCallContext,
};
use elfin_ir::SessionRepairRequest;
use elfin_provider::ProviderPlugin;
use elfin_session::SessionPlugin;
use elfin_tools::{RemoteToolsPlugin, ToolsPlugin};
use serde_json::json;
use std::io::{self, Write};
use std::sync::Arc;

const DEFAULT_SESSION_ID: &str = "cli-chat";

struct StdinApprovalProvider {
    approval_svc: Arc<SessionApprovalService>,
}

impl ApprovalProvider for StdinApprovalProvider {
    fn approve(
        &self,
        req: ToolCallContext,
        cancel: CancelToken,
    ) -> BoxFuture<EngineResult<ApprovalDecision>> {
        let approval_svc = Arc::clone(&self.approval_svc);
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(elfin_engine::EngineError::cancelled(
                    "approval prompt cancelled",
                ));
            }
            print!(
                "\n  [approve?] tool=`{}` args={} [y=once / a=allow in session / N=deny]: ",
                req.tool_name, req.arguments
            );
            let _ = io::stdout().flush();
            let read_handle = tokio::task::spawn_blocking(move || {
                let mut answer = String::new();
                io::stdin().read_line(&mut answer).map(|_| answer)
            });
            tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(elfin_engine::EngineError::cancelled(
                    "approval prompt cancelled",
                )),
                joined = read_handle => match joined {
                    Ok(Ok(answer)) => {
                        let norm = answer.trim().to_ascii_lowercase();
                        if norm == "a" || norm == "always" {
                            approval_svc.allow_session_tool_sync(&req.session_id, &req.tool_name);
                            Ok(ApprovalDecision::Approve)
                        } else if norm == "y" || norm == "yes" {
                            Ok(ApprovalDecision::Approve)
                        } else {
                            Ok(ApprovalDecision::Deny {
                                reason: "denied by user in CLI prompt".to_string(),
                            })
                        }
                    }
                    _ => Ok(ApprovalDecision::Deny {
                        reason: "stdin read failed (fail-closed)".to_string(),
                    }),
                }
            }
        })
    }
}

struct CliArgs {
    model: String,
    system_prompt: String,
    workspace: Option<String>,
    isolate_tools: bool,
    enable_shell: bool,
    read_only: bool,
    approve_writes: bool,
    session_dir: Option<String>,
    session_id: String,
    repair_session: bool,
    resume: bool,
    prompts: Vec<String>,
}

fn parse_args() -> CliArgs {
    let mut model = "deepseek-chat".to_string();
    let mut system_prompt = "You are a concise, helpful AI assistant running on elfin.".to_string();
    let mut workspace = None;
    let mut isolate_tools = false;
    let mut enable_shell = false;
    let mut read_only = false;
    let mut approve_writes = true;
    let mut session_dir = None;
    let mut session_id = DEFAULT_SESSION_ID.to_string();
    let mut repair_session = false;
    let mut resume = false;
    let mut prompts = Vec::new();
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--model" => {
                if let Some(m) = it.next() {
                    model = m;
                }
            }
            "--system" => {
                if let Some(s) = it.next() {
                    system_prompt = s;
                }
            }
            "--workspace" => {
                if let Some(w) = it.next() {
                    workspace = Some(w);
                }
            }
            "--isolate-tools" => {
                isolate_tools = true;
            }
            "--enable-shell" => {
                enable_shell = true;
            }
            "--no-shell" => {
                enable_shell = false;
            }
            "--read-only" => {
                read_only = true;
            }
            "--approve-writes" => {
                approve_writes = true;
            }
            "--dangerously-allow-all" => {
                approve_writes = false;
            }
            "--session-dir" => {
                if let Some(d) = it.next() {
                    session_dir = Some(d);
                }
            }
            "--session-id" => {
                if let Some(sid) = it.next() {
                    session_id = sid;
                }
            }
            "--repair-session" => {
                repair_session = true;
            }
            "--resume" => {
                resume = true;
            }
            "--prompt" => {
                if let Some(p) = it.next() {
                    prompts.push(p);
                }
            }
            other => {
                if other.starts_with('-') {
                    eprintln!("error: unknown option `{other}`");
                    std::process::exit(2);
                }
                prompts.push(other.to_string());
            }
        }
    }
    CliArgs {
        model,
        system_prompt,
        workspace,
        isolate_tools,
        enable_shell,
        read_only,
        approve_writes,
        session_dir,
        session_id,
        repair_session,
        resume,
        prompts,
    }
}

async fn run_request(engine: &EngineContractClient, model: &str, mut req: RunRequest) {
    req.model = Some(model.to_string());

    let mut stream = match engine.run_stream(req) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("[engine error] {err}");
            return;
        }
    };

    let started = std::time::Instant::now();
    let mut ttft: Option<std::time::Duration> = None;
    let mut text_deltas = 0usize;
    let mut thinking_deltas = 0usize;
    let mut in_thinking = false;
    let mut printed_text = false;
    let mut terminal_result = None;
    loop {
        let value = match stream.next().await {
            Ok(Some(value)) => value,
            Ok(None) => break,
            Err(err) => {
                eprintln!("\n  [engine stream error] {err}");
                return;
            }
        };
        let envelope = match serde_json::from_value::<elfin_engine::AgentEventEnvelope>(value) {
            Ok(envelope) => envelope,
            Err(err) => {
                eprintln!("\n  [engine protocol error] {err}");
                return;
            }
        };
        if let Some(result) = envelope.terminal_result() {
            terminal_result = Some(result.clone());
        }
        match envelope.event {
            AgentEvent::ModelEvent {
                event: AssistantMessageEvent::ThinkingDelta { delta, .. },
                ..
            } => {
                if ttft.is_none() {
                    ttft = Some(started.elapsed());
                }
                thinking_deltas += 1;
                if !in_thinking {
                    print!("\n[thinking] ");
                    in_thinking = true;
                }
                print!("{delta}");
                let _ = io::stdout().flush();
            }
            AgentEvent::ModelEvent {
                event: AssistantMessageEvent::TextDelta { delta, .. },
                ..
            } => {
                if ttft.is_none() {
                    ttft = Some(started.elapsed());
                }
                text_deltas += 1;
                if in_thinking {
                    println!();
                    in_thinking = false;
                }
                if !printed_text {
                    print!("assistant> ");
                    printed_text = true;
                }
                print!("{delta}");
                let _ = io::stdout().flush();
            }
            AgentEvent::ToolCallStarted {
                name, tool_call_id, ..
            } => {
                if printed_text || in_thinking {
                    println!();
                    in_thinking = false;
                    printed_text = false;
                }
                println!("  [tool start] {name} ({tool_call_id})");
            }
            AgentEvent::ToolCallOutputDelta { name, delta, .. } => {
                print!("  [{name}] {delta}");
                let _ = io::stdout().flush();
            }
            AgentEvent::ToolCallFinished { result, .. } => {
                let status = if result.is_error { "err" } else { "ok" };
                println!(
                    "  [tool {status}] {} ({})",
                    result.tool_name, result.tool_call_id
                );
            }
            AgentEvent::ContextCompacted {
                stage,
                tokens_before,
                tokens_after,
                summarizer_degraded,
                ..
            } => {
                if printed_text || in_thinking {
                    println!();
                    in_thinking = false;
                    printed_text = false;
                }
                let degraded = if summarizer_degraded {
                    " (degraded digest fallback)"
                } else {
                    ""
                };
                println!(
                    "  [context compacted: {stage:?}, {tokens_before} -> {tokens_after} tok{degraded}]"
                );
            }
            AgentEvent::TurnWithdrawn {
                turn,
                reason,
                withdrawn_chars,
            } => {
                if printed_text || in_thinking {
                    println!();
                    in_thinking = false;
                    printed_text = false;
                }
                println!("  [withdrawn turn {turn}: {reason} ({withdrawn_chars} chars)]");
            }
            AgentEvent::RunCompleted { result } => {
                if printed_text || in_thinking {
                    println!();
                }
                let total = started.elapsed();
                let ttft_ms = ttft.map(|d| d.as_millis()).unwrap_or(0);
                let total_ms = total.as_millis();
                let tps = if total.as_secs_f64() > 0.0 {
                    result.usage.output as f64 / total.as_secs_f64()
                } else {
                    0.0
                };
                println!(
                    "  [ok | ttft={}ms total={}ms tps={:.1} tok/s | deltas(text={}, think={}) | turns={} | in={} out={} cache_read={}]",
                    ttft_ms,
                    total_ms,
                    tps,
                    text_deltas,
                    thinking_deltas,
                    result.turns,
                    result.usage.input,
                    result.usage.output,
                    result.usage.cache_read
                );
            }
            AgentEvent::RunFailed { error, .. } => {
                if printed_text || in_thinking {
                    println!();
                }
                eprintln!("  [failed | {:?}: {}]", error.kind, error.message);
            }
            AgentEvent::RunCancelled { .. } => {
                println!("\n  [cancelled]");
            }
            AgentEvent::RunBudgetExceeded { reason, .. } => {
                println!("\n  [budget exceeded: {reason:?}]");
            }
            _ => {}
        }
    }

    match terminal_result {
        Some(res) if res.status != RunStatus::Completed && !printed_text => {
            eprintln!("  [status={:?}]", res.status);
        }
        Some(_) => {}
        None => eprintln!("  [engine protocol error] stream closed without a terminal result"),
    }
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    match run_main().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            std::process::ExitCode::from(1)
        }
    }
}

async fn run_main() -> Result<(), String> {
    if std::env::var("DEEPSEEK_API_KEY")
        .map(|v| v.trim().is_empty())
        .unwrap_or(true)
    {
        return Err(
            "Missing DEEPSEEK_API_KEY environment variable.\nExample (PowerShell): $env:DEEPSEEK_API_KEY = \"sk-...\""
                .to_string(),
        );
    }

    let args = parse_args();
    if args.isolate_tools && args.workspace.is_none() {
        return Err("--isolate-tools requires --workspace <dir>.".to_string());
    }
    if args.repair_session && args.session_dir.is_none() {
        return Err("--repair-session requires --session-dir <dir>.".to_string());
    }
    let app = App::new();
    let res = run_main_with_app(&app, args).await;
    app.close().await;
    res
}

async fn run_main_with_app(app: &App, args: CliArgs) -> Result<(), String> {
    // Host-level least-privilege authorization hook: only `elfin-engine` (or host root)
    // may invoke `tools@1::execute` / `tools@1::execute_stream`, preventing arbitrary sibling
    // plugins from calling shell/fs.
    let _ = app.add_call_auth_hook(Arc::new(|caller, service, method| {
        if service == "tools@1"
            && matches!(method, "execute" | "execute_stream")
            && !(caller.is_root || caller.plugin == "elfin-engine")
        {
            return Err(format!(
                "caller `{}` is not authorized to invoke tools@1::{method}",
                caller.plugin
            ));
        }
        Ok(())
    }));

    // Mount provider@1 configured for DeepSeek OpenAI-compatible endpoint.
    // `api_key` is intentionally omitted so ProviderService resolves `DEEPSEEK_API_KEY` from env.
    let mut models = serde_json::Map::new();
    models.insert(
        "deepseek-flash".to_string(),
        json!({
            "id": "deepseek-flash",
            "provider": "deepseek",
            "reasoning": true,
            "context_window": 1048576,
            "max_tokens": 4096
        }),
    );
    models.insert(
        "deepseek-v4-pro".to_string(),
        json!({
            "id": "deepseek-v4-pro",
            "provider": "deepseek",
            "reasoning": true,
            "context_window": 1048576,
            "max_tokens": 4096
        }),
    );
    models.insert(
        "deepseek-chat".to_string(),
        json!({
            "id": "deepseek-chat",
            "provider": "deepseek",
            "max_tokens": 4096
        }),
    );
    models.insert(
        "deepseek-reasoner".to_string(),
        json!({
            "id": "deepseek-reasoner",
            "provider": "deepseek",
            "reasoning": true,
            "max_tokens": 4096
        }),
    );
    if !models.contains_key(&args.model) {
        models.insert(
            args.model.clone(),
            json!({
                "id": args.model,
                "provider": "deepseek",
                "max_tokens": 4096
            }),
        );
    }

    let provider_cfg = json!({
        "providers": {
            "deepseek": {
                "api": "openai-completions",
                "base_url": "https://api.deepseek.com/v1",
                "compat": {
                    "supports_store": false,
                    "supports_developer_role": false,
                    "supports_reasoning_effort": false,
                    "supports_usage_in_streaming": true,
                    "max_tokens_field": "max_tokens",
                    "thinking_format": "reasoning_content",
                    "supports_strict_tools": false
                }
            }
        },
        "models": models,
        "default_model": args.model
    });
    app.plugin(Arc::new(ProviderPlugin::new()), provider_cfg)
        .await
        .map_err(|e| format!("mount provider@1: {e}"))?;

    if let Some(ws) = args.workspace.as_deref() {
        let tools_cfg = json!({
            "workspace_root": ws,
            "enable_shell": args.enable_shell
        });
        if args.isolate_tools {
            app.plugin(Arc::new(RemoteToolsPlugin::new()), tools_cfg)
                .await
                .map_err(|e| format!("mount remote tools@1 (process-isolated): {e}"))?;
        } else {
            app.plugin(Arc::new(ToolsPlugin::new()), tools_cfg)
                .await
                .map_err(|e| format!("mount tools@1: {e}"))?;
        }
    }

    if let Some(sdir) = args.session_dir.as_deref() {
        app.plugin(Arc::new(SessionPlugin::new()), json!({ "data_dir": sdir }))
            .await
            .map_err(|e| format!("mount session@1: {e}"))?;
        if args.repair_session {
            let report = SessionContractClient::new(&app.root)
                .repair(SessionRepairRequest {
                    session_id: args.session_id.clone(),
                })
                .await
                .map_err(|e| format!("repair session@1: {e}"))?;
            println!(
                "[session repair] existed={} repaired={} version={} truncated_bytes={}",
                report.existed, report.repaired, report.recovered_version, report.truncated_bytes
            );
        }
    }

    if args.approve_writes {
        let approval_svc = Arc::new_cyclic(|weak: &std::sync::Weak<SessionApprovalService>| {
            let weak_clone = weak.clone();
            struct DeferredStdinApproval(std::sync::Weak<SessionApprovalService>);
            impl ApprovalProvider for DeferredStdinApproval {
                fn approve(
                    &self,
                    req: ToolCallContext,
                    cancel: CancelToken,
                ) -> BoxFuture<EngineResult<ApprovalDecision>> {
                    if let Some(svc) = self.0.upgrade() {
                        StdinApprovalProvider { approval_svc: svc }.approve(req, cancel)
                    } else {
                        Box::pin(async {
                            Ok(ApprovalDecision::Deny {
                                reason: "approval service dropped".to_string(),
                            })
                        })
                    }
                }
            }
            SessionApprovalService::with_fallback(Arc::new(DeferredStdinApproval(weak_clone)))
        });
        app.plugin(
            Arc::new(SessionApprovalPlugin::new(approval_svc)),
            json!({}),
        )
        .await
        .map_err(|e| format!("mount approval@1: {e}"))?;
    }

    app.plugin(Arc::new(elfin_context::ContextPlugin::new()), json!({}))
        .await
        .map_err(|e| format!("mount context@1: {e}"))?;

    // Mount engine@1 (tools@1, session@1, context@1, and approval@1 are statically declared optional).
    let engine_cfg = json!({
        "default_model": args.model,
        "default_system_prompt": args.system_prompt,
        "require_session_service": args.session_dir.is_some(),
        "require_context_service": true,
        "read_only_mode": args.read_only,
        "approval_mode": if args.approve_writes { "fail_closed_writes" } else { "allow_all" }
    });
    let engine_plugin = EnginePlugin::new();
    app.plugin(Arc::new(engine_plugin), engine_cfg)
        .await
        .map_err(|e| format!("mount engine@1: {e}"))?;

    let engine = EngineContractClient::new(&app.root);
    let mut session_id = args.session_id;

    if args.resume {
        println!("[resuming session `{session_id}`]");
        run_request(&engine, &args.model, RunRequest::resume(&session_id)).await;
        if args.prompts.is_empty() {
            return Ok(());
        }
    }

    if !args.prompts.is_empty() {
        for prompt in &args.prompts {
            println!("user> {prompt}");
            run_request(
                &engine,
                &args.model,
                RunRequest::user_text(&session_id, prompt),
            )
            .await;
        }
        return Ok(());
    }

    let mut current_model = args.model;
    println!("elfin DeepSeek REPL (model={current_model}, session={session_id})");
    println!(
        "Commands: /model <id> | /image <path> [prompt] | /sessions | /fork <new_id> | /delete <id> | /exit\n"
    );

    loop {
        print!("you> ");
        let _ = io::stdout().flush();
        let mut line = String::new();
        match io::stdin().read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "/exit" || trimmed == "/quit" {
            break;
        }
        if trimmed == "/sessions" {
            match engine.list_sessions().await {
                Ok(ids) => println!("  [sessions] {:?}", ids.session_ids),
                Err(err) => eprintln!("  [list error] {err}"),
            }
            continue;
        }
        if let Some(target_id) = trimmed.strip_prefix("/fork ") {
            let target_id = target_id.trim();
            if !target_id.is_empty() {
                match engine
                    .fork_session(SessionForkRequest {
                        source_session_id: session_id.clone(),
                        target_session_id: target_id.to_string(),
                        up_to_message_count: None,
                    })
                    .await
                {
                    Ok(rep) => {
                        println!(
                            "  [forked `{session_id}` -> `{target_id}`: version={}, messages={}]",
                            rep.version, rep.message_count
                        );
                        session_id = target_id.to_string();
                    }
                    Err(err) => eprintln!("  [fork error] {err}"),
                }
            }
            continue;
        }
        if let Some(del_id) = trimmed.strip_prefix("/delete ") {
            let del_id = del_id.trim();
            if !del_id.is_empty() {
                match engine
                    .delete_session(elfin_engine::SessionDeleteRequest {
                        session_id: del_id.to_string(),
                    })
                    .await
                {
                    Ok(rep) => println!("  [delete `{del_id}`: deleted={}]", rep.deleted),
                    Err(err) => eprintln!("  [delete error] {err}"),
                }
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("/image ") {
            let (img_path, prompt) = parse_image_cmd_args(rest);
            if !img_path.is_empty() {
                match elfin_tools::load_image_from_path(
                    std::path::Path::new(img_path),
                    2 * 1024 * 1024,
                ) {
                    Ok(img) => {
                        let mut req = RunRequest::user_text(&session_id, prompt);
                        req.input.push(elfin_engine::UserContent::Image(img));
                        run_request(&engine, &current_model, req).await;
                    }
                    Err(err) => eprintln!("  [image error] {err}"),
                }
            }
            continue;
        }
        if let Some(next_model) = trimmed.strip_prefix("/model ") {
            let next_model = next_model.trim();
            if !next_model.is_empty() {
                current_model = next_model.to_string();
                println!("  [switched model to {current_model}]");
            }
            continue;
        }
        run_request(
            &engine,
            &current_model,
            RunRequest::user_text(&session_id, trimmed),
        )
        .await;
    }

    Ok(())
}

fn parse_image_cmd_args(rest: &str) -> (&str, &str) {
    let trimmed = rest.trim();
    if let Some(after_open) = trimmed.strip_prefix('"') {
        if let Some(end_quote) = after_open.find('"') {
            let path = &after_open[..end_quote];
            let prompt = after_open[end_quote + 1..].trim();
            return (
                path,
                if prompt.is_empty() {
                    "Describe this image."
                } else {
                    prompt
                },
            );
        }
    }
    match trimmed.split_once(char::is_whitespace) {
        Some((p, q)) => {
            let q = q.trim();
            (
                p.trim(),
                if q.is_empty() {
                    "Describe this image."
                } else {
                    q
                },
            )
        }
        None => (trimmed, "Describe this image."),
    }
}
