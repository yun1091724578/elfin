//! End-to-end CLI tests for `/skills`, `/skill`, `--no-skills`, `settings.skills`, and L1 RBAC
//! governance over `skills@1` mounted through `mount_host_stack`.

use corin::core::{
    App, BoxFuture, CallContext, CancelToken, Config, Ctx, ErrorPayload, Plugin, StreamSink,
};
use elfin_cli::commands::{parse_slash_command, SlashCommand};
use elfin_cli::{
    apply_settings_to_args, CliArgs, CliParseOutcome, CliPlugin, CliService, CliSettings,
    PermissionMode, TerminalIo,
};
use elfin_contracts::{ProviderContract, ProviderContractService};
use elfin_engine::EnginePlugin;
use elfin_host::{mount_host_stack, HostSandboxSpec, HostStackConfig};
use elfin_ir::{
    Api, AssistantMessage, AssistantMessageEvent, ContentBlock, ModelCost, ProviderCallRequest,
    StopReason, Usage, WireModelSummary,
};
use elfin_skills::SkillsPluginConfig;
use elfin_tools::ToolsPluginConfig;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "elfin_cli_skills_{tag}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct ScriptedTerminalIo {
    inputs: Mutex<VecDeque<String>>,
    out: Mutex<String>,
    err: Mutex<String>,
}

impl ScriptedTerminalIo {
    fn new(lines: &[&str]) -> Self {
        Self {
            inputs: Mutex::new(lines.iter().map(|s| format!("{s}\n")).collect()),
            out: Mutex::new(String::new()),
            err: Mutex::new(String::new()),
        }
    }

    fn stdout_text(&self) -> String {
        self.out.lock().unwrap().clone()
    }

    fn stderr_text(&self) -> String {
        self.err.lock().unwrap().clone()
    }
}

impl TerminalIo for ScriptedTerminalIo {
    fn is_tty(&self) -> bool {
        false
    }

    fn write_out(&self, text: &str) {
        self.out.lock().unwrap().push_str(text);
    }

    fn write_err(&self, text: &str) {
        self.err.lock().unwrap().push_str(text);
    }

    fn flush(&self) {}

    fn read_line(&self, cancel: CancelToken) -> BoxFuture<Result<Option<String>, String>> {
        let next = if cancel.is_cancelled() {
            Err("cancelled".to_string())
        } else {
            Ok(self.inputs.lock().unwrap().pop_front())
        };
        Box::pin(async move { next })
    }
}

struct RecordingProvider {
    seen_requests: Arc<Mutex<Vec<ProviderCallRequest>>>,
}

#[corin::service_impl]
impl ProviderContract for RecordingProvider {
    async fn list_models(
        &self,
        _ctx: CallContext,
    ) -> std::result::Result<Vec<WireModelSummary>, ErrorPayload> {
        Ok(vec![WireModelSummary {
            alias: "mock".to_string(),
            id: "mock-model".to_string(),
            name: "Mock Model".to_string(),
            provider: "mock".to_string(),
            api: Api::OpenAiCompletions,
            base_url: "http://127.0.0.1:0".to_string(),
            reasoning: false,
            context_window: 64_000,
            max_tokens: 4_096,
            cost: ModelCost::default(),
            compat: None,
            is_default: true,
        }])
    }

    async fn complete(
        &self,
        _ctx: CallContext,
        req: ProviderCallRequest,
    ) -> std::result::Result<AssistantMessage, ErrorPayload> {
        self.seen_requests.lock().unwrap().push(req);
        Ok(AssistantMessage {
            content: vec![ContentBlock::Text {
                text: "ack".to_string(),
                phase: None,
                item_id: None,
                is_refusal: false,
            }],
            api: Api::OpenAiCompletions,
            provider: "mock".to_string(),
            model: "mock-model".to_string(),
            usage: Usage {
                input: 10,
                output: 5,
                cache_read: 0,
                cache_write: 0,
                total_tokens: 15,
                cost: None,
            },
            stop_reason: StopReason::Stop,
            error_message: None,
            response_id: None,
            timestamp: elfin_ir::now_ms(),
        })
    }

    async fn stream(
        &self,
        _ctx: CallContext,
        req: ProviderCallRequest,
        sink: StreamSink,
    ) -> std::result::Result<(), ErrorPayload> {
        self.seen_requests.lock().unwrap().push(req);
        let msg = AssistantMessage {
            content: vec![ContentBlock::Text {
                text: "skill-acknowledged".to_string(),
                phase: None,
                item_id: None,
                is_refusal: false,
            }],
            api: Api::OpenAiCompletions,
            provider: "mock".to_string(),
            model: "mock-model".to_string(),
            usage: Usage {
                input: 12,
                output: 6,
                cache_read: 0,
                cache_write: 0,
                total_tokens: 18,
                cost: None,
            },
            stop_reason: StopReason::Stop,
            error_message: None,
            response_id: None,
            timestamp: elfin_ir::now_ms(),
        };
        let _ = sink
            .send(
                serde_json::to_value(AssistantMessageEvent::Done {
                    reason: StopReason::Stop,
                    message: msg,
                })
                .expect("serialize done"),
            )
            .await;
        sink.close();
        Ok(())
    }
}

struct RecordingProviderPlugin {
    seen_requests: Arc<Mutex<Vec<ProviderCallRequest>>>,
}

impl Plugin for RecordingProviderPlugin {
    fn name(&self) -> &str {
        "elfin-provider"
    }

    fn provision(&self) -> Vec<String> {
        vec![elfin_provider::PROVIDER_SERVICE_KEY.to_string()]
    }

    fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<corin::core::Result<()>> {
        let seen = Arc::clone(&self.seen_requests);
        Box::pin(async move {
            ProviderContractService::provide(
                &ctx,
                Arc::new(RecordingProvider {
                    seen_requests: seen,
                }),
            )?;
            Ok(())
        })
    }
}

#[test]
fn cli_flags_settings_and_slash_parser_cover_skills_control_plane() {
    let parsed = CliArgs::parse_from(
        ["--no-skills", "--workspace", "."]
            .into_iter()
            .map(str::to_string),
    )
    .expect("parse");
    let CliParseOutcome::Run(args) = parsed else {
        panic!("expected Run outcome");
    };
    assert!(args.no_skills);

    let settings: CliSettings = serde_json::from_value(json!({
        "skills": {
            "enabled": true,
            "max_catalog_entries": 32,
            "max_body_bytes": 24576
        }
    }))
    .expect("deserialize CliSettings with skills");
    let mut target_args = CliArgs::default();
    let _ = apply_settings_to_args(&mut target_args, &settings);
    let sc = target_args.skills_config.expect("skills_config applied");
    assert_eq!(sc.max_catalog_entries, 32);
    assert_eq!(sc.max_body_bytes, 24_576);

    assert_eq!(
        parse_slash_command("/skills"),
        Some(SlashCommand::Skills(None))
    );
    assert_eq!(
        parse_slash_command("/skills search 数据库迁移"),
        Some(SlashCommand::Skills(Some("search 数据库迁移".to_string())))
    );
    assert_eq!(
        parse_slash_command("/skill deploy check staging"),
        Some(SlashCommand::Skill {
            name: "deploy".to_string(),
            prompt: "check staging".to_string(),
        })
    );
    assert_eq!(
        parse_slash_command("/skill user:deploy"),
        Some(SlashCommand::Skill {
            name: "user:deploy".to_string(),
            prompt: String::new(),
        })
    );
    assert!(matches!(
        parse_slash_command("/skill"),
        Some(SlashCommand::Unknown(msg)) if msg.contains("usage: /skill")
    ));
}

#[tokio::test]
async fn cli_interactive_skills_and_skill_slash_commands_e2e_under_rbac() {
    let tmp = TempDir::new("e2e");
    let ws = tmp.path.join("ws");
    let user_dir = tmp.path.join("user_skills");
    let trust_path = tmp.path.join("skill_trust.json");
    std::fs::create_dir_all(ws.join(".elfin").join("skills").join("repo-audit")).expect("proj");
    std::fs::create_dir_all(user_dir.join("db-migrate")).expect("user");

    std::fs::write(
        user_dir.join("db-migrate").join("SKILL.md"),
        "---\nname: db-migrate\ndescription: \"数据库迁移与回滚规范\"\n---\nAlways generate rollback SQL.\n",
    )
    .expect("write user skill");
    std::fs::write(
        ws.join(".elfin").join("skills").join("repo-audit").join("SKILL.md"),
        "---\nname: repo-audit\ndescription: \"Repository audit checklist\"\n---\nCheck license headers.\n",
    )
    .expect("write proj skill");

    let io = Arc::new(ScriptedTerminalIo::new(&[
        "/skills",
        "/skill repo-audit check headers",
        "/skills trust",
        "/skills search 数据库",
        "/skills reload",
        "/skill repo-audit check headers",
        "/skills revoke",
        "/skills status",
        "/exit",
    ]));
    let seen = Arc::new(Mutex::new(Vec::<ProviderCallRequest>::new()));

    let app = App::new();
    app.plugin(
        Arc::new(RecordingProviderPlugin {
            seen_requests: Arc::clone(&seen),
        }),
        Value::Null,
    )
    .await
    .expect("mount provider");
    let _host = mount_host_stack(
        &app,
        HostStackConfig {
            workspace: Some(ws.clone()),
            sandbox: HostSandboxSpec::Unconfined,
            rbac_enforced: true,
            permission_mode: PermissionMode::AcceptEdits,
            tools_config: Some(ToolsPluginConfig {
                enable_shell: false,
                ..Default::default()
            }),
            skills_config: Some(SkillsPluginConfig {
                enabled: true,
                workspace_root: Some(ws.to_string_lossy().into_owned()),
                user_dirs_override: Some(vec![user_dir.to_string_lossy().into_owned()]),
                include_default_user_dirs: false,
                include_project_dirs: true,
                trust_store_path: Some(trust_path.to_string_lossy().into_owned()),
                ..Default::default()
            }),
            mount_context: true,
            ..Default::default()
        },
    )
    .await
    .expect("mount host stack");
    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({
            "default_model": "mock",
            "require_context_service": true,
            "require_session_service": false
        }),
    )
    .await
    .expect("mount engine");
    app.plugin(
        Arc::new(CliPlugin::with_io(Arc::clone(&io) as Arc<dyn TerminalIo>)),
        json!({
            "mode": "cli",
            "model": "mock",
            "session_id": "cli-skills-e2e",
            "show_metrics": false
        }),
    )
    .await
    .expect("mount cli");

    let cli = CliService::of(&app.root).expect("cli service mounted");
    let exit_code = cli.run_interactive(false).await;
    assert_eq!(exit_code, 0);

    let stdout = io.stdout_text();
    let stderr = io.stderr_text();

    // 1. Initial `/skills` showed untrusted project skill + user skill
    assert!(
        stdout.contains("untrusted — run `/skills trust`"),
        "expected untrusted project hint in stdout:\n{stdout}"
    );
    assert!(stdout.contains("user:db-migrate"), "stdout:\n{stdout}");

    // 2. First `/skill repo-audit` BEFORE trust failed fast without hitting provider
    assert!(
        stderr.contains("is untrusted; run `/skills trust` first"),
        "expected fail-fast untrusted skill error in stderr:\n{stderr}"
    );

    // 3. `/skills search 数据库` worked via L1 RBAC-governed `skills@1::search`
    assert!(
        stdout.contains("skills search `数据库` (1 hit(s)"),
        "expected CJK search hit in stdout:\n{stdout}"
    );

    // 4. Only the post-trust `/skill repo-audit check headers` dispatched to provider (exactly 1 request!)
    {
        let reqs = seen.lock().unwrap();
        assert_eq!(
            reqs.len(),
            1,
            "only post-trust /skill invocation must dispatch to provider"
        );
        let wire_json =
            serde_json::to_string(&reqs[0].context.messages).expect("serialize messages");
        assert!(
            wire_json.contains("skill(action=\\\"load\\\", name=\\\"project:repo-audit\\\")")
                && wire_json.contains("check headers"),
            "explicit /skill prompt must direct model to load canonical project:repo-audit: {wire_json}"
        );
    }

    // 5. Final `/skills revoke` + `/skills status` returned to untrusted
    assert!(
        stdout.contains("revoked")
            || stdout.contains("Revoked")
            || stdout.contains("untrusted_project=1"),
        "expected revoke output in stdout:\n{stdout}"
    );

    app.close().await;
}
