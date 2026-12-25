use elfin_cli::catalog::{
    default_max_tokens_for_model, lookup_known_model, lookup_provider_by_host,
    lookup_provider_by_model, lookup_provider_preset,
};
use elfin_cli::config::{
    cli_help_text, resolve_ca_cert_path_with, CliArgs, CliParseOutcome, ProviderPreset,
    ResolvedUiMode,
};
use elfin_cli::io::TerminalIo;
use elfin_cli::render::Renderer;
use elfin_cli::settings::{build_live_provider_config, CliSettings};
use elfin_cli::{build_provider_config, build_provider_config_value, CliPlugin, CliService};
use elfin_engine::{AgentEvent, AgentEventEnvelope, AssistantMessageEvent, CompactionStage};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct CaptureIo(Mutex<String>);

impl TerminalIo for CaptureIo {
    fn is_tty(&self) -> bool {
        false
    }
    fn write_out(&self, text: &str) {
        self.0.lock().expect("lock").push_str(text);
    }
    fn write_err(&self, _text: &str) {}
    fn flush(&self) {}
    fn read_line(
        &self,
        _cancel: corin::core::CancelToken,
    ) -> corin::core::BoxFuture<Result<Option<String>, String>> {
        Box::pin(async { Ok(None) })
    }
}

#[test]
fn ca_cert_cli_flag_parsing_env_precedence_and_provider_config_wiring() {
    assert!(cli_help_text().contains("--ca-cert <path>"));

    let CliParseOutcome::Run(args) = CliArgs::parse_from([
        "--ca-cert".into(),
        "/etc/ssl/corp-proxy.pem".into(),
        "--provider".into(),
        "openai".into(),
    ])
    .expect("parse --ca-cert") else {
        panic!("expected Run outcome");
    };
    assert_eq!(
        args.ca_cert_path.as_deref(),
        Some("/etc/ssl/corp-proxy.pem")
    );

    let cfg = build_provider_config(&args);
    assert_eq!(
        cfg["ca_cert_path"].as_str(),
        Some("/etc/ssl/corp-proxy.pem"),
        "build_provider_config must wire top-level ca_cert_path for ProviderPluginConfig"
    );
    let parsed_ca: elfin_provider::ProviderPluginConfig = serde_json::from_value(cfg)
        .expect("ProviderPluginConfig must accept top-level ca_cert_path");
    assert_eq!(
        parsed_ca.ca_cert_path.as_deref(),
        Some("/etc/ssl/corp-proxy.pem")
    );

    assert!(
        CliArgs::parse_from(["--ca-cert".into(), "   ".into()]).is_err(),
        "blank --ca-cert must be rejected"
    );
    assert!(
        CliArgs::parse_from(["--ca-cert".into()]).is_err(),
        "missing --ca-cert value must be rejected"
    );

    // Precedence: explicit --ca-cert > ELFIN_CA_CERT > SSL_CERT_FILE.
    let lookup_both = |var: &str| match var {
        "ELFIN_CA_CERT" => Some("/env/elfin-ca.pem".to_string()),
        "SSL_CERT_FILE" => Some("/env/ssl-cert.pem".to_string()),
        _ => None,
    };
    assert_eq!(
        resolve_ca_cert_path_with(Some(" /cli/override.pem "), lookup_both).as_deref(),
        Some("/cli/override.pem")
    );
    assert_eq!(
        resolve_ca_cert_path_with(None, lookup_both).as_deref(),
        Some("/env/elfin-ca.pem")
    );
    assert_eq!(
        resolve_ca_cert_path_with(None, |var| match var {
            "ELFIN_CA_CERT" => Some("   ".to_string()),
            "SSL_CERT_FILE" => Some("/env/ssl-cert.pem".to_string()),
            _ => None,
        })
        .as_deref(),
        Some("/env/ssl-cert.pem")
    );
    assert_eq!(resolve_ca_cert_path_with(None, |_| None), None);
}

#[test]
fn build_provider_config_interpolates_custom_env_and_omits_default_key() {
    let default_args = CliArgs::default();
    let cfg = build_provider_config(&default_args);
    assert_eq!(cfg["default_model"], "deepseek-flash");
    assert!(cfg["providers"]["deepseek"].get("api_key").is_none());
    assert_eq!(
        cfg["providers"]["deepseek"]["api_key_env"],
        "DEEPSEEK_API_KEY"
    );

    let custom_relay_args = CliArgs {
        base_url: Some("https://relay.example.com/v1".to_string()),
        ..CliArgs::default()
    };
    let relay_cfg = build_provider_config(&custom_relay_args);
    assert!(relay_cfg["providers"]["deepseek"].get("api_key").is_none());
    assert!(
        relay_cfg["providers"]["deepseek"]
            .get("api_key_env")
            .is_none(),
        "custom gateway must never inherit official preset api_key_env"
    );

    let custom_args = CliArgs {
        provider: ProviderPreset::Anthropic,
        model: "claude-sonnet-4-20250514".to_string(),
        api_key_env: Some("MY_CUSTOM_KEY".to_string()),
        ..CliArgs::default()
    };
    let custom_cfg = build_provider_config(&custom_args);
    assert_eq!(
        custom_cfg["providers"]["anthropic"]["api_key"],
        "${MY_CUSTOM_KEY}"
    );
    assert_eq!(
        custom_cfg["providers"]["anthropic"]["api"],
        "anthropic-messages"
    );
    assert_eq!(
        custom_cfg["models"]["claude-sonnet-4-20250514"]["max_tokens"],
        64_000
    );
}

#[test]
fn build_provider_config_populates_reasoning_max_tokens_and_nonzero_cost() {
    let cfg = build_provider_config(&CliArgs::default());
    for model_id in ["deepseek-flash", "deepseek-v4-pro", "deepseek-reasoner"] {
        let entry = &cfg["models"][model_id];
        let max_tokens = entry["max_tokens"].as_u64().expect("max_tokens");
        assert!(
            max_tokens >= 8192,
            "{model_id} max_tokens={max_tokens} should be >= 8192"
        );
        assert!(
            entry["cost"]["input"].as_f64().unwrap_or(0.0) > 0.0,
            "{model_id} should have non-zero input cost"
        );
        assert!(
            entry["cost"]["output"].as_f64().unwrap_or(0.0) > 0.0,
            "{model_id} should have non-zero output cost"
        );
    }
    assert!(
        cfg["providers"]["deepseek"]["compat"]["supports_image_input"].is_null(),
        "supports_image_input should be per-model so multimodal DeepSeek models are not blocked"
    );
    assert_eq!(
        cfg["models"]["deepseek-chat"]["compat"]["supports_image_input"],
        false
    );
    assert_eq!(
        cfg["models"]["deepseek-reasoner"]["compat"]["supports_image_input"],
        false
    );
    assert_ne!(
        cfg["models"]["deepseek-v4.1-flash"]["compat"]["supports_image_input"],
        false
    );

    // End-to-end: deserialize through ProviderPluginConfig + ProviderService::apply_config
    // to verify per-model compat merges onto DeepSeek provider compat rather than wiping it.
    let parsed: elfin_provider::ProviderPluginConfig =
        serde_json::from_value(cfg).expect("valid ProviderPluginConfig");
    let svc = elfin_provider::ProviderService::new().expect("provider service");
    svc.apply_config(&parsed).expect("apply_config");
    let flash = svc
        .resolve_model(&"deepseek-v4.1-flash".into())
        .expect("deepseek-v4.1-flash");
    let flash_compat = flash.compat.expect("flash compat");
    assert!(!flash_compat.supports_developer_role);
    assert!(!flash_compat.supports_store);
    assert!(!flash_compat.supports_strict_tools);
    assert_eq!(
        flash_compat.thinking_format,
        elfin_ir::ThinkingFormat::ReasoningContent
    );
    assert_eq!(
        flash_compat.max_tokens_field,
        elfin_ir::MaxTokensField::MaxTokens
    );
    assert!(flash_compat.supports_image_input);

    let reasoner = svc
        .resolve_model(&"deepseek-reasoner".into())
        .expect("deepseek-reasoner");
    let r_compat = reasoner.compat.expect("reasoner compat");
    assert!(!r_compat.supports_developer_role);
    assert_eq!(
        r_compat.thinking_format,
        elfin_ir::ThinkingFormat::ReasoningContent
    );
    assert!(!r_compat.supports_image_input);
}

#[test]
fn unified_catalog_ssot_covers_moonshot_kimi_and_claude4_specs() {
    let moonshot = lookup_provider_preset("moonshot").expect("moonshot preset");
    assert_eq!(
        moonshot
            .compat_by_api
            .get("openai-completions")
            .and_then(|v| v.get("thinking_format"))
            .and_then(|v| v.as_str()),
        Some("reasoning_content")
    );
    assert_eq!(
        lookup_provider_by_host("api.moonshot.ai").map(|p| p.name.as_str()),
        Some("moonshot")
    );
    assert_eq!(
        lookup_provider_by_model("kimi-k2.5").map(|p| p.name.as_str()),
        Some("moonshot")
    );
    let kimi = lookup_known_model("kimi-k2.5").expect("kimi-k2.5");
    assert!(kimi.reasoning);
    assert_eq!(kimi.context_window, 262_144);
    assert_eq!(kimi.max_tokens, 32_768);
    assert!(!kimi.supports_temperature);

    let sonnet4 = lookup_known_model("claude-sonnet-4-20250514").expect("claude-sonnet-4");
    assert_eq!(sonnet4.max_tokens, 64_000);
    assert_eq!(
        default_max_tokens_for_model("claude-sonnet-4-20250514", true),
        64_000
    );
    let opus45 = lookup_known_model("claude-opus-4-5").expect("claude-opus-4-5");
    assert_eq!(opus45.max_tokens, 64_000);
}

#[test]
fn context_compaction_and_degraded_fallback_render_clearly_in_cli_tui_and_json() {
    let normal_env = AgentEventEnvelope {
        v: 1,
        seq: 1,
        ts_ms: 100,
        session_id: "s".to_string(),
        run_id: "r".to_string(),
        event: AgentEvent::ContextCompacted {
            turn: 2,
            stage: CompactionStage::HardCompact,
            cut_at: Some(4),
            tokens_before: 4200,
            tokens_after: 1100,
            compaction_level: 0,
            summarizer_degraded: false,
        },
    };
    let degraded_env = AgentEventEnvelope {
        v: 1,
        seq: 2,
        ts_ms: 101,
        session_id: "s".to_string(),
        run_id: "r".to_string(),
        event: AgentEvent::ContextCompacted {
            turn: 3,
            stage: CompactionStage::HardCompact,
            cut_at: Some(6),
            tokens_before: 8400,
            tokens_after: 2100,
            compaction_level: 1,
            summarizer_degraded: true,
        },
    };
    let overflow_env = AgentEventEnvelope {
        v: 1,
        seq: 3,
        ts_ms: 102,
        session_id: "s".to_string(),
        run_id: "r".to_string(),
        event: AgentEvent::ContextOverflowRetry {
            turn: 3,
            attempt: 1,
            compaction_level: 1,
        },
    };

    let io = Arc::new(CaptureIo::default());
    let renderer = Renderer::new(io.clone(), ResolvedUiMode::Cli, false, false, false);
    let mut tr = renderer.start_turn();
    tr.on_event(&normal_env);
    tr.on_event(&degraded_env);
    tr.on_event(&overflow_env);
    let out = io.0.lock().expect("lock").clone();
    assert!(
        out.contains("[context compacted: hard_compact, 4200 -> 1100 tok]\n"),
        "{out}"
    );
    assert!(
        out.contains(
            "[context compacted: hard_compact, 8400 -> 2100 tok (degraded digest fallback)]\n"
        ),
        "{out}"
    );
    assert!(
        out.contains("[context overflow: retry #1 (level 1)]"),
        "{out}"
    );

    // TUI highlights degraded compaction with yellow warning style (ANSI 33).
    let tui_io = Arc::new(CaptureIo::default());
    let tui_renderer = Renderer::new(tui_io.clone(), ResolvedUiMode::Tui, true, false, false);
    let mut ttr = tui_renderer.start_turn();
    ttr.on_event(&degraded_env);
    let tui_out = tui_io.0.lock().expect("lock").clone();
    assert!(tui_out.contains("\x1b[33m"), "{tui_out}");
    assert!(tui_out.contains("(degraded digest fallback)"), "{tui_out}");

    // JSON emits full structured envelope including summarizer_degraded.
    let json_io = Arc::new(CaptureIo::default());
    let json_renderer = Renderer::new(json_io.clone(), ResolvedUiMode::Json, false, false, false);
    let mut jtr = json_renderer.start_turn();
    jtr.on_event(&degraded_env);
    let jout = json_io.0.lock().expect("lock").clone();
    assert!(jout.contains("\"context_compacted\""), "{jout}");
    assert!(jout.contains("\"summarizer_degraded\":true"), "{jout}");
}

#[test]
fn turn_withdrawn_renders_sanitized_note_and_resets_streaming_state() {
    let io = Arc::new(CaptureIo::default());
    let renderer = Renderer::new(io.clone(), ResolvedUiMode::Cli, false, true, false);
    let mut tr = renderer.start_turn();

    // Turn 1 streams thinking + tentative text, then gets withdrawn by steer.
    tr.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 1,
        ts_ms: 100,
        session_id: "s".to_string(),
        run_id: "r".to_string(),
        event: AgentEvent::ModelEvent {
            turn: 1,
            event: AssistantMessageEvent::Start {
                partial: elfin_ir::AssistantMessage::empty_for(
                    &elfin_ir::Model::openai_completions("m", "http://mock.local/v1"),
                ),
            },
        },
    });
    tr.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 2,
        ts_ms: 101,
        session_id: "s".to_string(),
        run_id: "r".to_string(),
        event: AgentEvent::ModelEvent {
            turn: 1,
            event: AssistantMessageEvent::ThinkingDelta {
                content_index: 0,
                delta: "draft thought".to_string(),
            },
        },
    });
    tr.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 3,
        ts_ms: 102,
        session_id: "s".to_string(),
        run_id: "r".to_string(),
        event: AgentEvent::ModelEvent {
            turn: 1,
            event: AssistantMessageEvent::TextDelta {
                content_index: 1,
                delta: "tentative draft".to_string(),
            },
        },
    });
    tr.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 4,
        ts_ms: 103,
        session_id: "s".to_string(),
        run_id: "r".to_string(),
        event: AgentEvent::TurnWithdrawn {
            turn: 1,
            reason: "steered\x1b[31m_by_user".to_string(),
            withdrawn_chars: 15,
        },
    });

    // Turn 2 streams clean replacement text — must print a fresh `assistant> ` prefix!
    tr.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 5,
        ts_ms: 104,
        session_id: "s".to_string(),
        run_id: "r".to_string(),
        event: AgentEvent::ModelEvent {
            turn: 2,
            event: AssistantMessageEvent::Start {
                partial: elfin_ir::AssistantMessage::empty_for(
                    &elfin_ir::Model::openai_completions("m", "http://mock.local/v1"),
                ),
            },
        },
    });
    tr.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 6,
        ts_ms: 105,
        session_id: "s".to_string(),
        run_id: "r".to_string(),
        event: AgentEvent::ModelEvent {
            turn: 2,
            event: AssistantMessageEvent::TextDelta {
                content_index: 0,
                delta: "final steered answer".to_string(),
            },
        },
    });

    let (text, _, err) = tr.finish();
    assert!(err.is_none());
    assert_eq!(
        text, "final steered answer",
        "withdrawn turn text must be rolled back from assistant_text"
    );
    let out = io.0.lock().expect("lock").clone();
    assert!(
        out.contains("[withdrawn turn 1: steered_by_user (15 chars)]"),
        "expected sanitized withdrawal status note, got: {out}"
    );
    assert!(
        !out.contains("\x1b[31m"),
        "ANSI escape must be stripped: {out}"
    );
    assert!(
        out.contains("assistant> final steered answer"),
        "subsequent turn must re-emit assistant prefix after reset: {out}"
    );
}

#[test]
fn turn_renderer_falls_back_to_done_message_when_no_text_delta_emitted() {
    let make_done = |txt: &str| {
        let mut msg = elfin_ir::AssistantMessage::empty_for(&elfin_ir::Model::openai_completions(
            "m",
            "http://mock.local/v1",
        ));
        msg.content.push(elfin_ir::ContentBlock::Text {
            text: txt.to_string(),
            phase: None,
            item_id: None,
            is_refusal: false,
        });
        AgentEventEnvelope {
            v: 1,
            seq: 1,
            ts_ms: 100,
            session_id: "s".to_string(),
            run_id: "r".to_string(),
            event: AgentEvent::ModelEvent {
                turn: 1,
                event: AssistantMessageEvent::Done {
                    reason: elfin_ir::StopReason::Stop,
                    message: msg,
                },
            },
        }
    };

    let io = Arc::new(CaptureIo::default());
    let renderer = Renderer::new(io.clone(), ResolvedUiMode::Cli, false, false, false);
    let mut tr = renderer.start_turn();
    tr.on_event(&make_done("final answer without delta"));
    let (text, _, _) = tr.finish();
    assert_eq!(text, "final answer without delta");
    let out = io.0.lock().expect("lock").clone();
    assert!(
        out.contains("assistant> final answer without delta"),
        "{out}"
    );

    // When TextDelta was already emitted, Done must NOT duplicate it.
    let io2 = Arc::new(CaptureIo::default());
    let renderer2 = Renderer::new(io2.clone(), ResolvedUiMode::Cli, false, false, false);
    let mut tr2 = renderer2.start_turn();
    tr2.on_event(&AgentEventEnvelope {
        v: 1,
        seq: 1,
        ts_ms: 100,
        session_id: "s".to_string(),
        run_id: "r".to_string(),
        event: AgentEvent::ModelEvent {
            turn: 1,
            event: AssistantMessageEvent::TextDelta {
                content_index: 0,
                delta: "streamed".to_string(),
            },
        },
    });
    tr2.on_event(&make_done("streamed"));
    let (text2, _, _) = tr2.finish();
    assert_eq!(text2, "streamed");
}

#[test]
fn turn_withdrawn_without_start_preserves_prior_turn_text_and_clears_pending_tool_args() {
    let io = Arc::new(CaptureIo::default());
    let renderer = Renderer::new(io.clone(), ResolvedUiMode::Cli, false, false, false);
    let mut tr = renderer.start_turn();

    let env = |seq: u64, event: AgentEvent| AgentEventEnvelope {
        v: 1,
        seq,
        ts_ms: 100 + seq,
        session_id: "s".to_string(),
        run_id: "r".to_string(),
        event,
    };

    // Turn 1 emits TextDelta directly after TurnStarted (no AssistantMessageEvent::Start).
    tr.on_event(&env(1, AgentEvent::TurnStarted { turn: 1 }));
    tr.on_event(&env(
        2,
        AgentEvent::ModelEvent {
            turn: 1,
            event: AssistantMessageEvent::TextDelta {
                content_index: 0,
                delta: "Turn 1 committed. ".to_string(),
            },
        },
    ));

    // Turn 2 emits TextDelta + ToolCallEnd WITHOUT AssistantMessageEvent::Start, then gets withdrawn.
    tr.on_event(&env(3, AgentEvent::TurnStarted { turn: 2 }));
    tr.on_event(&env(
        4,
        AgentEvent::ModelEvent {
            turn: 2,
            event: AssistantMessageEvent::TextDelta {
                content_index: 0,
                delta: "Turn 2 withdrawn draft".to_string(),
            },
        },
    ));
    tr.on_event(&env(
        5,
        AgentEvent::ModelEvent {
            turn: 2,
            event: AssistantMessageEvent::ToolCallEnd {
                content_index: 1,
                id: "tc_stale".to_string(),
                name: "read_file".to_string(),
                arguments: serde_json::json!({ "path": "withdrawn_secret.rs" }),
                raw_arguments: r#"{"path":"withdrawn_secret.rs"}"#.to_string(),
                parse_error: None,
            },
        },
    ));
    tr.on_event(&env(
        6,
        AgentEvent::TurnWithdrawn {
            turn: 2,
            reason: "steered".to_string(),
            withdrawn_chars: 22,
        },
    ));

    // Turn 3 emits final text; even if a tool result reuses the old id, stale pending_tool_args were cleared.
    tr.on_event(&env(7, AgentEvent::TurnStarted { turn: 3 }));
    tr.on_event(&env(
        8,
        AgentEvent::ModelEvent {
            turn: 3,
            event: AssistantMessageEvent::TextDelta {
                content_index: 0,
                delta: "Turn 3 final.".to_string(),
            },
        },
    ));
    tr.on_event(&env(
        9,
        AgentEvent::ToolCallFinished {
            turn: 3,
            result: elfin_ir::ToolResultMessage::new(
                "tc_stale",
                "read_file",
                vec![elfin_ir::UserContent::text("ok")],
                false,
                200,
            ),
            metadata: None,
        },
    ));

    let (text, _, err) = tr.finish();
    assert!(err.is_none());
    assert_eq!(
        text, "Turn 1 committed. Turn 3 final.",
        "TurnWithdrawn without Start must NEVER truncate Turn 1's committed text"
    );
    let out = io.0.lock().expect("lock").clone();
    assert!(
        !out.contains("withdrawn_secret.rs"),
        "pending_tool_args must be cleared on TurnWithdrawn: {out}"
    );
    assert!(
        renderer
            .folds()
            .snapshot()
            .iter()
            .all(|item| !item.body.contains("withdrawn_secret.rs")),
        "withdrawn tool arguments must not leak into subsequent tool fold entries"
    );
}

struct ScriptedIo {
    lines: Mutex<VecDeque<String>>,
    out: Mutex<String>,
    err: Mutex<String>,
}

impl ScriptedIo {
    fn new(lines: &[&str]) -> Self {
        Self {
            lines: Mutex::new(lines.iter().map(|s| (*s).to_string()).collect()),
            out: Mutex::new(String::new()),
            err: Mutex::new(String::new()),
        }
    }
}

impl TerminalIo for ScriptedIo {
    fn is_tty(&self) -> bool {
        false
    }
    fn write_out(&self, text: &str) {
        self.out.lock().expect("lock").push_str(text);
    }
    fn write_err(&self, text: &str) {
        self.err.lock().expect("lock").push_str(text);
    }
    fn flush(&self) {}
    fn read_line(
        &self,
        _cancel: corin::core::CancelToken,
    ) -> corin::core::BoxFuture<Result<Option<String>, String>> {
        let next = self.lines.lock().expect("lock").pop_front();
        Box::pin(async move { Ok(next) })
    }
}

#[tokio::test]
async fn ca_cert_flag_survives_live_settings_hot_reload() {
    let CliParseOutcome::Run(args) = CliArgs::parse_from([
        "--ca-cert".into(),
        "/etc/ssl/corp-proxy.pem".into(),
        "--provider".into(),
        "openai".into(),
        "--model".into(),
        "gpt-4o".into(),
    ])
    .expect("parse args") else {
        panic!("expected Run outcome");
    };
    let plugin_cfg = args.to_plugin_config();
    assert_eq!(
        plugin_cfg.ca_cert_path.as_deref(),
        Some("/etc/ssl/corp-proxy.pem")
    );

    let live_cfg = build_live_provider_config(
        &CliSettings {
            provider: Some("openai".into()),
            model: Some("gpt-4.1-mini".into()),
            ..CliSettings::default()
        },
        &[],
        plugin_cfg.ca_cert_path.as_deref(),
    )
    .expect("build_live_provider_config");
    assert_eq!(
        live_cfg.ca_cert_path.as_deref(),
        Some("/etc/ssl/corp-proxy.pem")
    );

    // End-to-end through CliPlugin + /settings model & /settings base_url hot-reload.
    let app = corin::core::App::new();
    let replay = Arc::new(elfin_provider::TapeReplayTransport::new(Vec::new()));
    app.plugin(
        Arc::new(elfin_provider::ProviderPlugin::with_transport(replay)),
        serde_json::json!({
            "providers": {
                "openai": { "api": "openai-completions", "base_url": "http://mock.local/v1", "api_key": "k" }
            },
            "models": { "gpt-4o": { "id": "gpt-4o", "provider": "openai" } },
            "default_model": "gpt-4o"
        }),
    )
    .await
    .expect("mount provider");
    app.plugin(
        Arc::new(elfin_engine::EnginePlugin::new()),
        serde_json::json!({ "default_model": "gpt-4o", "approval_mode": "allow_all" }),
    )
    .await
    .expect("mount engine");

    let captured_updates: Arc<Mutex<Vec<elfin_provider::ProviderPluginConfig>>> =
        Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured_updates);
    let updater: elfin_cli::ProviderConfigUpdater = Arc::new(move |cfg| {
        let cap = Arc::clone(&cap_clone);
        Box::pin(async move {
            cap.lock().expect("lock").push(cfg);
            Ok(())
        })
    });

    let io = Arc::new(ScriptedIo::new(&[
        "/settings model gpt-4.1-mini",
        "/settings base_url https://gateway.corp.local/v1",
        "/exit",
    ]));
    let mut cli_cfg_val = serde_json::to_value(plugin_cfg).expect("serialize CliPluginConfig");
    cli_cfg_val["mode"] = serde_json::json!("cli");
    cli_cfg_val["color"] = serde_json::json!(false);
    cli_cfg_val["settings_path"] = serde_json::Value::Null;

    app.plugin(
        Arc::new(
            CliPlugin::with_io(Arc::clone(&io) as Arc<dyn TerminalIo>)
                .with_provider_config_updater(Some(updater)),
        ),
        cli_cfg_val,
    )
    .await
    .expect("mount cli");

    let cli = CliService::of(&app.root).expect("cli service");
    let code = cli.run_interactive(false).await;
    assert_eq!(code, 0, "stderr={}", io.err.lock().expect("lock"));

    let updates = captured_updates.lock().expect("lock").clone();
    assert_eq!(updates.len(), 2, "expected 2 live settings reloads");
    assert_eq!(updates[0].default_model.as_deref(), Some("gpt-4.1-mini"));
    assert_eq!(
        updates[0].ca_cert_path.as_deref(),
        Some("/etc/ssl/corp-proxy.pem"),
        "/settings model must preserve --ca-cert"
    );
    assert_eq!(
        updates[1].ca_cert_path.as_deref(),
        Some("/etc/ssl/corp-proxy.pem"),
        "/settings base_url must preserve --ca-cert"
    );
    assert_eq!(
        updates[1].providers["openai"].base_url,
        "https://gateway.corp.local/v1"
    );
    app.close().await;
}

#[tokio::test]
async fn reasoning_cli_settings_headless_and_interactive_wire_parity() {
    use elfin_cli::settings::{apply_settings_to_args, load_settings_sync, ModelProfile};
    use elfin_ir::ReasoningSetting;
    use elfin_provider::{HttpTransport, ProviderPlugin, TapeEntry, TapeReplayTransport};
    use std::collections::BTreeMap;

    assert!(cli_help_text().contains("--reasoning <level>"));

    // 1. CLI parsing: explicit effort, explicit off, explicit default, and alias.
    let CliParseOutcome::Run(args_low) = CliArgs::parse_from([
        "--reasoning".into(),
        "low".into(),
        "--no-tools".into(),
        "--api-key".into(),
        "test-key".into(),
    ])
    .expect("parse --reasoning low") else {
        panic!("expected Run");
    };
    assert_eq!(args_low.reasoning, Some(ReasoningSetting::Low));
    assert!(args_low.reasoning_explicit);

    let CliParseOutcome::Run(mut args_default) = CliArgs::parse_from([
        "--reasoning-effort".into(),
        "default".into(),
        "--no-tools".into(),
    ])
    .expect("parse --reasoning-effort default") else {
        panic!("expected Run");
    };
    assert_eq!(args_default.reasoning, None);
    assert!(args_default.reasoning_explicit);

    // 2. settings.json alias (`reasoning_effort`) + profile fallback + CLI override precedence.
    let mut settings: CliSettings = serde_json::from_str(
        r#"{"provider":"deepseek","reasoning_effort":"high","active_profile":"p1","profiles":{"p1":{"provider":"deepseek","model":"deepseek-flash","reasoning":"xhigh"}}}"#,
    )
    .expect("deserialize reasoning_effort alias");
    assert_eq!(settings.reasoning, Some(ReasoningSetting::High));
    assert_eq!(
        settings.profiles["p1"].reasoning,
        Some(ReasoningSetting::XHigh)
    );

    let mut args_inherited = CliArgs::default();
    apply_settings_to_args(&mut args_inherited, &settings).expect("apply settings");
    assert_eq!(args_inherited.reasoning, Some(ReasoningSetting::High));

    // Explicit `--reasoning default` must NOT be overwritten by saved `reasoning: high`.
    apply_settings_to_args(&mut args_default, &settings).expect("apply settings");
    assert_eq!(args_default.reasoning, None);

    // Profile switch syncs top-level reasoning.
    settings.upsert_profile(
        "p2".into(),
        ModelProfile {
            provider: Some("deepseek".into()),
            model: Some("deepseek-chat".into()),
            reasoning: Some(ReasoningSetting::Off),
            ..ModelProfile::default()
        },
        true,
    );
    assert_eq!(settings.reasoning, Some(ReasoningSetting::Off));

    // 3. End-to-end headless DeepSeek wire verification (`low` and `off`).
    let sse_ok = || {
        let mut response_headers = BTreeMap::new();
        response_headers.insert("content-type".to_string(), "text/event-stream".to_string());
        TapeEntry {
            url: "https://api.deepseek.com/v1/chat/completions".to_string(),
            request_headers: BTreeMap::new(),
            request_body: String::new(),
            status: 200,
            response_headers,
            chunks: vec![
                b"data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":2,\"total_tokens\":12}}\n\n".to_vec(),
                b"data: [DONE]\n\n".to_vec(),
            ],
            send_error: None,
            stream_error: None,
        }
    };

    async fn mount_test_cli(
        args: &CliArgs,
        io: Arc<dyn TerminalIo>,
        replay: Arc<TapeReplayTransport>,
    ) -> corin::core::App {
        let app = corin::core::App::new();
        let transport: Arc<dyn HttpTransport> = replay;
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(transport)),
            build_provider_config(args),
        )
        .await
        .expect("mount provider");
        app.plugin(
            Arc::new(elfin_engine::EnginePlugin::new()),
            serde_json::json!({ "default_model": args.model, "approval_mode": "allow_all" }),
        )
        .await
        .expect("mount engine");
        let mut cli_cfg =
            serde_json::to_value(args.to_plugin_config()).expect("serialize CliPluginConfig");
        cli_cfg["mode"] = serde_json::json!("cli");
        cli_cfg["color"] = serde_json::json!(false);
        app.plugin(Arc::new(CliPlugin::with_io(io)), cli_cfg)
            .await
            .expect("mount cli");
        app
    }

    let replay_low = Arc::new(TapeReplayTransport::new(vec![sse_ok()]));
    let app_low = mount_test_cli(
        &args_low,
        Arc::new(CaptureIo::default()),
        Arc::clone(&replay_low),
    )
    .await;
    let cli_low = CliService::of(&app_low.root).expect("cli@1");
    let summary_low = cli_low.run_scripted(&["hi".into()], false).await;
    assert_eq!(summary_low.exit_code, 0, "err={:?}", summary_low.error);
    let body_low: serde_json::Value =
        serde_json::from_str(&replay_low.captured_requests()[0].2).expect("wire json");
    assert_eq!(
        body_low["reasoning_effort"], "low",
        "DeepSeek preset must forward reasoning_effort=low: {body_low}"
    );
    assert_eq!(
        body_low["thinking"],
        serde_json::json!({"type": "enabled"}),
        "DeepSeek preset must enable thinking when effort is set: {body_low}"
    );
    app_low.close().await;

    let CliParseOutcome::Run(args_off) = CliArgs::parse_from([
        "--reasoning".into(),
        "off".into(),
        "--no-tools".into(),
        "--api-key".into(),
        "test-key".into(),
    ])
    .expect("parse --reasoning off") else {
        panic!("expected Run");
    };
    let replay_off = Arc::new(TapeReplayTransport::new(vec![sse_ok()]));
    let app_off = mount_test_cli(
        &args_off,
        Arc::new(CaptureIo::default()),
        Arc::clone(&replay_off),
    )
    .await;
    let cli_off = CliService::of(&app_off.root).expect("cli@1");
    let summary_off = cli_off.run_scripted(&["hi".into()], false).await;
    assert_eq!(summary_off.exit_code, 0, "err={:?}", summary_off.error);
    let body_off: serde_json::Value =
        serde_json::from_str(&replay_off.captured_requests()[0].2).expect("wire json");
    assert!(
        body_off.get("reasoning_effort").is_none(),
        "`--reasoning off` must omit reasoning_effort: {body_off}"
    );
    assert_eq!(
        body_off["thinking"],
        serde_json::json!({"type": "disabled"}),
        "`--reasoning off` must emit thinking=disabled on DeepSeek: {body_off}"
    );
    app_off.close().await;

    // 4. End-to-end interactive `/reasoning max` persists to settings.json and applies on next turn.
    let tmp_settings = std::env::temp_dir().join(format!(
        "elfin_reasoning_settings_{}.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&tmp_settings);
    let args_int = CliArgs {
        workspace: None,
        api_key: Some("test-key".into()),
        settings_path: Some(tmp_settings.to_string_lossy().into_owned()),
        color: false,
        ..CliArgs::default()
    };
    let replay_int = Arc::new(TapeReplayTransport::new(vec![sse_ok()]));
    let io_int = Arc::new(ScriptedIo::new(&["/reasoning max", "hello", "/exit"]));
    let app_int = mount_test_cli(
        &args_int,
        Arc::clone(&io_int) as Arc<dyn TerminalIo>,
        Arc::clone(&replay_int),
    )
    .await;
    let cli_int = CliService::of(&app_int.root).expect("cli@1");
    let code_int = cli_int.run_interactive(false).await;
    assert_eq!(code_int, 0, "stderr={}", io_int.err.lock().expect("lock"));
    let body_int: serde_json::Value =
        serde_json::from_str(&replay_int.captured_requests()[0].2).expect("wire json");
    assert_eq!(
        body_int["reasoning_effort"], "max",
        "interactive `/reasoning max` must apply on the next prompt: {body_int}"
    );
    let persisted = load_settings_sync(&tmp_settings).expect("load persisted settings");
    assert_eq!(persisted.reasoning, Some(ReasoningSetting::Max));
    let _ = std::fs::remove_file(&tmp_settings);
    app_int.close().await;
}

#[tokio::test]
async fn third_party_openai_relay_preserves_model_compat_and_cli_aligns_tool_timeout() {
    use elfin_provider::adapters::{openai_completions::OpenAiCompletionsAdapter, ApiAdapter};

    // 1. `--provider openai --api openai-completions --base-url <relay> --model deepseek-v4.1-flash`
    //    must preserve DeepSeek compat (system role, max_tokens, reasoning_content, thinking).
    let ds_cfg = build_provider_config_value(
        ProviderPreset::OpenAi,
        "openai-completions",
        "http://1.95.7.203:3000/v1",
        Some("sk-relay"),
        "deepseek-v4.1-flash",
        &[],
    );
    let parsed: elfin_provider::ProviderPluginConfig =
        serde_json::from_value(ds_cfg).expect("valid ProviderPluginConfig");
    let svc = elfin_provider::ProviderService::new().expect("provider service");
    svc.apply_config(&parsed).expect("apply_config");
    let ds_model = svc
        .resolve_model(&"deepseek-v4.1-flash".into())
        .expect("resolve deepseek-v4.1-flash");
    let ds_compat = ds_model.compat.as_ref().expect("deepseek relay compat");
    assert!(!ds_compat.supports_developer_role);
    assert!(!ds_compat.supports_store);
    assert!(!ds_compat.supports_strict_tools);
    assert_eq!(
        ds_compat.max_tokens_field,
        elfin_ir::MaxTokensField::MaxTokens
    );
    assert_eq!(
        ds_compat.thinking_format,
        elfin_ir::ThinkingFormat::ReasoningContent
    );
    assert_eq!(ds_compat.thinking_enable_param.as_deref(), Some("thinking"));

    // Verify wire request sends role="system", max_tokens, reasoning_effort="max", and replays
    // reasoning_content on active tool-call turns.
    let ctx = elfin_ir::Context {
        system_prompt: Some("You are elfin.".to_string()),
        messages: vec![
            elfin_ir::Message::user_text("fix bug"),
            elfin_ir::Message::Assistant(elfin_ir::AssistantMessage {
                content: vec![
                    elfin_ir::ContentBlock::Thinking {
                        thinking: "designing fix".to_string(),
                        signature: None,
                        item_id: None,
                        is_summary: false,
                    },
                    elfin_ir::ContentBlock::ToolCall {
                        id: "c1".to_string(),
                        name: "read_file".to_string(),
                        arguments: serde_json::json!({"path": "a.go"}),
                        raw_arguments: r#"{"path":"a.go"}"#.to_string(),
                        parse_error: None,
                        incomplete: false,
                    },
                ],
                api: elfin_ir::Api::OpenAiCompletions,
                provider: "openai".to_string(),
                model: "deepseek-v4.1-flash".to_string(),
                usage: elfin_ir::Usage::default(),
                stop_reason: elfin_ir::StopReason::ToolUse,
                error_message: None,
                response_id: None,
                timestamp: 1,
            }),
            elfin_ir::Message::ToolResult(elfin_ir::ToolResultMessage::new(
                "c1",
                "read_file",
                vec![elfin_ir::UserContent::text("package main")],
                false,
                2,
            )),
        ],
        tools: Vec::new(),
        tool_choice: None,
    };
    let built = OpenAiCompletionsAdapter
        .build_request(
            &ds_model,
            &ctx,
            &elfin_provider::StreamOptions {
                max_tokens: Some(65_536),
                reasoning_effort: Some(elfin_ir::ReasoningEffort::Max),
                ..Default::default()
            },
            None,
        )
        .expect("build wire request");
    assert_eq!(built.payload["messages"][0]["role"], "system");
    assert_eq!(built.payload["max_tokens"], 65_536);
    assert!(built.payload.get("max_completion_tokens").is_none());
    assert!(built.payload.get("store").is_none());
    assert_eq!(built.payload["reasoning_effort"], "max");
    assert_eq!(
        built.payload["thinking"],
        serde_json::json!({"type": "enabled"})
    );
    assert_eq!(
        built.payload["messages"][2]["reasoning_content"],
        "designing fix"
    );

    // 2. Uncataloged model on third-party relay (e.g. Qwen3 on vLLM) also gets system role +
    //    max_tokens + same-model reasoning_content replay.
    let qwen_cfg = build_provider_config_value(
        ProviderPreset::OpenAi,
        "openai-completions",
        "http://localhost:8000/v1",
        Some("sk-local"),
        "qwen3-235b-a22b",
        &[],
    );
    let qwen_parsed: elfin_provider::ProviderPluginConfig =
        serde_json::from_value(qwen_cfg).expect("valid qwen config");
    let qwen_svc = elfin_provider::ProviderService::new().expect("provider service");
    qwen_svc.apply_config(&qwen_parsed).expect("apply qwen");
    let qwen_model = qwen_svc
        .resolve_model(&"qwen3-235b-a22b".into())
        .expect("resolve qwen");
    let qwen_compat = qwen_model.compat.as_ref().expect("qwen relay compat");
    assert!(!qwen_compat.supports_developer_role);
    assert_eq!(
        qwen_compat.max_tokens_field,
        elfin_ir::MaxTokensField::MaxTokens
    );

    // 3. CLI aligns engine `default_tool_timeout_ms` with
    //    `ToolsPluginConfig::max_shell_timeout_ms` (185s > 180s) instead of clamping at 60s.
    let tools_defaults = elfin_tools::ToolsPluginConfig::default();
    let expected_timeout = tools_defaults.recommended_engine_tool_timeout_ms();
    assert!(expected_timeout > tools_defaults.max_shell_timeout_ms);
    let ws = std::env::temp_dir().join(format!("elfin_cli_timeout_align_{}", std::process::id()));
    std::fs::create_dir_all(&ws).expect("create temp ws");
    let args = CliArgs {
        workspace: Some(ws.to_string_lossy().into_owned()),
        api_key: Some("test-key".into()),
        sandbox_mode: elfin_ir::SandboxModeKind::Off,
        no_web: true,
        no_hooks: true,
        no_skills: true,
        session_dir: None,
        color: false,
        ..CliArgs::default()
    };
    let with_tools = elfin_cli::app::build_engine_plugin_config(&args, Some(expected_timeout));
    assert_eq!(with_tools["default_tool_timeout_ms"], expected_timeout);
    let parsed_engine_cfg: elfin_engine::EnginePluginConfig =
        serde_json::from_value(with_tools).expect("valid EnginePluginConfig");
    assert_eq!(
        parsed_engine_cfg.default_tool_timeout_ms,
        Some(expected_timeout)
    );
    let without_tools = elfin_cli::app::build_engine_plugin_config(&args, None);
    assert!(without_tools.get("default_tool_timeout_ms").is_none());

    let app = elfin_cli::bootstrap_app_with_trust(&args, Arc::new(CaptureIo::default()), None)
        .await
        .expect("bootstrap_app_with_trust");
    assert!(app.root.get(elfin_engine::ENGINE_SERVICE_KEY).is_some());
    app.close().await;
    let _ = std::fs::remove_dir_all(&ws);
}
