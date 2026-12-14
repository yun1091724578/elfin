use elfin_cli::catalog::{
    default_max_tokens_for_model, lookup_known_model, lookup_provider_by_host,
    lookup_provider_by_model, lookup_provider_preset,
};
use elfin_cli::config::{
    build_provider_config, cli_help_text, resolve_ca_cert_path_with, CliArgs, CliParseOutcome,
    ProviderPreset, ResolvedUiMode,
};
use elfin_cli::io::TerminalIo;
use elfin_cli::render::Renderer;
use elfin_engine::{AgentEvent, AgentEventEnvelope, AssistantMessageEvent, CompactionStage};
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
