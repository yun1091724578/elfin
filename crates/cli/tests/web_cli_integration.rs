//! CLI integration tests for `web@1`: `--no-web`, `settings.json` persistence, `/web` slash
//! commands, `ToolResultDetails` rendering, and graceful warning degradation on invalid web config.

use corin::core::sync::Mutex as SyncMutex;
use elfin_cli::commands::{parse_slash_command, SlashCommand};
use elfin_cli::config::{CliArgs, CliParseOutcome, ResolvedUiMode};
use elfin_cli::settings::{apply_settings_to_args, CliSettings};
use elfin_cli::tool_display::summarize_tool_metadata;
use elfin_cli::{bootstrap_app, TerminalIo};
use elfin_ir::{ToolResultDetails, WebSearchResultRef, WEB_SERVICE_KEY};
use elfin_web::{
    SearchProviderConfig, WebFetchMode, WebPluginConfig, WebSearchConfig, WebSearchMode,
};
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Default)]
struct CaptureIo {
    err: SyncMutex<String>,
}

impl TerminalIo for CaptureIo {
    fn is_tty(&self) -> bool {
        false
    }
    fn write_out(&self, _s: &str) {}
    fn write_err(&self, s: &str) {
        self.err.lock().push_str(s);
    }
    fn flush(&self) {}
    fn read_line(
        &self,
        _cancel: corin::core::CancelToken,
    ) -> corin::core::BoxFuture<Result<Option<String>, String>> {
        Box::pin(async { Ok(None) })
    }
}

#[test]
fn parses_no_web_flag_and_web_slash_commands() {
    let parsed = CliArgs::parse_from(["--no-web".to_string()]).expect("parse --no-web");
    match parsed {
        CliParseOutcome::Run(args) => assert!(args.no_web),
        other => panic!("expected Run, got {other:?}"),
    }

    assert_eq!(parse_slash_command("/web"), Some(SlashCommand::Web(None)));
    assert_eq!(
        parse_slash_command("/web status"),
        Some(SlashCommand::Web(Some("status".to_string())))
    );
    assert_eq!(
        parse_slash_command("/web OFF"),
        Some(SlashCommand::Web(Some("off".to_string())))
    );
    assert_eq!(
        parse_slash_command("/web search"),
        Some(SlashCommand::Web(Some("search".to_string())))
    );
}

#[test]
fn settings_json_roundtrips_web_config_and_tool_display_summarizes_web_details() {
    let mut cfg = WebPluginConfig::default();
    cfg.search.mode = WebSearchMode::Auto;
    cfg.fetch.mode = WebFetchMode::On;
    cfg.fetch.max_tokens = 8000;
    let settings = CliSettings {
        web: Some(cfg.clone()),
        ..Default::default()
    };
    let raw = serde_json::to_string(&settings).expect("serialize settings");
    let decoded: CliSettings = serde_json::from_str(&raw).expect("deserialize settings");
    assert_eq!(decoded.web, Some(cfg));

    let mut args = CliArgs::default();
    apply_settings_to_args(&mut args, &decoded).expect("apply settings");
    assert_eq!(
        args.web_config.as_ref().map(|w| w.fetch.max_tokens),
        Some(8000)
    );

    let search_meta = ToolResultDetails::WebSearch {
        provider: "exa".to_string(),
        query: "corin rust".to_string(),
        hits: 3,
        filtered_out: 1,
        truncated: false,
        results: vec![WebSearchResultRef {
            title: "Corin".to_string(),
            url: "https://example.org/corin".to_string(),
        }],
    }
    .to_value();
    let search_summary = summarize_tool_metadata(Some(&search_meta)).expect("search summary");
    assert!(search_summary.contains("3 hit(s) via exa"));
    assert!(search_summary.contains("1 filtered"));

    let fetch_meta = ToolResultDetails::WebFetch {
        url: "https://example.org/a".to_string(),
        final_url: "https://example.org/a".to_string(),
        status: 200,
        content_type: "text/html".to_string(),
        bytes: 1234,
        truncated: true,
        cache_hit: true,
        redirect_to: None,
    }
    .to_value();
    let fetch_summary = summarize_tool_metadata(Some(&fetch_meta)).expect("fetch summary");
    assert!(fetch_summary.contains("HTTP 200"));
    assert!(fetch_summary.contains("cached"));
    assert!(fetch_summary.contains("truncated"));
    let _ = ResolvedUiMode::Cli;
}

#[tokio::test]
async fn cli_degrades_with_warning_when_web_credential_missing_and_respects_no_web() {
    let ws = std::env::temp_dir().join(format!("elfin-cli-web-degrade-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&ws);

    // 1. Missing credential env var warns and degrades gracefully without failing CLI startup
    let mut providers = BTreeMap::new();
    providers.insert(
        "tav".to_string(),
        SearchProviderConfig::Tavily {
            api_key_env: "ELFIN_NONEXISTENT_TAVILY_KEY_FOR_TEST".to_string(),
        },
    );
    let bad_web = WebPluginConfig {
        search: WebSearchConfig {
            mode: WebSearchMode::Provider,
            provider: Some("tav".to_string()),
            providers,
            ..Default::default()
        },
        ..Default::default()
    };

    let io = Arc::new(CaptureIo::default());
    let mut args = CliArgs {
        workspace: Some(ws.to_string_lossy().into_owned()),
        sandbox_mode: elfin_ir::SandboxModeKind::Off,
        api_key: Some("sk-test-dummy".to_string()),
        api_key_explicit: true,
        web_config: Some(bad_web),
        ..Default::default()
    };

    let app = bootstrap_app(&args, Arc::clone(&io) as Arc<dyn TerminalIo>)
        .await
        .expect("CLI startup must degrade gracefully on missing web credential");
    assert!(
        app.root.get(WEB_SERVICE_KEY).is_none(),
        "web@1 must not be mounted after preflight failure"
    );
    let captured = io.err.lock().clone();
    assert!(
        captured.contains("[web warning]"),
        "expected warning on stderr, got: {captured}"
    );
    app.close().await;

    // 2. --no-web skips mounting web@1 cleanly with no warning
    let io2 = Arc::new(CaptureIo::default());
    args.web_config = None;
    args.no_web = true;
    let app2 = bootstrap_app(&args, Arc::clone(&io2) as Arc<dyn TerminalIo>)
        .await
        .expect("--no-web startup");
    assert!(app2.root.get(WEB_SERVICE_KEY).is_none());
    assert!(!io2.err.lock().contains("[web warning]"));
    app2.close().await;

    // 3. Default CLI startup with tools mounts web@1 cleanly
    let io3 = Arc::new(CaptureIo::default());
    args.no_web = false;
    let app3 = bootstrap_app(&args, Arc::clone(&io3) as Arc<dyn TerminalIo>)
        .await
        .expect("default CLI startup mounts web@1");
    assert!(app3.root.get(WEB_SERVICE_KEY).is_some());
    app3.close().await;

    let _ = std::fs::remove_dir_all(&ws);
}
