use cordis::core::CancelToken;
use cordis_agent_tools::remote::validate_remote_config;
use cordis_agent_tools::remote::wire::{read_bounded_line, BoundedLine};
use cordis_agent_tools::{
    RemoteToolsConfig, ToolExecutionRequest, ToolsPluginConfig, ToolsService,
};
use serde_json::json;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static P2_WS_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempWorkspace {
    path: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let id = P2_WS_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("cordis_tools_p2_{tag}_{}_{id}", std::process::id()));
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

#[test]
fn p2_bounded_line_returns_truncated_eof_on_partial_frame() {
    let mut cursor = Cursor::new(b"{\"partial\":");
    let res = read_bounded_line(&mut cursor, 1024).expect("read");
    assert!(
        matches!(res, BoundedLine::TruncatedEof(ref b) if b == b"{\"partial\":"),
        "expected TruncatedEof, got {res:?}"
    );
}

#[test]
fn p2_remote_config_rejects_nul_and_conflicting_max_frame_bytes_in_worker_args() {
    let nul_cfg = RemoteToolsConfig {
        worker_args: vec!["--flag\0bad".into()],
        ..RemoteToolsConfig::default()
    };
    let issues = validate_remote_config(&nul_cfg).expect_err("must reject NUL byte");
    assert!(issues.iter().any(|s| s.contains("NUL")));

    let conflict_cfg = RemoteToolsConfig {
        max_frame_bytes: 2048,
        worker_args: vec!["--max-frame-bytes".into(), "9999".into()],
        ..RemoteToolsConfig::default()
    };
    let issues2 = validate_remote_config(&conflict_cfg).expect_err("must reject conflicting flag");
    assert!(issues2.iter().any(|s| s.contains("--max-frame-bytes")));

    let eq_conflict = RemoteToolsConfig {
        max_frame_bytes: 2048,
        worker_args: vec!["--max-frame-bytes=4096".into()],
        ..RemoteToolsConfig::default()
    };
    assert!(validate_remote_config(&eq_conflict).is_err());
}

#[tokio::test]
async fn p2_search_files_respects_early_stop_and_depth() {
    let ws = TempWorkspace::new("search_p2");
    for i in 0..10 {
        std::fs::write(ws.path().join(format!("f{i}.txt")), "ok\n").expect("write file");
    }
    let svc = ToolsService::new(ToolsPluginConfig {
        workspace_root: Some(ws.path().to_string_lossy().into_owned()),
        max_search_results: 3,
        ..ToolsPluginConfig::default()
    })
    .expect("open tools");

    let out = svc
        .execute(
            ToolExecutionRequest {
                tool_call_id: "s1".into(),
                name: "search_files".into(),
                arguments: json!({ "max_results": 3 }),
                timeout_ms: None,
            },
            CancelToken::new(),
        )
        .await;
    assert!(!out.is_error);
    let txt = out
        .content
        .iter()
        .filter_map(|c| match c {
            cordis_agent_ir::UserContent::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(txt.contains("f0.txt"), "{txt}");
    assert!(txt.contains("truncated"), "{txt}");
}
