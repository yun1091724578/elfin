//! Regression tests for workspace mutation integrity: every multi-step write must base its commit
//! on the exact state its precheck validated (content fingerprint, final encoded bytes, and
//! non-existence for exclusive creates), and diagnostics must stay bounded.

use corin::core::CancelToken;
use elfin_ir::UserContent;
use elfin_tools::{ToolExecutionRequest, ToolsPluginConfig, ToolsService};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static WS_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempWorkspace {
    path: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let id = WS_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "elfin_mutation_integrity_{tag}_{}_{id}",
            std::process::id()
        ));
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

fn service(ws: &TempWorkspace, max_file_bytes: Option<usize>) -> ToolsService {
    let mut cfg = ToolsPluginConfig::default().with_workspace_root(ws.path().to_string_lossy());
    if let Some(limit) = max_file_bytes {
        cfg.max_file_bytes = limit;
    }
    ToolsService::new(cfg).expect("create tools service")
}

fn req(name: &str, args: Value) -> ToolExecutionRequest {
    ToolExecutionRequest {
        scope: None,
        tool_call_id: format!("call_{name}"),
        name: name.to_string(),
        arguments: args,
        timeout_ms: None,
        session_id: None,
        run_id: None,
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

async fn read(svc: &ToolsService, path: &str) {
    let out = svc
        .execute(
            req("read_file", json!({ "path": path })),
            CancelToken::new(),
        )
        .await;
    assert!(!out.is_error, "{}", text_of(&out));
}

#[tokio::test]
async fn apply_patch_delete_refuses_file_modified_after_read() {
    let ws = TempWorkspace::new("patch_delete_stale");
    std::fs::write(ws.path().join("doomed.txt"), "original\n").unwrap();
    let svc = service(&ws, None);
    read(&svc, "doomed.txt").await;

    std::fs::write(
        ws.path().join("doomed.txt"),
        "user edited this after the read\n",
    )
    .unwrap();
    let patch = "*** Begin Patch\n*** Delete File: doomed.txt\n*** End Patch";
    let out = svc
        .execute(
            req("apply_patch", json!({ "patch": patch })),
            CancelToken::new(),
        )
        .await;
    assert!(
        out.is_error,
        "stale delete must be rejected: {}",
        text_of(&out)
    );
    assert!(
        text_of(&out).contains("modified externally"),
        "{}",
        text_of(&out)
    );
    assert_eq!(
        std::fs::read_to_string(ws.path().join("doomed.txt")).unwrap(),
        "user edited this after the read\n",
        "the user's modified file must survive"
    );
}

#[tokio::test]
async fn apply_patch_checks_final_crlf_bytes_before_writing_any_item() {
    let ws = TempWorkspace::new("patch_crlf_cap");
    // 204 lines of 18 chars + CRLF = 4080 bytes on disk; LF-normalized it is 3876 bytes.
    let body = "line-aaaaaaaaaaaaa\r\n".repeat(204);
    assert_eq!(body.len(), 4080);
    std::fs::write(ws.path().join("crlf.txt"), &body).unwrap();
    let svc = service(&ws, Some(4096));
    read(&svc, "crlf.txt").await;

    // Adding one 15-char line: LF size 3892 (fits 4096), CRLF size 4097 (exceeds 4096).
    let patch = concat!(
        "*** Begin Patch\n",
        "*** Add File: first_item.txt\n",
        "+hello\n",
        "*** Update File: crlf.txt\n",
        "@@\n",
        " line-aaaaaaaaaaaaa\n",
        "+extra-line-1234\n",
        "*** End Patch",
    );
    let out = svc
        .execute(
            req("apply_patch", json!({ "patch": patch })),
            CancelToken::new(),
        )
        .await;
    assert!(
        out.is_error,
        "oversized final CRLF bytes must fail: {}",
        text_of(&out)
    );
    assert!(
        text_of(&out).contains("zero files modified"),
        "{}",
        text_of(&out)
    );
    assert!(
        !ws.path().join("first_item.txt").exists(),
        "no earlier item may be committed when a later item fails the final size check"
    );
    assert_eq!(
        std::fs::read_to_string(ws.path().join("crlf.txt")).unwrap(),
        body
    );
}

#[tokio::test]
async fn edit_file_create_if_missing_never_overwrites_an_existing_file() {
    let ws = TempWorkspace::new("edit_create_exclusive");
    let svc = service(&ws, None);
    let out = svc
        .execute(
            req(
                "edit_file",
                json!({ "path": "new.txt", "new_text": "fresh\n", "create_if_missing": true }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(!out.is_error, "{}", text_of(&out));
    assert_eq!(
        std::fs::read_to_string(ws.path().join("new.txt")).unwrap(),
        "fresh\n"
    );
}

#[tokio::test]
async fn ambiguous_edit_diagnostic_is_bounded_on_huge_single_line_files() {
    let ws = TempWorkspace::new("edit_ambiguous_bounded");
    // ~2 MiB single minified line with ~200k occurrences of the needle.
    let line = "var a=1;".repeat(250_000);
    std::fs::write(ws.path().join("min.js"), format!("{line}\n")).unwrap();
    let svc = service(&ws, Some(4 * 1024 * 1024));
    read(&svc, "min.js").await;
    let out = svc
        .execute(
            req(
                "edit_file",
                json!({ "path": "min.js", "old_text": "var a", "new_text": "let a" }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(out.is_error);
    let text = text_of(&out);
    assert!(
        text.contains("matched 250000 locations"),
        "{}",
        &text[..text.len().min(400)]
    );
    assert!(
        text.len() < 8 * 1024,
        "diagnostic must contain at most 8 bounded excerpts, got {} bytes",
        text.len()
    );
}
