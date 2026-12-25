//! Non-functional E2E tests for `elfin-session` bounded index scanning (`R2-P0-4` / `NEW-7`):
//! - A malformed multi-megabyte JSONL line without `\n` must never cause unbounded line allocation
//!   in `read_session_summary_bounded`;
//! - Normal user messages quoting `"kind":"header"` in their text must still be counted and shown
//!   in `list_sessions` summaries.

use corin::core::App;
use elfin_contracts::SessionContractClient;
use elfin_ir::{Message, SessionAppend, SessionAppendRequest};
use elfin_session::SessionPlugin;
use serde_json::json;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static SEQ: AtomicU64 = AtomicU64::new(1);

#[tokio::test]
async fn list_sessions_bounds_oversized_lines_and_counts_messages_mentioning_header_kind() {
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "elfin_session_idx_bounded_{}_{id}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let app = App::new();
    app.plugin(
        Arc::new(SessionPlugin::new()),
        json!({ "data_dir": dir.to_string_lossy().into_owned() }),
    )
    .await
    .expect("mount session@1");

    let client = SessionContractClient::new(&app.root);
    // 1. Append a valid message whose text happens to quote `"kind":"header"`.
    client
        .append(SessionAppendRequest {
            session_id: "s-header-quote".to_string(),
            expected_version: 0,
            delta: SessionAppend {
                messages: vec![Message::user_text(
                    r#"inspect JSONL line with "kind":"header" marker"#,
                )],
                ..Default::default()
            },
        })
        .await
        .expect("append header-quote session");

    // 2. Append a valid message to another session, then append a raw 2 MiB single line without `\n`.
    client
        .append(SessionAppendRequest {
            session_id: "s-giant-line".to_string(),
            expected_version: 0,
            delta: SessionAppend {
                messages: vec![Message::user_text("first normal message")],
                ..Default::default()
            },
        })
        .await
        .expect("append giant-line seed");

    // Locate the actual `.jsonl` file for `s-giant-line` and append a 2 MiB line with no newline.
    let giant_file = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            p.extension().is_some_and(|e| e == "jsonl")
                && std::fs::read_to_string(p).is_ok_and(|raw| raw.contains("first normal message"))
        })
        .expect("locate s-giant-line jsonl file");
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&giant_file)
            .unwrap();
        let junk = vec![b'X'; 2 * 1024 * 1024];
        f.write_all(&junk).unwrap();
    }

    // 3. Append a legitimate oversized (>256 KiB) append line to verify cheap prefix counting
    //    still works without full-line heap allocation.
    client
        .append(SessionAppendRequest {
            session_id: "s-oversized-append".to_string(),
            expected_version: 0,
            delta: SessionAppend {
                messages: vec![Message::user_text("seed before giant tool result")],
                ..Default::default()
            },
        })
        .await
        .expect("append seed");
    client
        .append(SessionAppendRequest {
            session_id: "s-oversized-append".to_string(),
            expected_version: 1,
            delta: SessionAppend {
                messages: vec![Message::user_text("A".repeat(300 * 1024))],
                ..Default::default()
            },
        })
        .await
        .expect("append oversized valid message");

    let list = client.list().await.expect("session@1::list");
    let header_summary = list
        .summaries
        .iter()
        .find(|s| s.session_id == "s-header-quote")
        .expect("s-header-quote summary");
    assert_eq!(
        header_summary.message_count, 1,
        "valid user message quoting \"kind\":\"header\" must not be skipped"
    );
    assert!(
        header_summary.preview.contains("inspect JSONL line"),
        "preview should reflect user message, got: {:?}",
        header_summary.preview
    );

    let giant_summary = list
        .summaries
        .iter()
        .find(|s| s.session_id == "s-giant-line")
        .expect("s-giant-line summary");
    assert_eq!(giant_summary.message_count, 1);
    assert!(giant_summary.preview.contains("first normal message"));

    let oversized_append_summary = list
        .summaries
        .iter()
        .find(|s| s.session_id == "s-oversized-append")
        .expect("s-oversized-append summary");
    assert_eq!(
        oversized_append_summary.message_count, 2,
        "oversized valid append line must still be counted cheaply via bounded prefix"
    );
    assert!(oversized_append_summary
        .preview
        .contains("seed before giant tool result"));

    app.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}
