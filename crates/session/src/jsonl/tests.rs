use super::*;
use elfin_ir::{
    AssistantMessage, CompactionCheckpoint, ContentBlock, Message, StopReason, ToolResultMessage,
    Usage, UserContent,
};
use std::sync::atomic::Ordering;

fn cp(covered: usize, pruned: usize, summary: &str, ts: u64) -> CompactionCheckpoint {
    CompactionCheckpoint {
        covered_until: covered,
        pruned_until: pruned,
        summary: summary.to_string(),
        created_at_ms: ts,
        folded_min_bytes: None,
        preserved_skills_frozen: None,
    }
}

#[test]
fn no_repeated_vacuum_thrash_past_75_percent_when_nothing_is_reclaimable() {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("elfin_no_thrash_{}_{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = SessionPluginConfig::new(dir.to_string_lossy())
        .with_fsync(false)
        .with_max_session_file_bytes(4096);
    let store = JsonlSessionStore::open(&cfg).unwrap();

    // 1. Out-of-bounds covered_until is validated to 0 before entering SessionMetaCache.
    let mut oob = SessionAppend::default();
    oob.messages.push(Message::user_text("hello"));
    oob.set_compaction = Some(Some(cp(99, 0, "oob", 1)));
    store.append("oob-covered", 0, oob).unwrap();
    assert_eq!(
        store
            .meta_cache
            .peek_raw("oob-covered")
            .unwrap()
            .covered_until,
        0
    );

    // 2. Compaction landing on ToolResult past 75% returns Ok(None) once, records the
    //    no-reclaim watermark, and subsequent appends skip futile full-file vacuum re-reads.
    let sid = "thrash-guard";
    let call = Message::Assistant(AssistantMessage {
        content: vec![ContentBlock::ToolCall {
            id: "tc1".into(),
            name: "read_file".into(),
            arguments: serde_json::json!({}),
            raw_arguments: "{}".into(),
            incomplete: false,
            parse_error: None,
        }],
        api: elfin_ir::Api::OpenAiCompletions,
        provider: "test".into(),
        model: "test-model".into(),
        stop_reason: StopReason::ToolUse,
        usage: Usage::default(),
        timestamp: 1,
        error_message: None,
        response_id: None,
    });
    let tool_res = Message::ToolResult(ToolResultMessage::new(
        "tc1",
        "read_file",
        vec![UserContent::text("x".repeat(1250))],
        false,
        2,
    ));
    let mut ver = store
        .append(
            sid,
            0,
            SessionAppend {
                messages: vec![call, tool_res],
                ..Default::default()
            },
        )
        .unwrap();
    ver = store
        .append(
            sid,
            ver,
            SessionAppend {
                messages: vec![Message::user_text("b".repeat(1350))],
                set_compaction: Some(Some(cp(1, 0, "lands-on-tool-result", 3))),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(std::fs::metadata(store.session_path(sid)).unwrap().len() >= 3072);
    let reads = store.vacuum_read_count.load(Ordering::Relaxed);
    assert_eq!(reads, 1);
    let cached = store.meta_cache.peek_raw(sid).unwrap();
    assert_eq!(cached.covered_until, 0);
    assert!(cached.last_vacuum_no_reclaim_len.is_some());

    for i in 0..5 {
        ver = store
            .append(
                sid,
                ver,
                SessionAppend {
                    messages: vec![Message::user_text(format!("m{i}"))],
                    ..Default::default()
                },
            )
            .unwrap();
    }
    assert_eq!(store.vacuum_read_count.load(Ordering::Relaxed), reads);

    // 3. New valid compaction resets watermark and reclaims superseded history cleanly.
    let before = std::fs::metadata(store.session_path(sid)).unwrap().len();
    store
        .append(
            sid,
            ver,
            SessionAppend {
                set_compaction: Some(Some(cp(3, 3, "valid-summary", 4))),
                ..Default::default()
            },
        )
        .unwrap();
    let after = std::fs::metadata(store.session_path(sid)).unwrap().len();
    assert!(after < before / 2, "before={before}, after={after}");
    assert!(store
        .meta_cache
        .peek_raw(sid)
        .unwrap()
        .last_vacuum_no_reclaim_len
        .is_none());
    let _ = std::fs::remove_dir_all(&dir);
}
