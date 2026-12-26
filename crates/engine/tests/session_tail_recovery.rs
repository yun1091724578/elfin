mod common;

use common::{mount_engine, openai_text_tape, provider_cfg_oai};
use corin::core::App;
use elfin_engine::{
    EngineErrorKind, EnginePlugin, InMemorySessionStore, RunRequest, RunStatus, SessionAppend,
    SessionStore, TOOL_OUTCOME_UNKNOWN_PREFIX,
};
use elfin_ir::{
    Api, AssistantMessage, ContentBlock, Message, StopReason, ToolResultMessage, UserContent,
};
use elfin_provider::{ProviderPlugin, TapeReplayTransport};
use std::sync::Arc;

fn batch(ids: &[&str], results: &[&str]) -> Vec<Message> {
    let mut messages = vec![Message::user_text("start")];
    if !ids.is_empty() {
        messages.push(Message::Assistant(AssistantMessage {
            content: ids
                .iter()
                .map(|id| ContentBlock::ToolCall {
                    id: id.to_string(),
                    name: "step".into(),
                    arguments: serde_json::json!({}),
                    raw_arguments: "{}".into(),
                    parse_error: None,
                    incomplete: false,
                })
                .collect(),
            api: Api::OpenAiCompletions,
            provider: "oai".into(),
            model: "m".into(),
            usage: Default::default(),
            stop_reason: StopReason::ToolUse,
            error_message: None,
            response_id: None,
            timestamp: 1,
        }));
    }
    messages.extend(results.iter().map(|id| {
        Message::ToolResult(ToolResultMessage::new(
            *id,
            "step",
            vec![UserContent::text("already done")],
            false,
            2,
        ))
    }));
    messages
}

async fn resume_tail(messages: Vec<Message>, valid: bool) -> Vec<Message> {
    let app = App::new();
    let store = Arc::new(InMemorySessionStore::new());
    store
        .append(
            "tail",
            0,
            SessionAppend {
                messages: messages.clone(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let tape = Arc::new(TapeReplayTransport::new(vec![openai_text_tape(
        "ok", "stop", 10, 1,
    )]));
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(tape.clone())),
        provider_cfg_oai(),
    )
    .await
    .unwrap();
    let engine = mount_engine(
        &app,
        EnginePlugin::new().with_session_store(store.clone()),
        common::allow_all_cfg(),
    )
    .await;
    let res = engine.run(RunRequest::resume("tail"), None).await.unwrap();
    let saved = store.load("tail").await.unwrap().unwrap();
    app.close().await;
    if valid {
        assert_eq!(res.status, RunStatus::Completed, "{:?}", res.error);
        assert_eq!(tape.captured_requests().len(), 1);
        assert_eq!(&saved.messages[..messages.len()], messages);
        elfin_ir::validate_safe_session_prefix(&saved.messages).unwrap();
    } else {
        assert_eq!(
            tape.captured_requests().len(),
            0,
            "malformed tail reached provider"
        );
        assert_eq!(res.status, RunStatus::Failed);
        assert_eq!(res.error.unwrap().kind, EngineErrorKind::Protocol);
        assert_eq!(saved.version, 1);
        assert_eq!(saved.messages, messages);
    }
    saved.messages
}

#[tokio::test]
async fn partial_batch_keeps_existing_result_and_marks_only_missing_call_unknown() {
    let saved = resume_tail(batch(&["a", "b"], &["a"]), true).await;
    let Message::ToolResult(result) = &saved[3] else {
        panic!("missing recovered result")
    };
    assert_eq!(result.tool_call_id, "b");
    assert_eq!(
        result.error_kind,
        Some(elfin_ir::ToolErrorKind::OutcomeUnknown)
    );
    assert!(result.is_error);
    assert!(
        matches!(&result.content[0], UserContent::Text { text } if text.starts_with(TOOL_OUTCOME_UNKNOWN_PREFIX))
    );
}

#[tokio::test]
async fn complete_results_in_reverse_order_need_no_repair() {
    let messages = batch(&["a", "b"], &["b", "a"]);
    let expected_len = messages.len() + 1; // Only the new assistant reply.
    let saved = resume_tail(messages, true).await;
    assert_eq!(saved.len(), expected_len);
}

#[tokio::test]
async fn duplicate_result_is_not_a_partial_batch() {
    resume_tail(batch(&["a", "b"], &["a", "a"]), false).await;
}

#[tokio::test]
async fn foreign_result_is_not_a_partial_batch() {
    resume_tail(batch(&["a", "b"], &["other"]), false).await;
}

#[tokio::test]
async fn result_without_an_assistant_is_rejected() {
    resume_tail(batch(&[], &["other"]), false).await;
}

#[tokio::test]
async fn ambiguous_call_ids_are_not_repaired_by_guessing() {
    resume_tail(batch(&["a", "a"], &["a"]), false).await;
}
