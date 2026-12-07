//! Built-in deterministic offline golden evaluation suite covering core agent capabilities.

use crate::types::{EvalAssertion, EvalCase};
use std::collections::BTreeMap;

const ONE_BY_ONE_PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE,
    0x42, 0x60, 0x82,
];

fn sse_tool_calls(calls: &[(&str, &str, &str)], id: &str) -> String {
    let mut tcs = Vec::new();
    for (idx, (tc_id, name, args_json)) in calls.iter().enumerate() {
        tcs.push(serde_json::json!({
            "index": idx,
            "id": tc_id,
            "type": "function",
            "function": {
                "name": name,
                "arguments": args_json
            }
        }));
    }
    let chunk1 = serde_json::json!({
        "id": id,
        "choices": [{
            "index": 0,
            "delta": { "role": "assistant", "tool_calls": tcs },
            "finish_reason": serde_json::Value::Null
        }]
    });
    let chunk2 = serde_json::json!({
        "id": id,
        "choices": [{ "index": 0, "delta": {}, "finish_reason": "tool_calls" }],
        "usage": { "prompt_tokens": 12, "completion_tokens": 6 }
    });
    format!("data: {chunk1}\n\ndata: {chunk2}\n\ndata: [DONE]\n\n")
}

fn sse_text(content: &str, id: &str) -> String {
    let chunk1 = serde_json::json!({
        "id": id,
        "choices": [{
            "index": 0,
            "delta": { "role": "assistant", "content": content },
            "finish_reason": serde_json::Value::Null
        }]
    });
    let chunk2 = serde_json::json!({
        "id": id,
        "choices": [{ "index": 0, "delta": {}, "finish_reason": "stop" }],
        "usage": { "prompt_tokens": 15, "completion_tokens": 4 }
    });
    format!("data: {chunk1}\n\ndata: {chunk2}\n\ndata: [DONE]\n\n")
}

pub fn builtin_golden_suite() -> Vec<EvalCase> {
    vec![
        EvalCase {
            id: "fs_read_and_edit".to_string(),
            category: "file_ops".to_string(),
            workspace_files: BTreeMap::from([("notes.txt".to_string(), b"alpha\nbeta\n".to_vec())]),
            enable_shell: false,
            approval_mode: "allow_all".to_string(),
            pre_allowed_tools: Vec::new(),
            use_persistent_session: false,
            prompts: vec!["Read notes.txt and replace beta with gamma.".to_string()],
            scripted_sse: vec![
                sse_tool_calls(&[("t1", "read_file", r#"{"path":"notes.txt"}"#)], "c1"),
                sse_tool_calls(
                    &[(
                        "t2",
                        "edit_file",
                        r#"{"path":"notes.txt","old_text":"beta","new_text":"gamma"}"#,
                    )],
                    "c2",
                ),
                sse_text("updated notes.txt", "c3"),
            ],
            assertions: vec![
                EvalAssertion::FinalOutputContains("updated notes.txt".to_string()),
                EvalAssertion::WorkspaceFileContains {
                    path: "notes.txt".to_string(),
                    needle: "gamma".to_string(),
                },
                EvalAssertion::TraceRecorded {
                    name: "tools@1.execute_stream".to_string(),
                },
            ],
            max_turns: 6,
            max_tool_calls: 6,
        },
        EvalCase {
            id: "parallel_search_and_read".to_string(),
            category: "multi_tool".to_string(),
            workspace_files: BTreeMap::from([
                ("src/a.rs".to_string(), b"fn alpha() {}\n".to_vec()),
                ("src/b.rs".to_string(), b"fn beta() {}\n".to_vec()),
            ]),
            enable_shell: false,
            approval_mode: "allow_all".to_string(),
            pre_allowed_tools: Vec::new(),
            use_persistent_session: false,
            prompts: vec!["Search and read both files.".to_string()],
            scripted_sse: vec![
                sse_tool_calls(
                    &[
                        ("p1", "search_files", r#"{"query":"alpha"}"#),
                        ("p2", "read_file", r#"{"path":"src/b.rs"}"#),
                    ],
                    "m1",
                ),
                sse_text("found alpha and beta", "m2"),
            ],
            assertions: vec![
                EvalAssertion::FinalOutputContains("found alpha and beta".to_string()),
                EvalAssertion::MaxTurnsAtMost(2),
            ],
            max_turns: 4,
            max_tool_calls: 6,
        },
        EvalCase {
            id: "approval_fail_closed_then_allow".to_string(),
            category: "governance".to_string(),
            workspace_files: BTreeMap::from([("app.txt".to_string(), b"v1".to_vec())]),
            enable_shell: false,
            approval_mode: "fail_closed_writes".to_string(),
            pre_allowed_tools: vec!["read_file".to_string()],
            use_persistent_session: false,
            prompts: vec!["Try editing app.txt without write approval.".to_string()],
            scripted_sse: vec![
                sse_tool_calls(
                    &[(
                        "g1",
                        "edit_file",
                        r#"{"path":"app.txt","old_text":"v1","new_text":"v2"}"#,
                    )],
                    "g1",
                ),
                sse_text("edit blocked as expected", "g2"),
            ],
            assertions: vec![
                EvalAssertion::ToolResultErrorContains {
                    tool_name: "edit_file".to_string(),
                    needle: "fail-closed".to_string(),
                },
                EvalAssertion::TraceRecorded {
                    name: "approval@1.decide".to_string(),
                },
                EvalAssertion::WorkspaceFileContains {
                    path: "app.txt".to_string(),
                    needle: "v1".to_string(),
                },
            ],
            max_turns: 4,
            max_tool_calls: 4,
        },
        EvalCase {
            id: "session_persist_and_fork".to_string(),
            category: "session".to_string(),
            workspace_files: BTreeMap::new(),
            enable_shell: false,
            approval_mode: "allow_all".to_string(),
            pre_allowed_tools: Vec::new(),
            use_persistent_session: true,
            prompts: vec!["Remember code 42.".to_string()],
            scripted_sse: vec![sse_text("stored 42", "s1")],
            assertions: vec![
                EvalAssertion::FinalOutputContains("stored 42".to_string()),
                EvalAssertion::SessionForkSafe,
                EvalAssertion::TraceRecorded {
                    name: "session@1.append".to_string(),
                },
            ],
            max_turns: 3,
            max_tool_calls: 2,
        },
        EvalCase {
            id: "multimodal_read_image".to_string(),
            category: "multimodal".to_string(),
            workspace_files: BTreeMap::from([("pixel.png".to_string(), ONE_BY_ONE_PNG.to_vec())]),
            enable_shell: false,
            approval_mode: "allow_all".to_string(),
            pre_allowed_tools: Vec::new(),
            use_persistent_session: false,
            prompts: vec!["Inspect pixel.png".to_string()],
            scripted_sse: vec![
                sse_tool_calls(&[("i1", "read_image", r#"{"path":"pixel.png"}"#)], "im1"),
                sse_text("image loaded", "im2"),
            ],
            assertions: vec![
                EvalAssertion::FinalOutputContains("image loaded".to_string()),
                EvalAssertion::SessionMessageContainsImage,
            ],
            max_turns: 4,
            max_tool_calls: 4,
        },
        EvalCase {
            id: "budget_and_error_recovery".to_string(),
            category: "resilience".to_string(),
            workspace_files: BTreeMap::new(),
            enable_shell: false,
            approval_mode: "allow_all".to_string(),
            pre_allowed_tools: Vec::new(),
            use_persistent_session: false,
            prompts: vec!["Try reading missing file then finish.".to_string()],
            scripted_sse: vec![
                sse_tool_calls(&[("r1", "read_file", r#"{"path":"missing.txt"}"#)], "re1"),
                sse_text("recovered from missing file", "re2"),
            ],
            assertions: vec![
                EvalAssertion::FinalOutputContains("recovered from missing file".to_string()),
                EvalAssertion::ToolResultErrorContains {
                    tool_name: "read_file".to_string(),
                    needle: "missing.txt".to_string(),
                },
            ],
            max_turns: 3,
            max_tool_calls: 2,
        },
    ]
}
