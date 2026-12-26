use super::*;
use elfin_ir::{Api, AssistantMessage, StopReason, ToolErrorKind, Usage};
use serde_json::json;

fn tool_asst(calls: &[(&str, &str, Value)]) -> Message {
    Message::Assistant(AssistantMessage {
        content: calls
            .iter()
            .map(|(id, name, args)| ContentBlock::ToolCall {
                id: (*id).to_string(),
                name: (*name).to_string(),
                arguments: args.clone(),
                raw_arguments: args.to_string(),
                parse_error: None,
                incomplete: false,
            })
            .collect(),
        api: Api::OpenAiCompletions,
        provider: "p".to_string(),
        model: "m".to_string(),
        usage: Usage::default(),
        stop_reason: StopReason::ToolUse,
        error_message: None,
        response_id: None,
        timestamp: 1,
    })
}

fn tool_err(call_id: &str, name: &str, text: &str) -> Message {
    Message::ToolResult(elfin_ir::ToolResultMessage::new(
        call_id.to_string(),
        name.to_string(),
        vec![UserContent::text(text)],
        true,
        2,
    ))
}

fn tool_ok(call_id: &str, name: &str, text: &str) -> Message {
    Message::ToolResult(elfin_ir::ToolResultMessage::new(
        call_id.to_string(),
        name.to_string(),
        vec![UserContent::text(text)],
        false,
        2,
    ))
}

#[test]
fn canonical_json_and_consecutive_identical_call_streak() {
    let history = vec![
        Message::user_text("go"),
        tool_asst(&[("c1", "read_file", json!({ "b": 2, "a": 1 }))]),
        tool_asst(&[("c2", "read_file", json!({ "a": 1, "b": 2 }))]),
        tool_asst(&[("c3", "read_file", json!({ "a": 1, "b": 2 }))]),
    ];
    assert_eq!(
        count_consecutive_identical_calls(&history, "c3", "read_file", &json!({ "b": 2, "a": 1 })),
        2
    );
    assert_eq!(
        count_consecutive_identical_calls(&history, "c2", "read_file", &json!({ "a": 1, "b": 2 })),
        1
    );
}

#[test]
fn doom_loop_detects_period2_oscillation_and_ignores_synthetic_markers() {
    let history = vec![
        Message::user_text("go"),
        tool_asst(&[("c1", "read_file", json!({ "p": "a" }))]),
        tool_asst(&[("c2", "edit_file", json!({ "p": "b" }))]),
        Message::synthetic_user_text("<tool_call_truncated>note</tool_call_truncated>", 2),
        tool_asst(&[("c3", "read_file", json!({ "p": "a" }))]),
        tool_asst(&[("c4", "edit_file", json!({ "p": "b" }))]),
        tool_asst(&[("c5", "read_file", json!({ "p": "a" }))]),
        tool_asst(&[("c6", "edit_file", json!({ "p": "b" }))]),
        tool_asst(&[("c7", "read_file", json!({ "p": "a" }))]),
    ];
    assert_eq!(
        count_consecutive_identical_calls(&history, "c7", "read_file", &json!({ "p": "a" })),
        3
    );
    assert_eq!(
        count_consecutive_identical_calls(&history, "c5", "read_file", &json!({ "p": "a" })),
        2
    );
}

#[test]
fn doom_loop_detects_period3_to_6_cycles() {
    let history = vec![
        Message::user_text("go"),
        tool_asst(&[("c1", "read_file", json!({ "p": "a" }))]),
        tool_asst(&[("c2", "edit_file", json!({ "p": "a", "v": 1 }))]),
        tool_asst(&[("c3", "shell", json!({ "cmd": "cargo check" }))]),
        tool_asst(&[("c4", "read_file", json!({ "p": "a" }))]),
        tool_asst(&[("c5", "edit_file", json!({ "p": "a", "v": 1 }))]),
        tool_asst(&[("c6", "shell", json!({ "cmd": "cargo check" }))]),
        tool_asst(&[("c7", "read_file", json!({ "p": "a" }))]),
        tool_asst(&[("c8", "edit_file", json!({ "p": "a", "v": 1 }))]),
        tool_asst(&[("c9", "shell", json!({ "cmd": "cargo check" }))]),
        tool_asst(&[("c10", "read_file", json!({ "p": "a" }))]),
    ];
    assert_eq!(
        count_consecutive_identical_calls(&history, "c10", "read_file", &json!({ "p": "a" })),
        3
    );
}

#[test]
fn doom_loop_detects_repeated_normalized_error_signatures_across_arg_tweaks() {
    let history = vec![
        Message::user_text("fix build"),
        tool_asst(&[("c1", "shell", json!({ "cmd": "cargo test --a" }))]),
        tool_err(
            "c1",
            "shell",
            "error[E0425]: cannot find value `foo` at src/lib.rs:12:5 (pid 1001)",
        ),
        tool_asst(&[("c2", "shell", json!({ "cmd": "cargo test --b" }))]),
        tool_err(
            "c2",
            "shell",
            "error[E0425]: cannot find value `foo` at src/lib.rs:18:9 (pid 2042)",
        ),
        tool_asst(&[("c3", "shell", json!({ "cmd": "cargo test --c" }))]),
        tool_err(
            "c3",
            "shell",
            "error[E0425]: cannot find value `foo` at src/lib.rs:24:3 (pid 9999)",
        ),
        tool_asst(&[("c4", "shell", json!({ "cmd": "cargo test --d" }))]),
    ];
    assert_eq!(
        count_consecutive_identical_calls(
            &history,
            "c4",
            "shell",
            &json!({ "cmd": "cargo test --d" })
        ),
        3
    );
}

#[test]
fn doom_loop_does_not_misclassify_test_stdout_unknown_field_as_schema_error() {
    // Regression for review P1-1: a failing `cargo test` whose stdout contains `"unknown field"`
    // or `"missing field"` must NEVER be classified as a tool-argument schema error (which would
    // skip detector (c) and let repeated identical test failures bypass doom-loop governance).
    let test_err = "[exit_code=1, shell=direct]\nthread 'tests::parse_cfg' panicked at src/cfg.rs:42:10:\ncalled `Result::unwrap()` on an `Err` value: Error(\"unknown field `bogus`, expected `name`\")";
    let history = vec![
        Message::user_text("run tests"),
        tool_asst(&[("t1", "shell", json!({ "command": "cargo test --a" }))]),
        tool_err("t1", "shell", test_err),
        tool_asst(&[("t2", "shell", json!({ "command": "cargo test --b" }))]),
        tool_err("t2", "shell", test_err),
        tool_asst(&[("t3", "shell", json!({ "command": "cargo test --c" }))]),
        tool_err("t3", "shell", test_err),
        tool_asst(&[("t4", "shell", json!({ "command": "cargo test --d" }))]),
    ];
    assert_eq!(
        count_consecutive_identical_calls(
            &history,
            "t4",
            "shell",
            &json!({ "command": "cargo test --d" })
        ),
        3,
        "test output containing `unknown field` must still be caught by error-signature detector (c)"
    );

    // Structured ToolErrorKind::InvalidArguments IS governed by interleaved detector (d).
    let mut tr1 = elfin_ir::ToolResultMessage::new(
        "s1",
        "edit_file",
        vec![UserContent::text(
            "invalid edit_file arguments: unknown field `old_str`",
        )],
        true,
        2,
    )
    .with_error_kind(ToolErrorKind::InvalidArguments);
    let mut tr2 = tr1.clone();
    tr2.tool_call_id = "s2".to_string();
    let mut tr3 = tr1.clone();
    tr3.tool_call_id = "s3".to_string();
    tr1.tool_call_id = "s1".to_string();
    let schema_history = vec![
        Message::user_text("edit"),
        tool_asst(&[("s1", "edit_file", json!({ "path": "a.rs", "old_str": "x" }))]),
        Message::ToolResult(tr1),
        tool_asst(&[("ok1", "read_file", json!({ "path": "a.rs" }))]),
        tool_ok("ok1", "read_file", "fn main() {}"),
        tool_asst(&[("s2", "edit_file", json!({ "path": "b.rs", "old_str": "y" }))]),
        Message::ToolResult(tr2),
        tool_asst(&[("s3", "edit_file", json!({ "path": "c.rs", "old_str": "z" }))]),
        Message::ToolResult(tr3),
        tool_asst(&[("s4", "edit_file", json!({ "path": "d.rs", "old_str": "w" }))]),
    ];
    assert_eq!(
        count_consecutive_identical_calls(
            &schema_history,
            "s4",
            "edit_file",
            &json!({ "path": "d.rs", "old_str": "w" })
        ),
        3
    );
    assert_eq!(
        count_consecutive_identical_calls(
            &schema_history,
            "s4",
            "edit_file",
            &json!({ "path": "d.rs", "edits": [{"old_text": "w", "new_text": "v"}] })
        ),
        0,
        "fixed call removing offending key must score 0 immediately"
    );
}

#[test]
fn doom_loop_detects_same_file_edit_churn_without_progress_and_allows_clean_edits() {
    let churn_history = vec![
        Message::user_text("edit"),
        tool_asst(&[(
            "e1",
            "edit_file",
            json!({ "path": "./src/main.rs", "v": 1 }),
        )]),
        tool_err("e1", "edit_file", "old_text not found near line 10"),
        tool_asst(&[("e2", "edit_file", json!({ "path": "src/main.rs", "v": 2 }))]),
        tool_err("e2", "edit_file", "old_text mismatch at line 20"),
        tool_asst(&[("e3", "edit_file", json!({ "path": "src\\main.rs", "v": 3 }))]),
        tool_err("e3", "edit_file", "patch failed"),
        tool_asst(&[("e4", "edit_file", json!({ "path": "src/main.rs", "v": 4 }))]),
    ];
    assert_eq!(
        count_consecutive_identical_calls(
            &churn_history,
            "e4",
            "edit_file",
            &json!({ "path": "src/main.rs", "v": 4 })
        ),
        3
    );

    let clean_history = vec![
        Message::user_text("refactor"),
        tool_asst(&[("e1", "edit_file", json!({ "path": "src/main.rs", "v": 1 }))]),
        tool_ok("e1", "edit_file", "ok"),
        tool_asst(&[("e2", "edit_file", json!({ "path": "src/main.rs", "v": 2 }))]),
        tool_ok("e2", "edit_file", "ok"),
        tool_asst(&[("e3", "edit_file", json!({ "path": "src/main.rs", "v": 3 }))]),
        tool_ok("e3", "edit_file", "ok"),
        tool_asst(&[("e4", "edit_file", json!({ "path": "src/main.rs", "v": 4 }))]),
    ];
    assert_eq!(
        count_consecutive_identical_calls(
            &clean_history,
            "e4",
            "edit_file",
            &json!({ "path": "src/main.rs", "v": 4 })
        ),
        0
    );
}

#[test]
fn doom_loop_allows_five_iteration_tdd_and_different_commands_while_catching_stuck_loop() {
    let header = format!(
        "============================= test session starts ==============================\n\
         platform linux -- Python 3.13.9, pytest-8.3.0, pluggy-1.5.0\n\
         rootdir: /workspace/repo\n\
         plugins: anyio-4.0.0, cov-5.0.0\n{}\n",
        "collecting ... ".repeat(15)
    );
    let is_ro = |name: &str| matches!(name, "read_file" | "search_files");

    // (a) 5-iteration TDD (edit -> failing pytest x4 -> edit -> pytest): NEVER denied.
    let mut tdd = vec![Message::user_text("fix foo.py")];
    for i in 1..=4 {
        let e_id = format!("e{i}");
        let t_id = format!("t{i}");
        tdd.push(tool_asst(&[(
            &e_id,
            "edit_file",
            json!({ "path": "foo.py", "v": i }),
        )]));
        assert_eq!(
            count_consecutive_identical_calls_with_meta(
                &tdd,
                &e_id,
                "edit_file",
                &json!({ "path": "foo.py", "v": i }),
                is_ro,
            ),
            0,
            "edit iteration {i} must not trigger churn"
        );
        tdd.push(tool_ok(&e_id, "edit_file", "ok"));
        tdd.push(tool_asst(&[(
            &t_id,
            "shell",
            json!({ "command": "pytest" }),
        )]));
        let pytest_streak = count_consecutive_identical_calls_with_meta(
            &tdd,
            &t_id,
            "shell",
            &json!({ "command": "pytest" }),
            is_ro,
        );
        assert!(
            pytest_streak <= 1,
            "pytest iteration {i} after successful edit must not accumulate error streak (got {pytest_streak})"
        );
        tdd.push(tool_err(
            &t_id,
            "shell",
            &format!("{header}FAILED test_foo.py::test_case_{i} - AssertionError: case {i}"),
        ));
    }
    tdd.push(tool_asst(&[(
        "e5",
        "edit_file",
        json!({ "path": "foo.py", "v": 5 }),
    )]));
    assert_eq!(
        count_consecutive_identical_calls_with_meta(
            &tdd,
            "e5",
            "edit_file",
            &json!({ "path": "foo.py", "v": 5 }),
            is_ro,
        ),
        0
    );
    tdd.push(tool_ok("e5", "edit_file", "ok"));
    tdd.push(tool_asst(&[(
        "t5",
        "shell",
        json!({ "command": "pytest" }),
    )]));
    let t5_streak = count_consecutive_identical_calls_with_meta(
        &tdd,
        "t5",
        "shell",
        &json!({ "command": "pytest" }),
        is_ro,
    );
    assert!(
        t5_streak <= 1,
        "5th TDD pytest run must stay well below doom-loop limit (got {t5_streak})"
    );

    // (b) 3 failing pytest runs with the SAME command & identical 500B header but distinct
    // tail failures must NOT collide even without intervening edits.
    let mut distinct_tails = vec![Message::user_text("probe failures")];
    for (idx, failure) in [
        "AssertionError: alpha mismatch",
        "ValueError: beta invalid",
        "KeyError: gamma missing",
    ]
    .iter()
    .enumerate()
    {
        let id = format!("d{idx}");
        distinct_tails.push(tool_asst(&[(
            &id,
            "shell",
            json!({ "command": "pytest", "attempt": idx }),
        )]));
        distinct_tails.push(tool_err(&id, "shell", &format!("{header}FAILED {failure}")));
    }
    distinct_tails.push(tool_asst(&[(
        "d3",
        "shell",
        json!({ "command": "pytest", "attempt": 3 }),
    )]));
    assert_eq!(
        count_consecutive_identical_calls_with_meta(
            &distinct_tails,
            "d3",
            "shell",
            &json!({ "command": "pytest", "attempt": 3 }),
            is_ro,
        ),
        1,
        "identical pytest headers with distinct tail failures must not collide"
    );

    // (c) 3 consecutive identical failing `pytest` calls with ZERO edits in between:
    // caught cleanly on 4th `pytest`, does NOT block `shell("git status")` / `git diff`,
    // and `[TOOL_DENIED]` never feeds back into a lockout.
    let same_err = format!("{header}FAILED test_foo.py::test_same - AssertionError: boom");
    let mut stuck = vec![Message::user_text("run tests")];
    for i in 1..=3 {
        let id = format!("p{i}");
        stuck.push(tool_asst(&[(&id, "shell", json!({ "command": "pytest" }))]));
        stuck.push(tool_err(&id, "shell", &same_err));
        if i == 1 {
            stuck.push(tool_asst(&[(
                "r1",
                "read_file",
                json!({ "path": "foo.py" }),
            )]));
            stuck.push(tool_ok("r1", "read_file", "def foo(): pass"));
        }
    }
    stuck.push(tool_asst(&[(
        "p4",
        "shell",
        json!({ "command": "pytest" }),
    )]));
    assert_eq!(
        count_consecutive_identical_calls_with_meta(
            &stuck,
            "p4",
            "shell",
            &json!({ "command": "pytest" }),
            is_ro,
        ),
        3
    );
    stuck.push(tool_err(
        "p4",
        "shell",
        "[TOOL_DENIED] doom-loop guard blocked `shell`",
    ));
    stuck.push(tool_asst(&[(
        "g1",
        "shell",
        json!({ "command": "git status" }),
    )]));
    assert_eq!(
        count_consecutive_identical_calls_with_meta(
            &stuck,
            "g1",
            "shell",
            &json!({ "command": "git status" }),
            is_ro,
        ),
        0,
        "different command `git status` must NOT be blocked by failing pytest streak"
    );
    stuck.push(tool_ok("g1", "shell", "M foo.py"));
    stuck.push(tool_asst(&[(
        "g2",
        "shell",
        json!({ "command": "git diff" }),
    )]));
    assert_eq!(
        count_consecutive_identical_calls_with_meta(
            &stuck,
            "g2",
            "shell",
            &json!({ "command": "git diff" }),
            is_ro,
        ),
        0
    );
}

#[test]
fn doom_loop_blocks_both_parallel_siblings_after_three_identical_errors() {
    let is_ro = |name: &str| name == "read_file";
    let history = vec![
        Message::user_text("read missing file"),
        tool_asst(&[(
            "r1",
            "read_file",
            json!({ "path": "missing.rs", "offset": 1 }),
        )]),
        tool_err("r1", "read_file", "No such file or directory: missing.rs"),
        tool_asst(&[(
            "r2",
            "read_file",
            json!({ "path": "missing.rs", "offset": 2 }),
        )]),
        tool_err("r2", "read_file", "No such file or directory: missing.rs"),
        tool_asst(&[(
            "r3",
            "read_file",
            json!({ "path": "missing.rs", "offset": 3 }),
        )]),
        tool_err("r3", "read_file", "No such file or directory: missing.rs"),
        // Parallel batch [call1, call2]: neither has a ToolResult yet when dispatched.
        tool_asst(&[
            (
                "call1",
                "read_file",
                json!({ "path": "missing.rs", "offset": 4 }),
            ),
            (
                "call2",
                "read_file",
                json!({ "path": "missing.rs", "offset": 5 }),
            ),
        ]),
    ];
    assert_eq!(
        count_consecutive_identical_calls_with_meta(
            &history,
            "call1",
            "read_file",
            &json!({ "path": "missing.rs", "offset": 4 }),
            is_ro,
        ),
        3,
        "first parallel sibling must observe 3 prior identical errors"
    );
    assert_eq!(
        count_consecutive_identical_calls_with_meta(
            &history,
            "call2",
            "read_file",
            &json!({ "path": "missing.rs", "offset": 5 }),
            is_ro,
        ),
        3,
        "second parallel sibling must NOT bypass doom-loop due to unresolved in-flight call1"
    );
}

#[test]
fn doom_loop_tolerates_bounded_readonly_pending_polls_without_disabling_cap() {
    let is_ro = |name: &str| name == "poll_bg";
    let args = json!({ "proc_id": "proc_1", "wait_for_exit": true });
    let mut history = vec![Message::user_text("wait for background build")];
    for i in 1..=4 {
        let cid = format!("p{i}");
        history.push(tool_asst(&[(&cid, "poll_bg", args.clone())]));
        let mut tr = elfin_ir::ToolResultMessage::new(
            cid,
            "poll_bg".to_string(),
            vec![UserContent::text(format!(
                "proc_id=proc_1 status=running duration_ms={}",
                i * 30_000
            ))],
            false,
            i as u64,
        );
        tr.check = Some(elfin_ir::CheckObservation::Pending);
        history.push(Message::ToolResult(tr));
    }
    history.push(tool_asst(&[("p5", "poll_bg", args.clone())]));
    let after_4 =
        count_consecutive_identical_calls_with_meta(&history, "p5", "poll_bg", &args, is_ro);
    assert!(
        after_4 < 3,
        "4 read-only Pending polls must NOT trip the 3-call doom-loop lockout (got {after_4})"
    );

    // Replace trailing p5 with completed Pending results up to 9 total -> must still hit >= 3!
    history.pop();
    for i in 5..=9 {
        let cid = format!("p{i}");
        history.push(tool_asst(&[(&cid, "poll_bg", args.clone())]));
        let mut tr = elfin_ir::ToolResultMessage::new(
            cid,
            "poll_bg".to_string(),
            vec![UserContent::text("status=running")],
            false,
            i as u64,
        );
        tr.check = Some(elfin_ir::CheckObservation::Pending);
        history.push(Message::ToolResult(tr));
    }
    history.push(tool_asst(&[("p10", "poll_bg", args.clone())]));
    let after_9 =
        count_consecutive_identical_calls_with_meta(&history, "p10", "poll_bg", &args, is_ro);
    assert!(
        after_9 >= 3,
        "runaway Pending polling must remain bounded and trigger doom-loop at 9 polls (got {after_9})"
    );
}

#[test]
fn informed_edits_require_new_arguments_and_a_fresh_read_of_every_target() {
    let patch = |n| json!({"input":format!("*** Begin Patch\n*** Update File: a.rs\n@@\n-old\n+{n}\n*** Update File: b.rs\n@@\n-x\n+y\n*** End Patch")});
    let score = |history: &[Message], n| {
        count_consecutive_identical_calls_with_meta(history, "next", "change", &patch(n), |name| {
            name == "inspect"
        })
    };
    let mut history = vec![];
    for n in 0..6 {
        let id = format!("e{n}");
        history.push(tool_asst(&[(&id, "change", patch(n))]));
        history.push(tool_err(&id, "change", "context mismatch"));
        assert_eq!(score(&history, 9), n + 1);
        let read = format!("r{n}");
        history.push(tool_asst(&[(
            &read,
            "inspect",
            json!({"path":"a.rs","query":"search"}),
        )]));
        history.push(tool_ok(&read, "inspect", "a.rs"));
        history.push(tool_asst(&[(
            &format!("s{n}"),
            "inspect",
            json!({"path":"a.rs"}),
        )]));
        let mut result = tool_ok(&format!("s{n}"), "inspect", "contents");
        if let Message::ToolResult(tr) = &mut result {
            tr.file_reads.push(elfin_ir::FileReadReceipt::Stamp(
                elfin_ir::FileReadFingerprint {
                    path: "./b.rs".into(),
                    len: 1,
                    content_hash: 1,
                    lf_normalized_hash: 1,
                },
            ));
        }
        history.push(result);
        assert_eq!(score(&history, 9), n + 1);
        history.push(tool_asst(&[(
            &format!("t{n}"),
            "inspect",
            json!({"path":"./a.rs"}),
        )]));
        history.push(tool_ok(&format!("t{n}"), "inspect", "contents"));
        assert_eq!(score(&history, 9), if n < 5 { n.div_ceil(2) } else { 6 });
        assert_eq!(score(&history, 0), n + 1);
    }
}
