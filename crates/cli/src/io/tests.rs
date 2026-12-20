use super::*;
use serde_json::json;

#[test]
fn format_approval_preview_renders_bounded_diff_write_delete_and_shell() {
    let edit_preview = format_approval_preview(
        "edit_file",
        &json!({ "path": "src/lib.rs", "old_text": "before", "new_text": "after" }),
    )
    .expect("edit preview");
    assert!(edit_preview.contains("[diff] src/lib.rs"), "{edit_preview}");
    assert!(edit_preview.contains("- before"), "{edit_preview}");
    assert!(edit_preview.contains("+ after"), "{edit_preview}");

    let write_preview = format_approval_preview(
        "write_file",
        &json!({ "path": "a.txt", "content": "l1\nl2" }),
    )
    .expect("write preview");
    assert!(write_preview.contains("[write] a.txt"), "{write_preview}");
    assert!(write_preview.contains("+ l1"), "{write_preview}");

    let del_preview = format_approval_preview("delete_file", &json!({ "path": "tmp.txt" }))
        .expect("delete preview");
    assert!(del_preview.contains("[delete] - tmp.txt"), "{del_preview}");

    let sh_preview = format_approval_preview("shell", &json!({ "command": "cargo test" }))
        .expect("shell preview");
    assert!(sh_preview.contains("$ cargo test"), "{sh_preview}");
    let compare = format_approval_preview(
        "shell",
        &json!({
             "command":"python","argv":["-"],"compare_commit":"a".repeat(40)
        }),
    )
    .unwrap();
    assert!(
        compare.contains("runs twice")
            && compare.contains("live workspace")
            && compare.contains("[direct]")
    );
}

#[test]
fn format_suggested_rule_label_formats_prefix_glob_and_source() {
    let prefix_rule = elfin_ir::PermissionRule {
        id: "r1".to_string(),
        effect: elfin_ir::PermissionRuleEffect::Allow,
        scope: elfin_ir::PermissionScope::Session,
        tool_pattern: "shell".to_string(),
        path_glob: None,
        command_prefix: Some("cargo test".to_string()),
        source_pattern: None,
        domain_glob: None,
        reason: None,
    };
    assert_eq!(format_suggested_rule_label(&prefix_rule), "`cargo test`*");

    let glob_rule = elfin_ir::PermissionRule {
        id: "r2".to_string(),
        effect: elfin_ir::PermissionRuleEffect::Allow,
        scope: elfin_ir::PermissionScope::Session,
        tool_pattern: "edit_file".to_string(),
        path_glob: Some("crates/tools/*".to_string()),
        command_prefix: None,
        source_pattern: None,
        domain_glob: None,
        reason: None,
    };
    assert_eq!(format_suggested_rule_label(&glob_rule), "`crates/tools/*`");
}

#[tokio::test]
async fn terminal_approval_a_session_and_b_bypass_return_typed_decisions_without_local_state() {
    struct KeyIo {
        key: char,
        out: Mutex<String>,
    }
    impl TerminalIo for KeyIo {
        fn is_tty(&self) -> bool {
            false
        }
        fn write_out(&self, text: &str) {
            self.out.lock().push_str(text);
        }
        fn write_err(&self, _text: &str) {}
        fn flush(&self) {}
        fn read_line(&self, _cancel: CancelToken) -> BoxFuture<Result<Option<String>, String>> {
            Box::pin(async { Ok(None) })
        }
        fn read_approval_key(
            &self,
            _cancel: CancelToken,
        ) -> BoxFuture<Result<Option<char>, String>> {
            let k = self.key;
            Box::pin(async move { Ok(Some(k)) })
        }
    }

    let mk_shell_ctx = || ApprovalRequest {
        session_id: "s1".to_string(),
        run_id: "r1".to_string(),
        turn: 1,
        tool_call_id: "tc1".to_string(),
        tool_name: "shell".to_string(),
        arguments: json!({ "command": "git push" }),
        read_only: false,
        parallel_safe: false,
        annotations: elfin_ir::ToolAnnotations {
            destructive: true,
            open_world: true,
            source: Some("builtin".to_string()),
            ..Default::default()
        },
        consecutive_identical_calls: 0,
        suggested_rules: vec![elfin_ir::PermissionRule {
            id: "suggest.shell.prefix.gitpush".to_string(),
            effect: elfin_ir::PermissionRuleEffect::Allow,
            scope: elfin_ir::PermissionScope::Session,
            tool_pattern: "shell".to_string(),
            path_glob: None,
            command_prefix: Some("git push".to_string()),
            source_pattern: None,
            domain_glob: None,
            reason: Some("allow git push prefix".to_string()),
        }],
        current_mode: Some(elfin_ir::PermissionMode::Auto),
        risk_reason: Some("[auto-classifier:high] pushes to remote".to_string()),
        switchable_modes: vec![
            elfin_ir::PermissionMode::AcceptEdits,
            elfin_ir::PermissionMode::BypassPermissions,
        ],
        sandbox_escalation: None,
    };

    // Hosted prompts must never interpret old mode keys as consent.
    for key in ['p', 'a', 'm', 'e', 'b', 'n', 'y', 'c', '\x03'] {
        let io = Arc::new(KeyIo {
            key,
            out: Mutex::new(String::new()),
        });
        let provider = TerminalApprovalProvider::new(io.clone())
            .with_review_context(Some("workspace".to_string()), true);
        let mut req = mk_shell_ctx();
        req.suggested_rules.clear();
        req.arguments["headers"] = json!({"Authorization":"do-not-display"});
        let result = provider.approve(req, CancelToken::new()).await;
        match key {
            'c' | '\x03' => assert_eq!(result.unwrap_err().code, "approval.turn_cancelled"),
            'y' => assert!(matches!(result, Ok(ApprovalDecision::Approve))),
            _ => assert!(matches!(result, Ok(ApprovalDecision::Deny { .. }))),
        }
        let shown = io.out.lock();
        assert!(shown.contains("run=r1 turn=1 call=tc1 source=builtin"));
        assert!(shown.contains("[workspace] workspace"));
        assert!(shown.contains("c=cancel run"));
        assert!(!shown.contains("do-not-display"));
        assert!(!shown.contains("b=bypass"));
    }

    // A queued approval cannot consume the answer to the active prompt.
    let io = Arc::new(KeyIo {
        key: 'y',
        out: Mutex::new(String::new()),
    });
    let provider = TerminalApprovalProvider::new(io.clone());
    let _guard = provider.prompt.acquire().await.unwrap();
    let cancel = CancelToken::new();
    let pending = provider.approve(mk_shell_ctx(), cancel.clone());
    let (result, _) = tokio::join!(pending, async {
        tokio::task::yield_now().await;
        cancel.cancel();
    });
    assert!(result.is_err());
    assert!(io.out.lock().is_empty());

    // 1. High-risk `shell` NEVER offers blanket `a=session`; pressing `a` fails closed as Deny.
    let io_a = Arc::new(KeyIo {
        key: 'a',
        out: Mutex::new(String::new()),
    });
    let provider_a = TerminalApprovalProvider::new(Arc::clone(&io_a) as Arc<dyn TerminalIo>);
    let dec_a = provider_a
        .approve(mk_shell_ctx(), CancelToken::new())
        .await
        .expect("approve a");
    assert!(
        matches!(dec_a, ApprovalDecision::Deny { .. }),
        "high-risk shell must fail closed on blanket 'a' keypress, got {dec_a:?}"
    );
    let rendered = io_a.out.lock().clone();
    assert!(
        !rendered.contains("a=session"),
        "high-risk shell prompt must omit a=session: {rendered}"
    );
    assert!(
        rendered.contains("p=allow `git push`*"),
        "prompt must offer least-privilege prefix option: {rendered}"
    );
    assert!(
        rendered.contains("[reason] [auto-classifier:high] pushes to remote"),
        "{rendered}"
    );
    assert!(rendered.contains("b=bypass"), "{rendered}");

    // 2. Pressing `p` adopts the least-privilege scoped PermissionRule.
    let io_p = Arc::new(KeyIo {
        key: 'p',
        out: Mutex::new(String::new()),
    });
    let provider_p = TerminalApprovalProvider::new(Arc::clone(&io_p) as Arc<dyn TerminalIo>);
    let dec_p = provider_p
        .approve(mk_shell_ctx(), CancelToken::new())
        .await
        .expect("approve p");
    match dec_p {
        ApprovalDecision::ApproveWithRule(rule) => {
            assert_eq!(rule.id, "suggest.shell.prefix.gitpush");
            assert_eq!(rule.command_prefix.as_deref(), Some("git push"));
        }
        other => panic!("expected scoped ApproveWithRule, got {other:?}"),
    }

    // 3. Low-risk non-destructive, non-open-world tool still supports `a=session`.
    let mut low_risk_ctx = mk_shell_ctx();
    low_risk_ctx.tool_name = "format_doc".to_string();
    low_risk_ctx.annotations = elfin_ir::ToolAnnotations {
        destructive: false,
        open_world: false,
        source: Some("builtin".to_string()),
        ..Default::default()
    };
    low_risk_ctx.suggested_rules.clear();
    let io_low = Arc::new(KeyIo {
        key: 'a',
        out: Mutex::new(String::new()),
    });
    let provider_low = TerminalApprovalProvider::new(Arc::clone(&io_low) as Arc<dyn TerminalIo>);
    let dec_low = provider_low
        .approve(low_risk_ctx, CancelToken::new())
        .await
        .expect("approve low risk a");
    match dec_low {
        ApprovalDecision::ApproveWithRule(rule) => {
            assert_eq!(rule.id, "session.tool.format_doc");
            assert_eq!(rule.tool_pattern, "format_doc");
        }
        other => panic!("expected ApproveWithRule for low-risk tool, got {other:?}"),
    }

    // 4. Pressing `b` emits ApproveAndSwitchMode(BypassPermissions).
    let io_b = Arc::new(KeyIo {
        key: 'b',
        out: Mutex::new(String::new()),
    });
    let provider_b = TerminalApprovalProvider::new(Arc::clone(&io_b) as Arc<dyn TerminalIo>);
    let dec_b = provider_b
        .approve(mk_shell_ctx(), CancelToken::new())
        .await
        .expect("approve b");
    assert_eq!(
        dec_b,
        ApprovalDecision::ApproveAndSwitchMode(elfin_ir::PermissionMode::BypassPermissions)
    );
}
