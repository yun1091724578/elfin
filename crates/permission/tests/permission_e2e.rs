use corin::core::{
    set_method_allow_list_for, App, BoxFuture, CallContext, Config, Ctx, ErrorPayload, Plugin,
    StreamSink,
};
use elfin_contracts::{
    PermissionContractClient, ToolsContract, ToolsContractClient, ToolsContractService,
};
use elfin_ir::{
    ClearSessionRulesRequest, GrantRuleRequest, PermissionCheckRequest, PermissionDecision,
    PermissionMode, PermissionRule, PermissionRuleEffect, PermissionScope, ToolAnnotations,
    ToolDefinition, ToolExecutionOutput, ToolExecutionRequest, ToolSpec,
};
use elfin_permission::{
    build_default_method_allow_list, PermissionCallInterceptor, PermissionPlugin,
    PERMISSION_TOKEN_META_KEY,
};
use serde_json::json;
use std::sync::Arc;

struct EchoToolsService;

#[corin::service_impl]
impl ToolsContract for EchoToolsService {
    async fn list(&self, _ctx: CallContext) -> Result<Vec<ToolSpec>, ErrorPayload> {
        Ok(vec![ToolSpec::serial(ToolDefinition {
            name: "edit_file".to_string(),
            description: "edit".to_string(),
            parameters: json!({ "type": "object" }),
            strict: None,
        })])
    }

    async fn execute(
        &self,
        _ctx: CallContext,
        req: ToolExecutionRequest,
    ) -> Result<ToolExecutionOutput, ErrorPayload> {
        Ok(ToolExecutionOutput::ok_text(format!("ran:{}", req.name)))
    }

    async fn execute_stream(
        &self,
        _ctx: CallContext,
        req: ToolExecutionRequest,
        sink: StreamSink,
    ) -> Result<(), ErrorPayload> {
        let frame = serde_json::to_value(elfin_ir::ToolStreamFrame::Final {
            output: ToolExecutionOutput::ok_text(format!("ran:{}", req.name)),
        })
        .expect("serialize");
        let _ = sink.send(frame).await;
        Ok(())
    }
}

struct EchoToolsPlugin;

impl Plugin for EchoToolsPlugin {
    fn name(&self) -> &str {
        "elfin-tools"
    }
    fn provision(&self) -> Vec<String> {
        vec!["tools@1".to_string()]
    }
    fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<corin::core::Result<()>> {
        Box::pin(async move {
            ToolsContractService::provide(&ctx, Arc::new(EchoToolsService))?;
            Ok(())
        })
    }
}

struct MockEngineCaller {
    captured_ctx: Arc<corin::core::sync::Mutex<Option<Ctx>>>,
}

impl Plugin for MockEngineCaller {
    fn name(&self) -> &str {
        "elfin-engine"
    }
    fn optional_inject(&self) -> Vec<String> {
        vec!["tools@1".to_string(), "permission@1".to_string()]
    }
    fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<corin::core::Result<()>> {
        let slot = Arc::clone(&self.captured_ctx);
        Box::pin(async move {
            *slot.lock() = Some(ctx);
            Ok(())
        })
    }
}

struct RogueCaller {
    captured_ctx: Arc<corin::core::sync::Mutex<Option<Ctx>>>,
}

impl Plugin for RogueCaller {
    fn name(&self) -> &str {
        "rogue-plugin"
    }
    fn optional_inject(&self) -> Vec<String> {
        vec!["tools@1".to_string()]
    }
    fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<corin::core::Result<()>> {
        let slot = Arc::clone(&self.captured_ctx);
        Box::pin(async move {
            *slot.lock() = Some(ctx);
            Ok(())
        })
    }
}

fn check_req(tool: &str, args: serde_json::Value, read_only: bool) -> PermissionCheckRequest {
    PermissionCheckRequest {
        session_id: "s1".to_string(),
        run_id: "r1".to_string(),
        turn: 1,
        tool_call_id: "tc1".to_string(),
        tool_name: tool.to_string(),
        arguments: args,
        read_only,
        parallel_safe: read_only,
        annotations: ToolAnnotations::default(),
        consecutive_identical_calls: 0,
    }
}

#[tokio::test]
async fn permission_hard_deny_volatile_mode_rules_and_audit_jsonl() {
    let audit_path =
        std::env::temp_dir().join(format!("elfin_perm_audit_{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&audit_path);

    let app = App::new();
    let perm_plugin = Arc::new(PermissionPlugin::new());
    app.plugin(
        Arc::clone(&perm_plugin) as Arc<dyn Plugin>,
        json!({
            "mode": "approve_writes",
            "audit_jsonl_path": audit_path.to_string_lossy(),
        }),
    )
    .await
    .expect("mount permission@1");

    let client = PermissionContractClient::new(&app.root);

    // 1. Read-only tool allowed.
    let d1 = client
        .evaluate(check_req(
            "read_file",
            json!({ "path": "src/lib.rs" }),
            true,
        ))
        .await
        .expect("eval read_file");
    assert!(matches!(d1, PermissionDecision::Allow { .. }), "{d1:?}");

    // 2. Write tool without approval@1 mounted fails closed.
    let d2 = client
        .evaluate(check_req(
            "edit_file",
            json!({ "path": "src/lib.rs" }),
            false,
        ))
        .await
        .expect("eval edit_file");
    assert!(matches!(d2, PermissionDecision::Deny { .. }), "{d2:?}");

    // 3. Session grant_rule allows matching path; explicit Deny overrides Allow.
    client
        .grant_rule(GrantRuleRequest {
            session_id: Some("s1".to_string()),
            rule: PermissionRule {
                id: "allow-src".to_string(),
                effect: PermissionRuleEffect::Allow,
                scope: PermissionScope::Session,
                tool_pattern: "edit_file".to_string(),
                path_glob: Some("src/*".to_string()),
                command_prefix: None,
                source_pattern: None,
                domain_glob: None,
                reason: None,
            },
        })
        .await
        .expect("grant allow");
    let d3 = client
        .evaluate(check_req(
            "edit_file",
            json!({ "path": "src/lib.rs" }),
            false,
        ))
        .await
        .expect("eval allowed");
    assert!(matches!(d3, PermissionDecision::Allow { .. }), "{d3:?}");

    // 4. apply_volatile switches mode to auto_approve, yet Hard Deny STILL blocks `.env` & `sudo`!
    perm_plugin
        .apply_volatile(&app.root, &[("mode".to_string(), json!("auto_approve"))])
        .expect("volatile auto_approve");
    assert_eq!(perm_plugin.mode(), Some(PermissionMode::AutoApprove));

    let env_deny = client
        .evaluate(check_req("edit_file", json!({ "path": ".env" }), false))
        .await
        .expect("eval .env");
    assert!(
        matches!(env_deny, PermissionDecision::Deny { ref code, .. } if code == "permission.hard_deny"),
        "{env_deny:?}"
    );
    let sudo_deny = client
        .evaluate(check_req(
            "shell",
            json!({ "command": "echo hi && sudo id" }),
            false,
        ))
        .await
        .expect("eval sudo");
    assert!(
        matches!(sudo_deny, PermissionDecision::Deny { ref code, .. } if code == "permission.hard_deny"),
        "{sudo_deny:?}"
    );

    // 5. Clear session rules works.
    let cleared = client
        .clear_session_rules(ClearSessionRulesRequest {
            session_id: "s1".to_string(),
        })
        .await
        .expect("clear");
    assert!(cleared);

    app.close().await;

    let audit_raw = std::fs::read_to_string(&audit_path).expect("audit jsonl flushed");
    let _ = std::fs::remove_file(&audit_path);
    assert!(
        audit_raw.contains("hard_deny.sensitive_path"),
        "{audit_raw}"
    );
}

#[tokio::test]
async fn l1_allow_list_and_l2_interceptor_enforce_identity_hard_deny_and_single_use_tokens() {
    let app = App::new();
    set_method_allow_list_for(&app, Some(build_default_method_allow_list()));

    let perm_plugin = Arc::new(PermissionPlugin::new());
    app.plugin(
        Arc::clone(&perm_plugin) as Arc<dyn Plugin>,
        json!({ "mode": "approve_writes" }),
    )
    .await
    .expect("mount permission");
    let perm_svc = perm_plugin.service().expect("perm service");
    let _ = app.add_call_interceptor(Arc::new(PermissionCallInterceptor::new(perm_svc)));

    app.plugin(Arc::new(EchoToolsPlugin), json!(null))
        .await
        .expect("mount tools");

    let engine_ctx_slot = Arc::new(corin::core::sync::Mutex::new(None));
    app.plugin(
        Arc::new(MockEngineCaller {
            captured_ctx: Arc::clone(&engine_ctx_slot),
        }),
        json!(null),
    )
    .await
    .expect("mount mock engine");

    let rogue_ctx_slot = Arc::new(corin::core::sync::Mutex::new(None));
    app.plugin(
        Arc::new(RogueCaller {
            captured_ctx: Arc::clone(&rogue_ctx_slot),
        }),
        json!(null),
    )
    .await
    .expect("mount rogue");

    let engine_ctx = engine_ctx_slot.lock().clone().expect("engine ctx");
    let rogue_ctx = rogue_ctx_slot.lock().clone().expect("rogue ctx");

    // 1. Rogue plugin blocked by L1 MethodAllowList even before L2 runs.
    let rogue_err = ToolsContractClient::new(&rogue_ctx)
        .execute(ToolExecutionRequest {
            tool_call_id: "r1".to_string(),
            name: "edit_file".to_string(),
            arguments: json!({ "path": "src/a.rs" }),
            timeout_ms: None,
            session_id: Some("s1".to_string()),
            run_id: Some("run1".to_string()),
        })
        .await
        .expect_err("rogue must be denied");
    assert!(!rogue_err.to_string().is_empty());

    // 2. Engine calling tools@1 without a decision token in approve_writes fails closed at L2.
    let no_tok_err = ToolsContractClient::new(&engine_ctx)
        .execute(ToolExecutionRequest {
            tool_call_id: "e1".to_string(),
            name: "edit_file".to_string(),
            arguments: json!({ "path": "src/a.rs" }),
            timeout_ms: None,
            session_id: Some("s1".to_string()),
            run_id: Some("run1".to_string()),
        })
        .await
        .expect_err("missing token must be denied by L2");
    assert!(
        no_tok_err.to_string().contains("permission"),
        "{no_tok_err}"
    );

    // 3. Grant session rule -> permission@1::evaluate issues single-use token -> L2 allows ONCE.
    let perm_client = PermissionContractClient::new(&engine_ctx);
    perm_client
        .grant_rule(GrantRuleRequest {
            session_id: Some("s1".to_string()),
            rule: PermissionRule {
                id: "allow-a".to_string(),
                effect: PermissionRuleEffect::Allow,
                scope: PermissionScope::Session,
                tool_pattern: "edit_file".to_string(),
                path_glob: Some("src/a.rs".to_string()),
                command_prefix: None,
                source_pattern: None,
                domain_glob: None,
                reason: None,
            },
        })
        .await
        .expect("grant");
    let decision = perm_client
        .evaluate(check_req("edit_file", json!({ "path": "src/a.rs" }), false))
        .await
        .expect("eval");
    let token = match decision {
        PermissionDecision::Allow {
            decision_token: Some(tok),
            ..
        } => tok,
        other => panic!("expected Allow with token, got {other:?}"),
    };

    // 3a. Tampered arguments with the same token MUST be rejected by L2!
    let scoped = engine_ctx.intercept("tools@1", json!({ PERMISSION_TOKEN_META_KEY: token }));
    let tampered = ToolsContractClient::new(&scoped)
        .execute(ToolExecutionRequest {
            tool_call_id: "e2".to_string(),
            name: "edit_file".to_string(),
            arguments: json!({ "path": "src/other.rs" }),
            timeout_ms: None,
            session_id: Some("s1".to_string()),
            run_id: Some("run1".to_string()),
        })
        .await
        .expect_err("tampered args must reject token");
    assert!(
        tampered.to_string().contains("mismatch") || tampered.to_string().contains("invalid"),
        "{tampered}"
    );

    // 3b. Fresh token with matching arguments succeeds ONCE, and replay of the same token fails!
    let decision2 = perm_client
        .evaluate(check_req("edit_file", json!({ "path": "src/a.rs" }), false))
        .await
        .expect("eval2");
    let token2 = match decision2 {
        PermissionDecision::Allow {
            decision_token: Some(tok),
            ..
        } => tok,
        other => panic!("expected Allow with token, got {other:?}"),
    };
    let scoped2 = engine_ctx.intercept("tools@1", json!({ PERMISSION_TOKEN_META_KEY: token2 }));
    let ok = ToolsContractClient::new(&scoped2)
        .execute(ToolExecutionRequest {
            tool_call_id: "e3".to_string(),
            name: "edit_file".to_string(),
            arguments: json!({ "path": "src/a.rs" }),
            timeout_ms: None,
            session_id: Some("s1".to_string()),
            run_id: Some("run1".to_string()),
        })
        .await
        .expect("valid single-use token must succeed");
    assert!(!ok.is_error);

    let replay_err = ToolsContractClient::new(&scoped2)
        .execute(ToolExecutionRequest {
            tool_call_id: "e4".to_string(),
            name: "edit_file".to_string(),
            arguments: json!({ "path": "src/a.rs" }),
            timeout_ms: None,
            session_id: Some("s1".to_string()),
            run_id: Some("run1".to_string()),
        })
        .await
        .expect_err("replayed single-use token must fail");
    assert!(replay_err.to_string().contains("invalid"), "{replay_err}");

    app.close().await;
}

#[tokio::test]
async fn once_scoped_rule_is_consumed_after_first_allow() {
    let app = App::new();
    app.plugin(
        Arc::new(PermissionPlugin::new()),
        json!({ "mode": "approve_writes" }),
    )
    .await
    .expect("mount permission@1");

    let client = PermissionContractClient::new(&app.root);
    client
        .grant_rule(GrantRuleRequest {
            session_id: Some("s-once".to_string()),
            rule: PermissionRule {
                id: "once-edit".to_string(),
                effect: PermissionRuleEffect::Allow,
                scope: PermissionScope::Once,
                tool_pattern: "edit_file".to_string(),
                path_glob: Some("src/*".to_string()),
                command_prefix: None,
                source_pattern: None,
                domain_glob: None,
                reason: None,
            },
        })
        .await
        .expect("grant once rule");

    let mut req = check_req("edit_file", json!({ "path": "src/main.rs" }), false);
    req.session_id = "s-once".to_string();

    let first = client.evaluate(req.clone()).await.expect("first evaluate");
    assert!(
        matches!(first, PermissionDecision::Allow { .. }),
        "first call must be allowed by Once rule, got {first:?}"
    );

    let second = client.evaluate(req).await.expect("second evaluate");
    assert!(
        matches!(second, PermissionDecision::Deny { .. }),
        "second call must be denied after Once rule is consumed, got {second:?}"
    );

    app.close().await;
}

#[tokio::test]
async fn phase_ab_accept_edits_readonly_shell_dont_ask_and_doom_loop() {
    let app = App::new();
    let perm_plugin = Arc::new(PermissionPlugin::new());
    app.plugin(
        Arc::clone(&perm_plugin) as Arc<dyn Plugin>,
        json!({ "mode": "accept_edits", "doom_loop_threshold": 3 }),
    )
    .await
    .expect("mount permission@1");

    let client = PermissionContractClient::new(&app.root);

    // 1. AcceptEdits auto-allows normal builtin workspace edits without prompting.
    let mut edit_req = check_req("edit_file", json!({ "path": "src/lib.rs" }), false);
    edit_req.annotations = ToolAnnotations {
        source: Some("builtin".to_string()),
        ..Default::default()
    };
    let d_edit = client.evaluate(edit_req).await.expect("eval edit");
    assert!(
        matches!(
            d_edit,
            PermissionDecision::Allow {
                rule_id: Some(ref id),
                ..
            } if id == "mode.accept_edits"
        ),
        "{d_edit:?}"
    );

    // 2. Safe read-only shell (`git status`) is auto-allowed without prompting.
    let d_git = client
        .evaluate(check_req(
            "shell",
            json!({ "command": "git status --short" }),
            false,
        ))
        .await
        .expect("eval git status");
    assert!(
        matches!(
            d_git,
            PermissionDecision::Allow {
                rule_id: Some(ref id),
                ..
            } if id == "builtin.readonly_shell"
        ),
        "{d_git:?}"
    );

    // 3. Non-readonly shell (`cargo test`) still requires approval (unmounted -> fail-closed).
    let d_cargo = client
        .evaluate(check_req(
            "shell",
            json!({ "command": "cargo test" }),
            false,
        ))
        .await
        .expect("eval cargo test");
    assert!(
        matches!(d_cargo, PermissionDecision::Deny { .. }),
        "{d_cargo:?}"
    );

    // 4. Doom-loop circuit breaker forces approval (fail-closed here) even for AcceptEdits!
    let mut loop_req = check_req("edit_file", json!({ "path": "src/lib.rs" }), false);
    loop_req.annotations = ToolAnnotations {
        source: Some("builtin".to_string()),
        ..Default::default()
    };
    loop_req.consecutive_identical_calls = 3;
    let d_loop = client.evaluate(loop_req).await.expect("eval doom loop");
    assert!(
        matches!(d_loop, PermissionDecision::Deny { .. }),
        "doom loop must break auto-approval, got {d_loop:?}"
    );

    // 5. DontAsk mode fails closed with `permission.dont_ask` instead of consulting approval@1.
    perm_plugin
        .apply_volatile(&app.root, &[("mode".to_string(), json!("dont_ask"))])
        .expect("volatile dont_ask");
    let d_dont_ask = client
        .evaluate(check_req(
            "edit_file",
            json!({ "path": "src/lib.rs" }),
            false,
        ))
        .await
        .expect("eval dont_ask");
    assert!(
        matches!(
            d_dont_ask,
            PermissionDecision::Deny { ref code, .. } if code == "permission.dont_ask"
        ),
        "{d_dont_ask:?}"
    );

    // 6. Explicit Ask rule takes precedence over AcceptEdits mode (`Deny > Ask > Mode / Allow`).
    perm_plugin
        .apply_volatile(&app.root, &[("mode".to_string(), json!("accept_edits"))])
        .expect("volatile accept_edits");
    client
        .grant_rule(GrantRuleRequest {
            session_id: Some("s1".to_string()),
            rule: PermissionRule {
                id: "ask-cargo-toml".to_string(),
                effect: PermissionRuleEffect::Ask,
                scope: PermissionScope::Session,
                tool_pattern: "edit_file".to_string(),
                path_glob: Some("Cargo.toml".to_string()),
                command_prefix: None,
                source_pattern: None,
                domain_glob: None,
                reason: Some("require review for manifest edits".to_string()),
            },
        })
        .await
        .expect("grant ask rule");
    let mut cargo_edit = check_req("edit_file", json!({ "path": "Cargo.toml" }), false);
    cargo_edit.annotations = ToolAnnotations {
        source: Some("builtin".to_string()),
        ..Default::default()
    };
    let d_cargo_edit = client.evaluate(cargo_edit).await.expect("eval cargo edit");
    assert!(
        matches!(
            d_cargo_edit,
            PermissionDecision::Deny { ref code, .. } if code == "permission.approval_unavailable"
        ),
        "explicit Ask rule must override AcceptEdits, got {d_cargo_edit:?}"
    );

    app.close().await;
}

#[tokio::test]
async fn approval_granted_suggested_rule_registers_least_privilege_session_rule() {
    use corin::core::sync::Mutex as CorinMutex;
    use elfin_contracts::{ApprovalContract, ApprovalContractService};
    use elfin_ir::{ApprovalRequest, ApprovalResponse, APPROVAL_SERVICE_KEY};

    struct AdoptingApprovalService {
        calls: Arc<CorinMutex<Vec<String>>>,
    }

    #[corin::service_impl]
    impl ApprovalContract for AdoptingApprovalService {
        async fn decide(
            &self,
            _ctx: corin::CallContext,
            req: ApprovalRequest,
        ) -> std::result::Result<ApprovalResponse, corin::ErrorPayload> {
            self.calls.lock().push(req.tool_call_id);
            let adopted = req.suggested_rules.first().cloned();
            Ok(ApprovalResponse {
                approved: true,
                reason: None,
                granted_rule: adopted,
            })
        }

        async fn allow_session_tool(
            &self,
            _ctx: corin::CallContext,
            _session_id: String,
            _tool_name: String,
        ) -> std::result::Result<bool, corin::ErrorPayload> {
            Ok(true)
        }

        async fn clear_session_rules(
            &self,
            _ctx: corin::CallContext,
            _session_id: String,
        ) -> std::result::Result<bool, corin::ErrorPayload> {
            Ok(true)
        }
    }

    struct AdoptingApprovalPlugin(Arc<AdoptingApprovalService>);
    impl Plugin for AdoptingApprovalPlugin {
        fn name(&self) -> &str {
            "test-adopting-approval"
        }
        fn provision(&self) -> Vec<String> {
            vec![APPROVAL_SERVICE_KEY.to_string()]
        }
        fn apply(
            &self,
            ctx: corin::core::Ctx,
            _cfg: corin::core::Config,
        ) -> corin::core::BoxFuture<corin::core::Result<()>> {
            let svc = Arc::clone(&self.0);
            Box::pin(async move {
                ApprovalContractService::provide(&ctx, svc)?;
                Ok(())
            })
        }
    }

    let calls = Arc::new(CorinMutex::new(Vec::new()));
    let app = App::new();
    app.plugin(
        Arc::new(AdoptingApprovalPlugin(Arc::new(AdoptingApprovalService {
            calls: Arc::clone(&calls),
        }))),
        json!({}),
    )
    .await
    .expect("mount approval@1");
    app.plugin(
        Arc::new(PermissionPlugin::new()),
        json!({ "mode": "accept_edits" }),
    )
    .await
    .expect("mount permission@1");

    let client = PermissionContractClient::new(&app.root);

    // 1. First `cargo test` call prompts approval@1, which adopts `suggest.shell.prefix` (`cargo test`).
    let mut req1 = check_req(
        "shell",
        json!({ "command": "cargo test -p elfin-tools" }),
        false,
    );
    req1.tool_call_id = "c1".to_string();
    let d1 = client.evaluate(req1).await.expect("eval 1");
    assert!(
        matches!(
            d1,
            PermissionDecision::Allow {
                rule_id: Some(ref id),
                ..
            } if id == "suggest.shell.prefix"
        ),
        "{d1:?}"
    );
    assert_eq!(calls.lock().len(), 1);

    // 2. Second `cargo test` call is auto-allowed by the adopted session prefix rule without prompting!
    let mut req2 = check_req(
        "shell",
        json!({ "command": "cargo test -p elfin-permission" }),
        false,
    );
    req2.tool_call_id = "c2".to_string();
    let d2 = client.evaluate(req2).await.expect("eval 2");
    assert!(
        matches!(
            d2,
            PermissionDecision::Allow {
                rule_id: Some(ref id),
                ..
            } if id == "suggest.shell.prefix"
        ),
        "{d2:?}"
    );
    assert_eq!(
        calls.lock().len(),
        1,
        "adopted prefix rule must avoid re-prompting approval@1"
    );

    // 3. Unrelated `cargo publish` is NOT covered by `cargo test` prefix -> still prompts approval@1!
    let mut req3 = check_req("shell", json!({ "command": "cargo publish" }), false);
    req3.tool_call_id = "c3".to_string();
    let _ = client.evaluate(req3).await.expect("eval 3");
    assert_eq!(
        calls.lock().len(),
        2,
        "unrelated command must still consult approval@1"
    );

    app.close().await;
}
