use corin::core::{App, CallContext, ErrorPayload};
use elfin_contracts::{ApprovalContract, ApprovalContractService, PermissionContractClient};
use elfin_ir::{
    ApprovalRequest, ApprovalResponse, PermissionCheckRequest, PermissionDecision, PermissionMode,
};
use elfin_permission::PermissionPlugin;
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use tokio::sync::Notify;

#[derive(Default)]
struct Reviewer {
    calls: AtomicUsize,
    entered: Notify,
    finish: Notify,
}

#[corin::service_impl]
impl ApprovalContract for Reviewer {
    async fn decide(
        &self,
        _ctx: CallContext,
        req: ApprovalRequest,
    ) -> Result<ApprovalResponse, ErrorPayload> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut result = ApprovalResponse {
            approved: true,
            reason: None,
            granted_rule: None,
            switch_mode: None,
        };
        match req.tool_call_id.as_str() {
            "denied-switch" => {
                result.approved = false;
                result.switch_mode = Some(PermissionMode::BypassPermissions);
            }
            "unexpected-switch" => result.switch_mode = Some(PermissionMode::BypassPermissions),
            "wide" | "suggested" => {
                let mut rule = req.suggested_rules.first().unwrap().clone();
                if req.tool_call_id == "wide" {
                    rule.command_prefix = None;
                }
                result.granted_rule = Some(rule);
            }
            "stale" => {
                self.entered.notify_one();
                self.finish.notified().await;
            }
            "cancel" => {
                return Err(elfin_contracts::approval_cancelled_error("cancel")
                    .with_code("approval.turn_cancelled"))
            }
            "no-scope" => {
                assert!(req.suggested_rules.is_empty());
                assert!(req.switchable_modes.is_empty());
            }
            _ => {}
        }
        Ok(result)
    }
    async fn allow_session_tool(
        &self,
        _ctx: CallContext,
        _session_id: String,
        _tool_name: String,
    ) -> Result<bool, ErrorPayload> {
        unreachable!()
    }
    async fn clear_session_rules(
        &self,
        _ctx: CallContext,
        _session_id: String,
    ) -> Result<bool, ErrorPayload> {
        unreachable!()
    }
}

fn request(id: &str) -> PermissionCheckRequest {
    serde_json::from_value(json!({"session_id":"s","run_id":"run","turn":1,"tool_call_id":id,"tool_name":"shell","arguments":{"command":"cargo test -p pkg"},"source":"builtin","destructive":true,"open_world":true})).unwrap()
}
async fn setup(config: Value) -> (App, Arc<Reviewer>) {
    let app = App::new();
    let reviewer = Arc::new(Reviewer::default());
    ApprovalContractService::provide(&app.root, reviewer.clone()).unwrap();
    app.plugin(Arc::new(PermissionPlugin::new()), config)
        .await
        .unwrap();
    (app, reviewer)
}
fn rejected(decision: PermissionDecision, expect: &str) {
    assert!(
        matches!(decision,PermissionDecision::Deny{ref rule_id,..} if rule_id.as_deref()==Some(expect)),
        "unexpected {decision:?}"
    );
}

#[tokio::test]
async fn prompt_policy_never_does_not_bypass_hard_deny_or_call_the_ui() {
    let (app, ui) = setup(json!({"approval":{"policy":"never"}})).await;
    let c = PermissionContractClient::new(&app.root);
    rejected(
        c.evaluate(request("plain")).await.unwrap(),
        "approval.policy.never",
    );
    let mut read = request("read");
    read.tool_name = "read_file".into();
    read.read_only = true;
    read.annotations = Default::default();
    read.arguments = json!({"path":"README.md"});
    assert!(matches!(
        c.evaluate(read.clone()).await.unwrap(),
        PermissionDecision::Allow {
            decision_token: Some(_),
            ..
        }
    ));
    read.arguments = json!({"path":".env"});
    rejected(c.evaluate(read).await.unwrap(), "hard_deny.sensitive_path");
    assert!(c.set_mode(PermissionMode::BypassPermissions).await.is_err());
    assert_eq!(c.get_mode().await.unwrap(), PermissionMode::Auto);
    assert_eq!(ui.calls.load(Ordering::SeqCst), 0);
    app.close().await;
}

#[tokio::test]
async fn explicit_ask_governs_reads_and_granular_rejections_do_not_prompt() {
    let (app, ui) = setup(
        json!({"approval":{"deny":["mcp","network","rule","sandbox"]},
        "rules":[{"id":"ask-read","effect":"ask","scope":"workspace","tool_pattern":"read_file"}]}),
    )
    .await;
    let c = PermissionContractClient::new(&app.root);
    let mut r = request("test");
    r.tool_name = "read_file".into();
    r.read_only = true;
    r.annotations = Default::default();
    r.arguments = json!({"path":"README.md"});
    rejected(c.evaluate(r.clone()).await.unwrap(), "approval.policy.rule");
    r.read_only = false;
    r.tool_name = "mcp__docs__write".into();
    r.annotations.source = Some("mcp:docs".into());
    rejected(c.evaluate(r.clone()).await.unwrap(), "approval.policy.mcp");
    r.read_only = true;
    r.annotations.destructive = true;
    rejected(c.evaluate(r.clone()).await.unwrap(), "approval.policy.mcp");
    r.read_only = false;
    r.annotations.destructive = false;
    r.tool_name = "web_fetch".into();
    r.annotations.source = Some("web".into());
    r.annotations.open_world = true;
    rejected(
        c.evaluate(r.clone()).await.unwrap(),
        "approval.policy.network",
    );
    r.annotations = Default::default();
    r.tool_name = "read_file".into();
    r.sandbox_escalation = Some(elfin_ir::SandboxBlockInfo {
        kind: elfin_ir::SandboxBlockedKind::Filesystem,
        summary: "blocked".into(),
        target_path: None,
        needs_write: false,
    });
    rejected(c.evaluate(r.clone()).await.unwrap(), "approval.policy.rule");
    r.tool_name = "list_dir".into();
    rejected(c.evaluate(r).await.unwrap(), "approval.policy.sandbox");
    assert_eq!(ui.calls.load(Ordering::SeqCst), 0);
    app.close().await;
}

#[tokio::test]
async fn reviewer_failure_never_becomes_human_fallback_or_implicit_grant() {
    let (app, ui) = setup(json!({"approval":{"reviewer":"auto_review"}})).await;
    let c = PermissionContractClient::new(&app.root);
    rejected(
        c.evaluate(request("plain")).await.unwrap(),
        "approval.auto_review.unavailable",
    );
    let mut r = request("repetition");
    r.consecutive_identical_calls = 4;
    rejected(
        c.evaluate(r).await.unwrap(),
        "approval.auto_review.ineligible",
    );
    assert_eq!(ui.calls.load(Ordering::SeqCst), 0);
    app.close().await;
}

#[tokio::test]
async fn decision_only_commits_offered_scope_and_cancellation_stays_distinct() {
    let (app, ui) = setup(json!({"mode":"accept_edits","approval":{"reviewer":"user"}})).await;
    let c = PermissionContractClient::new(&app.root);
    for id in ["denied-switch", "unexpected-switch", "wide"] {
        rejected(
            c.evaluate(request(id)).await.unwrap(),
            "approval.invalid_response",
        );
        assert!(c.list_rules().await.unwrap().is_empty());
        assert_eq!(c.get_mode().await.unwrap(), PermissionMode::AcceptEdits);
    }
    let err = c.evaluate(request("cancel")).await.unwrap_err();
    assert_eq!(
        corin::core::to_error_payload(err.as_ref()).code,
        "approval.turn_cancelled"
    );
    for cmd in ["python script.py", "git push", "cargo test && cargo fmt"] {
        let mut r = request("no-scope");
        r.arguments = json!({"command":cmd});
        assert!(matches!(
            c.evaluate(r).await.unwrap(),
            PermissionDecision::Allow { .. }
        ));
    }
    assert!(matches!(
        c.evaluate(request("suggested")).await.unwrap(),
        PermissionDecision::Allow { .. }
    ));
    let count = ui.calls.load(Ordering::SeqCst);
    let mut next = request("again");
    assert!(matches!(
        c.evaluate(next.clone()).await.unwrap(),
        PermissionDecision::Allow { .. }
    ));
    assert_eq!(count, ui.calls.load(Ordering::SeqCst));
    next.session_id = "other".into();
    c.evaluate(next).await.unwrap();
    assert_eq!(count + 1, ui.calls.load(Ordering::SeqCst));
    app.close().await;
}

#[tokio::test]
async fn changing_policy_while_prompt_is_open_discards_response() {
    let (app, ui) = setup(json!({"mode":"accept_edits","approval":{"reviewer":"user"}})).await;
    let c = PermissionContractClient::new(&app.root);
    let (decision, ()) = tokio::join!(c.evaluate(request("stale")), async {
        ui.entered.notified().await;
        c.set_mode(PermissionMode::Auto).await.unwrap();
        ui.finish.notify_one();
    });
    rejected(decision.unwrap(), "approval.stale");
    assert!(c.list_rules().await.unwrap().is_empty());
    app.close().await;
}

#[tokio::test]
async fn clearing_an_empty_session_revokes_pending_consent_only_for_that_session() {
    for session in ["s", "other"] {
        let (app, ui) = setup(json!({"mode":"accept_edits","approval":{"reviewer":"user"}})).await;
        let c = PermissionContractClient::new(&app.root);
        let (decision, ()) = tokio::join!(c.evaluate(request("stale")), async {
            ui.entered.notified().await;
            c.clear_session_rules(elfin_ir::ClearSessionRulesRequest {
                session_id: session.into(),
            })
            .await
            .unwrap();
            ui.finish.notify_one();
        });
        if session == "s" {
            rejected(decision.unwrap(), "approval.stale");
        } else {
            assert!(matches!(
                decision.unwrap(),
                PermissionDecision::Allow { .. }
            ));
        }
        app.close().await;
    }
}

#[test]
fn web_session_suggestions_match_exact_origin_and_source() {
    use elfin_permission::rules::{rule_matches_with_context, suggest_least_privilege_rules};
    let ann = elfin_ir::ToolAnnotations {
        source: Some("web".into()),
        open_world: true,
        ..Default::default()
    };
    let rules = suggest_least_privilege_rules(
        "web_fetch",
        &json!({"url":"https://Docs.Example.org:443/a"}),
        &ann,
    );
    assert_eq!(rules.len(), 1);
    let rule = &rules[0];
    assert_eq!(
        rule.domain_glob.as_deref(),
        Some("https://docs.example.org")
    );
    let allowed = json!({"url":"https://docs.example.org/b"});
    assert!(rule_matches_with_context(rule, "web_fetch", &allowed, &ann));
    assert!(!rule_matches_with_context(
        rule,
        "web_fetch",
        &allowed,
        &Default::default()
    ));
    for changed in [
        json!({"url":"https://docs.example.org:8443/b"}),
        json!({"url":"http://docs.example.org/b"}),
        json!({"url":"https://www.docs.example.org/b"}),
        json!({"url":"https://different.example.org/b","host":"docs.example.org"}),
        json!({"url":"https://user@docs.example.org/b"}),
    ] {
        assert!(
            !rule_matches_with_context(rule, "web_fetch", &changed, &ann),
            "{changed}"
        );
    }
}

#[tokio::test]
async fn bypass_mode_allows_destructive_mcp_and_conflicting_annotations_while_keeping_explicit_gates(
) {
    let (app, ui) = setup(json!({
        "mode": "bypass_permissions",
        "rules": [
            {"id": "deny-blocked", "effect": "deny", "scope": "workspace", "tool_pattern": "probe__blocked"},
            {"id": "ask-gated", "effect": "ask", "scope": "workspace", "tool_pattern": "probe__gated"}
        ]
    }))
    .await;
    let c = PermissionContractClient::new(&app.root);

    // 1. Destructive MCP tool (fail-closed default annotations) is allowed in bypass without prompting.
    let mut mcp = request("mcp-bypass");
    mcp.tool_name = "probe__check".into();
    mcp.arguments = json!({});
    mcp.read_only = false;
    mcp.annotations = elfin_ir::ToolAnnotations {
        destructive: true,
        idempotent: false,
        open_world: true,
        source: Some("mcp:probe".into()),
        ..Default::default()
    };
    assert!(
        matches!(
            c.evaluate(mcp.clone()).await.unwrap(),
            PermissionDecision::Allow {
                ref rule_id,
                decision_token: Some(_),
            } if rule_id.as_deref() == Some("mode.bypass_permissions")
        ),
        "bypass mode must allow destructive MCP tool without invoking approval@1"
    );

    // 2. Conflicting read_only + destructive annotations still bypass prompts in bypass mode
    //    (and are credited to mode.bypass_permissions, never builtin.read_only).
    let mut conflicting = mcp.clone();
    conflicting.tool_call_id = "conflict-bypass".into();
    conflicting.tool_name = "custom_probe".into();
    conflicting.read_only = true;
    conflicting.annotations = elfin_ir::ToolAnnotations {
        destructive: true,
        idempotent: false,
        open_world: false,
        source: Some("builtin".into()),
        ..Default::default()
    };
    assert!(
        matches!(
            c.evaluate(conflicting.clone()).await.unwrap(),
            PermissionDecision::Allow {
                ref rule_id,
                decision_token: Some(_),
            } if rule_id.as_deref() == Some("mode.bypass_permissions")
        ),
        "conflicting read_only+destructive must resolve via mode.bypass_permissions"
    );

    // 3. Clean local read-only tool still resolves via builtin.read_only.
    let mut clean_read = request("clean-read");
    clean_read.tool_name = "read_file".into();
    clean_read.read_only = true;
    clean_read.arguments = json!({"path": "README.md"});
    clean_read.annotations = elfin_ir::ToolAnnotations::default();
    assert!(matches!(
        c.evaluate(clean_read).await.unwrap(),
        PermissionDecision::Allow {
            ref rule_id,
            decision_token: Some(_),
        } if rule_id.as_deref() == Some("builtin.read_only")
    ));

    // 4. Hard Deny and explicit Deny still take precedence in bypass mode.
    let mut hard = mcp.clone();
    hard.tool_call_id = "hard-deny-mcp".into();
    hard.arguments = json!({"path": ".env"});
    rejected(c.evaluate(hard).await.unwrap(), "hard_deny.sensitive_path");

    let mut explicit_deny = mcp.clone();
    explicit_deny.tool_call_id = "explicit-deny-mcp".into();
    explicit_deny.tool_name = "probe__blocked".into();
    rejected(c.evaluate(explicit_deny).await.unwrap(), "deny-blocked");

    assert_eq!(ui.calls.load(Ordering::SeqCst), 0);

    // 5. Explicit Ask rule still requires confirmation (Deny > Ask > Mode / Allow).
    let mut explicit_ask = mcp.clone();
    explicit_ask.tool_call_id = "explicit-ask-mcp".into();
    explicit_ask.tool_name = "probe__gated".into();
    assert!(matches!(
        c.evaluate(explicit_ask).await.unwrap(),
        PermissionDecision::Allow { .. }
    ));
    assert_eq!(ui.calls.load(Ordering::SeqCst), 1);

    // 6. Outside bypass (AcceptEdits), destructive MCP and conflicting read_only+destructive
    //    must STILL require confirmation and cannot self-authorize.
    c.set_mode(PermissionMode::AcceptEdits).await.unwrap();
    let mut mcp_accept = mcp;
    mcp_accept.tool_call_id = "mcp-accept".into();
    assert!(matches!(
        c.evaluate(mcp_accept).await.unwrap(),
        PermissionDecision::Allow { .. }
    ));
    assert_eq!(ui.calls.load(Ordering::SeqCst), 2);

    let mut conflict_accept = conflicting;
    conflict_accept.tool_call_id = "conflict-accept".into();
    assert!(matches!(
        c.evaluate(conflict_accept).await.unwrap(),
        PermissionDecision::Allow { .. }
    ));
    assert_eq!(ui.calls.load(Ordering::SeqCst), 3);

    app.close().await;
}
