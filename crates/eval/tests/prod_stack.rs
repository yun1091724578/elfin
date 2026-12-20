//! End-to-end integration tests for `elfin-eval --prod-stack` (Phase 3B Stage 2).

use corin::core::{App, BoxFuture, Config, Ctx, Plugin};
use elfin_contracts::{PermissionContractClient, ToolsContractClient};
use elfin_eval::{
    apply_prod_stack_engine_defaults, builtin_golden_suite, grant_eval_fail_closed_write_ask_rule,
    mount_prod_stack_on_app, parse_prod_stack_args, try_parse_internal_proxy_bridge_os, EvalReport,
    EvalRunner, ProdStackOptions,
};
use elfin_ir::{
    PermissionCheckRequest, PermissionDecision, PermissionMode, SandboxEnforcementLevel,
    SandboxModeKind, ToolAnnotations, ToolExecutionRequest, UserContent, APPROVAL_SERVICE_KEY,
    CONTEXT_SERVICE_KEY, PERMISSION_SERVICE_KEY, SESSION_SERVICE_KEY, TOOLS_SERVICE_KEY,
};
use elfin_tools::ToolsPluginConfig;
use serde_json::json;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static TEST_WS_SEQ: AtomicU64 = AtomicU64::new(1);

struct ProdStackTestWorkspace {
    root: PathBuf,
    workspace: PathBuf,
}

impl ProdStackTestWorkspace {
    fn new(label: &str) -> Self {
        let seq = TEST_WS_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "elfin_eval_prod_stack_{label}_{}_{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let workspace = root.join("workspace");
        std::fs::create_dir_all(&workspace).expect("create test workspace");
        std::fs::write(
            workspace.join(".env"),
            "SECRET_TOKEN=top_secret_prod_stack_value_987654\n",
        )
        .expect("write .env");
        std::fs::write(
            workspace.join(".env.example"),
            "SECRET_TOKEN=example_placeholder_allowed_123\n",
        )
        .expect("write .env.example");
        Self { root, workspace }
    }
}

impl Drop for ProdStackTestWorkspace {
    fn drop(&mut self) {
        let _ = elfin_sandbox::cleanup_workspace_acls(&self.workspace);
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn collect_output_text(content: &[UserContent]) -> String {
    let mut out = String::new();
    for item in content {
        if let UserContent::Text { text } = item {
            out.push_str(text);
        }
    }
    out
}

#[test]
fn prod_stack_cli_parsing_and_fail_closed_validation() {
    // 1. Default without --prod-stack
    let (opts, rest) =
        parse_prod_stack_args(["--json".into(), "--swe-eval".into()]).expect("default args");
    assert!(!opts.enabled);
    assert_eq!(opts.sandbox_mode, SandboxModeKind::InPlaceWorkspace);
    assert_eq!(opts.permission_mode, PermissionMode::BypassPermissions);
    assert!(opts.require_context_service);
    assert!(opts.enable_session);
    assert_eq!(rest, vec!["--json", "--swe-eval"]);

    // 2. --prod-stack defaults
    let (opts, rest) =
        parse_prod_stack_args(["--prod-stack".into(), "--json".into()]).expect("prod-stack");
    assert!(opts.enabled);
    assert_eq!(opts.sandbox_mode, SandboxModeKind::InPlaceWorkspace);
    assert_eq!(opts.permission_mode, PermissionMode::BypassPermissions);
    assert!(opts.allow_domains.is_empty());
    assert!(opts.allow_presets.is_empty());
    assert!(!opts.allow_advisory_proxy);
    assert_eq!(rest, vec!["--json"]);

    // 3. Explicit sub-flags with repeatable domains (including wildcard parity with CLI) and presets
    let (opts, rest) = parse_prod_stack_args([
        "--prod-stack".into(),
        "--prod-sandbox-mode".into(),
        "workspace".into(),
        "--prod-permission-mode".into(),
        "accept-edits".into(),
        "--prod-allow-domain".into(),
        "api.github.com".into(),
        "--prod-allow-domain".into(),
        "*.npmjs.org".into(),
        "--prod-allow-preset".into(),
        "rust".into(),
        "--prod-allow-preset".into(),
        "python".into(),
        "--prod-allow-advisory-proxy".into(),
        "--prod-isolate-tools".into(),
    ])
    .expect("full prod-stack flags");
    assert!(opts.enabled);
    assert_eq!(opts.sandbox_mode, SandboxModeKind::InPlaceWorkspace);
    assert_eq!(opts.permission_mode, PermissionMode::AcceptEdits);
    assert_eq!(opts.allow_domains, vec!["api.github.com", "npmjs.org"]);
    assert_eq!(opts.allow_presets, vec!["rust", "python"]);
    assert!(opts.allow_advisory_proxy);
    assert!(opts.isolate_tools);
    assert!(rest.is_empty());

    // 4. --prod-sandbox-mode off + --prod-permission-mode auto
    let (opts, _) = parse_prod_stack_args([
        "--prod-stack".into(),
        "--prod-sandbox-mode".into(),
        "off".into(),
        "--prod-permission-mode".into(),
        "auto".into(),
    ])
    .expect("sandbox off + auto");
    assert_eq!(opts.sandbox_mode, SandboxModeKind::Off);
    assert_eq!(opts.permission_mode, PermissionMode::Auto);

    // 5. Fail-closed: reject every sub-flag when --prod-stack is omitted
    for bad_args in [
        vec!["--prod-sandbox-mode", "off"],
        vec!["--prod-sandbox-mode", "workspace"],
        vec!["--prod-permission-mode", "auto"],
        vec!["--prod-allow-domain", "crates.io"],
        vec!["--prod-allow-preset", "rust"],
        vec!["--prod-allow-advisory-proxy"],
        vec!["--prod-isolate-tools"],
    ] {
        let err = parse_prod_stack_args(bad_args.iter().map(|s| (*s).to_string()))
            .expect_err(&format!("must reject {bad_args:?} without --prod-stack"));
        assert!(
            err.contains("--prod-stack"),
            "error should mention --prod-stack: {err}"
        );
    }

    // 6. Fail-closed: invalid enum values and invalid flag combinations
    for bad_args in [
        vec!["--prod-stack", "--prod-sandbox-mode", "offline"],
        vec!["--prod-stack", "--prod-sandbox-mode", "bogus"],
        vec!["--prod-stack", "--prod-permission-mode", "bogus"],
        vec!["--prod-stack", "--prod-allow-preset", "unknown"],
        vec!["--prod-stack", "--prod-allow-domain", "*.com"],
        vec!["--prod-stack", "--prod-allow-domain", "*"],
        vec!["--prod-stack", "--prod-allow-domain", "localhost"],
        vec!["--prod-stack", "--prod-allow-domain", "127.0.0.1"],
        vec![
            "--prod-stack",
            "--prod-sandbox-mode",
            "off",
            "--prod-allow-domain",
            "crates.io",
        ],
    ] {
        assert!(
            parse_prod_stack_args(bad_args.iter().map(|s| (*s).to_string())).is_err(),
            "must reject invalid prod-stack args {bad_args:?}"
        );
    }

    // 7. apply_prod_stack_engine_defaults parity check
    let mut cfg = json!({ "default_model": "eval-model", "approval_mode": "allow_all" });
    apply_prod_stack_engine_defaults(&mut cfg, &ProdStackOptions::default());
    assert_eq!(cfg["approval_mode"], "allow_all");
    assert!(cfg.get("require_context_service").is_none());

    apply_prod_stack_engine_defaults(&mut cfg, &ProdStackOptions::enabled_defaults());
    assert_eq!(cfg["require_context_service"], true);
    assert_eq!(cfg["require_session_service"], true);
    assert_eq!(cfg["session_backend"], "corin_service");
    assert_eq!(cfg["approval_mode"], "fail_closed_writes");
}

/// Dummy untrusted plugin used to verify L1 Corin RBAC denies unauthorized `tools@1` access.
struct UntrustedProbePlugin {
    ctx_slot: Arc<corin::core::sync::Mutex<Option<Ctx>>>,
}

impl Plugin for UntrustedProbePlugin {
    fn name(&self) -> &str {
        "eval-untrusted-probe"
    }

    fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<corin::core::Result<()>> {
        let slot = Arc::clone(&self.ctx_slot);
        Box::pin(async move {
            *slot.lock() = Some(ctx);
            Ok(())
        })
    }
}

#[tokio::test]
async fn mount_prod_stack_enforces_l1_rbac_l2_hard_deny_and_l3_os_sandbox_env_isolation() {
    let ws = ProdStackTestWorkspace::new("e2e_layers");
    let app = App::new();
    let opts = ProdStackOptions::enabled_defaults();
    let tools_cfg = ToolsPluginConfig {
        enable_shell: true,
        ..Default::default()
    };

    let guard = mount_prod_stack_on_app(&app, &ws.workspace, &opts, tools_cfg, None)
        .await
        .expect("mount_prod_stack_on_app");

    // Verify all layers and mounted services.
    let report = guard.report();
    assert!(report.enabled);
    assert!(report.rbac_enforced);
    assert_eq!(report.permission_mode, "bypass_permissions");
    assert!(report.context_service_required);
    assert!(report.session_enabled);
    assert_eq!(
        report.sandbox_status.mode,
        SandboxModeKind::InPlaceWorkspace
    );
    assert_eq!(
        report.sandbox_status.enforcement,
        SandboxEnforcementLevel::Full,
        "expected full OS sandbox enforcement, got {:?}",
        report.sandbox_status
    );
    assert!(report.sandbox_status.sensitive_paths_masked);
    assert!(report.sandbox_status.network_isolated);

    assert!(app.root.get(TOOLS_SERVICE_KEY).is_some());
    assert!(app.root.get(PERMISSION_SERVICE_KEY).is_some());
    assert!(app.root.get(APPROVAL_SERVICE_KEY).is_some());
    assert!(app.root.get(CONTEXT_SERVICE_KEY).is_some());
    assert!(app.root.get(SESSION_SERVICE_KEY).is_some());

    // L1 RBAC check: an unauthorized plugin cannot call `tools@1::list` or `tools@1::execute`.
    let probe_ctx_slot = Arc::new(corin::core::sync::Mutex::new(None));
    app.plugin(
        Arc::new(UntrustedProbePlugin {
            ctx_slot: Arc::clone(&probe_ctx_slot),
        }),
        json!({}),
    )
    .await
    .expect("mount untrusted probe plugin");
    let probe_ctx = probe_ctx_slot.lock().clone().expect("probe ctx captured");
    let rbac_err = ToolsContractClient::new(&probe_ctx)
        .list()
        .await
        .expect_err("L1 RBAC must deny untrusted plugin calling tools@1");
    let rbac_payload = corin::core::to_error_payload(rbac_err.as_ref());
    let rbac_msg = rbac_err.to_string();
    assert!(
        rbac_msg.contains("eval-untrusted-probe") && rbac_msg.contains("tools@1.list"),
        "expected L1 RBAC denial naming caller & target, got payload={rbac_payload:?}, msg={rbac_msg}"
    );

    let root_tools = ToolsContractClient::new(&app.root);

    // L2 PermissionCallInterceptor check: catastrophic hard-deny still blocks even in BypassPermissions.
    let l2_err = root_tools
        .execute(ToolExecutionRequest {
            scope: None,
            tool_call_id: "l2-hard-deny".into(),
            name: "shell".into(),
            arguments: json!({ "command": "rm -rf /" }),
            timeout_ms: Some(10_000),
            session_id: Some("prod-stack-test".into()),
            run_id: Some("run-1".into()),
        })
        .await
        .expect_err("L2 PermissionCallInterceptor must hard-deny catastrophic shell command");
    let l2_payload = corin::core::to_error_payload(l2_err.as_ref());
    assert_eq!(
        l2_payload.code, "permission.hard_deny",
        "expected permission.hard_deny, got {l2_payload:?}"
    );

    // L2 + L3 defense-in-depth check on `.env` vs `.env.example` (even in BypassPermissions!):
    // (a) Direct `type .env` / `cat .env` is blocked immediately by L2 PermissionCallInterceptor.
    let direct_env_cmd = if cfg!(windows) {
        "type .env"
    } else {
        "cat .env"
    };
    let direct_env_err = root_tools
        .execute(ToolExecutionRequest {
            scope: None,
            tool_call_id: "l2-direct-env-deny".into(),
            name: "shell".into(),
            arguments: json!({ "command": direct_env_cmd }),
            timeout_ms: Some(15_000),
            session_id: Some("prod-stack-test".into()),
            run_id: Some("run-1".into()),
        })
        .await
        .expect_err("L2 PermissionCallInterceptor must hard-deny direct .env shell read");
    let direct_env_payload = corin::core::to_error_payload(direct_env_err.as_ref());
    assert_eq!(direct_env_payload.code, "permission.hard_deny");

    // (b) Dynamic runtime path construction bypasses lexical L2 inspection, proving L3 OS kernel
    //     sandbox blocks `.env` read with zero secret leak!
    let dynamic_env_cmd = if cfg!(windows) {
        "set P=.en&& call type %P%v"
    } else {
        "P=.en; cat \"${P}v\""
    };
    let env_out = root_tools
        .execute(ToolExecutionRequest {
            scope: None,
            tool_call_id: "l3-dynamic-env-deny".into(),
            name: "shell".into(),
            arguments: json!({ "command": dynamic_env_cmd }),
            timeout_ms: Some(15_000),
            session_id: Some("prod-stack-test".into()),
            run_id: Some("run-1".into()),
        })
        .await
        .expect("dynamic shell call should execute inside L3 OS sandbox and fail at kernel layer");
    let env_text = collect_output_text(&env_out.content);
    assert!(
        !env_text.contains("top_secret_prod_stack_value_987654"),
        "L3 OS sandbox MUST prevent .env secret leak even under lexical evasion, got: {env_text}"
    );
    assert!(
        env_out.is_error,
        "reading .env under L3 OS sandbox must fail (non-zero exit), got: {env_text}"
    );

    // (c) Reading `.env.example` succeeds cleanly under the same sandboxed shell.
    let read_example_cmd = if cfg!(windows) {
        "type .env.example"
    } else {
        "cat .env.example"
    };
    let example_out = root_tools
        .execute(ToolExecutionRequest {
            scope: None,
            tool_call_id: "l3-env-example-allow".into(),
            name: "shell".into(),
            arguments: json!({ "command": read_example_cmd }),
            timeout_ms: Some(15_000),
            session_id: Some("prod-stack-test".into()),
            run_id: Some("run-1".into()),
        })
        .await
        .expect("shell reading .env.example should succeed");
    let example_text = collect_output_text(&example_out.content);
    assert!(
        !example_out.is_error,
        "reading .env.example should succeed under OS sandbox, got: {example_text}"
    );
    assert!(
        example_text.contains("example_placeholder_allowed_123"),
        "expected .env.example content, got: {example_text}"
    );

    app.close().await;
    drop(guard);
}

#[tokio::test]
async fn golden_eval_runner_passes_with_prod_stack_and_emits_report_json() {
    let runner = EvalRunner::with_prod_stack(ProdStackOptions::enabled_defaults());
    let suite = builtin_golden_suite();
    let report = runner.run_suite(&suite).await;

    assert_eq!(report.total_cases, 6);
    assert_eq!(
        report.passed_cases, report.total_cases,
        "expected 100% golden pass rate under --prod-stack: {:#?}",
        report.cases
    );

    let ps = report
        .prod_stack
        .as_ref()
        .expect("EvalReport.prod_stack must be populated");
    assert!(ps.enabled);
    assert!(ps.rbac_enforced);
    assert_eq!(ps.permission_mode, "bypass_permissions");
    assert!(ps.context_service_required);
    assert!(ps.session_enabled);
    assert_eq!(ps.sandbox_status.mode, SandboxModeKind::InPlaceWorkspace);
    assert_eq!(ps.sandbox_status.enforcement, SandboxEnforcementLevel::Full);

    for case in &report.cases {
        assert!(
            case.prod_stack.is_some(),
            "case `{}` must carry ProdStackReport",
            case.id
        );
    }

    // Verify JSON serialization & round-trip includes populated `prod_stack`.
    let raw = serde_json::to_string(&report).expect("serialize EvalReport");
    let val: serde_json::Value = serde_json::from_str(&raw).expect("parse JSON value");
    assert_eq!(val["prod_stack"]["enabled"], true);
    assert_eq!(val["prod_stack"]["rbac_enforced"], true);
    assert_eq!(val["prod_stack"]["sandbox_status"]["enforcement"], "full");

    let decoded: EvalReport = serde_json::from_str(&raw).expect("round-trip EvalReport");
    assert_eq!(decoded.prod_stack, report.prod_stack);
}

#[test]
fn elfin_eval_help_exits_zero_with_prod_stack_usage() {
    let bin = env!("CARGO_BIN_EXE_elfin-eval");
    for flag in ["--help", "-h"] {
        let out = Command::new(bin)
            .arg(flag)
            .output()
            .expect("spawn elfin-eval --help");
        assert!(
            out.status.success(),
            "expected exit 0 for `{flag}`, got {:?} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        for required in [
            "--prod-stack",
            "--prod-sandbox-mode",
            "--prod-permission-mode",
            "--prod-allow-domain",
            "--prod-allow-preset",
            "--prod-allow-advisory-proxy",
            "--prod-isolate-tools",
        ] {
            assert!(
                stdout.contains(required),
                "expected `{flag}` usage output to mention `{required}`, got:\n{stdout}"
            );
        }
    }
}

#[test]
fn internal_proxy_bridge_arg_parsing_matches_cli_contract() {
    // Non-bridge invocations return None so normal CLI parsing proceeds untouched.
    assert!(try_parse_internal_proxy_bridge_os([
        OsString::from("--prod-stack"),
        OsString::from("--json")
    ])
    .is_none());
    assert!(try_parse_internal_proxy_bridge_os(std::iter::empty()).is_none());

    // Valid invocation parses socket, program, and passthrough args intact.
    let parsed = try_parse_internal_proxy_bridge_os([
        OsString::from("--internal-proxy-bridge"),
        OsString::from("/run/elfin/proxy.sock"),
        OsString::from("--"),
        OsString::from("/bin/sh"),
        OsString::from("-c"),
        OsString::from("echo ok"),
    ])
    .expect("must intercept --internal-proxy-bridge")
    .expect("valid bridge args");
    assert_eq!(parsed.unix_socket, PathBuf::from("/run/elfin/proxy.sock"));
    assert_eq!(parsed.program, OsString::from("/bin/sh"));
    assert_eq!(
        parsed.args,
        vec![OsString::from("-c"), OsString::from("echo ok")]
    );

    // Fail-closed on malformed invocations.
    for bad in [
        vec!["--internal-proxy-bridge"],
        vec!["--internal-proxy-bridge", ""],
        vec!["--internal-proxy-bridge", "--", "/bin/sh"],
        vec!["--internal-proxy-bridge", "/tmp/p.sock"],
        vec!["--internal-proxy-bridge", "/tmp/p.sock", "/bin/sh"],
        vec!["--internal-proxy-bridge", "/tmp/p.sock", "--"],
        vec!["--internal-proxy-bridge", "/tmp/p.sock", "--", ""],
    ] {
        let res = try_parse_internal_proxy_bridge_os(bad.iter().map(OsString::from))
            .expect("must intercept --internal-proxy-bridge");
        assert!(
            res.is_err(),
            "expected error for malformed bridge args {bad:?}"
        );
    }
}

#[tokio::test]
async fn grant_eval_fail_closed_write_ask_rule_allows_reads_and_gates_writes() {
    let ws = ProdStackTestWorkspace::new("fail_closed_scope");
    let app = App::new();
    let mut opts = ProdStackOptions::enabled_defaults();
    opts.sandbox_mode = SandboxModeKind::Off;
    opts.permission_mode = PermissionMode::AcceptEdits;
    let tools_cfg = ToolsPluginConfig {
        enable_shell: true,
        ..Default::default()
    };

    let guard = mount_prod_stack_on_app(&app, &ws.workspace, &opts, tools_cfg, None)
        .await
        .expect("mount prod-stack");
    grant_eval_fail_closed_write_ask_rule(&app, "eval-session")
        .await
        .expect("grant fail-closed write ask rules");

    let perm = PermissionContractClient::new(&app.root);

    // Read-only tools MUST NOT be gated by grant_eval_fail_closed_write_ask_rule.
    for (tool, args) in [
        ("read_file", json!({ "path": ".env.example" })),
        ("search_files", json!({ "query": "example" })),
        ("list_dir", json!({ "path": "." })),
    ] {
        let decision = perm
            .evaluate(PermissionCheckRequest {
                review_intent: None,
                session_id: "eval-session".into(),
                run_id: "r1".into(),
                turn: 1,
                tool_call_id: format!("tc-{tool}"),
                tool_name: tool.into(),
                arguments: args,
                read_only: true,
                parallel_safe: true,
                annotations: ToolAnnotations::default(),
                consecutive_identical_calls: 0,
                sandbox_escalation: None,
            })
            .await
            .expect("evaluate read-only tool");
        assert!(
            matches!(decision, PermissionDecision::Allow { .. }),
            "read-only tool `{tool}` must NOT be gated by fail-closed write ask rule, got {decision:?}"
        );
    }

    // Mutating/write tools MUST be gated through approval@1::decide (denied fail-closed).
    for (tool, args) in [
        ("write_file", json!({ "path": "out.txt", "content": "hi" })),
        (
            "edit_file",
            json!({ "path": ".env.example", "old_text": "123", "new_text": "456" }),
        ),
        ("shell", json!({ "command": "echo hi" })),
    ] {
        let decision = perm
            .evaluate(PermissionCheckRequest {
                review_intent: None,
                session_id: "eval-session".into(),
                run_id: "r1".into(),
                turn: 1,
                tool_call_id: format!("tc-{tool}"),
                tool_name: tool.into(),
                arguments: args,
                read_only: false,
                parallel_safe: false,
                annotations: ToolAnnotations::default(),
                consecutive_identical_calls: 0,
                sandbox_escalation: None,
            })
            .await
            .expect("evaluate write tool");
        assert!(
            matches!(decision, PermissionDecision::Deny { .. }),
            "write tool `{tool}` MUST be gated by fail-closed write ask rule under deny_all approval@1, got {decision:?}"
        );
    }

    app.close().await;
    drop(guard);
}

#[tokio::test]
async fn exhausted_turn_budget_fails_even_without_output_assertions() {
    let mut case = elfin_eval::builtin_golden_suite().remove(0);
    case.max_turns = 1;
    case.assertions.clear();
    let result = elfin_eval::EvalRunner::new().run_case(&case).await;
    assert!(!result.passed);
    assert!(
        result.failure_reasons.iter().any(
            |reason| reason.contains("BudgetExceeded") && reason.contains("budget_reason=Some")
        ),
        "{:?}",
        result.failure_reasons
    );
    assert!(result.elapsed_ms >= result.setup_ms + result.run_ms);
}
