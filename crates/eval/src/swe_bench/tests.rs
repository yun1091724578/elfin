use super::meta_loop::{
    check_swe_dev_improved, check_swe_heldout_no_regression, check_swe_scope_paths,
};
use super::observation::{
    classify_swe_failure, extract_final_excerpt, extract_tool_result_excerpt, format_run_status,
};
use super::verify::{
    extract_patch_target_paths, is_test_or_scaffold_path, parse_cargo_test_output,
};
use super::*;
use elfin_engine::{
    AssistantMessage, BudgetExceededReason, ContentBlock, RunResult, RunStatus, UserContent,
};
use std::collections::BTreeMap;

fn mock_report(resolved_rate: f64, f2p: f64, p2p_ok: bool) -> SweEvalReport {
    SweEvalReport {
        inputs: Some(super::RunInputs {
            concurrency: 1,
            strategy_id: "s".into(),
            environment_id: "e".into(),
            verifier_id: "check".into(),
            binary_sha256: "a".repeat(64),
            ..Default::default()
        }),
        patch_source: "workspace".into(),
        tasks_completed_resolved: 0,
        elfin_git_commit: None,
        host_os: None,
        max_turns: None,
        max_tool_calls: None,
        max_wall_time_ms: None,
        approval_mode: "allow_all".into(),
        agent: "elfin".to_string(),
        split: "dev".to_string(),
        model: "m".to_string(),
        reasoning_effort: None,
        tasks_total: 2,
        tasks_delivered: None,
        require_new_branch: false,
        tasks_resolved: if resolved_rate >= 0.5 { 1 } else { 0 },
        resolved_rate,
        mean_f2p_pass_rate: f2p,
        mean_p2p_pass_rate: if p2p_ok { 1.0 } else { 0.5 },
        p2p_zero_regression: p2p_ok,
        total_input_tokens: 0,
        total_output_tokens: 0,
        total_cache_read_tokens: 0,
        llm_cache_hit_rate: 0.0,
        total_elapsed_ms: 0,
        attribution_summary: None,
        governance: None,
        prod_stack: None,
        tasks: (0..2)
            .map(|idx| SweTaskResult {
                task_id: format!("fixture-{idx}"),
                split: "dev".into(),
                language: "python".into(),
                resolved: false,
                f2p_passed: 0,
                f2p_total: 1,
                f2p_pass_rate: 0.0,
                p2p_passed: 1,
                p2p_total: 1,
                p2p_regressed: false,
                verification: "native_sample".into(),
                f2p_expected: None,
                p2p_expected: None,
                agent_turns: 0,
                agent_tool_calls: 0,
                input_tokens: 0,
                output_tokens: 0,
                cache_read_tokens: 0,
                llm_cache_hit_rate: 0.0,
                patch_bytes: 0,
                elapsed_ms: 0,
                top_failures: vec![],
                run_status: "error".into(),
                failure_category: "completed".into(),
                tool_calls_by_name: BTreeMap::new(),
                tool_errors_by_name: BTreeMap::new(),
                test_command_requests: 0,
                edit_failures: 0,
                edit_multi_hunk_calls: 0,
                final_assistant_excerpt: None,
                attribution: Some(super::types::SweTaskAttribution {
                    task_inputs: "recipe".into(),
                    f2p_selection: "one".into(),
                    p2p_selection: "two".into(),
                    ..Default::default()
                }),
                prod_stack: None,
                shell_error_samples: vec![],
                edit_error_samples: vec![],
                error: None,
            })
            .collect(),
    }
}

#[test]
fn junit_summary_json_and_scope_guards_work() {
    let parsed: super::verify::JunitSummary = serde_json::from_str(
        r#"{"total":10,"passed":7,"failed":3,"failures":["t1: AssertionError"]}"#,
    )
    .expect("parse junit summary");
    assert_eq!(parsed.total, 10);
    assert_eq!(parsed.passed, 7);
    assert_eq!(parsed.failed, 3);

    assert!(check_swe_scope_paths(&["crates/tools/src/fs_tools.rs".into()]).is_ok());
    assert!(check_swe_scope_paths(&["crates/engine/src/run/turn.rs".into()]).is_ok());
    assert!(check_swe_scope_paths(&["crates/context/src/prune.rs".into()]).is_ok());
    assert!(check_swe_scope_paths(&["crates/eval/src/swe_bench.rs".into()]).is_err());
    assert!(check_swe_scope_paths(&[]).is_err());
}

#[test]
fn swe_pareto_gates_accept_f2p_or_resolved_gain_and_block_regressions() {
    let base = mock_report(0.0, 0.20, true);
    let gain_f2p = mock_report(0.0, 0.30, true);
    let gain_res = mock_report(0.5, 0.20, true);
    let p2p_reg = mock_report(0.5, 0.80, false);
    let tiny_noise = mock_report(0.0, 0.22, true);

    assert!(check_swe_dev_improved(&base, &gain_f2p).is_ok());
    assert!(check_swe_dev_improved(&base, &gain_res).is_ok());
    assert!(check_swe_dev_improved(&base, &p2p_reg).is_err());
    assert!(check_swe_dev_improved(&base, &tiny_noise).is_err());

    let base_h = mock_report(0.5, 0.60, true);
    let ok_h = mock_report(0.5, 0.59, true);
    let bad_h = mock_report(0.5, 0.50, true);
    assert!(check_swe_heldout_no_regression(&base_h, &ok_h).is_ok());
    assert!(check_swe_heldout_no_regression(&base_h, &bad_h).is_err());
}

#[test]
fn swe_diagnostics_classify_and_excerpt_safely() {
    assert_eq!(
        classify_swe_failure(true, "completed", 120, 3, false, false),
        "resolved"
    );
    assert_eq!(
        classify_swe_failure(false, "error", 0, 0, false, true),
        "runtime_error"
    );
    assert_eq!(
        classify_swe_failure(false, "completed", 120, 0, true, true),
        "runtime_error"
    );
    assert_eq!(
        classify_swe_failure(false, "budget_exceeded:max_turns", 120, 0, true, true),
        "runtime_error"
    );
    assert_eq!(
        classify_swe_failure(false, "budget_exceeded:max_turns", 42, 0, false, false),
        "budget_exhausted_turns"
    );
    assert_eq!(
        classify_swe_failure(false, "budget_exceeded:max_tool_calls", 42, 0, false, false),
        "budget_exhausted_tool_calls"
    );
    assert_eq!(
        classify_swe_failure(false, "budget_exceeded:wall_time", 42, 0, false, false),
        "budget_exhausted_wall_time"
    );
    assert_eq!(
        classify_swe_failure(false, "completed", 0, 0, false, false),
        "empty_patch"
    );
    assert_eq!(
        classify_swe_failure(false, "completed", 50, 1, true, false),
        "p2p_regression"
    );
    assert_eq!(
        classify_swe_failure(false, "completed", 50, 2, false, false),
        "partial_f2p"
    );
    assert_eq!(
        classify_swe_failure(false, "completed", 50, 0, false, false),
        "zero_f2p"
    );

    let mut rr = RunResult {
        session_id: "s".into(),
        run_id: "r".into(),
        client_run_id: None,
        parent_run_id: None,
        status: RunStatus::BudgetExceeded,
        stop_reason: None,
        budget_reason: Some(BudgetExceededReason::MaxTurns),
        error: None,
        final_message: None,
        turns: 10,
        tool_calls: 20,
        usage: Default::default(),
        unconsumed_steers: Vec::new(),
        event_seq_start: 1,
        event_seq_end: 2,
    };
    assert_eq!(format_run_status(&rr), "budget_exceeded:max_turns");
    rr.status = RunStatus::Completed;
    rr.budget_reason = None;
    assert_eq!(format_run_status(&rr), "completed");

    let msg = AssistantMessage {
        content: vec![ContentBlock::Text {
            text: "你好世界\n   测试截断安全边界".to_string(),
            phase: None,
            item_id: None,
            is_refusal: false,
        }],
        api: elfin_ir::Api::Custom(String::new()),
        provider: "p".into(),
        model: "m".into(),
        usage: Default::default(),
        stop_reason: elfin_engine::StopReason::Stop,
        error_message: None,
        response_id: None,
        timestamp: 0,
    };
    let excerpt = extract_final_excerpt(Some(&msg), 8).expect("excerpt");
    assert!(excerpt.ends_with("..."));
    assert!(excerpt.chars().count() <= 8);
}

#[test]
fn test_or_scaffold_paths_are_detected_and_infra_errors_block_promotion() {
    for p in [
        "conftest.py",
        "tests/conftest.py",
        "sub/conftest.py",
        "pyproject.toml",
        "pytest.ini",
        "tests/helper.py",
    ] {
        assert!(
            is_test_or_scaffold_path(p, "python"),
            "python scaffold expected: {p}"
        );
    }
    for path in [
        "src/app.py",
        "pkg/base_test.py",
        "pkg/test_helpers.py",
        "setup.cfg",
    ] {
        assert!(!is_test_or_scaffold_path(path, "python"));
    }
    assert!(!is_test_or_scaffold_path("vulture/core.py", "python"));

    assert!(is_test_or_scaffold_path("tests/it.rs", "rust"));
    assert!(is_test_or_scaffold_path("Cargo.toml", "rust"));
    assert!(!is_test_or_scaffold_path("src/lib.rs", "rust"));

    let mut base = mock_report(0.0, 0.20, true);
    let cand = mock_report(0.5, 0.80, true);
    base.tasks.push(SweTaskResult {
        task_id: "t1".into(),
        split: "dev".into(),
        language: "python".into(),
        resolved: false,
        f2p_passed: 0,
        f2p_total: 1,
        f2p_pass_rate: 0.0,
        p2p_passed: 1,
        p2p_total: 1,
        p2p_regressed: false,
        verification: "unknown".into(),
        f2p_expected: None,
        p2p_expected: None,
        agent_turns: 0,
        agent_tool_calls: 0,
        input_tokens: 0,
        output_tokens: 0,
        cache_read_tokens: 0,
        llm_cache_hit_rate: 0.0,
        patch_bytes: 0,
        elapsed_ms: 0,
        top_failures: vec![],
        run_status: "error".into(),
        failure_category: "runtime_error".into(),
        tool_calls_by_name: BTreeMap::new(),
        tool_errors_by_name: BTreeMap::new(),
        test_command_requests: 0,
        edit_failures: 0,
        edit_multi_hunk_calls: 0,
        final_assistant_excerpt: None,
        attribution: None,
        prod_stack: None,
        shell_error_samples: vec![],
        edit_error_samples: vec![],
        error: None,
    });
    assert!(check_swe_dev_improved(&base, &cand).is_err());
    let mut task = base.tasks[0].clone();
    task.agent_turns = 42;
    task.error = None;
    task.run_status = "budget_exceeded:wall_time".into();
    task.p2p_passed = 0;
    task.p2p_total = 0;
    super::runner::record_verdict(&mut task, Err("verification timed out".into()));
    assert_eq!(task.verification, "unknown");
    assert_eq!(task.agent_turns, 42);
    assert_eq!(task.run_status, "budget_exceeded:wall_time");
    assert!(!task.resolved && !task.p2p_regressed);
    assert_eq!(task.error.as_deref(), Some("verification timed out"));
    assert!(check_swe_heldout_no_regression(&base, &cand).is_err());
}

#[test]
fn extract_patch_target_paths_handles_new_modified_and_test_sh() {
    let sample = "\
diff --git a/test.sh b/test.sh
--- a/test.sh
+++ b/test.sh
@@ -1 +1 @@
-a
+b
diff --git a/tests/test_cache.py b/tests/test_cache.py
new file mode 100644
--- /dev/null
+++ b/tests/test_cache.py
@@ -0,0 +1 @@
+def test_ok(): pass
diff --git a/tests/test_config.py b/tests/test_config.py
--- a/tests/test_config.py\t2026-01-01
+++ b/tests/test_config.py\t2026-01-02
@@ -1 +1 @@
-x
+y
";
    assert_eq!(
        extract_patch_target_paths(sample),
        vec![
            "tests/test_cache.py".to_string(),
            "tests/test_config.py".to_string(),
        ]
    );
}

#[test]
fn extract_tool_result_excerpt_compacts_and_truncates_utf8_safely() {
    let content = vec![
        UserContent::text("  exit_code:   1\n--- stderr ---\n"),
        UserContent::text("命令语法不正确   测试截断"),
    ];
    let full = extract_tool_result_excerpt(&content, 100);
    assert_eq!(full, "exit_code: 1 --- stderr --- 命令语法不正确 测试截断");
    let short = extract_tool_result_excerpt(&content, 20);
    assert!(short.ends_with("..."));
    assert!(short.chars().count() <= 20);
}

#[test]
fn parse_cargo_test_output_handles_ok_failed_and_compile_errors() {
    let out = "\
running 3 tests
test foo::one ... ok
test foo::two ... FAILED
test foo::three ... ok
";
    let summary = parse_cargo_test_output(out, "", false);
    assert_eq!(summary.total, 3);
    assert_eq!(summary.passed, 2);
    assert_eq!(summary.failed, 1);
    assert_eq!(summary.failures, vec!["foo::two: FAILED"]);

    let err = parse_cargo_test_output("", "error[E0425]: cannot find value `x`", false);
    assert_eq!(err.total, 1);
    assert_eq!(err.passed, 0);
    assert_eq!(err.failed, 1);
    assert!(err.failures[0].contains("cargo test failed"));
}

#[test]
fn swe_strategy_profile_parses_validates_and_renders_prompt() {
    let p = SweStrategyProfile::from_json_str(
        r#"{
            "name": "fast-wrapup",
            "soft_budget_warn_pct": 70,
            "soft_budget_final_pct": 85,
            "default_shell_timeout_ms": 45000,
            "max_shell_timeout_ms": 240000,
            "extra_system_guidance": "Prefer pytest -x -q."
        }"#,
    )
    .expect("valid strategy json");
    assert_eq!(p.name, "fast-wrapup");
    assert_eq!(p.max_shell_timeout_ms, 240_000);
    let rendered = p.render_system_prompt("Windows (cmd.exe)");
    assert!(rendered.contains("outline: true"), "{rendered}");
    assert!(rendered.contains("240000ms"), "{rendered}");
    assert!(rendered.contains("Prefer pytest -x -q."), "{rendered}");

    assert!(SweStrategyProfile::from_json_str(
        r#"{ "soft_budget_warn_pct": 90, "soft_budget_final_pct": 80 }"#,
    )
    .is_err());
    assert!(SweStrategyProfile::from_json_str(
        r#"{ "default_shell_timeout_ms": 200000, "max_shell_timeout_ms": 100000 }"#,
    )
    .is_err());
}

#[test]
fn delivery_requires_a_fresh_branch_only_when_requested() {
    use super::observation::delivered;
    let mut attr = super::types::SweTaskAttribution {
        initial_branches: Some(vec!["existing".into(), "other".into()]),
        delivery: Some(elfin_ir::DeliverySnapshot {
            head: "changed".into(),
            branch: Some("other".into()),
            head_changed: true,
            clean: true,
        }),
        ..Default::default()
    };
    assert!(delivered(&attr, false));
    assert!(!delivered(&attr, true));
    attr.delivery.as_mut().unwrap().branch = Some("fresh".into());
    assert!(delivered(&attr, true));
    attr.delivery.as_mut().unwrap().clean = false;
    assert!(!delivered(&attr, true));
}

#[test]
fn better_patch_scores_cannot_mask_lost_delivery() {
    let mut base = mock_report(0.5, 0.6, true);
    base.tasks_delivered = Some(1);
    let mut cand = mock_report(1.0, 1.0, true);
    for value in [None, Some(0)] {
        cand.tasks_delivered = value;
        assert!(check_swe_dev_improved(&base, &cand).is_err());
        assert!(check_swe_heldout_no_regression(&base, &cand).is_err());
    }
    cand.tasks_delivered = Some(1);
    assert!(check_swe_dev_improved(&base, &cand).is_ok());
}

#[test]
fn patch_extraction_requires_staging_and_lossless_text() {
    use super::verify::extract_agent_patch_sync;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let git = |args: &[&str]| {
        let mut cmd = std::process::Command::new("git");
        cmd.current_dir(root).args(args);
        let out = crate::proc_exec::run_command_with_timeout(
            &mut cmd,
            std::time::Duration::from_secs(10),
            "fixture",
        )
        .unwrap();
        assert!(out.status.success(), "{out:?}");
    };
    git(&["init", "-q"]);
    git(&[
        "-c",
        "user.name=fixture",
        "-c",
        "user.email=test@example.invalid",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "--allow-empty",
        "-qm",
        "base",
    ]);
    let lock = root.join(".git/index.lock");
    std::fs::write(root.join(".gitignore"), b".pytest_cache/\n__pycache__/\n").unwrap();
    git(&["add", ".gitignore"]);
    git(&[
        "-c",
        "user.name=fixture",
        "-c",
        "user.email=test@example.invalid",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-qm",
        "ignore cache dirs",
    ]);
    // Both `.gitignore`-ignored cache dirs AND un-gitignored cache dirs must NEVER break
    // `extract_agent_patch_sync` or leak into the extracted patch.
    std::fs::create_dir_all(root.join(".pytest_cache/v/cache")).unwrap();
    std::fs::write(root.join(".pytest_cache/v/cache/stepwise"), b"cache").unwrap();
    std::fs::create_dir_all(root.join("pkg/__pycache__")).unwrap();
    std::fs::write(root.join("pkg/__pycache__/a.pyc"), b"pyc").unwrap();
    std::fs::create_dir_all(root.join("nested/htmlcov")).unwrap();
    std::fs::write(root.join("nested/htmlcov/index.html"), b"<html/>").unwrap();
    std::fs::write(root.join("new.txt"), b"ok\n").unwrap();
    std::fs::write(&lock, []).unwrap();
    assert!(extract_agent_patch_sync(root, "HEAD")
        .unwrap_err()
        .contains("add -N"));
    std::fs::remove_file(lock).unwrap();
    let patch = extract_agent_patch_sync(root, "HEAD").unwrap();
    assert!(patch.contains("new.txt"), "{patch}");
    assert!(!patch.contains(".pytest_cache"), "{patch}");
    assert!(!patch.contains("__pycache__"), "{patch}");
    assert!(!patch.contains("htmlcov"), "{patch}");
    std::fs::write(root.join("new.txt"), [0xff, b'\n']).unwrap();
    assert!(extract_agent_patch_sync(root, "HEAD")
        .unwrap_err()
        .contains("UTF-8"));
}

#[test]
fn commit_verification_never_uses_unsubmitted_files() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let git = |args: &[&str]| {
        let mut cmd = std::process::Command::new("git");
        cmd.current_dir(root)
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=fixture@example.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args);
        let out = crate::proc_exec::run_command_with_timeout(
            &mut cmd,
            std::time::Duration::from_secs(12),
            "fixture",
        )
        .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["commit", "--allow-empty", "-qm", "start"]);
    let base = git(&["rev-parse", "HEAD"]);
    git(&["switch", "-qc", "feature"]);
    std::fs::write(root.join("value"), "work in progress\n").unwrap();
    assert_eq!(verify::submitted_patch(root, &base, &base).unwrap(), "");
    git(&["add", "value"]);
    git(&["commit", "-qm", "change"]);
    let head = git(&["rev-parse", "HEAD"]);
    std::fs::write(root.join("value"), "not in commit\n").unwrap();
    std::fs::write(root.join("extra"), "untracked\n").unwrap();
    let before = git(&["status", "--porcelain"]);
    let text = verify::submitted_patch(root, &base, &head).unwrap();
    assert!(
        text.contains("work in progress")
            && !text.contains("not in commit")
            && !text.contains("extra")
    );
    assert_eq!(before, git(&["status", "--porcelain"]));
    assert!(verify::submitted_patch(root, &head, &base).is_err());
    let mut r = mock_report(1.0, 1.0, true);
    r.tasks_resolved = 2;
    r.tasks_delivered = Some(1);
    assert_eq!(r.admission_rate(), 0.5);
}

#[test]
fn reject_drift_in_configuration_or_test_identity() {
    let a = mock_report(0.5, 0.8, true);
    let mut b = mock_report(1.0, 0.95, true);
    b.inputs.as_mut().unwrap().concurrency = 3;
    assert!(check_swe_dev_improved(&a, &b).is_err());
    b.inputs = None;
    assert!(check_swe_dev_improved(&a, &b).is_err());
    b.inputs = a.inputs.clone();
    assert!(check_swe_dev_improved(&a, &b).is_ok());
    b.tasks[0].attribution.as_mut().unwrap().p2p_selection = "other".into();
    assert!(check_swe_dev_improved(&a, &b).is_err());
    b.tasks[0] = a.tasks[0].clone();
    b.tasks.reverse();
    assert!(check_swe_dev_improved(&a, &b).is_ok());
    b.tasks.pop();
    assert!(check_swe_dev_improved(&b, &b).is_err());
}

#[test]
fn fixed_ruler_comparison_enforces_provenance_and_computes_exact_sign_test() {
    // 1. Fail-closed provenance checks: missing inputs, full_manifest drift, p2p selection drift.
    let base = mock_report(0.5, 0.8, true);
    let mut no_prov = mock_report(1.0, 1.0, true);
    no_prov.inputs = None;
    assert!(compare_swe_reports(&base, &no_prov).is_err());

    let mut manifest_drift = mock_report(1.0, 1.0, true);
    manifest_drift.inputs.as_mut().unwrap().full_manifest = true;
    assert!(compare_swe_reports(&base, &manifest_drift).is_err());

    let mut node_drift = mock_report(1.0, 1.0, true);
    node_drift.tasks[0]
        .attribution
        .as_mut()
        .unwrap()
        .f2p_selection = "drifted".into();
    assert!(compare_swe_reports(&base, &node_drift).is_err());

    let mut reasoning_drift = mock_report(1.0, 1.0, true);
    reasoning_drift.reasoning_effort = Some("max".into());
    assert!(compare_swe_reports(&base, &reasoning_drift).is_err());

    let mut base_max = mock_report(0.5, 0.8, true);
    base_max.reasoning_effort = Some("max".into());
    assert!(compare_swe_reports(&base_max, &reasoning_drift).is_ok());

    let mut reasoning_low = mock_report(1.0, 1.0, true);
    reasoning_low.reasoning_effort = Some("low".into());
    assert!(compare_swe_reports(&base_max, &reasoning_low).is_err());

    // 2. Exact two-sided binomial sign-test matching audited 20-task replay (wins=4, losses=2 -> 0.6875).
    assert!(
        (two_sided_sign_test_p_value(4, 2) - 0.6875).abs() < 1e-12,
        "4 wins / 2 losses must give exact p=0.6875, got {}",
        two_sided_sign_test_p_value(4, 2)
    );
    assert!(
        (two_sided_sign_test_p_value(7, 0) - (2.0 / 128.0)).abs() < 1e-12,
        "7 wins / 0 losses must give exact p=0.015625"
    );
    assert_eq!(two_sided_sign_test_p_value(0, 0), 1.0);

    // 3. Build a 20-task comparable pair with wins=4, losses=2, both_pass=10, both_fail=4 and
    //    P2P sampled=716 / expected=44649 (1.60% coverage).
    let mk_20 = |resolved_flags: &[bool; 20]| {
        let mut rep = mock_report(0.0, 0.9875, false);
        rep.tasks_total = 20;
        rep.tasks_resolved = resolved_flags.iter().filter(|&&b| b).count();
        rep.resolved_rate = rep.tasks_resolved as f64 / 20.0;
        rep.tasks = (0..20)
            .map(|i| {
                let mut t = rep.tasks[0].clone();
                t.task_id = format!("task-{i:02}");
                t.resolved = resolved_flags[i];
                t.f2p_total = 64;
                t.f2p_passed = if resolved_flags[i] { 64 } else { 62 };
                t.f2p_expected = Some(64);
                t.p2p_total = if i == 0 { 116 } else { 31 };
                t.p2p_passed = t.p2p_total;
                t.p2p_expected = Some(if i == 0 { 25_649 } else { 1_000 });
                t
            })
            .collect();
        rep
    };
    let mut base_flags = [false; 20];
    for flag in &mut base_flags[..12] {
        *flag = true;
    }
    let mut cand_flags = [false; 20];
    // 10 both_pass (0..10), 2 losses (10..12), 4 wins (12..16), 4 both_fail (16..20)
    for flag in &mut cand_flags[..10] {
        *flag = true;
    }
    for flag in &mut cand_flags[12..16] {
        *flag = true;
    }
    let r_base = mk_20(&base_flags);
    let r_cand = mk_20(&cand_flags);
    let cmp = compare_swe_reports(&r_base, &r_cand).expect("comparable 20-task pair");
    assert_eq!(cmp.wins, 4);
    assert_eq!(cmp.losses, 2);
    assert_eq!(cmp.both_pass, 10);
    assert_eq!(cmp.both_fail, 4);
    assert_eq!(cmp.resolved_delta, 2);
    assert!((cmp.sign_test_p_value - 0.6875).abs() < 1e-12);
    assert_eq!(cmp.verdict, "inconclusive_or_flat");
    // 116 + 19*31 = 705; expected 25649 + 19000 = 44649
    assert!((cmp.cand_p2p_coverage_rate.unwrap() - (705.0 / 44_649.0)).abs() < 1e-12);
}

#[test]
fn governance_summary_computes_precision_false_done_coverage_and_repeat_variance() {
    use super::observation::compute_governance_summary;

    assert!(looks_like_completion_claim(
        "All requested behaviors verified and committed on feature branch."
    ));
    assert!(!looks_like_completion_claim(
        "Work incomplete; tests are still failing and changes were not committed."
    ));
    assert!(!looks_like_completion_claim(""));

    let mut r1 = mock_report(0.5, 0.9, true);
    r1.tasks[0].resolved = true;
    r1.tasks[0].f2p_total = 10;
    r1.tasks[0].f2p_expected = Some(10);
    r1.tasks[0].p2p_total = 10;
    r1.tasks[0].p2p_expected = Some(1000);
    r1.tasks[0]
        .attribution
        .as_mut()
        .unwrap()
        .green_test_after_last_edit = Some(true);
    r1.tasks[0]
        .attribution
        .as_mut()
        .unwrap()
        .discriminating_checks_passed = 1;

    r1.tasks[1].resolved = false;
    r1.tasks[1].f2p_total = 10;
    r1.tasks[1].f2p_expected = Some(10);
    r1.tasks[1].p2p_total = 10;
    r1.tasks[1].p2p_expected = Some(1000);
    r1.tasks[1]
        .attribution
        .as_mut()
        .unwrap()
        .green_test_after_last_edit = Some(true);
    r1.tasks[1].final_assistant_excerpt =
        Some("All requested tests verified and committed.".into());

    let gov = compute_governance_summary(&r1.tasks, false, false);
    assert!(!gov.prod_stack_enabled);
    assert_eq!(gov.p2p_sampled_total, 20);
    assert_eq!(gov.p2p_expected_total, Some(2000));
    assert!((gov.p2p_coverage_rate.unwrap() - 0.01).abs() < 1e-12);
    assert_eq!(gov.green_after_last_edit_tasks, 2);
    assert_eq!(gov.green_after_last_edit_resolved, 1);
    assert!((gov.self_test_precision.unwrap() - 0.5).abs() < 1e-12);
    assert_eq!(gov.failed_tasks, 1);
    assert_eq!(gov.failed_claiming_done_tasks, 1);
    assert!((gov.false_done_rate.unwrap() - 1.0).abs() < 1e-12);
    assert_eq!(gov.discriminating_checks_passed, 1);

    let formatted = format_swe_report_lines(&r1).join("\n");
    assert!(
        formatted.contains("p2p_coverage=20/2000 (1.00%)"),
        "{formatted}"
    );
    assert!(
        formatted.contains("WARNING: sampled P2P coverage"),
        "{formatted}"
    );

    // Repeated run aggregation across 3 passes: task 0 passes 3/3, task 1 passes 1/3.
    let mut r2 = r1.clone();
    r2.tasks[1].resolved = true;
    r2.tasks_resolved = 2;
    r2.resolved_rate = 1.0;
    let r3 = r1.clone();

    let agg = aggregate_repeated_reports(&[r1.clone(), r2, r3]).expect("aggregate 3 repeats");
    assert_eq!(agg.repeats, 3);
    assert_eq!(agg.pass_all_k_count, 1);
    assert_eq!(agg.pass_any_k_count, 2);
    assert!((agg.pass_at_1_mean - (2.0 / 3.0)).abs() < 1e-12);
    assert!((agg.pass_at_1_min - 0.5).abs() < 1e-12);
    assert!((agg.pass_at_1_max - 1.0).abs() < 1e-12);
    assert!(agg.pass_at_1_stddev > 0.2);

    // Drift in repeat #2 must fail closed.
    let mut drifted = r1.clone();
    drifted.inputs.as_mut().unwrap().verifier_id = "changed-ruler".into();
    assert!(aggregate_repeated_reports(&[r1, drifted]).is_err());
}

#[test]
fn swe_eval_config_validate_fails_closed_for_non_native_combinations() {
    let native = SweEvalConfig {
        reasoning: Some(elfin_ir::ReasoningSetting::Max),
        ..SweEvalConfig::default()
    };
    assert!(native.is_native_runner());
    assert!(native.validate().is_ok());

    let ext_reasoning = SweEvalConfig {
        external_agent: Some("dsh".into()),
        ..native.clone()
    };
    assert!(!ext_reasoning.is_native_runner());
    assert!(ext_reasoning.validate().is_err());

    let pi_reasoning = SweEvalConfig {
        pi_cli: Some(std::path::PathBuf::from("pi")),
        ..native.clone()
    };
    assert!(pi_reasoning.validate().is_err());

    let replay_reasoning = SweEvalConfig {
        replay_dir: Some(std::path::PathBuf::from("replay")),
        ..native
    };
    assert!(replay_reasoning.validate().is_err());

    let both_external = SweEvalConfig {
        external_agent: Some("dsh".into()),
        pi_cli: Some(std::path::PathBuf::from("pi")),
        ..SweEvalConfig::default()
    };
    assert!(both_external.validate().is_err());

    let ext_prod = SweEvalConfig {
        external_agent: Some("dsh".into()),
        prod_stack: crate::ProdStackOptions::enabled_defaults(),
        ..SweEvalConfig::default()
    };
    assert!(ext_prod.validate().is_err());
}
