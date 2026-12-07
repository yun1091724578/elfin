use elfin_eval::{builtin_golden_suite, compare_reports, EvalRunner};

#[tokio::test]
async fn golden_eval_suite_and_bench_pass_with_regression_detection() {
    let runner = EvalRunner::new();
    let suite = builtin_golden_suite();
    let report = runner.run_suite(&suite).await;

    assert_eq!(report.total_cases, 6);
    assert_eq!(
        report.passed_cases, report.total_cases,
        "expected 100% golden eval pass rate: {:#?}",
        report.cases
    );
    assert!((report.pass_rate - 1.0).abs() < f64::EPSILON);

    // Baseline comparison passes against itself
    let self_cmp = compare_reports(&report, &report, 2.0);
    assert!(self_cmp.passed, "{:?}", self_cmp.regressions);

    // Baseline comparison catches a flipped case
    let mut regressed = report.clone();
    regressed.cases[0].passed = false;
    regressed.cases[0]
        .failure_reasons
        .push("injected failure".to_string());
    regressed.passed_cases -= 1;
    regressed.pass_rate = regressed.passed_cases as f64 / regressed.total_cases as f64;
    let cmp = compare_reports(&report, &regressed, 2.0);
    assert!(!cmp.passed);
    assert!(cmp
        .regressions
        .iter()
        .any(|r| r.contains("flipped from PASS to FAIL")));

    // Dispatch benchmark runs cleanly
    let bench = runner.run_dispatch_bench(8).await.unwrap();
    assert_eq!(bench.iterations, 8);
    assert!(bench.avg_us_per_run > 0.0);
}
