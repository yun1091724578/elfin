use cordis_agent_eval::run_autonomous_rsi_closed_loop;

#[tokio::test]
async fn autonomous_cordis_agent_proposer_drives_full_t3_rsi_closed_loop() {
    let report = run_autonomous_rsi_closed_loop()
        .await
        .expect("RSI closed loop should complete cleanly");

    assert!(
        report.passed,
        "expected full RSI closed loop to pass: {report:#?}"
    );
    assert_eq!(report.baseline_score, 4);
    assert_eq!(report.baseline_total, 6);
    assert_eq!(report.post_promote_score, 6);
    assert_eq!(report.rounds.len(), 3);

    let r1 = &report.rounds[0];
    assert_eq!(r1.round_id, "v2-bad-schema");
    assert!(!r1.staging_passed);
    assert_eq!(r1.staging_score, 0);
    assert_eq!(r1.decision, "rejected_at_staging");
    assert!(
        r1.reason.contains("output schema") || r1.reason.contains("result"),
        "expected real MethodIoSchema output rejection, got: {}",
        r1.reason
    );
    assert!(r1.agent_tool_calls >= 3);

    let r2 = &report.rounds[1];
    assert_eq!(r2.round_id, "v2-silent-wrong");
    assert!(r2.staging_passed);
    assert_eq!(r2.canary_error_rate, 0.0);
    assert!(r2.shadow_semantic_regressions >= 2);
    assert_eq!(r2.decision, "rolled_back_canary_shadow_diff");
    assert!(r2.observed_trace_sha256s.contains(&r2.candidate_sha256));
    assert!(r2.observed_trace_sha256s.contains(&report.baseline_sha256));

    let r3 = &report.rounds[2];
    assert_eq!(r3.round_id, "v3-fixed");
    assert!(r3.staging_passed);
    assert_eq!(r3.staging_score, 6);
    assert_eq!(r3.canary_error_rate, 0.0);
    assert_eq!(r3.shadow_semantic_regressions, 0);
    assert_eq!(r3.decision, "promoted");
    assert!(r3.observed_trace_sha256s.contains(&r3.candidate_sha256));
    assert!(r3.observed_trace_sha256s.contains(&report.baseline_sha256));

    assert_eq!(report.final_active_sha256, r3.candidate_sha256);
    assert_ne!(report.final_active_sha256, report.baseline_sha256);
    assert!(report.total_agent_tool_calls >= 10);
}
