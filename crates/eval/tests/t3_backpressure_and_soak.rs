use cordis_agent_eval::{run_t3_soak_suite, SoakConfig};

#[tokio::test]
async fn t3_backpressure_overload_cancel_reconfigure_and_rolling_canary_soak() {
    let cfg = SoakConfig {
        sustained_requests: 300,
        concurrency: 16,
        burst_size: 340,
        burst_payload_bytes: 32_768,
        cancel_storm_pairs: 40,
        reconfigure_steps: 15,
        rolling_generations: 4,
    };
    let report = run_t3_soak_suite(cfg)
        .await
        .expect("soak suite should complete");

    assert!(report.passed, "soak suite failed: {report:#?}");
    assert_eq!(report.sustained_rpc.ok_count, 300);
    assert_eq!(report.sustained_rpc.err_count, 0);
    assert!(report.sustained_rpc.pid_preserved);
    assert_eq!(report.sustained_rpc.traced_sha_match_count, 300);

    assert!(report.backpressure.capacity_rejected > 0);
    assert_eq!(report.backpressure.transport_errors, 0);
    assert!(report.backpressure.pid_preserved);
    assert!(!report.backpressure.supervisor_tripped);
    assert!(report.backpressure.post_burst_health_ok);

    assert_eq!(report.cancel_reconfigure.fast_ok, 40);
    assert_eq!(report.cancel_reconfigure.transport_errors, 0);
    assert_eq!(report.cancel_reconfigure.reconfigure_errors, 0);
    assert!(report.cancel_reconfigure.pid_preserved);
    assert!(report.cancel_reconfigure.converged_to_final_gen);

    assert_eq!(report.rolling_canary.rolled_back_count, 1);
    assert_eq!(report.rolling_canary.promoted_count, 2);
    assert_eq!(report.rolling_canary.final_active_version, "v4");
}
