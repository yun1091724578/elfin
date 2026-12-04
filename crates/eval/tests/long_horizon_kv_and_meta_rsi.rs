use cordis_agent_eval::run_long_horizon_kv_benchmark;

#[tokio::test]
async fn long_horizon_kv_benchmark_preserves_high_cache_hit_rate_with_pinned_watermark() {
    let report = run_long_horizon_kv_benchmark()
        .await
        .expect("long-horizon KV benchmark should complete");

    assert!(report.task_passed, "long-horizon task failed: {report:#?}");
    assert_eq!(report.turns, 29);
    assert!(
        report.prefix_break_turns <= 3,
        "expected <= 3 prefix breaks across 29 turns with pinned pruned_until, got {}",
        report.prefix_break_turns
    );
    assert!(
        report.cache_hit_rate >= 0.85,
        "expected >= 85% 64-token-block cache hit rate across 29 turns, got {:.3}",
        report.cache_hit_rate
    );
    assert!(report.max_turn_tokens <= 10_000);
}
