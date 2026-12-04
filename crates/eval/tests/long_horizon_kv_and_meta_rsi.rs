use cordis_agent_eval::run_long_horizon_kv_benchmark;

#[tokio::test]
async fn long_horizon_kv_benchmark_preserves_high_cache_hit_rate_with_pinned_watermark() {
    let report = run_long_horizon_kv_benchmark()
        .await
        .expect("long-horizon KV benchmark should complete");

    assert!(report.task_passed, "long-horizon task failed: {report:#?}");
    assert_eq!(report.turns, 30);
    assert!(
        report.prefix_break_turns <= 2,
        "expected <= 2 prefix breaks across 30 turns with pinned pruned_until, got {}",
        report.prefix_break_turns
    );
    assert!(
        report.cache_hit_rate >= 0.88,
        "expected >= 88% 64-token-block cache hit rate across 30 turns, got {:.3}",
        report.cache_hit_rate
    );
    assert!(report.max_turn_tokens <= 10_000);
}
