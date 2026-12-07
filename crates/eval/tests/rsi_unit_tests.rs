use elfin_eval::rsi::{
    build_text_transform_schema, compute_cache_hit_rate, rustc_shell_command, LiveRsiConfig,
    RsiClosedLoopReport, RsiRoundSummary,
};
use serde_json::json;

#[test]
fn compute_cache_hit_rate_handles_zero_and_typical_totals() {
    assert!((compute_cache_hit_rate(0, 0) - 0.0).abs() < f64::EPSILON);
    assert!((compute_cache_hit_rate(100, 0) - 0.0).abs() < f64::EPSILON);
    assert!((compute_cache_hit_rate(0, 100) - 1.0).abs() < f64::EPSILON);
    assert!((compute_cache_hit_rate(100, 300) - 0.75).abs() < 1e-9);
}

#[test]
fn rustc_shell_command_targets_worker_rs_and_output_name() {
    let cmd = rustc_shell_command("worker_cand");
    assert!(cmd.contains("rustc"), "{cmd}");
    assert!(cmd.contains("worker.rs -o worker_cand"), "{cmd}");
}

#[test]
fn build_text_transform_schema_exposes_op_text_and_result() {
    let schema = build_text_transform_schema();
    assert_eq!(
        schema.input,
        Some(json!({
            "type": "object",
            "required": ["op", "text"],
            "additionalProperties": false,
            "properties": {
                "op": { "type": "string" },
                "text": { "type": "string" }
            }
        }))
    );
    assert_eq!(
        schema.output,
        Some(json!({
            "type": "object",
            "required": ["result"],
            "additionalProperties": false,
            "properties": {
                "result": { "type": "string" }
            }
        }))
    );
}

#[test]
fn rsi_report_and_live_config_roundtrip_json() {
    let cfg = LiveRsiConfig {
        base_url: "https://api.deepseek.com/v1".to_string(),
        model: "deepseek-flash".to_string(),
        max_rounds: 3,
        trials: 2,
    };
    let cfg_raw = serde_json::to_string(&cfg).unwrap();
    let cfg_back: LiveRsiConfig = serde_json::from_str(&cfg_raw).unwrap();
    assert_eq!(cfg_back.model, "deepseek-flash");
    assert_eq!(cfg_back.max_rounds, 3);
    assert_eq!(cfg_back.trials, 2);

    let report = RsiClosedLoopReport {
        passed: true,
        baseline_score: 2,
        baseline_total: 2,
        baseline_sha256: "base1234".to_string(),
        baseline_p95_us: 1200,
        rounds: vec![RsiRoundSummary {
            round_id: "round-1".to_string(),
            agent_turns: 3,
            agent_tool_calls: 2,
            candidate_sha256: "deadbeef".to_string(),
            staging_passed: true,
            staging_score: 2,
            canary_error_rate: 0.0,
            shadow_semantic_regressions: 0,
            candidate_p95_us: 1100,
            observed_trace_sha256s: vec!["deadbeef".to_string()],
            decision: "promoted".to_string(),
            reason: "ok".to_string(),
        }],
        final_active_sha256: "deadbeef".to_string(),
        post_promote_score: 2,
        total_agent_tool_calls: 2,
        total_elapsed_ms: 42,
    };
    let raw = serde_json::to_string(&report).unwrap();
    let back: RsiClosedLoopReport = serde_json::from_str(&raw).unwrap();
    assert_eq!(back.final_active_sha256, "deadbeef");
    assert_eq!(back.rounds.len(), 1);
    assert_eq!(back.rounds[0].round_id, "round-1");
    assert!(back.rounds[0].staging_passed);
}
