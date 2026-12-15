use super::{
    runner::select_swe_tasks,
    types::SweEvalConfig,
    verify::{
        cleanup_dir_sync, ensure_task_cache_sync, read_instruction_sync, swe_run_root_dir,
        verify_patch_in_pristine_ws_sync,
    },
};
use corin::core::{run_blocking_io, CancelToken};
use serde::{Deserialize, Serialize};
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SweSmokeTaskResult {
    pub task_id: String,
    pub split: String,
    pub language: String,
    pub ok: bool,
    pub p2p_passed: usize,
    pub p2p_total: usize,
    pub f2p_passed: usize,
    pub f2p_total: usize,
    pub elapsed_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SweSmokeReport {
    pub tasks_total: usize,
    pub tasks_passed: usize,
    pub total_elapsed_ms: u64,
    pub tasks: Vec<SweSmokeTaskResult>,
}

/// Zero-LLM environment & baseline smoke validator for selected DeepSWE tasks (`--swe-smoke-cache`).
pub async fn run_swe_smoke_cache(cfg: SweEvalConfig) -> Result<SweSmokeReport, String> {
    let started = Instant::now();
    let specs = select_swe_tasks(&cfg)?;
    let mut results = Vec::with_capacity(specs.len());

    for spec in specs {
        let t0 = Instant::now();
        let full = cfg.full_manifest;
        let tr_root = cfg.bench_tasks_root.clone();
        let res = run_blocking_io(CancelToken::new(), move |_| {
            super::verify::validate_sample(spec, &tr_root)?;
            let _instruction = read_instruction_sync(&tr_root, spec.task_id)?;
            let (cached_repo, env_dir) = ensure_task_cache_sync(spec)?;
            let run_root = swe_run_root_dir();
            let verify_ws = run_root.join("verify");
            let verify_out = verify_patch_in_pristine_ws_sync(
                spec,
                &tr_root,
                &cached_repo,
                &env_dir,
                &verify_ws,
                "",
                full,
            );
            cleanup_dir_sync(&run_root);
            verify_out
        })
        .await;

        let task_res = match res {
            Ok(Ok((f2p, p2p))) => {
                let ok = (!full
                    || (Some(p2p.total) == p2p.expected && Some(f2p.total) == f2p.expected))
                    && p2p.total > 0
                    && p2p.passed == p2p.total
                    && f2p.total > 0
                    && f2p.passed < f2p.total;
                let err = if ok {
                    None
                } else {
                    Some(format!(
                        "smoke invariant failed: p2p={}/{}, f2p={}/{}, failures={:?}",
                        p2p.passed, p2p.total, f2p.passed, f2p.total, f2p.failures
                    ))
                };
                SweSmokeTaskResult {
                    task_id: spec.task_id.to_string(),
                    split: spec.split.to_string(),
                    language: spec.language.to_string(),
                    ok,
                    p2p_passed: p2p.passed,
                    p2p_total: p2p.total,
                    f2p_passed: f2p.passed,
                    f2p_total: f2p.total,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    error: err,
                }
            }
            Ok(Err(e)) => SweSmokeTaskResult {
                task_id: spec.task_id.to_string(),
                split: spec.split.to_string(),
                language: spec.language.to_string(),
                ok: false,
                p2p_passed: 0,
                p2p_total: 0,
                f2p_passed: 0,
                f2p_total: 0,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                error: Some(e),
            },
            Err(e) => SweSmokeTaskResult {
                task_id: spec.task_id.to_string(),
                split: spec.split.to_string(),
                language: spec.language.to_string(),
                ok: false,
                p2p_passed: 0,
                p2p_total: 0,
                f2p_passed: 0,
                f2p_total: 0,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                error: Some(format!("smoke blocking error: {e}")),
            },
        };
        results.push(task_res);
    }

    let passed = results.iter().filter(|r| r.ok).count();
    Ok(SweSmokeReport {
        tasks_total: results.len(),
        tasks_passed: passed,
        total_elapsed_ms: started.elapsed().as_millis() as u64,
        tasks: results,
    })
}

/// Format human-readable summary lines for [`SweSmokeReport`].
pub fn format_swe_smoke_lines(rep: &SweSmokeReport) -> Vec<String> {
    let mut lines = vec![format!(
        "elfin DeepSWE smoke-cache: {}/{} passed (elapsed={}ms)",
        rep.tasks_passed, rep.tasks_total, rep.total_elapsed_ms
    )];
    for t in &rep.tasks {
        lines.push(format!(
            "  [{}] {} ({}, {}) | p2p={}/{} f2p={}/{} | {}ms | {:?}",
            if t.ok { "OK" } else { "FAIL" },
            t.task_id,
            t.split,
            t.language,
            t.p2p_passed,
            t.p2p_total,
            t.f2p_passed,
            t.f2p_total,
            t.elapsed_ms,
            t.error
        ));
    }
    lines
}
