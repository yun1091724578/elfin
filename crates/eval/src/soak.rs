//! High-concurrency T3 stress, backpressure isolation, cancel/reconfigure convergence, and
//! rolling canary soak suite against published `rust-cordis 0.3.0`.
//!
//! Architecture & hygiene invariants:
//! - All `std::fs`, SHA-256 hashing, and `rustc` calls run in top-level synchronous helpers offloaded
//!   via `cordis::core::run_blocking_io`.
//! - Zero `.spawn()` / `tokio::spawn()` / `tokio::task::spawn_blocking()` calls; high-concurrency
//!   fan-out uses `futures_util::future::join_all` and `futures_util::stream::StreamExt`.

use crate::app::close_on_error;
use cordis::core::{
    run_blocking_io, App, CallOptions, CancelToken, ErrorPayload, TraceRecord, TraceSink,
};
use cordis_process::supervisor::WorkerSpec;
use cordis_process::{
    sha256_file_hex, JobLimits, ProcessPlugin, ProcessService, ProcessServiceConfig, SandboxPolicy,
};
use futures_util::future::join_all;
use futures_util::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

static SOAK_WS_SEQ: AtomicU64 = AtomicU64::new(1);

const SOAK_WORKER_RS: &str = r#"use std::io::{self, BufRead, Write};
use std::time::Duration;

const VERSION_TAG: &str = "__VERSION_TAG__";
const FAULT_SILENT_WRONG: bool = __FAULT_SILENT_WRONG__;

fn main() {
    let pid = std::process::id();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let _ = writeln!(
        out,
        "{{\"type\":\"hello\",\"proto\":\"cordis-process/1\",\"worker_version\":\"0.1.0\",\"pid\":{pid},\"capabilities\":[]}}"
    );
    let _ = out.flush();

    let mut tag = VERSION_TAG.to_string();
    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let Ok(raw) = line else { break };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let kind = json_str(trimmed, "type").unwrap_or_default();
        match kind.as_str() {
            "configure" => {
                let id = json_u64(trimmed, "id").unwrap_or(1);
                if let Some(new_tag) = json_str(trimmed, "tag") {
                    tag = new_tag;
                }
                let _ = writeln!(out, "{{\"type\":\"res\",\"id\":{id},\"ok\":{{}}}}");
                let _ = out.flush();
            }
            "ping" => {
                let seq = json_u64(trimmed, "seq").unwrap_or(0);
                let _ = writeln!(out, "{{\"type\":\"pong\",\"seq\":{seq}}}");
                let _ = out.flush();
            }
            "cancel" => {}
            "shutdown" => break,
            "req" => {
                let id = json_u64(trimmed, "id").unwrap_or(0);
                let delay_ms = json_u64(trimmed, "delay_ms").unwrap_or(0).min(500);
                if delay_ms > 0 {
                    std::thread::sleep(Duration::from_millis(delay_ms));
                }
                let seq = json_u64(trimmed, "seq").unwrap_or(0);
                let echo_len = json_str(trimmed, "payload").map(|s| s.len()).unwrap_or(0);
                let out_seq = if FAULT_SILENT_WRONG && seq % 2 == 1 {
                    seq.saturating_add(999_999)
                } else {
                    seq
                };
                let escaped_tag = json_escape(&tag);
                let _ = writeln!(
                    out,
                    "{{\"type\":\"res\",\"id\":{id},\"ok\":{{\"tag\":\"{escaped_tag}\",\"echo_len\":{echo_len},\"seq\":{out_seq}}}}}"
                );
                let _ = out.flush();
            }
            _ => {}
        }
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out
}

fn json_u64(raw: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{key}\":");
    let idx = raw.find(&pat)? + pat.len();
    let rest = raw[idx..].trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    rest[..end].parse::<u64>().ok()
}

fn json_str(raw: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":\"");
    let start = raw.find(&pat)? + pat.len();
    let mut out = String::new();
    let mut chars = raw[start..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SoakConfig {
    pub sustained_requests: usize,
    pub concurrency: usize,
    pub burst_size: usize,
    pub burst_payload_bytes: usize,
    pub cancel_storm_pairs: usize,
    pub reconfigure_steps: usize,
    pub rolling_generations: usize,
}

impl Default for SoakConfig {
    fn default() -> Self {
        Self {
            sustained_requests: 2000,
            concurrency: 32,
            burst_size: 360,
            burst_payload_bytes: 32_768,
            cancel_storm_pairs: 100,
            reconfigure_steps: 20,
            rolling_generations: 5,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SustainedRpcReport {
    pub requests: usize,
    pub concurrency: usize,
    pub ok_count: usize,
    pub err_count: usize,
    pub elapsed_ms: u64,
    pub throughput_rps: f64,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    pub max_us: u64,
    pub pid_preserved: bool,
    pub traced_sha_match_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackpressureOverloadReport {
    pub burst_size: usize,
    pub payload_bytes: usize,
    pub ok_count: usize,
    pub capacity_rejected: usize,
    pub transport_errors: usize,
    pub other_errors: usize,
    pub pid_preserved: bool,
    pub supervisor_tripped: bool,
    pub post_burst_health_ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CancelReconfigureReport {
    pub fast_ok: usize,
    pub fast_expected: usize,
    pub cancelled_not_executed: usize,
    pub cancelled_unknown: usize,
    pub transport_errors: usize,
    pub reconfigure_errors: usize,
    pub fast_p95_us: u64,
    pub pid_preserved: bool,
    pub final_tag: String,
    pub converged_to_final_gen: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollingCanaryReport {
    pub generations_tested: usize,
    pub promoted_count: usize,
    pub rolled_back_count: usize,
    pub final_active_version: String,
    pub final_active_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SoakReport {
    pub passed: bool,
    pub sustained_rpc: SustainedRpcReport,
    pub backpressure: BackpressureOverloadReport,
    pub cancel_reconfigure: CancelReconfigureReport,
    pub rolling_canary: RollingCanaryReport,
    pub total_elapsed_ms: u64,
}

struct TraceCollector(Arc<Mutex<Vec<TraceRecord>>>);

impl TraceSink for TraceCollector {
    fn record(&self, record: TraceRecord) {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(record);
    }
}

fn setup_soak_workspace_sync() -> std::io::Result<PathBuf> {
    let seq = SOAK_WS_SEQ.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("cordis_t3_soak_{}_{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root)?;
    Ok(root)
}

fn compile_soak_worker_sync(
    ws: &Path,
    tag: &str,
    silent_wrong: bool,
) -> Result<(PathBuf, String), String> {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let src_path = ws.join(format!("soak_worker_{tag}.rs"));
    let exe_suffix = std::env::consts::EXE_SUFFIX;
    let bin_path = ws.join(format!("soak_worker_{tag}{exe_suffix}"));
    let source = SOAK_WORKER_RS.replace("__VERSION_TAG__", tag).replace(
        "__FAULT_SILENT_WRONG__",
        if silent_wrong { "true" } else { "false" },
    );
    std::fs::write(&src_path, source)
        .map_err(|e| format!("write `{}` failed: {e}", src_path.display()))?;
    let mut cmd = Command::new(&rustc);
    cmd.current_dir(ws).arg(&src_path).arg("-o").arg(&bin_path);
    let output = crate::proc_exec::run_command_with_timeout(
        &mut cmd,
        std::time::Duration::from_secs(120),
        "compile soak worker",
    )?;
    if !output.status.success() {
        return Err(format!(
            "`{rustc}` failed ({:?}): {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let sha = sha256_file_hex(&bin_path)
        .map_err(|e| format!("hash `{}` failed: {e}", bin_path.display()))?;
    Ok((bin_path, sha))
}

fn cleanup_soak_workspace_sync(root: &Path) {
    let _ = std::fs::remove_dir_all(root);
}

fn percentile(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (sorted.len().saturating_sub(1)).saturating_mul(pct) / 100;
    sorted[idx]
}

struct MountedSoakApp {
    app: App,
    traces: Arc<Mutex<Vec<TraceRecord>>>,
    sha256: String,
}

async fn mount_soak_worker(
    plugin_name: &str,
    ws: &Path,
    bin: &Path,
    sha: String,
    initial_tag: &str,
    max_frame_bytes: usize,
) -> Result<MountedSoakApp, String> {
    let app = App::new();
    let traces = Arc::new(Mutex::new(Vec::new()));
    app.set_trace_sink(Arc::new(TraceCollector(Arc::clone(&traces))));

    let mut spec = WorkerSpec::new(bin.to_path_buf(), ws.to_path_buf(), Vec::new());
    spec.expected_sha256 = Some(sha.clone());
    spec.max_frame_bytes = max_frame_bytes;
    spec.job_limits = JobLimits {
        job_memory_limit_bytes: Some(256 * 1024 * 1024),
        active_process_limit: Some(4),
    };
    spec.sandbox = SandboxPolicy::default()
        .with_deny_privilege_escalation(true)
        .with_deny_ui_access(true);

    let cfg = ProcessServiceConfig::new("echo", 1, spec)
        .with_methods(["echo"])
        .with_initial_config(json!({ "tag": initial_tag }))
        .with_eager_start(true)
        .with_trace_native_calls(true);

    let (app, _) = close_on_error(
        app.plugin(Arc::new(ProcessPlugin::new(plugin_name, cfg)), Value::Null)
            .await
            .map_err(|e| format!("mount `{plugin_name}` failed: {e}")),
        app,
    )
    .await?;

    Ok(MountedSoakApp {
        app,
        traces,
        sha256: sha,
    })
}

/// Run the 4-part T3 high-concurrency stress & rolling canary soak suite.
pub async fn run_t3_soak_suite(cfg: SoakConfig) -> Result<SoakReport, String> {
    let total_started = Instant::now();
    let ws = run_blocking_io(CancelToken::new(), |_| setup_soak_workspace_sync())
        .await
        .map_err(|e| format!("soak workspace setup blocking error: {e}"))?
        .map_err(|e| format!("soak workspace setup failed: {e}"))?;

    let outcome = run_soak_in_workspace(&ws, &cfg, total_started).await;

    let ws_cleanup = ws.clone();
    let _ = run_blocking_io(CancelToken::new(), move |_| {
        cleanup_soak_workspace_sync(&ws_cleanup);
    })
    .await;

    outcome
}

async fn run_soak_in_workspace(
    ws: &Path,
    cfg: &SoakConfig,
    total_started: Instant,
) -> Result<SoakReport, String> {
    let ws_v1 = ws.to_path_buf();
    let (v1_bin, v1_sha) = run_blocking_io(CancelToken::new(), move |_| {
        compile_soak_worker_sync(&ws_v1, "v1", false)
    })
    .await
    .map_err(|e| format!("compile soak v1 blocking error: {e}"))??;

    // ------------------------------------------------------------------------
    // Scenario 1: Sustained high-concurrency RPC throughput & latency tail
    // ------------------------------------------------------------------------
    let sustained_app =
        mount_soak_worker("soak-sustained", ws, &v1_bin, v1_sha.clone(), "v1", 65_536).await?;
    let svc_s1 = match sustained_app
        .app
        .root
        .require_as::<ProcessService>("echo@1")
        .map_err(|e| format!("resolve echo@1: {e}"))
    {
        Ok(svc) => svc,
        Err(err) => {
            sustained_app.app.close().await;
            return Err(err);
        }
    };
    let pid_s1_before = svc_s1.supervisor().current_worker_pid();

    let s1_t0 = Instant::now();
    let n_req = cfg.sustained_requests.max(1);
    let conc = cfg.concurrency.max(1);
    let results_s1: Vec<(bool, u64)> = stream::iter(0..n_req)
        .map(|i| {
            let root = sustained_app.app.root.clone();
            async move {
                let t0 = Instant::now();
                let res = root
                    .call_iface("echo@1", 1, "echo", json!({ "seq": i as u64 }))
                    .await;
                let us = t0.elapsed().as_micros() as u64;
                let ok = match res {
                    Ok(v) => v.get("seq").and_then(|s| s.as_u64()) == Some(i as u64),
                    Err(_) => false,
                };
                (ok, us)
            }
        })
        .buffer_unordered(conc)
        .collect()
        .await;
    let s1_elapsed = s1_t0.elapsed();
    let pid_s1_after = svc_s1.supervisor().current_worker_pid();

    let mut ok_count = 0usize;
    let mut err_count = 0usize;
    let mut lat_s1 = Vec::with_capacity(results_s1.len());
    for (ok, us) in results_s1 {
        if ok {
            ok_count += 1;
        } else {
            err_count += 1;
        }
        lat_s1.push(us);
    }
    lat_s1.sort_unstable();
    let traced_sha_match_count = sustained_app
        .traces
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|r| r.variant_sha256.as_deref() == Some(v1_sha.as_str()))
        .count();
    let s1_ok = ok_count == n_req
        && err_count == 0
        && pid_s1_before.is_some()
        && pid_s1_before == pid_s1_after
        && traced_sha_match_count == n_req;
    let sustained_rpc = SustainedRpcReport {
        requests: n_req,
        concurrency: conc,
        ok_count,
        err_count,
        elapsed_ms: s1_elapsed.as_millis() as u64,
        throughput_rps: (n_req as f64) / s1_elapsed.as_secs_f64().max(1e-6),
        p50_us: percentile(&lat_s1, 50),
        p95_us: percentile(&lat_s1, 95),
        p99_us: percentile(&lat_s1, 99),
        max_us: lat_s1.last().copied().unwrap_or(0),
        pid_preserved: pid_s1_before.is_some() && pid_s1_before == pid_s1_after,
        traced_sha_match_count,
    };
    sustained_app.app.close().await;

    // ------------------------------------------------------------------------
    // Scenario 2: Backpressure overload (`SendFrameError::Overloaded`) isolation
    // ------------------------------------------------------------------------
    let bp_app = mount_soak_worker(
        "soak-backpressure",
        ws,
        &v1_bin,
        v1_sha.clone(),
        "v1",
        65_536,
    )
    .await?;
    let svc_s2 = match bp_app
        .app
        .root
        .require_as::<ProcessService>("echo@1")
        .map_err(|e| format!("resolve echo@1 s2: {e}"))
    {
        Ok(svc) => svc,
        Err(err) => {
            bp_app.app.close().await;
            return Err(err);
        }
    };
    let pid_s2_before = svc_s2.supervisor().current_worker_pid();

    let payload = "X".repeat(cfg.burst_payload_bytes.max(1024));
    let blocker = bp_app.app.root.call_iface(
        "echo@1",
        1,
        "echo",
        json!({ "seq": 0u64, "delay_ms": 250u64 }),
    );
    let burst_fut = async {
        // Give the worker 15ms to enter `thread::sleep(250ms)` so it stops draining stdin.
        tokio::time::sleep(Duration::from_millis(15)).await;
        let mut futs = Vec::with_capacity(cfg.burst_size);
        for i in 1..=cfg.burst_size {
            futs.push(bp_app.app.root.call_iface(
                "echo@1",
                1,
                "echo",
                json!({ "seq": i as u64, "payload": &payload }),
            ));
        }
        join_all(futs).await
    };
    let (blocker_res, mut bp_outcomes) = tokio::join!(blocker, burst_fut);
    bp_outcomes.push(blocker_res);

    let mut bp_ok = 0usize;
    let mut capacity_rejected = 0usize;
    let mut transport_errors = 0usize;
    let mut other_errors = 0usize;
    for res in bp_outcomes {
        match res {
            Ok(_) => bp_ok += 1,
            Err(e) => match e.downcast_ref::<ErrorPayload>() {
                Some(ep) if ep.category == "capacity" && ep.certainty == "not_executed" => {
                    capacity_rejected += 1;
                }
                Some(ep) if ep.category == "transport" => {
                    transport_errors += 1;
                }
                _ => {
                    other_errors += 1;
                }
            },
        }
    }
    let pid_s2_after = svc_s2.supervisor().current_worker_pid();
    let supervisor_tripped = svc_s2.supervisor().is_tripped();
    let health = bp_app
        .app
        .root
        .call_iface("echo@1", 1, "echo", json!({ "seq": 4242u64 }))
        .await;
    let pid_s2_post = svc_s2.supervisor().current_worker_pid();
    let post_burst_health_ok = health
        .as_ref()
        .map(|v| v.get("seq").and_then(|s| s.as_u64()) == Some(4242))
        .unwrap_or(false)
        && pid_s2_before.is_some()
        && pid_s2_before == pid_s2_post;
    let s2_ok = capacity_rejected > 0
        && transport_errors == 0
        && other_errors == 0
        && pid_s2_before.is_some()
        && pid_s2_before == pid_s2_after
        && !supervisor_tripped
        && post_burst_health_ok;
    let backpressure = BackpressureOverloadReport {
        burst_size: cfg.burst_size,
        payload_bytes: cfg.burst_payload_bytes,
        ok_count: bp_ok,
        capacity_rejected,
        transport_errors,
        other_errors,
        pid_preserved: pid_s2_before.is_some() && pid_s2_before == pid_s2_after,
        supervisor_tripped,
        post_burst_health_ok,
    };
    bp_app.app.close().await;

    // ------------------------------------------------------------------------
    // Scenario 3: Cancel storm + concurrent atomic `reconfigure` convergence
    // ------------------------------------------------------------------------
    let cr_app = mount_soak_worker(
        "soak-cancel-reconf",
        ws,
        &v1_bin,
        v1_sha.clone(),
        "gen-0",
        65_536,
    )
    .await?;
    let svc_s3 = match cr_app
        .app
        .root
        .require_as::<ProcessService>("echo@1")
        .map_err(|e| format!("resolve echo@1 s3: {e}"))
    {
        Ok(svc) => svc,
        Err(err) => {
            cr_app.app.close().await;
            return Err(err);
        }
    };
    let pid_s3_before = svc_s3.supervisor().current_worker_pid();

    let pairs = cfg.cancel_storm_pairs.max(1);
    let mut fast_futs = Vec::with_capacity(pairs);
    let mut cancel_futs = Vec::with_capacity(pairs);
    for i in 0..pairs {
        let root_f = cr_app.app.root.clone();
        fast_futs.push(async move {
            let t0 = Instant::now();
            let res = root_f
                .call_iface("echo@1", 1, "echo", json!({ "seq": i as u64 }))
                .await;
            (res, t0.elapsed().as_micros() as u64)
        });

        let root_c = cr_app.app.root.clone();
        let tok = CancelToken::new();
        if i % 2 == 0 {
            tok.cancel();
        }
        let tok_trigger = tok.clone();
        cancel_futs.push(async move {
            let call_fut = root_c.call_iface_with(
                "echo@1",
                1,
                "echo",
                json!({ "seq": (10_000 + i) as u64, "delay_ms": 35u64 }),
                CallOptions::new().with_cancel(tok),
            );
            let trig_fut = async move {
                if i % 2 == 1 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    tok_trigger.cancel();
                }
            };
            let (res, ()) = tokio::join!(call_fut, trig_fut);
            res
        });
    }

    let reconf_steps = cfg.reconfigure_steps.max(1);
    let svc_reconf = Arc::clone(&svc_s3);
    let reconf_fut = async move {
        let mut errs = 0usize;
        for step in 1..=reconf_steps {
            if svc_reconf
                .reconfigure(json!({ "tag": format!("gen-{step}") }))
                .is_err()
            {
                errs += 1;
            }
            tokio::task::yield_now().await;
        }
        errs
    };

    let (fast_outcomes, cancel_outcomes, reconfigure_errors) =
        tokio::join!(join_all(fast_futs), join_all(cancel_futs), reconf_fut);

    let mut fast_ok = 0usize;
    let mut cr_transport_errors = 0usize;
    let mut fast_lats = Vec::with_capacity(fast_outcomes.len());
    for (res, us) in fast_outcomes {
        fast_lats.push(us);
        match res {
            Ok(_) => fast_ok += 1,
            Err(e) => {
                if e.downcast_ref::<ErrorPayload>()
                    .map(|p| p.category == "transport")
                    .unwrap_or(false)
                {
                    cr_transport_errors += 1;
                }
            }
        }
    }
    fast_lats.sort_unstable();

    let mut cancelled_not_executed = 0usize;
    let mut cancelled_unknown = 0usize;
    for res in cancel_outcomes {
        if let Err(e) = res {
            if let Some(ep) = e.downcast_ref::<ErrorPayload>() {
                if ep.category == "transport" {
                    cr_transport_errors += 1;
                } else if ep.category == "cancel" {
                    if ep.certainty == "not_executed" {
                        cancelled_not_executed += 1;
                    } else {
                        cancelled_unknown += 1;
                    }
                }
            }
        }
    }

    let pid_s3_after = svc_s3.supervisor().current_worker_pid();
    let final_echo = match cr_app
        .app
        .root
        .call_iface("echo@1", 1, "echo", json!({ "seq": 99_999u64 }))
        .await
        .map_err(|e| format!("final echo after reconfigure failed: {e}"))
    {
        Ok(value) => value,
        Err(err) => {
            cr_app.app.close().await;
            return Err(err);
        }
    };
    let final_tag = final_echo
        .get("tag")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let expected_final_tag = format!("gen-{reconf_steps}");
    let converged_to_final_gen = final_tag == expected_final_tag;
    let s3_ok = fast_ok == pairs
        && cr_transport_errors == 0
        && reconfigure_errors == 0
        && pid_s3_before.is_some()
        && pid_s3_before == pid_s3_after
        && converged_to_final_gen;
    let cancel_reconfigure = CancelReconfigureReport {
        fast_ok,
        fast_expected: pairs,
        cancelled_not_executed,
        cancelled_unknown,
        transport_errors: cr_transport_errors,
        reconfigure_errors,
        fast_p95_us: percentile(&fast_lats, 95),
        pid_preserved: pid_s3_before.is_some() && pid_s3_before == pid_s3_after,
        final_tag,
        converged_to_final_gen,
    };
    cr_app.app.close().await;

    // ------------------------------------------------------------------------
    // Scenario 4: Multi-generation rolling canary & ShadowDiff soak
    // ------------------------------------------------------------------------
    let gens = cfg.rolling_generations.max(3);
    let mut active =
        mount_soak_worker("soak-roll-v1", ws, &v1_bin, v1_sha.clone(), "v1", 65_536).await?;
    let mut active_ver = "v1".to_string();
    let mut promoted_count = 0usize;
    let mut rolled_back_count = 0usize;

    for g in 2..=gens {
        let ver = format!("v{g}");
        let silent_wrong = g == 3;
        let ws_g = ws.to_path_buf();
        let ver_c = ver.clone();
        let compiled = run_blocking_io(CancelToken::new(), move |_| {
            compile_soak_worker_sync(&ws_g, &ver_c, silent_wrong)
        })
        .await
        .map_err(|e| format!("compile {ver} blocking error: {e}"))
        .and_then(|result| result);
        let (cand_bin, cand_sha) = match compiled {
            Ok(compiled) => compiled,
            Err(err) => {
                active.app.close().await;
                return Err(err);
            }
        };

        let cand = match mount_soak_worker(
            &format!("soak-roll-{ver}"),
            ws,
            &cand_bin,
            cand_sha.clone(),
            &ver,
            65_536,
        )
        .await
        {
            Ok(cand) => cand,
            Err(err) => {
                active.app.close().await;
                return Err(err);
            }
        };

        let base_start = active
            .traces
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        let cand_start = cand.traces.lock().unwrap_or_else(|e| e.into_inner()).len();
        let mut regressions = 0usize;
        let mut errors = 0usize;
        for seq in 0..16u64 {
            let (b_res, c_res) = tokio::join!(
                active
                    .app
                    .root
                    .call_iface("echo@1", 1, "echo", json!({ "seq": seq })),
                cand.app
                    .root
                    .call_iface("echo@1", 1, "echo", json!({ "seq": seq }))
            );
            match (b_res, c_res) {
                (Ok(bv), Ok(cv)) => {
                    if bv.get("seq") != cv.get("seq") {
                        regressions += 1;
                    }
                }
                _ => errors += 1,
            }
        }
        let mut shas = BTreeSet::new();
        for tr in &active.traces.lock().unwrap_or_else(|e| e.into_inner())[base_start..] {
            if let Some(s) = tr.variant_sha256.as_deref() {
                shas.insert(s.to_string());
            }
        }
        for tr in &cand.traces.lock().unwrap_or_else(|e| e.into_inner())[cand_start..] {
            if let Some(s) = tr.variant_sha256.as_deref() {
                shas.insert(s.to_string());
            }
        }
        let both_attributed = shas.contains(&active.sha256) && shas.contains(&cand.sha256);

        if errors == 0 && regressions == 0 && both_attributed {
            active.app.close().await;
            active = cand;
            active_ver = ver;
            promoted_count += 1;
        } else {
            cand.app.close().await;
            rolled_back_count += 1;
        }
    }

    let final_active_sha256 = active.sha256.clone();
    active.app.close().await;

    let s4_ok = rolled_back_count == 1
        && promoted_count == gens.saturating_sub(2)
        && active_ver == format!("v{gens}");
    let rolling_canary = RollingCanaryReport {
        generations_tested: gens,
        promoted_count,
        rolled_back_count,
        final_active_version: active_ver,
        final_active_sha256,
    };

    Ok(SoakReport {
        passed: s1_ok && s2_ok && s3_ok && s4_ok,
        sustained_rpc,
        backpressure,
        cancel_reconfigure,
        rolling_canary,
        total_elapsed_ms: total_started.elapsed().as_millis() as u64,
    })
}
