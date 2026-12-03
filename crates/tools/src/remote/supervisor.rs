//! Generic out-of-process T3 worker supervisor (ADR 0003):
//! - Spawns a single multiplexed child worker with cleared environment + allowlist and OS process
//!   tree / resource-limit isolation (`ManagedChild`);
//! - Performs `Hello` protocol negotiation + versioned `Configure` handshake (eliminating
//!   concurrent `reconfigure` TOCTOU races via monotonic `config_gen`);
//! - Enforces rust-cordis ADR 0001 §4 cancellation: enqueues one-way `Cancel` frame (non-blocking)
//!   and settles locally immediately without waiting for worker acknowledgment;
//! - Monitors worker liveness via periodic `Ping`/`Pong` heartbeats, detects crashes/hangs even
//!   when stdin pipe buffers are full (dedicated non-blocking writer thread + kill-before-close),
//!   fails all in-flight calls with `certainty = "unknown"`, and lazily restarts with persistent
//!   exponential backoff + circuit breaker.
//!
//! Intentionally free of any service-specific (`tools@1`) coupling so it can be extracted verbatim
//! into a standalone `rust-cordis-process` crate depending only on `rust-cordis-core`.

use crate::blocking::{run_blocking_io, BlockingError};
use crate::os_job::{apply_filtered_env, strip_windows_verbatim_prefix, JobLimits, ManagedChild};
use crate::remote::transport::{start_pipe_io, FrameWriter, PendingTable, PipeHandles, StderrTail};
use crate::remote::wire::{
    sha256_file_hex, HostToWorker, WireCallerIdentity, WireErrorCodes, WireErrorPayload,
    DEFAULT_MAX_FRAME_BYTES, DEFAULT_WIRE_PROTOCOL_VERSION,
};
use cordis::core::{CancelToken, Ctx};
use serde_json::Value;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{oneshot, Mutex as AsyncMutex};

pub const DEFAULT_HANDSHAKE_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_HEARTBEAT_INTERVAL_MS: u64 = 5_000;
pub const DEFAULT_HEARTBEAT_TIMEOUT_MS: u64 = 15_000;
pub const DEFAULT_SHUTDOWN_GRACE_MS: u64 = 500;
pub const DEFAULT_MAX_RESTARTS_IN_WINDOW: usize = 5;
pub const DEFAULT_RESTART_WINDOW_MS: u64 = 30_000;
pub const DEFAULT_CIRCUIT_COOLDOWN_MS: u64 = 10_000;
pub const DEFAULT_BACKOFF_BASE_MS: u64 = 50;
pub const DEFAULT_BACKOFF_MAX_MS: u64 = 2_000;

/// Generic specification for launching and supervising a T3 worker executable.
#[derive(Debug, Clone)]
pub struct WorkerSpec {
    pub binary_path: PathBuf,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub protocol_version: String,
    pub error_codes: WireErrorCodes,
    pub inherit_all_env: bool,
    pub env_allowlist: Vec<String>,
    pub expected_sha256: Option<String>,
    pub max_frame_bytes: usize,
    pub handshake_timeout: Duration,
    pub heartbeat_interval: Duration,
    pub heartbeat_timeout: Duration,
    pub shutdown_grace: Duration,
    pub backoff_base: Duration,
    pub backoff_max: Duration,
    pub max_restarts_in_window: usize,
    pub restart_window: Duration,
    pub circuit_cooldown: Duration,
    pub job_limits: JobLimits,
}

impl WorkerSpec {
    pub fn new(binary_path: PathBuf, cwd: PathBuf, env_allowlist: Vec<String>) -> Self {
        Self {
            binary_path,
            args: Vec::new(),
            cwd,
            protocol_version: DEFAULT_WIRE_PROTOCOL_VERSION.to_string(),
            error_codes: WireErrorCodes::default(),
            inherit_all_env: false,
            env_allowlist,
            expected_sha256: None,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            handshake_timeout: Duration::from_millis(DEFAULT_HANDSHAKE_TIMEOUT_MS),
            heartbeat_interval: Duration::from_millis(DEFAULT_HEARTBEAT_INTERVAL_MS),
            heartbeat_timeout: Duration::from_millis(DEFAULT_HEARTBEAT_TIMEOUT_MS),
            shutdown_grace: Duration::from_millis(DEFAULT_SHUTDOWN_GRACE_MS),
            backoff_base: Duration::from_millis(DEFAULT_BACKOFF_BASE_MS),
            backoff_max: Duration::from_millis(DEFAULT_BACKOFF_MAX_MS),
            max_restarts_in_window: DEFAULT_MAX_RESTARTS_IN_WINDOW,
            restart_window: Duration::from_millis(DEFAULT_RESTART_WINDOW_MS),
            circuit_cooldown: Duration::from_millis(DEFAULT_CIRCUIT_COOLDOWN_MS),
            job_limits: JobLimits::default(),
        }
    }
}

/// Live OS child process + OS process-tree guard + NDJSON transport for a single worker generation.
struct LiveWorker {
    pid: u32,
    error_codes: WireErrorCodes,
    writer: Arc<FrameWriter>,
    pending: Arc<PendingTable>,
    proc_handle: Mutex<ManagedChild>,
}

impl Drop for LiveWorker {
    fn drop(&mut self) {
        self.pending.fail_all(WireErrorPayload::disconnected(
            &self.error_codes,
            "worker dropped before completing in-flight requests",
        ));
        self.writer.close_immediate();
    }
}

impl LiveWorker {
    /// Non-blocking emergency kill: settle all waiters, close outbound queue, and terminate the
    /// worker process tree immediately without blocking on `child.wait()`.
    fn kill_fast(&self, err: WireErrorPayload) {
        self.pending.fail_all(err);
        self.writer.close_immediate();
        let mut handle = self.proc_handle.lock().unwrap_or_else(|e| e.into_inner());
        handle.terminate_fast();
    }

    /// Blocking kill + OS reap: MUST only be invoked on a dedicated OS/blocking thread or `Drop`.
    /// Order guarantees process termination happens BEFORE pipe teardown can block anything.
    fn kill_and_reap_blocking(&self, err: WireErrorPayload) {
        self.pending.fail_all(err);
        self.writer.close_immediate();
        let mut handle = self.proc_handle.lock().unwrap_or_else(|e| e.into_inner());
        handle.terminate_and_reap();
    }

    /// Blocking graceful shutdown: send `Shutdown`, close queue, wait up to `grace`, then force
    /// kill and reap the process tree. MUST only be called on a blocking thread.
    fn graceful_shutdown_blocking(&self, grace: Duration) {
        let _ = self.writer.send_frame(&HostToWorker::Shutdown {
            deadline_ms: u64::try_from(grace.as_millis()).unwrap_or(500),
        });
        self.writer.close_after_control();
        self.pending.fail_all(WireErrorPayload::host_lifecycle(
            "unknown",
            "worker shutting down",
        ));

        let deadline = Instant::now()
            .checked_add(grace)
            .unwrap_or_else(Instant::now);
        let mut handle = self.proc_handle.lock().unwrap_or_else(|e| e.into_inner());
        while Instant::now() < deadline {
            match handle.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                Err(_) => break,
            }
        }
        handle.terminate_and_reap();
    }
}

enum SupervisorPhase {
    Idle,
    Ready(Arc<LiveWorker>),
    Backoff { next_attempt_at: Instant },
    Tripped { until: Instant },
    Draining,
}

impl SupervisorPhase {
    fn into_worker(self) -> Option<Arc<LiveWorker>> {
        match self {
            Self::Ready(w) => Some(w),
            _ => None,
        }
    }
}

struct SupervisorState {
    phase: SupervisorPhase,
    latest_config: Value,
    config_gen: u64,
    consecutive_failures: u32,
    recent_failures: VecDeque<Instant>,
}

/// Supervised single-worker T3 RPC client reusable across any Cordis service.
pub struct WorkerSupervisor {
    spec: WorkerSpec,
    state: Mutex<SupervisorState>,
    start_gate: AsyncMutex<()>,
    shutdown_cancel: CancelToken,
}

/// Single audited `std::process::Command::spawn()` site for T3 workers (tracked by `xtask arch`).
fn spawn_worker_process(cmd: &mut Command) -> std::io::Result<Child> {
    cmd.spawn()
}

impl WorkerSupervisor {
    pub fn new(spec: WorkerSpec, initial_config: Value) -> Arc<Self> {
        Arc::new(Self {
            spec,
            state: Mutex::new(SupervisorState {
                phase: SupervisorPhase::Idle,
                latest_config: initial_config,
                config_gen: 1,
                consecutive_failures: 0,
                recent_failures: VecDeque::new(),
            }),
            start_gate: AsyncMutex::new(()),
            shutdown_cancel: CancelToken::new(),
        })
    }

    /// Start the periodic fiber-scoped heartbeat watchdog (uses `Ctx::spawn_scoped`, zero raw
    /// Tokio spawns). When the owning fiber unloads, `scoped_cancel` shuts down the worker cleanly.
    pub fn attach_to_fiber(self: &Arc<Self>, ctx: &Ctx) -> cordis::core::Result<()> {
        let sup = Arc::clone(self);
        let interval = self.spec.heartbeat_interval;
        let timeout = self.spec.heartbeat_timeout;
        let shutdown_cancel = self.shutdown_cancel.clone();

        ctx.spawn_scoped(move |scoped_cancel| {
            let stop = CancelToken::link_all([&scoped_cancel, &shutdown_cancel]);
            async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = stop.cancelled() => {
                            sup.shutdown().await;
                            return;
                        }
                        _ = tokio::time::sleep(interval) => {}
                    }
                    if stop.is_cancelled() {
                        sup.shutdown().await;
                        return;
                    }
                    let maybe_worker = {
                        let guard = sup.state.lock().unwrap_or_else(|e| e.into_inner());
                        match &guard.phase {
                            SupervisorPhase::Ready(w) => Some(Arc::clone(w)),
                            _ => None,
                        }
                    };
                    let Some(worker) = maybe_worker else {
                        continue;
                    };
                    if let Err(err) = sup.ping_worker(&worker, timeout, &stop).await {
                        if !stop.is_cancelled() {
                            sup.handle_worker_failure_async(&worker, err).await;
                        }
                    }
                }
            }
        })
        .map_err(|e| -> cordis::core::Error {
            format!("failed to attach worker heartbeat: {e}").into()
        })?;
        Ok(())
    }

    pub fn current_worker_pid(&self) -> Option<u32> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match &guard.phase {
            SupervisorPhase::Ready(w) => Some(w.pid),
            _ => None,
        }
    }

    pub fn is_tripped(&self) -> bool {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        matches!(guard.phase, SupervisorPhase::Tripped { until } if Instant::now() < until)
    }

    /// Ensure the worker is started and configured (eager mount check or lazy recovery).
    pub async fn ensure_ready(
        self: &Arc<Self>,
        cancel: &CancelToken,
    ) -> std::result::Result<(), WireErrorPayload> {
        self.ensure_live(cancel).await.map(|_| ())
    }

    async fn ensure_live(
        self: &Arc<Self>,
        cancel: &CancelToken,
    ) -> std::result::Result<Arc<LiveWorker>, WireErrorPayload> {
        // Fast path: already ready and transport open.
        {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let SupervisorPhase::Ready(w) = &guard.phase {
                if !w.pending.is_closed() {
                    return Ok(Arc::clone(w));
                }
            }
        }

        let eff_cancel = CancelToken::link_all([cancel, &self.shutdown_cancel]);

        let _gate = tokio::select! {
            biased;
            _ = eff_cancel.cancelled() => {
                if self.shutdown_cancel.is_cancelled() && !cancel.is_cancelled() {
                    return Err(WireErrorPayload::host_lifecycle(
                        "not_executed",
                        "worker supervisor shut down while waiting for startup",
                    ));
                }
                return Err(WireErrorPayload::host_cancel(
                    "not_executed",
                    "cancelled while waiting for worker startup",
                ));
            }
            g = self.start_gate.lock() => g,
        };

        enum StartPlan {
            AlreadyReady(Arc<LiveWorker>),
            Proceed {
                backoff_wait: Option<Duration>,
                applied_gen: u64,
                config_snapshot: Value,
                stale_worker: Option<Arc<LiveWorker>>,
            },
            Fail {
                err: WireErrorPayload,
                stale_worker: Option<Arc<LiveWorker>>,
            },
        }

        let plan = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            match &guard.phase {
                SupervisorPhase::Ready(w) if !w.pending.is_closed() => {
                    StartPlan::AlreadyReady(Arc::clone(w))
                }
                SupervisorPhase::Ready(_) => {
                    // Transport already closed; extract dead worker out of the lock before reaping.
                    let prev = std::mem::replace(&mut guard.phase, SupervisorPhase::Idle);
                    self.transition_to_failure_state(&mut guard);
                    match guard.phase {
                        SupervisorPhase::Tripped { until } if Instant::now() < until => {
                            StartPlan::Fail {
                                err: WireErrorPayload::unavailable(
                                    &self.spec.error_codes,
                                    "worker circuit breaker is open after repeated crashes",
                                ),
                                stale_worker: prev.into_worker(),
                            }
                        }
                        SupervisorPhase::Backoff { next_attempt_at } => {
                            let d = next_attempt_at.saturating_duration_since(Instant::now());
                            StartPlan::Proceed {
                                backoff_wait: (!d.is_zero()).then_some(d),
                                applied_gen: guard.config_gen,
                                config_snapshot: guard.latest_config.clone(),
                                stale_worker: prev.into_worker(),
                            }
                        }
                        _ => StartPlan::Proceed {
                            backoff_wait: None,
                            applied_gen: guard.config_gen,
                            config_snapshot: guard.latest_config.clone(),
                            stale_worker: prev.into_worker(),
                        },
                    }
                }
                SupervisorPhase::Draining => StartPlan::Fail {
                    err: WireErrorPayload::host_lifecycle(
                        "not_executed",
                        "worker supervisor is shutting down",
                    ),
                    stale_worker: None,
                },
                SupervisorPhase::Tripped { until } => {
                    let now = Instant::now();
                    if now < *until {
                        StartPlan::Fail {
                            err: WireErrorPayload::unavailable(
                                &self.spec.error_codes,
                                "worker circuit breaker is open after repeated crashes",
                            ),
                            stale_worker: None,
                        }
                    } else {
                        // Cooldown elapsed: reset failure window cleanly so post-recovery traffic
                        // is not immediately re-tripped by pre-cooldown timestamps.
                        guard.recent_failures.clear();
                        guard.consecutive_failures = 0;
                        guard.phase = SupervisorPhase::Idle;
                        StartPlan::Proceed {
                            backoff_wait: None,
                            applied_gen: guard.config_gen,
                            config_snapshot: guard.latest_config.clone(),
                            stale_worker: None,
                        }
                    }
                }
                SupervisorPhase::Backoff { next_attempt_at } => {
                    let wait = next_attempt_at.saturating_duration_since(Instant::now());
                    StartPlan::Proceed {
                        backoff_wait: (!wait.is_zero()).then_some(wait),
                        applied_gen: guard.config_gen,
                        config_snapshot: guard.latest_config.clone(),
                        stale_worker: None,
                    }
                }
                SupervisorPhase::Idle => StartPlan::Proceed {
                    backoff_wait: None,
                    applied_gen: guard.config_gen,
                    config_snapshot: guard.latest_config.clone(),
                    stale_worker: None,
                },
            }
        };

        let (backoff_wait, mut applied_gen, config_snapshot, stale_worker) = match plan {
            StartPlan::AlreadyReady(w) => return Ok(w),
            StartPlan::Fail { err, stale_worker } => {
                if let Some(dead) = stale_worker {
                    self.reap_worker_async(dead, err.clone()).await;
                }
                return Err(err);
            }
            StartPlan::Proceed {
                backoff_wait,
                applied_gen,
                config_snapshot,
                stale_worker,
            } => (backoff_wait, applied_gen, config_snapshot, stale_worker),
        };

        if let Some(dead) = stale_worker {
            self.reap_worker_async(
                dead,
                WireErrorPayload::disconnected(&self.spec.error_codes, "replacing dead worker"),
            )
            .await;
        }

        if let Some(wait) = backoff_wait {
            tokio::select! {
                biased;
                _ = eff_cancel.cancelled() => {
                    if self.shutdown_cancel.is_cancelled() && !cancel.is_cancelled() {
                        return Err(WireErrorPayload::host_lifecycle(
                            "not_executed",
                            "worker supervisor shut down during restart backoff",
                        ));
                    }
                    return Err(WireErrorPayload::host_cancel(
                        "not_executed",
                        "cancelled during worker restart backoff",
                    ));
                }
                _ = tokio::time::sleep(wait) => {}
            }
            if matches!(
                self.state.lock().unwrap_or_else(|e| e.into_inner()).phase,
                SupervisorPhase::Draining
            ) {
                return Err(WireErrorPayload::host_lifecycle(
                    "not_executed",
                    "worker supervisor is shutting down",
                ));
            }
        }

        let worker = match self
            .launch_and_handshake(config_snapshot, &eff_cancel)
            .await
        {
            Ok(w) => w,
            Err(err) => {
                // Do not penalize circuit breaker on caller-initiated cancellation.
                if err.category != "cancel" {
                    self.record_failure_locked();
                }
                return Err(err);
            }
        };

        enum PublishStep {
            Draining,
            NeedsConfigure(u64, Value),
            Published(Option<Arc<LiveWorker>>),
        }

        // Reconcile any `reconfigure()` calls that raced with `launch_and_handshake` before
        // publishing `SupervisorPhase::Ready(worker)` so hot updates can never be silently lost.
        loop {
            let step = {
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if matches!(guard.phase, SupervisorPhase::Draining) {
                    PublishStep::Draining
                } else if guard.config_gen != applied_gen {
                    PublishStep::NeedsConfigure(guard.config_gen, guard.latest_config.clone())
                } else {
                    let prev = std::mem::replace(
                        &mut guard.phase,
                        SupervisorPhase::Ready(Arc::clone(&worker)),
                    );
                    PublishStep::Published(prev.into_worker())
                }
            };

            match step {
                PublishStep::Draining => {
                    self.shutdown_worker_async(worker).await;
                    return Err(WireErrorPayload::host_lifecycle(
                        "not_executed",
                        "worker supervisor shut down during startup",
                    ));
                }
                PublishStep::Published(old) => {
                    if let Some(old_worker) = old {
                        self.reap_worker_async(
                            old_worker,
                            WireErrorPayload::host_lifecycle(
                                "unknown",
                                "superseded by newer worker generation",
                            ),
                        )
                        .await;
                    }
                    return Ok(worker);
                }
                PublishStep::NeedsConfigure(next_gen, next_cfg) => {
                    if let Err(err) = self
                        .send_configure_and_await(&worker, next_cfg, &eff_cancel)
                        .await
                    {
                        self.reap_worker_async(worker, err.clone()).await;
                        if err.category != "cancel" {
                            self.record_failure_locked();
                        }
                        return Err(err);
                    }
                    applied_gen = next_gen;
                }
            }
        }
    }

    /// Forward an RPC request to the worker with immediate local cancellation settlement
    /// (rust-cordis ADR 0001 §4).
    #[allow(clippy::too_many_arguments)]
    pub async fn call(
        self: &Arc<Self>,
        method: &str,
        args: Value,
        deadline_ms: Option<u64>,
        correlation_id: Option<String>,
        caller: Option<WireCallerIdentity>,
        cancel: &CancelToken,
        caller_cancel: &CancelToken,
    ) -> std::result::Result<Value, WireErrorPayload> {
        if cancel.is_cancelled() {
            return Err(cancel_payload(caller_cancel, "not_executed"));
        }
        let worker = self.ensure_live(cancel).await?;
        let id = worker.pending.alloc_req_id();
        let rx = worker.pending.register_request(id).map_err(|_| {
            WireErrorPayload::unavailable(
                &self.spec.error_codes,
                "worker transport closed before request dispatch",
            )
        })?;

        let req_frame = HostToWorker::Req {
            id,
            method: method.to_string(),
            args,
            deadline_ms,
            correlation_id,
            caller,
        };
        if let Err(err) = worker.writer.send_frame(&req_frame) {
            worker.pending.remove_request(id);
            if err.category == "transport" {
                self.handle_worker_failure_async(&worker, err.clone()).await;
            }
            return Err(err);
        }

        tokio::select! {
            biased;
            reply = rx => match reply {
                Ok(Ok(val)) => {
                    self.record_success();
                    Ok(val)
                }
                Ok(Err(err)) => {
                    if err.category == "business" {
                        self.record_success();
                    }
                    Err(err)
                }
                Err(_) => Err(WireErrorPayload::disconnected(
                    &self.spec.error_codes,
                    "worker disconnected before completing request",
                )),
            },
            _ = cancel.cancelled() => {
                // ADR 0001 §4: enqueue one-way cancel frame (non-blocking) and settle locally
                // IMMEDIATELY without waiting for worker acknowledgment.
                worker.pending.remove_request(id);
                let reason = if caller_cancel.is_cancelled() {
                    "host_cancel"
                } else {
                    "host_lifecycle"
                };
                let _ = worker.writer.send_frame(&HostToWorker::Cancel {
                    id,
                    reason: reason.to_string(),
                });
                Err(cancel_payload(caller_cancel, "unknown"))
            }
        }
    }

    /// Update stored configuration (`config_gen += 1`) and enqueue a live `Configure` frame if a
    /// worker is currently ready. Non-blocking; safe to call from synchronous `apply_volatile`.
    pub fn reconfigure(&self, new_config: Value) -> std::result::Result<(), WireErrorPayload> {
        let maybe_worker = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.latest_config = new_config.clone();
            guard.config_gen = guard.config_gen.saturating_add(1);
            match &guard.phase {
                SupervisorPhase::Ready(w) if !w.pending.is_closed() => Some(Arc::clone(w)),
                _ => None,
            }
        };
        if let Some(worker) = maybe_worker {
            let id = worker.pending.alloc_req_id();
            if let Err(err) = worker.writer.send_frame(&HostToWorker::Configure {
                id,
                config: new_config,
            }) {
                // Non-blocking emergency termination; stdout reader thread completes OS reaping.
                if err.category == "transport" {
                    worker.kill_fast(err.clone());
                    let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    let is_current = matches!(
                        &guard.phase,
                        SupervisorPhase::Ready(cur) if Arc::ptr_eq(cur, &worker)
                    );
                    if is_current {
                        let _prev = std::mem::replace(&mut guard.phase, SupervisorPhase::Idle);
                        self.transition_to_failure_state(&mut guard);
                        drop(guard);
                        // Release `self.state` lock before dropping `_prev` so `ManagedChild::drop`
                        // can never execute while holding the supervisor state mutex.
                        drop(_prev);
                    }
                }
                return Err(err);
            }
        }
        Ok(())
    }

    /// Gracefully shut down the active worker (or kill its OS process tree after `shutdown_grace`).
    /// Also waits for any in-flight `ensure_live()` startup attempt holding `start_gate` to abort
    /// and clean up before returning.
    pub async fn shutdown(&self) {
        self.shutdown_cancel.cancel();
        let active = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::replace(&mut guard.phase, SupervisorPhase::Draining).into_worker()
        };
        if let Some(worker) = active {
            self.shutdown_worker_async(worker).await;
        }
        let _gate = self.start_gate.lock().await;
        let leftover = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::replace(&mut guard.phase, SupervisorPhase::Draining).into_worker()
        };
        if let Some(worker) = leftover {
            self.shutdown_worker_async(worker).await;
        }
    }

    async fn shutdown_worker_async(&self, worker: Arc<LiveWorker>) {
        let grace = self.spec.shutdown_grace;
        let _ = run_blocking_io(CancelToken::new(), move |_| {
            worker.graceful_shutdown_blocking(grace);
        })
        .await;
    }

    async fn reap_worker_async(&self, worker: Arc<LiveWorker>, err: WireErrorPayload) {
        worker.kill_fast(err.clone());
        let _ = run_blocking_io(CancelToken::new(), move |_| {
            worker.kill_and_reap_blocking(err);
        })
        .await;
    }

    async fn ping_worker(
        &self,
        worker: &Arc<LiveWorker>,
        timeout: Duration,
        stop: &CancelToken,
    ) -> std::result::Result<(), WireErrorPayload> {
        let seq = worker.pending.alloc_ping_seq();
        let rx = worker.pending.register_ping(seq)?;
        worker.writer.send_frame(&HostToWorker::Ping { seq })?;
        tokio::select! {
            biased;
            _ = stop.cancelled() => {
                worker.pending.remove_ping(seq);
                Ok(())
            }
            res = tokio::time::timeout(timeout, rx) => match res {
                Ok(Ok(())) => Ok(()),
                Ok(Err(_)) => Err(WireErrorPayload::disconnected(
                    &self.spec.error_codes,
                    "worker closed during heartbeat",
                )),
                Err(_) => {
                    worker.pending.remove_ping(seq);
                    Err(WireErrorPayload::disconnected(
                        &self.spec.error_codes,
                        format!(
                            "worker heartbeat ping seq={seq} timed out after {}ms",
                            timeout.as_millis()
                        ),
                    ))
                }
            }
        }
    }

    async fn send_configure_and_await(
        &self,
        worker: &Arc<LiveWorker>,
        config: Value,
        cancel: &CancelToken,
    ) -> std::result::Result<(), WireErrorPayload> {
        let cfg_id = worker.pending.alloc_req_id();
        let cfg_rx = worker.pending.register_request(cfg_id)?;
        worker
            .writer
            .send_frame(&HostToWorker::Configure { id: cfg_id, config })?;

        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                worker.pending.remove_request(cfg_id);
                Err(WireErrorPayload::host_cancel("not_executed", "cancelled during configure"))
            }
            res = tokio::time::timeout(self.spec.handshake_timeout, cfg_rx) => match res {
                Ok(Ok(Ok(_))) => Ok(()),
                Ok(Ok(Err(err))) => Err(err),
                Ok(Err(_)) => Err(WireErrorPayload::disconnected(
                    &self.spec.error_codes,
                    "worker disconnected during configure handshake",
                )),
                Err(_) => {
                    worker.pending.remove_request(cfg_id);
                    Err(WireErrorPayload::protocol_not_executed(
                        &self.spec.error_codes,
                        format!(
                            "worker configure timed out after {}ms",
                            self.spec.handshake_timeout.as_millis()
                        ),
                    ))
                }
            }
        }
    }

    async fn launch_and_handshake(
        self: &Arc<Self>,
        config: Value,
        cancel: &CancelToken,
    ) -> std::result::Result<Arc<LiveWorker>, WireErrorPayload> {
        let spec = self.spec.clone();
        let (hello_tx, hello_rx) = oneshot::channel();
        let pending = Arc::new(PendingTable::new(hello_tx));
        let stderr_tail = Arc::new(StderrTail::default());

        let sup_weak = Arc::downgrade(self);
        let spawn_pending = Arc::clone(&pending);
        let spawn_tail = Arc::clone(&stderr_tail);

        let spawned = run_blocking_io(cancel.clone(), move |task_cancel| {
            if task_cancel.is_cancelled() {
                return Err(WireErrorPayload::host_cancel(
                    "not_executed",
                    "cancelled before worker binary check",
                ));
            }
            if let Some(expected_hex) = spec.expected_sha256.as_deref() {
                let actual = sha256_file_hex(&spec.binary_path).map_err(|e| {
                    WireErrorPayload::unavailable(
                        &spec.error_codes,
                        format!(
                            "failed reading worker binary `{}` for SHA-256 check: {e}",
                            spec.binary_path.display()
                        ),
                    )
                })?;
                if !actual.eq_ignore_ascii_case(expected_hex.trim()) {
                    return Err(WireErrorPayload::unavailable(
                        &spec.error_codes,
                        format!(
                            "worker binary SHA-256 mismatch: expected `{expected_hex}`, actual `{actual}`"
                        ),
                    ));
                }
            }
            if task_cancel.is_cancelled() {
                return Err(WireErrorPayload::host_cancel(
                    "not_executed",
                    "cancelled before spawning worker process",
                ));
            }

            let mut cmd = build_worker_command(&spec);
            let child = spawn_worker_process(&mut cmd).map_err(|e| {
                WireErrorPayload::unavailable(
                    &spec.error_codes,
                    format!("failed to spawn worker `{}`: {e}", spec.binary_path.display()),
                )
            })?;
            let pid = child.id();

            let mut managed = ManagedChild::attach(child, spec.job_limits).map_err(|e| {
                WireErrorPayload::unavailable(
                    &spec.error_codes,
                    format!("failed applying OS resource limits to worker: {e}"),
                )
            })?;

            let (stdin, stdout, stderr) = {
                let Some(child_ref) = managed.child_mut() else {
                    return Err(WireErrorPayload::unavailable(
                        &spec.error_codes,
                        "worker child handle missing after spawn",
                    ));
                };
                let Some(stdin) = child_ref.stdin.take() else {
                    return Err(WireErrorPayload::unavailable(
                        &spec.error_codes,
                        "worker stdin pipe missing",
                    ));
                };
                let Some(stdout) = child_ref.stdout.take() else {
                    return Err(WireErrorPayload::unavailable(
                        &spec.error_codes,
                        "worker stdout pipe missing",
                    ));
                };
                let Some(stderr) = child_ref.stderr.take() else {
                    return Err(WireErrorPayload::unavailable(
                        &spec.error_codes,
                        "worker stderr pipe missing",
                    ));
                };
                (stdin, stdout, stderr)
            };

            // Deferred callback slot populated once `live` Arc is constructed.
            let live_slot: Arc<Mutex<Option<std::sync::Weak<LiveWorker>>>> =
                Arc::new(Mutex::new(None));
            let slot_for_cb = Arc::clone(&live_slot);
            let on_disconnect: Arc<dyn Fn(WireErrorPayload) + Send + Sync> =
                Arc::new(move |err| {
                    let weak_w = slot_for_cb
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    if let (Some(sup), Some(w)) =
                        (sup_weak.upgrade(), weak_w.and_then(|w| w.upgrade()))
                    {
                        sup.handle_worker_failure_sync(&w, err);
                    }
                });

            let writer = start_pipe_io(
                PipeHandles {
                    stdin,
                    stdout,
                    stderr,
                },
                spec.max_frame_bytes,
                spec.error_codes.clone(),
                spawn_pending,
                spawn_tail,
                on_disconnect,
            )
            .map_err(|e| {
                managed.terminate_and_reap();
                WireErrorPayload::unavailable(
                    &spec.error_codes,
                    format!("failed starting worker pipe I/O threads: {e}"),
                )
            })?;

            let live = Arc::new(LiveWorker {
                pid,
                error_codes: spec.error_codes.clone(),
                writer,
                pending,
                proc_handle: Mutex::new(managed),
            });
            *live_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::downgrade(&live));

            // If cancelled right as threads came up, tear down immediately on this blocking thread.
            if task_cancel.is_cancelled() {
                live.kill_and_reap_blocking(WireErrorPayload::host_cancel(
                    "not_executed",
                    "cancelled immediately after worker spawn",
                ));
                return Err(WireErrorPayload::host_cancel(
                    "not_executed",
                    "cancelled immediately after worker spawn",
                ));
            }
            Ok(live)
        })
        .await;

        let worker = match spawned {
            Ok(Ok(w)) => w,
            Ok(Err(err)) => return Err(err),
            Err(
                BlockingError::CancelledBeforeStart(msg) | BlockingError::CancelledInFlight(msg),
            ) => {
                return Err(WireErrorPayload::host_cancel("not_executed", msg));
            }
            Err(BlockingError::Failed(msg)) => {
                return Err(WireErrorPayload::unavailable(&self.spec.error_codes, msg));
            }
        };

        // Step 1: await `Hello` and negotiate protocol version.
        let hello = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                let err = WireErrorPayload::host_cancel("not_executed", "cancelled during hello");
                self.reap_worker_async(worker, err.clone()).await;
                return Err(err);
            }
            res = tokio::time::timeout(self.spec.handshake_timeout, hello_rx) => match res {
                Ok(Ok(Ok(h))) => h,
                Ok(Ok(Err(err))) => {
                    self.reap_worker_async(worker, err.clone()).await;
                    return Err(err);
                }
                Ok(Err(_)) => {
                    let err = WireErrorPayload::unavailable(
                        &self.spec.error_codes,
                        "worker closed before hello handshake",
                    );
                    self.reap_worker_async(worker, err.clone()).await;
                    return Err(err);
                }
                Err(_) => {
                    let err = WireErrorPayload::protocol_not_executed(
                        &self.spec.error_codes,
                        format!(
                            "worker hello handshake timed out after {}ms",
                            self.spec.handshake_timeout.as_millis()
                        ),
                    );
                    self.reap_worker_async(worker, err.clone()).await;
                    return Err(err);
                }
            }
        };

        if hello.proto != self.spec.protocol_version {
            let err = WireErrorPayload::protocol_not_executed(
                &self.spec.error_codes,
                format!(
                    "worker protocol mismatch: expected `{}`, got `{}`",
                    self.spec.protocol_version, hello.proto
                ),
            );
            self.reap_worker_async(worker, err.clone()).await;
            return Err(err);
        }

        // Step 2: send initial `Configure` frame and await confirmation.
        if let Err(err) = self.send_configure_and_await(&worker, config, cancel).await {
            self.reap_worker_async(worker, err.clone()).await;
            return Err(err);
        }
        Ok(worker)
    }

    /// Invoked from dedicated OS transport I/O threads on pipe EOF/error.
    fn handle_worker_failure_sync(&self, failed: &Arc<LiveWorker>, err: WireErrorPayload) {
        failed.kill_and_reap_blocking(err);
        let prev = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let is_current = matches!(
                &guard.phase,
                SupervisorPhase::Ready(cur) if Arc::ptr_eq(cur, failed)
            );
            if is_current {
                let p = std::mem::replace(&mut guard.phase, SupervisorPhase::Idle);
                self.transition_to_failure_state(&mut guard);
                Some(p)
            } else {
                None
            }
        };
        drop(prev);
    }

    /// Invoked from async Tokio tasks (`call`, heartbeat watchdog). Performs instant non-blocking
    /// termination, updates supervisor state outside any blocking drop, and offloads OS reaping.
    async fn handle_worker_failure_async(&self, failed: &Arc<LiveWorker>, err: WireErrorPayload) {
        failed.kill_fast(err.clone());
        let prev = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let is_current = matches!(
                &guard.phase,
                SupervisorPhase::Ready(cur) if Arc::ptr_eq(cur, failed)
            );
            if is_current {
                let p = std::mem::replace(&mut guard.phase, SupervisorPhase::Idle);
                self.transition_to_failure_state(&mut guard);
                p.into_worker()
            } else {
                None
            }
        };
        let target = prev.unwrap_or_else(|| Arc::clone(failed));
        self.reap_worker_async(target, err).await;
    }

    fn record_success(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.consecutive_failures = 0;
    }

    fn record_failure_locked(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !matches!(guard.phase, SupervisorPhase::Draining) {
            self.transition_to_failure_state(&mut guard);
        }
    }

    fn transition_to_failure_state(&self, guard: &mut SupervisorState) {
        let now = Instant::now();
        while let Some(&front) = guard.recent_failures.front() {
            if now.saturating_duration_since(front) > self.spec.restart_window {
                guard.recent_failures.pop_front();
            } else {
                break;
            }
        }
        guard.recent_failures.push_back(now);
        guard.consecutive_failures = guard.consecutive_failures.saturating_add(1);

        if self.spec.max_restarts_in_window > 0
            && guard.recent_failures.len() >= self.spec.max_restarts_in_window
        {
            let until = now.checked_add(self.spec.circuit_cooldown).unwrap_or(now);
            guard.phase = SupervisorPhase::Tripped { until };
            return;
        }

        let shift = guard.consecutive_failures.saturating_sub(1).min(8);
        let base_ms = u64::try_from(self.spec.backoff_base.as_millis()).unwrap_or(50);
        let max_ms = u64::try_from(self.spec.backoff_max.as_millis()).unwrap_or(2000);
        let delay_ms = base_ms.saturating_mul(1u64 << shift).min(max_ms);
        let next_attempt_at = now
            .checked_add(Duration::from_millis(delay_ms))
            .unwrap_or(now);
        guard.phase = SupervisorPhase::Backoff { next_attempt_at };
    }
}

impl Drop for WorkerSupervisor {
    fn drop(&mut self) {
        self.shutdown_cancel.cancel();
        let active = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::replace(&mut guard.phase, SupervisorPhase::Draining).into_worker()
        };
        if let Some(worker) = active {
            worker.kill_and_reap_blocking(WireErrorPayload::host_lifecycle(
                "unknown",
                "worker supervisor dropped",
            ));
        }
    }
}

fn cancel_payload(caller_cancel: &CancelToken, certainty: &'static str) -> WireErrorPayload {
    if caller_cancel.is_cancelled() {
        WireErrorPayload::host_cancel(certainty, "remote worker call cancelled by caller")
    } else {
        WireErrorPayload::host_lifecycle(certainty, "remote worker provider is unloading")
    }
}

fn build_worker_command(spec: &WorkerSpec) -> Command {
    let mut cmd = Command::new(&spec.binary_path);
    cmd.args(&spec.args);
    let clean_cwd = strip_windows_verbatim_prefix(&spec.cwd);
    cmd.current_dir(clean_cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    apply_filtered_env(&mut cmd, spec.inherit_all_env, &spec.env_allowlist);
    cmd
}
