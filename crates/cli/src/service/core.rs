use crate::access::AccessController;
use crate::config::{resolve_ui_mode, CliPluginConfig, ResolvedUiMode};
use crate::io::TerminalIo;
use crate::render::{Renderer, TurnRenderer, TurnStats};
use corin::core::sync::Mutex as SyncMutex;
use corin::core::{
    to_error_payload, BoxFuture, CallOptions, CancelToken, Ctx, ResolveError, TypedAsyncStream,
};
use elfin_contracts::{
    EngineContractClient, HookContractClient, PermissionContractClient, ProviderContractClient,
    SkillsContractClient, WebContractClient,
};
use elfin_engine::{EngineErrorKind, RunRequest, RunResult, RunStatus};
use elfin_ir::{
    ClearSessionRulesRequest, ContentBlock, Message, PermissionAuditStatus, PermissionRuleSummary,
    SessionRequest, SteerRequest, StopReason, UserContent,
};
use elfin_provider::ProviderPluginConfig;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub type ProviderConfigUpdater =
    Arc<dyn Fn(ProviderPluginConfig) -> BoxFuture<Result<(), String>> + Send + Sync>;
pub type ShellToggleFn = Arc<dyn Fn() -> BoxFuture<Result<bool, String>> + Send + Sync>;
pub type WebToggleFn = Arc<dyn Fn(String) -> BoxFuture<Result<String, String>> + Send + Sync>;

pub const CLI_SERVICE_KEY: &str = "cli@1";

fn engine_error_kind(err: &corin::core::Error) -> Option<EngineErrorKind> {
    let payload = to_error_payload(err.as_ref());
    payload
        .detail
        .get("kind")
        .cloned()
        .and_then(|value| serde_json::from_value::<EngineErrorKind>(value).ok())
}

pub(crate) fn engine_error_message(err: &corin::core::Error) -> String {
    let payload = to_error_payload(err.as_ref());
    let kind = engine_error_kind(err);
    let message = payload
        .detail
        .get("message")
        .and_then(|value| value.as_str())
        .unwrap_or(&payload.error);
    match kind {
        Some(kind) => format!("{kind:?}: {message}"),
        None => format!("{}: {message}", payload.code),
    }
}

async fn wait_steer_notify(live: Option<&Arc<crate::editor::LiveSteerState>>) {
    match live {
        Some(state) => state.notified().await,
        None => std::future::pending().await,
    }
}

async fn recv_steer_feedback(
    rx: &mut Option<tokio::sync::mpsc::UnboundedReceiver<crate::render::LiveSteerFeedback>>,
) -> Option<crate::render::LiveSteerFeedback> {
    match rx.as_mut() {
        Some(ch) => {
            let item = ch.recv().await;
            if item.is_none() {
                *rx = None;
            }
            item
        }
        None => std::future::pending().await,
    }
}

async fn consume_engine_stream(
    stream: &mut TypedAsyncStream<elfin_ir::AgentEventEnvelope>,
    renderer: &mut TurnRenderer<'_>,
    watch_stop: Option<&AtomicBool>,
    live_steer: Option<&Arc<crate::editor::LiveSteerState>>,
    mut steer_feedback_rx: Option<
        tokio::sync::mpsc::UnboundedReceiver<crate::render::LiveSteerFeedback>,
    >,
) -> Result<RunResult, elfin_host::engine_stream::EngineStreamFailure> {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        // Keep one Corin receive in flight across repaints. No independent worker or poll loop.
        let next = elfin_host::engine_stream::next_engine_event(stream, || {
            // Yield stdin before waiting for transport close or rendering completion.
            if let Some(stop) = watch_stop {
                stop.store(true, Ordering::Release);
            }
        });
        tokio::pin!(next);
        let received = loop {
            tokio::select! {
                _ = tick.tick(), if renderer.progress_enabled() => renderer.tick_progress(),
                _ = wait_steer_notify(live_steer), if live_steer.is_some() => renderer.paint_live_input(),
                Some(feedback) = recv_steer_feedback(&mut steer_feedback_rx) => {
                    renderer.on_steer_feedback(feedback);
                }
                value = &mut next => break value,
            }
        };
        let envelope = received?;
        renderer.on_event(&envelope);
        if let Some(result) = envelope.terminal_result() {
            return Ok(result.clone());
        }
    }
}

#[derive(Debug, Clone)]
pub struct CliRunSummary {
    pub rejected_steers: Vec<String>,
    pub unconsumed_steers: Vec<Vec<elfin_ir::UserContent>>,
    pub status: Option<RunStatus>,
    pub exit_code: u8,
    pub assistant_text: String,
    pub stats: TurnStats,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionResumeState {
    Empty,
    Settled { message_count: usize },
    NeedsResume { message_count: usize },
}

pub(crate) fn classify_session_resume_state(messages: &[Message]) -> SessionResumeState {
    let Some(last) = messages.last() else {
        return SessionResumeState::Empty;
    };
    match last {
        Message::Assistant(msg)
            if msg.stop_reason == StopReason::Stop
                && !msg
                    .content
                    .iter()
                    .any(|b| matches!(b, ContentBlock::ToolCall { .. })) =>
        {
            SessionResumeState::Settled {
                message_count: messages.len(),
            }
        }
        _ => SessionResumeState::NeedsResume {
            message_count: messages.len(),
        },
    }
}

pub use elfin_ir::PermissionMode;

pub struct CliService {
    pub(crate) plugin_ctx: Option<Ctx>,
    pub(crate) engine: EngineContractClient,
    pub(crate) lifecycle_cancel: CancelToken,
    pub(crate) provider_client: Option<ProviderContractClient>,
    pub(crate) permission_client: Option<PermissionContractClient>,
    pub(crate) web_client: Option<WebContractClient>,
    pub(crate) hooks_client: Option<HookContractClient>,
    pub(crate) skills_client: Option<SkillsContractClient>,
    pub(crate) provider_config_updater: Option<ProviderConfigUpdater>,
    pub(crate) shell_toggle: Option<ShellToggleFn>,
    pub(crate) web_toggle: Option<WebToggleFn>,
    pub(crate) access_controller: Option<Arc<AccessController>>,
    pub(crate) config: CliPluginConfig,
    pub(crate) io: Arc<dyn TerminalIo>,
    pub(crate) runtime_api_key: Option<String>,
    pub(crate) root_project_guidance: Option<String>,
    pub(crate) delivered_guidance_sessions: SyncMutex<BTreeSet<String>>,
}

impl CliService {
    pub fn new(
        engine: EngineContractClient,
        lifecycle_cancel: CancelToken,
        config: CliPluginConfig,
        io: Arc<dyn TerminalIo>,
    ) -> Self {
        Self {
            plugin_ctx: None,
            engine,
            lifecycle_cancel,
            provider_client: None,
            permission_client: None,
            web_client: None,
            hooks_client: None,
            skills_client: None,
            provider_config_updater: None,
            shell_toggle: None,
            web_toggle: None,
            access_controller: None,
            config,
            io,
            runtime_api_key: None,
            root_project_guidance: None,
            delivered_guidance_sessions: SyncMutex::new(BTreeSet::new()),
        }
    }

    pub fn with_plugin_ctx(mut self, ctx: Ctx) -> Self {
        self.plugin_ctx = Some(ctx);
        self
    }

    pub fn with_provider_client(mut self, client: Option<ProviderContractClient>) -> Self {
        self.provider_client = client;
        self
    }

    pub fn with_permission_client(mut self, client: Option<PermissionContractClient>) -> Self {
        self.permission_client = client;
        self
    }

    pub fn with_provider_config_updater(mut self, updater: Option<ProviderConfigUpdater>) -> Self {
        self.provider_config_updater = updater;
        self
    }

    pub fn with_shell_toggle(mut self, toggle: Option<ShellToggleFn>) -> Self {
        self.shell_toggle = toggle;
        self
    }

    pub fn with_web_client(mut self, client: Option<WebContractClient>) -> Self {
        self.web_client = client;
        self
    }

    pub fn with_hooks_client(mut self, client: Option<HookContractClient>) -> Self {
        self.hooks_client = client;
        self
    }

    pub fn with_skills_client(mut self, client: Option<SkillsContractClient>) -> Self {
        self.skills_client = client;
        self
    }

    pub fn with_web_toggle(mut self, toggle: Option<WebToggleFn>) -> Self {
        self.web_toggle = toggle;
        self
    }

    pub fn with_access_controller(mut self, controller: Option<Arc<AccessController>>) -> Self {
        self.access_controller = controller;
        self
    }

    pub fn with_runtime_api_key(mut self, key: Option<String>) -> Self {
        self.runtime_api_key = key.filter(|k| !k.trim().is_empty());
        self
    }

    pub fn with_root_project_guidance(mut self, guidance: Option<String>) -> Self {
        self.root_project_guidance = guidance.filter(|g| !g.trim().is_empty());
        self
    }

    pub(crate) fn clear_guidance_delivered(&self, session_id: &str) {
        self.delivered_guidance_sessions.lock().remove(session_id);
    }

    /// Query the authoritative live [`PermissionMode`] from `permission@1::get_mode`.
    pub(crate) async fn current_permission_mode(
        &self,
    ) -> corin::core::Result<Option<PermissionMode>> {
        if let Some(ctrl) = &self.access_controller {
            return Ok(Some(ctrl.checked_snapshot().await?.permission_mode));
        }
        let Some(client) = &self.permission_client else {
            return Ok(None);
        };
        client
            .clone()
            .with_options(CallOptions::new().with_cancel(self.lifecycle_cancel.clone()))
            .get_mode()
            .await
            .map(Some)
    }

    /// Set the authoritative [`PermissionMode`] on `permission@1::set_mode`.
    pub(crate) async fn set_permission_mode(
        &self,
        mode: PermissionMode,
    ) -> Result<PermissionMode, String> {
        if let Some(ctrl) = &self.access_controller {
            return ctrl.change_mode(Some(mode), None).await;
        }
        let Some(client) = &self.permission_client else {
            return Err("permission@1 service is not mounted".to_string());
        };
        client
            .clone()
            .with_options(CallOptions::new().with_cancel(self.lifecycle_cancel.clone()))
            .set_mode(mode)
            .await
            .map_err(|e| to_error_payload(e.as_ref()).error)
    }

    /// Cycle to the next [`PermissionMode`] via `permission@1::cycle_mode`.
    pub(crate) async fn cycle_permission_mode_rpc(&self) -> Result<PermissionMode, String> {
        if let Some(ctrl) = &self.access_controller {
            return ctrl.change_mode(None, None).await;
        }
        let Some(client) = &self.permission_client else {
            return Err("permission@1 service is not mounted".to_string());
        };
        client
            .clone()
            .with_options(CallOptions::new().with_cancel(self.lifecycle_cancel.clone()))
            .cycle_mode()
            .await
            .map_err(|e| to_error_payload(e.as_ref()).error)
    }

    /// List all active static and session permission rules via `permission@1::list_rules`.
    pub(crate) async fn list_permission_rules(&self) -> Result<Vec<PermissionRuleSummary>, String> {
        let Some(client) = &self.permission_client else {
            return Err("permission@1 service is not mounted".to_string());
        };
        client
            .clone()
            .with_options(CallOptions::new().with_cancel(self.lifecycle_cancel.clone()))
            .list_rules()
            .await
            .map_err(|e| to_error_payload(e.as_ref()).error)
    }

    /// Clear session-scoped permission rules via `permission@1::clear_session_rules`.
    pub(crate) async fn clear_session_permission_rules(
        &self,
        session_id: &str,
    ) -> Result<bool, String> {
        let Some(client) = &self.permission_client else {
            return Err("permission@1 service is not mounted".to_string());
        };
        client
            .clone()
            .with_options(CallOptions::new().with_cancel(self.lifecycle_cancel.clone()))
            .clear_session_rules(ClearSessionRulesRequest {
                session_id: session_id.to_string(),
            })
            .await
            .map_err(|e| to_error_payload(e.as_ref()).error)
    }

    /// Query permission audit log telemetry via `permission@1::audit_status`.
    pub(crate) async fn permission_audit_status(&self) -> Result<PermissionAuditStatus, String> {
        let Some(client) = &self.permission_client else {
            return Err("permission@1 service is not mounted".to_string());
        };
        client
            .clone()
            .with_options(CallOptions::new().with_cancel(self.lifecycle_cancel.clone()))
            .audit_status()
            .await
            .map_err(|e| to_error_payload(e.as_ref()).error)
    }

    async fn steer_typed(
        &self,
        session_id: &str,
        text: &str,
    ) -> Result<bool, (Option<EngineErrorKind>, String)> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Ok(false);
        }
        let resp = self
            .engine
            .steer_with(
                SteerRequest {
                    session_id: session_id.to_string(),
                    content: vec![UserContent::text(trimmed)],
                },
                self.engine_call_opts(),
            )
            .await
            .map_err(|e| (engine_error_kind(&e), engine_error_message(&e)))?;
        Ok(resp.queued > 0)
    }

    /// Enqueue a live mid-run steer message on `engine@1::steer` for `session_id`.
    pub async fn steer(&self, session_id: &str, text: &str) -> Result<bool, String> {
        self.steer_typed(session_id, text)
            .await
            .map_err(|(_, msg)| msg)
    }

    pub fn of(ctx: &Ctx) -> Result<Arc<Self>, ResolveError> {
        ctx.require_as::<Self>(CLI_SERVICE_KEY)
    }

    pub fn config(&self) -> &CliPluginConfig {
        &self.config
    }

    fn effective_color(&self, resolved_mode: ResolvedUiMode) -> bool {
        if resolved_mode == ResolvedUiMode::Json || !self.config.color {
            return false;
        }
        std::env::var_os("NO_COLOR")
            .map(|v| v.is_empty())
            .unwrap_or(true)
    }

    pub(crate) fn engine_call_opts(&self) -> CallOptions {
        CallOptions::new().with_cancel(self.lifecycle_cancel.clone())
    }

    pub(crate) fn build_renderer(&self, has_prompts: bool) -> Renderer {
        let mode = resolve_ui_mode(
            self.config.mode,
            self.io.is_tty(),
            has_prompts,
            self.config.json_output,
        );
        let color = self.effective_color(mode);
        Renderer::new(
            Arc::clone(&self.io),
            mode,
            color,
            self.config.show_thinking,
            self.config.show_metrics,
        )
        .with_sandbox_context(
            self.config.sandbox_status.clone(),
            self.config.sandbox_proxy_summary.clone(),
        )
    }

    pub(crate) async fn run_with_renderer(
        &self,
        renderer: &Renderer,
        model: Option<&str>,
        mut req: RunRequest,
        cancel: Option<CancelToken>,
    ) -> CliRunSummary {
        let _session = if let Some(ctrl) = &self.access_controller {
            match ctrl.enter_session(&req.session_id).await {
                Ok(guard) => {
                    renderer.set_sandbox_status(ctrl.snapshot().sandbox_status);
                    Some(guard)
                }
                Err(msg) => {
                    renderer.render_error(&msg);
                    return CliRunSummary {
                        rejected_steers: Vec::new(),
                        unconsumed_steers: Vec::new(),
                        status: None,
                        exit_code: 1,
                        assistant_text: String::new(),
                        stats: TurnStats::default(),
                        error: Some(msg),
                    };
                }
            }
        } else {
            None
        };
        if req.model.is_none() {
            req.model = model
                .map(str::to_string)
                .or_else(|| self.config.model.clone());
        }
        if let Some(m) = req.model.as_deref() {
            renderer.ensure_model_label(m);
        }

        let effective_cancel = match cancel {
            Some(ext) => CancelToken::link_all([&self.lifecycle_cancel, &ext]),
            None => self.lifecycle_cancel.child(),
        };
        let steer_session_id = req.session_id.clone();
        let injected_guidance = if !req.resume && !req.input.is_empty() {
            if let Some(guidance) = self.root_project_guidance.as_deref() {
                if self
                    .delivered_guidance_sessions
                    .lock()
                    .insert(req.session_id.clone())
                {
                    req.input.insert(0, UserContent::text(guidance.to_string()));
                    true
                } else {
                    false
                }
            } else {
                false
            }
        } else {
            false
        };
        let mut stream = match self.engine.run_stream_with(
            req,
            CallOptions::new().with_cancel(effective_cancel.clone()),
        ) {
            Ok(stream) => stream,
            Err(err) => {
                if injected_guidance {
                    self.clear_guidance_delivered(&steer_session_id);
                }
                let msg = engine_error_message(&err);
                renderer.render_error(&msg);
                return CliRunSummary {
                    rejected_steers: Vec::new(),
                    unconsumed_steers: Vec::new(),
                    status: None,
                    exit_code: 1,
                    assistant_text: String::new(),
                    stats: TurnStats::default(),
                    error: Some(msg),
                };
            }
        };

        struct LiveSteerActiveGuard(Option<Arc<crate::editor::LiveSteerState>>);
        impl Drop for LiveSteerActiveGuard {
            fn drop(&mut self) {
                if let Some(live) = self.0.as_ref() {
                    live.set_active(false);
                }
            }
        }
        let live_steer_for_run = (renderer.mode() != ResolvedUiMode::Json && self.io.is_tty())
            .then(|| self.io.live_steer())
            .flatten();
        if let Some(live) = live_steer_for_run.as_ref() {
            live.set_active(true);
        }
        let _live_active_guard = LiveSteerActiveGuard(live_steer_for_run.clone());

        let mut turn_renderer = renderer.start_turn();
        turn_renderer.evidence.commit_expected = self.config.commit_expected;
        let (result, rejected_steers) =
            if renderer.mode() != ResolvedUiMode::Json && self.io.is_tty() {
                struct StopFlagGuard(Arc<AtomicBool>);
                impl Drop for StopFlagGuard {
                    fn drop(&mut self) {
                        self.0.store(true, Ordering::Release);
                    }
                }
                let watch_stop = Arc::new(AtomicBool::new(false));
                let _stop_guard = StopFlagGuard(Arc::clone(&watch_stop));
                let stop_after = Arc::clone(&watch_stop);
                let (steer_tx, mut steer_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
                let (feedback_tx, feedback_rx) =
                    tokio::sync::mpsc::unbounded_channel::<crate::render::LiveSteerFeedback>();
                let live_steer = live_steer_for_run.clone();
                let stream_fut = async {
                    let result = consume_engine_stream(
                        &mut stream,
                        &mut turn_renderer,
                        Some(&stop_after),
                        live_steer.as_ref(),
                        Some(feedback_rx),
                    )
                    .await;
                    stop_after.store(true, Ordering::Release);
                    result
                };
                let watch_fut = self.io.watch_live_control(
                    effective_cancel.clone(),
                    Arc::clone(&watch_stop),
                    steer_tx,
                );
                let steer_fut = async move {
                    let mut rejected = Vec::new();
                    while let Some(msg) = steer_rx.recv().await {
                        let fb = match self.steer_typed(&steer_session_id, &msg).await {
                            Ok(true) => crate::render::LiveSteerFeedback::Queued(msg),
                            Ok(false) | Err((Some(EngineErrorKind::SessionNotFound), _)) => {
                                rejected.push(msg);
                                crate::render::LiveSteerFeedback::NotActive
                            }
                            Err((_, err)) => crate::render::LiveSteerFeedback::Failed(err),
                        };
                        let _ = feedback_tx.send(fb);
                    }
                    rejected
                };
                let (result, _, rejected) = tokio::join!(stream_fut, watch_fut, steer_fut);
                (result, rejected)
            } else {
                (
                    consume_engine_stream(&mut stream, &mut turn_renderer, None, None, None).await,
                    Vec::new(),
                )
            };
        let (assistant_text, stats, last_error) = turn_renderer.finish();

        match result {
            Ok(res) => {
                let exit_code = match res.status {
                    RunStatus::Completed => {
                        u8::from(crate::render::incomplete_reason(&res).is_some())
                    }
                    RunStatus::Cancelled => 130,
                    RunStatus::Failed | RunStatus::BudgetExceeded => 1,
                };
                CliRunSummary {
                    rejected_steers,
                    unconsumed_steers: res.unconsumed_steers,
                    status: Some(res.status),
                    exit_code,
                    assistant_text,
                    stats,
                    error: last_error,
                }
            }
            Err(failure) => {
                let msg = engine_error_message(&failure.error);
                renderer.render_error(&msg);
                CliRunSummary {
                    rejected_steers,
                    unconsumed_steers: failure.unconsumed_steers,
                    status: None,
                    exit_code: 1,
                    assistant_text,
                    stats,
                    error: Some(msg),
                }
            }
        }
    }

    pub async fn run_once(
        &self,
        mut req: RunRequest,
        cancel: Option<CancelToken>,
    ) -> CliRunSummary {
        if req.provider_options.reasoning_effort.is_none()
            && !req.provider_options.disable_reasoning
        {
            elfin_ir::ReasoningSetting::apply_to(self.config.reasoning, &mut req.provider_options);
        }
        let renderer = self.build_renderer(true);
        self.run_with_renderer(&renderer, self.config.model.as_deref(), req, cancel)
            .await
    }

    pub(crate) async fn initial_session_id(&self) -> Result<String, String> {
        if !self.config.continue_latest {
            return Ok(self.config.session_id.clone());
        }
        let dir = self
            .engine
            .list_sessions_with(self.engine_call_opts())
            .await
            .map_err(|e| engine_error_message(&e))?;
        match dir.latest {
            Some(id) => Ok(id),
            None if dir.session_ids.is_empty() => Ok(self.config.session_id.clone()),
            None => Err("session store does not report recent activity; use --session-id".into()),
        }
    }
    pub async fn run_scripted(&self, prompts: &[String], resume: bool) -> CliRunSummary {
        self.run_scripted_with_cancel(prompts, resume, CancelToken::new())
            .await
    }

    pub(crate) async fn inspect_session_resume_state(
        &self,
        session_id: &str,
    ) -> Result<(SessionResumeState, Vec<Message>), String> {
        let snap = self
            .engine
            .get_session_with(
                SessionRequest {
                    session_id: session_id.to_owned(),
                },
                self.engine_call_opts(),
            )
            .await
            .map_err(|e| engine_error_message(&e))?;
        if let Some(guidance) = self.root_project_guidance.as_deref() {
            // Preserve immutable history. Deduplicate against the latest
            // guidance, so switching A -> B -> A delivers A again.
            let latest = snap.messages.iter().rev().find_map(|msg| match msg {
                Message::User { content, .. } => content.iter().find_map(|part| match part {
                    UserContent::Text { text } if crate::prompt::is_root_guidance(text) => {
                        Some(text.as_str())
                    }
                    _ => None,
                }),
                _ => None,
            });
            let already_present = latest == Some(guidance);
            if already_present {
                self.delivered_guidance_sessions
                    .lock()
                    .insert(session_id.to_owned());
            }
        }
        Ok((classify_session_resume_state(&snap.messages), snap.messages))
    }

    pub async fn run_scripted_with_cancel(
        &self,
        prompts: &[String],
        resume: bool,
        cancel: CancelToken,
    ) -> CliRunSummary {
        self.run_scripted_with_stdin_flag(prompts, resume, cancel, false)
            .await
    }

    /// Set `stdin_only` when the entire first prompt came from stdin.
    pub async fn run_scripted_with_stdin_flag(
        &self,
        prompts: &[String],
        resume: bool,
        cancel: CancelToken,
        stdin_only: bool,
    ) -> CliRunSummary {
        let renderer = self.build_renderer(true);
        let mut last = CliRunSummary {
            rejected_steers: Vec::new(),
            unconsumed_steers: Vec::new(),
            status: Some(RunStatus::Completed),
            exit_code: 0,
            assistant_text: String::new(),
            stats: TurnStats::default(),
            error: None,
        };

        let session_id = match self.initial_session_id().await {
            Ok(id) => id,
            Err(err) => {
                renderer.render_error(&err);
                last.exit_code = 1;
                last.status = None;
                last.error = Some(err);
                return last;
            }
        };
        if let Some(ctrl) = &self.access_controller {
            match ctrl.enter_session(&session_id).await {
                Ok(_guard) => renderer.set_sandbox_status(ctrl.snapshot().sandbox_status),
                Err(err) => {
                    renderer.render_error(&err);
                    last.exit_code = 1;
                    last.status = None;
                    last.error = Some(err);
                    return last;
                }
            }
        }
        renderer.render_headless_sandbox_warning();
        if resume {
            let resume_state = match self.inspect_session_resume_state(&session_id).await {
                Ok((st, _)) => st,
                Err(err) => {
                    renderer.render_error(&err);
                    last.exit_code = 1;
                    last.status = None;
                    last.error = Some(err);
                    return last;
                }
            };
            match resume_state {
                SessionResumeState::NeedsResume { .. } => {
                    if renderer.mode() == ResolvedUiMode::Cli {
                        renderer.render_info(&format!("resuming session `{}`", session_id));
                    }
                    let mut req = RunRequest::resume(&session_id);
                    elfin_ir::ReasoningSetting::apply_to(
                        self.config.reasoning,
                        &mut req.provider_options,
                    );
                    last = self
                        .run_with_renderer(
                            &renderer,
                            self.config.model.as_deref(),
                            req,
                            Some(cancel.clone()),
                        )
                        .await;
                    if last.exit_code != 0 {
                        return last;
                    }
                }
                SessionResumeState::Settled { message_count } => {
                    if renderer.mode() == ResolvedUiMode::Cli {
                        renderer.render_info(&format!(
                            "resumed settled session `{session_id}` ({message_count} messages)"
                        ));
                    }
                }
                SessionResumeState::Empty if prompts.is_empty() => {
                    let msg =
                        "BadRequest: cannot resume an empty session without input".to_string();
                    renderer.render_error(&msg);
                    last.exit_code = 1;
                    last.status = None;
                    last.error = Some(msg);
                    return last;
                }
                SessionResumeState::Empty => {}
            }
        }

        for (idx, prompt) in prompts.iter().enumerate() {
            if cancel.is_cancelled() {
                break;
            }
            if renderer.mode() != ResolvedUiMode::Json {
                if stdin_only && idx == 0 {
                    self.io
                        .write_out_sanitized(&format!("user> [stdin: {} bytes]\n", prompt.len()));
                } else if let Some((instruction, stdin)) = prompt.split_once("\n\n--- stdin ---\n")
                {
                    self.io.write_out_sanitized(&format!(
                        "user> {instruction}\n[stdin: {} bytes]\n",
                        stdin.len()
                    ));
                } else {
                    self.io.write_out_sanitized(&format!("user> {prompt}\n"));
                }
                self.io.flush();
            }
            let mut req = RunRequest::user_text(&session_id, prompt);
            elfin_ir::ReasoningSetting::apply_to(self.config.reasoning, &mut req.provider_options);
            last = self
                .run_with_renderer(
                    &renderer,
                    self.config.model.as_deref(),
                    req,
                    Some(cancel.clone()),
                )
                .await;
            if last.exit_code != 0 {
                return last;
            }
        }
        last
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use elfin_ir::{Api, AssistantMessage, ToolResultMessage, Usage};

    #[derive(Default)]
    struct Output(SyncMutex<String>);
    impl TerminalIo for Output {
        fn is_tty(&self) -> bool {
            false
        }
        fn write_out(&self, text: &str) {
            self.0.lock().push_str(text);
        }
        fn write_err(&self, _: &str) {}
        fn flush(&self) {}
        fn read_line(&self, _: CancelToken) -> BoxFuture<Result<Option<String>, String>> {
            unreachable!()
        }
    }

    #[tokio::test]
    async fn engine_stream_only_publishes_a_confirmed_terminal() {
        use corin::core::{ErrorPayload, TypedStreamSink};
        use elfin_ir::{AgentEvent, AgentEventEnvelope};
        let mut bad = Vec::new();
        for case in [
            "completed",
            "cancelled",
            "missing",
            "duplicate",
            "late event",
            "transport failure",
            "cancelled failure",
            "stalled",
        ] {
            let (sink, mut stream) = TypedStreamSink::new(4);
            let mut result: RunResult = serde_json::from_value(serde_json::json!({
                "session_id":"s", "run_id":"r", "status":"completed", "turns":2,
                "tool_calls":0, "usage":{"input":10}, "event_seq_end":1
            }))
            .unwrap();
            let event = if case.starts_with("cancelled") {
                result.status = RunStatus::Cancelled;
                result
                    .unconsumed_steers
                    .push(vec![UserContent::text("draft")]);
                AgentEvent::RunCancelled {
                    result,
                    partial: None,
                }
            } else {
                AgentEvent::RunCompleted { result }
            };
            let mut env = AgentEventEnvelope {
                v: 1,
                seq: 1,
                ts_ms: 1,
                session_id: "s".into(),
                run_id: "r".into(),
                event,
            };
            if case != "missing" {
                let _ = sink.send(env.clone()).await;
            }
            if matches!(case, "duplicate" | "late event") {
                env.seq += 1;
                if case == "late event" {
                    env.event = AgentEvent::TurnStarted { turn: 3 };
                }
                let _ = sink.send(env).await;
            }
            if case.ends_with("failure") {
                sink.fail_after_drain_payload(ErrorPayload::new("lost transport"));
            } else if case != "stalled" {
                sink.close();
            }
            let io = Arc::new(Output::default());
            let renderer = Renderer::new(io.clone(), ResolvedUiMode::Json, false, false, false);
            let mut turn = renderer.start_turn();
            let stop = AtomicBool::new(false);
            let res = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                consume_engine_stream(&mut stream, &mut turn, Some(&stop), None, None),
            )
            .await
            .unwrap();
            assert_eq!(stop.load(Ordering::Acquire), case != "missing");
            if case == "cancelled failure" {
                let failure = res.as_ref().unwrap_err();
                assert_eq!(
                    failure.unconsumed_steers,
                    vec![vec![UserContent::text("draft")]]
                );
                assert!(failure.error.to_string().contains("lost transport"));
            }
            let (_, stats, _) = turn.finish();
            let lines = io.0.lock().lines().count();
            if matches!(case, "completed" | "cancelled") {
                let result = res.unwrap();
                assert_eq!((lines, stats.input_tokens), (1, 10));
                if case == "cancelled" {
                    assert_eq!(
                        result.unconsumed_steers,
                        vec![vec![UserContent::text("draft")]]
                    );
                }
            } else if res.is_ok() || lines != 0 || stats.input_tokens != 0 {
                bad.push((case, res.is_ok(), lines, stats.input_tokens));
            }
        }
        assert!(
            bad.is_empty(),
            "(case, success, emitted lines, input tokens): {bad:?}"
        );
    }

    fn asst(stop_reason: StopReason, content: Vec<ContentBlock>) -> Message {
        Message::Assistant(AssistantMessage {
            content,
            api: Api::OpenAiCompletions,
            provider: "p".into(),
            model: "m".into(),
            usage: Usage::default(),
            stop_reason,
            error_message: None,
            response_id: None,
            timestamp: 1,
        })
    }

    #[test]
    fn classify_session_resume_state_distinguishes_empty_settled_and_incomplete() {
        assert_eq!(
            classify_session_resume_state(&[]),
            SessionResumeState::Empty
        );

        let settled = vec![
            Message::user_text("hi"),
            asst(
                StopReason::Stop,
                vec![ContentBlock::Text {
                    text: "hello".into(),
                    phase: None,
                    item_id: None,
                    is_refusal: false,
                }],
            ),
        ];
        assert_eq!(
            classify_session_resume_state(&settled),
            SessionResumeState::Settled { message_count: 2 }
        );

        let truncated = vec![
            Message::user_text("hi"),
            asst(
                StopReason::Length,
                vec![ContentBlock::Text {
                    text: "partial".into(),
                    phase: None,
                    item_id: None,
                    is_refusal: false,
                }],
            ),
        ];
        assert_eq!(
            classify_session_resume_state(&truncated),
            SessionResumeState::NeedsResume { message_count: 2 }
        );

        let pending_tool = vec![
            Message::user_text("hi"),
            asst(
                StopReason::Stop,
                vec![ContentBlock::ToolCall {
                    id: "c1".into(),
                    name: "read_file".into(),
                    arguments: serde_json::json!({"path": "a.rs"}),
                    raw_arguments: String::new(),
                    parse_error: None,
                    incomplete: false,
                }],
            ),
        ];
        assert_eq!(
            classify_session_resume_state(&pending_tool),
            SessionResumeState::NeedsResume { message_count: 2 }
        );

        let trailing_tool_result = vec![
            Message::user_text("hi"),
            Message::ToolResult(ToolResultMessage {
                check: None,
                error_kind: None,
                tool_call_id: "c1".into(),
                tool_name: "read_file".into(),
                content: vec![UserContent::text("ok")],
                context_blocks: Vec::new(),
                skill: None,
                file_reads: Vec::new(),
                is_error: false,
                timestamp: 2,
            }),
        ];
        assert_eq!(
            classify_session_resume_state(&trailing_tool_result),
            SessionResumeState::NeedsResume { message_count: 2 }
        );

        let aborted = vec![
            Message::user_text("hi"),
            Message::synthetic_user_text("<turn_aborted reason=\"cancelled\"/>", 3),
        ];
        assert_eq!(
            classify_session_resume_state(&aborted),
            SessionResumeState::NeedsResume { message_count: 2 }
        );
    }
}
