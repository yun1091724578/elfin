//! Dedicated opt-in Eval host. Never attach a Driver to a running chat stack.
//! The private App has one persistent backend, no ordinary frontend and no
//! model-accessible filesystem, Shell, process, hook or MCP channels.
mod binding;
mod checker;
mod repair;
#[cfg(all(test, feature = "driver-experiment"))]
mod tests;
use crate::{build_default_method_allow_list, close_on_error, HostStackError};
pub use binding::{Binding, Handoff};
pub use checker::{SCOPE, TARGET};
use corin::core::{
    run_blocking_io, App, ArgsAccess, ArgsView, BoxFuture, CallInterceptor, CallInvocation,
    CancelToken, Config, Ctx, ErrorPayload, Inject, InterceptDecision, InterceptFilter,
    InterceptPhase, Plugin, SyncInterceptResult,
};
use elfin_driver::{
    api::*,
    domain::{Caps, Check, Definition, Key},
    DriverPlugin,
};
use elfin_engine::EnginePlugin;
use elfin_ir::goal::{ControlledRun, ENGINE_CONTROL_KEY};
use elfin_provider::ProviderPlugin;
use elfin_session::{JsonlSessionStore, SessionPlugin};
use serde::Deserialize;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, OnceLock,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Eval,
    Maintenance,
    #[cfg(feature = "driver-experiment")]
    Cli,
    #[cfg(feature = "driver-experiment")]
    Engine,
    #[cfg(feature = "driver-experiment")]
    Single,
}
impl Mode {
    fn caller(self) -> &'static str {
        match self {
            Self::Maintenance => OPERATOR,
            #[cfg(feature = "driver-experiment")]
            Self::Cli => "elfin-cli",
            _ => "elfin-eval",
        }
    }
    fn ordinary(self) -> bool {
        #[cfg(feature = "driver-experiment")]
        if self == Self::Engine {
            return true;
        }
        false
    }
}

pub struct IsolatedDriver {
    #[cfg(feature = "driver-experiment")]
    front: Ctx,
    owner: Owner,
    app: App,
    client: DriverContractClient,
    registration: corin::core::Disposable,
}
// Revoke before dropping App even if the embedder abandons close().
// An outstanding stream or a retained generated client cannot renew authority.
struct Owner(Arc<Gate>);
impl Drop for Owner {
    fn drop(&mut self) {
        self.0.revoke();
    }
}

struct Front(Arc<OnceLock<Ctx>>, Mode);
impl Plugin for Front {
    fn name(&self) -> &str {
        self.1.caller()
    }
    fn inject(&self) -> Inject {
        if self.1.ordinary() {
            Inject::of(&[elfin_ir::ENGINE_SERVICE_KEY])
        } else if self.1.caller() == "elfin-cli" {
            Inject::of(&[])
        } else {
            Inject::of(&[DRIVER_SERVICE_KEY])
        }
    }
    fn optional_inject(&self) -> Vec<String> {
        if self.1.caller() == "elfin-cli" {
            vec![DRIVER_SERVICE_KEY.into()]
        } else {
            vec![]
        }
    }
    fn apply(&self, ctx: Ctx, _: Config) -> BoxFuture<corin::core::Result<()>> {
        let _ = self.0.set(ctx);
        Box::pin(async { Ok(()) })
    }
}

struct Gate {
    mode: Mode,
    writable: bool,
    binding: Binding,
    engine: Arc<EnginePlugin>,
    checker: Arc<checker::Fixed>,
    occupied: Arc<AtomicBool>,
    revoked: CancelToken,
}
struct Hold(Arc<AtomicBool>);
impl Drop for Hold {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
impl Gate {
    fn valid(&self) -> bool {
        !self.revoked.is_cancelled() && self.checker.intact()
    }
    fn revoke(&self) {
        self.revoked.cancel();
        if let Some(service) = self.engine.service() {
            service.cancel_all();
        }
    }
    fn bound(&self, key: &Key) -> bool {
        key.session_id == self.binding.session_id && key.instance == self.binding.instance
    }
}
impl DriverHost for Gate {
    fn permits(&self, caller: &str, method: &str) -> bool {
        if self.mode == Mode::Maintenance {
            return caller == OPERATOR
                && matches!(method, "get" | "reconcile" | "abandon")
                && !self.revoked.is_cancelled();
        }
        !self.mode.ordinary()
            && caller == self.mode.caller()
            && (matches!(method, "get" | "control")
                || (matches!(method, "create" | "drive_stream") && self.valid()))
    }
    fn limits(&self, id: &str, definition: &Definition) -> Option<Caps> {
        (id == self.binding.session_id && definition == &self.binding.definition && self.valid())
            .then_some(self.binding.caps)
    }
    fn enter(&self, key: &Key) -> Option<DrivePermit> {
        if !self.bound(key) || !self.valid() || !self.quiescent(&key.session_id) {
            return None;
        }
        self.occupied
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()?;
        Some(DrivePermit::new(
            self.revoked.clone(),
            Hold(self.occupied.clone()),
        ))
    }
    fn quiescent(&self, id: &str) -> bool {
        id == self.binding.session_id
            && self
                .engine
                .service()
                .is_some_and(|s| s.controlled_host_idle())
            && self.checker.idle()
    }
    fn check(&self, request: CheckRequest, cancel: CancelToken) -> BoxFuture<Check> {
        if !self.bound(&request.key)
            || !self.occupied.load(Ordering::Acquire)
            || self
                .limits(&request.key.session_id, &request.definition)
                .is_none()
            || !self.quiescent(&request.key.session_id)
        {
            return Box::pin(async { Check::Stale });
        }
        let result = self
            .checker
            .clone()
            .run(request, CancelToken::link_all([&cancel, &self.revoked]));
        #[cfg(feature = "driver-experiment")]
        if self.mode == Mode::Single {
            return Box::pin(async move {
                let mut check = result.await;
                if let Check::Incomplete { has_next, .. } = &mut check {
                    *has_next = false;
                }
                check
            });
        }
        result
    }
}

// The execution gate remains installed while permissions are being revoked.
// Maintenance reads and conditional cancellation must still be able to drain.
impl CallInterceptor for Gate {
    fn name(&self) -> &str {
        "isolated-driver"
    }
    fn filter(&self) -> InterceptFilter {
        InterceptFilter::Services(&[
            elfin_ir::ENGINE_SERVICE_KEY,
            elfin_ir::TOOLS_SERVICE_KEY,
            ENGINE_CONTROL_KEY,
            elfin_ir::PROVIDER_SERVICE_KEY,
            DRIVER_SERVICE_KEY,
            elfin_ir::goal::SERVICE_KEY,
        ])
    }

    fn args_access(&self) -> ArgsAccess {
        ArgsAccess::ReadOnly
    }

    fn phase(&self) -> InterceptPhase {
        InterceptPhase::Verify
    }

    fn before_call_sync(
        &self,
        call: &CallInvocation,
        args: &ArgsView<'_>,
        cancel: &CancelToken,
    ) -> SyncInterceptResult {
        // Keep provider and tool requests native, even when denying a call.
        let cfg = match (call.service.as_ref(), call.method.as_ref()) {
            (elfin_ir::ENGINE_SERVICE_KEY, "run")
            | (ENGINE_CONTROL_KEY, "run_stream")
            | (DRIVER_SERVICE_KEY, _)
            | (elfin_ir::goal::SERVICE_KEY, "goal_cas") => {
                args.as_config().unwrap_or(&Config::Null)
            }
            _ => &Config::Null,
        };
        self.intercept(call, cfg, cancel)
    }

    fn before_call(
        &self,
        call: CallInvocation,
        args: Config,
        cancel: CancelToken,
    ) -> BoxFuture<Result<InterceptDecision, ErrorPayload>> {
        match self.intercept(&call, &args, &cancel) {
            SyncInterceptResult::Decision(result) => Box::pin(std::future::ready(result)),
            SyncInterceptResult::DeferAsync(check) => check,
            SyncInterceptResult::FallbackLegacy => unreachable!("gate always decides or defers"),
        }
    }
}

fn drive_closed_error() -> ErrorPayload {
    ErrorPayload::new("outside isolated drive binding")
        .with_code("host.drive_closed")
        .with_category("permission")
        .with_certainty("not_executed")
        .with_retry("never")
}

impl Gate {
    fn intercept(
        &self,
        call: &CallInvocation,
        args: &Config,
        cancel: &CancelToken,
    ) -> SyncInterceptResult {
        let inspect = match (call.service.as_ref(), call.method.as_ref()) {
            (elfin_ir::ENGINE_SERVICE_KEY, "run")
            | (ENGINE_CONTROL_KEY, "run_stream")
            | (elfin_ir::PROVIDER_SERVICE_KEY, _) => true,
            (elfin_ir::goal::SERVICE_KEY, "goal_cas") => {
                matches!(args["change"].as_str(), Some("Begin" | "Start"))
                    || args["change"].get("Settle").is_some()
            }
            _ => false,
        };
        let allow = match (call.service.as_ref(), call.method.as_ref()) {
            (elfin_ir::ENGINE_SERVICE_KEY, method) => {
                self.mode.ordinary()
                    && self.valid()
                    && self.occupied.load(Ordering::Acquire)
                    && method == "run"
                    && call.caller.plugin == "elfin-eval"
                    && args["session_id"] == self.binding.session_id
            }
            (elfin_ir::TOOLS_SERVICE_KEY, method) => {
                self.writable
                    && self.valid()
                    && call.caller.plugin == "elfin-engine"
                    && (method == "list" || self.occupied.load(Ordering::Acquire))
            }
            (ENGINE_CONTROL_KEY, "run_stream") => {
                !self.mode.ordinary()
                    && self.valid()
                    && self.occupied.load(Ordering::Acquire)
                    // Validate the full wire schema, including unknown fields.
                    && ControlledRun::deserialize(args).is_ok_and(|r| {
                        r.owner.session_id == self.binding.session_id
                            && r.owner.instance == self.binding.instance
                    })
            }
            (elfin_ir::PROVIDER_SERVICE_KEY, _) => {
                self.valid() && self.occupied.load(Ordering::Acquire)
            }
            (DRIVER_SERVICE_KEY, "get") => args["session_id"] == self.binding.session_id,
            (DRIVER_SERVICE_KEY, "create") => {
                args["session_id"] == self.binding.session_id
                    && args["instance"] == self.binding.instance
            }
            (DRIVER_SERVICE_KEY, _) => {
                args["key"]["session_id"] == self.binding.session_id
                    && args["key"]["instance"] == self.binding.instance
            }
            _ => true,
        };
        if !allow {
            return SyncInterceptResult::Decision(Ok(
                InterceptDecision::Deny(drive_closed_error()),
            ));
        }
        if !inspect {
            return SyncInterceptResult::Decision(Ok(InterceptDecision::Allow));
        }
        let checker = self.checker.clone();
        let revoked = self.revoked.clone();
        let cancel = cancel.clone();
        SyncInterceptResult::DeferAsync(Box::pin(async move {
            Ok(
                if checker.current(cancel).await && !revoked.is_cancelled() {
                    InterceptDecision::Allow
                } else {
                    InterceptDecision::Deny(drive_closed_error())
                },
            )
        }))
    }
}

impl IsolatedDriver {
    pub async fn open(
        binding: Binding,
        provider: ProviderPlugin,
        provider_config: Config,
    ) -> Result<Self, HostStackError> {
        Self::mount(binding, provider, provider_config, Mode::Eval, None).await
    }
    /// Separate trusted host entry. Never return this client to Eval or model code.
    pub async fn open_maintenance(
        binding: Binding,
        provider: ProviderPlugin,
        provider_config: Config,
    ) -> Result<Self, HostStackError> {
        Self::mount(binding, provider, provider_config, Mode::Maintenance, None).await
    }
    /// Provision only a fresh private fixture. Not compiled into default builds.
    #[cfg(feature = "driver-probes")]
    pub async fn open_repair_probe(
        binding: Binding,
        provider: ProviderPlugin,
        provider_config: Config,
        radix: u32,
        width: usize,
    ) -> Result<Self, HostStackError> {
        Self::mount(
            binding,
            provider,
            provider_config,
            Mode::Eval,
            Some((radix, width)),
        )
        .await
    }
    pub(crate) async fn mount(
        binding: Binding,
        provider: ProviderPlugin,
        provider_config: Config,
        mode: Mode,
        seed: Option<(u32, usize)>,
    ) -> Result<Self, HostStackError> {
        use HostStackError::{Config as Invalid, Runtime};
        let writable = seed.is_some();
        let (binding, checker) = run_blocking_io(CancelToken::new(), move |_| {
            if binding.session.salvage_truncated_tail
                || !binding.session.fsync
                || binding.session.create_dir_if_missing
            {
                return Err(Invalid(
                    "strict, pre-existing JSONL storage required".into(),
                ));
            }
            let store =
                JsonlSessionStore::open(&binding.session).map_err(|e| Invalid(e.to_string()))?;
            let view = store
                .control()
                .goal_load(&binding.session_id, &CancelToken::new())
                .map_err(|e| Invalid(e.to_string()))?;
            if view.instance != binding.instance {
                return Err(Invalid("session instance changed".into()));
            }
            let prepared = if let Some((radix, width)) = seed {
                if !cfg!(windows)
                    || !(2..=36).contains(&radix)
                    || width > 32
                    || !binding.workspace.is_absolute()
                {
                    return Err(Invalid("unsupported repair fixture".into()));
                }
                let path = &binding.workspace;
                let parent = path
                    .parent()
                    .ok_or_else(|| Invalid("missing parent".into()))?
                    .canonicalize()?;
                let build = binding.build_root.canonicalize()?;
                let session = store.data_dir().canonicalize()?;
                if parent.starts_with(&session)
                    || parent.starts_with(&build)
                    || session.starts_with(&build)
                    || build.starts_with(&session)
                    || binding.definition.checker != TARGET
                    || binding.definition.scope != SCOPE
                {
                    return Err(Invalid("invalid fixture binding".into()));
                }
                let lease = elfin_tools::WorkspaceLease::create_private(path)?;
                std::fs::create_dir(path.join("src"))?;
                elfin_fs::create_exclusive_file_atomic(
                    &path.join(SCOPE),
                    format!("pub const RADIX: u32 = {radix};\npub const WIDTH: usize = {width};\n")
                        .as_bytes(),
                    true,
                )?;
                Some(lease)
            } else {
                None
            };
            let checker = checker::Fixed::bind(&binding, store, prepared)?;
            Ok((binding, Arc::new(checker)))
        })
        .await
        .map_err(|e| Runtime(e.to_string()))??;
        let revoked = CancelToken::new();
        let mut engine = EnginePlugin::new();
        let repair = Arc::new(repair::FixtureTool::new(
            checker.clone(),
            binding.session_id.clone(),
            revoked.clone(),
        ));
        if writable {
            engine = engine.with_tool_policy(Arc::new(
                elfin_engine::GovernedToolPolicy::new().with_approval_provider(repair.clone()),
            ));
        }
        let gate = Arc::new(Gate {
            mode,
            writable,
            binding,
            engine: Arc::new(engine),
            checker,
            occupied: Arc::new(AtomicBool::new(false)),
            revoked,
        });
        let app = App::new();
        let caller = mode.caller();
        let methods: &[&str] = if mode == Mode::Maintenance {
            &["get", "reconcile", "abandon"]
        } else {
            &["get", "create", "drive_stream", "control"]
        };
        corin::core::set_method_allow_list_for(
            &app,
            Some(build_default_method_allow_list().allow_plugin_methods(
                caller,
                DRIVER_SERVICE_KEY,
                methods.iter().copied(),
            )),
        );
        let registration = app.add_call_interceptor(gate.clone());
        let result: Result<_, HostStackError> = async {
            let session =
                serde_json::to_value(&gate.binding.session).map_err(|e| Invalid(e.to_string()))?;
            app.plugin(Arc::new(SessionPlugin::new()), session)
                .await
                .map_err(|e| Runtime(e.to_string()))?;
            app.plugin(Arc::new(provider), provider_config)
                .await
                .map_err(|e| Runtime(e.to_string()))?;
            if writable {
                app.plugin(repair, Config::Null)
                    .await
                    .map_err(|e| Runtime(e.to_string()))?;
            }
            app.plugin(
                gate.engine.clone(),
                serde_json::json!({"require_session_service":true}),
            )
            .await
            .map_err(|e| Runtime(e.to_string()))?;
            if !gate.quiescent(&gate.binding.session_id) {
                return Err(Invalid("host not idle".into()));
            }
            app.plugin(Arc::new(DriverPlugin::new(gate.clone())), Config::Null)
                .await
                .map_err(|e| Runtime(e.to_string()))?;
            let front = Arc::new(OnceLock::new());
            app.plugin(Arc::new(Front(front.clone(), mode)), Config::Null)
                .await
                .map_err(|e| Runtime(e.to_string()))?;
            front
                .get()
                .cloned()
                .ok_or_else(|| Runtime("missing frontend caller".into()))
        }
        .await;
        let (app, front) = close_on_error(app, result).await?;
        let client = DriverContractClient::new(&front);
        Ok(Self {
            app,
            #[cfg(feature = "driver-experiment")]
            front,
            owner: Owner(gate),
            client,
            registration,
        })
    }
    #[cfg(feature = "driver-experiment")]
    pub(crate) async fn baseline(
        &self,
        req: elfin_ir::RunRequest,
    ) -> Result<elfin_ir::RunResult, String> {
        let g = &self.owner.0;
        if !g.mode.ordinary()
            || !g.valid()
            || !g.quiescent(&req.session_id)
            || g.occupied
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return Err("ordinary run denied".into());
        }
        let _hold = Hold(g.occupied.clone());
        elfin_contracts::EngineContractClient::new(&self.front)
            .run(req)
            .await
            .map_err(|e| e.to_string())
    }
    #[cfg(feature = "driver-experiment")]
    pub(crate) fn confirmed_writes(&self) -> u64 {
        self.owner.0.checker.writes.load(Ordering::Relaxed)
    }
    pub fn client(&self) -> &DriverContractClient {
        &self.client
    }
    /// One-way. A different workspace or policy requires a new binding.
    pub fn revoke(&self) {
        self.owner.0.revoke();
    }
    pub fn drained(&self) -> bool {
        let gate = &self.owner.0;
        !gate.occupied.load(Ordering::Acquire) && gate.quiescent(&gate.binding.session_id)
    }
    pub async fn close(self) -> Handoff {
        self.revoke();
        let drained = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !self.drained() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .is_ok();
        self.app.close().await;
        self.registration.run().await;
        if !drained {
            return Handoff::Quarantined;
        }
        let gate = self.owner.0.clone();
        run_blocking_io(CancelToken::new(), move |_| {
            gate.checker
                .handoff(&gate.binding.session_id, gate.binding.instance)
        })
        .await
        .unwrap_or(Handoff::Quarantined)
    }
}
