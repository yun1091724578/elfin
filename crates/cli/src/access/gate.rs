//! Host interceptor for the lifetime of a managed access transition.
use corin::core::{
    sync::Mutex, ArgsAccess, ArgsView, BoxFuture, CallInterceptor, CallInvocation, CancelToken,
    Config, ErrorPayload, InterceptDecision, InterceptFilter, InterceptPhase, Outcome,
    SyncInterceptResult,
};
use elfin_ir::{
    goal::ENGINE_CONTROL_KEY, ENGINE_SERVICE_KEY, PERMISSION_SERVICE_KEY, TOOLS_SERVICE_KEY,
};

#[derive(Default)]
pub(crate) struct AccessGate(Mutex<State>);

#[derive(Default)]
struct State {
    switching: bool,
    failure: Option<String>,
    failure_reported: bool,
    active_calls: std::collections::BTreeSet<u64>,
}

impl State {
    fn check(&self) -> Result<(), String> {
        if let Some(err) = &self.failure {
            return Err(err.clone());
        }
        if self.switching {
            return Err("access change in progress".into());
        }
        Ok(())
    }
}

impl AccessGate {
    pub(super) fn begin(&self) -> Result<(), String> {
        let mut state = self.0.lock();
        state.check()?;
        if !state.active_calls.is_empty() {
            return Err(
                "finish active tool calls or permission reads before changing access".into(),
            );
        }
        state.switching = true;
        Ok(())
    }

    pub(super) fn finish(&self) {
        self.0.lock().switching = false;
    }

    pub(super) fn freeze(&self, reason: String) {
        let mut state = self.0.lock();
        state.failure = Some(reason);
        state.switching = false;
    }

    pub(super) fn check(&self) -> Result<(), String> {
        self.0.lock().check()
    }

    /// The approval prompt, command handler and REPL may observe the same
    /// permanent failure. Claim its terminal diagnostic without clearing the
    /// failure returned to callers. Commands can prepend their own context.
    pub(crate) fn should_report(&self, message: &str) -> bool {
        let mut state = self.0.lock();
        if state
            .failure
            .as_deref()
            .is_some_and(|reason| message.ends_with(reason))
        {
            return !std::mem::replace(&mut state.failure_reported, true);
        }
        true
    }

    pub(crate) fn is_frozen(&self) -> bool {
        self.0.lock().failure.is_some()
    }

    fn decision(&self, call: &CallInvocation) -> InterceptDecision {
        match self.admit(call) {
            Ok(()) => InterceptDecision::Allow,
            Err(reason) => InterceptDecision::Deny(
                ErrorPayload::new(reason)
                    .with_code("access.unavailable")
                    .with_category("permission")
                    .with_certainty("not_executed")
                    .with_retry("never"),
            ),
        }
    }

    fn admit(&self, call: &CallInvocation) -> Result<(), String> {
        let mut state = self.0.lock();
        match (call.service.as_ref(), call.method.as_ref()) {
            // Only the host controller may read back or change the staged mode.
            // Caller identity comes from Corin. Metadata alone cannot authorize a write.
            (PERMISSION_SERVICE_KEY, "get_mode" | "set_mode")
                if state.switching
                    && call.caller.is_root
                    && call
                        .caller_meta
                        .as_ref()
                        .and_then(|m| m.get("access_transition"))
                        .and_then(|v| v.as_bool())
                        == Some(true) => {}
            (PERMISSION_SERVICE_KEY, "get_mode")
            | (TOOLS_SERVICE_KEY, "list" | "execute" | "execute_stream") => {
                state.check()?;
                state.active_calls.insert(call.call_id);
            }
            (ENGINE_CONTROL_KEY, "run_stream")
            | ("driver@1", "drive_stream" | "create" | "reconcile" | "abandon")
            | (ENGINE_SERVICE_KEY, "run" | "run_stream")
            | (PERMISSION_SERVICE_KEY, "evaluate") => state.check()?,
            (PERMISSION_SERVICE_KEY, "set_mode" | "cycle_mode") => {
                return Err("change permission mode through the access controller".into());
            }
            _ => {}
        }
        Ok(())
    }
}

impl CallInterceptor for AccessGate {
    fn name(&self) -> &str {
        "elfin-access-transition"
    }

    fn filter(&self) -> InterceptFilter {
        InterceptFilter::Services(&[
            PERMISSION_SERVICE_KEY,
            TOOLS_SERVICE_KEY,
            ENGINE_SERVICE_KEY,
            ENGINE_CONTROL_KEY,
            "driver@1",
        ])
    }

    fn args_access(&self) -> ArgsAccess {
        ArgsAccess::None
    }

    fn phase(&self) -> InterceptPhase {
        InterceptPhase::Verify
    }

    fn before_call_sync(
        &self,
        call: &CallInvocation,
        _args: &ArgsView<'_>,
        _cancel: &CancelToken,
    ) -> SyncInterceptResult {
        SyncInterceptResult::Decision(Ok(self.decision(call)))
    }

    fn before_call(
        &self,
        call: CallInvocation,
        _: Config,
        _: CancelToken,
    ) -> BoxFuture<Result<InterceptDecision, ErrorPayload>> {
        Box::pin(std::future::ready(Ok(self.decision(&call))))
    }

    fn after_call(&self, call: &CallInvocation, _: &Outcome, _: std::time::Duration) {
        if call.service.as_ref() == TOOLS_SERVICE_KEY
            || (call.service.as_ref() == PERMISSION_SERVICE_KEY
                && call.method.as_ref() == "get_mode")
        {
            self.0.lock().active_calls.remove(&call.call_id);
        }
    }
}
