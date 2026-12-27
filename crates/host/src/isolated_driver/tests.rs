use super::*;
use corin::core::{to_error_payload, CallOptions, CallPayload, NativeArgs};
use elfin_contracts::ProviderContractClient;
use elfin_ir::{SessionLoadRequest, PROVIDER_SERVICE_KEY, TOOLS_SERVICE_KEY};
use std::any::{Any, TypeId};

// Any JSON access by the interceptor turns the expected gate denial into a
// serialization failure, even if the interceptor ignores the returned value.
struct NoJson;
impl NativeArgs for NoJson {
    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any + Send> {
        self
    }
    fn type_id(&self) -> TypeId {
        TypeId::of::<Self>()
    }
    fn to_json(&self) -> corin::core::Result<Config> {
        Err("unexpected materialization of native arguments".into())
    }
}

#[tokio::test]
async fn isolated_gate_scopes_verification_preserves_lazy_args_and_revokes_access() {
    let (binding, _root) = run_blocking_io(CancelToken::new(), |_| {
        let (binding, root) = crate::driver_eval::setup().unwrap();
        std::fs::create_dir_all(binding.workspace.join("src")).unwrap();
        std::fs::write(
            binding.workspace.join(SCOPE),
            "pub const RADIX: u32 = 10;\npub const WIDTH: usize = 2;\n",
        )
        .unwrap();
        (binding, root)
    })
    .await
    .unwrap();
    let session_id = binding.session_id.clone();
    let instance = binding.instance;
    let host = IsolatedDriver::open(binding, ProviderPlugin::new(), serde_json::json!({}))
        .await
        .unwrap();
    let gate = &host.owner.0;
    assert_eq!(
        gate.filter(),
        InterceptFilter::Services(&[
            "engine@1",
            "tools@1",
            "engine_control@1",
            "provider@1",
            "driver@1",
            "session_control@1",
        ])
    );
    assert_eq!(gate.args_access(), ArgsAccess::ReadOnly);
    assert_eq!(gate.phase(), InterceptPhase::Verify);
    host.client()
        .get(SessionLoadRequest {
            session_id: session_id.clone(),
        })
        .await
        .unwrap();
    let err = host
        .client()
        .get(SessionLoadRequest {
            session_id: "other".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(to_error_payload(err.as_ref()).code, "host.drive_closed");

    let tools = repair::FixtureTool::new(
        gate.checker.clone(),
        session_id.clone(),
        gate.revoked.clone(),
    );
    host.app
        .plugin(Arc::new(tools), Config::Null)
        .await
        .unwrap();
    for (service, method) in [
        (PROVIDER_SERVICE_KEY, "complete"),
        (TOOLS_SERVICE_KEY, "execute"),
    ] {
        let err = host
            .app
            .root
            .call_iface_native_with(
                service,
                1,
                method,
                CallPayload::native(Box::new(NoJson)),
                TypeId::of::<()>(),
                CallOptions::new(),
            )
            .await
            .err()
            .unwrap();
        assert_eq!(to_error_payload(err.as_ref()).code, "host.drive_closed");
    }

    gate.occupied.store(true, Ordering::Release);
    let provider = ProviderContractClient::new(&host.app.root);
    provider.list_models().await.unwrap();
    let err = provider
        .list_models_with(CallOptions::new().with_cancel(CancelToken::already_cancelled()))
        .await
        .unwrap_err();
    assert_eq!(to_error_payload(err.as_ref()).code, "host_cancel");
    // Matching owner alone is insufficient: a missing request must be denied by the gate.
    let malformed = serde_json::json!({
        "owner":{"session_id":session_id,"instance":instance,"attempt":1,"goal_id":"g"},
        "version":1
    });
    let err = host
        .app
        .root
        .call_iface_stream(ENGINE_CONTROL_KEY, 1, "run_stream", malformed)
        .err()
        .unwrap();
    assert_eq!(to_error_payload(err.as_ref()).code, "host.drive_closed");
    host.revoke();
    let err = provider.list_models().await.unwrap_err();
    assert_eq!(to_error_payload(err.as_ref()).code, "host.drive_closed");
    gate.occupied.store(false, Ordering::Release);
    assert_eq!(host.close().await, Handoff::Released);
}
