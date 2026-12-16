//! Retire resources before reusing a logical ID. The caller holds the maintenance
//! guard throughout. Cleanup is idempotent and attempted on every mounted owner.
use crate::error::{preserve_remote_error, EngineError, EngineResult};
use crate::session::StoreCallCtx;
use corin::core::{CallOptions, Ctx, Level};
use elfin_contracts::approval::ApprovalRuleStorage;
use elfin_contracts::{PermissionContractClient, ToolsContractClient};
use elfin_ir::{
    ClearSessionRulesRequest, APPROVAL_SERVICE_KEY, PERMISSION_SERVICE_KEY, TOOLS_SERVICE_KEY,
};
use std::time::Duration;

async fn settle<T>(
    owner: &str,
    store: &StoreCallCtx,
    call: impl std::future::Future<Output = corin::core::Result<T>>,
) -> EngineResult<()> {
    let timeout = store.timeout.unwrap_or(Duration::from_secs(5));
    match tokio::time::timeout(timeout, call).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(_)) if store.cancel.is_cancelled() => Err(EngineError::cancelled(format!(
            "cancelled cleaning {owner} session state"
        ))),
        Ok(Err(err)) => Err(preserve_remote_error(
            EngineError::protocol(format!("failed to clean {owner} session state: {err}")),
            &corin::core::to_error_payload(err.as_ref()),
        )),
        Err(_) => Err(EngineError::protocol(format!(
            "timed out cleaning {owner} session state"
        ))),
    }
}

pub(crate) async fn release_session_resources(
    ctx: &Ctx,
    id: &str,
    store: &StoreCallCtx,
) -> EngineResult<()> {
    let supports = |key: &str, method: &str| {
        ctx.get(key)
            .and_then(|d| d.adapter())
            .is_some_and(|iface| iface.has_method(method))
    };
    let options = || CallOptions::new().with_cancel(store.cancel.clone());
    let mut first = Ok(());
    let mut record = |result: EngineResult<()>| {
        if let Err(err) = result {
            ctx.log(
                Level::Warn,
                &format!("session cleanup failed for {id}: {err}"),
            );
            if first.is_ok() {
                first = Err(err);
            }
        }
    };
    let permission_owns_rules = supports(PERMISSION_SERVICE_KEY, "clear_session_rules");
    if permission_owns_rules {
        let client = PermissionContractClient::new(ctx).with_options(options());
        record(
            settle(
                PERMISSION_SERVICE_KEY,
                store,
                client.clear_session_rules(ClearSessionRulesRequest {
                    session_id: id.into(),
                }),
            )
            .await,
        );
    }
    let storage = ctx
        .get(ApprovalRuleStorage::KEY)
        .and_then(|value| value.downcast::<ApprovalRuleStorage>());
    let clear_approval = match storage.as_deref() {
        Some(ApprovalRuleStorage::Stateless) => false,
        Some(ApprovalRuleStorage::Session) => true,
        // Preserve v1 compatibility for third-party plugins without metadata.
        None => !permission_owns_rules && supports(APPROVAL_SERVICE_KEY, "clear_session_rules"),
    };
    if clear_approval {
        let client = crate::policy::ApprovalContractClient::new(ctx).with_options(options());
        record(
            settle(
                APPROVAL_SERVICE_KEY,
                store,
                client.clear_session_rules(id.into()),
            )
            .await,
        );
    }
    if supports(TOOLS_SERVICE_KEY, "release_session") {
        let client = ToolsContractClient::new(ctx).with_options(options());
        record(settle(TOOLS_SERVICE_KEY, store, client.release_session(id.into())).await);
    }
    first
}
