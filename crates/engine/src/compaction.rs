use crate::config::EnginePluginConfig;
use crate::session::SessionCoordinator;
use corin::core::{CancelToken, Ctx};
use elfin_ir::{Message, SessionRecord};
pub(super) struct ResolvedCompactionModel {
    pub alias: Option<String>,
    pub model_key: Option<String>,
    pub context_window: Option<u32>,
    pub max_output_tokens: Option<u32>,
    pub reasoning: bool,
}
pub(super) async fn resolve_compaction_model(
    ctx: &Ctx,
    coordinator: &SessionCoordinator,
    session_id: &str,
    record: &SessionRecord,
    cfg: &EnginePluginConfig,
    cancel: &CancelToken,
) -> ResolvedCompactionModel {
    let models = if ctx.get(elfin_ir::PROVIDER_SERVICE_KEY).is_some() {
        let client = elfin_contracts::ProviderContractClient::new(ctx)
            .with_options(corin::core::CallOptions::new().with_cancel(cancel.clone()));
        client.list_models().await.unwrap_or_default()
    } else {
        Vec::new()
    };
    let recorded_alias = coordinator.last_session_model(session_id);
    let last_assistant_model = record.messages.iter().rev().find_map(|m| match m {
        Message::Assistant(asst) if !asst.model.trim().is_empty() => {
            Some((asst.provider.as_str(), asst.model.as_str()))
        }
        _ => None,
    });

    let matched = if let Some(ref alias) = recorded_alias {
        models
            .iter()
            .find(|m| m.alias == *alias || m.id == *alias)
            .or_else(|| {
                last_assistant_model.and_then(|(prov, model_id)| {
                    models
                        .iter()
                        .find(|m| m.provider == prov && m.id == model_id)
                        .or_else(|| models.iter().find(|m| m.id == model_id))
                })
            })
    } else if let Some((prov, model_id)) = last_assistant_model {
        models
            .iter()
            .find(|m| m.provider == prov && m.id == model_id)
            .or_else(|| {
                models
                    .iter()
                    .find(|m| m.id == model_id || m.alias == model_id)
            })
    } else if let Some(ref def) = cfg.default_model {
        models
            .iter()
            .find(|m| m.alias == *def || m.id == *def)
            .or_else(|| models.iter().find(|m| m.is_default))
            .or_else(|| (models.len() == 1).then(|| &models[0]))
    } else {
        models
            .iter()
            .find(|m| m.is_default)
            .or_else(|| (models.len() == 1).then(|| &models[0]))
    };

    if let Some(m) = matched {
        let mut context_window = (m.context_window > 0).then_some(m.context_window);
        let mut max_output_tokens = (m.max_tokens > 0).then_some(m.max_tokens);
        let reasoning = m.reasoning;
        if context_window.is_none() || max_output_tokens.is_none() {
            if let Some(spec) = elfin_ir::catalog::lookup_known_model(&m.id) {
                context_window.get_or_insert(spec.context_window);
                max_output_tokens.get_or_insert(spec.max_tokens);
            }
        }
        let model_key = if !m.provider.trim().is_empty() || !m.id.trim().is_empty() {
            elfin_ir::SessionRecoveryState::model_key(&m.provider, &m.id)
        } else {
            elfin_ir::SessionRecoveryState::model_key("", &m.alias)
        };
        return ResolvedCompactionModel {
            alias: Some(m.alias.clone()),
            model_key: Some(model_key),
            context_window,
            max_output_tokens,
            reasoning,
        };
    }

    let hint = recorded_alias
        .or_else(|| last_assistant_model.map(|(_, id)| id.to_string()))
        .or_else(|| cfg.default_model.clone())
        .or_else(|| {
            models
                .iter()
                .find(|m| m.is_default)
                .map(|m| m.alias.clone())
        });
    let known = hint
        .as_deref()
        .and_then(elfin_ir::catalog::lookup_known_model);
    let fallback_key = last_assistant_model
        .map(|(prov, id)| elfin_ir::SessionRecoveryState::model_key(prov, id))
        .or_else(|| {
            hint.as_deref()
                .map(|h| elfin_ir::SessionRecoveryState::model_key("", h))
        });
    ResolvedCompactionModel {
        alias: hint,
        model_key: fallback_key,
        context_window: known.map(|s| s.context_window),
        max_output_tokens: known.map(|s| s.max_tokens),
        reasoning: known.is_some_and(|s| s.reasoning),
    }
}
