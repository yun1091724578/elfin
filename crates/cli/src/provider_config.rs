//! Provider plugin configuration assembly for CLI startup and live `/settings` hot-reloads.

use crate::config::{resolve_ca_cert_path, CliArgs, ProviderPreset};
use serde_json::{json, Map, Value};

pub(crate) use crate::config::default_env;
use crate::credentials::credential_expression;
pub(crate) use crate::credentials::{resolve_credential, Credential};

pub fn build_provider_config(args: &CliArgs) -> Value {
    // Legacy infallible entry point keeps invalid expressions intact for strict provider validation.
    startup_config(
        args,
        credential_expression(args.api_key.as_deref(), args.api_key_env.as_deref())
            .map_or(Credential::Unconfigured, Credential::Resolved),
    )
}

pub fn build_provider_config_with_options(
    args: &CliArgs,
    defer_missing_env_key: bool,
) -> Result<Value, String> {
    let credential = resolve_credential(args.api_key.as_deref(), args.api_key_env.as_deref())?;
    if let Credential::ExplicitMissingEnv(var) = &credential {
        if !defer_missing_env_key {
            return Err(format!("Missing environment variable ${{{var}}}"));
        }
    }
    Ok(startup_config(args, credential))
}

fn startup_config(args: &CliArgs, credential: Credential) -> Value {
    let api = args
        .api
        .as_deref()
        .unwrap_or_else(|| args.provider.default_api());
    let base_url = args
        .base_url
        .as_deref()
        .unwrap_or_else(|| args.provider.default_base_url());
    let mut cfg =
        provider_config_for_credential(args.provider, api, base_url, credential, &args.model, &[]);
    if let Some(ca_cert) = resolve_ca_cert_path(args.ca_cert_path.as_deref()) {
        if let Some(obj) = cfg.as_object_mut() {
            obj.insert("ca_cert_path".to_string(), json!(ca_cert));
        }
    }
    cfg
}

pub fn build_provider_config_value(
    preset: ProviderPreset,
    api: &str,
    base_url: &str,
    api_key: Option<&str>,
    model: &str,
    extra_aliases: &[String],
) -> Value {
    let credential = api_key
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or(Credential::Unconfigured, |k| {
            Credential::Resolved(k.to_owned())
        });
    provider_config_for_credential(preset, api, base_url, credential, model, extra_aliases)
}

pub(crate) fn provider_config_for_credential(
    preset: ProviderPreset,
    api: &str,
    base_url: &str,
    credential: Credential,
    model: &str,
    extra_aliases: &[String],
) -> Value {
    let provider_name = preset.name();
    let preset_spec = crate::catalog::lookup_provider_preset(provider_name);

    let mut provider_entry = Map::new();
    provider_entry.insert("api".to_string(), json!(api));
    provider_entry.insert("base_url".to_string(), json!(base_url));
    match credential {
        Credential::Resolved(key) => {
            provider_entry.insert("api_key".into(), json!(key));
        }
        Credential::ExplicitMissingEnv(_) => {}
        Credential::Unconfigured => {
            if let Some(var) = default_env(preset, base_url) {
                provider_entry.insert("api_key_env".into(), json!(var));
            }
        }
    }
    if let Some(compat) = preset_spec.and_then(|p| p.compat_by_api.get(api)) {
        provider_entry.insert("compat".to_string(), compat.clone());
    }

    let emit_per_model_image_compat =
        preset_spec.is_some_and(|p| p.per_model_image_input_compat_apis.iter().any(|a| a == api));
    let unknown_image_input = preset_spec.is_none_or(|p| p.unknown_model_image_input);

    let build_model_entry = |id: &str| -> Value {
        let mut m = Map::new();
        m.insert("id".to_string(), json!(id));
        m.insert("provider".to_string(), json!(provider_name));
        let mut model_compat = crate::catalog::resolve_api_compat(preset_spec, api, base_url, id)
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        if let Some(spec) = crate::catalog::lookup_known_model(id) {
            if spec.reasoning {
                m.insert("reasoning".to_string(), json!(true));
            }
            m.insert("context_window".to_string(), json!(spec.context_window));
            m.insert("max_tokens".to_string(), json!(spec.max_tokens));
            m.insert(
                "cost".to_string(),
                json!({
                    "input": spec.cost.input,
                    "output": spec.cost.output,
                    "cache_read": spec.cost.cache_read,
                    "cache_write": spec.cost.cache_write,
                }),
            );
            if emit_per_model_image_compat {
                model_compat.insert(
                    "supports_image_input".to_string(),
                    json!(spec.supports_image_input),
                );
            }
            if !spec.supports_temperature {
                model_compat.insert("supports_temperature".to_string(), json!(false));
            }
        } else {
            m.insert(
                "max_tokens".to_string(),
                json!(crate::catalog::default_max_tokens_for_model(id, false)),
            );
            if emit_per_model_image_compat {
                model_compat.insert(
                    "supports_image_input".to_string(),
                    json!(unknown_image_input),
                );
            }
        }
        if !model_compat.is_empty() {
            m.insert("compat".to_string(), Value::Object(model_compat));
        }
        Value::Object(m)
    };

    let mut models = Map::new();
    for id in preset_spec
        .into_iter()
        .flat_map(|s| s.preload_models.iter())
    {
        models.insert(id.clone(), build_model_entry(id));
    }
    models
        .entry(model.to_string())
        .or_insert_with(|| build_model_entry(model));
    for alias in extra_aliases.iter().filter(|a| !a.trim().is_empty()) {
        models
            .entry(alias.clone())
            .or_insert_with(|| build_model_entry(alias));
    }
    let providers = Map::from_iter([(provider_name.to_string(), Value::Object(provider_entry))]);
    json!({
        "providers": providers,
        "models": models,
        "default_model": model,
        "default_timeouts": {
            "first_chunk": { "secs": 60, "nanos": 0 },
            "idle": { "secs": 60, "nanos": 0 },
            "total": { "secs": 1800, "nanos": 0 }
        }
    })
}
