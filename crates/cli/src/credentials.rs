pub(crate) enum Credential {
    // Preserve the original expression. Only provider@1 expands secrets into runtime state.
    Resolved(String),
    ExplicitMissingEnv(String),
    Unconfigured,
}

pub(crate) fn credential_expression(key: Option<&str>, env: Option<&str>) -> Option<String> {
    key.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            env.map(str::trim).filter(|s| !s.is_empty()).map(|name| {
                if name.contains("${") {
                    name.to_owned()
                } else {
                    format!("${{{name}}}")
                }
            })
        })
}

pub(crate) fn resolve_credential(
    key: Option<&str>,
    env: Option<&str>,
) -> Result<Credential, String> {
    let Some(raw) = credential_expression(key, env) else {
        return Ok(Credential::Unconfigured);
    };
    elfin_provider::config::validate_env_placeholder_syntax(&raw)?;
    let mut missing = None;
    elfin_provider::config::expand_env_vars_with(&raw, |name| {
        let present = std::env::var(name).is_ok_and(|v| !v.trim().is_empty());
        if !present && missing.is_none() {
            missing = Some(name.to_owned());
        }
        Some(String::from("*"))
    })
    .map_err(|e| e.to_string())?;
    Ok(match missing {
        Some(var) => Credential::ExplicitMissingEnv(var),
        None => Credential::Resolved(raw),
    })
}
