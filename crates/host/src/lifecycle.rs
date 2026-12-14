//! Shared Tier-0 host error type, startup lifecycle cleanup, and egress proxy policy resolver.
//!
//! Strictly Tier-0 within `elfin-host` (zero intra-crate dependencies).

use corin::core::App;
use elfin_ir::SecretString;
use elfin_sandbox::{
    normalize_allow_domain, parse_allow_preset, parse_credential_spec, CredentialRoute,
    EgressProxyPolicy, ParsedCredentialSpec,
};
use std::collections::BTreeSet;

/// Structured errors returned by `elfin-host` composition and policy resolution.
#[derive(Debug, thiserror::Error)]
pub enum HostStackError {
    /// OS sandbox validation, preflight, or egress proxy startup error.
    #[error("sandbox error: {0}")]
    Sandbox(#[from] elfin_sandbox::SandboxError),
    /// Invalid host, proxy, credential, permission, or MCP configuration.
    #[error("host configuration error: {0}")]
    Config(String),
    /// Corin plugin mount or runtime lifecycle error.
    #[error("host runtime error: {0}")]
    Runtime(String),
    /// Underlying filesystem or OS I/O error.
    #[error("host I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<HostStackError> for String {
    fn from(err: HostStackError) -> Self {
        err.to_string()
    }
}

/// Transfer `(app, value)` on `Ok`, or cooperatively close `app` before returning `Err`.
///
/// Single SSOT replacing duplicated startup error-teardown helpers in `elfin-cli` and `elfin-eval`.
pub async fn close_on_error<T, E>(app: App, res: Result<T, E>) -> Result<(App, T), E> {
    match res {
        Ok(value) => Ok((app, value)),
        Err(err) => {
            app.close().await;
            Err(err)
        }
    }
}

/// Convenience wrapper around [`close_on_error`] when initialization returns `Result<(), E>` and
/// the caller only needs the live [`App`].
pub async fn close_app_on_error<E>(app: App, res: Result<(), E>) -> Result<App, E> {
    close_on_error(app, res).await.map(|(app, ())| app)
}

/// Parse and validate host egress proxy domains, ecosystem presets, and zero-trust credential
/// specs, reading real secrets from host environment variables into [`SecretString`] at startup.
///
/// Returns `Ok(None)` when `domains`, `presets`, and `credentials` are all empty. Fails closed on
/// any invalid domain/preset/spec, duplicate route ID, or missing/empty/control-character secret
/// environment variable.
pub fn resolve_proxy_policy(
    domains: &[String],
    presets: &[String],
    credentials: &[String],
) -> Result<Option<EgressProxyPolicy>, HostStackError> {
    resolve_proxy_policy_with_env(domains, presets, credentials, |key| std::env::var(key).ok())
}

fn resolve_proxy_policy_with_env<F>(
    domains: &[String],
    presets: &[String],
    credentials: &[String],
    mut lookup_env: F,
) -> Result<Option<EgressProxyPolicy>, HostStackError>
where
    F: FnMut(&str) -> Option<String>,
{
    if domains.is_empty() && presets.is_empty() && credentials.is_empty() {
        return Ok(None);
    }

    let mut normalized_domains = Vec::with_capacity(domains.len());
    for raw in domains {
        let domain = normalize_allow_domain(raw).map_err(HostStackError::Config)?;
        normalized_domains.push(domain);
    }

    let mut parsed_presets = Vec::with_capacity(presets.len());
    for raw in presets {
        let preset = parse_allow_preset(raw).map_err(HostStackError::Config)?;
        parsed_presets.push(preset);
    }

    let mut routes = Vec::with_capacity(credentials.len());
    let mut seen_ids = BTreeSet::new();
    for spec_raw in credentials {
        let parsed = parse_credential_spec(spec_raw).map_err(HostStackError::Config)?;
        let route = match parsed {
            ParsedCredentialSpec::Preset { preset, env_var } => {
                let secret = read_host_secret_env(preset.as_str(), &env_var, &mut lookup_env)?;
                preset.default_credential_route(secret)
            }
            ParsedCredentialSpec::Explicit {
                id,
                origin,
                env_var,
                auth_header,
                auth_prefix,
            } => {
                let secret = read_host_secret_env(&id, &env_var, &mut lookup_env)?;
                CredentialRoute::new(id, origin, auth_header, auth_prefix, secret)
            }
        };
        if !seen_ids.insert(route.id.clone()) {
            return Err(HostStackError::Config(format!(
                "duplicate --sandbox-credential route id `{}`",
                route.id
            )));
        }
        routes.push(route);
    }

    let policy = EgressProxyPolicy::new()
        .with_presets(parsed_presets)
        .with_allowed_domains(normalized_domains)
        .with_credential_routes(routes);
    policy
        .validate()
        .map_err(|e| HostStackError::Config(format!("invalid egress proxy policy: {e}")))?;
    Ok(Some(policy))
}

fn read_host_secret_env<F>(
    route_label: &str,
    env_var: &str,
    lookup_env: &mut F,
) -> Result<SecretString, HostStackError>
where
    F: FnMut(&str) -> Option<String>,
{
    let val = lookup_env(env_var).ok_or_else(|| {
        HostStackError::Config(format!(
            "--sandbox-credential for `{route_label}` requires host environment variable `{env_var}` to be set"
        ))
    })?;
    if val.is_empty() {
        return Err(HostStackError::Config(format!(
            "--sandbox-credential for `{route_label}` requires non-empty host environment variable `{env_var}`"
        )));
    }
    if val.contains(['\r', '\n', '\0']) {
        return Err(HostStackError::Config(format!(
            "--sandbox-credential host environment variable `{env_var}` must not contain CR, LF, or NUL"
        )));
    }
    Ok(SecretString::new(val))
}

/// Format a concise, secret-free proxy summary string (`proxy=<N domains, M broker routes>`).
pub fn format_proxy_summary(policy: &EgressProxyPolicy) -> String {
    let allowed_domains = policy.allowed_domains.len();
    let broker_routes = policy.credential_routes.len();
    let dom_word = if allowed_domains == 1 {
        "domain"
    } else {
        "domains"
    };
    let route_word = if broker_routes == 1 {
        "broker route"
    } else {
        "broker routes"
    };
    format!("proxy={allowed_domains} {dom_word}, {broker_routes} {route_word}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use corin::core::{App, Disposable};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[tokio::test]
    async fn close_on_error_disposes_on_err_and_preserves_app_on_ok() {
        let app = App::new();
        let disposals = Arc::new(AtomicUsize::new(0));
        let disposals_cb = Arc::clone(&disposals);
        let _ = app.root.effect(move |_| {
            Disposable::sync(move || {
                disposals_cb.fetch_add(1, Ordering::SeqCst);
            })
        });

        let err = match close_on_error(app, Err::<(), _>("boom")).await {
            Ok((app, ())) => {
                app.close().await;
                panic!("expected Err");
            }
            Err(err) => err,
        };
        assert_eq!(err, "boom");
        assert_eq!(disposals.load(Ordering::SeqCst), 1);

        let app2 = App::new();
        let root2 = app2.root_fiber();
        let (app2, val) = close_on_error(app2, Ok::<_, String>(7)).await.expect("ok");
        assert_eq!(val, 7);
        assert!(!root2.is_disposed());
        app2.close().await;
        assert!(root2.is_disposed());
    }

    #[test]
    fn resolve_proxy_policy_handles_empty_presets_explicit_and_failures() {
        assert!(resolve_proxy_policy(&[], &[], &[]).unwrap().is_none());

        let policy = resolve_proxy_policy_with_env(
            &["*.Example.COM".to_string()],
            &["rust".to_string()],
            &[
                "github@GH_TOK".to_string(),
                "openai=https://api.openai.com@OAI_KEY:Authorization:Bearer".to_string(),
            ],
            |k| match k {
                "GH_TOK" => Some("ghp_secret_1".to_string()),
                "OAI_KEY" => Some("sk_secret_2".to_string()),
                _ => None,
            },
        )
        .unwrap()
        .expect("policy present");

        assert!(policy.is_domain_allowed("example.com"));
        assert!(policy.is_domain_allowed("crates.io"));
        assert_eq!(policy.credential_routes.len(), 2);
        let summary = format_proxy_summary(&policy);
        assert_eq!(summary, "proxy=6 domains, 2 broker routes");
        assert!(!summary.contains("ghp_secret_1"));
        assert!(!summary.contains("sk_secret_2"));

        // Missing env var fails closed.
        let missing =
            resolve_proxy_policy_with_env(&[], &[], &["github@MISSING_TOK".to_string()], |_| None);
        assert!(matches!(missing, Err(HostStackError::Config(_))));

        // Duplicate route ID fails closed.
        let dup = resolve_proxy_policy_with_env(
            &[],
            &[],
            &[
                "github@GH_TOK".to_string(),
                "github=https://api.github.com@GH_TOK".to_string(),
            ],
            |_| Some("tok".to_string()),
        );
        assert!(matches!(dup, Err(HostStackError::Config(_))));

        // Control chars in secret fail closed.
        let crlf = resolve_proxy_policy_with_env(&[], &[], &["github@GH_TOK".to_string()], |_| {
            Some("bad\r\nvalue".to_string())
        });
        assert!(matches!(crlf, Err(HostStackError::Config(_))));
    }
}
