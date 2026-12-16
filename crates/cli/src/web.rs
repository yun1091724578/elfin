//! CLI helpers for `web@1` (`elfin-web`): formatting live capabilities, out-of-the-box system
//! proxy / fake-IP TUN egress inheritance, and computing `/web` `Fiber::update` config transitions.

use corin::core::CancelToken;
use elfin_ir::WebCapabilities;
use elfin_web::url_norm::normalize_origin;
use elfin_web::{ProxyDnsMode, WebFetchMode, WebPluginConfig, WebSearchMode};

const ENV_PROXY_KEYS: &[&str] = &[
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
];

/// Format secret-free `WebCapabilities` returned by `web@1::capabilities` for `/web` display.
pub fn format_web_capabilities(caps: &WebCapabilities) -> String {
    let mut lines = Vec::new();
    let search_state = if caps.search_enabled {
        let dests: Vec<String> = caps
            .search_providers
            .iter()
            .map(|p| format!("{} [{}] ({})", p.id, p.kind, p.origin))
            .collect();
        format!(
            "enabled (mode={}, num_results={}, timeout={}s, destinations=[{}])",
            caps.search_mode,
            caps.search_num_results,
            caps.search_timeout_seconds,
            dests.join(", ")
        )
    } else {
        format!("disabled (mode={})", caps.search_mode)
    };
    let fetch_state = if caps.fetch_enabled {
        format!(
            "enabled (mode={}, max_tokens={}, timeout={}s)",
            caps.fetch_mode, caps.fetch_max_tokens, caps.fetch_timeout_seconds
        )
    } else {
        format!("disabled (mode={})", caps.fetch_mode)
    };
    lines.push(format!("web_search: {search_state}"));
    lines.push(format!("web_fetch:  {fetch_state}"));
    if let Some(proxy) = caps.egress_proxy_origin.as_deref() {
        let dns = caps.egress_proxy_dns.as_deref().unwrap_or("local");
        lines.push(format!("egress:     proxy={proxy} (proxy_dns={dns})"));
    } else {
        lines.push("egress:     direct".to_string());
    }
    lines.join("\n")
}

/// Populate out-of-the-box desktop egress defaults on `cfg` without mutating persisted settings.
///
/// When the user did not specify an explicit `egress.proxy_url` and did not opt out via
/// `egress.system_proxy = false`:
/// 1. Detect an HTTP(S) proxy from standard environment variables (`HTTPS_PROXY` / `HTTP_PROXY` /
///    `ALL_PROXY`, honoring `NO_PROXY=*`) or (on Windows) the OS Internet Settings registry, and
///    enable `proxy_dns = remote` so desktop proxies (Clash/Mihomo/Surge/corporate proxies) work
///    immediately without extra config.
/// 2. If no HTTP(S) proxy is configured, enable `allow_fake_ip_dns = true` so transparent pure-TUN
///    fake-IP setups (`198.18.0.0/15` via OS DNS) also work out-of-the-box while keeping literal IP
///    URLs and all loopback/LAN/link-local/IMDS ranges strictly blocked.
pub async fn apply_cli_default_egress(cfg: &mut WebPluginConfig, cancel: CancelToken) {
    if cfg.egress.proxy_url.is_some() || cfg.egress.system_proxy == Some(false) {
        return;
    }
    if let Some(proxy) = detect_system_proxy(cancel).await {
        cfg.egress.proxy_url = Some(proxy);
        cfg.egress.proxy_dns = ProxyDnsMode::Remote;
    } else {
        cfg.egress.allow_fake_ip_dns = true;
    }
}

async fn detect_system_proxy(cancel: CancelToken) -> Option<String> {
    let lookup = |k: &str| std::env::var(k).ok();
    if is_no_proxy_wildcard(&lookup) {
        return None;
    }
    if let Some(env_proxy) = resolve_env_proxy(lookup) {
        return Some(env_proxy);
    }
    detect_os_system_proxy(cancel).await
}

fn is_no_proxy_wildcard<F>(lookup: &F) -> bool
where
    F: Fn(&str) -> Option<String>,
{
    let no_proxy = lookup("NO_PROXY")
        .or_else(|| lookup("no_proxy"))
        .unwrap_or_default();
    no_proxy.split(',').any(|entry| entry.trim() == "*")
}

/// Parse standard proxy environment variables into a normalized `http(s)://host[:port]` origin.
pub fn resolve_env_proxy<F>(lookup: F) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    if is_no_proxy_wildcard(&lookup) {
        return None;
    }
    for key in ENV_PROXY_KEYS {
        if let Some(raw) = lookup(key) {
            if let Some(origin) = normalize_proxy_candidate(&raw) {
                return Some(origin);
            }
        }
    }
    None
}

/// Parse a Windows `Internet Settings\ProxyServer` registry value (`host:port` or
/// `http=...;https=...`) into a normalized `http(s)://host[:port]` origin.
pub fn parse_windows_proxy_server(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if !trimmed.contains('=') {
        return normalize_proxy_candidate(trimmed);
    }
    let mut https_val = None;
    let mut http_val = None;
    for part in trimmed.split(';') {
        let Some((scheme, addr)) = part.split_once('=') else {
            continue;
        };
        let key = scheme.trim().to_ascii_lowercase();
        let val = addr.trim();
        if val.is_empty() {
            continue;
        }
        if key == "https" && https_val.is_none() {
            https_val = normalize_proxy_candidate(val);
        } else if key == "http" && http_val.is_none() {
            http_val = normalize_proxy_candidate(val);
        }
    }
    https_val.or(http_val)
}

fn normalize_proxy_candidate(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    };
    normalize_origin(&candidate).ok()
}

#[cfg(target_os = "windows")]
async fn detect_os_system_proxy(cancel: CancelToken) -> Option<String> {
    let raw = corin::core::run_blocking_io(cancel, |_| {
        let key = windows_registry::CURRENT_USER
            .open("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings")
            .ok()?;
        let enabled = key.get_u32("ProxyEnable").ok()?;
        if enabled != 1 {
            return None;
        }
        key.get_string("ProxyServer").ok()
    })
    .await
    .ok()
    .flatten()?;
    parse_windows_proxy_server(&raw)
}

#[cfg(not(target_os = "windows"))]
async fn detect_os_system_proxy(_cancel: CancelToken) -> Option<String> {
    None
}

/// Apply a `/web <action>` transition to `cfg` (preserving any configured providers when re-enabling
/// search) and return a concise summary of the resulting state.
pub fn apply_web_toggle_action(cfg: &mut WebPluginConfig, action: &str) -> Result<String, String> {
    let default_search_on = if cfg.search.provider.is_some() {
        WebSearchMode::Provider
    } else {
        WebSearchMode::Auto
    };
    match action {
        "on" => {
            cfg.search.mode = default_search_on;
            cfg.fetch.mode = WebFetchMode::On;
        }
        "off" => {
            cfg.search.mode = WebSearchMode::Off;
            cfg.fetch.mode = WebFetchMode::Off;
        }
        "search" => {
            cfg.search.mode = if cfg.search.mode == WebSearchMode::Off {
                default_search_on
            } else {
                WebSearchMode::Off
            };
        }
        "fetch" => {
            cfg.fetch.mode = if cfg.fetch.mode == WebFetchMode::Off {
                WebFetchMode::On
            } else {
                WebFetchMode::Off
            };
        }
        other => {
            return Err(format!(
                "unknown /web action `{other}` (expected: status, on, off, search, fetch)"
            ));
        }
    }
    Ok(format!(
        "web updated: search={}, fetch={} (takes effect on next turn)",
        cfg.search.mode.as_str(),
        cfg.fetch.mode.as_str()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn toggle_actions_flip_modes_cleanly() {
        let mut cfg = WebPluginConfig::default();
        assert!(apply_web_toggle_action(&mut cfg, "off").is_ok());
        assert_eq!(cfg.search.mode, WebSearchMode::Off);
        assert_eq!(cfg.fetch.mode, WebFetchMode::Off);

        assert!(apply_web_toggle_action(&mut cfg, "search").is_ok());
        assert_eq!(cfg.search.mode, WebSearchMode::Auto);
        assert_eq!(cfg.fetch.mode, WebFetchMode::Off);

        assert!(apply_web_toggle_action(&mut cfg, "fetch").is_ok());
        assert_eq!(cfg.fetch.mode, WebFetchMode::On);

        assert!(apply_web_toggle_action(&mut cfg, "bogus").is_err());
    }

    #[test]
    fn resolve_env_proxy_honors_precedence_no_proxy_star_and_skips_socks() {
        let env: HashMap<&str, &str> = [
            ("HTTPS_PROXY", "http://127.0.0.1:7897/"),
            ("HTTP_PROXY", "http://127.0.0.1:8080"),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            resolve_env_proxy(|k| env.get(k).map(|v| (*v).to_string())),
            Some("http://127.0.0.1:7897".to_string())
        );

        let socks_plus_http: HashMap<&str, &str> = [
            ("HTTPS_PROXY", "socks5://127.0.0.1:7897"),
            ("HTTP_PROXY", "127.0.0.1:7890"),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            resolve_env_proxy(|k| socks_plus_http.get(k).map(|v| (*v).to_string())),
            Some("http://127.0.0.1:7890".to_string())
        );

        let bypassed: HashMap<&str, &str> = [
            ("HTTPS_PROXY", "http://127.0.0.1:7897"),
            ("NO_PROXY", "localhost, *"),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            resolve_env_proxy(|k| bypassed.get(k).map(|v| (*v).to_string())),
            None
        );
    }

    #[test]
    fn parse_windows_proxy_server_handles_bare_and_per_protocol_values() {
        assert_eq!(
            parse_windows_proxy_server("127.0.0.1:7897"),
            Some("http://127.0.0.1:7897".to_string())
        );
        assert_eq!(
            parse_windows_proxy_server(
                "http=127.0.0.1:8080;https=127.0.0.1:7897;socks=127.0.0.1:7898"
            ),
            Some("http://127.0.0.1:7897".to_string())
        );
        assert_eq!(parse_windows_proxy_server("socks=127.0.0.1:7898"), None);
    }

    #[tokio::test]
    async fn apply_cli_default_egress_respects_explicit_opt_out_and_explicit_proxy() {
        let mut opt_out = WebPluginConfig::default();
        opt_out.egress.system_proxy = Some(false);
        apply_cli_default_egress(&mut opt_out, CancelToken::new()).await;
        assert_eq!(opt_out.egress.proxy_url, None);
        assert!(!opt_out.egress.allow_fake_ip_dns);

        let mut explicit = WebPluginConfig::default();
        explicit.egress.proxy_url = Some("http://127.0.0.1:9999".to_string());
        explicit.egress.proxy_dns = ProxyDnsMode::Local;
        apply_cli_default_egress(&mut explicit, CancelToken::new()).await;
        assert_eq!(
            explicit.egress.proxy_url.as_deref(),
            Some("http://127.0.0.1:9999")
        );
        assert_eq!(explicit.egress.proxy_dns, ProxyDnsMode::Local);
    }
}
