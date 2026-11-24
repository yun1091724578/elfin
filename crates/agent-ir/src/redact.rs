use std::collections::BTreeMap;

/// Redact credentials embedded in URLs (userinfo `user:pass@`, query parameters `?k=v`,
/// and `#fragment`) for safe exposure in model summaries, Debug logs, and recorded Tapes.
pub fn redact_url(raw: &str) -> String {
    let without_frag = raw.split('#').next().unwrap_or(raw);
    let (base, has_query) = match without_frag.split_once('?') {
        Some((b, _)) => (b, true),
        None => (without_frag, false),
    };
    let sanitized_base = if let Some(scheme_pos) = base.find("://") {
        let authority_start = scheme_pos + 3;
        let rest = &base[authority_start..];
        let authority_end = rest.find('/').unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            format!(
                "{}[REDACTED]@{}",
                &base[..authority_start],
                &rest[at_pos + 1..]
            )
        } else {
            base.to_string()
        }
    } else {
        base.to_string()
    };
    if has_query {
        format!("{sanitized_base}?[REDACTED]")
    } else {
        sanitized_base
    }
}

/// Redact values of sensitive HTTP headers (`authorization`, `x-api-key`, `cookie`, and any
/// header containing `token`, `secret`, `key`, or `auth`).
pub fn redact_headers(headers: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    headers
        .iter()
        .map(|(k, v)| {
            let lower = k.to_ascii_lowercase();
            let is_sensitive = matches!(
                lower.as_str(),
                "authorization"
                    | "proxy-authorization"
                    | "x-api-key"
                    | "api-key"
                    | "cookie"
                    | "set-cookie"
            ) || lower.contains("token")
                || lower.contains("secret")
                || lower.contains("key")
                || lower.contains("auth");
            if is_sensitive {
                (k.clone(), "[REDACTED]".to_string())
            } else {
                (k.clone(), v.clone())
            }
        })
        .collect()
}
