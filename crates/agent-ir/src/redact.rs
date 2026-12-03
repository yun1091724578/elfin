use std::collections::BTreeMap;

/// Redact credentials embedded in URLs (userinfo `user:pass@`, query parameters `?k=v`,
/// and `#fragment`) for safe exposure in model summaries, Debug logs, and recorded Tapes.
///
/// Handles both standard `scheme://authority/path` and WHATWG-canonicalizable special-scheme
/// variants (`http:user:pass@host`, `https:/user:pass@host`, `http:\\user:pass@host`, and
/// backslash authority terminators like `https://user:pass@host\path`) so redaction stays
/// aligned with WHATWG URL parsing even on unvalidated strings.
pub fn redact_url(raw: &str) -> String {
    // Strip leading/trailing whitespace (ASCII + Unicode), control characters (C0/DEL/C1),
    // and BOM (U+FEFF), then remove all ASCII tab/LF/CR anywhere in the input (WHATWG URL
    // preprocessing). This guarantees leading Unicode whitespace or control chars can never
    // mask the scheme or cause redaction to diverge from config validation / URL parsing.
    let trimmed =
        raw.trim_matches(|c: char| c.is_whitespace() || c.is_control() || c == '\u{FEFF}');
    let cleaned: String = trimmed
        .chars()
        .filter(|&c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    let without_frag = cleaned.split('#').next().unwrap_or(&cleaned);
    let (base, has_query) = match without_frag.split_once('?') {
        Some((b, _)) => (b, true),
        None => (without_frag, false),
    };
    let sanitized_base = redact_authority_userinfo(base);
    if has_query {
        format!("{sanitized_base}?[REDACTED]")
    } else {
        sanitized_base
    }
}

fn redact_authority_userinfo(base: &str) -> String {
    let Some(colon_pos) = base.find(':') else {
        return base.to_string();
    };
    let scheme = &base[..colon_pos];
    let is_valid_scheme = !scheme.is_empty()
        && scheme.as_bytes()[0].is_ascii_alphabetic()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    if !is_valid_scheme {
        if let Some(after_slashes) = base.strip_prefix("//") {
            let authority_end = after_slashes
                .find(['/', '\\'])
                .unwrap_or(after_slashes.len());
            let authority = &after_slashes[..authority_end];
            if let Some(at_pos) = authority.rfind('@') {
                if authority[..at_pos].contains(':') {
                    return format!("//[REDACTED]@{}", &after_slashes[at_pos + 1..]);
                }
            }
            return base.to_string();
        }
        // Handle schemeless `user:pass@host/path` strings safely without redacting paths
        // like `models@latest`: require `:` strictly before `@` within the initial segment.
        let authority_end = base.find(['/', '\\']).unwrap_or(base.len());
        let authority = &base[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            if authority[..at_pos].contains(':') {
                return format!("[REDACTED]@{}", &base[at_pos + 1..]);
            }
        }
        return base.to_string();
    }

    let after_colon = &base[colon_pos + 1..];
    let sep_len = after_colon
        .bytes()
        .take_while(|&b| b == b'/' || b == b'\\')
        .count();
    let is_special_scheme = matches!(
        scheme.to_ascii_lowercase().as_str(),
        "http" | "https" | "ws" | "wss" | "ftp"
    );
    // For special schemes (http/https/ws/wss/ftp), WHATWG parses authority after `:` and any
    // number of `/` or `\` characters (including 0, 1, or 2+). For non-special schemes, require
    // an authority delimiter (`//` or `\\`) — unless it is a schemeless `user:pass@host` where
    // `user` happened to look like a valid scheme identifier!
    if !is_special_scheme && sep_len < 2 {
        let authority_end = base.find(['/', '\\']).unwrap_or(base.len());
        let authority = &base[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            if colon_pos < at_pos {
                return format!("[REDACTED]@{}", &base[at_pos + 1..]);
            }
        }
        return base.to_string();
    }

    let authority_start = colon_pos + 1 + sep_len;
    let rest = &base[authority_start..];
    let authority_end = rest.find(['/', '\\']).unwrap_or(rest.len());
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
