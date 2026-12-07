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

/// Redact echoed credentials (URL userinfo/query tokens, `Bearer <token>`, and common API key
/// prefixes such as `sk-...` / `AIza...`) from arbitrary error text before surfacing or logging.
pub fn redact_secrets_in_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0usize;

    while i < raw.len() {
        let rest = &raw[i..];

        // 1. Embedded URLs (`http://`, `https://`, `ws://`, `wss://`)
        if let Some(scheme_len) = ["https://", "http://", "wss://", "ws://"]
            .iter()
            .find_map(|p| {
                rest.as_bytes()
                    .get(..p.len())
                    .is_some_and(|s| s.eq_ignore_ascii_case(p.as_bytes()))
                    .then_some(p.len())
            })
        {
            let _ = scheme_len;
            let end = rest
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']' | ',' | ';')
                })
                .unwrap_or(rest.len());
            out.push_str(&redact_url(&rest[..end]));
            i += end;
            continue;
        }

        // 2. `Bearer <token>` (case-insensitive)
        if rest.len() > 7
            && rest
                .as_bytes()
                .get(..7)
                .is_some_and(|s| s.eq_ignore_ascii_case(b"bearer "))
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let after = &rest[7..];
            let tok_len = after
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | ']')
                })
                .unwrap_or(after.len());
            if tok_len >= 8 {
                out.push_str(&rest[..7]);
                out.push_str("[REDACTED]");
                i += 7 + tok_len;
                continue;
            }
        }

        // 3. Common API key prefixes at token boundaries
        let prev_is_word = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if !prev_is_word {
            if let Some(pfx) = [
                "sk-ant-", "sk-proj-", "sk-", "AIza", "ghp_", "gho_", "xoxb-", "xoxp-",
            ]
            .iter()
            .find(|p| rest.starts_with(*p))
            {
                let after = &rest[pfx.len()..];
                let tok_len = after
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                    .count();
                if tok_len >= 12 {
                    out.push_str("[REDACTED_KEY]");
                    i += pfx.len() + tok_len;
                    continue;
                }
            }
        }

        let Some(ch) = rest.chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_secrets_in_text_handles_multibyte_utf8_without_panicking() {
        let inputs = [
            "请求失败：认证无效 中文错误",
            "🔑错误 Bearer secret-token-12345 结尾",
            "上游返回：https://user:pass@example.com/v1?api_key=abc123 与 sk-ant-1234567890abcdef。",
            "日本語エラー 🚀 bearer my-super-secret-token",
            "末尾多字节字符测试：你好世界",
        ];
        for raw in inputs {
            let redacted = redact_secrets_in_text(raw);
            assert!(!redacted.contains("secret-token-12345"));
            assert!(!redacted.contains("my-super-secret-token"));
            assert!(!redacted.contains("pass@"));
            assert!(!redacted.contains("abc123"));
            assert!(!redacted.contains("sk-ant-1234567890abcdef"));
        }
    }
}
