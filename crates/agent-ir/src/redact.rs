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

/// Redact echoed credentials (PEM private keys, URL userinfo/query tokens, `Bearer`/`Basic`
/// auth tokens, JWTs, AWS keys, common API/package/cloud key prefixes, and sensitive env/config
/// `KEY=value` assignments) from arbitrary text before surfacing, persisting, or logging.
pub fn redact_secrets_in_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0usize;

    while i < raw.len() {
        let rest = &raw[i..];

        // 1. PEM private key blocks (`-----BEGIN ... PRIVATE KEY-----` ... `-----END ...-----`)
        if rest.starts_with("-----BEGIN ") {
            if let Some(consumed) = match_pem_private_key(rest) {
                out.push_str("[REDACTED_PRIVATE_KEY]");
                i += consumed;
                continue;
            }
        }

        // 2. Embedded URLs (`http://`, `https://`, `ws://`, `wss://`)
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

        let prev_is_word = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');

        // 3. `Bearer <token>` (case-insensitive)
        if !prev_is_word
            && rest.len() > 7
            && rest
                .as_bytes()
                .get(..7)
                .is_some_and(|s| s.eq_ignore_ascii_case(b"bearer "))
        {
            let after = &rest[7..];
            let tok_len = after
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}')
                })
                .unwrap_or(after.len());
            if tok_len >= 8 {
                out.push_str(&rest[..7]);
                out.push_str("[REDACTED]");
                i += 7 + tok_len;
                continue;
            }
        }

        // 4. `Basic <base64>` HTTP auth header (case-insensitive, avoiding prose false positives)
        if !prev_is_word
            && rest.len() > 6
            && rest
                .as_bytes()
                .get(..6)
                .is_some_and(|s| s.eq_ignore_ascii_case(b"basic "))
        {
            let after = &rest[6..];
            let tok_len = after
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}')
                })
                .unwrap_or(after.len());
            let token = &after[..tok_len];
            if is_likely_basic_auth_token(&raw[..i], token) {
                out.push_str(&rest[..6]);
                out.push_str("[REDACTED]");
                i += 6 + tok_len;
                continue;
            }
        }

        if !prev_is_word {
            // 5. JWT (`eyJ...\ .eyJ...\ .<sig>`)
            if rest.starts_with("eyJ") {
                if let Some(jwt_len) = match_jwt(rest) {
                    out.push_str("[REDACTED_JWT]");
                    i += jwt_len;
                    continue;
                }
            }

            // 6. AWS Access Key IDs (`AKIA...` / `ASIA...`, 20 uppercase alnum chars)
            if (rest.starts_with("AKIA") || rest.starts_with("ASIA")) && rest.len() >= 20 {
                let b = rest.as_bytes();
                let body_ok = b[4..20]
                    .iter()
                    .all(|&c| c.is_ascii_uppercase() || c.is_ascii_digit());
                let end_boundary = b
                    .get(20)
                    .is_none_or(|&c| !(c.is_ascii_alphanumeric() || c == b'_'));
                if body_ok && end_boundary {
                    out.push_str("[REDACTED_KEY]");
                    i += 20;
                    continue;
                }
            }

            // 7. Common API / GitHub / package / cloud / AI key prefixes at token boundaries
            if let Some(pfx) = [
                "sk-ant-",
                "sk-proj-",
                "sk_live_",
                "sk_test_",
                "rk_live_",
                "pk_live_",
                "github_pat_",
                "glpat-",
                "whsec_",
                "pypi-",
                "xoxb-",
                "xoxp-",
                "AIza",
                "ghp_",
                "gho_",
                "ghs_",
                "ghu_",
                "ghr_",
                "npm_",
                "hf_",
                "sk-",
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

            // 8. Sensitive env/config key-value assignments (`*_API_KEY=`, `*_SECRET=`,
            //    `*_TOKEN=`, `*_PASSWORD=`, `PASSWORD=`, `PRIVATE_KEY=`, etc.)
            if let Some((consumed, replacement)) = match_sensitive_kv_assignment(rest) {
                out.push_str(&replacement);
                i += consumed;
                continue;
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

fn match_pem_private_key(rest: &str) -> Option<usize> {
    let after_begin = rest.strip_prefix("-----BEGIN ")?;
    let header_end = after_begin.find("-----")?;
    if header_end == 0 || header_end > 64 {
        return None;
    }
    let label = &after_begin[..header_end];
    if !label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-'))
    {
        return None;
    }
    if !label.to_ascii_uppercase().contains("PRIVATE KEY") {
        return None;
    }
    let body_start = "-----BEGIN ".len() + header_end + "-----".len();
    let tail = &rest[body_start..];
    // Prefer exact matching `-----END <label>-----`, fallback to any `-----END ...PRIVATE KEY...-----`.
    let exact_end = format!("-----END {label}-----");
    if let Some(pos) = tail.find(&exact_end) {
        return Some(body_start + pos + exact_end.len());
    }
    if let Some(pos) = tail.find("-----END ") {
        let after_end = &tail[pos + "-----END ".len()..];
        if let Some(close) = after_end.find("-----") {
            if close <= 64 {
                return Some(body_start + pos + "-----END ".len() + close + "-----".len());
            }
        }
    }
    // Truncated PEM block without END footer: consume base64/PEM-header lines until blank line or non-PEM line.
    let mut consumed = body_start;
    let mut saw_newline = false;
    for chunk in tail.split_inclusive('\n') {
        let line = chunk.trim_end_matches(['\r', '\n']);
        if !saw_newline {
            saw_newline = true;
            if line.trim().is_empty() {
                consumed += chunk.len();
                continue;
            }
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        let is_pem_body_line = trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
            || trimmed.starts_with("Proc-Type:")
            || trimmed.starts_with("DEK-Info:");
        if !is_pem_body_line {
            break;
        }
        consumed += chunk.len();
    }
    Some(consumed)
}

fn match_jwt(rest: &str) -> Option<usize> {
    let b = rest.as_bytes();
    let is_b64url = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_');
    let p1 = b.iter().take_while(|&&c| is_b64url(c)).count();
    if p1 < 10 || b.get(p1) != Some(&b'.') {
        return None;
    }
    let seg2_start = p1 + 1;
    if !rest[seg2_start..].starts_with("eyJ") {
        return None;
    }
    let p2 = b[seg2_start..]
        .iter()
        .take_while(|&&c| is_b64url(c))
        .count();
    if p2 < 10 || b.get(seg2_start + p2) != Some(&b'.') {
        return None;
    }
    let seg3_start = seg2_start + p2 + 1;
    let p3 = b[seg3_start..]
        .iter()
        .take_while(|&&c| is_b64url(c))
        .count();
    if p3 < 10 {
        return None;
    }
    let total = seg3_start + p3;
    if b.get(total)
        .is_some_and(|&c| c.is_ascii_alphanumeric() || c == b'_')
    {
        return None;
    }
    Some(total)
}

fn is_likely_basic_auth_token(prefix_before: &str, token: &str) -> bool {
    if token.len() < 8 {
        return false;
    }
    if !token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
    {
        return false;
    }
    let trimmed_prefix = prefix_before
        .trim_end_matches(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ':' | '='));
    let lower_tail = trimmed_prefix
        .get(trimmed_prefix.len().saturating_sub(24)..)
        .unwrap_or(trimmed_prefix)
        .to_ascii_lowercase();
    if lower_tail.ends_with("authorization") || lower_tail.ends_with("proxy-authorization") {
        return true;
    }
    if let Some(decoded) = decode_base64_ascii(token) {
        if decoded.contains(':')
            && decoded
                .bytes()
                .all(|b| b.is_ascii_graphic() || b == b' ' || b == b'\t')
        {
            return true;
        }
    }
    let bytes = token.as_bytes();
    let has_digit_or_sym = bytes
        .iter()
        .any(|&b| b.is_ascii_digit() || matches!(b, b'+' | b'/' | b'='));
    let has_interior_upper = bytes[1..].iter().any(|b| b.is_ascii_uppercase());
    let has_lower = bytes.iter().any(|b| b.is_ascii_lowercase());
    has_digit_or_sym || (has_interior_upper && has_lower)
}

fn decode_base64_ascii(input: &str) -> Option<String> {
    let b = input.as_bytes();
    if b.is_empty() || b.len() % 4 == 1 {
        return None;
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((b.len() * 3) / 4);
    let mut i = 0usize;
    while i < b.len() {
        let rem = b.len() - i;
        let c0 = val(b[i])?;
        let c1 = val(*b.get(i + 1)?)?;
        out.push((c0 << 2) | (c1 >> 4));
        if rem == 2 {
            break;
        }
        let b2 = b[i + 2];
        if b2 == b'=' {
            break;
        }
        let c2 = val(b2)?;
        out.push((c1 << 4) | (c2 >> 2));
        if rem == 3 {
            break;
        }
        let b3 = b[i + 3];
        if b3 == b'=' {
            break;
        }
        let c3 = val(b3)?;
        out.push((c2 << 6) | c3);
        i += 4;
    }
    String::from_utf8(out).ok()
}

fn is_sensitive_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "API_KEY" | "SECRET" | "SECRET_KEY" | "TOKEN" | "PASSWORD" | "PASSWD" | "PRIVATE_KEY"
    ) || upper.ends_with("_API_KEY")
        || upper.ends_with("_SECRET")
        || upper.ends_with("_SECRET_KEY")
        || upper.ends_with("_TOKEN")
        || upper.ends_with("_PASSWORD")
        || upper.ends_with("_PASSWD")
        || upper.ends_with("_PRIVATE_KEY")
}

fn is_likely_secret_assignment_value(val: &str, quoted: bool) -> bool {
    if val.len() < 8 {
        return false;
    }
    if val.starts_with(['$', '<', '[', '{']) {
        return false;
    }
    if val.contains("::") || val.contains("->") || (!quoted && val.contains('(')) {
        return false;
    }
    let first = val.as_bytes()[0];
    if val.bytes().all(|b| b == first) {
        return false;
    }
    if !quoted && val.len() < 16 && val.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let lower = val.to_ascii_lowercase();
    if [
        "placeholder",
        "changeme",
        "your_",
        "your-",
        "example",
        "dummy",
        "redacted",
        "replace_me",
        "replace-me",
        "not_set",
        "not-set",
        "unset",
    ]
    .iter()
    .any(|p| lower.contains(p))
    {
        return false;
    }
    true
}

fn match_sensitive_kv_assignment(rest: &str) -> Option<(usize, String)> {
    let b = rest.as_bytes();
    let first = *b.first()?;
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return None;
    }
    let key_len = b
        .iter()
        .take_while(|&&c| c.is_ascii_alphanumeric() || c == b'_')
        .count();
    let key = &rest[..key_len];
    if !is_sensitive_env_key(key) {
        return None;
    }
    let mut pos = key_len;
    while pos < b.len() && matches!(b[pos], b' ' | b'\t') {
        pos += 1;
    }
    if b.get(pos) != Some(&b'=') || b.get(pos + 1) == Some(&b'=') {
        return None;
    }
    pos += 1;
    while pos < b.len() && matches!(b[pos], b' ' | b'\t') {
        pos += 1;
    }
    let prefix = &rest[..pos];
    let after = &rest[pos..];
    let first_val = *after.as_bytes().first()?;
    if first_val == b'"' || first_val == b'\'' {
        let quote = first_val as char;
        let inner = &after[1..];
        let mut end = 0usize;
        let mut escaped = false;
        let mut closed = false;
        for (idx, ch) in inner.char_indices() {
            if ch == '\n' || ch == '\r' {
                end = idx;
                break;
            }
            if escaped {
                escaped = false;
                end = idx + ch.len_utf8();
                continue;
            }
            if ch == '\\' && quote == '"' {
                escaped = true;
                end = idx + 1;
                continue;
            }
            if ch == quote {
                end = idx;
                closed = true;
                break;
            }
            end = idx + ch.len_utf8();
        }
        let val = &inner[..end];
        if !is_likely_secret_assignment_value(val, true) {
            return None;
        }
        let consumed = pos + 1 + end + usize::from(closed);
        let replacement = if closed {
            format!("{prefix}{quote}[REDACTED]{quote}")
        } else {
            format!("{prefix}{quote}[REDACTED]")
        };
        Some((consumed, replacement))
    } else {
        let val_len = after
            .find(|c: char| {
                c.is_whitespace() || matches!(c, ';' | ',' | ')' | ']' | '}' | '"' | '\'')
            })
            .unwrap_or(after.len());
        let val = &after[..val_len];
        if !is_likely_secret_assignment_value(val, false) {
            return None;
        }
        let consumed = pos + val_len;
        Some((consumed, format!("{prefix}[REDACTED]")))
    }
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

    #[test]
    fn redact_secrets_in_text_redacts_pem_private_keys() {
        let pem = concat!(
            "prefix\n",
            "-----BEGIN RSA PRIVATE KEY-----\n",
            "MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7Mhg\n",
            "abcdef1234567890+/==\n",
            "-----END RSA PRIVATE KEY-----\n",
            "suffix"
        );
        let out = redact_secrets_in_text(pem);
        assert!(out.contains("[REDACTED_PRIVATE_KEY]"), "{out}");
        assert!(!out.contains("MIIEpAIBAAKCAQEA"), "{out}");
        assert!(
            out.starts_with("prefix\n") && out.ends_with("\nsuffix"),
            "{out}"
        );

        // Truncated PEM without END footer is also redacted.
        let truncated =
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n\nnext";
        let out_trunc = redact_secrets_in_text(truncated);
        assert!(out_trunc.contains("[REDACTED_PRIVATE_KEY]"), "{out_trunc}");
        assert!(!out_trunc.contains("b3BlbnNzaC1rZXktdjE"), "{out_trunc}");
        assert!(out_trunc.ends_with("next"), "{out_trunc}");
    }

    #[test]
    fn redact_secrets_in_text_redacts_jwt_aws_github_basic_and_provider_tokens() {
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let out_jwt = redact_secrets_in_text(&format!("jwt {jwt};"));
        assert!(out_jwt.contains("[REDACTED_JWT]"), "{out_jwt}");
        assert!(!out_jwt.contains("SflKxwRJSMeKKF2QT4"), "{out_jwt}");
        let out_jwt_kv = redact_secrets_in_text(&format!("token={jwt};"));
        assert_eq!(out_jwt_kv, "token=[REDACTED];");

        for aws in ["AKIAIOSFODNN7EXAMPLE", "ASIA1234567890ABCDEF"] {
            let out = redact_secrets_in_text(&format!("aws={aws}"));
            assert!(out.contains("[REDACTED_KEY]"), "{aws} -> {out}");
            assert!(!out.contains(aws), "{aws} -> {out}");
        }

        for tok in [
            "github_pat_11AAAAAA0123456789abcdef",
            "ghs_1234567890abcdef1234",
            "ghu_1234567890abcdef1234",
            "ghr_1234567890abcdef1234",
            "npm_1234567890abcdef1234",
            "pypi-AgEIcHlwaS5vcmcCJDEyMzQ1Njc4",
            "hf_abcdefghijklmnopqrstuvwxyz1234",
            "glpat-1234567890abcdef1234",
            "sk_live_1234567890abcdef1234",
            "sk_test_1234567890abcdef1234",
            "rk_live_1234567890abcdef1234",
            "pk_live_1234567890abcdef1234",
            "whsec_1234567890abcdef1234",
        ] {
            let out = redact_secrets_in_text(&format!("found {tok} here"));
            assert_eq!(out, "found [REDACTED_KEY] here", "failed for {tok}");
        }

        // Basic auth headers redacted while prose stays untouched.
        let basic_hdr = redact_secrets_in_text("Authorization: Basic dXNlcjpwYXNz");
        assert_eq!(basic_hdr, "Authorization: Basic [REDACTED]");
        let basic_standalone = redact_secrets_in_text("Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==");
        assert_eq!(basic_standalone, "Basic [REDACTED]");
        let prose =
            redact_secrets_in_text("Basic authentication is enabled in Basic Configuration.");
        assert_eq!(
            prose,
            "Basic authentication is enabled in Basic Configuration."
        );
    }

    #[test]
    fn redact_secrets_in_text_redacts_sensitive_kv_without_false_positives() {
        let env_dump = concat!(
            "OPENAI_API_KEY=realvalue987654321\n",
            "DB_PASSWORD=\"s3cr3t!pass#99\"\n",
            "PASSWORD='my-super-password'\n",
            "APP_SECRET=abcdef1234567890\n",
            "SESSION_TOKEN=tok_9876543210abc\n",
            "PRIVATE_KEY=deadbeefcafebabe0123\n",
        );
        let out = redact_secrets_in_text(env_dump);
        assert!(out.contains("OPENAI_API_KEY=[REDACTED]"), "{out}");
        assert!(out.contains("DB_PASSWORD=\"[REDACTED]\""), "{out}");
        assert!(out.contains("PASSWORD='[REDACTED]'"), "{out}");
        assert!(out.contains("APP_SECRET=[REDACTED]"), "{out}");
        assert!(out.contains("SESSION_TOKEN=[REDACTED]"), "{out}");
        assert!(out.contains("PRIVATE_KEY=[REDACTED]"), "{out}");
        assert!(!out.contains("realvalue987654321"));
        assert!(!out.contains("s3cr3t!pass#99"));
        assert!(!out.contains("my-super-password"));

        // Non-secret / placeholder / empty / short / env-ref / comparison values preserved.
        let safe = concat!(
            "MY_API_KEY=\n",
            "MY_API_KEY=short\n",
            "MY_API_KEY=your_api_key_here\n",
            "MY_TOKEN=<placeholder-token>\n",
            "MY_SECRET=$ENV_SECRET_REF\n",
            "if MY_TOKEN == \"compare_value_1234\" {}\n",
            "MAX_TOKEN=100000000\n",
        );
        assert_eq!(redact_secrets_in_text(safe), safe);
    }
}
