use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use std::collections::{BTreeMap, BTreeSet};

/// Redact credentials embedded in URLs (userinfo `user:pass@`, query parameters `?k=v`,
/// and `#fragment`) for safe exposure in model summaries, Debug logs, and recorded Tapes.
///
/// Handles both standard `scheme://authority/path` and WHATWG-canonicalizable special-scheme
/// variants (`http:user:pass@host`, `https:/user:pass@host`, `http:\\user:pass@host`, and
/// backslash authority terminators like `https://user:pass@host\path`) so redaction stays
/// aligned with WHATWG URL parsing even on unvalidated strings.
pub fn redact_url(raw: &str) -> String {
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

/// Redact ONLY high-confidence credentials — safe for ALL tool outputs including `read_file`
/// source code without corrupting ordinary Rust/Python/JS code (`permission_token = decision_token;`)
/// or English prose (`Basic TypeScript`, `Bearer Authentication`).
///
/// Redacts:
/// - PEM private key blocks (`-----BEGIN ... PRIVATE KEY-----`);
/// - Known vendor API/cloud/package key prefixes (`sk-ant-`, `sk-proj-`, `sk-`, `AIza`, `ghp_`,
///   `gho_`, `github_pat_`, `ghs_`, `ghu_`, `ghr_`, `xoxb-`, `xoxp-`, `npm_`, `pypi-`, `hf_`,
///   `glpat-`, `sk_live_`, `sk_test_`, `rk_live_`, `pk_live_`, `whsec_`, AWS `AKIA`/`ASIA`);
/// - Base64url-verified JWTs whose header and payload decode to valid JSON objects;
/// - All-scheme URLs carrying embedded `user:pass@host` credentials (including `postgres://`,
///   `postgresql://`, `redis://`, `rediss://`, `mysql://`, `mongodb://`, `mongodb+srv://`,
///   `amqp://`, `http(s)://`, `ws(s)://`) and sensitive query parameters;
/// - Anchored HTTP `Authorization: Bearer ...` / `Authorization: Basic ...` headers (and
///   base64-verified `Basic user:pass` credentials).
pub fn redact_high_confidence_secrets(raw: &str) -> String {
    redact_text_with_mode(raw, RedactionMode::HighConfidence)
}

/// Redact high-confidence secrets PLUS aggressive `KEY=value` and JSON/YAML secret assignments
/// (`"api_key": "..."`, `api_key: ...`) for `shell`, MCP, logs, audit trails, error messages, and
/// environment dumps — while still rejecting obvious code-identifier assignments such as
/// `foo_token = bar_token;` or `apiToken = userToken;` and prose such as `Basic TypeScript` /
/// `Bearer Authentication`.
pub fn redact_secrets_in_text(raw: &str) -> String {
    redact_text_with_mode(raw, RedactionMode::Aggressive)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RedactionMode {
    HighConfidence,
    Aggressive,
}

fn ascii_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn redact_text_with_mode(raw: &str, mode: RedactionMode) -> String {
    let mut out: Option<String> = None;
    let mut last_copied = 0;
    let mut replace = |start: usize, end: usize, replacement: &str| {
        let buf = out.get_or_insert_with(|| String::with_capacity(raw.len()));
        buf.push_str(&raw[last_copied..start]);
        buf.push_str(replacement);
        last_copied = end;
    };
    let bytes = raw.as_bytes();
    let has_url_sep = raw.contains("://");
    let mut i = 0;
    while i < bytes.len() {
        let rest = &raw[i..];
        let first = bytes[i];
        // PEM headers can immediately follow an identifier.
        if first == b'-' {
            if let Some(len) = match_pem_private_key(rest) {
                replace(i, i + len, "[REDACTED_PRIVATE_KEY]");
                i += len;
                continue;
            }
        }
        let prev_is_word = i > 0 && ascii_word(bytes[i - 1]);
        if !prev_is_word {
            if has_url_sep && first.is_ascii_alphabetic() {
                if let Some((len, scheme)) = match_embedded_url(rest) {
                    let url = &rest[..len];
                    if url_has_authority_userinfo(url)
                        || url_has_sensitive_query(url)
                        || (mode == RedactionMode::Aggressive
                            && ["http", "https", "ws", "wss"]
                                .iter()
                                .any(|s| scheme.eq_ignore_ascii_case(s)))
                    {
                        replace(i, i + len, &redact_url(url));
                    }
                    i += len;
                    continue;
                }
            }
            match first {
                b'b' | b'B' => {
                    if let Some((start, end)) = match_http_auth(rest, &bytes[..i], mode) {
                        replace(i + start, i + end, "[REDACTED]");
                        i += end;
                        continue;
                    }
                }
                b'e' if rest.starts_with("eyJ") => {
                    if let Some(len) = match_verified_jwt(rest) {
                        replace(i, i + len, "[REDACTED_JWT]");
                        i += len;
                        continue;
                    }
                }
                b'A' if (rest.starts_with("AKIA") || rest.starts_with("ASIA"))
                    && rest.len() >= 20
                    && rest.as_bytes()[4..20]
                        .iter()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
                    && bytes.get(i + 20).is_none_or(|&b| !ascii_word(b)) =>
                {
                    replace(i, i + 20, "[REDACTED_KEY]");
                    i += 20;
                    continue;
                }
                _ => {}
            }
            if let Some(len) = match_vendor_key_prefix(rest) {
                replace(i, i + len, "[REDACTED_KEY]");
                i += len;
                continue;
            }
            if mode == RedactionMode::Aggressive {
                if let Some((value, consumed)) = match_sensitive_assignment(rest) {
                    replace(i + value.start, i + value.end, "[REDACTED]");
                    i += consumed;
                    continue;
                }
            }
        }
        if ascii_word(first) {
            i += 1;
            while i < bytes.len() && ascii_word(bytes[i]) {
                i += 1;
            }
        } else {
            i += 1;
            while !raw.is_char_boundary(i) {
                i += 1;
            }
        }
    }
    let Some(mut out) = out else {
        return raw.to_string();
    };
    out.push_str(&raw[last_copied..]);
    out
}

fn match_http_auth(rest: &str, prefix: &[u8], mode: RedactionMode) -> Option<(usize, usize)> {
    let bytes = rest.as_bytes();
    let bearer = bytes
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case(b"bearer "));
    let start = if bearer {
        7
    } else if bytes
        .get(..6)
        .is_some_and(|s| s.eq_ignore_ascii_case(b"basic "))
    {
        6
    } else {
        return None;
    };
    let end = start + token_end(&rest[start..]);
    let token = &rest[start..end];
    let redact = match (bearer, has_authorization_header_anchor(prefix)) {
        (true, true) => is_redactable_anchored_auth_token(token),
        (true, false) => {
            mode == RedactionMode::Aggressive && is_likely_unanchored_bearer_token(token)
        }
        (false, true) => is_redactable_anchored_basic_token(token),
        (false, false) => decode_basic_credentials(token).is_some(),
    };
    redact.then_some((start, end))
}

fn token_end(s: &str) -> usize {
    s.find(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | ',' | ';' | ')' | ']' | '}' | '`' | '<' | '>'
            )
    })
    .unwrap_or(s.len())
}

fn match_embedded_url(rest: &str) -> Option<(usize, &str)> {
    let b = rest.as_bytes();
    let first = *b.first()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    let max_scheme = b.len().min(24);
    let mut scheme_len = 1usize;
    while scheme_len < max_scheme {
        let c = b[scheme_len];
        if c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.') {
            scheme_len += 1;
        } else {
            break;
        }
    }
    if b.get(scheme_len..scheme_len + 3) != Some(b"://") {
        return None;
    }
    let scheme = &rest[..scheme_len];
    let after_sep = &rest[scheme_len + 3..];
    if after_sep.is_empty()
        || after_sep
            .chars()
            .next()
            .is_none_or(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']'))
    {
        return None;
    }
    let end = rest
        .find(|c: char| {
            c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']' | ',' | ';' | '`')
        })
        .unwrap_or(rest.len());
    Some((end, scheme))
}

fn url_has_authority_userinfo(url: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let authority_end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    authority.rfind('@').is_some_and(|at| at > 0)
}

fn url_has_sensitive_query(url: &str) -> bool {
    let without_frag = url.split('#').next().unwrap_or(url);
    let Some((_, query)) = without_frag.split_once('?') else {
        return false;
    };
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if v.is_empty() {
            continue;
        }
        let lower = k.to_ascii_lowercase();
        const SENSITIVE_QUERY_KEYS: &str = "key api_key apikey token access_token auth auth_token \
            secret password passwd pwd sig signature credential x-amz-security-token \
            x-amz-credential x-amz-signature";
        if SENSITIVE_QUERY_KEYS.split(' ').any(|k| k == lower)
            || lower.contains("secret")
            || lower.contains("token")
            || lower.contains("password")
            || lower.ends_with("_key")
        {
            return true;
        }
    }
    false
}

/// O(1)-byte ASCII reverse scan checking whether `prefix_bytes` ends with an HTTP
/// `Authorization:` / `Proxy-Authorization:` header (never slicing UTF-8 or allocating).
fn has_authorization_header_anchor(prefix_bytes: &[u8]) -> bool {
    let mut end = prefix_bytes.len();
    let mut saw_delim = false;
    let mut steps = 0usize;
    while end > 0 && steps < 16 {
        let b = prefix_bytes[end - 1];
        if matches!(b, b' ' | b'\t' | b'"' | b'\'') {
            end -= 1;
            steps += 1;
        } else if matches!(b, b':' | b'=') {
            saw_delim = true;
            end -= 1;
            steps += 1;
        } else {
            break;
        }
    }
    if !saw_delim {
        return false;
    }
    const HEADERS: &[&[u8]] = &[b"proxy-authorization", b"authorization"];
    for hdr in HEADERS {
        if end >= hdr.len() && prefix_bytes[end - hdr.len()..end].eq_ignore_ascii_case(hdr) {
            let before_ok = end == hdr.len()
                || !(prefix_bytes[end - hdr.len() - 1].is_ascii_alphanumeric()
                    || prefix_bytes[end - hdr.len() - 1] == b'_');
            if before_ok {
                return true;
            }
        }
    }
    false
}

fn is_placeholder_token(token: &str) -> bool {
    if token.starts_with(['$', '<', '[', '{']) {
        return true;
    }
    let lower = token.to_ascii_lowercase();
    const PLACEHOLDERS: &str = "placeholder changeme your_ your- example dummy redacted \
        replace_me replace-me not_set not-set unset";
    PLACEHOLDERS.split(' ').any(|p| lower.contains(p))
}

fn is_redactable_anchored_auth_token(token: &str) -> bool {
    token.len() >= 8 && !is_placeholder_token(token)
}

fn is_redactable_anchored_basic_token(token: &str) -> bool {
    token.len() >= 8
        && !is_placeholder_token(token)
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
}

fn is_likely_unanchored_bearer_token(token: &str) -> bool {
    if token.len() < 8 || is_placeholder_token(token) {
        return false;
    }
    // Reject pure ASCII alphabetic prose words like `Bearer Authentication`, `Bearer Token`,
    // `Bearer Middleware`; require at least one digit or token delimiter (`-`, `_`, `.`, `+`, `/`, `=`).
    token
        .bytes()
        .any(|b| b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'='))
}

/// Decode a candidate HTTP Basic auth base64 token via the locked `base64` crate and verify
/// that it decodes to printable ASCII `user:pass` credentials.
fn decode_basic_credentials(token: &str) -> Option<String> {
    if token.len() < 8 {
        return None;
    }
    if !token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
    {
        return None;
    }
    let bytes = if token.contains('=') {
        STANDARD
            .decode(token)
            .or_else(|_| URL_SAFE.decode(token))
            .ok()?
    } else {
        STANDARD_NO_PAD
            .decode(token)
            .or_else(|_| URL_SAFE_NO_PAD.decode(token))
            .ok()?
    };
    let decoded = String::from_utf8(bytes).ok()?;
    let (user, pass) = decoded.split_once(':')?;
    if pass.is_empty() && user.is_empty() {
        return None;
    }
    if !decoded
        .bytes()
        .all(|b| b.is_ascii_graphic() || b == b' ' || b == b'\t')
    {
        return None;
    }
    Some(decoded)
}

fn match_vendor_key_prefix(rest: &str) -> Option<usize> {
    let prefixes: &[&str] = match rest.as_bytes().first()? {
        b's' => &["sk-ant-", "sk-proj-", "sk_live_", "sk_test_", "sk-"],
        b'g' => &[
            "github_pat_",
            "glpat-",
            "ghp_",
            "gho_",
            "ghs_",
            "ghu_",
            "ghr_",
        ],
        b'p' => &["pk_live_", "pypi-"],
        b'x' => &["xoxb-", "xoxp-"],
        b'r' => &["rk_live_"],
        b'w' => &["whsec_"],
        b'A' => &["AIza"],
        b'n' => &["npm_"],
        b'h' => &["hf_"],
        _ => return None,
    };
    let pfx = prefixes.iter().copied().find(|p| rest.starts_with(p))?;
    let after = &rest[pfx.len()..];
    let tok_len = after
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        .count();
    if tok_len >= 12 {
        Some(pfx.len() + tok_len)
    } else {
        None
    }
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

fn decode_b64url_json_object(segment: &str) -> bool {
    let decoded = if segment.contains('=') {
        URL_SAFE.decode(segment)
    } else {
        URL_SAFE_NO_PAD.decode(segment)
    };
    let Ok(bytes) = decoded else {
        return false;
    };
    serde_json::from_slice::<serde_json::Value>(&bytes).is_ok_and(|v| v.is_object())
}

fn match_verified_jwt(rest: &str) -> Option<usize> {
    let b = rest.as_bytes();
    let is_b64url = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'=');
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
    let seg1 = &rest[..p1];
    let seg2 = &rest[seg2_start..seg2_start + p2];
    if !decode_b64url_json_object(seg1) || !decode_b64url_json_object(seg2) {
        return None;
    }
    Some(total)
}

fn is_sensitive_env_key_ascii(key: &str, fold_hyphen: bool) -> bool {
    // Each key is accepted either alone or after an underscore (e.g. ACCESS_TOKEN).
    const KEYS: &[&[u8]] = &[
        b"API_KEY",
        b"APIKEY",
        b"SECRET",
        b"SECRET_KEY",
        b"TOKEN",
        b"PASSWORD",
        b"PASSWD",
        b"PRIVATE_KEY",
    ];
    let fold = |b: u8| {
        if fold_hyphen && b == b'-' {
            b'_'
        } else {
            b.to_ascii_uppercase()
        }
    };
    let bytes = key.as_bytes();
    KEYS.iter().any(|&suffix| {
        let Some(start) = bytes.len().checked_sub(suffix.len()) else {
            return false;
        };
        (start == 0 || fold(bytes[start - 1]) == b'_')
            && bytes[start..]
                .iter()
                .copied()
                .map(fold)
                .eq(suffix.iter().copied())
    })
}

/// Returns `true` when an unquoted value clearly looks like a source-code variable, type name,
/// or dotted property access (`decision_token`, `barToken`, `SecretString`, `config.api_key`)
/// rather than a real credential with digits/delimiters/entropy.
fn looks_like_code_identifier(key: &str, val: &str, has_spaces_around_op: bool) -> bool {
    if match_verified_jwt(val).is_some() {
        return false;
    }
    let b = val.as_bytes();
    let Some(&first) = b.first() else {
        return true;
    };
    // Dotted identifier chain such as `self.token`, `config.api_key`, `req.auth.token`.
    if val.contains('.') {
        let all_ident_parts = val.split('.').all(|part| {
            let pb = part.as_bytes();
            !pb.is_empty()
                && (pb[0].is_ascii_alphabetic() || pb[0] == b'_')
                && pb.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
        });
        if all_ident_parts {
            return true;
        }
    }
    let has_digit = b.iter().any(u8::is_ascii_digit);
    let has_symbol = b.iter().any(|c| !c.is_ascii_alphanumeric() && *c != b'_');
    if has_digit || has_symbol {
        return false;
    }
    // Pure lowercase snake_case identifier (e.g. `decision_token`, `bar_token`, `user_secret`):
    if val.contains('_') && b.iter().all(|c| c.is_ascii_lowercase() || *c == b'_') {
        return true;
    }
    // Pure ASCII alphabetic word with NO digits/symbols/underscores:
    // - camelCase / PascalCase identifiers (`decisionToken`, `barToken`, `SecretString`) are code!
    // - lowercase identifiers in spaced code assignments (`foo_token = someident`) or with
    //   non-ALL_CAPS keys (`api_key: someident`) are code; tight ALL_CAPS env assignments like
    //   `DB_PASSWORD=supersecretpw` still redact.
    if first.is_ascii_alphabetic() && b.iter().all(u8::is_ascii_alphabetic) {
        let has_upper = b.iter().any(u8::is_ascii_uppercase);
        let has_lower = b.iter().any(u8::is_ascii_lowercase);
        if has_upper && has_lower {
            return true;
        }
        let key_is_all_caps_env = key
            .bytes()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_');
        if has_spaces_around_op || !key_is_all_caps_env {
            return true;
        }
    }
    false
}

fn is_likely_secret_assignment_value(
    key: &str,
    val: &str,
    quoted: bool,
    has_spaces_around_op: bool,
) -> bool {
    if val.len() < 8 {
        return false;
    }
    if is_placeholder_token(val) {
        return false;
    }
    if val.contains("::") || val.contains("->") || (!quoted && val.contains(['(', '<', '>'])) {
        return false;
    }
    let first = val.as_bytes()[0];
    if val.bytes().all(|b| b == first) {
        return false;
    }
    if !quoted && val.len() < 16 && val.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if !quoted && looks_like_code_identifier(key, val, has_spaces_around_op) {
        return false;
    }
    true
}

fn scan_quoted_string(after_open_quote: &str, quote: char) -> (usize, bool) {
    let mut end = 0usize;
    let mut escaped = false;
    let mut closed = false;
    for (idx, ch) in after_open_quote.char_indices() {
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
    (end, closed)
}

fn redact_assignment_value(
    rest: &str,
    pos: usize,
    key: &str,
    has_spaces: bool,
    allow_unquoted: bool,
    stop_hash: bool,
) -> Option<(std::ops::Range<usize>, usize)> {
    let after = &rest[pos..];
    let first_val = *after.as_bytes().first()?;
    if first_val == b'"' || first_val == b'\'' {
        let quote = first_val as char;
        let inner = &after[1..];
        let (end, closed) = scan_quoted_string(inner, quote);
        let val = &inner[..end];
        if !is_likely_secret_assignment_value(key, val, true, has_spaces) {
            return None;
        }
        let start = pos + 1;
        Some((start..start + end, start + end + usize::from(closed)))
    } else if allow_unquoted {
        let val_len = after
            .find(|c: char| {
                c.is_whitespace()
                    || matches!(c, ';' | ',' | ')' | ']' | '}' | '"' | '\'')
                    || (stop_hash && c == '#')
            })
            .unwrap_or(after.len());
        let val = &after[..val_len];
        if !is_likely_secret_assignment_value(key, val, false, has_spaces) {
            return None;
        }
        Some((pos..pos + val_len, pos + val_len))
    } else {
        None
    }
}

fn match_sensitive_assignment(rest: &str) -> Option<(std::ops::Range<usize>, usize)> {
    let b = rest.as_bytes();
    let first = *b.first()?;
    let quoted = matches!(first, b'"' | b'\'');
    if !quoted && !first.is_ascii_alphabetic() && first != b'_' {
        return None;
    }
    let start = usize::from(quoted);
    let mut end = start;
    while end < b.len() && (ascii_word(b[end]) || b[end] == b'-') {
        end += 1;
    }
    if end == start || (quoted && b.get(end) != Some(&first)) {
        return None;
    }
    let key = &rest[start..end];
    let skip_spaces = |mut pos: usize| {
        while matches!(b.get(pos), Some(b' ' | b'\t')) {
            pos += 1;
        }
        pos
    };
    let op = skip_spaces(end + usize::from(quoted));
    let yaml = match (quoted, b.get(op)?) {
        (true, b':') => false,
        (false, b'=') if !matches!(b.get(op + 1), Some(b'=' | b'>')) && !key.contains('-') => false,
        (false, b':') if matches!(b.get(op + 1), Some(b' ' | b'\t')) => true,
        _ => return None,
    };
    if !is_sensitive_env_key_ascii(key, quoted || yaml) {
        return None;
    }
    let pos = skip_spaces(op + 1);
    let has_spaces = !quoted && (op > end || pos > op + 1);
    redact_assignment_value(rest, pos, key, has_spaces, !quoted, yaml)
}

fn percent_encode_secret(input: &[u8], upper: bool, encode_all: bool, space_plus: bool) -> String {
    let hex = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut out = String::with_capacity(input.len() * 3);
    for &b in input {
        if !encode_all && (b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')) {
            out.push(b as char);
        } else if !encode_all && space_plus && b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push(hex[(b >> 4) as usize] as char);
            out.push(hex[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn json_escape_secret(s: &str, slash_mode: u8, unicode_mode: u8, upper: bool) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '/' if slash_mode == 1 => out.push_str("\\/"),
            '/' if slash_mode == 2 => out.push_str(if upper { "\\u002F" } else { "\\u002f" }),
            '+' if unicode_mode >= 2 => out.push_str(if upper { "\\u002B" } else { "\\u002b" }),
            '=' if unicode_mode >= 2 => out.push_str(if upper { "\\u003D" } else { "\\u003d" }),
            '<' if unicode_mode >= 1 => out.push_str(if upper { "\\u003C" } else { "\\u003c" }),
            '>' if unicode_mode >= 1 => out.push_str(if upper { "\\u003E" } else { "\\u003e" }),
            '&' if unicode_mode >= 1 => out.push_str("\\u0026"),
            _ => out.push(ch),
        }
    }
    out
}

fn html_escape_secret(s: &str, apos: &str, slash: Option<&str>) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str(apos),
            '/' => out.push_str(slash.unwrap_or("/")),
            _ => out.push(ch),
        }
    }
    out
}

/// Scrub all reflected occurrences of known `secrets` (each `>= 4` bytes) from `text`, replacing
/// every match with `replacement` and returning `(scrubbed_text, total_replacements)`.
///
/// Covers raw, full and RFC 3986 percent-encoded (upper/lowercase), all 4 `base64` encodings
/// (`STANDARD`, `STANDARD_NO_PAD`, `URL_SAFE`, `URL_SAFE_NO_PAD`), JSON-escaped (`\/`, `\\`, `\"`,
/// `\u002f`/`\u002F`, `\u002b`/`\u002B`, `\u003d`/`\u003D`, `\u003c`/`\u003C`, `\u003e`/`\u003E`,
/// `\u0026`), and HTML-escaped (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&#x27;`, `&#x2F;`, `&#39;`,
/// `&#47;`) variants, deduplicated and matched longest-first in a single UTF-8-safe pass.
pub fn redact_known_secrets(text: &str, secrets: &[&str], replacement: &str) -> (String, usize) {
    if text.is_empty() || secrets.is_empty() {
        return (text.to_string(), 0);
    }
    let mut set = BTreeSet::new();
    for &secret in secrets {
        if secret.len() < 4 {
            continue;
        }
        let raw = secret.as_bytes();
        set.insert(secret.to_string());
        for (upper, encode_all) in [(true, true), (false, true), (true, false), (false, false)] {
            set.insert(percent_encode_secret(raw, upper, encode_all, false));
        }
        if raw.contains(&b' ') {
            set.insert(percent_encode_secret(raw, true, false, true));
            set.insert(percent_encode_secret(raw, false, false, true));
        }
        set.insert(STANDARD.encode(raw));
        set.insert(STANDARD_NO_PAD.encode(raw));
        set.insert(URL_SAFE.encode(raw));
        set.insert(URL_SAFE_NO_PAD.encode(raw));
        for (sm, um, up) in [
            (0, 0, false),
            (1, 0, false),
            (0, 1, false),
            (0, 1, true),
            (2, 2, false),
            (2, 2, true),
            (0, 2, false),
            (0, 2, true),
        ] {
            set.insert(json_escape_secret(secret, sm, um, up));
        }
        for (apos, slash) in [
            ("&#x27;", Some("&#x2F;")),
            ("&#x27;", Some("&#x2f;")),
            ("&#39;", Some("&#47;")),
            ("&#x27;", None),
            ("&#39;", None),
        ] {
            set.insert(html_escape_secret(secret, apos, slash));
        }
    }
    let mut variants: Vec<String> = set.into_iter().filter(|v| !v.is_empty()).collect();
    if variants.is_empty() {
        return (text.to_string(), 0);
    }
    variants.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    let mut out = String::with_capacity(text.len());
    let (mut i, mut count) = (0usize, 0usize);
    while i < text.len() {
        let rest = &text[i..];
        if let Some(len) = variants
            .iter()
            .find_map(|v| rest.starts_with(v).then_some(v.len()))
        {
            out.push_str(replacement);
            i += len;
            count += 1;
        } else if let Some(ch) = rest.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    (out, count)
}
