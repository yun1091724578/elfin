//! Parse CLI flags into typed sandbox operations and validate Phase 3B egress/broker CLI specs.
use elfin_ir::{
    extract_safe_https_host, is_safe_https_default_origin, SandboxModeKind, SandboxNetworkMode,
};
pub use elfin_sandbox::command::{Action, SandboxCommand};
use elfin_sandbox::command::{Group, Operation};
use elfin_sandbox::{is_public_ip, CredentialPreset};
use std::ffi::{OsStr, OsString};
use std::net::IpAddr;
use std::path::PathBuf;

const MAX_ROUTE_ID_LEN: usize = 32;

/// Parsed syntax of one `--sandbox-credential <spec>` argument (holds ONLY the env var name,
/// never the real secret value).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ParsedCredentialSpec {
    Preset {
        preset: CredentialPreset,
        env_var: String,
    },
    Explicit {
        id: String,
        origin: String,
        env_var: String,
        auth_header: String,
        auth_prefix: String,
    },
}

fn is_valid_hostname_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Normalize and validate one `--sandbox-allow-domain <domain>` value.
///
/// Accepts exact domains (`crates.io`) and single-leading-wildcard domains (`*.npmjs.org`),
/// stripping the leading `*.` so the canonical base domain works with `EgressProxyPolicy`
/// (`host_matches` matches exact host and subdomains without `*`). Rejects malformed,
/// multi-wildcard, URL-like, or local hostnames fail-closed.
pub fn normalize_allow_domain(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err("--sandbox-allow-domain must not be empty".into());
    }
    let candidate = trimmed.strip_prefix("*.").unwrap_or(&trimmed);
    if candidate.is_empty()
        || candidate.len() > 253
        || candidate.starts_with('.')
        || candidate.ends_with('.')
        || candidate.contains('*')
        || candidate.contains("://")
        || candidate.contains('/')
        || candidate.contains(':')
        || candidate.contains('@')
        || candidate
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
        || !candidate.split('.').all(is_valid_hostname_label)
    {
        return Err(format!(
            "invalid --sandbox-allow-domain `{raw}` (expected domain like `crates.io` or `*.npmjs.org`)"
        ));
    }
    if candidate == "localhost" || candidate.ends_with(".localhost") {
        return Err(format!(
            "invalid --sandbox-allow-domain `{raw}`: loopback/local domains are forbidden"
        ));
    }
    if candidate.parse::<IpAddr>().is_ok() {
        return Err(format!(
            "invalid --sandbox-allow-domain `{raw}`: raw IP literals are not allowed"
        ));
    }
    Ok(candidate.to_string())
}

/// Validate and canonicalize one `--sandbox-allow-preset <name>` value.
pub fn parse_allow_preset(raw: &str) -> Result<String, String> {
    CredentialPreset::parse(raw)
        .map(|p| p.as_str().to_string())
        .ok_or_else(|| {
            format!(
                "invalid --sandbox-allow-preset `{raw}` (expected: rust, node, python, or github)"
            )
        })
}

fn is_valid_route_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ROUTE_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn is_valid_env_var_name(name: &str) -> bool {
    !name.is_empty()
        && !name.as_bytes()[0].is_ascii_digit()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_http_token_byte(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
            | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
    )
}

fn validate_auth_header(header: &str) -> Result<(), String> {
    if header.is_empty() || header.len() > 128 || !header.bytes().all(is_http_token_byte) {
        return Err(format!("invalid --sandbox-credential header `{header}`"));
    }
    let lower = header.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "host"
            | "content-length"
    ) {
        return Err(format!(
            "invalid --sandbox-credential header `{header}`: hop-by-hop or framing headers are forbidden"
        ));
    }
    Ok(())
}

pub(crate) fn parse_credential_spec(raw: &str) -> Result<ParsedCredentialSpec, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("--sandbox-credential must not be empty".into());
    }
    if let Some((id_raw, rhs)) = trimmed.split_once('=') {
        let id = id_raw.trim().to_ascii_lowercase();
        if !is_valid_route_id(&id) {
            return Err(format!(
                "invalid --sandbox-credential route id `{id_raw}` (expected [a-z0-9_-]{{1,32}})"
            ));
        }
        let Some((origin_raw, tail)) = rhs.rsplit_once('@') else {
            return Err(format!(
                "invalid --sandbox-credential `{raw}` (expected `<id>=<https://origin>@<ENV_VAR>[:<header>[:<scheme>]]`)"
            ));
        };
        let origin = origin_raw.trim();
        if origin.contains('?') || origin.contains('#') || !is_safe_https_default_origin(origin) {
            return Err(format!(
                "invalid --sandbox-credential origin `{origin}`: must be a safe default https:// origin on port 443 without userinfo, query, fragment, or local host"
            ));
        }
        let host = extract_safe_https_host(origin).ok_or_else(|| {
            format!(
                "invalid --sandbox-credential origin `{origin}`: cannot extract safe HTTPS host"
            )
        })?;
        let host_unbracketed = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&host);
        if let Ok(ip) = host_unbracketed.parse::<IpAddr>() {
            if !is_public_ip(ip) {
                return Err(format!(
                    "invalid --sandbox-credential origin `{origin}`: non-public IP literal {ip} is forbidden"
                ));
            }
        }

        let parts: Vec<&str> = tail.split(':').collect();
        if parts.len() > 3 {
            return Err(format!(
                "invalid --sandbox-credential `{raw}`: expected `<ENV_VAR>[:<header>[:<scheme>]]`"
            ));
        }
        let env_var = parts[0].trim();
        if !is_valid_env_var_name(env_var) {
            return Err(format!(
                "invalid --sandbox-credential env var `{env_var}` (expected [A-Za-z_][A-Za-z0-9_]*)"
            ));
        }
        let auth_header = if parts.len() >= 2 {
            let h = parts[1].trim();
            validate_auth_header(h)?;
            h.to_string()
        } else {
            "authorization".to_string()
        };
        let auth_prefix = if parts.len() == 3 {
            let scheme = parts[2].trim();
            if scheme.contains(['\r', '\n', '\0']) {
                return Err(
                    "invalid --sandbox-credential scheme: CR, LF, and NUL are forbidden".into(),
                );
            }
            if scheme.is_empty() {
                String::new()
            } else {
                format!("{scheme} ")
            }
        } else {
            "Bearer ".to_string()
        };

        Ok(ParsedCredentialSpec::Explicit {
            id,
            origin: origin.trim_end_matches('/').to_string(),
            env_var: env_var.to_string(),
            auth_header,
            auth_prefix,
        })
    } else {
        let Some((preset_raw, env_raw)) = trimmed.split_once('@') else {
            return Err(format!(
                "invalid --sandbox-credential `{raw}` (expected `<preset>@<ENV_VAR>` or `<id>=<https://origin>@<ENV_VAR>[:<header>[:<scheme>]]`)"
            ));
        };
        if env_raw.contains('@') {
            return Err(format!(
                "invalid --sandbox-credential `{raw}`: unexpected extra `@`"
            ));
        }
        let preset = CredentialPreset::parse(preset_raw).ok_or_else(|| {
            format!(
                "unknown --sandbox-credential preset `{preset_raw}` (expected: rust, node/npm, python/pypi, or github)"
            )
        })?;
        let env_var = env_raw.trim();
        if !is_valid_env_var_name(env_var) {
            return Err(format!(
                "invalid --sandbox-credential env var `{env_var}` (expected [A-Za-z_][A-Za-z0-9_]*)"
            ));
        }
        Ok(ParsedCredentialSpec::Preset {
            preset,
            env_var: env_var.to_string(),
        })
    }
}

/// Validate `--sandbox-credential <spec>` syntax at CLI parse time (never reads host secrets yet).
pub fn validate_credential_spec(raw: &str) -> Result<(), String> {
    parse_credential_spec(raw).map(|_| ())
}

/// Fail-closed validation for Phase 3B proxy/credential CLI flag combinations.
pub(crate) fn validate_proxy_flag_combination(
    has_any_proxy_flags: bool,
    sandbox_allow_network_explicit: bool,
    sandbox_network: &SandboxNetworkMode,
    sandbox_mode: SandboxModeKind,
) -> Result<(), String> {
    if !has_any_proxy_flags {
        return Ok(());
    }
    if sandbox_allow_network_explicit || *sandbox_network == SandboxNetworkMode::HostUnrestricted {
        return Err(
            "--sandbox-allow-network cannot be combined with --sandbox-allow-domain, --sandbox-allow-preset, --sandbox-credential, or --sandbox-allow-advisory-proxy (choose either unrestricted network or loopback egress proxy)".into(),
        );
    }
    if sandbox_mode == SandboxModeKind::Off {
        return Err(
            "--sandbox-allow-domain, --sandbox-allow-preset, --sandbox-credential, and --sandbox-allow-advisory-proxy require the in-place workspace sandbox and cannot be combined with --no-sandbox, --sandbox-mode off, or --no-tools".into(),
        );
    }
    Ok(())
}

/// Parse standalone `--sandbox-enable-loopback [dir]` arguments into a workspace path.
pub(crate) fn parse_enable_loopback_workspace(args: Vec<String>) -> Result<PathBuf, String> {
    match args.as_slice() {
        [_flag] => Ok(PathBuf::from(".")),
        [_flag, dir] => {
            let trimmed = dir.trim();
            if trimmed.is_empty() || trimmed.starts_with('-') {
                return Err(
                    "--sandbox-enable-loopback expects an optional workspace directory (cannot be combined with other flags)".into(),
                );
            }
            Ok(PathBuf::from(dir))
        }
        _ => Err("--sandbox-enable-loopback accepts at most one workspace directory".into()),
    }
}

/// Parse standalone `--internal-proxy-bridge <unix-socket> -- <program> [args...]` from OS args.
pub(crate) fn parse_internal_proxy_bridge_parts<I>(
    iter: I,
) -> Result<(PathBuf, OsString, Vec<OsString>), String>
where
    I: IntoIterator<Item = OsString>,
{
    let mut it = iter.into_iter();
    let _flag = it.next();
    let Some(sock) = it.next() else {
        return Err("--internal-proxy-bridge requires <unix-socket> -- <program> [args...]".into());
    };
    if sock.is_empty() || sock == OsStr::new("--") {
        return Err("--internal-proxy-bridge requires a non-empty <unix-socket> path".into());
    }
    let Some(sep) = it.next() else {
        return Err("--internal-proxy-bridge requires `-- <program> [args...]`".into());
    };
    if sep != OsStr::new("--") {
        return Err("--internal-proxy-bridge expects `--` separator after <unix-socket>".into());
    }
    let Some(program) = it.next() else {
        return Err("--internal-proxy-bridge requires <program> after `--`".into());
    };
    if program.is_empty() {
        return Err("--internal-proxy-bridge <program> must not be empty".into());
    }
    let args: Vec<OsString> = it.collect();
    Ok((PathBuf::from(sock), program, args))
}

fn is_terminal_unsafe_json_unicode(c: char) -> bool {
    let u = c as u32;
    matches!(
        u,
        0x007F..=0x009F     // DEL + C1 control characters (8-bit CSI/OSC/DCS)
            | 0x061C        // Arabic Letter Mark
            | 0x200E..=0x200F // LRM, RLM
            | 0x202A..=0x202E // Bidi embeddings & overrides (Trojan Source)
            | 0x2066..=0x2069 // Bidi isolates
            | 0xE0000..=0xE007F // Unicode Tag characters
    )
}

/// Escape Unicode Bidi/Tag and C1 control characters inside serialized JSON strings using valid
/// JSON `\uXXXX` (and UTF-16 surrogate pair) escapes so terminal output (`--sandbox-diff`) stays
/// both 100% lossless JSON and immune to Trojan-Source/escape terminal injection.
fn escape_terminal_unsafe_json_unicode(json: &str) -> String {
    if !json.chars().any(is_terminal_unsafe_json_unicode) {
        return json.to_string();
    }
    let mut out = String::with_capacity(json.len() + 16);
    for ch in json.chars() {
        if is_terminal_unsafe_json_unicode(ch) {
            let mut buf = [0u16; 2];
            for unit in ch.encode_utf16(&mut buf) {
                let _ = std::fmt::Write::write_fmt(&mut out, format_args!("\\u{unit:04x}"));
            }
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn format_output(value: &serde_json::Value, pretty: bool) -> String {
    if pretty {
        let raw = serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string());
        escape_terminal_unsafe_json_unicode(&raw)
    } else {
        value.to_string()
    }
}

pub(crate) fn is_subcommand(flag: &str) -> bool {
    matches!(
        flag,
        "--sandbox-create"
            | "--sandbox-status"
            | "--sandbox-plan"
            | "--sandbox-apply"
            | "--sandbox-rollback"
            | "--sandbox-accept"
            | "--sandbox-import"
            | "--sandbox-diff"
            | "--sandbox-fetch"
    )
}

pub(crate) fn parse(args: Vec<String>) -> Result<SandboxCommand, String> {
    if args
        .iter()
        .skip(1)
        .any(|v| v.trim().is_empty() || v.starts_with("--"))
    {
        return Err("empty sandbox argument or unexpected flag".into());
    }
    let [flag, root, rest @ ..] = args.as_slice() else {
        return Err("missing sandbox directory".into());
    };
    let valid_token = |t: &str| t.len() == 64 && t.bytes().all(|c| c.is_ascii_hexdigit());
    let operation = match (flag.as_str(), rest) {
        ("--sandbox-create", [source, files @ ..]) if !files.is_empty() => {
            Operation::Create(source.into(), files.to_vec())
        }
        ("--sandbox-status", []) => Operation::Status,
        ("--sandbox-plan", files) => Operation::Group(Group::Plan(files.to_vec())),
        ("--sandbox-apply", [token]) if valid_token(token) => {
            Operation::Group(Group::Apply(token.clone()))
        }
        ("--sandbox-rollback", [token]) if valid_token(token) => {
            Operation::Group(Group::Rollback(token.clone()))
        }
        ("--sandbox-accept", [token]) if valid_token(token) => {
            Operation::Group(Group::Accept(token.clone()))
        }
        ("--sandbox-import", [source, files @ ..]) if !files.is_empty() => {
            Operation::Import(source.into(), files.to_vec())
        }
        ("--sandbox-diff", []) => Operation::Review(Action::Diff(None)),
        ("--sandbox-diff", [name]) => Operation::Review(Action::Diff(Some(name.clone()))),
        ("--sandbox-apply", [name, token]) => {
            Operation::Review(Action::Apply(name.clone(), token.clone()))
        }
        ("--sandbox-rollback", [name, token]) => {
            Operation::Review(Action::Rollback(name.clone(), token.clone()))
        }
        ("--sandbox-fetch", [url, hash, name]) => {
            Operation::Fetch(url.clone(), hash.clone(), name.clone())
        }
        _ => return Err("invalid sandbox command, see --help".into()),
    };
    Ok(SandboxCommand {
        root: root.into(),
        operation,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mutation_requires_an_explicit_file_and_review_token() {
        for input in [
            "--sandbox-import root project a",
            "--sandbox-diff root",
            "--sandbox-apply root a token",
            "--sandbox-rollback root a token",
            "--sandbox-fetch root url hash a",
        ] {
            assert!(parse(input.split_whitespace().map(str::to_owned).collect()).is_ok());
        }
        for input in [
            "--sandbox-apply root a",
            "--sandbox-rollback root",
            "--sandbox-import root project",
            "--sandbox-diff root a b",
            "--sandbox-diff root --json",
        ] {
            assert!(parse(input.split_whitespace().map(str::to_owned).collect()).is_err());
        }
    }

    #[test]
    fn format_output_pretty_prints_on_tty_and_stays_compact_for_pipes() {
        let val = serde_json::json!({"revision": 0, "token": "abc"});
        let compact = format_output(&val, false);
        assert!(!compact.contains('\n'));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&compact).unwrap(),
            val
        );

        let pretty = format_output(&val, true);
        assert!(pretty.contains('\n'));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&pretty).unwrap(),
            val
        );

        // Terminal output (`pretty = true`) escapes Bidi overrides, Unicode Tags, and C1 controls
        // as valid JSON `\uXXXX` escapes while remaining lossless JSON.
        let dirty = serde_json::json!({
            "diff": "safe\u{202E}trojan\u{2066}iso\u{2069}\u{E0041}\u{009B}2J"
        });
        let safe_tty = format_output(&dirty, true);
        assert!(
            !safe_tty.contains('\u{202E}')
                && !safe_tty.contains('\u{2066}')
                && !safe_tty.contains('\u{2069}')
                && !safe_tty.contains('\u{E0041}')
                && !safe_tty.contains('\u{009B}'),
            "pretty terminal output must escape Bidi/Tag/C1 chars: {safe_tty:?}"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&safe_tty).unwrap(),
            dirty
        );
    }

    #[test]
    fn phase3b_proxy_and_loopback_flags_are_not_hijacked_as_offline_subcommands() {
        for flag in [
            "--sandbox-allow-domain",
            "--sandbox-allow-preset",
            "--sandbox-credential",
            "--sandbox-allow-advisory-proxy",
            "--sandbox-enable-loopback",
            "--internal-proxy-bridge",
        ] {
            assert!(
                !is_subcommand(flag),
                "`{flag}` must not be hijacked by sandbox_command::is_subcommand"
            );
        }
    }

    #[test]
    fn normalize_allow_domain_handles_exact_and_single_leading_wildcard() {
        assert_eq!(normalize_allow_domain("crates.io").unwrap(), "crates.io");
        assert_eq!(normalize_allow_domain("*.npmjs.org").unwrap(), "npmjs.org");
        assert_eq!(
            normalize_allow_domain("  API.GitHub.COM ").unwrap(),
            "api.github.com"
        );
        for bad in [
            "",
            "   ",
            "*",
            "*.",
            "*.*.npmjs.org",
            "foo.*.org",
            ".crates.io",
            "crates.io.",
            "https://crates.io",
            "crates.io:443",
            "localhost",
            "sub.localhost",
            "127.0.0.1",
            "8.8.8.8",
        ] {
            assert!(
                normalize_allow_domain(bad).is_err(),
                "expected error for `{bad}`"
            );
        }
    }

    #[test]
    fn parse_credential_spec_supports_preset_and_explicit_forms() {
        assert_eq!(
            parse_credential_spec("github@GITHUB_TOKEN").unwrap(),
            ParsedCredentialSpec::Preset {
                preset: CredentialPreset::Github,
                env_var: "GITHUB_TOKEN".to_string(),
            }
        );
        assert_eq!(
            parse_credential_spec("npm@NPM_TOKEN").unwrap(),
            ParsedCredentialSpec::Preset {
                preset: CredentialPreset::Node,
                env_var: "NPM_TOKEN".to_string(),
            }
        );
        assert_eq!(
            parse_credential_spec("rust@CARGO_REGISTRY_TOKEN").unwrap(),
            ParsedCredentialSpec::Preset {
                preset: CredentialPreset::Rust,
                env_var: "CARGO_REGISTRY_TOKEN".to_string(),
            }
        );
        assert_eq!(
            parse_credential_spec("custom=https://api.example.com@MY_TOKEN").unwrap(),
            ParsedCredentialSpec::Explicit {
                id: "custom".to_string(),
                origin: "https://api.example.com".to_string(),
                env_var: "MY_TOKEN".to_string(),
                auth_header: "authorization".to_string(),
                auth_prefix: "Bearer ".to_string(),
            }
        );
        assert_eq!(
            parse_credential_spec("anthropic=https://api.anthropic.com@ANTHROPIC_KEY:x-api-key:")
                .unwrap(),
            ParsedCredentialSpec::Explicit {
                id: "anthropic".to_string(),
                origin: "https://api.anthropic.com".to_string(),
                env_var: "ANTHROPIC_KEY".to_string(),
                auth_header: "x-api-key".to_string(),
                auth_prefix: String::new(),
            }
        );
        assert_eq!(
            parse_credential_spec("svc=https://api.example.com:443@TOK:authorization:Token")
                .unwrap(),
            ParsedCredentialSpec::Explicit {
                id: "svc".to_string(),
                origin: "https://api.example.com:443".to_string(),
                env_var: "TOK".to_string(),
                auth_header: "authorization".to_string(),
                auth_prefix: "Token ".to_string(),
            }
        );

        for bad in [
            "",
            "unknown@TOK",
            "github@",
            "github@1BAD",
            "bad/id=https://api.example.com@TOK",
            "custom=http://api.example.com@TOK",
            "custom=https://localhost@TOK",
            "custom=https://127.0.0.1@TOK",
            "custom=https://10.0.0.1@TOK",
            "custom=https://api.example.com:8443@TOK",
            "custom=https://user:pass@api.example.com@TOK",
            "custom=https://api.example.com?x=1@TOK",
            "custom=https://api.example.com@TOK:host",
            "custom=https://api.example.com@TOK::Bearer",
            "custom=https://api.example.com@TOK:a:b:c",
        ] {
            assert!(
                parse_credential_spec(bad).is_err(),
                "expected error for `{bad}`"
            );
        }
    }
}
