use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use elfin_ir::{redact_high_confidence_secrets, redact_known_secrets, redact_secrets_in_text};

#[test]
fn assignment_syntax_preserves_spacing_quotes_and_original_key_case() {
    let raw = concat!(
        "中文 TOKEN \t  =  \t'abc123456';PASSWORD=\"pass123456\"\n",
        "\"client-secret\"\t  : \t\"correct123\",'Api-Key' :  'secret987'\n",
        "db-password \t: \tvalue9876#注释\n",
        "TOKEN=supersecretpw token=supersecretpw",
    );
    assert_eq!(redact_high_confidence_secrets(raw), raw);
    assert_eq!(
        redact_secrets_in_text(raw),
        concat!(
            "中文 TOKEN \t  =  \t'[REDACTED]';PASSWORD=\"[REDACTED]\"\n",
            "\"client-secret\"\t  : \t\"[REDACTED]\",'Api-Key' :  '[REDACTED]'\n",
            "db-password \t: \t[REDACTED]#注释\n",
            "TOKEN=[REDACTED] token=supersecretpw",
        )
    );
    let safe = "中文 hello_word-123 😀 TOKEN == value9876 TOKEN=>abc123456 token:abc123456 'token\": 'abc123456' foo_token = decision_token;";
    assert_eq!(redact_high_confidence_secrets(safe), safe);
    assert_eq!(redact_secrets_in_text(safe), safe);
}

#[test]
fn adjacent_credentials_and_pem_after_word_are_redacted_in_both_modes() {
    let raw = "前x-----BEGIN PRIVATE KEY-----\nYWJjZA==\n-----END PRIVATE KEY-----sk-ant-123456789abc,ghp_123456789abc后";
    for redact in [redact_high_confidence_secrets, redact_secrets_in_text] {
        assert_eq!(
            redact(raw),
            "前x[REDACTED_PRIVATE_KEY][REDACTED_KEY],[REDACTED_KEY]后"
        );
        assert_eq!(
            redact("sk-ant-12345678 sk-proj-12345678"),
            "sk-ant-12345678 sk-proj-12345678"
        );
    }
}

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
    for out in [
        redact_high_confidence_secrets(pem),
        redact_secrets_in_text(pem),
    ] {
        assert!(out.contains("[REDACTED_PRIVATE_KEY]"), "{out}");
        assert!(!out.contains("MIIEpAIBAAKCAQEA"), "{out}");
        assert!(
            out.starts_with("prefix\n") && out.ends_with("\nsuffix"),
            "{out}"
        );
    }

    let truncated = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n\nnext";
    let out_trunc = redact_high_confidence_secrets(truncated);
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
    assert_eq!(
        redact_high_confidence_secrets(&format!("jwt {jwt};")),
        "jwt [REDACTED_JWT];"
    );
    let out_jwt_kv = redact_secrets_in_text(&format!("token={jwt};"));
    assert_eq!(out_jwt_kv, "token=[REDACTED];");

    // Invalid base64/non-JSON eyJ string must NOT be falsely redacted as JWT.
    let fake_jwt = "eyJnot_json_at_all.eyJalso_not_json.1234567890abcdef";
    assert_eq!(redact_high_confidence_secrets(fake_jwt), fake_jwt);

    for aws in ["AKIAIOSFODNN7EXAMPLE", "ASIA1234567890ABCDEF"] {
        let out = redact_high_confidence_secrets(&format!("aws={aws}"));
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
        let out = redact_high_confidence_secrets(&format!("found {tok} here"));
        assert_eq!(out, "found [REDACTED_KEY] here", "failed for {tok}");
    }

    // Anchored and verified Basic auth headers redacted while prose stays untouched.
    assert_eq!(
        redact_high_confidence_secrets("Authorization: Basic dXNlcjpwYXNz"),
        "Authorization: Basic [REDACTED]"
    );
    assert_eq!(
        redact_high_confidence_secrets("Authorization: Bearer tok_live_987654321"),
        "Authorization: Bearer [REDACTED]"
    );
    assert_eq!(
        redact_secrets_in_text("Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="),
        "Basic [REDACTED]"
    );
    // Critical prose regression: `Basic TypeScript` and `Bearer Authentication` untouched!
    let prose = "Basic TypeScript guide for Bearer Authentication and Basic Configuration.";
    assert_eq!(redact_high_confidence_secrets(prose), prose);
    assert_eq!(redact_secrets_in_text(prose), prose);
}

#[test]
fn high_confidence_redacts_all_scheme_credential_urls_without_corrupting_source_code() {
    let code = concat!(
        "let permission_token = decision_token;\n",
        "let apiToken = userToken;\n",
        "let api_key = config.api_key;\n",
        "struct Config { api_key: Option<String>, secret_token: SecretString }\n",
        "// Docs: https://doc.rust-lang.org/std/?search=vec\n",
        "// Basic TypeScript with Bearer Authentication\n",
        "const DB = \"postgres://admin:s3cr3t@db.internal:5432/prod\";\n",
        "const PG = \"postgresql://app:pw99@pg.local/db\";\n",
        "const REDIS = \"redis://:redispass123@cache:6379/0\";\n",
        "const REDISS = \"rediss://user:tls_pass@cache:6380/0\";\n",
        "const MYSQL = \"mysql://root:my_sql_pw@127.0.0.1:3306/app\";\n",
        "const MONGO = \"mongodb://svc:mongo_pw@mongo:27017/app\";\n",
        "const AMQP = \"amqp://guest:rabbit_pw@broker:5672/vhost\";\n",
        "const KEY = \"sk-ant-1234567890abcdef\";\n",
    );
    let out = redact_high_confidence_secrets(code);
    assert!(
        out.contains("let permission_token = decision_token;"),
        "{out}"
    );
    assert!(out.contains("let apiToken = userToken;"), "{out}");
    assert!(out.contains("let api_key = config.api_key;"), "{out}");
    assert!(
        out.contains("api_key: Option<String>, secret_token: SecretString"),
        "{out}"
    );
    assert!(
        out.contains("https://doc.rust-lang.org/std/?search=vec"),
        "{out}"
    );
    assert!(out.contains("Basic TypeScript with Bearer Authentication"));
    for leaked in [
        "s3cr3t",
        "pw99",
        "redispass123",
        "tls_pass",
        "my_sql_pw",
        "mongo_pw",
        "rabbit_pw",
        "sk-ant-1234567890abcdef",
    ] {
        assert!(!out.contains(leaked), "secret `{leaked}` leaked in:\n{out}");
    }
    assert!(out.contains("postgres://[REDACTED]@db.internal:5432/prod"));
    assert!(out.contains("redis://[REDACTED]@cache:6379/0"));
    assert!(out.contains("amqp://[REDACTED]@broker:5672/vhost"));
    assert!(out.contains("const KEY = \"[REDACTED_KEY]\";"));
}

#[test]
fn redact_secrets_in_text_redacts_kv_json_yaml_and_preserves_code_identifiers() {
    let env_dump = concat!(
        "OPENAI_API_KEY=realvalue987654321\n",
        "DB_PASSWORD=\"s3cr3t!pass#99\"\n",
        "PASSWORD='my-super-password'\n",
        "APP_SECRET=abcdef1234567890\n",
        "SESSION_TOKEN=tok_9876543210abc\n",
        "PRIVATE_KEY=deadbeefcafebabe0123\n",
        "{\"api_key\": \"json-secret-987654321\", \"client_secret\": \"cs_1234567890ab\"}\n",
        "api_key: yaml-secret-987654321\n",
        "db_password: \"yaml_pw!9988\"\n",
    );
    let out = redact_secrets_in_text(env_dump);
    assert!(out.contains("OPENAI_API_KEY=[REDACTED]"), "{out}");
    assert!(out.contains("DB_PASSWORD=\"[REDACTED]\""), "{out}");
    assert!(out.contains("PASSWORD='[REDACTED]'"), "{out}");
    assert!(out.contains("APP_SECRET=[REDACTED]"), "{out}");
    assert!(out.contains("SESSION_TOKEN=[REDACTED]"), "{out}");
    assert!(out.contains("PRIVATE_KEY=[REDACTED]"), "{out}");
    assert!(out.contains("\"api_key\": \"[REDACTED]\""), "{out}");
    assert!(out.contains("\"client_secret\": \"[REDACTED]\""), "{out}");
    assert!(out.contains("api_key: [REDACTED]"), "{out}");
    assert!(out.contains("db_password: \"[REDACTED]\""), "{out}");
    for leaked in [
        "realvalue987654321",
        "s3cr3t!pass#99",
        "my-super-password",
        "json-secret-987654321",
        "cs_1234567890ab",
        "yaml-secret-987654321",
        "yaml_pw!9988",
    ] {
        assert!(!out.contains(leaked), "leaked `{leaked}` in:\n{out}");
    }

    // Code-identifier assignments, type annotations, placeholders, and comparisons preserved!
    let safe = concat!(
        "permission_token = decision_token;\n",
        "foo_token = bar_token;\n",
        "api_token = currentApiToken;\n",
        "api_key = config.api_key;\n",
        "api_key: Option<String>,\n",
        "secret_token: SecretString,\n",
        "MY_API_KEY=\n",
        "MY_API_KEY=short\n",
        "MY_API_KEY=your_api_key_here\n",
        "MY_TOKEN=<placeholder-token>\n",
        "MY_SECRET=$ENV_SECRET_REF\n",
        "if MY_TOKEN == \"compare_value_1234\" {}\n",
        "MAX_TOKEN=100000000\n",
        "{\"api_key\": \"your_api_key_here\"}\n",
    );
    assert_eq!(redact_secrets_in_text(safe), safe);
}

#[test]
fn cjk_prefix_before_many_basic_occurrences_runs_in_linear_time() {
    // Regression for O(N^2) CJK prefix lowercasing when `len - 24` split a 3-byte UTF-8 char.
    let mut big = "中".repeat(20_000);
    for _ in 0..200 {
        big.push_str(" Basic TypeScript ");
    }
    let out = redact_secrets_in_text(&big);
    assert_eq!(out, big);
}

#[test]
fn redact_known_secrets_scrubs_raw_percent_base64_json_and_html_variants() {
    let secret = "sk-live/a+b=c<d>&\"e'\\f";
    let raw = secret.as_bytes();

    // 1. Full percent-encoding (upper & lower)
    let full_upper: String = raw.iter().map(|b| format!("%{b:02X}")).collect();
    let full_lower: String = raw.iter().map(|b| format!("%{b:02x}")).collect();

    // 2. Partial RFC 3986 percent-encoding (upper & lower)
    let partial_pct = |upper: bool| -> String {
        let mut s = String::new();
        for &b in raw {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                s.push(b as char);
            } else if upper {
                s.push_str(&format!("%{b:02X}"));
            } else {
                s.push_str(&format!("%{b:02x}"));
            }
        }
        s
    };
    let part_upper = partial_pct(true);
    let part_lower = partial_pct(false);

    // 3. All 4 base64 variants
    let b64_std = STANDARD.encode(raw);
    let b64_std_np = STANDARD_NO_PAD.encode(raw);
    let b64_url = URL_SAFE.encode(raw);
    let b64_url_np = URL_SAFE_NO_PAD.encode(raw);

    // 4. JSON-escaped variants (`\/`, `\\`, `\"`, `\u002b`, `\u003d`, `\u002f`, `\u003c`, `\u003e`)
    let json_slash = r#"sk-live\/a+b=c<d>&\"e'\\f"#;
    let json_u_lower = r#"sk-live\u002fa\u002bb\u003dc\u003cd\u003e\u0026\"e'\\f"#;
    let json_u_upper = r#"sk-live\u002Fa\u002Bb\u003Dc\u003Cd\u003E\u0026\"e'\\f"#;
    let json_partial_u = r#"sk-live/a\u002bb\u003dc\u003cd\u003e\u0026\"e'\\f"#;

    // 5. HTML-escaped variants (hex upper/lower & decimal)
    let html_hex = "sk-live&#x2F;a+b=c&lt;d&gt;&amp;&quot;e&#x27;\\f";
    let html_dec = "sk-live&#47;a+b=c&lt;d&gt;&amp;&quot;e&#39;\\f";
    let html_std = "sk-live/a+b=c&lt;d&gt;&amp;&quot;e&#x27;\\f";

    let payload = [
        format!("raw={secret}"),
        format!("fu={full_upper}"),
        format!("fl={full_lower}"),
        format!("pu={part_upper}"),
        format!("pl={part_lower}"),
        format!("b1={b64_std}"),
        format!("b2={b64_std_np}"),
        format!("b3={b64_url}"),
        format!("b4={b64_url_np}"),
        format!("js={json_slash}"),
        format!("jul={json_u_lower}"),
        format!("juu={json_u_upper}"),
        format!("jpu={json_partial_u}"),
        format!("hh={html_hex}"),
        format!("hd={html_dec}"),
        format!("hs={html_std}"),
        "safe=ok中文".to_string(),
    ]
    .join(" | ");

    let (scrubbed, count) = redact_known_secrets(&payload, &[secret, "x", ""], "[REDACTED]");
    assert_eq!(count, 16, "unexpected replacement count in:\n{scrubbed}");
    assert_eq!(scrubbed.matches("[REDACTED]").count(), 16, "{scrubbed}");
    assert!(scrubbed.ends_with("| safe=ok中文"), "{scrubbed}");
    for needle in [
        secret,
        &full_upper,
        &full_lower,
        &part_upper,
        &part_lower,
        &b64_std,
        &b64_std_np,
        &b64_url,
        &b64_url_np,
        json_slash,
        json_u_lower,
        json_u_upper,
        json_partial_u,
        html_hex,
        html_dec,
        html_std,
    ] {
        assert!(
            !scrubbed.contains(needle),
            "leaked `{needle}` in:\n{scrubbed}"
        );
    }

    // Secrets shorter than 4 bytes are ignored to prevent corrupting ordinary text.
    let (untouched, zero) = redact_known_secrets("abc def a", &["a", "ab", "abc"], "[X]");
    assert_eq!(untouched, "abc def a");
    assert_eq!(zero, 0);
}
