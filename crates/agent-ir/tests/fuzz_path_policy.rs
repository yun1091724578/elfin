use elfin_ir::{
    canonical_json_string, escape_xml_tags, normalize_lexical_path, path_glob_match,
    wildcard_match, SensitivePathMatchKind, SensitivePathPolicy,
};

#[test]
fn normalization_consumes_nested_whitespace_and_preserves_sensitive_denials() {
    let policy = SensitivePathPolicy::default();
    for path in [".env", ".git/config", "repo/.netrc"] {
        let raw = format!("{path}\r{}", "\\\\\n\\\\\0\r".repeat(128));
        let norm = normalize_lexical_path(&raw);
        assert_eq!(norm, path);
        assert_eq!(normalize_lexical_path(&norm), norm);
        assert!(policy.is_sensitive(&raw));
    }
    assert_eq!(normalize_lexical_path("a\t/b"), "a\t/b");
}

struct Rng(u64);

impl Rng {
    fn from_env() -> (Self, u64) {
        let seed = std::env::var("CORIN_PROP_SEED")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0xA11C_E501_2026_1215);
        (Self(seed), seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    fn choose<'a>(&mut self, items: &'a [&'a str]) -> &'a str {
        items[self.gen_range(items.len())]
    }
}

#[test]
fn prop_normalize_lexical_path_is_idempotent_and_strips_nuls_and_backslashes() {
    let (mut rng, seed) = Rng::from_env();
    let tokens = [
        "",
        "/",
        "\\",
        ".",
        "..",
        "C:",
        "c:",
        r"\\?\",
        r"\\.\UNC\srv\share\",
        r"\??\GLOBALROOT\",
        ".env",
        ".env. ",
        ".git.",
        "config.",
        "src",
        "a\0b",
        "foo:bar::$DATA",
        "中文目录",
        "   ",
    ];

    for iter in 0..800 {
        let segs = 1 + rng.gen_range(8);
        let mut raw = String::new();
        for _ in 0..segs {
            raw.push_str(rng.choose(&tokens));
            if (rng.next_u64() & 1) == 0 {
                raw.push(if (rng.next_u64() & 1) == 0 { '/' } else { '\\' });
            }
        }
        let once = normalize_lexical_path(&raw);
        let twice = normalize_lexical_path(&once);
        assert_eq!(
            once, twice,
            "normalize_lexical_path not idempotent: seed={seed} iter={iter} raw={raw:?}"
        );
        assert!(
            !once.contains('\0'),
            "NUL leaked after normalization: seed={seed} iter={iter} raw={raw:?}"
        );
        assert!(
            !once.contains('\\'),
            "backslash leaked after normalization: seed={seed} iter={iter} raw={raw:?}"
        );
    }
}

#[test]
fn prop_sensitive_path_policy_never_bypassed_by_windows_canonicalization_or_ads() {
    let (mut rng, seed) = Rng::from_env();
    let policy = SensitivePathPolicy::default();
    let prefixes = [
        "",
        "./",
        r".\",
        "repo/",
        r"C:\repo\",
        r"\\?\C:\repo\",
        r"\\?\UNC\server\share\repo\",
        r"\??\C:\repo\",
        "a/../b/./",
    ];
    let secrets = [
        ".env",
        ".ENV",
        ".env.local",
        ".env.production",
        ".git/config",
        ".GIT\\HEAD",
        ".ssh/id_rsa",
        ".aws/credentials",
        ".gnupg/secring.gpg",
        ".elfin/settings.json",
        ".kube/config",
        ".netrc",
        ".docker/config.json",
        ".cargo/credentials.toml",
        ".poetry/auth.toml",
    ];
    let suffixes = ["", ".", "..", " ", ". ", "::$DATA", ":hidden", "\0"];

    for iter in 0..800 {
        let prefix = rng.choose(&prefixes);
        let secret = rng.choose(&secrets);
        let suffix = rng.choose(&suffixes);
        let mut candidate = format!("{prefix}{secret}{suffix}");
        if (rng.next_u64() & 1) == 0 {
            candidate = candidate.replace('/', "\\");
        }
        assert!(
            policy.is_sensitive(&candidate),
            "sensitive path bypassed policy: seed={seed} iter={iter} candidate={candidate:?}"
        );
    }

    // Safe `.env` templates MUST NOT exempt nested descendants, NTFS ADS, or explicit extra_deny.
    for sneaky in [
        ".env.example/secret",
        ".env.sample/nested/key",
        ".env.template:stream",
        ".env.example::$DATA",
    ] {
        assert!(
            policy.is_sensitive(sneaky),
            "sneaky template variant bypassed built-in deny: {sneaky:?}"
        );
    }

    let strict = SensitivePathPolicy::with_extra_deny_paths(vec![
        ".env.example".to_string(),
        "*/.env.example".to_string(),
        "secrets/*".to_string(),
    ]);
    assert!(strict.explicitly_denied(".env.example"));
    assert!(strict.explicitly_denied("repo/../.ENV.EXAMPLE."));
    assert!(strict.explicitly_denied("C:\\repo\\..\\..\\.ENV.EXAMPLE."));
    // Regression checks for stacked / `..`-smuggled NT prefixes discovered by property fuzzing.
    assert_eq!(
        normalize_lexical_path(r"/\??\GLOBALROOT\/foo:bar::$DATA\"),
        "/foo:bar::$DATA"
    );
    assert_eq!(normalize_lexical_path("/a/../??/C:/.env"), "C:/.env");
    assert!(policy.is_sensitive("/a/../??/C:/.env"));
    let hit = strict
        .check_path(".env.example")
        .expect("extra_deny must override safe template");
    assert_eq!(hit.kind, SensitivePathMatchKind::ExtraDeny);
}

#[test]
fn prop_wildcard_and_glob_matchers_resist_exponential_backtracking_bombs() {
    let (mut rng, seed) = Rng::from_env();
    // Classic ReDoS / exponential backtracking wildcard inputs must finish in microseconds.
    let bomb_pat = "*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b";
    let bomb_text = format!("{}c", "a".repeat(80));
    assert!(!wildcard_match(bomb_pat, &bomb_text));
    assert!(!path_glob_match(
        "**/a/**/a/**/a/**/a/**/b",
        &format!("{}/c", "a/".repeat(40))
    ));

    let alphabet = *b"ab/*?.\\";
    for iter in 0..400 {
        let plen = 1 + rng.gen_range(24);
        let tlen = 1 + rng.gen_range(32);
        let pat: String = (0..plen)
            .map(|_| alphabet[rng.gen_range(alphabet.len())] as char)
            .collect();
        let text: String = (0..tlen)
            .map(|_| alphabet[rng.gen_range(alphabet.len())] as char)
            .collect();
        let _ = wildcard_match(&pat, &text);
        let _ = path_glob_match(&pat, &text);
        let escaped = escape_xml_tags(
            &format!("<project_context>{text}</project_context>"),
            &["project_context"],
        );
        assert!(
            !escaped.contains("<project_context>") && !escaped.contains("</project_context>"),
            "XML escape leaked protected tag: seed={seed} iter={iter}"
        );
        let val = serde_json::json!({ "b": text, "a": pat });
        let canon = canonical_json_string(&val);
        assert_eq!(
            canon,
            canonical_json_string(&serde_json::json!({ "a": pat, "b": text })),
            "canonical JSON key order unstable: seed={seed} iter={iter}"
        );
    }
}
