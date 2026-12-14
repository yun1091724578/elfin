//! Integration and cross-property tests for `elfin_ir::path_policy` (Quick-Wins `#1` and `#6`).

use elfin_ir::{
    normalize_lexical_path, path_glob_match, wildcard_match, SensitivePathMatchKind,
    SensitivePathPolicy, HOME_SECRET_FILES, HOME_SECRET_SUBDIRS, SAFE_ENV_TEMPLATE_FILENAMES,
};

#[test]
fn sensitive_path_policy_matches_builtin_tricks_and_extra_deny_paths() {
    let policy = SensitivePathPolicy::with_extra_deny_paths(vec![
        "secrets/*".to_string(),
        "sub/private.key".to_string(),
    ]);

    for blocked in [
        ".git",
        ".git/config",
        ".git/hooks./pre-commit",
        "sub/.git/HEAD",
        ".ssh",
        ".ssh/id_rsa",
        "home/.ssh./authorized_keys",
        ".aws/credentials",
        ".gnupg/secring.gpg",
        ".env",
        ".env.local",
        ".env.",
        ".env. ",
        "deploy/.env.production",
        ".netrc",
        ".netrc. ",
        r"\\?\C:\repo\.git\config",
        ".env::$DATA",
        "sub/.git:ads/config",
        "secrets/prod.yaml",
        "sub/private.key",
    ] {
        assert!(
            policy.is_sensitive(blocked),
            "`{blocked}` must be blocked by SensitivePathPolicy"
        );
    }

    for allowed in [
        ".gitignore",
        ".github/workflows/ci.yml",
        "src/git_helper.rs",
        "src/env_loader.rs",
        ".envrc",
        "docs/readme.md",
    ] {
        assert!(
            !policy.is_sensitive(allowed),
            "`{allowed}` must NOT be blocked by SensitivePathPolicy"
        );
    }

    // Combined lexical + resolved relative path check (e.g. symlink `safe.txt -> .env`).
    let hit = policy
        .check_lexical_and_relative("safe.txt", Some(".env.local"))
        .expect("resolved relative .env.local must match");
    assert_eq!(hit.kind, SensitivePathMatchKind::Builtin);

    let extra_hit = policy
        .check_lexical_and_relative("link.txt", Some("secrets/token.json"))
        .expect("extra deny path must match");
    assert_eq!(extra_hit.kind, SensitivePathMatchKind::ExtraDeny);
}

#[test]
fn safe_env_template_allowlist_exempts_exact_plain_leaves_only() {
    assert_eq!(
        SAFE_ENV_TEMPLATE_FILENAMES,
        &[".env.example", ".env.sample", ".env.template"]
    );
    let builtin = SensitivePathPolicy::builtin();

    // Positive cases: exact lowercase-equivalent leaf filenames with non-sensitive ancestors.
    for allowed in [
        ".env.example",
        "sub/.env.sample",
        "config/.env.template",
        ".ENV.EXAMPLE",
        "config/.ENV.SAMPLE",
        "a/b/c/.Env.Template",
        r"config\.env.example",
        "/repo/config/.env.template",
        r"C:\repo\sub\.env.sample",
    ] {
        assert!(
            !builtin.is_sensitive(allowed),
            "`{allowed}` must be exempted as a safe .env template"
        );
    }

    // Negative cases: real .env files, extended suffixes, ancestor directories, NTFS ADS,
    // trailing directory slashes, and sensitive ancestors must all remain blocked.
    for blocked in [
        ".env",
        ".env.local",
        ".env.example.local",
        ".env.sample.prod",
        ".env.template.bak",
        ".env.example/secret",
        ".env.example/.env",
        ".env.example/.env.example",
        "sub/.env.sample/nested",
        ".env.example/",
        r".env.example\",
        ".env.example:stream",
        ".env.example:secret",
        ".env.example::$DATA",
        "sub/.env.template:ads",
        ".git/.env.example",
        ".ssh/.env.sample",
        ".env/.env.template",
    ] {
        let hit = builtin
            .check_path(blocked)
            .unwrap_or_else(|| panic!("`{blocked}` must remain blocked by SensitivePathPolicy"));
        assert_eq!(hit.kind, SensitivePathMatchKind::Builtin, "{blocked}");
    }

    // Symlink resolution check: safe template lexical path resolving to `.env` must stay blocked.
    let symlink_hit = builtin
        .check_lexical_and_relative(".env.example", Some(".env"))
        .expect("symlink .env.example -> .env must stay blocked");
    assert_eq!(symlink_hit.kind, SensitivePathMatchKind::Builtin);

    // User-configured `extra_deny_paths` MUST still override the template exemption.
    let custom = SensitivePathPolicy::with_extra_deny_paths(vec![".env.example".to_string()]);
    let extra_hit = custom
        .check_path(".env.example")
        .expect("extra_deny_paths must override .env.example exemption");
    assert_eq!(extra_hit.kind, SensitivePathMatchKind::ExtraDeny);
    assert_eq!(extra_hit.matched_pattern, ".env.example");
    // Other templates not matching `extra_deny_paths` remain exempted.
    assert!(!custom.is_sensitive("sub/.env.sample"));

    let wildcard_extra = SensitivePathPolicy::with_extra_deny_paths(vec!["*/.env.*".to_string()]);
    let wildcard_hit = wildcard_extra
        .check_path("config/.env.template")
        .expect("wildcard extra_deny_paths must override .env.template exemption");
    assert_eq!(wildcard_hit.kind, SensitivePathMatchKind::ExtraDeny);
}

#[test]
fn path_glob_match_is_segment_aware_and_supports_double_star() {
    // Single-segment `*` MUST NOT cross `/`.
    assert!(path_glob_match("src/*", "src/a.rs"));
    assert!(!path_glob_match("src/*", "src/a/b.rs"));
    assert!(path_glob_match("src/*.rs", "src/a.rs"));
    assert!(!path_glob_match("src/*.rs", "src/sub/a.rs"));
    assert!(path_glob_match("src\\*.rs", "src/a.rs"));

    // `**` matches zero or more path segments.
    assert!(path_glob_match("src/**", "src"));
    assert!(path_glob_match("src/**", "src/a.rs"));
    assert!(path_glob_match("src/**", "src/a/b/c.rs"));
    assert!(path_glob_match("**/*.rs", "main.rs"));
    assert!(path_glob_match("**/*.rs", "src/main.rs"));
    assert!(path_glob_match("**/*.rs", "src/a/b/main.rs"));
    assert!(!path_glob_match("**/*.rs", "src/a/b/main.txt"));
    assert!(path_glob_match("a/**/b", "a/b"));
    assert!(path_glob_match("a/**/b", "a/x/b"));
    assert!(path_glob_match("a/**/b", "a/x/y/b"));
    assert!(path_glob_match("a/**/b", "a/b/c/b"));

    // `?` matches a single non-`/` character.
    assert!(path_glob_match("src/?.rs", "src/a.rs"));
    assert!(!path_glob_match("src/?.rs", "src/ab.rs"));
    assert!(!path_glob_match("src/?", "src/a/b"));

    // Leading `/` boundary and empty inputs fail closed.
    assert!(path_glob_match("/**", "/a/b/c"));
    assert!(!path_glob_match("**", "/a/b/c"));
    assert!(!path_glob_match("/**", "a/b/c"));
    assert!(!path_glob_match("", "a.rs"));
    assert!(!path_glob_match("**", ""));
}

#[test]
fn deny_broad_allow_strict_asymmetry_invariant_holds_across_matrix() {
    // Comprehensive single-star patterns (strictly NO `**`).
    let single_star_patterns = [
        "*",
        "*.rs",
        "*.key",
        "src/*",
        "src/*.rs",
        "src/?.rs",
        "secrets/*",
        "secrets/*.key",
        "a/*/c",
        "a/b*/*d",
        "*/.env",
        "*/.env.*",
        "/*/*.conf",
        "/etc/*",
        r"src\*.rs",
        r"secrets\*",
        "C:/repo/*",
        "C:/repo/src/*.rs",
        "config/?.toml",
        "a/b/c",
    ];

    let paths = [
        "",
        "a",
        "main.rs",
        "token.key",
        "src/a.rs",
        "src/ab.rs",
        "src/a/b.rs",
        "src/sub/deep/a.rs",
        "secrets/prod.key",
        "secrets/a/b.key",
        "secrets/a/b/c.yaml",
        "a/x/c",
        "a/x/y/c",
        "a/b1/c2d",
        "a/b1/mid/c2d",
        "app/.env",
        "app/sub/.env",
        "app/.env.local",
        "app/sub/.env.local",
        "/etc/passwd",
        "/etc/ssh/sshd_config",
        "/var/app/app.conf",
        "/var/app/sub/app.conf",
        r"src\lib.rs",
        r"secrets\a\b.key",
        "C:/repo/README.md",
        "C:/repo/src/lib.rs",
        "C:/repo/src/nested/lib.rs",
        "config/1.toml",
        "config/12.toml",
        "config/sub/1.toml",
        "a/b/c",
        "a/b/c/d",
    ];

    for pat in single_star_patterns {
        assert!(
            !pat.contains("**"),
            "test matrix invariant requires single-star pattern without `**`: `{pat}`"
        );
        let norm_pat = normalize_lexical_path(pat);
        for path in paths {
            let norm_path = normalize_lexical_path(path);
            let allow_hit = path_glob_match(pat, path);
            let deny_hit = wildcard_match(&norm_pat, &norm_path);
            if allow_hit {
                assert!(
                    deny_hit,
                    "asymmetry violation: allow-side path_glob_match({pat:?}, {path:?}) == true, \
                     but deny-side wildcard_match({norm_pat:?}, {norm_path:?}) == false"
                );
            }
        }
    }

    // Explicit proof that nested paths are caught by deny-broad (`wildcard_match`) and rejected
    // by allow-strict (`path_glob_match`) under single-star patterns:
    for (pat, nested_path) in [
        ("secrets/*", "secrets/a/b.key"),
        ("secrets/*.key", "secrets/a/b.key"),
        ("src/*", "src/a/b.rs"),
        ("src/*.rs", "src/sub/a.rs"),
        ("/etc/*", "/etc/ssh/sshd_config"),
        ("C:/repo/*", "C:/repo/src/nested/lib.rs"),
    ] {
        let norm_pat = normalize_lexical_path(pat);
        let norm_path = normalize_lexical_path(nested_path);
        assert!(
            wildcard_match(&norm_pat, &norm_path),
            "deny-side wildcard_match must catch nested `{nested_path}` under `{pat}`"
        );
        assert!(
            !path_glob_match(pat, nested_path),
            "allow-side path_glob_match must reject nested `{nested_path}` under `{pat}`"
        );
    }

    // And SensitivePathPolicy specifically enforces deny-broad on `extra_deny_paths`:
    let policy = SensitivePathPolicy::with_extra_deny_paths(vec!["secrets/*".to_string()]);
    assert!(policy.is_sensitive("secrets/a/b.key"));
}

#[test]
fn home_secret_constants_and_expanded_builtin_sensitive_paths_are_enforced() {
    assert_eq!(
        HOME_SECRET_SUBDIRS,
        &[
            ".ssh",
            ".aws",
            ".gnupg",
            ".elfin",
            ".kube",
            ".docker",
            ".config/gh",
            ".config/gcloud",
            ".azure",
        ]
    );
    assert_eq!(
        HOME_SECRET_FILES,
        &[
            ".netrc",
            ".docker/config.json",
            ".cargo/credentials",
            ".cargo/credentials.toml",
            ".poetry/auth.toml",
            ".npmrc",
            ".pypirc",
            ".git-credentials",
        ]
    );

    let policy = SensitivePathPolicy::builtin();
    for blocked in [
        ".elfin",
        ".elfin/mcp_pins.json",
        "home/user/.elfin/settings.json",
        ".elfin:ads/config",
        ".kube",
        ".kube/config",
        "/home/alice/.kube/config",
        ".docker/config.json",
        "home/alice/.docker/config.json",
        ".docker/config.json::$DATA",
        ".cargo/credentials",
        ".cargo/credentials.toml",
        "home/alice/.cargo/credentials.toml",
        ".cargo/credentials.toml:ads",
        ".poetry/auth.toml",
        "/home/alice/.poetry/auth.toml",
    ] {
        let hit = policy
            .check_path(blocked)
            .unwrap_or_else(|| panic!("expected `{blocked}` to be blocked"));
        assert_eq!(hit.kind, SensitivePathMatchKind::Builtin, "{blocked}");
    }

    // Non-secret files in `.docker/`, `.cargo/`, and `.poetry/` remain allowed in workspaces.
    for allowed in [
        ".docker/Dockerfile",
        ".cargo/config.toml",
        ".poetry/pyproject.toml",
    ] {
        assert!(
            !policy.is_sensitive(allowed),
            "expected `{allowed}` to remain allowed"
        );
    }
}
