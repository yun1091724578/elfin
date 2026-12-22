use super::super::dag::check_lockfile_str;
use super::super::workflows::*;
use super::TempDir;
use serde_yaml::Value as YamlValue;
use std::collections::BTreeSet;

#[test]
fn lockfile_guard_rejects_unverified_windows_import_libraries_and_empty_lockfile() {
    let lock = |version: &str| {
        format!(
            r#"
[[package]]
name = "windows-sys"
version = "{version}"
"#
        )
    };
    for version in ["0.61.0", "0.61.1", "0.61.3", "0.62.0", "1.0.0"] {
        let violations = check_lockfile_str(&lock(version));
        assert!(
            violations
                .iter()
                .any(|m| m.contains(&format!("windows-sys {version}"))),
            "{violations:?}"
        );
    }
    assert!(check_lockfile_str(&lock("0.61.2")).is_empty());

    let empty_v = check_lockfile_str("# empty");
    assert!(
        empty_v.iter().any(|m| m.contains("fail closed")),
        "{empty_v:?}"
    );

    assert!(check_lockfile_str(&lock("0.59.0")).is_empty());
}

#[test]
fn workflow_pin_permissions_and_toolchain_guards_catch_violations_and_stale_allowlist() {
    let tmp = TempDir::new("wf-guard");
    let wf_dir = tmp.path.join(".github").join("workflows");
    std::fs::create_dir_all(&wf_dir).unwrap();
    std::fs::write(
        tmp.path.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"stable\"\n",
    )
    .unwrap();
    std::fs::write(
        wf_dir.join("ci.yml"),
        "jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - {uses: owner/flow@11d5960a326750d5838078e36cf38b85af677262}\n",
    )
    .unwrap();

    let pin_v = check_workflow_action_pins(&wf_dir);
    assert!(
        pin_v.iter().any(|p| p.contains("未钉死到完整 40 位")),
        "{pin_v:?}"
    );
    assert!(pin_v.iter().any(|p| p.contains("fail closed")), "{pin_v:?}");

    let perm_v = check_workflow_permissions(&wf_dir, &BTreeSet::new(), &BTreeSet::new());
    assert!(
        perm_v.iter().any(|p| p.contains("显式声明 permissions")),
        "{perm_v:?}"
    );

    let tc_v = check_toolchain_and_ci_egress(&tmp.path, &wf_dir);
    assert!(tc_v.iter().any(|p| p.contains("三段补丁号")), "{tc_v:?}");

    // Stale write-permission allowlist must fail.
    let tmp2 = TempDir::new("wf-stale");
    let wf_dir2 = tmp2.path.join(".github").join("workflows");
    std::fs::create_dir_all(&wf_dir2).unwrap();
    std::fs::write(
        wf_dir2.join("ci.yml"),
        "permissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0\n",
    )
    .unwrap();
    let stale_wf = BTreeSet::from([("ci.yml".to_string(), "contents".to_string())]);
    let stale_v = check_workflow_permissions(&wf_dir2, &stale_wf, &BTreeSet::new());
    assert!(stale_v.iter().any(|p| p.contains("已过期")), "{stale_v:?}");

    // Missing CORIN_TEST_BLOCK_EXTERNAL_EGRESS, top-level RUSTUP_TOOLCHAIN override,
    // and missing rustc --version check in ci.yml must all fail.
    std::fs::write(
        tmp2.path.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.98.1\"\n",
    )
    .unwrap();
    std::fs::write(
        wf_dir2.join("ci.yml"),
        "permissions:\n  contents: read\nenv:\n  RUSTUP_TOOLCHAIN: stable\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n",
    )
    .unwrap();
    let egress_v = check_toolchain_and_ci_egress(&tmp2.path, &wf_dir2);
    assert!(
        egress_v
            .iter()
            .any(|p| p.contains("CORIN_TEST_BLOCK_EXTERNAL_EGRESS")),
        "{egress_v:?}"
    );
    assert!(
        egress_v
            .iter()
            .any(|p| p.contains("顶层 `env.RUSTUP_TOOLCHAIN`")),
        "{egress_v:?}"
    );
    assert!(
        egress_v
            .iter()
            .any(|p| p.contains("verify-toolchain 1.98.1")),
        "{egress_v:?}"
    );
}

#[test]
fn r5_canonical_ci_toolchain_and_test_contracts_replace_shell_heuristics() {
    let make_step = |yaml: &str| -> serde_yaml::Mapping {
        serde_yaml::from_str::<YamlValue>(yaml)
            .unwrap()
            .as_mapping()
            .unwrap()
            .clone()
    };

    // 1. Canonical verify-toolchain contract accepts ONLY exact canonical steps.
    assert!(step_is_canonical_toolchain_verify(
        &make_step("run: cargo run --locked -p xtask -- verify-toolchain 1.98.1\n"),
        "1.98.1"
    ));
    assert!(step_is_canonical_toolchain_verify(
        &make_step("continue-on-error: false\nshell: bash\nrun: cargo run --locked -p xtask -- verify-toolchain 1.98.1\n"),
        "1.98.1"
    ));
    for bad in [
        "run: \"rustc --version | grep -q '^rustc 1\\\\.98\\\\.1 '\"\n",
        "run: cargo run --locked -p xtask -- verify-toolchain 1.98.1 || true\n",
        "run: cargo run --locked -p xtask -- verify-toolchain 1.98.10\n",
        "shell: true {0}\nrun: cargo run --locked -p xtask -- verify-toolchain 1.98.1\n",
        "if: false\nrun: cargo run --locked -p xtask -- verify-toolchain 1.98.1\n",
        "continue-on-error: true\nrun: cargo run --locked -p xtask -- verify-toolchain 1.98.1\n",
    ] {
        assert!(
            !step_is_canonical_toolchain_verify(&make_step(bad), "1.98.1"),
            "非规范工具链校验步骤必须被拒绝:\n{bad}"
        );
    }

    // 2. Canonical test step contract + rejection of non-canonical cargo test / nextest.
    assert!(step_is_canonical_test_run(&make_step(
        "run: cargo run --locked -p xtask -- test\n"
    )));
    assert!(!step_is_canonical_test_run(&make_step(
        "run: cargo test --workspace --locked\n"
    )));
    assert!(!step_is_canonical_test_run(&make_step(
        "shell: true {0}\nrun: cargo run --locked -p xtask -- test\n"
    )));
    for direct_test in [
        "cargo test --workspace --locked",
        "cargo --locked test --workspace",
        "cargo +1.98.1 -q test",
        "cargo --offline --locked nextest run",
        ".\\cargo.cmd test --locked",
    ] {
        assert!(
            script_invokes_direct_cargo_test(direct_test),
            "`{direct_test}` 必须被拦截为非规范测试入口"
        );
    }

    // 3. End-to-end: non-blocking steps, custom defaults.run.shell, lowercase Windows env
    //    shadowing (`corin_test_block_external_egress`, `rustup_toolchain`), duplicate case
    //    keys, non-string YAML scalars, direct `cargo test`, and inline egress manipulation
    //    MUST ALL fail closed.
    let bad_workflows = [
        (
            "step-if-false",
            "jobs:\n  test:\n    runs-on: ubuntu-latest\n    env:\n      CORIN_TEST_BLOCK_EXTERNAL_EGRESS: '1'\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n      - if: false\n        run: cargo run --locked -p xtask -- verify-toolchain 1.98.1\n      - run: cargo run --locked -p xtask -- test\n",
        ),
        (
            "custom-defaults-shell",
            "defaults:\n  run:\n    shell: true {0}\njobs:\n  test:\n    runs-on: ubuntu-latest\n    env:\n      CORIN_TEST_BLOCK_EXTERNAL_EGRESS: '1'\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n      - run: cargo run --locked -p xtask -- verify-toolchain 1.98.1\n      - run: cargo run --locked -p xtask -- test\n",
        ),
        (
            "lowercase-egress-override",
            "env:\n  CORIN_TEST_BLOCK_EXTERNAL_EGRESS: '1'\njobs:\n  test:\n    runs-on: windows-latest\n    env:\n      corin_test_block_external_egress: '0'\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n      - run: cargo run --locked -p xtask -- verify-toolchain 1.98.1\n      - run: cargo run --locked -p xtask -- test\n",
        ),
        (
            "duplicate-case-egress",
            "jobs:\n  test:\n    runs-on: windows-latest\n    env:\n      CORIN_TEST_BLOCK_EXTERNAL_EGRESS: '1'\n      corin_test_block_external_egress: '0'\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n      - run: cargo run --locked -p xtask -- verify-toolchain 1.98.1\n      - run: cargo run --locked -p xtask -- test\n",
        ),
        (
            "step-egress-int-0",
            "env:\n  CORIN_TEST_BLOCK_EXTERNAL_EGRESS: '1'\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n      - run: cargo run --locked -p xtask -- verify-toolchain 1.98.1\n      - env:\n          CORIN_TEST_BLOCK_EXTERNAL_EGRESS: 0\n        run: cargo run --locked -p xtask -- test\n",
        ),
        (
            "direct-cargo-test",
            "env:\n  CORIN_TEST_BLOCK_EXTERNAL_EGRESS: '1'\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n      - run: cargo run --locked -p xtask -- verify-toolchain 1.98.1\n      - run: cargo test --workspace --locked\n",
        ),
        (
            "inline-egress-tamper",
            "env:\n  CORIN_TEST_BLOCK_EXTERNAL_EGRESS: '1'\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n      - run: echo 'CORIN_TEST_BLOCK_EXTERNAL_EGRESS=0' >> \"$GITHUB_ENV\"\n      - run: cargo run --locked -p xtask -- test\n",
        ),
        (
            "top-toolchain-float",
            "env:\n  RUSTUP_TOOLCHAIN: 1.90\n  CORIN_TEST_BLOCK_EXTERNAL_EGRESS: '1'\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n      - run: cargo run --locked -p xtask -- verify-toolchain 1.98.1\n      - run: cargo run --locked -p xtask -- test\n",
        ),
        (
            "lowercase-rustup-toolchain",
            "env:\n  rustup_toolchain: stable\n  CORIN_TEST_BLOCK_EXTERNAL_EGRESS: '1'\njobs:\n  test:\n    runs-on: windows-latest\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n      - run: cargo run --locked -p xtask -- verify-toolchain 1.98.1\n      - run: cargo run --locked -p xtask -- test\n",
        ),
    ];

    for (label, body) in bad_workflows {
        let tmp = TempDir::new(label);
        let wf_dir = tmp.path.join(".github").join("workflows");
        std::fs::create_dir_all(&wf_dir).unwrap();
        std::fs::write(
            tmp.path.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.98.1\"\n",
        )
        .unwrap();
        std::fs::write(
            wf_dir.join("ci.yml"),
            format!("on: [push, pull_request]\npermissions:\n  contents: read\n{body}"),
        )
        .unwrap();
        let problems = check_toolchain_and_ci_egress(&tmp.path, &wf_dir);
        assert!(
            !problems.is_empty(),
            "违规 CI 夹具 `{label}` 必须 fail-closed 报错，实际放行"
        );
    }

    // 4. Canonical workflow passes cleanly.
    let tmp_ok = TempDir::new("canonical-ok");
    let wf_ok = tmp_ok.path.join(".github").join("workflows");
    std::fs::create_dir_all(&wf_ok).unwrap();
    std::fs::write(
        tmp_ok.path.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.98.1\"\n",
    )
    .unwrap();
    std::fs::write(
        wf_ok.join("ci.yml"),
        "on: [push, pull_request]\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    env:\n      CORIN_TEST_BLOCK_EXTERNAL_EGRESS: '1'\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n      - continue-on-error: false\n        run: cargo run --locked -p xtask -- verify-toolchain 1.98.1\n      - run: cargo run --locked -p xtask -- test\n",
    )
    .unwrap();
    let ok_problems = check_toolchain_and_ci_egress(&tmp_ok.path, &wf_ok);
    assert!(
        ok_problems.is_empty(),
        "规范 CI workflow 应完全通过：{ok_problems:?}"
    );
}

#[test]
fn workspace_rust_version_guard_catches_mismatch_and_accepts_match() {
    let root =
        std::env::temp_dir().join(format!("elfin_rust_version_guard_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(
        root.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.98.1\"\n",
    )
    .unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        "[workspace.package]\nrust-version = \"1.88\"\n",
    )
    .unwrap();
    let bad = check_workspace_rust_version_matches_toolchain(&root);
    assert!(
        bad.iter().any(|v| v.contains("rust-version")),
        "expected mismatch violation, got: {bad:?}"
    );

    std::fs::write(
        root.join("Cargo.toml"),
        "[workspace.package]\nrust-version = \"1.98.1\"\n",
    )
    .unwrap();
    let ok = check_workspace_rust_version_matches_toolchain(&root);
    assert!(ok.is_empty(), "expected matching version to pass: {ok:?}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn fuzz_workflow_nightly_requires_non_ci_schedule_or_dispatch_triggers() {
    let tmp = TempDir::new("fuzz_wf_guard");
    std::fs::write(
        tmp.path.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.98.1\"\n",
    )
    .unwrap();
    let wf_dir = tmp.path.join(".github").join("workflows");
    std::fs::create_dir_all(&wf_dir).unwrap();
    std::fs::write(
        wf_dir.join("ci.yml"),
        "on: [push, pull_request]\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    env:\n      CORIN_TEST_BLOCK_EXTERNAL_EGRESS: '1'\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n      - run: cargo run --locked -p xtask -- verify-toolchain 1.98.1\n      - run: cargo run --locked -p xtask -- test\n",
    )
    .unwrap();

    // Non-CI schedule/workflow_dispatch fuzz.yml with nightly is allowed.
    std::fs::write(
        wf_dir.join("fuzz.yml"),
        "on:\n  schedule:\n    - cron: '0 3 * * 0'\n  workflow_dispatch:\npermissions:\n  contents: read\njobs:\n  fuzz:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n        with:\n          toolchain: nightly\n",
    )
    .unwrap();
    let ok = check_toolchain_and_ci_egress(&tmp.path, &wf_dir);
    assert!(
        ok.is_empty(),
        "expected schedule-only fuzz.yml to pass: {ok:?}"
    );

    // Adding push trigger to fuzz.yml must immediately fail closed.
    std::fs::write(
        wf_dir.join("fuzz.yml"),
        "on: [push]\npermissions:\n  contents: read\njobs:\n  fuzz:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n        with:\n          toolchain: nightly\n",
    )
    .unwrap();
    let bad = check_toolchain_and_ci_egress(&tmp.path, &wf_dir);
    assert!(
        bad.iter()
            .any(|p| p.contains("fuzz.yml") && p.contains("nightly")),
        "expected push-triggered fuzz.yml nightly to fail closed, got: {bad:?}"
    );

    // Non-`fuzz` job in fuzz.yml using nightly must fail closed.
    std::fs::write(
        wf_dir.join("fuzz.yml"),
        "on:\n  schedule:\n    - cron: '0 3 * * 0'\npermissions:\n  contents: read\njobs:\n  other:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n        with:\n          toolchain: nightly\n",
    )
    .unwrap();
    let bad_job = check_toolchain_and_ci_egress(&tmp.path, &wf_dir);
    assert!(
        bad_job
            .iter()
            .any(|p| p.contains("fuzz.yml") && p.contains("other")),
        "expected non-fuzz job using nightly to fail closed, got: {bad_job:?}"
    );

    // Uppercase `TOOLCHAIN: nightly` in a regular workflow must fail closed (case-insensitive check).
    std::fs::write(
        wf_dir.join("fuzz.yml"),
        "on:\n  schedule:\n    - cron: '0 3 * * 0'\npermissions:\n  contents: read\njobs:\n  fuzz:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n",
    )
    .unwrap();
    std::fs::write(
        wf_dir.join("extra.yml"),
        "on: [push]\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n        with:\n          TOOLCHAIN: nightly\n",
    )
    .unwrap();
    let bad_ci = check_toolchain_and_ci_egress(&tmp.path, &wf_dir);
    assert!(
        bad_ci
            .iter()
            .any(|p| p.contains("extra.yml") && p.contains("nightly")),
        "expected uppercase TOOLCHAIN: nightly to fail closed, got: {bad_ci:?}"
    );

    // Duplicate case-variant `toolchain` / `TOOLCHAIN` keys must fail closed.
    std::fs::write(
        wf_dir.join("extra.yml"),
        "on: [push]\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n        with:\n          toolchain: '1.98.1'\n          TOOLCHAIN: nightly\n",
    )
    .unwrap();
    let bad_dup = check_toolchain_and_ci_egress(&tmp.path, &wf_dir);
    assert!(
        bad_dup
            .iter()
            .any(|p| p.contains("extra.yml") && p.contains("大小写")),
        "expected duplicate case toolchain keys to fail closed, got: {bad_dup:?}"
    );
}
