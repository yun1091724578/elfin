use super::boundaries::*;
use super::dag::*;
use super::spawns::*;
use super::workflows::*;
use super::*;
use serde_json::json;
use serde_yaml::Value as YamlValue;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "elfin-arch-test-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn real_repo_passes_all_arch_guards() {
    let root = crate::workspace_root();
    let violations = check_repo(&root);
    assert!(
        violations.is_empty(),
        "真实仓库 arch 守卫失败:\n{}",
        violations.join("\n")
    );
}

#[test]
fn crate_dag_guard_rejects_tier0_pollution_upward_edges_and_unregistered_crate() {
    let root = PathBuf::from("/repo");
    let bad_metadata = json!({
        "packages": [
            {
                "name": "elfin-ir",
                "manifest_path": "/repo/crates/agent-ir/Cargo.toml",
                "dependencies": [
                    { "name": "serde", "kind": null, "features": [] },
                    { "name": "tokio", "kind": null, "features": [] },
                    { "name": "reqwest", "kind": null, "features": [] },
                    { "name": "elfin-provider", "kind": null, "features": [] }
                ]
            },
            {
                "name": "elfin-provider",
                "manifest_path": "/repo/crates/provider/Cargo.toml",
                "dependencies": [
                    { "name": "elfin-ir", "kind": null, "features": [] },
                    { "name": "elfin-tools", "kind": null, "features": [] },
                    { "name": "tokio", "kind": null, "features": ["full"] }
                ]
            },
            {
                "name": "elfin-rogue",
                "manifest_path": "/repo/crates/rogue/Cargo.toml",
                "dependencies": []
            }
        ]
    });

    let violations = check_metadata_dag(&bad_metadata, &root, CRATE_RULES);
    assert!(
        violations
            .iter()
            .any(|v| v.contains("Tier-0 纯度违规") && v.contains("tokio")),
        "{violations:?}"
    );
    assert!(
        violations
            .iter()
            .any(|v| v.contains("Tier-0 纯度违规") && v.contains("reqwest")),
        "{violations:?}"
    );
    assert!(
        violations
            .iter()
            .any(|v| v.contains("逆向跨层依赖") && v.contains("elfin-provider")),
        "{violations:?}"
    );
    assert!(
        violations
            .iter()
            .any(|v| v.contains("elfin-provider") && v.contains("elfin-tools")),
        "{violations:?}"
    );
    assert!(
        violations
            .iter()
            .any(|v| v.contains("elfin-provider") && v.contains("full")),
        "{violations:?}"
    );
    assert!(
        violations
            .iter()
            .any(|v| v.contains("未登记分层") && v.contains("elfin-rogue")),
        "{violations:?}"
    );
}

#[test]
fn crate_dag_guard_rejects_feature_forwarded_tokio_full() {
    let root = PathBuf::from("/repo");
    let forwarded_metadata = json!({
        "packages": [
            {
                "name": "elfin-ir",
                "manifest_path": "/repo/crates/agent-ir/Cargo.toml",
                "dependencies": [
                    { "name": "serde", "kind": null, "features": [] }
                ]
            },
            {
                "name": "elfin-provider",
                "manifest_path": "/repo/crates/provider/Cargo.toml",
                "dependencies": [
                    { "name": "elfin-ir", "kind": null, "features": [] },
                    { "name": "tokio", "rename": "tk", "kind": null, "features": ["rt"] }
                ],
                "features": {
                    "stealth": ["tokio/full"],
                    "stealth_opt": ["tk?/full"]
                }
            },
            {
                "name": "elfin-context",
                "manifest_path": "/repo/crates/context/Cargo.toml",
                "dependencies": [
                    { "name": "elfin-ir", "kind": null, "features": [] }
                ]
            },
            {
                "name": "elfin-engine",
                "manifest_path": "/repo/crates/engine/Cargo.toml",
                "dependencies": [
                    { "name": "elfin-ir", "kind": null, "features": [] }
                ]
            }
        ]
    });
    let violations = check_metadata_dag(&forwarded_metadata, &root, CRATE_RULES);
    assert!(
        violations
            .iter()
            .any(|v| v.contains("stealth") && v.contains("tokio/full")),
        "{violations:?}"
    );
    assert!(
        violations
            .iter()
            .any(|v| v.contains("stealth_opt") && v.contains("tk?/full")),
        "{violations:?}"
    );
}

#[test]
fn crate_dag_guard_enforces_engine_tier2_service_decoupling() {
    let root = PathBuf::from("/repo");
    // Normal dependency on `elfin-provider` / `tools` / `session` / `host` must fail,
    // while a `dev` dependency on `elfin-provider` (for Tape replay E2E tests) passes.
    let bad_metadata = json!({
        "packages": [
            {
                "name": "elfin-ir",
                "manifest_path": "/repo/crates/agent-ir/Cargo.toml",
                "dependencies": [
                    { "name": "serde", "kind": null, "features": [] }
                ]
            },
            {
                "name": "elfin-provider",
                "manifest_path": "/repo/crates/provider/Cargo.toml",
                "dependencies": [
                    { "name": "elfin-ir", "kind": null, "features": [] }
                ]
            },
            {
                "name": "elfin-context",
                "manifest_path": "/repo/crates/context/Cargo.toml",
                "dependencies": [
                    { "name": "elfin-ir", "kind": null, "features": [] }
                ]
            },
            {
                "name": "elfin-engine",
                "manifest_path": "/repo/crates/engine/Cargo.toml",
                "dependencies": [
                    { "name": "elfin-ir", "kind": null, "features": [] },
                    { "name": "elfin-provider", "kind": null, "features": [] },
                    { "name": "elfin-tools", "kind": null, "features": [] },
                    { "name": "elfin-session", "kind": null, "features": [] },
                    { "name": "elfin-context", "kind": null, "features": [] },
                    { "name": "tokio", "kind": null, "features": ["full"] }
                ]
            }
        ]
    });
    let violations = check_metadata_dag(&bad_metadata, &root, CRATE_RULES);
    for forbidden in [
        "elfin-provider",
        "elfin-tools",
        "elfin-session",
        "elfin-context",
        "full",
    ] {
        assert!(
            violations
                .iter()
                .any(|v| v.contains("elfin-engine") && v.contains(forbidden)),
            "expected violation for {forbidden}, got {violations:?}"
        );
    }

    let good_metadata = json!({
        "packages": [
            {
                "name": "elfin-ir",
                "manifest_path": "/repo/crates/agent-ir/Cargo.toml",
                "dependencies": [
                    { "name": "serde", "kind": null, "features": [] }
                ]
            },
            {
                "name": "elfin-contracts",
                "manifest_path": "/repo/crates/contracts/Cargo.toml",
                "dependencies": [
                    { "name": "elfin-ir", "kind": null, "features": [] },
                    { "name": "corin", "kind": null, "features": [] }
                ]
            },
            {
                "name": "elfin-provider",
                "manifest_path": "/repo/crates/provider/Cargo.toml",
                "dependencies": [
                    { "name": "elfin-ir", "kind": null, "features": [] }
                ]
            },
            {
                "name": "elfin-tools",
                "manifest_path": "/repo/crates/tools/Cargo.toml",
                "dependencies": [
                    { "name": "elfin-ir", "kind": null, "features": [] }
                ]
            },
            {
                "name": "elfin-session",
                "manifest_path": "/repo/crates/session/Cargo.toml",
                "dependencies": [
                    { "name": "elfin-ir", "kind": null, "features": [] }
                ]
            },
            {
                "name": "elfin-context",
                "manifest_path": "/repo/crates/context/Cargo.toml",
                "dependencies": [
                    { "name": "elfin-ir", "kind": null, "features": [] }
                ]
            },
            {
                "name": "elfin-engine",
                "manifest_path": "/repo/crates/engine/Cargo.toml",
                "dependencies": [
                    { "name": "elfin-ir", "kind": null, "features": [] },
                    { "name": "corin", "kind": null, "features": [] },
                    { "name": "elfin-provider", "kind": "dev", "features": [] },
                    { "name": "elfin-tools", "kind": "dev", "features": [] },
                    { "name": "elfin-session", "kind": "dev", "features": [] }
                ]
            },
            {
                "name": "elfin-cli",
                "manifest_path": "/repo/crates/cli/Cargo.toml",
                "dependencies": [
                    { "name": "elfin-ir", "kind": null, "features": [] },
                    { "name": "elfin-provider", "kind": null, "features": [] },
                    { "name": "elfin-tools", "kind": null, "features": [] },
                    { "name": "elfin-session", "kind": null, "features": [] },
                    { "name": "elfin-engine", "kind": null, "features": [] }
                ]
            },
            {
                "name": "elfin-eval",
                "manifest_path": "/repo/crates/eval/Cargo.toml",
                "dependencies": [
                    { "name": "elfin-ir", "kind": null, "features": [] },
                    { "name": "elfin-provider", "kind": null, "features": [] },
                    { "name": "elfin-tools", "kind": null, "features": [] },
                    { "name": "elfin-session", "kind": null, "features": [] },
                    { "name": "elfin-engine", "kind": null, "features": [] }
                ]
            }
        ]
    });
    let good_violations = check_metadata_dag(&good_metadata, &root, CRATE_RULES);
    assert!(
        good_violations.is_empty(),
        "dev-dep on provider must be permitted: {good_violations:?}"
    );
}

#[test]
fn adapter_boundary_ast_guard_catches_use_groups_super_paths_inline_paths_and_root_reexports() {
    let parts = || vec!["adapters".to_string(), "openai_completions".to_string()];
    let lib_src = r#"
        pub use plugin::ProviderPlugin;
        pub use service::{ProviderService, PROVIDER_SERVICE_KEY};
        pub use types::Model;
    "#;
    let restricted_reexports =
        collect_restricted_root_reexports(lib_src, &["service", "plugin"]).unwrap();
    assert!(restricted_reexports.contains("ProviderService"));
    assert!(restricted_reexports.contains("ProviderPlugin"));
    assert!(restricted_reexports.contains("PROVIDER_SERVICE_KEY"));
    assert!(!restricted_reexports.contains("Model"));

    for bad_src in [
        "use crate::service::ProviderService;",
        "use crate::{types::Model, plugin::ProviderPlugin};",
        "use super::super::service::PROVIDER_SERVICE_KEY;",
        "fn f() -> &'static str { crate::service::PROVIDER_SERVICE_KEY }",
        "fn g(_: crate::plugin::ProviderPlugin) {}",
        // Crate-root re-exports of service/plugin must also be blocked!
        "use crate::ProviderService;",
        "use crate::ProviderPlugin;",
        "use crate::PROVIDER_SERVICE_KEY;",
        "use super::super::ProviderService;",
        "fn h() -> &'static str { crate::PROVIDER_SERVICE_KEY }",
        "use crate::*;",
    ] {
        let violations =
            check_adapter_source(bad_src, "adapter.rs", parts(), &restricted_reexports);
        assert!(
            !violations.is_empty(),
            "expected violation for `{bad_src}`, got none"
        );
    }

    let good_src = r#"
        use crate::adapters::ApiAdapter;
        use crate::error::ProviderError;
        use crate::Model;
        use super::BuiltRequest;
        fn ok(_: &Model) -> Option<BuiltRequest> { None }
    "#;
    assert!(
        check_adapter_source(good_src, "adapter.rs", parts(), &restricted_reexports).is_empty(),
        "valid adapter imports must pass"
    );
}

#[test]
fn spawn_inventory_ast_guard_catches_handle_spawn_same_file_swap_and_stale_allowlist() {
    let bad_cases = [
        "fn f() { tokio::spawn(async {}); }",
        "fn f() { tokio::task::spawn_blocking(|| {}); }",
        "fn f() { std::thread::spawn(|| {}); }",
        "fn f(h: &Handle) { Handle::spawn(h, async {}); }",
        "fn f(js: &mut JoinSet<()>) { JoinSet::spawn(js, async {}); }",
        "use tokio::spawn as launch; fn f() { launch(async {}); }",
        "fn f(h: Handle) { h.spawn(async {}); }",
        "#[cfg(not(test))] fn f() { tokio::spawn(async {}); }",
    ];
    for src in bad_cases {
        let spawns = collect_production_spawns_in_source(src, "probe.rs").unwrap();
        assert!(!spawns.is_empty(), "expected spawn detection for `{src}`");
    }

    let test_only = r#"
        #[cfg(test)]
        mod tests {
            fn t() {
                tokio::spawn(async {});
                Handle::spawn(&h, async {});
                std::thread::spawn(|| {});
            }
        }
        #[cfg(all(test, unix))]
        fn t2() { tokio::spawn(async {}); }
    "#;
    assert!(
        collect_production_spawns_in_source(test_only, "probe.rs")
            .unwrap()
            .is_empty(),
        "#[cfg(test)] spawns must be skipped"
    );

    // Same-file swap test: deleting 1 spawn in `Service::allowed` and adding 1 in
    // `Service::rogue` keeps file total == 2, but MUST fail both liveness and unregistered checks!
    let tmp = TempDir::new("spawn-callsite-swap");
    let src_dir = tmp.path.join("crates").join("demo").join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::write(
        src_dir.join("lib.rs"),
        r#"
            struct Service;
            impl Service {
                fn allowed(&self, h: Handle) { h.spawn(async {}); }
                fn rogue(&self, h: Handle) { h.spawn(async {}); }
            }
        "#,
    )
    .unwrap();
    let allow = BTreeMap::from([(
        (
            "crates/demo/src/lib.rs".to_string(),
            "Service::allowed".to_string(),
            ".spawn()".to_string(),
        ),
        (2usize, "owner=Service".to_string()),
    )]);
    let violations = check_production_spawns(&tmp.path, &allow);
    assert!(
        violations
            .iter()
            .any(|v| v.contains("Service::allowed") && v.contains("期望 2，实际 1")),
        "{violations:?}"
    );
    assert!(
        violations
            .iter()
            .any(|v| v.contains("Service::rogue") && v.contains("未登记")),
        "{violations:?}"
    );

    // Stale entry liveness check.
    let tmp2 = TempDir::new("spawn-liveness");
    let src_dir2 = tmp2.path.join("crates").join("demo").join("src");
    std::fs::create_dir_all(&src_dir2).unwrap();
    std::fs::write(src_dir2.join("lib.rs"), "pub fn pure() -> usize { 1 }\n").unwrap();
    let stale_v = check_production_spawns(&tmp2.path, &allow);
    assert!(stale_v.iter().any(|v| v.contains("已过期")), "{stale_v:?}");
}

#[test]
fn lockfile_guard_rejects_windows_sys_0_61_and_empty_lockfile() {
    let bad_lock = r#"
[[package]]
name = "windows-sys"
version = "0.61.2"
"#;
    let v = check_lockfile_str(bad_lock);
    assert!(v.iter().any(|m| m.contains("windows-sys 0.61.2")), "{v:?}");

    let empty_v = check_lockfile_str("# empty");
    assert!(
        empty_v.iter().any(|m| m.contains("fail closed")),
        "{empty_v:?}"
    );

    let ok_lock = r#"
[[package]]
name = "windows-sys"
version = "0.59.0"
"#;
    assert!(check_lockfile_str(ok_lock).is_empty());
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
fn r5_ast_guards_catch_raw_idents_private_root_use_and_declaration_order_spawn() {
    // 1. Private `use service::ProviderService;` in lib.rs MUST be captured (child modules can
    //    import private crate-root items via `crate::ProviderService`), AND `r#service` raw
    //    idents must be unrawed everywhere.
    let lib_src = r#"
        use service::ProviderService;
        use r#plugin::ProviderPlugin;
        pub use r#service as r#svc;
    "#;
    let reexports = collect_restricted_root_reexports(lib_src, &["service", "plugin"]).unwrap();
    assert!(reexports.contains("ProviderService"), "{reexports:?}");
    assert!(reexports.contains("ProviderPlugin"), "{reexports:?}");
    assert!(reexports.contains("svc"), "{reexports:?}");

    let parts = || vec!["adapters".to_string(), "openai_completions".to_string()];
    for bad_adapter in [
        "use crate::r#service::ProviderService;",
        "use crate::r#plugin::ProviderPlugin;",
        "use crate::r#ProviderService;",
        "use crate::r#svc::ProviderService;",
        "fn f() { let _ = crate::r#service::PROVIDER_SERVICE_KEY; }",
        "fn f() { my_macro!(crate::r#service::ProviderService); }",
    ] {
        let v = check_adapter_source(bad_adapter, "adapter.rs", parts(), &reexports);
        assert!(
            !v.is_empty(),
            "raw-ident / private-root-use 绕过 `{bad_adapter}` 必须被检出"
        );
    }

    // 2. Two-pass SpawnInventoryVisitor catches declaration-order `use` AFTER fn AND `r#spawn`.
    for bad_spawn in [
        "fn f() { go(async {}); }\nuse tokio::spawn as go;",
        "fn f() { tokio::r#spawn(async {}); }",
        "fn f(h: &Handle) { h.r#spawn(async {}); }",
        "fn f() { r#go(async {}); }\nuse tokio::r#spawn as r#go;",
        "fn f() { my_macro!(tokio::r#spawn(async {})); }",
        "fn f(h: &Handle) { my_macro!(h.r#spawn(async {})); }",
    ] {
        let spawns = collect_production_spawns_in_source(bad_spawn, "probe.rs").unwrap();
        assert!(
            !spawns.is_empty(),
            "声明顺序 / raw-ident spawn 绕过 `{bad_spawn}` 必须被检出"
        );
    }
}

#[test]
fn r4_p1_ast_guards_catch_inline_mod_extern_crate_glob_reexport_macros_and_fn_refs() {
    // 1. Glob re-export of restricted module in lib.rs must fail closed.
    assert!(
        collect_restricted_root_reexports("pub use service::*;", &["service", "plugin"]).is_err(),
        "lib.rs 中 `pub use service::*;` 必须 fail-closed 报错"
    );
    // Module-level rename re-export `pub use service as svc;` must also be captured.
    let renamed =
        collect_restricted_root_reexports("pub use service as svc;", &["service", "plugin"])
            .unwrap();
    assert!(
        renamed.contains("svc"),
        "lib.rs 中 `pub use service as svc;` 必须进入受限根重导出集合：{renamed:?}"
    );

    let parts = || vec!["adapters".to_string(), "openai_completions".to_string()];
    let reexports = collect_restricted_root_reexports(
        "pub use service::ProviderService;\npub use service as svc;",
        &["service", "plugin"],
    )
    .unwrap();

    for bad_adapter in [
        "mod inner { use super::super::super::service::ProviderService; }",
        "mod a { mod b { fn f() { let _ = super::super::super::super::plugin::ProviderPlugin; } } }",
        "extern crate self as me; use me::service::ProviderService;",
        "use me::ProviderService; extern crate self as me;",
        "use elfin_provider::service::ProviderService;",
        "use crate::svc::ProviderService;",
        "fn f() { my_macro!(crate::service::ProviderService); }",
    ] {
        let v = check_adapter_source(bad_adapter, "adapter.rs", parts(), &reexports);
        assert!(
            !v.is_empty(),
            "adapter 边界绕过写法 `{bad_adapter}` 必须被检出，实际漏过"
        );
    }

    // 2. Spawn inventory must catch macro bodies, non-call fn pointer refs, and spawn_*_on/unchecked.
    for bad_spawn in [
        "fn f() { tokio::select! { _ = async { tokio::spawn(async {}) } => {} } }",
        "fn f(h: &Handle) { tokio::select! { _ = h.spawn(async {}) => {} } }",
        "fn f() { let launch = tokio::spawn; let _ = launch; }",
        "use tokio::spawn as go; fn f() { let p = go; let _ = p; }",
        "fn f(js: &mut JoinSet<()>, h: &Handle) { js.spawn_blocking_on(|| {}, h); }",
        "fn f(js: &mut JoinSet<()>, h: &Handle) { js.spawn_local_on(async {}, h); }",
        "fn f(b: std::thread::Builder) { unsafe { let _ = b.spawn_unchecked(|| {}); } }",
    ] {
        let spawns = collect_production_spawns_in_source(bad_spawn, "probe.rs").unwrap();
        assert!(
            !spawns.is_empty(),
            "生产 spawn 绕过写法 `{bad_spawn}` 必须被检出，实际漏过"
        );
    }
}

#[test]
fn engine_internal_module_boundary_ast_guard_enforces_three_layer_dag() {
    let lib_src = r#"
        pub use plugin::EnginePlugin;
        pub use service::{EngineEventStream, EngineService, ENGINE_SERVICE_KEY};
    "#;
    let forbidden_core =
        collect_restricted_root_reexports(lib_src, &["service", "plugin"]).unwrap();
    let forbidden_service = collect_restricted_root_reexports(lib_src, &["plugin"]).unwrap();

    for bad_core in [
        "use crate::service::EngineService;",
        "use crate::EngineService;",
        "use crate::ENGINE_SERVICE_KEY;",
        "use crate::plugin::EnginePlugin;",
        "use crate::EnginePlugin;",
        "use super::service::EngineEventStream;",
        "use elfin_engine::service::EngineService;",
        "fn f() { let _ = crate::service::ENGINE_SERVICE_KEY; }",
        "fn f() { my_macro!(crate::plugin::EnginePlugin); }",
    ] {
        let v = check_module_boundary_source(
            bad_core,
            "engine core 层",
            "crates/engine/src/loop_runner.rs",
            vec!["loop_runner".to_string()],
            "elfin_engine",
            &["service", "plugin"],
            &forbidden_core,
        );
        assert!(
            !v.is_empty(),
            "engine core 逆向依赖 `{bad_core}` 必须被 AST 守卫拦截"
        );
    }

    let good_core = r#"
        use crate::config::EnginePluginConfig;
        use crate::error::EngineError;
        use crate::session::SessionStore;
        use crate::tools::TOOLS_SERVICE_KEY;
    "#;
    let ok_core = check_module_boundary_source(
        good_core,
        "engine core 层",
        "crates/engine/src/loop_runner.rs",
        vec!["loop_runner".to_string()],
        "elfin_engine",
        &["service", "plugin"],
        &forbidden_core,
    );
    assert!(ok_core.is_empty(), "合法 core 引用被误报: {ok_core:?}");

    for bad_service in [
        "use crate::plugin::EnginePlugin;",
        "use crate::EnginePlugin;",
        "use super::plugin::EnginePlugin;",
        "use elfin_engine::plugin::EnginePlugin;",
    ] {
        let v = check_module_boundary_source(
            bad_service,
            "engine service 层",
            "crates/engine/src/service.rs",
            vec!["service".to_string()],
            "elfin_engine",
            &["plugin"],
            &forbidden_service,
        );
        assert!(
            !v.is_empty(),
            "engine service 逆向依赖 `{bad_service}` 必须被 AST 守卫拦截"
        );
    }

    // Nested core module (`crates/engine/src/run/tool_phase.rs`) must also be blocked from
    // referencing `service` or `plugin` via `super::super::*` or `crate::*`.
    for bad_nested in [
        "use super::super::service::EngineService;",
        "use super::super::plugin::EnginePlugin;",
        "use crate::service::ENGINE_SERVICE_KEY;",
    ] {
        let v = check_module_boundary_source(
            bad_nested,
            "engine core 层",
            "crates/engine/src/run/tool_phase.rs",
            vec!["run".to_string(), "tool_phase".to_string()],
            "elfin_engine",
            &["service", "plugin"],
            &forbidden_core,
        );
        assert!(
            !v.is_empty(),
            "engine 嵌套 core 模块逆向依赖 `{bad_nested}` 必须被 AST 守卫拦截"
        );
    }
}

#[test]
fn spawn_inventory_catches_internal_reexports_and_renamed_pub_use() {
    let reexport_src = "pub use tokio::spawn as launch;";
    let reexport_spawns = collect_production_spawns_in_source(reexport_src, "util.rs").unwrap();
    assert!(
        !reexport_spawns.is_empty(),
        "pub use re-export of spawn must be flagged"
    );

    let internal_import_src = r#"
        use crate::util::spawn;
        fn helper() {
            spawn(async {});
        }
    "#;
    let internal_spawns =
        collect_production_spawns_in_source(internal_import_src, "caller.rs").unwrap();
    assert!(
        internal_spawns.iter().any(|s| s.call_kind == "spawn()"),
        "crate-internal re-export import `use crate::util::spawn; spawn(...)` must be flagged"
    );
}

#[test]
fn crate_registry_rejects_unregistered_crates_dir() {
    let root = std::env::temp_dir().join(format!(
        "elfin_crate_registry_unregistered_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    for rule in CRATE_RULES {
        let dir = root.join("crates").join(rule.dir_name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("Cargo.toml"), "[package]\nname = \"dummy\"\n").unwrap();
    }
    let extra = root.join("crates").join("rogue-crate");
    std::fs::create_dir_all(&extra).unwrap();
    std::fs::write(extra.join("Cargo.toml"), "[package]\nname = \"rogue\"\n").unwrap();

    let violations = check_all_workspace_crates_registered(&root, CRATE_RULES);
    assert!(
        violations.iter().any(|v| v.contains("crates/rogue-crate")),
        "expected unregistered crate violation, got: {violations:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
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

#[test]
fn spawn_scoped_guard_rejects_discarded_cancel_token() {
    let bad_src = r#"
        fn bad_stream(fiber: &Fiber) {
            let _ = fiber.spawn_scoped(move |_| async move {});
            let _ = fiber.spawn_scoped(|_cancel| async move {});
            let _ = fiber.spawn_scoped(|(_ignored): CancelToken| async move {});
        }
        fn good_stream(fiber: &Fiber) {
            let _ = fiber.spawn_scoped(move |scoped_cancel| async move {
                scoped_cancel.cancelled().await;
            });
        }
    "#;
    let (_spawns, ignored) =
        collect_production_spawns_and_ignored_cancels_in_source(bad_src, "crates/demo/src/lib.rs")
            .expect("parse source");
    assert_eq!(
        ignored,
        vec![
            "bad_stream".to_string(),
            "bad_stream".to_string(),
            "bad_stream".to_string(),
        ]
    );
}

#[test]
fn crate_dag_guard_rejects_zombie_and_duplicate_forbidden_deps() {
    let repo = Path::new("repo");
    let rules = [CrateRule {
        name: "elfin-alpha",
        dir_name: "alpha",
        crate_ident: "elfin_alpha",
        tier: 1,
        allowed_deps_only: None,
        forbidden_deps: &["elfin-ghost", "tokio", "tokio"],
        forbidden_tokio_features: &["full"],
    }];
    let metadata = serde_json::json!({
        "packages": [
            {
                "name": "elfin-alpha",
                "manifest_path": "repo/crates/alpha/Cargo.toml",
                "dependencies": [],
                "features": {}
            }
        ]
    });
    let v = check_metadata_dag(&metadata, repo, &rules);
    assert!(
        v.iter()
            .any(|m| m.contains("elfin-ghost") && m.contains("僵尸条目")),
        "zombie elfin-* entry in forbidden_deps must fail: {v:?}"
    );
    assert!(
        v.iter()
            .any(|m| m.contains("tokio") && m.contains("重复条目")),
        "duplicate entry in forbidden_deps must fail: {v:?}"
    );
}
