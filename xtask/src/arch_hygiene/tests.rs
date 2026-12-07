use super::async_io::*;
use super::tiers::*;
use super::*;

fn synthetic_crate(
    dir_name: &'static str,
    crate_ident: &'static str,
    files: &[(&str, &str)],
) -> ParsedCrateSources {
    let parsed = files
        .iter()
        .map(|(rel_from_src, src)| {
            let path = PathBuf::from(rel_from_src);
            let parts = module_parts_for_src_file(Path::new(""), &path);
            let module_id = parts.join("::");
            ParsedSrcFile {
                rel_posix: format!("crates/{dir_name}/src/{rel_from_src}"),
                module_id,
                module_parts: parts,
                is_bin: rel_from_src.starts_with("bin/"),
                is_lib_rs: *rel_from_src == "lib.rs",
                ast: syn::parse_file(src).expect("valid synthetic rust source"),
            }
        })
        .collect();
    ParsedCrateSources {
        spec: WorkspaceCrateSpec {
            dir_name,
            crate_ident,
        },
        files: parsed,
    }
}

#[test]
fn intra_crate_dag_guard_catches_2_and_3_node_cycles_including_reexport_and_bottom_alias() {
    // 2-node direct cycle: a -> b -> a
    let c2 = synthetic_crate(
        "engine",
        "elfin_engine",
        &[
            ("a.rs", "use crate::b::B; pub struct A(pub B);"),
            ("b.rs", "use crate::a::A; pub struct B(pub A);"),
        ],
    );
    let v2 = check_crate_module_dag_and_tiers(&c2, &[], false);
    assert!(
        v2.iter().any(|m| m.contains("依赖环")),
        "2-node cycle must be caught: {v2:?}"
    );

    // 3-node cycle via crate-root re-export + bottom-of-file `extern crate self as alias;`:
    let c3 = synthetic_crate(
        "engine",
        "elfin_engine",
        &[
            ("lib.rs", "pub use config::Cfg;"),
            (
                "run/a.rs",
                "use alias::policy::b::B;\nextern crate self as alias;",
            ),
            ("policy/b.rs", "use crate::Cfg;"),
            ("config.rs", "use crate::run::a::X; pub struct Cfg;"),
        ],
    );
    let v3 = check_crate_module_dag_and_tiers(&c3, &[], false);
    assert!(
        v3.iter().any(|m| m.contains("依赖环")),
        "3-node cycle through lib.rs re-export + bottom extern crate alias must be caught: {v3:?}"
    );

    // Bare child submodule re-export cycle inside `mod.rs`:
    // `tools` -> `policy` (`mod.rs`) -> bare `pub use tool::T;` -> `policy::tool` -> `tools`
    let c4 = synthetic_crate(
        "engine",
        "elfin_engine",
        &[
            ("policy/mod.rs", "pub use tool::T;"),
            (
                "policy/tool.rs",
                "pub struct T; fn f() { crate::tools::x(); }",
            ),
            ("tools.rs", "use crate::policy::T; pub fn x() {}"),
        ],
    );
    let v4 = check_crate_module_dag_and_tiers(&c4, &[], false);
    assert!(
        v4.iter().any(|m| m.contains("依赖环")),
        "bare mod.rs child re-export cycle must be caught: {v4:?}"
    );
}

#[test]
fn intra_crate_tier_order_blocks_upward_edges_unregistered_modules_and_stale_specs() {
    let tiers = &[
        ModuleTierSpec {
            crate_dir: "demo",
            module_prefix: "error",
            subtree: false,
            tier: 0,
        },
        ModuleTierSpec {
            crate_dir: "demo",
            module_prefix: "policy",
            subtree: true,
            tier: 1,
        },
        ModuleTierSpec {
            crate_dir: "demo",
            module_prefix: "run",
            subtree: true,
            tier: 2,
        },
        ModuleTierSpec {
            crate_dir: "demo",
            module_prefix: "ghost",
            subtree: false,
            tier: 3,
        },
    ];

    // 1. Upward edge (policy tier 1 -> run tier 2), unregistered module (`orphan`),
    //    and stale tier spec (`ghost`) all fail closed.
    let bad = synthetic_crate(
        "demo",
        "demo",
        &[
            ("error.rs", "pub struct Err;"),
            ("policy/context.rs", "use crate::run::turn::T;"),
            ("run/turn.rs", "use crate::error::Err; pub struct T;"),
            ("orphan.rs", "pub struct Unregistered;"),
        ],
    );
    let v = check_crate_module_dag_and_tiers(&bad, tiers, true);
    assert!(
        v.iter().any(|m| m.contains("逆向跨层依赖")),
        "upward tier edge must fail: {v:?}"
    );
    assert!(
        v.iter()
            .any(|m| m.contains("未在 INTRA_CRATE_MODULE_TIERS 登记") && m.contains("orphan")),
        "unregistered module must fail closed: {v:?}"
    );
    assert!(
        v.iter()
            .any(|m| m.contains("过期条目") && m.contains("ghost")),
        "stale tier entry must fail: {v:?}"
    );

    // 2. Clean downward DAG with exact tier coverage passes.
    let clean_tiers = &tiers[..3];
    let clean = synthetic_crate(
        "demo",
        "demo",
        &[
            ("error.rs", "pub struct Err;"),
            ("policy/context.rs", "use crate::error::Err;"),
            ("run/turn.rs", "use crate::policy::context;"),
        ],
    );
    let v_ok = check_crate_module_dag_and_tiers(&clean, clean_tiers, true);
    assert!(v_ok.is_empty(), "clean tiered DAG must pass: {v_ok:?}");
}

#[test]
fn async_blocking_io_guard_catches_direct_and_bottom_imported_calls_and_allows_offload() {
    let bad = synthetic_crate(
        "tools",
        "elfin_tools",
        &[(
            "bad.rs",
            r#"
            async fn top_uses_bottom_import() {
                let _ = read_to_string("a");
                let _ = File::open("a");
                sleep(std::time::Duration::from_millis(1));
                let _ = std::process::Command::new("echo").arg("hi").status();
            }

            fn boxed_async() {
                let _ = Box::pin(async move {
                    let _ = std::fs::metadata("a");
                });
            }

            async fn properly_offloaded() {
                let _ = run_blocking_io(tok, |_| {
                    let _ = std::fs::read("ok");
                    sleep(std::time::Duration::from_millis(1));
                }).await;
            }

            #[cfg(test)]
            impl Foo {
                async fn test_only_fs() {
                    let _ = std::fs::write("ok_in_test", b"x");
                }
            }

            use std::fs::{File, read_to_string};
            use std::thread::sleep;
            "#,
        )],
    );

    let violations = check_async_blocking_io(&[bad], &[]);
    assert_eq!(
        violations.len(),
        2,
        "expected exactly 2 violating functions (top_uses_bottom_import & boxed_async), got: {violations:?}"
    );
    assert!(violations
        .iter()
        .any(|v| v.contains("top_uses_bottom_import") && v.contains("4 处")));
    assert!(violations
        .iter()
        .any(|v| v.contains("boxed_async") && v.contains("1 处")));
    assert!(!violations.iter().any(|v| v.contains("properly_offloaded")));
    assert!(!violations.iter().any(|v| v.contains("test_only_fs")));

    // Stale allowlist entry must fail CI.
    let clean = synthetic_crate("tools", "elfin_tools", &[("clean.rs", "async fn ok() {}")]);
    let stale = check_async_blocking_io(
        &[clean],
        &[AsyncBlockingAllowEntry {
            file: "crates/tools/src/clean.rs",
            enclosing_fn: "ok",
            count: 1,
            reason: "no longer needed",
        }],
    );
    assert!(
        stale.iter().any(|v| v.contains("过期条目")),
        "stale async allowlist entry must fail CI: {stale:?}"
    );
}

#[test]
fn test_file_size_ratchet_catches_oversized_growth_and_stale_exemptions() {
    let tmp = std::env::temp_dir().join(format!(
        "cordis_arch_test_size_ratchet_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    let tests_dir = tmp.join("crates").join("demo").join("tests");
    std::fs::create_dir_all(&tests_dir).unwrap();
    std::fs::write(tests_dir.join("too_big.rs"), "fn a() {}\n".repeat(25)).unwrap();
    std::fs::write(tests_dir.join("now_small.rs"), "fn b() {}\n".repeat(5)).unwrap();

    let v1 = check_test_file_size_cap_with(&tmp, 10, &[]);
    assert!(v1
        .iter()
        .any(|m| m.contains("too_big.rs") && m.contains("超过单文件红线")));

    let v2 = check_test_file_size_cap_with(
        &tmp,
        10,
        &[
            OversizedTestExemption {
                file: "crates/demo/tests/too_big.rs",
                max_lines: 20,
                reason: "legacy",
            },
            OversizedTestExemption {
                file: "crates/demo/tests/now_small.rs",
                max_lines: 15,
                reason: "legacy shrunk",
            },
        ],
    );
    assert!(v2
        .iter()
        .any(|m| m.contains("too_big.rs") && m.contains("高水位棘轮")));
    assert!(v2
        .iter()
        .any(|m| m.contains("now_small.rs") && m.contains("已过期")));

    let v3 = check_test_file_size_cap_with(
        &tmp,
        10,
        &[OversizedTestExemption {
            file: "crates/demo/tests/too_big.rs",
            max_lines: 25,
            reason: "legacy capped at 25",
        }],
    );
    assert!(v3.is_empty(), "valid high-water ratchet must pass: {v3:?}");

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn meta_guard_rejects_empty_reasons_and_duplicate_allowlist_keys() {
    let v = check_allowlist_hygiene(
        &[
            ("a.rs", "f", ".spawn()", "valid"),
            ("a.rs", "f", ".spawn()", ""),
        ],
        &[AsyncBlockingAllowEntry {
            file: "b.rs",
            enclosing_fn: "g",
            count: 0,
            reason: "   ",
        }],
        &[OversizedTestExemption {
            file: "c.rs",
            max_lines: 100,
            reason: "",
        }],
    );
    assert!(v
        .iter()
        .any(|m| m.contains("PRODUCTION_SPAWN_ALLOWLIST 存在重复")));
    assert!(v.iter().any(|m| m.contains("缺少非空 boundary")));
    assert!(v.iter().any(|m| m.contains("ASYNC_BLOCKING_IO_ALLOWLIST")));
    assert!(v.iter().any(|m| m.contains("OVERSIZED_TEST_EXEMPTIONS")));
}

#[test]
fn src_file_size_ratchet_catches_unexempted_growth_and_stale_exemptions() {
    let tmp = std::env::temp_dir().join(format!("elfin_src_size_ratchet_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let src_dir = tmp.join("crates").join("demo").join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::write(src_dir.join("too_big.rs"), "fn a() {}\n".repeat(25)).unwrap();
    std::fs::write(src_dir.join("now_small.rs"), "fn b() {}\n".repeat(5)).unwrap();

    let v1 = check_src_file_size_cap_with(&tmp, 10, &[]);
    assert!(v1
        .iter()
        .any(|m| m.contains("too_big.rs") && m.contains("超过单文件红线")));

    let v2 = check_src_file_size_cap_with(
        &tmp,
        10,
        &[
            OversizedTestExemption {
                file: "crates/demo/src/too_big.rs",
                max_lines: 20,
                reason: "legacy",
            },
            OversizedTestExemption {
                file: "crates/demo/src/now_small.rs",
                max_lines: 15,
                reason: "legacy shrunk",
            },
        ],
    );
    assert!(v2
        .iter()
        .any(|m| m.contains("too_big.rs") && m.contains("高水位棘轮")));
    assert!(v2
        .iter()
        .any(|m| m.contains("now_small.rs") && m.contains("已过期")));

    let v3 = check_src_file_size_cap_with(
        &tmp,
        10,
        &[OversizedTestExemption {
            file: "crates/demo/src/too_big.rs",
            max_lines: 25,
            reason: "legacy capped at 25",
        }],
    );
    assert!(
        v3.is_empty(),
        "valid src high-water ratchet must pass: {v3:?}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
