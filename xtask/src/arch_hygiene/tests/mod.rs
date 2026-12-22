mod dag;

use super::async_io::*;
use super::model::{ParsedCrateSources, ParsedSrcFile};
use super::tiers::*;
use crate::ast_util::module_parts_for_src_file;
use crate::rules::*;
use std::path::{Path, PathBuf};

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
fn intra_crate_role_layering_blocks_upward_edges_and_stale_overrides() {
    let overrides = &[ModuleTierSpec {
        crate_dir: "demo",
        module_prefix: "ghost",
        subtree: false,
        tier: 3,
    }];

    // 1. Upward role edge (domain role 0 -> service role 2, service role 2 -> plugin role 3),
    //    stale override spec (`ghost`), AND automatic zero-registration domain module (`fresh`)
    //    all behave as designed.
    let bad = synthetic_crate(
        "demo",
        "demo",
        &[
            ("error.rs", "pub struct Err;"),
            ("domain_a.rs", "use crate::service::Svc;"),
            ("service.rs", "use crate::plugin::Plg; pub struct Svc;"),
            ("plugin.rs", "use crate::error::Err; pub struct Plg;"),
            ("fresh.rs", "pub struct ZeroFrictionNewDomainModule;"),
        ],
    );
    let v = check_crate_module_dag_and_tiers(&bad, overrides, true);
    assert!(
        v.iter()
            .any(|m| m.contains("逆向跨层依赖") && m.contains("domain_a")),
        "domain -> service upward role edge must fail: {v:?}"
    );
    assert!(
        v.iter()
            .any(|m| m.contains("逆向跨层依赖") && m.contains("service")),
        "service -> plugin upward role edge must fail: {v:?}"
    );
    assert!(
        !v.iter().any(|m| m.contains("fresh")),
        "new domain module must work automatically without manual registration: {v:?}"
    );
    assert!(
        v.iter()
            .any(|m| m.contains("过期条目") && m.contains("ghost")),
        "stale role override entry must fail: {v:?}"
    );

    // 2. Clean downward Corin role layering passes with zero manual entries.
    let clean = synthetic_crate(
        "demo",
        "demo",
        &[
            ("error.rs", "pub struct Err;"),
            ("policy/context.rs", "use crate::error::Err; pub struct C;"),
            ("service.rs", "use crate::policy::context::C; pub struct S;"),
            ("plugin.rs", "use crate::service::S;"),
        ],
    );
    let v_ok = check_crate_module_dag_and_tiers(&clean, &[], true);
    assert!(v_ok.is_empty(), "clean Corin role DAG must pass: {v_ok:?}");

    // 3. Role precedence: `service::tests`, `plugin::sub`, `interceptor::sub` all resolve to role 3,
    //    `service::core` resolves to role 1, `service::handlers` to role 2, and domain modules to 0.
    assert_eq!(default_corin_module_role("error"), 0);
    assert_eq!(default_corin_module_role("policy::context"), 0);
    assert_eq!(default_corin_module_role("service::core"), 1);
    assert_eq!(default_corin_module_role("service"), 2);
    assert_eq!(default_corin_module_role("service::handlers"), 2);
    assert_eq!(default_corin_module_role("service::tests"), 3);
    assert_eq!(default_corin_module_role("plugin"), 3);
    assert_eq!(default_corin_module_role("plugin::sub"), 3);
    assert_eq!(default_corin_module_role("interceptor"), 3);
    assert_eq!(default_corin_module_role("interceptor::sub"), 3);
    assert_eq!(default_corin_module_role("tests"), 3);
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
        "corin_arch_test_size_ratchet_{}",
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

#[test]
fn src_file_size_ratchet_covers_examples_dir() {
    let tmp = std::env::temp_dir().join(format!("elfin_ex_size_ratchet_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let ex_dir = tmp.join("crates").join("demo").join("examples");
    std::fs::create_dir_all(&ex_dir).unwrap();
    std::fs::write(ex_dir.join("huge_example.rs"), "fn main() {}\n".repeat(20)).unwrap();

    let v = check_src_file_size_cap_with(&tmp, 10, &[]);
    assert!(
        v.iter()
            .any(|m| m.contains("huge_example.rs") && m.contains("超过单文件红线")),
        "examples/ blind spot must be covered: {v:?}"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn unsafe_code_policy_guard_catches_unregistered_allow_missing_forbid_and_stale_allowlist() {
    use super::governance::{check_unsafe_code_policy_with, UnsafeAllowEntry};

    let make_crate = |dir: &'static str, ident: &'static str, lib_src: &str, extra_src: &str| {
        ParsedCrateSources {
            spec: WorkspaceCrateSpec {
                dir_name: dir,
                crate_ident: ident,
            },
            files: vec![
                ParsedSrcFile {
                    rel_posix: format!("crates/{dir}/src/lib.rs"),
                    module_id: "lib".to_string(),
                    module_parts: vec!["lib".to_string()],
                    is_bin: false,
                    is_lib_rs: true,
                    ast: syn::parse_file(lib_src).unwrap(),
                },
                ParsedSrcFile {
                    rel_posix: format!("crates/{dir}/src/ffi.rs"),
                    module_id: "ffi".to_string(),
                    module_parts: vec!["ffi".to_string()],
                    is_bin: false,
                    is_lib_rs: false,
                    ast: syn::parse_file(extra_src).unwrap(),
                },
            ],
        }
    };

    let bad = vec![
        make_crate("alpha", "elfin_alpha", "pub fn ok() {}", "pub fn f() {}"),
        make_crate(
            "beta",
            "elfin_beta",
            "#![deny(unsafe_code)]\npub fn ok() {}",
            "#[allow(unsafe_code)]\npub fn f() {}",
        ),
    ];
    let v = check_unsafe_code_policy_with(
        &bad,
        &["elfin-beta", "elfin-stale"],
        &[UnsafeAllowEntry {
            file: "crates/ghost/src/ffi.rs",
            count: 1,
            reason: "stale",
        }],
    );
    assert!(
        v.iter()
            .any(|m| m.contains("crates/alpha/src/lib.rs") && m.contains("#![forbid(unsafe_code)]")),
        "missing forbid must fail: {v:?}"
    );
    assert!(
        v.iter()
            .any(|m| m.contains("crates/beta/src/ffi.rs") && m.contains("未登记")),
        "unregistered allow(unsafe_code) must fail: {v:?}"
    );
    assert!(
        v.iter()
            .any(|m| m.contains("crates/ghost/src/ffi.rs") && m.contains("已过期")),
        "stale allowlist entry must fail: {v:?}"
    );
    assert!(
        v.iter()
            .any(|m| m.contains("elfin-stale") && m.contains("升级回")),
        "stale deny crate must fail: {v:?}"
    );
}

#[test]
fn too_many_arguments_ratchet_catches_new_growth_and_stale_exemptions() {
    use super::governance::{check_too_many_arguments_ratchet_with, TooManyArgsExemption};

    let crates = vec![ParsedCrateSources {
        spec: WorkspaceCrateSpec {
            dir_name: "demo",
            crate_ident: "elfin_demo",
        },
        files: vec![
            ParsedSrcFile {
                rel_posix: "crates/demo/src/a.rs".to_string(),
                module_id: "a".to_string(),
                module_parts: vec!["a".to_string()],
                is_bin: false,
                is_lib_rs: false,
                ast: syn::parse_file(
                    "#[allow(clippy::too_many_arguments)]\nfn f1() {}\n\
                     #[allow(clippy::too_many_arguments)]\nfn f2() {}\n",
                )
                .unwrap(),
            },
            ParsedSrcFile {
                rel_posix: "crates/demo/src/b.rs".to_string(),
                module_id: "b".to_string(),
                module_parts: vec!["b".to_string()],
                is_bin: false,
                is_lib_rs: false,
                ast: syn::parse_file("#[allow(clippy::too_many_arguments)]\nfn g() {}\n").unwrap(),
            },
        ],
    }];

    let v = check_too_many_arguments_ratchet_with(
        &crates,
        &[
            TooManyArgsExemption {
                file: "crates/demo/src/a.rs",
                count: 1,
                reason: "legacy",
            },
            TooManyArgsExemption {
                file: "crates/demo/src/gone.rs",
                count: 1,
                reason: "cleaned",
            },
        ],
    );
    assert!(
        v.iter()
            .any(|m| m.contains("crates/demo/src/a.rs") && m.contains("突破棘轮上限")),
        "growth must fail: {v:?}"
    );
    assert!(
        v.iter()
            .any(|m| m.contains("crates/demo/src/b.rs") && m.contains("新增")),
        "new file exemption must fail: {v:?}"
    );
    assert!(
        v.iter()
            .any(|m| m.contains("crates/demo/src/gone.rs") && m.contains("已过期")),
        "stale exemption must fail: {v:?}"
    );
}

#[test]
fn readme_corin_version_sync_guard_catches_stale_version_drift() {
    use super::governance::check_readme_corin_version_sync_str;

    let cargo = "[workspace.dependencies]\ncorin = \"1.4.0\"\ncorin-process = \"1.4.0\"\n";
    let stale_readme =
        "基于 [`corin`](https://crates.io/crates/corin) `0.3.0` 与 `corin-process` `0.3.0`。\n";
    let v = check_readme_corin_version_sync_str(cargo, stale_readme);
    assert_eq!(v.len(), 2, "both stale versions must fail: {v:?}");

    let stale_prose = "基于 Corin 的运行时。Corin 1.2.0 由 Cargo 从 crates.io 获取。\n";
    let v_prose = check_readme_corin_version_sync_str(cargo, stale_prose);
    assert_eq!(
        v_prose.len(),
        1,
        "stale prose Corin version must fail: {v_prose:?}"
    );

    let zero_match = "基于 Corin 的运行时，未写版本号。\n";
    let v_zero = check_readme_corin_version_sync_str(cargo, zero_match);
    assert!(
        v_zero
            .iter()
            .any(|m| m.contains("未检测到任何 Corin 版本号引用")),
        "zero citations must fail closed instead of silently passing: {v_zero:?}"
    );

    let fresh_readme = "基于 Corin 的运行时。Corin 1.4.0 由 Cargo 从 crates.io 获取。\n";
    let ok = check_readme_corin_version_sync_str(cargo, fresh_readme);
    assert!(ok.is_empty(), "matching prose version must pass: {ok:?}");

    // Inline-table `corin = { version = "1.4.0", ... }` must also be parsed accurately.
    let table_cargo =
        "[workspace.dependencies]\ncorin = { version = \"1.4.0\", default-features = false }\n";
    assert!(check_readme_corin_version_sync_str(table_cargo, fresh_readme).is_empty());
    assert_eq!(
        check_readme_corin_version_sync_str(table_cargo, stale_prose).len(),
        1
    );

    // Missing `corin` version in Cargo.toml must fail closed rather than silently passing.
    let missing_cargo = "[workspace.dependencies]\nserde = \"1.0\"\n";
    assert!(
        check_readme_corin_version_sync_str(missing_cargo, fresh_readme)
            .iter()
            .any(|m| m.contains("未能从根 Cargo.toml 解析"))
    );
}

#[test]
fn sync_primitive_discipline_guard_rejects_std_locks_and_allows_corin_sync() {
    use super::governance::check_sync_primitive_discipline_in_ast;

    let bad_import =
        syn::parse_file("use std::sync::{Arc, Mutex};\npub fn f() { let _ = Mutex::new(1); }\n")
            .expect("parse");
    let v1 = check_sync_primitive_discipline_in_ast("crates/demo/src/a.rs", &bad_import);
    assert!(
        v1.iter().any(|m| m.contains("std::sync::Mutex")),
        "std::sync::Mutex import must fail: {v1:?}"
    );

    let bad_inline =
        syn::parse_file("pub fn f() { let _ = std::sync::RwLock::new(1); }\n").expect("parse");
    let v2 = check_sync_primitive_discipline_in_ast("crates/demo/src/b.rs", &bad_inline);
    assert!(
        v2.iter().any(|m| m.contains("std::sync::RwLock")),
        "inline std::sync::RwLock path must fail: {v2:?}"
    );

    // Module-level import, alias, chained alias, and bottom-of-file import must all be caught.
    let bad_mod_alias = syn::parse_file(
        "pub fn f() { let _ = s::Mutex::new(1); let _ = rust_std::sync::Condvar::new(); }\n\
         use std::sync as s;\n\
         use std as rust_std;\n",
    )
    .expect("parse");
    let v3 = check_sync_primitive_discipline_in_ast("crates/demo/src/alias.rs", &bad_mod_alias);
    assert!(
        v3.iter()
            .any(|m| m.contains("std::sync::Mutex") && m.contains("std::sync::Condvar")),
        "module-alias and bottom-import std::sync locks must fail: {v3:?}"
    );

    let bad_self_group = syn::parse_file(
        "use std::sync::{self, Arc};\npub fn f() { let _ = sync::RwLock::new(1); }\n",
    )
    .expect("parse");
    let v4 = check_sync_primitive_discipline_in_ast("crates/demo/src/group.rs", &bad_self_group);
    assert!(
        v4.iter().any(|m| m.contains("std::sync::RwLock")),
        "self-group std::sync import must fail: {v4:?}"
    );

    let good = syn::parse_file(
        "use corin::core::sync::{Mutex, RwLock};\n\
         use std::sync::Arc;\n\
         #[cfg(test)]\n\
         mod tests { use std::sync::Mutex; }\n\
         #[tokio::test]\n\
         async fn standalone_test() { let _ = std::sync::Mutex::new(1); }\n",
    )
    .expect("parse");
    let ok = check_sync_primitive_discipline_in_ast("crates/demo/src/c.rs", &good);
    assert!(
        ok.is_empty(),
        "corin::core::sync, #[cfg(test)], and #[tokio::test] must pass: {ok:?}"
    );
}

#[test]
fn level_triggered_test_handshake_guard_rejects_notify_waiters_in_tests() {
    use super::governance::check_test_notify_waiters_in_ast;

    let bad_integration =
        syn::parse_file("async fn t(n: &tokio::sync::Notify) { n.notify_waiters(); }\n")
            .expect("parse");
    let v1 = check_test_notify_waiters_in_ast("crates/demo/tests/t.rs", &bad_integration, true);
    assert!(
        v1.iter().any(|m| m.contains("notify_waiters")),
        "integration test notify_waiters must fail: {v1:?}"
    );

    let bad_unit = syn::parse_file(
        "pub fn prod(n: &tokio::sync::Notify) { n.notify_waiters(); }\n\
         #[cfg(test)]\n\
         mod tests { fn t(n: &tokio::sync::Notify) { n.notify_waiters(); } }\n\
         #[tokio::test]\n\
         async fn standalone(n: &tokio::sync::Notify) { n.notify_waiters(); }\n",
    )
    .expect("parse");
    let v2 = check_test_notify_waiters_in_ast("crates/demo/src/lib.rs", &bad_unit, false);
    assert!(
        v2.iter().any(|m| m.contains("2 处")),
        "both #[cfg(test)] and standalone #[tokio::test] notify_waiters must fail: {v2:?}"
    );

    let prod_only =
        syn::parse_file("pub fn prod(n: &tokio::sync::Notify) { n.notify_waiters(); }\n")
            .expect("parse");
    let ok = check_test_notify_waiters_in_ast("crates/demo/src/lib.rs", &prod_only, false);
    assert!(ok.is_empty(), "production notify_waiters must pass: {ok:?}");
}

#[test]
fn corin_service_contract_guard_enforces_object_envelope_and_error_payload() {
    use super::mental_model::check_corin_service_contracts_in_ast;

    let bad_svc = syn::parse_file(
        "#[corin::service(name = \"demo\", version = 1)]\n\
         pub trait Demo {\n\
             async fn ping(&self) -> Result<String, String>;\n\
         }\n",
    )
    .expect("parse");
    let v = check_corin_service_contracts_in_ast("crates/contracts/src/demo.rs", &bad_svc);
    assert!(
        v.iter().any(|m| m.contains("envelope = \"object\"")),
        "missing object envelope must fail: {v:?}"
    );
    assert!(
        v.iter().any(|m| m.contains("ErrorPayload")),
        "raw String error return must fail: {v:?}"
    );

    let good_svc = syn::parse_file(
        "#[corin::service(name = \"demo\", version = 1, envelope = \"object\")]\n\
         pub trait Demo {\n\
             async fn ping(&self) -> std::result::Result<String, corin::ErrorPayload>;\n\
         }\n",
    )
    .expect("parse");
    let ok = check_corin_service_contracts_in_ast("crates/contracts/src/demo.rs", &good_svc);
    assert!(
        ok.is_empty(),
        "valid ADR 0015 service contract must pass: {ok:?}"
    );
}

#[test]
fn corin_mental_model_bypass_guard_catches_unregistered_and_stale_bypasses() {
    use super::mental_model::{check_corin_mental_model_bypasses_with, MentalModelAllowEntry};
    use super::model::{ParsedCrateSources, ParsedSrcFile};
    use crate::rules::WorkspaceCrateSpec;

    let bad_file = ParsedSrcFile {
        rel_posix: "crates/demo/src/a.rs".to_string(),
        module_id: "a".to_string(),
        module_parts: vec!["a".to_string()],
        is_bin: false,
        is_lib_rs: false,
        ast: syn::parse_file(
            "pub async fn f(ctx: &Ctx) {\n\
                 let _ = DemoService::local_direct(ctx);\n\
                 let _ = ctx.call_iface(\"x@1\", 1, \"m\", serde_json::Value::Null).await;\n\
                 let _ = ctx.emit(\"ev\", vec![]).await;\n\
                 let _ = ctx.hook_get(\"x\", |_| None);\n\
             }\n\
             #[tokio::test]\n\
             async fn test_bypass(ctx: &Ctx) {\n\
                 let _ = DemoService::local_direct(ctx);\n\
                 let _ = ctx.emit(\"ev\", vec![]).await;\n\
             }\n",
        )
        .expect("parse"),
    };
    let crates = vec![ParsedCrateSources {
        spec: WorkspaceCrateSpec {
            dir_name: "demo",
            crate_ident: "demo",
        },
        files: vec![bad_file],
    }];

    let v = check_corin_mental_model_bypasses_with(
        &crates,
        &[MentalModelAllowEntry {
            file: "crates/demo/src/stale.rs",
            count: 1,
            reason: "stale",
        }],
        &[],
    );
    assert!(
        v.iter()
            .any(|m| m.contains("crates/demo/src/a.rs") && m.contains("RAW_CORIN_CALL_ALLOWLIST")),
        "unregistered raw call / local_direct must fail: {v:?}"
    );
    assert!(
        v.iter()
            .any(|m| m.contains("crates/demo/src/a.rs")
                && m.contains("ADVANCED_CORIN_API_ALLOWLIST")),
        "unregistered ctx.emit / hook_get must fail: {v:?}"
    );
    assert!(
        v.iter()
            .any(|m| m.contains("crates/demo/src/stale.rs") && m.contains("已过期")),
        "stale allowlist entry must fail: {v:?}"
    );

    let ok = check_corin_mental_model_bypasses_with(
        &crates,
        &[MentalModelAllowEntry {
            file: "crates/demo/src/a.rs",
            count: 2,
            reason: "explicitly audited raw call",
        }],
        &[MentalModelAllowEntry {
            file: "crates/demo/src/a.rs",
            count: 2,
            reason: "explicitly audited broadcast/hook",
        }],
    );
    assert!(
        ok.is_empty(),
        "exact liveness-pinned counts must pass: {ok:?}"
    );
}

#[test]
fn contributing_governance_sync_guard_catches_stale_ffi_path_and_line_cap() {
    use super::governance::{check_contributing_governance_sync_str, UnsafeAllowEntry};

    let sites = &[UnsafeAllowEntry {
        file: "crates/tools/src/shell/platform.rs",
        count: 1,
        reason: "OS FFI",
    }];
    let stale_md = "FFI files: `crates/tools/src/shell.rs`. Size cap: `1300` lines.";
    let bad = check_contributing_governance_sync_str(stale_md, sites, 1100);
    assert!(
        bad.iter()
            .any(|m| m.contains("crates/tools/src/shell/platform.rs")),
        "missing FFI path must fail: {bad:?}"
    );
    assert!(
        bad.iter().any(|m| m.contains("`1100`")),
        "stale line cap must fail: {bad:?}"
    );

    let synced_md = "FFI files: `crates/tools/src/shell/platform.rs`. Size cap: `1100` lines.";
    assert!(
        check_contributing_governance_sync_str(synced_md, sites, 1100).is_empty(),
        "synced CONTRIBUTING.md must pass"
    );
}

#[test]
fn visibility_is_not_an_import_but_parent_symbol_access_is() {
    let inspect = |child: &str| {
        let graph = synthetic_crate(
            "engine",
            "elfin_engine",
            &[
                (
                    "owner/mod.rs",
                    "mod leaf; use self::leaf::Data; pub struct Host;",
                ),
                ("owner/leaf.rs", child),
            ],
        );
        check_crate_module_dag_and_tiers(&graph, &[], false)
    };
    let ok = inspect("pub(super) struct Data { pub(in crate::owner) count: usize }");
    assert!(ok.is_empty(), "{ok:?}");
    let cycle = inspect("pub(super) struct Data(pub(super) super::Host);");
    assert!(
        cycle
            .iter()
            .any(|e| e.contains("owner::leaf") && e.contains("owner ->")),
        "{cycle:?}"
    );
}

#[test]
fn cross_module_inherent_impl_guard_catches_same_and_higher_tier_coupling() {
    let same_tier = &[
        mod_tier("demo", "jsonl", 4),
        mod_tier("demo", "jsonl::fork", 4),
    ];

    // 1. Direct import, renamed import, qualified path, glob import, and type alias all fail at same tier.
    for (label, fork_src) in [
        (
            "direct import",
            "use super::Store; impl Store { pub(super) fn fork(&self) {} }",
        ),
        (
            "renamed import",
            "use super::Store as S; impl S { pub(super) fn fork(&self) {} }",
        ),
        (
            "qualified path",
            "impl super::Store { pub(super) fn fork(&self) {} }",
        ),
        (
            "glob import",
            "use super::*; impl Store { pub(super) fn fork(&self) {} }",
        ),
        (
            "type alias",
            "type StoreAlias = super::Store; impl StoreAlias { pub(super) fn fork(&self) {} }",
        ),
    ] {
        let bad = synthetic_crate(
            "demo",
            "elfin_demo",
            &[
                ("jsonl/mod.rs", "mod fork; pub struct Store;"),
                ("jsonl/fork.rs", fork_src),
            ],
        );
        let v = check_crate_module_dag_and_tiers(&bad, same_tier, true);
        assert!(
            v.iter()
                .any(|m| m.contains("跨模块同层/逆向固有实现") && m.contains("jsonl::fork")),
            "{label} same-tier inherent impl must fail: {v:?}"
        );
    }

    // 2. Higher-tier target (fork tier 3 implementing Store defined in jsonl tier 4) fails.
    let upward_tiers = &[
        mod_tier("demo", "jsonl::fork", 3),
        mod_tier("demo", "jsonl", 4),
    ];
    let upward = synthetic_crate(
        "demo",
        "elfin_demo",
        &[
            ("jsonl/mod.rs", "mod fork; pub struct Store;"),
            (
                "jsonl/fork.rs",
                "use super::Store; impl Store { pub(super) fn fork(&self) {} }",
            ),
        ],
    );
    let v_up = check_crate_module_dag_and_tiers(&upward, upward_tiers, true);
    assert!(
        v_up.iter()
            .any(|m| m.contains("跨模块同层/逆向固有实现") && m.contains("Store")),
        "higher-tier target inherent impl must fail: {v_up:?}"
    );

    // 3. Strictly downward inherent impl (tier 4 implementing type defined in tier 3),
    //    local inherent impl, trait impl, and #[cfg(test)] inherent impl all pass.
    let downward_tiers = &[
        mod_tier("demo", "service::core", 3),
        mod_tier("demo", "service::interactive", 4),
    ];
    let clean = synthetic_crate(
        "demo",
        "elfin_demo",
        &[
            (
                "service/core.rs",
                "pub struct CliService; impl CliService { pub fn base(&self) {} }",
            ),
            (
                "service/interactive.rs",
                "use super::core::CliService;\n\
                 impl CliService { pub fn run(&self) {} }\n\
                 impl std::fmt::Display for CliService {\n\
                     fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { Ok(()) }\n\
                 }",
            ),
        ],
    );
    let v_ok = check_crate_module_dag_and_tiers(&clean, downward_tiers, true);
    assert!(
        v_ok.is_empty(),
        "strictly downward cross-module inherent impl must pass: {v_ok:?}"
    );
}

#[test]
fn inline_pub_mod_guard_rejects_production_inline_pub_mod_and_allows_file_private_and_test_mods() {
    let tiers = &[
        mod_tier("demo", "settings", 1),
        mod_tier("demo", "trust", 1),
    ];

    // Non-test inline `pub mod` in both a submodule file and `lib.rs` must be rejected.
    let bad = synthetic_crate(
        "demo",
        "elfin_demo",
        &[
            (
                "lib.rs",
                "pub mod settings;\npub mod trust;\npub mod sneaky { pub fn x() {} }",
            ),
            (
                "settings.rs",
                "pub mod inline_trust { pub fn check() {} }\npub struct Settings;",
            ),
            ("trust.rs", "pub struct Trust;"),
        ],
    );
    let v = check_crate_module_dag_and_tiers(&bad, tiers, true);
    assert!(
        v.iter()
            .any(|m| m.contains("settings.rs") && m.contains("pub mod inline_trust")),
        "inline pub mod in submodule must fail: {v:?}"
    );
    assert!(
        v.iter()
            .any(|m| m.contains("lib.rs") && m.contains("pub mod sneaky")),
        "inline pub mod in lib.rs must fail: {v:?}"
    );

    // File-backed `pub mod trust;`, private `mod helper {}`, `pub(crate) mod win_os {}`,
    // and `#[cfg(test)] pub mod test_helpers {}` must all pass.
    let good = synthetic_crate(
        "demo",
        "elfin_demo",
        &[
            ("lib.rs", "pub mod settings;\npub mod trust;"),
            (
                "settings.rs",
                "mod private_helper { pub(super) fn f() {} }\n\
                 pub(crate) mod win_os { pub(crate) fn g() {} }\n\
                 #[cfg(test)]\n\
                 pub mod test_helpers { pub fn h() {} }\n\
                 pub struct Settings;",
            ),
            ("trust.rs", "pub struct Trust;"),
        ],
    );
    let v_ok = check_crate_module_dag_and_tiers(&good, tiers, true);
    assert!(
        v_ok.is_empty(),
        "file-backed, private, pub(crate), and #[cfg(test)] inline mods must pass: {v_ok:?}"
    );
}

#[test]
fn streaming_log_io_guard_rejects_whole_file_reads_and_allows_bufreader() {
    let bad = vec![
        synthetic_crate(
            "session",
            "elfin_session",
            &[
                (
                    "jsonl/reader.rs",
                    "pub fn load(p: &std::path::Path) { let _ = std::fs::read(p); }",
                ),
                (
                    "jsonl/upgrade.rs",
                    "use std::fs::{self, read_to_string as slurp};\n\
                     pub fn up(p: &std::path::Path) { let _ = fs::read(p); let _ = slurp(p); }",
                ),
            ],
        ),
        synthetic_crate(
            "cli",
            "elfin_cli",
            &[(
                "editor/state.rs",
                "pub fn hist(p: &std::path::Path) { let _ = std::fs::read_to_string(p); }",
            )],
        ),
    ];
    let v = check_streaming_log_io_hygiene(&bad);
    assert_eq!(
        v.len(),
        4,
        "must catch all 4 whole-file reads across session/jsonl and cli editor history: {v:?}"
    );
    assert!(v.iter().any(|m| m.contains("jsonl/reader.rs")));
    assert!(v.iter().any(|m| m.contains("jsonl/upgrade.rs")));
    assert!(v.iter().any(|m| m.contains("editor/state.rs")));

    let good = vec![
        synthetic_crate(
            "session",
            "elfin_session",
            &[(
                "jsonl/reader.rs",
                "use std::io::BufReader;\n\
                 pub fn load(p: &std::path::Path) { let _ = std::fs::File::open(p).map(BufReader::new); }\n\
                 #[cfg(test)]\n\
                 mod tests { fn check(p: &std::path::Path) { let _ = std::fs::read(p); } }",
            )],
        ),
        synthetic_crate(
            "cli",
            "elfin_cli",
            &[(
                "editor/state.rs",
                "pub fn hist(p: &std::path::Path) { let _ = std::fs::File::open(p); }",
            )],
        ),
    ];
    let v_ok = check_streaming_log_io_hygiene(&good);
    assert!(
        v_ok.is_empty(),
        "streaming File::open/BufReader and #[cfg(test)] reads must pass: {v_ok:?}"
    );
}
