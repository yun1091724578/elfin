mod workflow;

use super::boundaries::*;
use super::dag::*;
use super::spawns::*;
use super::*;
use crate::rules::*;
use serde_json::json;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

pub(super) struct TempDir {
    pub(super) path: PathBuf,
}

impl TempDir {
    pub(super) fn new(label: &str) -> Self {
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
                "name": "elfin-permission",
                "manifest_path": "/repo/crates/permission/Cargo.toml",
                "dependencies": [
                    { "name": "elfin-ir", "kind": null, "features": [] },
                    { "name": "elfin-contracts", "kind": null, "features": [] }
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
                "name": "elfin-permission",
                "manifest_path": "/repo/crates/permission/Cargo.toml",
                "dependencies": [
                    { "name": "elfin-ir", "kind": null, "features": [] },
                    { "name": "elfin-contracts", "kind": null, "features": [] }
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
                    { "name": "elfin-permission", "kind": null, "features": [] },
                    { "name": "elfin-sandbox", "kind": null, "features": [] },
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
        "elfin-permission",
        "elfin-sandbox",
        "full",
    ] {
        assert!(
            violations
                .iter()
                .any(|v| v.contains("elfin-engine") && v.contains(forbidden)),
            "expected violation for {forbidden}, got {violations:?}"
        );
    }

    // Keep the package inventory in sync while specifying the permitted edges independently.
    let packages = CRATE_RULES.iter().map(|rule| {
        let (normal, dev): (&[&str], &[&str]) = match rule.name {
            "elfin-ir" => (&["serde"], &[]),
            "elfin-contracts" => (&["elfin-ir","corin"], &[]),
            "elfin-provider" | "elfin-tools" | "elfin-session" | "elfin-context" => (&["elfin-ir"], &[]),
            "elfin-permission" => (&["elfin-ir","elfin-contracts"], &[]),
            "elfin-engine" => (&["elfin-ir","corin"], &["elfin-provider","elfin-tools","elfin-session"]),
            "elfin-sandbox" => (&["elfin-tools","corin-sandbox"], &[]),
            "elfin-host" => (&["elfin-ir","elfin-fs","elfin-contracts","elfin-context","elfin-permission","elfin-tools","elfin-session","elfin-sandbox","corin"], &[]),
            "elfin-cli" => (&["elfin-ir","elfin-provider","elfin-tools","elfin-session","elfin-engine","elfin-sandbox","elfin-host"],&[]),
            "elfin-eval" => (&["elfin-ir","elfin-provider","elfin-tools","elfin-session","elfin-engine","elfin-host"],&[]),
            "elfin-integration-tests" => (&[], &["elfin-engine","elfin-tools"]),
            _ => (&[],&[]),
        };
        let deps = normal.iter().map(|name| json!({"name":name,"kind":null,"features":[]}))
            .chain(dev.iter().map(|name| json!({"name":name,"kind":"dev","features":[]})))
            .collect::<Vec<_>>();
        json!({"name":rule.name, "manifest_path":format!("/repo/crates/{}/Cargo.toml",rule.dir_name), "dependencies":deps})
    }).collect::<Vec<_>>();
    let good_metadata = json!({"packages":packages});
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
fn crate_dag_guard_default_denies_same_tier_and_unregistered_cross_tier_dev_deps() {
    let root = PathBuf::from("/repo");
    // 1. Default-deny same-tier normal deps: even without manual `forbidden_deps` duplication,
    //    `elfin-provider (T1) -> elfin-hooks (T1)` and `elfin-driver (T2) -> elfin-engine (T2)`
    //    MUST fail closed!
    // 2. Unregistered upward/lateral dev-dep (`elfin-hooks (T1) --dev--> elfin-engine (T2)`)
    //    MUST fail closed!
    let packages = CRATE_RULES
        .iter()
        .map(|rule| {
            let (normal, dev): (&[&str], &[&str]) = match rule.name {
                "elfin-ir" => (&["serde"], &[]),
                "elfin-contracts" => (&["elfin-ir", "corin"], &[]),
                "elfin-provider" => (&["elfin-ir", "elfin-hooks"], &[]),
                "elfin-hooks" => (&["elfin-ir"], &["elfin-engine"]),
                "elfin-engine" => (&["elfin-ir", "corin"], &[]),
                "elfin-sandbox" => (&["elfin-tools", "corin-sandbox"], &[]),
                _ => (&[], &[]),
            };
            let deps = normal
                .iter()
                .map(|name| json!({"name": name, "kind": null, "features": []}))
                .chain(
                    dev.iter()
                        .map(|name| json!({"name": name, "kind": "dev", "features": []})),
                )
                .collect::<Vec<_>>();
            json!({
                "name": rule.name,
                "manifest_path": format!("/repo/crates/{}/Cargo.toml", rule.dir_name),
                "dependencies": deps
            })
        })
        .collect::<Vec<_>>();
    let bad_meta = json!({ "packages": packages });
    let violations = check_metadata_dag(&bad_meta, &root, CRATE_RULES);
    assert!(
        violations.iter().any(|v| v.contains("elfin-provider")
            && v.contains("elfin-hooks")
            && v.contains("同层")),
        "same-tier elfin-provider -> elfin-hooks must be denied by default: {violations:?}"
    );
    assert!(
        violations.iter().any(|v| v.contains("elfin-hooks")
            && v.contains("elfin-engine")
            && v.contains("dev-dependencies")),
        "unregistered upward dev-dep elfin-hooks -> elfin-engine must fail closed: {violations:?}"
    );

    // 3. Stale `allowed_same_tier_deps` and stale `DEV_DEP_CROSS_TIER_ALLOWLIST` entries must fail
    //    when liveness checking is enabled.
    let stale_rules = [
        CrateRule {
            name: "elfin-a",
            dir_name: "a",
            crate_ident: "elfin_a",
            tier: 1,
            allowed_deps_only: None,
            allowed_same_tier_deps: &["elfin-b"],
            forbidden_deps: &[],
            forbidden_tokio_features: &["full"],
        },
        CrateRule {
            name: "elfin-b",
            dir_name: "b",
            crate_ident: "elfin_b",
            tier: 1,
            allowed_deps_only: None,
            allowed_same_tier_deps: &[],
            forbidden_deps: &[],
            forbidden_tokio_features: &["full"],
        },
    ];
    let stale_meta = json!({
        "packages": [
            { "name": "elfin-a", "manifest_path": "/repo/crates/a/Cargo.toml", "dependencies": [] },
            { "name": "elfin-b", "manifest_path": "/repo/crates/b/Cargo.toml", "dependencies": [] }
        ]
    });
    let stale_v = check_metadata_dag_with(
        &stale_meta,
        &root,
        &stale_rules,
        &[("elfin-a", "elfin-b")],
        true,
    );
    assert!(
        stale_v
            .iter()
            .any(|v| v.contains("allowed_same_tier_deps") && v.contains("已过期")),
        "stale allowed_same_tier_deps must fail: {stale_v:?}"
    );
    assert!(
        stale_v
            .iter()
            .any(|v| v.contains("DEV_DEP_CROSS_TIER_ALLOWLIST") && v.contains("已过期")),
        "stale DEV_DEP_CROSS_TIER_ALLOWLIST must fail: {stale_v:?}"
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
        allowed_same_tier_deps: &[],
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

#[test]
fn crate_dag_rejects_cycles_closed_by_dev_dependencies() {
    let root = PathBuf::from("/repo");
    let graph = json!({"packages": [
        {"name":"elfin-ir","manifest_path":"/repo/crates/agent-ir/Cargo.toml",
         "dependencies":[{"name":"elfin-provider","kind":"dev","features":[]}]},
        {"name":"elfin-provider","manifest_path":"/repo/crates/provider/Cargo.toml",
         "dependencies":[{"name":"elfin-ir","kind":null,"features":[]}]}
    ]});
    let errors = check_metadata_dag(&graph, &root, CRATE_RULES);
    assert!(
        errors
            .iter()
            .any(|e| e.contains("elfin-ir -> elfin-provider")
                || e.contains("elfin-provider -> elfin-ir")),
        "{errors:?}"
    );
}

#[test]
fn sandbox_backend_is_injected_by_the_host_only() {
    let root = PathBuf::from("/repo");
    for package in [
        "elfin-engine",
        "elfin-tools",
        "elfin-permission",
        "elfin-host",
        "elfin-cli",
        "elfin-sandbox",
    ] {
        let graph = json!({"packages":[{"name":package,"manifest_path":"/repo/crates/sample/Cargo.toml",
            "dependencies":[{"name":"corin-sandbox","rename":"renamed","kind":null}]}]});
        let violations = check_metadata_dag(&graph, &root, CRATE_RULES);
        assert_eq!(
            violations
                .iter()
                .any(|e| e.contains("inject ProcessLauncher")),
            package != "elfin-sandbox",
            "{violations:?}"
        );
    }
}

#[test]
fn corin_dependencies_must_resolve_without_local_overrides() {
    let registry = "[[package]]\nname = \"corin\"\nversion = \"1.4.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
    assert!(super::dag::check_lockfile_str(registry).is_empty());
    let patched = format!("{registry}[[package]]\nname = \"corin-sandbox\"\nversion = \"1.4.0\"\n");
    let errors = super::dag::check_lockfile_str(&patched);
    assert_eq!(errors.len(), 1);
    assert!(errors[0].contains("corin-sandbox"));
}

#[test]
fn deny_toml_workspace_sync_guard_catches_missing_duplicate_and_stale_crates() {
    use std::collections::BTreeSet;

    let expected: BTreeSet<String> = ["elfin-ir", "elfin-driver", "xtask"]
        .into_iter()
        .map(String::from)
        .collect();

    let clean = r#"
[licenses]
version = 2
exceptions = [
    { crate = "elfin-ir", allow = ["LicenseRef-MITNC-1.0"] },
    { crate = "elfin-driver", allow = ["LicenseRef-MITNC-1.0"] },
    { crate = "xtask", allow = ["LicenseRef-MITNC-1.0"] },
]
clarify = [
    { crate = "elfin-ir", expression = "LicenseRef-MITNC-1.0", license-files = [{ path = "../../LICENSE", hash = 0xe0e15232 }] },
    { crate = "elfin-driver", expression = "LicenseRef-MITNC-1.0", license-files = [{ path = "../../LICENSE", hash = 0xe0e15232 }] },
    { crate = "xtask", expression = "LicenseRef-MITNC-1.0", license-files = [{ path = "../LICENSE", hash = 0xe0e15232 }] },
]
"#;
    assert!(
        check_deny_toml_workspace_sync_str(clean, &expected).is_empty(),
        "clean deny.toml must pass"
    );

    let drifted = r#"
[licenses]
version = 2
exceptions = [
    { crate = "elfin-ir", allow = ["LicenseRef-MITNC-1.0"] },
    { crate = "elfin-ir", allow = ["LicenseRef-MITNC-1.0"] },
    { crate = "elfin-ghost", allow = ["LicenseRef-MITNC-1.0"] },
    { crate = "xtask", allow = ["LicenseRef-MITNC-1.0"] },
]
clarify = [
    { crate = "elfin-ir", expression = "LicenseRef-MITNC-1.0", license-files = [{ path = "../../LICENSE", hash = 0xe0e15232 }] },
    { crate = "xtask", expression = "LicenseRef-MITNC-1.0", license-files = [{ path = "../LICENSE", hash = 0xe0e15232 }] },
]
"#;
    let v = check_deny_toml_workspace_sync_str(drifted, &expected);
    assert!(
        v.iter()
            .any(|m| m.contains("exceptions") && m.contains("elfin-driver")),
        "missing crate in exceptions must fail: {v:?}"
    );
    assert!(
        v.iter()
            .any(|m| m.contains("clarify") && m.contains("elfin-driver")),
        "missing crate in clarify must fail: {v:?}"
    );
    assert!(
        v.iter()
            .any(|m| m.contains("重复") && m.contains("elfin-ir")),
        "duplicate crate entry must fail: {v:?}"
    );
    assert!(
        v.iter()
            .any(|m| m.contains("过期") && m.contains("elfin-ghost")),
        "stale workspace crate entry must fail: {v:?}"
    );

    let empty = "[advisories]\nversion = 2\n";
    let v_empty = check_deny_toml_workspace_sync_str(empty, &expected);
    assert!(
        v_empty.iter().any(|m| m.contains("fail closed")),
        "unparseable/missing licenses lists must fail closed: {v_empty:?}"
    );

    // Wrong license path (`../LICENSE` on a crates/* member), wrong hash, and wrong expression
    // must all fail; single-line array with inline comments must parse cleanly.
    let bad_meta = r#"
[licenses]
version = 2
exceptions = [{ crate = "elfin-ir", allow = ["MIT"] }, { crate = "elfin-driver", allow = ["LicenseRef-MITNC-1.0"] }, { crate = "xtask", allow = ["LicenseRef-MITNC-1.0"] }]
clarify = [
    { crate = "elfin-ir", expression = "MIT", license-files = [{ path = "../../LICENSE", hash = 0xe0e15232 }] },
    { crate = "elfin-driver", expression = "LicenseRef-MITNC-1.0", license-files = [{ path = "../LICENSE", hash = 0xdeadbeef }] },
    { crate = "xtask", expression = "LicenseRef-MITNC-1.0", license-files = [{ path = "../LICENSE", hash = 0xe0e15232 }] },
]
"#;
    let v_meta = check_deny_toml_workspace_sync_str(bad_meta, &expected);
    assert!(
        v_meta
            .iter()
            .any(|m| m.contains("elfin-ir") && m.contains("exceptions")),
        "wrong allow expression in exceptions must fail: {v_meta:?}"
    );
    assert!(
        v_meta
            .iter()
            .any(|m| m.contains("elfin-ir") && m.contains("expression")),
        "wrong expression in clarify must fail: {v_meta:?}"
    );
    assert!(
        v_meta
            .iter()
            .any(|m| m.contains("elfin-driver") && m.contains("../../LICENSE")),
        "wrong LICENSE relative path must fail: {v_meta:?}"
    );
    assert!(
        v_meta
            .iter()
            .any(|m| m.contains("elfin-driver") && m.contains("0xe0e15232")),
        "wrong LICENSE hash must fail: {v_meta:?}"
    );
}

#[test]
fn sandbox_tools_seam_guard_blocks_concrete_tools_and_mcp_imports() {
    let clean = r#"
        use elfin_tools::{ShellExecutionBoundary, ShellSandboxLauncher, ShellStdio};
        fn helper() {
            let _ = elfin_tools::sandbox::bind_workspace_drives;
            let _ = elfin_tools::ShellExecutionBoundary::new;
        }
        #[cfg(test)]
        mod tests {
            use elfin_tools::ToolsPluginConfig;
        }
    "#;
    assert!(
        check_sandbox_tools_seam_source(clean, "crates/sandbox/src/demo.rs").is_empty(),
        "narrow shell port imports and cfg(test) code must pass"
    );

    for (label, bad_src) in [
        ("McpToolsService", "use elfin_tools::McpToolsService;"),
        (
            "ToolsPluginConfig",
            "fn f(_: elfin_tools::ToolsPluginConfig) {}",
        ),
        (
            "RemoteToolsConfig",
            "use elfin_tools::RemoteToolsConfig as R;",
        ),
        (
            "WORKER_BINARY_NAME",
            "const B: &str = elfin_tools::WORKER_BINARY_NAME;",
        ),
        ("glob import", "use elfin_tools::*;"),
        ("module import", "use elfin_tools::sandbox;"),
        (
            "extern crate rename",
            "extern crate elfin_tools as tools;\nuse tools::ToolsService;",
        ),
        (
            "macro path",
            "macro_rules! m { ($x:path) => {}; }\nm!(elfin_tools::McpServerConfig);",
        ),
    ] {
        let violations = check_sandbox_tools_seam_source(bad_src, "crates/sandbox/src/bad.rs");
        assert!(
            !violations.is_empty(),
            "sandbox-tools seam guard must reject `{label}` (`{bad_src}`)"
        );
    }
}
