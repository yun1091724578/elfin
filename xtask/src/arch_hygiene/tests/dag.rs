//! Negative counter-example tests for strict unidirectional acyclic DAG guards:
//! 1. Production `#[path = "..."]` and `#[cfg_attr(<non-test>, path = "...")]` module remapping
//!    (including inside `main.rs` / `bin/*.rs`);
//! 2. Child -> parent (`mod.rs`) upward back-edges;
//! 3. Hierarchical directory-level subtree bidirectional cycles at both depth-1 and depth-2;
//! 4. Dogfooding: `xtask/src` itself obeys the exact same intra-crate DAG guard.

use super::synthetic_crate;
use crate::arch_hygiene::model::parse_xtask_src;
use crate::arch_hygiene::tiers::check_crate_module_dag_and_tiers;

#[test]
fn dag_guard_rejects_production_path_attr_child_parent_backedge_and_subtree_cycle() {
    // 1. Production `#[path = "..."]` remapping (including in `main.rs` and via non-test
    //    `#[cfg_attr(..., path = "...")]`) must fail closed, while test-only `cfg_attr` passes.
    let path_bad = synthetic_crate(
        "sandbox",
        "elfin_sandbox",
        &[
            (
                "main.rs",
                "#[path = \"sneaky.rs\"] mod sneaky; fn main() {}",
            ),
            (
                "inplace/windows_runtime.rs",
                "#[path = \"windows_rust.rs\"] mod rust;\n\
                 #[cfg_attr(not(feature = \"x\"), path = \"alt.rs\")] mod alt;\n\
                 #[cfg_attr(all(test, unix), path = \"unix_only_tests.rs\")] mod t;\n\
                 pub fn f() {}",
            ),
            ("inplace/windows_rust.rs", "pub fn g() {}"),
        ],
    );
    let v_path = check_crate_module_dag_and_tiers(&path_bad, &[], true);
    assert!(
        v_path
            .iter()
            .any(|m| m.contains("main.rs") && m.contains("sneaky")),
        "main.rs #[path] remapping must fail: {v_path:?}"
    );
    assert!(
        v_path
            .iter()
            .any(|m| m.contains("#[path = ...]") && m.contains("rust")),
        "production #[path] remapping must fail: {v_path:?}"
    );
    assert!(
        v_path
            .iter()
            .any(|m| m.contains("#[path = ...]") && m.contains("alt")),
        "non-test #[cfg_attr(..., path = ...)] remapping must fail: {v_path:?}"
    );
    assert!(
        !v_path.iter().any(|m| m.contains("`t`")),
        "test-only cfg_attr(all(test, unix), path = ...) must not trigger: {v_path:?}"
    );

    // 2. Child -> parent (`mod.rs`) upward back-edge must be rejected even without a cycle.
    let child_parent = synthetic_crate(
        "provider",
        "elfin_provider",
        &[
            (
                "adapters/mod.rs",
                "pub mod anthropic; pub trait ApiAdapter {}",
            ),
            (
                "adapters/anthropic.rs",
                "use crate::adapters::ApiAdapter; pub struct A; impl ApiAdapter for A {}",
            ),
        ],
    );
    let v_cp = check_crate_module_dag_and_tiers(&child_parent, &[], true);
    assert!(
        v_cp.iter()
            .any(|m| m.contains("反向依赖父级门面") && m.contains("adapters::anthropic")),
        "child -> parent mod.rs back-edge must fail: {v_cp:?}"
    );

    // Extracting shared contract into a leaf submodule (`adapters/common.rs`) passes cleanly.
    let clean_facade = synthetic_crate(
        "provider",
        "elfin_provider",
        &[
            (
                "adapters/mod.rs",
                "pub mod anthropic; mod common; pub use common::ApiAdapter;",
            ),
            ("adapters/common.rs", "pub trait ApiAdapter {}"),
            (
                "adapters/anthropic.rs",
                "use crate::adapters::common::ApiAdapter; pub struct A; impl ApiAdapter for A {}",
            ),
        ],
    );
    let v_clean = check_crate_module_dag_and_tiers(&clean_facade, &[], true);
    assert!(
        v_clean.is_empty(),
        "leaf common submodule with thin parent facade must pass: {v_clean:?}"
    );

    // 3a. Depth-1 top-level subtree bidirectional cycle (`run::a -> policy::b` + `policy::c -> run::d`)
    //     must fail even when there is NO file-level cycle.
    let subtree_cycle = synthetic_crate(
        "engine",
        "elfin_engine",
        &[
            ("run/a.rs", "use crate::policy::b::B; pub struct A(pub B);"),
            ("run/d.rs", "pub struct D;"),
            ("policy/b.rs", "pub struct B;"),
            ("policy/c.rs", "use crate::run::d::D; pub struct C(pub D);"),
        ],
    );
    let v_sub = check_crate_module_dag_and_tiers(&subtree_cycle, &[], true);
    assert!(
        v_sub
            .iter()
            .any(|m| m.contains("子模块目录级依赖环") && m.contains("policy") && m.contains("run")),
        "depth-1 subtree cycle must fail even without a file-level cycle: {v_sub:?}"
    );

    // 3b. Depth-2 nested subtree bidirectional cycle (`shell::bg::a -> shell::cleanup::b` +
    //     `shell::cleanup::c -> shell::bg::d`) must ALSO fail even without a file-level cycle.
    let depth2_cycle = synthetic_crate(
        "tools",
        "elfin_tools",
        &[
            (
                "shell/bg/a.rs",
                "use crate::shell::cleanup::b::B; pub struct A(pub B);",
            ),
            ("shell/bg/d.rs", "pub struct D;"),
            ("shell/cleanup/b.rs", "pub struct B;"),
            (
                "shell/cleanup/c.rs",
                "use crate::shell::bg::d::D; pub struct C(pub D);",
            ),
        ],
    );
    let v_d2 = check_crate_module_dag_and_tiers(&depth2_cycle, &[], true);
    assert!(
        v_d2.iter().any(|m| m.contains("子模块目录级依赖环")
            && m.contains("shell::bg")
            && m.contains("shell::cleanup")),
        "depth-2 subtree cycle must fail even without a file-level cycle: {v_d2:?}"
    );
}

#[test]
fn xtask_itself_satisfies_strict_unidirectional_acyclic_dag() {
    let root = crate::workspace_root();
    let (bundle, parse_errors) = parse_xtask_src(&root);
    assert!(
        parse_errors.is_empty(),
        "xtask parse errors: {parse_errors:?}"
    );
    let bundle = bundle.expect("xtask/src bundle");
    let violations = check_crate_module_dag_and_tiers(&bundle, &[], true);
    assert!(
        violations.is_empty(),
        "xtask/src itself must obey strict unidirectional acyclic DAG:\n{}",
        violations.join("\n")
    );
}
