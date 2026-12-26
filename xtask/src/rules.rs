//! Static workspace governance specifications, crate tier rules, and liveness-pinned allowlists.
//!
//! Strictly a leaf module (zero internal `crate::` dependencies) shared by `xtask::arch` and
//! `xtask::arch_hygiene`.

pub(crate) const WORKFLOW_WRITE_GRANTS: &[(&str, &str)] = &[];
pub(crate) const JOB_WRITE_GRANTS: &[(&str, &str, &str)] = &[];

#[derive(Debug, Clone, Copy)]
pub(crate) struct SpawnAllowEntry {
    pub(crate) file: &'static str,
    pub(crate) enclosing_fn: &'static str,
    pub(crate) call_kind: &'static str,
    pub(crate) count: usize,
    pub(crate) boundary: &'static str,
}

/// Liveness-pinned call-site inventory of production task/thread/process spawns under `crates/*/src/`.
///
/// Keyed by `(file, enclosing_symbol, call_kind)` rather than file totals, so replacing an
/// allowlisted spawn with an unregistered one elsewhere in the same file always fails CI.
/// Production tools delegate process creation to Corin. Evaluation runs separate host binaries.
pub(crate) const PRODUCTION_SPAWN_ALLOWLIST: &[SpawnAllowEntry] = &[
    SpawnAllowEntry {
        file: "crates/eval/src/proc_exec.rs",
        enclosing_fn: "spawn_eval_child",
        call_kind: ".spawn()",
        count: 1,
        boundary: "std::process::Command::spawn for bounded eval subprocesses; reaped by ManagedChild Job Object / process-tree kill on wall-clock timeout",
    },
    SpawnAllowEntry {
        file: "crates/hooks/src/runner.rs",
        enclosing_fn: "execute_hook_rule_sync",
        call_kind: "std::thread::spawn()",
        count: 3,
        boundary: "Bounded stdin writer and stdout/stderr pipe-drainer threads for a single ManagedChild hook invocation; all three JoinHandles are joined before execute_hook_rule_sync returns",
    },
];

#[derive(Debug, Clone, Copy)]
pub(crate) struct CrateRule {
    pub(crate) name: &'static str,
    pub(crate) dir_name: &'static str,
    pub(crate) crate_ident: &'static str,
    pub(crate) tier: u8,
    /// If `Some`, ONLY these normal/build dependencies are permitted (Tier-0 exact purity).
    pub(crate) allowed_deps_only: Option<&'static [&'static str]>,
    /// Explicitly authorized same-tier workspace dependencies (default-deny: same-tier peers are
    /// forbidden unless liveness-pinned here).
    pub(crate) allowed_same_tier_deps: &'static [&'static str],
    pub(crate) forbidden_deps: &'static [&'static str],
    pub(crate) forbidden_tokio_features: &'static [&'static str],
}

/// Liveness-pinned allowlist for existing upward or same-tier workspace `[dev-dependencies]`
/// (`(crate_name, dev_dep_name)`). New multi-plugin composition tests should live in Tier-5
/// `elfin-integration-tests` rather than introducing cross-tier `dev-dependencies` on Tier-1 crates.
pub(crate) const DEV_DEP_CROSS_TIER_ALLOWLIST: &[(&str, &str)] = &[
    ("elfin-context", "elfin-provider"),
    ("elfin-session", "elfin-engine"),
    ("elfin-session", "elfin-provider"),
    ("elfin-session", "elfin-tools"),
    ("elfin-tools", "elfin-engine"),
    ("elfin-tools", "elfin-provider"),
];

pub(crate) const CRATE_RULES: &[CrateRule] = &[
    CrateRule {
        name: "elfin-fs",
        dir_name: "fs-util",
        crate_ident: "elfin_fs",
        tier: 0,
        allowed_deps_only: Some(&[]),
        allowed_same_tier_deps: &[],
        forbidden_deps: &[
            "tokio",
            "reqwest",
            "corin",
            "corin-core",
            "serde",
            "serde_json",
        ],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-ir",
        dir_name: "agent-ir",
        crate_ident: "elfin_ir",
        tier: 0,
        allowed_deps_only: Some(&["serde", "serde_json", "thiserror", "zeroize", "base64"]),
        allowed_same_tier_deps: &[],
        forbidden_deps: &["tokio", "reqwest", "corin", "corin-core"],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-contracts",
        dir_name: "contracts",
        crate_ident: "elfin_contracts",
        tier: 0,
        allowed_deps_only: Some(&["elfin-ir", "corin", "serde", "serde_json"]),
        allowed_same_tier_deps: &["elfin-ir"],
        forbidden_deps: &[
            "tokio",
            "reqwest",
            "corin-process",
            "elfin-context",
            "elfin-permission",
            "elfin-provider",
            "elfin-tools",
            "elfin-web",
            "elfin-skills",
            "elfin-session",
            "elfin-engine",
            "elfin-cli",
            "elfin-eval",
        ],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-context",
        dir_name: "context",
        crate_ident: "elfin_context",
        tier: 1,
        allowed_deps_only: None,
        allowed_same_tier_deps: &[],
        forbidden_deps: &[
            "elfin-permission",
            "elfin-provider",
            "elfin-tools",
            "elfin-web",
            "elfin-skills",
            "elfin-session",
            "elfin-engine",
            "elfin-cli",
        ],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-permission",
        dir_name: "permission",
        crate_ident: "elfin_permission",
        tier: 1,
        allowed_deps_only: None,
        allowed_same_tier_deps: &[],
        forbidden_deps: &[
            "elfin-context",
            "elfin-provider",
            "elfin-tools",
            "elfin-web",
            "elfin-skills",
            "elfin-session",
            "elfin-engine",
            "elfin-cli",
        ],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-hooks",
        dir_name: "hooks",
        crate_ident: "elfin_hooks",
        tier: 1,
        allowed_deps_only: None,
        allowed_same_tier_deps: &[],
        forbidden_deps: &[
            "elfin-context",
            "elfin-permission",
            "elfin-provider",
            "elfin-tools",
            "elfin-web",
            "elfin-skills",
            "elfin-session",
            "elfin-engine",
            "elfin-cli",
        ],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-provider",
        dir_name: "provider",
        crate_ident: "elfin_provider",
        tier: 1,
        allowed_deps_only: None,
        allowed_same_tier_deps: &[],
        forbidden_deps: &[
            "elfin-context",
            "elfin-permission",
            "elfin-engine",
            "elfin-tools",
            "elfin-web",
            "elfin-skills",
            "elfin-session",
            "elfin-cli",
        ],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-tools",
        dir_name: "tools",
        crate_ident: "elfin_tools",
        tier: 1,
        allowed_deps_only: None,
        allowed_same_tier_deps: &[],
        forbidden_deps: &[
            "elfin-context",
            "elfin-permission",
            "elfin-provider",
            "elfin-web",
            "elfin-skills",
            "elfin-engine",
            "elfin-session",
            "elfin-cli",
        ],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-web",
        dir_name: "web",
        crate_ident: "elfin_web",
        tier: 1,
        allowed_deps_only: None,
        allowed_same_tier_deps: &[],
        forbidden_deps: &[
            "elfin-context",
            "elfin-permission",
            "elfin-provider",
            "elfin-tools",
            "elfin-skills",
            "elfin-session",
            "elfin-engine",
            "elfin-sandbox",
            "elfin-cli",
        ],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-skills",
        dir_name: "skills",
        crate_ident: "elfin_skills",
        tier: 1,
        allowed_deps_only: None,
        allowed_same_tier_deps: &[],
        forbidden_deps: &[
            "elfin-context",
            "elfin-permission",
            "elfin-hooks",
            "elfin-provider",
            "elfin-tools",
            "elfin-web",
            "elfin-session",
            "elfin-engine",
            "elfin-sandbox",
            "elfin-cli",
            "elfin-eval",
        ],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-session",
        dir_name: "session",
        crate_ident: "elfin_session",
        tier: 1,
        allowed_deps_only: None,
        allowed_same_tier_deps: &[],
        forbidden_deps: &[
            "elfin-context",
            "elfin-permission",
            "elfin-hooks",
            "elfin-provider",
            "elfin-tools",
            "elfin-web",
            "elfin-skills",
            "elfin-engine",
            "elfin-cli",
        ],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-driver",
        dir_name: "driver",
        crate_ident: "elfin_driver",
        tier: 2,
        allowed_deps_only: Some(&[
            "elfin-ir",
            "elfin-contracts",
            "corin",
            "tokio",
            "serde",
            "serde_json",
        ]),
        allowed_same_tier_deps: &[],
        forbidden_deps: &[],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-engine",
        dir_name: "engine",
        crate_ident: "elfin_engine",
        tier: 2,
        allowed_deps_only: None,
        allowed_same_tier_deps: &[],
        forbidden_deps: &[
            "elfin-driver",
            "elfin-context",
            "elfin-permission",
            "elfin-hooks",
            "elfin-provider",
            "elfin-tools",
            "elfin-web",
            "elfin-skills",
            "elfin-session",
            "elfin-cli",
            "elfin-sandbox",
        ],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-sandbox",
        dir_name: "sandbox",
        crate_ident: "elfin_sandbox",
        tier: 2,
        allowed_deps_only: None,
        allowed_same_tier_deps: &[],
        forbidden_deps: &[
            "elfin-driver",
            "elfin-engine",
            "elfin-hooks",
            "elfin-cli",
            "elfin-eval",
            "elfin-provider",
            "elfin-web",
            "elfin-skills",
            "elfin-session",
            "elfin-permission",
            "elfin-context",
        ],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-host",
        dir_name: "host",
        crate_ident: "elfin_host",
        tier: 3,
        allowed_deps_only: None,
        allowed_same_tier_deps: &[],
        forbidden_deps: &["elfin-cli", "elfin-eval", "elfin-integration-tests"],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-cli",
        dir_name: "cli",
        crate_ident: "elfin_cli",
        tier: 4,
        allowed_deps_only: None,
        allowed_same_tier_deps: &[],
        forbidden_deps: &["elfin-eval"],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-integration-tests",
        dir_name: "integration-tests",
        crate_ident: "elfin_integration_tests",
        tier: 5,
        allowed_deps_only: Some(&[]),
        allowed_same_tier_deps: &[],
        forbidden_deps: &[],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-eval",
        dir_name: "eval",
        crate_ident: "elfin_eval",
        tier: 4,
        allowed_deps_only: None,
        allowed_same_tier_deps: &[],
        forbidden_deps: &["elfin-cli"],
        forbidden_tokio_features: &["full"],
    },
];

pub const MAX_TEST_FILE_LINES: usize = 2000;
pub const MAX_SRC_FILE_LINES: usize = 1100;

#[derive(Debug, Clone, Copy)]
pub(crate) struct WorkspaceCrateSpec {
    pub dir_name: &'static str,
    pub crate_ident: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ModuleTierSpec {
    pub crate_dir: &'static str,
    pub module_prefix: &'static str,
    /// When `true`, assigns this tier to `module_prefix` and any descendant `module_prefix::*`
    /// unless a more specific exact/subtree entry matches.
    pub subtree: bool,
    pub tier: u8,
}

/// Explicit coarse role overrides for non-standard Corin plugin/entrypoint modules that sit
/// above `service` (tier 2) without being named `plugin` or `interceptor`.
///
/// Every other module in the workspace resolves automatically without manual registration:
/// - domain / core modules => role 0 (acyclic via 3-color DFS);
/// - `service::core` => role 1 (service state core);
/// - `service` / `service::*` => role 2 (Corin service façade & handlers);
/// - `plugin` / `plugin::*` / `interceptor` / `interceptor::*` / `tests` / `*::tests` => role 3
///   (Corin plugin / interceptor / test wiring).
pub(crate) const fn mod_tier(
    crate_dir: &'static str,
    module_prefix: &'static str,
    tier: u8,
) -> ModuleTierSpec {
    ModuleTierSpec {
        crate_dir,
        module_prefix,
        subtree: false,
        tier,
    }
}

pub(crate) const INTRA_CRATE_ROLE_OVERRIDES: &[ModuleTierSpec] = &[
    // Tools plugin carriers wrapping `ToolsService` (`service` tier 2):
    mod_tier("tools", "composite", 3),
    mod_tier("tools", "remote", 3),
    // CLI binary bootstrap wiring `CliPlugin` (`plugin` tier 3):
    mod_tier("cli", "app", 3),
];

#[derive(Debug, Clone, Copy)]
pub(crate) struct AsyncBlockingAllowEntry {
    pub file: &'static str,
    pub enclosing_fn: &'static str,
    pub count: usize,
    pub reason: &'static str,
}

/// Liveness-pinned allowlist for synchronous blocking I/O calls directly inside `async fn` or
/// `async { ... }` blocks under `crates/*/src/`. Every entry must carry a non-empty reason and
/// match the exact live count; stale entries fail CI immediately.
pub(crate) const ASYNC_BLOCKING_IO_ALLOWLIST: &[AsyncBlockingAllowEntry] = &[];

#[derive(Debug, Clone, Copy)]
pub(crate) struct OversizedTestExemption {
    pub file: &'static str,
    pub max_lines: usize,
    pub reason: &'static str,
}

/// Liveness-pinned ratchet exemptions for legacy test files currently above `MAX_TEST_FILE_LINES`.
/// Rules:
/// - Existing exempted files may NEVER grow past `max_lines` (high-water-mark ratchet);
/// - Once split back to `<= MAX_TEST_FILE_LINES`, CI fails until the stale exemption is removed;
/// - New test files over `MAX_TEST_FILE_LINES` are rejected unconditionally.
pub(crate) const OVERSIZED_TEST_EXEMPTIONS: &[OversizedTestExemption] = &[];

/// Liveness-pinned ratchet exemptions for legacy production/example source files currently above
/// `MAX_SRC_FILE_LINES` (`crates/*/src/**`, `crates/*/examples/**`, and `xtask/src/**`).
pub(crate) const OVERSIZED_SRC_EXEMPTIONS: &[OversizedTestExemption] = &[OversizedTestExemption {
    file: "crates/provider/examples/eval_deepseek.rs",
    max_lines: 2069,
    reason: "Legacy standalone DeepSeek eval example; freeze at high-water mark until superseded or split into crates/eval",
}];

/// Audited blocking-offload / OS-thread launcher function names whose closure arguments run off
/// the Tokio async executor (so blocking I/O inside those closures is intentional and safe).
pub(crate) const BLOCKING_OFFLOAD_CALLEES: &[&str] = &[
    "run_blocking_io",
    "run_tracked_blocking_io",
    "spawn_blocking",
    "spawn_io_thread",
    "spawn_worker_io_thread",
];
