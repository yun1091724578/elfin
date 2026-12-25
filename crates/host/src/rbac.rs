//! Host-level L1 Corin service/method RBAC allow-list (ADR 0005).
//!
//! Strictly Tier-0 within `elfin-host` (zero intra-crate dependencies).

use corin::core::{set_method_allow_list_for, App, MethodAllowList};
use elfin_ir::{ENGINE_SERVICE_KEY, PERMISSION_SERVICE_KEY, PROVIDER_SERVICE_KEY};
use elfin_permission::interceptor::{build_core_method_allow_list, FRONTEND_PERMISSION_METHODS};

/// Build the canonical Tier-aware L1 [`MethodAllowList`] for an `elfin` host [`App`].
///
/// Enforces default-deny for all plugin-to-plugin calls while allowing surviving root host
/// contexts (`CallerIdentity::is_root == true`):
/// - `elfin-engine` → `provider@1`, `tools@1`, `session@1`, `context@1`, `permission@1`,
///   `approval@1::decide` (legacy `approval@1::{allow_session_tool, clear_session_rules}` removed)
/// - `elfin-cli` → `engine@1`, `provider@1::list_models`,
///   `permission@1::{get_mode, set_mode, cycle_mode, list_rules, grant_rule, clear_session_rules, audit_status}`
///   (never `tools@1`)
/// - `elfin-eval` → `engine@1`, `provider@1::list_models`,
///   `permission@1::{get_mode, set_mode, cycle_mode, list_rules, grant_rule, clear_session_rules, audit_status}`
///   (never `tools@1`)
/// - `elfin-context` → `provider@1::{complete, list_models}`, `session@1::put_artifact`
/// - `elfin-tools`, `elfin-composite-tools`, `elfin-tools-remote` → `session@1::read_artifact`
/// - `elfin-permission` → `approval@1::decide`, `provider@1::complete`
/// - `elfin-approval`, `elfin-sandbox` → zero outbound plugin-to-plugin RPC grants (default-deny)
pub fn build_default_method_allow_list() -> MethodAllowList {
    build_core_method_allow_list()
        .allow_plugin_service("elfin-eval", ENGINE_SERVICE_KEY)
        .allow_plugin_method("elfin-eval", PROVIDER_SERVICE_KEY, "list_models")
        .allow_plugin_methods(
            "elfin-eval",
            PERMISSION_SERVICE_KEY,
            FRONTEND_PERMISSION_METHODS,
        )
}

/// Install the canonical L1 [`MethodAllowList`] onto `app`.
pub fn install_default_rbac(app: &App) {
    set_method_allow_list_for(app, Some(build_default_method_allow_list()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use corin::core::CallerIdentity;
    use elfin_ir::{APPROVAL_SERVICE_KEY, SESSION_SERVICE_KEY, TOOLS_SERVICE_KEY, WEB_SERVICE_KEY};

    fn plugin_caller(plugin: &str) -> CallerIdentity {
        CallerIdentity {
            fiber_uid: 42,
            plugin: plugin.to_string(),
            row_label: None,
            is_root: false,
        }
    }

    #[test]
    fn rbac_allows_expected_edges_and_denies_dead_or_excessive_grants() {
        let list = build_default_method_allow_list();

        // Engine may call all core services and approval@1::decide, but NOT removed legacy approval RPCs.
        let engine = plugin_caller("elfin-engine");
        assert!(list.check(&engine, TOOLS_SERVICE_KEY, "execute").is_ok());
        assert!(list.check(&engine, APPROVAL_SERVICE_KEY, "decide").is_ok());
        assert!(list
            .check(&engine, APPROVAL_SERVICE_KEY, "allow_session_tool")
            .is_err());
        assert!(list
            .check(&engine, APPROVAL_SERVICE_KEY, "clear_session_rules")
            .is_err());

        // Permission may call approval@1::decide & provider@1::complete, NOT legacy approval RPCs or tools@1.
        let perm = plugin_caller("elfin-permission");
        assert!(list.check(&perm, APPROVAL_SERVICE_KEY, "decide").is_ok());
        assert!(list.check(&perm, PROVIDER_SERVICE_KEY, "complete").is_ok());
        assert!(list
            .check(&perm, APPROVAL_SERVICE_KEY, "allow_session_tool")
            .is_err());
        assert!(list.check(&perm, TOOLS_SERVICE_KEY, "execute").is_err());

        // Frontends (cli & eval) may call engine, list_models, and permission control methods, NEVER tools@1.
        for frontend in ["elfin-cli", "elfin-eval"] {
            let caller = plugin_caller(frontend);
            assert!(list.check(&caller, ENGINE_SERVICE_KEY, "run").is_ok());
            assert!(list
                .check(&caller, PROVIDER_SERVICE_KEY, "list_models")
                .is_ok());
            assert!(list
                .check(&caller, PERMISSION_SERVICE_KEY, "set_mode")
                .is_ok());
            assert!(list.check(&caller, TOOLS_SERVICE_KEY, "execute").is_err());
            assert!(list.check(&caller, APPROVAL_SERVICE_KEY, "decide").is_err());
        }

        // Context & tool carriers only have narrow artifact/completion/model-capability grants.
        let ctx = plugin_caller("elfin-context");
        assert!(list.check(&ctx, PROVIDER_SERVICE_KEY, "complete").is_ok());
        assert!(list
            .check(&ctx, PROVIDER_SERVICE_KEY, "list_models")
            .is_ok());
        assert!(list.check(&ctx, PROVIDER_SERVICE_KEY, "stream").is_err());
        assert!(list
            .check(&ctx, SESSION_SERVICE_KEY, "put_artifact")
            .is_ok());
        assert!(list.check(&ctx, TOOLS_SERVICE_KEY, "execute").is_err());

        for tools_plugin in ["elfin-tools", "elfin-composite-tools", "elfin-tools-remote"] {
            let caller = plugin_caller(tools_plugin);
            assert!(list
                .check(&caller, SESSION_SERVICE_KEY, "read_artifact")
                .is_ok());
            assert!(list
                .check(&caller, SESSION_SERVICE_KEY, "put_artifact")
                .is_err());
        }

        // Composite tools may call web@1; CLI may read web@1::capabilities only (never search/fetch).
        let composite = plugin_caller("elfin-composite-tools");
        assert!(list
            .check(&composite, WEB_SERVICE_KEY, "capabilities")
            .is_ok());
        assert!(list.check(&composite, WEB_SERVICE_KEY, "search").is_ok());
        assert!(list.check(&composite, WEB_SERVICE_KEY, "fetch").is_ok());
        assert!(list
            .check(&composite, WEB_SERVICE_KEY, "release_session")
            .is_ok());

        let cli = plugin_caller("elfin-cli");
        assert!(list.check(&cli, WEB_SERVICE_KEY, "capabilities").is_ok());
        assert!(list.check(&cli, WEB_SERVICE_KEY, "search").is_err());
        assert!(list.check(&cli, WEB_SERVICE_KEY, "fetch").is_err());

        // Approval, sandbox, web, skills, and hooks plugins have zero outbound grants.
        for leaf in [
            "elfin-approval",
            "elfin-sandbox",
            "elfin-web",
            "elfin-skills",
            "elfin-hooks",
        ] {
            let caller = plugin_caller(leaf);
            assert!(list.check(&caller, TOOLS_SERVICE_KEY, "execute").is_err());
            assert!(list.check(&caller, ENGINE_SERVICE_KEY, "run").is_err());
            assert!(list
                .check(&caller, PERMISSION_SERVICE_KEY, "get_mode")
                .is_err());
        }
        assert!(list
            .check(&composite, elfin_ir::SKILLS_SERVICE_KEY, "load")
            .is_ok());
        assert!(list
            .check(&composite, elfin_ir::SKILLS_SERVICE_KEY, "read_resource")
            .is_ok());
        assert!(list
            .check(&composite, elfin_ir::SKILLS_SERVICE_KEY, "trust_project")
            .is_err());
        assert!(list
            .check(&engine, elfin_ir::SKILLS_SERVICE_KEY, "catalog")
            .is_ok());
        assert!(list
            .check(&engine, elfin_ir::SKILLS_SERVICE_KEY, "load")
            .is_ok());
        assert!(list
            .check(&engine, elfin_ir::SKILLS_SERVICE_KEY, "trust_project")
            .is_err());
        assert!(list
            .check(&cli, elfin_ir::SKILLS_SERVICE_KEY, "trust_project")
            .is_ok());
        assert!(list
            .check(&cli, elfin_ir::SKILLS_SERVICE_KEY, "revoke_project")
            .is_ok());
        assert!(list
            .check(&cli, elfin_ir::SKILLS_SERVICE_KEY, "search")
            .is_ok());
        assert!(list
            .check(&cli, elfin_ir::SKILLS_SERVICE_KEY, "load")
            .is_err());
        assert!(list
            .check(&cli, elfin_ir::SKILLS_SERVICE_KEY, "read_resource")
            .is_err());
        assert!(list
            .check(&ctx, elfin_ir::SKILLS_SERVICE_KEY, "load")
            .is_err());
        assert!(list
            .check(&engine, elfin_ir::HOOKS_SERVICE_KEY, "run")
            .is_ok());
        assert!(list
            .check(&cli, elfin_ir::HOOKS_SERVICE_KEY, "status")
            .is_ok());
        assert!(list
            .check(&cli, elfin_ir::HOOKS_SERVICE_KEY, "trust_project")
            .is_ok());
        assert!(list
            .check(&cli, elfin_ir::HOOKS_SERVICE_KEY, "revoke_project")
            .is_ok());
        assert!(list
            .check(&cli, elfin_ir::HOOKS_SERVICE_KEY, "run")
            .is_err());
    }
}
