//! The production and embedded service choices must all fit one dependency
//! order. Optional edges count too, even if a particular user disables a plugin.
use corin::core::Plugin;
use elfin_tools::{CompositeToolsPlugin, McpToolsPlugin, RemoteToolsPlugin, ToolsPlugin};
use std::collections::BTreeSet;

fn verify_order(tools: &dyn Plugin, approval: &dyn Plugin) {
    let ordered: &[&dyn Plugin] = &[
        &elfin_sandbox::SandboxPlugin::unconfined(),
        &elfin_provider::ProviderPlugin::new(),
        &elfin_session::SessionPlugin::new(),
        &elfin_web::WebPlugin::new(),
        &elfin_skills::SkillsPlugin::new(),
        tools,
        approval,
        &elfin_permission::PermissionPlugin::new(),
        &elfin_hooks::HooksPlugin::default(),
        &elfin_context::ContextPlugin::new(),
        &elfin_engine::EnginePlugin::new(),
        &elfin_cli::CliPlugin::new(),
    ];
    let mut provided = BTreeSet::new();
    for plugin in ordered {
        let required = plugin
            .inject()
            .0
            .into_iter()
            .map(|(key, _)| key.into_string());
        let optional = plugin.optional_inject();
        if plugin.name() == "elfin-cli" {
            assert!(optional.iter().any(|k| k == "driver@1"));
        }
        for key in required.chain(
            optional
                .into_iter()
                .filter(|k| plugin.name() != "elfin-cli" || k != "driver@1"),
        ) {
            assert!(
                provided.contains(&key),
                "{} depends on absent or later service {key}",
                plugin.name()
            );
        }
        for key in plugin.provision() {
            assert!(
                provided.insert(key.clone()),
                "{} duplicates {key}",
                plugin.name()
            );
        }
    }
}

#[test]
fn every_plugin_combination_has_an_acyclic_service_order() {
    let carriers: &[&dyn Plugin] = &[
        &ToolsPlugin::new(),
        &RemoteToolsPlugin::new(),
        &McpToolsPlugin::new(),
        &CompositeToolsPlugin::new(vec![]),
    ];
    for &tools in carriers {
        verify_order(tools, &elfin_permission::ApprovalPlugin::deny_all());
        verify_order(tools, &elfin_engine::SessionApprovalPlugin::default());
    }
}
