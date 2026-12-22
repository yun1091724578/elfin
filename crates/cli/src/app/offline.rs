use crate::config::CliArgs;

// A verified offline evaluation must never run host-side lifecycle commands.
pub(super) fn hook_config(args: &CliArgs) -> Option<elfin_hooks::HooksPluginConfig> {
    (!args.no_hooks && !args.require_offline_tools).then(elfin_hooks::HooksPluginConfig::default)
}

// A verified offline evaluation or chat-only session must never load host-side Agent Skills.
pub(super) fn skills_config(
    args: &CliArgs,
    tools_enabled: bool,
) -> Option<elfin_skills::SkillsPluginConfig> {
    (tools_enabled && !args.no_skills && !args.require_offline_tools)
        .then(|| args.skills_config.clone().unwrap_or_default())
}

pub(super) fn validate_offline_request(args: &CliArgs) -> Result<(), String> {
    if args.json_output
        && args.no_web
        && args.workspace.is_some()
        && args.access_profile == Some(elfin_ir::AccessProfile::Standard)
        && args.permission_mode == elfin_ir::PermissionMode::Auto
        && args.sandbox_mode == elfin_ir::SandboxModeKind::InPlaceWorkspace
        && matches!(args.sandbox_network, elfin_ir::SandboxNetworkMode::Disabled)
        && args.sandbox_allow_domains.is_empty()
        && args.sandbox_allow_presets.is_empty()
        && args.sandbox_credentials.is_empty()
        && !args.sandbox_allow_advisory_proxy
        && args.extra_write_dirs.is_empty()
        && args.extra_read_dirs.is_empty()
        && args.mcp_servers.is_empty()
    {
        return Ok(());
    }
    Err("--require-offline-tools requires --json --no-web --access standard and no MCP, network or extra roots".into())
}

pub(super) fn validate_offline_report(
    report: &elfin_ir::SandboxStatusReport,
) -> Result<(), String> {
    if report.mode == elfin_ir::SandboxModeKind::InPlaceWorkspace
        && report.enforcement == elfin_ir::SandboxEnforcementLevel::Full
        && report.network_isolated
        && report.sensitive_paths_masked
        && report.gaps.is_empty()
        && !report.backend.is_empty()
        && report.backend != "none"
    {
        return Ok(());
    }
    Err("--require-offline-tools: full OS isolation unavailable".into())
}

#[cfg(test)]
#[test]
fn offline_eval_requires_auto_and_full_runtime_isolation() {
    let mut args = CliArgs {
        json_output: true,
        no_web: true,
        workspace: Some(".".into()),
        access_profile: Some(elfin_ir::AccessProfile::Standard),
        ..Default::default()
    };
    assert!(hook_config(&args).is_some());
    assert!(skills_config(&args, true).is_some());
    assert!(skills_config(&args, false).is_none());
    args.no_skills = true;
    assert!(skills_config(&args, true).is_none());
    args.no_skills = false;
    args.no_hooks = true;
    assert!(hook_config(&args).is_none());
    args.no_hooks = false;
    args.require_offline_tools = true;
    assert!(hook_config(&args).is_none());
    assert!(skills_config(&args, true).is_none());
    validate_offline_request(&args).unwrap();
    args.sandbox_allow_domains.push("example.org".into());
    assert!(validate_offline_request(&args).is_err());
    args.sandbox_allow_domains.clear();
    args.permission_mode = elfin_ir::PermissionMode::BypassPermissions;
    assert!(validate_offline_request(&args).is_err());
    let mut report = elfin_ir::SandboxStatusReport {
        mode: elfin_ir::SandboxModeKind::InPlaceWorkspace,
        backend: "windows-appcontainer".into(),
        enforcement: elfin_ir::SandboxEnforcementLevel::Full,
        sensitive_paths_masked: true,
        network_isolated: true,
        ..Default::default()
    };
    validate_offline_report(&report).unwrap();
    report.network_isolated = false;
    assert!(validate_offline_report(&report).is_err());
    report.network_isolated = true;
    report.gaps.push("incomplete".into());
    assert!(validate_offline_report(&report).is_err());
    report.gaps.clear();
    report.enforcement = elfin_ir::SandboxEnforcementLevel::Partial;
    assert!(validate_offline_report(&report).is_err());
}
