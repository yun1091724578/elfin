use crate::access::AccessController;
use crate::config::{cli_config_schema, validate_cli_config, CliPluginConfig};
use crate::io::{StdTerminalIo, TerminalIo};
use crate::service::{
    CliService, ProviderConfigUpdater, ShellToggleFn, WebToggleFn, CLI_SERVICE_KEY,
};
use corin::core::{BoxFuture, Config, Ctx, Dyn, Inject, Plugin, Result, ValidationError};
use elfin_contracts::{
    EngineContractClient, HookContractClient, PermissionContractClient, ProviderContractClient,
    SkillsContractClient, WebContractClient,
};
use elfin_engine::ENGINE_SERVICE_KEY;
use elfin_ir::{HOOKS_SERVICE_KEY, PERMISSION_SERVICE_KEY, SKILLS_SERVICE_KEY, WEB_SERVICE_KEY};
use elfin_provider::PROVIDER_SERVICE_KEY;
use std::sync::Arc;

#[derive(Default)]
pub struct CliPlugin {
    io: Option<Arc<dyn TerminalIo>>,
    runtime_api_key: Option<String>,
    provider_config_updater: Option<ProviderConfigUpdater>,
    shell_toggle: Option<ShellToggleFn>,
    web_toggle: Option<WebToggleFn>,
    access_controller: Option<Arc<AccessController>>,
    root_project_guidance: Option<String>,
}

impl CliPlugin {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_io(io: Arc<dyn TerminalIo>) -> Self {
        Self {
            io: Some(io),
            ..Self::default()
        }
    }

    pub fn with_runtime_api_key(mut self, key: Option<String>) -> Self {
        self.runtime_api_key = key;
        self
    }

    /// Inject host-owned control-plane callback for `/settings` live provider reconfiguration
    /// (without exposing the concrete `ProviderService` data plane to `CliService`).
    pub fn with_provider_config_updater(mut self, updater: Option<ProviderConfigUpdater>) -> Self {
        self.provider_config_updater = updater;
        self
    }

    /// Inject host-owned Corin `apply_volatile` callback for `/shell` toggling across local,
    /// isolated (`--isolate-tools`), and composite tools plugins.
    pub fn with_shell_toggle(mut self, toggle: Option<ShellToggleFn>) -> Self {
        self.shell_toggle = toggle;
        self
    }

    /// Inject host-owned Corin `Fiber::update` callback for `/web` toggling.
    pub fn with_web_toggle(mut self, toggle: Option<WebToggleFn>) -> Self {
        self.web_toggle = toggle;
        self
    }

    /// Inject host-owned live 4-tier [`AccessController`] for `/permissions` zero-restart switching.
    pub fn with_access_controller(mut self, controller: Option<Arc<AccessController>>) -> Self {
        self.access_controller = controller;
        self
    }

    /// Inject trusted root workspace guidance (`AGENTS.md` / `CLAUDE.md`) delivered as non-system
    /// user-level `UserContent` on the first turn of each session (keeping `system_prompt` pure).
    pub fn with_root_project_guidance(mut self, guidance: Option<String>) -> Self {
        self.root_project_guidance = guidance;
        self
    }
}

impl Plugin for CliPlugin {
    fn name(&self) -> &str {
        "elfin-cli"
    }

    fn version(&self) -> Option<&str> {
        Some(env!("CARGO_PKG_VERSION"))
    }

    fn inject(&self) -> Inject {
        Inject::of(&[ENGINE_SERVICE_KEY])
    }

    fn optional_inject(&self) -> Vec<String> {
        vec![
            "driver@1".to_string(),
            PROVIDER_SERVICE_KEY.to_string(),
            WEB_SERVICE_KEY.to_string(),
            HOOKS_SERVICE_KEY.to_string(),
            SKILLS_SERVICE_KEY.to_string(),
            elfin_tools::TOOLS_SERVICE_KEY.to_string(),
            PERMISSION_SERVICE_KEY.to_string(),
        ]
    }

    fn provision(&self) -> Vec<String> {
        vec![CLI_SERVICE_KEY.to_string()]
    }

    fn config_schema(&self) -> Option<String> {
        Some(cli_config_schema())
    }

    fn validate(&self, raw: Config) -> std::result::Result<Config, ValidationError> {
        if raw.is_null() {
            return Ok(raw);
        }
        let parsed: CliPluginConfig =
            serde_json::from_value(raw.clone()).map_err(|e| ValidationError {
                issues: vec![format!("invalid elfin-cli config: {e}")],
            })?;
        validate_cli_config(&parsed).map_err(|issues| ValidationError { issues })?;
        Ok(raw)
    }

    fn apply(&self, ctx: Ctx, config: Config) -> BoxFuture<Result<()>> {
        let io = self
            .io
            .clone()
            .unwrap_or_else(|| Arc::new(StdTerminalIo::default()));
        let runtime_api_key = self.runtime_api_key.clone();
        let provider_config_updater = self.provider_config_updater.clone();
        let shell_toggle = self.shell_toggle.clone();
        let web_toggle = self.web_toggle.clone();
        let access_controller = self.access_controller.clone();
        let root_project_guidance = self.root_project_guidance.clone();
        Box::pin(async move {
            let parsed: CliPluginConfig = if config.is_null() {
                CliPluginConfig::default()
            } else {
                serde_json::from_value(config).map_err(|e| -> corin::core::Error {
                    format!("invalid elfin-cli config: {e}").into()
                })?
            };
            if let Err(issues) = validate_cli_config(&parsed) {
                return Err(format!("invalid elfin-cli config: {}", issues.join("; ")).into());
            }
            let engine = EngineContractClient::new(&ctx);
            let provider_client = ctx
                .get(PROVIDER_SERVICE_KEY)
                .map(|_| ProviderContractClient::new(&ctx));
            let permission_client = ctx
                .get(PERMISSION_SERVICE_KEY)
                .map(|_| PermissionContractClient::new(&ctx));
            let web_client = ctx
                .get(WEB_SERVICE_KEY)
                .map(|_| WebContractClient::new(&ctx));
            let hooks_client = ctx
                .get(HOOKS_SERVICE_KEY)
                .map(|_| HookContractClient::new(&ctx));
            let skills_client = ctx
                .get(SKILLS_SERVICE_KEY)
                .map(|_| SkillsContractClient::new(&ctx));
            let lifecycle_cancel = ctx.generation_cancel_token();
            let service = CliService::new(engine, lifecycle_cancel, parsed, io)
                .with_plugin_ctx(ctx.clone())
                .with_provider_client(provider_client)
                .with_permission_client(permission_client)
                .with_web_client(web_client)
                .with_hooks_client(hooks_client)
                .with_skills_client(skills_client)
                .with_provider_config_updater(provider_config_updater)
                .with_runtime_api_key(runtime_api_key)
                .with_shell_toggle(shell_toggle)
                .with_web_toggle(web_toggle)
                .with_access_controller(access_controller)
                .with_root_project_guidance(root_project_guidance);
            ctx.provide(CLI_SERVICE_KEY, Dyn::shared(Arc::new(service)))?;
            Ok(())
        })
    }
}
