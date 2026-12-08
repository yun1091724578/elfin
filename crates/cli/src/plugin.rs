use crate::config::{cli_config_schema, validate_cli_config, CliPluginConfig};
use crate::io::{StdTerminalIo, TerminalIo};
use crate::service::{CliService, CLI_SERVICE_KEY};
use cordis::core::{BoxFuture, Config, Ctx, Dyn, Inject, Plugin, Result, ValidationError};
use elfin_contracts::EngineContractClient;
use elfin_engine::ENGINE_SERVICE_KEY;
use elfin_provider::{ProviderService, PROVIDER_SERVICE_KEY};
use elfin_tools::ToolsService;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

#[derive(Default)]
pub struct CliPlugin {
    io: Option<Arc<dyn TerminalIo>>,
    auto_approve: Option<Arc<AtomicBool>>,
    runtime_api_key: Option<String>,
    provider: Option<Arc<ProviderService>>,
    tools: Option<Arc<ToolsService>>,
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

    pub fn with_io_and_auto_approve(
        io: Arc<dyn TerminalIo>,
        auto_approve: Arc<AtomicBool>,
    ) -> Self {
        Self {
            io: Some(io),
            auto_approve: Some(auto_approve),
            ..Self::default()
        }
    }

    pub fn with_runtime_api_key(mut self, key: Option<String>) -> Self {
        self.runtime_api_key = key;
        self
    }

    pub fn with_provider(mut self, provider: Option<Arc<ProviderService>>) -> Self {
        self.provider = provider;
        self
    }

    pub fn with_tools(mut self, tools: Option<Arc<ToolsService>>) -> Self {
        self.tools = tools;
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
            PROVIDER_SERVICE_KEY.to_string(),
            elfin_tools::TOOLS_SERVICE_KEY.to_string(),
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
        let auto_approve = self.auto_approve.clone();
        let runtime_api_key = self.runtime_api_key.clone();
        let provider = self.provider.clone();
        let tools = self.tools.clone();
        Box::pin(async move {
            let parsed: CliPluginConfig = if config.is_null() {
                CliPluginConfig::default()
            } else {
                serde_json::from_value(config).map_err(|e| -> cordis::core::Error {
                    format!("invalid elfin-cli config: {e}").into()
                })?
            };
            if let Err(issues) = validate_cli_config(&parsed) {
                return Err(format!("invalid elfin-cli config: {}", issues.join("; ")).into());
            }
            let engine = EngineContractClient::new(&ctx);
            let lifecycle_cancel = ctx.generation_cancel_token();
            let mut service =
                CliService::with_provider(engine, lifecycle_cancel, provider, parsed, io)
                    .with_runtime_api_key(runtime_api_key)
                    .with_tools(tools);
            if let Some(flag) = auto_approve {
                service = service.with_auto_approve(flag);
            }
            ctx.provide(CLI_SERVICE_KEY, Dyn::shared(Arc::new(service)))?;
            Ok(())
        })
    }
}
