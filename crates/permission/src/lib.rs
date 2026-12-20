#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Tier-1 Corin `"permission@1"` service, stateless `"approval@1"` UI adapter, rule engine, and
//! L1/L2 host enforcement adapters (ADR 0005).
//!
//! Strictly Tier-1: depends only on `elfin-fs`, `elfin-ir`, `elfin-contracts`, and `corin` — zero
//! dependency on `elfin-engine`, `elfin-tools`, `elfin-provider`, `elfin-context`, or
//! `elfin-session`.

pub mod approval;
pub mod classifier;
pub mod config;
pub mod interceptor;
pub mod plugin;
mod policy;
pub mod routing;
pub mod rules;
pub use routing::{ApprovalKind, ApprovalPolicy, ApprovalRouting, ApprovalsReviewer};
pub mod service;
mod store;

pub use approval::{ApprovalPlugin, StatelessApprovalService, ERROR_CODE_APPROVAL_RULES_MOVED};
pub use config::{
    permission_config_schema, validate_config, PermissionPluginConfig, PERMISSION_VOLATILE_PATHS,
};
pub use elfin_ir::{
    ClearSessionRulesRequest, GrantRuleRequest, PermissionAuditStatus, PermissionCheckRequest,
    PermissionDecision, PermissionMode, PermissionRule, PermissionRuleEffect,
    PermissionRuleSummary, PermissionScope, APPROVAL_SERVICE_KEY, PERMISSION_SERVICE_KEY,
};
pub use interceptor::{
    build_default_method_allow_list, PermissionCallInterceptor, PERMISSION_TOKEN_META_KEY,
};
pub use plugin::PermissionPlugin;
pub use service::{PermissionService, PermissionServiceHandle};
