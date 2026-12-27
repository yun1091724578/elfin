use corin::{CallContext, ErrorPayload};
use elfin_ir::{
    SkillCapabilities, SkillCatalogResponse, SkillLoadRequest, SkillLoadResponse,
    SkillResourceRequest, SkillResourceResponse, SkillSearchRequest, SkillSearchResponse,
    SkillStatusReport, SkillTrustOutcome,
};

#[corin::service(name = "skills", version = 1, envelope = "object", native = true)]
pub trait SkillsContract {
    /// Inspect skill service availability, snapshot generation, total count, and active budgets.
    async fn capabilities(
        &self,
        ctx: CallContext,
    ) -> std::result::Result<SkillCapabilities, ErrorPayload>;

    /// Return the bounded, canonically sorted L1 catalog of trusted/active skills.
    async fn catalog(
        &self,
        ctx: CallContext,
    ) -> std::result::Result<SkillCatalogResponse, ErrorPayload>;

    /// Search all trusted/active skills (including entries past the L1 catalog display cap).
    async fn search(
        &self,
        ctx: CallContext,
        #[flatten] req: SkillSearchRequest,
    ) -> std::result::Result<SkillSearchResponse, ErrorPayload>;

    /// Load L2 full `SKILL.md` body and discoverable L3 resource manifest for one skill.
    async fn load(
        &self,
        ctx: CallContext,
        #[flatten] req: SkillLoadRequest,
    ) -> std::result::Result<SkillLoadResponse, ErrorPayload>;

    /// Read one L3 resource file strictly confined inside a single skill's canonical root.
    async fn read_resource(
        &self,
        ctx: CallContext,
        #[flatten] req: SkillResourceRequest,
    ) -> std::result::Result<SkillResourceResponse, ErrorPayload>;

    /// Inspect full discovered skill inventory, shadowing warnings, and project trust state.
    async fn status(
        &self,
        ctx: CallContext,
    ) -> std::result::Result<SkillStatusReport, ErrorPayload>;

    /// Pin the current project skill tree's SHA-256 manifest digest in the external trust store.
    async fn trust_project(
        &self,
        ctx: CallContext,
    ) -> std::result::Result<SkillTrustOutcome, ErrorPayload>;

    /// Revoke persisted trust for the current project's skills.
    async fn revoke_project(
        &self,
        ctx: CallContext,
    ) -> std::result::Result<SkillTrustOutcome, ErrorPayload>;

    /// Rebuild the atomic skill snapshot from disk and return the updated status report.
    async fn reload(
        &self,
        ctx: CallContext,
    ) -> std::result::Result<SkillStatusReport, ErrorPayload>;
}
