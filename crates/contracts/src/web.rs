use corin::{CallContext, ErrorPayload};
use elfin_ir::{
    WebCapabilities, WebFetchRequest, WebFetchResponse, WebSearchRequest, WebSearchResponse,
};

#[corin::service(name = "web", version = 1, envelope = "object", native = true)]
pub trait WebContract {
    /// Inspect active search/fetch enablement, configured provider origins (secret-free),
    /// limits, and egress proxy summary.
    async fn capabilities(
        &self,
        ctx: CallContext,
    ) -> std::result::Result<WebCapabilities, ErrorPayload>;

    /// Execute a governed web search against the configured provider chain.
    async fn search(
        &self,
        ctx: CallContext,
        #[flatten] req: WebSearchRequest,
    ) -> std::result::Result<WebSearchResponse, ErrorPayload>;

    /// Fetch and convert a known HTTP(S) URL with SSRF pinning, session-scoped LRU/single-flight
    /// caching, manual redirect safety, and token budgeting.
    async fn fetch(
        &self,
        ctx: CallContext,
        #[flatten] req: WebFetchRequest,
    ) -> std::result::Result<WebFetchResponse, ErrorPayload>;

    /// Release session-owned web state (fetch cache entries and search call budgets).
    /// Idempotent; safe to call for empty or unknown sessions.
    async fn release_session(
        &self,
        ctx: CallContext,
        session_id: String,
    ) -> std::result::Result<(), ErrorPayload>;
}
