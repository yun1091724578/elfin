use corin::{CallContext, ErrorPayload};
use elfin_ir::{
    SessionAppendRequest, SessionAppendResponse, SessionContainsRequest, SessionContainsResponse,
    SessionCountResponse, SessionDeleteRequest, SessionDeleteResponse, SessionEvictIdleRequest,
    SessionEvictIdleResponse, SessionForkRequest, SessionForkResponse, SessionListResponse,
    SessionLoadRequest, SessionPutArtifactRequest, SessionPutArtifactResponse,
    SessionReadArtifactRequest, SessionReadArtifactResponse, SessionRecord, SessionRepairRequest,
    SessionRepairResponse, SessionResetRequest, SessionResetResponse,
};

#[corin::service(name = "session", version = 1, envelope = "object", native = true)]
pub trait SessionContract {
    async fn load(
        &self,
        ctx: CallContext,
        #[flatten] req: SessionLoadRequest,
    ) -> std::result::Result<Option<SessionRecord>, ErrorPayload>;

    async fn append(
        &self,
        ctx: CallContext,
        #[flatten] req: SessionAppendRequest,
    ) -> std::result::Result<SessionAppendResponse, ErrorPayload>;

    async fn reset(
        &self,
        ctx: CallContext,
        #[flatten] req: SessionResetRequest,
    ) -> std::result::Result<SessionResetResponse, ErrorPayload>;

    async fn contains(
        &self,
        ctx: CallContext,
        #[flatten] req: SessionContainsRequest,
    ) -> std::result::Result<SessionContainsResponse, ErrorPayload>;

    async fn count(
        &self,
        ctx: CallContext,
    ) -> std::result::Result<SessionCountResponse, ErrorPayload>;

    async fn list(
        &self,
        ctx: CallContext,
    ) -> std::result::Result<SessionListResponse, ErrorPayload>;

    async fn evict_idle(
        &self,
        ctx: CallContext,
        #[flatten] req: SessionEvictIdleRequest,
    ) -> std::result::Result<SessionEvictIdleResponse, ErrorPayload>;

    async fn repair(
        &self,
        ctx: CallContext,
        #[flatten] req: SessionRepairRequest,
    ) -> std::result::Result<SessionRepairResponse, ErrorPayload>;

    async fn delete(
        &self,
        ctx: CallContext,
        #[flatten] req: SessionDeleteRequest,
    ) -> std::result::Result<SessionDeleteResponse, ErrorPayload>;

    async fn fork(
        &self,
        ctx: CallContext,
        #[flatten] req: SessionForkRequest,
    ) -> std::result::Result<SessionForkResponse, ErrorPayload>;

    async fn put_artifact(
        &self,
        ctx: CallContext,
        #[flatten] req: SessionPutArtifactRequest,
    ) -> std::result::Result<SessionPutArtifactResponse, ErrorPayload>;

    async fn read_artifact(
        &self,
        ctx: CallContext,
        #[flatten] req: SessionReadArtifactRequest,
    ) -> std::result::Result<SessionReadArtifactResponse, ErrorPayload>;
}
