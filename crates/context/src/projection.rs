use crate::error::ContextResult;
use corin::core::BoxFuture;
pub use elfin_contracts::context::ContextView;
pub use elfin_ir::ContextPrepareResponse as PreparedContext;

/// Decision trait controlling how authoritative session history is projected into the per-turn
/// [`elfin_ir::Context`] and how `ContextLengthExceeded` overflows are recovered.
pub trait ContextPolicy: Send + Sync {
    fn prepare_context(&self, view: ContextView<'_>) -> BoxFuture<ContextResult<PreparedContext>>;

    fn on_context_overflow(
        &self,
        view: ContextView<'_>,
        attempt: u32,
    ) -> BoxFuture<ContextResult<Option<PreparedContext>>> {
        let _ = (view, attempt);
        Box::pin(async { Ok(None) })
    }

    /// Explicit compaction (e.g. `/compact`): forces checkpoint compaction and preserves the
    /// generated checkpoint rather than discarding it into destructive ephemeral `OverflowShrink`.
    fn compact_context(
        &self,
        view: ContextView<'_>,
    ) -> BoxFuture<ContextResult<Option<PreparedContext>>> {
        self.on_context_overflow(view, 1)
    }
}
