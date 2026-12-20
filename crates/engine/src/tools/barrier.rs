use super::catalog::FrozenToolCatalog;
use serde_json::Value;

/// Extracted executable tool call from a completed assistant message.
#[derive(Debug, Clone)]
pub(crate) struct PendingCall {
    pub(crate) index: usize,
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) arguments: Value,
    pub(crate) parse_error: Option<String>,
}

/// Contiguous segment of tool calls for barrier-partitioned execution:
/// either a parallel batch of `parallel_safe == true` calls or a single serial barrier call.
#[derive(Debug)]
pub(crate) struct BarrierSegment {
    pub(crate) parallel: bool,
    pub(crate) calls: Vec<PendingCall>,
}

/// Partition calls into contiguous parallel-safe batches separated by serial barriers.
pub(crate) fn partition_barrier_segments(
    calls: &[PendingCall],
    catalog: &FrozenToolCatalog,
) -> Vec<BarrierSegment> {
    let mut segments: Vec<BarrierSegment> = Vec::new();
    for call in calls {
        // Calls that fail pre-validation (parse_error / unknown tool / missing service) are pure
        // synthetic rejections with zero side effects; treating unknown/invalid calls as serial
        // keeps ordering trivial while valid parallel tools group together cleanly.
        let parallel = call.parse_error.is_none()
            && catalog.service_available
            && catalog.is_parallel_safe(&call.name);
        if parallel {
            if let Some(last) = segments.last_mut().filter(|s| s.parallel) {
                last.calls.push(call.clone());
                continue;
            }
        }
        segments.push(BarrierSegment {
            parallel,
            calls: vec![call.clone()],
        });
    }
    segments
}
