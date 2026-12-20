use elfin_ir::{ToolDefinition, ToolSpec};
use std::collections::{BTreeMap, BTreeSet};

/// Per-run immutable snapshot of registered tools sorted canonically by tool name
/// to preserve KV-cache prefix stability across every turn of a run.
#[derive(Debug, Clone)]
pub(crate) struct FrozenToolCatalog {
    pub(crate) service_available: bool,
    pub(crate) read_only_mode: bool,
    pub(crate) definitions: Vec<ToolDefinition>,
    pub(super) by_name: BTreeMap<String, ToolSpec>,
    pub(super) filtered_write_tools: BTreeSet<String>,
}

impl FrozenToolCatalog {
    pub(crate) fn empty(service_available: bool) -> Self {
        Self {
            service_available,
            read_only_mode: false,
            definitions: Vec::new(),
            by_name: BTreeMap::new(),
            filtered_write_tools: BTreeSet::new(),
        }
    }

    pub(crate) fn get(&self, name: &str) -> Option<&ToolSpec> {
        self.by_name.get(name)
    }

    pub(crate) fn is_parallel_safe(&self, name: &str) -> bool {
        self.by_name
            .get(name)
            .is_some_and(|spec| spec.parallel_safe)
    }
}
