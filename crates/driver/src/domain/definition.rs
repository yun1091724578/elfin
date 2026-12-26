use super::{
    budget::{Limits, Usage},
    error::Error,
};
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Definition {
    pub objective: String,
    pub checker: String,
    pub scope: String,
    pub limits: Limits,
}
pub(super) fn validate_definition(definition: &Definition) -> Result<(), Error> {
    let limits = definition.limits;
    if definition.objective.trim().is_empty()
        || definition.objective.len() > 16384
        || [&definition.checker, &definition.scope]
            .iter()
            .any(|s| s.trim().is_empty() || s.len() > 1024)
        || limits.rounds == 0
        || limits.no_progress == 0
        || !limits.remaining(Usage::default()).available()
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
