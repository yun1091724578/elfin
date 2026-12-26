//! Driver owns conversion at the service boundary. Never deserialize a live Goal.
use crate::domain::{Error, Goal};
use elfin_ir::goal::GoalRecord;

impl TryFrom<&Goal> for GoalRecord {
    type Error = Error;
    fn try_from(goal: &Goal) -> Result<Self, Error> {
        serde_json::to_value(goal.snapshot())
            .and_then(serde_json::from_value)
            .map_err(|_| Error::Invalid)
    }
}
impl TryFrom<GoalRecord> for Goal {
    type Error = Error;
    fn try_from(record: GoalRecord) -> Result<Self, Error> {
        let snapshot = serde_json::to_value(record)
            .and_then(serde_json::from_value)
            .map_err(|_| Error::Invalid)?;
        Goal::from_snapshot(snapshot)
    }
}
