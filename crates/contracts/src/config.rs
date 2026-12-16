//! Config shared by Corin plugins. Fiber retains the original input in config()
//! and diffs the resolved, typed values returned by Plugin::validate.
use corin::core::{Config, ValidationError};
use serde::{de::DeserializeOwned, Serialize};

/// Materialize serde defaults before Corin computes volatile changes. For fields
/// whose default is Some, serialize None as null to preserve an explicit clear.
pub fn resolved(parsed: &impl Serialize) -> Result<Config, ValidationError> {
    serde_json::to_value(parsed).map_err(|e| ValidationError {
        issues: vec![format!("cannot encode resolved config: {e}")],
    })
}

/// Patch only declared volatile fields, retaining live non-volatile state.
/// Deserializing the candidate also rejects null for non-nullable fields.
pub fn apply_volatile<T: Serialize + DeserializeOwned>(
    cfg: &mut T,
    values: &[(String, Config)],
    allowed: &[&str],
) -> Result<(), String> {
    let mut candidate = serde_json::to_value(&*cfg).map_err(|e| e.to_string())?;
    for (path, value) in values {
        if !allowed.contains(&path.as_str()) {
            return Err(format!("unknown volatile config path `{path}`"));
        }
        let mut target = &mut candidate;
        for key in path.split('.') {
            let fields = target
                .as_object_mut()
                .ok_or_else(|| format!("invalid volatile config path `{path}`"))?;
            target = fields.entry(key).or_insert(Config::Null);
        }
        *target = value.clone();
    }
    *cfg =
        serde_json::from_value(candidate).map_err(|e| format!("invalid volatile config: {e}"))?;
    Ok(())
}
