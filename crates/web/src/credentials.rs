//! Build-scoped search credential snapshots resolved only AFTER destination grants pass.
//!
//! Secrets are wrapped in `elfin_ir::SecretString` so `Debug` redacts them and they are never
//! serialized back into settings or profile JSON.

use crate::error::{WebError, WebResult};
use elfin_ir::SecretString;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Injectable environment variable lookup (production reads `std::env::var`; tests inject maps).
pub trait EnvLookup: Send + Sync + fmt::Debug {
    fn get_var(&self, name: &str) -> Option<String>;
}

/// Production environment lookup reading process environment variables.
#[derive(Debug, Default, Clone, Copy)]
pub struct ProcessEnvLookup;

impl EnvLookup for ProcessEnvLookup {
    fn get_var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }
}

/// Secret-safe snapshot of resolved search provider credentials.
#[derive(Clone, Default)]
pub struct ResolvedSearchCredentials {
    values: BTreeMap<String, SecretString>,
}

impl fmt::Debug for ResolvedSearchCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedSearchCredentials")
            .field("keys", &self.values.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl ResolvedSearchCredentials {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn from_map(map: BTreeMap<String, String>) -> Self {
        Self {
            values: map
                .into_iter()
                .map(|(k, v)| (k, SecretString::new(v)))
                .collect(),
        }
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(SecretString::expose)
    }

    /// Resolve every requested credential environment variable name; fail closed if any is missing
    /// or blank.
    pub fn resolve(names: &BTreeSet<String>, env: &dyn EnvLookup) -> WebResult<Self> {
        let mut values = BTreeMap::new();
        for name in names {
            let val = env.get_var(name).unwrap_or_default();
            if val.is_empty() {
                return Err(WebError::config(format!(
                    "Missing web search credential `{name}`"
                )));
            }
            values.insert(name.clone(), SecretString::new(val));
        }
        Ok(Self { values })
    }
}
