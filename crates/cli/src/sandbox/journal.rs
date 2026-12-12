//! Durable state for one reviewed group. Never store absolute target paths in the journal.
use super::{
    files::{digest, read, reject, save},
    snapshot::Baseline,
};
use serde::{Deserialize, Serialize};
use std::{fs, io, path::Path};

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Phase {
    Planned,
    Applying,
    Applied,
    Reverting,
    Accepting,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Entry {
    pub name: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct Journal {
    pub phase: Phase,
    pub token: String,
    pub revision: u64,
    pub entries: Vec<Entry>,
    stage_nonce: String,
    /// Entries are published in order and undone in reverse. Never infer
    /// ownership of an unstarted entry from a matching content hash.
    #[serde(default)]
    pub completed: Option<usize>,
    #[serde(default)]
    pub in_flight: bool,
}

fn signature(store: &Path, project: &Path, revision: u64, entries: &[Entry]) -> io::Result<String> {
    let identity = super::files::required(
        &store
            .parent()
            .ok_or_else(|| reject("missing root"))?
            .join("identity"),
    )?;
    digest(&serde_json::to_vec(&(
        "elfin.batch.v1",
        identity,
        store,
        project,
        revision,
        entries,
    ))?)
}

impl Journal {
    pub fn plan(store: &Path, base: &Baseline, entries: Vec<Entry>) -> io::Result<Self> {
        if entries.is_empty() {
            return Err(reject("no tracked changes to review"));
        }
        Ok(Self {
            phase: Phase::Planned,
            completed: Some(0),
            in_flight: false,
            stage_nonce: format!(
                "{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
            ),
            token: signature(store, &base.project, base.revision, &entries)?,
            revision: base.revision,
            entries,
        })
    }
    pub fn load(store: &Path, base: &Baseline) -> io::Result<Option<Self>> {
        let Some(data) = read(&store.join("batch.json"))? else {
            return Ok(None);
        };
        let mut state: Self = serde_json::from_slice(&data)?;
        // Old completed batches have a known prefix. Interrupted legacy batches
        // have no progress evidence, so recovery must not guess.
        let len = state.entries.len();
        let expected = match state.phase {
            Phase::Planned => Some(0),
            Phase::Applied | Phase::Accepting => Some(len),
            Phase::Applying | Phase::Reverting => None,
        };
        state.completed = state.completed.or(expected);
        if state
            .completed
            .is_some_and(|n| n > len || expected.is_some_and(|e| e != n))
            || (state.in_flight
                && (state.phase != Phase::Applying || state.completed.is_none_or(|n| n >= len)))
        {
            return Err(reject("invalid batch progress"));
        }
        if signature(store, &base.project, state.revision, &state.entries)? != state.token {
            return Err(reject("invalid batch record"));
        }
        let committed =
            state.phase == Phase::Accepting && state.revision.checked_add(1) == Some(base.revision);
        if (!committed && base.revision != state.revision)
            || state.entries.iter().any(|e| {
                base.files.get(&e.name) != Some(if committed { &e.after } else { &e.before })
            })
        {
            return Err(reject("batch does not match the snapshot"));
        }
        Ok(Some(state))
    }
    /// The journal owns only these exact paths. Never sweep a directory by prefix.
    pub fn stage(&self, name: &str, target: &Path) -> io::Result<std::path::PathBuf> {
        let id = digest(&serde_json::to_vec(&(
            &self.token,
            &self.stage_nonce,
            name,
        ))?)?;
        Ok(target.with_file_name(format!(".elfin-stage-{}", &id[..32])))
    }

    pub fn actions(&self) -> &'static [&'static str] {
        match self.phase {
            Phase::Planned => &["plan", "apply"],
            Phase::Applying | Phase::Reverting => &["rollback"],
            Phase::Applied => &["accept", "rollback"],
            Phase::Accepting => &["accept"],
        }
    }
    pub fn pending(&self) -> bool {
        self.phase != Phase::Planned
    }
    pub fn verify(&self, token: &str) -> io::Result<()> {
        if self.token != token {
            return Err(reject(
                "stale or incorrect batch token, inspect --sandbox-status",
            ));
        }
        Ok(())
    }
    pub fn record(&mut self, store: &Path, phase: Phase) -> io::Result<()> {
        self.phase = phase;
        save(&store.join("batch.json"), &serde_json::to_vec(self)?)
    }
    pub fn clear(&self, store: &Path) -> io::Result<()> {
        fs::remove_file(store.join("batch.json"))
    }
}
