//! Individual file approvals. Preserve v1 receipts for existing workspaces.
use super::{
    files::{publish, read, reject, required, save},
    snapshot::{hash, Baseline, Change, SnapshotFile},
};
use crate::command::Action;
use corin_sandbox::WorkspaceLease;
use serde_json::{json, Value};
use std::{fs, io, path::Path};

impl SnapshotFile {
    fn rollback(self, token: &str) -> io::Result<Value> {
        let (approved, after): (String, Option<String>) =
            serde_json::from_slice(&required(&self.receipt)?)?;
        if approved != token {
            return Err(reject("incorrect rollback token"));
        }
        let host = read(&self.target)?;
        if host != self.before {
            if hash(&host)? != after {
                return Err(reject("project changed after apply"));
            }
            publish(&self.target, host.as_deref(), self.before.as_deref())?;
        }
        fs::remove_file(&self.receipt)?;
        Ok(json!({"restored":self.name}))
    }
}
impl Change {
    fn apply(self, token: &str) -> io::Result<Value> {
        if self.token != token || self.file.before == self.after {
            return Err(reject("stale review or unchanged file"));
        }
        self.validate_target()?;
        let receipt = serde_json::to_vec(&(token, hash(&self.after)?))?;
        let created_receipt = if let Some(previous) = read(&self.file.receipt)? {
            if previous != receipt {
                return Err(reject(
                    "different pending approval, inspect the project before retrying",
                ));
            }
            false
        } else {
            save(&self.file.receipt, &receipt)?;
            true
        };
        if let Err(err) = publish(
            &self.file.target,
            self.file.before.as_deref(),
            self.after.as_deref(),
        ) {
            if created_receipt && read(&self.file.target).ok().flatten() == self.file.before {
                let _ = fs::remove_file(&self.file.receipt);
            }
            return Err(err);
        }
        Ok(json!({"applied":self.file.name,"token":token}))
    }
}

pub(super) fn run(
    home: &WorkspaceLease,
    store: &Path,
    base: &Baseline,
    action: Action,
) -> io::Result<Value> {
    let load = |name: &str| SnapshotFile::load(store, base, name);
    let capture = |name: &str| load(name)?.review(home);
    match action {
        Action::Diff(None) => {
            let mut out = Vec::new();
            for name in base.files.keys() {
                let change = capture(name)?;
                if change.file.before != change.after {
                    out.push(change.preview(false)?);
                }
            }
            Ok(Value::Array(out))
        }
        Action::Diff(Some(name)) => capture(&name)?.preview(true),
        Action::Apply(name, token) => capture(&name)?.apply(&token),
        Action::Rollback(name, token) => load(&name)?.rollback(&token),
    }
}
