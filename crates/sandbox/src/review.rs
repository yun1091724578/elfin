//! Individual file approvals. Preserve v1 receipts for existing workspaces.
use super::{
    files::{publish, read, reject, required, save},
    snapshot::{hash, Baseline, Change, SnapshotFile},
};
use crate::command::Action;
use corin_sandbox::WorkspaceLease;
use serde_json::{json, Value};
use std::{fs, io, path::Path};

fn rollback_snapshot_file(file: SnapshotFile, token: &str) -> io::Result<Value> {
    let (approved, after): (String, Option<String>) =
        serde_json::from_slice(&required(&file.receipt)?)?;
    if approved != token {
        return Err(reject("incorrect rollback token"));
    }
    let host = read(&file.target)?;
    if host != file.before {
        if hash(&host)? != after {
            return Err(reject("project changed after apply"));
        }
        publish(&file.target, host.as_deref(), file.before.as_deref())?;
    }
    fs::remove_file(&file.receipt)?;
    Ok(json!({"restored":file.name}))
}

fn apply_change(change: Change, token: &str) -> io::Result<Value> {
    if change.token != token || change.file.before == change.after {
        return Err(reject("stale review or unchanged file"));
    }
    change.validate_target()?;
    let receipt = serde_json::to_vec(&(token, hash(&change.after)?))?;
    let created_receipt = if let Some(previous) = read(&change.file.receipt)? {
        if previous != receipt {
            return Err(reject(
                "different pending approval, inspect the project before retrying",
            ));
        }
        false
    } else {
        save(&change.file.receipt, &receipt)?;
        true
    };
    if let Err(err) = publish(
        &change.file.target,
        change.file.before.as_deref(),
        change.after.as_deref(),
    ) {
        if created_receipt && read(&change.file.target).ok().flatten() == change.file.before {
            let _ = fs::remove_file(&change.file.receipt);
        }
        return Err(err);
    }
    Ok(json!({"applied":change.file.name,"token":token}))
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
        Action::Apply(name, token) => apply_change(capture(&name)?, &token),
        Action::Rollback(name, token) => rollback_snapshot_file(load(&name)?, &token),
    }
}
