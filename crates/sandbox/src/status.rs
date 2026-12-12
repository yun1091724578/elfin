//! Administrative diagnostics. Do not launch or authorize a worker to inspect the workspace.
use super::{
    files::{read, required},
    journal::Journal,
    snapshot::{self, hash, Baseline, SnapshotFile},
    worker::trusted_worker,
};
use corin_sandbox::WorkspaceLease;
use elfin_tools::{remote::wire::sha256_file_hex, WORKER_BINARY_NAME};
use serde_json::{json, Value};
use std::{io, path::Path};

fn worker(home: &WorkspaceLease) -> &'static str {
    let installed = home.bin().join(WORKER_BINARY_NAME);
    if !installed.is_file() {
        return "missing";
    }
    let Ok(source) = trusted_worker() else {
        return "host_worker_missing";
    };
    match (sha256_file_hex(&source), sha256_file_hex(&installed)) {
        (Ok(a), Ok(b)) if a == b => "verified",
        (Ok(_), Ok(_)) => "mismatch",
        _ => "unreadable",
    }
}

fn inspect(
    home: &WorkspaceLease,
    store: &Path,
    base: &Baseline,
    ledger: Option<&Journal>,
    name: &str,
) -> io::Result<Value> {
    let file = SnapshotFile::load(store, base, name)?;
    let host = read(&file.target)?;
    let current = hash(&host)?;
    let approved = if file.receipt.try_exists()? {
        let (token, after): (String, Option<String>) =
            serde_json::from_slice(&required(&file.receipt)?)?;
        Some((token, after))
    } else {
        None
    };
    let group = ledger.filter(|j| j.pending()).and_then(|j| {
        let (index, entry) = j.entries.iter().enumerate().find(|(_, e)| e.name == name)?;
        let progress = match j.completed {
            Some(n) if index < n => "published",
            Some(n) if index == n && j.in_flight => "uncertain",
            Some(_) => "unowned",
            None => "unknown",
        };
        Some((entry, progress))
    });
    let published = group
        .is_some_and(|(entry, progress)| progress == "published" && entry.after == current)
        || approved.as_ref().is_some_and(|(_, h)| h == &current);
    let project = if host == file.before {
        "baseline"
    } else if published {
        "applied"
    } else {
        "conflict"
    };
    let mut item =
        json!({"path":name,"project":project,"rollback_token":approved.map(|(token,_)|token)});
    if let Some((_, progress)) = group {
        item["publication"] = json!(progress);
    }
    match file.review(home) {
        Ok(change) => {
            item["work"] = json!(if change.file.before == change.after {
                "unchanged"
            } else if change.file.before.is_none() {
                "added"
            } else if change.after.is_none() {
                "deleted"
            } else {
                "modified"
            });
            item["work_matches_project"] = json!(host == change.after);
        }
        Err(e) => {
            item["work"] = json!("blocked");
            item["error"] = json!(e.to_string());
        }
    }
    Ok(item)
}

pub(super) fn run(home: &WorkspaceLease) -> io::Result<Value> {
    let store = snapshot::state(home);
    let mut status =
        json!({"workspace":home.workspace(),"worker":worker(home),"snapshot":"none","batch":null});
    if !store.try_exists()? {
        return Ok(status);
    }
    if !store.join("snapshot.json").try_exists()? {
        status["snapshot"] = json!("incomplete");
        return Ok(status);
    }
    let base = Baseline::load(&store)?;
    let ledger = Journal::load(&store, &base)?;
    let files: Vec<_> = base
        .files
        .keys()
        .map(|name| {
            inspect(home, &store, &base, ledger.as_ref(), name)
                .unwrap_or_else(|e| json!({"path":name,"project":"blocked","error":e.to_string()}))
        })
        .collect();
    status["snapshot"] = json!("ready");
    status["project"] = json!(base.project);
    status["revision"] = json!(base.revision);
    status["files"] = json!(files);
    if let Some(journal) = ledger.as_ref() {
        status["batch"] = json!(journal);
        status["batch"]["actions"] = json!(journal.actions());
    }
    Ok(status)
}
