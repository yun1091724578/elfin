//! A single reviewed group per workspace. Compensation reads only the host ledger
//! and baseline. It never publishes an unreviewed version from the work tree.
use super::{
    files::{digest, publish_staged, read, reject, save},
    journal::{Entry, Journal, Phase},
    snapshot::{blob, hash, Baseline, Change, SnapshotFile, MAX_SNAPSHOT},
};
use corin_sandbox::WorkspaceLease;
use serde_json::{json, Value};
use std::{collections::BTreeSet, io, path::Path};

/// Account for unchanged files as well as the selected ones: repeating small
/// accepts must not bypass the original import budget.
fn check_capacity(
    store: &Path,
    base: &Baseline,
    entries: &[Entry],
    mut used: usize,
) -> io::Result<()> {
    let changed: BTreeSet<_> = entries.iter().map(|entry| &entry.name).collect();
    for (name, key) in &base.files {
        if changed.contains(name) {
            continue;
        }
        if let Some(hash) = key {
            let size = corin_sandbox::open_single_link(&blob(store, hash)?)?
                .metadata()?
                .len();
            if size > (MAX_SNAPSHOT - used) as u64 {
                return Err(reject("resulting snapshot exceeds 64 MiB"));
            }
            used += size as usize;
        }
    }
    Ok(())
}

fn capture(
    home: &WorkspaceLease,
    store: &Path,
    base: &Baseline,
    names: Vec<String>,
) -> io::Result<(Journal, Vec<Change>)> {
    let selected: BTreeSet<_> = if names.is_empty() {
        base.files.keys().cloned().collect()
    } else {
        let count = names.len();
        let names: BTreeSet<_> = names.into_iter().collect();
        if names.len() != count {
            return Err(reject("duplicate batch path"));
        }
        names
    };
    let mut bytes = 0;
    let mut entries = Vec::new();
    let mut captured = Vec::new();
    for name in selected {
        let file = SnapshotFile::load(store, base, &name)?;
        let change = file.review(home)?;
        if change.file.before == change.after {
            continue;
        }
        if change.file.receipt.try_exists()? {
            return Err(io::Error::other(format!(
                "file has an individual approval: {name}"
            )));
        }
        change.validate_target()?;
        bytes += change.after.as_ref().map_or(0, Vec::len);
        if bytes > MAX_SNAPSHOT {
            return Err(reject("batch exceeds 64 MiB, select fewer files"));
        }
        entries.push(Entry {
            name,
            before: hash(&change.file.before)?,
            after: hash(&change.after)?,
        });
        captured.push(change);
    }
    check_capacity(store, base, &entries, bytes)?;
    Ok((Journal::plan(store, base, entries)?, captured))
}

pub(super) fn plan(
    home: &WorkspaceLease,
    store: &Path,
    base: &Baseline,
    names: Vec<String>,
) -> io::Result<Value> {
    let (mut state, changes) = capture(home, store, base, names)?;
    let mut budget = 512 * 1024;
    let mut files = Vec::new();
    for change in changes {
        let size = change.after.as_ref().map_or(0, Vec::len)
            + change.file.before.as_ref().map_or(0, Vec::len);
        let detailed = size <= budget;
        if detailed {
            budget -= size;
        }
        let mut item = change.preview(detailed)?;
        item["detail_omitted"] = json!(!detailed);
        files.push(item);
    }
    state.record(store, Phase::Planned)?;
    Ok(json!({"token":state.token,"files":files,"revision":base.revision}))
}

pub(super) fn apply(
    home: &WorkspaceLease,
    store: &Path,
    base: &Baseline,
    mut state: Journal,
) -> io::Result<Value> {
    if state.phase != Phase::Planned {
        return Err(reject("expected a reviewed plan"));
    }
    let names = state.entries.iter().map(|e| e.name.clone()).collect();
    let (verified, changes) = capture(home, store, base, names)?;
    state.verify(&verified.token)?;
    for change in &changes {
        let stage = state.stage(&change.file.name, &change.file.target)?;
        if read(&stage)?.is_some() {
            return Err(reject("reserved stage already exists, create a new plan"));
        }
    }
    let result =
        write_group(store, &mut state, &changes).and_then(|_| state.record(store, Phase::Applied));
    if let Err(failure) = result {
        let reason = match restore(store, base, &mut state) {
            Ok(()) => format!("apply failed, baseline restored: {failure}"),
            Err(recovery) => format!(
                "apply failed ({failure}), check --sandbox-status and roll back with {}: {recovery}", state.token
            ),
        };
        return Err(io::Error::other(reason));
    }
    Ok(json!({"applied":state.entries.len(),"token":state.token}))
}

fn write_group(store: &Path, state: &mut Journal, changes: &[Change]) -> io::Result<()> {
    for (index, change) in changes.iter().enumerate() {
        state.in_flight = true;
        state.record(store, Phase::Applying)?;
        let published = publish_staged(
            &change.file.target,
            change.file.before.as_deref(),
            change.after.as_deref(),
            &state.stage(&change.file.name, &change.file.target)?,
        );
        state.in_flight = false;
        published?;
        state.completed = Some(index + 1);
        state.record(store, Phase::Applying)?;
    }
    Ok(())
}

pub(super) fn rollback(store: &Path, base: &Baseline, mut state: Journal) -> io::Result<Value> {
    if !matches!(
        state.phase,
        Phase::Applied | Phase::Applying | Phase::Reverting
    ) {
        return Err(reject("no reversible batch"));
    }
    let restored = state.completed;
    restore(store, base, &mut state)?;
    Ok(json!({"restored":restored,"token":state.token}))
}

fn restore(store: &Path, base: &Baseline, state: &mut Journal) -> io::Result<()> {
    let completed = state.completed.ok_or_else(|| {
        reject("legacy batch has no publication cursor; inspect project before recovery")
    })?;
    let mut pending = Vec::new();
    let inspect = completed + usize::from(state.in_flight);
    for (index, entry) in state.entries[..inspect].iter().enumerate().rev() {
        let file = SnapshotFile::load(store, base, &entry.name)?;
        let stage = state.stage(&entry.name, &file.target)?;
        if let Some(bytes) = read(&stage)? {
            let approved = match state.phase {
                Phase::Applying => &entry.after,
                Phase::Reverting => &entry.before,
                _ => return Err(reject("unexpected file at reserved stage")),
            };
            if Some(digest(&bytes)?) != *approved {
                return Err(io::Error::other(format!(
                    "unverified staging file, inspect {}",
                    stage.display()
                )));
            }
            std::fs::remove_file(&stage)?;
        }
        let host = read(&file.target)?;
        if index == completed {
            if host != file.before {
                return Err(io::Error::other(format!(
                    "uncertain publication of {}; verify ownership and restore this file to baseline before retrying",entry.name
                )));
            }
            continue;
        }
        if host != file.before && hash(&host)? != entry.after {
            return Err(io::Error::other(format!(
                "project changed after review: {}",
                entry.name
            )));
        }
        pending.push((index, file, host));
    }
    state.in_flight = false;
    state.record(store, Phase::Reverting)?;
    for (index, file, current) in pending {
        if current != file.before {
            publish_staged(
                &file.target,
                current.as_deref(),
                file.before.as_deref(),
                &state.stage(&file.name, &file.target)?,
            )?;
        }
        state.completed = Some(index);
        state.record(store, Phase::Reverting)?;
    }
    state.clear(store)
}

/// Commit only the verified project bytes. A crash after the snapshot rename
/// is idempotent: the next accept finds the advanced revision and clears the ledger.
pub(super) fn accept(store: &Path, mut base: Baseline, mut state: Journal) -> io::Result<Value> {
    if !matches!(state.phase, Phase::Applied | Phase::Accepting) {
        return Err(reject("accept requires an applied batch"));
    }
    if base.revision == state.revision {
        for entry in &state.entries {
            let file = SnapshotFile::load(store, &base, &entry.name)?;
            let host = read(&file.target)?;
            if hash(&host)? != entry.after {
                return Err(io::Error::other(format!(
                    "project changed after apply: {}",
                    entry.name
                )));
            }
            if let Some(data) = host {
                let key = digest(&data)?;
                let path = store.join(&key);
                if read(&path)?.as_deref() != Some(&data) {
                    save(&path, &data)?;
                }
            }
            base.files.insert(entry.name.clone(), entry.after.clone());
        }
        base.revision = base
            .revision
            .checked_add(1)
            .ok_or_else(|| reject("revision overflow"))?;
        state.record(store, Phase::Accepting)?;
        save(&store.join("snapshot.json"), &serde_json::to_vec(&base)?)?;
    }
    state.clear(store)?;
    Ok(json!({"accepted":state.entries.len(),"revision":base.revision}))
}

#[cfg(all(test, any(windows, target_os = "linux")))]
mod tests {
    use super::super::snapshot;
    use super::*;
    use std::fs;

    #[test]
    fn interrupted_publication_and_acceptance_resume_from_host_state() {
        let tmp = std::env::temp_dir().join(format!(
            "elfin-group-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let project = tmp.join("project");
        fs::create_dir(&tmp).unwrap();
        fs::create_dir(&project).unwrap();
        let home = WorkspaceLease::provision(&tmp.join("box")).unwrap();
        fs::write(project.join("a"), "original").unwrap();
        snapshot::import(&home, &project, vec!["a".into(), "b".into()]).unwrap();
        fs::write(home.workspace().join("a"), "updated").unwrap();
        fs::write(home.workspace().join("b"), "added").unwrap();
        let store = snapshot::state(&home);
        let base = Baseline::load(&store).unwrap();
        let (mut journal, changes) = capture(&home, &store, &base, vec![]).unwrap();
        journal.record(&store, Phase::Applying).unwrap();
        write_group(&store, &mut journal, &changes[..1]).unwrap();
        // A separate publisher created b after our process stopped.
        fs::write(project.join("b"), "added").unwrap();
        journal.in_flight = true;
        journal.record(&store, Phase::Applying).unwrap();
        assert!(restore(&store, &base, &mut journal)
            .unwrap_err()
            .to_string()
            .contains("uncertain publication"));
        assert_eq!(fs::read(project.join("b")).unwrap(), b"added");
        journal.in_flight = false;
        journal.record(&store, Phase::Applying).unwrap();
        let stage = journal.stage("a", &project.join("a")).unwrap();
        fs::write(&stage, b"other").unwrap();
        assert!(restore(&store, &base, &mut journal).is_err());
        assert_eq!(fs::read(&stage).unwrap(), b"other");
        fs::write(&stage, b"updated").unwrap();
        let interrupted = Journal::load(&store, &base).unwrap().unwrap();
        assert_eq!(interrupted.actions(), ["rollback"]);
        rollback(&store, &base, interrupted).unwrap();
        assert_eq!(fs::read(project.join("a")).unwrap(), b"original");
        assert_eq!(fs::read(project.join("b")).unwrap(), b"added");
        fs::remove_file(project.join("b")).unwrap();
        assert!(!stage.exists());

        let mut plan = Journal::plan(&store, &base, journal.entries).unwrap();
        plan.record(&store, Phase::Planned).unwrap();
        apply(&home, &store, &base, plan).unwrap();
        let mut pending = Journal::load(&store, &base).unwrap().unwrap();
        pending.record(&store, Phase::Accepting).unwrap();
        let marker = fs::read(store.join("batch.json")).unwrap();
        accept(&store, base, pending).unwrap();
        fs::write(store.join("batch.json"), marker).unwrap();
        let accepted = Baseline::load(&store).unwrap();
        let cleanup = Journal::load(&store, &accepted).unwrap().unwrap();
        assert_eq!(accept(&store, accepted, cleanup).unwrap()["revision"], 1);
        assert!(!store.join("batch.json").exists());
        drop(home);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn exhaustive_crash_injection_at_every_batch_step_restores_exact_baseline_or_fails_closed() {
        // Test multi-file batch mixing modify (`a`), delete (`b`), and create (`c`),
        // crashing at EVERY step index `k = 0..=3` in both `in_flight=false` and `in_flight=true`.
        for crash_at in 0..=3usize {
            for in_flight in [false, true] {
                if in_flight && crash_at >= 3 {
                    continue;
                }
                let tmp = std::env::temp_dir().join(format!(
                    "elfin-batch-crash-{}-{crash_at}-{in_flight}-{}",
                    std::process::id(),
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_nanos()
                ));
                let project = tmp.join("project");
                fs::create_dir_all(&project).unwrap();
                let home = WorkspaceLease::provision(&tmp.join("box")).unwrap();

                // Baseline: `a`="v0", `b`="to-delete", `c` absent.
                fs::write(project.join("a"), b"v0").unwrap();
                fs::write(project.join("b"), b"to-delete").unwrap();
                snapshot::import(&home, &project, vec!["a".into(), "b".into(), "c".into()])
                    .unwrap();

                // Sandbox edits: modify `a`, delete `b`, create `c`.
                fs::write(home.workspace().join("a"), b"v1").unwrap();
                fs::remove_file(home.workspace().join("b")).unwrap();
                fs::write(home.workspace().join("c"), b"created").unwrap();

                let store = snapshot::state(&home);
                let base = Baseline::load(&store).unwrap();
                let (mut journal, changes) = capture(&home, &store, &base, vec![]).unwrap();
                assert_eq!(changes.len(), 3);

                // Publish exact prefix `[..crash_at]` then simulate crash with `in_flight` flag.
                journal.record(&store, Phase::Applying).unwrap();
                if crash_at > 0 {
                    write_group(&store, &mut journal, &changes[..crash_at]).unwrap();
                }
                journal.completed = Some(crash_at);
                journal.in_flight = in_flight;
                journal.record(&store, Phase::Applying).unwrap();

                // Reload fresh from disk (simulating a restarted host process after crash).
                let reloaded = Journal::load(&store, &base).unwrap().unwrap();
                rollback(&store, &base, reloaded).unwrap();

                // Exact baseline MUST be restored unconditionally across all files, and ledger cleared.
                assert_eq!(
                    fs::read(project.join("a")).unwrap(),
                    b"v0",
                    "crash_at={crash_at} in_flight={in_flight}"
                );
                assert_eq!(
                    fs::read(project.join("b")).unwrap(),
                    b"to-delete",
                    "crash_at={crash_at} in_flight={in_flight}"
                );
                assert!(
                    !project.join("c").exists(),
                    "crash_at={crash_at} in_flight={in_flight}"
                );
                assert!(
                    Journal::load(&store, &base).unwrap().is_none(),
                    "journal must be cleared after rollback"
                );

                // After rollback, a fresh plan + apply + accept MUST still succeed cleanly.
                let planned = plan(&home, &store, &base, vec![]).unwrap();
                let token = planned["token"].as_str().unwrap().to_string();
                let j_plan = Journal::load(&store, &base).unwrap().unwrap();
                assert_eq!(j_plan.token, token);
                apply(&home, &store, &base, j_plan).unwrap();

                // External modification after apply MUST fail-closed on BOTH accept and rollback.
                fs::write(project.join("a"), b"external-user-edit").unwrap();
                let j_applied = Journal::load(&store, &base).unwrap().unwrap();
                let base_copy = Baseline::load(&store).unwrap();
                assert!(accept(&store, base_copy, j_applied).is_err());
                let j_applied2 = Journal::load(&store, &base).unwrap().unwrap();
                assert!(rollback(&store, &base, j_applied2).is_err());
                // User's external edit must never be overwritten on fail-closed refusal!
                assert_eq!(fs::read(project.join("a")).unwrap(), b"external-user-edit");

                drop(home);
                let _ = fs::remove_dir_all(&tmp);
            }
        }
    }
}
