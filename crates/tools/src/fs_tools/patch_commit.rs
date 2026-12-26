//! Validated patches use file-level publication and reverse compensation.
//! No cross-file isolation or crash recovery is implied.
use super::common::{
    atomic_write_file, create_new_file_atomically_with_unix_mode, read_regular_file_bounded,
    ScopedReadLedger,
};
use elfin_ir::{ToolExecutionOutput, ToolResultDetails};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

pub(crate) struct Change {
    target: PathBuf,
    rel: String,
    before: Option<(Vec<u8>, fs::Permissions)>,
    after: Option<String>,
    add_unix_mode: Option<u32>,
    hunks: usize,
    summary: String,
}

impl Change {
    pub(crate) fn add(target: PathBuf, rel: String, content: String) -> Self {
        Self::add_with_unix_mode(target, rel, content, None)
    }
    pub(crate) fn unix_mode(permissions: &fs::Permissions) -> Option<u32> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            Some(permissions.mode() & 0o777)
        }
        #[cfg(not(unix))]
        {
            let _ = permissions;
            None
        }
    }
    pub(crate) fn add_with_unix_mode(
        target: PathBuf,
        rel: String,
        content: String,
        add_unix_mode: Option<u32>,
    ) -> Self {
        let summary = format!("A {rel} ({} bytes)", content.len());
        Self {
            target,
            rel,
            before: None,
            add_unix_mode,
            after: Some(content),
            hunks: 0,
            summary,
        }
    }
    pub(crate) fn delete(
        target: PathBuf,
        rel: String,
        bytes: Vec<u8>,
        permissions: fs::Permissions,
    ) -> Self {
        let summary = format!("D {rel}");
        Self {
            target,
            rel,
            before: Some((bytes, permissions)),
            add_unix_mode: None,
            after: None,
            hunks: 0,
            summary,
        }
    }
    pub(crate) fn update(
        target: PathBuf,
        rel: String,
        bytes: Vec<u8>,
        permissions: fs::Permissions,
        text: String,
        hunks: usize,
        (old, new): (usize, usize),
    ) -> Self {
        let summary = format!("M {rel} ({hunks} hunk(s), {old} -> {new} lines)");
        Self {
            target,
            rel,
            before: Some((bytes, permissions)),
            add_unix_mode: None,
            after: Some(text),
            hunks,
            summary,
        }
    }

    fn publish(&self, dirs: &mut Vec<PathBuf>) -> io::Result<()> {
        if let Some((bytes, permissions)) = &self.before {
            verify(&self.target, bytes, Some(permissions), None)?;
        } else if let Some(parent) = self.target.parent() {
            create_parents(parent, dirs)?;
        }
        match (&self.before, &self.after) {
            (_, None) => fs::remove_file(&self.target),
            (None, Some(text)) => create_new_file_atomically_with_unix_mode(
                &self.target,
                text.as_bytes(),
                self.add_unix_mode,
            ),
            (Some(_), Some(text)) => atomic_write_file(&self.target, text.as_bytes()),
        }
    }

    fn restore(&self) -> io::Result<()> {
        if let Some(text) = &self.after {
            verify(
                &self.target,
                text.as_bytes(),
                self.before.as_ref().map(|(_, mode)| mode),
                self.add_unix_mode,
            )?;
        }
        match (&self.before, &self.after) {
            (None, _) => fs::remove_file(&self.target),
            (Some((bytes, _)), Some(_)) => atomic_write_file(&self.target, bytes),
            (Some((bytes, permissions)), None) => create_new_file_atomically_with_unix_mode(
                &self.target,
                bytes,
                Self::unix_mode(permissions),
            ),
        }
    }
}

fn verify(
    path: &Path,
    expected: &[u8],
    permissions: Option<&fs::Permissions>,
    added_mode: Option<u32>,
) -> io::Result<()> {
    if path.symlink_metadata()?.is_file() {
        if let Ok((meta, current)) = read_regular_file_bounded(path, expected.len()) {
            if current == expected
                && permissions.is_none_or(|p| *p == meta.permissions())
                && added_mode
                    .is_none_or(|mode| Change::unix_mode(&meta.permissions()) == Some(mode))
            {
                return Ok(());
            }
        }
    }
    Err(io::Error::other(
        "file modified externally; inspect before retrying",
    ))
}

fn create_parents(parent: &Path, created: &mut Vec<PathBuf>) -> io::Result<()> {
    let missing: Vec<_> = parent.ancestors().take_while(|p| !p.exists()).collect();
    for path in missing.into_iter().rev() {
        fs::create_dir(path)?;
        created.push(path.to_owned());
    }
    Ok(())
}

pub(crate) fn unlink(
    target: &Path,
    rel: String,
    ledger: ScopedReadLedger<'_>,
) -> ToolExecutionOutput {
    if !target.is_symlink() {
        return ToolExecutionOutput::err_text("link changed before deletion");
    }
    if let Err(e) = fs::remove_file(target) {
        return ToolExecutionOutput::err_text(format!("cannot unlink {rel}: {e}"));
    }
    ledger.remove(target);
    ToolExecutionOutput::ok_text(format!("D {rel}"))
        .with_details(&ToolResultDetails::ApplyPatch {
            files_added: 0,
            files_updated: 0,
            files_deleted: 1,
            total_hunks: 0,
            affected_paths: vec![rel.clone()],
        })
        .with_file_read_receipts(vec![elfin_ir::FileReadReceipt::Deleted { path: rel }])
}

fn conflict(changes: &[Change]) -> bool {
    let paths: Vec<_> = changes
        .iter()
        .map(|c| {
            #[cfg(windows)]
            {
                PathBuf::from(c.target.to_string_lossy().to_lowercase())
            }
            #[cfg(not(windows))]
            {
                c.target.clone()
            }
        })
        .collect();
    paths.iter().enumerate().any(|(i, p)| {
        paths[..i]
            .iter()
            .any(|q| p.starts_with(q) || q.starts_with(p))
    })
}

pub(crate) fn commit(
    changes: &[Change],
    ledger: ScopedReadLedger<'_>,
    mut cancelled_now: impl FnMut() -> bool,
) -> Result<ToolExecutionOutput, (bool, String)> {
    if conflict(changes) {
        return Ok(ToolExecutionOutput::err_text(
            "overlapping patch paths; zero files modified",
        ));
    }
    let mut dirs = Vec::new();
    for (i, c) in changes.iter().enumerate() {
        let cancelled = cancelled_now();
        let reason = if cancelled {
            "apply_patch cancelled".to_string()
        } else if let Err(e) = c.publish(&mut dirs) {
            format!("failed to publish {}: {e}", c.rel)
        } else {
            continue;
        };
        let mut unresolved = Vec::new();
        let mut restored = Vec::new();
        for prior in changes[..i].iter().rev() {
            if prior.restore().is_err() {
                ledger.remove(&prior.target);
                unresolved.push(prior.rel.clone());
            } else {
                restored.push(prior.rel.clone());
            }
        }
        for dir in dirs.iter().rev() {
            if fs::remove_dir(dir).is_err() {
                unresolved.push(dir.display().to_string());
            }
        }
        let message = format!("{reason}; restored: {restored:?}; unresolved: {unresolved:?}");
        if cancelled {
            return Err((i > 0, message));
        }
        let mut result = ToolExecutionOutput::err_text(message);
        result.metadata = Some(
            serde_json::json!({"kind":"patch_recovery","restored":restored,"unresolved":unresolved}),
        );
        return Ok(result);
    }
    let (mut added, mut updated, mut deleted, mut hunks) = (0, 0, 0, 0);
    let mut receipts = Vec::new();
    for c in changes {
        ledger.remove(&c.target);
        if let Some(bytes) = &c.after {
            if let Ok(meta) = c.target.metadata() {
                let stamp = ledger.record(c.target.clone(), &meta, bytes.as_bytes());
                receipts.push(elfin_ir::FileReadReceipt::Stamp(
                    stamp.to_ir_fingerprint(c.rel.clone()),
                ));
            }
            if c.before.is_some() {
                updated += 1;
            } else {
                added += 1;
            }
        } else {
            deleted += 1;
            receipts.push(elfin_ir::FileReadReceipt::Deleted {
                path: c.rel.clone(),
            });
        }
        hunks += c.hunks;
    }
    let summary = changes
        .iter()
        .map(|c| c.summary.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    Ok(ToolExecutionOutput::ok_text(format!(
        "[apply_patch: +{added} ~{updated} -{deleted} ({hunks} hunk(s))]\n{summary}"
    ))
    .with_details(&ToolResultDetails::ApplyPatch {
        files_added: added,
        files_updated: updated,
        files_deleted: deleted,
        total_hunks: hunks,
        affected_paths: changes.iter().map(|c| c.rel.clone()).collect(),
    })
    .with_file_read_receipts(receipts))
}
#[cfg(test)]
mod tests {
    use super::super::common::ReadLedger;
    use super::*;
    #[test]
    #[cfg(unix)]
    fn moved_mode_is_verified_and_restore_strips_special_bits() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("f");
        let add = Change::add_with_unix_mode(p.clone(), "f".into(), "x".into(), Some(0o751));
        add.publish(&mut vec![]).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(add.restore().is_err());
        fs::remove_file(&p).unwrap();
        Change::delete(
            p.clone(),
            "f".into(),
            vec![1],
            fs::Permissions::from_mode(0o7751),
        )
        .restore()
        .unwrap();
        assert_eq!(p.metadata().unwrap().permissions().mode() & 0o7777, 0o751);
    }
    #[test]
    fn restores_changed_and_deleted_files_and_removes_created_parents() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path();
        let file = p.join("a");
        let gone = p.join("b");
        let blocked = p.join("c");
        for path in [&file, &gone, &blocked] {
            fs::write(path, b"original").unwrap();
        }
        let perms = file.metadata().unwrap().permissions();
        let changes = [
            Change::update(
                file.clone(),
                "a".into(),
                b"original".to_vec(),
                perms.clone(),
                "updated".into(),
                1,
                (1, 1),
            ),
            Change::delete(gone.clone(), "b".into(), b"original".to_vec(), perms),
            Change::add(p.join("sub/new"), "sub/new".into(), "new".into()),
            Change::add(blocked.clone(), "c".into(), "blocked".into()),
        ];
        let ledger = ReadLedger::default();
        let mut polls = 0;
        let (started, msg) = commit(&changes, ledger.for_session(None), || {
            polls += 1;
            polls == 3
        })
        .unwrap_err();
        assert!(started && msg.contains("cancelled"));
        for path in [&file, &gone] {
            assert_eq!(fs::read(path).unwrap(), b"original");
        }
        let output = commit(&changes, ledger.for_session(None), || false).unwrap();
        assert!(output.is_error);
        assert_eq!(
            output.metadata.unwrap()["restored"]
                .as_array()
                .unwrap()
                .len(),
            3
        );
        for path in [&file, &gone, &blocked] {
            assert_eq!(fs::read(path).unwrap(), b"original");
        }
        assert!(!p.join("sub").exists());
    }
    #[test]
    fn rejects_overlapping_targets_and_protects_external_edits() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("a");
        let changes = [
            Change::add(file.clone(), "a".into(), "new".into()),
            Change::add(file.join("b"), "a/b".into(), "child".into()),
        ];
        let ledger = ReadLedger::default();
        assert!(
            commit(&changes, ledger.for_session(None), || false)
                .unwrap()
                .is_error
        );
        assert!(!file.exists());
        fs::write(&file, "user").unwrap();
        assert!(changes[0].restore().is_err());
        assert_eq!(fs::read(&file).unwrap(), b"user");
    }
}
