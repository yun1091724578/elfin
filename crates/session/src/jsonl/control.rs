//! Narrow Session operations. Each mutation shares the ordinary file lock.
use super::{
    codec::{encode_session_filename, encode_session_lock_filename, validate_session_id},
    goal,
    meta_cache::SessionMetaCache,
    reader::{read_journal_locked, JournalReadMode},
};
use crate::{
    error::{SessionStoreError as Error, SessionStoreResult as Result},
    lock::{acquire_exclusive_lock, FileLockGuard},
};
use corin::core::CancelToken;
use elfin_ir::{goal::*, Message, SessionAppend, SessionRecord};
use std::path::{Path, PathBuf};

pub struct ControlStore<'a> {
    pub(super) dir: &'a Path,
    pub(super) max: usize,
    pub(super) cache: &'a SessionMetaCache,
}

struct Binding {
    committed: bool,
    initial_input_sha256: Option<String>,
    reserved: Option<ReservedLimits>,
}
impl ControlStore<'_> {
    pub(super) fn lock(&self, id: &str, c: &CancelToken) -> Result<FileLockGuard> {
        validate_session_id(id)?;
        acquire_exclusive_lock(&self.dir.join(encode_session_lock_filename(id)), c)
    }
    pub(super) fn path(&self, id: &str) -> PathBuf {
        self.dir.join(encode_session_filename(id))
    }
    pub(super) fn strict(&self, id: &str, c: &CancelToken) -> Result<SessionRecord> {
        let (parsed, _) = read_journal_locked(
            &self.path(id),
            id,
            self.max,
            false,
            JournalReadMode::FullHistory,
            c,
        )?
        .ok_or_else(goal::conflict)?;
        if parsed.record.instance.is_none() {
            return Err(goal::conflict());
        }
        Ok(parsed.record)
    }
    pub fn ordinary(&self, id: &str, c: &CancelToken) -> Result<()> {
        let lock = self.lock(id, c)?;
        let result = goal::ordinary(self.dir, id);
        lock.release_and_prune_if_unused(&self.path(id));
        result
    }
    pub fn goal_load(&self, id: &str, c: &CancelToken) -> Result<GoalView> {
        let _lock = self.lock(id, c)?;
        let record = self.strict(id, c)?;
        let instance = record.instance.ok_or_else(goal::conflict)?;
        let goal = goal::read(self.dir, id)?;
        if goal.as_ref().is_some_and(|g| g.key.instance != instance) {
            return Err(goal::conflict());
        }
        Ok(GoalView {
            instance,
            version: record.version,
            goal,
        })
    }

    pub fn goal_cas(&self, req: GoalCas, c: &CancelToken) -> Result<GoalRecord> {
        let id = &req.next.key.session_id;
        let _lock = self.lock(id, c)?;
        let old = goal::read(self.dir, id)?;
        let version = match req.change {
            Change::Stop(_) | Change::Block { .. } => {
                if !super::codec::matches_instance(&self.path(id), id, Some(req.next.key.instance))
                {
                    return Err(goal::conflict());
                }
                None
            }
            _ => {
                let r = self.strict(id, c)?;
                if r.instance != Some(req.next.key.instance) {
                    return Err(goal::conflict());
                }
                if matches!(
                    req.change,
                    Change::Begin
                        | Change::Start
                        | Change::Reconcile { .. }
                        | Change::Settle { .. }
                        | Change::Conflict { .. }
                ) && (!history_tracked(&r)
                    || r.recovery.effects.iter().any(|e| e.evidence.is_none()))
                {
                    return Err(goal::conflict());
                }
                Some(r.version)
            }
        };
        goal::save(self.dir, old, req, version, c)
    }

    fn snapshot(&self, req: &ControlledRead, c: &CancelToken) -> Result<SessionRecord> {
        let r = self.strict(&req.session_id, c)?;
        if r.instance != Some(req.instance) || r.version != req.version {
            return Err(goal::conflict());
        }
        Ok(r)
    }

    fn owner(
        &self,
        req: &ControlledRead,
        entry: bool,
    ) -> Result<std::result::Result<Binding, AdmissionRefusal>> {
        use AdmissionRefusal::*;
        let g = goal::read(self.dir, &req.session_id)?;
        let Some(attempt) = req.attempt else {
            return Ok(Ok(Binding {
                committed: false,
                initial_input_sha256: None,
                reserved: None,
            }));
        };
        let Some(g) = g else {
            return Ok(Err(GoalChanged));
        };
        if g.key.instance != req.instance {
            return Ok(Err(InstanceChanged));
        }
        if req.goal_id.as_ref() != Some(&g.key.goal_id) {
            return Ok(Err(GoalChanged));
        }
        let StoredState::InFlight { pending, stop } = g.state else {
            return Ok(Err(StaleAttempt));
        };
        if pending.attempt != attempt {
            return Ok(Err(StaleAttempt));
        }
        if entry && pending.version != req.version {
            return Ok(Err(VersionConflict));
        }
        if entry && stop == Some(StopIntent::Cancel) {
            return Ok(Err(CancelledBeforeStart));
        }
        let initial_input_sha256 = if entry && !g.initial_input_committed {
            let Some(text) = g.definition["objective"]
                .as_str()
                .filter(|s| !s.trim().is_empty() && s.len() <= 16384)
            else {
                return Ok(Err(InputMismatch));
            };
            Some(elfin_fs::sha256_bytes_hex(text.as_bytes()))
        } else {
            None
        };
        Ok(Ok(Binding {
            committed: g.initial_input_committed,
            initial_input_sha256,
            reserved: Some(pending.reserved),
        }))
    }

    pub fn controlled_read(&self, req: &ControlledRead, c: &CancelToken) -> Result<Admission> {
        use AdmissionRefusal::*;
        let _lock = self.lock(&req.session_id, c)?;
        let Binding {
            committed: initial_input_committed,
            initial_input_sha256,
            reserved,
        } = match self.owner(req, true)? {
            Ok(input) => input,
            Err(reason) => return Ok(Admission::Refused(reason)),
        };
        let r = match self.strict(&req.session_id, c) {
            Ok(r) => r,
            Err(Error::Corrupt(_)) => return Ok(Admission::Refused(HistoryInvalid)),
            Err(Error::Busy(_)) => return Ok(Admission::Refused(InstanceChanged)),
            Err(e) => return Err(e),
        };
        let effects_verified =
            history_tracked(&r) && r.recovery.effects.iter().all(|e| e.evidence.is_some());
        Ok(if r.instance != Some(req.instance) {
            Admission::Refused(InstanceChanged)
        } else if r.version != req.version {
            Admission::Refused(VersionConflict)
        } else if req.attempt.is_some() && !effects_verified {
            Admission::Refused(EffectsUnverified)
        } else {
            Admission::Accepted {
                snapshot: Box::new(r),
                initial_input_committed,
                initial_input_sha256,
                reserved,
                effects_verified,
            }
        })
    }

    pub(super) fn prepare_ordinary(
        &self,
        id: &str,
        version: u64,
        delta: &mut SessionAppend,
        salvage: bool,
        c: &CancelToken,
    ) -> Result<()> {
        if delta.set_recovery.is_none()
            && delta.set_compaction.is_none()
            && !has_tools(&delta.messages)
        {
            return Ok(());
        }
        // Keep the common append path O(delta). Only trust a positive proof
        // cached for this file generation, never a caller's recovery flags.
        let path = self.path(id);
        let unknown = delta.messages.iter().any(|m| {
            matches!(m, Message::ToolResult(t)
                if t.error_kind == Some(elfin_ir::ToolErrorKind::OutcomeUnknown))
        });
        let clean_cache = || {
            let meta = std::fs::metadata(&path).ok()?;
            let fp = super::codec::FileFingerprint::from_meta(&meta);
            self.cache.get_matching(id, &fp)
        };
        if !unknown
            && clean_cache().is_some_and(|m| {
                m.version == version
                    && m.tracked_without_effects
                    && super::codec::matches_instance(&path, id, m.instance)
            })
        {
            if let Some(r) = &mut delta.set_recovery {
                r.effects.clear();
                r.effects_tracked = Some(true);
            }
            return Ok(());
        }
        let parsed = read_journal_locked(
            &path,
            id,
            self.max,
            salvage,
            JournalReadMode::FullHistory,
            c,
        )?;
        let mut prior = parsed.map(|(p, _)| p.record).unwrap_or_default();
        if prior.version != version {
            return Err(goal::conflict());
        }
        if has_tools(&delta.messages) && prior.instance.is_none() && version == 0 {
            prior.instance = Some(
                *delta
                    .instance
                    .get_or_insert_with(SessionRecord::new_instance),
            );
        }
        let origin =
            ExecutionOrigin::JournalVersion(version.checked_add(1).ok_or_else(goal::conflict)?);
        record_effects(prior, delta, origin, &[])
    }

    pub(super) fn prepare(&self, req: &mut ControlledAppend, c: &CancelToken) -> Result<()> {
        let owner = &req.owner;
        let target = ControlledRead {
            goal_id: Some(owner.goal_id.clone()),
            session_id: owner.session_id.clone(),
            instance: owner.instance,
            version: req.expected_version,
            attempt: Some(owner.attempt),
        };
        self.owner(&target, false)?.map_err(|_| goal::conflict())?;
        let r = self.snapshot(&target, c)?;
        if req.delta.instance.is_some_and(|i| i != owner.instance) {
            return Err(goal::conflict());
        }
        req.delta.instance = Some(owner.instance);
        record_effects(
            r,
            &mut req.delta,
            ExecutionOrigin::Attempt(owner.attempt),
            &req.unknown_calls,
        )
    }

    /// Idempotent evidence replay is checked before version comparison, never before identity.
    pub(super) fn confirm(
        &self,
        req: &ConfirmEffect,
        c: &CancelToken,
    ) -> Result<Option<SessionAppend>> {
        let t = &req.target;
        let mut r = self.strict(&t.session_id, c)?;
        let g = goal::read(self.dir, &t.session_id)?;
        if t.goal_id.as_ref()
            != g.as_ref()
                .and_then(|g| g.state.pending().map(|_| &g.key.goal_id))
            || r.instance != Some(t.instance)
            || g.as_ref().is_some_and(|g| {
                g.key.instance != t.instance || matches!(g.state, StoredState::Abandoned { .. })
            })
            || g.as_ref()
                .and_then(|g| g.state.pending())
                .map(|p| p.attempt)
                != t.attempt
            || req.evidence.trim().is_empty()
            || req.evidence.len() > 4096
        {
            return Err(goal::conflict());
        }
        let effect = r
            .recovery
            .effects
            .iter_mut()
            .find(|e| e.id == req.id)
            .ok_or_else(goal::conflict)?;
        if let Some(saved) = &effect.evidence {
            return if saved == &req.evidence {
                Ok(None)
            } else {
                Err(goal::conflict())
            };
        }
        if r.version != t.version {
            return Err(goal::conflict());
        }
        effect.evidence = Some(req.evidence.clone());
        Ok(Some(SessionAppend {
            instance: r.instance,
            set_recovery: Some(r.recovery),
            ..Default::default()
        }))
    }
}

// This is deliberately separate from ordinary repair, which can remove empty files.
impl ControlStore<'_> {
    fn inspect_tail(&self, id: &str, c: &CancelToken) -> Result<TailProof> {
        let g = goal::read(self.dir, id)?.ok_or_else(goal::conflict)?;
        let pending = g.state.pending().ok_or_else(goal::conflict)?;
        let owner = Owner {
            goal_id: g.key.goal_id.clone(),
            session_id: id.to_owned(),
            attempt: pending.attempt,
            instance: g.key.instance,
        };
        let path = self.path(id);
        let (parsed, fp) =
            read_journal_locked(&path, id, self.max, true, JournalReadMode::FullHistory, c)?
                .ok_or_else(goal::conflict)?;
        if !parsed.had_salvaged_tail
            || parsed.record.instance != Some(owner.instance)
            || parsed.record.version < pending.version
        {
            return Err(goal::conflict());
        }
        use std::io::{Read, Seek, SeekFrom};
        let prefix = parsed.valid_prefix_bytes as u64;
        let version = parsed.record.version;
        drop(parsed);
        if prefix >= fp.len {
            return Err(goal::conflict());
        }
        let mut f = std::fs::File::open(&path).map_err(io)?;
        f.seek(SeekFrom::Start(prefix)).map_err(io)?;
        let mut line = Vec::new();
        f.take(fp.len - prefix).read_to_end(&mut line).map_err(io)?;
        let tail = line.as_slice();
        // Salvage also accepts invalid rows. Distinguish incomplete JSON from
        // a complete append missing only its delimiter before offering repair.
        let json = match std::str::from_utf8(tail) {
            Ok(_) => tail,
            Err(e) if e.error_len().is_none() => &tail[..e.valid_up_to()],
            Err(_) => return Err(goal::conflict()),
        };
        if tail.contains(&b'\n') || !json.trim_ascii_start().starts_with(b"{") {
            return Err(Error::Corrupt("not a torn final JSON object".into()));
        }
        let (append_newline, prefix, version) =
            match serde_json::from_slice::<serde_json::Value>(json) {
                Err(e) if e.is_eof() => (false, prefix, version),
                Ok(_) if json.len() == tail.len() && fp.len < self.max as u64 => {
                    let complete = super::reader::check_newline(&path, id, self.max, c)?;
                    if complete.instance != Some(owner.instance)
                        || version.checked_add(1) != Some(complete.version)
                    {
                        return Err(goal::conflict());
                    }
                    (true, fp.len, complete.version)
                }
                _ => return Err(Error::Corrupt("invalid final journal entry".into())),
            };
        Ok(TailProof {
            append_newline,
            owner,
            key: g.key,
            version,
            prefix_bytes: prefix,
            discarded_bytes: fp.len - prefix,
            digest: super::codec::file_digest(&path, fp.len, c)?,
        })
    }

    /// Discover the reservation from the sidecar even when strict Journal
    /// reads are impossible and no live Driver remembers the attempt.
    pub fn diagnose_tail(&self, id: &str, c: &CancelToken) -> Result<TailProof> {
        let _guard = self.lock(id, c)?;
        self.inspect_tail(id, c)
    }

    /// Host must first exclude all writers and obtain confirmation of this exact proof.
    pub fn repair_tail(&self, proof: &TailProof, c: &CancelToken) -> Result<u64> {
        use std::io::ErrorKind;
        let id = &proof.owner.session_id;
        let _guard = self.lock(id, c)?;
        let observed = self.inspect_tail(id, c)?;
        if observed != *proof {
            return Err(goal::conflict());
        }
        let digest = proof
            .digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let backup = self.dir.join(format!("torn-{digest}.bak"));
        let path = self.path(id);
        let len = proof.prefix_bytes + proof.discarded_bytes;
        match elfin_fs::open_private_create_new(&backup) {
            Ok(mut file) => {
                use std::io::Read;
                let mut src = std::fs::File::open(&path).map_err(io)?.take(len);
                std::io::copy(&mut src, &mut file).map_err(io)?;
                file.sync_all().map_err(io)?;
                elfin_fs::sync_parent_dir(&backup).map_err(io)?;
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(io(e)),
        }
        if !std::fs::symlink_metadata(&backup).is_ok_and(|m| m.is_file() && m.len() == len)
            || super::codec::file_digest(&backup, len, c)? != proof.digest
        {
            return Err(Error::Corrupt("cannot verify tail backup".into()));
        }
        if super::codec::file_digest(&path, len, c)? != proof.digest {
            return Err(goal::conflict());
        }
        if c.is_cancelled() {
            return Err(Error::Cancelled("repair cancelled".into()));
        }
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .map_err(|e| Error::Io(e.to_string()))?;
        self.cache.drop_entry(id);
        if proof.append_newline {
            use std::io::{Seek, SeekFrom, Write};
            file.seek(SeekFrom::End(0)).map_err(io)?;
            file.write_all(b"\n").map_err(io)?;
        } else {
            file.set_len(proof.prefix_bytes).map_err(io)?;
        }
        file.sync_all().map_err(|e| Error::Io(e.to_string()))?;
        let r = self.strict(id, c)?;
        if r.instance != Some(proof.owner.instance) || r.version != proof.version {
            return Err(goal::conflict());
        }
        Ok(r.version)
    }
}

fn io(e: std::io::Error) -> Error {
    Error::Io(e.to_string())
}

fn has_tools(messages: &[Message]) -> bool {
    messages.iter().any(|m| matches!(m, Message::ToolResult(_)))
}

pub(super) fn history_tracked(r: &SessionRecord) -> bool {
    r.recovery.effects_tracked.unwrap_or_else(|| {
        // A legacy snapshot may already have dropped every tool result.
        !r.messages
            .first()
            .is_some_and(Message::is_compacted_tombstone)
            && !has_tools(&r.messages)
    })
}

// Only the storage owner merges evidence. Ordinary recovery flags may be stale
// and cannot confirm, erase or invent a previous tool outcome.
fn record_effects(
    mut prior: SessionRecord,
    delta: &mut SessionAppend,
    origin: ExecutionOrigin,
    declared: &[String],
) -> Result<()> {
    let has_results = has_tools(&delta.messages);
    let tracked = history_tracked(&prior);
    let mut calls = std::collections::BTreeSet::new();
    for call in declared {
        if !calls.insert(call.as_str()) {
            return Err(goal::conflict());
        }
    }
    for message in &delta.messages {
        if let Message::ToolResult(t) = message {
            if t.error_kind == Some(elfin_ir::ToolErrorKind::OutcomeUnknown) {
                calls.insert(&t.tool_call_id);
            }
        }
    }
    for call in calls {
        let id = EffectId {
            source_instance: prior.instance.ok_or_else(goal::conflict)?,
            origin: origin.clone(),
            tool_call_id: call.into(),
        };
        if call.trim().is_empty()
            || call.len() > 1024
            || prior.recovery.effects.iter().any(|e| e.id == id)
            || delta
                .messages
                .iter()
                .filter(|m| matches!(m,Message::ToolResult(t) if t.tool_call_id==call))
                .count()
                != 1
        {
            return Err(Error::BadRequest(
                "invalid or duplicate effect identity".into(),
            ));
        }
        prior.recovery.effects.push(Effect { id, evidence: None });
    }
    if has_results || !tracked || delta.set_recovery.is_some() {
        let mut recovery = delta
            .set_recovery
            .take()
            .unwrap_or_else(|| prior.recovery.clone());
        recovery.effects = prior.recovery.effects;
        recovery.effects_tracked = if has_results || !tracked {
            Some(tracked)
        } else {
            prior.recovery.effects_tracked
        };
        delta.set_recovery = Some(recovery);
    }
    Ok(())
}

// Before removing the only evidence of a dispatch, check the original batch.
// A rejected prefix remains usable for ordinary chat, never for controlled Begin.
pub(super) fn unresolved_calls(messages: &[Message]) -> bool {
    messages.iter().any(|m|matches!(m,Message::Assistant(a) if a.content.iter().any(|b| matches!(b,elfin_ir::ContentBlock::ToolCall{incomplete:false,..}))))
        && elfin_ir::validate_safe_session_prefix(messages).is_err()
}
