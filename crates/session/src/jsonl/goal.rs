//! Goal sidecar operations. Every function here runs under the Journal's OS lock.
//! No callbacks, RPC or second lock. The digest detects torn/corrupt data, not authorization.
use super::codec::{encode_session_stem, map_io_err, sha256};
use crate::error::{SessionStoreError as Error, SessionStoreResult as Result};
use corin::core::CancelToken;
use elfin_ir::goal::{Change, GoalCas, GoalRecord, StopIntent, StoredState as State};
use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

const LIMIT: usize = 256 * 1024;
fn path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{}.goal", encode_session_stem(id)))
}
fn corrupt() -> Error {
    Error::Corrupt("invalid session goal record".into())
}
pub(super) fn conflict() -> Error {
    Error::Busy("goal identity, reservation or version conflict".into())
}

fn shape(g: &GoalRecord) -> bool {
    let key = &g.key;
    key.goal_id
        .parse::<u128>()
        .is_ok_and(|n| n != 0 && n.to_string() == key.goal_id)
        && key.revision != 0
        && g.definition.is_object()
        && g.consumed.is_object()
        && g.state.pending().is_none_or(|p| {
            p.attempt >= 2
                && p.attempt <= key.revision
                && p.version == g.expected_version
                && g.rounds.checked_add(1) == Some(p.round)
                && p.reserved.active_ms.is_some_and(|ms| ms > 0)
                && p.reserved.turns != Some(0)
                && p.reserved.tools != Some(0)
                && p.reserved.cost_microusd != Some(0)
        })
}
pub(super) fn read(dir: &Path, id: &str) -> Result<Option<GoalRecord>> {
    let file = path(dir, id);
    match fs::symlink_metadata(&file) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(map_io_err("stat goal", &file, e)),
        Ok(m) if !m.is_file() || m.len() > LIMIT as u64 => return Err(corrupt()),
        _ => {}
    }
    use std::io::Read;
    let mut bytes = Vec::new();
    fs::File::open(&file)
        .and_then(|f| f.take(LIMIT as u64 + 1).read_to_end(&mut bytes))
        .map_err(|e| map_io_err("read goal", &file, e))?;
    if bytes.len() > LIMIT {
        return Err(corrupt());
    }
    let (checksum, body) = bytes.split_at_checked(32).ok_or_else(corrupt)?;
    if checksum != sha256(body) {
        return Err(corrupt());
    }
    let g: GoalRecord = serde_json::from_slice(body).map_err(|_| corrupt())?;
    if g.key.session_id != id || !shape(&g) {
        return Err(corrupt());
    }
    Ok(Some(g))
}

pub(super) fn ordinary(dir: &Path, id: &str) -> Result<()> {
    if read(dir, id)?.is_some_and(|g| g.state.protected()) {
        return Err(conflict());
    }
    Ok(())
}

pub(super) fn remove(dir: &Path, id: &str) -> Result<()> {
    let file = path(dir, id);
    match fs::remove_file(&file) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(map_io_err("remove goal", &file, e)),
    }
}

fn fresh(g: &GoalRecord) -> bool {
    g.state == State::Ready
        && g.rounds == 0
        && !g.initial_input_committed
        && g.cost_complete
        && g.last.is_none()
        && g.failure.is_none()
        && g.no_progress == 0
        && ["turns", "tools", "active_ms", "cost_microusd"]
            .iter()
            .all(|k| g.consumed[*k] == 0)
}

fn transition(old: &GoalRecord, n: &GoalRecord, change: Change, version: Option<u64>) -> bool {
    use State::*;
    let current = version == Some(n.expected_version);
    let floor = old.last.as_ref().map_or(old.expected_version, |s| {
        old.expected_version.max(s.version)
    });
    if matches!(change, Change::Start | Change::Replace | Change::Begin)
        && n.expected_version < floor
    {
        return false;
    }
    if old.key.revision.checked_add(1) != Some(n.key.revision)
        || old.key.instance != n.key.instance
        || old.key.session_id != n.key.session_id
    {
        return false;
    }
    if matches!(change, Change::Replace) {
        return matches!(old.state, Completed | Cancelled)
            && old.key.goal_id != n.key.goal_id
            && current
            && fresh(n);
    }
    if old.key.goal_id != n.key.goal_id
        || old.definition != n.definition
        || (old.initial_input_committed && !n.initial_input_committed)
    {
        return false;
    }
    let mut base = old.clone();
    base.key.revision = n.key.revision;
    base.state = n.state.clone();
    let same = base == *n;
    let owned = |id| old.state.pending().is_some_and(|p| p.attempt == id);
    let settled = |id| {
        owned(id)
            && n.state.pending().is_none()
            && n.last.as_ref().is_some_and(|s| {
                s.attempt == id
                    && s.settled_revision == n.key.revision
                    && Some(s.version) == version
                    && valid_receipt(old, n, s, change)
            })
    };
    let cancelled = old.state.stop() == Some(StopIntent::Cancel);
    match change {
        Change::Create | Change::Replace => false,
        Change::Start => {
            base.expected_version = n.expected_version;
            current
                && base == *n
                && matches!(old.state, Ready | Paused | Conflict)
                && n.state == Ready
        }
        Change::Begin => {
            current
                && same
                && old.state == Ready
                && matches!(&n.state, InFlight { pending, stop: None }
                    if pending.attempt == n.key.revision && pending.known.is_none())
        }
        Change::Stop(action) => {
            same && match (&old.state, &n.state, action) {
                (Ready, Paused, StopIntent::Pause)
                | (Ready | Paused | Conflict, Cancelled, StopIntent::Cancel) => true,
                (
                    InFlight { pending: a, stop },
                    InFlight {
                        pending: b,
                        stop: Some(s),
                    },
                    _,
                )
                | (
                    Blocked { pending: a, stop },
                    Blocked {
                        pending: b,
                        stop: Some(s),
                    },
                    _,
                ) => {
                    a == b
                        && *s == action
                        && stop.is_none_or(|prior| {
                            prior == StopIntent::Pause && action == StopIntent::Cancel
                        })
                }
                _ => false,
            }
        }
        Change::Block { attempt } => {
            let (Some(prior), Blocked { pending, stop }) = (old.state.pending(), &n.state) else {
                return false;
            };
            same && owned(attempt)
                && old.state.stop() == *stop
                && prior.attempt == pending.attempt
                && prior.round == pending.round
                && prior.version == pending.version
                && prior.reserved == pending.reserved
                && prior.known.as_ref().is_none_or(|old| {
                    pending
                        .known
                        .as_ref()
                        .is_some_and(|new| new.covers(old, false))
                })
        }
        Change::Settle { attempt } => {
            current
                && settled(attempt)
                && matches!(old.state, InFlight { .. })
                && n.expected_version >= old.expected_version
                && match old.state.stop() {
                    Some(StopIntent::Cancel) => n.state == Cancelled,
                    Some(StopIntent::Pause) => n.state == Paused,
                    None => matches!(n.state, Ready | Completed | Paused),
                }
        }
        Change::Conflict {
            attempt,
            observed_version,
        } => {
            settled(attempt)
                && matches!(old.state, InFlight { .. })
                && version == Some(observed_version)
                && observed_version > old.expected_version
                && n.expected_version == old.expected_version
                && n.state == if cancelled { Cancelled } else { Conflict }
        }
        Change::Reconcile { attempt } => {
            current
                && settled(attempt)
                && matches!(old.state, Blocked { .. })
                && n.expected_version >= old.expected_version
                && n.state == if cancelled { Cancelled } else { Paused }
        }
        Change::Abandon { attempt } => {
            base.expected_version = n.expected_version;
            current
                && base == *n
                && n.expected_version >= old.expected_version
                && owned(attempt)
                && matches!(old.state, Blocked { .. })
                && matches!(&n.state, Abandoned { pending, reason }
                    if Some(pending) == old.state.pending() && !reason.trim().is_empty() && reason.len() <= 1024)
        }
    }
}

pub(super) fn save(
    dir: &Path,
    old: Option<GoalRecord>,
    req: GoalCas,
    version: Option<u64>,
    cancel: &CancelToken,
) -> Result<GoalRecord> {
    let n = req.next;
    if !shape(&n) || old.as_ref().map(|g| &g.key) != req.expected.as_ref() {
        return Err(conflict());
    }
    let valid = match old {
        None => {
            matches!(req.change, Change::Create)
                && fresh(&n)
                && n.key.revision == 1
                && version == Some(n.expected_version)
        }
        Some(g) => transition(&g, &n, req.change, version),
    };
    if !valid {
        return Err(conflict());
    }
    let body = serde_json::to_vec(&n).map_err(|_| corrupt())?;
    if body.len() + 32 > LIMIT {
        return Err(Error::BadRequest("goal exceeds storage limit".into()));
    }
    let mut bytes = sha256(&body).to_vec();
    bytes.extend_from_slice(&body);
    let file = path(dir, &n.key.session_id);
    elfin_fs::atomic_write_with_cancel(
        &file,
        &bytes,
        elfin_fs::AtomicWriteOptions::durable(),
        || cancel.is_cancelled(),
    )
    .map_err(|e| map_io_err("commit goal", &file, e))?;
    Ok(n)
}

fn valid_receipt(
    old: &GoalRecord,
    n: &GoalRecord,
    s: &elfin_ir::goal::SettlementRecord,
    change: Change,
) -> bool {
    use elfin_ir::goal::{CommitOutcome, InitialInputObservation as Input, StoredReceipt};
    let begin = old.expected_version;
    if s.begin_version != begin
        || s.stop != old.state.stop()
        || s.input_committed != n.initial_input_committed
        || s.rounds_after != n.rounds
        || s.phase
            != match n.state {
                State::Ready => "Ready",
                State::Paused => "Paused",
                State::Completed => "Completed",
                State::Conflict => "Conflict",
                State::Cancelled => "Cancelled",
                _ => return false,
            }
    {
        return false;
    }
    let (executed, facts) = match &s.receipt {
        StoredReceipt::Automatic {
            attempt,
            observed_version,
            commit,
            run,
            facts,
            halt,
            check,
            ..
        } => {
            if matches!(n.state, State::Ready | State::Completed) {
                let completed = n.state == State::Completed;
                if run != "Completed"
                    || !matches!(commit, CommitOutcome::Confirmed { .. })
                    || !s.input_committed
                    || !halt.is_null()
                    || s.stop.is_some()
                    || if completed {
                        check != "Satisfied" || s.reason != "Satisfied"
                    } else {
                        check["Incomplete"]["has_next"] != true || s.reason != "Continue"
                    }
                {
                    return false;
                }
            }
            let executed = match run.as_str() {
                "NotExecuted" => false,
                "Completed" | "BudgetExceeded" | "GuardExhausted" | "NeedsHuman" | "Failed"
                | "Cancelled" | "UnknownBlocker" => true,
                _ => return false,
            };
            let committed = match *commit {
                CommitOutcome::Confirmed { instance, version }
                    if executed && instance == old.key.instance && version > begin =>
                {
                    version
                }
                CommitOutcome::NotRequired if facts.input != Input::Committed => begin,
                _ => return false,
            };
            if *attempt != s.attempt
                || *observed_version != s.version
                || !match change {
                    Change::Settle { .. } => committed == s.version,
                    Change::Conflict { .. } => committed < s.version,
                    _ => false,
                }
            {
                return false;
            }
            (executed, facts)
        }
        StoredReceipt::Manual {
            attempt,
            version,
            executed,
            quiescent,
            history_and_effects_verified,
            facts,
        } => {
            if !matches!(change, Change::Reconcile { .. })
                || *attempt != s.attempt
                || *version != s.version
                || !quiescent
                || !history_and_effects_verified
                || (facts.input == Input::Committed && *version <= begin)
            {
                return false;
            }
            (*executed, facts)
        }
    };
    old.state.pending().is_some_and(|p| {
        p.known.as_ref().is_none_or(|k| facts.covers(k, true))
            && (facts.cost_complete || p.reserved.cost_microusd.is_none())
    }) && facts.input != Input::Unknown
        && (executed || (facts.input == Input::NotSubmitted && facts.cost_complete))
        && n.initial_input_committed
            == (old.initial_input_committed || facts.input == Input::Committed)
        && n.cost_complete == (old.cost_complete && facts.cost_complete)
        && old.rounds.checked_add(u32::from(executed)) == Some(n.rounds)
        && [
            ("turns", u64::from(facts.usage.turns)),
            ("tools", u64::from(facts.usage.tools)),
            ("active_ms", facts.usage.active_ms),
            ("cost_microusd", facts.usage.cost_microusd),
        ]
        .into_iter()
        .all(|(k, delta)| {
            let (Some(before), Some(after)) = (old.consumed[k].as_u64(), n.consumed[k].as_u64())
            else {
                return false;
            };
            (executed || k == "active_ms" || delta == 0) && before.checked_add(delta) == Some(after)
        })
}

// A proposed instance is also the ordinary Engine's first-append lost-reply proof.
// Retain only retired controlled generation numbers (8 bytes each), never goal data.
fn retired(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{}.retired", encode_session_stem(id)))
}
pub(super) fn check_generation(dir: &Path, id: &str, instance: u64) -> Result<()> {
    use std::io::Read;
    let file = retired(dir, id);
    let f = match fs::File::open(&file) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(map_io_err("open retired instances", &file, e)),
    };
    let len = f
        .metadata()
        .map_err(|e| map_io_err("stat retired instances", &file, e))?
        .len();
    if len % 8 != 0 {
        return Err(corrupt());
    }
    let mut reader = std::io::BufReader::new(f);
    for _ in 0..len / 8 {
        let mut buf = [0; 8];
        reader
            .read_exact(&mut buf)
            .map_err(|e| map_io_err("read retired instances", &file, e))?;
        if u64::from_le_bytes(buf) == instance {
            return Err(conflict());
        }
    }
    Ok(())
}

pub(super) fn retire(dir: &Path, id: &str) -> Result<()> {
    use std::io::Write;
    let Some(g) = read(dir, id)? else {
        return Ok(());
    };
    let file = retired(dir, id);
    elfin_fs::open_private_append(&file)
        .and_then(|mut f| {
            f.write_all(&g.key.instance.to_le_bytes())?;
            f.sync_all()?;
            elfin_fs::sync_parent_dir(&file)
        })
        .map_err(|e| map_io_err("retire instance", &file, e))
}
