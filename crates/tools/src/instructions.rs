//! Directory-scoped project guidance. Instance-local, bounded and independent of permissions.
//! Only canonical paths inside the primary workspace contribute project context.
use crate::sandbox::WorkspaceSandbox;
use corin::core::sync::Mutex;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};

type Key = (String, String, PathBuf);
#[derive(Default)]
pub(crate) struct InstructionLedger(Mutex<BTreeMap<Key, u64>>);

/// Read one local policy file from a canonical directory, in precedence order.
/// Call from a blocking worker after the caller has authorized the directory.
pub fn project_guidance(dir: &Path, max_bytes: usize) -> Option<(&'static str, String)> {
    for name in ["AGENTS.override.md", "AGENTS.md", "CLAUDE.md"] {
        let path = dir.join(name);
        if !path.symlink_metadata().is_ok_and(|m| m.is_file())
            || !path.canonicalize().is_ok_and(|p| p.parent() == Some(dir))
        {
            continue;
        }
        let mut bytes = Vec::new();
        std::fs::File::open(&path)
            .ok()?
            .take((max_bytes as u64).saturating_add(1))
            .read_to_end(&mut bytes)
            .ok()?;
        let partial = bytes.len() > max_bytes;
        bytes.truncate(max_bytes);
        let mut body = String::from_utf8_lossy(&bytes).trim().to_owned();
        if partial {
            let next_line = bytes.iter().filter(|b| **b == b'\n').count() + 1;
            body.push_str(&format!("\n[truncated at {max_bytes} bytes; resume read_file at line {next_line} on this instruction path]"));
        }
        if !body.is_empty() {
            return Some((name, body));
        }
    }
    None
}

fn source(dir: &Path, sandbox: &WorkspaceSandbox) -> Option<String> {
    let (name, body) = project_guidance(dir, 8192)?;
    Some(format!(
        "[project guidance: {}]\n{body}\n",
        sandbox.display_rel(&dir.join(name))
    ))
}

impl InstructionLedger {
    /// Do not hold the mutex across filesystem operations. A first write gets a
    /// non-executed result so the caller can reconsider the whole edit or patch.
    pub(crate) fn observe(
        &self,
        sandbox: &WorkspaceSandbox,
        session: &str,
        run: &str,
        paths: &[String],
    ) -> String {
        let mut directories = BTreeSet::new();
        for raw in paths {
            let Ok(target) = sandbox.resolve_for_write(raw) else {
                continue;
            };
            for dir in target
                .ancestors()
                .skip(1)
                .take_while(|p| *p != sandbox.root())
            {
                if dir.starts_with(sandbox.root()) {
                    directories.insert(dir.to_owned());
                }
            }
        }
        let mut out = String::new();
        for dir in directories {
            let key = (session.to_owned(), run.to_owned(), dir.clone());
            let current = source(&dir, sandbox);
            let mut seen = self.0.lock();
            if let Some(text) = current {
                let fingerprint = crate::fs_tools::fnv1a64(text.as_bytes());
                if seen.get(&key) == Some(&fingerprint) {
                    continue;
                }
                if out.len() + text.len() > 24000 {
                    out.push_str("[more project guidance remains; inspect the affected directories before editing]\n");
                    break;
                }
                if seen.len() >= 2048 {
                    seen.pop_first();
                }
                seen.insert(key, fingerprint);
                out.push_str(&text);
            } else if seen.remove(&key).is_some() {
                out.push_str(&format!(
                    "[previous project guidance no longer available for {}]\n",
                    sandbox.display_rel(&dir)
                ));
            }
        }
        out
    }
}
