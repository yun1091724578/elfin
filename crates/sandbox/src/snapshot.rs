//! Immutable host baseline and captured content for single and grouped reviews.
use super::files::{
    create, create_private, digest, read, read_sandbox_file, reject, required, resolve, save,
};
use corin_sandbox::WorkspaceLease;
use elfin_fs::create_private_dir_all;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
};

pub(super) const MAX_SNAPSHOT: usize = 64 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
pub(super) struct Baseline {
    #[serde(default)]
    pub revision: u64,
    pub project: PathBuf,
    pub files: BTreeMap<String, Option<String>>,
}
pub(super) fn state(home: &WorkspaceLease) -> PathBuf {
    home.root().join("review-v1")
}

pub(super) fn blob(store: &Path, key: &str) -> io::Result<PathBuf> {
    if key.len() != 64 || !key.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(reject("invalid snapshot key"));
    }
    Ok(store.join(key))
}

impl Baseline {
    pub(super) fn load(store: &Path) -> io::Result<Self> {
        let base: Self = serde_json::from_slice(&required(&store.join("snapshot.json"))?)?;
        if base.project.canonicalize()? != base.project {
            return Err(reject("project directory changed"));
        }
        Ok(base)
    }
}

pub(super) struct Import {
    baseline: Baseline,
    payloads: BTreeMap<String, Vec<u8>>,
    used: usize,
}

pub(super) fn prepare(root: &Path, project: &Path, names: Vec<String>) -> io::Result<Import> {
    let root = std::path::absolute(root)?;
    let parent = root
        .parent()
        .ok_or_else(|| reject("missing sandbox parent"))?
        .canonicalize()?;
    let root = parent.join(
        root.file_name()
            .ok_or_else(|| reject("missing sandbox name"))?,
    );
    let project = project.canonicalize()?;
    if !project.is_dir() || project.starts_with(&root) || root.starts_with(&project) {
        return Err(reject("project and sandbox must be separate directories"));
    }
    if names.is_empty() || names.len() > 256 {
        return Err(reject("select 1 to 256 files"));
    }
    let mut files = BTreeMap::new();
    let mut payloads = BTreeMap::new();
    let mut used = 0;
    let mut seen = std::collections::BTreeSet::new();
    for name in names {
        let source = resolve(&project, &name, false)?;
        if !seen.insert(name.to_lowercase()) {
            return Err(reject("duplicate project path"));
        }
        let bytes = read(&source)?;
        let hash = if let Some(bytes) = bytes {
            used += bytes.len();
            if used > MAX_SNAPSHOT {
                return Err(reject("snapshot exceeds 64 MiB"));
            }
            let hash = digest(&bytes)?;
            payloads.insert(hash.clone(), bytes);
            Some(hash)
        } else {
            None
        };
        files.insert(name, hash);
    }
    for name in files.keys() {
        if name
            .match_indices('/')
            .any(|(i, _)| seen.contains(&name[..i].to_lowercase()))
        {
            return Err(reject("file also selected as parent"));
        }
    }
    let baseline = Baseline {
        project,
        files,
        revision: 0,
    };
    Ok(Import {
        baseline,
        payloads,
        used,
    })
}

pub(super) fn import(
    home: &WorkspaceLease,
    project: &Path,
    names: Vec<String>,
) -> io::Result<Value> {
    install(home, prepare(home.root(), project, names)?)
}

pub(super) fn install(home: &WorkspaceLease, prepared: Import) -> io::Result<Value> {
    let Import {
        baseline,
        payloads,
        used,
    } = prepared;
    let store = state(home);
    if fs::read_dir(home.workspace())?.next().is_some() || store.try_exists()? {
        return Err(reject(
            "import requires an empty workspace and no prior snapshot",
        ));
    }
    create_private_dir_all(&store)?;
    for (hash, bytes) in &payloads {
        create_private(&store.join(hash), bytes)?;
    }
    for (name, hash) in &baseline.files {
        let target = resolve(home.workspace(), name, true)?;
        if let Some(key) = hash {
            create(&target, &payloads[key])?;
        }
    }
    save(
        &store.join("snapshot.json"),
        &serde_json::to_vec(&baseline)?,
    )?;
    Ok(json!({"baseline":baseline.files,"bytes":used}))
}

pub(super) struct SnapshotFile {
    pub name: String,
    pub target: PathBuf,
    pub before: Option<Vec<u8>>,
    pub receipt: PathBuf,
}
pub(super) struct Change {
    pub file: SnapshotFile,
    pub after: Option<Vec<u8>>,
    pub token: String,
}
pub(super) fn hash(bytes: &Option<Vec<u8>>) -> io::Result<Option<String>> {
    bytes.as_deref().map(digest).transpose()
}

impl SnapshotFile {
    pub(super) fn load(store: &Path, base: &Baseline, name: &str) -> io::Result<Self> {
        let original = base
            .files
            .get(name)
            .ok_or_else(|| reject("file not in snapshot"))?;
        let before = match original {
            Some(key) => Some(required(&blob(store, key)?)?),
            None => None,
        };
        if &hash(&before)? != original {
            return Err(reject("baseline integrity failure"));
        }
        let target = resolve(&base.project, name, false)?;
        let receipt = store.join(format!("approved-{}", digest(name.as_bytes())?));
        Ok(Self {
            name: name.into(),
            target,
            before,
            receipt,
        })
    }
    pub(super) fn review(self, home: &WorkspaceLease) -> io::Result<Change> {
        let after = read_sandbox_file(home.workspace(), &self.name)?;
        let token = digest(&serde_json::to_vec(&(
            &self.receipt,
            &self.target,
            hash(&self.before)?,
            hash(&after)?,
        ))?)?;
        Ok(Change {
            file: self,
            after,
            token,
        })
    }
}
impl Change {
    pub(super) fn validate_target(&self) -> io::Result<()> {
        if read(&self.file.target)? != self.file.before {
            return Err(io::Error::other(format!(
                "project changed since import: {}",
                self.file.name
            )));
        }
        if self.file.before.is_some() && self.file.target.metadata()?.permissions().readonly() {
            return Err(reject("read-only project file"));
        }
        Ok(())
    }
    pub(super) fn preview(&self, detail: bool) -> io::Result<Value> {
        let host = read(&self.file.target)?;
        let mut out = json!({"path":self.file.name,"before":hash(&self.file.before)?,"after":hash(&self.after)?,
            "project_matches_baseline":host==self.file.before,"token":self.token});
        if detail {
            out["change"] = hunk(
                self.file.before.as_deref().unwrap_or_default(),
                self.after.as_deref().unwrap_or_default(),
            );
        }
        Ok(out)
    }
}
/// A single replacement hunk retains exact line endings. JSON escapes terminal controls.
fn hunk(old: &[u8], new: &[u8]) -> Value {
    let (Ok(a), Ok(b)) = (std::str::from_utf8(old), std::str::from_utf8(new)) else {
        return json!({"binary":true,"old_bytes":old.len(),"new_bytes":new.len()});
    };
    let (mut left, mut right) = (a.split_inclusive('\n'), b.split_inclusive('\n'));
    let (mut line, mut start) = (1, 0);
    while let (Some(x), Some(y)) = (left.next(), right.next()) {
        if x != y {
            break;
        }
        start += x.len();
        line += 1;
    }
    let mut tail = 0;
    for (x, y) in a[start..]
        .split_inclusive('\n')
        .rev()
        .zip(b[start..].split_inclusive('\n').rev())
    {
        if x != y {
            break;
        }
        tail += x.len();
    }
    json!({"line":line,"removed":&a[start..a.len()-tail],"added":&b[start..b.len()-tail]})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preflight_rejects_overlap_without_creating_a_directory() {
        let dir = std::env::temp_dir();
        let root = dir.join(format!("preflight-{}", std::process::id()));
        assert!(prepare(&root, &dir, vec!["a".into()]).is_err());
        assert!(!root.exists());
    }
    #[test]
    fn replacement_keeps_line_endings_and_empty_files() {
        assert_eq!(
            hunk(b"1\r\n2\r\n3", b"1\r\n3"),
            json!({"line":2,"removed":"2\r\n","added":""})
        );
        assert_eq!(
            hunk(b"", b"abc"),
            json!({"line":1,"removed":"","added":"abc"})
        );
        assert_eq!(
            hunk(b"foo", b"foo\n"),
            json!({"line":1,"removed":"foo","added":"foo\n"})
        );
        assert_eq!(hunk(b"", b"\xff")["binary"], true);
    }
}
