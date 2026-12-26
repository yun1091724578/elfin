//! Cooperative cross-process exclusion for canonical write roots. Locks live
//! outside the workspace and follow sandbox snapshots retained by in-flight I/O.
use crate::{ToolsError, ToolsResult};
use std::{
    fs::{self, File},
    io,
    path::{Path, PathBuf},
};

#[derive(Debug)]
pub struct WorkspaceLease {
    _locks: Vec<File>,
    marker: PathBuf,
    registry: PathBuf,
}
fn key(path: &Path) -> u64 {
    // Stable across independently built workers. Collisions only deny access.
    let path = elfin_fs::strip_verbatim_prefix(path);
    let key = path.to_string_lossy();
    #[cfg(windows)]
    let key = key.to_lowercase();
    key.bytes().fold(14695981039346656037u64, |a, b| {
        (a ^ u64::from(b)).wrapping_mul(1099511628211)
    })
}
fn file(path: PathBuf) -> io::Result<File> {
    File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
}
impl WorkspaceLease {
    // Index retained roots so an ancestor grant cannot bypass a pin after
    // the host exits. Admission and publication use the same short file lock.
    pub fn pin_owner(&self, owner: &[u8]) -> io::Result<()> {
        let gate = file(self.registry.join("admission"))?;
        gate.lock()?;
        let root = self
            .marker
            .parent()
            .ok_or_else(|| io::Error::other("missing root"))?;
        let path = root
            .to_str()
            .ok_or_else(|| io::Error::other("unsupported root"))?;
        let index = self.registry.join("retained").join(key(root).to_string());
        if index.try_exists()? {
            if fs::read_to_string(&index)? != path {
                return Err(io::Error::other("ambiguous owner"));
            }
        } else {
            elfin_fs::create_exclusive_file_atomic(&index, path.as_bytes(), true)?;
        }
        let pin = root.join(".elfin-drive.owner");
        if !pin.try_exists()? {
            elfin_fs::create_exclusive_file_atomic(&pin, owner, true)?;
        } else if fs::read(pin)? != owner {
            return Err(io::Error::other("different owner"));
        }
        Ok(())
    }
    /// Persist uncertainty before launching work. Only the observing owner
    /// clears the marker after confirming exit; Drop cannot clear it.
    pub fn begin_work(&self) -> io::Result<()> {
        File::create_new(&self.marker)?.sync_all()
    }
    pub fn confirm_exit(&self) -> io::Result<()> {
        fs::remove_file(&self.marker)
    }
    /// Acquire before creating the first directory, so even provisioning
    /// cannot modify an ordinary writer's tree.
    pub fn create_private(path: &Path) -> io::Result<Self> {
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("missing parent"))?
            .canonicalize()?;
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::other("missing name"))?;
        let root = parent.join(name);
        let lease = Self::claim(std::slice::from_ref(&root), true, false)?;
        fs::create_dir(&root)?;
        if path.canonicalize()? != root {
            return Err(io::Error::other("workspace changed during provisioning"));
        }
        Ok(lease)
    }
    pub fn exclusive(path: &Path) -> io::Result<Self> {
        Self::claim(&[path.canonicalize()?], true, false)
    }
    pub(crate) fn ordinary(root: &Path, extra: &[PathBuf], full: bool) -> ToolsResult<Self> {
        let mut paths = vec![root.to_path_buf()];
        paths.extend_from_slice(extra);
        Self::claim(&paths, false, full)
            .map_err(|e| ToolsError::Config(format!("workspace admission failed: {e}")))
    }
    fn claim(roots: &[PathBuf], exclusive: bool, full: bool) -> io::Result<Self> {
        let dir = elfin_fs::user_home_dir()
            .ok_or_else(|| io::Error::other("no home for workspace locks"))?
            .join(".elfin/workspace-locks-v1");
        fs::create_dir_all(&dir)?;
        // Serialize the short check-and-register interval only, never an RPC or execution.
        let gate = file(dir.join("admission"))?;
        gate.lock()?;
        let retained = dir.join("retained");
        fs::create_dir_all(&retained)?;
        for entry in fs::read_dir(retained)? {
            let index = entry?.path();
            let path = PathBuf::from(fs::read_to_string(&index)?);
            if !path.is_absolute() {
                return Err(io::Error::other("invalid workspace index"));
            }
            if !path.join(".elfin-drive.owner").try_exists()?
                && !path.join(".elfin-drive.unconfirmed").try_exists()?
            {
                fs::remove_file(index)?;
            } else if full
                || roots.iter().any(|r| {
                    (!exclusive || key(r) != key(&path))
                        && (r.ancestors().any(|a| key(a) == key(&path))
                            || path.ancestors().any(|a| key(a) == key(r)))
                })
            {
                return Err(io::Error::other("workspace retained by driver"));
            }
        }
        let marker = roots[0].join(".elfin-drive.unconfirmed");
        let mut locks = Vec::new();
        let mut take = |name: String, hold: bool, shared: bool| -> io::Result<()> {
            let f = file(dir.join(name))?;
            if shared {
                f.try_lock_shared()?;
            } else {
                f.try_lock()?;
            }
            if hold {
                locks.push(f);
            }
            Ok(())
        };
        if full {
            take("isolated".into(), false, false)?;
            take("unrestricted".into(), true, true)?;
        }
        if exclusive {
            take("unrestricted".into(), false, false)?;
            take("isolated".into(), true, true)?;
        }
        for root in roots {
            let id = key(root);
            for p in root.ancestors() {
                if (!exclusive && p.join(".elfin-drive.owner").try_exists()?)
                    || p.join(".elfin-drive.unconfirmed").try_exists()?
                {
                    return Err(io::Error::other("workspace awaiting exit confirmation"));
                }
            }
            if exclusive {
                // A writer rooted here or below holds a shared subtree lock.
                take(format!("tree-{id}"), true, false)?;
                for parent in root.ancestors().skip(1) {
                    let p = key(parent);
                    take(format!("root-{p}"), false, false)?;
                    take(format!("tree-{p}"), true, true)?;
                    take(format!("below-{p}"), true, true)?;
                }
            } else {
                take(format!("below-{id}"), false, false)?;
                take(format!("root-{id}"), true, true)?;
                for parent in root.ancestors() {
                    take(format!("tree-{}", key(parent)), true, true)?;
                }
            }
        }
        Ok(Self {
            _locks: locks,
            marker,
            registry: dir,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn drop_never_proves_tree_exit() {
        let root = std::env::temp_dir().join(format!(
            "elfin-lease-{}",
            elfin_ir::SessionRecord::new_instance()
        ));
        fs::create_dir(&root).unwrap();
        let lease = WorkspaceLease::exclusive(&root).unwrap();
        let marker = lease.marker.clone();
        lease.begin_work().unwrap();
        drop(lease);
        assert!(WorkspaceLease::exclusive(&root).is_err());
        assert!(WorkspaceLease::ordinary(&root.canonicalize().unwrap(), &[], false).is_err());
        // Our synthetic marker has no worker. Remove only this test's own evidence.
        fs::remove_file(marker).unwrap();
        fs::remove_dir(root).unwrap();
    }
}
