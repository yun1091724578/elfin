//! Cross-platform Windows verbatim path normalization, canonical ancestor/symlink path
//! containment, and deterministic sidecar lock path helpers.

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

/// Default maximum symlink/junction hops followed by [`canonical_stays_within_root`] and
/// [`is_path_inside_root`].
pub const DEFAULT_MAX_SYMLINK_HOPS: usize = 8;

/// Strip Windows verbatim path prefixes (`\\?\UNC\...` -> `\\...`, `\\?\C:\...` -> `C:\...`)
/// cleanly across platforms without altering non-verbatim paths.
///
/// Works identically on UTF-8 paths across all platforms and preserves non-UTF-8 `OsStr`
/// sequences losslessly on Windows via UTF-16 wide-string prefix matching.
pub fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    if let Some(raw) = path.to_str() {
        return PathBuf::from(strip_verbatim_prefix_str(raw));
    }

    #[cfg(windows)]
    {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};

        let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        const VERBATIM_PREFIX: &[u16] = &[b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
        if let Some(rest) = wide.strip_prefix(VERBATIM_PREFIX) {
            if rest.len() >= 4
                && rest[0].to_ascii_lowercase_u16() == b'u' as u16
                && rest[1].to_ascii_lowercase_u16() == b'n' as u16
                && rest[2].to_ascii_lowercase_u16() == b'c' as u16
                && rest[3] == b'\\' as u16
                && rest.len() > 4
            {
                let mut unc = Vec::with_capacity(2 + rest.len() - 4);
                unc.push(b'\\' as u16);
                unc.push(b'\\' as u16);
                unc.extend_from_slice(&rest[4..]);
                return PathBuf::from(OsString::from_wide(&unc));
            }
            if !rest.is_empty() {
                return PathBuf::from(OsString::from_wide(rest));
            }
        }
    }

    path.to_path_buf()
}

/// String variant of [`strip_verbatim_prefix`].
pub fn strip_verbatim_prefix_str(raw: &str) -> String {
    let Some(rest) = raw.strip_prefix(r"\\?\") else {
        return raw.to_string();
    };
    if rest.len() > 4 && rest.as_bytes()[..4].eq_ignore_ascii_case(br"UNC\") {
        format!(r"\\{}", &rest[4..])
    } else if !rest.is_empty() {
        rest.to_string()
    } else {
        raw.to_string()
    }
}

/// Deterministic `<filename>.lock` sidecar lock path helper shared across persisted host state
/// (`mcp_pins.json`, `trust.json`, `settings.json`, session files).
///
/// Preserves existing file extensions (`trust.json` -> `trust.json.lock`) and non-UTF-8 file
/// names losslessly.
pub fn sidecar_lock_path(path: &Path) -> PathBuf {
    if let Some(file_name) = path.file_name() {
        let mut lock_name = file_name.to_os_string();
        lock_name.push(".lock");
        path.with_file_name(lock_name)
    } else if path.as_os_str().is_empty() {
        PathBuf::from(".lock")
    } else {
        path.join(".lock")
    }
}

/// Resolve `path` component-by-component, chasing symlinks (and Windows directory junctions) up to
/// `max_symlink_hops` and preserving missing child segments under the deepest existing canonical
/// ancestor.
///
/// Returns a non-verbatim canonicalized [`PathBuf`] on success, or fails closed with `None` when
/// `path` is empty, contains NUL bytes, uses drive-relative syntax (`C:foo`), hits a symlink
/// loop / exceeds `max_symlink_hops`, or has an unresolvable root/ancestor.
pub fn resolve_path_with_ancestors(path: &Path, max_symlink_hops: usize) -> Option<PathBuf> {
    if path.as_os_str().is_empty() || has_nul_byte(path) || is_drive_relative_path(path) {
        return None;
    }

    let stripped = strip_verbatim_prefix(path);
    let anchored = if stripped.is_absolute() {
        stripped
    } else {
        let cwd = strip_verbatim_prefix(&std::env::current_dir().ok()?);
        cwd.join(stripped)
    };

    let mut queue = VecDeque::new();
    push_components_front(&mut queue, &anchored);

    let mut resolved = PathBuf::new();
    let mut root_anchored = false;
    let mut existing_prefix_needs_canon = false;
    let mut deepest_existing = PathBuf::new();
    let mut missing_tail: Vec<OsString> = Vec::new();
    let mut hops = 0usize;

    while let Some(comp) = queue.pop_front() {
        match comp {
            OwnedComponent::Prefix(prefix) => {
                resolved.push(prefix);
                root_anchored = false;
                existing_prefix_needs_canon = false;
                deepest_existing.clear();
                missing_tail.clear();
            }
            OwnedComponent::RootDir => {
                resolved.push(Component::RootDir.as_os_str());
                let canon_root = std::fs::canonicalize(&resolved).ok()?;
                resolved = strip_verbatim_prefix(&canon_root);
                deepest_existing = resolved.clone();
                missing_tail.clear();
                existing_prefix_needs_canon = false;
                root_anchored = true;
            }
            OwnedComponent::CurDir => {}
            OwnedComponent::ParentDir => {
                if !root_anchored {
                    return None;
                }
                if missing_tail.pop().is_none() {
                    resolved.pop();
                    deepest_existing = resolved.clone();
                } else {
                    resolved.pop();
                }
            }
            OwnedComponent::Normal(seg) => {
                if !root_anchored {
                    return None;
                }
                let next = resolved.join(&seg);
                if !missing_tail.is_empty() {
                    resolved = next;
                    missing_tail.push(seg);
                    continue;
                }
                match std::fs::symlink_metadata(&next) {
                    Ok(meta) if is_reparse_link(&next, &meta) => {
                        if hops >= max_symlink_hops {
                            return None;
                        }
                        hops += 1;
                        let target = strip_verbatim_prefix(&std::fs::read_link(&next).ok()?);
                        if target.as_os_str().is_empty()
                            || has_nul_byte(&target)
                            || is_drive_relative_path(&target)
                        {
                            return None;
                        }
                        if target.is_absolute() {
                            resolved.clear();
                            deepest_existing.clear();
                            missing_tail.clear();
                            existing_prefix_needs_canon = false;
                            root_anchored = false;
                            push_components_front(&mut queue, &target);
                        } else {
                            if matches!(target.components().next(), Some(Component::RootDir)) {
                                let prefix_only = resolved
                                    .components()
                                    .next()
                                    .filter(|c| matches!(c, Component::Prefix(_)))
                                    .map(|c| PathBuf::from(c.as_os_str()));
                                resolved.clear();
                                deepest_existing.clear();
                                missing_tail.clear();
                                existing_prefix_needs_canon = false;
                                root_anchored = false;
                                if let Some(pfx) = prefix_only {
                                    resolved = pfx;
                                }
                            }
                            push_components_front(&mut queue, &target);
                        }
                    }
                    Ok(_) => {
                        resolved = next;
                        deepest_existing = resolved.clone();
                        existing_prefix_needs_canon = true;
                    }
                    Err(err) if err.kind() == ErrorKind::NotFound => {
                        resolved = next;
                        missing_tail.push(seg);
                    }
                    Err(_) => return None,
                }
            }
        }
    }

    if !root_anchored || resolved.as_os_str().is_empty() {
        return None;
    }
    if existing_prefix_needs_canon && !deepest_existing.as_os_str().is_empty() {
        let canon = strip_verbatim_prefix(&std::fs::canonicalize(&deepest_existing).ok()?);
        let mut final_path = canon;
        for seg in missing_tail {
            final_path.push(seg);
        }
        return Some(final_path);
    }
    Some(resolved)
}

/// Returns `true` ONLY when `candidate` resolves inside `root` via
/// [`resolve_path_with_ancestors`] (`max_symlink_hops = 8`).
///
/// Relative `candidate` paths are anchored to `root` before resolution. Unexpanded home-tilde
/// paths (`~`, `~/...`, `~\...`), Windows drive-relative paths (`C:foo`), parent traversals
/// escaping `root`, symlink escapes/loops, and unresolvable paths all fail closed with `false`.
/// Component prefix matching is case-insensitive on Windows.
pub fn canonical_stays_within_root(root: &Path, candidate: &Path) -> bool {
    if root.as_os_str().is_empty()
        || candidate.as_os_str().is_empty()
        || is_home_tilde_path(root)
        || is_home_tilde_path(candidate)
        || is_drive_relative_path(root)
        || is_drive_relative_path(candidate)
    {
        return false;
    }

    let Some(canonical_root) = resolve_path_with_ancestors(root, DEFAULT_MAX_SYMLINK_HOPS) else {
        return false;
    };

    let stripped_candidate = strip_verbatim_prefix(candidate);
    let anchored_candidate = if stripped_candidate.is_absolute() {
        stripped_candidate
    } else {
        canonical_root.join(stripped_candidate)
    };

    let Some(canonical_candidate) =
        resolve_path_with_ancestors(&anchored_candidate, DEFAULT_MAX_SYMLINK_HOPS)
    else {
        return false;
    };

    path_starts_with_platform(&canonical_candidate, &canonical_root)
}

/// Returns `true` if `candidate` resolves inside `root` (including equal to `root`).
///
/// Intended for host-state boundary enforcement (rejecting workspace-contained paths for
/// `mcp_pins.json`, `trust.json`, `settings.json`, etc.). Unlike [`canonical_stays_within_root`],
/// a relative `candidate` is resolved against the current process working directory (matching OS
/// file open semantics) rather than anchored to `root`.
pub fn is_path_inside_root(root: &Path, candidate: &Path) -> bool {
    if root.as_os_str().is_empty()
        || candidate.as_os_str().is_empty()
        || is_home_tilde_path(root)
        || is_home_tilde_path(candidate)
        || is_drive_relative_path(root)
        || is_drive_relative_path(candidate)
    {
        return false;
    }

    let Some(canonical_root) = resolve_path_with_ancestors(root, DEFAULT_MAX_SYMLINK_HOPS) else {
        return false;
    };
    let Some(canonical_candidate) =
        resolve_path_with_ancestors(candidate, DEFAULT_MAX_SYMLINK_HOPS)
    else {
        return false;
    };

    path_starts_with_platform(&canonical_candidate, &canonical_root)
}

#[derive(Debug, Clone)]
enum OwnedComponent {
    Prefix(OsString),
    RootDir,
    CurDir,
    ParentDir,
    Normal(OsString),
}

fn push_components_front(queue: &mut VecDeque<OwnedComponent>, path: &Path) {
    let comps: Vec<OwnedComponent> = path
        .components()
        .map(|c| match c {
            Component::Prefix(p) => OwnedComponent::Prefix(p.as_os_str().to_os_string()),
            Component::RootDir => OwnedComponent::RootDir,
            Component::CurDir => OwnedComponent::CurDir,
            Component::ParentDir => OwnedComponent::ParentDir,
            Component::Normal(n) => OwnedComponent::Normal(n.to_os_string()),
        })
        .collect();
    for comp in comps.into_iter().rev() {
        queue.push_front(comp);
    }
}

fn has_nul_byte(path: &Path) -> bool {
    if let Some(s) = path.to_str() {
        return s.contains('\0');
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().contains(&0)
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        path.as_os_str().encode_wide().any(|u| u == 0)
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

fn is_home_tilde_path(path: &Path) -> bool {
    if path.components().next() == Some(Component::Normal(OsStr::new("~"))) {
        return true;
    }
    path.to_str().is_some_and(|raw| {
        let trimmed = raw.trim();
        trimmed == "~" || trimmed.starts_with("~/") || trimmed.starts_with("~\\")
    })
}

fn is_drive_relative_path(path: &Path) -> bool {
    if let Some(raw) = path.to_str() {
        let bytes = raw.trim().as_bytes();
        if bytes.len() >= 2
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && !matches!(bytes.get(2), Some(b'/' | b'\\'))
        {
            return true;
        }
    }
    #[cfg(windows)]
    {
        use std::path::Prefix;
        let mut comps = path.components();
        if let Some(Component::Prefix(prefix)) = comps.next() {
            if matches!(prefix.kind(), Prefix::Disk(_))
                && !matches!(comps.next(), Some(Component::RootDir))
            {
                return true;
            }
        }
    }
    false
}

/// Returns `true` if `path` is a symlink or (on Windows) a reparse-point link such as an NTFS
/// directory junction (`mklink /J`) whose target resolves via `read_link`.
pub fn is_reparse_link(path: &Path, meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return std::fs::read_link(path).is_ok();
        }
    }
    let _ = path;
    false
}

/// Strip `root` prefix from `candidate` using platform-appropriate component matching
/// (case-insensitive on Windows, exact on Unix). Returns `None` if `candidate` is not under `root`.
pub fn strip_prefix_platform(candidate: &Path, root: &Path) -> Option<PathBuf> {
    #[cfg(not(windows))]
    {
        candidate.strip_prefix(root).ok().map(Path::to_path_buf)
    }
    #[cfg(windows)]
    {
        let mut root_it = root.components();
        let mut cand_it = candidate.components();
        loop {
            match root_it.next() {
                None => {
                    let mut rest = PathBuf::new();
                    for comp in cand_it {
                        rest.push(comp.as_os_str());
                    }
                    return Some(rest);
                }
                Some(r) => {
                    let c = cand_it.next()?;
                    if !component_eq_windows_ci(r, c) {
                        return None;
                    }
                }
            }
        }
    }
}

/// Fail-closed check verifying that `candidate` resolves cleanly AND strictly outside `root`.
///
/// Unlike `!is_path_inside_root(root, candidate)` (which fails open on tilde paths, Windows
/// drive-relative paths, NUL bytes, or >8-hop symlink chains), this helper rejects any path that
/// cannot be safely resolved or that resolves inside/equal to `root`.
pub fn ensure_path_strictly_outside_root(root: &Path, candidate: &Path) -> Result<PathBuf, String> {
    resolve_strictly_outside_root_pair(root, candidate).map(|(_, cand)| cand)
}

fn validate_safe_host_candidate(candidate: &Path) -> Result<PathBuf, String> {
    OutsideWorkspacePath::validate_syntax(candidate)?;
    resolve_path_with_ancestors(candidate, DEFAULT_MAX_SYMLINK_HOPS).ok_or_else(|| {
        format!(
            "unable to safely resolve path `{}` (check symlinks and permissions)",
            candidate.display()
        )
    })
}

fn resolve_strictly_outside_root_pair(
    root: &Path,
    candidate: &Path,
) -> Result<(PathBuf, PathBuf), String> {
    OutsideWorkspacePath::validate_syntax(root)
        .map_err(|reason| format!("workspace root {reason}"))?;
    let canonical_candidate = validate_safe_host_candidate(candidate)?;
    let Some(canonical_root) = resolve_path_with_ancestors(root, DEFAULT_MAX_SYMLINK_HOPS) else {
        return Err(format!(
            "unable to safely resolve workspace root `{}`",
            root.display()
        ));
    };
    if path_starts_with_platform(&canonical_candidate, &canonical_root) {
        return Err(format!(
            "path `{}` must reside strictly outside workspace root `{}`",
            candidate.display(),
            root.display()
        ));
    }
    Ok((canonical_root, canonical_candidate))
}

/// Capability witness proving that a host-state path has been validated to resolve cleanly
/// (no empty path, NUL bytes, unexpanded `~`, drive-relative `C:foo`, or >8-hop symlink loops)
/// AND, when a workspace root is supplied, strictly outside that workspace root.
///
/// Constructible only through fail-closed constructors ([`OutsideWorkspacePath::new`],
/// [`OutsideWorkspacePath::new_optional_workspace`], and [`OutsideWorkspacePath::join_child`]),
/// making workspace-escape / untrusted-state confusion impossible to represent once validated.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutsideWorkspacePath {
    path: PathBuf,
    workspace_root: Option<PathBuf>,
}

impl OutsideWorkspacePath {
    /// Pure, zero-syscall syntactic pre-validation safe to call on async worker threads
    /// (rejects empty paths, NUL bytes, unexpanded `~`, and Windows drive-relative `C:foo`).
    pub fn validate_syntax(candidate: &Path) -> Result<(), String> {
        if candidate.as_os_str().is_empty() {
            return Err("path must not be empty".to_string());
        }
        if has_nul_byte(candidate) {
            return Err("path must not contain NUL bytes".to_string());
        }
        if is_home_tilde_path(candidate) {
            return Err(format!(
                "unexpanded home-tilde path `{}` is not permitted for trust boundary checks",
                candidate.display()
            ));
        }
        if is_drive_relative_path(candidate) {
            return Err(format!(
                "drive-relative path `{}` is not permitted for trust boundary checks",
                candidate.display()
            ));
        }
        Ok(())
    }
    /// Validate and canonicalize `candidate`, failing closed unless it resolves strictly outside
    /// `workspace_root`.
    pub fn new(workspace_root: &Path, candidate: &Path) -> Result<Self, String> {
        let (canonical_root, canonical_candidate) =
            resolve_strictly_outside_root_pair(workspace_root, candidate)?;
        Ok(Self {
            path: canonical_candidate,
            workspace_root: Some(canonical_root),
        })
    }

    /// Validate and canonicalize `candidate` with an optional workspace root.
    ///
    /// When `workspace_root` is `Some(ws)` (non-empty), enforces strict exclusion outside `ws`.
    /// When `None` (or empty), still fails closed on empty paths, NUL bytes, unexpanded `~`,
    /// drive-relative paths (`C:foo`), and unresolvable or cyclic symlinks.
    pub fn new_optional_workspace(
        workspace_root: Option<&Path>,
        candidate: &Path,
    ) -> Result<Self, String> {
        if let Some(ws) = workspace_root.filter(|p| !p.as_os_str().is_empty()) {
            Self::new(ws, candidate)
        } else {
            let canonical_candidate = validate_safe_host_candidate(candidate)?;
            Ok(Self {
                path: canonical_candidate,
                workspace_root: None,
            })
        }
    }

    /// Derive a safe relative descendant path under this validated host-state directory, rejecting
    /// absolute paths, parent traversal (`..`), NUL bytes, unexpanded `~`, drive-relative paths,
    /// and symlinks pointing back into the excluded workspace root.
    pub fn join_child(&self, relative: &Path) -> Result<Self, String> {
        if relative.as_os_str().is_empty()
            || has_nul_byte(relative)
            || is_home_tilde_path(relative)
            || is_drive_relative_path(relative)
            || relative.is_absolute()
        {
            return Err(format!(
                "child path `{}` must be a clean relative path",
                relative.display()
            ));
        }
        let mut saw_normal = false;
        for comp in relative.components() {
            match comp {
                Component::Normal(_) => saw_normal = true,
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(format!(
                        "child path `{}` must not traverse outside its validated parent",
                        relative.display()
                    ));
                }
            }
        }
        if !saw_normal {
            return Err(format!(
                "child path `{}` must name a descendant segment",
                relative.display()
            ));
        }
        let joined = self.path.join(relative);
        Self::new_optional_workspace(self.workspace_root.as_deref(), &joined)
    }

    /// Borrow the validated canonical host-state path.
    pub fn as_path(&self) -> &Path {
        &self.path
    }

    /// Consume the capability witness and return the validated canonical [`PathBuf`].
    pub fn into_path_buf(self) -> PathBuf {
        self.path
    }
}

impl AsRef<Path> for OutsideWorkspacePath {
    fn as_ref(&self) -> &Path {
        self.as_path()
    }
}

impl std::fmt::Display for OutsideWorkspacePath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.path.display())
    }
}

fn path_starts_with_platform(candidate: &Path, root: &Path) -> bool {
    #[cfg(not(windows))]
    {
        candidate.starts_with(root)
    }
    #[cfg(windows)]
    {
        let mut root_it = root.components();
        let mut cand_it = candidate.components();
        loop {
            match (root_it.next(), cand_it.next()) {
                (None, _) => return true,
                (Some(_), None) => return false,
                (Some(r), Some(c)) => {
                    if !component_eq_windows_ci(r, c) {
                        return false;
                    }
                }
            }
        }
    }
}

#[cfg(windows)]
fn component_eq_windows_ci(a: Component<'_>, b: Component<'_>) -> bool {
    if a == b {
        return true;
    }
    match (a, b) {
        (Component::Prefix(pa), Component::Prefix(pb)) => {
            os_str_eq_windows_ci(pa.as_os_str(), pb.as_os_str())
        }
        (Component::Normal(na), Component::Normal(nb)) => os_str_eq_windows_ci(na, nb),
        (Component::RootDir, Component::RootDir)
        | (Component::CurDir, Component::CurDir)
        | (Component::ParentDir, Component::ParentDir) => true,
        _ => false,
    }
}

#[cfg(windows)]
fn os_str_eq_windows_ci(a: &OsStr, b: &OsStr) -> bool {
    if let (Some(sa), Some(sb)) = (a.to_str(), b.to_str()) {
        if sa.is_ascii() && sb.is_ascii() {
            return sa.eq_ignore_ascii_case(sb);
        }
        return sa.to_lowercase() == sb.to_lowercase();
    }
    use std::os::windows::ffi::OsStrExt;
    let wa: Vec<u16> = a
        .encode_wide()
        .map(U16AsciiExt::to_ascii_lowercase_u16)
        .collect();
    let wb: Vec<u16> = b
        .encode_wide()
        .map(U16AsciiExt::to_ascii_lowercase_u16)
        .collect();
    wa == wb
}

#[cfg(windows)]
trait U16AsciiExt {
    fn to_ascii_lowercase_u16(self) -> u16;
}

#[cfg(windows)]
impl U16AsciiExt for u16 {
    fn to_ascii_lowercase_u16(self) -> u16 {
        if (b'A' as u16..=b'Z' as u16).contains(&self) {
            self + 32
        } else {
            self
        }
    }
}
