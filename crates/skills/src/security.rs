//! Single-skill canonical root confinement, symlink/NTFS-junction rejection, sensitive-path
//! denial, and single-handle bounded non-binary UTF-8 reading + hashing for L2/L3 skill payloads.

use crate::error::{SkillsError, SkillsResult};
use crate::frontmatter::reject_forbidden_skill_chars;
use corin::core::CancelToken;
use elfin_fs::{
    canonical_stays_within_root, is_reparse_link, strip_prefix_platform, strip_verbatim_prefix,
    Sha256,
};
use elfin_ir::{has_ntfs_ads_colon, is_windows_reserved_device_name, SensitivePathPolicy};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Subdirectories under a skill root eligible for L3 resource discovery listing.
pub const DISCOVERABLE_RESOURCE_DIRS: &[&str] = &["references", "scripts", "assets"];

/// Maximum L3 relative path component depth (matches `trust::MAX_WALK_DEPTH`).
pub const MAX_L3_RESOURCE_DEPTH: usize = 8;

/// Maximum per-file byte limit hashed during single-handle reads (blocks sparse-file DoS).
pub const MAX_SKILL_HASH_FILE_BYTES: u64 = 10 * 1024 * 1024;

/// Validate a model-supplied relative L3 resource path, rejecting traversal, dotfiles/dotdirs,
/// trailing Windows dots/spaces, absolute paths, drive prefixes, ADS colons, reserved device
/// names, XML-attribute/control characters, depth overflow, and NUL bytes.
pub fn validate_relative_resource_path(raw: &str) -> SkillsResult<Vec<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SkillsError::PathDenied(
            "resource path must not be empty".to_string(),
        ));
    }
    if trimmed.contains('\0')
        || trimmed
            .chars()
            .any(|c| c.is_control() || matches!(c, '<' | '>' | '"' | '\''))
    {
        return Err(SkillsError::PathDenied(
            "resource path contains forbidden control or markup characters".to_string(),
        ));
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') || trimmed.starts_with('~') {
        return Err(SkillsError::PathDenied(format!(
            "resource path `{trimmed}` must be relative to the skill directory"
        )));
    }
    if has_ntfs_ads_colon(trimmed) || trimmed.contains(':') {
        return Err(SkillsError::PathDenied(format!(
            "resource path `{trimmed}` must not contain drive prefixes or colons"
        )));
    }
    let normalized = trimmed.replace('\\', "/");
    let mut parts = Vec::new();
    for seg in normalized.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(SkillsError::PathDenied(format!(
                "resource path `{trimmed}` must not contain `.` or `..` segments"
            )));
        }
        // Reject hidden dotfiles/dotdirs AND Windows trailing dots/spaces (`.. `, `secret.pem.`).
        if seg.starts_with('.') || seg.ends_with('.') || seg.ends_with(' ') {
            return Err(SkillsError::PathDenied(format!(
                "resource path `{trimmed}` contains hidden or trailing-dot/space segment `{seg}`"
            )));
        }
        if is_windows_reserved_device_name(seg) {
            return Err(SkillsError::PathDenied(format!(
                "resource path `{trimmed}` contains reserved OS device name `{seg}`"
            )));
        }
        parts.push(seg.to_string());
        if parts.len() > MAX_L3_RESOURCE_DEPTH {
            return Err(SkillsError::PathDenied(format!(
                "resource path `{trimmed}` exceeds maximum depth ({MAX_L3_RESOURCE_DEPTH})"
            )));
        }
    }
    if parts.is_empty() {
        return Err(SkillsError::PathDenied(
            "resource path resolved to empty relative path".to_string(),
        ));
    }
    Ok(parts)
}

/// Skill-specific sensitive filenames/extensions denied unconditionally in addition to
/// [`SensitivePathPolicy::default()`].
const SKILL_SENSITIVE_FILENAMES: &[&str] = &[
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "credentials.json",
    "service-account.json",
    ".npmrc",
    "npmrc",
    ".pypirc",
    ".git-credentials",
    ".envrc",
    ".htpasswd",
    ".netrc",
    "_netrc",
];

const SKILL_SENSITIVE_EXTENSIONS: &[&str] = &[
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".p8",
    ".ppk",
    ".kdbx",
    ".jks",
    ".keystore",
];

/// Check whether a skill-root-relative path (POSIX normalized) matches sensitive credential rules.
pub fn check_sensitive_skill_resource(rel_posix: &str) -> Option<String> {
    let policy = SensitivePathPolicy::default();
    if let Some(m) = policy.check_path(rel_posix) {
        return Some(m.matched_pattern);
    }
    for seg in rel_posix.split('/') {
        let stripped = seg.trim_end_matches(['.', ' ']);
        let lower = stripped.to_ascii_lowercase();
        if lower == ".env" || lower.starts_with(".env.") {
            return Some(".env".to_string());
        }
        if SKILL_SENSITIVE_FILENAMES.contains(&lower.as_str()) {
            return Some(lower);
        }
        if let Some(ext) = SKILL_SENSITIVE_EXTENSIONS
            .iter()
            .find(|ext| lower.ends_with(*ext))
        {
            return Some((*ext).to_string());
        }
    }
    None
}

/// Resolve an L3 resource path strictly inside `canonical_skill_root`, rejecting any symlink or
/// Windows NTFS junction component, root escape, non-regular file, or sensitive credential file.
pub fn resolve_confined_resource(
    canonical_skill_root: &Path,
    raw_rel: &str,
) -> SkillsResult<(PathBuf, String)> {
    let parts = validate_relative_resource_path(raw_rel)?;
    let display_rel = parts.join("/");

    if let Some(rule) = check_sensitive_skill_resource(&display_rel) {
        return Err(SkillsError::PathDenied(format!(
            "resource `{display_rel}` blocked by sensitive-path policy ({rule})"
        )));
    }

    // Walk component-by-component checking `is_reparse_link` so neither intermediate directories
    // nor the target leaf can be a POSIX symlink or Windows NTFS junction.
    let mut cur = canonical_skill_root.to_path_buf();
    for part in &parts {
        cur.push(part);
        let sym_meta = std::fs::symlink_metadata(&cur).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                SkillsError::NotFound(format!("skill resource `{display_rel}` does not exist"))
            } else {
                SkillsError::PathDenied(format!(
                    "cannot inspect skill resource `{display_rel}`: {e}"
                ))
            }
        })?;
        if is_reparse_link(&cur, &sym_meta) {
            return Err(SkillsError::PathDenied(format!(
                "symlink or junction refused inside skill directory at `{display_rel}`"
            )));
        }
    }

    let final_meta = std::fs::symlink_metadata(&cur)
        .map_err(|e| SkillsError::Io(format!("cannot stat skill resource `{display_rel}`: {e}")))?;
    if is_reparse_link(&cur, &final_meta) || !final_meta.is_file() {
        return Err(SkillsError::PathDenied(format!(
            "skill resource `{display_rel}` is not a regular non-link file"
        )));
    }

    if !canonical_stays_within_root(canonical_skill_root, &cur) {
        return Err(SkillsError::PathDenied(format!(
            "skill resource `{display_rel}` escapes skill root"
        )));
    }

    let canonical_target = std::fs::canonicalize(&cur)
        .map(|p| strip_verbatim_prefix(&p))
        .map_err(|e| {
            SkillsError::PathDenied(format!(
                "cannot canonicalize skill resource `{display_rel}`: {e}"
            ))
        })?;

    // Fail-closed re-check of canonicalized skill-relative path (case-insensitive on Windows).
    let canon_rel =
        strip_prefix_platform(&canonical_target, canonical_skill_root).ok_or_else(|| {
            SkillsError::PathDenied(format!("skill resource `{display_rel}` escapes skill root"))
        })?;
    let canon_rel_posix = canon_rel.to_string_lossy().replace('\\', "/");
    if let Some(rule) = check_sensitive_skill_resource(&canon_rel_posix) {
        return Err(SkillsError::PathDenied(format!(
            "resource `{display_rel}` blocked by sensitive-path policy ({rule})"
        )));
    }

    Ok((canonical_target, display_rel))
}

/// Read and hash a confined regular text file from a **single** opened file handle (eliminating
/// double-open TOCTOU and sparse-file DoS), enforcing `max_hash_bytes`, `max_read_bytes`,
/// non-reparse verification, cancellation, non-binary UTF-8, and forbidden-char checks.
pub fn read_confined_file_once(
    path: &Path,
    max_read_bytes: usize,
    max_hash_bytes: u64,
    cancel: &CancelToken,
) -> SkillsResult<(String, usize, bool, String)> {
    if cancel.is_cancelled() {
        return Err(SkillsError::Cancelled(
            "skill file read cancelled".to_string(),
        ));
    }
    let sym_meta = std::fs::symlink_metadata(path)
        .map_err(|e| SkillsError::Io(format!("stat `{}`: {e}", path.display())))?;
    if is_reparse_link(path, &sym_meta) || !sym_meta.is_file() {
        return Err(SkillsError::PathDenied(format!(
            "`{}` is not a regular non-symlink file",
            path.display()
        )));
    }
    if sym_meta.len() > max_hash_bytes {
        return Err(SkillsError::PathDenied(format!(
            "`{}` exceeds maximum allowed file size ({max_hash_bytes} bytes)",
            path.display()
        )));
    }

    let mut file = open_regular_file_no_follow(path)?;
    let handle_meta = file
        .metadata()
        .map_err(|e| SkillsError::Io(format!("fstat `{}`: {e}", path.display())))?;
    if !handle_meta.is_file() {
        return Err(SkillsError::PathDenied(format!(
            "`{}` is not a regular file",
            path.display()
        )));
    }
    if handle_meta.len() > max_hash_bytes {
        return Err(SkillsError::PathDenied(format!(
            "`{}` exceeds maximum allowed file size ({max_hash_bytes} bytes)",
            path.display()
        )));
    }

    let keep_limit = max_read_bytes.saturating_add(1);
    let mut buf: Vec<u8> = Vec::with_capacity(keep_limit.min(32 * 1024));
    let mut hasher = Sha256::new();
    let mut chunk = [0u8; 16 * 1024];
    let mut total_read = 0u64;

    loop {
        if cancel.is_cancelled() {
            return Err(SkillsError::Cancelled(
                "skill file read cancelled".to_string(),
            ));
        }
        let n = file
            .read(&mut chunk)
            .map_err(|e| SkillsError::Io(format!("read `{}`: {e}", path.display())))?;
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
        if total_read > max_hash_bytes {
            return Err(SkillsError::PathDenied(format!(
                "`{}` exceeded maximum allowed file size ({max_hash_bytes} bytes) while reading",
                path.display()
            )));
        }
        let slice = &chunk[..n];
        hasher.update(slice);
        if buf.len() < keep_limit {
            let take = (keep_limit - buf.len()).min(n);
            buf.extend_from_slice(&slice[..take]);
        }
    }

    let sha256 = digest_to_hex(hasher.finalize());
    let truncated = buf.len() > max_read_bytes;
    if truncated {
        buf.truncate(max_read_bytes);
    }

    if buf.contains(&0) {
        return Err(SkillsError::BinaryRejected(format!(
            "`{}` appears to be a binary file (contains NUL bytes)",
            path.display()
        )));
    }

    let text = if truncated {
        let valid_end = valid_utf8_prefix_len(&buf)?;
        String::from_utf8(buf[..valid_end].to_vec()).map_err(|_| {
            SkillsError::BinaryRejected(format!("`{}` is not valid UTF-8 text", path.display()))
        })?
    } else {
        String::from_utf8(buf).map_err(|_| {
            SkillsError::BinaryRejected(format!("`{}` is not valid UTF-8 text", path.display()))
        })?
    };

    reject_forbidden_skill_chars(&text, "skill file").map_err(SkillsError::BinaryRejected)?;
    let bytes = text.len();
    Ok((text, bytes, truncated, sha256))
}

fn open_regular_file_no_follow(path: &Path) -> SkillsResult<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW across Linux (0x20000), macOS/BSD (0x0100) — avoid hardcoding arch constants
        // by falling back to standard OpenOptions if unsupported; on Linux/macOS use exact flag.
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
        ))]
        const O_NOFOLLOW: i32 = 0o400_000;
        #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
        const O_NOFOLLOW: i32 = 0o100_000;
        #[cfg(any(
            target_os = "macos",
            target_arch = "x86_64",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        ))]
        #[cfg(not(target_os = "linux"))]
        const O_NOFOLLOW: i32 = 0x0100;
        #[cfg(any(
            all(
                target_os = "linux",
                any(
                    target_arch = "x86_64",
                    target_arch = "x86",
                    target_arch = "riscv64",
                    target_arch = "aarch64",
                    target_arch = "arm"
                )
            ),
            target_os = "macos",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        ))]
        {
            return std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(O_NOFOLLOW)
                .open(path)
                .map_err(|e| SkillsError::Io(format!("open `{}`: {e}", path.display())));
        }
        #[cfg(not(any(
            all(
                target_os = "linux",
                any(
                    target_arch = "x86_64",
                    target_arch = "x86",
                    target_arch = "riscv64",
                    target_arch = "aarch64",
                    target_arch = "arm"
                )
            ),
            target_os = "macos",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        )))]
        {
            std::fs::File::open(path)
                .map_err(|e| SkillsError::Io(format!("open `{}`: {e}", path.display())))
        }
    }
    #[cfg(not(unix))]
    {
        std::fs::File::open(path)
            .map_err(|e| SkillsError::Io(format!("open `{}`: {e}", path.display())))
    }
}

pub(crate) fn digest_to_hex(bytes: [u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Floor byte index to the nearest valid UTF-8 char boundary in `s`.
pub fn floor_utf8_boundary(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

fn valid_utf8_prefix_len(buf: &[u8]) -> SkillsResult<usize> {
    match std::str::from_utf8(buf) {
        Ok(_) => Ok(buf.len()),
        Err(err) => {
            if err.error_len().is_none() {
                Ok(err.valid_up_to())
            } else {
                Err(SkillsError::BinaryRejected(
                    "file contains invalid UTF-8 sequences".to_string(),
                ))
            }
        }
    }
}

/// Returns `true` if a relative path inside a skill directory is safe to list in L2 discovery.
pub fn is_safe_discoverable_resource(rel_posix: &str) -> bool {
    if validate_relative_resource_path(rel_posix).is_err() {
        return false;
    }
    check_sensitive_skill_resource(rel_posix).is_none()
}
