//! AppContainer can open a directory but lack access to the DOS volume
//! query. Never substitute the supplied path for the final handle path.
use std::ffi::OsString;
use std::fs::File;
use std::os::windows::{ffi::OsStringExt, fs::OpenOptionsExt};
use std::path::{Component, Path, PathBuf, Prefix};

const DRIVE_ENV: &str = "ELFIN_INTERNAL_DRIVE_";

fn local_drive(path: &Path) -> Option<u8> {
    match path.components().next()? {
        Component::Prefix(p) => match p.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => {
                Some(letter.to_ascii_uppercase())
            }
            _ => None,
        },
        _ => None,
    }
}

/// Replace all caller-supplied bindings at the AppContainer launch boundary.
/// The mapping is an identity check only. It grants no access to a drive.
pub fn bind_workspace_drives<'a>(
    env: &mut Vec<(OsString, OsString)>,
    roots: impl Iterator<Item = &'a PathBuf>,
) {
    env.retain(|(k, _)| {
        !k.to_ascii_uppercase()
            .as_encoded_bytes()
            .starts_with(DRIVE_ENV.as_bytes())
    });
    let mut seen = [false; 256];
    for letter in roots.filter_map(|p| local_drive(p)) {
        if std::mem::replace(&mut seen[letter as usize], true) {
            continue;
        }
        if let Some(device) = win32::drive_device(letter) {
            env.push((
                format!("{DRIVE_ENV}{}", char::from(letter)).into(),
                OsString::from_wide(&device),
            ));
        }
    }
}

fn host_device(letter: u8) -> Option<Vec<u16>> {
    let value = std::env::var(format!("{DRIVE_ENV}{}", char::from(letter))).ok()?;
    let number = value.strip_prefix(r"\Device\HarddiskVolume")?;
    if number.is_empty() || !number.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(value.encode_utf16().collect())
}

pub(crate) fn verified_path(path: &Path) -> Option<PathBuf> {
    let absolute = std::path::absolute(path).ok()?;
    let letter = local_drive(&absolute)?;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x02000000;
    let file = File::options()
        .access_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(&absolute)
        .ok()?;
    let device = win32::drive_device(letter).or_else(|| host_device(letter))?;
    let nt = win32::nt_path(&file)?;
    drive_path(&absolute, letter, &device, &nt)
}

fn drive_path(request: &Path, letter: u8, device: &[u16], nt: &[u16]) -> Option<PathBuf> {
    let tail = nt.strip_prefix(device)?;
    if device.is_empty() || tail.first() != Some(&u16::from(b'\\')) {
        return None;
    }
    let mut value = OsString::from(format!(r"\\?\{}:", char::from(letter)));
    value.push(OsString::from_wide(tail));
    let result = PathBuf::from(value);
    // Reject a redirect, including junctions into another volume or a
    // different directory on the same volume. Keep the kernel's casing.
    let requested = elfin_fs::strip_verbatim_prefix(request);
    let actual = elfin_fs::strip_verbatim_prefix(&result);
    requested
        .as_os_str()
        .eq_ignore_ascii_case(actual.as_os_str())
        .then_some(result)
}

#[allow(unsafe_code)]
mod win32 {
    use super::File;
    use std::os::windows::io::{AsRawHandle, RawHandle};

    #[link(name = "kernel32")]
    extern "system" {
        fn QueryDosDeviceW(name: *const u16, dst: *mut u16, size: u32) -> u32;
        fn GetFinalPathNameByHandleW(
            handle: RawHandle,
            dst: *mut u16,
            size: u32,
            flags: u32,
        ) -> u32;
    }

    pub(super) fn drive_device(letter: u8) -> Option<Vec<u16>> {
        let name = [u16::from(letter), u16::from(b':'), 0];
        let mut buf = vec![0u16; 32768];
        // SAFETY: name is terminated and buf holds size writable UTF-16 units.
        let n = unsafe { QueryDosDeviceW(name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        // Only the first mapping is current. Subsequent entries can be stale.
        let end = buf.get(..n as usize)?.iter().position(|&ch| ch == 0)?;
        buf.truncate(end);
        Some(buf)
    }

    pub(super) fn nt_path(file: &File) -> Option<Vec<u16>> {
        const VOLUME_NAME_NT: u32 = 2;
        let mut buf = vec![0u16; 32768];
        // SAFETY: file owns the live handle and buf spans the indicated length.
        let n = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                VOLUME_NAME_NT,
            )
        } as usize;
        if n == 0 || n >= buf.len() {
            return None;
        }
        buf.truncate(n);
        Some(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caller_cannot_inject_a_device_mapping() {
        let mut env = vec![
            ("elfin_internal_drive_C".into(), "spoof".into()),
            ("PATH".into(), "keep".into()),
        ];
        bind_workspace_drives(&mut env, std::iter::empty());
        assert_eq!(env, vec![(OsString::from("PATH"), OsString::from("keep"))]);
    }

    #[test]
    fn same_volume_and_final_name_are_both_required() {
        let request = Path::new(r"C:\project\file");
        let wide = |s: &str| s.encode_utf16().collect::<Vec<_>>();
        let device = wide(r"\Device\HarddiskVolume1");
        let check = |name: &str| drive_path(request, b'C', &device, &wide(name));
        assert_eq!(
            check(r"\Device\HarddiskVolume1\project\file").as_deref(),
            Some(Path::new(r"\\?\C:\project\file"))
        );
        for name in [
            r"\Device\HarddiskVolume2\project\file",
            r"\Device\HarddiskVolume10\project\file",
            r"\Device\HarddiskVolume1\outside\file",
            r"\Device\HarddiskVolume1\project\.env",
            r"\Device\HarddiskVolume1",
            "",
        ] {
            assert!(check(name).is_none(), "{name}");
        }
    }

    #[test]
    fn nt_lookup_rejects_a_junction_to_another_directory() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        let link = dir.path().join("link");
        std::fs::create_dir(&target).unwrap();
        let status = std::process::Command::new("cmd.exe")
            .current_dir(dir.path())
            .args(["/d", "/c", "mklink", "/J", "link", "target"])
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(link.canonicalize().unwrap(), target.canonicalize().unwrap());
        assert!(verified_path(&link).is_none());
        std::fs::remove_dir(link).unwrap();
        assert!(target.is_dir());
    }

    #[test]
    fn nt_lookup_agrees_with_normal_canonicalization() {
        let path = std::env::current_exe().unwrap();
        assert_eq!(verified_path(&path), Some(path.canonicalize().unwrap()));
        assert!(verified_path(&path.join("missing")).is_none());
    }
}
