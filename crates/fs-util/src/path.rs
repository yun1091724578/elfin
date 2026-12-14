//! Cross-platform Windows verbatim path normalization helpers.

use std::path::{Path, PathBuf};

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
        use std::ffi::OsString;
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
