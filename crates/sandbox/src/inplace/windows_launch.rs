//! Pure executable resolution and argument preparation. No process launch or FFI.
#[cfg(test)]
use super::windows_acl::random_hex_128;
use elfin_fs::strip_verbatim_prefix;
#[cfg(test)]
use std::fs;
use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io,
    path::{Path, PathBuf},
};
pub(super) fn resolve_windows_executable(
    program: &OsStr,
    cwd: &Path,
    env_pairs: &[(OsString, OsString)],
) -> io::Result<PathBuf> {
    let raw = Path::new(program);
    let pathext_val = env_pairs
        .iter()
        .find(|(k, _)| {
            k.to_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("PATHEXT"))
        })
        .map(|(_, v)| v.clone())
        .or_else(|| std::env::var_os("PATHEXT"))
        .unwrap_or_else(|| OsString::from(".EXE;.COM;.BAT;.CMD"));
    let exts = normalized_extensions(&pathext_val.to_string_lossy());
    if raw.as_os_str().is_empty() || !local_path(raw) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected local absolute path, relative path or program name",
        ));
    }
    if raw.is_absolute() || program.to_string_lossy().contains(['/', '\\']) {
        if let Some(found) = try_resolve_candidate(&cwd.join(raw), &exts) {
            return Ok(found);
        }
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("executable not found: {}", raw.display()),
        ));
    }

    let path_val = env_pairs
        .iter()
        .find(|(k, _)| k.to_str().is_some_and(|s| s.eq_ignore_ascii_case("PATH")))
        .map(|(_, v)| v.clone())
        .or_else(|| std::env::var_os("PATH"))
        .unwrap_or_default();

    for dir in std::env::split_paths(&path_val) {
        if !dir.is_absolute() || !local_path(&dir) {
            continue;
        }
        if let Some(found) = try_resolve_candidate(&dir.join(raw), &exts) {
            return Ok(strip_verbatim_prefix(&found));
        }
    }

    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "executable `{}` not found on absolute PATH entries",
            raw.display()
        ),
    ))
}

fn local_path(path: &Path) -> bool {
    use std::path::{Component, Prefix};
    match path.components().next() {
        Some(Component::Prefix(p)) => {
            path.is_absolute() && matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
        }
        Some(Component::RootDir) => false,
        _ => true,
    }
}

fn normalized_extensions(value: &str) -> Vec<String> {
    const DEFAULTS: [&str; 4] = [".EXE", ".COM", ".BAT", ".CMD"];
    let mut exts = Vec::new();
    for entry in value.split(';').map(str::trim) {
        let ext = format!(
            ".{}",
            entry
                .strip_prefix('.')
                .unwrap_or(entry)
                .to_ascii_uppercase()
        );
        if DEFAULTS.contains(&ext.as_str()) && !exts.contains(&ext) {
            exts.push(ext);
        }
    }
    if exts.is_empty() {
        exts.extend(DEFAULTS.map(String::from));
    }
    exts
}

fn has_mz_header(path: &Path) -> bool {
    use std::io::Read;
    let mut header = [0; 2];
    File::open(path)
        .and_then(|mut file| file.read_exact(&mut header))
        .is_ok()
        && header == *b"MZ"
}

fn try_resolve_candidate(candidate: &Path, exts: &[String]) -> Option<PathBuf> {
    let canonical = |p: &Path| {
        p.canonicalize()
            .ok()
            .filter(|v| local_path(v))
            .map(|v| strip_verbatim_prefix(&v))
    };
    if candidate.extension().is_some() {
        return candidate.is_file().then(|| canonical(candidate)).flatten();
    }
    for ext in exts {
        let mut path = candidate.as_os_str().to_owned();
        path.push(ext);
        let path = Path::new(&path);
        if path.is_file() {
            return canonical(path);
        }
    }
    (candidate.is_file() && has_mz_header(candidate))
        .then(|| canonical(candidate))
        .flatten()
}

pub(super) enum WindowsLaunchPlan {
    DirectPe {
        exe: PathBuf,
        prepend_args: Vec<OsString>,
    },
    SafeBatch {
        cmd_exe: PathBuf,
        batch_exe: PathBuf,
    },
}

pub(super) fn ensure_node_symlink_env(exe: &Path, env_pairs: &mut Vec<(OsString, OsString)>) {
    const KEY: &str = "NODE_PRESERVE_SYMLINKS";
    if exe
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("node.exe"))
        && !env_pairs
            .iter()
            .any(|(key, _)| key.eq_ignore_ascii_case(KEY))
    {
        // Child Node processes inherit this default for module resolution.
        env_pairs.push((KEY.into(), "1".into()));
    }
}

pub(super) fn windows_launch_plan(exe: PathBuf) -> WindowsLaunchPlan {
    let name = exe
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    if matches!(name.as_str(), "npm.cmd" | "npx.cmd") {
        let node = exe.with_file_name("node.exe");
        let js = exe
            .with_file_name("node_modules")
            .join("npm")
            .join("bin")
            .join(format!("{}-cli.js", &name[..3]));
        // Require the entire path to resolve in place, including intermediate junctions.
        if [&node, &js].iter().all(|p| {
            p.is_file()
                && p.canonicalize()
                    .is_ok_and(|real| strip_verbatim_prefix(&real) == **p)
        }) {
            return WindowsLaunchPlan::DirectPe {
                exe: node,
                // Node's realpath walk can hit an inaccessible drive root in AppContainer.
                prepend_args: vec![
                    "--preserve-symlinks-main".into(),
                    "--preserve-symlinks".into(),
                    js.into_os_string(),
                ],
            };
        }
    }
    if name.ends_with(".cmd") || name.ends_with(".bat") {
        let root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute() && local_path(p))
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        return WindowsLaunchPlan::SafeBatch {
            cmd_exe: root.join(r"System32\cmd.exe"),
            batch_exe: exe,
        };
    }
    WindowsLaunchPlan::DirectPe {
        exe,
        prepend_args: Vec::new(),
    }
}

// This subset protects the initial cmd invocation. A wrapper can still reinterpret its arguments.
pub(super) fn build_safe_batch_command_line<'a>(
    cmd_exe: &Path,
    batch_exe: &'a Path,
    args: impl Iterator<Item = &'a OsStr>,
) -> io::Result<Vec<u16>> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsafe or oversized batch argument; use node.exe directly or explicit shell mode",
        )
    };
    let mut line = format!("\"{}\" /D /S /C \"", cmd_exe.to_str().ok_or_else(invalid)?);
    for (i, arg) in std::iter::once(batch_exe.as_os_str())
        .chain(args)
        .enumerate()
    {
        let value = arg.to_str().ok_or_else(invalid)?;
        if value.is_empty()
            || value.ends_with('\\')
            || value
                .chars()
                .any(|ch| ch.is_control() || "\"%!^&|<>(),;=~".contains(ch))
        {
            return Err(invalid());
        }
        if i > 0 {
            line.push(' ');
        }
        line.push('"');
        line.push_str(value);
        line.push('"');
        if line.len() > 8000 * 3 {
            return Err(invalid());
        }
    }
    line.push('"');
    let mut wide: Vec<_> = line.encode_utf16().collect();
    if wide.len() > 8000 {
        return Err(invalid());
    }
    wide.push(0);
    Ok(wide)
}

#[cfg(test)]
mod launch_tests {
    use super::*;
    #[test]
    fn executable_order_cwd_and_node_plans() {
        let root = std::env::temp_dir().join(format!(
            "elfin-resolve-{}-{}",
            std::process::id(),
            random_hex_128().unwrap()
        ));
        let bin = root.join("bin");
        let scripts = bin.join("node_modules/npm/bin");
        fs::create_dir_all(&scripts).unwrap();
        let env = [
            ("PATH".into(), bin.clone().into_os_string()),
            ("PATHEXT".into(), "".into()),
        ];
        let resolve = |name: &str| resolve_windows_executable(OsStr::new(name), &root, &env);
        assert_eq!(
            normalized_extensions(" ; ;"),
            [".EXE", ".COM", ".BAT", ".CMD"]
        );
        assert_eq!(normalized_extensions("EXE;CMD; .cmd;ps1"), [".EXE", ".CMD"]);
        for invalid in [r"\\server\share\x", r"C:foo", r"\rooted"] {
            assert_eq!(
                resolve(invalid).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        fs::write(bin.join("tool"), "#!/bin/sh").unwrap();
        assert_eq!(resolve("tool").unwrap_err().kind(), io::ErrorKind::NotFound);
        fs::write(bin.join("tool"), "MZstub").unwrap();
        assert!(resolve("tool").unwrap().ends_with("tool"));
        fs::write(bin.join("tool.cmd"), "").unwrap();
        assert!(resolve(r".\bin\tool").unwrap().ends_with("tool.cmd"));
        fs::write(bin.join("tool.exe"), "").unwrap();
        assert!(resolve("tool").unwrap().ends_with("tool.exe"));
        fs::write(bin.join("node.exe"), "").unwrap();
        for name in ["npm", "npx"] {
            fs::write(bin.join(name), "#!/bin/sh").unwrap();
            fs::write(bin.join(format!("{name}.cmd")), "").unwrap();
            let exe = resolve(name).unwrap();
            assert!(exe.ends_with(format!("{name}.cmd")));
            assert!(matches!(
                windows_launch_plan(exe.clone()),
                WindowsLaunchPlan::SafeBatch { .. }
            ));
            let script = scripts.join(format!("{name}-cli.js"));
            fs::write(&script, "").unwrap();
            let WindowsLaunchPlan::DirectPe { exe, prepend_args } = windows_launch_plan(exe) else {
                panic!("expected native Node")
            };
            assert!(exe.ends_with("node.exe"));
            assert_eq!(
                prepend_args,
                [
                    OsString::from("--preserve-symlinks-main"),
                    OsString::from("--preserve-symlinks"),
                    strip_verbatim_prefix(&script.canonicalize().unwrap()).into_os_string(),
                ]
            );
        }
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn node_symlink_env_defaults_only_for_node_and_respects_explicit_values() {
        let mut env = Vec::new();
        ensure_node_symlink_env(Path::new("tool.exe"), &mut env);
        assert!(env.is_empty());
        ensure_node_symlink_env(Path::new(r"E:\bin\NODE.EXE"), &mut env);
        assert_eq!(env, [("NODE_PRESERVE_SYMLINKS".into(), "1".into())]);

        let explicit = (
            OsString::from("Node_Preserve_Symlinks"),
            OsString::from("0"),
        );
        let mut env = vec![explicit.clone()];
        ensure_node_symlink_env(Path::new("node.exe"), &mut env);
        assert_eq!(env, [explicit]);
    }

    #[test]
    fn batch_has_bounded_quoted_subset() {
        let build = |arg: &str| {
            build_safe_batch_command_line(
                Path::new("cmd.exe"),
                Path::new("a b.cmd"),
                std::iter::once(OsStr::new(arg)),
            )
        };
        let line = build("你好 world").unwrap();
        assert_eq!(
            String::from_utf16(&line[..line.len() - 1]).unwrap(),
            r#""cmd.exe" /D /S /C ""a b.cmd" "你好 world"""#
        );
        for arg in ["", "x\\", &"😀".repeat(4000), "%PATH%"] {
            assert_eq!(build(arg).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
        for ch in "\0\r\n\"%!^&|<>(),;=~".chars() {
            assert!(build(&format!("a{ch}b")).is_err());
        }
        assert!(build_safe_batch_command_line(
            Path::new("cmd.exe"),
            Path::new("a&b.cmd"),
            std::iter::empty()
        )
        .is_err());
    }
}
