//! Use an installed Rustup toolchain directly. Rustup's shims need a writable
//! home and can try to install components. Neither belongs in the sandbox.

use super::staging::{
    allowed, copy_bounded, fingerprint_files, plain, Snapshot, StagingEnv, MAX_RUNTIME_ENTRIES,
};
use crate::inplace::policy::{paths_equal, ToolchainDiscovery};
use elfin_fs::user_home_dir;
use elfin_ir::SensitivePathPolicy;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const PROGRAMS: &[&str] = &[
    "cargo.exe",
    "rustc.exe",
    "rustdoc.exe",
    "rustfmt.exe",
    "cargo-fmt.exe",
    "cargo-clippy.exe",
    "clippy-driver.exe",
];
const TARGETS: &[&str] = &[
    "x86_64-pc-windows-gnu",
    "x86_64-pc-windows-msvc",
    "aarch64-pc-windows-msvc",
    "i686-pc-windows-gnu",
    "i686-pc-windows-msvc",
];

pub(super) fn is_program(name: &str) -> bool {
    PROGRAMS.contains(&name)
}

fn home(key: &str, default: &str) -> Option<PathBuf> {
    std::env::var_os(key)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| user_home_dir().map(|h| h.join(default)))
}

// Only a simple channel name is used, never a path, command or component list.
fn setting(path: &Path, key: &str, policy: &SensitivePathPolicy) -> Option<String> {
    if !allowed(path, policy, false) || path.metadata().ok()?.len() > 64 * 1024 {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    text.lines().find_map(|line| {
        let (name, raw) = line.split_once('=')?;
        (name.trim() == key).then(|| {
            raw.split('#')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches(['"', '\''])
                .to_owned()
        })
    })
}

fn toolchain(name: &str, default: &str) -> Option<(String, &'static str)> {
    if name.is_empty()
        || name.len() > 96
        || !name.starts_with(|c: char| c.is_ascii_alphanumeric())
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        || name.contains("..")
    {
        return None;
    }
    if let Some(target) = TARGETS.iter().find(|t| name.ends_with(&format!("-{t}"))) {
        return Some((name.to_string(), target));
    }
    let target = TARGETS
        .iter()
        .find(|t| default.ends_with(&format!("-{t}")))?;
    Some((format!("{name}-{target}"), target))
}

fn hashed(name: &str, prefix: &str, suffix: &str) -> bool {
    name.strip_prefix(prefix)
        .and_then(|s| s.strip_suffix(suffix))
        .is_some_and(|s| s.len() == 16 && s.bytes().all(|c| c.is_ascii_hexdigit()))
}

fn binary(name: &str) -> bool {
    is_program(name)
        || matches!(
            name,
            "libgcc_s_seh-1.dll" | "libgcc_s_dw2-1.dll" | "libwinpthread-1.dll"
        )
        || hashed(name, "rustc_driver-", ".dll")
        || hashed(name, "std-", ".dll")
}

fn sysroot(name: &str) -> bool {
    if matches!(name, "rsbegin.o" | "rsend.o") || hashed(name, "std-", ".dll") {
        return true;
    }
    let Some((stem, _)) = name.split_once('-') else {
        return false;
    };
    let module = stem.strip_prefix("lib").unwrap_or(stem);
    const STD: &str = "addr2line adler adler2 alloc cfg_if compiler_builtins core getopts gimli hashbrown libc memchr miniz_oxide object panic_abort panic_unwind proc_macro rustc_demangle rustc_literal_escaper rustc_std_workspace_alloc rustc_std_workspace_core rustc_std_workspace_std std_detect std sysroot test unicode_width unwind windows_link windows_targets";
    STD.split_whitespace().any(|m| m == module)
        && [".rlib", ".rmeta", ".dll.a", ".dll.lib"]
            .iter()
            .any(|suffix| hashed(name, &format!("{stem}-"), suffix))
}

fn stage_rust(rt: &StagingEnv<'_>) -> io::Result<Option<Snapshot>> {
    let Some(rustup_home) = home("RUSTUP_HOME", ".rustup") else {
        return Ok(None);
    };
    let default = setting(
        &rustup_home.join("settings.toml"),
        "default_toolchain",
        rt.policy,
    )
    .unwrap_or_default();
    let selected = std::env::var("RUSTUP_TOOLCHAIN")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            setting(
                &rt.workspace.join("rust-toolchain.toml"),
                "channel",
                rt.policy,
            )
        })
        .unwrap_or_else(|| default.clone());
    let Some((name, target)) = toolchain(&selected, &default) else {
        return Ok(None);
    };
    let src = rustup_home.join("toolchains").join(name);
    let Some(root) = ToolchainDiscovery::sanitize_extra_read_dirs(
        rt.workspace,
        std::slice::from_ref(&src),
        rt.deny,
        user_home_dir().as_deref(),
        true,
    )
    .pop() else {
        return Ok(None);
    };
    if !paths_equal(&src, &root) || !plain(&root, true) || rt.workspace.starts_with(&root) {
        return Ok(None);
    }
    let collect_dir = |relative: &Path, accept: fn(&str) -> bool| -> io::Result<Vec<PathBuf>> {
        let dir = root.join(relative);
        if !plain(&dir, true) {
            return Err(io::Error::other("missing Rust runtime directory"));
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(&dir)?.take(MAX_RUNTIME_ENTRIES) {
            let entry = entry?;
            if entry.file_name().to_str().is_some_and(accept) {
                out.push(entry.path());
            }
        }
        Ok(out)
    };
    let bin_rel = Path::new("bin");
    let lib_rel = Path::new("lib/rustlib").join(target).join("lib");
    let bin_files = collect_dir(bin_rel, binary)?;
    let lib_files = collect_dir(&lib_rel, sysroot)?;
    let has_prog = |name: &str| {
        bin_files
            .iter()
            .any(|p| p.file_name().is_some_and(|n| n.eq_ignore_ascii_case(name)))
    };
    if !has_prog("cargo.exe") || !has_prog("rustc.exe") {
        return Ok(None);
    }
    let mut all_files = Vec::with_capacity(bin_files.len() + lib_files.len());
    all_files.extend(bin_files.iter().cloned());
    all_files.extend(lib_files.iter().cloned());
    let key = fingerprint_files("rust", &root, &all_files);

    let mut dirs = vec![root.join("bin")];
    if let Some(shims) = user_home_dir().map(|h| h.join(".cargo/bin")) {
        dirs.push(shims);
    }
    if let Some(cargo) = home("CARGO_HOME", ".cargo").map(|d| d.join("bin")) {
        if !dirs.contains(&cargo) {
            dirs.push(cargo);
        }
    }
    rt.cached_or_stage(
        "rust",
        key.as_deref(),
        |snap_root| {
            let bin = snap_root.join("bin");
            let mut aliases = Vec::new();
            for dir in &dirs {
                for name in PROGRAMS {
                    if bin.join(name).is_file() {
                        aliases.push((dir.join(name), bin.join(name)));
                    }
                }
            }
            aliases
        },
        |snap| {
            let mut remaining = 896 * 1024 * 1024;
            for (rel, files) in [(bin_rel, &bin_files), (lib_rel.as_path(), &lib_files)] {
                fs::create_dir_all(snap.root.join(rel))?;
                for src_file in files {
                    if let Some(name) = src_file.file_name() {
                        copy_bounded(
                            src_file,
                            &snap.root.join(rel).join(name),
                            &root,
                            rt.policy,
                            &mut remaining,
                            512 * 1024 * 1024,
                        )?;
                    }
                }
            }
            Ok(())
        },
    )
}

pub(super) fn rust_aliases(
    rt: &StagingEnv<'_>,
    slot: &OnceLock<Option<Snapshot>>,
    env: &mut Vec<(OsString, OsString)>,
) -> Vec<(PathBuf, PathBuf)> {
    let Some(snap) = slot.get_or_init(|| stage_rust(rt).ok().flatten()) else {
        return Vec::new();
    };
    // Do not expose the user's credentials, package cache or global build output.
    env.retain(|(key, _)| {
        ![
            "RUSTC",
            "CARGO_HOME",
            "CARGO_TARGET_DIR",
            "RUSTUP_HOME",
            "RUSTUP_TOOLCHAIN",
        ]
        .iter()
        .any(|n| key.eq_ignore_ascii_case(n))
    });
    env.push((
        "CARGO_HOME".into(),
        rt.temp.join("cargo-home").into_os_string(),
    ));
    // Cargo launches rustc itself. Pin the same private compiler even when a
    // Rustup shim or a host installation appears earlier in process lookup.
    env.push((
        "RUSTC".into(),
        snap.root.join("bin").join("rustc.exe").into_os_string(),
    ));
    snap.aliases.clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_installed_toolchain_identifiers_and_distribution_members_are_accepted() {
        let default = "stable-x86_64-pc-windows-gnu";
        assert_eq!(
            toolchain("1.98.1", default).unwrap().0,
            "1.98.1-x86_64-pc-windows-gnu"
        );
        for bad in [
            "",
            "../outside",
            r"C:\untrusted",
            "stable:secret",
            r"foo\bar",
        ] {
            assert!(toolchain(bad, default).is_none());
        }
        assert!(binary("rustc_driver-0123456789abcdef.dll"));
        assert!(sysroot("libcore-0123456789abcdef.rmeta"));
        for bad in [
            "credentials.toml",
            "custom.exe",
            "rustc_driver-secret.dll",
            "libprivate-0123456789abcdef.rlib",
        ] {
            assert!(!binary(bad) && !sysroot(bad));
        }
    }
}
