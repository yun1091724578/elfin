#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Workspace build & architecture governance runner: `cargo run -p xtask -- <command>`.

use std::path::PathBuf;
use std::process::{Command, ExitCode};

mod arch;
mod arch_hygiene;
mod ast_util;
mod rules;

const USAGE: &str = "\
cargo run -p xtask -- <command>

Commands:
  arch [--root <dir>]
               Run all architecture & supply-chain guards (crate DAG, Tier-0 purity,
               adapter AST boundaries, production spawn inventory, Cargo.lock hygiene,
               rust-toolchain pin, GitHub Actions SHA & permissions)
  verify-toolchain <ver>
               Verify that the active `rustc --version` matches exact version `<ver>`
  lock-check   Run only the Cargo.lock Windows-GNU hygiene guard
  fmt          cargo fmt --all -- --check
  doc          RUSTDOCFLAGS=\"-D warnings\" cargo doc --workspace --no-deps --locked
  test         cargo test --workspace --locked --no-fail-fast (with CORIN_TEST_BLOCK_EXTERNAL_EGRESS=1)
  eval         cargo run --locked --offline -p elfin-eval -- [args]
  clippy       cargo clippy --workspace --all-targets --locked -- -D warnings
  ci           fmt + arch + doc + test + clippy
";

fn main() -> ExitCode {
    let command = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "help".to_string());
    let code = match command.as_str() {
        "arch" => arch_check(std::env::args().skip(2).collect()),
        "verify-toolchain" => verify_toolchain_command(std::env::args().skip(2).collect()),
        "lock-check" => lock_check(),
        "fmt" => run(&["fmt", "--all", "--", "--check"], false),
        "doc" => run_doc(),
        "test" => run(&["test", "--workspace", "--locked", "--no-fail-fast"], true),
        "eval" => {
            let mut eval_args: Vec<String> = vec![
                "run".to_string(),
                "--locked".to_string(),
                "--offline".to_string(),
                "-p".to_string(),
                "elfin-eval".to_string(),
                "--".to_string(),
            ];
            eval_args.extend(std::env::args().skip(2));
            let arg_refs: Vec<&str> = eval_args.iter().map(String::as_str).collect();
            run(&arg_refs, true)
        }
        "clippy" => run(
            &[
                "clippy",
                "--workspace",
                "--all-targets",
                "--locked",
                "--",
                "-D",
                "warnings",
            ],
            false,
        ),
        "ci" => ci(),
        "help" | "--help" | "-h" => {
            print!("{USAGE}");
            0
        }
        other => {
            eprintln!("unknown command `{other}`\n\n{USAGE}");
            2
        }
    };
    exit_code_from_i32(code)
}

fn normalize_exit_code_byte(code: i32) -> u8 {
    if code == 0 {
        0
    } else if (1..=255).contains(&code) {
        code as u8
    } else {
        1
    }
}

fn exit_code_from_i32(code: i32) -> ExitCode {
    ExitCode::from(normalize_exit_code_byte(code))
}

fn ci() -> i32 {
    for step in [
        || run(&["fmt", "--all", "--", "--check"], false),
        || arch_check(Vec::new()),
        run_doc,
        || run(&["test", "--workspace", "--locked", "--no-fail-fast"], true),
        || {
            run(
                &[
                    "clippy",
                    "--workspace",
                    "--all-targets",
                    "--locked",
                    "--",
                    "-D",
                    "warnings",
                ],
                false,
            )
        },
    ] {
        let code = step();
        if code != 0 {
            return code;
        }
    }
    0
}

fn parse_arch_root(args: Vec<String>) -> Result<PathBuf, String> {
    let mut root_override: Option<PathBuf> = None;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        if arg == "--root" {
            let val = iter
                .next()
                .ok_or_else(|| "xtask arch: `--root` requires a directory argument".to_string())?;
            root_override = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--root=") {
            if val.trim().is_empty() {
                return Err("xtask arch: `--root=` requires a non-empty directory".to_string());
            }
            root_override = Some(PathBuf::from(val));
        } else {
            return Err(format!(
                "xtask arch: unknown argument `{arg}` (expected optional `--root <dir>`)"
            ));
        }
    }
    let root = root_override.unwrap_or_else(workspace_root);
    if !root.is_dir() {
        return Err(format!(
            "xtask arch: root `{}` is not an existing directory",
            root.display()
        ));
    }
    let canon = std::fs::canonicalize(&root).map_err(|err| {
        format!(
            "xtask arch: failed to canonicalize root `{}`: {err}",
            root.display()
        )
    })?;
    Ok(normalize_windows_verbatim_path(canon))
}

fn normalize_windows_verbatim_path(canon: PathBuf) -> PathBuf {
    let canon_str = canon.to_string_lossy();
    if canon_str.len() >= 8 && canon_str.as_bytes()[..8].eq_ignore_ascii_case(br"\\?\UNC\") {
        PathBuf::from(format!(r"\\{}", &canon_str[8..]))
    } else if let Some(rest) = canon_str.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        canon
    }
}

fn arch_check(args: Vec<String>) -> i32 {
    let root = match parse_arch_root(args) {
        Ok(r) => r,
        Err(msg) => {
            eprintln!("{msg}");
            return 2;
        }
    };
    let violations = arch::check_repo(&root);
    if violations.is_empty() {
        println!("elfin 架构与供应链守卫通过：{}", root.display());
        0
    } else {
        eprintln!("elfin 架构与供应链守卫失败（{} 条）：", violations.len());
        for violation in &violations {
            eprintln!("  - {violation}");
        }
        1
    }
}

fn verify_toolchain_command(args: Vec<String>) -> i32 {
    let expected = match args.as_slice() {
        [ver] => ver.as_str(),
        [flag, ver] if flag == "--expected" => ver.as_str(),
        _ => {
            eprintln!(
                "usage: cargo run --locked -p xtask -- verify-toolchain <version> (e.g. 1.98.1)"
            );
            return 2;
        }
    };
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let output = match Command::new(&rustc).arg("--version").output() {
        Ok(o) => o,
        Err(err) => {
            eprintln!("failed to run `{rustc} --version`: {err}");
            return 1;
        }
    };
    if !output.status.success() {
        eprintln!(
            "`{rustc} --version` failed ({:?}): {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
        return 1;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let actual = stdout.trim();
    let required_prefix = format!("rustc {expected} ");
    if actual.starts_with(&required_prefix) {
        println!("toolchain verified: {actual}");
        0
    } else {
        eprintln!(
            "toolchain version mismatch: expected prefix `{required_prefix}`, got `{actual}`"
        );
        1
    }
}

fn lock_check() -> i32 {
    let root = workspace_root();
    let violations = arch::check_lockfile(&root.join("Cargo.lock"));
    if violations.is_empty() {
        println!("Cargo.lock 卫生检查通过：{}", root.display());
        0
    } else {
        eprintln!("Cargo.lock 卫生检查失败（{} 条）：", violations.len());
        for violation in &violations {
            eprintln!("  - {violation}");
        }
        1
    }
}

fn run_doc() -> i32 {
    run_with_env(
        &["doc", "--workspace", "--no-deps", "--locked"],
        false,
        &[("RUSTDOCFLAGS", "-D warnings")],
    )
}

fn run(args: &[&str], block_external_egress: bool) -> i32 {
    run_with_env(args, block_external_egress, &[])
}

fn run_with_env(args: &[&str], block_external_egress: bool, extra_env: &[(&str, &str)]) -> i32 {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    println!("+ {cargo} {}", args.join(" "));
    let mut cmd = Command::new(&cargo);
    cmd.args(args).current_dir(workspace_root());
    if block_external_egress {
        cmd.env("CORIN_TEST_BLOCK_EXTERNAL_EGRESS", "1");
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    match cmd.status() {
        Ok(status) => status.code().unwrap_or(1),
        Err(err) => {
            eprintln!("failed to spawn {cargo}: {err}");
            1
        }
    }
}

pub(crate) fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")))
}

#[cfg(test)]
mod tests {
    use super::{normalize_exit_code_byte, normalize_windows_verbatim_path};
    use std::path::PathBuf;

    #[test]
    fn exit_code_normalization_never_clamps_negative_ntstatus_to_zero() {
        assert_eq!(normalize_exit_code_byte(0), 0);
        assert_eq!(normalize_exit_code_byte(1), 1);
        assert_eq!(normalize_exit_code_byte(2), 2);
        assert_eq!(normalize_exit_code_byte(255), 255);
        assert_eq!(normalize_exit_code_byte(256), 1);
        assert_eq!(normalize_exit_code_byte(-1), 1);
        assert_eq!(normalize_exit_code_byte(0xC000_0005_u32 as i32), 1);
        assert_eq!(normalize_exit_code_byte(0xC000_00FD_u32 as i32), 1);
        assert_eq!(normalize_exit_code_byte(i32::MIN), 1);
    }

    #[test]
    fn normalize_windows_verbatim_path_handles_unc_and_drive_prefixes() {
        assert_eq!(
            normalize_windows_verbatim_path(PathBuf::from(r"\\?\UNC\server\share\elfin")),
            PathBuf::from(r"\\server\share\elfin")
        );
        assert_eq!(
            normalize_windows_verbatim_path(PathBuf::from(r"\\?\unc\server\share\elfin")),
            PathBuf::from(r"\\server\share\elfin")
        );
        assert_eq!(
            normalize_windows_verbatim_path(PathBuf::from(r"\\?\E:\code\elfin")),
            PathBuf::from(r"E:\code\elfin")
        );
        assert_eq!(
            normalize_windows_verbatim_path(PathBuf::from(r"E:\code\elfin")),
            PathBuf::from(r"E:\code\elfin")
        );
    }
}
