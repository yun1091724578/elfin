//! Workspace build & architecture governance runner: `cargo run -p xtask -- <command>`.

use std::path::PathBuf;
use std::process::{Command, ExitCode};

mod arch;

const USAGE: &str = "\
cargo run -p xtask -- <command>

Commands:
  arch         Run all architecture & supply-chain guards (crate DAG, Tier-0 purity,
               adapter AST boundaries, production spawn inventory, Cargo.lock hygiene,
               rust-toolchain pin, GitHub Actions SHA & permissions)
  lock-check   Run only the Cargo.lock Windows-GNU hygiene guard
  fmt          cargo fmt --all -- --check
  test         cargo test --workspace --locked (with CORDIS_TEST_BLOCK_EXTERNAL_EGRESS=1)
  clippy       cargo clippy --workspace --all-targets --locked -- -D warnings
  ci           fmt + arch + test + clippy
";

fn main() -> ExitCode {
    let command = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "help".to_string());
    let code = match command.as_str() {
        "arch" => arch_check(),
        "lock-check" => lock_check(),
        "fmt" => run(&["fmt", "--all", "--", "--check"], false),
        "test" => run(&["test", "--workspace", "--locked"], true),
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
    ExitCode::from(code.clamp(0, 255) as u8)
}

fn ci() -> i32 {
    for step in [
        || run(&["fmt", "--all", "--", "--check"], false),
        arch_check,
        || run(&["test", "--workspace", "--locked"], true),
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

fn arch_check() -> i32 {
    let root = workspace_root();
    let violations = arch::check_repo(&root);
    if violations.is_empty() {
        println!("cordis-agent 架构与供应链守卫通过：{}", root.display());
        0
    } else {
        eprintln!(
            "cordis-agent 架构与供应链守卫失败（{} 条）：",
            violations.len()
        );
        for violation in &violations {
            eprintln!("  - {violation}");
        }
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

fn run(args: &[&str], block_external_egress: bool) -> i32 {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    println!("+ {cargo} {}", args.join(" "));
    let mut cmd = Command::new(&cargo);
    cmd.args(args).current_dir(workspace_root());
    if block_external_egress {
        cmd.env("CORDIS_TEST_BLOCK_EXTERNAL_EGRESS", "1");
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
        .expect("xtask must sit directly under workspace root")
        .to_path_buf()
}
