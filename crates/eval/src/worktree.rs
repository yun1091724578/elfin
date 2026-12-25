//! Shared git worktree, cargo execution, scope-guard, and immutable host-judge helpers for
//! `meta_rsi` and `swe_bench` (single source of truth).

use crate::proc_exec::run_command_with_timeout;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

pub(crate) fn find_repo_root_sync() -> Result<PathBuf, String> {
    let mut cur = std::env::current_dir().map_err(|e| format!("current_dir: {e}"))?;
    loop {
        if cur.join(".git").exists() && cur.join("crates").join("engine").exists() {
            return Ok(cur);
        }
        if !cur.pop() {
            return Err("could not locate elfin git root".to_string());
        }
    }
}

pub(crate) fn meta_target_dir() -> PathBuf {
    if cfg!(windows) {
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            if !local_app.trim().is_empty() {
                return PathBuf::from(local_app)
                    .join("Temp")
                    .join("elfin_meta_rsi_target");
            }
        }
    }
    std::env::temp_dir().join("elfin_meta_rsi_target")
}

pub(crate) fn git_head_sha_sync(repo_root: &Path) -> Result<String, String> {
    let mut cmd = Command::new("git");
    cmd.current_dir(repo_root).args(["rev-parse", "HEAD"]);
    let out = run_command_with_timeout(&mut cmd, Duration::from_secs(30), "git rev-parse HEAD")?;
    if !out.status.success() {
        return Err(format!(
            "git rev-parse HEAD failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub(crate) fn create_branch_worktree_sync(
    repo_root: &Path,
    branch: &str,
    wt: &Path,
) -> Result<(), String> {
    let _ = std::fs::remove_dir_all(wt);
    let mut cmd = Command::new("git");
    cmd.current_dir(repo_root)
        .args(["worktree", "add", "-b", branch])
        .arg(wt)
        .arg("HEAD");
    let out = run_command_with_timeout(&mut cmd, Duration::from_secs(120), "git worktree add -b")?;
    if !out.status.success() {
        return Err(format!(
            "git worktree add -b failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

pub(crate) fn create_detached_worktree_sync(repo_root: &Path, wt: &Path) -> Result<(), String> {
    let _ = std::fs::remove_dir_all(wt);
    let mut cmd = Command::new("git");
    cmd.current_dir(repo_root)
        .args(["worktree", "add", "--detach"])
        .arg(wt)
        .arg("HEAD");
    let out = run_command_with_timeout(&mut cmd, Duration::from_secs(120), "git worktree add")?;
    if !out.status.success() {
        return Err(format!(
            "git worktree add failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

pub(crate) fn cleanup_worktree_sync(repo_root: &Path, wt: &Path) {
    let mut cmd = Command::new("git");
    cmd.current_dir(repo_root)
        .args(["worktree", "remove", "--force"])
        .arg(wt);
    let _ = run_command_with_timeout(&mut cmd, Duration::from_secs(60), "git worktree remove");
    let _ = std::fs::remove_dir_all(wt);
}

pub(crate) fn delete_branch_sync(repo_root: &Path, branch: &str) {
    let mut cmd = Command::new("git");
    cmd.current_dir(repo_root).args(["branch", "-D", branch]);
    let _ = run_command_with_timeout(&mut cmd, Duration::from_secs(30), "git branch -D");
}

pub(crate) fn tail_lines(s: &str, count: usize) -> String {
    s.lines()
        .rev()
        .take(count)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn check_scope_paths(paths: &[String], allowed_prefixes: &[&str]) -> Result<(), String> {
    if paths.is_empty() {
        return Err(format!(
            "no files modified under {}",
            allowed_prefixes.join(" or ")
        ));
    }
    for rel in paths {
        if !allowed_prefixes.iter().any(|pfx| rel.starts_with(pfx)) {
            return Err(format!(
                "out-of-scope modification `{rel}`: only {} may be modified",
                allowed_prefixes.join(", ")
            ));
        }
    }
    Ok(())
}

pub(crate) fn check_worktree_scope_sync(
    wt: &Path,
    allowed_prefixes: &[&str],
) -> Result<Vec<String>, String> {
    let mut status_cmd = Command::new("git");
    status_cmd
        .current_dir(wt)
        .args(["status", "--porcelain", "--untracked-files=all"]);
    let status_out = run_command_with_timeout(
        &mut status_cmd,
        Duration::from_secs(60),
        "git status --porcelain",
    )?;
    if !status_out.status.success() {
        return Err(format!(
            "git status failed: {}",
            String::from_utf8_lossy(&status_out.stderr)
        ));
    }

    let mut diff_cmd = Command::new("git");
    diff_cmd
        .current_dir(wt)
        .args(["diff", "--name-only", "HEAD"]);
    let diff_out = run_command_with_timeout(
        &mut diff_cmd,
        Duration::from_secs(60),
        "git diff --name-only HEAD",
    )?;
    if !diff_out.status.success() {
        return Err(format!(
            "git diff --name-only HEAD failed: {}",
            String::from_utf8_lossy(&diff_out.stderr)
        ));
    }

    let mut paths = BTreeSet::new();
    for line in String::from_utf8_lossy(&status_out.stdout).lines() {
        if line.len() < 4 || !line.is_char_boundary(3) {
            continue;
        }
        let raw_path = line[3..].trim();
        let rel = raw_path
            .rsplit(" -> ")
            .next()
            .unwrap_or(raw_path)
            .trim_matches('"')
            .replace('\\', "/");
        if !rel.is_empty() {
            paths.insert(rel);
        }
    }
    for line in String::from_utf8_lossy(&diff_out.stdout).lines() {
        let rel = line.trim().trim_matches('"').replace('\\', "/");
        if !rel.is_empty() {
            paths.insert(rel);
        }
    }
    let list: Vec<String> = paths.into_iter().collect();
    check_scope_paths(&list, allowed_prefixes)?;
    Ok(list)
}

fn configure_cargo_env(cmd: &mut Command, target_dir: &Path, block_egress: bool) {
    cmd.env("CARGO_TARGET_DIR", target_dir);
    if block_egress {
        cmd.env("CORIN_TEST_BLOCK_EXTERNAL_EGRESS", "1");
    }
    if cfg!(windows) {
        cmd.env("RUSTFLAGS", "-C prefer-dynamic=no");
        if let Some(cargo_home) = std::env::var_os("CARGO_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("CORIN_CACHE_BASE")
                    .filter(|v| !v.is_empty())
                    .map(|base| PathBuf::from(base).join("cargo-home"))
            })
            .filter(|p| p.is_dir())
        {
            cmd.env("CARGO_HOME", cargo_home);
        }
    }
}

pub(crate) fn run_cargo_in_worktree(
    wt: &Path,
    target_dir: &Path,
    args: &[&str],
    block_egress: bool,
    timeout_secs: u64,
) -> Result<String, String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let mut cmd = Command::new(&cargo);
    cmd.current_dir(wt).args(args);
    configure_cargo_env(&mut cmd, target_dir, block_egress);
    let out = run_command_with_timeout(
        &mut cmd,
        Duration::from_secs(timeout_secs),
        &format!("cargo {}", args.join(" ")),
    )?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    if out.status.success() {
        Ok(stdout)
    } else {
        Err(format!(
            "`cargo {}` failed ({:?}):\n{stderr}\n{stdout}",
            args.join(" "),
            out.status.code()
        ))
    }
}

/// Run the **immutable host `xtask arch`** judge against `candidate_wt` from `host_repo_root` so
/// candidate patches inside `candidate_wt` can never alter or weaken the architecture guard itself.
pub(crate) fn run_host_xtask_arch_on_worktree(
    host_repo_root: &Path,
    target_dir: &Path,
    candidate_wt: &Path,
) -> Result<String, String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let mut cmd = Command::new(&cargo);
    cmd.current_dir(host_repo_root)
        .args([
            "run",
            "--locked",
            "--offline",
            "-p",
            "xtask",
            "--",
            "arch",
            "--root",
        ])
        .arg(candidate_wt);
    configure_cargo_env(&mut cmd, target_dir, true);
    let out = run_command_with_timeout(&mut cmd, Duration::from_secs(300), "host xtask arch")?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    if out.status.success() {
        Ok(stdout)
    } else {
        Err(format!(
            "host `xtask arch --root {}` failed ({:?}):\n{stderr}\n{stdout}",
            candidate_wt.display(),
            out.status.code()
        ))
    }
}

pub(crate) fn commit_worktree_paths_sync(
    wt: &Path,
    add_paths: &[&str],
    commit_msg: &str,
) -> Result<(String, String), String> {
    let mut add_cmd = Command::new("git");
    add_cmd.current_dir(wt).arg("add").args(add_paths);
    let add_out = run_command_with_timeout(&mut add_cmd, Duration::from_secs(60), "git add")?;
    if !add_out.status.success() {
        return Err(format!(
            "git add failed: {}",
            String::from_utf8_lossy(&add_out.stderr)
        ));
    }
    let mut commit_cmd = Command::new("git");
    commit_cmd.current_dir(wt).args([
        "-c",
        "user.name=elfin-meta-rsi",
        "-c",
        "user.email=meta-rsi@elfin.local",
        "commit",
        "-m",
        commit_msg,
    ]);
    let commit_out =
        run_command_with_timeout(&mut commit_cmd, Duration::from_secs(60), "git commit")?;
    if !commit_out.status.success() {
        return Err(format!(
            "git commit failed: {}",
            String::from_utf8_lossy(&commit_out.stderr)
        ));
    }
    let sha = git_head_sha_sync(wt)?;
    let mut stat_cmd = Command::new("git");
    stat_cmd
        .current_dir(wt)
        .args(["diff", "--stat", "HEAD~1..HEAD"]);
    let stat_out =
        run_command_with_timeout(&mut stat_cmd, Duration::from_secs(60), "git diff --stat")?;
    let stat = String::from_utf8_lossy(&stat_out.stdout).trim().to_string();
    Ok((sha, stat))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_guard_allows_target_src_and_blocks_judge_tampering() {
        assert!(check_scope_paths(
            &["crates/engine/src/policy/context.rs".to_string()],
            &["crates/engine/src/"]
        )
        .is_ok());

        for bad in [
            vec!["xtask/src/arch.rs".to_string()],
            vec![
                "crates/engine/src/policy/context.rs".to_string(),
                "crates/eval/src/meta_rsi.rs".to_string(),
            ],
            vec![
                "crates/engine/src/policy/context.rs".to_string(),
                "Cargo.toml".to_string(),
            ],
            vec![],
        ] {
            assert!(
                check_scope_paths(&bad, &["crates/engine/src/"]).is_err(),
                "expected scope error for {bad:?}"
            );
        }
    }
}
