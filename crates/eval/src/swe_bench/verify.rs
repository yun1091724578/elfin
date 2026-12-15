use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::Ordering;

use super::types::{compact_excerpt, SweTaskSpec, SWE_SEQ};
use crate::worktree::tail_lines;
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub(crate) struct JunitSummary {
    #[serde(default)]
    pub(crate) selection: String,
    #[serde(default)]
    pub(crate) expected: Option<usize>,
    pub(crate) total: usize,
    pub(crate) passed: usize,
    pub(crate) failed: usize,
    #[serde(default)]
    pub(crate) failures: Vec<String>,
}

pub(crate) fn swe_cache_base_dir() -> PathBuf {
    let base = if cfg!(windows) {
        std::env::var("LOCALAPPDATA")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(|s| PathBuf::from(s).join("Temp"))
            .unwrap_or_else(std::env::temp_dir)
    } else {
        std::env::temp_dir()
    };
    let elfin_dir = base.join("elfin_swe_cache");
    let legacy_dir = base.join("corin_swe_cache");
    if !elfin_dir.exists() && legacy_dir.exists() {
        return legacy_dir;
    }
    elfin_dir
}

pub(crate) fn swe_run_root_dir() -> PathBuf {
    let seq = SWE_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = if cfg!(windows) {
        std::env::var("LOCALAPPDATA")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(|s| PathBuf::from(s).join("Temp"))
            .unwrap_or_else(std::env::temp_dir)
    } else {
        std::env::temp_dir()
    };
    base.join(format!("elfin_swe_run_{}_{seq}", std::process::id()))
}

pub(crate) fn venv_python_path(venv_dir: &Path) -> PathBuf {
    if cfg!(windows) {
        venv_dir.join("Scripts").join("python.exe")
    } else {
        venv_dir.join("bin").join("python")
    }
}

fn deps_fingerprint(pkgs: &[&str]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for p in pkgs {
        for &b in p.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

pub(crate) fn ensure_task_cache_sync(spec: &SweTaskSpec) -> Result<(PathBuf, PathBuf), String> {
    let cache_base = swe_cache_base_dir();
    let repo_dir = cache_base.join("repos").join(spec.task_id);
    let deps_tag = deps_fingerprint(spec.pip_packages);
    let venv_dir = cache_base
        .join("venvs")
        .join(format!("{}-{deps_tag:016x}", spec.task_id));
    std::fs::create_dir_all(cache_base.join("repos"))
        .map_err(|e| format!("create swe repos dir: {e}"))?;
    std::fs::create_dir_all(cache_base.join("venvs"))
        .map_err(|e| format!("create swe venvs dir: {e}"))?;

    let head_matches_base = |dir: &Path| -> bool {
        if !dir.join(".git").exists() {
            return false;
        }
        let mut rev_cmd = Command::new("git");
        rev_cmd.current_dir(dir).args(["rev-parse", "HEAD"]);
        crate::proc_exec::run_command_with_timeout(
            &mut rev_cmd,
            std::time::Duration::from_secs(30),
            &format!("git rev-parse {}", spec.task_id),
        )
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .is_some_and(|sha| sha.eq_ignore_ascii_case(spec.base_commit))
    };

    if !head_matches_base(&repo_dir) {
        if !repo_dir.join(".git").exists() {
            let _ = std::fs::remove_dir_all(&repo_dir);
            let mut clone_cmd = Command::new("git");
            clone_cmd
                .args(["clone", "--quiet", spec.repo_url])
                .arg(&repo_dir);
            let out = crate::proc_exec::run_command_with_timeout(
                &mut clone_cmd,
                std::time::Duration::from_secs(300),
                &format!("git clone {}", spec.task_id),
            )?;
            if !out.status.success() {
                let _ = std::fs::remove_dir_all(&repo_dir);
                return Err(format!(
                    "git clone {} failed: {}",
                    spec.task_id,
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
        }
        let mut co_cmd = Command::new("git");
        co_cmd
            .current_dir(&repo_dir)
            .args(["checkout", "--quiet", "-B", "main", spec.base_commit]);
        let co = crate::proc_exec::run_command_with_timeout(
            &mut co_cmd,
            std::time::Duration::from_secs(120),
            &format!("git checkout {}", spec.task_id),
        )?;
        if !co.status.success() || !head_matches_base(&repo_dir) {
            let _ = std::fs::remove_dir_all(&repo_dir);
            return Err(format!(
                "git checkout {} failed: {}",
                spec.task_id,
                String::from_utf8_lossy(&co.stderr)
            ));
        }
        let mut rm_cmd = Command::new("git");
        rm_cmd
            .current_dir(&repo_dir)
            .args(["remote", "remove", "origin"]);
        let _ = crate::proc_exec::run_command_with_timeout(
            &mut rm_cmd,
            std::time::Duration::from_secs(30),
            "git remote remove origin",
        );
    }

    if spec.language == "rust" {
        let target_dir = cache_base.join("cargo_targets").join(spec.task_id);
        std::fs::create_dir_all(&target_dir)
            .map_err(|e| format!("create swe cargo target dir {}: {e}", spec.task_id))?;
        if !spec.cargo_setup_args.is_empty() {
            let mut setup_cmd = Command::new("cargo");
            setup_cmd
                .current_dir(&repo_dir)
                .env("CARGO_TARGET_DIR", &target_dir)
                .args(spec.cargo_setup_args);
            let setup_out = crate::proc_exec::run_command_with_timeout(
                &mut setup_cmd,
                std::time::Duration::from_secs(300),
                &format!("cargo setup {}", spec.task_id),
            )?;
            if !setup_out.status.success() {
                return Err(format!(
                    "cargo setup {} failed: {}",
                    spec.task_id,
                    String::from_utf8_lossy(&setup_out.stderr)
                ));
            }
        }
        return Ok((repo_dir, target_dir));
    }

    let py = venv_python_path(&venv_dir);
    let ready_marker = venv_dir.join(".elfin-deps-ready");
    let expected_marker = spec.pip_packages.join("\n");
    let marker_matches = std::fs::read_to_string(&ready_marker)
        .ok()
        .is_some_and(|actual| actual == expected_marker);
    if !(py.exists() && marker_matches) {
        let _ = std::fs::remove_dir_all(&venv_dir);
        let mut venv_cmd = Command::new("uv");
        venv_cmd.args(["venv", "--quiet"]).arg(&venv_dir);
        let venv_out = crate::proc_exec::run_command_with_timeout(
            &mut venv_cmd,
            std::time::Duration::from_secs(120),
            &format!("uv venv {}", spec.task_id),
        )?;
        if !venv_out.status.success() {
            let _ = std::fs::remove_dir_all(&venv_dir);
            return Err(format!(
                "uv venv {} failed: {}",
                spec.task_id,
                String::from_utf8_lossy(&venv_out.stderr)
            ));
        }
        let mut pip_cmd = Command::new("uv");
        pip_cmd
            .current_dir(&repo_dir)
            .args(["pip", "install", "--quiet", "--python"])
            .arg(&py)
            .args(spec.pip_packages);
        let pip_out = crate::proc_exec::run_command_with_timeout(
            &mut pip_cmd,
            std::time::Duration::from_secs(300),
            &format!("uv pip install {}", spec.task_id),
        )?;
        if !pip_out.status.success() {
            let _ = std::fs::remove_dir_all(&venv_dir);
            return Err(format!(
                "uv pip install {} failed: {}",
                spec.task_id,
                String::from_utf8_lossy(&pip_out.stderr)
            ));
        }
        std::fs::write(&ready_marker, spec.pip_packages.join("\n"))
            .map_err(|e| format!("write venv ready marker {}: {e}", spec.task_id))?;
    }

    Ok((repo_dir, venv_dir))
}

/// Installed entry points and .pth files belong to one checkout. Never
/// repoint the shared dependency cache (or the agent's copy) to a candidate.
pub(crate) fn workspace_env(language: &str, cache: &Path, ws: &Path) -> Result<PathBuf, String> {
    if language == "rust" {
        return Ok(cache.to_path_buf());
    }
    let env = ws.with_extension("venv");
    if let Some(dir) = env.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let mut cmd = Command::new(venv_python_path(cache));
    cmd.args(["-I","-S","-c","import os,shutil,sys; shutil.copytree(sys.argv[1],sys.argv[2],symlinks=os.name!='nt',ignore=shutil.ignore_patterns('__pycache__'))"])
        .arg(cache).arg(&env);
    let out = crate::proc_exec::run_command_with_timeout(
        &mut cmd,
        std::time::Duration::from_secs(120),
        "copy workspace dependencies",
    )?;
    if !out.status.success() {
        return Err(format!(
            "copy dependencies: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(env)
}

pub(crate) fn prepare_isolated_ws_sync(
    language: &str,
    cached_repo: &Path,
    venv_dir: &Path,
    ws_dir: &Path,
) -> Result<(), String> {
    clone_workspace(cached_repo, ws_dir)?;
    if language == "rust" {
        return Ok(());
    }
    install_editable(venv_dir, ws_dir)
}

fn clone_workspace(cached_repo: &Path, ws_dir: &Path) -> Result<(), String> {
    if let Some(parent) = ws_dir.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create parent ws: {e}"))?;
    }
    let mut clone_cmd = Command::new("git");
    clone_cmd
        .args(["clone", "--quiet", "--no-hardlinks"])
        .arg(cached_repo)
        .arg(ws_dir);
    let clone_out = crate::proc_exec::run_command_with_timeout(
        &mut clone_cmd,
        std::time::Duration::from_secs(120),
        "git clone local ws",
    )?;
    if !clone_out.status.success() {
        return Err(format!(
            "git clone local ws failed: {}",
            String::from_utf8_lossy(&clone_out.stderr)
        ));
    }
    Ok(())
}

fn install_editable(venv_dir: &Path, ws_dir: &Path) -> Result<(), String> {
    let py = venv_python_path(venv_dir);
    let mut pip_cmd = Command::new("uv");
    pip_cmd
        .args([
            "pip",
            "install",
            "--quiet",
            "--python",
            py.to_string_lossy().as_ref(),
            "--offline",
            "--no-deps",
            "--no-build-isolation",
            "-e",
        ])
        .arg(ws_dir);
    let pip_out = crate::proc_exec::run_command_with_timeout(
        &mut pip_cmd,
        std::time::Duration::from_secs(180),
        "uv editable install ws",
    )?;
    if !pip_out.status.success() {
        return Err(format!(
            "uv editable install failed: {}",
            String::from_utf8_lossy(&pip_out.stderr)
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
struct Manifest {
    base_commit: String,
    f2p_node_ids: Vec<String>,
    p2p_node_ids: Vec<String>,
}

impl Manifest {
    /// Catch stale task definitions before making a model request. Only the
    /// public base test paths enter the prompt, never the verifier's nodes.
    fn validate(&self, spec: &SweTaskSpec) -> Result<(), String> {
        let covers = |paths: &[&str], node: &str| {
            paths.iter().any(|path| {
                let module = path
                    .trim_end_matches('/')
                    .trim_end_matches(".py")
                    .replace('/', ".");
                node.strip_prefix(&module)
                    .is_some_and(|suffix| suffix.starts_with('.'))
            })
        };
        if self.base_commit != spec.base_commit
            || self.f2p_node_ids.is_empty()
            || !self
                .f2p_node_ids
                .iter()
                .all(|node| covers(spec.new_test_paths, node))
            || !self
                .p2p_node_ids
                .iter()
                .any(|node| covers(spec.base_test_paths, node))
        {
            return Err(format!("{}: incompatible manifest revision or test paths. Select all feature modules and at least one regression module",spec.task_id));
        }
        Ok(())
    }
}

pub(crate) fn validate_sample(spec: &SweTaskSpec, root: &Path) -> Result<(), String> {
    if spec.language != "python" {
        return Ok(());
    }
    let path = root.join(spec.task_id).join("tests/config.json");
    let bytes = std::fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let manifest: Manifest =
        serde_json::from_slice(&bytes).map_err(|e| format!("parse {}: {e}", path.display()))?;
    manifest.validate(spec)
}

pub(crate) fn read_instruction_sync(tasks_root: &Path, task_id: &str) -> Result<String, String> {
    let p = tasks_root.join(task_id).join("instruction.md");
    std::fs::read_to_string(&p).map_err(|e| format!("read {}: {e}", p.display()))
}

fn is_excluded_patch_artifact(rel_path: &str) -> bool {
    rel_path.split(['/', '\\']).any(|seg| {
        matches!(
            seg,
            "__pycache__" | ".pytest_cache" | "htmlcov" | "coverage.xml" | "target"
        ) || seg.ends_with(".pyc")
            || seg.ends_with(".egg-info")
    })
}

struct TempPathspecFile(PathBuf);

impl Drop for TempPathspecFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Use the immutable revision we actually observed. Never stage untracked
/// files or include changes made after that commit in a delivery verdict.
pub(super) fn submitted_patch(workspace: &Path, base: &str, head: &str) -> Result<String, String> {
    let git = |args: &[&str]| {
        let mut cmd = Command::new("git");
        cmd.current_dir(workspace)
            .args(["--no-replace-objects", "--no-optional-locks"])
            .args(args);
        let result = crate::proc_exec::run_command_with_timeout(
            &mut cmd,
            std::time::Duration::from_secs(60),
            "git submitted revision",
        )?;
        if !result.status.success() {
            return Err(format!(
                "cannot verify submitted revision ({})",
                result.status
            ));
        }
        String::from_utf8(result.stdout).map_err(|err| err.to_string())
    };
    git(&["merge-base", "--is-ancestor", base, head])?;
    git(&[
        "diff",
        "--binary",
        "--no-ext-diff",
        "--no-textconv",
        base,
        head,
        "--",
    ])
}

pub(crate) fn extract_agent_patch_sync(
    agent_ws: &Path,
    base_commit: &str,
) -> Result<String, String> {
    // 1. Discover untracked files respecting `.gitignore` (`--exclude-standard`), so ignored
    //    directories such as `.pytest_cache` or `__pycache__` NEVER trigger `git add -N` errors.
    let mut ls_cmd = Command::new("git");
    ls_cmd
        .current_dir(agent_ws)
        .args(["ls-files", "--others", "--exclude-standard", "-z"]);
    let ls_out = crate::proc_exec::run_command_with_timeout(
        &mut ls_cmd,
        std::time::Duration::from_secs(60),
        "git ls-files untracked agent_ws",
    )?;
    if !ls_out.status.success() {
        return Err(format!(
            "git ls-files failed: {}",
            String::from_utf8_lossy(&ls_out.stderr)
        ));
    }

    // 2. Also filter un-gitignored cache/build artifacts before staging intent-to-add (`-N`).
    let mut pathspec_nul = Vec::new();
    for raw_entry in ls_out.stdout.split(|&b| b == 0) {
        if raw_entry.is_empty() {
            continue;
        }
        let rel = String::from_utf8_lossy(raw_entry);
        if is_excluded_patch_artifact(&rel) {
            continue;
        }
        pathspec_nul.extend_from_slice(raw_entry);
        pathspec_nul.push(0);
    }

    if !pathspec_nul.is_empty() {
        let seq = super::types::SWE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let spec_file = TempPathspecFile(
            std::env::temp_dir().join(format!("elfin_swe_addn_{}_{seq}.nul", std::process::id())),
        );
        std::fs::write(&spec_file.0, &pathspec_nul)
            .map_err(|e| format!("write git add -N pathspec: {e}"))?;
        let mut add_cmd = Command::new("git");
        add_cmd
            .current_dir(agent_ws)
            .args(["add", "-N", "--pathspec-file-nul"])
            .arg(format!("--pathspec-from-file={}", spec_file.0.display()));
        let staged = crate::proc_exec::run_command_with_timeout(
            &mut add_cmd,
            std::time::Duration::from_secs(60),
            "git add -N agent_ws",
        )?;
        if !staged.status.success() {
            return Err(format!(
                "git add -N failed: {}",
                String::from_utf8_lossy(&staged.stderr)
            ));
        }
    }

    let mut diff_cmd = Command::new("git");
    diff_cmd
        .current_dir(agent_ws)
        .args(["diff", "--binary", base_commit]);
    let out = crate::proc_exec::run_command_with_timeout(
        &mut diff_cmd,
        std::time::Duration::from_secs(60),
        "git diff agent_ws",
    )?;
    if !out.status.success() {
        return Err(format!(
            "git diff failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    String::from_utf8(out.stdout).map_err(|e| format!("non-UTF-8 git patch: {e}"))
}

pub(crate) fn extract_patch_target_paths(patch: &str) -> Vec<String> {
    let mut paths = BTreeSet::new();
    for raw_line in patch.lines() {
        let line = raw_line.trim_end_matches('\r');
        let rest = if let Some(p) = line.strip_prefix("--- a/") {
            Some(p)
        } else {
            line.strip_prefix("+++ b/")
        };
        if let Some(p) = rest {
            let clean = p.split('\t').next().unwrap_or(p).trim();
            if !clean.is_empty() && clean != "/dev/null" && clean != "test.sh" {
                paths.insert(clean.to_string());
            }
        }
    }
    paths.into_iter().collect()
}

pub(crate) fn parse_cargo_test_output(stdout: &str, stderr: &str, exit_ok: bool) -> JunitSummary {
    let mut collected = Vec::new();
    let mut total = 0usize;
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut failures = Vec::new();
    for line in stdout.lines().chain(stderr.lines()) {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("test ") else {
            continue;
        };
        if let Some(name) = rest.strip_suffix(" ... ok") {
            collected.push(name);
            total += 1;
            passed += 1;
        } else if let Some(name) = rest.strip_suffix(" ... FAILED") {
            collected.push(name);
            total += 1;
            failed += 1;
            if failures.len() < 15 {
                failures.push(format!("{name}: FAILED"));
            }
        }
    }
    if !exit_ok && failed == 0 {
        let err_tail = tail_lines(
            if stderr.trim().is_empty() {
                stdout
            } else {
                stderr
            },
            8,
        );
        total += 1;
        failed += 1;
        failures.push(format!(
            "cargo test failed: {}",
            compact_excerpt(&err_tail, 200)
        ));
    }
    collected.sort_unstable();
    JunitSummary {
        selection: format!(
            "fnv64-{:016x}",
            elfin_ir::ToolExecutionScope::fingerprint(&serde_json::json!(collected).to_string())
        ),
        expected: None,
        total,
        passed,
        failed,
        failures,
    }
}

pub(crate) fn is_test_or_scaffold_path(rel_path: &str, language: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    let trimmed = norm.trim_start_matches("./");
    if trimmed.is_empty() {
        return false;
    }
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts
        .iter()
        .any(|seg| matches!(*seg, "tests" | "test" | "testing" | "__tests__"))
    {
        return true;
    }
    let file_name = parts.last().copied().unwrap_or("").to_ascii_lowercase();
    if matches!(
        file_name.as_str(),
        "conftest.py"
            | "pytest.ini"
            | ".pytest.ini"
            | "tox.ini"
            | "pyproject.toml"
            | "setup.py"
            | "test.sh"
    ) {
        return true;
    }
    if language == "rust" {
        return trimmed.starts_with("tests/")
            || trimmed.starts_with("benches/")
            || matches!(file_name.as_str(), "cargo.toml" | "cargo.lock");
    }
    // Production modules may follow a runner's test naming convention.
    // Restore actual test paths from the task and test patch below.
    false
}

fn restore_verifier_inputs(ws: &Path, spec: &SweTaskSpec, tests: &str) -> Result<(), String> {
    let git = |args: &[&str]| {
        let mut cmd = Command::new("git");
        cmd.current_dir(ws).arg("--literal-pathspecs").args(args);
        let out = crate::proc_exec::run_command_with_timeout(
            &mut cmd,
            std::time::Duration::from_secs(60),
            "prepare verification index",
        )?;
        if !out.status.success() {
            return Err(format!(
                "prepare verification index: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        String::from_utf8(out.stdout).map_err(|e| e.to_string())
    };
    git(&["add", "-f", "-A", "--", "."])?;
    let changed = git(&[
        "diff",
        "--cached",
        "--no-renames",
        "--name-only",
        "-z",
        spec.base_commit,
        "--",
    ])?;
    let protected = extract_patch_target_paths(tests);
    // Only act on paths Git reports as actually modified, including newly
    // added and deleted files. A missing path in the test patch is normal.
    for path in changed.split_terminator('\0') {
        if is_test_or_scaffold_path(path, spec.language)
            || protected.iter().any(|p| p == path)
            || spec
                .new_test_paths
                .iter()
                .chain(spec.base_test_paths)
                .any(|p| Path::new(path).starts_with(p))
        {
            git(&[
                "restore",
                "--source",
                spec.base_commit,
                "--staged",
                "--worktree",
                "--",
                path,
            ])?;
        }
    }
    Ok(())
}

pub(crate) fn verify_patch_in_pristine_ws_sync(
    spec: &SweTaskSpec,
    tasks_root: &Path,
    cached_repo: &Path,
    venv_dir: &Path,
    verify_ws: &Path,
    patch_text: &str,
    full_manifest: bool,
) -> Result<(JunitSummary, JunitSummary), String> {
    clone_workspace(cached_repo, verify_ws)?;
    let env = workspace_env(spec.language, venv_dir, verify_ws)?;
    let venv_dir = env.as_path();
    if !patch_text.trim().is_empty() {
        let patch_file = verify_ws.join(".elfin_model.patch");
        std::fs::write(&patch_file, patch_text).map_err(|e| format!("write model patch: {e}"))?;
        let mut apply_cmd = Command::new("git");
        apply_cmd
            .current_dir(verify_ws)
            .args(["apply", "--whitespace=nowarn"])
            .arg(&patch_file);
        let apply_out = crate::proc_exec::run_command_with_timeout(
            &mut apply_cmd,
            std::time::Duration::from_secs(60),
            "git apply model patch",
        )?;
        let _ = std::fs::remove_file(&patch_file);
        if !apply_out.status.success() {
            return Err(format!(
                "model patch failed to apply cleanly: {}",
                String::from_utf8_lossy(&apply_out.stderr)
            ));
        }
    }

    let heldout_patch = tasks_root
        .join(spec.task_id)
        .join("tests")
        .join("test.patch");
    let heldout_patch_raw = std::fs::read_to_string(&heldout_patch)
        .map_err(|e| format!("read {}: {e}", heldout_patch.display()))?;

    restore_verifier_inputs(verify_ws, spec, &heldout_patch_raw)?;
    if spec.language != "rust" {
        // Build plugin entry points from the candidate, never from the preimage.
        install_editable(venv_dir, verify_ws)?;
    }

    let mut test_apply_cmd = Command::new("git");
    test_apply_cmd
        .current_dir(verify_ws)
        .args(["apply", "--exclude=test.sh", "--whitespace=nowarn"])
        .arg(&heldout_patch);
    let test_apply = crate::proc_exec::run_command_with_timeout(
        &mut test_apply_cmd,
        std::time::Duration::from_secs(60),
        "git apply heldout test.patch",
    )?;
    if !test_apply.status.success() {
        return Err(format!(
            "heldout test.patch apply failed: {}",
            String::from_utf8_lossy(&test_apply.stderr)
        ));
    }

    if spec.language == "rust" {
        let mut new_cmd = Command::new("cargo");
        new_cmd
            .current_dir(verify_ws)
            .env("CARGO_TARGET_DIR", venv_dir)
            .args(spec.cargo_new_args);
        let new_out = crate::proc_exec::run_command_with_timeout(
            &mut new_cmd,
            std::time::Duration::from_secs(180),
            &format!("cargo new tests {}", spec.task_id),
        )?;
        let f2p = parse_cargo_test_output(
            &String::from_utf8_lossy(&new_out.stdout),
            &String::from_utf8_lossy(&new_out.stderr),
            new_out.status.success(),
        );

        let mut base_cmd = Command::new("cargo");
        base_cmd
            .current_dir(verify_ws)
            .env("CARGO_TARGET_DIR", venv_dir)
            .args(spec.cargo_base_args);
        let base_out = crate::proc_exec::run_command_with_timeout(
            &mut base_cmd,
            std::time::Duration::from_secs(180),
            &format!("cargo base tests {}", spec.task_id),
        )?;
        let p2p = parse_cargo_test_output(
            &String::from_utf8_lossy(&base_out.stdout),
            &String::from_utf8_lossy(&base_out.stderr),
            base_out.status.success(),
        );
        return Ok((f2p, p2p));
    }

    let py = venv_python_path(venv_dir);
    let config = heldout_patch.with_file_name("config.json");
    let reports = verify_ws.with_file_name("reports");
    std::fs::create_dir(&reports).map_err(|e| format!("create fresh reports: {e}"))?;
    for (group, paths) in [("new", spec.new_test_paths), ("base", spec.base_test_paths)] {
        let xml = reports.join(format!("{group}.xml"));
        let mut cmd = Command::new(&py);
        cmd.current_dir(verify_ws)
            .env("PYTHONUTF8", "1")
            .args([
                "-m",
                "pytest",
                "-q",
                "-o",
                "addopts=",
                "-p",
                "no:cacheprovider",
            ])
            .arg(format!("--junitxml={}", xml.display()));
        if !(full_manifest && group == "base") {
            cmd.args(paths);
        }
        let out = crate::proc_exec::run_command_with_timeout(
            &mut cmd,
            std::time::Duration::from_secs(360),
            &format!("pytest {group} tests {}", spec.task_id),
        )?;
        // pytest 1 means tests failed. Other failures (including collection
        // errors) can leave a partial green XML file behind.
        if !matches!(out.status.code(), Some(0 | 1)) || !xml.is_file() {
            return Err(format!(
                "pytest {group} incomplete ({}): {} {}",
                out.status,
                tail_lines(&String::from_utf8_lossy(&out.stdout), 4),
                tail_lines(&String::from_utf8_lossy(&out.stderr), 4)
            ));
        }
        std::fs::write(
            xml.with_extension("exit"),
            if out.status.success() { "0" } else { "1" },
        )
        .map_err(|e| e.to_string())?;
    }
    let mut cmd = Command::new(&py);
    cmd.args(["-I", "-S", "-X", "utf8", "-c", include_str!("junit.py")])
        .arg(config)
        .arg(reports)
        .arg(spec.base_commit);
    let out = crate::proc_exec::run_command_with_timeout(
        &mut cmd,
        std::time::Duration::from_secs(60),
        "parse junit xml",
    )?;
    if !out.status.success() {
        return Err(format!(
            "junit parser failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    serde_json::from_slice(&out.stdout).map_err(|e| format!("invalid JUnit results: {e}"))
}

pub(crate) fn cleanup_dir_sync(path: &Path) {
    let _ = std::fs::remove_dir_all(path);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preflight_rejects_unrelated_regression_files_and_partial_feature_sets() {
        let mut spec = super::super::types::VERIFIED_DEEPSWE_TASKS[0].clone();
        spec.base_test_paths = &["tests/test_existing.py"];
        spec.new_test_paths = &["tests/test_delta.py"];
        let mut manifest = Manifest {
            base_commit: spec.base_commit.into(),
            f2p_node_ids: vec!["tests.test_delta.Test.test_new".into()],
            p2p_node_ids: vec!["tests.test_existing_more.test_old".into()],
        };
        assert!(manifest.validate(&spec).is_err());
        manifest
            .p2p_node_ids
            .push("tests.test_existing.test_old".into());
        assert!(manifest.validate(&spec).is_ok());
        manifest
            .f2p_node_ids
            .push("tests.test_other.test_more".into());
        assert!(manifest.validate(&spec).is_err());
    }

    #[test]
    fn parse_cargo_test_output_counts_nonzero_exit_as_failure_even_after_passing_tests() {
        let stdout = "test alpha ... ok\ntest beta ... ok\n";
        let stderr = "error: test process aborted with signal 11\n";
        let summary = parse_cargo_test_output(stdout, stderr, false);
        assert_eq!(summary.passed, 2);
        assert_eq!(summary.failed, 1);
        assert_eq!(summary.total, 3);
        assert!(summary
            .failures
            .iter()
            .any(|f| f.contains("cargo test failed")));
    }
}
