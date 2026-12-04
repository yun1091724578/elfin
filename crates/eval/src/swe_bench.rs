//! Zero-Docker native DeepSWE task-success-rate evaluator (`--swe-eval`) and
//! Task-Success-Rate Second-Order Meta-RSI loop (`--swe-meta-rsi`) optimizing
//! `cordis-agent`'s own `crates/tools/src/**` and `crates/engine/src/**`.
//!
//! Architecture & hygiene invariants:
//! - All filesystem, `git`, `uv`, `pytest`, and `cargo` calls execute inside top-level
//!   synchronous helpers offloaded via `cordis_process::run_blocking_io`.
//! - Zero `.spawn()` / `tokio::spawn()` / `tokio::task::spawn_blocking()` calls.

use cordis::core::{App, CancelToken};
use cordis_agent_engine::{
    EnginePlugin, EngineService, RunRequest, SessionApprovalPlugin, SessionApprovalService,
    TurnBudget,
};
use cordis_agent_provider::ProviderPlugin;
use cordis_agent_tools::ToolsPlugin;
use cordis_process::run_blocking_io;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use crate::meta_rsi::LongHorizonReport;
use crate::rsi::LiveRsiConfig;

static SWE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SweSplit {
    All,
    Dev,
    Heldout,
}

#[derive(Debug, Clone)]
pub struct SweTaskSpec {
    pub task_id: &'static str,
    pub split: &'static str,
    pub language: &'static str,
    pub repo_url: &'static str,
    pub base_commit: &'static str,
    pub pip_packages: &'static [&'static str],
    pub new_test_paths: &'static [&'static str],
    pub base_test_paths: &'static [&'static str],
}

pub const VERIFIED_DEEPSWE_TASKS: &[SweTaskSpec] = &[
    SweTaskSpec {
        task_id: "vulture-persistent-analysis-cache",
        split: "dev",
        language: "python",
        repo_url: "https://github.com/jendrikseipp/vulture",
        base_commit: "1eb212f0a0707ad6f4c720bb2010c2b7517cf0f9",
        pip_packages: &["-e", ".", "pytest", "pytest-cov", "setuptools", "wheel"],
        new_test_paths: &["tests/test_cache.py"],
        base_test_paths: &["tests/test_config.py"],
    },
    SweTaskSpec {
        task_id: "cattrs-partial-structuring-recovery",
        split: "dev",
        language: "python",
        repo_url: "https://github.com/python-attrs/cattrs",
        base_commit: "6bc4708fb9b2ac52d9a18997e923da6a58916102",
        pip_packages: &[
            "-e",
            ".",
            "pytest",
            "pytest-timeout",
            "pytest-benchmark",
            "hypothesis",
            "attrs",
            "hatchling",
            "hatch-vcs",
            "editables",
        ],
        new_test_paths: &["tests/test_partial_structure.py"],
        base_test_paths: &["tests/test_baseconverter.py"],
    },
    SweTaskSpec {
        task_id: "textual-richlog-follow-state",
        split: "heldout",
        language: "python",
        repo_url: "https://github.com/Textualize/textual",
        base_commit: "0f0849fd37fbd0d4d6f81889476c22340129df67",
        pip_packages: &[
            "-e",
            ".",
            "pytest",
            "pytest-asyncio",
            "poetry-core",
            "editables",
        ],
        new_test_paths: &["tests/test_rich_log_follow_state.py"],
        base_test_paths: &["tests/test_log.py"],
    },
    SweTaskSpec {
        task_id: "sqlfmt-create-table-ddl-formatting",
        split: "heldout",
        language: "python",
        repo_url: "https://github.com/tconbeer/sqlfmt",
        base_commit: "da140993a4547170ef85dc5ce7ce1c270f4322b3",
        pip_packages: &[
            "-e",
            ".[jinjafmt]",
            "pytest",
            "pytest-timeout",
            "hatchling",
            "editables",
        ],
        new_test_paths: &[
            "tests/unit_tests/test_create_table.py",
            "tests/functional_tests/test_create_table_functional.py",
        ],
        base_test_paths: &["tests/unit_tests/test_formatter.py"],
    },
];

#[derive(Debug, Clone)]
pub struct SweEvalConfig {
    pub bench_tasks_root: PathBuf,
    pub split: SweSplit,
    pub task_filter: Vec<String>,
    pub base_url: String,
    pub model: String,
    pub max_turns: u32,
    pub max_tool_calls: u32,
    pub max_wall_time_ms: u64,
}

impl Default for SweEvalConfig {
    fn default() -> Self {
        Self {
            bench_tasks_root: PathBuf::from(r"E:\code\bench\deep-swe\tasks"),
            split: SweSplit::All,
            task_filter: Vec::new(),
            base_url: "https://api.deepseek.com/v1".to_string(),
            model: "deepseek-chat".to_string(),
            max_turns: 28,
            max_tool_calls: 42,
            max_wall_time_ms: 210_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SweTaskResult {
    pub task_id: String,
    pub split: String,
    pub language: String,
    pub resolved: bool,
    pub f2p_passed: usize,
    pub f2p_total: usize,
    pub f2p_pass_rate: f64,
    pub p2p_passed: usize,
    pub p2p_total: usize,
    pub p2p_regressed: bool,
    pub agent_turns: u32,
    pub agent_tool_calls: u32,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub llm_cache_hit_rate: f64,
    pub patch_bytes: usize,
    pub elapsed_ms: u64,
    #[serde(default)]
    pub top_failures: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SweEvalReport {
    pub split: String,
    pub model: String,
    pub tasks_total: usize,
    pub tasks_resolved: usize,
    pub resolved_rate: f64,
    pub mean_f2p_pass_rate: f64,
    pub mean_p2p_pass_rate: f64,
    pub p2p_zero_regression: bool,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub total_cache_read_tokens: u64,
    pub llm_cache_hit_rate: f64,
    pub total_elapsed_ms: u64,
    pub tasks: Vec<SweTaskResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SweMetaRsiRoundSummary {
    pub round: u32,
    pub round_id: String,
    pub agent_turns: u32,
    pub agent_tool_calls: u32,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub llm_cache_hit_rate: f64,
    pub scope_clean: bool,
    pub arch_passed: bool,
    pub tests_passed: bool,
    pub clippy_passed: bool,
    pub golden_eval_passed: bool,
    pub dev_eval: Option<SweEvalReport>,
    pub heldout_eval: Option<SweEvalReport>,
    pub pareto_improved: bool,
    pub decision: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SweMetaRsiReport {
    pub passed: bool,
    pub mode: String,
    pub base_commit: String,
    pub baseline_dev: SweEvalReport,
    pub baseline_heldout: SweEvalReport,
    pub final_dev: SweEvalReport,
    pub final_heldout: SweEvalReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winning_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winning_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_stat: Option<String>,
    pub rounds: Vec<SweMetaRsiRoundSummary>,
    pub total_elapsed_ms: u64,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
struct JunitSummary {
    total: usize,
    passed: usize,
    failed: usize,
    #[serde(default)]
    failures: Vec<String>,
}

fn swe_cache_base_dir() -> PathBuf {
    if cfg!(windows) {
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            if !local_app.trim().is_empty() {
                return PathBuf::from(local_app)
                    .join("Temp")
                    .join("cordis_swe_cache");
            }
        }
    }
    std::env::temp_dir().join("cordis_swe_cache")
}

fn swe_run_root_dir() -> PathBuf {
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
    base.join(format!("cordis_swe_run_{}_{seq}", std::process::id()))
}

fn venv_python_path(venv_dir: &Path) -> PathBuf {
    if cfg!(windows) {
        venv_dir.join("Scripts").join("python.exe")
    } else {
        venv_dir.join("bin").join("python")
    }
}

fn venv_scripts_dir(venv_dir: &Path) -> PathBuf {
    if cfg!(windows) {
        venv_dir.join("Scripts")
    } else {
        venv_dir.join("bin")
    }
}

fn resolve_live_api_key_ref() -> Result<&'static str, String> {
    if std::env::var("DEEPSEEK_API_KEY")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
    {
        return Ok("${DEEPSEEK_API_KEY}");
    }
    if std::env::var("OPENAI_API_KEY")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
    {
        return Ok("${OPENAI_API_KEY}");
    }
    Err("missing DEEPSEEK_API_KEY or OPENAI_API_KEY".to_string())
}

fn ensure_task_cache_sync(spec: &SweTaskSpec) -> Result<(PathBuf, PathBuf), String> {
    let cache_base = swe_cache_base_dir();
    let repo_dir = cache_base.join("repos").join(spec.task_id);
    let venv_dir = cache_base.join("venvs").join(spec.task_id);
    std::fs::create_dir_all(cache_base.join("repos"))
        .map_err(|e| format!("create swe repos dir: {e}"))?;
    std::fs::create_dir_all(cache_base.join("venvs"))
        .map_err(|e| format!("create swe venvs dir: {e}"))?;

    if !repo_dir.join(".git").exists() {
        let _ = std::fs::remove_dir_all(&repo_dir);
        let out = Command::new("git")
            .args(["clone", "--quiet", spec.repo_url])
            .arg(&repo_dir)
            .output()
            .map_err(|e| format!("git clone {}: {e}", spec.repo_url))?;
        if !out.status.success() {
            return Err(format!(
                "git clone {} failed: {}",
                spec.task_id,
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        let co = Command::new("git")
            .current_dir(&repo_dir)
            .args(["checkout", "--quiet", "-B", "main", spec.base_commit])
            .output()
            .map_err(|e| format!("git checkout {}: {e}", spec.task_id))?;
        if !co.status.success() {
            return Err(format!(
                "git checkout {} failed: {}",
                spec.task_id,
                String::from_utf8_lossy(&co.stderr)
            ));
        }
        let _ = Command::new("git")
            .current_dir(&repo_dir)
            .args(["remote", "remove", "origin"])
            .output();
    }

    let py = venv_python_path(&venv_dir);
    if !py.exists() {
        let _ = std::fs::remove_dir_all(&venv_dir);
        let venv_out = Command::new("uv")
            .args(["venv", "--quiet"])
            .arg(&venv_dir)
            .output()
            .map_err(|e| format!("uv venv {}: {e}", spec.task_id))?;
        if !venv_out.status.success() {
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
        let pip_out = pip_cmd
            .output()
            .map_err(|e| format!("uv pip install {}: {e}", spec.task_id))?;
        if !pip_out.status.success() {
            return Err(format!(
                "uv pip install {} failed: {}",
                spec.task_id,
                String::from_utf8_lossy(&pip_out.stderr)
            ));
        }
    }

    Ok((repo_dir, venv_dir))
}

fn prepare_isolated_ws_sync(
    cached_repo: &Path,
    venv_dir: &Path,
    ws_dir: &Path,
) -> Result<(), String> {
    let _ = std::fs::remove_dir_all(ws_dir);
    if let Some(parent) = ws_dir.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create parent ws: {e}"))?;
    }
    let clone_out = Command::new("git")
        .args(["clone", "--quiet"])
        .arg(cached_repo)
        .arg(ws_dir)
        .output()
        .map_err(|e| format!("git clone ws: {e}"))?;
    if !clone_out.status.success() {
        return Err(format!(
            "git clone local ws failed: {}",
            String::from_utf8_lossy(&clone_out.stderr)
        ));
    }
    let py = venv_python_path(venv_dir);
    let pip_out = Command::new("uv")
        .args([
            "pip",
            "install",
            "--quiet",
            "--python",
            py.to_string_lossy().as_ref(),
            "--no-deps",
            "--no-build-isolation",
            "-e",
        ])
        .arg(ws_dir)
        .output()
        .map_err(|e| format!("uv editable install ws: {e}"))?;
    if !pip_out.status.success() {
        return Err(format!(
            "uv editable install failed: {}",
            String::from_utf8_lossy(&pip_out.stderr)
        ));
    }
    Ok(())
}

fn read_instruction_sync(tasks_root: &Path, task_id: &str) -> Result<String, String> {
    let p = tasks_root.join(task_id).join("instruction.md");
    std::fs::read_to_string(&p).map_err(|e| format!("read {}: {e}", p.display()))
}

fn extract_agent_patch_sync(agent_ws: &Path, base_commit: &str) -> Result<String, String> {
    let _ = Command::new("git")
        .current_dir(agent_ws)
        .args([
            "add",
            "-N",
            "--",
            ".",
            ":(exclude)*.egg-info",
            ":(exclude)__pycache__",
            ":(exclude).pytest_cache",
            ":(exclude)htmlcov",
            ":(exclude)coverage.xml",
        ])
        .output();
    let out = Command::new("git")
        .current_dir(agent_ws)
        .args(["diff", "--binary", base_commit])
        .output()
        .map_err(|e| format!("git diff agent_ws: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git diff failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn parse_junit_summary_sync(py_exe: &Path, xml_path: &Path) -> Result<JunitSummary, String> {
    if !xml_path.exists() {
        return Ok(JunitSummary {
            total: 0,
            passed: 0,
            failed: 0,
            failures: vec!["missing JUnit XML output".to_string()],
        });
    }
    let script = r#"
import json, sys, xml.etree.ElementTree as ET
tree = ET.parse(sys.argv[1])
root = tree.getroot()
total = passed = failed = 0
failures = []
for tc in root.iter("testcase"):
    total += 1
    f = tc.find("failure")
    e = tc.find("error")
    s = tc.find("skipped")
    if f is not None or e is not None:
        failed += 1
        node = f if f is not None else e
        msg = (node.attrib.get("message") or node.text or "").strip().splitlines()
        head = msg[0][:140] if msg else "failed"
        failures.append(f"{tc.attrib.get('classname','')}.{tc.attrib.get('name','')}: {head}")
    elif s is not None:
        failed += 1
    else:
        passed += 1
print(json.dumps({"total": total, "passed": passed, "failed": failed, "failures": failures[:5]}))
"#;
    let out = Command::new(py_exe)
        .args(["-c", script])
        .arg(xml_path)
        .output()
        .map_err(|e| format!("parse junit xml: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "junit parser failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    parse_junit_summary_json(&String::from_utf8_lossy(&out.stdout))
}

fn parse_junit_summary_json(raw: &str) -> Result<JunitSummary, String> {
    serde_json::from_str::<JunitSummary>(raw.trim())
        .map_err(|e| format!("invalid JunitSummary JSON `{raw}`: {e}"))
}

fn verify_patch_in_pristine_ws_sync(
    spec: &SweTaskSpec,
    tasks_root: &Path,
    cached_repo: &Path,
    venv_dir: &Path,
    verify_ws: &Path,
    patch_text: &str,
) -> Result<(JunitSummary, JunitSummary), String> {
    prepare_isolated_ws_sync(cached_repo, venv_dir, verify_ws)?;
    if !patch_text.trim().is_empty() {
        let patch_file = verify_ws.join(".cordis_model.patch");
        std::fs::write(&patch_file, patch_text).map_err(|e| format!("write model patch: {e}"))?;
        let apply_out = Command::new("git")
            .current_dir(verify_ws)
            .args(["apply", "--whitespace=nowarn"])
            .arg(&patch_file)
            .output()
            .map_err(|e| format!("git apply model patch: {e}"))?;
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
    let test_apply = Command::new("git")
        .current_dir(verify_ws)
        .args(["apply", "--exclude=test.sh", "--whitespace=nowarn"])
        .arg(&heldout_patch)
        .output()
        .map_err(|e| format!("git apply heldout test.patch: {e}"))?;
    if !test_apply.status.success() {
        return Err(format!(
            "heldout test.patch apply failed: {}",
            String::from_utf8_lossy(&test_apply.stderr)
        ));
    }

    let py = venv_python_path(venv_dir);
    let new_xml = verify_ws.join(".cordis_new_junit.xml");
    let base_xml = verify_ws.join(".cordis_base_junit.xml");

    let mut new_cmd = Command::new(&py);
    new_cmd
        .current_dir(verify_ws)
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
        .arg(format!("--junitxml={}", new_xml.display()))
        .args(spec.new_test_paths);
    let _ = new_cmd
        .output()
        .map_err(|e| format!("run pytest new tests: {e}"))?;
    let f2p = parse_junit_summary_sync(&py, &new_xml)?;

    let mut base_cmd = Command::new(&py);
    base_cmd
        .current_dir(verify_ws)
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
        .arg(format!("--junitxml={}", base_xml.display()))
        .args(spec.base_test_paths);
    let _ = base_cmd
        .output()
        .map_err(|e| format!("run pytest base tests: {e}"))?;
    let p2p = parse_junit_summary_sync(&py, &base_xml)?;

    Ok((f2p, p2p))
}

fn cleanup_dir_sync(path: &Path) {
    let _ = std::fs::remove_dir_all(path);
}

fn select_swe_tasks(cfg: &SweEvalConfig) -> Result<Vec<&'static SweTaskSpec>, String> {
    let mut selected: Vec<&'static SweTaskSpec> = VERIFIED_DEEPSWE_TASKS
        .iter()
        .filter(|spec| match cfg.split {
            SweSplit::All => true,
            SweSplit::Dev => spec.split == "dev",
            SweSplit::Heldout => spec.split == "heldout",
        })
        .filter(|spec| {
            cfg.task_filter.is_empty() || cfg.task_filter.iter().any(|f| f == spec.task_id)
        })
        .collect();
    if selected.is_empty() {
        return Err("no matching DeepSWE tasks selected".to_string());
    }
    selected.sort_by_key(|s| s.task_id);
    Ok(selected)
}

async fn run_single_swe_task(
    spec: &'static SweTaskSpec,
    cfg: &SweEvalConfig,
    api_key_ref: &str,
) -> SweTaskResult {
    let started = Instant::now();
    let run_root = swe_run_root_dir();
    let agent_ws = run_root.join("agent");
    let verify_ws = run_root.join("verify");

    let res =
        run_single_swe_task_inner(spec, cfg, api_key_ref, &agent_ws, &verify_ws, started).await;

    let rr_c = run_root.clone();
    let _ = run_blocking_io(CancelToken::new(), move |_| cleanup_dir_sync(&rr_c)).await;
    res
}

async fn run_single_swe_task_inner(
    spec: &'static SweTaskSpec,
    cfg: &SweEvalConfig,
    api_key_ref: &str,
    agent_ws: &Path,
    verify_ws: &Path,
    started: Instant,
) -> SweTaskResult {
    let make_err = |msg: String| SweTaskResult {
        task_id: spec.task_id.to_string(),
        split: spec.split.to_string(),
        language: spec.language.to_string(),
        resolved: false,
        f2p_passed: 0,
        f2p_total: 0,
        f2p_pass_rate: 0.0,
        p2p_passed: 0,
        p2p_total: 0,
        p2p_regressed: false,
        agent_turns: 0,
        agent_tool_calls: 0,
        input_tokens: 0,
        output_tokens: 0,
        cache_read_tokens: 0,
        llm_cache_hit_rate: 0.0,
        patch_bytes: 0,
        elapsed_ms: started.elapsed().as_millis() as u64,
        top_failures: Vec::new(),
        error: Some(msg),
    };

    let (cached_repo, venv_dir) =
        match run_blocking_io(CancelToken::new(), move |_| ensure_task_cache_sync(spec)).await {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => return make_err(e),
            Err(e) => return make_err(format!("cache blocking error: {e}")),
        };

    let cr = cached_repo.clone();
    let vd = venv_dir.clone();
    let aws = agent_ws.to_path_buf();
    match run_blocking_io(CancelToken::new(), move |_| {
        prepare_isolated_ws_sync(&cr, &vd, &aws)
    })
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return make_err(e),
        Err(e) => return make_err(format!("agent ws setup blocking error: {e}")),
    }

    let tr_root = cfg.bench_tasks_root.clone();
    let tid = spec.task_id.to_string();
    let instruction = match run_blocking_io(CancelToken::new(), move |_| {
        read_instruction_sync(&tr_root, &tid)
    })
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return make_err(e),
        Err(e) => return make_err(format!("read instruction blocking error: {e}")),
    };

    let app = App::new();
    if let Err(e) = app
        .plugin(
            Arc::new(ProviderPlugin::new()),
            json!({
                "providers": { "live": { "api": "openai-completions", "base_url": cfg.base_url, "api_key": api_key_ref } },
                "models": { "coder": { "id": cfg.model, "provider": "live", "context_window": 128000, "max_tokens": 4096 } },
                "default_model": "coder"
            }),
        )
        .await
    {
        return make_err(format!("mount swe provider: {e}"));
    }

    let path_env = format!(
        "{};{}",
        venv_scripts_dir(&venv_dir).display(),
        std::env::var("PATH").unwrap_or_default()
    );
    if let Err(e) = app
        .plugin(
            Arc::new(ToolsPlugin::new()),
            json!({
                "workspace_root": agent_ws.to_string_lossy(),
                "enable_shell": true,
                "shell_env_allowlist": [
                    "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR",
                    "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "PYTHONUTF8", "VIRTUAL_ENV"
                ]
            }),
        )
        .await
    {
        return make_err(format!("mount swe tools: {e}"));
    }

    if let Err(e) = app
        .plugin(
            Arc::new(SessionApprovalPlugin::new(Arc::new(
                SessionApprovalService::new(),
            ))),
            json!({}),
        )
        .await
    {
        return make_err(format!("mount swe approval: {e}"));
    }

    let sys = "You are an autonomous software engineer solving a real repository issue in a clean workspace.\n\
        Rules:\n\
        1. Inspect the codebase using `search_files` and `read_file` before editing.\n\
        2. Implement a complete, clean, idiomatic fix/feature directly in the repository source files.\n\
        3. Use `shell` to run existing tests and verify your implementation thoroughly before finishing.\n\
        4. Do not modify git history or unrelated files.";

    if let Err(e) = app
        .plugin(
            Arc::new(EnginePlugin::new()),
            json!({ "default_model": "coder", "approval_mode": "allow_all", "default_system_prompt": sys }),
        )
        .await
    {
        return make_err(format!("mount swe engine: {e}"));
    }

    let engine = match EngineService::of(&app.root) {
        Ok(svc) => svc,
        Err(e) => {
            app.close().await;
            return make_err(format!("resolve engine@1: {e}"));
        }
    };

    let py_exe = venv_python_path(&venv_dir);
    let _ = path_env;
    let prompt = format!(
        "Task `{}` ({}):\n\n{}\n\nEnvironment:\n- Python interpreter with project dependencies installed: `{}`\n- Run existing tests via `shell` with: `\"{}\" -m pytest -q -o addopts=\"\" {}`\nImplement the requested changes and verify existing tests pass.",
        spec.task_id,
        spec.language,
        instruction,
        py_exe.display(),
        py_exe.display(),
        spec.base_test_paths.join(" ")
    );

    let mut req = RunRequest::user_text(format!("swe-{}", spec.task_id), prompt);
    req.budget = Some(TurnBudget {
        max_turns: cfg.max_turns,
        max_tool_calls: cfg.max_tool_calls,
        max_wall_time_ms: Some(cfg.max_wall_time_ms),
    });
    let run_res = engine.run(req, None).await;
    app.close().await;

    let (turns, tool_calls, in_tok, out_tok, cache_tok, run_err) = match run_res {
        Ok(r) => (
            r.turns,
            r.tool_calls,
            r.usage.input,
            r.usage.output,
            r.usage.cache_read,
            None,
        ),
        Err(e) => (0, 0, 0, 0, 0, Some(e.to_string())),
    };
    let llm_hit = if in_tok + cache_tok == 0 {
        0.0
    } else {
        cache_tok as f64 / (in_tok + cache_tok) as f64
    };

    let aws_p = agent_ws.to_path_buf();
    let base_sha = spec.base_commit.to_string();
    let patch_text = match run_blocking_io(CancelToken::new(), move |_| {
        extract_agent_patch_sync(&aws_p, &base_sha)
    })
    .await
    {
        Ok(Ok(p)) => p,
        Ok(Err(e)) => return make_err(e),
        Err(e) => return make_err(format!("extract patch blocking error: {e}")),
    };
    let patch_bytes = patch_text.len();

    let tr_root_v = cfg.bench_tasks_root.clone();
    let cr_v = cached_repo.clone();
    let vd_v = venv_dir.clone();
    let vws = verify_ws.to_path_buf();
    let patch_c = patch_text.clone();
    let verify_res = run_blocking_io(CancelToken::new(), move |_| {
        verify_patch_in_pristine_ws_sync(spec, &tr_root_v, &cr_v, &vd_v, &vws, &patch_c)
    })
    .await;

    match verify_res {
        Ok(Ok((f2p, p2p))) => {
            let f2p_rate = if f2p.total == 0 {
                0.0
            } else {
                f2p.passed as f64 / f2p.total as f64
            };
            let p2p_regressed = p2p.total == 0 || p2p.passed < p2p.total;
            let resolved = f2p.total > 0 && f2p.passed == f2p.total && !p2p_regressed;
            let mut failures = f2p.failures;
            if p2p_regressed {
                failures.extend(p2p.failures);
            }
            SweTaskResult {
                task_id: spec.task_id.to_string(),
                split: spec.split.to_string(),
                language: spec.language.to_string(),
                resolved,
                f2p_passed: f2p.passed,
                f2p_total: f2p.total,
                f2p_pass_rate: f2p_rate,
                p2p_passed: p2p.passed,
                p2p_total: p2p.total,
                p2p_regressed,
                agent_turns: turns,
                agent_tool_calls: tool_calls,
                input_tokens: in_tok,
                output_tokens: out_tok,
                cache_read_tokens: cache_tok,
                llm_cache_hit_rate: llm_hit,
                patch_bytes,
                elapsed_ms: started.elapsed().as_millis() as u64,
                top_failures: failures,
                error: run_err,
            }
        }
        Ok(Err(e)) => SweTaskResult {
            task_id: spec.task_id.to_string(),
            split: spec.split.to_string(),
            language: spec.language.to_string(),
            resolved: false,
            f2p_passed: 0,
            f2p_total: 0,
            f2p_pass_rate: 0.0,
            p2p_passed: 0,
            p2p_total: 0,
            p2p_regressed: true,
            agent_turns: turns,
            agent_tool_calls: tool_calls,
            input_tokens: in_tok,
            output_tokens: out_tok,
            cache_read_tokens: cache_tok,
            llm_cache_hit_rate: llm_hit,
            patch_bytes,
            elapsed_ms: started.elapsed().as_millis() as u64,
            top_failures: vec![e.clone()],
            error: run_err.or(Some(e)),
        },
        Err(e) => make_err(format!("verify blocking error: {e}")),
    }
}

use std::sync::Arc;

/// Run live DeepSWE task-success-rate evaluation across selected verified tasks.
pub async fn run_swe_eval(cfg: SweEvalConfig) -> Result<SweEvalReport, String> {
    let api_key_ref = resolve_live_api_key_ref()?;
    let started = Instant::now();
    let specs = select_swe_tasks(&cfg)?;

    let mut results = Vec::with_capacity(specs.len());
    for spec in specs {
        results.push(run_single_swe_task(spec, &cfg, api_key_ref).await);
    }

    let n = results.len();
    let resolved_cnt = results.iter().filter(|r| r.resolved).count();
    let resolved_rate = resolved_cnt as f64 / n as f64;
    let mean_f2p = results.iter().map(|r| r.f2p_pass_rate).sum::<f64>() / n as f64;
    let mean_p2p = results
        .iter()
        .map(|r| {
            if r.p2p_total == 0 {
                0.0
            } else {
                r.p2p_passed as f64 / r.p2p_total as f64
            }
        })
        .sum::<f64>()
        / n as f64;
    let p2p_zero_reg = results.iter().all(|r| !r.p2p_regressed);
    let in_tok: u64 = results.iter().map(|r| r.input_tokens).sum();
    let out_tok: u64 = results.iter().map(|r| r.output_tokens).sum();
    let cache_tok: u64 = results.iter().map(|r| r.cache_read_tokens).sum();
    let llm_hit = if in_tok + cache_tok == 0 {
        0.0
    } else {
        cache_tok as f64 / (in_tok + cache_tok) as f64
    };

    Ok(SweEvalReport {
        split: match cfg.split {
            SweSplit::All => "all".to_string(),
            SweSplit::Dev => "dev".to_string(),
            SweSplit::Heldout => "heldout".to_string(),
        },
        model: cfg.model,
        tasks_total: n,
        tasks_resolved: resolved_cnt,
        resolved_rate,
        mean_f2p_pass_rate: mean_f2p,
        mean_p2p_pass_rate: mean_p2p,
        p2p_zero_regression: p2p_zero_reg,
        total_input_tokens: in_tok,
        total_output_tokens: out_tok,
        total_cache_read_tokens: cache_tok,
        llm_cache_hit_rate: llm_hit,
        total_elapsed_ms: started.elapsed().as_millis() as u64,
        tasks: results,
    })
}

// ============================================================================
// Task-Success-Rate Second-Order Meta-RSI (--swe-meta-rsi)
// ============================================================================

fn find_repo_root_sync() -> Result<PathBuf, String> {
    let mut cur = std::env::current_dir().map_err(|e| format!("current_dir: {e}"))?;
    loop {
        if cur.join(".git").exists() && cur.join("crates").join("engine").exists() {
            return Ok(cur);
        }
        if !cur.pop() {
            return Err("could not locate cordis-agent git root".to_string());
        }
    }
}

fn meta_target_dir() -> PathBuf {
    if cfg!(windows) {
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            if !local_app.trim().is_empty() {
                return PathBuf::from(local_app)
                    .join("Temp")
                    .join("cordis_agent_meta_rsi_target");
            }
        }
    }
    std::env::temp_dir().join("cordis_agent_meta_rsi_target")
}

fn git_head_sha_sync(repo_root: &Path) -> Result<String, String> {
    let out = Command::new("git")
        .current_dir(repo_root)
        .args(["rev-parse", "HEAD"])
        .output()
        .map_err(|e| format!("git rev-parse HEAD: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git rev-parse HEAD failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn create_swe_worktree_sync(repo_root: &Path) -> Result<(PathBuf, String), String> {
    let seq = SWE_SEQ.fetch_add(1, Ordering::Relaxed);
    let branch = format!("meta-rsi/swe-opt-{}-{seq}", std::process::id());
    let wt = std::env::temp_dir().join(format!("cordis_swe_wt_{}_{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&wt);
    let out = Command::new("git")
        .current_dir(repo_root)
        .args(["worktree", "add", "-b", &branch])
        .arg(&wt)
        .arg("HEAD")
        .output()
        .map_err(|e| format!("git worktree add -b: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git worktree add -b failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok((wt, branch))
}

fn cleanup_worktree_sync(repo_root: &Path, wt: &Path) {
    let _ = Command::new("git")
        .current_dir(repo_root)
        .args(["worktree", "remove", "--force"])
        .arg(wt)
        .output();
    let _ = std::fs::remove_dir_all(wt);
}

fn delete_branch_sync(repo_root: &Path, branch: &str) {
    let _ = Command::new("git")
        .current_dir(repo_root)
        .args(["branch", "-D", branch])
        .output();
}

fn check_swe_scope_paths(paths: &[String]) -> Result<(), String> {
    if paths.is_empty() {
        return Err("no files modified under crates/tools/src/ or crates/engine/src/".to_string());
    }
    for rel in paths {
        if !rel.starts_with("crates/tools/src/") && !rel.starts_with("crates/engine/src/") {
            return Err(format!(
                "out-of-scope modification `{rel}`: only `crates/tools/src/**` and `crates/engine/src/**` may be modified"
            ));
        }
    }
    Ok(())
}

fn check_swe_worktree_scope_sync(wt: &Path) -> Result<Vec<String>, String> {
    let out = Command::new("git")
        .current_dir(wt)
        .args(["status", "--porcelain"])
        .output()
        .map_err(|e| format!("git status --porcelain: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git status failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut paths = Vec::new();
    for line in stdout.lines() {
        if line.len() < 4 {
            continue;
        }
        let raw_path = line[3..].trim();
        let rel = raw_path
            .rsplit(" -> ")
            .next()
            .unwrap_or(raw_path)
            .trim_matches('"')
            .replace('\\', "/");
        paths.push(rel);
    }
    check_swe_scope_paths(&paths)?;
    Ok(paths)
}

fn run_cargo_in_worktree(
    wt: &Path,
    target_dir: &Path,
    args: &[&str],
    block_egress: bool,
) -> Result<String, String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let mut cmd = Command::new(&cargo);
    cmd.current_dir(wt)
        .args(args)
        .env("CARGO_TARGET_DIR", target_dir);
    if block_egress {
        cmd.env("CORDIS_TEST_BLOCK_EXTERNAL_EGRESS", "1");
    }
    if cfg!(windows) {
        cmd.env("RUSTFLAGS", "-C prefer-dynamic=no");
        if Path::new("E:\\cordis-cache\\cargo-home").is_dir() {
            cmd.env("CARGO_HOME", "E:\\cordis-cache\\cargo-home");
        }
    }
    let out = cmd
        .output()
        .map_err(|e| format!("spawn `{cargo} {}`: {e}", args.join(" ")))?;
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

fn tail_lines(s: &str, count: usize) -> String {
    s.lines()
        .rev()
        .take(count)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("\n")
}

fn check_swe_dev_improved(base: &SweEvalReport, cand: &SweEvalReport) -> Result<(), String> {
    if !cand.p2p_zero_regression {
        return Err("Dev P2P regression detected".to_string());
    }
    let resolved_up = cand.resolved_rate > base.resolved_rate;
    let f2p_up = cand.resolved_rate >= base.resolved_rate
        && cand.mean_f2p_pass_rate >= base.mean_f2p_pass_rate + 0.05;
    if !resolved_up && !f2p_up {
        return Err(format!(
            "Dev did not improve enough: cand(resolved={:.1}%, f2p={:.1}%) vs base(resolved={:.1}%, f2p={:.1}%)",
            cand.resolved_rate * 100.0,
            cand.mean_f2p_pass_rate * 100.0,
            base.resolved_rate * 100.0,
            base.mean_f2p_pass_rate * 100.0,
        ));
    }
    Ok(())
}

fn check_swe_heldout_no_regression(
    base: &SweEvalReport,
    cand: &SweEvalReport,
) -> Result<(), String> {
    if !cand.p2p_zero_regression {
        return Err("Held-out P2P regression detected".to_string());
    }
    if cand.resolved_rate < base.resolved_rate {
        return Err(format!(
            "Held-out resolved_rate regressed: {:.1}% < {:.1}%",
            cand.resolved_rate * 100.0,
            base.resolved_rate * 100.0
        ));
    }
    if cand.mean_f2p_pass_rate + 0.02 < base.mean_f2p_pass_rate {
        return Err(format!(
            "Held-out mean_f2p_pass_rate regressed: {:.1}% < {:.1}%",
            cand.mean_f2p_pass_rate * 100.0,
            base.mean_f2p_pass_rate * 100.0
        ));
    }
    Ok(())
}

fn commit_swe_winner_sync(wt: &Path, summary: &str) -> Result<(String, String), String> {
    let add_out = Command::new("git")
        .current_dir(wt)
        .args(["add", "crates/tools/src", "crates/engine/src"])
        .output()
        .map_err(|e| format!("git add: {e}"))?;
    if !add_out.status.success() {
        return Err(format!(
            "git add failed: {}",
            String::from_utf8_lossy(&add_out.stderr)
        ));
    }
    let msg = format!("perf(agent): autonomous Task-Success Meta-RSI ({summary})");
    let commit_out = Command::new("git")
        .current_dir(wt)
        .args([
            "-c",
            "user.name=cordis-meta-rsi",
            "-c",
            "user.email=meta-rsi@cordis.local",
            "commit",
            "-m",
            &msg,
        ])
        .output()
        .map_err(|e| format!("git commit: {e}"))?;
    if !commit_out.status.success() {
        return Err(format!(
            "git commit failed: {}",
            String::from_utf8_lossy(&commit_out.stderr)
        ));
    }
    let sha = git_head_sha_sync(wt)?;
    let stat_out = Command::new("git")
        .current_dir(wt)
        .args(["diff", "--stat", "HEAD~1..HEAD"])
        .output()
        .map_err(|e| format!("git diff --stat: {e}"))?;
    let stat = String::from_utf8_lossy(&stat_out.stdout).trim().to_string();
    Ok((sha, stat))
}

struct SweGateOutput {
    scope_clean: bool,
    arch_passed: bool,
    tests_passed: bool,
    clippy_passed: bool,
    golden_eval_passed: bool,
    dev_eval: Option<SweEvalReport>,
    heldout_eval: Option<SweEvalReport>,
    failure_summary: Option<String>,
}

fn evaluate_swe_gates_sync(
    wt: &Path,
    target_dir: &Path,
    cfg: &LiveRsiConfig,
    base_dev: &SweEvalReport,
    base_heldout: &SweEvalReport,
) -> SweGateOutput {
    if let Err(reason) = check_swe_worktree_scope_sync(wt) {
        return SweGateOutput {
            scope_clean: false,
            arch_passed: false,
            tests_passed: false,
            clippy_passed: false,
            golden_eval_passed: false,
            dev_eval: None,
            heldout_eval: None,
            failure_summary: Some(reason),
        };
    }

    if let Err(e) = run_cargo_in_worktree(
        wt,
        target_dir,
        &["run", "--locked", "--offline", "-p", "xtask", "--", "arch"],
        true,
    ) {
        return SweGateOutput {
            scope_clean: true,
            arch_passed: false,
            tests_passed: false,
            clippy_passed: false,
            golden_eval_passed: false,
            dev_eval: None,
            heldout_eval: None,
            failure_summary: Some(format!("xtask arch failed:\n{}", tail_lines(&e, 15))),
        };
    }

    if let Err(e) = run_cargo_in_worktree(
        wt,
        target_dir,
        &[
            "test",
            "--locked",
            "--offline",
            "-p",
            "cordis-agent-engine",
            "-p",
            "cordis-agent-tools",
        ],
        true,
    ) {
        return SweGateOutput {
            scope_clean: true,
            arch_passed: true,
            tests_passed: false,
            clippy_passed: false,
            golden_eval_passed: false,
            dev_eval: None,
            heldout_eval: None,
            failure_summary: Some(format!(
                "engine/tools tests failed:\n{}",
                tail_lines(&e, 25)
            )),
        };
    }

    if let Err(e) = run_cargo_in_worktree(
        wt,
        target_dir,
        &[
            "clippy",
            "--locked",
            "--offline",
            "-p",
            "cordis-agent-engine",
            "-p",
            "cordis-agent-tools",
            "-p",
            "cordis-agent-eval",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
        true,
    ) {
        return SweGateOutput {
            scope_clean: true,
            arch_passed: true,
            tests_passed: true,
            clippy_passed: false,
            golden_eval_passed: false,
            dev_eval: None,
            heldout_eval: None,
            failure_summary: Some(format!("clippy failed:\n{}", tail_lines(&e, 20))),
        };
    }

    let golden_ok = run_cargo_in_worktree(
        wt,
        target_dir,
        &[
            "run",
            "--locked",
            "--offline",
            "-p",
            "cordis-agent-eval",
            "--",
            "--bench-iters",
            "0",
        ],
        true,
    )
    .is_ok();
    let lh_ok = run_cargo_in_worktree(
        wt,
        target_dir,
        &[
            "run",
            "--locked",
            "--offline",
            "-p",
            "cordis-agent-eval",
            "--",
            "--long-horizon",
            "--json",
        ],
        true,
    )
    .ok()
    .and_then(|s| serde_json::from_str::<LongHorizonReport>(s.trim()).ok())
    .map(|lh| lh.task_passed && lh.cache_hit_rate >= 0.85 && lh.prefix_break_turns <= 3)
    .unwrap_or(false);
    if !golden_ok || !lh_ok {
        return SweGateOutput {
            scope_clean: true,
            arch_passed: true,
            tests_passed: true,
            clippy_passed: true,
            golden_eval_passed: false,
            dev_eval: None,
            heldout_eval: None,
            failure_summary: Some(format!("golden={golden_ok} long_horizon={lh_ok} failed")),
        };
    }

    let dev_res = run_cargo_in_worktree(
        wt,
        target_dir,
        &[
            "run",
            "--locked",
            "--offline",
            "-p",
            "cordis-agent-eval",
            "--",
            "--swe-eval",
            "--swe-split",
            "dev",
            "--model",
            &cfg.model,
            "--base-url",
            &cfg.base_url,
            "--json",
        ],
        false,
    );
    let dev_eval = dev_res
        .as_ref()
        .ok()
        .and_then(|s| serde_json::from_str::<SweEvalReport>(s.trim()).ok());
    let Some(ref dev_rep) = dev_eval else {
        return SweGateOutput {
            scope_clean: true,
            arch_passed: true,
            tests_passed: true,
            clippy_passed: true,
            golden_eval_passed: true,
            dev_eval: None,
            heldout_eval: None,
            failure_summary: Some(format!(
                "dev --swe-eval failed: {}",
                dev_res.err().unwrap_or_else(|| "parse error".to_string())
            )),
        };
    };

    if let Err(reason) = check_swe_dev_improved(base_dev, dev_rep) {
        return SweGateOutput {
            scope_clean: true,
            arch_passed: true,
            tests_passed: true,
            clippy_passed: true,
            golden_eval_passed: true,
            dev_eval,
            heldout_eval: None,
            failure_summary: Some(reason),
        };
    }

    let held_res = run_cargo_in_worktree(
        wt,
        target_dir,
        &[
            "run",
            "--locked",
            "--offline",
            "-p",
            "cordis-agent-eval",
            "--",
            "--swe-eval",
            "--swe-split",
            "heldout",
            "--model",
            &cfg.model,
            "--base-url",
            &cfg.base_url,
            "--json",
        ],
        false,
    );
    let heldout_eval = held_res
        .as_ref()
        .ok()
        .and_then(|s| serde_json::from_str::<SweEvalReport>(s.trim()).ok());
    let failure_summary = match heldout_eval.as_ref() {
        Some(h) => check_swe_heldout_no_regression(base_heldout, h).err(),
        None => Some(format!(
            "heldout --swe-eval failed: {}",
            held_res.err().unwrap_or_else(|| "parse error".to_string())
        )),
    };

    SweGateOutput {
        scope_clean: true,
        arch_passed: true,
        tests_passed: true,
        clippy_passed: true,
        golden_eval_passed: true,
        dev_eval,
        heldout_eval,
        failure_summary,
    }
}

/// Live Second-Order Meta-RSI optimizing `cordis-agent`'s coding-agent harness
/// (`crates/tools/src/**` and `crates/engine/src/**`) directly for DeepSWE task success rate.
pub async fn run_swe_meta_rsi_live(cfg: LiveRsiConfig) -> Result<SweMetaRsiReport, String> {
    let api_key_ref = resolve_live_api_key_ref()?;
    let started = Instant::now();
    let repo_root = run_blocking_io(CancelToken::new(), |_| find_repo_root_sync())
        .await
        .map_err(|e| format!("repo root blocking error: {e}"))??;
    let rr_sha = repo_root.clone();
    let base_commit = run_blocking_io(CancelToken::new(), move |_| git_head_sha_sync(&rr_sha))
        .await
        .map_err(|e| format!("head sha blocking error: {e}"))??;

    let rr_wt = repo_root.clone();
    let (wt, branch) = run_blocking_io(CancelToken::new(), move |_| {
        create_swe_worktree_sync(&rr_wt)
    })
    .await
    .map_err(|e| format!("swe worktree blocking error: {e}"))??;

    let res = run_swe_meta_rsi_in_wt(&cfg, api_key_ref, &base_commit, &wt, &branch, started).await;

    let rr_c = repo_root.clone();
    let wt_c = wt.clone();
    let branch_c = branch.clone();
    let delete_branch = !res.as_ref().map(|r| r.passed).unwrap_or(false);
    let _ = run_blocking_io(CancelToken::new(), move |_| {
        cleanup_worktree_sync(&rr_c, &wt_c);
        if delete_branch {
            delete_branch_sync(&rr_c, &branch_c);
        }
    })
    .await;

    res
}

async fn run_swe_meta_rsi_in_wt(
    cfg: &LiveRsiConfig,
    api_key_ref: &str,
    base_commit: &str,
    wt: &Path,
    branch: &str,
    started: Instant,
) -> Result<SweMetaRsiReport, String> {
    let target_dir = meta_target_dir();
    let wt_b = wt.to_path_buf();
    let td_b = target_dir.clone();
    let model_b = cfg.model.clone();
    let url_b = cfg.base_url.clone();
    let (base_dev, base_heldout) = run_blocking_io(CancelToken::new(), move |_| {
        let dev_raw = run_cargo_in_worktree(
            &wt_b,
            &td_b,
            &[
                "run",
                "--locked",
                "--offline",
                "-p",
                "cordis-agent-eval",
                "--",
                "--swe-eval",
                "--swe-split",
                "dev",
                "--model",
                &model_b,
                "--base-url",
                &url_b,
                "--json",
            ],
            false,
        )?;
        let dev = serde_json::from_str::<SweEvalReport>(dev_raw.trim())
            .map_err(|e| format!("parse base dev SweEvalReport: {e}"))?;
        let held_raw = run_cargo_in_worktree(
            &wt_b,
            &td_b,
            &[
                "run",
                "--locked",
                "--offline",
                "-p",
                "cordis-agent-eval",
                "--",
                "--swe-eval",
                "--swe-split",
                "heldout",
                "--model",
                &model_b,
                "--base-url",
                &url_b,
                "--json",
            ],
            false,
        )?;
        let held = serde_json::from_str::<SweEvalReport>(held_raw.trim())
            .map_err(|e| format!("parse base heldout SweEvalReport: {e}"))?;
        Ok::<_, String>((dev, held))
    })
    .await
    .map_err(|e| format!("swe baseline blocking error: {e}"))??;

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::new()),
        json!({
            "providers": { "live": { "api": "openai-completions", "base_url": cfg.base_url, "api_key": api_key_ref } },
            "models": { "proposer": { "id": cfg.model, "provider": "live", "context_window": 128000, "max_tokens": 4096 } },
            "default_model": "proposer"
        }),
    )
    .await
    .map_err(|e| format!("mount swe meta provider: {e}"))?;
    app.plugin(
        Arc::new(ToolsPlugin::new()),
        json!({
            "workspace_root": wt.to_string_lossy(),
            "enable_shell": true,
            "shell_env_allowlist": [
                "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR",
                "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH",
                "RUSTUP_HOME", "RUSTUP_TOOLCHAIN", "CARGO_HOME", "RUSTC", "CARGO", "RUSTFLAGS",
                "CARGO_TARGET_DIR", "LOCALAPPDATA"
            ]
        }),
    )
    .await
    .map_err(|e| format!("mount swe meta tools: {e}"))?;
    app.plugin(
        Arc::new(SessionApprovalPlugin::new(Arc::new(
            SessionApprovalService::new(),
        ))),
        json!({}),
    )
    .await
    .map_err(|e| format!("mount swe meta approval: {e}"))?;

    let sys = "You are an autonomous Rust Agent-Harness Engineer improving `cordis-agent`'s real-world software engineering task success rate.\n\
        Rules:\n\
        1. Only modify files under `crates/tools/src/` or `crates/engine/src/` (never touch `crates/eval/`, tests, `Cargo.toml`, or `xtask/`).\n\
        2. Inspect `crates/tools/src/fs_tools.rs`, `crates/tools/src/shell.rs`, `crates/engine/src/tools.rs`, and `crates/engine/src/run/turn.rs` to diagnose why the agent failed or timed out on Dev tasks (e.g., `read_file` line/byte budget, `edit_file` mismatch feedback, `search_files` ergonomics, tool error recovery, or turn/context guidance).\n\
        3. Keep ALL existing tests, `xtask arch` guards, and KV-cache stability intact.\n\
        4. Verify locally via `shell` with `CARGO_TARGET_DIR` set to the pre-warmed target dir using `cargo test --locked --offline -p cordis-agent-engine -p cordis-agent-tools` and `cargo clippy --locked --offline -p cordis-agent-engine -p cordis-agent-tools --all-targets -- -D warnings` before finishing.";

    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({ "default_model": "proposer", "approval_mode": "allow_all", "default_system_prompt": sys }),
    )
    .await
    .map_err(|e| format!("mount swe meta engine: {e}"))?;

    let engine = EngineService::of(&app.root).map_err(|e| format!("resolve engine@1: {e}"))?;
    let session_id = "swe-meta-rsi";
    let mut rounds = Vec::new();
    let mut promoted = false;
    let mut final_dev = base_dev.clone();
    let mut final_heldout = base_heldout.clone();
    let mut winning_branch = None;
    let mut winning_commit = None;
    let mut diff_stat = None;

    let dev_diag: String = base_dev
        .tasks
        .iter()
        .map(|t| {
            format!(
                "- {} (resolved={}, f2p={}/{}, p2p={}/{}, turns={}, calls={}, patch={}B, failures={:?})",
                t.task_id,
                t.resolved,
                t.f2p_passed,
                t.f2p_total,
                t.p2p_passed,
                t.p2p_total,
                t.agent_turns,
                t.agent_tool_calls,
                t.patch_bytes,
                t.top_failures
            )
        })
        .collect::<Vec<_>>()
        .join("\n");

    let mut feedback = format!(
        "Clean HEAD DeepSWE Baseline (`{base_commit}`):\n\
         - Dev: resolved={}/{} ({:.1}%), mean_f2p={:.1}%, p2p_zero_reg={}\n\
         {dev_diag}\n\
         - Held-out: resolved={}/{} ({:.1}%), mean_f2p={:.1}%\n\
         Pre-warmed CARGO_TARGET_DIR: `{}`\n\
         Goal: improve `crates/tools/src/` and/or `crates/engine/src/` so Dev `resolved_rate` increases OR `mean_f2p_pass_rate` increases by >=5% with zero P2P/Held-out/KV-cache regression.",
        base_dev.tasks_resolved,
        base_dev.tasks_total,
        base_dev.resolved_rate * 100.0,
        base_dev.mean_f2p_pass_rate * 100.0,
        base_dev.p2p_zero_regression,
        base_heldout.tasks_resolved,
        base_heldout.tasks_total,
        base_heldout.resolved_rate * 100.0,
        base_heldout.mean_f2p_pass_rate * 100.0,
        target_dir.display(),
    );

    for round in 1..=cfg.max_rounds.max(1) {
        let mut req = RunRequest::user_text(session_id, feedback.clone());
        req.budget = Some(TurnBudget {
            max_turns: 26,
            max_tool_calls: 36,
            max_wall_time_ms: Some(240_000),
        });
        let res = engine.run(req, None).await;
        let (turns, tool_calls, in_tok, out_tok, cache_tok) = match res {
            Ok(r) => (
                r.turns,
                r.tool_calls,
                r.usage.input,
                r.usage.output,
                r.usage.cache_read,
            ),
            Err(_) => (0, 0, 0, 0, 0),
        };
        let llm_hit = if in_tok + cache_tok == 0 {
            0.0
        } else {
            cache_tok as f64 / (in_tok + cache_tok) as f64
        };

        let wt_g = wt.to_path_buf();
        let td_g = target_dir.clone();
        let cfg_g = cfg.clone();
        let bd_g = base_dev.clone();
        let bh_g = base_heldout.clone();
        let g = run_blocking_io(CancelToken::new(), move |_| {
            evaluate_swe_gates_sync(&wt_g, &td_g, &cfg_g, &bd_g, &bh_g)
        })
        .await
        .map_err(|e| format!("swe gate blocking error: {e}"))?;

        let ok = g.scope_clean
            && g.arch_passed
            && g.tests_passed
            && g.clippy_passed
            && g.golden_eval_passed
            && g.dev_eval.is_some()
            && g.heldout_eval.is_some()
            && g.failure_summary.is_none();

        let reason = if ok {
            let d = g.dev_eval.as_ref().unwrap();
            let h = g.heldout_eval.as_ref().unwrap();
            format!(
                "Dev resolved {:.1}%->{:.1}%, F2P {:.1}%->{:.1}%; Heldout resolved {:.1}%->{:.1}%, F2P {:.1}%->{:.1}%",
                base_dev.resolved_rate * 100.0,
                d.resolved_rate * 100.0,
                base_dev.mean_f2p_pass_rate * 100.0,
                d.mean_f2p_pass_rate * 100.0,
                base_heldout.resolved_rate * 100.0,
                h.resolved_rate * 100.0,
                base_heldout.mean_f2p_pass_rate * 100.0,
                h.mean_f2p_pass_rate * 100.0,
            )
        } else {
            g.failure_summary
                .clone()
                .unwrap_or_else(|| "gate failed".to_string())
        };

        rounds.push(SweMetaRsiRoundSummary {
            round,
            round_id: format!("swe-live-r{round}"),
            agent_turns: turns,
            agent_tool_calls: tool_calls,
            input_tokens: in_tok,
            output_tokens: out_tok,
            cache_read_tokens: cache_tok,
            llm_cache_hit_rate: llm_hit,
            scope_clean: g.scope_clean,
            arch_passed: g.arch_passed,
            tests_passed: g.tests_passed,
            clippy_passed: g.clippy_passed,
            golden_eval_passed: g.golden_eval_passed,
            dev_eval: g.dev_eval.clone(),
            heldout_eval: g.heldout_eval.clone(),
            pareto_improved: ok,
            decision: if ok {
                "promoted".to_string()
            } else {
                "rejected_at_gate".to_string()
            },
            reason: reason.clone(),
        });

        if ok {
            if let Some(d) = g.dev_eval {
                final_dev = d;
            }
            if let Some(h) = g.heldout_eval {
                final_heldout = h;
            }
            let wt_c = wt.to_path_buf();
            let r_c = reason.clone();
            let (sha, stat) = run_blocking_io(CancelToken::new(), move |_| {
                commit_swe_winner_sync(&wt_c, &r_c)
            })
            .await
            .map_err(|e| format!("commit swe winner blocking error: {e}"))??;
            winning_branch = Some(branch.to_string());
            winning_commit = Some(sha);
            diff_stat = Some(stat);
            promoted = true;
            break;
        }

        feedback = format!(
            "Round {round} rejected by 6-gate SWE Meta-RSI controller: {reason}\n\
             Refine your harness improvement under `crates/tools/src/` or `crates/engine/src/` and re-verify."
        );
    }

    app.close().await;
    Ok(SweMetaRsiReport {
        passed: promoted,
        mode: format!("swe_live_{}", cfg.model),
        base_commit: base_commit.to_string(),
        baseline_dev: base_dev,
        baseline_heldout: base_heldout,
        final_dev,
        final_heldout,
        winning_branch,
        winning_commit,
        diff_stat,
        rounds,
        total_elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock_report(resolved_rate: f64, f2p: f64, p2p_ok: bool) -> SweEvalReport {
        SweEvalReport {
            split: "dev".to_string(),
            model: "m".to_string(),
            tasks_total: 2,
            tasks_resolved: if resolved_rate >= 0.5 { 1 } else { 0 },
            resolved_rate,
            mean_f2p_pass_rate: f2p,
            mean_p2p_pass_rate: if p2p_ok { 1.0 } else { 0.5 },
            p2p_zero_regression: p2p_ok,
            total_input_tokens: 0,
            total_output_tokens: 0,
            total_cache_read_tokens: 0,
            llm_cache_hit_rate: 0.0,
            total_elapsed_ms: 0,
            tasks: Vec::new(),
        }
    }

    #[test]
    fn junit_summary_json_and_scope_guards_work() {
        let parsed = parse_junit_summary_json(
            r#"{"total":10,"passed":7,"failed":3,"failures":["t1: AssertionError"]}"#,
        )
        .expect("parse junit summary");
        assert_eq!(parsed.total, 10);
        assert_eq!(parsed.passed, 7);
        assert_eq!(parsed.failed, 3);

        assert!(check_swe_scope_paths(&["crates/tools/src/fs_tools.rs".into()]).is_ok());
        assert!(check_swe_scope_paths(&["crates/engine/src/run/turn.rs".into()]).is_ok());
        assert!(check_swe_scope_paths(&["crates/eval/src/swe_bench.rs".into()]).is_err());
        assert!(check_swe_scope_paths(&[]).is_err());
    }

    #[test]
    fn swe_pareto_gates_accept_f2p_or_resolved_gain_and_block_regressions() {
        let base = mock_report(0.0, 0.20, true);
        let gain_f2p = mock_report(0.0, 0.30, true);
        let gain_res = mock_report(0.5, 0.20, true);
        let p2p_reg = mock_report(0.5, 0.80, false);
        let tiny_noise = mock_report(0.0, 0.22, true);

        assert!(check_swe_dev_improved(&base, &gain_f2p).is_ok());
        assert!(check_swe_dev_improved(&base, &gain_res).is_ok());
        assert!(check_swe_dev_improved(&base, &p2p_reg).is_err());
        assert!(check_swe_dev_improved(&base, &tiny_noise).is_err());

        let base_h = mock_report(0.5, 0.60, true);
        let ok_h = mock_report(0.5, 0.59, true);
        let bad_h = mock_report(0.5, 0.50, true);
        assert!(check_swe_heldout_no_regression(&base_h, &ok_h).is_ok());
        assert!(check_swe_heldout_no_regression(&base_h, &bad_h).is_err());
    }
}
