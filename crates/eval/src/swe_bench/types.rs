use crate::prod_stack::{ProdStackOptions, ProdStackReport};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;

pub(crate) static SWE_SEQ: AtomicU64 = AtomicU64::new(1);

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
    pub cargo_setup_args: &'static [&'static str],
    pub cargo_new_args: &'static [&'static str],
    pub cargo_base_args: &'static [&'static str],
}

// Opt-in only. Do not change the default dev or heldout cohort.
const fn fastapi_task(
    task_id: &'static str,
    new_test_paths: &'static [&'static str],
) -> SweTaskSpec {
    SweTaskSpec {
        task_id,
        split: "pilot",
        language: "python",
        repo_url: "https://github.com/fastapi/fastapi",
        base_commit: "11614be9021aa4ac078d4d0693a8b5250a1010d8",
        pip_packages: &[
            "-e",
            ".",
            "pytest",
            "httpx",
            "starlette==1.0.0",
            "pydantic>=2.7.0",
            "anyio==4.8.0",
            "orjson",
            "ujson",
            "dirty-equals",
            "inline-snapshot",
            "pytest-timeout",
            "pdm-backend",
        ],
        new_test_paths,
        base_test_paths: &[
            "tests/test_include_router_defaults_overrides.py",
            "tests/test_deprecated_responses.py",
            "tests/test_generate_unique_id_function.py",
        ],
        cargo_setup_args: &[],
        cargo_new_args: &[],
        cargo_base_args: &[],
    }
}

pub(super) const PILOT_TASKS: &[SweTaskSpec] = &[
    fastapi_task(
        "fastapi-implicit-head-options",
        &["tests/test_implicit_head_options.py"],
    ),
    fastapi_task(
        "fastapi-deprecation-response-headers",
        &["tests/test_deprecation_sunset_headers.py"],
    ),
];

pub const VERIFIED_DEEPSWE_TASKS: &[SweTaskSpec] = &[
    // --- Dev (6 tasks: 6 Python) ---
    SweTaskSpec {
        task_id: "vulture-persistent-analysis-cache",
        split: "dev",
        language: "python",
        repo_url: "https://github.com/jendrikseipp/vulture",
        base_commit: "1eb212f0a0707ad6f4c720bb2010c2b7517cf0f9",
        pip_packages: &["-e", ".", "pytest", "pytest-cov", "setuptools", "wheel"],
        new_test_paths: &["tests/test_cache.py"],
        base_test_paths: &["tests/test_config.py"],
        cargo_setup_args: &[],
        cargo_new_args: &[],
        cargo_base_args: &[],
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
        base_test_paths: &["tests/test_errors.py"],
        cargo_setup_args: &[],
        cargo_new_args: &[],
        cargo_base_args: &[],
    },
    SweTaskSpec {
        task_id: "tomlkit-toml-table-converters",
        split: "dev",
        language: "python",
        repo_url: "https://github.com/python-poetry/tomlkit",
        base_commit: "dd05eebc8ed9e30fc6c223088a5a450cb54c1cab",
        pip_packages: &["-e", ".", "pytest", "poetry-core"],
        new_test_paths: &["tests/test_convert.py"],
        base_test_paths: &["tests/test_api.py"],
        cargo_setup_args: &[],
        cargo_new_args: &[],
        cargo_base_args: &[],
    },
    SweTaskSpec {
        task_id: "httpx-streaming-json-iteration",
        split: "dev",
        language: "python",
        repo_url: "https://github.com/encode/httpx",
        base_commit: "b5addb64f0161ff6bfe94c124ef76f6a1fba5254",
        pip_packages: &[
            "-e",
            ".",
            "pytest",
            "anyio",
            "trio",
            "trustme",
            "uvicorn",
            "chardet",
            "zstandard",
            "brotli",
            "hatchling",
            "hatch-fancy-pypi-readme",
            "editables",
        ],
        new_test_paths: &["tests/test_json_stream.py"],
        base_test_paths: &[
            "tests/models/test_headers.py",
            "tests/models/test_cookies.py",
        ],
        cargo_setup_args: &[],
        cargo_new_args: &[],
        cargo_base_args: &[],
    },
    SweTaskSpec {
        task_id: "sqlite-utils-safe-import-checkpoints",
        split: "dev",
        language: "python",
        repo_url: "https://github.com/simonw/sqlite-utils",
        base_commit: "8d74ffc93292c604d5827e2b44fffedca0c28c19",
        pip_packages: &[
            "-e",
            ".",
            "pytest",
            "pytest-cov",
            "hypothesis",
            "click",
            "click-default-group",
            "pluggy",
            "python-dateutil",
            "sqlite-fts4",
            "tabulate",
            "setuptools",
        ],
        new_test_paths: &["tests/test_safe_bulk_import.py"],
        base_test_paths: &["tests/test_analyze.py"],
        cargo_setup_args: &[],
        cargo_new_args: &[],
        cargo_base_args: &[],
    },
    SweTaskSpec {
        task_id: "python-statemachine-state-data-scoping",
        split: "dev",
        language: "python",
        repo_url: "https://github.com/fgmacedo/python-statemachine",
        base_commit: "8d17ba9f6ba8420cf05fddb94013bc221ed9a222",
        pip_packages: &[
            "-e",
            ".",
            "pytest",
            "pytest-asyncio",
            "pytest-mock",
            "pytest-timeout",
            "pydot",
            "hatchling",
            "editables",
        ],
        new_test_paths: &["tests/test_state_data.py"],
        base_test_paths: &["tests/test_callbacks.py", "tests/test_copy.py"],
        cargo_setup_args: &[],
        cargo_new_args: &[],
        cargo_base_args: &[],
    },
    // --- Held-out (6 tasks: 6 Python) ---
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
        cargo_setup_args: &[],
        cargo_new_args: &[],
        cargo_base_args: &[],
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
        cargo_setup_args: &[],
        cargo_new_args: &[],
        cargo_base_args: &[],
    },
    SweTaskSpec {
        task_id: "httpx-deterministic-cookie-store",
        split: "heldout",
        language: "python",
        repo_url: "https://github.com/encode/httpx",
        base_commit: "b5addb64f0161ff6bfe94c124ef76f6a1fba5254",
        pip_packages: &[
            "-e",
            ".",
            "pytest",
            "anyio",
            "trio",
            "trustme",
            "uvicorn",
            "chardet",
            "zstandard",
            "brotli",
            "hatchling",
            "hatch-fancy-pypi-readme",
            "editables",
        ],
        new_test_paths: &["tests/models/test_cookie_store.py"],
        base_test_paths: &["tests/models/test_cookies.py"],
        cargo_setup_args: &[],
        cargo_new_args: &[],
        cargo_base_args: &[],
    },
    SweTaskSpec {
        task_id: "bandit-incremental-cache-control",
        split: "heldout",
        language: "python",
        repo_url: "https://github.com/PyCQA/bandit",
        base_commit: "765f00d3f202f83f61d03f882f80a2d5142d81f8",
        pip_packages: &[
            "-e",
            ".",
            "pytest",
            "testtools",
            "fixtures",
            "PyYAML",
            "tomli",
            "stevedore",
            "rich",
            "pbr",
            "setuptools",
        ],
        new_test_paths: &["tests/functional/test_incremental_cli.py"],
        base_test_paths: &[
            "tests/unit/core/test_issue.py",
            "tests/unit/core/test_blacklisting.py",
        ],
        cargo_setup_args: &[],
        cargo_new_args: &[],
        cargo_base_args: &[],
    },
    SweTaskSpec {
        task_id: "mashumaro-flattened-dataclass-fields",
        split: "heldout",
        language: "python",
        repo_url: "https://github.com/Fatal1ty/mashumaro",
        base_commit: "de139fd51c4d347666d109a8aea9d25451d908f6",
        pip_packages: &[
            "-e",
            ".",
            "pytest",
            "typing-extensions",
            "pyyaml",
            "msgpack",
            "orjson",
            "tomli",
            "setuptools",
        ],
        new_test_paths: &["test.py"],
        base_test_paths: &["tests/test_aliases.py", "tests/test_slots.py"],
        cargo_setup_args: &[],
        cargo_new_args: &[],
        cargo_base_args: &[],
    },
    SweTaskSpec {
        task_id: "httpx-multipart-response-parsing",
        split: "heldout",
        language: "python",
        repo_url: "https://github.com/encode/httpx",
        base_commit: "b5addb64f0161ff6bfe94c124ef76f6a1fba5254",
        pip_packages: &[
            "-e",
            ".",
            "pytest",
            "anyio",
            "trio",
            "trustme",
            "uvicorn",
            "chardet",
            "zstandard",
            "brotli",
            "hatchling",
            "hatch-fancy-pypi-readme",
            "editables",
        ],
        new_test_paths: &["tests/test_multipart_response.py"],
        base_test_paths: &[
            "tests/models/test_headers.py",
            "tests/models/test_cookies.py",
        ],
        cargo_setup_args: &[],
        cargo_new_args: &[],
        cargo_base_args: &[],
    },
    SweTaskSpec {
        task_id: "adaptix-name-mapping-aliases",
        split: "heldout",
        language: "python",
        repo_url: "https://github.com/reagento/adaptix",
        base_commit: "a691069fcadf9131e5f7a5a130a022dc678f3e1d",
        pip_packages: &[
            "-e",
            ".",
            "-e",
            "tests/tests_helpers",
            "pytest",
            "setuptools",
        ],
        new_test_paths: &["tests/integration/morphing/test_aliases.py"],
        base_test_paths: &["tests/integration/morphing/test_basics.py"],
        cargo_setup_args: &[],
        cargo_new_args: &[],
        cargo_base_args: &[],
    },
    SweTaskSpec {
        task_id: "bandit-interprocedural-taint-checks",
        split: "heldout",
        language: "python",
        repo_url: "https://github.com/PyCQA/bandit",
        base_commit: "b46fa3a2723635aa29cc012538df4867ac2ac006",
        pip_packages: &[
            "-e",
            ".",
            "pytest",
            "testtools",
            "fixtures",
            "PyYAML",
            "tomli",
            "stevedore",
            "rich",
            "pbr",
            "setuptools",
        ],
        new_test_paths: &["tests/functional/test_taint_new.py"],
        base_test_paths: &[
            "tests/unit/core/test_issue.py",
            "tests/unit/core/test_blacklisting.py",
        ],
        cargo_setup_args: &[],
        cargo_new_args: &[],
        cargo_base_args: &[],
    },
    SweTaskSpec {
        task_id: "bandit-structured-nosec-directives",
        split: "heldout",
        language: "python",
        repo_url: "https://github.com/PyCQA/bandit",
        base_commit: "b46fa3a2723635aa29cc012538df4867ac2ac006",
        pip_packages: &[
            "-e",
            ".",
            "pytest",
            "testtools",
            "fixtures",
            "PyYAML",
            "tomli",
            "stevedore",
            "rich",
            "pbr",
            "setuptools",
        ],
        new_test_paths: &["tests/unit/core/test_nosec_directives.py"],
        base_test_paths: &[
            "tests/unit/core/test_issue.py",
            "tests/unit/core/test_blacklisting.py",
        ],
        cargo_setup_args: &[],
        cargo_new_args: &[],
        cargo_base_args: &[],
    },
    SweTaskSpec {
        task_id: "gql-incremental-graphql-delivery",
        split: "heldout",
        language: "python",
        repo_url: "https://github.com/graphql-python/gql",
        base_commit: "f07c89f8f065010a36b4263eded209b2b1d37063",
        pip_packages: &[
            "-e",
            ".",
            "pytest",
            "pytest-asyncio",
            "aiohttp",
            "httpx",
            "requests",
            "websockets",
            "setuptools",
        ],
        new_test_paths: &["tests/test_incremental_delivery.py"],
        base_test_paths: &["tests/test_graphql_request.py"],
        cargo_setup_args: &[],
        cargo_new_args: &[],
        cargo_base_args: &[],
    },
    SweTaskSpec {
        task_id: "ipython-session-bundle-replay",
        split: "heldout",
        language: "python",
        repo_url: "https://github.com/ipython/ipython",
        base_commit: "0bb317d10fdcb3aa13beb1031d5f10e5b821203b",
        pip_packages: &["-e", ".", "pytest", "testpath", "pickleshare", "setuptools"],
        new_test_paths: &["tests/test_session_bundle.py"],
        base_test_paths: &["tests/test_events.py", "tests/test_capture.py"],
        cargo_setup_args: &[],
        cargo_new_args: &[],
        cargo_base_args: &[],
    },
    SweTaskSpec {
        task_id: "kombu-single-active-consumer-priority",
        split: "heldout",
        language: "python",
        repo_url: "https://github.com/celery/kombu",
        base_commit: "3c5c1bd86376ee73d52a4cc770bdaeab15bbc2f3",
        pip_packages: &[
            "-e",
            ".",
            "pytest",
            "pytz",
            "PyYAML",
            "msgpack",
            "hypothesis",
            "setuptools",
        ],
        new_test_paths: &["t/unit/transport/virtual/test_sac_priority.py"],
        base_test_paths: &["t/unit/transport/virtual/test_base.py"],
        cargo_setup_args: &[],
        cargo_new_args: &[],
        cargo_base_args: &[],
    },
    SweTaskSpec {
        task_id: "kombu-virtual-queue-dead-lettering",
        split: "heldout",
        language: "python",
        repo_url: "https://github.com/celery/kombu",
        base_commit: "3c5c1bd86376ee73d52a4cc770bdaeab15bbc2f3",
        pip_packages: &[
            "-e",
            ".",
            "pytest",
            "pytz",
            "PyYAML",
            "msgpack",
            "hypothesis",
            "setuptools",
        ],
        new_test_paths: &["t/unit/transport/virtual/test_dlx_ttl.py"],
        base_test_paths: &["t/unit/transport/virtual/test_base.py"],
        cargo_setup_args: &[],
        cargo_new_args: &[],
        cargo_base_args: &[],
    },
    SweTaskSpec {
        task_id: "mnamer-daemon-watch-lifecycle",
        split: "heldout",
        language: "python",
        repo_url: "https://github.com/jkwill87/mnamer",
        base_commit: "73f5b537c8cad998e8e6d6bc40ad60e2e23bf268",
        pip_packages: &["-e", ".", "pytest"],
        new_test_paths: &["tests/e2e/test_watch_folder_daemon_mode.py"],
        base_test_paths: &["tests/local/test_argument.py"],
        cargo_setup_args: &[],
        cargo_new_args: &[],
        cargo_base_args: &[],
    },
    SweTaskSpec {
        task_id: "mobly-grouped-test-barriers",
        split: "heldout",
        language: "python",
        repo_url: "https://github.com/google/mobly",
        base_commit: "ec052921917ef201e73cc8e275dc91c5706b345f",
        pip_packages: &[
            "-e",
            ".",
            "pytest",
            "portpicker",
            "pyyaml",
            "mock",
            "pytz",
            "setuptools",
        ],
        new_test_paths: &["tests/mobly/execution_phases_test.py"],
        base_test_paths: &["tests/mobly/base_test_test.py"],
        cargo_setup_args: &[],
        cargo_new_args: &[],
        cargo_base_args: &[],
    },
    SweTaskSpec {
        task_id: "returns-validated-error-accumulation",
        split: "heldout",
        language: "python",
        repo_url: "https://github.com/dry-python/returns",
        base_commit: "41607fae1289de2787523c452d75212206b9c7c0",
        pip_packages: &[
            "-e",
            ".",
            "pytest",
            "pytest-subtests",
            "hypothesis",
            "anyio",
            "poetry-core",
            "editables",
        ],
        new_test_paths: &["tests/test_validated"],
        base_test_paths: &["tests/test_result/test_result_bind.py"],
        cargo_setup_args: &[],
        cargo_new_args: &[],
        cargo_base_args: &[],
    },
    SweTaskSpec {
        task_id: "textual-kitty-key-phases",
        split: "heldout",
        language: "python",
        repo_url: "https://github.com/Textualize/textual",
        base_commit: "9737a5ab723f79e59f0a83eb036a3d15fad6b054",
        pip_packages: &[
            "-e",
            ".",
            "pytest",
            "pytest-asyncio",
            "poetry-core",
            "editables",
        ],
        new_test_paths: &["tests/test_kitty_keyboard_protocol.py"],
        base_test_paths: &["tests/test_xterm_parser.py"],
        cargo_setup_args: &[],
        cargo_new_args: &[],
        cargo_base_args: &[],
    },
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SweStrategyProfile {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_prompt_template: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_system_guidance: Option<String>,
    pub enable_soft_budget_notices: bool,
    pub soft_budget_warn_pct: u8,
    pub soft_budget_final_pct: u8,
    pub default_shell_timeout_ms: u64,
    pub max_shell_timeout_ms: u64,
    pub max_read_lines: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_turns: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tool_calls: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_wall_time_ms: Option<u64>,
}

impl Default for SweStrategyProfile {
    fn default() -> Self {
        Self {
            name: "default".to_string(),
            system_prompt_template: None,
            extra_system_guidance: None,
            enable_soft_budget_notices: true,
            soft_budget_warn_pct: 75,
            soft_budget_final_pct: 90,
            default_shell_timeout_ms: 30_000,
            max_shell_timeout_ms: 90_000,
            max_read_lines: 500,
            max_turns: None,
            max_tool_calls: None,
            max_wall_time_ms: None,
        }
    }
}

impl SweStrategyProfile {
    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("strategy.name must not be empty".to_string());
        }
        if !(1..=99).contains(&self.soft_budget_warn_pct) {
            return Err("strategy.soft_budget_warn_pct must be between 1 and 99".to_string());
        }
        if !(1..=99).contains(&self.soft_budget_final_pct) {
            return Err("strategy.soft_budget_final_pct must be between 1 and 99".to_string());
        }
        if self.soft_budget_warn_pct >= self.soft_budget_final_pct {
            return Err(
                "strategy.soft_budget_warn_pct must be < soft_budget_final_pct".to_string(),
            );
        }
        if self.default_shell_timeout_ms == 0 {
            return Err("strategy.default_shell_timeout_ms must be >= 1".to_string());
        }
        if self.default_shell_timeout_ms > self.max_shell_timeout_ms {
            return Err(
                "strategy.default_shell_timeout_ms must be <= max_shell_timeout_ms".to_string(),
            );
        }
        if self.max_read_lines == 0 {
            return Err("strategy.max_read_lines must be >= 1".to_string());
        }
        if self.max_turns == Some(0) {
            return Err("strategy.max_turns must be >= 1 when set".to_string());
        }
        if self.max_tool_calls == Some(0) {
            return Err("strategy.max_tool_calls must be >= 1 when set".to_string());
        }
        if self.max_wall_time_ms.is_some_and(|ms| ms < 1_000) {
            return Err("strategy.max_wall_time_ms must be >= 1000 when set".to_string());
        }
        Ok(())
    }

    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        let profile: Self =
            serde_json::from_str(raw).map_err(|e| format!("invalid SWE strategy JSON: {e}"))?;
        profile.validate()?;
        Ok(profile)
    }

    pub fn render_system_prompt(&self, shell_platform: &str) -> String {
        let mut base = if let Some(tpl) = &self.system_prompt_template {
            tpl.replace("{shell_platform}", shell_platform)
        } else {
            format!(
                "You are an autonomous software engineer solving a real repository issue in a clean workspace on {shell_platform}.\n\
                Rules:\n\
                1. On large files (>300 lines), call `read_file` with `outline: true` first to locate classes/functions, then read targeted `offset`/`limit` ranges; sample definitions, consumers and tests together using search_files with context_lines and max_per_file, batch independent read-only calls in parallel, and avoid re-reading unchanged files.\n\
                2. On Windows `cmd.exe`, NEVER run Unix utilities (`ls`, `grep`, `cat`, `head`, `sed`, `find`) or bash syntax; use `edit_file` (with `edits` array for multi-hunk) or `apply_patch` for edits, `write_file` for new source/test files, and `shell` with `stdin` (e.g. `command: '<python> -'`, `stdin: '<multi-line script>'`) for quick one-turn verification probes without creating scratch files. The workspace is strictly offline: NEVER run `pip install`, `pip download`, network commands, `git fsck`/reflog archaeology, unrequested linters (`ruff`/`mypy`/`flake8`), or unrelated doc/changelog edits (`CHANGELOG.md`).\n\
                3. Run focused checks first. For slow suites, identify the failing or stalled scope before repeating costly work. Use explicit test paths and bounded commands (hard cap {}ms).\n\
                4. {} Prefer direct shell argv for checks and stdin for multiline input. A pipeline exit cannot establish individual results.\n\
                5. Recheck affected behavior after changes, remove scratch files and disclose verification gaps. Once targeted tests pass cleanly with no regressions, stop running redundant checks and report your concise final summary. When a commit is requested, confirm the final branch, HEAD, diff and outstanding changes. {}",
                self.max_shell_timeout_ms, elfin_tools::CHECK_GUIDANCE, elfin_tools::GIT_CHECK_GUIDANCE
            )
        };
        if let Some(extra) = &self.extra_system_guidance {
            let trimmed = extra.trim();
            if !trimmed.is_empty() {
                base.push_str("\n\nAdditional guidance:\n");
                base.push_str(trimmed);
            }
        }
        base
    }
}

#[derive(Debug, Clone)]
pub struct SweEvalConfig {
    pub full_manifest: bool,
    pub require_commit: bool,
    pub require_new_branch: bool,
    pub pi_cli: Option<PathBuf>,
    pub external_agent: Option<String>,
    pub artifact_dir: Option<PathBuf>,
    pub replay_dir: Option<PathBuf>,
    pub bench_tasks_root: PathBuf,
    pub split: SweSplit,
    pub task_filter: Vec<String>,
    pub base_url: String,
    pub model: String,
    pub reasoning: Option<elfin_ir::ReasoningSetting>,
    pub max_turns: u32,
    pub max_tool_calls: u32,
    pub max_wall_time_ms: u64,
    pub concurrency: usize,
    pub strategy: SweStrategyProfile,
    pub prod_stack: ProdStackOptions,
}

impl SweEvalConfig {
    pub fn needs_commit(&self) -> bool {
        self.require_commit || self.require_new_branch
    }

    pub fn is_native_runner(&self) -> bool {
        self.replay_dir.is_none() && self.external_agent.is_none() && self.pi_cli.is_none()
    }

    /// Fail-closed SSOT validation for all SWE runner mode & native-only option combinations.
    pub fn validate(&self) -> Result<(), String> {
        if self.replay_dir.is_some()
            && (self.pi_cli.is_some()
                || self.external_agent.is_some()
                || self.artifact_dir.is_some())
        {
            return Err("replay reads existing artifacts and cannot launch another agent or overwrite artifacts".into());
        }
        if self.pi_cli.is_some() && self.external_agent.is_some() {
            return Err("cannot combine `--swe-pi-cli` with `--swe-external-agent`".into());
        }
        if !self.is_native_runner() {
            if self.prod_stack.enabled {
                return Err("--prod-stack requires the native Elfin SWE runner".into());
            }
            if self.needs_commit() {
                return Err("delivery checks require a live Elfin workspace".into());
            }
            if self.reasoning.is_some() {
                return Err(
                    "`--swe-reasoning-effort` requires the native Elfin SWE runner (fail-closed)"
                        .into(),
                );
            }
        }
        if self.prod_stack.enabled {
            self.prod_stack.validate()?;
        }
        Ok(())
    }
}

impl Default for SweEvalConfig {
    fn default() -> Self {
        let bench_tasks_root = std::env::var("ELFIN_DEEPSWE_DIR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("bench/deep-swe/tasks"));
        Self {
            full_manifest: false,
            require_commit: false,
            require_new_branch: false,
            pi_cli: None,
            external_agent: None,
            artifact_dir: None,
            replay_dir: None,
            bench_tasks_root,
            split: SweSplit::All,
            task_filter: Vec::new(),
            base_url: "https://api.deepseek.com/v1".to_string(),
            model: "deepseek-flash".to_string(),
            reasoning: None,
            max_turns: 200,
            max_tool_calls: 320,
            max_wall_time_ms: 900_000,
            concurrency: 1,
            strategy: SweStrategyProfile::default(),
            prod_stack: ProdStackOptions::default(),
        }
    }
}

pub use elfin_ir::DeliverySnapshot;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SweTaskAttribution {
    #[serde(default)]
    pub task_inputs: String,
    #[serde(default)]
    pub f2p_selection: String,
    #[serde(default)]
    pub p2p_selection: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_branches: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<DeliverySnapshot>,
    #[serde(default)]
    pub exit_zero_with_failure_summary: u32,
    pub setup_ms: u64,
    pub model_ms: u64,
    pub tool_ms: u64,
    pub verify_ms: u64,
    /// Tool start only. The edit may subsequently fail.
    #[serde(
        default,
        alias = "first_write_turn",
        skip_serializing_if = "Option::is_none"
    )]
    pub first_write_attempt_turn: Option<u32>,
    /// Timing diagnostic only. Acceptance is evaluated independently in the verifier.
    #[serde(
        default,
        alias = "first_verify_turn",
        skip_serializing_if = "Option::is_none"
    )]
    pub first_shell_after_write_attempt_turn: Option<u32>,
    #[serde(default)]
    pub compaction_count: u32,
    #[serde(default)]
    pub compaction_uncached_tokens: u64,
    #[serde(default)]
    pub budget_rejected_tool_calls: u32,
    /// Engine events, including calls which may fail during tool validation.
    #[serde(default)]
    pub shell_calls_started: u32,
    #[serde(default)]
    pub shell_calls_finished: u32,
    /// Only observed process results count here, independent of request text.
    #[serde(default)]
    pub shell_exits: u32,
    #[serde(default)]
    pub shell_timeouts: u32,
    #[serde(default)]
    pub context_required_calls: u32,
    /// Whether a direct green test observation (`CheckObservation::Reported`) occurred after the
    /// final successful workspace edit in this task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub green_test_after_last_edit: Option<bool>,
    /// Whether the final assistant message claimed completion/verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_completion: Option<bool>,
    /// Count of `ContractVerdict::DiscriminatingPass` comparisons observed during the task.
    #[serde(default)]
    pub discriminating_checks_passed: u32,
    /// Count of `ContractVerdict::Regression` comparisons observed during the task.
    #[serde(default)]
    pub contract_regressions_observed: u32,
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
    #[serde(default)]
    pub verification: String,
    #[serde(default)]
    pub f2p_expected: Option<usize>,
    #[serde(default)]
    pub p2p_expected: Option<usize>,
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
    #[serde(default)]
    pub run_status: String,
    #[serde(default)]
    pub failure_category: String,
    #[serde(default)]
    pub tool_calls_by_name: BTreeMap<String, u32>,
    #[serde(default)]
    pub tool_errors_by_name: BTreeMap<String, u32>,
    /// Heuristic count of requests. Neither execution nor a successful verification is implied.
    #[serde(default, alias = "shell_pytest_runs")]
    pub test_command_requests: u32,
    #[serde(default)]
    pub edit_failures: u32,
    #[serde(default)]
    pub edit_multi_hunk_calls: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shell_error_samples: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edit_error_samples: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_assistant_excerpt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution: Option<SweTaskAttribution>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prod_stack: Option<ProdStackReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SweReportAttributionSummary {
    pub median_turns: f64,
    pub total_tool_calls: u32,
    pub avg_calls_per_turn: f64,
    pub completed_tasks: usize,
    pub wall_time_timeout_tasks: usize,
    pub solved_but_timeout_tasks: usize,
    pub zero_compaction_total: usize,
    pub zero_compaction_resolved: usize,
    pub compacted_total: usize,
    pub compacted_resolved: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SweEvalReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inputs: Option<RunInputs>,
    #[serde(default)]
    pub patch_source: String,
    #[serde(default)]
    pub tasks_completed_resolved: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elfin_git_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_os: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_turns: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tool_calls: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_wall_time_ms: Option<u64>,
    #[serde(default)]
    pub require_new_branch: bool,
    #[serde(default)]
    pub agent: String,
    /// The verifier is independent of the agent host's permission policy.
    #[serde(default)]
    pub approval_mode: String,
    pub split: String,
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<String>,
    pub tasks_total: usize,
    pub tasks_resolved: usize,
    /// Report separately from patch correctness for clean, commit-required runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tasks_delivered: Option<usize>,
    pub resolved_rate: f64,
    pub mean_f2p_pass_rate: f64,
    pub mean_p2p_pass_rate: f64,
    pub p2p_zero_regression: bool,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub total_cache_read_tokens: u64,
    pub llm_cache_hit_rate: f64,
    pub total_elapsed_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution_summary: Option<SweReportAttributionSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub governance: Option<super::metrics::SweGovernanceSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prod_stack: Option<ProdStackReport>,
    pub tasks: Vec<SweTaskResult>,
}

impl SweEvalReport {
    /// The admission threshold evaluates the declared deliverable. Stored patch
    /// replay has no observable agent terminal status.
    pub fn admission_rate(&self) -> f64 {
        if self.tasks_total == 0 {
            return 0.0;
        }
        self.tasks_delivered.unwrap_or(self.tasks_resolved) as f64 / self.tasks_total as f64
    }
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

pub(crate) fn compact_excerpt(raw: &str, max_chars: usize) -> String {
    let compact: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let count = compact.chars().count();
    if count <= max_chars {
        compact
    } else {
        let mut out: String = compact.chars().take(max_chars.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunInputs {
    pub concurrency: usize,
    pub full_manifest: bool,
    pub strategy_id: String,
    pub environment_id: String,
    pub verifier_id: String,
    pub binary_sha256: String,
}
