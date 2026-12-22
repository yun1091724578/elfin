//! Optional Git checks composed from the same bounded, cancellable shell runner.
//! A private checkout separates relative writes, not absolute paths or services.
use crate::{
    config::{is_git_oid as oid, ToolsPluginConfig},
    error::ToolExecOutcome,
    sandbox::WorkspaceSandbox,
    shell::{
        compute_effective_timeout_ms, exec_shell_with_sink, execute_shell_with_internal_env,
        sandbox_seam::ShellExecutionBoundary, ShellOutput, ShellRunContext,
    },
};
use corin::core::{run_blocking_io, CancelToken, StreamSink};
use elfin_ir::{ToolExecutionOutput, UserContent};
use serde_json::{json, Value};
use std::collections::BTreeMap;
#[cfg(windows)]
use std::sync::Arc;
use tokio::time::{Duration, Instant};

/// One verification contract for interactive, headless and evaluation hosts.
pub const CHECK_GUIDANCE: &str = "Check each changed public behavior against the request and its callers. Use a discriminating boundary case. If expectations changed, compare against the old contract separately and explain why. Recheck after edits and distinguish observed results from untested scope.";

/// Shared usage guidance for Git workspaces when the shell tool is enabled.
pub const GIT_CHECK_GUIDANCE: &str = "For Git comparisons record the initial full SHA. Use shell argv with baseline_commit (disposable clone, never stash/checkout) or delivery_base (requested commit check), relative paths, and verified import origins. Commit scoped verified work before extra exploration, preserve unrelated edits, and recheck status after changes.";

#[cfg(windows)]
const NULL_DEVICE: &str = "NUL";
#[cfg(not(windows))]
const NULL_DEVICE: &str = "/dev/null";

#[cfg(windows)]
const HOOKS_PATH_CONFIG: &str = "core.hooksPath=NUL";
#[cfg(not(windows))]
const HOOKS_PATH_CONFIG: &str = "core.hooksPath=/dev/null";

/// GitSpawn defense-in-depth config overrides injected before every internal `git` subcommand
/// (`clone --local`, `checkout`, `status`) so malicious `.git/config` hooks, fsmonitor daemons,
/// pagers, external diff drivers, ext protocols, or ssh commands never execute on untrusted repos.
const HARDENED_GIT_CONFIG_ARGS: &[&str] = &[
    "-c",
    "core.fsmonitor=false",
    "-c",
    HOOKS_PATH_CONFIG,
    "-c",
    "core.pager=cat",
    "-c",
    "diff.external=",
    "-c",
    "protocol.ext.allow=never",
    "-c",
    "core.sshCommand=false",
];

fn hardened_git_argv<'a>(subcommand_args: &[&'a str]) -> Vec<&'a str> {
    let mut argv = Vec::with_capacity(HARDENED_GIT_CONFIG_ARGS.len() + subcommand_args.len());
    argv.extend_from_slice(HARDENED_GIT_CONFIG_ARGS);
    argv.extend_from_slice(subcommand_args);
    argv
}

fn hardened_git_env() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("GIT_CONFIG_NOSYSTEM".to_string(), "1".to_string()),
        ("GIT_CONFIG_GLOBAL".to_string(), NULL_DEVICE.to_string()),
        ("GIT_ATTR_NOSYSTEM".to_string(), "1".to_string()),
    ])
}

/// On Windows, an elevated host process creates directories owned by `BUILTIN\Administrators`
/// (`S-1-5-32-544`), whereas an AppContainer child runs under the unelevated user SID. Scope
/// Git's `safe.directory` check strictly to the exact validated checkout/workspace path(s).
#[cfg(windows)]
fn insert_git_safe_directories(env: &mut BTreeMap<String, String>, paths: &[&std::path::Path]) {
    let mut entries = Vec::with_capacity(paths.len());
    for path in paths {
        let plain = elfin_fs::strip_verbatim_prefix(path);
        if let Some(text) = plain.to_str() {
            entries.push(text.replace('\\', "/"));
        }
    }
    if entries.is_empty() {
        return;
    }
    env.insert("GIT_CONFIG_COUNT".to_string(), entries.len().to_string());
    for (idx, entry) in entries.into_iter().enumerate() {
        env.insert(
            format!("GIT_CONFIG_KEY_{idx}"),
            "safe.directory".to_string(),
        );
        env.insert(format!("GIT_CONFIG_VALUE_{idx}"), entry);
    }
}

fn fail(reason: impl Into<String>) -> ToolExecOutcome {
    ToolExecOutcome::Completed(ToolExecutionOutput::err_text(reason.into()))
}

struct Check<'a> {
    cfg: &'a ToolsPluginConfig,
    shell_sandbox: Option<&'a ShellExecutionBoundary>,
    cancel: &'a CancelToken,
    deadline: Instant,
}
impl Check<'_> {
    fn shell_ctx<'a>(&'a self, ws: &'a WorkspaceSandbox) -> ShellRunContext<'a> {
        ShellRunContext {
            sandbox: ws,
            cfg: self.cfg,
            shell_sandbox: self.shell_sandbox,
            bg_procs: None,
            session_id: None,
            cancel: self.cancel,
        }
    }

    fn remaining(&self) -> Result<u64, ToolExecOutcome> {
        let ms = self
            .deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u64;
        if ms == 0 {
            Err(fail("verification deadline elapsed"))
        } else {
            Ok(ms)
        }
    }

    #[cfg(windows)]
    async fn read_reference(
        &self,
        ws: &WorkspaceSandbox,
        path: &str,
    ) -> Result<String, ToolExecOutcome> {
        // Allow no caller-supplied command, options or redirection. The path
        // is either HEAD or the validated branch from HEAD, never a user path.
        let lookup = path.to_owned();
        let source = ws.clone();
        // T3 runs *inside* the AppContainer. Read there under its token.
        // In T1 the host must only validate the selector and leave the
        // actual read to a child using the existing sandbox launcher.
        let in_worker = self.shell_sandbox.is_none();
        let content = run_blocking_io(self.cancel.clone(), move |_| {
            let validated = crate::git_view::source(&source, &lookup)?;
            if in_worker {
                crate::git_view::read_in_worker(&validated).map(Some)
            } else {
                Ok(None)
            }
        })
        .await
        .map_err(|e| fail(e.to_string()))?
        .map_err(|e| fail(e.to_string()))?;
        if let Some(content) = content {
            return Ok(content);
        }
        let cmd = std::path::PathBuf::from(
            std::env::var_os("SystemRoot").ok_or_else(|| fail("no Windows root"))?,
        )
        .join("System32/cmd.exe");
        let args = json!({"command":cmd,"argv":["/d","/c","type",path.replace('/',"\\")]});
        let result = execute_shell_with_internal_env(
            self.shell_ctx(ws),
            args,
            &BTreeMap::new(),
            Some(self.remaining()?),
            ShellOutput::Stdout,
        )
        .await;
        if let ToolExecOutcome::Completed(out) = result {
            if let Some(UserContent::Text { text }) = out.content.first() {
                if !out.is_error && text.len() <= 1024 && text.lines().count() == 1 {
                    return Ok(text.trim_end().into());
                }
            }
        }
        Err(fail("Git reference unavailable"))
    }

    async fn git(
        &self,
        ws: &WorkspaceSandbox,
        argv: &[&str],
        mode: ShellOutput<'_>,
    ) -> Result<ToolExecutionOutput, ToolExecOutcome> {
        let remaining = self.remaining()?;
        let args = json!({"command":"git","argv":argv,"timeout_ms":remaining});
        let git_env = hardened_git_env();
        #[cfg(windows)]
        let mut git_env = git_env;
        #[cfg(windows)]
        let _view = if argv.contains(&"status") {
            if let Some(parent) = self.private_parent().await? {
                let head = self.read_reference(ws, ".git/HEAD").await?;
                let reference =
                    match crate::git_view::branch(&head).map_err(|e| fail(e.to_string()))? {
                        Some(name) => Some(
                            self.read_reference(ws, &format!(".git/refs/heads/{name}"))
                                .await?,
                        ),
                        None => None,
                    };
                let source = ws.clone();
                let (dir, index) = run_blocking_io(self.cancel.clone(), move |_| {
                    crate::git_view::status_view(&source, &parent, &head, reference.as_deref())
                })
                .await
                .map_err(|e| fail(e.to_string()))?
                .map_err(|e| fail(e.to_string()))?;
                for (key, path) in [
                    ("GIT_DIR", dir.path().join(".git")),
                    ("GIT_INDEX_FILE", index),
                    ("GIT_WORK_TREE", ws.root().to_owned()),
                ] {
                    let plain = elfin_fs::strip_verbatim_prefix(&path);
                    git_env.insert(
                        key.to_owned(),
                        plain
                            .to_str()
                            .ok_or_else(|| fail("non-UTF8 Git path"))?
                            .to_owned(),
                    );
                }
                insert_git_safe_directories(&mut git_env, &[ws.root(), dir.path()]);
                Some(dir)
            } else {
                insert_git_safe_directories(&mut git_env, &[ws.root()]);
                None
            }
        } else {
            insert_git_safe_directories(&mut git_env, &[ws.root()]);
            None
        };
        match execute_shell_with_internal_env(
            self.shell_ctx(ws),
            args,
            &git_env,
            Some(remaining),
            mode,
        )
        .await
        {
            ToolExecOutcome::Completed(out) if !out.is_error => Ok(out),
            other => Err(other),
        }
    }

    #[cfg(windows)]
    async fn private_parent(&self) -> Result<Option<std::path::PathBuf>, ToolExecOutcome> {
        let launcher = self.shell_sandbox.map(|b| Arc::clone(&b.launcher));
        run_blocking_io(self.cancel.clone(), move |_| {
            launcher
                .and_then(|l| l.verification_parent())
                .or_else(crate::git_view::worker_parent)
        })
        .await
        .map_err(|e| fail(e.to_string()))
    }

    async fn baseline(
        &self,
        source: &WorkspaceSandbox,
        hash: &str,
        args: Value,
        sink: Option<&StreamSink>,
    ) -> Result<ToolExecOutcome, ToolExecOutcome> {
        let root = source.root().to_owned();
        #[cfg(windows)]
        let parent = self.private_parent().await?;
        #[cfg(windows)]
        let source_clone = source.clone();
        #[cfg(windows)]
        let selected = hash.to_owned();
        #[cfg(not(windows))]
        let parent: Option<std::path::PathBuf> = None;
        let parent_copy = parent.clone();
        let private = parent.is_some();
        let (dir, copy) = run_blocking_io(self.cancel.clone(), move |_| {
            if !root.join(".git").exists() {
                return Err("baseline requires a Git workspace root".to_owned());
            }
            let mut builder = tempfile::Builder::new();
            builder.prefix("elfin-check-");
            let dir = match parent_copy {
                Some(base) => builder.tempdir_in(base),
                None => builder.tempdir(),
            }
            .map_err(|e| e.to_string())?;
            let copy = WorkspaceSandbox::new(dir.path()).map_err(|e| e.to_string())?;
            if copy.root().starts_with(root) {
                return Err("verification directory inside workspace".to_owned());
            }
            #[cfg(windows)]
            if private {
                crate::git_view::init(&source_clone, dir.path(), &selected, None)
                    .map_err(|e| e.to_string())?;
            }
            Ok((dir, copy))
        })
        .await
        .map_err(|e| fail(e.to_string()))?
        .map_err(fail)?;
        let result = async {
            let dst = dir
                .path()
                .to_str()
                .ok_or_else(|| fail("non-UTF8 temporary directory"))?;
            let clone_argv = hardened_git_argv(&[
                "clone",
                "--quiet",
                "--local",
                "--no-hardlinks",
                "--no-checkout",
                "--no-tags",
                "--",
                ".",
                dst,
            ]);
            if !private {
                self.git(source, &clone_argv, ShellOutput::Display(None))
                    .await?;
            }
            let checkout_argv = hardened_git_argv(&[
                "checkout",
                "--quiet",
                "--detach",
                "--no-recurse-submodules",
                hash,
                "--",
            ]);
            #[cfg(windows)]
            let scoped = self.shell_sandbox.cloned().map(|mut boundary| {
                if parent.is_some() {
                    boundary.verification = Some(dir.path().to_owned());
                }
                boundary
            });
            let isolated = Check {
                #[cfg(windows)]
                shell_sandbox: scoped.as_ref(),
                ..*self
            };
            if private {
                for argv in [
                    hardened_git_argv(&["read-tree", hash]),
                    hardened_git_argv(&["checkout-index", "--all"]),
                ] {
                    isolated
                        .git(&copy, &argv, ShellOutput::Display(None))
                        .await?;
                }
            } else {
                isolated
                    .git(&copy, &checkout_argv, ShellOutput::Display(None))
                    .await?;
            }
            #[cfg(windows)]
            let result = if private {
                let mut baseline_env = BTreeMap::new();
                insert_git_safe_directories(&mut baseline_env, &[copy.root()]);
                execute_shell_with_internal_env(
                    isolated.shell_ctx(&copy),
                    args,
                    &baseline_env,
                    Some(self.remaining()?),
                    ShellOutput::Display(sink),
                )
                .await
            } else {
                exec_shell_with_sink(
                    isolated.shell_ctx(&copy),
                    args,
                    Some(self.remaining()?),
                    sink,
                )
                .await
            };
            #[cfg(not(windows))]
            let result = exec_shell_with_sink(
                isolated.shell_ctx(&copy),
                args,
                Some(self.remaining()?),
                sink,
            )
            .await;
            Ok(result)
        }
        .await;
        let cleanup = run_blocking_io(CancelToken::new(), move |_| dir.close()).await;
        match (result, cleanup) {
            (Ok(ToolExecOutcome::Completed(mut out)), Ok(Err(_)) | Err(_)) => {
                out.content.push(UserContent::Text {
                    text: "Temporary checkout cleanup could not be confirmed.".into(),
                });
                Ok(ToolExecOutcome::Completed(out))
            }
            (result, _) => result,
        }
    }

    async fn compare(
        &self,
        ws: &WorkspaceSandbox,
        hash: &str,
        args: Value,
        sink: Option<&StreamSink>,
    ) -> ToolExecOutcome {
        // A failing probe is useful evidence. A failed checkout, timeout or
        // missing executable is not permission to continue in the live tree.
        let baseline = match self.baseline(ws, hash, args.clone(), None).await {
            Ok(ToolExecOutcome::Completed(out)) if crate::comparison::exit(&out).is_some() => out,
            Ok(ToolExecOutcome::Completed(mut out)) | Err(ToolExecOutcome::Completed(mut out)) => {
                annotate(
                    &mut out,
                    "baseline_commit",
                    json!(hash),
                    "[comparison stopped during baseline, working tree command not run]".into(),
                );
                return ToolExecOutcome::Completed(out);
            }
            Ok(other) | Err(other) => return other,
        };
        let remaining = match self.remaining() {
            Ok(ms) => ms,
            Err(out) => return out,
        };
        let mut result =
            exec_shell_with_sink(self.shell_ctx(ws), args, Some(remaining), sink).await;
        if let ToolExecOutcome::Completed(out) = &mut result {
            crate::comparison::attach(hash, &baseline, out);
            if let Some(base) = self
                .cfg
                .commit_base
                .as_deref()
                .filter(|_| observed_tests(out))
            {
                self.attach_delivery(ws, base, out).await;
            }
        }
        result
    }

    async fn attach_delivery(
        &self,
        ws: &WorkspaceSandbox,
        base: &str,
        out: &mut ToolExecutionOutput,
    ) {
        let (data, note) = self
            .delivery(ws, base)
            .await
            .unwrap_or_else(|| (Value::Null, "[Git status unavailable]".into()));
        annotate(out, "delivery", data, note);
    }

    async fn delivery(&self, ws: &WorkspaceSandbox, base: &str) -> Option<(Value, String)> {
        let root = ws.root().to_owned();
        if !run_blocking_io(self.cancel.clone(), move |_| root.join(".git").exists())
            .await
            .ok()?
        {
            return None;
        }
        let argv = hardened_git_argv(&[
            "--no-optional-locks",
            "status",
            "--porcelain=v2",
            "--branch",
            "--untracked-files=normal",
            "--ignore-submodules=none",
        ]);
        let status = self.git(ws, &argv, ShellOutput::Stdout).await.ok()?;
        let UserContent::Text { text } = status.content.first()? else {
            return None;
        };
        let mut lines = text.lines();
        let head = lines.next()?.strip_prefix("# branch.oid ")?;
        let branch = lines.next()?.strip_prefix("# branch.head ")?;
        if !oid(head) || branch.is_empty() {
            return None;
        }
        let pending = lines.any(|l| !l.starts_with("# "));
        let state = if pending {
            "pending changes or incomplete status"
        } else {
            "clean"
        };
        let changed = !head.eq_ignore_ascii_case(base);
        let snapshot = elfin_ir::DeliverySnapshot {
            head: head.to_owned(),
            branch: (branch != "(detached)").then(|| branch.to_owned()),
            head_changed: changed,
            clean: !pending,
        };
        let mut metadata = json!(snapshot);
        metadata["base"] = json!(base);
        Some((
            metadata,
            format!(
                "[Git after command: {branch}, HEAD {head}, changed from base={changed}, {state}]"
            ),
        ))
    }
}
fn annotate(out: &mut ToolExecutionOutput, key: &str, value: Value, note: String) {
    out.metadata.get_or_insert_with(|| json!({}))[key] = value;
    if let Some(UserContent::Text { text }) = out.content.first_mut() {
        text.insert_str(0, &format!("{note}\n"))
    }
}

pub(crate) async fn execute(
    run_ctx: ShellRunContext<'_>,
    mut args: Value,
    timeout: Option<u64>,
    sink: Option<&StreamSink>,
) -> ToolExecOutcome {
    let ShellRunContext {
        sandbox: ws,
        cfg,
        shell_sandbox,
        cancel,
        ..
    } = run_ctx;
    let mut modes = ["baseline_commit", "delivery_base", "compare_commit"]
        .into_iter()
        .filter_map(|key| args.as_object_mut()?.remove(key).map(|value| (key, value)));
    let mode = modes.next();
    if modes.next().is_some() {
        return fail("choose only one Git check mode");
    }
    if mode.is_none() && cfg.commit_base.is_none() {
        return exec_shell_with_sink(run_ctx, args, timeout, sink).await;
    }
    let ms = compute_effective_timeout_ms(
        cfg.default_shell_timeout_ms,
        cfg.max_shell_timeout_ms,
        args["timeout_ms"].as_u64(),
        timeout,
    );
    let check = Check {
        cfg,
        shell_sandbox,
        cancel,
        deadline: Instant::now() + Duration::from_millis(ms),
    };
    // Git redirection could switch either checkout back to the caller's index.
    let git_env = |key: &String| key.to_ascii_uppercase().starts_with("GIT_");
    let redirected = cfg.shell_inherit_all_env
        || cfg.shell_env_allowlist.iter().any(git_env)
        || args["env"]
            .as_object()
            .is_some_and(|env| env.keys().any(git_env));
    let Some((key, value)) = mode else {
        let mut result = exec_shell_with_sink(run_ctx, args, timeout, sink).await;
        if let (Some(base), ToolExecOutcome::Completed(out)) =
            (cfg.commit_base.as_deref(), &mut result)
        {
            if !redirected
                && (observed_tests(out)
                    || crate::checks::classify(out) == Some(elfin_ir::CheckObservation::Unverified))
            {
                check.attach_delivery(ws, base, out).await;
            }
        }
        return result;
    };
    if redirected {
        return fail("Git checks require filtered environment without Git overrides");
    }
    if args["command"].as_str().is_none_or(|s| s.trim().is_empty()) || !args["argv"].is_array() {
        return fail(
            r#"Git checks require direct execution. Example: {"command":"python","argv":["-m","pytest"],"baseline_commit":"<full SHA>"}. Do not include the executable in argv."#,
        );
    }
    let delivery = key == "delivery_base";
    if !cfg.enable_shell || (!delivery && !cfg.enable_write) {
        return fail(
            "Git checks require shell access and disposable checkouts require write tools",
        );
    }
    let Some(hash) = value.as_str().filter(|s| oid(s)) else {
        return fail(
            "use the exact full commit hash from git rev-parse HEAD at the start of the task",
        );
    };
    if delivery
        && cfg
            .commit_base
            .as_deref()
            .is_some_and(|base| !base.eq_ignore_ascii_case(hash))
    {
        return fail("delivery_base must match the configured starting commit");
    }
    if key == "compare_commit" {
        return check.compare(ws, hash, args, sink).await;
    }
    if key == "baseline_commit" {
        let mut result = match check.baseline(ws, hash, args, sink).await {
            Ok(result) => result,
            Err(error) => return error,
        };
        if let ToolExecOutcome::Completed(out) = &mut result {
            annotate(
                out,
                "baseline_commit",
                json!(hash),
                format!("[disposable baseline {hash}, not the working tree]"),
            );
        }
        return result;
    }
    let mut result = exec_shell_with_sink(run_ctx, args, timeout, sink).await;
    if let ToolExecOutcome::Completed(out) = &mut result {
        let promoted_running = matches!(
            elfin_ir::ToolResultDetails::from_metadata(out.metadata.as_ref()),
            Some(elfin_ir::ToolResultDetails::BackgroundProcess { running: true, .. })
        );
        if !promoted_running {
            check.attach_delivery(ws, hash, out).await;
        }
    }
    result
}

fn observed_tests(out: &ToolExecutionOutput) -> bool {
    crate::checks::classify(out) == Some(elfin_ir::CheckObservation::Reported)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardened_git_argv_injects_gitspawn_defense_flags_before_subcommand() {
        let argv = hardened_git_argv(&["clone", "--local", ".", "/tmp/dst"]);
        for pair in [
            ["-c", "core.fsmonitor=false"],
            ["-c", HOOKS_PATH_CONFIG],
            ["-c", "core.pager=cat"],
            ["-c", "diff.external="],
            ["-c", "protocol.ext.allow=never"],
            ["-c", "core.sshCommand=false"],
        ] {
            assert!(
                argv.windows(2).any(|w| w == pair),
                "missing GitSpawn defense pair {pair:?} in {argv:?}"
            );
        }
        assert!(
            !argv.contains(&"filter.*.smudge="),
            "no-op filter.*.smudge= must be removed"
        );
        let clone_pos = argv.iter().position(|&a| a == "clone").expect("clone arg");
        assert!(clone_pos >= HARDENED_GIT_CONFIG_ARGS.len());

        let env = hardened_git_env();
        assert_eq!(
            env.get("GIT_CONFIG_NOSYSTEM").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            env.get("GIT_CONFIG_GLOBAL").map(String::as_str),
            Some(NULL_DEVICE)
        );
        assert_eq!(env.get("GIT_ATTR_NOSYSTEM").map(String::as_str), Some("1"));
    }
}
