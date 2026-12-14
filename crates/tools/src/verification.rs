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
use tokio::time::{Duration, Instant};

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

    async fn git(
        &self,
        ws: &WorkspaceSandbox,
        argv: &[&str],
        mode: ShellOutput<'_>,
    ) -> Result<ToolExecutionOutput, ToolExecOutcome> {
        let remaining = self.remaining()?;
        let args = json!({"command":"git","argv":argv,"timeout_ms":remaining});
        let git_env = hardened_git_env();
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

    async fn baseline(
        &self,
        source: &WorkspaceSandbox,
        hash: &str,
        args: Value,
        sink: Option<&StreamSink>,
    ) -> Result<ToolExecOutcome, ToolExecOutcome> {
        let root = source.root().to_owned();
        let (dir, copy) = run_blocking_io(self.cancel.clone(), move |_| {
            if !root.join(".git").exists() {
                return Err("baseline requires a Git workspace root".to_owned());
            }
            let dir = tempfile::Builder::new()
                .prefix("elfin-check-")
                .tempdir()
                .map_err(|e| e.to_string())?;
            let copy = WorkspaceSandbox::new(dir.path()).map_err(|e| e.to_string())?;
            if copy.root().starts_with(root) {
                return Err("verification directory inside workspace".to_owned());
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
            self.git(source, &clone_argv, ShellOutput::Display(None))
                .await?;
            let checkout_argv = hardened_git_argv(&[
                "checkout",
                "--quiet",
                "--detach",
                "--no-recurse-submodules",
                hash,
                "--",
            ]);
            self.git(&copy, &checkout_argv, ShellOutput::Display(None))
                .await?;
            let result =
                exec_shell_with_sink(self.shell_ctx(&copy), args, Some(self.remaining()?), sink)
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
    ws: &WorkspaceSandbox,
    cfg: &ToolsPluginConfig,
    shell_sandbox: Option<&ShellExecutionBoundary>,
    mut args: Value,
    timeout: Option<u64>,
    cancel: &CancelToken,
    sink: Option<&StreamSink>,
) -> ToolExecOutcome {
    let run_ctx = ShellRunContext {
        sandbox: ws,
        cfg,
        shell_sandbox,
        cancel,
    };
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
            if !redirected && observed_tests(out) {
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
        check.attach_delivery(ws, hash, out).await;
    }
    result
}

fn observed_tests(out: &ToolExecutionOutput) -> bool {
    !out.is_error
        && matches!(
            elfin_ir::ToolResultDetails::from_metadata(out.metadata.as_ref()),
            Some(elfin_ir::ToolResultDetails::Shell {
                exit_code: Some(0),
                timed_out: false,
                test_signal: Some(elfin_ir::TestOutputSignal::TestsReported),
                ..
            })
        )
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
