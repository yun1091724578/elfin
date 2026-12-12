//! Optional Git checks composed from the same bounded, cancellable shell runner.
//! A private checkout separates relative writes, not absolute paths or services.
use crate::{
    config::{is_git_oid as oid, ToolsPluginConfig},
    error::ToolExecOutcome,
    sandbox::WorkspaceSandbox,
    shell::{compute_effective_timeout_ms, exec_shell_with_sink},
};
use corin::core::{run_blocking_io, CancelToken, StreamSink};
use elfin_ir::{ToolExecutionOutput, UserContent};
use serde_json::{json, Value};
use tokio::time::{Duration, Instant};

/// Shared usage guidance for coding clients that enable the shell tool.
pub const GIT_CHECK_GUIDANCE: &str = "For Git comparisons record the initial full commit. For baseline checks use a disposable checkout instead of stashing or switching the working tree. Set command to the executable and argv to its arguments only. Add baseline_commit for the baseline, or delivery_base for a requested commit on the working tree. Both take the initial full hash. Use relative paths and verify import origins. Commit scoped, verified work when requested before optional exploration, preserve unrelated edits and recheck status after further changes.";

fn fail(reason: impl Into<String>) -> ToolExecOutcome {
    ToolExecOutcome::Completed(ToolExecutionOutput::err_text(reason.into()))
}

struct Check<'a> {
    cfg: &'a ToolsPluginConfig,
    cancel: &'a CancelToken,
    deadline: Instant,
}
impl Check<'_> {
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
    ) -> Result<ToolExecutionOutput, ToolExecOutcome> {
        let args = json!({"command":"git","argv":argv,"timeout_ms":self.remaining()?});
        match exec_shell_with_sink(
            ws,
            self.cfg,
            args,
            Some(self.remaining()?),
            self.cancel,
            None,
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
            self.git(
                source,
                &[
                    "clone",
                    "--quiet",
                    "--local",
                    "--no-hardlinks",
                    "--no-checkout",
                    "--no-tags",
                    "--",
                    ".",
                    dst,
                ],
            )
            .await?;
            self.git(
                &copy,
                &[
                    "-c",
                    "core.hooksPath=.git/elfin-empty-hooks",
                    "checkout",
                    "--quiet",
                    "--detach",
                    "--no-recurse-submodules",
                    hash,
                    "--",
                ],
            )
            .await?;
            let result = exec_shell_with_sink(
                &copy,
                self.cfg,
                args,
                Some(self.remaining()?),
                self.cancel,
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
            exec_shell_with_sink(ws, self.cfg, args, Some(remaining), self.cancel, sink).await;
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
        let status = self
            .git(
                ws,
                &[
                    "--no-optional-locks",
                    "-c",
                    "core.fsmonitor=false",
                    "status",
                    "--porcelain=v2",
                    "--branch",
                    "--untracked-files=normal",
                    "--ignore-submodules=none",
                ],
            )
            .await
            .ok()?;
        let UserContent::Text { text } = status.content.first()? else {
            return None;
        };
        if text.contains("bytes omitted") || text.contains("--- stderr ---") {
            return None;
        }
        let mut lines = text
            .lines()
            .skip_while(|line| !line.starts_with("# branch.oid "));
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
    mut args: Value,
    timeout: Option<u64>,
    cancel: &CancelToken,
    sink: Option<&StreamSink>,
) -> ToolExecOutcome {
    let mut modes = ["baseline_commit", "delivery_base", "compare_commit"]
        .into_iter()
        .filter(|key| args.get(*key).is_some());
    let mode = modes.next();
    if modes.next().is_some() {
        return fail("choose only one Git check mode");
    }
    if mode.is_none() && cfg.commit_base.is_none() {
        return exec_shell_with_sink(ws, cfg, args, timeout, cancel, sink).await;
    }
    let ms = compute_effective_timeout_ms(
        cfg.default_shell_timeout_ms,
        cfg.max_shell_timeout_ms,
        args["timeout_ms"].as_u64(),
        timeout,
    );
    let check = Check {
        cfg,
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
    let Some(key) = mode else {
        let mut result = exec_shell_with_sink(ws, cfg, args, timeout, cancel, sink).await;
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
    let value = args.as_object_mut().unwrap().remove(key).unwrap();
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
    let mut result = exec_shell_with_sink(ws, cfg, args, timeout, cancel, sink).await;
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
