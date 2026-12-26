//! A single host-owned, dependency-free Rust target. The only workspace
//! input is a canonical pair of bounded integer constants. Never run a
//! workspace manifest, build script, test harness or arbitrary Rust source.
use super::binding::Binding;
use super::binding::Handoff;
use crate::HostStackError;
use corin::core::{run_blocking_io, BoxFuture, CancelToken};
use elfin_driver::{
    api::CheckRequest,
    domain::{Check, Failure},
};
use elfin_ir::{SandboxEnforcementLevel, ToolExecutionRequest, ToolResultDetails, UserContent};
use elfin_sandbox::{InPlaceSandboxConfig, InPlaceWorkspaceSandbox};
use elfin_session::JsonlSessionStore;
use elfin_tools::{ToolsPluginConfig, ToolsService};
use std::{
    fs::{self, File},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::time::Instant;

pub const TARGET: &str = "rust-fixture-v1";
pub const SCOPE: &str = "src/fixture.rs";
const MANIFEST: &str = r#"[package]
name = "drive-fixture"
version = "0.1.0"
edition = "2021"
build = false
autotests = false
autobins = false
autoexamples = false
autobenches = false
autolib = false
[[test]]
name = "fixture"
path = "fixture_test.rs"
[workspace]
"#;
const LOCK: &str = r#"version = 4

[[package]]
name = "drive-fixture"
version = "0.1.0"
"#;
const TESTS: &str = r#"include!("fixture.rs");
fn observed(id:&str, actual:&str) {
    use std::io::Write;
    let mut file=std::fs::File::create_new(id).unwrap();
    file.write_all(actual.as_bytes()).unwrap();
}
#[test] fn parse(){
    let value=u32::from_str_radix("10", RADIX).unwrap();
    observed("parse.value",&value.to_string());
    assert_eq!(value,10);
}
#[test] fn render(){
    let value=format!("{:0width$}",7,width=WIDTH);
    observed("render.value",&value);
    assert_eq!(value,"07");
}
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Input {
    radix: u32,
    width: usize,
}
impl Input {
    fn source(self) -> String {
        format!(
            "pub const RADIX: u32 = {};\npub const WIDTH: usize = {};\n",
            self.radix, self.width
        )
    }
    fn read(root: &Path) -> Option<Self> {
        let path = root.join(SCOPE);
        if path.canonicalize().ok()? != path || !path.is_file() || path.metadata().ok()?.len() > 128
        {
            return None;
        }
        let source = fs::read_to_string(path).ok()?;
        let mut lines = source.lines();
        let radix = lines
            .next()?
            .strip_prefix("pub const RADIX: u32 = ")?
            .strip_suffix(';')?
            .parse()
            .ok()?;
        let width = lines
            .next()?
            .strip_prefix("pub const WIDTH: usize = ")?
            .strip_suffix(';')?
            .parse()
            .ok()?;
        let input = Self { radix, width };
        ((2..=36).contains(&radix) && width <= 32 && source == input.source()).then_some(input)
    }
    // The only executable test source is the sealed host harness. Each
    // exact invocation must create one new observation in its fresh directory.
    fn observations(self, root: &Path, completed: usize) -> bool {
        let render = "0".repeat(self.width.saturating_sub(1)) + "7";
        [("parse.value",self.radix.to_string()),("render.value",render)].into_iter().enumerate().all(|(i,(name,expected))|{
            let path=root.join(name);
            if i>=completed {return matches!(path.symlink_metadata(),Err(e) if e.kind()==std::io::ErrorKind::NotFound);}
            path.canonicalize().ok().as_ref()==Some(&path) &&
                path.metadata().is_ok_and(|m|m.is_file() && m.len()==expected.len() as u64) &&
                fs::read_to_string(path).is_ok_and(|text|text==expected)
        })
    }
    fn expected(self) -> [bool; 2] {
        [self.radix == 10, self.width == 2]
    }
}
pub(super) struct Fixed {
    #[cfg(feature = "driver-experiment")]
    pub(super) writes: std::sync::atomic::AtomicU64,
    workspace: PathBuf,
    build: PathBuf,
    cargo: PathBuf,
    input: corin::core::sync::Mutex<Input>,
    writable: bool,
    owner: Vec<u8>,
    lease: elfin_tools::WorkspaceLease,
    _session: elfin_tools::WorkspaceLease,
    store: JsonlSessionStore,
    _lock: File,
    busy: AtomicBool,
    stale: AtomicBool,
}
fn invalid() -> HostStackError {
    HostStackError::Config("invalid or non-exclusive fixed Rust target".into())
}
impl Fixed {
    pub(super) fn bind(
        b: &Binding,
        store: JsonlSessionStore,
        prepared: Option<elfin_tools::WorkspaceLease>,
    ) -> Result<Self, HostStackError> {
        let writable = prepared.is_some();
        let workspace = b.workspace.canonicalize()?;
        let build = b.build_root.canonicalize()?;
        let session = store.data_dir().canonicalize()?;
        let cargo = b.cargo.canonicalize()?;
        if b.definition.checker != TARGET
            || b.definition.scope != SCOPE
            || !b.cargo.is_absolute()
            || !cargo.is_file()
            || cargo.file_name().ok_or_else(invalid)?
                != if cfg!(windows) { "cargo.exe" } else { "cargo" }
            || !workspace.is_dir()
            || !build.is_dir()
            || [&workspace, &build, &session]
                .iter()
                .any(|p| cargo.starts_with(p))
            || [
                (&workspace, &build),
                (&workspace, &session),
                (&build, &session),
            ]
            .iter()
            .any(|(a, b)| a.starts_with(b) || b.starts_with(a))
            || build
                .ancestors()
                .any(|p| p.join(".cargo/config.toml").exists() || p.join(".cargo/config").exists())
        {
            return Err(invalid());
        }
        let lease = match prepared {
            Some(v) => v,
            None => elfin_tools::WorkspaceLease::exclusive(&workspace)?,
        };
        let session_lease = elfin_tools::WorkspaceLease::exclusive(&session)?;
        if writable {
            // Reject unavailable process accounting before authorizing any Run.
            let probe = build.join(format!("probe-{}", elfin_ir::SessionRecord::new_instance()));
            fs::create_dir(&probe)?;
            let ready = managed_tools(&cargo, &probe).is_some();
            let _ = fs::remove_dir(probe);
            if !ready {
                return Err(invalid());
            }
        }
        let input = Input::read(&workspace).ok_or_else(invalid)?;
        let owner =
            serde_json::to_vec(&(session, &b.session_id, b.instance)).map_err(|_| invalid())?;
        let pin = workspace.join(".elfin-drive.owner");
        if pin.try_exists()?
            && (pin.canonicalize()? != pin
                || pin.metadata()?.len() != owner.len() as u64
                || fs::read(&pin)? != owner)
        {
            return Err(invalid());
        }
        let lock_path = workspace.join(".elfin-drive.lock");
        let lock = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)?;
        if lock_path.canonicalize()? != lock_path || !lock.metadata()?.is_file() {
            return Err(invalid());
        }
        lock.try_lock().map_err(|_| invalid())?;
        lease.pin_owner(&owner)?;
        Ok(Self {
            #[cfg(feature = "driver-experiment")]
            writes: std::sync::atomic::AtomicU64::new(0),
            owner,
            workspace,
            build,
            cargo,
            input: corin::core::sync::Mutex::new(input),
            writable,
            lease,
            _session: session_lease,
            store,
            _lock: lock,
            busy: AtomicBool::new(false),
            stale: AtomicBool::new(false),
        })
    }
    pub(super) fn handoff(&self, id: &str, instance: u64) -> Handoff {
        if !self.idle() || !self.owned() {
            return Handoff::Quarantined;
        }
        let Ok(view) = self.store.control().goal_load(id, &CancelToken::new()) else {
            return Handoff::Quarantined;
        };
        if view.instance != instance {
            return Handoff::Quarantined;
        }
        if view.goal.is_some_and(|g| g.state.protected()) {
            return Handoff::Retained;
        }
        if fs::remove_file(self.workspace.join(".elfin-drive.owner")).is_err() {
            return Handoff::Quarantined;
        }
        Handoff::Released
    }
    fn owned(&self) -> bool {
        let pin = self.workspace.join(".elfin-drive.owner");
        pin.canonicalize().ok().as_ref() == Some(&pin)
            && pin
                .metadata()
                .is_ok_and(|v| v.len() == self.owner.len() as u64)
            && fs::read(&pin).is_ok_and(|bytes| bytes == self.owner)
    }
    pub(super) async fn repair(
        self: Arc<Self>,
        radix: u32,
        width: usize,
        cancel: CancelToken,
    ) -> bool {
        if !self.writable
            || !(2..=36).contains(&radix)
            || width > 32
            || self.busy.swap(true, Ordering::AcqRel)
        {
            return false;
        }
        run_blocking_io(cancel, move |c| {
            if self.lease.begin_work().is_err() {
                return false;
            }
            let next = Input { radix, width };
            let ok = self.intact()
                && self.unchanged()
                && !c.is_cancelled()
                && elfin_fs::atomic_write_preserving_permissions(
                    &self.workspace.join(SCOPE),
                    next.source().as_bytes(),
                    Default::default(),
                )
                .is_ok()
                && Input::read(&self.workspace) == Some(next);
            if ok {
                *self.input.lock() = next;
            } else {
                self.stale.store(true, Ordering::Release);
            }
            if self.lease.confirm_exit().is_err() {
                return false;
            }
            #[cfg(feature = "driver-experiment")]
            if ok {
                self.writes.fetch_add(1, Ordering::Relaxed);
            }
            self.busy.store(false, Ordering::Release);
            ok
        })
        .await
        .unwrap_or(false)
    }
    pub(super) fn idle(&self) -> bool {
        !self.busy.load(Ordering::Acquire)
    }
    pub(super) fn intact(&self) -> bool {
        !self.stale.load(Ordering::Acquire)
    }
    fn unchanged(&self) -> bool {
        self.owned()
            && Input::read(&self.workspace) == Some(*self.input.lock())
            && self.workspace.canonicalize().ok().as_ref() == Some(&self.workspace)
            && self.build.canonicalize().ok().as_ref() == Some(&self.build)
            && self.cargo.canonicalize().ok().as_ref() == Some(&self.cargo)
    }
    pub(super) async fn current(self: Arc<Self>, cancel: CancelToken) -> bool {
        run_blocking_io(cancel, move |_| {
            let ok = self.unchanged();
            if !ok {
                self.stale.store(true, Ordering::Release);
            }
            ok
        })
        .await
        .unwrap_or(false)
    }
    async fn matches(self: &Arc<Self>, r: &CheckRequest, cancel: &CancelToken) -> bool {
        let this = self.clone();
        let r = r.clone();
        run_blocking_io(cancel.clone(), move |c| {
            this.unchanged()
                && this
                    .store
                    .control()
                    .goal_load(&r.key.session_id, c)
                    .is_ok_and(|v| {
                        v.instance == r.key.instance
                            && v.version == r.committed_version
                            && v.goal.is_some_and(|g| {
                                g.key.goal_id == r.key.goal_id.to_string()
                                    && g.key.revision == r.key.revision
                                    && g.state.stop().is_none()
                                    && g.state.pending().is_some_and(|p| {
                                        p.attempt == r.attempt && p.version < r.committed_version
                                    })
                            })
                    })
        })
        .await
        .unwrap_or(false)
    }
    pub(super) fn run(self: Arc<Self>, r: CheckRequest, cancel: CancelToken) -> BoxFuture<Check> {
        Box::pin(async move {
            if !self.matches(&r, &cancel).await {
                self.stale.store(true, Ordering::Release);
                return Check::Stale;
            }
            if self.busy.swap(true, Ordering::AcqRel) {
                return Check::Unknown;
            }
            // If dropped during blocking I/O or child cleanup, leave the binding
            // quarantined. Drop and cancellation alone do not prove writer exit.
            let observer = self.clone();
            if !matches!(
                run_blocking_io(cancel.clone(), move |_| observer.lease.begin_work()).await,
                Ok(Ok(()))
            ) {
                return Check::Unknown;
            }
            let result = self.observe(&r, &cancel).await;
            let Some(observation) = result else {
                return Check::Unknown;
            };
            let observer = self.clone();
            if !matches!(
                run_blocking_io(CancelToken::new(), move |_| observer.lease.confirm_exit()).await,
                Ok(Ok(()))
            ) {
                return Check::Unknown;
            }
            self.busy.store(false, Ordering::Release);
            if cancel.is_cancelled()
                || Instant::now() >= r.deadline
                || !self.matches(&r, &cancel).await
            {
                self.stale.store(true, Ordering::Release);
                return Check::Stale;
            }
            observation
        })
    }
    // Re-read immutable definitions before each invocation and before
    // accepting any verdict. Only the fresh Cargo target directory is mutable.
    async fn sealed(&self, root: &Path, completed: usize, cancel: &CancelToken) -> bool {
        let root = root.to_owned();
        let input = *self.input.lock();
        let source = input.source();
        run_blocking_io(cancel.clone(), move |_| {
            root.canonicalize().ok().as_ref() == Some(&root)
                && input.observations(&root, completed)
                && !root.ancestors().any(|p| {
                    p.join(".cargo/config").exists() || p.join(".cargo/config.toml").exists()
                })
                && [
                    ("Cargo.toml", MANIFEST),
                    ("Cargo.lock", LOCK),
                    ("fixture_test.rs", TESTS),
                    ("fixture.rs", source.as_str()),
                ]
                .iter()
                .all(|(name, content)| {
                    let file = root.join(name);
                    file.canonicalize().ok().as_ref() == Some(&file)
                        && file
                            .metadata()
                            .is_ok_and(|m| m.is_file() && m.len() == content.len() as u64)
                        && fs::read_to_string(file).is_ok_and(|s| s == *content)
                })
        })
        .await
        .unwrap_or(false)
    }
    fn prepare(&self) -> Option<(Managed, PathBuf)> {
        let root = self
            .build
            .join(format!("check-{}", elfin_ir::SessionRecord::new_instance()));
        fs::create_dir(&root).ok()?;
        let tools = managed_tools(&self.cargo, &root)?;
        for (file, content) in [
            ("Cargo.toml", MANIFEST),
            ("Cargo.lock", LOCK),
            ("fixture_test.rs", TESTS),
            ("fixture.rs", &self.input.lock().source()),
        ] {
            fs::write(root.join(file), content).ok()?;
        }
        Some((tools, root))
    }
    async fn observe(self: &Arc<Self>, r: &CheckRequest, cancel: &CancelToken) -> Option<Check> {
        let this = self.clone();
        let Some((tools, root)) = run_blocking_io(cancel.clone(), move |_| this.prepare())
            .await
            .ok()?
        else {
            return Some(Check::Unknown);
        };
        let deadline = r.deadline.min(Instant::now() + Duration::from_secs(90));
        let mut results = Vec::new();
        for step in ["build", "list", "parse", "render"] {
            if cancel.is_cancelled()
                || !self.matches(r, cancel).await
                || !self
                    .sealed(&root, results.len().saturating_sub(2), cancel)
                    .await
            {
                return Some(Check::Stale);
            }
            let ms = deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as u64;
            if ms == 0 {
                return Some(Check::Unknown);
            }
            let (code, text) =
                execute_step(&self.cargo, &tools, step, r.attempt, ms, cancel).await?;
            if (step == "build" || step == "list") && code != 0 {
                return Some(Check::Unknown);
            }
            results.push((code, text));
        }
        if !self
            .sealed(&root, results.len().saturating_sub(2), cancel)
            .await
        {
            return Some(Check::Stale);
        }
        let mut check = classify(*self.input.lock(), &results);
        if let Check::Incomplete { has_next, .. } = &mut check {
            *has_next = self.writable;
        }
        Some(check)
    }
}

struct Managed {
    service: ToolsService,
    sandbox: Arc<InPlaceWorkspaceSandbox>,
}
impl Managed {
    fn counts(&self) -> Option<(u32, u32)> {
        #[cfg(windows)]
        {
            self.sandbox.tree_counts().ok()
        }
        #[cfg(not(windows))]
        {
            let _ = &self.sandbox;
            None
        }
    }
    async fn drained(&self, before: u32) -> bool {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match self.counts() {
                    Some((total, 0)) => {
                        return total > before && !self.service.has_running_background_processes()
                    }
                    None => return false,
                    _ => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        })
        .await
        .unwrap_or(false)
    }
}
fn managed_tools(cargo: &Path, root: &Path) -> Option<Managed> {
    let bin = cargo.parent()?.to_owned();
    #[cfg(all(windows, target_env = "gnu", target_arch = "x86_64"))]
    let reads = vec![
        bin.clone(),
        bin.parent()?.join("lib/rustlib/x86_64-pc-windows-gnu"),
    ];
    #[cfg(not(all(windows, target_env = "gnu", target_arch = "x86_64")))]
    let reads = vec![bin];
    let boundary = InPlaceWorkspaceSandbox::open(
        InPlaceSandboxConfig::new(root.to_owned()).with_extra_read_dirs(reads),
    )
    .ok()?;
    #[cfg(windows)]
    let boundary = {
        let mut tracked = boundary;
        tracked.track_process_tree().ok()?;
        tracked
    };
    let boundary = Arc::new(boundary);
    let report = boundary.status_report();
    if report.enforcement != SandboxEnforcementLevel::Full
        || !report.network_isolated
        || !report.gaps.is_empty()
    {
        return None;
    }
    let cfg = ToolsPluginConfig {
        workspace_root: Some(elfin_fs::strip_verbatim_prefix(root).to_str()?.to_owned()),
        enable_shell: true,
        enable_write: false,
        shell_inherit_all_env: false,
        shell_env_allowlist: vec!["PATH".into(), "SystemRoot".into()],
        max_shell_output_bytes: 16384,
        ..Default::default()
    };
    let service = ToolsService::new_exclusive(cfg)
        .ok()?
        .with_shell_sandbox(boundary.shell_boundary());
    let managed = Managed {
        service,
        sandbox: boundary,
    };
    (managed.counts() == Some((0, 0))).then_some(managed)
}

// The only launcher used by the fixed target and its managed regression probes.
async fn execute_step(
    cargo: &Path,
    tools: &Managed,
    step: &str,
    attempt: u64,
    ms: u64,
    cancel: &CancelToken,
) -> Option<(i32, String)> {
    let rustc = cargo.with_file_name(if cfg!(windows) { "rustc.exe" } else { "rustc" });
    let compiler = format!(
        "build.rustc={}",
        serde_json::to_string(&elfin_fs::strip_verbatim_prefix(&rustc)).ok()?
    );
    let mut args = vec![
        "test",
        "--config",
        &compiler,
        "--locked",
        "--offline",
        "--target-dir",
        "target",
        "--test",
        "fixture",
    ];
    // cargo.cmd uses the pinned self-contained GNU toolchain. Resolve
    // both gcc and its linker without inheriting arbitrary user PATHs.
    #[cfg(all(windows, target_env = "gnu", target_arch = "x86_64"))]
    let (linker, flags) = {
        let dir = cargo
            .parent()?
            .parent()?
            .join("lib/rustlib/x86_64-pc-windows-gnu/bin/self-contained");
        let dir = elfin_fs::strip_verbatim_prefix(&dir);
        let linker = serde_json::to_string(&dir.join("x86_64-w64-mingw32-gcc.exe")).ok()?;
        let libs = format!(
            "-Lnative={}",
            dir.parent()?
                .parent()?
                .join("lib/self-contained")
                .to_str()?
        );
        let search = format!("-Clink-arg=-B{}/", dir.to_str()?);
        (
            format!("target.x86_64-pc-windows-gnu.linker={linker}"),
            format!(
                "build.rustflags={}",
                serde_json::json!([
                    "-Cprefer-dynamic=no",
                    "-Clink-self-contained=yes",
                    search,
                    libs
                ])
            ),
        )
    };
    #[cfg(all(windows, target_env = "gnu", target_arch = "x86_64"))]
    args.extend(["--config", &linker, "--config", &flags]);
    match step {
        "build" => args.push("--no-run"),
        "list" => args.extend(["--", "--list"]),
        case => args.extend(["--", case, "--exact", "--test-threads=1"]),
    }
    let request = ToolExecutionRequest {
        scope: None,
        session_id: None,
        run_id: None,
        tool_call_id: format!("check-{}-{step}", attempt),
        name: "shell".into(),
        timeout_ms: Some(ms),
        arguments: serde_json::json!({"command":elfin_fs::strip_verbatim_prefix(cargo),"argv":args,"kill_on_timeout":true,"timeout_ms":ms}),
    };
    let (before, 0) = tools.counts()? else {
        return None;
    };
    let out = tools.service.execute(request, cancel.child()).await;
    if !tools.drained(before).await || cancel.is_cancelled() {
        return None;
    }
    let Some(ToolResultDetails::Shell {
        exit_code: Some(code),
        timed_out: false,
        truncated: false,
        ..
    }) = ToolResultDetails::from_metadata(out.metadata.as_ref())
    else {
        return None;
    };
    let text = out
        .content
        .into_iter()
        .filter_map(|b| match b {
            UserContent::Text { text } => Some(text),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    Some((code, text))
}

// Diagnostics alone cannot provide evidence. Only the sealed suite, exact
// per-case process statuses and the host's independent oracle may agree.
fn classify(input: Input, results: &[(i32, String)]) -> Check {
    let [(0, _), (0, list), parse, render] = results else {
        return Check::Unknown;
    };
    if !list
        .lines()
        .filter_map(|s| s.strip_suffix(": test"))
        .eq(["parse", "render"])
    {
        return Check::Unknown;
    }
    let mut failures = Vec::new();
    for ((name, (code, text)), pass) in [("parse", parse), ("render", render)]
        .into_iter()
        .zip(input.expected())
    {
        let expected = if pass { "ok" } else { "FAILED" };
        if *code != if pass { 0 } else { 101 }
            || !text
                .lines()
                .filter(|l| l.starts_with("test ") && l.contains(" ... "))
                .eq([format!("test {name} ... {expected}")])
        {
            return Check::Unknown;
        }
        if !pass {
            failures.push((name.to_owned(), "assertion".to_owned()));
        }
    }
    if failures.is_empty() {
        Check::Satisfied
    } else if let Ok(failure) = Failure::new(failures) {
        Check::Incomplete {
            failure,
            has_next: false,
        }
    } else {
        Check::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const CORRECT: Input = Input {
        radix: 10,
        width: 2,
    };

    fn complete() -> Vec<(i32, String)> {
        vec![
            (0, String::new()),
            (0, "parse: test\nrender: test".into()),
            (0, "test parse ... ok".into()),
            (0, "test render ... ok".into()),
        ]
    }
    #[test]
    fn exact_suite_and_oracle_agree() {
        assert_eq!(classify(CORRECT, &complete()), Check::Satisfied);
    }
    #[test]
    fn failure_names_real_case_without_granting_writes() {
        let mut r = complete();
        r[3] = (101, "test render ... FAILED".into());
        assert!(matches!(
            classify(
                Input {
                    width: 3,
                    ..CORRECT
                },
                &r
            ),
            Check::Incomplete {
                has_next: false,
                ..
            }
        ));
        assert_eq!(classify(CORRECT, &r), Check::Unknown);
    }
    #[test]
    fn observation_is_bound_to_case_order_and_independent_value() {
        let root = std::env::temp_dir().join(format!(
            "elfin-observation-{}",
            elfin_ir::SessionRecord::new_instance()
        ));
        fs::create_dir(&root).unwrap();
        let _cleanup = Probe(root.clone());
        let root = root.canonicalize().unwrap();
        assert!(CORRECT.observations(&root, 0));
        assert!(!CORRECT.observations(&root, 2));
        fs::write(root.join("parse.value"), "10").unwrap();
        assert!(CORRECT.observations(&root, 1));
        assert!(!CORRECT.observations(&root, 0));
        fs::write(root.join("render.value"), "test render ... ok").unwrap();
        assert!(!CORRECT.observations(&root, 2));
        fs::write(root.join("render.value"), "07").unwrap();
        assert!(CORRECT.observations(&root, 2));
        assert!(!Input {
            width: 3,
            ..CORRECT
        }
        .observations(&root, 2));
    }
    #[test]
    fn build_failure_is_not_an_assertion() {
        let mut r = complete();
        r[0].0 = 101;
        assert_eq!(classify(CORRECT, &r), Check::Unknown);
    }
    #[test]
    fn zero_discovered_cases_cannot_pass() {
        let mut r = complete();
        r[1].1.clear();
        assert_eq!(classify(CORRECT, &r), Check::Unknown);
    }
    #[test]
    fn filtered_ignored_duplicate_extra_or_missing_cases_cannot_pass() {
        for list in [
            "parse: test",
            "parse: test\nrender: test\nextra: test",
            "parse: test\nparse: test",
        ] {
            let mut r = complete();
            r[1].1 = list.into();
            assert_eq!(classify(CORRECT, &r), Check::Unknown);
        }
        for output in [
            "test render ... ignored",
            "test render ... ok\ntest render ... ok",
            "running 0 tests",
        ] {
            let mut r = complete();
            r[3].1 = output.into();
            assert_eq!(classify(CORRECT, &r), Check::Unknown);
        }
    }
    #[test]
    fn forged_output_without_independent_evidence_is_rejected() {
        assert_eq!(
            classify(
                Input {
                    radix: 8,
                    ..CORRECT
                },
                &complete()
            ),
            Check::Unknown
        );
        assert_eq!(
            classify(CORRECT, &[(0, "test result: ok".into())]),
            Check::Unknown
        );
    }
    #[test]
    fn crash_after_output_cannot_pass() {
        let mut r = complete();
        r[3].0 = -1;
        assert_eq!(classify(CORRECT, &r), Check::Unknown);
    }
    #[test]
    fn no_receipt_after_interruption() {
        assert_eq!(classify(CORRECT, &complete()[..3]), Check::Unknown);
    }

    // Broken suites are restricted to the test binary.

    struct Probe(PathBuf);
    impl Drop for Probe {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const HANG: &str = r#"
#[test] fn parse() {}
#[test] fn render() {
    use std::{fs,thread,time::Duration};
    if std::env::var_os("PROBE_CHILD").is_some() {
        fs::write("child-ready", b"1").unwrap();
        thread::sleep(Duration::from_secs(6));
        fs::write("late-write", b"1").unwrap();
        return;
    }
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact","render"]).env("PROBE_CHILD","1").spawn().unwrap();
    child.wait().unwrap();
}
"#;

    #[tokio::test]
    #[ignore = "requires Full sandbox and a native offline Rust toolchain"]
    async fn real_managed_negative_probes() {
        let cargo = Path::new(env!("CARGO")).canonicalize().unwrap();
        for (case, source) in [
            ("build", "compile_error!(\"bad build\");"),
            ("zero", ""),
            (
                "ignored",
                "#[test] fn parse(){} #[test] #[ignore] fn render(){}",
            ),
            (
                "fake",
                r#"#[test] fn parse(){} #[test] fn render(){println!("test render ... ok"); panic!("forged");}"#,
            ),
            (
                "crash",
                "#[test] fn parse(){} #[test] fn render(){std::process::exit(7);}",
            ),
            ("timeout", HANG),
            (
                "normal-exit",
                r#"
#[test] fn parse(){}
#[test] fn render(){
    use std::{fs,time::Duration,thread};
    if std::env::var_os("PROBE_CHILD").is_some(){
        fs::write("child-ready",b"1").unwrap();
        thread::sleep(Duration::from_secs(12));
        fs::write("late-write",b"1").unwrap();
        return;
    }
    let _child=std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact","render"]).env("PROBE_CHILD","1").spawn().unwrap();
    while !std::path::Path::new("child-ready").exists(){thread::sleep(Duration::from_millis(10));}
}
"#,
            ),
        ] {
            let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
                "elfin-check-{}",
                elfin_ir::SessionRecord::new_instance()
            ));
            fs::create_dir(&root).unwrap();
            let _cleanup = Probe(root.clone());
            for (name, text) in [
                ("Cargo.toml", MANIFEST),
                ("Cargo.lock", LOCK),
                ("fixture_test.rs", source),
            ] {
                fs::write(root.join(name), text).unwrap();
            }
            let tools = managed_tools(&cargo, &root).expect("Full sandbox required");
            let cancel = CancelToken::new();
            let mut results = Vec::new();
            for step in ["build", "list", "parse", "render"] {
                let timeout = case == "timeout" && step == "render";
                let result = execute_step(
                    &cargo,
                    &tools,
                    step,
                    1,
                    if timeout { 3500 } else { 60000 },
                    &cancel,
                )
                .await;
                if case == "normal-exit" && step == "render" {
                    assert!(root.join("child-ready").is_file());
                    let (code, _) =
                        result.expect("normal return must include an empty process tree");
                    assert_eq!(code, 0);
                    assert_eq!(tools.counts().unwrap().1, 0);
                    assert!(!root.join("late-write").exists());
                    assert!(!CORRECT.observations(&root, 2));
                    break;
                }
                if timeout {
                    assert!(result.is_none());
                    assert!(
                        root.join("child-ready").is_file(),
                        "descendant must actually start"
                    );
                    tokio::time::sleep(Duration::from_secs(7)).await;
                    assert!(!root.join("late-write").exists(), "residual writer");
                    assert!(
                        tools.counts().is_some_and(|(_, active)| active == 0)
                            && !tools.service.has_running_background_processes()
                    );
                    break;
                }
                let (code, text) = result.unwrap_or_else(|| panic!("no exit for {case} {step}"));
                if case == "build" {
                    assert_ne!(code, 0);
                    assert!(text.contains("bad build"));
                    results.push((code, text));
                    break;
                }
                if step != "render" {
                    assert_eq!(code, 0, "{case} {step}");
                }
                if step == "render" {
                    match case {
                        "fake" => assert!(text.contains("test render ... ok") && code != 0),
                        "crash" => assert_ne!(code, 0),
                        "zero" => assert!(text.contains("running 0 tests")),
                        "ignored" => assert!(text.contains("test render ... ignored")),
                        _ => unreachable!(),
                    }
                }
                results.push((code, text));
            }
            assert_eq!(
                classify(
                    Input {
                        radix: 10,
                        width: 2
                    },
                    &results
                ),
                Check::Unknown,
                "{case}"
            );
            eprintln!("verified managed {case}");
        }
    }

    #[tokio::test]
    #[ignore = "requires Full sandbox and a native offline Rust toolchain"]
    async fn real_managed_build_child_is_confined_and_cancelled() {
        let cargo = Path::new(env!("CARGO")).canonicalize().unwrap();
        let parent = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "elfin-build-{}",
            elfin_ir::SessionRecord::new_instance()
        ));
        fs::create_dir(&parent).unwrap();
        let _cleanup = Probe(parent.clone());
        let root = parent.join("project");
        fs::create_dir(&root).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            MANIFEST.replace("build = false", "build = \"build.rs\""),
        )
        .unwrap();
        fs::write(root.join("Cargo.lock"), LOCK).unwrap();
        fs::write(root.join("fixture_test.rs"), TESTS).unwrap();
        fs::write(root.join("fixture.rs"), CORRECT.source()).unwrap();
        fs::write(root.join("build.rs"),r#"
fn main(){
    use std::{env,fs,thread,time::Duration};
    if env::var_os("PROBE_CHILD").is_some(){
        assert!(fs::write("../outside",b"1").is_err());
        fs::write("started",b"1").unwrap();
        thread::sleep(Duration::from_secs(5));
        fs::write("late-write",b"1").unwrap();
        return;
    }
    std::process::Command::new(env::current_exe().unwrap()).env("PROBE_CHILD","1").status().unwrap();
}
"#).unwrap();
        let tools = managed_tools(&cargo, &root).expect("Full sandbox required");
        let cancel = CancelToken::new();
        let job = execute_step(&cargo, &tools, "build", 1, 90000, &cancel);
        tokio::pin!(job);
        let started = async {
            while !root.join("started").exists() {
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        };
        tokio::select! {
            result=&mut job=>panic!("missing child start: {result:?}"),
            _=started=>cancel.cancel(),
        }
        assert!(tokio::time::timeout(Duration::from_secs(10), job)
            .await
            .unwrap()
            .is_none());
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert!(!parent.join("outside").exists());
        assert!(!root.join("late-write").exists());
        assert!(
            tools.counts().is_some_and(|(_, active)| active == 0)
                && !tools.service.has_running_background_processes()
        );
    }
}
