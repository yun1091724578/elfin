//! Pure host commands never enter the model loop. Blocking work is scoped to the command.
use super::{
    batch, fetch,
    files::{project_guard, reject},
    journal::Journal,
    review,
    snapshot::{self, Baseline},
    status,
    worker::provision,
};
use crate::command::{Action, Group, Operation, SandboxCommand};
use corin::core::{run_blocking_io, CancelToken};
use corin_sandbox::WorkspaceLease;
use serde_json::Value;
use std::io;

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    run_blocking_io(CancelToken::new(), move |_| work())
        .await
        .map_err(|e| io::Error::other(e.to_string()))?
}

pub async fn execute(cmd: SandboxCommand) -> io::Result<Value> {
    let root = cmd.root;
    match cmd.operation {
        Operation::Create(project, names) => {
            blocking(move || {
                let prepared = snapshot::prepare(&root, &project, names)?;
                snapshot::install(&provision(&root)?, prepared)
            })
            .await
        }
        Operation::Import(project, names) => {
            blocking(move || snapshot::import(&WorkspaceLease::acquire(&root)?, &project, names))
                .await
        }
        Operation::Status => blocking(move || status::run(&WorkspaceLease::acquire(&root)?)).await,
        Operation::Review(action) => {
            blocking(move || individual(&WorkspaceLease::acquire(&root)?, action)).await
        }
        Operation::Group(group) => {
            blocking(move || grouped(&WorkspaceLease::acquire(&root)?, group)).await
        }
        Operation::Fetch(url, hash, name) => {
            let request = blocking(move || {
                fetch::Request::prepare(WorkspaceLease::acquire(&root)?, url, hash, name)
            })
            .await?;
            let bytes = request.download().await;
            blocking(move || request.finish(bytes)).await
        }
    }
}

fn individual(home: &WorkspaceLease, action: Action) -> io::Result<Value> {
    let store = snapshot::state(home);
    let base = Baseline::load(&store)?;
    let _lock = if matches!(action, Action::Diff(_)) {
        None
    } else {
        if Journal::load(&store, &base)?.is_some_and(|j| j.pending()) {
            return Err(reject(
                "resolve the active batch first, see --sandbox-status",
            ));
        }
        Some(project_guard(&base.project)?)
    };
    review::run(home, &store, &base, action)
}

fn grouped(home: &WorkspaceLease, group: Group) -> io::Result<Value> {
    let store = snapshot::state(home);
    let base = Baseline::load(&store)?;
    let state = Journal::load(&store, &base)?;
    let _lock = project_guard(&base.project)?;
    match group {
        Group::Plan(names) => {
            if state.is_some_and(|j| j.pending()) {
                return Err(reject(
                    "resolve the active batch first, see --sandbox-status",
                ));
            }
            batch::plan(home, &store, &base, names)
        }
        Group::Apply(token) => batch::apply(home, &store, &base, verified(state, &token)?),
        Group::Rollback(token) => batch::rollback(&store, &base, verified(state, &token)?),
        Group::Accept(token) => batch::accept(&store, base, verified(state, &token)?),
    }
}
fn verified(state: Option<Journal>, token: &str) -> io::Result<Journal> {
    let state = state.ok_or_else(|| reject("missing batch, run --sandbox-plan first"))?;
    state.verify(token)?;
    Ok(state)
}
