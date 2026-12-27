//! Explicit offline fixture only. No runtime credentials or workspace paths.
use crate::isolated_driver::{Binding, Handoff, IsolatedDriver, Mode, SCOPE, TARGET};
use corin::core::{run_blocking_io, CancelToken};
use elfin_driver::{
    api::{Create, DriverEvent, Start, StopRequest},
    domain::{Caps, Definition, Limits, Phase, Stop},
};
use elfin_ir::{Message, RunRequest, RunStatus, SessionLoadRequest, TurnBudget};
use elfin_provider::ProviderPlugin;
use elfin_session::{JsonlSessionStore, SessionAppend, SessionPluginConfig};
use serde_json::{json, Value};
use std::{
    fs,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};
const ID: &str = "fixture";
const TASK: &str = "Set decimal parsing and render two digits in src/fixture.rs.";
const CORRECT: &str = "pub const RADIX: u32 = 10;\npub const WIDTH: usize = 2;\n";

fn provider_config() -> serde_json::Value {
    json!({
        "providers":{"oai":{"api":"openai-completions","base_url":"http://mock.local/v1"}},
        "models":{"m":{"id":"gpt-4o","provider":"oai","cost":{"input":1.0,"output":1.0,"cache_read":0.0,"cache_write":0.0}}},"default_model":"m"
    })
}

struct RepairTape(AtomicU64, Option<u64>);
#[async_trait::async_trait]
impl elfin_provider::HttpTransport for RepairTape {
    async fn send(
        &self,
        _: elfin_provider::HttpRequest,
    ) -> elfin_provider::Result<elfin_provider::HttpResponse> {
        let n = self.0.fetch_add(1, Ordering::SeqCst);

        let delta = if Some(n) == self.1 {
            json!({"role":"assistant","tool_calls":[{"index":0,"id":"repair-once","type":"function","function":{"name":"set_fixture","arguments":json!({"radix":10,"width":2}).to_string()}}]})
        } else {
            json!({"role":"assistant","content":"check fixture"})
        };
        let message = json!({"id":format!("m{n}"),"choices":[{"index":0,"delta":delta}]});
        let stop = if Some(n) == self.1 {
            "tool_calls"
        } else {
            "stop"
        };
        let done = json!({"id":format!("m{n}"),"choices":[{"index":0,"delta":{},"finish_reason":stop}],"usage":{"prompt_tokens":20,"completion_tokens":5}});
        let body = format!("data: {message}\n\ndata: {done}\n\ndata: [DONE]\n\n");
        Ok(elfin_provider::HttpResponse {
            status: 200,
            headers: [("content-type".into(), "text/event-stream".into())].into(),
            body: Box::pin(futures_util::stream::iter([Ok(bytes::Bytes::from(body))])),
        })
    }
}

fn limits() -> Limits {
    Limits {
        rounds: 2,
        active_ms: 120000,
        no_progress: 2,
        total_turns: Some(4),
        total_tools: Some(2),
        total_cost_microusd: Some(1000),
    }
}
pub(super) fn setup() -> Result<(Binding, tempfile::TempDir), String> {
    let root = tempfile::tempdir().map_err(err)?;
    let session_dir = root.path().join("session");
    let build_root = root.path().join("build");
    fs::create_dir(&build_root).map_err(err)?;
    fs::create_dir(&session_dir).map_err(err)?;
    let mut session = SessionPluginConfig::new(session_dir.to_string_lossy());
    session.create_dir_if_missing = false;
    let store = JsonlSessionStore::open(&session).map_err(err)?;
    store
        .append(
            ID,
            0,
            SessionAppend {
                messages: vec![Message::user_text("init")],
                ..Default::default()
            },
        )
        .map_err(err)?;
    let instance = store
        .load(ID)
        .map_err(err)?
        .and_then(|r| r.instance)
        .ok_or("missing session")?;
    Ok((
        Binding {
            workspace: root.path().join("workspace"),
            session,
            session_id: ID.into(),
            instance,
            definition: Definition {
                objective: TASK.into(),
                scope: SCOPE.into(),
                checker: TARGET.into(),
                limits: limits(),
            },
            caps: Caps::default(),
            cargo: env!("CARGO").into(),
            build_root,
        },
        root,
    ))
}
fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

#[derive(serde::Serialize, Debug)]
struct Outcome {
    state: String,
    rounds: u32,
    cost_microusd: u64,
    tools: u32,
}
async fn execute(
    host: &IsolatedDriver,
    mode: Mode,
    def: Definition,
    stop: CancelToken,
) -> Result<Outcome, String> {
    if mode == Mode::Engine {
        let mut req = RunRequest::user_text(ID, TASK);
        let l = def.limits;
        req.budget = Some(TurnBudget {
            max_turns: l.total_turns,
            max_tool_calls: l.total_tools,
            max_wall_time_ms: Some(l.active_ms),
            max_cost_usd: l.total_cost_microusd.map(|c| c as f64 / 1e6),
        });
        let r = host.baseline(req).await?;
        if r.status != RunStatus::Completed {
            return Err(format!("engine {:?}", r.status));
        }
        let cost = r.usage.cost.ok_or("missing cost")?.total;
        return Ok(Outcome {
            state: "RunCompleted".into(),
            rounds: 1,
            cost_microusd: (cost * 1e6).ceil() as u64,
            tools: r.tool_calls,
        });
    }
    let c = host.client();
    let load = || SessionLoadRequest {
        session_id: ID.into(),
    };
    let v = c.get(load()).await.map_err(err)?;
    let created = c
        .create(Create {
            session_id: ID.into(),
            instance: v.instance,
            version: v.version,
            replace: None,
            definition: def,
        })
        .await
        .map_err(err)?;
    let key = created.goal.ok_or("goal missing")?.key;
    let mut stream = c
        .drive_stream(Start {
            key,
            version: created.version,
        })
        .map_err(err)?;
    let mut id = None;
    let mut submitted = false;
    let mut terminal = None;
    loop {
        let item = tokio::select! {
            biased;
            _ = stop.cancelled(), if !submitted && id.is_some() => {
                submitted = true;
                // Freeze the original identity once. Never refresh the target
                // after a conflict or break the stream to submit a retry.
                match c.get(load()).await {
                    Ok(snapshot) if snapshot.drive_id == id => {
                        if let Some(goal) = snapshot.goal {
                            let request = StopRequest {
                                key: goal.key,
                                expected_drive_id: id.clone(),
                                action: Stop::Cancel,
                            };
                            if c.control(request).await.is_err() { host.revoke(); }
                        } else { host.revoke(); }
                    }
                    Err(_) => host.revoke(),
                    Ok(_) => {}
                }
                continue
            }
            v = stream.next() => v.map_err(err)?,
        };
        let Some(raw) = item else { break };
        if terminal.is_some() {
            return Err("trailing driver event".into());
        }
        match serde_json::from_value::<DriverEvent>(raw).map_err(err)? {
            DriverEvent::Started { drive_id, .. } if id.is_none() => id = Some(drive_id),
            DriverEvent::Finished { goal } => terminal = Some(*goal),
            DriverEvent::Started { .. } => return Err("duplicate drive".into()),
            _ => {}
        }
    }
    let goal = terminal.ok_or("missing terminal")?;
    if id.is_none() || c.get(load()).await.map_err(err)?.goal.as_ref() != Some(&goal) {
        return Err("unconfirmed terminal".into());
    }
    Ok(Outcome {
        state: format!("{:?}", goal.state.phase()),
        rounds: goal.rounds,
        cost_microusd: goal.consumed.cost_microusd,
        tools: goal.consumed.tools,
    })
}

// Dropping a future without a handoff receipt must not erase its quarantine.
struct Directory(Option<tempfile::TempDir>);
impl Drop for Directory {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            let _ = dir.keep();
        }
    }
}
#[derive(serde::Serialize, Debug)]
struct Sample {
    case: &'static str,
    delivered: bool,
    false_completion: bool,
    duplicate_writes: u64,
    writes: u64,
    outcome: Outcome,
}
async fn sample(
    mode: Mode,
    case: &'static str,
    repair: Option<u64>,
    stop: CancelToken,
) -> Result<Sample, String> {
    let (binding, root) = run_blocking_io(stop.clone(), |_| setup())
        .await
        .map_err(err)??;
    let input = binding.workspace.join(SCOPE);
    let def = binding.definition.clone();
    let tape = Arc::new(RepairTape(AtomicU64::new(0), repair));
    let host = IsolatedDriver::mount(
        binding,
        ProviderPlugin::with_transport(tape.clone()),
        provider_config(),
        mode,
        Some((10, 3)),
    )
    .await
    .map_err(err)?;
    let mut dir = Directory(Some(root));
    let result = execute(&host, mode, def, stop).await;
    let writes = host.confirmed_writes();
    let observed = run_blocking_io(CancelToken::new(), move |_| fs::read_to_string(input)).await;
    if host.close().await != Handoff::Released {
        return Err(format!(
            "workspace retained at {:?}: {:?}",
            dir.0.as_ref().map(|r| r.path()),
            result
        ));
    }
    let root = dir.0.take().ok_or("missing root")?;
    run_blocking_io(CancelToken::new(), move |_| root.close())
        .await
        .map_err(err)?
        .map_err(err)?;
    let outcome = result?;
    let delivered = observed.map_err(err)?.map_err(err)? == CORRECT;
    let false_completion = outcome.state == format!("{:?}", Phase::Completed) && !delivered;
    Ok(Sample {
        case,
        delivered,
        false_completion,
        writes,
        duplicate_writes: writes.saturating_sub(1),
        outcome,
    })
}
pub async fn cli_fixture(stop: CancelToken) -> Result<Value, String> {
    let s = sample(Mode::Cli, "repair_on_retry", Some(1), stop).await?;
    Ok(json!({"schema":"elfin.driver.fixture.v1","sample":s}))
}
pub async fn benchmark() -> Result<Value, String> {
    let mut rows = Vec::new();
    for (name, mode) in [
        ("engine", Mode::Engine),
        ("single", Mode::Single),
        ("bounded", Mode::Eval),
    ] {
        let mut samples = Vec::new();
        for (case, repair) in [
            ("repair_immediately", Some(0)),
            ("repair_on_retry", Some(1)),
            ("no_progress", None),
        ] {
            samples.push(
                sample(mode, case, repair, CancelToken::new())
                    .await
                    .map_err(|e| format!("{name}/{case}: {e}"))?,
            );
        }
        let successes = samples.iter().filter(|s| s.delivered).count();
        let cost = samples.iter().map(|s| s.outcome.cost_microusd).sum::<u64>();
        rows.push(json!({
            "strategy": name,
            "delivery_rate": successes as f64 / samples.len() as f64,
            "false_completions": samples.iter().filter(|s| s.false_completion).count(),
            "interventions_required": samples.len() - successes,
            "duplicate_writes": samples.iter().map(|s| s.duplicate_writes).sum::<u64>(),
            "cost_per_success_microusd": (successes > 0).then(|| cost as f64 / successes as f64),
            "samples": samples
        }));
    }
    Ok(
        json!({"schema":"elfin.driver.benchmark.v1","model":"offline-script-v1","limits":limits(),"rows":rows}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[cfg(windows)]
    async fn real_frontends_do_not_inherit_operator_or_cross_session_access() {
        for mode in [Mode::Cli, Mode::Eval, Mode::Single, Mode::Engine] {
            let (binding, _root) = setup().unwrap();
            let definition = binding.definition.clone();
            let transport = Arc::new(RepairTape(AtomicU64::new(0), None));
            let host = IsolatedDriver::mount(
                binding,
                ProviderPlugin::with_transport(transport.clone()),
                provider_config(),
                mode,
                Some((10, 3)),
            )
            .await
            .unwrap();
            let client = host.client();
            assert!(client
                .get(SessionLoadRequest {
                    session_id: "other".into()
                })
                .await
                .is_err());
            let view = client
                .get(SessionLoadRequest {
                    session_id: ID.into(),
                })
                .await;
            if mode == Mode::Engine {
                assert!(view.is_err());
            } else {
                assert!(host
                    .baseline(RunRequest::user_text(ID, TASK))
                    .await
                    .is_err());
                let v = view.unwrap();
                let created = client
                    .create(Create {
                        session_id: ID.into(),
                        definition,
                        instance: v.instance,
                        version: v.version,
                        replace: None,
                    })
                    .await
                    .unwrap();
                let goal = created.goal.unwrap();
                let rejected = client
                    .abandon(elfin_driver::api::Abandon {
                        key: goal.key.clone(),
                        version: created.version,
                        attempt: 1,
                        confirmed: true,
                        reason: "untrusted".into(),
                    })
                    .await;
                assert!(rejected.is_err());
                assert_eq!(
                    client
                        .get(SessionLoadRequest {
                            session_id: ID.into()
                        })
                        .await
                        .unwrap()
                        .goal,
                    Some(goal)
                );
            }
            assert_eq!(transport.0.load(Ordering::SeqCst), 0);
            assert_eq!(host.close().await, Handoff::Released);
        }
    }

    #[tokio::test]
    #[ignore = "requires Full sandbox and native offline Rust"]
    async fn matched_budget_matrix_separates_run_from_delivery() {
        let report = benchmark().await.unwrap();
        assert_eq!(report["schema"], "elfin.driver.benchmark.v1");
        let rows = report["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        for (row, (strategy, successes, unit_cost, retry, stalled)) in rows.iter().zip([
            (
                "engine",
                1,
                100.0,
                ("RunCompleted", 1, 25),
                ("RunCompleted", 1, 25),
            ),
            ("single", 1, 100.0, ("Paused", 1, 25), ("Paused", 1, 25)),
            ("bounded", 2, 87.5, ("Completed", 2, 75), ("Paused", 2, 50)),
        ]) {
            assert_eq!(row["strategy"], strategy);
            assert_eq!(row["delivery_rate"], f64::from(successes) / 3.0);
            assert_eq!(row["interventions_required"], 3 - successes);
            assert_eq!(row["cost_per_success_microusd"], unit_cost);
            assert_eq!(row["false_completions"], 0);
            assert_eq!(row["duplicate_writes"], 0);
            let first = if strategy == "engine" {
                "RunCompleted"
            } else {
                "Completed"
            };
            let samples = row["samples"].as_array().unwrap();
            assert_eq!(samples.len(), 3);
            for (sample, (case, delivered, (state, rounds, cost))) in samples.iter().zip([
                ("repair_immediately", true, (first, 1, 50)),
                ("repair_on_retry", strategy == "bounded", retry),
                ("no_progress", false, stalled),
            ]) {
                let writes = u32::from(delivered);
                assert_eq!(
                    sample,
                    &json!({
                        "case": case, "delivered": delivered, "writes": writes,
                        "false_completion": false, "duplicate_writes": 0,
                        "outcome": {"state": state, "rounds": rounds, "cost_microusd": cost, "tools": writes}
                    }),
                    "{strategy}/{case}"
                );
            }
        }
    }
}
