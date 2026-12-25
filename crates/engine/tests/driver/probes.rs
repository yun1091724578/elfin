use super::*;
use corin::core::{CallOptions, StreamError, StreamErrorKind};
use elfin_contracts::EngineContractClient;
use elfin_ir::CancelRequest;

#[derive(Default)]
struct Gate {
    entered: Latch,
    release: Latch,
}
impl Gate {
    async fn hold(&self) {
        self.entered.open();
        self.release.wait().await;
    }
}
#[derive(Default)]
struct Boundaries {
    registered: Arc<Gate>,
    terminal: Arc<Gate>,
}
impl RunObserver for Boundaries {
    fn on_event<'a>(
        &'a self,
        _: &'a Ctx,
        env: &'a elfin_engine::AgentEventEnvelope,
    ) -> BoxFuture<()> {
        let gate = if matches!(env.event, AgentEvent::RunStarted { .. }) {
            Some(self.registered.clone())
        } else if env.event.is_terminal() {
            Some(self.terminal.clone())
        } else {
            None
        };
        Box::pin(async move {
            if let Some(g) = gate {
                g.hold().await;
            }
        })
    }
}

#[tokio::test]
async fn rpc_cancel_and_internal_cancel_have_distinct_delivery_contracts() {
    for transport in [false, true] {
        let app = App::new();
        let gates = Arc::new(Boundaries::default());
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(Arc::new(
                TapeReplayTransport::new(vec![openai_text_tape("unused")]),
            ))),
            mock_provider_config(),
        )
        .await
        .unwrap();
        common::mount_engine(
            &app,
            EnginePlugin::new().with_observer(gates.clone()),
            Config::Null,
        )
        .await;
        let client = EngineContractClient::new(&app.root);
        let token = CancelToken::new();
        let mut stream = client
            .run_stream_with(
                RunRequest::user_text("probe", "go"),
                CallOptions::new().with_cancel(token.clone()),
            )
            .unwrap();
        let cancel = || {
            client.cancel(CancelRequest {
                session_id: "probe".into(),
            })
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            gates.registered.entered.wait().await;
            if transport {
                token.cancel();
                // Corin may interrupt the stream or deliver a buffered terminal.
                // Neither the cancellation signal nor EOF proves settlement.
            } else {
                assert!(cancel().await.unwrap().cancelled);
            }
            gates.registered.release.open();
            if !transport {
                gates.terminal.entered.wait().await;
                assert!(!cancel().await.unwrap().cancelled);
            }
            gates.terminal.release.open();
            let mut terminals = 0;
            loop {
                match stream.next().await {
                    Ok(Some(raw)) => {
                        let env: elfin_engine::AgentEventEnvelope =
                            serde_json::from_value(raw).unwrap();
                        if env.event.is_terminal() {
                            assert!(matches!(env.event, AgentEvent::RunCancelled { .. }));
                            terminals += 1;
                        }
                    }
                    Ok(None) => {
                        if transport {
                            eprintln!("RPC cancel: clean EOF, {terminals} business terminals");
                            assert!(terminals <= 1);
                        } else {
                            assert_eq!(terminals, 1);
                        }
                        if terminals == 1 {
                            assert!(!cancel().await.unwrap().cancelled);
                        }
                        break;
                    }
                    Err(e) if transport => {
                        eprintln!("RPC cancel: {e}, {terminals} business terminals");
                        assert_eq!(
                            e.downcast_ref::<StreamError>().unwrap().kind,
                            StreamErrorKind::Cancelled
                        );
                        break;
                    }
                    Err(e) => panic!("internal cancellation broke transport: {e}"),
                }
            }
        })
        .await
        .unwrap();
        app.close().await;
    }
}

// Negative control: the ordinary Engine slot cannot protect an external
// check/settlement interval or grant at-most-once dispatch.
#[tokio::test]
async fn released_slot_accepts_duplicate_requests_during_check_and_settlement() {
    let app = App::new();
    let gates = Arc::new(Boundaries::default());
    gates.registered.release.open();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(
            TapeReplayTransport::new(vec![
                openai_text_tape("first"),
                openai_text_tape("duplicate"),
                openai_text_tape("again"),
            ]),
        ))),
        mock_provider_config(),
    )
    .await
    .unwrap();
    common::mount_engine(
        &app,
        EnginePlugin::new().with_observer(gates.clone()),
        Config::Null,
    )
    .await;
    let client = EngineContractClient::new(&app.root);
    let req = || RunRequest::user_text("duplicate", "same input");
    let check = Gate::default();
    let settle = Gate::default();
    let owner = async {
        let result = client.run(req()).await.unwrap();
        assert_eq!(result.status, RunStatus::Completed);
        check.hold().await;
        settle.hold().await;
        result.run_id
    };
    let race = async {
        gates.terminal.entered.wait().await;
        assert!(client.run(req()).await.is_err());
        gates.terminal.release.open();
        let mut ids = HashSet::new();
        for boundary in [&check, &settle] {
            boundary.entered.wait().await;
            let duplicate = client.run(req()).await.unwrap();
            assert_eq!(duplicate.status, RunStatus::Completed);
            assert!(ids.insert(duplicate.run_id));
            boundary.release.open();
        }
        ids
    };
    let (id, ids) =
        tokio::time::timeout(Duration::from_secs(8), async { tokio::join!(owner, race) })
            .await
            .unwrap();
    assert!(!ids.contains(&id));
    app.close().await;
}
