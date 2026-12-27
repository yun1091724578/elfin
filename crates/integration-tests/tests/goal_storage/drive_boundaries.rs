use super::*;

struct RejectOnce {
    engine: bool,
    index: u64,
    seen: AtomicU64,
}
impl CallInterceptor for RejectOnce {
    fn name(&self) -> &str {
        "reject_before_dispatch"
    }
    fn before_call(
        &self,
        call: CallInvocation,
        args: Config,
        _: CancelToken,
    ) -> BoxFuture<Result<InterceptDecision, ErrorPayload>> {
        let reject = if self.engine {
            call.method.as_ref() == "run_stream"
                && self.seen.fetch_add(1, Ordering::SeqCst) == self.index
        } else {
            call.method.as_ref() == "goal_cas"
                && matches!(
                    serde_json::from_value::<GoalCas>(args).unwrap().change,
                    Change::Settle { .. }
                )
                && self.seen.fetch_add(1, Ordering::SeqCst) == 0
        };
        Box::pin(async move {
            Ok(if reject {
                InterceptDecision::Deny(
                    ErrorPayload::new("refused")
                        .with_code("fixture.denied")
                        .with_certainty("not_executed")
                        .with_retry("safe")
                        .with_detail(json!({"cause":7})),
                )
            } else {
                InterceptDecision::Allow
            })
        })
    }
}

#[tokio::test]
async fn failed_settlement_retains_authenticated_lower_bounds_across_restart() {
    let (dir, config, db, g) = setup();
    let (app, client, gate, _) = mount(&dir, true, false).await;
    let _guard = app.add_call_interceptor(Arc::new(RejectOnce {
        engine: false,
        index: 0,
        seen: AtomicU64::new(0),
    }));
    gate.release.notify_one();
    failed(client.drive_stream(start(&g)).unwrap()).await;
    app.close().await;
    drop(db);
    let reopened = JsonlSessionStore::open(&config).unwrap();
    let b = current(&reopened);
    assert_eq!(b.phase(), Phase::Blocked);
    let p = b.pending().unwrap();
    let mut facts = p.known.unwrap();
    assert_eq!(facts.input, Input::Committed);
    assert_eq!(facts.usage.turns, 1);
    assert!(facts.usage.cost_microusd > 0);
    facts.usage.turns = 0;
    assert!(b
        .reconcile(
            b.key(),
            Verification {
                attempt: p.attempt,
                version: reopened.load(ID).unwrap().unwrap().version,
                executed: true,
                quiescent: true,
                history_and_effects_verified: true,
                facts
            }
        )
        .is_err());
    assert_eq!(gate.count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn run_denial_is_not_a_safe_retry_of_the_drive() {
    for index in [0, 1] {
        let (dir, _, db, g) = setup();
        let (app, client, gate, _) = mount(&dir, false, false).await;
        let _guard = app.add_call_interceptor(Arc::new(RejectOnce {
            engine: true,
            index,
            seen: AtomicU64::new(0),
        }));
        gate.release.notify_one();
        let mut stream = client.drive_stream(start(&g)).unwrap();
        let e = loop {
            match stream.next().await {
                Ok(Some(_)) => {}
                Ok(None) => panic!(),
                Err(e) => break corin::core::to_error_payload(e.as_ref()),
            }
        };
        assert_ne!(e.certainty, "not_executed");
        assert_eq!(e.retry, "never");
        assert_eq!(e.detail["source"]["code"], "fixture.denied");
        assert_eq!(e.detail["source"]["detail"]["cause"], 7);
        assert!(e.detail["attempt"].is_u64());
        assert_eq!(current(&db).rounds(), index as u32);
        assert_eq!(gate.count.load(Ordering::SeqCst), index);
        app.close().await;
    }
}
#[tokio::test]
async fn checker_honors_tightened_budget_and_rechecks_authority() {
    for ms in [0, 100, 10000] {
        let (dir, _, db, g) = setup();
        let (app, client, gate, host) = mount(&dir, false, false).await;
        let stream = client.drive_stream(start(&g)).unwrap();
        entered(&gate).await;
        host.time.store(ms + 1, Ordering::SeqCst);
        host.revoke_on_check.store(true, Ordering::SeqCst);
        gate.release.notify_one();
        consume(stream).await;
        assert_eq!(host.checks.load(Ordering::SeqCst), u64::from(ms > 500));
        assert_eq!(current(&db).phase(), Phase::Paused);
        app.close().await;
    }
}

#[tokio::test]
async fn ignored_checker_cancel_keeps_pending_and_releases_slot() {
    let (dir, _, db, g) = setup();
    let (app, client, gate, host) = mount(&dir, false, false).await;
    host.stuck.store(true, Ordering::SeqCst);
    gate.release.notify_one();
    let stream = client.drive_stream(start(&g)).unwrap();
    tokio::time::timeout(Duration::from_secs(4), host.checking.notified())
        .await
        .unwrap();
    let v = view(&client).await;
    client
        .control(StopRequest {
            key: v.goal.unwrap().key,
            expected_drive_id: v.drive_id,
            action: Stop::Cancel,
        })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), consume(stream))
        .await
        .unwrap();
    assert_eq!(current(&db).phase(), Phase::Blocked);
    assert_eq!(current(&db).stop(), Some(Stop::Cancel));
    assert!(view(&client).await.drive_id.is_none());
    app.close().await;
}

#[tokio::test]
async fn notification_backpressure_cannot_reverse_commit() {
    let (dir, _, db, g) = setup();
    let (app, client, frames, _) = isolated(&dir, Fault::NotifyFull).await;
    let mut stream = client.drive_stream(start(&g)).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while current(&db).rounds() == 0 || view(&client).await.drive_id.is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    // Drain the full window in order before observing the failed notification.
    tokio::time::timeout(Duration::from_secs(6), async {
        assert!(matches!(
            stream.next().await.unwrap(),
            Some(DriverEvent::Started { .. })
        ));
        for seq in 1..16 {
            assert!(matches!(
                stream.next().await.unwrap(),
                Some(DriverEvent::Engine { event, .. }) if event.seq == seq
            ));
        }
        let err = stream.next().await.unwrap_err();
        assert_eq!(
            corin::core::to_error_payload(err.as_ref()).code,
            "driver.delivery_failed"
        );
    })
    .await
    .unwrap();
    assert_eq!(current(&db).rounds(), 1);
    assert_eq!(frames.runs.load(Ordering::SeqCst), 1);
    assert_eq!(frames.cancels.load(Ordering::SeqCst), 0);
    app.close().await;
}

struct RevokeAfterBegin {
    authority: CancelToken,
    begin: AtomicU64,
}
impl CallInterceptor for RevokeAfterBegin {
    fn name(&self) -> &str {
        "revoke_at_begin"
    }
    fn before_call(
        &self,
        call: CallInvocation,
        args: Config,
        _: CancelToken,
    ) -> BoxFuture<Result<InterceptDecision, ErrorPayload>> {
        if call.method.as_ref() == "goal_cas" && args["change"] == "Begin" {
            self.begin.store(call.call_id, Ordering::SeqCst);
        }
        Box::pin(async { Ok(InterceptDecision::Allow) })
    }
    fn after_call(&self, call: &CallInvocation, _: &corin::core::Outcome, _: Duration) {
        if call.call_id != 0 && self.begin.load(Ordering::SeqCst) == call.call_id {
            self.authority.cancel();
        }
    }
}
#[tokio::test]
async fn revoke_at_begin_prevents_the_first_rpc_and_preserves_reservation() {
    let (dir, _, db, g) = setup();
    let (app, client, gate, host) = mount(&dir, false, false).await;
    let guard = app.add_call_interceptor(Arc::new(RevokeAfterBegin {
        authority: host.authority.clone(),
        begin: AtomicU64::new(0),
    }));
    failed(client.drive_stream(start(&g)).unwrap()).await;
    assert!(host.authority.is_cancelled());
    assert_eq!(gate.count.load(Ordering::SeqCst), 0);
    assert!(current(&db).pending().is_some());
    guard.run().await;
    app.close().await;
}
#[tokio::test]
async fn parent_deadline_too_short_for_cleanup_cannot_begin() {
    let (dir, _, db, g) = setup();
    let (app, client, frames, _) = isolated(&dir, Fault::Normal).await;
    let short = client
        .with_options(corin::core::CallOptions::new().with_timeout(Duration::from_millis(200)));
    if let Ok(stream) = short.drive_stream(start(&g)) {
        failed(stream).await;
    }
    assert_eq!(current(&db), g);
    assert_eq!(frames.runs.load(Ordering::SeqCst), 0);
    app.close().await;
}

#[tokio::test]
async fn retained_input_survives_settle_denial_lost_reply_tail_and_backpressure() {
    for (i, fault) in [
        Fault::Unconsumed,
        Fault::Unconsumed,
        Fault::SavedTail,
        Fault::SavedFlood,
    ]
    .into_iter()
    .enumerate()
    {
        let (dir, config, db, g) = setup();
        let (app, client, frames, _) = isolated(&dir, fault).await;
        let _guard = match i {
            0 => Some(app.add_call_interceptor(Arc::new(RejectOnce {
                engine: false,
                index: 0,
                seen: AtomicU64::new(0),
            }))),
            1 => Some(app.add_call_interceptor(Arc::new(LoseReply {
                config,
                begin: false,
                hits: AtomicU64::new(0),
            }))),
            _ => None,
        };
        let mut stream = client.drive_stream(start(&g)).unwrap();
        if i == 3 {
            tokio::time::timeout(Duration::from_secs(5), frames.cancelled.notified())
                .await
                .unwrap();
        }
        let err = loop {
            match stream.next().await {
                Ok(Some(_)) => {}
                Ok(None) => panic!("unexpected success"),
                Err(e) => break corin::core::to_error_payload(e.as_ref()),
            }
        };
        assert_eq!(
            err.detail["unconsumed_steers"],
            json!([[elfin_ir::UserContent::text("saved")]]),
            "case {i}: {err:?}"
        );
        if i == 0 {
            assert_eq!(err.detail["settlement"]["code"], "fixture.denied");
        }
        if i == 2 {
            assert!(!err.detail["source"].is_null());
        }
        assert_eq!(frames.runs.load(Ordering::SeqCst), 1);
        assert_eq!(current(&db).pending().is_some(), i == 0 || i == 2);
        app.close().await;
    }
}
