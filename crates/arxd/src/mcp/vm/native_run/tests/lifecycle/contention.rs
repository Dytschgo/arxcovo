use super::*;

async fn closed_with_stop(h: &Harness, client: &Client) -> (Starting, Value) {
    let supervisor = h.supervisor();
    let starting = reserved(h, client).await;
    record_checked_creation(h, &starting.observed);
    assert!(
        starting
            .owner
            .commit_ready(supervisor, &starting.worker, || Some([42; 16]), || true)
            .await
    );
    supervisor.close();
    let stop = call(
        client,
        "vm_stop",
        json!({"vm_id": hex::encode(starting.observed.target.vm), "request_id": key(684)}),
    )
    .await;
    assert_eq!(stop["ok"], true, "{stop}");
    (starting, stop)
}

fn stop_status(supervisor: &Supervisor, receipt: &Value) -> crate::vm::Status {
    let stop = parse_id(receipt["operation_id"].as_str().unwrap()).unwrap();
    supervisor
        .controller
        .operation_status("alpha", stop)
        .unwrap()
        .unwrap()
        .state
}

/// Drive the first poll while the ledger is held. Settlement must wait for
/// a retry wakeup, since completing here would strand the stop.
async fn assert_retrying(mut settle: std::pin::Pin<&mut impl Future>) {
    assert!(
        std::future::poll_fn(|cx| std::task::Poll::Ready(settle.as_mut().poll(cx).is_pending()))
            .await,
        "the owner abandoned settlement while the ledger was busy"
    );
}

#[tokio::test]
async fn shutdown_retries_a_contended_release_for_the_admitted_owner_stop() {
    let mut h = windows_harness().await;
    let client = h.client(0).await;
    let supervisor = h.supervisor().clone();
    let (
        Starting {
            owner,
            registration,
            observed,
            ..
        },
        stop,
    ) = closed_with_stop(&h, &client).await;
    let vm = observed.target.vm;

    let ledger = LedgerRead::hold(supervisor.clone()).await;
    let ctl = &supervisor.controller;
    let attempts = std::cell::Cell::new(0);
    {
        let settle = owner.settle_with(
            &supervisor,
            || Ok(()),
            |_, receipt| {
                assert!(receipt.is_some(), "the owner lost the exact stop receipt");
                attempts.set(attempts.get() + 1);
                let result = ctl.native_store().try_native_transaction(|db| {
                    native::release::commit(db, &observed, receipt, || ctl.native_clock())
                        .map(|_| ())
                });
                if attempts.get() == 1 {
                    assert!(result.as_ref().is_err_and(store::contended));
                }
                result
            },
        );
        tokio::pin!(settle);
        assert_retrying(settle.as_mut()).await;
        assert!(attempts.get() >= 1);
        ledger.release().await;
        tokio::time::timeout(Duration::from_secs(5), settle)
            .await
            .expect("the admitted stop did not settle after ledger release")
            .unwrap();
    }
    assert!(attempts.get() >= 2);
    assert_eq!(vm_state(&h, vm), 1);
    assert_eq!(unresolved_epoch(&h, vm), None);
    assert_eq!(
        stop_status(&supervisor, &stop),
        crate::vm::Status::Succeeded
    );
    drop((registration, supervisor, client));
    let _ = h.shutdown().await;
}

#[tokio::test]
async fn shutdown_retries_the_fence_when_release_cannot_be_proven() {
    let mut h = windows_harness().await;
    let client = h.client(0).await;
    let supervisor = h.supervisor().clone();
    let (starting, stop) = closed_with_stop(&h, &client).await;
    let ledger = LedgerRead::hold(supervisor.clone()).await;
    {
        let settle = starting.owner.settle_with(
            &supervisor,
            || anyhow::bail!("fixture cannot prove release"),
            |_: &(), _| panic!("an unproven release reached commit"),
        );
        tokio::pin!(settle);
        assert_retrying(settle.as_mut()).await;
        ledger.release().await;
        tokio::time::timeout(Duration::from_secs(5), settle)
            .await
            .expect("the exact fence did not settle after ledger release")
            .unwrap();
    }
    let vm = starting.observed.target.vm;
    assert_eq!(vm_state(&h, vm), 3);
    assert_eq!(
        unresolved_epoch(&h, vm),
        Some((
            starting.observed.target.generation,
            starting.observed.target.epoch
        ))
    );
    assert_eq!(
        stop_status(&supervisor, &stop),
        crate::vm::Status::Interrupted
    );
    drop((starting, supervisor, client));
    let _ = h.shutdown().await;
}

#[tokio::test]
async fn shutdown_reports_unconfirmed_when_the_exact_fence_stays_busy() {
    let mut h = windows_harness().await;
    let client = h.client(0).await;
    let supervisor = h.supervisor().clone();
    let (starting, stop) = closed_with_stop(&h, &client).await;
    let ledger = LedgerRead::hold(supervisor.clone()).await;
    {
        tokio::time::pause();
        let settle = starting.owner.settle_with(
            &supervisor,
            || anyhow::bail!("fixture cannot prove release"),
            |_: &(), _| panic!("an unproven release reached commit"),
        );
        tokio::pin!(settle);
        assert_retrying(settle.as_mut()).await;
        tokio::time::advance(Duration::from_secs(3)).await;
        let error = settle
            .await
            .expect_err("an unavailable fence reported settlement");
        assert_eq!(error.to_string(), "TEST shutdown settlement unconfirmed");
        tokio::time::resume();
    }
    ledger.release().await;
    assert_eq!(stop_status(&supervisor, &stop), crate::vm::Status::Pending);
    // The exact unresolved epoch still names a receipt that recovery can
    // interrupt once the ledger becomes available.
    supervisor
        .controller
        .fence_native_run(starting.observed.target)
        .unwrap();
    assert_eq!(
        stop_status(&supervisor, &stop),
        crate::vm::Status::Interrupted
    );
    drop((starting, supervisor, client));
    let _ = h.shutdown().await;
}
