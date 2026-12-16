//! Exercise the installed release guard with an uncommitted writer row.
#![forbid(unsafe_code)]

use super::{reopen_edges::Driver, *};
use crate::service::linux_test_installed::runtime::ReplyLifecycle;

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[tokio::test]
async fn witness_loss_during_claim_scope_refuses_turnover_and_reused_writer_probe() {
    use crate::service::linux_test_installed::{release::ReleaseDenial, runtime::CreateAuthority};

    for turnover in [true, false] {
        let dir = private_temp();
        let driver = Driver::open(
            dir.path(),
            Arc::new(ControlledEffects::new(0x7d)),
            Some(0x71),
        )
        .await;
        let authority = CreateAuthority::Live {
            runtime: driver.runtime.clone(),
            binding: driver.binding.clone_for_dispatch(),
            digest: driver.digest,
            reply: Driver::reply(),
        };
        authority
            .assert_withdrawn_create(turnover, || {
                driver.fx.state.lock().unwrap().witnesses.custody_intact = false;
                assert!(matches!(
                    driver.runtime.check_live_release(&driver.binding),
                    Err(ReleaseDenial::WitnessLost(digest, _)) if digest == driver.digest
                ));
                driver.fx.state.lock().unwrap().witnesses.custody_intact = true;
                assert!(
                    !driver
                        .runtime
                        .selection
                        .read()
                        .permits_public(&driver.binding)
                );
            })
            .unwrap();
        driver.close().await;
    }
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[tokio::test]
async fn create_checkpoint_reads_the_pending_epoch_and_rolls_back_on_reply_cancellation() {
    use crate::service::linux_test_installed::runtime::CreateAuthority;

    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0x7d));
    let driver = Driver::open(dir.path(), effects.clone(), Some(0x71)).await;
    effects
        .counters
        .require_writer_snapshot
        .store(true, Ordering::SeqCst);
    let reply = Driver::reply();
    let authority = CreateAuthority::Live {
        runtime: driver.runtime.clone(),
        binding: driver.binding.clone_for_dispatch(),
        digest: driver.digest,
        reply: reply.clone(),
    };
    let store = driver.runtime.controller.compose_store();
    let by = std::time::Instant::now() + Duration::from_secs(5);
    store
        .transact_guarded(
            |db| {
                db.execute(
                    "INSERT INTO linux_test_writer_v1 VALUES (1,?1,?2,?3,7)",
                    rusqlite::params![[1u8; 32], [2u8; 16], [3u8; 32]],
                )?;
                Ok(())
            },
            |db| authority.checkpoint(Some(db), by),
        )
        .unwrap();
    let refused = store.transact_guarded(
        |db| {
            db.execute("UPDATE linux_test_writer_v1 SET epoch=8", [])?;
            reply.cancel();
            Ok(())
        },
        |db| authority.checkpoint(Some(db), by),
    );
    assert!(refused.is_err());
    assert!(std::time::Instant::now() < by);
    // The witness requires epoch 7. Cancellation must leave the release healthy.
    assert!(driver.runtime.check_live_release(&driver.binding).is_ok());
    driver.close().await;
}

#[tokio::test]
async fn active_release_reads_writer_in_the_guarded_vm_transaction() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0x7d));
    let driver = Driver::open(dir.path(), effects.clone(), Some(0x71)).await;
    effects
        .counters
        .require_writer_snapshot
        .store(true, Ordering::SeqCst);

    let (send, result) = mpsc::sync_channel(1);
    let worker = std::thread::spawn(move || {
        let rt = &driver.runtime;
        let reply = ReplyLifecycle::new(tokio_util::sync::CancellationToken::new());
        let committed = rt.controller.compose_store().transact_guarded(
            |db| {
                db.execute(
                    "INSERT INTO linux_test_writer_v1 VALUES (1,?1,?2,?3,7)",
                    rusqlite::params![[1u8; 32], [2u8; 16], [3u8; 32]],
                )?;
                Ok(())
            },
            |db| {
                rt.hold_live_release_for(&driver.binding, driver.digest, &reply, Some(db))
                    .map_err(|refusal| anyhow::anyhow!("release guard refused: {refusal:?}"))
            },
        );
        let still_active = committed.is_ok()
            && rt
                .check_live_release_for(&driver.binding, Some(driver.digest))
                .is_ok();
        let _ = send.send((committed, still_active));
    });
    let (committed, still_active) = result
        .recv_timeout(Duration::from_secs(3))
        .expect("guarded transaction must finish within the storage request timeout");
    worker.join().unwrap();
    committed.unwrap();
    assert!(still_active);
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[tokio::test]
async fn registered_start_and_stop_grants_lose_guest_release_immediately() {
    let dir = private_temp();
    let mut effects = ControlledEffects::new(0x7d);
    effects.guest_grants = Some(Arc::new(GrantRegistry::new(7).unwrap()));
    let driver = Driver::open(dir.path(), Arc::new(effects), Some(0x71)).await;
    driver.runtime.assert_guest_release_withdrawal(
        &driver.binding, driver.digest, &Driver::reply(), || {
            driver.fx.state.lock().unwrap().witnesses.custody_intact = false;
            assert!(matches!(
                driver.runtime.check_live_release(&driver.binding),
                Err(crate::service::linux_test_installed::release::ReleaseDenial::WitnessLost(digest, _))
                    if digest == driver.digest
            ));
            driver.fx.state.lock().unwrap().witnesses.custody_intact = true;
            assert!(!driver.runtime.selection.read().permits_public(&driver.binding));
        },
    );
    driver.close().await;
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[tokio::test]
async fn live_create_turns_over_the_probe_writer_without_holding_sqlite_across_ipc() {
    use crate::service::linux_test_installed::runtime::CreateAuthority;
    let dir = private_temp();
    let driver = Driver::open(
        dir.path(),
        Arc::new(ControlledEffects::new(0x7d)),
        Some(0x71),
    )
    .await;
    let counters = &driver.fx.counters;
    let authority = CreateAuthority::Live {
        runtime: driver.runtime.clone(),
        binding: driver.binding.clone_for_dispatch(),
        digest: driver.digest,
        reply: Driver::reply(),
    };
    authority
        .assert_live_turnover(|witness| {
            assert!(counters.turnover_witness.set(witness).is_ok());
            counters
                .require_writer_snapshot
                .store(true, Ordering::SeqCst);
        })
        .unwrap();
    counters
        .require_writer_snapshot
        .store(false, Ordering::SeqCst);
    assert!(driver.runtime.check_live_release(&driver.binding).is_ok());
    driver.close().await;
}
