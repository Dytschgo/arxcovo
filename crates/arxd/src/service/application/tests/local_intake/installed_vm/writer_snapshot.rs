//! Exercise the installed release guard with an uncommitted writer row.
#![forbid(unsafe_code)]

use super::{reopen_edges::Driver, *};
use crate::service::linux_test_installed::runtime::ReplyLifecycle;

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
