//! Step 3c-1 fix 8. Keep the original, still-unexpired grants and strict peer across
//! each failure. Reopen the same three journals under a new service invocation.
#![forbid(unsafe_code)]

use super::*;
use crate::service::linux_test_installed::{
    release::{PendingInverse, ReleaseDenial},
    runtime::CloneGrant,
};
use crate::vm::{Action, Refusal};
use reopen_edges::Driver;
use rusqlite::Connection;

const ORIGINAL: u8 = 0x71;

fn release_db(dir: &Path) -> Connection {
    Connection::open(dir.join("linux-test/release.sqlite3")).unwrap()
}

// Compare the v1 row, its pending reason and the tracked v2 intent in one snapshot.
fn assert_journal(dir: &Path, digest: [u8; 32], status: &str, reason: Option<&str>, phase: &str) {
    let row: (String, Option<String>, String) = release_db(dir)
        .query_row(
            "SELECT a.status, (SELECT reason FROM release_pending_inverse), i.phase
         FROM release_activations a JOIN release_activation_intent_v2 i USING(activation_digest)
         WHERE a.activation_digest=?1",
            [digest],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        (row.0.as_str(), row.1.as_deref(), row.2.as_str()),
        (status, reason, phase)
    );
}

fn source(d: &Driver) -> CloneGrants {
    CloneGrants::fixture(d.runtime.clone(), d.binding.clone_for_dispatch(), d.digest)
}

fn checkpoint(d: &Driver, grant: &CloneGrant, admitted: bool) {
    let store = d.runtime.controller.compose_store();
    let result = store.transact_guarded(
        |db| Ok(db.execute("INSERT INTO fix8_checkpoint VALUES (1)", [])?),
        |_| {
            grant
                .hold_fixture_checkpoint(START_MONO_MS)
                .ok_or_else(|| anyhow::anyhow!("sealed checkpoint"))
        },
    );
    assert_eq!(result.is_ok(), admitted);
    let committed: i64 = store
        .read_only(|db| Ok(db.query_row("SELECT count(*) FROM fix8_checkpoint", [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(committed, 1, "only the positive control may commit");
}

async fn active(dir: &Path, fx: ControlledEffects) -> (Driver, impl FnOnce(&Driver) + use<>) {
    fx.track();
    let d = Driver::open(dir, Arc::new(fx), Some(0xa1)).await;
    assert!(d.runtime.selection.read().permits_public(&d.binding));
    assert_eq!(
        d.runtime
            .check_live_release(&d.binding)
            .unwrap()
            .activation_digest,
        d.digest
    );
    let grant = source(&d).acquire().unwrap();
    assert!(grant.is_live());
    d.runtime
        .controller
        .compose_store()
        .transact(|db| {
            db.execute_batch("CREATE TEMP TABLE fix8_checkpoint (n INTEGER)")?;
            Ok(())
        })
        .unwrap();
    checkpoint(&d, &grant, true);
    let delivery = d.runtime.arm_delivery_probe(&d.binding, d.digest);
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    let storage = grant.arm_storage_probe(d.digest);
    (d, move |driver| {
        assert!(grant.fixture_checkpoint_admission_sealed());
        assert!(!grant.is_live());
        checkpoint(driver, &grant, false);
        delivery();
        #[cfg(all(
            target_os = "linux",
            target_arch = "x86_64",
            target_pointer_width = "64",
            any(target_env = "gnu", target_env = "musl")
        ))]
        {
            storage();
            driver
                .runtime
                .assert_records_fenced(&driver.binding, driver.digest);
        }
    })
}

fn assert_closed(dir: &Path, d: &Driver) {
    let rt = &d.runtime;
    let fresh = rt
        .selection
        .read()
        .authenticate(Some((UID, GID)), PRINCIPAL)
        .unwrap();
    let counts = vm_and_live_counts(dir);
    for binding in [&d.binding, &fresh] {
        assert_eq!(rt.check_live_release(binding), Err(ReleaseDenial::Closed));
        assert!(
            rt.hold_live_release_for(binding, d.digest, &Driver::reply(), None)
                .is_err()
        );
        crate::mcp::vm::installed::assert_dispatch_closed(rt, binding, d.digest, &SEVEN_VM_CALLS);
    }
    assert!(source(d).acquire().is_none());
    // A worker can have passed MCP dispatch before the fence. Require the
    // admission refusal itself, before even a target lookup or replay.
    let denied = if rt.controller.installed_admission_fenced() {
        Refusal::Shutdown
    } else {
        Refusal::QualificationMissing
    };
    assert_eq!(
        rt.admit_create(
            &d.binding,
            d.digest,
            (TEMPLATE_ID, d.key(1), 120),
            &Driver::reply()
        )
        .unwrap(),
        Err(denied)
    );
    for action in [Action::Start, Action::Stop] {
        assert_eq!(d.submit(action, [0xaa; 16], 2), Err(denied));
    }
    assert_eq!(vm_and_live_counts(dir), counts);
    let counters = &d.fx.counters;
    for count in [
        &counters.clones,
        &counters.starts,
        &counters.stops,
        &counters.disposes,
        &counters.restart_re_attestations,
    ] {
        assert_eq!(count.load(Ordering::SeqCst), 0);
    }
}

async fn assert_control_closed(d: &Driver) {
    let rt = &d.runtime;
    let peer = rt.authenticate_control_peer(UID, GID, PRINCIPAL).unwrap();
    let (signed, _) = d.fx.sign_activate(0xa2, 600_000);
    let request = read_framed_control_request(&signed).await;
    assert_eq!(rt.execute_control(&peer, request).await, Outcome::Refused);
    let before = d.fx.counters.qualifies.load(Ordering::SeqCst);
    assert_eq!(
        rt.execute_control(&peer, Request::Qualify).await,
        Outcome::Refused
    );
    assert_eq!(d.fx.counters.qualifies.load(Ordering::SeqCst), before);
}

// A fresh transaction and nonce rule out refusal merely because the original
// preparation was spent. This is the boundary before LH-03 can run a probe.
fn reserve_fresh(d: &Driver) -> anyhow::Result<QualificationRun> {
    let preparation = Preparation {
        transaction_id: [0xb1; 16],
        nonce: [0xb2; 32],
        ..staging::tracked_preparation(&d.fx.witnesses())
    };
    d.runtime.release.reserve_preparation(
        &d.runtime.selection,
        preparation,
        [0x5e; 32],
        d.binding.incarnation(),
        d.fx.now().0,
    )
}

async fn shutdown_and_reopen(
    dir: &Path,
    d: Driver,
    check_edges: impl FnOnce(&Driver),
    reason_before: Option<&str>,
    reason_after: Option<&str>,
) {
    let digest = d.digest;
    check_edges(&d);
    assert_closed(dir, &d);
    assert!(reserve_fresh(&d).is_err());
    assert_control_closed(&d).await;
    let phase = |reason: Option<&str>| {
        if reason.is_some() {
            "inverse_pending"
        } else {
            "published"
        }
    };
    assert_journal(dir, digest, "active", reason_before, phase(reason_before));
    let weak = Arc::downgrade(&d.runtime);
    d.runtime
        .drain_within(TokioInstant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    assert!(d.runtime.selection.is_closed());
    assert!(!d.runtime.selection.read().permits_public(&d.binding));
    drop(d);
    assert!(weak.upgrade().is_none());
    assert_journal(dir, digest, "active", reason_after, phase(reason_after));
    startup_recovery(dir, digest, reason_after.unwrap_or("startup_recovery")).await;
}

async fn startup_recovery(dir: &Path, digest: [u8; 32], reason: &str) {
    let fx = Arc::new(ControlledEffects::new(0x72));
    fx.track();
    let mut d = Driver::open(dir, fx.clone(), None).await;
    d.digest = digest;
    let rt = &d.runtime;
    let pending = PendingInverse {
        digest,
        invocation_id: [ORIGINAL; 16],
        preimage_digest: drain_edges::opened_preimage(),
        incarnation: None,
    };
    let owed = || {
        assert_eq!(rt.release.pending_inverse(), Some(pending));
        assert_journal(dir, digest, "active", Some(reason), "inverse_pending");
        assert!(!rt.selection.read().permits_public(&d.binding));
        assert_closed(dir, &d);
        assert!(reserve_fresh(&d).is_err());
    };
    owed();
    assert_control_closed(&d).await;

    // The live journal cannot certify a drain with an unresolved phase. Inject this
    // after open so the boot reconciler cannot settle it before the inverse runs.
    let live = Connection::open(dir.join("linux-test/live.sqlite3")).unwrap();
    live.execute(
        "INSERT INTO test_live_vms(vm,owner,generation,claim,expires_ms,phase)
                  VALUES(?1,?2,?3,?4,?5,'{}')",
        rusqlite::params![[1u8; 16], [2u8; 16], [3u8; 16], [4u8; 16], START_UTC_MS],
    )
    .unwrap();
    rt.poll_release_health().await;
    assert_eq!(fx.counters.restores.load(Ordering::SeqCst), 0);
    owed();
    assert_eq!(
        live.execute("DELETE FROM test_live_vms WHERE vm=?1", [[1u8; 16]])
            .unwrap(),
        1
    );
    drop(live);

    fx.state.lock().unwrap().restore_fail = true;
    rt.poll_release_health().await;
    owed();
    assert_control_closed(&d).await;
    {
        let mut state = fx.state.lock().unwrap();
        state.restore_fail = false;
        state.witnesses.public_preimage_digest = [0xee; 32];
    }
    rt.poll_release_health().await;
    assert_eq!(fx.counters.restores.load(Ordering::SeqCst), 1);
    owed();

    // Even a correct selection digest cannot replace readback of the journaled public file.
    {
        let mut state = fx.state.lock().unwrap();
        state.witnesses.public_preimage_digest = pending.preimage_digest;
        state.tracked = false;
    }
    rt.poll_release_health().await;
    assert_eq!(fx.counters.restores.load(Ordering::SeqCst), 2);
    owed();
    fx.track();

    // On this current-thread runtime the startup inverse and ticker are both queued
    // before either can execute. No manual poll or control request completes it.
    rt.start_background();
    assert_eq!(rt.tracked_job_count(), 2);
    wait_until("startup recovery did not settle", || {
        rt.release.pending_inverse().is_none()
    })
    .await;
    assert_eq!(fx.counters.restores.load(Ordering::SeqCst), 3);
    assert_journal(dir, digest, "revoked", None, "restored");
    assert_closed(dir, &d);
    let run = reserve_fresh(&d).unwrap();
    drop(run.hold(fx.now().0).unwrap());
    rt.drain_within(TokioInstant::now() + Duration::from_secs(5))
        .await
        .unwrap();
}

#[tokio::test]
async fn fix8_a1_contended_clock_withdrawal_is_persisted_at_shutdown() {
    for writer_only in [false, true] {
        let dir = private_temp();
        let failed = Arc::new(AtomicBool::new(false));
        let clock = Arc::new(
            PairedClock::open(Box::new(ScriptedClock {
                failed: failed.clone(),
                raw: RawSample {
                    utc_ms: START_UTC_MS,
                    monotonic_ms: START_MONO_MS,
                    instant: std::time::Instant::now(),
                    bracket: Duration::ZERO,
                },
            }))
            .unwrap(),
        );
        let mut fx = ControlledEffects::new(ORIGINAL);
        fx.paired_clock = Some(clock.clone());
        let (d, check_edges) = active(dir.path(), fx).await;
        let rt = &d.runtime;
        rt.start_background();
        // No yield to the observer until shutdown has sealed and cancelled it.
        let fail = || {
            failed.store(true, Ordering::SeqCst);
            assert!(clock.sample().is_err());
            assert!(rt.release.is_closed() && rt.controller.installed_admission_fenced());
        };
        if writer_only {
            let _writer = rt.selection.lock_writer().unwrap();
            fail();
        } else {
            let _held = rt
                .hold_live_release_for(&d.binding, d.digest, &Driver::reply(), None)
                .unwrap();
            fail();
        }
        let still_visible = rt.selection.read().permits_public(&d.binding);
        assert!(rt.release.pending_inverse().is_none());
        check_edges(&d);
        // Cancel the observer without giving it a poll between failure and shutdown.
        rt.stop_accepting();
        rt.drain_within(TokioInstant::now() + Duration::from_secs(5))
            .await
            .unwrap();
        assert_journal(
            dir.path(),
            d.digest,
            "active",
            Some("witness_loss"),
            "inverse_pending",
        );
        assert!(
            !still_visible,
            "the contended clock failure remained visible"
        );
        let digest = d.digest;
        drop(d);
        startup_recovery(dir.path(), digest, "witness_loss").await;
    }
}

#[tokio::test]
async fn fix8_a2_observer_retries_failed_witness_inverse_write() {
    let dir = private_temp();
    let (d, check_edges) = active(dir.path(), ControlledEffects::new(ORIGINAL)).await;
    let rt = &d.runtime;
    let db = release_db(dir.path());
    db.execute_batch(
        "CREATE TRIGGER fail_loss BEFORE INSERT ON release_pending_inverse
        WHEN NEW.reason='witness_loss' BEGIN SELECT RAISE(ABORT, 'injected loss'); END;",
    )
    .unwrap();
    d.fx.state.lock().unwrap().witnesses.custody_intact = false;
    rt.poll_release_health().await;
    assert_journal(dir.path(), d.digest, "active", None, "published");
    let premature_restores = d.fx.counters.restores.load(Ordering::SeqCst);
    assert!(!rt.selection.read().permits_public(&d.binding));
    assert_closed(dir.path(), &d);
    check_edges(&d);
    db.execute_batch("DROP TRIGGER fail_loss").unwrap();
    drop(db);
    d.fx.state.lock().unwrap().witnesses.custody_intact = true;
    rt.poll_release_health().await;
    assert_journal(dir.path(), d.digest, "revoked", None, "restored");
    assert_eq!(premature_restores, 0);
    assert_eq!(d.fx.counters.restores.load(Ordering::SeqCst), 1);
    assert!(rt.release.pending_inverse().is_none());
    assert_closed(dir.path(), &d);
}

/// Refuse every durable inverse row for `reason` until the returned connection drops the trigger.
fn fail_inverse_writes(dir: &Path, reason: &str) -> Connection {
    let db = release_db(dir);
    db.execute_batch(&format!(
        "CREATE TRIGGER fail_inverse BEFORE INSERT ON release_pending_inverse
         WHEN NEW.reason='{reason}' BEGIN SELECT RAISE(ABORT, 'injected loss'); END;"
    ))
    .unwrap();
    db
}

#[tokio::test]
async fn witness_inverse_retries_stop_at_their_bound_and_shutdown_records_the_loss() {
    // The first write and two retries fail, or all three retries fail as well.
    for (failures, exhausted) in [(3, false), (4, true)] {
        let dir = private_temp();
        let (d, check_edges) = active(dir.path(), ControlledEffects::new(ORIGINAL)).await;
        let rt = &d.runtime;
        let db = fail_inverse_writes(dir.path(), "witness_loss");
        d.fx.state.lock().unwrap().witnesses.custody_intact = false;
        for _ in 0..failures {
            rt.poll_release_health().await;
            assert_journal(dir.path(), d.digest, "active", None, "published");
        }
        db.execute_batch("DROP TRIGGER fail_inverse").unwrap();
        drop(db);
        d.fx.state.lock().unwrap().witnesses.custody_intact = true;
        rt.poll_release_health().await;
        let restores = d.fx.counters.restores.load(Ordering::SeqCst);
        assert_eq!(restores, u64::from(!exhausted));
        if exhausted {
            let lost = Some("witness_loss");
            shutdown_and_reopen(dir.path(), d, check_edges, None, lost).await;
        } else {
            check_edges(&d);
            assert_closed(dir.path(), &d);
            assert_journal(dir.path(), d.digest, "revoked", None, "restored");
        }
    }
}

#[tokio::test]
async fn a_revoke_without_its_durable_inverse_is_never_reported_revoked() {
    let dir = private_temp();
    let (d, check_edges) = active(dir.path(), ControlledEffects::new(ORIGINAL)).await;
    let rt = &d.runtime;
    let db = fail_inverse_writes(dir.path(), "revoke");
    let peer = rt.authenticate_control_peer(UID, GID, PRINCIPAL).unwrap();
    let request = read_framed_control_request(&d.fx.sign_revoke(d.digest, 0xa3)).await;
    assert_eq!(
        rt.execute_control(&peer, request).await,
        Outcome::Unconfirmed
    );
    db.execute_batch("DROP TRIGGER fail_inverse").unwrap();
    drop(db);
    rt.poll_release_health().await;
    shutdown_and_reopen(dir.path(), d, check_edges, None, None).await;
}

#[tokio::test]
async fn an_activation_that_cannot_record_its_rollback_stays_closed_until_recovery() {
    let dir = private_temp();
    let fx = ControlledEffects::new(ORIGINAL);
    fx.track();
    let mut d = Driver::open(dir.path(), Arc::new(fx), None).await;
    let rt = d.runtime.clone();
    let peer = || rt.authenticate_control_peer(UID, GID, PRINCIPAL).unwrap();
    let qualified = rt.execute_control(&peer(), Request::Qualify).await;
    assert_eq!(qualified, Outcome::Qualified);
    let db = fail_inverse_writes(dir.path(), "activate_rollback");
    db.execute_batch(
        "CREATE TRIGGER fail_published BEFORE UPDATE OF phase ON release_activation_intent_v2
         WHEN NEW.phase='published' BEGIN SELECT RAISE(ABORT, 'injected loss'); END;",
    )
    .unwrap();
    let (bytes, digest) = d.fx.sign_activate(0xa1, 600_000);
    let request = read_framed_control_request(&bytes).await;
    assert_eq!(
        rt.execute_control(&peer(), request).await,
        Outcome::Unconfirmed
    );
    d.digest = digest;
    d.binding = rt
        .selection
        .read()
        .authenticate(Some((UID, GID)), PRINCIPAL)
        .unwrap();
    db.execute_batch("DROP TRIGGER fail_inverse; DROP TRIGGER fail_published")
        .unwrap();
    drop(db);
    rt.poll_release_health().await;
    assert!(!rt.selection.read().permits_public(&d.binding));
    assert_closed(dir.path(), &d);
    assert!(reserve_fresh(&d).is_err());
    assert_journal(dir.path(), digest, "active", None, "committed");
    rt.drain_within(TokioInstant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    drop((rt, d));
    assert_journal(dir.path(), digest, "active", None, "committed");
    startup_recovery(dir.path(), digest, "startup_recovery").await;
}

#[tokio::test]
async fn fix8_b1_poison_withdraws_visibility_and_fences_dispatch() {
    for writer_only in [false, true] {
        let dir = private_temp();
        let (d, check_edges) = active(dir.path(), ControlledEffects::new(ORIGINAL)).await;
        let rt = &d.runtime;
        std::thread::scope(|threads| {
            let poison = threads.spawn(|| {
                if writer_only {
                    let _writer = rt.selection.lock_writer().unwrap();
                    panic!("poison selection writer");
                }
                rt.release
                    .observe_active_health(&rt.selection, |_| panic!("poison release state"));
            });
            assert!(poison.join().is_err());
        });
        rt.poll_release_health().await;
        assert!(rt.selection.lock_writer().is_err());
        assert!(!rt.selection.is_closed());
        assert!(!rt.selection.read().permits_public(&d.binding));
        assert_closed(dir.path(), &d);
        rt.poll_release_health().await;
        assert!(!rt.selection.read().permits_public(&d.binding));
        let reason = writer_only.then_some("witness_loss");
        shutdown_and_reopen(dir.path(), d, check_edges, reason, reason).await;
    }
}
