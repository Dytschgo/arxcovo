use super::*;
use crate::{
    store::vm::{
        activity,
        linux_test::{
            self, ReleaseOwner, ReleaseRoute,
            start_permit::{self, CancelOutcome, CancelledStart},
        },
    },
    vm::{
        Action, Completion, Status,
        linux_storage::{
            clone::writer::{CloneLayout, ObjectIdentity},
            native::{
                effects::owner_authority::contract::WorkerRelease,
                sweep::fixture::{DISK, Fixture},
            },
        },
        linux_test_admission::{
            Disposition,
            native::{
                ledger::{AttemptPhase, AttemptTransition, GuestLedger},
                tests::{
                    WRITER_BINDING_1, close_unlaunched, make_authority, sample_reserve,
                    seed_origin, seed_writer,
                },
            },
        },
    },
};

#[test]
fn prior_boot_needs_exact_journal_other_boot_and_fresh_matching_uuid() -> Result<()> {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW)?;
    let journal = SupervisorJournal(&store);
    let fresh = assignment();
    let old = Assignment {
        enrollment: EnrollmentPin {
            boot: [63; 16],
            binding: [71; 32],
            ..fresh.enrollment
        },
        ..fresh
    };
    let candidate = candidate(fresh, 51, 1);
    journal.grant(StorageTx::open(), &fresh, candidate)?;
    let lease = candidate.pin.lease;
    let read = || journal.prior_boot(StorageTx::open(), lease, fresh.enrollment.ext4_uuid);
    assert!(read().is_err());
    store.transact(|db| insert_writer(db, &old, 3))?;
    let record = read()?;
    assert_eq!(record.boot, old.enrollment.boot);
    assert_eq!(record.journal, fresh.enrollment.journal);
    assert_eq!(record.pin, candidate.pin);
    assert!(
        journal
            .prior_boot(StorageTx::open(), lease, [61; 16])
            .is_err()
    );
    store.transact(|db| {
        db.execute(
            "UPDATE linux_test_writer_v1 SET boot_id=?1",
            [fresh.enrollment.boot],
        )?;
        assert!(
            journal
                .prior_boot(StorageTx::within(db), lease, fresh.enrollment.ext4_uuid)
                .is_err()
        );
        db.execute(
            "UPDATE linux_test_writer_v1 SET boot_id=?1,journal=?2",
            params![old.enrollment.boot, [27_u8; 32]],
        )?;
        assert!(
            journal
                .prior_boot(StorageTx::within(db), lease, fresh.enrollment.ext4_uuid)
                .is_err()
        );
        Ok(())
    })?;
    Ok(())
}

#[test]
fn flat_intent_requires_the_designated_owner_and_committed_identified_object() -> Result<()> {
    let f = Fixture::new();
    let writer = f.writer();
    let allocation = f.reserve(&writer, CloneLayout::Flat).allocation();
    writer.plan(writer.epoch(), allocation, DISK.total().unwrap())?;
    let store = f.store();
    let journal = SupervisorJournal(store);
    let binding = f.enrollment.journal_binding();
    let held = store.read_only(|db| load_claim(db, allocation, binding))?;
    let base = assignment();
    let a = Assignment {
        allocation: Some(allocation),
        scope: held.scope,
        enrollment: EnrollmentPin {
            journal: binding,
            ..base.enrollment
        },
        limits: QuotaLimits {
            objects: held.scope.baseline_objects + 4,
            bytes: held.scope.baseline_bytes + 12_288,
        },
    };
    let mut candidate = candidate(a, 51, 1);
    candidate.facts.live_inodes = held.scope.baseline_objects;
    let lease = candidate.pin.lease;
    journal.grant(StorageTx::open(), &a, candidate)?;
    let mut foreign = a;
    foreign.scope.baseline_bytes += 1;
    foreign.limits.bytes += 1;
    let other = candidate_for_other_lease(foreign, 55, 2);
    let other = GrantCandidate {
        pin: LeasePin {
            assignment: foreign,
            ..other.pin
        },
        ..other
    };
    assert!(journal.grant(StorageTx::open(), &foreign, other).is_err());
    let initial = journal.released(StorageTx::open(), lease)?;
    assert!(matches!(initial.worker, WorkerRelease::NeverLaunched));
    assert!(initial.owner.is_none());
    assert!(journal.disposal_intent(StorageTx::open(), lease).is_err());

    let object = ObjectIdentity([73; 16]);
    writer.identify(writer.epoch(), allocation, object)?;
    writer.intend_publish(writer.epoch(), allocation, object)?;
    store.transact(|db| {
        let tx = StorageTx::within(db);
        let owner =
            linux_test::designate_disposal(db, allocation.operation, a.scope.id, NOW)?.unwrap();
        assert_eq!(owner.route, ReleaseRoute::Staging);
        assert_eq!(journal.released(tx, lease)?.owner, Some(owner));
        assert!(journal.disposal_intent(tx, lease).is_err());
        linux_test::pin_flat_disposal(db, allocation.operation, a.scope.id, owner)?;
        assert!(journal.disposal_intent(tx, lease).is_err());
        db.execute("UPDATE linux_test_allocation_v1 SET dispose_intent=1", [])?;
        let intent = journal.disposal_intent(tx, lease)?;
        assert_eq!(intent.object, object);
        assert_eq!(intent.owner, owner);
        assert_eq!(intent.pin, candidate.pin);
        db.execute(
            "UPDATE linux_test_allocation_v1 SET flat_cleanup_owner=flat_cleanup_owner+1",
            [],
        )?;
        assert!(journal.disposal_intent(tx, lease).is_err());
        Ok(())
    })?;

    let unbound = candidate_for_other_lease(a, 52, 2);
    let id = unbound.pin.lease;
    journal.grant(StorageTx::open(), &unbound.pin.assignment, unbound)?;
    assert!(journal.released(StorageTx::open(), id).is_err());
    assert!(journal.disposal_intent(StorageTx::open(), id).is_err());
    Ok(())
}

fn candidate_for_other_lease(base: Assignment, lease: u8, generation: u64) -> GrantCandidate {
    let mut candidate = candidate(
        Assignment {
            allocation: None,
            ..base
        },
        lease,
        generation,
    );
    candidate.facts.live_inodes = base.scope.baseline_objects;
    candidate
}

#[test]
fn run_release_requires_exact_closed_attempt_and_obeys_owner_order() -> Result<()> {
    let now = crate::vm::linux_test_admission::native::tests::NOW_MS + 1_000;
    for terminal in [
        None,
        Some(Disposition::Released),
        Some(Disposition::Dirty),
        Some(Disposition::Quarantined),
    ] {
        let dir = private_temp();
        let store = VmStore::open(dir.path(), now)?;
        let guest = GuestLedger::open_private(&store).unwrap();
        let auth = make_authority(1, WRITER_BINDING_1);
        seed_writer(&store, 1, WRITER_BINDING_1);
        let mut req = sample_reserve(7, &auth);
        seed_origin(&store, &mut req, 7);
        let vm = req.query.boot.vm.vm_id;
        let principal = req.query.principal.as_str();
        let boot = req.run_epoch;
        let binding = [0x11; 32];
        let a = store.read_only(|db| {
            let allocation = db.query_row(
                "SELECT operation,generation,activity_id,vars_key,object_key FROM linux_test_allocation_v1",
                [],
                |r| Ok(Allocation { operation: r.get(0)?, generation: r.get(1)?,
                                    activity: r.get(2)?, vars: r.get(3)?, key: r.get(4)? }),
            )?;
            let held = load_claim(db, allocation, binding)?;
            let mut a = assignment();
            a.enrollment.journal = binding;
            a.allocation = Some(allocation);
            a.scope = held.scope;
            Ok(a)
        })?;
        let journal = SupervisorJournal(&store);
        let lease = [51; 16];
        journal.grant(StorageTx::open(), &a, candidate(a, lease[0], 1))?;
        assert!(journal.released(StorageTx::open(), lease).is_err());
        let attempt = guest.reserve(&req, &auth).unwrap();
        assert!(journal.released(StorageTx::open(), lease).is_err());
        let rollback = store.transact(|db| -> Result<()> {
            let recovery = activity(db, "arxd", vm, Action::Recover, now)?;
            linux_test::record_release(db, a.scope.id, boot, recovery)?;
            assert!(journal.released(StorageTx::within(db), lease).is_err());
            Err(UNCONFIRMED.into())
        });
        assert!(rollback.unwrap_err().downcast_ref::<Denied>().is_some());
        if terminal == Some(Disposition::Quarantined) {
            let q = guest
                .transition(
                    attempt.installation,
                    attempt.operation_id(),
                    attempt.revision,
                    &auth,
                    AttemptTransition::Quarantine(vec![1]),
                )
                .unwrap();
            assert_eq!(q.phase, AttemptPhase::Quarantined);
            assert!(journal.released(StorageTx::open(), lease).is_err());
            continue;
        }
        close_unlaunched(&guest, &auth, attempt, terminal);
        // A closed attempt proves the worker state. It still needs an owner.
        assert!(journal.released(StorageTx::open(), lease).is_err());
        let read = || journal.released(StorageTx::open(), lease);
        store.transact(|db| {
            let tx = StorageTx::within(db);
            let recovery = activity(db, "arxd", vm, Action::Recover, now)?;
            db.execute("UPDATE vm_instances SET state=3,cleanup_id=?1 WHERE id=?2", params![recovery, vm])?;
            let expected = ReleaseOwner { activity: recovery, route: ReleaseRoute::Recovery, boot: Some(boot) };
            assert_eq!(journal.released(tx, lease)?.owner, Some(expected));
            linux_test::record_release(db, a.scope.id, boot, recovery)?;
            db.execute("UPDATE vm_instances SET state=1,cleanup_id=NULL WHERE id=?1", [vm])?;
            assert_eq!(journal.released(tx, lease)?.owner, Some(expected));
            // Reset the recorded-owner fixture to exercise the independent Stop path.
            db.execute("UPDATE linux_test_run_v1 SET release_owner=NULL WHERE scope_id=?1", [a.scope.id])?;
            // The pending Start must finish before the VM can own a Stop.
            crate::store::vm::finish(db, boot.request.activity, crate::vm::Status::Succeeded, now, None)?;
            db.execute("UPDATE vm_operations SET status=1 WHERE activity_id=?1", [boot.request.activity])?;
            db.execute("UPDATE vm_instances SET state=2,cleanup_id=NULL WHERE id=?1", [vm])?;
            let stop = activity(db, principal, vm, Action::Stop, now)?;
            db.execute(
                "INSERT INTO vm_operations (principal,request_key,operation_id,vm,action,activity_id,valid_through_ms,status,binding_kind,subject_id)
                 VALUES (?1,?2,?3,?4,4,?5,?6,0,'vm',?4)",
                params![principal, [57_u8;16], [58_u8;16], vm, stop, now + 1_000],
            )?;
            assert!(activity(db, principal, vm, Action::Stop, now).is_err());
            let expected = ReleaseOwner { activity: stop, route: ReleaseRoute::Stop, boot: Some(boot) };
            assert_eq!(journal.released(tx, lease)?.owner, Some(expected));
            linux_test::record_release(db, a.scope.id, boot, stop)?;
            crate::store::vm::finish(db, stop, crate::vm::Status::Succeeded, now, Some(true))?;
            db.execute("UPDATE vm_operations SET status=1 WHERE activity_id=?1", [stop])?;
            let visible = journal.released(tx, lease)?;
            assert!(matches!(visible.worker, WorkerRelease::Reaped(found) if found == boot));
            assert_eq!(visible.owner, Some(expected));

            let expiry = activity(db, "arxd", vm, Action::Expire, now)?;
            db.execute(
                "UPDATE vm_instances SET state=4,cleanup_route='lease',cleanup_id=?1 WHERE id=?2",
                params![expiry, vm],
            )?;
            let expiry_owner = ReleaseOwner { activity: expiry, route: ReleaseRoute::Expiry, boot: Some(boot) };
            assert_eq!(journal.released(tx, lease)?.owner, Some(expiry_owner));
            // Exercise the durable owner action independently of live designation.
            db.execute("UPDATE linux_test_run_v1 SET release_owner=?1 WHERE scope_id=?2",
                params![expiry, a.scope.id])?;
            db.execute("UPDATE vm_instances SET state=1,cleanup_route=NULL,cleanup_id=NULL WHERE id=?1", [vm])?;
            assert_eq!(journal.released(tx, lease)?.owner, Some(expiry_owner));
            db.execute("UPDATE linux_test_run_v1 SET release_owner=?1 WHERE scope_id=?2",
                params![boot.request.activity, a.scope.id])?;
            assert!(journal.released(tx, lease).is_err());
            db.execute("UPDATE linux_test_run_v1 SET release_owner=?1 WHERE scope_id=?2",
                params![expiry, a.scope.id])?;

            // A new run cannot borrow the predecessor's closure, even if a
            // release owner is somehow present on the replacement row.
            db.execute("UPDATE linux_test_run_v1 SET worker=?1 WHERE scope_id=?2",
                params![[92_u8;16], a.scope.id])?;
            assert!(journal.released(tx, lease).is_err());
            Ok(())
        })?;
        assert!(read().is_err());
    }
    Ok(())
}

/// `seed_writer`'s host boot: the boot the fixture's permits are registered on.
const SEEDED_HOST_BOOT: Id = [0x12; 16];

/// The prepared allocation's assignment on the seeded host boot (no reboot yet).
fn seeded_assignment(store: &VmStore) -> Result<Assignment> {
    let binding = [0x11; 32];
    store.read_only(|db| {
        let allocation = db.query_row(
            "SELECT operation,generation,activity_id,vars_key,object_key FROM linux_test_allocation_v1",
            [],
            |r| Ok(Allocation { operation: r.get(0)?, generation: r.get(1)?,
                                activity: r.get(2)?, vars: r.get(3)?, key: r.get(4)? }),
        )?;
        let held = load_claim(db, allocation, binding)?;
        let mut a = assignment();
        a.enrollment.journal = binding;
        a.enrollment.boot = SEEDED_HOST_BOOT;
        a.allocation = Some(allocation);
        a.scope = held.scope;
        Ok(a)
    })
}

/// A registered boot whose Start never reserved: its cancelled, unused permit is the worker
/// proof, but storage discharges nothing until the designated Expiry owner holds the run. The
/// failed Start's own activity (action 3) is never read as a cleanup route. Same host boot: the
/// lease's enrollment names the host boot the permit was registered on.
#[test]
fn cancelled_boot_expiry_disposes_once() -> Result<()> {
    let now = crate::vm::linux_test_admission::native::tests::NOW_MS + 1_000;
    let dir = private_temp();
    let store = VmStore::open(dir.path(), now)?;
    let guest = GuestLedger::open_private(&store).unwrap();
    let auth = make_authority(1, WRITER_BINDING_1);
    seed_writer(&store, 1, WRITER_BINDING_1);
    let mut req = sample_reserve(9, &auth);
    seed_origin(&store, &mut req, 9);
    let vm = req.query.boot.vm.vm_id;
    let boot = req.run_epoch;
    let a = seeded_assignment(&store)?;
    let journal = SupervisorJournal(&store);
    let lease = [53; 16];
    journal.grant(StorageTx::open(), &a, candidate(a, lease[0], 1))?;
    let read = || journal.released(StorageTx::open(), lease);
    assert!(read().is_err(), "a pending permit proves nothing");

    let proof = cancelled_start(guest.cancel_before_reserve(&req.query.boot, &auth));
    assert_eq!(proof.boot, boot);
    assert!(
        guest.reserve(&req, &auth).is_err(),
        "the delayed reservation loses"
    );
    assert!(read().is_err(), "no owner yet: no premature discharge");
    // F-1 projects the failed Start under its own activity: still no cleanup owner.
    store.transact(|db| linux_test::record_release(db, a.scope.id, boot, boot.request.activity))?;
    assert!(read().is_err(), "a Start is no cleanup route");
    store.transact(|db| {
        let tx = StorageTx::within(db);
        let expiry = activity(db, "arxd", vm, Action::Expire, now)?;
        db.execute(
            "UPDATE vm_instances SET state=4,cleanup_route='lease',cleanup_id=?1 WHERE id=?2",
            params![expiry, vm],
        )?;
        let released = journal.released(tx, lease)?;
        assert!(matches!(
            released.worker,
            WorkerRelease::CancelledBeforeReserve(found) if found == boot
        ));
        let owner = ReleaseOwner {
            activity: expiry,
            route: ReleaseRoute::Expiry,
            boot: Some(boot),
        };
        assert_eq!(released.owner, Some(owner));
        // Cancelling again is idempotent and changes nothing the readback sees.
        Ok(())
    })?;
    assert_eq!(
        cancelled_start(guest.cancel_before_reserve(&req.query.boot, &auth)),
        proof
    );
    assert!(matches!(
        read()?.worker,
        WorkerRelease::CancelledBeforeReserve(_)
    ));
    // A replacement run never borrows the cancelled boot's proof.
    store.transact(|db| {
        db.execute(
            "UPDATE linux_test_run_v1 SET worker=?1 WHERE scope_id=?2",
            params![[93_u8; 16], a.scope.id],
        )?;
        Ok(())
    })?;
    assert!(read().is_err());
    Ok(())
}

/// ADR 0096 addition (2026-12-24): a refused Start whose local cancellation missed a busy store
/// settles cleanup unconfirmed and records no release, so its run stays unreleased. The real
/// readback refuses while the permission is still `Pending`, also once Expiry owns the disposal,
/// and returns `CancelledBeforeReserve` with the Expiry owner only after the expiry-time local
/// cancellation. Real: the boot registration's `start_permit::issue` (inside `seed_origin`), the
/// settlement's own permission check (`start_permit::require_unspent`) and activity settlement
/// (`settle_with_script` with `CleanupUnconfirmed`), the expiry claim (`expiry_claims`), the
/// ledger's local cancellation (`cancel_before_reserve`, which `cancel_unreserved` runs) and the
/// readback. Seeded by hand: the fixture origin (`seed_origin`'s allocation, claim, run row and
/// pending Start activity) and the lease grant. The settlement's outbox projection and the
/// storage discharge are not run here.
#[test]
fn unreleased_refused_start_proves_release_only_after_expiry_cancels() -> Result<()> {
    let now = crate::vm::linux_test_admission::native::tests::NOW_MS + 1_000;
    let expires = crate::vm::linux_test_admission::native::tests::NOW_MS + 600_000;
    let dir = private_temp();
    let store = VmStore::open(dir.path(), now)?;
    let guest = GuestLedger::open_private(&store).unwrap();
    let auth = make_authority(1, WRITER_BINDING_1);
    seed_writer(&store, 1, WRITER_BINDING_1);
    let mut req = sample_reserve(14, &auth);
    seed_origin(&store, &mut req, 14);
    let (vm, boot) = (req.query.boot.vm.vm_id, req.run_epoch);
    let a = seeded_assignment(&store)?;
    let journal = SupervisorJournal(&store);
    let lease = [80; 16];
    journal.grant(StorageTx::open(), &a, candidate(a, lease[0], 1))?;
    let read = || journal.released(StorageTx::open(), lease);
    // (permit state, unreleased runs, Start status:cleanup, VM state, guest attempts)
    let facts = || -> Result<(i64, i64, String, i64, i64)> {
        store.read_only(|db| {
            Ok(db.query_row(
                "SELECT (SELECT state FROM linux_test_start_permit_v1),
                        (SELECT count(*) FROM linux_test_run_v1 WHERE release_owner IS NULL),
                        (SELECT status||':'||coalesce(cleanup_confirmed,'-')
                         FROM activity WHERE id=?1),
                        (SELECT state FROM vm_instances WHERE id=?2),
                        (SELECT count(*) FROM linux_test_guest_attempt_v1)",
                params![boot.request.activity, vm],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )?)
        })
    };

    // The refused Start settles cleanup unconfirmed: no release is recorded.
    store.transact(|db| {
        start_permit::require_unspent(db, a.scope.id, req.prep_operation, boot)?;
        let status = crate::store::vm::settle_with_script(
            db,
            boot.request.activity,
            now,
            Completion::CleanupUnconfirmed,
            None,
            None,
        )?;
        assert_eq!(status, Status::Interrupted);
        Ok(())
    })?;
    assert_eq!(
        facts()?,
        (1, 1, "3:0".into(), 3, 0),
        "recovering, unreleased"
    );
    assert!(read().is_err(), "a pending permit proves nothing");

    // Expiry claims the recovering VM and becomes its disposal owner.
    let expiry = store.transact(|db| {
        let claims = crate::store::vm::expiry_claims(db, expires)?;
        assert_eq!(claims.len(), 1);
        assert_eq!(claims[0].vm, vm);
        Ok(claims[0].activity_id)
    })?;
    let owner = Some(ReleaseOwner {
        activity: expiry,
        route: ReleaseRoute::Expiry,
        boot: Some(boot),
    });
    assert_eq!(facts()?, (1, 1, "3:0".into(), 4, 0));
    for _ in 0..2 {
        assert!(
            read().is_err(),
            "a pending permit proves nothing, even with the Expiry owner"
        );
    }

    // Expiry's release cancels the unused permission through the ledger's local cancellation.
    let proof = cancelled_start(guest.cancel_before_reserve(&req.query.boot, &auth));
    assert_eq!(proof.boot, boot);
    for _ in 0..2 {
        let released = read()?;
        assert!(matches!(
            released.worker,
            WorkerRelease::CancelledBeforeReserve(found) if found == boot
        ));
        assert_eq!(released.owner, owner);
    }
    assert_eq!(
        facts()?,
        (3, 1, "3:0".into(), 4, 0),
        "the run is still unreleased"
    );
    assert!(
        guest.reserve(&req, &auth).is_err(),
        "the delayed reservation loses"
    );
    assert_eq!(read()?.owner, owner);
    assert_eq!(facts()?, (3, 1, "3:0".into(), 4, 0));
    Ok(())
}

fn cancelled_start(
    outcome: std::result::Result<CancelOutcome, crate::vm::linux_test_admission::Refusal>,
) -> CancelledStart {
    match outcome {
        Ok(CancelOutcome::Cancelled(proof)) => proof,
        other => panic!("expected a cancelled permit, got {other:?}"),
    }
}

/// No case is recovered after a reboot: a permit cancelled on the previous host boot, with
/// expiry already holding the run and disposal unfinished, is refused once the lease names a new
/// host boot. This is prior-boot startup recovery's view, where the writer row still names the
/// previous boot; nothing is released, so the clone and its charge stay as evidence. The same
/// host boot keeps today's behavior, including a daemon restart that only advances the writer
/// epoch, and ordinary recovery after the reboot is unchanged (a closed attempt still proves its
/// run).
#[test]
fn reboot_refuses_a_cancelled_permit_and_keeps_ordinary_recovery() -> Result<()> {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Case {
        SameBoot,
        DaemonRestart,
        Reboot,
        RebootClosedAttempt,
    }
    let now = crate::vm::linux_test_admission::native::tests::NOW_MS + 1_000;
    let auth = make_authority(1, WRITER_BINDING_1);
    for (seed, case) in [
        (10, Case::SameBoot),
        (11, Case::DaemonRestart),
        (12, Case::Reboot),
        (13, Case::RebootClosedAttempt),
    ] {
        let dir = private_temp();
        let store = VmStore::open(dir.path(), now)?;
        let guest = GuestLedger::open_private(&store).unwrap();
        seed_writer(&store, 1, WRITER_BINDING_1);
        let mut req = sample_reserve(seed, &auth);
        seed_origin(&store, &mut req, seed);
        let (vm, boot) = (req.query.boot.vm.vm_id, req.run_epoch);
        let mut a = seeded_assignment(&store)?;
        if matches!(case, Case::Reboot | Case::RebootClosedAttempt) {
            // The lease names the new host boot; the writer row still names the old one,
            // because prior-boot recovery reads it before advancing it.
            a.enrollment.boot = [0x13; 16];
        }
        let journal = SupervisorJournal(&store);
        let lease = [60 + seed; 16];
        journal.grant(StorageTx::open(), &a, candidate(a, lease[0], 1))?;
        if case == Case::RebootClosedAttempt {
            let attempt = guest.reserve(&req, &auth).unwrap();
            close_unlaunched(&guest, &auth, attempt, Some(Disposition::Released));
        } else {
            // Cancelled on the seeded host boot; F-1 projected the failed Start.
            cancelled_start(guest.cancel_before_reserve(&req.query.boot, &auth));
            store.transact(|db| {
                linux_test::record_release(db, a.scope.id, boot, boot.request.activity)
            })?;
        }
        if case == Case::DaemonRestart {
            store.transact(|db| {
                db.execute("UPDATE linux_test_writer_v1 SET epoch=epoch+1", [])?;
                Ok(())
            })?;
        }
        let expiry = store.transact(|db| {
            let expiry = activity(db, "arxd", vm, Action::Expire, now)?;
            db.execute(
                "UPDATE vm_instances SET state=4,cleanup_route='lease',cleanup_id=?1 WHERE id=?2",
                params![expiry, vm],
            )?;
            Ok(expiry)
        })?;
        let evidence = || -> Result<(i64, i64, i64, String)> {
            store.read_only(|db| {
                Ok(db.query_row(
                    "SELECT (SELECT state FROM linux_test_start_permit_v1),
                            (SELECT count(*) FROM linux_test_run_v1),
                            (SELECT count(*) FROM vm_disk_claims),
                            (SELECT state FROM linux_test_allocation_v1)",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )?)
            })
        };
        let before = evidence()?;
        let owner = Some(ReleaseOwner {
            activity: expiry,
            route: ReleaseRoute::Expiry,
            boot: Some(boot),
        });
        match case {
            Case::SameBoot | Case::DaemonRestart => {
                let released = journal.released(StorageTx::open(), lease)?;
                assert!(
                    matches!(
                        released.worker,
                        WorkerRelease::CancelledBeforeReserve(found) if found == boot
                    ),
                    "{case:?}"
                );
                assert_eq!(released.owner, owner, "{case:?}");
            }
            Case::Reboot => {
                assert_eq!(before.0, 3, "the permit is cancelled");
                for _ in 0..2 {
                    assert!(
                        journal.released(StorageTx::open(), lease).is_err(),
                        "a permit cancelled before the reboot never releases"
                    );
                }
                assert_eq!(evidence()?, before, "permit, run, charge and clone kept");
                assert!(before.2 > 0 && before.3 == "prepared", "{before:?}");
            }
            Case::RebootClosedAttempt => {
                let released = journal.released(StorageTx::open(), lease)?;
                assert!(matches!(released.worker, WorkerRelease::Reaped(found) if found == boot));
                assert_eq!(released.owner, owner);
            }
        }
    }
    Ok(())
}
