//! Unit tests for the private service-side guest operation ledger.
#![forbid(unsafe_code)]

use std::time::Instant;

use rusqlite::params;

use super::super::{
    AdmissionError, BootSubject, Disposition, EndpointBinding, Refusal, Result,
    owner_custody::{AttemptKey, ChildClosureReceipt, fixtures::attest_scope},
    tests::make_binding,
};
use super::{
    ClosureEvidence, ResourceCharge, StorageWriterGrant,
    birth::tests::salted,
    closure::tests::mc,
    ledger::{
        AttemptPhase, AttemptRecord, AttemptTransition as T, FLAG_BIRTH_UNCERTAIN, GuestLedger,
        LedgerAuthority, ReleaseRouteKind as Route, ReplayQuery, ReserveAttempt,
    },
};
use crate::{
    mcp::vm::linux_test_run::{BootIdentity, OwnedTestVm},
    service::application::tests::private_temp,
    store::vm::{
        VmStore,
        linux_test::{BootEpoch, BootRequest},
    },
    vm::{Action, Id, linux_cgroup_spawn::WaitOutcome, paths::FileIdentity},
};

pub(in crate::vm) const NOW_MS: i64 = 1_800_000_000_000;
pub(in crate::vm) const INSTALLATION: Id = [0x11; 16];
const PRINCIPAL: &str = "owner-local";
pub(in crate::vm) const WRITER_BINDING_1: [u8; 32] = [0xaa; 32];
pub(super) const WRITER_BINDING_2: [u8; 32] = [0xbb; 32];

pub(in crate::vm) fn make_authority(epoch: i64, binding: [u8; 32]) -> LedgerAuthority {
    let b = make_binding(Instant::now());
    LedgerAuthority {
        scope: b.owner_scope,
        storage_writer: StorageWriterGrant { binding, epoch },
    }
}

pub(in crate::vm) fn sample_reserve(salt: u8, auth: &LedgerAuthority) -> ReserveAttempt {
    let scope = auth.scope.identity();
    let id = |base| salted(base, salt);
    let (vm_id, generation, claim) = (id(0x20), id(0x30), id(0x40));
    let (boot_id, operation, boot_nonce) = (id(0x50), id(0x60), id(0x70));
    let query = ReplayQuery {
        installation: INSTALLATION,
        principal: PRINCIPAL.to_owned(),
        owner: scope.owner,
        boot: BootIdentity {
            vm: OwnedTestVm {
                owner: [0x14; 16],
                vm_id,
                generation,
                claim,
            },
            boot_id,
        },
        subject: BootSubject {
            store: [0x12; 16],
            operation,
            action: Action::Start,
            phase: [0x13; 16],
            vm: vm_id,
            generation,
            boot_nonce,
        },
    };
    ReserveAttempt {
        query,
        prep_operation: claim,
        run_epoch: BootEpoch {
            epoch: 1,
            request: BootRequest {
                operation,
                activity: 42 + i64::from(salt),
                boot: boot_id,
                worker: id(0x80),
                transport: id(0x90),
            },
        },
        leaf: FileIdentity {
            volume: 9,
            file: id(0xa0),
        },
        charge: ResourceCharge {
            vcpus: 2,
            memory_bytes: 1024 * 1024 * 1024,
            tasks: 32,
            disk_bytes: 64 * 1024 * 1024,
            inodes: 4,
        },
        endpoints: EndpointBinding {
            monitor: id(0xb0),
            guest: id(0xc0),
        },
    }
}

pub(in crate::vm) fn seed_writer(store: &VmStore, epoch: i64, binding: [u8; 32]) {
    store
        .transact(|db| {
            let q = "INSERT INTO linux_test_writer_v1 (singleton,journal,boot_id,binding,epoch)
                     VALUES (1,?1,?2,?3,?4)
                     ON CONFLICT(singleton) DO UPDATE SET binding=excluded.binding,epoch=excluded.epoch";
            db.execute(q, params![[0x11u8; 32], [0x12u8; 16], binding, epoch])?;
            Ok(())
        })
        .unwrap();
}

pub(in crate::vm) fn seed_origin(store: &VmStore, req: &mut ReserveAttempt, salt: u8) {
    let vm = req.query.boot.vm;
    // One scope per (journal, enrolled anchor): UNIQUE (journal,anchor) and ORIGIN_SQL's
    // `s.anchor = vm.owner` admit no second scope; the singleton allocation is replaced.
    let (scope_id, tid) = ([0x31u8; 16], [0x99u8; 16]);
    let (disk_key, vars_key) = (salted(0x55, salt), salted(0x65, salt));
    let run_act = store
        .transact(|db| {
            db.execute(
                "INSERT OR IGNORE INTO vm_templates (id,guest,recipe_digest,disk_digest,vars_digest,bytes)
                 VALUES (?1,1,?2,?3,?4,4096)",
                params![tid, [0x01u8; 32], [0x02u8; 32], [0x03u8; 32]],
            )?;
            db.execute(
                "INSERT OR IGNORE INTO linux_test_scope_v1 (id,journal,gid,anchor,baseline_objects,baseline_bytes)
                 VALUES (?1,?2,?3,?4,1,4096)",
                params![scope_id, [0x11u8; 32], 1002, vm.owner],
            )?;
            db.execute(
                "INSERT INTO vm_instances (id,template,principal,expires_ms,state) VALUES (?1,?2,?3,?4,1)",
                params![vm.vm_id, tid, req.query.principal, NOW_MS + 600_000],
            )?;
            db.execute(
                "INSERT INTO vm_generations (id,vm_id,generation,active) VALUES (?1,?2,1,1)",
                params![vm.generation, vm.vm_id],
            )?;
            let prep_act = crate::store::vm::activity(db, &req.query.principal, vm.vm_id, Action::Clone, NOW_MS)?;
            crate::store::vm::finish(db, prep_act, crate::vm::Status::Succeeded, NOW_MS, Some(true))?;
            db.execute(
                "INSERT INTO vm_disk_claims (activity_id,vm,snapshot,persistent,staging) VALUES (?1,?2,NULL,4096,1024)",
                params![prep_act, vm.vm_id],
            )?;
            db.execute(
                "INSERT OR REPLACE INTO linux_test_allocation_v1
                 (singleton,operation,vm,activity_id,generation,object_key,vars_key,scope_id,principal,recovering,dispose_intent,writer_epoch,state,held_generation)
                 VALUES (1,?1,?2,?3,?4,?5,?6,?7,?8,0,0,1,'prepared',?4)",
                params![req.prep_operation, vm.vm_id, prep_act, vm.generation, disk_key, vars_key, scope_id, req.query.principal],
            )?;
            db.execute(
                "INSERT INTO linux_test_clone_origin
                 (generation,activity_id,operation,principal,request_key,scope_id,template,golden,disk_key,vars_key,persistent,staging,images,disk_size,vars_size,disk_pin,vars_pin,seed_size,seed_pin)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,4096,1024,2048,1024,512,?11,?12,64,?13)",
                params![vm.generation, prep_act, req.prep_operation, req.query.principal, salted(0x71, salt), scope_id, tid, [0x98u8; 16], disk_key, vars_key, [0x11u8; 32], [0x22u8; 32], [0x33u8; 32]],
            )?;
            let r_act = crate::store::vm::activity(db, &req.query.principal, vm.vm_id, Action::Start, NOW_MS)?;
            db.execute(
                "INSERT INTO vm_operations (principal,request_key,operation_id,vm,action,activity_id,valid_through_ms,status,binding_kind,subject_id)
                 VALUES (?1,?2,?3,?4,3,?5,?6,0,'vm',?4)",
                params![req.query.principal, salted(0x72, salt), req.run_epoch.request.operation, vm.vm_id, r_act, NOW_MS + 60_000],
            )?;
            db.execute(
                "INSERT OR REPLACE INTO linux_test_run_v1 (scope_id,epoch,operation,activity,boot,worker,transport,release_owner)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,NULL)",
                params![scope_id, req.run_epoch.epoch, req.run_epoch.request.operation, r_act, req.run_epoch.request.boot, req.run_epoch.request.worker, req.run_epoch.request.transport],
            )?;
            // The singleton fixture replaces the previous origin: retire its permission, then
            // issue this boot's exactly as boot registration does.
            db.execute("DELETE FROM linux_test_start_permit_v1 WHERE scope_id=?1", [scope_id])?;
            let mut registered = req.run_epoch;
            registered.request.activity = r_act;
            crate::store::vm::linux_test::start_permit::issue(db, req.prep_operation, scope_id, registered)?;
            Ok(r_act)
        })
        .unwrap();
    req.run_epoch.request.activity = run_act;
}

type Origin = (Id, Id, u64, Id);
const DENY: Result<AttemptRecord> = Err(Refusal::CleanupUnconfirmed);

fn reaped(s: BootSubject, child: Id, origin: Origin, out: WaitOutcome) -> Result<ClosureEvidence> {
    let parts = (AttemptKey::from_subject(s), child, origin, out);
    ClosureEvidence::reaped(ChildClosureReceipt::fixture(parts))
}

fn recover(ev: ClosureEvidence, r: &AttemptRecord, a: &LedgerAuthority) -> T {
    mc(Route::Recover, ev, r, a)
}

pub(super) fn other_boot(auth: &LedgerAuthority) -> LedgerAuthority {
    let mut id = auth.scope.identity();
    id.boot = [0x77; 16];
    let scope = attest_scope(&id, &id).unwrap();
    LedgerAuthority { scope, ..*auth }
}

fn tr(l: &GuestLedger<'_>, a: &LedgerAuthority, r: &AttemptRecord, t: T) -> Result<AttemptRecord> {
    l.transition(INSTALLATION, r.operation_id(), r.revision, a, t)
}

fn rc(l: &GuestLedger<'_>, a: &LedgerAuthority, r: &AttemptRecord, t: T) -> Result<AttemptRecord> {
    l.reconcile(INSTALLATION, r.operation_id(), r.revision, a, t)
}

pub(super) fn drive(
    l: &GuestLedger<'_>,
    a: &LedgerAuthority,
    mut r: AttemptRecord,
    s: Vec<T>,
) -> AttemptRecord {
    for t in s {
        r = tr(l, a, &r, t).unwrap();
    }
    r
}

pub(in crate::vm) fn close_unlaunched(
    ledger: &GuestLedger<'_>,
    auth: &LedgerAuthority,
    attempt: AttemptRecord,
    terminal: Option<Disposition>,
) {
    let route = Route::Graceful;
    let stopping = tr(ledger, auth, &attempt, T::StopIntent(route)).unwrap();
    let closed = tr(
        ledger,
        auth,
        &stopping,
        mc(route, ClosureEvidence::NEVER_PLACED, &stopping, auth),
    )
    .unwrap();
    if let Some(terminal) = terminal {
        tr(ledger, auth, &closed, T::SettleRuntime(terminal)).unwrap();
    }
}

pub(in crate::vm) fn to_running(birth: Id) -> Vec<T> {
    vec![
        T::LeafConfigured,
        T::SpawnIntent,
        T::BirthRecorded(birth),
        T::Ready,
        T::ExecIntent,
        T::GoConfirmed,
        T::PausedObserved,
        T::ResumeIntent,
        T::RunningConfirmed,
    ]
}

#[test]
fn ordinary_vm_store_has_zero_guest_ledger_table_until_explicitly_opened() {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW_MS).unwrap();
    let count = |s: &VmStore| -> i64 {
        s.read_only(|db| {
            let q = "SELECT count(*) FROM sqlite_schema WHERE name = 'linux_test_guest_attempt_v1'";
            Ok(db.query_row(q, [], |r| r.get(0))?)
        })
        .unwrap()
    };
    assert_eq!(count(&store), 0);
    let _ledger = GuestLedger::open_private(&store).unwrap();
    assert_eq!(count(&store), 1);
}

#[test]
fn reserve_requires_foreign_origin_redacts_active_charge_and_tracks_lifecycle() {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW_MS).unwrap();
    let ledger = GuestLedger::open_private(&store).unwrap();
    let auth = make_authority(1, WRITER_BINDING_1);
    let mut first = sample_reserve(1, &auth);

    assert_eq!(
        ledger.reserve(&first, &auth),
        Err(AdmissionError::Refused(Refusal::Binding))
    );
    seed_writer(&store, 1, WRITER_BINDING_1);
    assert_eq!(
        ledger.reserve(&first, &auth),
        Err(AdmissionError::Refused(Refusal::Binding))
    );
    seed_origin(&store, &mut first, 1);

    assert_eq!(ledger.authenticate_replay(&first.query, &auth), Ok(None));
    let rec = ledger.reserve(&first, &auth).unwrap();
    assert_eq!(
        (rec.revision, rec.phase, rec.disposition()),
        (1, AttemptPhase::Reserved, Ok(Disposition::Pending))
    );
    assert_eq!(
        ledger.authenticate_replay(&first.query, &auth),
        Ok(Some(Disposition::Pending))
    );
    assert_eq!(
        ledger.reserve(&first, &auth),
        Err(AdmissionError::Replay(Disposition::Pending))
    );

    let mut foreign = first.query.clone();
    foreign.principal = "other-local".to_owned();
    assert_eq!(
        ledger.authenticate_replay(&foreign, &auth),
        Err(Refusal::Binding)
    );
    let stale_auth = make_authority(99, WRITER_BINDING_1);
    assert_eq!(
        ledger.authenticate_replay(&first.query, &stale_auth),
        Err(Refusal::Binding)
    );
    assert_eq!(
        ledger.active_charge(INSTALLATION, &stale_auth),
        Err(Refusal::Binding)
    );
    let summary = ledger.active_charge(INSTALLATION, &auth).unwrap().unwrap();
    assert_eq!(
        (summary.charge, summary.phase, summary.sticky_charge),
        (first.charge, AttemptPhase::Reserved, false)
    );
    advance_and_settle_lifecycle(&ledger, first.query.subject, &auth, rec);
}

fn advance_and_settle_lifecycle(
    ledger: &GuestLedger<'_>,
    subject: BootSubject,
    auth: &LedgerAuthority,
    mut rec: AttemptRecord,
) {
    let op = subject.operation;
    let mut steps = to_running([0xd1; 16]);
    steps.push(T::StopIntent(Route::Graceful));
    // Revision 0 is refused as malformed before any stored revision is compared.
    let zero = ledger.transition(INSTALLATION, op, 0, auth, T::Ready);
    assert_eq!(zero, Err(Refusal::Binding));
    for step in steps {
        let stale = ledger.transition(INSTALLATION, op, rec.revision + 1, auth, T::Ready);
        assert_eq!(stale, Err(Refusal::Ledger));
        if rec.revision > 1 {
            let old = ledger.transition(INSTALLATION, op, rec.revision - 1, auth, T::Ready);
            assert_eq!(old, Err(Refusal::Ledger));
        }
        rec = tr(ledger, auth, &rec, step).unwrap();
    }
    let np = mc(Route::Graceful, ClosureEvidence::NEVER_PLACED, &rec, auth);
    assert_eq!(tr(ledger, auth, &rec, np), DENY);
    let ev = reaped(
        subject,
        [0xd1; 16],
        rec.host_actor_leaf,
        WaitOutcome::Exited(0),
    )
    .unwrap();
    rec = tr(ledger, auth, &rec, mc(Route::Graceful, ev, &rec, auth)).unwrap();
    rec = tr(ledger, auth, &rec, T::SettleRuntime(Disposition::Released)).unwrap();
    assert_eq!(
        (rec.phase, rec.disposition()),
        (AttemptPhase::SettledReleased, Ok(Disposition::Released))
    );
    assert_eq!(rec.flags, super::ALL_KNOWN_FLAGS & !FLAG_BIRTH_UNCERTAIN);
    assert!(ledger.active_charge(INSTALLATION, auth).unwrap().is_none());
}

#[test]
fn rejects_writer_turnover_stale_mutations_and_corrupted_record_columns() {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW_MS).unwrap();
    let ledger = GuestLedger::open_private(&store).unwrap();
    let auth1 = make_authority(1, WRITER_BINDING_1);
    seed_writer(&store, 1, WRITER_BINDING_1);
    let mut req = sample_reserve(3, &auth1);
    seed_origin(&store, &mut req, 3);
    let op = req.query.subject.operation;
    let rec = ledger.reserve(&req, &auth1).unwrap();
    let rec = tr(&ledger, &auth1, &rec, T::LeafConfigured).unwrap();
    assert_eq!(rec.revision, 2);

    seed_writer(&store, 2, WRITER_BINDING_2);
    let stale = tr(&ledger, &auth1, &rec, T::SpawnIntent);
    assert_eq!(stale, Err(Refusal::Binding));
    let auth2 = make_authority(2, WRITER_BINDING_2);
    let unchanged = ledger.read_attempt(&req.query, &auth2).unwrap().unwrap();
    assert_eq!(
        (unchanged.revision, unchanged.phase),
        (2, AttemptPhase::LeafConfigured)
    );

    store
        .transact(|db| {
            db.execute(
                "UPDATE linux_test_guest_attempt_v1 SET revision=99 WHERE operation_id=?1",
                [op],
            )?;
            Ok(())
        })
        .unwrap();
    assert_eq!(
        ledger.read_attempt(&req.query, &auth2),
        Err(Refusal::Ledger)
    );
}

fn seed_sticky_attempt(dir: &std::path::Path, auth: &LedgerAuthority, req: &mut ReserveAttempt) {
    let store = VmStore::open(dir, NOW_MS).unwrap();
    let ledger = GuestLedger::open_private(&store).unwrap();
    seed_writer(&store, 1, WRITER_BINDING_1);
    seed_origin(&store, req, 4);
    let rec = ledger.reserve(req, auth).unwrap();
    let mut steps = vec![T::LeafConfigured, T::SpawnIntent];
    steps.push(T::BirthUncertain(Some([0xd3; 16])));
    steps.push(T::RecordForeignMember(b"foreign-pid=9999".to_vec()));
    steps.push(T::RecordForeignMember(b"foreign-pid=8888".to_vec()));
    let rec = drive(&ledger, auth, rec, steps);
    assert!(rec.sticky_charge && rec.has_flag(FLAG_BIRTH_UNCERTAIN));
}

#[test]
fn foreign_uncertain_attempt_stays_charged_on_same_boot_until_different_boot_recovery() {
    let dir = private_temp();
    let auth1 = make_authority(1, WRITER_BINDING_1);
    let mut req = sample_reserve(4, &auth1);
    seed_sticky_attempt(dir.path(), &auth1, &mut req);
    let store = VmStore::open(dir.path(), NOW_MS + 5_000).unwrap();
    let ledger = GuestLedger::open_private(&store).unwrap();
    let rec = ledger.read_attempt(&req.query, &auth1).unwrap().unwrap();
    let foreign = Some(b"foreign-pid=9999".as_slice());
    assert_eq!(
        (rec.sticky_charge, rec.foreign_member_evidence.as_deref()),
        (true, foreign)
    );
    let mut contender = sample_reserve(5, &auth1);
    seed_origin(&store, &mut contender, 5);
    let busy = Err(AdmissionError::Refused(Refusal::Ledger));
    assert_eq!(ledger.reserve(&contender, &auth1), busy);

    seed_writer(&store, 2, WRITER_BINDING_2);
    let auth2 = make_authority(2, WRITER_BINDING_2);
    let lf = rec.host_actor_leaf;
    let exact = reaped(req.query.subject, [0xd3; 16], lf, WaitOutcome::Killed(9)).unwrap();
    assert_eq!(
        rc(&ledger, &auth1, &rec, recover(exact, &rec, &auth1)),
        Err(Refusal::Binding)
    );
    // Same boot: no receipt, non-acquisition or cold claim clears recorded foreign evidence.
    let same_boot = ClosureEvidence::other_boot(&auth2.scope);
    for ev in [exact, ClosureEvidence::NEVER_PLACED, same_boot] {
        assert_eq!(rc(&ledger, &auth2, &rec, recover(ev, &rec, &auth2)), DENY);
    }
    let held = ledger.active_charge(INSTALLATION, &auth2).unwrap().unwrap();
    assert!(held.sticky_charge && held.phase == AttemptPhase::Quarantined);
    let still = ledger.read_attempt(&req.query, &auth2).unwrap().unwrap();
    assert_eq!(still, rec);

    // Different boot: only the attested current boot, through reconciled Recover.
    let cold = other_boot(&auth2);
    let cold_ev = ClosureEvidence::other_boot(&cold.scope);
    let got = rc(&ledger, &cold, &rec, recover(same_boot, &rec, &cold));
    assert_eq!(got, DENY);
    let graceful = mc(Route::Graceful, cold_ev, &rec, &cold);
    assert_eq!(rc(&ledger, &cold, &rec, graceful), DENY);
    let rec = rc(&ledger, &cold, &rec, recover(cold_ev, &rec, &cold)).unwrap();
    let released = T::SettleRuntime(Disposition::Released);
    assert_eq!(rc(&ledger, &cold, &rec, released), DENY);
    let done = rc(&ledger, &cold, &rec, T::SettleRuntime(Disposition::Dirty)).unwrap();
    assert_eq!(
        (done.phase, done.disposition()),
        (AttemptPhase::SettledDirty, Ok(Disposition::Dirty))
    );
    assert_eq!(done.foreign_member_evidence.as_deref(), foreign);
    assert!(ledger.active_charge(INSTALLATION, &cold).unwrap().is_none());
}

#[test]
fn same_boot_writer_turnover_needs_the_exact_original_parent_receipt_for_a_live_attempt() {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW_MS).unwrap();
    let ledger = GuestLedger::open_private(&store).unwrap();
    let auth1 = make_authority(1, WRITER_BINDING_1);
    seed_writer(&store, 1, WRITER_BINDING_1);
    let mut req = sample_reserve(6, &auth1);
    seed_origin(&store, &mut req, 6);
    let (s, child) = (req.query.subject, [0xd6; 16]);
    let rec = ledger.reserve(&req, &auth1).unwrap();
    let rec = drive(&ledger, &auth1, rec, to_running(child));
    // Same writer epoch, different actor: ordinary transitions stay with the original actor.
    let mut id = auth1.scope.identity();
    id.actor.id = [0xee; 16];
    let scope = attest_scope(&id, &id).unwrap();
    let alien = LedgerAuthority { scope, ..auth1 };
    let stop = T::StopIntent(Route::Force);
    assert_eq!(tr(&ledger, &alien, &rec, stop), Err(Refusal::Binding));
    seed_writer(&store, 2, WRITER_BINDING_2);
    let auth2 = make_authority(2, WRITER_BINDING_2);
    let (lf, ok, bad) = (rec.host_actor_leaf, WaitOutcome::Exited(0), [0xee; 16]);
    let mut other = s;
    other.operation = bad;
    let forged = [
        Ok(ClosureEvidence::NEVER_PLACED),
        Ok(ClosureEvidence::other_boot(&auth2.scope)),
        reaped(s, bad, lf, ok),
        reaped(other, child, lf, ok),
        reaped(s, child, (bad, lf.1, lf.2, lf.3), ok),
        reaped(s, child, (lf.0, bad, lf.2, lf.3), ok),
        reaped(s, child, (lf.0, lf.1, lf.2, bad), ok),
    ];
    for ev in forged {
        let got = rc(&ledger, &auth2, &rec, recover(ev.unwrap(), &rec, &auth2));
        assert_eq!(got, DENY);
    }
    let pending = reaped(s, child, lf, WaitOutcome::Pending);
    assert_eq!(pending, Err(Refusal::CleanupUnconfirmed));
    assert_eq!(
        ledger.read_attempt(&req.query, &auth2).unwrap(),
        Some(rec.clone())
    );
    assert!(
        ledger
            .active_charge(INSTALLATION, &auth2)
            .unwrap()
            .is_some()
    );
    let ev = reaped(s, child, lf, WaitOutcome::Killed(9)).unwrap();
    let closed = rc(&ledger, &auth2, &rec, recover(ev, &rec, &auth2)).unwrap();
    assert_eq!(
        (closed.phase, closed.sticky_charge),
        (AttemptPhase::Closed, false)
    );
}

#[test]
fn never_placed_requires_durable_non_acquisition_and_cold_claims_require_reconcile() {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW_MS).unwrap();
    let ledger = GuestLedger::open_private(&store).unwrap();
    let auth = make_authority(1, WRITER_BINDING_1);
    seed_writer(&store, 1, WRITER_BINDING_1);
    let np = ClosureEvidence::NEVER_PLACED;
    for (salt, spawned) in [(7, false), (8, true)] {
        let mut req = sample_reserve(salt, &auth);
        seed_origin(&store, &mut req, salt);
        let rec = ledger.reserve(&req, &auth).unwrap();
        let mut steps = vec![T::LeafConfigured];
        steps.extend(spawned.then_some(T::SpawnIntent));
        steps.push(T::StopIntent(Route::Force));
        let rec = drive(&ledger, &auth, rec, steps);
        let cold = ClosureEvidence::other_boot(&other_boot(&auth).scope);
        let lf = rec.host_actor_leaf;
        let receipt = reaped(req.query.subject, [0xd8; 16], lf, WaitOutcome::Exited(0));
        for ev in [cold, receipt.unwrap()] {
            assert_eq!(
                tr(&ledger, &auth, &rec, mc(Route::Force, ev, &rec, &auth)),
                DENY
            );
        }
        // SpawnIntent is write-ahead: once durable, birth is unknown and stays charged.
        let closed = tr(&ledger, &auth, &rec, mc(Route::Force, np, &rec, &auth));
        if spawned {
            assert_eq!(
                (closed, rc(&ledger, &auth, &rec, recover(np, &rec, &auth))),
                (DENY, DENY)
            );
        } else {
            let dirty = T::SettleRuntime(Disposition::Dirty);
            let done = tr(&ledger, &auth, &closed.unwrap(), dirty).unwrap();
            assert_eq!(done.phase, AttemptPhase::SettledDirty);
        }
    }
    assert!(ledger.active_charge(INSTALLATION, &auth).unwrap().is_some());
}
