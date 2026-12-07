//! Unit tests for the private service-side guest operation ledger.
#![forbid(unsafe_code)]

use std::time::Instant;

use rusqlite::params;

use super::super::{
    AdmissionError, BootSubject, Disposition, EndpointBinding, Refusal, tests::make_binding,
};
use super::{
    ClosureProof, ResourceCharge, StorageWriterGrant,
    ledger::{
        AttemptPhase, AttemptRecord, AttemptTransition, FLAG_BIRTH_RECORDED, FLAG_BIRTH_UNCERTAIN,
        FLAG_EXEC_INTENT, FLAG_GO_CONFIRMED, FLAG_PAUSED_OBSERVED, FLAG_RESUME_INTENT,
        FLAG_RUNNING_CONFIRMED, FLAG_STOP_INTENT, GuestLedger, LedgerAuthority, ReapEvidenceKind,
        ReleaseRouteKind, ReplayQuery, ReserveAttempt,
    },
};
use crate::{
    mcp::vm::linux_test_run::{BootIdentity, OwnedTestVm},
    service::application::tests::private_temp,
    store::vm::{
        VmStore,
        linux_test::{BootEpoch, BootRequest},
    },
    vm::{Action, Id, paths::FileIdentity},
};

const NOW_MS: i64 = 1_800_000_000_000;
const INSTALLATION: Id = [0x11; 16];
const PRINCIPAL: &str = "owner-local";
const WRITER_BINDING_1: [u8; 32] = [0xaa; 32];
const WRITER_BINDING_2: [u8; 32] = [0xbb; 32];

fn make_authority(epoch: i64, binding: [u8; 32]) -> LedgerAuthority {
    let b = make_binding(Instant::now());
    LedgerAuthority {
        scope: b.owner_scope,
        storage_writer: StorageWriterGrant { binding, epoch },
    }
}

fn sample_reserve(salt: u8, auth: &LedgerAuthority) -> ReserveAttempt {
    let scope = auth.scope.identity();
    let (vm_id, generation, claim) = ([0x20 + salt; 16], [0x30 + salt; 16], [0x40 + salt; 16]);
    let (boot_id, operation, boot_nonce) =
        ([0x50 + salt; 16], [0x60 + salt; 16], [0x70 + salt; 16]);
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
                worker: [0x80 + salt; 16],
                transport: [0x90 + salt; 16],
            },
        },
        leaf: FileIdentity {
            volume: 9,
            file: [0xa0 + salt; 16],
        },
        charge: ResourceCharge {
            vcpus: 2,
            memory_bytes: 1024 * 1024 * 1024,
            tasks: 32,
            disk_bytes: 64 * 1024 * 1024,
            inodes: 4,
        },
        endpoints: EndpointBinding {
            monitor: [0xb0 + salt; 16],
            guest: [0xc0 + salt; 16],
        },
    }
}

fn seed_writer(store: &VmStore, epoch: i64, binding: [u8; 32]) {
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

fn seed_origin(store: &VmStore, req: &mut ReserveAttempt, salt: u8) {
    let vm = req.query.boot.vm;
    let scope_id = [0x31 + salt; 16];
    let tid = [0x99u8; 16];
    let (disk_key, vars_key) = ([0x55 + salt; 16], [0x65 + salt; 16]);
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
                params![scope_id, [0x11u8; 32], 1002 + i64::from(salt), vm.owner],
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
                params![vm.generation, prep_act, req.prep_operation, req.query.principal, [0x71 + salt; 16], scope_id, tid, [0x98u8; 16], disk_key, vars_key, [0x11u8; 32], [0x22u8; 32], [0x33u8; 32]],
            )?;
            let r_act = crate::store::vm::activity(db, &req.query.principal, vm.vm_id, Action::Start, NOW_MS)?;
            db.execute(
                "INSERT INTO vm_operations (principal,request_key,operation_id,vm,action,activity_id,valid_through_ms,status,binding_kind,subject_id)
                 VALUES (?1,?2,?3,?4,3,?5,?6,0,'vm',?4)",
                params![req.query.principal, [0x72 + salt; 16], req.run_epoch.request.operation, vm.vm_id, r_act, NOW_MS + 60_000],
            )?;
            db.execute(
                "INSERT OR REPLACE INTO linux_test_run_v1 (scope_id,epoch,operation,activity,boot,worker,transport,release_owner)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,NULL)",
                params![scope_id, req.run_epoch.epoch, req.run_epoch.request.operation, r_act, req.run_epoch.request.boot, req.run_epoch.request.worker, req.run_epoch.request.transport],
            )?;
            Ok(r_act)
        })
        .unwrap();
    req.run_epoch.request.activity = run_act;
}

fn closure_for(rec: &AttemptRecord) -> ClosureProof {
    ClosureProof {
        installation: rec.installation,
        operation: rec.operation_id(),
        boot: rec.boot,
        boot_nonce: rec.subject_meta.4,
        leaf_volume: rec.host_actor_leaf.2,
        leaf_file: rec.host_actor_leaf.3,
        child_birth: rec.child_birth,
        leaf_empty: true,
        transports_closed: true,
        foreign_absent: true,
        evidence_digest: [0x5a; 32],
    }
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

    let op = first.query.subject.operation;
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
    advance_and_settle_lifecycle(&ledger, op, &auth, rec);
}

fn advance_and_settle_lifecycle(
    ledger: &GuestLedger<'_>,
    op: Id,
    auth: &LedgerAuthority,
    mut rec: AttemptRecord,
) {
    for step in [
        AttemptTransition::LeafConfigured,
        AttemptTransition::SpawnIntent,
        AttemptTransition::BirthRecorded([0xd1; 16]),
        AttemptTransition::Ready,
        AttemptTransition::ExecIntent,
        AttemptTransition::GoConfirmed,
        AttemptTransition::PausedObserved,
        AttemptTransition::ResumeIntent,
        AttemptTransition::RunningConfirmed,
        AttemptTransition::StopIntent(ReleaseRouteKind::Graceful),
    ] {
        assert_eq!(
            ledger.transition(
                INSTALLATION,
                op,
                rec.revision - 1,
                auth,
                AttemptTransition::Ready
            ),
            Err(Refusal::Ledger)
        );
        rec = ledger
            .transition(INSTALLATION, op, rec.revision, auth, step)
            .unwrap();
    }
    let bad_np = AttemptTransition::MarkClosed(
        ReleaseRouteKind::Graceful,
        ReapEvidenceKind::NeverPlaced,
        closure_for(&rec),
    );
    assert_eq!(
        ledger.transition(INSTALLATION, op, rec.revision, auth, bad_np),
        Err(Refusal::CleanupUnconfirmed)
    );
    let ok_cl = AttemptTransition::MarkClosed(
        ReleaseRouteKind::Graceful,
        ReapEvidenceKind::Reaped,
        closure_for(&rec),
    );
    rec = ledger
        .transition(INSTALLATION, op, rec.revision, auth, ok_cl)
        .unwrap();
    rec = ledger
        .transition(
            INSTALLATION,
            op,
            rec.revision,
            auth,
            AttemptTransition::SettleRuntime(Disposition::Released),
        )
        .unwrap();
    assert_eq!(
        (rec.phase, rec.disposition()),
        (AttemptPhase::SettledReleased, Ok(Disposition::Released))
    );
    for flag in [
        FLAG_BIRTH_RECORDED,
        FLAG_EXEC_INTENT,
        FLAG_GO_CONFIRMED,
        FLAG_PAUSED_OBSERVED,
        FLAG_RESUME_INTENT,
        FLAG_RUNNING_CONFIRMED,
        FLAG_STOP_INTENT,
    ] {
        assert!(rec.has_flag(flag));
    }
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
    let rec = ledger
        .transition(
            INSTALLATION,
            op,
            rec.revision,
            &auth1,
            AttemptTransition::LeafConfigured,
        )
        .unwrap();
    assert_eq!(rec.revision, 2);

    seed_writer(&store, 2, WRITER_BINDING_2);
    assert_eq!(
        ledger.transition(
            INSTALLATION,
            op,
            rec.revision,
            &auth1,
            AttemptTransition::SpawnIntent
        ),
        Err(Refusal::Binding)
    );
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

fn seed_sticky_attempt(
    dir: &std::path::Path,
    auth: &LedgerAuthority,
    req: &mut ReserveAttempt,
) -> i64 {
    let op = req.query.subject.operation;
    let store = VmStore::open(dir, NOW_MS).unwrap();
    let ledger = GuestLedger::open_private(&store).unwrap();
    seed_writer(&store, 1, WRITER_BINDING_1);
    seed_origin(&store, req, 4);
    let mut rec = ledger.reserve(req, auth).unwrap();
    for step in [
        AttemptTransition::LeafConfigured,
        AttemptTransition::SpawnIntent,
        AttemptTransition::BirthUncertain(Some([0xd3; 16])),
        AttemptTransition::RecordForeignMember(b"foreign-pid=9999".to_vec()),
        AttemptTransition::RecordForeignMember(b"foreign-pid=8888".to_vec()),
    ] {
        rec = ledger
            .transition(INSTALLATION, op, rec.revision, auth, step)
            .unwrap();
    }
    assert!(rec.sticky_charge && rec.has_flag(FLAG_BIRTH_UNCERTAIN));
    assert_eq!(
        rec.foreign_member_evidence.as_deref(),
        Some(b"foreign-pid=9999".as_slice())
    );
    rec.revision
}

#[test]
fn sticky_charge_persists_across_store_reopen_and_requires_corroborated_reconcile() {
    let dir = private_temp();
    let auth1 = make_authority(1, WRITER_BINDING_1);
    let mut req = sample_reserve(4, &auth1);
    let op = req.query.subject.operation;
    let saved_rev = seed_sticky_attempt(dir.path(), &auth1, &mut req);

    let store = VmStore::open(dir.path(), NOW_MS + 5_000).unwrap();
    let ledger = GuestLedger::open_private(&store).unwrap();
    let reopened = ledger.read_attempt(&req.query, &auth1).unwrap().unwrap();
    assert_eq!(
        (reopened.revision, reopened.sticky_charge),
        (saved_rev, true)
    );
    let mut contender = sample_reserve(5, &auth1);
    seed_origin(&store, &mut contender, 5);
    assert_eq!(
        ledger.reserve(&contender, &auth1),
        Err(AdmissionError::Refused(Refusal::Ledger))
    );

    seed_writer(&store, 2, WRITER_BINDING_2);
    let proof = closure_for(&reopened);
    let close_ok =
        AttemptTransition::MarkClosed(ReleaseRouteKind::Recover, ReapEvidenceKind::Reaped, proof);
    assert_eq!(
        ledger.reconcile(
            INSTALLATION,
            op,
            reopened.revision,
            &auth1,
            close_ok.clone()
        ),
        Err(Refusal::Binding)
    );
    let auth2 = make_authority(2, WRITER_BINDING_2);
    let mut bad_p = proof;
    bad_p.child_birth = Some([0xee; 16]);
    let close_bad =
        AttemptTransition::MarkClosed(ReleaseRouteKind::Recover, ReapEvidenceKind::Reaped, bad_p);
    assert_eq!(
        ledger.reconcile(INSTALLATION, op, reopened.revision, &auth2, close_bad),
        Err(Refusal::CleanupUnconfirmed)
    );
    assert_eq!(
        ledger
            .read_attempt(&req.query, &auth2)
            .unwrap()
            .unwrap()
            .revision,
        saved_rev
    );
    let rec = ledger
        .reconcile(INSTALLATION, op, reopened.revision, &auth2, close_ok)
        .unwrap();
    assert_eq!(
        ledger.reconcile(
            INSTALLATION,
            op,
            rec.revision,
            &auth2,
            AttemptTransition::SettleRuntime(Disposition::Released)
        ),
        Err(Refusal::CleanupUnconfirmed)
    );
    let settled = ledger
        .reconcile(
            INSTALLATION,
            op,
            rec.revision,
            &auth2,
            AttemptTransition::SettleRuntime(Disposition::Dirty),
        )
        .unwrap();
    assert_eq!(
        (settled.phase, settled.disposition()),
        (AttemptPhase::SettledDirty, Ok(Disposition::Dirty))
    );
    assert_eq!(
        settled.foreign_member_evidence.as_deref(),
        Some(b"foreign-pid=9999".as_slice())
    );
    assert!(
        ledger
            .active_charge(INSTALLATION, &auth2)
            .unwrap()
            .is_none()
    );
}
