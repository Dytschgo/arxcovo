//! Unit tests for the private service-side guest operation ledger.
#![forbid(unsafe_code)]

use std::time::Instant;

use super::super::{
    AdmissionError, BootSubject, Disposition, EndpointBinding, Refusal, tests::make_binding,
};
use super::{
    ResourceCharge,
    ledger::{
        AttemptPhase, AttemptTransition, FLAG_BIRTH_UNCERTAIN, FLAG_EXEC_INTENT, FLAG_GO_CONFIRMED,
        FLAG_PAUSED_OBSERVED, FLAG_RESUME_INTENT, FLAG_RUNNING_CONFIRMED, FLAG_STOP_INTENT,
        GuestLedger, ReapEvidenceKind, ReleaseRouteKind, ReplayQuery, ReserveAttempt,
        TransitionScope,
    },
};
use crate::{
    mcp::vm::linux_test_run::{BootIdentity, OwnedTestVm},
    service::application::tests::private_temp,
    store::vm::{
        VmStore,
        linux_test::{BootEpoch, BootRequest},
    },
    vm::{Id, paths::FileIdentity},
};

const NOW_MS: i64 = 1_800_000_000_000;
const INSTALLATION: Id = [0x11; 16];
const PRINCIPAL: &str = "owner@local";

fn sample_reserve(salt: u8) -> ReserveAttempt {
    let binding = make_binding(Instant::now());
    let scope = binding.owner_scope.identity();
    let vm_id = [0x20 + salt; 16];
    let generation = [0x30 + salt; 16];
    let claim = [0x40 + salt; 16];
    let boot_id = [0x50 + salt; 16];
    let operation = [0x60 + salt; 16];
    let boot_nonce = [0x70 + salt; 16];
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
            action: crate::vm::Action::Start,
            phase: [0x13; 16],
            vm: vm_id,
            generation,
            boot_nonce,
        },
    };
    ReserveAttempt {
        query,
        scope,
        prep_operation: [0x15; 16],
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

#[test]
fn ordinary_vm_store_has_zero_guest_ledger_table_until_explicitly_opened() {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW_MS).unwrap();
    let count = |s: &VmStore| -> i64 {
        s.read_only(|db| {
            Ok(db.query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name = 'linux_test_guest_attempt_v1'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap()
    };
    assert_eq!(count(&store), 0);
    let _ledger = GuestLedger::open_private(&store).unwrap();
    assert_eq!(count(&store), 1);
}

#[test]
fn reserve_lifecycle_cas_replay_and_one_active_slot() {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW_MS).unwrap();
    let ledger = GuestLedger::open_private(&store).unwrap();

    let first = sample_reserve(1);
    let scope = TransitionScope::from_scope(&first.scope);
    let op = first.query.subject.operation;
    assert_eq!(ledger.authenticate_replay(&first.query), Ok(None));

    let mut rec = ledger.reserve(&first).unwrap();
    assert_eq!(
        (rec.revision, rec.phase, rec.disposition()),
        (1, AttemptPhase::Reserved, Ok(Disposition::Pending))
    );
    assert_eq!(
        ledger.authenticate_replay(&first.query),
        Ok(Some(Disposition::Pending))
    );
    assert_eq!(
        ledger.reserve(&first),
        Err(AdmissionError::Replay(Disposition::Pending))
    );

    // Foreign principal or mismatched nonce cannot disclose replay.
    let mut foreign = first.query.clone();
    foreign.principal = "other@local".to_owned();
    assert_eq!(ledger.authenticate_replay(&foreign), Err(Refusal::Binding));
    let mut bad_nonce = first.query.clone();
    bad_nonce.subject.boot_nonce = [0xfe; 16];
    assert_eq!(
        ledger.authenticate_replay(&bad_nonce),
        Err(Refusal::Binding)
    );

    // Competing contender for the single host slot refuses while first is active.
    let second = sample_reserve(2);
    assert_eq!(
        ledger.reserve(&second),
        Err(AdmissionError::Refused(Refusal::Ledger))
    );
    assert_eq!(
        ledger
            .active_charge(INSTALLATION)
            .unwrap()
            .unwrap()
            .operation_id(),
        op
    );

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
        AttemptTransition::MarkClosed(
            ReleaseRouteKind::Graceful,
            ReapEvidenceKind::Reaped,
            b"graceful-reap".to_vec(),
        ),
        AttemptTransition::SettleRuntime(Disposition::Released),
    ] {
        assert_eq!(
            ledger.transition(
                INSTALLATION,
                op,
                rec.revision - 1,
                scope,
                AttemptTransition::Ready
            ),
            Err(Refusal::Ledger)
        );
        rec = ledger
            .transition(INSTALLATION, op, rec.revision, scope, step)
            .unwrap();
    }
    assert_eq!(
        (rec.phase, rec.disposition()),
        (AttemptPhase::SettledReleased, Ok(Disposition::Released))
    );
    for flag in [
        FLAG_EXEC_INTENT,
        FLAG_GO_CONFIRMED,
        FLAG_PAUSED_OBSERVED,
        FLAG_RESUME_INTENT,
        FLAG_RUNNING_CONFIRMED,
        FLAG_STOP_INTENT,
    ] {
        assert!(rec.has_flag(flag));
    }

    assert_eq!(
        ledger.authenticate_replay(&first.query),
        Ok(Some(Disposition::Released))
    );
    assert!(ledger.active_charge(INSTALLATION).unwrap().is_none());
    assert_eq!(
        ledger.reserve(&second).unwrap().phase,
        AttemptPhase::Reserved
    );
}

#[test]
fn rejects_contradictory_transitions_and_stale_writer_epochs() {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW_MS).unwrap();
    let ledger = GuestLedger::open_private(&store).unwrap();
    let req = sample_reserve(3);
    let scope = TransitionScope::from_scope(&req.scope);
    let op = req.query.subject.operation;
    let mut rec = ledger.reserve(&req).unwrap();

    assert_eq!(
        ledger.transition(
            INSTALLATION,
            op,
            rec.revision,
            scope,
            AttemptTransition::ExecIntent
        ),
        Err(Refusal::Ledger)
    );
    let stale = TransitionScope {
        writer_epoch: [0xee; 16],
        ..scope
    };
    assert_eq!(
        ledger.transition(
            INSTALLATION,
            op,
            rec.revision,
            stale,
            AttemptTransition::LeafConfigured
        ),
        Err(Refusal::Binding)
    );

    for step in [
        AttemptTransition::LeafConfigured,
        AttemptTransition::SpawnIntent,
        AttemptTransition::BirthRecorded([0xd2; 16]),
        AttemptTransition::Ready,
        AttemptTransition::ExecIntent,
        AttemptTransition::GoConfirmed,
    ] {
        rec = ledger
            .transition(INSTALLATION, op, rec.revision, scope, step)
            .unwrap();
    }
    assert_eq!(
        ledger.transition(
            INSTALLATION,
            op,
            rec.revision,
            scope,
            AttemptTransition::GoConfirmed
        ),
        Err(Refusal::Ledger)
    );
    assert_eq!(
        ledger.transition(
            INSTALLATION,
            op,
            rec.revision,
            scope,
            AttemptTransition::RunningConfirmed
        ),
        Err(Refusal::Ledger)
    );
}

#[test]
fn sticky_foreign_member_and_uncertain_birth_retain_charge_until_reconciled() {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW_MS).unwrap();
    let ledger = GuestLedger::open_private(&store).unwrap();
    let req = sample_reserve(4);
    let scope = TransitionScope::from_scope(&req.scope);
    let op = req.query.subject.operation;
    let mut rec = ledger.reserve(&req).unwrap();
    for step in [
        AttemptTransition::LeafConfigured,
        AttemptTransition::SpawnIntent,
        AttemptTransition::BirthUncertain(Some([0xd3; 16])),
    ] {
        rec = ledger
            .transition(INSTALLATION, op, rec.revision, scope, step)
            .unwrap();
    }
    assert!(rec.sticky_charge && rec.has_flag(FLAG_BIRTH_UNCERTAIN));
    assert_eq!(rec.disposition(), Ok(Disposition::Quarantined));

    rec = ledger
        .transition(
            INSTALLATION,
            op,
            rec.revision,
            scope,
            AttemptTransition::RecordForeignMember(b"foreign-pid=9999".to_vec()),
        )
        .unwrap();
    rec = ledger
        .transition(
            INSTALLATION,
            op,
            rec.revision,
            scope,
            AttemptTransition::RecordForeignMember(b"foreign-pid=8888".to_vec()),
        )
        .unwrap();
    assert_eq!(
        rec.foreign_member_evidence.as_deref(),
        Some(b"foreign-pid=9999".as_slice())
    );

    assert_eq!(
        ledger.reserve(&sample_reserve(5)),
        Err(AdmissionError::Refused(Refusal::Ledger))
    );
    reconcile_sticky_attempt(&ledger, op, rec.revision, scope);
}

fn reconcile_sticky_attempt(ledger: &GuestLedger<'_>, op: Id, rev: i64, scope: TransitionScope) {
    let new_auth = TransitionScope {
        writer_epoch: [0xf2; 16],
        issuer_epoch: [0xf3; 16],
        ..scope
    };
    assert_eq!(
        ledger.reconcile(
            INSTALLATION,
            op,
            rev,
            new_auth,
            AttemptTransition::MarkClosed(
                ReleaseRouteKind::Graceful,
                ReapEvidenceKind::Reaped,
                b"bad".to_vec(),
            ),
        ),
        Err(Refusal::CleanupUnconfirmed)
    );
    let mut rec = ledger
        .reconcile(
            INSTALLATION,
            op,
            rev,
            new_auth,
            AttemptTransition::MarkClosed(
                ReleaseRouteKind::Recover,
                ReapEvidenceKind::Reaped,
                b"reconciled-empty".to_vec(),
            ),
        )
        .unwrap();
    assert_eq!(rec.phase, AttemptPhase::Closed);
    assert!(!rec.sticky_charge);
    assert_eq!(
        ledger.reconcile(
            INSTALLATION,
            op,
            rec.revision,
            new_auth,
            AttemptTransition::SettleRuntime(Disposition::Released),
        ),
        Err(Refusal::CleanupUnconfirmed)
    );
    rec = ledger
        .reconcile(
            INSTALLATION,
            op,
            rec.revision,
            new_auth,
            AttemptTransition::SettleRuntime(Disposition::Dirty),
        )
        .unwrap();
    assert_eq!(
        (rec.phase, rec.disposition()),
        (AttemptPhase::SettledDirty, Ok(Disposition::Dirty))
    );
    assert_eq!(
        rec.foreign_member_evidence.as_deref(),
        Some(b"foreign-pid=9999".as_slice())
    );
    assert!(ledger.active_charge(INSTALLATION).unwrap().is_none());
}
