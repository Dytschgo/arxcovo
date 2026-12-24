#![forbid(unsafe_code)]

mod unknown_member;

use super::*;
use crate::{
    store::vm::{
        VmStore,
        linux_test::{require_disposal_release, settle_released},
    },
    vm::linux_storage::{
        clone::writer::{REFUSED, load_claim, receipt},
        native::{
            installed::custody::{
                helper::effect_wire::{Activation, Effect, PreparedStep, Reply, Work},
                recovery::{Layout, Recovery, RecoveryEffect, RecoveryJournal},
                run_interrupted_recovery,
            },
            lease::GrantFacts,
        },
        preparation::{ClaimTransactions, PreparationPhase, claim_released},
    },
};
use anyhow::ensure;
use std::sync::{Arc, Mutex};

const FACTS: GrantFacts = GrantFacts {
    unlinked_bytes: 0,
    reserved_bytes: 0,
    live_inodes: 1,
    legacy_mounts: [1, 2],
    peak: ClaimAllocation {
        live_objects: 4,
        charged_bytes: 32 * MIB,
    },
    backing: [6; 16],
};

#[test]
fn p1_resumes_interrupted_clone_cleanup_before_starting_the_next_writer() {
    for phase in [PreparationPhase::InProgress, PreparationPhase::Complete] {
        for removed in [false, true] {
            run_interruption(phase, removed);
        }
    }
}

fn run_interruption(phase: PreparationPhase, removed: bool) {
    let fixture = Fixture::new();
    let paths = ["work", "outer", "golden"].map(|part| fixture.data.path().join(part));
    let case = Case::new(&fixture, &paths);
    let (allocation, epoch, slot, now) = stage(&case, phase);
    let golden_pins = case.enrollment.golden_pins;
    let previous_journal = case.enrollment.journal_binding();
    let Case { controller, .. } = case;
    fixture.enrollment_boot.set(BOOT_B);
    fixture.prior_boot.set(BOOT);
    let current = Enrollment {
        golden_pins,
        ..fixture.enrollment(&paths)
    };
    assert_eq!(current.journal_binding(), previous_journal);
    let store = controller.compose_store();
    let fixture = Arc::new(Mutex::new(fixture));
    let seed = slot.join(PreparationLeaf::Seed.name());
    assert!(seed.is_file());

    for (attempt, expected_epoch) in [
        (Attempt::ReplyLost { removed }, None),
        (Attempt::Settles, Some(epoch + 1)),
    ] {
        let journal = Journal {
            phase,
            now,
            confirmed: Cell::new(0),
        };
        recover(
            store,
            (&current, &paths),
            &journal,
            allocation,
            &fixture,
            attempt,
            expected_epoch,
        );
        let settled = expected_epoch.is_some();
        store.read_only(|db| {
            let (boot, found_epoch) = db.query_row(
                "SELECT boot_id,epoch FROM linux_test_writer_v1",
                [],
                |row| Ok((row.get::<_, Id>(0)?, row.get::<_, i64>(1)?)),
            )?;
            assert_eq!((boot, found_epoch), (if settled { BOOT_B } else { BOOT }, expected_epoch.unwrap_or(epoch)));
            assert_eq!(receipt(db, allocation, current.journal_binding())?, settled);
            let charged: u64 = db.query_row(
                "SELECT COALESCE(SUM(persistent+staging),0) FROM vm_disk_claims WHERE activity_id=?1",
                [allocation.activity],
                |row| row.get(0),
            )?;
            if settled {
                assert_eq!(charged, 0);
            } else {
                assert_eq!(charged, CHARGE.total().unwrap());
                let (progress, owner): (u8, i64) = db.query_row(
                    "SELECT progress,cleanup_owner FROM linux_test_preparation_v1 WHERE scope_id=?1",
                    [SCOPE],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                assert_eq!(progress, 1);
                assert_eq!(owner, disposal_owner(db, allocation.operation, SCOPE)?.unwrap().activity);
            }
            Ok(())
        }).unwrap();
        assert_eq!(seed.exists(), !settled && !removed);
        assert_eq!(slot.exists(), !settled);
    }
    let fixture = fixture.lock().unwrap();
    assert_eq!(fixture.usage().unwrap().live_objects, 1);
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Attempt {
    ReplyLost { removed: bool },
    Refuses,
    Settles,
}

/// One prior-boot start against the native writer over the fixture's real files.
fn recover(
    store: &VmStore,
    (current, paths): (&Enrollment<'_>, &[PathBuf; 3]),
    journal: &Journal,
    allocation: Allocation,
    fixture: &Arc<Mutex<Fixture>>,
    attempt: Attempt,
    expected_epoch: Option<i64>,
) {
    let golden_pins = current.golden_pins;
    let worker_fixture = Arc::clone(fixture);
    let worker_paths = paths.clone();
    run_interrupted_recovery(
        store,
        current,
        journal,
        allocation,
        Arc::new(move |worker, active, by| {
            let fixture = worker_fixture.lock().unwrap();
            let enrollment = Enrollment {
                golden_pins,
                ..fixture.enrollment(&worker_paths)
            };
            let backend = fixture.custody(&enrollment, Some(allocation));
            let writer = NativeWriter::from_fixture(backend.authority.lock()?, backend.pin)?;
            let pin = fixture.held_lease.get().unwrap();
            assert_eq!(
                (active.lease, active.generation),
                (pin.lease, pin.generation)
            );
            let interrupt = match attempt {
                Attempt::ReplyLost { removed } => Some(removed),
                Attempt::Refuses | Attempt::Settles => None,
            };
            let outcome = worker.serve_native_recovery(writer, &pin, FACTS, by, interrupt);
            if attempt == Attempt::Refuses {
                assert!(outcome.is_err(), "the native writer ran every effect");
                return Ok(());
            }
            outcome
        }),
        expected_epoch,
    );
}

fn stage(case: &Case<'_>, phase: PreparationPhase) -> (Allocation, i64, PathBuf, i64) {
    let backend = case.fixture.custody(&case.enrollment, None);
    let writer =
        StorageWriter::acquire(case.store(), &case.enrollment, case.fixture, &&backend).unwrap();
    let clone = case.fresh(&writer, CloneLayout::Prepared);
    let session = clone.begin_preparation(&writer, NOW).unwrap();
    let (media, pair, seed) = prepare(case, &session, clone.golden_disk);
    let now = if matches!(phase, PreparationPhase::Complete) {
        assert_eq!(
            clone
                .finish_preparation(&writer, &session, &media, pair, seed.pin)
                .unwrap(),
            Ok(()),
        );
        let expires = lease_expires(&case.controller, case.vm());
        case.store()
            .transact(|db| {
                assert_eq!(crate::store::vm::expiry_claims(db, expires)?.len(), 1);
                Ok(())
            })
            .unwrap();
        expires
    } else {
        NOW
    };
    (
        clone.allocation(),
        writer.epoch().number,
        seed.path.parent().unwrap().to_owned(),
        now,
    )
}

// P1 already owns the transaction. Re-entering the store here would deadlock.
struct JournalTransaction<'a>(&'a Connection);

impl ClaimTransactions for JournalTransaction<'_> {
    fn transact<T>(&self, run: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        run(self.0)
    }
}

struct Journal {
    phase: PreparationPhase,
    now: i64,
    confirmed: Cell<u8>,
}

impl RecoveryJournal for Journal {
    fn open_writer(
        &self,
        _: &Connection,
        epoch: WriterEpoch,
        _: ClaimScope,
        allocation: Option<Allocation>,
    ) -> Result<Activation> {
        assert!(allocation.is_none());
        Ok(activation(epoch.number, None))
    }

    fn open(&self, _: &Connection, prior: &Recovery) -> Result<Activation> {
        assert!(matches!(
            (prior.layout, self.phase),
            (Layout::Preparing, PreparationPhase::InProgress)
                | (Layout::Prepared, PreparationPhase::Complete)
        ));
        Ok(activation(prior.epoch, Some(prior.boot)))
    }

    fn authorize(
        &self,
        db: &Connection,
        prior: &Recovery,
        active: Activation,
        request: RecoveryEffect,
    ) -> Result<Work> {
        let operation = prior.allocation.operation;
        let scope = prior.scope;
        let CleanupClaim::Released(claim) = claim_released(
            &JournalTransaction(db),
            prior.allocation,
            prior.journal,
            self.now,
            |db, selected| {
                ensure!(active == activation(prior.epoch, Some(prior.boot)), REFUSED);
                prior.check(db)?;
                let held = load_claim(db, prior.allocation, prior.journal)?;
                ensure!(held.scope == scope, REFUSED);
                if let Some((selected_scope, owner)) = selected {
                    // Neither fixture has launched a guest. The native helper also checks
                    // this exact owner's worker-release evidence before each removal.
                    ensure!(
                        selected_scope == scope
                            && owner.boot.is_none()
                            && disposal_owner(db, operation, scope.id)? == Some(owner),
                        REFUSED
                    );
                }
                Ok(held)
            },
        )?
        else {
            return Err(REFUSED.into());
        };
        let owner = claim.owner;
        let (effect, prepared) = match request {
            RecoveryEffect::RemovePrepared(step) => {
                let (watermark, checkpoint) = disposal_step(step);
                let prepared = claim.readback(checkpoint)?;
                ensure!(
                    db.execute(
                        "UPDATE linux_test_preparation_v1 SET progress=?2
                     WHERE scope_id=?1 AND progress IN (?2,?3)",
                        params![scope.id, watermark, self.confirmed.get()],
                    )? == 1,
                    REFUSED
                );
                (Effect::RemovePrepared { step }, Some(prepared))
            }
            RecoveryEffect::SyncPrepared => (Effect::SyncPreparedAbsence, None),
            _ => return Err(REFUSED.into()),
        };
        Ok(Work {
            effect,
            allocation: prior.allocation,
            prepared,
            grant: FACTS,
            owner: Some(owner),
        })
    }

    fn confirm(
        &self,
        db: &Connection,
        prior: &Recovery,
        _: Activation,
        effect: RecoveryEffect,
        reply: &Reply,
    ) -> Result<()> {
        ensure!(*reply == Reply::Complete, REFUSED);
        let operation = prior.allocation.operation;
        let scope = prior.scope.id;
        let owner = disposal_owner(db, operation, scope)?.ok_or(REFUSED)?;
        require_disposal_release(db, operation, scope, owner)?;
        match effect {
            RecoveryEffect::RemovePrepared(step) => {
                self.confirmed.set(disposal_step(step).0);
                Ok(())
            }
            RecoveryEffect::SyncPrepared => settle_released(db, operation, owner, self.now),
            _ => Err(REFUSED.into()),
        }
    }

    fn next_prepared(&self, _: &Connection, _: &Recovery, _: Activation) -> Result<RecoveryEffect> {
        use PreparedStep::{Disk, Seed, Slot, Vars};
        Ok([Seed, Vars, Disk, Slot]
            .get(usize::from(self.confirmed.get()))
            .map_or(RecoveryEffect::SyncPrepared, |step| {
                RecoveryEffect::RemovePrepared(*step)
            }))
    }
}

fn activation(epoch: i64, previous_boot: Option<Id>) -> Activation {
    Activation {
        epoch,
        previous_boot,
        lease: [41; 16],
        generation: 42,
        cleanup: None,
    }
}

fn disposal_step(step: PreparedStep) -> (u8, DisposalProgress) {
    use crate::vm::linux_preparation::PreparationLeaf::{Disk, Seed, Vars};
    match step {
        PreparedStep::Seed => (1, DisposalProgress::Leaf(Seed)),
        PreparedStep::Vars => (2, DisposalProgress::Leaf(Vars)),
        PreparedStep::Disk => (3, DisposalProgress::Leaf(Disk)),
        PreparedStep::Slot => (4, DisposalProgress::Slot),
    }
}
