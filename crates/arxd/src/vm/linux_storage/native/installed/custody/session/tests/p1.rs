//! Run the custody loop with socket peers and a connection-only fixture journal.
#![forbid(unsafe_code)]

use super::*;
use crate::{
    store::vm::linux_test::{ReleaseOwner, ReleaseRoute},
    vm::{
        Id,
        linux_preparation::{Checkpoint, ObjectIdentity, PreparationLeaf},
        linux_storage::{
            clone::writer::{ClaimAllocation, CloneLayout},
            native::{
                effects::owner_authority::contract::QuotaLimits, lease::GrantFacts,
                qualification::ProbePlan,
            },
            preparation::PreparationPhase,
        },
    },
};
use helper::{
    effect_wire::{Effect, PreparedReadback, PreparedStep, Work},
    fixture,
};
use recovery::{Layout, RecoveryEffect};
use std::{cell::RefCell, sync::mpsc, thread::JoinHandle, time::UNIX_EPOCH};

const PROBE: ClaimScope = ClaimScope {
    id: [1; 16],
    gid: 2999,
    anchor: [2; 16],
    baseline_objects: 1,
    baseline_bytes: 4096,
};
const CLAIM: Allocation = Allocation {
    operation: [9; 16],
    generation: [7; 16],
    activity: 1,
    vars: [6; 16],
    key: [8; 16],
};

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Start(Id, Option<Allocation>, bool),
    Drain,
}

#[derive(Default)]
struct Manager {
    events: RefCell<Vec<Event>>,
    pending: RefCell<Option<fixture::Writer>>,
    worker: RefCell<Option<JoinHandle<Result<()>>>>,
    no_provisioner: bool,
    present: bool,
}

impl Manager {
    fn serve(&self, worker: fixture::Writer, by: Instant) {
        let present = self.present;
        self.worker.replace(Some(std::thread::spawn(move || {
            worker.serve(by, move |work, _, _| {
                Ok(match work.effect {
                    Effect::InspectFlat => Reply::Flat {
                        object: present.then_some([4; 16]),
                        live_objects: u64::from(present),
                        charged_bytes: if present { 4096 } else { 0 },
                        named_bytes: if present { 4096 } else { 0 },
                    },
                    Effect::RemoveFlat { object } => {
                        assert_eq!(object, [4; 16]);
                        Reply::Complete
                    }
                    Effect::SyncFlatAbsence
                    | Effect::RemovePrepared { .. }
                    | Effect::SyncPreparedAbsence => Reply::Complete,
                    _ => return Err(UNCONFIRMED.into()),
                })
            })
        })));
    }
}

impl SessionManager for Manager {
    fn start(&self, target: Target, active: Option<Activation>, by: Instant) -> Result<WriterLink> {
        if self.no_provisioner {
            helper::fixture::require_provisioner()?;
        }
        assert!(self.worker.borrow().is_none());
        self.events.borrow_mut().push(Event::Start(
            target.scope.id,
            target.allocation,
            active.is_some(),
        ));
        let (link, worker) = fixture::pair(target.scope, active.unwrap_or_else(|| lease(1, None)));
        if active.is_some() {
            self.serve(worker, by);
            fixture::qualify(&link, by)?;
        } else {
            self.pending.replace(Some(worker));
        }
        Ok(link)
    }

    fn bind(&self, link: &WriterLink, active: Activation, by: Instant) -> Result<()> {
        self.serve(
            self.pending
                .take()
                .ok_or(UNCONFIRMED)?
                .with_activation(active),
            by,
        );
        fixture::connect(link, active, by)
    }

    fn drain(&self, link: WriterLink, _: Instant) -> Result<()> {
        drop(link);
        if let Some(worker) = self.worker.take() {
            worker.join().unwrap()?;
        }
        self.events.borrow_mut().push(Event::Drain);
        Ok(())
    }
}

fn lease(epoch: i64, previous_boot: Option<Id>) -> Activation {
    Activation {
        epoch,
        lease: [7; 16],
        generation: 1,
        previous_boot,
    }
}

struct Journal;

impl RecoveryJournal for Journal {
    fn open_writer(
        &self,
        db: &Connection,
        epoch: WriterEpoch,
        scope: ClaimScope,
        claim: Option<Allocation>,
    ) -> Result<Activation> {
        if scope == PROBE && claim.is_some() {
            assert_eq!(claim, Some(CLAIM));
            assert_tables_empty(db)?;
        }
        Ok(lease(epoch.number, None))
    }

    fn plan_probe(
        &self,
        db: &Connection,
        scope: ClaimScope,
        bytes: u64,
        _: u64,
    ) -> Result<ProbePlan> {
        assert_tables_empty(db)?;
        let prior_epoch =
            db.query_row("SELECT epoch FROM linux_test_writer_v1", [], |r| r.get(0))?;
        Ok(ProbePlan {
            designated: scope.id,
            claim: CLAIM,
            scope,
            limits: QuotaLimits {
                objects: 5,
                bytes: 65_536,
            },
            owner: 1000,
            prior_epoch,
            claim_bytes: 16_384,
            charge_bytes: bytes,
            over_budget_bytes: 65_536,
        })
    }

    fn probe(
        &self,
        plan: &ProbePlan,
        _: &mut super::super::super::recovery::Dispatch<'_>,
    ) -> Result<()> {
        assert_eq!(plan.claim, CLAIM);
        Ok(())
    }

    fn open(&self, _: &Connection, prior: &Recovery) -> Result<Activation> {
        Ok(lease(prior.epoch, Some(prior.boot)))
    }

    fn authorize(
        &self,
        db: &Connection,
        prior: &Recovery,
        _: Activation,
        effect: RecoveryEffect,
    ) -> Result<Work> {
        let effect = match effect {
            RecoveryEffect::InspectFlat => Effect::InspectFlat,
            RecoveryEffect::SyncFlat => Effect::SyncFlatAbsence,
            RecoveryEffect::RemoveFlat(object) => {
                db.execute(
                    "UPDATE linux_test_allocation_v1 SET recovering=1,dispose_intent=1",
                    [],
                )?;
                Effect::RemoveFlat { object }
            }
            RecoveryEffect::RemovePrepared(step) => Effect::RemovePrepared { step },
            RecoveryEffect::SyncPrepared => Effect::SyncPreparedAbsence,
        };
        let prepared = if let Effect::RemovePrepared { step } = effect {
            let object = |tag| ObjectIdentity {
                volume: 1,
                file: [tag; 16],
                created: UNIX_EPOCH,
            };
            let root = Checkpoint::Root(object(1));
            let slot = Checkpoint::Slot(object(2));
            let mut members = vec![(root, [1; 16]), (slot, [2; 16])];
            let target = if step == PreparedStep::Seed {
                let leaf = Checkpoint::Leaf(PreparationLeaf::Seed, object(3));
                members.push((leaf, [3; 16]));
                leaf
            } else {
                assert_eq!(step, PreparedStep::Slot);
                slot
            };
            Some(PreparedReadback {
                target,
                members,
                phase: if prior.layout == Layout::Prepared {
                    PreparationPhase::Complete
                } else {
                    PreparationPhase::InProgress
                },
            })
        } else {
            None
        };
        Ok(Work {
            effect,
            allocation: prior.allocation,
            prepared,
            grant: GrantFacts {
                unlinked_bytes: 0,
                reserved_bytes: 0,
                live_inodes: 1,
                legacy_mounts: [1, 2],
                peak: ClaimAllocation {
                    live_objects: 4,
                    charged_bytes: 16_384,
                },
                backing: [6; 16],
            },
            owner: Some(ReleaseOwner {
                activity: 1,
                route: ReleaseRoute::Staging,
                boot: None,
            }),
        })
    }

    fn confirm(
        &self,
        db: &Connection,
        prior: &Recovery,
        _: Activation,
        effect: RecoveryEffect,
        _: &Reply,
    ) -> Result<()> {
        match effect {
            RecoveryEffect::RemovePrepared(step) => {
                let progress = match step {
                    PreparedStep::Seed => 1,
                    PreparedStep::Slot => 4,
                    _ => return Err(UNCONFIRMED.into()),
                };
                db.execute(
                    "INSERT INTO linux_test_preparation_v1(scope_id,progress) VALUES(?1,?2)
                    ON CONFLICT(scope_id) DO UPDATE SET progress=excluded.progress",
                    params![prior.scope.id, progress],
                )?;
            }
            RecoveryEffect::SyncPrepared
            | RecoveryEffect::SyncFlat
            | RecoveryEffect::RemoveFlat(_) => {
                db.execute("INSERT INTO linux_test_disposal_v1
                    SELECT operation,vm,activity_id,generation,object_key,vars_key,scope_id,principal
                    FROM linux_test_allocation_v1 WHERE operation=?1", [prior.allocation.operation])?;
                db.execute(
                    "UPDATE linux_test_allocation_v1 SET state='settled',held_generation=NULL
                    WHERE operation=?1",
                    [prior.allocation.operation],
                )?;
            }
            RecoveryEffect::InspectFlat => {}
        }
        Ok(())
    }

    fn next_prepared(
        &self,
        db: &Connection,
        prior: &Recovery,
        _: Activation,
    ) -> Result<RecoveryEffect> {
        let progress: Option<i64> = db
            .query_row(
                "SELECT progress FROM linux_test_preparation_v1 WHERE scope_id=?1",
                [prior.scope.id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(match progress.unwrap_or(0) {
            0 => RecoveryEffect::RemovePrepared(PreparedStep::Seed),
            1 => RecoveryEffect::RemovePrepared(PreparedStep::Slot),
            4 => RecoveryEffect::SyncPrepared,
            _ => return Err(UNCONFIRMED.into()),
        })
    }
}

fn assert_tables_empty(db: &Connection) -> Result<()> {
    let empty: bool = db.query_row(
        "SELECT NOT EXISTS(SELECT 1 FROM linux_test_scope_v1)
        AND NOT EXISTS(SELECT 1 FROM linux_test_allocation_v1)",
        [],
        |r| r.get(0),
    )?;
    assert!(empty);
    Ok(())
}

fn custody<'a>(
    f: &'a Fixture,
    manager: &'a Manager,
    published: &'a PublishedWriter,
) -> Custody<'a> {
    let store = f.store();
    GuestLedger::open_private(store).unwrap();
    Custody {
        probe: PROBE,
        owner: 1000,
        store,
        enrollment: &f.enrollment,
        manager,
        slot: SessionSlot::default(),
        published,
    }
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

mod transitions;
