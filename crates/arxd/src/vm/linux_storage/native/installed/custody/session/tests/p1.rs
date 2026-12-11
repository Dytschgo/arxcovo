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
    native_recovery: Option<NativeRecovery>,
}

type NativeRecovery = Arc<dyn Fn(fixture::Writer, Activation, Instant) -> Result<()> + Send + Sync>;

impl Manager {
    fn serve(&self, worker: fixture::Writer, active: Activation, by: Instant) {
        if let Some(native) = self
            .native_recovery
            .clone()
            .filter(|_| active.previous_boot.is_some())
        {
            self.worker
                .replace(Some(std::thread::spawn(move || native(worker, active, by))));
            return;
        }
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
                    Effect::InspectPreparationRoot => root_member(),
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
        if let Some(active) = active {
            self.serve(worker, active, by);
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
            active,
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

pub(in crate::vm::linux_storage) fn run_interrupted_recovery(
    store: &VmStore,
    enrollment: &Enrollment<'_>,
    journal: &dyn RecoveryJournal,
    allocation: Allocation,
    native: NativeRecovery,
    expected_epoch: Option<i64>,
) {
    GuestLedger::open_private(store).unwrap();
    let manager = Manager {
        native_recovery: Some(native),
        ..Manager::default()
    };
    let published = PublishedWriter::default();
    let mut custody = Custody {
        probe: PROBE,
        owner: 1000,
        store,
        enrollment,
        manager: &manager,
        slot: SessionSlot::default(),
        published: &published,
        installed: None,
    };
    let (ready, started) = mpsc::sync_channel(1);
    let (sender, queue) = mpsc::sync_channel(1);
    drop(sender);
    let result = custody.run(Some(journal), &ready, &queue, deadline());
    if let Some(epoch) = expected_epoch {
        result.unwrap();
        started.try_recv().unwrap().unwrap();
        let binding = published.get().unwrap();
        assert_eq!(binding.epoch.number, epoch);
        assert_eq!(published.bootstrap_identity(), Some(binding.identity));
        custody
            .slot
            .retire(|link| manager.drain(link, deadline()))
            .unwrap();
        assert!(matches!(manager.events.borrow().as_slice(), [
            Event::Start(_, Some(found), true), Event::Drain,
            Event::Start(probe, None, false), Event::Drain,
        ] if *found == allocation && *probe == PROBE.id));
    } else {
        assert!(result.is_err());
        assert!(started.try_recv().is_err());
        assert!(matches!(manager.events.borrow().as_slice(), [
            Event::Start(_, Some(found), true), Event::Drain,
        ] if *found == allocation));
    }
}

fn lease(epoch: i64, previous_boot: Option<Id>) -> Activation {
    Activation {
        epoch,
        lease: [7; 16],
        generation: 1,
        previous_boot,
        cleanup: None,
    }
}

struct Journal {
    planned: Option<Allocation>,
}

const JOURNAL: Journal = Journal { planned: None };

fn root_member() -> Reply {
    Reply::Member {
        checkpoint: Checkpoint::Root(ObjectIdentity {
            volume: 1,
            file: [8; 16],
            created: UNIX_EPOCH,
        }),
        incarnation: [9; 16],
    }
}

struct InspectRoot(Allocation);

impl EffectJournal for InspectRoot {
    fn authorize(&mut self, db: &Connection, _: Activation) -> Result<(Work, Option<OwnedFd>)> {
        let row = db.query_row(
            "SELECT state FROM linux_test_allocation_v1 WHERE operation=?1",
            [self.0.operation],
            |row| row.get::<_, String>(0),
        )?;
        ensure!(row == "preparing", UNCONFIRMED);
        Ok((
            Work {
                effect: Effect::InspectPreparationRoot,
                allocation: self.0,
                grant: grant_facts(),
                owner: None,
                prepared: None,
            },
            None,
        ))
    }

    fn confirm(&mut self, db: &Connection, _: Activation, reply: &Reply) -> Result<()> {
        ensure!(*reply == root_member(), UNCONFIRMED);
        db.execute("UPDATE p1_prepares SET observed=observed+1", [])?;
        Ok(())
    }
}

fn grant_facts() -> GrantFacts {
    GrantFacts {
        unlinked_bytes: 0,
        reserved_bytes: 0,
        live_inodes: 1,
        legacy_mounts: [1, 2],
        peak: ClaimAllocation {
            live_objects: 4,
            charged_bytes: 16_384,
        },
        backing: [6; 16],
    }
}

impl RecoveryJournal for Journal {
    fn open_writer(
        &self,
        db: &Connection,
        epoch: WriterEpoch,
        scope: ClaimScope,
        claim: Option<Allocation>,
    ) -> Result<Activation> {
        if self.planned.is_none() && scope == PROBE && claim.is_some() {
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
        if self.planned.is_none() {
            assert_tables_empty(db)?;
        }
        let prior_epoch =
            db.query_row("SELECT epoch FROM linux_test_writer_v1", [], |r| r.get(0))?;
        Ok(ProbePlan {
            designated: scope.id,
            claim: self.planned.unwrap_or(CLAIM),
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
        assert_eq!(plan.claim, self.planned.unwrap_or(CLAIM));
        Ok(())
    }

    fn prepare(
        &self,
        plan: &crate::vm::InstalledCreatePlan,
        dispatch: &mut super::super::super::recovery::Dispatch<'_>,
    ) -> Result<crate::store::vm::installed_linux::PreparedCloneCustody> {
        let claim = Allocation {
            operation: plan.operation.id,
            generation: plan.slots.disk.generation,
            activity: plan.operation.receipt.activity_id,
            vars: plan.slots.vars.key,
            key: plan.slots.disk.key,
        };
        assert_eq!(dispatch(&mut InspectRoot(claim))?, root_member());
        Err(anyhow::anyhow!(
            "fixture stopped after the verified root checkpoint"
        ))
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
            grant: grant_facts(),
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
        installed: None,
    }
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

mod transitions;

#[test]
fn real_grant_acquisition_holds_admission_and_leaves_store_available_to_both_peer_steps()
-> Result<()> {
    use super::super::super::journal::tests::candidate;
    use crate::vm::linux_storage::native::lease::tests::assignment;

    struct ObservedManager<'a> {
        manager: Manager,
        store: &'a VmStore,
        probe_sql: &'a dyn Fn() -> Result<Option<i64>>,
        assignment: Assignment,
        prepared: std::cell::Cell<Option<Activation>>,
    }

    impl SessionManager for ObservedManager<'_> {
        fn start(
            &self,
            selected: Target,
            recovery: Option<Activation>,
            by: Instant,
        ) -> Result<WriterLink> {
            self.manager.start(selected, recovery, by)
        }

        fn prepare(
            &self,
            _: &WriterLink,
            selected: Target,
            active: Activation,
            _: Instant,
        ) -> Result<Option<GrantCandidate>> {
            assert_eq!((self.probe_sql)()?, None);
            assert_eq!(selected.scope, self.assignment.scope);
            assert_eq!(selected.allocation, None);
            self.prepared.set(Some(active));
            let mut prepared = candidate(self.assignment, 51, active.generation);
            prepared.pin.lease = active.lease;
            Ok(Some(prepared))
        }

        fn bind(&self, link: &WriterLink, active: Activation, by: Instant) -> Result<()> {
            assert_eq!(self.prepared.get(), Some(active));
            assert_eq!((self.probe_sql)()?, Some(active.epoch));
            let records = SupervisorJournal(self.store);
            assert_eq!(
                records
                    .current(StorageTx::open(), active.lease)?
                    .pin
                    .generation,
                active.generation
            );
            self.manager.bind(link, active, by)
        }

        fn drain(&self, link: WriterLink, by: Instant) -> Result<()> {
            self.manager.drain(link, by)
        }
    }

    let f = Fixture::new();
    let store = f.store();
    GuestLedger::open_private(store).unwrap();
    let published = PublishedWriter::default();
    let mut a = assignment();
    a.enrollment.binding = f.enrollment.binding();
    a.enrollment.journal = f.enrollment.journal_binding();
    a.enrollment.boot = f.enrollment.boot;
    a.scope = PROBE;
    std::thread::scope(|threads| {
        let probe_sql = || -> Result<Option<i64>> {
            assert!(store.storage_admission().is_err());
            let (send, receive) = mpsc::sync_channel(1);
            threads.spawn(move || {
                let result = store.read_only(|db| {
                    Ok(db
                        .query_row("SELECT epoch FROM linux_test_writer_v1", [], |r| r.get(0))
                        .optional()?)
                });
                let _ = send.send(result);
            });
            receive.recv_timeout(Duration::from_secs(2))?
        };
        let manager = ObservedManager {
            manager: Manager::default(),
            store,
            probe_sql: &probe_sql,
            assignment: a,
            prepared: std::cell::Cell::new(None),
        };
        let mut service = Custody {
            probe: PROBE,
            owner: a.enrollment.owner,
            store,
            enrollment: &f.enrollment,
            manager: &manager,
            slot: SessionSlot::default(),
            published: &published,
            installed: None,
        };
        let session = service.bootstrap(None, deadline())?;
        let active = ActiveProbe {
            store,
            session: &session,
            health: service.slot.current_mut()?.health(),
        };
        assert_eq!(active.stamp()?.lease, session.activation.lease);
        store.transact(|db| {
            db.execute("UPDATE linux_test_writer_v1 SET epoch=epoch+1", [])?;
            Ok(())
        })?;
        assert!(active.stamp().is_err());
        service.slot.retire(|link| manager.drain(link, deadline()))
    })
}
