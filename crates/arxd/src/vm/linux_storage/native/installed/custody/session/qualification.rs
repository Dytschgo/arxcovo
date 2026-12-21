//! The original live qualification owns admission and ordered flat writer effects.
#![forbid(unsafe_code)]

use super::super::{
    QualificationRequest,
    helper::{
        effect_wire::{self, Activation, Effect, ProbeCheck, Reply, UNASSIGNED, Work},
        manager::{self, FenceProof, Sweep},
    },
    journal::{StorageTx, SupervisorJournal},
    recovery::{self, Recovery, RecoveryJournal},
    store_recovery::StoreRecovery,
};
use super::{
    Custody, Selection, Session, SessionManager, Target, WriterLink, active_grant, held_target,
    no_open_attempt, planned_activation,
};
use crate::{
    service::linux_test_installed::{
        clock::PairedClock,
        release::{QualificationGuard, QualificationRun},
    },
    store::vm::{
        self, VmStore,
        linux_test::{
            self, ReleaseOwner, ReleaseRoute,
            qualification::{
                self as ledger, Phase, QualificationScope, Reservation, Reserve, StartAttempt,
                StartOutcome,
            },
        },
    },
    vm::{
        Id, VmPolicy,
        linux_storage::{
            clone::writer::{
                Allocation, ClaimScope, CloneLayout, load_claim, receipt, record_plan,
            },
            native::{installed::UNCONFIRMED, qualification::ProbePlan},
        },
    },
};
use anyhow::{Result, ensure};
use rusqlite::{Connection, params};
use rustix::fs::{self, MemfdFlags, SealFlags};
use sha2::{Digest, Sha256};
use std::{fs::File, io::Write, os::fd::OwnedFd, time::Instant};

const ABSENT: Reply = Reply::Flat {
    object: None,
    live_objects: 0,
    charged_bytes: 0,
    named_bytes: 0,
};

pub(super) struct LiveProbe<'a> {
    pub(super) record: Reservation,
    run: &'a QualificationRun,
    clock: &'a PairedClock,
    by: Instant,
}

impl LiveProbe<'_> {
    pub(super) fn hold(&self) -> Result<QualificationGuard<'_>> {
        ensure!(Instant::now() < self.by, UNCONFIRMED);
        self.run.hold(self.clock.sample()?.release())
    }

    pub(super) fn start(&self, scope: Id) -> Result<StartAttempt> {
        let pin = self.run.pin()?;
        Ok(StartAttempt {
            preparation: self.record.id,
            boot: pin.boot,
            scope,
            supervisor: pin.invocation,
            challenge: manager::challenge()?,
        })
    }

    pub(super) fn check(&self, db: &Connection, target: Target) -> Result<()> {
        ensure!(
            Instant::now() < self.by
                && self.run.pin()?.id == self.record.id
                && ledger::reservation(db, self.record.id)? == Some(self.record)
                && target == assigned(self.record),
            UNCONFIRMED
        );
        Ok(())
    }
}

fn scope_key(scope: ClaimScope) -> QualificationScope {
    QualificationScope {
        id: scope.id,
        gid: scope.gid,
        anchor: scope.anchor,
        bytes: scope.baseline_bytes,
        objects: scope.baseline_objects,
    }
}

pub(in super::super) fn assigned(record: Reservation) -> Target {
    let QualificationScope {
        id,
        gid,
        anchor,
        bytes,
        objects,
    } = record.scope;
    Target {
        scope: ClaimScope {
            id,
            gid,
            anchor,
            baseline_bytes: bytes,
            baseline_objects: objects,
        },
        allocation: Some(Allocation {
            operation: record.operation,
            generation: record.slots.disk.generation,
            activity: record.activity,
            key: record.slots.disk.key,
            vars: record.slots.vars.key,
        }),
    }
}

pub(super) fn start_tracked(
    store: &VmStore,
    manager: &dyn SessionManager,
    target: Target,
    start: StartAttempt,
    recovery: (Option<Activation>, Option<ledger::WriterPin>),
    live: Option<&LiveProbe<'_>>,
    by: Instant,
) -> Result<(WriterLink, Option<FenceProof>)> {
    let last_started = store.transact_guarded(
        |db| {
            let helper = ledger::last_started(db, start)?;
            ledger::begin_start(db, start)?;
            Ok(helper)
        },
        |_| live.map(LiveProbe::hold).transpose(),
    )?;
    drop(live.map(LiveProbe::hold).transpose()?);
    let launched = manager.start_qualification(
        target,
        recovery.0,
        start,
        Sweep {
            predecessor: recovery.1,
            last_started,
        },
        by,
    )?;
    let outcome = launched
        .as_ref()
        .map_or(StartOutcome::NotSubmitted, |(link, _)| {
            StartOutcome::Started(link.invocation())
        });
    if let Err(error) = store.transact(|db| ledger::resolve_start(db, start, outcome))
        && !store.read_only(|db| {
            Ok(ledger::start_attempt(db, start.preparation)? == Some((start, outcome)))
        })?
    {
        return Err(error);
    }
    launched.ok_or_else(|| UNCONFIRMED.into())
}

impl Custody<'_> {
    /// Reopen only the private disposition. There is no live producer capability
    /// on this path, and no normal writer grant is published until it returns.
    pub(super) fn reconcile_qualification(&mut self, by: Instant) -> Result<()> {
        let Some(record) = self.store.read_only(|db| ledger::outstanding(db))? else {
            return Ok(());
        };
        let (installed, clock) = self.installed.ok_or(UNCONFIRMED)?;
        let journal = self.enrollment.journal_binding();
        let boot = self.enrollment.boot;
        let target = assigned(record);
        let allocation = target.allocation.ok_or(UNCONFIRMED)?;
        ensure!(
            record.journal == journal && target.scope == self.probe,
            UNCONFIRMED
        );
        self.store
            .transact(|db| ledger::retire_old_start(db, record.id, boot))?;
        let now = clock.sample()?.vm().utc_ms;
        let start = StartAttempt {
            preparation: record.id,
            boot,
            scope: record.scope.id,
            supervisor: self.manager.invocation().ok_or(UNCONFIRMED)?,
            challenge: manager::challenge()?,
        };
        let finished = self
            .store
            .read_only(|db| receipt(db, allocation, journal))?;
        let manager = self.manager;
        if record.phase == Phase::Reserved || finished {
            // Only the read-only attested launch and drain run here. There is
            // no bind or storage frame for either metadata-only disposition.
            let unassigned = Target {
                allocation: None,
                ..target
            };
            let (link, _) = start_tracked(
                self.store,
                manager,
                unassigned,
                start,
                (None, None),
                None,
                by,
            )?;
            manager.drain(link, by)?;
            return self.store.transact(|db| {
                if record.phase == Phase::Reserved {
                    ledger::cancel(db, record, now)
                } else {
                    ledger::finish_disposed(db, record)
                }
            });
        }
        let (prior, normal) = self.store.read_only(|db| {
            ensure!(held_target(db, journal)? == Some(target), UNCONFIRMED);
            Ok((
                Recovery::held(db, journal, target)?,
                ledger::writer_pin(db, record)?,
            ))
        })?;
        let journal_store = SupervisorJournal(self.store);
        let mut activation = planned_activation(
            self.store,
            &journal_store,
            journal,
            Some((prior.epoch, prior.boot)),
        )?;
        let same_boot = prior.boot == boot;
        let (mut link, proof) = start_tracked(
            self.store,
            manager,
            target,
            start,
            (
                (!same_boot).then_some(activation),
                same_boot.then_some(normal),
            ),
            None,
            by,
        )?;
        let result = (|| {
            if same_boot {
                ensure!(
                    proof
                        == Some(FenceProof {
                            predecessor: normal,
                            challenge: start.challenge,
                            supervisor: start.supervisor,
                            helper: link.invocation()
                        }),
                    UNCONFIRMED
                );
            }
            let owner = self.store.transact(|db| {
                prior.check(db)?;
                ensure!(ledger::writer_pin(db, record)? == normal, UNCONFIRMED);
                designate(db, record, now, true)
            })?;
            self.store.transact(|db| {
                prior.check(db)?;
                linux_test::pin_flat_disposal(db, allocation.operation, target.scope.id, owner)
            })?;
            if same_boot {
                activation.previous_boot = None;
                activation.cleanup = Some(effect_wire::CleanupAuthority {
                    preparation: record.id,
                    predecessor: normal,
                    journal,
                    allocation,
                    scope: target.scope.id,
                    anchor: target.scope.anchor,
                    challenge: start.challenge,
                    supervisor: start.supervisor,
                    deadline: effect_wire::deadline(effect_wire::wire_step_deadline(by)?)?,
                    owner,
                });
            }
            let candidate = manager
                .prepare(&link, target, activation, by)?
                .ok_or(UNCONFIRMED)?;
            let recovery = StoreRecovery::new(
                self.store,
                installed,
                now,
                Some((activation, candidate)),
                Some(owner),
            )
            .private(record, proof);
            let durable = if activation.cleanup.is_some() {
                self.store.transact(|db| recovery.open(db, &prior))?
            } else {
                prior.activate(self.store, &recovery)?
            };
            ensure!(activation == durable, UNCONFIRMED);
            manager.bind(&link, activation, by)?;
            recovery::run(self.store, &recovery, &prior, activation, &mut link, by)
        })();
        let drained = manager.drain(link, Instant::now() + super::super::TIMEOUT);
        result.and(drained)?;
        self.store
            .transact(|db| ledger::finish_disposed(db, record))
    }

    pub(super) fn qualify_probe(
        &mut self,
        session: &mut Session,
        input: QualificationRequest,
        by: Instant,
    ) -> Result<()> {
        let _admission = self.store.storage_admission()?;
        let (installed, clock) = self.installed.ok_or(UNCONFIRMED)?;
        let (probe_pins, limits) = self.manager.probe_pins().ok_or(UNCONFIRMED)?;
        let scope = self.probe;
        let journal = self.enrollment.journal_binding();
        let bootstrap = Target {
            scope,
            allocation: None,
        };
        let before = session.binding.epoch.number;
        ensure!(
            session.target == bootstrap && scope.gid != installed.gid,
            UNCONFIRMED
        );
        let pin = input.run.pin()?;
        let policy = VmPolicy::default();
        let capacity = policy
            .host(input.host, input.resources)
            .map_err(|_| UNCONFIRMED)?;
        let now = clock.sample()?.vm().utc_ms;
        drop(input.run.hold(clock.sample()?.release())?);
        let bootstrap_grant = self.store.read_only(|db| {
            no_open_attempt(db)?;
            active_grant(&SupervisorJournal(self.store), db, session)
        })?;
        let bootstrap_health = self.slot.current()?.health();
        let read = Work {
            effect: Effect::InspectProbe {
                check: ProbeCheck::Admission {
                    bytes: probe_pins.claim_bytes,
                    objects: 1,
                },
            },
            allocation: UNASSIGNED,
            grant: bootstrap_grant.facts,
            owner: None,
            prepared: None,
        };
        ensure!(
            self.slot
                .current_mut()?
                .perform_guarded(session.activation, read, None, by, || {
                    drop(input.run.hold(clock.sample()?.release())?);
                    Ok(())
                })?
                == Reply::Complete,
            UNCONFIRMED
        );
        let golden = input.golden.pins();
        let mut selected = None;
        let committed = self.store.transact_guarded(
            |db| {
                no_open_attempt(db)?;
                session.binding.check(db)?;
                let (template, slots) =
                    vm::sealed_pair(db, &golden.recipe_id, input.recipe)?.ok_or(UNCONFIRMED)?;
                ensure!(
                    template == installed.template_id
                        && template == golden.template_id
                        && slots.disk.generation == installed.golden_generation
                        && slots.disk.generation == golden.golden_generation
                        && vm::evidence_matches(db, slots.disk, golden.disk, "sealed")?
                        && vm::evidence_matches(db, slots.vars, golden.vars, "sealed")?,
                    UNCONFIRMED
                );
                policy
                    .disk(
                        capacity,
                        vm::disk_bytes(db)?.ok_or(UNCONFIRMED)?,
                        probe_pins.claim_bytes,
                    )
                    .map_err(|_| UNCONFIRMED)?;
                let record = ledger::reserve(
                    db,
                    &Reserve {
                        pin: &pin,
                        journal,
                        scope: scope_key(scope),
                        charge: probe_pins.claim_bytes,
                        template,
                        recipe: input.recipe,
                        principal: &installed.principal,
                        now,
                    },
                )?;
                selected = Some(record);
                Ok(record)
            },
            |_| {
                ensure!(Instant::now() < by, UNCONFIRMED);
                bootstrap_health.check()?;
                input.run.hold(clock.sample()?.release())
            },
        );
        let record = match committed {
            Ok(record) => record,
            Err(error) => {
                let Some(selected) = selected else {
                    return Err(error);
                };
                let found = self.store.read_only(|db| {
                    ensure!(Instant::now() < by, UNCONFIRMED);
                    bootstrap_health.check()?;
                    session.binding.check(db)?;
                    ledger::verify_admitted(db, selected, &pin)?;
                    drop(input.run.hold(clock.sample()?.release())?);
                    Ok(selected)
                });
                found.map_err(|_| error)?
            }
        };
        let target = assigned(record);
        let claim = target.allocation.ok_or(UNCONFIRMED)?;
        let plan = ProbePlan {
            designated: scope.id,
            claim,
            scope,
            limits,
            owner: self.owner,
            prior_epoch: before,
            claim_bytes: probe_pins.claim_bytes,
            charge_bytes: probe_pins.charge_bytes,
            over_budget_bytes: probe_pins.over_budget_bytes,
        };
        plan.check().map_err(|_| UNCONFIRMED)?;
        let mut live = LiveProbe {
            record,
            run: &input.run,
            clock,
            by,
        };
        // ADR 0100 X06 contract 3: each turnover and failed-writer clear is one exclusive span.
        let published = self.published;
        let exclusive = published.turn(by)?;
        published.withdraw(None, by)?;
        *session =
            self.activate_with_probe(target, None, Selection::PlannedProbe, by, None, Some(&live))?;
        drop(exclusive);
        ensure!(session.binding.epoch.number > before, UNCONFIRMED);
        let result = self.run_flat_probe(session, &mut live, &plan, now);
        if result.is_err() {
            let _exclusive = published.turn(Instant::now() + super::super::TIMEOUT)?;
            published.set(None)?;
            self.slot.retire(|link| {
                self.manager
                    .drain(link, Instant::now() + super::super::TIMEOUT)
            })?;
        }
        result
    }

    fn run_flat_probe(
        &mut self,
        session: &mut Session,
        live: &mut LiveProbe<'_>,
        plan: &ProbePlan,
        now: i64,
    ) -> Result<()> {
        let target = session.target;
        let claim = plan.claim;
        let inspect = |this: &mut Self, session: &Session, live: &LiveProbe<'_>, check| {
            this.probe_effect(session, live, Effect::InspectProbe { check }, None, None)
        };
        self.store
            .read_only(|db| require_no_plan(db, live.record))?;
        ensure!(
            inspect(
                self,
                session,
                live,
                ProbeCheck::Baseline {
                    bytes: plan.claim_bytes,
                    oversized: plan.over_budget_bytes,
                }
            )? == ABSENT,
            UNCONFIRMED
        );
        ensure!(
            self.commit_probe_plan(session, live, plan, plan.over_budget_bytes)
                .is_err(),
            UNCONFIRMED
        );
        self.store
            .read_only(|db| require_no_plan(db, live.record))?;
        self.commit_probe_plan(session, live, plan, plan.claim_bytes)?;
        live.record.phase = Phase::Materialized;
        let Reply::Staged { object } =
            self.probe_effect(session, live, Effect::StageFlat, None, None)?
        else {
            return Err(UNCONFIRMED.into());
        };
        ensure!(
            matches!(
                inspect(self, session, live, ProbeCheck::Observation)?,
                Reply::Flat {
                    object: None,
                    live_objects: 1,
                    named_bytes: 0,
                    ..
                }
            ),
            UNCONFIRMED
        );
        self.probe_transaction(session, live, |db| {
            update_flat(db, claim, "pending", "identified", None, Some(object))
        })?;
        self.probe_transaction(session, live, |db| {
            update_flat(
                db,
                claim,
                "identified",
                "linking",
                Some(object),
                Some(object),
            )
        })?;
        ensure!(
            self.probe_effect(session, live, Effect::PublishFlat { object }, None, None)?
                == Reply::Complete,
            UNCONFIRMED
        );
        self.probe_transaction(session, live, |db| {
            update_flat(db, claim, "linking", "active", Some(object), Some(object))
        })?;
        let (input, sha256) = probe_input(plan.charge_bytes)?;
        ensure!(
            self.probe_effect(
                session,
                live,
                Effect::WriteFlat {
                    object,
                    length: plan.charge_bytes,
                    sha256
                },
                None,
                Some(input)
            )? == Reply::Complete,
            UNCONFIRMED
        );
        let before = inspect(self, session, live, ProbeCheck::Observation)?;
        ensure!(
            matches!(before, Reply::Flat { object: Some(id), live_objects: 1, charged_bytes, named_bytes }
            if id == object && charged_bytes == named_bytes && charged_bytes >= plan.charge_bytes && charged_bytes <= plan.claim_bytes),
            UNCONFIRMED
        );
        let epoch = session.binding.epoch;
        let published = self.published;
        let exclusive = published.turn(live.by)?;
        published.withdraw(None, live.by)?;
        self.slot.retire(|link| self.manager.drain(link, live.by))?;
        *session = self.activate_with_probe(
            target,
            None,
            Selection::PlannedProbe,
            live.by,
            None,
            Some(live),
        )?;
        drop(exclusive);
        ensure!(
            session.binding.epoch.binding == epoch.binding
                && session.binding.epoch.number > epoch.number
                && inspect(self, session, live, ProbeCheck::Observation)? == before,
            UNCONFIRMED
        );
        let owner = self.probe_transaction(session, live, |db| {
            let owner = designate(db, live.record, now, false)?;
            linux_test::pin_flat_disposal(db, claim.operation, target.scope.id, owner)?;
            let state = load_claim(db, claim, live.record.journal)?;
            ensure!(
                state.state == "active" && state.identity.map(|id| id.0) == Some(object),
                UNCONFIRMED
            );
            commit_intent(db, live.record, object, owner)?;
            Ok(owner)
        })?;
        ensure!(
            self.probe_effect(
                session,
                live,
                Effect::RemoveFlat { object },
                Some(owner),
                None
            )? == Reply::Complete,
            UNCONFIRMED
        );
        self.probe_transaction(session, live, |db| {
            linux_test::require_disposal_release(db, claim.operation, target.scope.id, owner)?;
            linux_test::settle_released(db, claim.operation, owner, now)
        })?;
        self.store.transact_guarded(
            |db| ledger::finish_disposed(db, live.record),
            |_| live.hold(),
        )
    }

    fn commit_probe_plan(
        &self,
        session: &Session,
        live: &LiveProbe<'_>,
        plan: &ProbePlan,
        bytes: u64,
    ) -> Result<()> {
        plan.limits.check_headroom(plan.scope, bytes, 1)?;
        ensure!(bytes == live.record.charge, UNCONFIRMED);
        self.probe_transaction(session, live, |db| {
            ledger::materialize(db, live.record)?;
            record_plan(
                db,
                live.record.journal,
                session.binding.epoch,
                plan.claim,
                plan.scope,
                bytes,
                CloneLayout::Flat,
            )
        })
    }

    fn probe_transaction<T>(
        &self,
        session: &Session,
        live: &LiveProbe<'_>,
        apply: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<T> {
        let link = self.slot.current()?;
        self.store.transact_guarded(
            |db| {
                checked(self.store, db, session, live, link)?;
                apply(db)
            },
            |_| {
                link.check()?;
                live.hold()
            },
        )
    }

    fn probe_effect(
        &mut self,
        session: &Session,
        live: &LiveProbe<'_>,
        effect: Effect,
        owner: Option<ReleaseOwner>,
        input: Option<OwnedFd>,
    ) -> Result<Reply> {
        let link = self.slot.current_mut()?;
        let work = self.store.read_only(|db| {
            let grant = checked(self.store, db, session, live, link)?;
            authorize_flat(self.store, db, session, live, &effect, owner)?;
            Ok(Work {
                effect,
                allocation: session.target.allocation.ok_or(UNCONFIRMED)?,
                grant,
                owner,
                prepared: None,
            })
        })?;
        let reply = link.perform_guarded(session.activation, work, input, live.by, || {
            drop(live.hold()?);
            Ok(())
        })?;
        self.store.read_only(|db| {
            checked(self.store, db, session, live, link)?;
            Ok(())
        })?;
        drop(live.hold()?);
        Ok(reply)
    }
}

fn require_no_plan(db: &Connection, record: Reservation) -> Result<()> {
    ensure!(
        held_target(db, record.journal)?.is_none()
            && vm::count(
                db,
                "SELECT count(*) FROM linux_test_scope_v1 WHERE id=?1",
                [record.scope.id]
            )? == 0,
        UNCONFIRMED
    );
    Ok(())
}

fn checked(
    store: &VmStore,
    db: &Connection,
    session: &Session,
    live: &LiveProbe<'_>,
    link: &WriterLink,
) -> Result<crate::vm::linux_storage::native::lease::GrantFacts> {
    link.check()?;
    live.check(db, session.target)?;
    let pin = ledger::writer_pin(db, live.record)?;
    ensure!(
        pin.helper == link.invocation()
            && pin.lease == session.activation.lease
            && pin.generation == session.activation.generation,
        UNCONFIRMED
    );
    let held = held_target(db, live.record.journal)?;
    ensure!(
        held == (live.record.phase == Phase::Materialized).then_some(session.target),
        UNCONFIRMED
    );
    Ok(active_grant(&SupervisorJournal(store), db, session)?.facts)
}

fn authorize_flat(
    store: &VmStore,
    db: &Connection,
    session: &Session,
    live: &LiveProbe<'_>,
    effect: &Effect,
    owner: Option<ReleaseOwner>,
) -> Result<()> {
    let claim = session.target.allocation.ok_or(UNCONFIRMED)?;
    if matches!(
        effect,
        Effect::InspectProbe {
            check: ProbeCheck::Baseline { .. }
        }
    ) {
        ensure!(live.record.phase == Phase::Reserved, UNCONFIRMED);
        return Ok(());
    }
    let held = load_claim(db, claim, live.record.journal)?;
    let object = held.identity.map(|id| id.0);
    ensure!(
        match effect {
            Effect::StageFlat => held.state == "pending" && object.is_none(),
            Effect::PublishFlat { object: expected } =>
                held.state == "linking" && object == Some(*expected),
            Effect::WriteFlat {
                object: expected, ..
            } => held.state == "active" && object == Some(*expected) && !held.recovering,
            Effect::InspectProbe {
                check: ProbeCheck::Observation,
            } => true,
            Effect::RemoveFlat { object } => {
                let intent = SupervisorJournal(store)
                    .disposal_intent(StorageTx::within(db), session.activation.lease)?;
                intent.object.0 == *object && Some(intent.owner) == owner
            }
            _ => false,
        },
        UNCONFIRMED
    );
    Ok(())
}

pub(super) fn designate(
    db: &Connection,
    record: Reservation,
    now: i64,
    reopen: bool,
) -> Result<ReleaseOwner> {
    let owner = linux_test::designate_disposal(db, record.operation, record.scope.id, now)?
        .ok_or(UNCONFIRMED)?;
    ensure!(
        owner.route == ReleaseRoute::Staging && owner.boot.is_none(),
        UNCONFIRMED
    );
    ledger::pin_cleanup(db, record, owner.activity, reopen)?;
    Ok(owner)
}

pub(super) fn commit_intent(
    db: &Connection,
    record: Reservation,
    object: Id,
    owner: ReleaseOwner,
) -> Result<()> {
    ensure!(
        db.execute(
            "UPDATE linux_test_allocation_v1 SET dispose_intent=1
          WHERE operation=?1 AND scope_id=?2 AND identity=?3 AND flat_cleanup_owner=?4
            AND recovering=1 AND state IN ('linking','active')",
            params![record.operation, record.scope.id, object, owner.activity]
        )? == 1,
        UNCONFIRMED
    );
    Ok(())
}

fn update_flat(
    db: &Connection,
    claim: Allocation,
    before: &str,
    after: &str,
    old: Option<Id>,
    new: Option<Id>,
) -> Result<()> {
    ensure!(
        db.execute(
            "UPDATE linux_test_allocation_v1 SET state=?3,identity=?5
         WHERE operation=?1 AND state=?2 AND identity IS ?4 AND recovering=0",
            params![claim.operation, before, after, old, new]
        )? == 1,
        UNCONFIRMED
    );
    Ok(())
}

fn probe_input(length: u64) -> Result<(OwnedFd, [u8; 32])> {
    let bytes = vec![0xa5; usize::try_from(length)?];
    let fd = fs::memfd_create(
        c"arx-test-probe",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )?;
    let mut file = File::from(fd);
    file.write_all(&bytes)?;
    fs::fcntl_add_seals(
        &file,
        SealFlags::WRITE | SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL,
    )?;
    let reader = fs::open(
        format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&file)),
        fs::OFlags::RDONLY | fs::OFlags::CLOEXEC,
        fs::Mode::empty(),
    )?;
    Ok((reader, Sha256::digest(bytes).into()))
}
