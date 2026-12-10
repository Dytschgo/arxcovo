//! One assignment and one writer at a time. The VM store owns the turnover gate.
#![forbid(unsafe_code)]

use super::{
    descriptors::Held,
    helper,
    recovery::{self, EffectJournal, Recovery, RecoveryJournal},
    turnover::SessionSlot,
};
use crate::{
    store::vm::VmStore,
    vm::{
        linux_storage::{
            clone::{
                enrollment::Enrollment,
                writer::{Allocation, ClaimScope, Denied, WriterEpoch},
            },
            native::{
                effects::owner_authority::{
                    InstalledWriterIssuer, InstalledWriterLease,
                    contract::{Assignment, EnrollmentPin},
                },
                guest::epoch_digest,
                installed::UNCONFIRMED,
            },
        },
        linux_test_admission::native::ledger::GuestLedger,
    },
};
use anyhow::{Result, ensure};
use helper::{
    WriterHealth, WriterLink, WriterManager,
    effect_wire::{Activation, Reply},
    manager::ManagerPort,
};
use rusqlite::{Connection, OptionalExtension, params};
use std::{
    os::fd::{AsFd, OwnedFd},
    sync::{
        Arc, Mutex,
        mpsc::{Receiver, RecvTimeoutError, SyncSender},
    },
    time::{Duration, Instant},
};

pub(super) struct Observation {
    pub(super) mount: [u8; 32],
    pub(super) free: Option<u64>,
    pub(super) endpoint: [u8; 32],
}

#[derive(Clone, Copy)]
pub(super) struct WriterBinding {
    pub(super) identity: [u8; 32],
    pub(super) epoch: WriterEpoch,
    pub(super) journal: [u8; 32],
    pub(super) boot: [u8; 16],
}

#[derive(Clone, Default)]
pub(super) struct PublishedWriter(Arc<Mutex<Option<(WriterBinding, WriterHealth)>>>);

impl PublishedWriter {
    pub(super) fn get(&self) -> Result<WriterBinding> {
        let state = self.0.lock().map_err(|_| UNCONFIRMED)?;
        let (binding, peer) = state.as_ref().ok_or(UNCONFIRMED)?;
        peer.check()?;
        Ok(*binding)
    }

    fn set(&self, binding: Option<(WriterBinding, WriterHealth)>) -> Result<()> {
        *self.0.lock().map_err(|_| UNCONFIRMED)? = binding;
        Ok(())
    }
}

pub(super) struct ProbeCall {
    pub(super) bytes: u64,
    pub(super) objects: u64,
    pub(super) by: Instant,
    pub(super) done: SyncSender<Result<()>>,
}

impl WriterBinding {
    pub(super) fn check(self, db: &Connection) -> Result<()> {
        let valid = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM linux_test_writer_v1 WHERE singleton=1
             AND journal=?1 AND boot_id=?2 AND binding=?3 AND epoch=?4)",
            params![
                self.journal,
                self.boot,
                self.epoch.binding,
                self.epoch.number
            ],
            |row| row.get::<_, bool>(0),
        )?;
        ensure!(valid, UNCONFIRMED);
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Target {
    pub(super) scope: ClaimScope,
    pub(super) allocation: Option<Allocation>,
}

impl Target {
    fn read(db: &Connection, journal: [u8; 32], probe: ClaimScope) -> Result<Self> {
        Ok(held_target(db, journal)?.unwrap_or(Self {
            scope: probe,
            allocation: None,
        }))
    }
}

pub(super) fn serve(
    held: &Held,
    manager: OwnedFd,
    store: &VmStore,
    journal: Option<&dyn RecoveryJournal>,
    (ready, queue, published): (
        &SyncSender<Result<()>>,
        &Receiver<ProbeCall>,
        &PublishedWriter,
    ),
    by: Instant,
) {
    let result = GuestLedger::open_private(store)
        .map_err(|_| UNCONFIRMED.into())
        .and_then(|_| held.enrollment())
        .and_then(|enrollment| {
            let manager = ManagerPort::new(
                manager,
                held.descriptors.roles.profile().enrollment.invocation,
            )?;
            let mut custody = Custody {
                store,
                held,
                enrollment: &enrollment,
                manager: &manager,
                slot: SessionSlot::default(),
                published,
            };
            let outcome = custody.run(journal, ready, queue, by);
            let cleared = published.set(None);
            let drained = custody
                .slot
                .retire(|link| link.drain(&manager, Instant::now() + super::TIMEOUT));
            outcome.and(cleared).and(drained)
        });
    if let Err(error) = result {
        let _ = ready.try_send(Err(error));
    }
}

struct Custody<'a> {
    held: &'a Held,
    store: &'a VmStore,
    enrollment: &'a Enrollment<'a>,
    manager: &'a ManagerPort,
    slot: SessionSlot<WriterLink>,
    published: &'a PublishedWriter,
}

#[derive(Clone, Copy)]
struct Session {
    target: Target,
    binding: WriterBinding,
    activation: Activation,
}

impl Custody<'_> {
    fn run(
        &mut self,
        journal: Option<&dyn RecoveryJournal>,
        ready: &SyncSender<Result<()>>,
        queue: &Receiver<ProbeCall>,
        by: Instant,
    ) -> Result<()> {
        let mut session = self.bootstrap(journal, by)?;
        let journal = journal.ok_or(UNCONFIRMED)?;
        ready.try_send(Ok(())).map_err(|_| UNCONFIRMED)?;
        loop {
            match queue.recv_timeout(Duration::from_millis(100)) {
                Ok(call) => {
                    let result = self.probe(journal, &mut session, &call);
                    let _ = call.done.try_send(result);
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Ok(()),
            }
            self.slot.validate(WriterLink::check)?;
        }
    }

    fn probe_scope(&self) -> ClaimScope {
        let (id, gid, anchor, baseline_objects, baseline_bytes) =
            self.held.pins.designated_probe.scope;
        ClaimScope {
            id,
            gid,
            anchor,
            baseline_objects,
            baseline_bytes,
        }
    }

    fn bootstrap(&mut self, port: Option<&dyn RecoveryJournal>, by: Instant) -> Result<Session> {
        let _admission = self.store.storage_admission()?;
        let probe = self.probe_scope();
        let journal = self.enrollment.journal_binding();
        let (first, prior) = self.store.read_only(|db| {
            let target = Target::read(db, journal, probe)?;
            Ok((
                target,
                Recovery::read(db, journal, self.enrollment.boot, target)?,
            ))
        })?;
        let manager = self.manager;
        let pins = self.held.descriptors.roles.profile().enrollment;
        let drain = |link: WriterLink| link.drain(manager, by);
        if let Some(prior) = prior {
            let port = port.ok_or(UNCONFIRMED)?;
            let active = prior.activate(self.store, port)?;
            let link = self
                .slot
                .select(self.store, first, WriterLink::check, drain, || {
                    start(manager, pins, first, Some(active), by)
                })?;
            let outcome = link
                .await_ready(active, by)
                .and_then(|()| recovery::run(self.store, port, &prior, active, link, by));
            let drained = self.slot.retire(drain);
            outcome.and(drained)?;
        }
        with_startup_target(self.store, journal, probe, |target| {
            self.activate(target, port, false, by)
        })
    }

    fn activate(
        &mut self,
        target: Target,
        port: Option<&dyn RecoveryJournal>,
        turnover: bool,
        by: Instant,
    ) -> Result<Session> {
        ensure!(Instant::now() < by, UNCONFIRMED);
        let journal = self.enrollment.journal_binding();
        let probe = self.probe_scope();
        let pins = self.held.descriptors.roles.profile().enrollment;
        let manager = self.manager;
        let link = self.slot.select(
            self.store,
            target,
            WriterLink::check,
            |link| link.drain(manager, by),
            || start(manager, pins, target, None, by),
        )?;
        let port = port.ok_or(UNCONFIRMED)?;
        let (epoch, activation) = self.store.transact(|db| {
            link.check()?;
            ensure!(Target::read(db, journal, probe)? == target, UNCONFIRMED);
            ensure!(Instant::now() < by, UNCONFIRMED);
            let epoch = WriterEpoch::advance_gated_in(db, self.enrollment, false, |db| {
                if turnover {
                    no_open_attempt(db)?;
                }
                Ok(())
            })?;
            let active = port.open_writer(db, epoch, target.scope, target.allocation)?;
            active.validate()?;
            ensure!(
                active.epoch == epoch.number && active.previous_boot.is_none(),
                UNCONFIRMED
            );
            Ok((epoch, active))
        })?;
        link.activate(manager, activation, by)?;
        let binding = WriterBinding {
            identity: epoch_digest(epoch),
            epoch,
            journal,
            boot: self.enrollment.boot,
        };
        self.published.set(Some((binding, link.health())))?;
        Ok(Session {
            target,
            binding,
            activation,
        })
    }

    fn probe(
        &mut self,
        port: &dyn RecoveryJournal,
        session: &mut Session,
        call: &ProbeCall,
    ) -> Result<()> {
        let _admission = self.store.storage_admission()?;
        let scope = self.probe_scope();
        let allocation = self.store.transact(|db| {
            session.binding.check(db)?;
            no_open_attempt(db)?;
            ensure!(Instant::now() < call.by, UNCONFIRMED);
            port.plan_probe(db, scope, call.bytes, call.objects)
        })?;
        let desired = Target {
            scope,
            allocation: Some(allocation),
        };
        let result = (|| {
            if session.target != desired {
                self.published.set(None)?;
                *session = self.activate(desired, Some(port), true, call.by)?;
            }
            let link = self.slot.current_mut()?;
            port.probe(allocation, &mut |effects| {
                dispatch(self.store, session, link, effects, call.by)
            })
        })();
        if result.is_err() {
            self.published.set(None)?;
            self.slot
                .retire(|link| link.drain(self.manager, Instant::now() + super::TIMEOUT))?;
        }
        result
    }
}

fn start(
    manager: &ManagerPort,
    pins: EnrollmentPin,
    target: Target,
    activation: Option<Activation>,
    by: Instant,
) -> Result<WriterLink> {
    helper::qualify(
        manager.rendezvous(target, activation, by)?,
        target,
        pins.workspace,
        (pins.owner, pins.primary_gid),
        pins.invocation,
        by,
    )
}

fn dispatch(
    store: &VmStore,
    session: &Session,
    link: &mut WriterLink,
    journal: &mut dyn EffectJournal,
    by: Instant,
) -> Result<Reply> {
    let (work, input) = store.transact(|db| {
        session.binding.check(db)?;
        link.check()?;
        ensure!(Instant::now() < by, UNCONFIRMED);
        ensure!(
            held_target(db, session.binding.journal)? == Some(session.target),
            UNCONFIRMED
        );
        let (work, input) = journal.authorize(db, session.activation)?;
        ensure!(
            session.target.allocation == Some(work.allocation),
            UNCONFIRMED
        );
        Ok((work, input))
    })?;
    let reply = link.perform(
        session.activation,
        work,
        input.as_ref().map(AsFd::as_fd),
        by,
    )?;
    let confirmed = store.transact_guarded(
        |db| {
            session.binding.check(db)?;
            ensure!(
                held_target(db, session.binding.journal)? == Some(session.target),
                UNCONFIRMED
            );
            journal.confirm(db, session.activation, &reply)
        },
        |db| {
            session.binding.check(db)?;
            link.check()?;
            ensure!(Instant::now() < by, UNCONFIRMED);
            Ok(())
        },
    );
    if confirmed.is_err() {
        link.fence();
    }
    confirmed?;
    Ok(reply)
}

fn with_startup_target<T>(
    store: &VmStore,
    journal: [u8; 32],
    probe: ClaimScope,
    exchange: impl FnOnce(Target) -> Result<T>,
) -> Result<T> {
    let target = store.read_only(|db| Target::read(db, journal, probe))?;
    // No shared SQLite connection is borrowed while activation or the
    // helper's reply is outstanding.
    exchange(target)
}

fn held_target(db: &Connection, journal: [u8; 32]) -> Result<Option<Target>> {
    // A mismatched journal is a refusal even if it has the only held row.
    let read = db
        .query_row(
            "SELECT a.operation,a.generation,a.activity_id,a.vars_key,a.object_key,
                s.id,s.gid,s.anchor,s.baseline_objects,s.baseline_bytes,s.journal
         FROM linux_test_allocation_v1 a LEFT JOIN linux_test_scope_v1 s ON s.id=a.scope_id
         WHERE a.singleton=1 AND (a.state<>'settled' OR a.held_generation IS NOT NULL)",
            [],
            |row| {
                Ok((
                    Target {
                        allocation: Some(Allocation {
                            operation: row.get(0)?,
                            generation: row.get(1)?,
                            activity: row.get(2)?,
                            vars: row.get(3)?,
                            key: row.get(4)?,
                        }),
                        scope: ClaimScope {
                            id: row.get(5)?,
                            gid: row.get(6)?,
                            anchor: row.get(7)?,
                            baseline_objects: row.get(8)?,
                            baseline_bytes: row.get(9)?,
                        },
                    },
                    row.get::<_, [u8; 32]>(10)?,
                ))
            },
        )
        .optional()?;
    match read {
        Some((target, actual)) if actual == journal => Ok(Some(target)),
        Some(_) => Err(UNCONFIRMED.into()),
        None => Ok(None),
    }
}

pub(in crate::vm::linux_storage) fn no_open_attempt(db: &Connection) -> Result<()> {
    let open = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM linux_test_guest_attempt_v1 WHERE active_slot IS NOT NULL)",
        [],
        |row| row.get::<_, bool>(0),
    )?;
    ensure!(!open, UNCONFIRMED);
    Ok(())
}

/// P0 may sample the allocator but has no store from which to issue a lease.
pub(super) struct UnboundIssuer;

impl InstalledWriterIssuer for UnboundIssuer {
    fn hold(&self, _: &Assignment) -> Result<Box<dyn InstalledWriterLease + '_>, Denied> {
        Err(UNCONFIRMED)
    }
}

#[cfg(test)]
mod tests;
