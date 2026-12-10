//! One assignment and one writer at a time. The VM store owns the turnover gate.
#![forbid(unsafe_code)]

use super::{
    descriptors::Held,
    helper,
    recovery::{self, Recovery, RecoveryJournal},
    turnover::SessionSlot,
};
use crate::{
    service::linux_test_installed::runtime::{CheckpointGuard, CloneGrantEdge},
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
    WriterHealth, WriterLink, WriterManager, effect_wire::Activation, manager::ManagerPort,
};
use rusqlite::{Connection, OptionalExtension, params};
use std::{
    os::fd::OwnedFd,
    sync::{
        Arc, Mutex, OnceLock,
        mpsc::{Receiver, SyncSender},
    },
    time::Instant,
};

mod requests;
#[cfg(test)]
use super::recovery::EffectJournal;
#[cfg(test)]
use helper::effect_wire::Reply;
#[cfg(test)]
use requests::dispatch;
pub(super) use requests::{Call, CloneGrantSource, Request};
#[cfg(test)]
use std::time::Duration;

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
pub(super) struct PublishedWriter(Arc<WriterPublication>);

#[derive(Default)]
struct WriterPublication {
    current: Mutex<Option<(WriterBinding, WriterHealth)>>,
    bootstrap: OnceLock<[u8; 32]>,
}

impl PublishedWriter {
    pub(super) fn get(&self) -> Result<WriterBinding> {
        let state = self.0.current.lock().map_err(|_| UNCONFIRMED)?;
        let (binding, peer) = state.as_ref().ok_or(UNCONFIRMED)?;
        peer.check()?;
        Ok(*binding)
    }

    fn set(&self, binding: Option<(WriterBinding, WriterHealth)>) -> Result<()> {
        *self.0.current.lock().map_err(|_| UNCONFIRMED)? = binding;
        Ok(())
    }

    fn withdraw(&self, grant: Option<&CloneGrantEdge<'_>>, by: Instant) -> Result<()> {
        let mut current = self.0.current.lock().map_err(|_| UNCONFIRMED)?;
        let _authority = hold_authority(grant, by)?;
        *current = None;
        Ok(())
    }

    fn publish_bootstrap(&self, binding: WriterBinding) -> Result<()> {
        self.0
            .bootstrap
            .set(binding.identity)
            .map_err(|_| UNCONFIRMED.into())
    }

    pub(super) fn bootstrap_identity(&self) -> Option<[u8; 32]> {
        self.0.bootstrap.get().copied()
    }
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
    (ready, queue, published): (&SyncSender<Result<()>>, &Receiver<Call>, &PublishedWriter),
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
            let host = ManagerSession {
                port: &manager,
                pins: held.descriptors.roles.profile().enrollment,
            };
            let (id, gid, anchor, baseline_objects, baseline_bytes) =
                held.pins.designated_probe.scope;
            let mut custody = Custody {
                store,
                probe: ClaimScope {
                    id,
                    gid,
                    anchor,
                    baseline_objects,
                    baseline_bytes,
                },
                owner: host.pins.owner,
                enrollment: &enrollment,
                manager: &host,
                slot: SessionSlot::default(),
                published,
            };
            let outcome = custody.run(journal, ready, queue, by);
            let cleared = published.set(None);
            let drained = custody
                .slot
                .retire(|link| host.drain(link, Instant::now() + super::TIMEOUT));
            outcome.and(cleared).and(drained)
        });
    if let Err(error) = result {
        let _ = ready.try_send(Err(error));
    }
}

struct Custody<'a> {
    probe: ClaimScope,
    owner: u32,
    store: &'a VmStore,
    enrollment: &'a Enrollment<'a>,
    manager: &'a dyn SessionManager,
    slot: SessionSlot<WriterLink>,
    published: &'a PublishedWriter,
}

trait SessionManager {
    fn start(&self, target: Target, active: Option<Activation>, by: Instant) -> Result<WriterLink>;
    fn bind(&self, link: &WriterLink, active: Activation, by: Instant) -> Result<()>;
    fn drain(&self, link: WriterLink, by: Instant) -> Result<()>;
}

struct ManagerSession<'a> {
    port: &'a ManagerPort,
    pins: EnrollmentPin,
}

impl SessionManager for ManagerSession<'_> {
    fn start(&self, target: Target, active: Option<Activation>, by: Instant) -> Result<WriterLink> {
        helper::qualify(
            self.port.rendezvous(target, active, by)?,
            target,
            self.pins.workspace,
            (self.pins.owner, self.pins.primary_gid),
            self.pins.invocation,
            by,
        )
    }

    fn bind(&self, link: &WriterLink, active: Activation, by: Instant) -> Result<()> {
        link.activate(self.port, active, by)
    }

    fn drain(&self, link: WriterLink, by: Instant) -> Result<()> {
        link.drain(self.port, by)
    }
}

#[derive(Clone, Copy)]
enum Selection {
    Bootstrap,
    PlannedProbe,
    Held,
}

impl Selection {
    fn check(
        self,
        db: &Connection,
        journal: [u8; 32],
        probe: ClaimScope,
        target: Target,
    ) -> Result<()> {
        let expected = held_target(db, journal)?;
        let matches = match self {
            Self::Bootstrap => {
                expected.unwrap_or(Target {
                    scope: probe,
                    allocation: None,
                }) == target
            }
            Self::PlannedProbe => {
                expected.is_none_or(|held| held == target)
                    && target.scope == probe
                    && target.allocation.is_some()
            }
            Self::Held => expected == Some(target),
        };
        ensure!(matches, UNCONFIRMED);
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Session {
    target: Target,
    binding: WriterBinding,
    activation: Activation,
}

impl Custody<'_> {
    fn bootstrap(&mut self, port: Option<&dyn RecoveryJournal>, by: Instant) -> Result<Session> {
        let _admission = self.store.storage_admission()?;
        let probe = self.probe;
        let journal = self.enrollment.journal_binding();
        let (first, prior) = self.store.read_only(|db| {
            let target = Target::read(db, journal, probe)?;
            Ok((
                target,
                Recovery::read(db, journal, self.enrollment.boot, target)?,
            ))
        })?;
        let manager = self.manager;
        let drain = |link: WriterLink| manager.drain(link, by);
        if let Some(prior) = prior {
            let port = port.ok_or(UNCONFIRMED)?;
            let active = prior.activate(self.store, port)?;
            let link = self
                .slot
                .select(self.store, first, WriterLink::check, drain, || {
                    manager.start(first, Some(active), by)
                })?;
            let outcome = link
                .await_ready(active, by)
                .and_then(|()| recovery::run(self.store, port, &prior, active, link, by));
            let drained = self.slot.retire(drain);
            outcome.and(drained)?;
        }
        with_startup_target(self.store, journal, probe, |target| {
            self.activate(target, port, Selection::Bootstrap, by, None)
        })
    }

    fn activate(
        &mut self,
        target: Target,
        port: Option<&dyn RecoveryJournal>,
        selection: Selection,
        by: Instant,
        grant: Option<&CloneGrantEdge<'_>>,
    ) -> Result<Session> {
        ensure!(Instant::now() < by, UNCONFIRMED);
        let journal = self.enrollment.journal_binding();
        let probe = self.probe;
        let manager = self.manager;
        let link = self.slot.select(
            self.store,
            target,
            WriterLink::check,
            |link| manager.drain(link, by),
            || manager.start(target, None, by),
        )?;
        let port = port.ok_or(UNCONFIRMED)?;
        let (epoch, activation) = self.store.transact_guarded(
            |db| {
                link.check()?;
                selection.check(db, journal, probe, target)?;
                ensure!(Instant::now() < by, UNCONFIRMED);
                let epoch = WriterEpoch::advance_gated_in(db, self.enrollment, false, |db| {
                    if !matches!(selection, Selection::Bootstrap) {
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
            },
            |_| hold_authority(grant, by),
        )?;
        manager.bind(link, activation, by)?;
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
}

fn hold_authority<'a>(
    grant: Option<&'a CloneGrantEdge<'_>>,
    by: Instant,
) -> Result<Option<CheckpointGuard<'a>>> {
    ensure!(Instant::now() < by, UNCONFIRMED);
    grant
        .map(|edge| edge.hold().ok_or_else(|| UNCONFIRMED.into()))
        .transpose()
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

#[cfg(test)]
pub(in crate::vm::linux_storage) use tests::p1::run_interrupted_recovery;
