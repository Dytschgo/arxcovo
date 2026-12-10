//! One assignment and one writer at a time. The VM store owns the turnover gate.
#![forbid(unsafe_code)]

use super::{
    descriptors::Held,
    helper,
    recovery::{self, Recovery, RecoveryJournal},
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
                    InstalledWriterIssuer, InstalledWriterLease, contract::Assignment,
                },
                installed::UNCONFIRMED,
            },
        },
        linux_test_admission::native::ledger::GuestLedger,
    },
};
use anyhow::{Result, ensure};
use helper::{WriterManager, manager::ManagerPort};
use rusqlite::{Connection, OptionalExtension, params};
use std::{sync::mpsc::SyncSender, time::Instant};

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

impl WriterBinding {
    pub(super) fn check(self, db: &Connection) -> Result<()> {
        let valid = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM linux_test_writer_v1 WHERE singleton=1
             AND journal=?1 AND boot_id=?2 AND binding=?3 AND epoch>=?4)",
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
    store: &VmStore,
    journal: Option<&dyn RecoveryJournal>,
    ready: &SyncSender<Result<WriterBinding>>,
    by: Instant,
) {
    let result = GuestLedger::open_private(store)
        .map_err(|_| UNCONFIRMED.into())
        .and_then(|_| held.enrollment())
        .and_then(|enrollment| bootstrap(held, store, &enrollment, journal, by));
    let _ = ready.try_send(result);
}

fn bootstrap(
    held: &Held,
    store: &VmStore,
    enrollment: &Enrollment<'_>,
    recovery_journal: Option<&dyn RecoveryJournal>,
    by: Instant,
) -> Result<WriterBinding> {
    let (id, gid, anchor, baseline_objects, baseline_bytes) = held.pins.designated_probe.scope;
    let probe = ClaimScope {
        id,
        gid,
        anchor,
        baseline_objects,
        baseline_bytes,
    };
    let profile = held.descriptors.roles.profile();
    let pins = profile.enrollment;
    let manager = ManagerPort::new(held.writer_manager.try_clone()?, pins.invocation)?;
    let journal = enrollment.journal_binding();
    let (first, prior) = store.read_only(|db| {
        let target = Target::read(db, journal, probe)?;
        Ok((
            target,
            Recovery::read(db, journal, enrollment.boot, target)?,
        ))
    })?;
    let mut slot = SessionSlot::default();
    let start = |target, active| {
        helper::qualify(
            manager.rendezvous(target, active, by)?,
            target,
            pins.workspace,
            (pins.owner, pins.primary_gid),
            pins.invocation,
            by,
        )
    };
    let drain = |link: helper::WriterLink| link.drain(&manager, by);
    if let Some(prior) = prior {
        let port = recovery_journal.ok_or(UNCONFIRMED)?;
        let active = prior.activate(store, port)?;
        let link = slot.select(store, first, helper::WriterLink::check, drain, || {
            start(first, Some(active))
        })?;
        let recovered = recovery::run(store, port, &prior, active, link, by);
        let drained = slot.retire(drain);
        recovered?;
        drained?;
    }
    with_startup_target(store, enrollment.journal_binding(), probe, |target| {
        ensure!(Instant::now() < by, UNCONFIRMED);
        slot.select(store, target, helper::WriterLink::check, drain, || {
            start(target, None)
        })?;
        slot.retire(drain)
    })?;

    // The private journal supplying committed lease, release and recovery
    // readbacks is Step 3c-3. Qualification authorizes no filesystem effect
    // and must not advance or publish a writer epoch.
    Err(UNCONFIRMED.into())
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
