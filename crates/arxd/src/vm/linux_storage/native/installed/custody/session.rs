//! One assignment and one writer at a time. The VM store owns the turnover gate.
#![forbid(unsafe_code)]

use super::{
    anchor::{anchor_matches, hold_scope_anchor},
    descriptors::Held,
};
use crate::{
    store::vm::VmStore,
    vm::{
        linux_storage::{
            clone::{
                enrollment::Enrollment,
                writer::{Allocation, ClaimScope, Denied, StorageWriter, WriterEpoch},
            },
            native::{
                PinnedDirectory,
                effects::{
                    NativeWriter,
                    owner_authority::{
                        InstalledWriterIssuer, InstalledWriterLease, check_claim_group,
                        contract::{Assignment, DisposalIntent, LeasePin, PriorBoot, Released},
                    },
                },
                guest::GuestStorage,
                installed::{StorageFactory, UNCONFIRMED},
                lease::{Grant, GrantFacts, ModeRole, SupervisorIssuer, SupervisorJournal},
                provisioning::PinnedEnrollment,
            },
        },
        linux_test_admission::native::ledger::GuestLedger,
    },
};
use anyhow::{Result, anyhow, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use std::{
    os::fd::AsFd,
    sync::mpsc::{Receiver, SyncSender},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

pub(super) struct Observation {
    pub(super) mount: [u8; 32],
    pub(super) free: Option<u64>,
    pub(super) endpoint: [u8; 32],
}

pub(super) enum Request {
    Probe {
        by: Instant,
        reply: SyncSender<Result<()>>,
        bytes: u64,
        objects: u64,
    },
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
struct Target {
    scope: ClaimScope,
    allocation: Option<Allocation>,
}

impl Target {
    fn read(db: &Connection, journal: [u8; 32], probe: ClaimScope) -> Result<Self> {
        Ok(held_target(db, journal)?.unwrap_or(Self {
            scope: probe,
            allocation: None,
        }))
    }

    fn reusable_for(self, current: Self, check: impl FnOnce() -> Result<()>) -> bool {
        self == current && check().is_ok()
    }
}

struct Probe {
    by: Instant,
    reply: SyncSender<Result<()>>,
}

struct Worker<'a> {
    held: &'a Held,
    store: &'a VmStore,
    enrollment: Enrollment<'a>,
    requests: Receiver<Request>,
}

pub(super) fn serve(
    held: &Held,
    store: &VmStore,
    requests: Receiver<Request>,
    ready: SyncSender<Result<WriterBinding>>,
    by: Instant,
) {
    if let Err(error) = (|| {
        GuestLedger::open_private(store).map_err(|_| UNCONFIRMED)?;
        let worker = Worker {
            held,
            store,
            enrollment: held.enrollment()?,
            requests,
        };
        worker.run(&ready, by)
    })() {
        let _ = ready.try_send(Err(error));
    }
}

impl Worker<'_> {
    fn run(&self, ready: &SyncSender<Result<WriterBinding>>, by: Instant) -> Result<()> {
        let first = self.target()?;
        if let Some(allocation) = first.allocation {
            self.with_evidence(first, |evidence| self.recover(allocation, evidence, by))?;
        }
        let first = self.target()?;
        let (binding, mut next) = self.with_writer(first, None, by, |writer| {
            let anchor = self.enrollment.paths.workspace;
            let initial = WriterBinding {
                identity: GuestStorage::from_writer(writer, anchor).writer_epoch_digest(),
                epoch: writer.epoch(),
                journal: self.enrollment.journal_binding(),
                boot: self.enrollment.boot,
            };
            ready.send(Ok(initial))?;
            Ok((initial, self.session(first, writer)))
        })?;
        while let Some(pending) = next {
            next = match self.target().and_then(|target| {
                self.with_writer(target, Some(binding), pending.by, |writer| {
                    self.refuse_probe(&pending, target, writer);
                    Ok(self.session(target, writer))
                })
            }) {
                Ok(next) => next,
                Err(error) => {
                    let _ = pending.reply.send(Err(error));
                    self.next_probe()
                }
            };
        }
        Ok(())
    }

    fn session(
        &self,
        target: Target,
        writer: &StorageWriter<'_, NativeWriter<'_>>,
    ) -> Option<Probe> {
        while let Some(request) = self.next_probe() {
            if !self
                .target()
                .is_ok_and(|current| target.reusable_for(current, || writer.check(writer.epoch())))
            {
                return Some(request);
            }
            self.refuse_probe(&request, target, writer);
        }
        None
    }

    fn refuse_probe(
        &self,
        request: &Probe,
        target: Target,
        writer: &StorageWriter<'_, NativeWriter<'_>>,
    ) {
        let result = (|| {
            ensure!(
                Instant::now() < request.by
                    && target.scope == self.probe_scope()
                    && target.allocation.is_none(),
                UNCONFIRMED
            );
            writer.check(writer.epoch())?;
            // The preparation-backed claim and probe readback are supplied by Step 3c-3.
            Err(anyhow!("storage probe custody unavailable"))
        })();
        let _ = request.reply.send(result);
    }

    fn next_probe(&self) -> Option<Probe> {
        for Request::Probe {
            by,
            reply,
            bytes,
            objects,
        } in &self.requests
        {
            if Instant::now() < by
                && bytes == self.held.pins.designated_probe.charge_bytes
                && objects > 0
                && objects < self.held.descriptors.roles.profile().limits.objects
            {
                return Some(Probe { by, reply });
            }
            let _ = reply.send(Err(UNCONFIRMED.into()));
        }
        None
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

    fn target(&self) -> Result<Target> {
        self.store.read_only(|db| self.target_in(db))
    }

    fn target_in(&self, db: &Connection) -> Result<Target> {
        Target::read(db, self.enrollment.journal_binding(), self.probe_scope())
    }

    fn with_writer<T>(
        &self,
        target: Target,
        stable: Option<WriterBinding>,
        by: Instant,
        serve: impl FnOnce(&StorageWriter<'_, NativeWriter<'_>>) -> Result<T>,
    ) -> Result<T> {
        self.with_evidence(target, |evidence| {
            let writer = StorageWriter::acquire_gated(
                self.store,
                &self.enrollment,
                evidence,
                evidence,
                |db| {
                    ensure!(
                        Instant::now() < by && self.target_in(db)? == target,
                        UNCONFIRMED
                    );
                    if let Some(stable) = stable {
                        stable.check(db)?;
                        no_open_attempt(db)?;
                    }
                    Ok(())
                },
            )?;
            serve(&writer)
        })
    }

    fn with_evidence<T>(
        &self,
        target: Target,
        run: impl FnOnce(&PinnedEnrollment<'_>) -> Result<T>,
    ) -> Result<T> {
        let held = self.held;
        let enrollment = &self.enrollment;
        let mut profile = *held.descriptors.roles.profile();
        let workspace = held.descriptors.workspace.as_fd();
        let mut roles = held.descriptors.roles.pinned(workspace);
        let mount = profile.enrollment.workspace.mount;
        let scoped_anchor;
        if target.scope == profile.scope {
            ensure!(
                anchor_matches(roles.anchor, mount, target.scope)?,
                UNCONFIRMED
            );
        } else {
            scoped_anchor = hold_scope_anchor(workspace, mount, target.scope)?;
            roles.anchor_name = &scoped_anchor.0;
            roles.anchor = scoped_anchor.1.as_fd();
        }
        profile.scope = target.scope;
        // Consume only the protected group grant already installed for this worker.
        // The kernel attestation is repeated by the writer on every use.
        check_claim_group(target.scope.gid)?;
        let volume = held.volume();
        let issuer = SupervisorIssuer {
            journal: &UnboundJournal,
            volume: &volume,
            modes: &[
                (roles.workspace, ModeRole::Private),
                (roles.anchor, ModeRole::Anchor),
            ],
        };
        let factory =
            StorageFactory::open(&profile, roles, &issuer, Some(&*held.producers.allocator))
                .map_err(|closed| anyhow!("installed storage custody closed: {closed:?}"))?;
        let authority = factory.authority(target.allocation)?;
        let evidence = PinnedEnrollment {
            enrollment,
            filesystem: held.filesystem(enrollment.scope)?,
            golden: PinnedDirectory::inspect(held.golden.as_fd()).map_err(|_| UNCONFIRMED)?,
            workspace_image: held.image(0),
            golden_image: held.image(1),
            authority: Some(&authority),
            metadata: Some(factory.metadata_observer()),
            trim_policy: Some(&*held.producers.trim),
        };
        run(&evidence)
    }

    fn recover(
        &self,
        allocation: Allocation,
        evidence: &PinnedEnrollment<'_>,
        by: Instant,
    ) -> Result<()> {
        let journal = self.enrollment.journal_binding();
        let boot = self.enrollment.boot;
        let previous = self.store.read_only(|db| {
            Ok(db.query_row(
                "SELECT EXISTS(SELECT 1 FROM linux_test_writer_v1
                 WHERE singleton=1 AND journal=?1 AND boot_id<>?2)",
                params![journal, boot],
                |row| row.get::<_, bool>(0),
            )?)
        })?;
        if previous {
            ensure!(Instant::now() < by, UNCONFIRMED);
            let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
            StorageWriter::recover_previous_boot(
                self.store,
                &self.enrollment,
                evidence,
                evidence,
                allocation,
                now,
            )?;
        }
        Ok(())
    }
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

/// Until Step 3c-3, no lease or readback can come from the private VM store.
struct UnboundJournal;

impl SupervisorJournal for UnboundJournal {
    fn grant(&self, _: &Assignment) -> Result<Grant, Denied> {
        Err(UNCONFIRMED)
    }
    fn current(&self, _: [u8; 16]) -> Result<(LeasePin, GrantFacts), Denied> {
        Err(UNCONFIRMED)
    }
    fn bind(&self, _: [u8; 16], _: WriterEpoch, _: Allocation) -> Result<Grant, Denied> {
        Err(UNCONFIRMED)
    }
    fn released(&self, _: [u8; 16]) -> Result<Released, Denied> {
        Err(UNCONFIRMED)
    }
    fn disposal_intent(&self, _: [u8; 16]) -> Result<DisposalIntent, Denied> {
        Err(UNCONFIRMED)
    }
    fn prior_boot(&self, _: [u8; 16]) -> Result<PriorBoot, Denied> {
        Err(UNCONFIRMED)
    }
}

#[cfg(test)]
mod tests;
