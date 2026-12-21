//! One assignment and one writer at a time. The VM store owns the turnover gate.
#![forbid(unsafe_code)]

use super::{
    descriptors::Held,
    helper,
    journal::{GrantCandidate, StorageTx, SupervisorJournal},
    recovery::{self, Recovery, RecoveryJournal},
    store_recovery::StoreRecovery,
    turnover::SessionSlot,
};
use crate::store::vm::linux_test::qualification::{StartAttempt, WriterPin};
use crate::{
    service::linux_test_installed::{
        clock::PairedClock,
        runtime::{CheckpointGuard, CloneGrantEdge},
    },
    store::vm::{VmStore, installed_linux::InstalledScope, new_id},
    vm::{
        Id,
        linux_storage::{
            clone::{
                enrollment::Enrollment,
                writer::{Allocation, ClaimScope, Denied, WriterEpoch},
            },
            native::{
                effects::owner_authority::{
                    InstalledWriterIssuer, InstalledWriterLease,
                    contract::{Assignment, LeasePin, QuotaLimits},
                },
                guest::epoch_digest,
                installed::{StorageProfile, UNCONFIRMED},
                lease::VolumeProbe,
                qualification::{ProbeCustody, WriterStamp},
            },
        },
        linux_test_admission::native::ledger::GuestLedger,
    },
};
use anyhow::{Result, ensure};
use helper::manager::{FenceProof, LaunchOutcome, Sweep};
use helper::{
    WriterHealth, WriterLink, WriterManager,
    effect_wire::{Activation, wire_step_deadline},
    manager::ManagerPort,
};
use rusqlite::{Connection, OptionalExtension, params};
use std::{
    os::fd::OwnedFd,
    sync::{
        Arc, Condvar, Mutex, MutexGuard, OnceLock,
        mpsc::{Receiver, SyncSender},
    },
    time::Instant,
};

pub(super) mod create;
pub(super) mod qualification;
mod requests;
mod restart;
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
    pub(super) capacity: Option<crate::vm::Capacity>,
    pub(super) endpoint: [u8; 32],
}

#[derive(Clone, Copy, PartialEq, Eq)]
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
    fenced: std::sync::atomic::AtomicBool,
    current: Mutex<Option<(WriterBinding, WriterHealth)>>,
    bootstrap: OnceLock<[u8; 32]>,
    /// The qualifier turnover gate (ADR 0100 X06 contract 3).
    gate: Mutex<Gate>,
    changed: Condvar,
}

#[derive(Default)]
struct Gate {
    readers: u32,
    turning: bool,
}

/// A writer turnover is in progress or has happened: the qualifier step or journal commit
/// refuses (ADR 0100 X06 contract 3).
#[derive(Debug)]
pub(in crate::vm) struct GateClosed;

impl std::fmt::Display for GateClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Linux TEST qualifier refused: writer turnover gate closed")
    }
}

impl std::error::Error for GateClosed {}

/// One held shared side of the turnover gate. It never waits to be taken; dropping it
/// releases the reader and wakes a waiting turnover.
pub(in crate::vm) struct SharedTurnover(PublishedWriter);

impl Drop for SharedTurnover {
    fn drop(&mut self) {
        let mut gate = self.0.gate();
        gate.readers = gate.readers.saturating_sub(1);
        drop(gate);
        self.0.0.changed.notify_all();
    }
}

/// The custody thread's exclusive side. It is held until the successor's publication or the
/// retirement completes, on error paths too; dropping it reopens the gate.
pub(super) struct ExclusiveTurnover<'a>(&'a PublishedWriter);

impl Drop for ExclusiveTurnover<'_> {
    fn drop(&mut self) {
        self.0.gate().turning = false;
        self.0.0.changed.notify_all();
    }
}

impl PublishedWriter {
    fn gate(&self) -> MutexGuard<'_, Gate> {
        self.0
            .gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The shared side: never waits, refuses while a turnover is in progress.
    pub(in crate::vm) fn qualifier_shared(&self) -> Result<SharedTurnover> {
        let mut gate = self.gate();
        ensure!(!gate.turning, GateClosed);
        gate.readers = gate.readers.checked_add(1).ok_or(GateClosed)?;
        Ok(SharedTurnover(self.clone()))
    }

    /// The exclusive side, taken only by the custody thread: new shared acquisitions refuse
    /// from now on, and it waits until no shared holder remains or `by` passes. A timeout
    /// reopens the gate and refuses with no publication change.
    pub(super) fn turn(&self, by: Instant) -> Result<ExclusiveTurnover<'_>> {
        if self.close(by)? {
            return Ok(ExclusiveTurnover(self));
        }
        self.gate().turning = false;
        self.0.changed.notify_all();
        Err(UNCONFIRMED.into())
    }

    /// `turn` without the reset: sets `turning`, waits for the readers until `by`, and never
    /// clears `turning`. `true` once no shared holder remains.
    fn close(&self, by: Instant) -> Result<bool> {
        let mut gate = self.gate();
        gate.turning = true;
        let wait = by.saturating_duration_since(Instant::now());
        let (gate, _) = self
            .0
            .changed
            .wait_timeout_while(gate, wait, |gate| gate.readers > 0)
            .map_err(|_| UNCONFIRMED)?;
        Ok(gate.readers == 0)
    }

    /// The final clear's deferred wait: no bound, holding no other lock.
    fn wait_readers(&self) -> Result<()> {
        let gate = self.gate();
        drop(
            self.0
                .changed
                .wait_while(gate, |gate| gate.readers > 0)
                .map_err(|_| UNCONFIRMED)?,
        );
        Ok(())
    }

    // A failed create can revoke liveness from its worker. Only the custody
    // thread publishes or retires the writer itself.
    fn fence(&self) {
        self.0
            .fenced
            .store(true, std::sync::atomic::Ordering::Release);
    }

    pub(super) fn qualifier_binding(&self) -> Result<WriterBinding> {
        let binding = self.get().map_err(|_| GateClosed)?;
        ensure!(
            !self.0.fenced.load(std::sync::atomic::Ordering::Acquire),
            GateClosed
        );
        Ok(binding)
    }

    pub(super) fn get(&self) -> Result<WriterBinding> {
        ensure!(
            !self.0.fenced.load(std::sync::atomic::Ordering::Acquire),
            UNCONFIRMED
        );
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

    /// A test publication as the custody thread leaves it after P1: `binding` bootstrapped
    /// and current.
    #[cfg(test)]
    pub(super) fn bootstrapped(binding: WriterBinding, health: WriterHealth) -> Result<Self> {
        let writer = Self::default();
        writer.publish_bootstrap(binding)?;
        writer.set(Some((binding, health)))?;
        Ok(writer)
    }

    /// The custody thread's turnover (`Some`) or retirement (`None`), for tests.
    #[cfg(test)]
    pub(super) fn turn_over(&self, next: Option<(WriterBinding, WriterHealth)>) -> Result<()> {
        self.set(next)
    }
}

/// ADR 0100 Step 3c-2 `WriterGrantCell`: always the current writer session's
/// `StorageWriterGrant`, read afresh from the custody thread's own publication at each use,
/// so a writer turnover moves every ledger built on it without a rebuild. Only the custody
/// thread writes that publication (`PublishedWriter::set` and `withdraw` are private to this
/// module); the cell has no writer. No writer, or an unhealthy one, refuses.
pub(in crate::vm) struct WriterGrantCell(PublishedWriter);

impl WriterGrantCell {
    pub(super) fn new(writer: PublishedWriter) -> Self {
        Self(writer)
    }
}

impl crate::vm::linux_installed::WriterGrants for WriterGrantCell {
    fn current(
        &self,
    ) -> crate::vm::linux_test_admission::Result<
        crate::vm::linux_test_admission::native::StorageWriterGrant,
    > {
        let binding = self
            .0
            .get()
            .map_err(|_| crate::vm::linux_test_admission::Refusal::Binding)?;
        Ok(
            crate::vm::linux_test_admission::native::StorageWriterGrant {
                binding: binding.epoch.binding,
                epoch: binding.epoch.number,
            },
        )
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
    installed: (&InstalledScope, &PairedClock),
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
                held,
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
                owner: held.descriptors.roles.profile().enrollment.owner,
                enrollment: &enrollment,
                manager: &host,
                slot: SessionSlot::default(),
                published,
                installed: Some(installed),
            };
            let outcome = custody.run(None, ready, queue, by);
            let retirement = final_clear(published, Instant::now() + super::TIMEOUT, || {
                custody
                    .slot
                    .retire(|link| host.drain(link, Instant::now() + super::TIMEOUT))
            });
            match (outcome, retirement) {
                (Err(error), Err(retirement)) => {
                    Err(error.context(format!("writer retirement failed: {retirement:#}")))
                }
                (outcome, retirement) => outcome.and(retirement),
            }
        });
    if let Err(error) = result {
        let _ = ready.try_send(Err(error));
    }
}

/// ADR 0100 X06 contract 3 final clear: fence, then close the gate until `by` (`TIMEOUT` from
/// now in `serve`). Clear and drain only once no shared holder exists. On a timeout neither
/// runs: the fence and `turning` stay set, the deferral is reported, and the custody thread
/// waits without a bound for the last reader before it clears, drains and reports the result.
fn final_clear(
    published: &PublishedWriter,
    by: Instant,
    drain: impl FnOnce() -> Result<()>,
) -> Result<()> {
    clear_reporting(published, by, drain, |message| eprintln!("{message}"))
}

fn clear_reporting(
    published: &PublishedWriter,
    by: Instant,
    drain: impl FnOnce() -> Result<()>,
    report: impl Fn(&str),
) -> Result<()> {
    published.fence();
    let closed = published.close(by)?;
    if !closed {
        report(
            "arxd: Linux TEST writer retirement incomplete; a qualifier holder is still \
             inside its operation, clear and drain deferred",
        );
        published.wait_readers()?;
    }
    let result = match (published.set(None), drain()) {
        (Err(clear), Err(drain)) => Err(clear.context(format!("writer drain failed: {drain:#}"))),
        (clear, drain) => clear.and(drain),
    };
    if !closed {
        match &result {
            Ok(()) => report("arxd: deferred Linux TEST writer clear and drain completed"),
            Err(error) => {
                report(&format!(
                    "arxd: deferred Linux TEST writer clear and drain failed: {error:#}"
                ));
            }
        }
        return result.and(Err(UNCONFIRMED.into()));
    }
    result
}

struct Custody<'a> {
    probe: ClaimScope,
    owner: u32,
    store: &'a VmStore,
    enrollment: &'a Enrollment<'a>,
    manager: &'a dyn SessionManager,
    slot: SessionSlot<WriterLink>,
    published: &'a PublishedWriter,
    installed: Option<(&'a InstalledScope, &'a PairedClock)>,
}

trait SessionManager {
    fn start(&self, target: Target, active: Option<Activation>, by: Instant) -> Result<WriterLink>;
    fn prepare(
        &self,
        _: &WriterLink,
        _: Target,
        _: Activation,
        _: Instant,
    ) -> Result<Option<GrantCandidate>> {
        Ok(None)
    }
    fn bind(&self, link: &WriterLink, active: Activation, by: Instant) -> Result<()>;
    fn drain(&self, link: WriterLink, by: Instant) -> Result<()>;
    fn claim_scope(&self, _: u8, _: Instant) -> Result<Option<ClaimScope>> {
        Err(UNCONFIRMED.into())
    }
    fn bind_clone(&self, _: &WriterLink, _: &Activation, _: Allocation, _: Instant) -> Result<()> {
        Err(UNCONFIRMED.into())
    }
    fn media(
        &self,
        _: &WriterLink,
        _: &Activation,
        _: Allocation,
        _: Instant,
    ) -> Result<helper::media::Inputs> {
        Err(UNCONFIRMED.into())
    }
    fn probe_pins(&self) -> Option<(&super::ProbePins, QuotaLimits)> {
        None
    }
    fn invocation(&self) -> Option<Id> {
        None
    }
    fn start_qualification(
        &self,
        _: Target,
        _: Option<Activation>,
        _: StartAttempt,
        _: Sweep,
        _: Instant,
    ) -> Result<Option<(WriterLink, Option<FenceProof>)>> {
        Err(UNCONFIRMED.into())
    }
}

/// Each manager call and helper exchange runs under its own wire step, so a
/// workflow deadline beyond the 5 s wire lease never reaches the wire.
struct ManagerSession<'a> {
    port: &'a ManagerPort,
    held: &'a Held,
}

impl SessionManager for ManagerSession<'_> {
    fn claim_scope(&self, index: u8, by: Instant) -> Result<Option<ClaimScope>> {
        self.port.claim_scope(index, wire_step_deadline(by)?)
    }
    fn bind_clone(
        &self,
        link: &WriterLink,
        active: &Activation,
        claim: Allocation,
        by: Instant,
    ) -> Result<()> {
        self.port
            .bind_clone(link, active, claim, wire_step_deadline(by)?)
    }
    fn media(
        &self,
        link: &WriterLink,
        active: &Activation,
        claim: Allocation,
        by: Instant,
    ) -> Result<helper::media::Inputs> {
        self.port
            .media(link, active, claim, wire_step_deadline(by)?)
    }
    fn invocation(&self) -> Option<Id> {
        Some(self.held.descriptors.roles.profile().enrollment.invocation)
    }
    fn probe_pins(&self) -> Option<(&super::ProbePins, QuotaLimits)> {
        Some((
            &self.held.pins.designated_probe,
            self.held.descriptors.roles.profile().limits,
        ))
    }

    fn start(&self, target: Target, active: Option<Activation>, by: Instant) -> Result<WriterLink> {
        let pins = self.held.descriptors.roles.profile().enrollment;
        helper::qualify(
            self.port
                .rendezvous(target, active, wire_step_deadline(by)?)?,
            target,
            pins.workspace,
            (pins.owner, pins.primary_gid),
            pins.invocation,
            wire_step_deadline(by)?,
        )
    }

    fn prepare(
        &self,
        link: &WriterLink,
        target: Target,
        activation: Activation,
        by: Instant,
    ) -> Result<Option<GrantCandidate>> {
        let data = link.prepare(
            self.port,
            activation,
            target.allocation,
            wire_step_deadline(by)?,
        )?;
        let expected = self.held.descriptors.roles.profile();
        let selected = StorageProfile::from_pins(&data.profile).map_err(|_| UNCONFIRMED)?;
        ensure!(
            data.metadata_margin_bytes == self.held.pins.metadata_margin_bytes
                && selected.enrollment == expected.enrollment
                && selected.limits == expected.limits
                && selected.scope == target.scope
                && data.allocation == target.allocation,
            UNCONFIRMED
        );
        let volume = self.held.volume().observe()?;
        ensure!(
            volume.backing == self.held.pins.backing[0].incarnation,
            UNCONFIRMED
        );
        Ok(Some(GrantCandidate {
            pin: LeasePin {
                assignment: Assignment {
                    enrollment: expected.enrollment,
                    allocation: target.allocation,
                    scope: target.scope,
                    limits: expected.limits,
                },
                lease: activation.lease,
                generation: activation.generation,
            },
            facts: data.facts,
            volume,
        }))
    }

    fn bind(&self, link: &WriterLink, active: Activation, by: Instant) -> Result<()> {
        link.activate(self.port, active, wire_step_deadline(by)?)
    }

    fn drain(&self, link: WriterLink, by: Instant) -> Result<()> {
        link.drain(self.port, wire_step_deadline(by)?)
    }

    fn start_qualification(
        &self,
        target: Target,
        activation: Option<Activation>,
        start: StartAttempt,
        sweep: Sweep,
        by: Instant,
    ) -> Result<Option<(WriterLink, Option<FenceProof>)>> {
        let pins = self.held.descriptors.roles.profile().enrollment;
        ensure!(
            start.boot == pins.boot && start.supervisor == pins.invocation,
            UNCONFIRMED
        );
        match self.port.rendezvous_checked(
            target,
            activation,
            start.challenge,
            Some(sweep),
            wire_step_deadline(by)?,
        )? {
            LaunchOutcome::Started(launched) => {
                let (offer, proof) = *launched;
                Ok(Some((
                    helper::qualify(
                        offer,
                        target,
                        pins.workspace,
                        (pins.owner, pins.primary_gid),
                        pins.invocation,
                        wire_step_deadline(by)?,
                    )?,
                    proof,
                )))
            }
            LaunchOutcome::NotSubmitted => Ok(None),
        }
    }
}

#[derive(Clone, Copy)]
enum Selection<'a> {
    Bootstrap,
    PlannedProbe,
    Admission(&'a create::turnover::Turnover<'a>),
    Held,
}

impl Selection<'_> {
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
            Self::Admission(_) => {
                expected.is_none()
                    && target.allocation.is_none()
                    && create::available(db, target.scope, probe)?
            }
            Self::Held => expected == Some(target),
        };
        ensure!(matches, UNCONFIRMED);
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(super) struct Session {
    pub(super) target: Target,
    pub(super) binding: WriterBinding,
    pub(super) activation: Activation,
}

impl Custody<'_> {
    fn bootstrap(&mut self, port: Option<&dyn RecoveryJournal>, by: Instant) -> Result<Session> {
        let _admission = self.store.storage_admission()?;
        self.reconcile_qualification(by)?;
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
            let outcome = if let Some(port) = port {
                let active = prior.activate(self.store, port)?;
                let link = self
                    .slot
                    .select(self.store, first, WriterLink::check, drain, || {
                        manager.start(first, Some(active), by)
                    })?;
                link.await_ready(active, by)
                    .and_then(|()| recovery::run(self.store, port, &prior, active, link, by))
            } else {
                let (scope, clock) = self.installed.ok_or(UNCONFIRMED)?;
                let now = clock.sample()?.vm().utc_ms;
                let leases = SupervisorJournal(self.store);
                let active = planned_activation(
                    self.store,
                    &leases,
                    journal,
                    Some((prior.epoch, prior.boot)),
                )?;
                let link = self
                    .slot
                    .select(self.store, first, WriterLink::check, drain, || {
                        manager.start(first, Some(active), by)
                    })?;
                let candidate = manager
                    .prepare(link, first, active, by)?
                    .ok_or(UNCONFIRMED)?;
                let port =
                    StoreRecovery::new(self.store, scope, now, Some((active, candidate)), None);
                let durable = prior.activate(self.store, &port)?;
                ensure!(active == durable, UNCONFIRMED);
                manager
                    .bind(link, active, by)
                    .and_then(|()| recovery::run(self.store, &port, &prior, active, link, by))
            };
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
        selection: Selection<'_>,
        by: Instant,
        grant: Option<&CloneGrantEdge<'_>>,
    ) -> Result<Session> {
        self.activate_with_probe(target, port, selection, by, grant, None)
    }

    fn activate_with_probe(
        &mut self,
        target: Target,
        port: Option<&dyn RecoveryJournal>,
        selection: Selection<'_>,
        by: Instant,
        grant: Option<&CloneGrantEdge<'_>>,
        private: Option<&qualification::LiveProbe<'_>>,
    ) -> Result<Session> {
        ensure!(Instant::now() < by, UNCONFIRMED);
        let journal = self.enrollment.journal_binding();
        let probe = self.probe;
        let manager = self.manager;
        let turnover = match selection {
            Selection::Admission(turnover) => Some(turnover),
            _ => None,
        };
        let link = self.slot.select(
            self.store,
            target,
            WriterLink::check,
            |link| {
                let _held = turnover
                    .map(|t| t.sample(t.prior, Some(&link.health()), |a| a.hold(None, by)))
                    .transpose()?;
                manager.drain(link, by)
            },
            || match private {
                Some(probe) => qualification::start_tracked(
                    self.store,
                    manager,
                    target,
                    probe.start(target.scope.id)?,
                    (None, None),
                    Some(probe),
                    by,
                )
                .map(|(link, _)| link),
                None => {
                    let _held = turnover
                        .map(|t| t.sample(t.prior, None, |a| a.hold(None, by)))
                        .transpose()?;
                    manager.start(target, None, by)
                }
            },
        )?;
        let leases = SupervisorJournal(self.store);
        let planned = planned_activation(self.store, &leases, journal, None)?;
        let candidate = {
            let _held = turnover
                .map(|t| t.sample(t.prior, Some(&link.health()), |a| a.hold(None, by)))
                .transpose()?;
            manager.prepare(link, target, planned, by)?
        };
        let binding_for = |epoch| WriterBinding {
            identity: epoch_digest(epoch),
            epoch,
            journal,
            boot: self.enrollment.boot,
        };
        let (epoch, activation) = self.store.transact_guarded(
            |db| {
                link.check()?;
                selection.check(db, journal, probe, target)?;
                if let Some(t) = turnover {
                    t.prior.check(db)?;
                }
                ensure!(Instant::now() < by, UNCONFIRMED);
                let epoch = WriterEpoch::advance_gated_in(db, self.enrollment, false, |db| {
                    if !matches!(selection, Selection::Bootstrap) {
                        no_open_attempt(db)?;
                    }
                    Ok(())
                })?;
                let active = if let Some(candidate) = candidate {
                    ensure!(
                        planned.epoch == epoch.number
                            && candidate.pin.assignment.enrollment.binding == epoch.binding
                            && candidate.pin.assignment.enrollment.journal == journal,
                        UNCONFIRMED
                    );
                    leases.grant(StorageTx::within(db), &candidate.pin.assignment, candidate)?;
                    if let Some(probe) = private {
                        probe.check(db, target)?;
                        crate::store::vm::linux_test::qualification::commit_writer_pin(
                            db,
                            probe.record,
                            WriterPin {
                                helper: link.invocation(),
                                boot: self.enrollment.boot,
                                binding: epoch.binding,
                                epoch: epoch.number,
                                lease: planned.lease,
                                generation: planned.generation,
                            },
                        )?;
                    }
                    planned
                } else {
                    ensure!(private.is_none(), UNCONFIRMED);
                    port.ok_or(UNCONFIRMED)?.open_writer(
                        db,
                        epoch,
                        target.scope,
                        target.allocation,
                    )?
                };
                active.validate()?;
                ensure!(
                    active.epoch == epoch.number && active.previous_boot.is_none(),
                    UNCONFIRMED
                );
                Ok((epoch, active))
            },
            |db| {
                let admission = turnover
                    .map(|t| {
                        let pending = binding_for(WriterEpoch {
                            binding: self.enrollment.binding(),
                            number: planned.epoch,
                        });
                        pending.check(db)?;
                        t.sample(pending, Some(&link.health()), |a| {
                            a.checkpoint(Some(db), by)
                        })
                    })
                    .transpose()?;
                Ok((
                    hold_authority(grant, by)?,
                    private.map(qualification::LiveProbe::hold).transpose()?,
                    admission,
                ))
            },
        )?;
        let binding = binding_for(epoch);
        {
            let _held = turnover
                .map(|t| t.sample(binding, Some(&link.health()), |a| a.hold(None, by)))
                .transpose()?;
            manager.bind(link, activation, by)?;
        }
        let session = Session {
            target,
            binding,
            activation,
        };
        if candidate.is_some() {
            let witness = ActiveProbe {
                store: self.store,
                session: &session,
                health: link.health(),
            };
            witness.stamp()?;
        }
        // The P1 bootstrap set precedes every qualifier guard; it still takes the exclusive
        // turnover side immediately before the set (ADR 0100 X06 contract 3). Every other
        // activation runs inside its caller's exclusive span.
        let published = self.published;
        let _exclusive = matches!(selection, Selection::Bootstrap)
            .then(|| published.turn(by))
            .transpose()?;
        let _held = turnover
            .map(|t| t.sample(binding, Some(&link.health()), |a| a.checkpoint(None, by)))
            .transpose()?;
        published.set(Some((binding, link.health())))?;
        Ok(session)
    }
}

fn planned_activation(
    store: &VmStore,
    leases: &SupervisorJournal<'_>,
    journal: [u8; 32],
    prior: Option<(i64, Id)>,
) -> Result<Activation> {
    let (epoch, previous_boot) = if let Some((epoch, boot)) = prior {
        (epoch, Some(boot))
    } else {
        let saved = store.read_only(|db| {
            Ok(db
                .query_row(
                    "SELECT epoch FROM linux_test_writer_v1 WHERE singleton=1",
                    [],
                    |r| r.get::<_, i64>(0),
                )
                .optional()?
                .unwrap_or(0))
        })?;
        (saved.checked_add(1).ok_or(UNCONFIRMED)?, None)
    };
    Ok(Activation {
        epoch,
        previous_boot,
        cleanup: None,
        lease: new_id()?,
        generation: leases.next_generation(StorageTx::open(), journal)?,
    })
}

struct ActiveProbe<'a> {
    store: &'a VmStore,
    session: &'a Session,
    health: WriterHealth,
}

impl ProbeCustody for ActiveProbe<'_> {
    fn stamp(&self) -> Result<WriterStamp, Denied> {
        let session = self.session;
        let leases = SupervisorJournal(self.store);
        self.health.check().map_err(|_| UNCONFIRMED)?;
        self.store
            .read_only(|db| {
                let record = active_grant(&leases, db, session)?;
                Ok(WriterStamp {
                    owner: record.pin.assignment.enrollment.owner,
                    epoch: session.binding.epoch,
                    lease: session.activation.lease,
                })
            })
            .map_err(|_| UNCONFIRMED)
    }
}

pub(super) fn active_grant(
    leases: &SupervisorJournal<'_>,
    db: &Connection,
    session: &Session,
) -> Result<super::journal::GrantRecord> {
    session.binding.check(db)?;
    let record = leases.current(StorageTx::within(db), session.activation.lease)?;
    let pin = record.pin;
    let binding = session.binding;
    ensure!(
        pin.assignment.enrollment.binding == binding.epoch.binding
            && pin.assignment.enrollment.journal == binding.journal
            && pin.assignment.enrollment.boot == binding.boot
            && pin.assignment.scope == session.target.scope
            && pin.assignment.allocation == session.target.allocation
            && pin.generation == session.activation.generation
            && record
                .bound_writer_epoch
                .is_none_or(|epoch| epoch == binding.epoch.number),
        UNCONFIRMED
    );
    Ok(record)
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
