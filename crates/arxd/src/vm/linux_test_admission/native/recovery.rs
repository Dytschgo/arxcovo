//! Production closure for the guest fence (spec §3.4): stop intent, writer
//! permit and leaf rebind, confined containment, reap, transport retirement,
//! residue observation, sealed `MarkClosed`, then a second observation at
//! settlement. Same-boot closure needs the original actor; another boot uses
//! reconciled `Recover`.
#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use super::super::{
    Binding, ClosedAttempt, Disposition, Refusal, Result,
    owner_custody::{AttemptKey, ChildClosureReceipt},
};
use super::{
    AttemptPhase, AttemptRecord, AttemptTransition, BootTurnover, ClosedAttemptEvidence,
    ClosureEvidence, GuestChild, LeafEmptyEvidence, NativeLinuxFence, ReleaseRouteKind as Route,
    ReplayQuery, TransportsRetired,
    birth::LeafMembership,
    closure::ChildState,
    fence::{GuestEntry, Placement},
};

#[cfg(test)]
pub(super) mod tests;

const DENY: Refusal = Refusal::CleanupUnconfirmed;
const REAP_POLL: Duration = Duration::from_millis(5);
const QUIESCE_BOUND: Duration = Duration::from_secs(5);

impl NativeLinuxFence {
    fn cutoff(&self) -> Instant {
        let bound = Instant::now() + QUIESCE_BOUND;
        self.request().map_or(bound, |r| r.deadline.min(bound))
    }

    /// Steps 1–8. Graceful never signals; Force/Recover contain only the sole
    /// attributable original member, through its pidfd or `cgroup.kill`.
    pub(super) fn quiesce_inner(
        &mut self,
        binding: &Binding,
        child: Option<&GuestChild>,
    ) -> Result<ClosedAttempt> {
        let route = self.request().map_or(Route::Graceful, |r| r.route);
        let key = AttemptKey::from_subject(binding.subject);
        let entry = self.lookup(key)?;
        let mut e = entry.lock().map_err(|_| DENY)?;
        if *e.binding != *binding || child.is_some_and(|c| c.key() != key) {
            return Err(DENY);
        }
        if let Some(ev) = &e.closed {
            return Ok(ev.portable(binding.hierarchy.leaf()?, e.endpoints));
        }
        let until = self.cutoff();
        // 1. Stop intent (an existing intent is kept; a terminal row refuses).
        let rec = self.reread(&mut e)?;
        if rec.phase == AttemptPhase::Quarantined || rec.phase == AttemptPhase::Closed {
            return Err(DENY);
        }
        if rec.phase != AttemptPhase::StopIntent {
            self.commit(&mut e, AttemptTransition::StopIntent(route))?;
        }
        let pid = match e.placement {
            Placement::Registered { pid, .. } => Some(pid),
            Placement::Unplaced | Placement::NeverCreated => None,
            Placement::Unregistered(_) | Placement::Uncertain(_) => return Err(DENY),
        };
        // 2. Writer permit, rebind and bounded membership before the reap.
        let member = pid.filter(|_| e.receipt.is_none());
        let membership = {
            let _held = self.writer()?;
            e.leaf.classify(member)?
        };
        if let LeafMembership::Foreign(evidence) = membership {
            let _ = self.commit(&mut e, AttemptTransition::RecordForeignMember(evidence));
            return Err(DENY);
        }
        // 3. Contain under release-mode authority only.
        if let (Some(pid), true) = (member, route != Route::Graceful) {
            let signalled = self.parts.issuer.signal_registered(key);
            if signalled.is_err() {
                let _held = self.writer()?;
                e.leaf.kill(pid)?;
            }
        }
        // 4. Reap; cache the receipt before any other fallible step.
        let receipt = match (pid, e.receipt) {
            (_, Some(receipt)) => Some(receipt),
            (Some(_), None) => {
                let receipt = self.reap(key, until)?;
                e.receipt = Some(receipt);
                Some(receipt)
            }
            (None, None) => None,
        };
        let ev = self.seal(&mut e, route, key, receipt, until)?;
        // 7. Commit; a lost ACK is confirmed only by the durable row.
        let committed = self.commit(
            &mut e,
            AttemptTransition::MarkClosed(route, Box::new(ev.clone())),
        );
        if committed.is_err() && !self.durably_closed(&mut e, &ev) {
            return Err(DENY);
        }
        e.closed = Some(ev.clone());
        // 8. Portable projection.
        Ok(ev.portable(binding.hierarchy.leaf()?, e.endpoints))
    }

    /// Steps 5–7a: transports retired, residue observed, evidence sealed.
    fn seal(
        &self,
        e: &mut GuestEntry,
        route: Route,
        key: AttemptKey,
        receipt: Option<ChildClosureReceipt>,
        until: Instant,
    ) -> Result<ClosedAttemptEvidence> {
        let slot_closed = self.parts.issuer.endpoint_slot_closed(key)?;
        let (leased, pipes) = (e.leased.as_ref(), e.pipes.as_mut());
        let transports = match receipt {
            Some(_) => TransportsRetired::observe(key, leased, slot_closed, pipes, until)?,
            None => TransportsRetired::observe(key, leased, slot_closed, None, until)?,
        };
        let state = receipt.map_or(ChildState::NeverPlaced(key), ChildState::Reaped);
        let leaf = self.observe_empty(e, &state)?;
        let closure = match receipt {
            Some(receipt) => ClosureEvidence::reaped(receipt)?,
            None => ClosureEvidence::NEVER_PLACED,
        };
        ClosedAttemptEvidence::seal_same_boot(route, closure, &leaf, &transports)
    }

    /// `Child::wait` is a single `WNOHANG` probe, so poll `wait_and_retire`
    /// until `until`, sleeping 5 ms between probes with no permit held.
    fn reap(&self, key: AttemptKey, until: Instant) -> Result<ChildClosureReceipt> {
        loop {
            match self.parts.issuer.wait_and_retire(key, until) {
                Ok(receipt) => return Ok(receipt),
                Err(reason) if Instant::now() >= until => return Err(reason),
                Err(_) => std::thread::sleep(REAP_POLL),
            }
        }
    }

    /// Step 6 under a fresh writer permit: kernel-observed emptiness of the
    /// original leaf. A population latches and records a foreign member.
    fn observe_empty(&self, e: &mut GuestEntry, state: &ChildState) -> Result<LeafEmptyEvidence> {
        let observed = {
            let _held = self.writer()?;
            e.leaf.rebind()?;
            if e.leaf.foreign().is_some() {
                return Err(DENY);
            }
            let (scope, epoch) = (
                self.parts.issuer.scope()?,
                self.parts.producers.writer()?.epoch,
            );
            LeafEmptyEvidence::observe(e.leaf.dir(), e.leaf.identity(), &scope, epoch, state)
        };
        if observed.is_err() {
            let latched = {
                let _held = self.writer()?;
                e.leaf.classify(None)
            };
            if let Ok(LeafMembership::Foreign(evidence)) = latched {
                let _ = self.commit(e, AttemptTransition::RecordForeignMember(evidence));
            }
        }
        observed
    }

    fn durably_closed(&self, e: &mut GuestEntry, ev: &ClosedAttemptEvidence) -> bool {
        self.reread(e).is_ok_and(|rec| closed_with(&rec, ev))
    }

    /// Re-observes the empty leaf under a fresh permit before settling; a
    /// population in between records a foreign member and keeps the charge.
    pub(super) fn settle_inner(
        &mut self,
        binding: &Binding,
        disposition: Disposition,
    ) -> Result<()> {
        let key = AttemptKey::from_subject(binding.subject);
        let entry = self.lookup(key)?;
        let mut e = entry.lock().map_err(|_| DENY)?;
        if *e.binding != *binding {
            return Err(DENY);
        }
        if e.settled == Some(disposition) {
            return Ok(());
        }
        e.closed.as_ref().ok_or(DENY)?;
        let state = e
            .receipt
            .map_or(ChildState::NeverPlaced(key), ChildState::Reaped);
        self.observe_empty(&mut e, &state)?;
        let tr = AttemptTransition::SettleRuntime(disposition);
        if self.commit(&mut e, tr).is_err() {
            let rec = self.reread(&mut e)?;
            if rec.disposition()? != disposition {
                return Err(DENY);
            }
        }
        e.settled = Some(disposition);
        // Non-charging debris on failure; never logged with a path.
        let _ = e.leaf.remove();
        self.parts.issuer.forget_lease(key);
        Ok(())
    }

    /// Cold recovery without this process's registry entry. Same boot needs
    /// the original actor (and it would hold the entry), so it refuses; a
    /// different boot reconciles `Recover` then settles `Dirty`.
    pub(in crate::vm) fn recover(&mut self, query: &ReplayQuery) -> Result<Disposition> {
        self.sample()?;
        let auth = self.authority()?;
        let journal = &self.parts.journal;
        let rec = journal.read_attempt(query, &auth)?.ok_or(Refusal::Ledger)?;
        if matches!(
            rec.phase,
            AttemptPhase::SettledReleased | AttemptPhase::SettledDirty
        ) {
            return rec.disposition();
        }
        let scope = auth.scope;
        let prior_boot = rec.host_actor_leaf.0;
        if scope.identity().boot == prior_boot {
            return Err(DENY);
        }
        let target = |r: &AttemptRecord| (self.parts.installation, r.operation_id(), r.revision);
        let mut rec = rec;
        if !matches!(
            rec.phase,
            AttemptPhase::StopIntent | AttemptPhase::Closed | AttemptPhase::Quarantined
        ) {
            let intent = AttemptTransition::StopIntent(Route::Recover);
            rec = journal.transition(target(&rec), &auth, intent)?;
        }
        if rec.phase != AttemptPhase::Closed {
            let turnover = BootTurnover::observe(&scope, prior_boot)?;
            let other = ClosureEvidence::other_boot(&scope);
            let ev = ClosedAttemptEvidence::seal_other_boot(Route::Recover, other, turnover)?;
            let close = AttemptTransition::MarkClosed(Route::Recover, Box::new(ev.clone()));
            rec = match journal.reconcile(target(&rec), &auth, close) {
                Ok(rec) => rec,
                Err(_) => journal.read_attempt(query, &auth)?.ok_or(DENY)?,
            };
            if !closed_with(&rec, &ev) {
                return Err(DENY);
            }
        }
        let settle = AttemptTransition::SettleRuntime(Disposition::Dirty);
        let rec = match journal.reconcile(target(&rec), &auth, settle) {
            Ok(rec) => rec,
            Err(_) => journal.read_attempt(query, &auth)?.ok_or(DENY)?,
        };
        (rec.phase == AttemptPhase::SettledDirty)
            .then_some(Disposition::Dirty)
            .ok_or(DENY)
    }
}

fn closed_with(rec: &AttemptRecord, ev: &ClosedAttemptEvidence) -> bool {
    let (closure, residue) = ev.parts();
    rec.phase == AttemptPhase::Closed
        && rec.closure == Some(closure)
        && rec.residue == Some(residue)
}
