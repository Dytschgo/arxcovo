use super::super::{
    model::{CleanupResult, Clock, ExpiredVm, ExpiryClaim, Id, RecoveryClaim},
    reaper::{self, ArtifactCustody, ClosedCustody, ReaperTick, Sweeps},
    runtime::{CandidateRuntime, ReaperRuntime},
};
use super::{AdmissionGate, VmController, utc};
use crate::{
    service::Shutdown,
    store::{validate_principal, vm as store},
};
use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use std::{
    sync::{
        Mutex, TryLockError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// Bound for one static release proof inside a reaper turn.
const STATIC_RELEASE_BUDGET: Duration = Duration::from_secs(1);
const CLONE_RETRY_DELAY: Duration = Duration::from_secs(5);

// Held only while choosing a turn. The sweep lock owns runtime and store work.
#[derive(Default)]
pub(super) struct SweepSchedule {
    vault_ready: bool,
    target: Option<Id>,
    ordinary_owed: bool,
    handoff: bool,
}

impl SweepSchedule {
    fn yield_between_items(&mut self) -> bool {
        self.handoff || self.yield_to_vault()
    }

    fn yield_to_vault(&mut self) -> bool {
        if self.vault_ready && !self.ordinary_owed {
            self.ordinary_owed = true;
            self.handoff = true;
            return true;
        }
        false
    }
}

pub(crate) struct VaultSweepPriority<'a> {
    schedule: &'a Mutex<SweepSchedule>,
    acquisition_deadline: Instant,
    custody_budget: Duration,
    custody_deadline: Option<Instant>,
    retry_at: Option<Instant>,
}

impl VaultSweepPriority<'_> {
    fn defer_until(
        &mut self,
        retry: Option<Instant>,
        deadline: Instant,
    ) -> Option<VaultTestCleanup> {
        let mut schedule = self.schedule.lock().unwrap();
        schedule.vault_ready = false;
        schedule.handoff = false;
        self.retry_at = retry;
        retry
            .filter(|next| *next >= deadline)
            .map(|_| VaultTestCleanup::Inconclusive)
    }
}

impl Drop for VaultSweepPriority<'_> {
    fn drop(&mut self) {
        let mut schedule = self.schedule.lock().unwrap();
        schedule.vault_ready = false;
        schedule.target = None;
        schedule.handoff = false;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VaultTestCleanup {
    Confirmed,
    Unconfirmed,
    Inconclusive,
}

impl<C: Clock> VmController<C> {
    /// Newly won claims only. Existing claims remain separately recoverable.
    ///
    /// # Errors
    ///
    /// Returns an error if the admission gate is poisoned, the clock reading is invalid,
    /// or the store transaction fails.
    pub fn claim_expired(&self) -> Result<Vec<ExpiryClaim>> {
        let mut gate = self
            .gate
            .lock()
            .map_err(|_| anyhow::anyhow!("VM gate unavailable"))?;
        self.claim_expired_with(&mut gate, |_, claims| Ok(claims))
    }

    fn claim_expired_with<T>(
        &self,
        gate: &mut AdmissionGate,
        select: impl FnOnce(&Connection, Vec<ExpiryClaim>) -> Result<T>,
    ) -> Result<T> {
        let now = self.clock.now().monotonic;
        if let Some(clone) = &gate.untouched_clone
            && clone
                .last_expiry_failure
                .is_none_or(|last| now.saturating_duration_since(last) >= CLONE_RETRY_DELAY)
            && self.drain_untouched_clone(gate).is_err()
            && let Some(clone) = &mut gate.untouched_clone
        {
            // Foreground admission and recovery can still retry settlement directly.
            clone.last_expiry_failure = Some(self.clock.now().monotonic);
            tracing::warn!(target: "arxd::vm::controller", activity_id = clone.activity,
                retry_seconds = CLONE_RETRY_DELAY.as_secs(), "Untouched clone settlement deferred");
        }
        let retained_vm = gate.untouched_clone.as_ref().map(|clone| clone.vm);
        self.store.transact(|db| {
            let claims = store::expiry_claims_excluding(db, utc(self.clock.now())?, retained_vm)?;
            select(db, claims)
        })
    }

    /// List outstanding expiry cleanup intents from the store.
    ///
    /// # Errors
    ///
    /// Returns an error if the store transaction fails.
    pub fn expiry_intents(&self) -> Result<Vec<ExpiryClaim>> {
        self.store.transact(|db| store::expiry_intents(db))
    }

    /// Legacy metadata settlement. Durable artifacts require reaper custody.
    ///
    /// # Errors
    ///
    /// Returns an error if the claim is invalid, durable artifacts remain, or the store transaction fails.
    pub fn finish_expiry(&self, claim: ExpiryClaim, result: CleanupResult) -> Result<()> {
        self.store.transact(|db| {
            let now = utc(self.clock.now())?;
            let current: Option<i64> = db
                .query_row(
                    "SELECT cleanup_id FROM vm_instances
                WHERE id=?1 AND cleanup_route='lease' AND cleanup_id IS NOT NULL",
                    [claim.vm],
                    |row| row.get(0),
                )
                .optional()?;
            ensure!(current == Some(claim.activity_id), "invalid expiry claim");
            if result == CleanupResult::Unconfirmed {
                db.execute(
                    "UPDATE activity SET cleanup_confirmed=0 WHERE id=?1",
                    [claim.activity_id],
                )?;
                return Ok(());
            }
            Self::require_legacy_cleanup(db, claim.vm)?;
            store::interrupt_pending(db, claim.vm, now, true)?;
            store::record_expired(db, claim, now)
        })
    }

    /// Short-lived, owner-scoped confirmation of an expired instance.
    ///
    /// # Errors
    ///
    /// Returns an error if `principal` is invalid or the store transaction fails.
    pub fn expired_status(&self, principal: &str, vm: Id) -> Result<Option<ExpiredVm>> {
        validate_principal(principal)?;
        self.store.transact(|db| {
            store::purge_tombstones(db, utc(self.clock.now())?)?;
            store::expired_status(db, principal, vm)
        })
    }

    /// Interrupted instance work stays fenced and charged until a reaper
    /// confirms process release and removal of transient artifacts.
    ///
    /// # Errors
    ///
    /// Returns an error if the store transaction fails.
    pub fn recovery_intents(&self) -> Result<Vec<RecoveryClaim>> {
        self.store.transact(|db| store::recovery_intents(db))
    }

    /// Settle a legacy recovery claim after cleanup completes or fails.
    ///
    /// # Errors
    ///
    /// Returns an error if the claim is invalid, durable artifacts remain, or the store transaction fails.
    pub fn finish_recovery(&self, claim: RecoveryClaim, result: CleanupResult) -> Result<()> {
        self.store.transact(|db| {
            let vm = claim.vm;
            let now = utc(self.clock.now())?;
            if result == CleanupResult::Unconfirmed {
                ensure!(db.execute("UPDATE activity SET cleanup_confirmed=0 WHERE id=?2
                    AND EXISTS(SELECT 1 FROM vm_instances WHERE id=?1 AND state=3 AND cleanup_id=?2)",
                    params![vm, claim.activity_id])? == 1, "invalid recovery intent");
                return Ok(());
            }
            Self::require_legacy_cleanup(db, vm)?;
            store::record_recovered(db, claim, now)
        })
    }

    fn require_legacy_cleanup(db: &Connection, vm: Id) -> Result<()> {
        ensure!(
            store::count(
                db,
                "SELECT count(*) FROM vm_generations WHERE vm_id=?1",
                [vm]
            )? == 0,
            "durable VM cleanup requires custody"
        );
        Ok(())
    }

    /// Run once after open, under the store's supervisor lock, before the
    /// foreground exposes tools. Returns false if the turn could not start.
    ///
    /// # Errors
    ///
    /// Returns an error if locks are poisoned or store cleanup queries fail.
    pub fn sweep_once(&self, runtime: &CandidateRuntime<'_>) -> Result<bool> {
        self.sweep_with(runtime, &ClosedCustody)
    }

    /// Run periodic turns after the startup sweep. The caller owns the task
    /// and joins it during drain. UTC is sampled inside each claim transaction.
    ///
    /// # Errors
    ///
    /// Returns an error if the reaper loop encounters a fatal error.
    pub async fn run_reaper(
        &self,
        runtime: &CandidateRuntime<'_>,
        ticks: &mut impl ReaperTick,
        shutdown: &Shutdown,
    ) -> Result<()> {
        self.run_reaper_with(runtime, &ClosedCustody, ticks, shutdown)
            .await
    }

    pub(crate) async fn run_reaper_with(
        &self,
        runtime: &(impl ReaperRuntime + Sync),
        custody: &(impl ArtifactCustody + Sync),
        ticks: &mut impl ReaperTick,
        shutdown: &Shutdown,
    ) -> Result<()> {
        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => return Ok(()),
                more = ticks.next_tick() => {
                    if !more {
                        return Ok(());
                    }
                    // Recoverable store settlement failures keep claims armed
                    // and retry on the next tick rather than ending the reaper.
                    if self.sweep_with(runtime, custody).is_err()
                        && let Ok(mut gate) = self.gate.lock()
                    {
                        gate.custody_uncertain = true;
                    }
                }
            }
        }
    }

    fn sweep_static_recovery_claims(
        &self,
        runtime: &impl ReaperRuntime,
        reserved: &mut bool,
        uncertain: &mut bool,
    ) -> Result<bool> {
        // Committed static generations settle without any deletion route.
        // Unproven release keeps them recovering, which fences launches.
        let claims = self
            .store
            .transact(|db| store::static_vm::recovery_claims(db))?;
        for claim in claims {
            if !*reserved && self.schedule.lock().unwrap().yield_between_items() {
                return Ok(true);
            }
            let start = self.clock.now().monotonic;
            let released = start
                .checked_add(STATIC_RELEASE_BUDGET)
                .is_some_and(|deadline| {
                    runtime.with_static_release(claim, deadline, &mut || {
                        self.store
                            .transact(|db| {
                                let now = self.clock.now();
                                if now.monotonic >= deadline {
                                    return Ok(false);
                                }
                                store::static_vm::settle_recovery(db, claim, true, utc(now)?)
                            })
                            .unwrap_or(false)
                    })
                });
            if !released {
                *uncertain |= self
                    .store
                    .transact(|db| {
                        store::static_vm::settle_recovery(db, claim, false, utc(self.clock.now())?)
                    })
                    .is_err();
            }
            if *reserved {
                self.schedule.lock().unwrap().ordinary_owed = false;
                *reserved = false;
            }
        }
        Ok(false)
    }

    pub(crate) fn sweep_with(
        &self,
        runtime: &impl ReaperRuntime,
        custody: &impl ArtifactCustody,
    ) -> Result<bool> {
        let mut schedule = self.schedule.lock().unwrap();
        if schedule.yield_to_vault() {
            return Ok(false);
        }
        let mut reserved = schedule.ordinary_owed;
        let target = schedule.target;
        let lock = self.sweeps.try_lock();
        if reserved {
            // An owed tick arriving during a vault item owns the next grant.
            schedule.handoff = false;
        }
        drop(schedule);
        let mut sweeps = match lock {
            Ok(sweeps) => sweeps,
            Err(TryLockError::WouldBlock) if reserved => self
                .sweeps
                .lock()
                .map_err(|_| anyhow::anyhow!("VM reaper unavailable"))?,
            Err(TryLockError::WouldBlock) => return Ok(false),
            Err(TryLockError::Poisoned(_)) => anyhow::bail!("VM reaper unavailable"),
        };
        let (mut items, mut uncertain) = {
            let mut gate = self
                .gate
                .lock()
                .map_err(|_| anyhow::anyhow!("VM gate unavailable"))?;
            gate.custody_uncertain = true;
            self.claim_expired_with(&mut gate, |db, _| {
                let mut items = store::cleanup_kinds(db)?
                    .into_iter()
                    .map(|kind| store::cleanup_work(db, kind))
                    .collect::<Result<Vec<_>>>()?
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>();
                sweeps.prepare(db, &mut items)?;
                Ok((items, store::legacy_cleanup_uncertain(db)?))
            })?
        };
        if reserved && target.is_some() {
            items.sort_by_key(|work| work.kind.vm() == target);
        }
        for work in items {
            if !reserved && self.schedule.lock().unwrap().yield_between_items() {
                // Keep custody uncertain until a complete ordinary turn.
                // The unprocessed claims are already durable.
                return Ok(true);
            }
            if !sweeps.due(work.kind, self.clock.now().monotonic) {
                uncertain = true;
                continue;
            }
            if let Ok(confirmed) =
                self.reconcile_cleanup(&mut sweeps, &work, runtime, custody, None)
            {
                uncertain |= !confirmed;
            } else {
                // A failing check or claim fails closed for this item only:
                // its transaction rolled back before any disposal, its
                // claim stays durable and backs off, and custody stays
                // uncertain. Later items still get this turn.
                tracing::warn!(target: "arxd::vm::controller", "VM reaper item check failed; claim kept for retry");
                sweeps.settle(&work, self.clock.now().monotonic, false);
                uncertain = true;
            }
            if reserved {
                self.schedule.lock().unwrap().ordinary_owed = false;
                reserved = false;
            }
        }
        if self.sweep_static_recovery_claims(runtime, &mut reserved, &mut uncertain)? {
            return Ok(true);
        }
        if reserved {
            self.schedule.lock().unwrap().ordinary_owed = false;
        }
        uncertain |= self.store.transact(|db| store::static_vm::recovering(db))?;
        let mut gate = self
            .gate
            .lock()
            .map_err(|_| anyhow::anyhow!("VM gate unavailable"))?;
        gate.custody_uncertain = uncertain || gate.untouched_clone.is_some();
        Ok(true)
    }

    /// The waiter that prompted a yield can finish its handoff. A new vault
    /// job waits behind the reserved ordinary turn.
    pub(crate) fn prioritize_vault_sweep(
        &self,
        vm: Id,
        acquisition_budget: Duration,
        custody_budget: Duration,
    ) -> VaultSweepPriority<'_> {
        let mut schedule = self.schedule.lock().unwrap();
        schedule.vault_ready = true;
        schedule.target = Some(vm);
        VaultSweepPriority {
            schedule: &self.schedule,
            acquisition_deadline: self.clock.now().monotonic + acquisition_budget,
            custody_budget,
            custody_deadline: None,
            retry_at: None,
        }
    }

    pub(crate) fn sweep_vault_test(
        &self,
        vm: Id,
        runtime: &CandidateRuntime<'_>,
        turn: &mut VaultSweepPriority<'_>,
        fenced: &AtomicBool,
    ) -> Result<Option<VaultTestCleanup>> {
        self.sweep_vault_test_with(vm, runtime, &ClosedCustody, turn, fenced)
    }

    pub(crate) fn sweep_vault_test_with(
        &self,
        vm: Id,
        runtime: &impl ReaperRuntime,
        custody: &impl ArtifactCustody,
        turn: &mut VaultSweepPriority<'_>,
        fenced: &AtomicBool,
    ) -> Result<Option<VaultTestCleanup>> {
        use VaultTestCleanup::{Confirmed, Inconclusive, Unconfirmed};

        let waiting_until = turn.custody_deadline.unwrap_or(turn.acquisition_deadline);
        let now = self.clock.now().monotonic;
        if fenced.load(Ordering::SeqCst) || now >= waiting_until {
            return Ok(Some(Inconclusive));
        }
        if turn.retry_at.is_some_and(|retry| now < retry) {
            return Ok(None);
        }
        let mut schedule = self.schedule.lock().unwrap();
        schedule.vault_ready = true;
        if schedule.ordinary_owed && !schedule.handoff {
            return Ok(None);
        }
        let mut sweeps = match self.sweeps.try_lock() {
            Ok(sweeps) => sweeps,
            Err(TryLockError::WouldBlock) => return Ok(None),
            Err(TryLockError::Poisoned(_)) => anyhow::bail!("VM reaper unavailable"),
        };
        let now = self.clock.now().monotonic;
        if fenced.load(Ordering::SeqCst) || now >= waiting_until {
            return Ok(Some(Inconclusive));
        }
        schedule.handoff = false;
        drop(schedule);
        let deadline = *turn
            .custody_deadline
            .get_or_insert(now + turn.custody_budget);
        let work = self.store.transact(|db| {
            let now = utc(self.clock.now())?;
            match store::vault_test_expiry(db, vm, now)? {
                Some(claim) => store::cleanup_work(db, claim.into()),
                None => Ok(None),
            }
        })?;
        let Some(mut work) = work else {
            let confirmed = self.vault_test_released(vm)? && self.clock.now().monotonic < deadline;
            return Ok(Some(if confirmed { Confirmed } else { Inconclusive }));
        };
        let now = self.clock.now().monotonic;
        if now >= deadline {
            return Ok(Some(Inconclusive));
        }
        if let Some(retry) = sweeps.retry_at(work.kind).filter(|retry| now < *retry) {
            return Ok(turn.defer_until(Some(retry), deadline));
        }
        sweeps.observe_worker(&mut work);
        let confirmed =
            self.reconcile_cleanup(&mut sweeps, &work, runtime, custody, Some(deadline))?;
        if !confirmed {
            self.gate
                .lock()
                .map_err(|_| anyhow::anyhow!("VM gate unavailable"))?
                .custody_uncertain = true;
        }
        if confirmed && self.vault_test_released(vm)? {
            return Ok(Some(if self.clock.now().monotonic < deadline {
                Confirmed
            } else {
                Unconfirmed
            }));
        }
        if self.clock.now().monotonic >= deadline {
            return Ok(Some(Unconfirmed));
        }
        Ok(turn.defer_until(sweeps.retry_at(work.kind), deadline))
    }

    fn reconcile_cleanup(
        &self,
        sweeps: &mut Sweeps,
        work: &reaper::CleanupWork,
        runtime: &impl ReaperRuntime,
        custody: &impl ArtifactCustody,
        deadline: Option<Instant>,
    ) -> Result<bool> {
        let now = || self.clock.now().monotonic;
        // The scheduler shares this path with vault cleanup. Re-read the
        // exact claim before using an owner response or asking for takeover.
        let pending_release = self
            .store
            .transact(|db| store::native::recovery::requires_release(db, work.kind))?;
        let (released, finish_by) = reaper::release(
            work,
            runtime,
            deadline,
            pending_release,
            |cutoff| custody.release_orphan(work, cutoff, &|| self.clock.now()),
            now,
        );
        if pending_release {
            // Allow even a lost acknowledgement to settle the release turn,
            // but take no disposal action on this turn's old view.
            let pending = self
                .store
                .transact(|db| store::native::recovery::requires_release(db, work.kind))?;
            sweeps.settle(work, now(), !pending);
            return Ok(false);
        }
        if released
            && work.accounted
            && !self
                .store
                .transact(|db| store::claim_disposal(db, work, utc(self.clock.now())?))?
        {
            return Ok(false);
        }
        let outcome = reaper::dispose(work, custody, released, finish_by, now);
        let Ok(confirmed) = self
            .store
            .transact(|db| store::settle_cleanup(db, work, utc(self.clock.now())?, outcome))
        else {
            sweeps.settle(work, self.clock.now().monotonic, false);
            return Ok(false);
        };
        if work.release_only && outcome.released {
            sweeps.clear_retry(work.kind);
        } else {
            sweeps.settle(work, self.clock.now().monotonic, confirmed);
        }
        Ok(confirmed)
    }

    #[cfg(test)]
    pub(crate) fn hold_sweeps_for_test(&self, wait: impl FnOnce()) {
        let _lock = self.sweeps.lock().unwrap();
        wait();
    }
}
