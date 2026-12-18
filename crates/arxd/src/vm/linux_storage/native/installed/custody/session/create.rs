//! One installed create holds turnover exclusion, never the database mutex, across exchanges.
#![forbid(unsafe_code)]

mod stage;
#[cfg(test)]
mod tests;
pub(super) mod turnover;
use super::{
    super::journal::GrantRecord,
    Allocation, ClaimScope, CloneGrantSource, Custody, PublishedWriter, Selection, Session,
    StorageTx, SupervisorJournal, Target, UNCONFIRMED, active_grant, held_target,
    helper::effect_wire::{Effect, ProbeCheck, Reply, UNASSIGNED, Work},
    no_open_attempt,
};
use crate::{
    service::linux_test_installed::runtime::CreateAuthority,
    store::vm::{
        VmStore,
        installed_linux::{
            CreateSession, HeldWriterEpoch, InstalledStorageAdmission, PreparedCloneCustody,
            StorageAllocation, StorageScopeCustody,
        },
    },
    vm::{
        ArtifactEvidence, DiskClaim, InstalledCreatePlan, PairSlots, Refusal,
        linux_storage::clone::writer::load_claim,
    },
};
use anyhow::{Result, ensure};
use rusqlite::{Connection, params};
use std::{
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

pub(in super::super) struct Input {
    pub(in super::super) store: Arc<VmStore>,
    pub(in super::super) disk: DiskClaim,
    pub(in super::super) golden: (PairSlots, [ArtifactEvidence; 2]),
}

pub(in super::super) struct Admission {
    input: Input,
    published: PublishedWriter,
    session: Session,
    grant: GrantRecord,
    reserved: OnceLock<StorageAllocation>,
    sealed: OnceLock<PreparedCloneCustody>,
    complete: AtomicBool,
    _gate: tokio::sync::OwnedMutexGuard<()>,
}

pub(super) fn available(db: &Connection, claim: ClaimScope, probe: ClaimScope) -> Result<bool> {
    Ok(claim.id != probe.id
        && claim.anchor != probe.anchor
        && claim.gid != probe.gid
        && !db.query_row(
            "SELECT EXISTS(SELECT 1 FROM linux_test_scope_v1
          WHERE id=?1 OR gid=?2 OR anchor=?3)",
            params![claim.id, claim.gid, claim.anchor],
            |r| r.get::<_, bool>(0),
        )?)
}

impl Custody<'_> {
    pub(super) fn admit(
        &mut self,
        session: &mut Session,
        input: Input,
        authority: &CreateAuthority,
        by: Instant,
    ) -> Result<Arc<Admission>> {
        let gate = self.store.storage_admission()?;
        let (installed, _) = self.installed.ok_or(UNCONFIRMED)?;
        let journal = session.binding.journal;
        ensure!(
            std::ptr::eq(self.store, Arc::as_ptr(&input.store))
                && input.golden.0.disk.generation == installed.golden_generation
                && input.golden.1.map(|item| item.pin) == self.enrollment.golden_pins,
            UNCONFIRMED
        );
        self.store.read_only(|db| {
            session.binding.check(db)?;
            no_open_attempt(db)?;
            ensure!(held_target(db, journal)?.is_none(), UNCONFIRMED);
            Ok(())
        })?;
        let mut selected = None;
        for index in 0..16 {
            // Discovery can block. Never carry the release locks into it.
            drop(authority.hold(None, by)?);
            let Some(scope) = self.manager.claim_scope(index, by)? else {
                break;
            };
            if scope.gid != installed.gid
                && self
                    .store
                    .read_only(|db| available(db, scope, self.probe))?
            {
                selected = Some(scope);
                break;
            }
        }
        let target = Target {
            scope: selected.ok_or(UNCONFIRMED)?,
            allocation: None,
        };
        if session.target != target || self.slot.is_vacant() {
            // ADR 0100 X06 contract 3: exclusive before the turnover takes `current`, until
            // the successor's set completes or fails.
            let published = self.published;
            let _exclusive = published.turn(by)?;
            let turnover = turnover::Turnover::withdraw(published, session.binding, authority, by)?;
            *session = self.activate(target, None, Selection::Admission(&turnover), by, None)?;
        }
        let grant = self
            .store
            .read_only(|db| active_grant(&SupervisorJournal(self.store), db, session))?;
        let bytes = input.disk.total().ok_or(UNCONFIRMED)?;
        grant
            .pin
            .assignment
            .limits
            .check_headroom(target.scope, bytes, 4)?;
        ensure!(
            grant.facts.peak.live_objects >= 4 && grant.facts.peak.charged_bytes >= bytes,
            UNCONFIRMED
        );
        let work = Work {
            effect: Effect::InspectProbe {
                check: ProbeCheck::Admission { bytes, objects: 4 },
            },
            allocation: UNASSIGNED,
            grant: grant.facts,
            owner: None,
            prepared: None,
        };
        // Reused writers bypass turnover. Fence their probe too, including the
        // final socket send after waiting for writability. No SQLite lock spans IPC.
        let _held = authority.hold(None, by)?;
        ensure!(
            self.slot
                .current_mut()?
                .perform_guarded(session.activation, work, None, by, || {
                    authority.check_open(by)
                })?
                == Reply::Complete,
            UNCONFIRMED
        );
        Ok(Arc::new(Admission::new(
            input,
            self.published.clone(),
            session,
            &grant,
            gate,
        )))
    }

    pub(super) fn prepare_installed(
        &mut self,
        session: &mut Session,
        admission: &Admission,
        plan: &InstalledCreatePlan,
        grants: &CloneGrantSource,
        by: Instant,
    ) -> Result<PreparedCloneCustody> {
        ensure!(
            session.activation == admission.session.activation
                && session.target == admission.session.target
                && std::ptr::eq(self.store, Arc::as_ptr(&admission.input.store)),
            UNCONFIRMED
        );
        let claim = self.store.read_only(|db| admission.committed(db, plan))?;
        let guard = grants().ok_or(UNCONFIRMED)?;
        let edge = guard
            .edge(plan.owned_vm.vm_id, claim.operation, by)
            .ok_or(UNCONFIRMED)?;
        let link = self.slot.current_mut()?;
        self.manager
            .bind_clone(link, &session.activation, claim, edge.deadline())?;
        ensure!(edge.is_live(), UNCONFIRMED);
        session.target.allocation = Some(claim);
        self.slot.bound(session.target)?;
        let link = self.slot.current_mut()?;
        let guard = grants().ok_or(UNCONFIRMED)?;
        let edge = guard
            .edge(plan.owned_vm.vm_id, claim.operation, by)
            .ok_or(UNCONFIRMED)?;
        let inputs = self
            .manager
            .media(link, &session.activation, claim, edge.deadline())?;
        let backing = self
            .enrollment
            .golden_disk_path(admission.input.golden.0.disk.key);
        inputs.check(
            plan,
            admission.input.golden.1.map(|e| e.pin),
            &backing,
            edge.deadline(),
        )?;
        ensure!(edge.is_live(), UNCONFIRMED);
        let sealed = stage::prepare(admission, claim, inputs, |journal| {
            let grant = grants().ok_or(UNCONFIRMED)?;
            let edge = grant
                .edge(plan.owned_vm.vm_id, claim.operation, by)
                .ok_or(UNCONFIRMED)?;
            super::requests::dispatch(
                self.store,
                session,
                link,
                journal,
                edge.deadline(),
                Some(&edge),
            )
        })?;
        admission.sealed.set(sealed).map_err(|_| UNCONFIRMED)?;
        Ok(sealed)
    }
}

impl Admission {
    pub(super) fn new(
        input: Input,
        published: PublishedWriter,
        session: &Session,
        grant: &GrantRecord,
        gate: tokio::sync::OwnedMutexGuard<()>,
    ) -> Self {
        Self {
            input,
            published,
            session: *session,
            grant: *grant,
            reserved: OnceLock::new(),
            sealed: OnceLock::new(),
            complete: AtomicBool::new(false),
            _gate: gate,
        }
    }

    fn check(&self, db: &Connection, allocation: Option<Allocation>) -> Result<()> {
        let binding = self.session.binding;
        ensure!(
            self.published.get()? == binding
                && self.session.activation.epoch == binding.epoch.number
                && self.session.activation.previous_boot.is_none()
                && self.session.activation.cleanup.is_none(),
            UNCONFIRMED
        );
        no_open_attempt(db)?;
        let leases = SupervisorJournal(&self.input.store);
        let mut expected = self.grant;
        expected.pin.assignment.allocation = allocation;
        expected.bound_writer_epoch = allocation.map(|_| binding.epoch.number);
        let mut session = self.session;
        session.target.allocation = allocation;
        ensure!(
            active_grant(&leases, db, &session)? == expected
                && leases.next_generation(StorageTx::within(db), binding.journal)?
                    == expected.pin.generation.checked_add(1).ok_or(UNCONFIRMED)?,
            UNCONFIRMED
        );
        let (slots, proof) = self.input.golden;
        ensure!(
            crate::store::vm::evidence_matches(db, slots.disk, proof[0], "sealed")?
                && crate::store::vm::evidence_matches(db, slots.vars, proof[1], "sealed")?,
            UNCONFIRMED
        );
        Ok(())
    }

    fn committed(&self, db: &Connection, plan: &InstalledCreatePlan) -> Result<Allocation> {
        let claim = self.check_plan(db, plan)?;
        stage::checkpoints(db, self.session.target.scope.id, &[])?;
        Ok(claim)
    }

    fn check_plan(&self, db: &Connection, plan: &InstalledCreatePlan) -> Result<Allocation> {
        let saved = self.reserved.get().ok_or(UNCONFIRMED)?;
        ensure!(
            saved.vm == plan.owned_vm.vm_id
                && saved.operation == plan.operation.id
                && saved.generation == plan.owned_vm.generation
                && saved.generation == plan.slots.disk.generation
                && saved.generation == plan.slots.vars.generation
                && saved.activity == plan.operation.receipt.activity_id
                && saved.disk_key == plan.slots.disk.key
                && saved.vars_key == plan.slots.vars.key
                && self.session.target.scope.id == plan.owned_vm.claim
                && self.input.disk == plan.disk,
            UNCONFIRMED
        );
        let claim = allocation(*saved);
        self.preparing(db, claim)?;
        Ok(claim)
    }

    fn preparing(&self, db: &Connection, claim: Allocation) -> Result<()> {
        self.check(db, Some(claim))?;
        let saved = self.reserved.get().ok_or(UNCONFIRMED)?;
        let binding = self.session.binding;
        let held = load_claim(db, claim, binding.journal)?;
        ensure!(
            allocation(*saved) == claim
                && held.scope == self.session.target.scope
                && held.epoch == binding.epoch.number
                && held.state == "preparing"
                && !held.recovering
                && !held.intent
                && held.identity.is_none()
                && db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM linux_test_allocation_v1 a
              JOIN vm_operations o ON a.operation=o.operation_id AND o.activity_id=a.activity_id
              AND o.vm=a.vm AND o.principal=a.principal AND o.status=0
              JOIN vm_disk_claims c ON c.vm=a.vm AND c.activity_id=a.activity_id
              AND c.snapshot IS NULL AND c.persistent=?2 AND c.staging=?3
              JOIN installed_linux_vms v ON v.vm_id=a.vm AND v.claim_scope=a.scope_id
              AND v.create_operation=a.operation AND v.generation=a.generation
              WHERE a.singleton=1 AND a.vm=?1 AND a.held_generation=a.generation
              AND a.flat_cleanup_owner IS NULL)",
                    params![
                        saved.vm,
                        self.input.disk.persistent(),
                        self.input.disk.staging
                    ],
                    |r| r.get::<_, bool>(0)
                )?,
            UNCONFIRMED
        );
        Ok(())
    }
}

fn allocation(saved: StorageAllocation) -> Allocation {
    Allocation {
        operation: saved.operation,
        generation: saved.generation,
        activity: saved.activity,
        vars: saved.vars_key,
        key: saved.disk_key,
    }
}

impl InstalledStorageAdmission for Admission {
    fn reserve(
        &self,
        db: &Connection,
        saved: StorageAllocation,
    ) -> Result<Result<(HeldWriterEpoch, StorageScopeCustody), Refusal>> {
        self.check(db, None)?;
        let binding = self.session.binding;
        let scope = self.session.target.scope;
        ensure!(
            self.grant.pin.assignment.allocation.is_none()
                && self.grant.bound_writer_epoch.is_none()
                && self.session.target.allocation.is_none()
                && held_target(db, binding.journal)?.is_none(),
            UNCONFIRMED
        );
        let claim = allocation(saved);
        SupervisorJournal(&self.input.store).bind(
            StorageTx::within(db),
            self.session.activation.lease,
            binding.epoch,
            claim,
        )?;
        self.check(db, Some(claim))?;
        self.reserved.set(saved).map_err(|_| UNCONFIRMED)?;
        Ok(Ok((
            HeldWriterEpoch {
                journal: binding.journal,
                binding: binding.epoch.binding,
                epoch: binding.epoch.number,
            },
            StorageScopeCustody {
                id: scope.id,
                gid: scope.gid,
                anchor: scope.anchor,
                baseline_bytes: scope.baseline_bytes.try_into()?,
                baseline_objects: scope.baseline_objects.try_into()?,
            },
        )))
    }
}

impl CreateSession for Admission {
    fn verify_prepared(
        &self,
        db: &Connection,
        plan: &InstalledCreatePlan,
        custody: &PreparedCloneCustody,
    ) -> Result<()> {
        ensure!(self.sealed.get() == Some(custody), UNCONFIRMED);
        self.check_plan(db, plan)?;
        stage::checkpoints(
            db,
            self.session.target.scope.id,
            &[
                custody.root,
                custody.slot,
                custody.seed_member,
                custody.vars_member,
                custody.disk_member,
            ],
        )
    }

    fn published(&self) {
        self.complete.store(true, Ordering::Release);
    }
}

impl Drop for Admission {
    fn drop(&mut self) {
        if let Some(saved) = self.reserved.get()
            && !self.complete.load(Ordering::Acquire)
        {
            // Tx 1 rollback leaves an unbound session reusable. Any uncertainty after
            // commit fences it while the turnover gate is still held.
            let rollback = self.input.store.read_only(|db| {
                let record = SupervisorJournal(&self.input.store)
                    .current(StorageTx::within(db), self.session.activation.lease)?;
                Ok(record == self.grant
                    && !db.query_row(
                        "SELECT EXISTS(SELECT 1 FROM linux_test_allocation_v1 WHERE operation=?1)",
                        [saved.operation],
                        |r| r.get::<_, bool>(0),
                    )?)
            });
            if !matches!(rollback, Ok(true)) {
                self.published.fence();
            }
        }
    }
}
