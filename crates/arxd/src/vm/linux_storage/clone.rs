//! Linked TEST clone reservation and guarded allocation of its disk slot.
//! The shared VM reservation remains authoritative for the entire clone. The
//! Linux journal separately fences the physical disk slot through recovery.

use super::preparation;
use crate::vm::{
    ArtifactEvidence, Clock, CloneAdmission, DiskClaim, HostObservation, Id, OperationRef,
    PairSlots, PendingOperation, Refusal, Request, Resources, VmController,
    template::linux_prepare::PreparedClone,
};
use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use writer::{Allocation, CloneLayout, Denied, StorageEffects, StorageWriter, WriterEpoch};

#[path = "enrollment.rs"]
pub(super) mod enrollment;
#[path = "writer.rs"]
pub(super) mod writer;

pub(super) enum StorageAdmission<'held, C> {
    Existing(OperationRef),
    Fresh(Box<ReservedClone<'held, C>>),
}

pub(super) struct ReservedClone<'held, C> {
    controller: &'held VmController<C>,
    worker: PendingOperation,
    slots: PairSlots,
    operation: OperationRef,
    disk: DiskClaim,
    golden_disk: Id,
    layout: CloneLayout,
    epoch: WriterEpoch,
}

impl<G: StorageEffects> StorageWriter<'_, G> {
    /// Check scoped capacity after replay lookup and under the same ledger
    /// transaction as shared disk accounting and reservation. The held writer
    /// prevents the Linux charge from changing between the two ledger reads.
    pub(super) fn reserve_clone<'a, C: Clock>(
        &self,
        controller: &'a VmController<C>,
        request: Request<'_>,
        mut host: HostObservation,
        resources: Resources,
        (golden, proof): (PairSlots, [ArtifactEvidence; 2]),
        layout: CloneLayout,
    ) -> Result<Result<StorageAdmission<'a, C>, Refusal>> {
        ensure!(
            std::ptr::eq(self.store, controller.compose_store()),
            Denied(Refusal::CleanupUnconfirmed)
        );
        let clear = self.charged_bytes()? == 0;
        let disk = request.disk;
        let mut metadata = None;
        let epoch = self.epoch();
        let admission = controller.admit_linked_clone_observing(
            request,
            resources,
            golden,
            proof,
            |policy, clock| {
                host.capacity = if clear
                    && proof.map(|artifact| artifact.pin) == self.enrollment.golden_pins
                    && self.check_live().is_ok()
                    && self.guard.check_admission().is_ok()
                {
                    self.held
                        .verify_golden_pair(golden, proof)
                        .ok()
                        .and_then(|()| {
                            let capacity = self.enrollment.capacity(
                                self.held,
                                policy,
                                layout.objects(),
                                || clock.now().monotonic,
                            );
                            self.check_live().ok()?;
                            let (capacity, permit) = capacity.ok()?;
                            if let Some(bytes) = disk.total() {
                                self.guard.check_headroom(bytes, layout.objects()).ok()?;
                            }
                            metadata = Some(permit);
                            Some(capacity)
                        })
                } else {
                    None
                };
                host
            },
            |worker, slots, operation| {
                self.check(epoch)?;
                self.guard
                    .bind_reservation(epoch, reservation_allocation(worker, slots, operation))?;
                self.check(epoch)
            },
        )?;
        drop(metadata);
        let reserved = match admission {
            Err(reason) => return Ok(Err(reason)),
            Ok(CloneAdmission::Existing(operation)) => {
                return Ok(Ok(StorageAdmission::Existing(operation)));
            }
            Ok(CloneAdmission::Fresh(_, slots, worker, operation)) => ReservedClone {
                controller,
                worker,
                slots,
                operation,
                disk,
                golden_disk: golden.disk.key,
                epoch,
                layout,
            },
        };
        Ok(Ok(StorageAdmission::Fresh(Box::new(reserved))))
    }
}

fn reservation_allocation(
    worker: &PendingOperation,
    slots: PairSlots,
    operation: OperationRef,
) -> Allocation {
    Allocation {
        operation: operation.id,
        generation: slots.disk.generation,
        key: slots.disk.key,
        vars: slots.vars.key,
        activity: worker.activity_id(),
    }
}

impl<C: Clock> ReservedClone<'_, C> {
    pub(super) fn allocation(&self) -> Allocation {
        reservation_allocation(&self.worker, self.slots, self.operation)
    }

    pub(super) fn while_authorized<T>(
        &self,
        enrollment: &enrollment::Enrollment<'_>,
        held: &dyn enrollment::EnrollmentEvidence,
        remaining_inodes: impl FnOnce(&Connection) -> Result<u64>,
        effect: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<Result<T, Refusal>> {
        let mut metadata = None;
        let result = self.controller.with_linked_clone_effect(
            &self.worker,
            self.operation.id,
            self.slots,
            self.disk,
            |db, policy, clock| {
                let remaining = remaining_inodes(db).ok()?;
                let (capacity, permit) = enrollment
                    .capacity(held, policy, remaining, || clock.now().monotonic)
                    .ok()?;
                metadata = Some(permit);
                Some(capacity)
            },
            effect,
        );
        drop(metadata);
        match result {
            Err(error) => {
                if let Some(denial) = error.downcast_ref::<Denied>() {
                    return Ok(Err(denial.0));
                }
                Err(error)
            }
            outcome => outcome,
        }
    }

    fn check_before_effect(
        &self,
        writer: &StorageWriter<'_, impl StorageEffects>,
    ) -> Result<Result<(), Refusal>> {
        if !std::ptr::eq(writer.store, self.controller.compose_store()) {
            return Ok(Err(Refusal::CleanupUnconfirmed));
        }
        if let Err(error) = writer.check(self.epoch) {
            if let Some(denial) = error.downcast_ref::<Denied>() {
                return Ok(Err(denial.0));
            }
            return Err(error);
        }
        self.while_authorized(
            writer.enrollment,
            writer.held,
            |_| Ok(self.layout.objects()),
            |db| writer.check_in(db, self.epoch),
        )
    }

    fn run_effect<'a, G: StorageEffects, T>(
        &self,
        writer: &mut StorageWriter<'a, G>,
        remaining_inodes: u64,
        effect: impl FnOnce(&mut StorageWriter<'a, G>, &Connection) -> Result<T>,
    ) -> Result<T> {
        ensure!(
            std::ptr::eq(writer.store, self.controller.compose_store()),
            Denied(Refusal::CleanupUnconfirmed)
        );
        writer.check(self.epoch)?;
        self.while_authorized(
            writer.enrollment,
            writer.held,
            |_| Ok(remaining_inodes),
            |db| {
                writer.check_in(db, self.epoch)?;
                effect(writer, db)
            },
        )?
        .map_err(|reason| Denied(reason).into())
    }

    /// Attach the scope before the preparation runner may create its slot.
    pub(super) fn begin_preparation<'a, 'w, G: preparation::PreparedStorage>(
        &'a self,
        writer: &'a StorageWriter<'w, G>,
        now: i64,
    ) -> Result<preparation::PreparationSession<'a, 'w, G>> {
        ensure!(
            self.layout == CloneLayout::Prepared,
            Denied(Refusal::Invalid)
        );
        self.check_before_effect(writer)?.map_err(Denied)?;
        let allocation = self.allocation();
        let charge = self.disk.total().ok_or(Denied(Refusal::Disk))?;
        writer.plan_preparation(self.epoch, allocation, charge)?;
        Ok(
            preparation::PreparationSession::new(writer, allocation, now).with_authorizer(
                move |checkpoint, edge| {
                    self.while_authorized(
                        writer.enrollment,
                        writer.held,
                        |db| preparation::remaining_inodes(db, writer, allocation, checkpoint),
                        edge,
                    )?
                    .map_err(|reason| Denied(reason).into())
                },
            ),
        )
    }

    /// Admit the verified pair without releasing its charge. The durable
    /// preparation state cannot be recovered as a flat-writer allocation.
    pub(super) fn finish_preparation<G: preparation::PreparedStorage>(
        &self,
        writer: &StorageWriter<'_, G>,
        session: &preparation::PreparationSession<'_, '_, G>,
        media: &PreparedClone,
        evidence: [ArtifactEvidence; 2],
        seed: crate::vm::paths::ArtifactPin,
    ) -> Result<Result<(), Refusal>> {
        ensure!(
            session.matches(writer, self.allocation()),
            Denied(Refusal::CleanupUnconfirmed)
        );
        let (request, golden) = self.controller.linked_clone_origin(&self.worker)?;
        let (policy, clock) = self.controller.linux_test_context();
        self.while_authorized(
            writer.enrollment,
            writer.held,
            |_| Ok(0),
            |db| {
                writer.check_in(db, self.epoch)?;
                // The producer matched both headers while checking the enrolled backing
                // pin. Settlement below verifies the same output pins under custody.
                let backing = writer.enrollment.golden_disk_path(self.golden_disk);
                ensure!(
                    media.matches_first_boot(
                        session.key(),
                        &backing,
                        [
                            writer.enrollment.golden_pins[0],
                            evidence[0].pin,
                            evidence[1].pin
                        ],
                    ),
                    Denied(Refusal::CleanupUnconfirmed)
                );
                ensure!(
                    media.fits_first_boot(policy.disk_cap, self.disk.images),
                    Denied(Refusal::Disk)
                );
                session.finish(db, self.slots, evidence, Some(seed), || {
                    let now = clock.now();
                    ensure!(
                        now.monotonic < self.worker.deadline(),
                        Denied(Refusal::Expired)
                    );
                    ensure!(
                        (0..=crate::vm::MAX_UTC_MS).contains(&now.utc_ms)
                            && db
                                .query_row(
                                    "SELECT v.expires_ms FROM vm_instances v
                             JOIN vm_operations o ON o.vm=v.id
                             WHERE o.operation_id=?1 AND o.activity_id=?2 AND o.status=0",
                                    params![self.operation.id, self.worker.activity_id()],
                                    |row| row.get::<_, i64>(0),
                                )
                                .optional()?
                                .is_some_and(|expires| now.utc_ms < expires),
                        Denied(Refusal::Expired)
                    );
                    Ok(now.utc_ms)
                })?;
                crate::store::vm::linux_committed::proof::publish(
                    db,
                    self.operation.id,
                    self.worker.activity_id(),
                    request,
                    golden,
                    self.disk,
                    seed,
                )
            },
        )
    }

    /// Materialize only the reserved disk slot. The journal commits the full
    /// charge before create, then the new object's identity before any write.
    /// A partial write or a failed check leaves the allocation recoverable.
    pub(super) fn allocate_disk(
        &self,
        writer: &mut StorageWriter<'_, impl StorageEffects>,
        data: &[u8],
    ) -> Result<()> {
        ensure!(self.layout == CloneLayout::Flat, Denied(Refusal::Invalid));
        ensure!(
            !data.is_empty() && u64::try_from(data.len())? <= self.disk.images,
            Denied(Refusal::Disk)
        );
        self.check_before_effect(writer)?.map_err(Denied)?;
        let allocation = self.allocation();
        let charge = self.disk.total().ok_or(Denied(Refusal::Disk))?;
        writer.plan(self.epoch, allocation, charge)?;

        let (staged, identity) = self.run_effect(writer, 1, |writer, db| {
            writer.stage(db, self.epoch, allocation)
        })?;
        writer.identify(self.epoch, allocation, identity)?;
        writer.intend_publish(self.epoch, allocation, identity)?;
        self.run_effect(writer, 0, |writer, db| {
            writer.publish(db, self.epoch, allocation, staged, identity)
        })?;
        self.run_effect(writer, 0, |writer, db| {
            writer.write(db, self.epoch, allocation, identity, data)
        })
    }
}

/// Storage half of the installed single clone admission transaction. `reserve` re-checks the
/// writer epoch held since before the VM gate and writes no durable row itself.
#[cfg(any(test, target_os = "linux"))]
pub(super) struct InstalledReservation<'r, 'w, G> {
    writer: &'r StorageWriter<'w, G>,
    charge: u64,
}

#[cfg(any(test, target_os = "linux"))]
impl<'r, 'w, G: StorageEffects> InstalledReservation<'r, 'w, G> {
    pub(super) fn new(writer: &'r StorageWriter<'w, G>, charge: u64) -> Self {
        Self { writer, charge }
    }

    fn reserve_in(&self, db: &Connection, allocation: Allocation) -> Result<writer::ClaimScope> {
        let epoch = self.writer.epoch();
        self.writer.check_in(db, epoch)?;
        let scope = self.writer.guard.select_scope(allocation)?;
        self.writer.guard.check_scope(allocation, scope)?;
        self.writer.guard.check_empty_plan(scope)?;
        self.writer
            .guard
            .check_headroom(self.charge, CloneLayout::Prepared.objects())?;
        self.writer.guard.bind_reservation(epoch, allocation)?;
        self.writer.check_in(db, epoch)?;
        Ok(scope)
    }
}

#[cfg(any(test, target_os = "linux"))]
impl<G: StorageEffects> crate::store::vm::installed_linux::InstalledStorageAdmission
    for InstalledReservation<'_, '_, G>
{
    fn held(&self) -> crate::store::vm::installed_linux::HeldWriterEpoch {
        let epoch = self.writer.epoch();
        crate::store::vm::installed_linux::HeldWriterEpoch {
            journal: self.writer.enrollment.journal_binding(),
            binding: epoch.binding,
            epoch: epoch.number,
        }
    }

    fn reserve(
        &self,
        db: &Connection,
        reserved: crate::store::vm::installed_linux::StorageAllocation,
    ) -> Result<Result<crate::store::vm::installed_linux::StorageScopeCustody, Refusal>> {
        let allocation = Allocation {
            operation: reserved.operation,
            generation: reserved.generation,
            activity: reserved.activity,
            vars: reserved.vars_key,
            key: reserved.disk_key,
        };
        let scope = match self.reserve_in(db, allocation) {
            Ok(scope) => scope,
            Err(error) => match error.downcast_ref::<Denied>() {
                Some(denied) => return Ok(Err(denied.0)),
                None => return Err(error),
            },
        };
        Ok(Ok(crate::store::vm::installed_linux::StorageScopeCustody {
            id: scope.id,
            gid: scope.gid,
            anchor: scope.anchor,
            baseline_objects: i64::try_from(scope.baseline_objects)?,
            baseline_bytes: i64::try_from(scope.baseline_bytes)?,
        }))
    }
}

/// Re-open an installed reservation committed by the single admission transaction at its
/// exact durable key and resume at `begin_preparation`, never planning it again. Only a row
/// with no recorded member resumes (every member is journaled before its effect); anything
/// else belongs to recovery. Each guarded edge holds a fresh grant token through its syscall.
#[cfg(any(test, target_os = "linux"))]
pub(super) fn begin_admitted_preparation<'a, 'w, G: preparation::PreparedStorage, T>(
    writer: &'a StorageWriter<'w, G>,
    allocation: Allocation,
    now: i64,
    grant: impl Fn() -> Result<T> + 'a,
) -> Result<preparation::PreparationSession<'a, 'w, G>> {
    let epoch = writer.epoch();
    let admitted = writer.store.read_only(|db| {
        writer.check_in(db, epoch)?;
        Ok(db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM linux_test_allocation_v1 a
                   JOIN linux_test_scope_v1 s ON s.id=a.scope_id AND s.journal=?7
                   JOIN linux_test_preparation_v1 p ON p.scope_id=a.scope_id AND p.progress=0
                  WHERE a.singleton=1 AND a.operation=?1 AND a.generation=?2 AND a.activity_id=?3
                    AND a.object_key=?4 AND a.vars_key=?5 AND a.writer_epoch<=?6
                    AND a.state='preparing' AND a.identity IS NULL AND a.recovering=0
                    AND a.held_generation=a.generation AND p.root IS NULL AND p.slot IS NULL
                    AND p.seed IS NULL AND p.vars IS NULL AND p.disk IS NULL)",
                params![
                    allocation.operation,
                    allocation.generation,
                    allocation.activity,
                    allocation.key,
                    allocation.vars,
                    epoch.number,
                    writer.enrollment.journal_binding(),
                ],
                |row| row.get::<_, bool>(0),
            )
            .optional()?
            .unwrap_or(false))
    })?;
    ensure!(admitted, Denied(Refusal::CleanupUnconfirmed));
    Ok(
        preparation::PreparationSession::new(writer, allocation, now).with_authorizer(
            move |_, edge| {
                let token = grant().map_err(|_| Denied(Refusal::Shutdown))?;
                writer.check_live()?;
                let result = writer.store.transact(|db| {
                    writer.check_in(db, epoch)?;
                    edge(db)
                });
                drop(token);
                result
            },
        ),
    )
}

#[cfg(test)]
mod tests;
