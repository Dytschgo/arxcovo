//! Disk precondition for a linked TEST clone. A matching capacity sample
//! still requires independently established enrollment, writer exclusion,
//! and durable Linux custody before a worker may allocate either slot.

use super::FilesystemObservation;
use crate::vm::{
    ArtifactEvidence, Clock, CloneAdmission, DiskClaim, HostObservation, OperationRef, PairSlots,
    PendingOperation, Refusal, Request, Resources, VmController,
};
use anyhow::Result;

pub(super) enum StorageAdmission<'held, C> {
    Existing(OperationRef),
    Fresh(Box<ReservedClone<'held, C>>),
}

pub(super) struct ReservedClone<'held, C> {
    observation: &'held FilesystemObservation<'held>,
    controller: &'held VmController<C>,
    worker: PendingOperation,
    slots: PairSlots,
    operation: OperationRef,
    disk: DiskClaim,
}

impl FilesystemObservation<'_> {
    /// Check scoped capacity after replay lookup and under the same ledger
    /// transaction as disk accounting and reservation.
    pub(super) fn reserve_clone<'a, C: Clock>(
        &'a self,
        controller: &'a VmController<C>,
        request: Request<'_>,
        mut host: HostObservation,
        resources: Resources,
        golden: PairSlots,
        proof: [ArtifactEvidence; 2],
    ) -> Result<Result<StorageAdmission<'a, C>, Refusal>> {
        let disk = request.disk;
        Ok(controller
            .admit_linked_clone_observing(request, resources, golden, proof, |policy, clock| {
                host.capacity = self.capacity_at(policy, || clock.now().monotonic).ok();
                host
            })?
            .map(|admission| match admission {
                CloneAdmission::Existing(operation) => StorageAdmission::Existing(operation),
                CloneAdmission::Fresh(_, slots, worker, operation) => {
                    StorageAdmission::Fresh(Box::new(ReservedClone {
                        observation: self,
                        controller,
                        worker,
                        slots,
                        operation,
                        disk,
                    }))
                }
            }))
    }
}

impl<C: Clock> ReservedClone<'_, C> {
    // Only the first edge is covered: both slots must still be planned.
    pub(super) fn check_before_effect(&self) -> Result<Result<(), Refusal>> {
        self.controller.check_linked_clone_capacity(
            &self.worker,
            self.operation.id,
            self.slots,
            self.disk,
            |policy, clock| {
                self.observation
                    .capacity_at(policy, || clock.now().monotonic)
                    .ok()
            },
        )
    }
}

#[cfg(test)]
mod tests;
