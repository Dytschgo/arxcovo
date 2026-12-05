use super::super::model::{Clock, Id, Refusal};
use super::{VmController, utc};
use crate::store::vm as store;
use anyhow::Result;

#[cfg(any(test, all(windows, target_arch = "x86_64")))]
use {
    super::super::{
        model::{ArtifactEvidence, ArtifactSlot, DiskClaim, OperationRef, RequestId},
        policy::{HostObservation, Resources},
    },
    super::{Admitted, AdmittedEffect, PendingOperation, map_full},
    anyhow::ensure,
};

impl<C: Clock> VmController<C> {
    pub(crate) fn foreground_snapshot_list(
        &self,
        principal: &str,
        vm: Id,
        after: Option<Id>,
        limit: u32,
    ) -> Result<Result<Vec<store::snapshot::Point>, Refusal>> {
        self.store
            .transact(|db| store::snapshot::list(db, principal, vm, after, limit))
    }

    pub(crate) fn foreground_snapshot_precheck(
        &self,
        principal: &str,
        vm: Id,
        request: &super::super::snapshot::Request,
    ) -> Result<Result<bool, store::snapshot::Refused>> {
        use store::snapshot::Refused;
        self.store.transact(|db| {
            let now = utc(self.clock.now())?;
            let result = store::snapshot::precheck(db, principal, vm, request, now)?;
            // A Compose backup ID is outside the snapshot namespace. The
            // caller's own VM gets the explicit typed refusal; everyone else
            // keeps the uncorrelated not_found.
            if matches!(result, Err(Refused::Plain(Refusal::NotFound)))
                && let super::super::snapshot::Request::Delete(id) = request
                && store::compose::owned_backup(db, principal, vm, *id)?
            {
                return Ok(Err(Refused::Plain(Refusal::StaticBackupDeleteForbidden)));
            }
            Ok(result)
        })
    }
}

/// Offline snapshot admission and copy settlement. The fixture runtime and,
/// on Windows x64, the native TEST copy adapter (7c 15) consume it; the
/// adapter's installation stays closed until 7c 16.
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "the closed TEST installation lands in 7c 16")
)]
impl<C: Clock> VmController<C> {
    pub(crate) fn active_release_epoch(&self, vm: Id, is_static: bool) -> Result<Option<(Id, Id)>> {
        self.store
            .transact(|db| store::snapshot::active_release_epoch(db, vm, is_static))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn admit_snapshot(
        &self,
        principal: &str,
        key: RequestId,
        vm: Id,
        action: i64,
        request: &super::super::snapshot::Request,
        route: Option<&super::super::runtime::publication::SnapshotRoute>,
        host: HostObservation,
        resources: Resources,
    ) -> Result<Result<(store::snapshot::Work, PendingOperation, OperationRef), Refusal>> {
        use super::super::snapshot::Request;
        use store::snapshot;
        let gate = self
            .gate
            .lock()
            .map_err(|_| anyhow::anyhow!("VM gate unavailable"))?;
        map_full(self.store.transact(|db| {
            let clock = self.clock.now();
            let now = utc(clock)?;
            let binding = store::Binding {
                principal,
                key,
                subject: request.binding(vm),
                action,
            };
            match binding.replay(db, now, gate.closed)? {
                Ok(None) => {}
                Ok(Some(_)) => return Ok(Err(Refusal::Busy)),
                Err(reason) => return Ok(Err(reason)),
            }
            let is_static = match snapshot::precheck(db, principal, vm, request, now)? {
                Ok(is_static) => is_static,
                Err(refused) => return Ok(Err(refused.reason())),
            };
            if is_static && route.is_none_or(|route| route.vm() != vm) {
                return Ok(Err(Refusal::SnapshotPublishNotQuiesced));
            }
            if gate.custody_uncertain || store::has_failed_clone_cleanup(db)? {
                return Ok(Err(Refusal::Shutdown));
            }
            if store::count(db, "SELECT count(*) FROM vm_operations WHERE status=0", [])?
                >= store::MAX_CALLER_PENDING
            {
                return Ok(Err(Refusal::PendingFull));
            }
            let Some(active) = snapshot::active(db, vm, is_static)? else {
                return Ok(Err(Refusal::SnapshotOfflineRequired));
            };
            if !snapshot::check_route(
                db,
                vm,
                is_static,
                active.pair.0.disk.generation,
                active.epoch,
                route,
            )? {
                return Ok(Err(Refusal::SnapshotPublishNotQuiesced));
            }
            let source = match request {
                Request::Create(_) if active.clean => active.pair,
                Request::Create(_) => return Ok(Err(Refusal::SnapshotOfflineRequired)),
                Request::Restore(id) | Request::Delete(id) => {
                    let Some(source) =
                        snapshot::selected(db, vm, *id, is_static, active.lineage, "ready")?
                    else {
                        return Ok(Err(Refusal::NotFound));
                    };
                    source
                }
            };
            let claim = if matches!(request, Request::Delete(_)) {
                DiskClaim::default()
            } else {
                let Some(claim) = snapshot_copy_claim(request, &source) else {
                    return Ok(Err(Refusal::Disk));
                };
                let capacity = match self.policy.host(host, resources) {
                    Ok(capacity) => capacity,
                    Err(reason) => return Ok(Err(reason)),
                };
                if let Err(reason) = self.validate_disk(db, capacity, claim)? {
                    return Ok(Err(reason));
                }
                claim
            };
            let worker = self.worker(clock, 15 * 60)?;
            let (work, reference) = snapshot::reserve(
                db, vm, is_static, &binding, request, &active, source, claim, now,
            )?;
            // Only a TEST copy carries native effect authority. Static
            // snapshots and deletions keep their own routes (I22).
            let admitted = (!is_static && matches!(action, 5 | 6)).then(|| {
                Box::new(Admitted {
                    principal: principal.to_owned(),
                    request: key,
                    action,
                    operation: reference.id,
                    effect: AdmittedEffect::Snapshot,
                    build: None,
                })
            });
            Ok(Ok((
                work,
                PendingOperation {
                    activity_id: reference.receipt.activity_id,
                    admitted,
                    ..worker
                },
                reference,
            )))
        }))
    }

    fn check_snapshot_worker(
        &self,
        worker: &PendingOperation,
        work: &store::snapshot::Work,
    ) -> Result<()> {
        self.check_worker(worker)?;
        ensure!(
            worker.activity_id == work.activity && self.clock.now().monotonic < worker.deadline,
            "snapshot worker token expired"
        );
        Ok(())
    }

    pub(crate) fn snapshot_checkpoint(
        &self,
        worker: &PendingOperation,
        work: &store::snapshot::Work,
        host: HostObservation,
        resources: Resources,
    ) -> Result<()> {
        self.check_snapshot_worker(worker, work)?;
        self.store.transact(|db| {
            ensure!(
                store::snapshot::can_copy(db, work, utc(self.clock.now())?)?,
                "snapshot lease closed"
            );
            ensure!(
                store::snapshot::release_current(db, work)?,
                "snapshot release is stale"
            );
            let capacity = self
                .policy
                .host(host, resources)
                .map_err(|_| anyhow::anyhow!("snapshot owner reserve crossed"))?;
            ensure!(
                self.validate_disk(db, capacity, DiskClaim::default())?
                    .is_ok(),
                "snapshot disk reserve crossed"
            );
            Ok(())
        })
    }

    pub(crate) fn snapshot_leaf_begin(
        &self,
        worker: &PendingOperation,
        work: &store::snapshot::Work,
        slot: ArtifactSlot,
    ) -> Result<()> {
        self.check_snapshot_worker(worker, work)?;
        self.store
            .transact(|db| store::snapshot::begin_leaf_create(db, work, slot))
    }

    pub(crate) fn snapshot_leaf_identity(
        &self,
        worker: &PendingOperation,
        work: &store::snapshot::Work,
        slot: ArtifactSlot,
        identity: super::super::paths::FileIdentity,
        directory: Id,
    ) -> Result<()> {
        self.check_snapshot_worker(worker, work)?;
        self.store
            .transact(|db| store::snapshot::record_identity(db, work, slot, identity, directory))
    }

    pub(crate) fn snapshot_leaf_complete(
        &self,
        worker: &PendingOperation,
        work: &store::snapshot::Work,
        slot: ArtifactSlot,
        evidence: ArtifactEvidence,
    ) -> Result<()> {
        self.check_snapshot_worker(worker, work)?;
        self.store
            .transact(|db| store::snapshot::identify_leaf(db, work, slot, evidence))
    }

    pub(crate) fn finish_snapshot_copy(
        &self,
        worker: &PendingOperation,
        work: &store::snapshot::Work,
        pair: [ArtifactEvidence; 2],
        route: Option<&super::super::runtime::publication::SnapshotRoute>,
        host: HostObservation,
        resources: Resources,
    ) -> Result<()> {
        self.check_snapshot_worker(worker, work)?;
        self.store.transact(|db| {
            let capacity = self
                .policy
                .host(host, resources)
                .map_err(|_| anyhow::anyhow!("snapshot owner reserve crossed"))?;
            ensure!(
                self.validate_disk(db, capacity, DiskClaim::default())?
                    .is_ok(),
                "snapshot disk reserve crossed"
            );
            store::snapshot::commit(db, work, pair, utc(self.clock.now())?, route)?;
            // The receipt, both leaves and any pointer/charge swap are still
            // tentative. A deadline crossed during writer acquisition or SQL
            // settlement rolls all of them back before transaction commit.
            self.check_snapshot_worker(worker, work)
        })
    }

    pub(crate) fn fail_snapshot_copy(
        &self,
        worker: &PendingOperation,
        work: &store::snapshot::Work,
        leaves: [store::snapshot::StagedLeaf; 2],
    ) -> Result<()> {
        self.check_worker(worker)?;
        ensure!(
            worker.activity_id == work.activity,
            "snapshot worker mismatch"
        );
        self.store
            .transact(|db| store::snapshot::fail_copy(db, work, leaves, utc(self.clock.now())?))
    }
}

#[cfg(any(test, all(windows, target_arch = "x86_64")))]
fn snapshot_copy_claim(
    request: &super::super::snapshot::Request,
    source: &store::snapshot::Pair,
) -> Option<DiskClaim> {
    use super::super::{snapshot::Request, static_web::FullCopyReservation};

    let (_, [disk, vars]) = source;
    FullCopyReservation {
        qcow2_bytes: disk.pin.size,
        qcow2_growth_bytes: if matches!(request, Request::Restore(_)) {
            1 << 20
        } else {
            0
        },
        vars_bytes: vars.pin.size,
        metadata_bytes: 4096,
        staging_bytes: 65536,
    }
    .checked_claim()
}
