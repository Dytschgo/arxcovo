use super::super::{
    model::{
        Clock, DiskClaim, FailureReason, Guest, Id, Operation, Refusal, Request, RequestId,
        Subject, VmStatus,
    },
    static_web::StaticState,
};
use super::{Target, VmController, map_full, owned_vm, target, utc};
use crate::store::{validate_principal, vm as store};
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};

#[cfg(all(windows, target_arch = "x86_64"))]
use anyhow::ensure;
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
use {
    super::super::{
        model::{ArtifactEvidence, OperationRef, PairSlots, Status},
        policy::{HostObservation, Resources},
    },
    super::PendingOperation,
};

pub(crate) struct CatalogEntry {
    pub kind: u8,
    pub id: Id,
    pub recipe: Option<String>,
    pub guest: Option<Guest>,
}

pub(crate) struct ActivityReceipt {
    pub id: i64,
    pub action: i64,
    pub state: i64,
    pub reason: Option<i64>,
    pub vm: Option<Id>,
    pub operation: Option<Id>,
    pub started_ms: i64,
    pub finished_ms: Option<i64>,
    pub cleanup: Option<bool>,
    pub publication_failure: Option<FailureReason>,
}

impl<C: Clock> VmController<C> {
    pub(crate) fn vault_test_template(
        &self,
        recipe: Id,
        digest: [u8; 32],
        guest: Guest,
    ) -> Result<Option<Id>> {
        self.store.transact(|db| {
            let Some((template, _)) = store::sealed_pair(db, &hex::encode(recipe), digest)? else {
                return Ok(None);
            };
            let compatible = store::count(
                db,
                "SELECT count(*) FROM vm_templates WHERE id=?1 AND guest=?2",
                params![template, guest as i64],
            )? == 1;
            Ok(compatible.then_some(template))
        })
    }

    pub(crate) fn vault_test_key(&self) -> Result<RequestId> {
        let issued_at_ms = utc(self.clock.now())?;
        let mut key = store::new_id()?;
        key[..8].copy_from_slice(&issued_at_ms.to_be_bytes());
        Ok(RequestId { key, issued_at_ms })
    }

    /// Accelerate the existing TEST lease cleanup. The reserved daemon
    /// principal cannot be authenticated by a foreground client.
    pub(crate) fn expire_vault_test(&self, vm: Id) -> Result<()> {
        self.store.transact(|db| {
            db.execute(
                "UPDATE vm_instances SET expires_ms=min(expires_ms,?2)
                 WHERE id=?1 AND principal='arxd'",
                params![vm, utc(self.clock.now())?],
            )?;
            Ok(())
        })
    }

    pub(crate) fn vault_test_released(&self, vm: Id) -> Result<bool> {
        self.store.transact(|db| {
            let retired = store::tombstone_proof(db, "arxd", vm)?
                .is_some_and(|(_, confirmed)| confirmed == Some(true));
            let charge = store::count(db, "SELECT count(*) FROM vm_disk_claims WHERE vm=?1", [vm])?;
            Ok(retired && charge == 0)
        })
    }

    pub(crate) fn foreground_catalog(
        &self,
        principal: &str,
        recipes: [Option<Id>; 4],
        after: (u8, Id),
        limit: u32,
    ) -> Result<Vec<CatalogEntry>> {
        self.store.transact(|db| {
            let mut query = db.prepare(
                "SELECT kind,id,recipe,guest FROM (
                   SELECT 1 AS kind, ?1 AS id, NULL AS recipe, NULL AS guest WHERE ?1 IS NOT NULL
                   UNION
                   SELECT 1, ?6, NULL, NULL WHERE ?6 IS NOT NULL
                   UNION
                   SELECT 1, ?7, NULL, NULL WHERE ?7 IS NOT NULL
                   UNION
                   SELECT 1, ?8, NULL, NULL WHERE ?8 IS NOT NULL
                   UNION ALL
                   SELECT 2, b.template_id, b.recipe_id, t.guest FROM vm_build_intents b
                     JOIN vm_templates t ON t.id=b.template_id
                     WHERE b.state='sealed'
                   UNION ALL
                   SELECT 3, b.operation_id, b.recipe_id, NULL FROM vm_build_intents b
                     JOIN vm_operations o USING(operation_id)
                     WHERE o.principal=?2 AND b.state='pending' AND o.status=0
                 ) WHERE (kind,id)>(?3,?4) ORDER BY kind,id LIMIT ?5",
            )?;
            let rows = query.query_map(
                params![
                    recipes[0], principal, after.0, after.1, limit, recipes[1], recipes[2],
                    recipes[3]
                ],
                |row| {
                    let kind = row.get(0)?;
                    let id = row.get(1)?;
                    let guest = match (kind, row.get::<_, Option<i64>>(3)?) {
                        (1, None) if id == Self::windows_recipe_id() => Some(Guest::WindowsX86_64),
                        (1, None) | (2, Some(1)) => Some(Guest::UbuntuX86_64),
                        (2, Some(2)) => Some(Guest::WindowsX86_64),
                        (3, None) => None,
                        _ => return Err(rusqlite::Error::InvalidQuery),
                    };
                    Ok(CatalogEntry {
                        kind,
                        id,
                        recipe: row.get(2)?,
                        guest,
                    })
                },
            )?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    pub(crate) fn foreground_activity(
        &self,
        principal: &str,
        before: Option<i64>,
        exact: Option<i64>,
        limit: u8,
    ) -> Result<Vec<ActivityReceipt>> {
        self.store.transact(|db| {
            let mut query = db.prepare(
                "SELECT a.id,a.action,a.status,a.reason,a.vm,coalesce(o.operation_id,c.id),
                        a.started_ms,a.finished_ms,a.cleanup_confirmed,
                        a.publication_failure
                   FROM activity a LEFT JOIN vm_operations o ON o.activity_id=a.id
                   LEFT JOIN vm_compose_operations c ON c.activity_id=a.id
                   WHERE a.principal=?1 AND a.actor='agent'
                     AND (?2 IS NULL OR a.id<?2) AND (?3 IS NULL OR a.id=?3)
                   ORDER BY a.id DESC LIMIT ?4",
            )?;
            let rows = query.query_map(params![principal, before, exact, limit], |row| {
                Ok(ActivityReceipt {
                    id: row.get(0)?,
                    action: row.get(1)?,
                    state: row.get(2)?,
                    reason: row.get(3)?,
                    vm: row.get(4)?,
                    operation: row.get(5)?,
                    started_ms: row.get(6)?,
                    finished_ms: row.get(7)?,
                    cleanup: row.get(8)?,
                    publication_failure: row
                        .get::<_, Option<i64>>(9)?
                        .map(FailureReason::from_code)
                        .transpose()?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Check a validated replay before any native decision or fixture lookup.
    /// All callers serialize fresh admission, cancellation and this check in
    /// the foreground supervisor gate. The eventual admission checks it again.
    ///
    /// This is a transactional write seam, not a read: `Binding::replay` can
    /// advance the persisted UTC replay high-water mark and prune expired
    /// ledger entries in the same transaction.
    pub(crate) fn foreground_replay(
        &self,
        principal: &str,
        key: RequestId,
        subject: Subject<'_>,
        action: i64,
    ) -> Result<Result<Option<store::Replay>, Refusal>> {
        // Only closed admission preempts replay here. Custody uncertainty is
        // decided by the eventual admission after scope and subject checks.
        let gate = self
            .gate
            .lock()
            .map_err(|_| anyhow::anyhow!("VM gate unavailable"))?;
        let closed = gate.closed;
        let binding = store::Binding {
            principal,
            key,
            subject,
            action,
        };
        map_full(
            self.store
                .transact(|db| binding.replay(db, utc(self.clock.now())?, closed)),
        )
    }

    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    pub(crate) fn foreground_operation_ref(&self, principal: &str, receipt: i64) -> Result<Id> {
        self.store.transact(|db| {
            Ok(db.query_row(
                "SELECT operation_id FROM vm_operations WHERE activity_id=?1 AND principal=?2",
                params![receipt, principal],
                |row| row.get(0),
            )?)
        })
    }

    /// Store a bounded refusal with correlation verified in the same transaction.
    ///
    /// This is a bounded, audit-only write: at most one refusal row (with its
    /// audit pruning) after the headroom check, and no operation, ledger or
    /// VM state change.
    pub(crate) fn foreground_refusal(
        &self,
        principal: &str,
        action: i64,
        vm: Option<Id>,
        reason: Refusal,
    ) -> Result<Result<(), Refusal>> {
        map_full(self.store.transact(|db| {
            store::require_headroom(db)?;
            let now = utc(self.clock.now())?;
            store::refusal_for(db, principal, vm, action, now, reason)?;
            Ok(Ok(()))
        }))
    }

    /// Read-only scope and subject-state check in the same order as fresh
    /// admission, so a foreground refusal never reports native eligibility
    /// before an unknown, foreign, expired or busy subject.
    pub(crate) fn foreground_precheck(
        &self,
        principal: &str,
        subject: ForegroundSubject,
    ) -> Result<Result<(), Precheck>> {
        if validate_principal(principal).is_err() {
            return Ok(Err(Precheck::Refused(Refusal::NotFound)));
        }
        Ok(self
            .precheck_inner(principal, subject)?
            .map_err(|reason| match reason {
                PrecheckInner::Offline => Precheck::NotReady,
                PrecheckInner::Refused(reason) => Precheck::Refused(reason),
            }))
    }

    fn precheck_inner(
        &self,
        principal: &str,
        subject: ForegroundSubject,
    ) -> Result<Result<(), PrecheckInner>> {
        let refused = |result: Result<(), Refusal>| result.map_err(PrecheckInner::Refused);
        self.store.transact(|db| {
            let now = utc(self.clock.now())?;
            let operation = match subject {
                ForegroundSubject::Template(template) => {
                    let sealed = store::count(
                        db,
                        "SELECT EXISTS(SELECT 1 FROM vm_templates WHERE id=?1)",
                        [template],
                    )? != 0;
                    return Ok(refused(
                        if sealed && !store::static_vm::is_compose_template(db, template)? {
                            Ok(())
                        } else {
                            Err(Refusal::NotFound)
                        },
                    ));
                }
                ForegroundSubject::Extend {
                    vm,
                    selected_test_installed,
                } => {
                    return Ok(refused(match owned_vm(db, principal, vm)? {
                        None if store::expired_status(db, principal, vm)?.is_some() => {
                            Err(Refusal::Expired)
                        }
                        None if selected_test_installed
                            && store::static_vm::owned_state(db, principal, vm)?.is_some() =>
                        {
                            Ok(())
                        }
                        None => Err(Refusal::NotFound),
                        Some(lease) => lease.check(now),
                    }));
                }
                ForegroundSubject::Start(_) => Operation::Start,
                ForegroundSubject::Stop(_) => Operation::Stop,
                ForegroundSubject::Script(_) => Operation::Script {
                    script: "",
                    timeout_seconds: 0,
                },
            };
            let vm = subject.vm();
            if matches!(subject, ForegroundSubject::Script(_))
                && store::static_vm::owned_state(db, principal, vm)?
                    .is_some_and(|state| state != StaticState::Running)
            {
                return Ok(Err(PrecheckInner::Offline));
            }
            match owned_vm(db, principal, vm)? {
                None if store::expired_status(db, principal, vm)?.is_some() => {
                    return Ok(Err(PrecheckInner::Refused(Refusal::Expired)));
                }
                // A live, owned generation that is not running has no channel.
                Some(lease)
                    if lease.check(now).is_ok()
                        && lease.state != 2
                        && matches!(subject, ForegroundSubject::Script(_)) =>
                {
                    return Ok(Err(PrecheckInner::Offline));
                }
                _ => {}
            }
            let request = Request {
                principal,
                request_id: RequestId {
                    key: [0; 16],
                    issued_at_ms: 0,
                },
                vm,
                disk: DiskClaim::default(),
                operation,
            };
            Ok(refused(target(db, &request, now)?.map(|_| ())))
        })
    }

    /// One snapshot of up to `limit` caller-owned rows, so the foreground can
    /// ask for a look-ahead row without a second transaction.
    pub(crate) fn foreground_list(
        &self,
        principal: &str,
        after: Option<Id>,
        limit: u32,
        template: Option<Id>,
    ) -> Result<Result<Vec<VmStatus>, Refusal>> {
        if validate_principal(principal).is_err() || !(1..=21).contains(&limit) {
            return Ok(Err(Refusal::Invalid));
        }
        self.store.transact(|db| {
            Ok(Ok(store::vm_status_rows(
                db,
                principal,
                None,
                after,
                limit,
                utc(self.clock.now())?,
                template,
            )?))
        })
    }
}

impl<C: Clock> VmController<C> {
    /// Whether the last reaper turn left custody or accounting unresolved.
    /// The foreground reports an unresolved final drain from this flag.
    pub(crate) fn foreground_custody_uncertain(&self) -> Result<bool> {
        Ok(self
            .gate
            .lock()
            .map_err(|_| anyhow::anyhow!("VM gate unavailable"))?
            .custody_uncertain)
    }
}

/// Why a foreground mutation cannot proceed before eligibility is checked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Precheck {
    Refused(Refusal),
    /// A script names an owned live VM that has no running boot.
    NotReady,
}

enum PrecheckInner {
    Refused(Refusal),
    Offline,
}

/// The subject a foreground mutation names, for [`VmController::foreground_precheck`].
#[derive(Clone, Copy)]
pub(crate) enum ForegroundSubject {
    Template(Id),
    Start(Id),
    Stop(Id),
    Script(Id),
    Extend {
        vm: Id,
        selected_test_installed: bool,
    },
}

impl ForegroundSubject {
    fn vm(self) -> Id {
        match self {
            Self::Template(id)
            | Self::Start(id)
            | Self::Stop(id)
            | Self::Script(id)
            | Self::Extend { vm: id, .. } => id,
        }
    }
}

pub(super) fn static_target(
    db: &Connection,
    request: &Request<'_>,
    state: StaticState,
) -> Result<Result<Target, Refusal>> {
    if request.disk.total() != Some(0) {
        return Ok(Err(Refusal::Invalid));
    }
    if store::snapshot::has_pending_vm_activity(db, request.vm)? {
        return Ok(Err(Refusal::Busy));
    }
    if store::snapshot::unsettled(db, request.vm)? {
        return Ok(Err(Refusal::CleanupUnconfirmed));
    }
    match (&request.operation, state) {
        (Operation::Start, StaticState::Stopped) => {
            if store::static_vm::launch_busy(db)? {
                return Ok(Err(Refusal::Busy));
            }
        }
        (Operation::Script { .. }, StaticState::Running) => {
            let template: Id = db.query_row(
                "SELECT template FROM vm_static_instances WHERE id=?1",
                [request.vm],
                |row| row.get(0),
            )?;
            if store::static_vm::is_compose_template(db, template)? {
                return Ok(Err(Refusal::Disabled));
            }
        }
        (Operation::Stop, StaticState::Running) => {}
        (Operation::Snapshot { .. } | Operation::Restore { .. }, _) => {
            return Ok(Err(Refusal::NotFound));
        }
        _ => return Ok(Err(Refusal::Busy)),
    }
    Ok(Ok(Target::Static))
}

impl<C: Clock> VmController<C> {
    pub(crate) fn foreground_host_id(&self) -> Result<Id> {
        self.store.transact(|db| store::static_vm::host_id(db))
    }

    pub(crate) fn foreground_static_rows(
        &self,
        principal: &str,
        exact: Option<Id>,
        after: Option<Id>,
        limit: u32,
    ) -> Result<Vec<store::static_vm::StaticRow>> {
        self.store
            .transact(|db| store::static_vm::rows(db, principal, exact, after, limit))
    }

    pub(crate) fn foreground_static_template(
        &self,
        template: Id,
        web: Option<[u8; 32]>,
        compose: Option<[u8; 32]>,
    ) -> Result<Result<(), Refusal>> {
        self.store.transact(|db| {
            let selected = if store::static_vm::is_compose_template(db, template)? {
                compose
            } else {
                web
            };
            let recipe = db
                .query_row(
                    "SELECT recipe_digest FROM vm_templates WHERE id=?1 AND guest=1",
                    [template],
                    |row| row.get::<_, [u8; 32]>(0),
                )
                .optional()?;
            Ok(match (recipe, selected) {
                (None, _) => Err(Refusal::NotFound),
                (Some(recipe), Some(digest)) if recipe == digest => Ok(()),
                _ => Err(Refusal::RecipeUnqualified),
            })
        })
    }

    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub(crate) fn admit_static(
        &self,
        binding: &store::Binding<'_>,
        name: &super::super::static_web::StaticName,
        template: Id,
        source: (PairSlots, [ArtifactEvidence; 2]),
        recipes: (
            [u8; 32],
            Option<&super::super::qualification_record::VerifiedDockerEvidence>,
        ),
        disk: DiskClaim,
        host: HostObservation,
        resources: Resources,
    ) -> Result<Result<(Id, PairSlots, PendingOperation, OperationRef), Refusal>> {
        let gate = self
            .gate
            .lock()
            .map_err(|_| anyhow::anyhow!("VM gate unavailable"))?;
        map_full(self.store.transact(|db| {
            let clock = self.clock.now();
            let now = utc(clock)?;
            match binding.replay(
                db,
                now,
                gate.rejects_fresh() || store::has_failed_clone_cleanup(db)?,
            )? {
                Ok(None) => {}
                Ok(Some(_)) => return Ok(Err(Refusal::Busy)),
                Err(reason) => return Ok(Err(reason)),
            }
            if store::count(db, "SELECT count(*) FROM vm_operations WHERE status=0", [])?
                >= store::MAX_CALLER_PENDING
            {
                return Ok(Err(Refusal::PendingFull));
            }
            if store::static_vm::instance_count(db)? >= store::MAX_INSTANCES {
                return Ok(Err(Refusal::InstanceLimit));
            }
            if store::static_vm::name_occupied(db, name)? {
                return Ok(Err(Refusal::NameUnavailable));
            }
            if store::static_vm::launch_busy(db)? {
                return Ok(Err(Refusal::Busy));
            }
            let (web_digest, compose) = recipes;
            let provenance = if store::static_vm::is_compose_template(db, template)? {
                match compose {
                    Some(evidence) => {
                        store::static_vm::compose_source(db, template, source, evidence)?
                    }
                    None => None,
                }
            } else {
                store::static_vm::source(db, template, source, web_digest)?
            };
            let Some(provenance) = provenance else {
                return Ok(Err(Refusal::RecipeUnqualified));
            };
            let capacity = match self.policy.host(host, resources) {
                Ok(capacity) => capacity,
                Err(reason) => return Ok(Err(reason)),
            };
            if let Err(reason) = self.validate_disk(db, capacity, disk)? {
                return Ok(Err(reason));
            }
            let vm = store::static_vm::allocate_id(db)?;
            let worker = self.worker(clock, 120)?;
            let reference = binding.record(db, now, Some(vm), None)?;
            let slots = store::static_vm::reserve(
                db,
                vm,
                name,
                binding.principal,
                template,
                provenance,
                disk,
            )?;
            store::require_headroom(db)?;
            Ok(Ok((
                vm,
                slots,
                PendingOperation {
                    activity_id: reference.receipt.activity_id,
                    ..worker
                },
                reference,
            )))
        }))
    }

    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    pub(crate) fn finish_static(
        &self,
        worker: &PendingOperation,
        slots: PairSlots,
        outcome: Result<[ArtifactEvidence; 2], super::super::CopyFailure>,
    ) -> Result<Status> {
        self.check_worker(worker)?;
        self.store.transact(|db| {
            let clock = self.clock.now();
            // A late worker can no longer vouch for its own effects.
            let outcome = if clock.monotonic < worker.deadline {
                outcome
            } else {
                Err(super::super::CopyFailure::unknown(
                    FailureReason::CleanupUnconfirmed,
                ))
            };
            store::static_vm::settle_create(db, worker.activity_id, slots, outcome, utc(clock)?)
        })
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn commit_static_copy(
        &self,
        worker: &PendingOperation,
        slots: PairSlots,
        scope: store::native::Scope,
        evidence: [ArtifactEvidence; 2],
        current: impl Fn() -> bool,
    ) -> Result<()> {
        self.check_worker(worker)?;
        self.store.transact(|db| {
            let live = || current() && self.clock.now().monotonic < worker.deadline;
            ensure!(
                live() && scope.generation == slots.disk.generation,
                "static copy retired"
            );
            let now = utc(self.clock.now())?;
            ensure!(
                store::static_vm::settle_create(db, worker.activity_id, slots, Ok(evidence), now)?
                    == Status::Succeeded,
                "static copy did not verify"
            );
            store::static_vm::native::bind(db, scope)?;
            ensure!(live(), "static copy retired");
            Ok(())
        })
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn static_run_lost(&self, vm: Id) -> Result<()> {
        self.store
            .transact(|db| store::static_vm::native::runtime_lost(db, vm, utc(self.clock.now())?))
    }

    /// The committed pair of an owned, stopped TEST VM, for a fresh identity
    /// check by the launcher after reopen or commit.
    #[cfg(test)]
    pub(crate) fn test_custody(
        &self,
        principal: &str,
        vm: Id,
    ) -> Result<Option<(PairSlots, [ArtifactEvidence; 2])>> {
        self.store
            .transact(|db| store::active_test_pair(db, principal, vm))
    }

    #[cfg(test)]
    pub(crate) fn has_test_generation(&self, principal: &str, vm: Id) -> Result<bool> {
        self.store
            .transact(|db| store::has_test_generation(db, principal, vm))
    }

    /// The committed pair of an owned, stopped static VM, for a fresh
    /// identity check by the launcher after reopen.
    #[cfg(test)]
    pub(crate) fn static_custody(
        &self,
        principal: &str,
        vm: Id,
    ) -> Result<Option<(PairSlots, [ArtifactEvidence; 2], Id)>> {
        self.store.transact(|db| {
            let Some((slots, evidence)) = store::static_vm::active_pair(db, principal, vm)? else {
                return Ok(None);
            };
            let identity = store::static_vm::origin_generation(db, vm)?;
            Ok(Some((slots, evidence, identity)))
        })
    }
}
