#[cfg(test)]
use super::model::RETRY_WINDOW_MS;
use super::{
    model::{
        Action, Admission, ArtifactEvidence, ArtifactSlot, BUILD_ACTION, BuildAdmission,
        BuildRequest, BuildSlots, Clock, ClockReading, CloneAdmission, Completion,
        DEFAULT_LEASE_SECONDS, DiskClaim, FailureReason, Guest, Id, MAX_UTC_MS, Operation,
        OperationRef, OperationStatus, PairSlots, Refusal, Request, RequestId, ScriptResult,
        SealedTemplate, Status, Subject, VmStatus,
    },
    policy::{Capacity, HostObservation, Resources, VmPolicy, lease},
    reaper::Sweeps,
    selection_epoch::Invalidation,
    template,
};
use crate::store::{
    validate_principal,
    vm::{self as store, VmStore},
};
use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    sync::{Arc, Mutex, atomic::AtomicBool},
    time::{Duration, Instant},
};

#[cfg(all(windows, target_arch = "x86_64"))]
use std::sync::atomic::Ordering;

mod foreground;
#[cfg(any(test, target_os = "linux"))]
mod installed_linux;
#[cfg(all(windows, target_arch = "x86_64"))]
mod native;
mod publication;
mod snapshots;
mod sweep;

use foreground::static_target;
pub(crate) use foreground::{ActivityReceipt, CatalogEntry, ForegroundSubject, Precheck};
#[cfg(test)]
pub(crate) use installed_linux::tests as installed_linux_tests;
#[cfg(any(test, target_os = "linux"))]
pub(crate) use installed_linux::{
    InstalledCreateAdmission, InstalledCreatePlan, InstalledCreateRequest, InstalledRunAdmission,
    InstalledRunPlan, InstalledRunRequest, RunSettlement, pre_recover_run_in_tx,
};
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) use native::{ClonePublication, OwnedStop, SealedGolden};
use sweep::SweepSchedule;
pub(crate) use sweep::{VaultSweepPriority, VaultTestCleanup};

#[cfg(any(
    test,
    all(windows, target_arch = "x86_64"),
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ),
))]
impl<C> VmController<C> {
    /// Shares the store the controller opened, without opening a second connection.
    pub(crate) fn share_native_store(&self) -> Arc<VmStore> {
        self.store.clone()
    }
}

/// Only a fresh admission yields a worker handle. A status lookup has no
/// dispatch authority. Deadlines are process-local and never persisted.
/// Every field is private to the controller: no other code can mint a
/// worker, change its admitted identity or reset its one-intent latch.
#[derive(Debug)]
pub struct PendingOperation {
    activity_id: i64,
    deadline: Instant,
    binding: Arc<()>,
    /// The exact request this admission authorized, for native TEST work.
    #[cfg_attr(
        not(all(windows, target_arch = "x86_64")),
        allow(dead_code, reason = "the native TEST issuer is Windows x64 only")
    )]
    admitted: Option<Box<Admitted>>,
    /// Set once, when the native TEST issuer mints this worker's intent.
    #[cfg_attr(
        not(all(windows, target_arch = "x86_64")),
        allow(dead_code, reason = "the native TEST issuer is Windows x64 only")
    )]
    intent_minted: AtomicBool,
}

impl PendingOperation {
    pub fn activity_id(&self) -> i64 {
        self.activity_id
    }

    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    /// The request fixed at admission, when it may carry native TEST work.
    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn admitted(&self) -> Option<&Admitted> {
        self.admitted.as_deref()
    }

    /// Claims this worker's single native TEST intent. The latch never
    /// resets.
    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(super) fn claim_intent(&self) -> bool {
        !self.intent_minted.swap(true, Ordering::AcqRel)
    }

    /// A detached worker for fixtures that never reach the controller.
    #[cfg(test)]
    pub(crate) fn for_test(activity_id: i64, deadline: Instant) -> Self {
        Self {
            activity_id,
            deadline,
            binding: Arc::new(()),
            admitted: None,
            intent_minted: AtomicBool::new(false),
        }
    }

    #[cfg(test)]
    pub(crate) fn binding_for_test(&self) -> &Arc<()> {
        &self.binding
    }

    #[cfg(test)]
    pub(crate) fn extend_deadline_for_test(&mut self, by: Duration) {
        self.deadline += by;
    }
}

/// The request a fresh admission authorized, fixed when its worker is
/// minted.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(
    not(all(windows, target_arch = "x86_64")),
    allow(dead_code, reason = "the native TEST issuer is Windows x64 only")
)]
pub(crate) struct Admitted {
    pub(crate) principal: String,
    pub(crate) request: RequestId,
    pub(crate) action: i64,
    pub(crate) operation: Id,
    pub(crate) effect: AdmittedEffect,
    pub(crate) build: Option<(BuildSlots, DiskClaim, DiskClaim)>,
}

impl Admitted {
    fn new(binding: &store::Binding<'_>, operation: Id, effect: AdmittedEffect) -> Box<Self> {
        Box::new(Self {
            principal: binding.principal.to_owned(),
            request: binding.key,
            action: binding.action,
            operation,
            effect,
            build: None,
        })
    }
}

/// What kind of native TEST effect the admitted request asked for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(
    not(all(windows, target_arch = "x86_64")),
    allow(dead_code, reason = "the native TEST issuer is Windows x64 only")
)]
pub(crate) enum AdmittedEffect {
    /// A linked clone of the sealed golden generation admission verified
    /// for this template.
    Clone {
        template: Id,
        golden: Id,
    },
    Start,
    Script {
        digest: [u8; 32],
        timeout_s: u64,
    },
    Build {
        recipe_id: Id,
        digest: [u8; 32],
    },
    /// An offline TEST snapshot capture or restore copy into its own
    /// candidate generation (7c 15).
    Snapshot,
}

/// Foreground VM-profile metadata. A successful admission commits intent;
/// there is no runtime, transport, or process launcher in this controller.
pub struct VmController<C> {
    store: Arc<VmStore>,
    policy: VmPolicy,
    clock: C,
    gate: Mutex<AdmissionGate>,
    #[cfg(any(test, target_os = "linux"))]
    admission_closed: AtomicBool,
    sweeps: Mutex<Sweeps>,
    schedule: Mutex<SweepSchedule>,
    worker_binding: Arc<()>,
}

#[derive(Default)]
struct AdmissionGate {
    closed: bool,
    custody_uncertain: bool,
    untouched_clone: Option<UntouchedClone>,
}

struct UntouchedClone {
    vm: Id,
    last_expiry_failure: Option<Instant>,
    operation: Id,
    activity: i64,
    slots: PairSlots,
}

impl AdmissionGate {
    fn rejects_fresh(&self) -> bool {
        self.closed || self.custody_uncertain
    }
}

impl<C: Clock> VmController<C> {
    pub(crate) fn compose_now(&self) -> Result<i64> {
        utc(self.clock.now())
    }

    /// Advance `vm_retry_clock` with the wall clock read inside the store
    /// transaction, so no other writer moves the high water between the read
    /// and the comparison. A reading below the committed high water is a
    /// rollback. Contention is transient; the connection is never awaited.
    #[cfg_attr(
        not(all(windows, target_arch = "x86_64")),
        allow(dead_code, reason = "the native TEST issuer is Windows x64 only")
    )]
    pub(crate) fn advance_native_clock(&self) -> Result<ClockReading, Invalidation> {
        let reason = super::runtime::NativeRefusal::QualificationMissing;
        let classify = |error: anyhow::Error| Invalidation::from_store(&error, reason);
        let mut db = self
            .store
            .try_live_connection()
            .map_err(|error| classify(error.into()))?;
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|error| classify(error.into()))?;
        let clock = self.clock.now();
        let now = utc(clock).map_err(|_| Invalidation::Indeterminate(reason))?;
        let high_water = store::retry_time(&tx, now).map_err(classify)?;
        tx.commit().map_err(|error| classify(error.into()))?;
        if high_water > now {
            return Err(Invalidation::Confirmed(reason));
        }
        Ok(clock)
    }

    pub(crate) fn compose_store(&self) -> &VmStore {
        &self.store
    }

    pub(crate) fn validate_compose_backup_disk(
        &self,
        db: &Connection,
        capacity: Option<Capacity>,
        staging_bytes: u64,
    ) -> Result<Result<(), Refusal>> {
        let Some(capacity) = capacity else {
            return Ok(Err(Refusal::UnknownHost));
        };
        let disk = DiskClaim {
            staging: staging_bytes,
            images: 0,
            metadata: 0,
        };
        self.validate_disk(db, capacity, disk)
    }

    #[allow(
        dead_code,
        reason = "used by owner enrollment and E4 protected backup fixtures"
    )]
    pub(crate) fn enroll_compose_backup_target(
        &self,
        vm: Id,
        project: &str,
        volume: &str,
        database: &str,
        max_bytes: u64,
    ) -> Result<()> {
        self.store.transact(|db| {
            store::compose::enroll_backup_target(db, vm, project, volume, database, max_bytes)
        })
    }

    pub(crate) fn windows_recipe_id() -> Id {
        template::windows_recipe_id()
    }

    fn build_guest(recipe: &str) -> Guest {
        if recipe == hex::encode(Self::windows_recipe_id()) {
            Guest::WindowsX86_64
        } else {
            Guest::UbuntuX86_64
        }
    }

    /// Open the VM controller state store under `vm_state_root`.
    ///
    /// # Errors
    ///
    /// Returns an error if the store cannot be opened or the clock reading is invalid.
    pub fn open(vm_state_root: &Path, policy: VmPolicy, clock: C) -> Result<Self> {
        let store = VmStore::open(vm_state_root, utc(clock.now())?)?;
        Ok(Self {
            store: Arc::new(store),
            policy,
            clock,
            gate: Mutex::default(),
            #[cfg(any(test, target_os = "linux"))]
            admission_closed: AtomicBool::new(false),
            sweeps: Mutex::default(),
            schedule: Mutex::default(),
            worker_binding: Arc::new(()),
        })
    }

    #[cfg(any(test, target_os = "linux"))]
    pub(crate) fn open_with_pre_recovery(
        vm_state_root: &Path,
        policy: VmPolicy,
        clock: C,
        pre_recover: impl FnOnce(&Connection, i64) -> Result<()>,
    ) -> Result<Self> {
        let store = VmStore::open_with_pre_recovery(vm_state_root, utc(clock.now())?, pre_recover)?;
        Ok(Self {
            store: Arc::new(store),
            policy,
            clock,
            gate: Mutex::default(),
            admission_closed: AtomicBool::new(false),
            sweeps: Mutex::default(),
            schedule: Mutex::default(),
            worker_binding: Arc::new(()),
        })
    }

    /// Lock-free immediate admission fence for synchronous `stop_accepting` / fatal accept.
    #[cfg(any(test, target_os = "linux"))]
    pub(crate) fn fence_admission(&self) {
        self.admission_closed
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Admit or refuse a VM lifecycle request against host policy and store state.
    ///
    /// # Errors
    ///
    /// Returns an error if the admission gate lock is poisoned or the store transaction fails.
    pub fn admit(
        &self,
        request: &Request<'_>,
        host: HostObservation,
        resources: Resources,
    ) -> Result<Admission> {
        if validate_principal(request.principal).is_err() {
            return Ok(Admission::Refused(Refusal::Invalid));
        }
        let closed = self
            .gate
            .lock()
            .map_err(|_| anyhow::anyhow!("VM gate unavailable"))?;
        let result = self.store.transact(|db| {
            let clock = self.clock.now();
            let now = utc(clock)?;
            let action = request.operation.action();

            let decision = self.admit_inner(db, request, host, resources, clock, &closed)?;
            if let Admission::Refused(reason) = decision {
                store::refusal(db, request.principal, request.vm, action, now, reason)?;
            }
            Ok(decision)
        });
        match result {
            Err(error) if store::full(&error) => Ok(Admission::Refused(Refusal::StateHeadroom)),
            result => result,
        }
    }

    fn admit_inner(
        &self,
        db: &Connection,
        request: &Request<'_>,
        host: HostObservation,
        resources: Resources,
        clock: ClockReading,
        gate: &AdmissionGate,
    ) -> Result<Admission> {
        let now = clock.utc_ms;
        let action = request.operation.action();
        if matches!(action, Action::Snapshot | Action::Restore) {
            return Ok(Admission::Refused(Refusal::Invalid));
        }
        let binding = store::Binding {
            principal: request.principal,
            key: request.request_id,
            subject: Subject::Vm(request.vm),
            action: action as i64,
        };
        match binding.replay(db, now, gate.closed)? {
            Ok(Some(prior)) => return Ok(Admission::Existing(prior.operation.receipt)),
            Err(reason) => return Ok(Admission::Refused(reason)),
            Ok(None) => {}
        }
        if action != Action::Stop
            && (gate.custody_uncertain || store::has_failed_clone_cleanup(db)?)
        {
            if action != Action::Clone
                && let Err(reason) = target(db, request, now)?
            {
                return Ok(Admission::Refused(reason));
            }
            return Ok(Admission::Refused(Refusal::Shutdown));
        }
        if store::count(db, "SELECT count(*) FROM vm_operations WHERE status=0", [])?
            >= store::MAX_CALLER_PENDING
        {
            return Ok(Admission::Refused(Refusal::PendingFull));
        }
        let seconds = match timeout(&request.operation) {
            Ok(seconds) => seconds,
            Err(reason) => return Ok(Admission::Refused(reason)),
        };
        let Some(deadline) = clock.monotonic.checked_add(Duration::from_secs(seconds)) else {
            return Ok(Admission::Refused(Refusal::Invalid));
        };
        let check_target = || target(db, request, now);
        let target = if action == Action::Stop {
            if request.disk.total() != Some(0) {
                return Ok(Admission::Refused(Refusal::Invalid));
            }
            match check_target()? {
                Ok(target) => target,
                Err(reason) => return Ok(Admission::Refused(reason)),
            }
        } else {
            let capacity = match self.policy.host(host, resources) {
                Ok(capacity) => capacity,
                Err(reason) => return Ok(Admission::Refused(reason)),
            };
            if let Err(reason) = self.validate_disk(db, capacity, request.disk)? {
                return Ok(Admission::Refused(reason));
            }
            match check_target()? {
                Ok(target) => target,
                Err(reason) => return Ok(Admission::Refused(reason)),
            }
        };
        let lease_end = match target {
            Target::Clone { expires, .. } => Some(expires),
            _ => None,
        };
        let operation = binding.record(db, now, Some(request.vm), lease_end)?;
        let id = operation.receipt.activity_id;
        target.insert(db, request, id, resources)?;
        if action == Action::Start {
            let epoch = db.query_row(
                "SELECT operation_id FROM vm_operations WHERE activity_id=?1",
                [id],
                |row| row.get::<_, Id>(0),
            )?;
            store::snapshot::invalidate_release(db, request.vm, epoch)?;
        }
        store::require_headroom(db)?;
        let effect = match request.operation {
            Operation::Start => Some(AdmittedEffect::Start),
            Operation::Script {
                script,
                timeout_seconds,
            } => Some(AdmittedEffect::Script {
                digest: Sha256::digest(script.as_bytes()).into(),
                timeout_s: timeout_seconds,
            }),
            _ => None,
        };
        Ok(Admission::Admitted(PendingOperation {
            activity_id: id,
            deadline,
            binding: Arc::clone(&self.worker_binding),
            admitted: effect.map(|effect| Admitted::new(&binding, operation.id, effect)),
            intent_minted: AtomicBool::new(false),
        }))
    }

    /// Settle a pending operation without an explicit failure cause.
    ///
    /// # Errors
    ///
    /// Returns an error if the worker handle is invalid or the store transaction fails.
    pub fn finish(&self, operation: &PendingOperation, completion: Completion) -> Result<Status> {
        self.finish_with_cause(operation, completion, None)
    }

    /// Settle the start and register the serial witness in one transaction.
    /// The boot owner still holds the process, media and verified origin.
    #[cfg_attr(
        not(any(test, all(windows, target_arch = "x86_64"))),
        allow(dead_code, reason = "native static boot is supported on Windows x64")
    )]
    pub(super) fn finish_compose_start(
        &self,
        worker: &PendingOperation,
        vm: Id,
        origin: &super::runtime::publication::Origin,
        wire_boot: u64,
        current: impl Fn() -> bool,
    ) -> Result<()> {
        self.finish_selected_static_start(worker, vm, origin, Some(wire_boot), current)
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn finish_static_web_start(
        &self,
        worker: &PendingOperation,
        vm: Id,
        origin: &super::runtime::publication::Origin,
        current: impl Fn() -> bool,
    ) -> Result<()> {
        self.finish_selected_static_start(worker, vm, origin, None, current)
    }

    fn finish_selected_static_start(
        &self,
        worker: &PendingOperation,
        vm: Id,
        origin: &super::runtime::publication::Origin,
        wire_boot: Option<u64>,
        current: impl Fn() -> bool,
    ) -> Result<()> {
        self.check_worker(worker)?;
        self.store.transact(|db| {
            let now = self.clock.now();
            let live = || {
                current()
                    && !origin.retired.is_retired()
                    && self.clock.now().monotonic < worker.deadline
            };
            ensure!(live(), "static boot retired");
            ensure!(
                store::count(
                    db,
                    "SELECT count(*) FROM vm_operations o
                     JOIN vm_static_instances s ON s.id=o.vm AND s.principal=o.principal
                     JOIN vm_generations g ON g.static_id=s.id AND g.active=1
                     WHERE o.activity_id=?1 AND o.status=0 AND o.action=3 AND s.id=?2
                       AND s.state=1 AND g.id=?3 AND s.origin_generation=?4",
                    params![
                        worker.activity_id,
                        vm,
                        origin.generation,
                        origin.source_generation
                    ],
                )? == 1,
                "static start witness mismatch"
            );
            ensure!(
                store::settle_operation(db, worker.activity_id, utc(now)?, Completion::Succeeded)?
                    == Status::Succeeded,
                "static start settlement unavailable"
            );
            if let Some(wire_boot) = wire_boot {
                store::compose::register_boot(db, vm, origin.generation, wire_boot)?;
            }
            ensure!(live(), "static boot retired");
            Ok(())
        })
    }

    /// As [`VmController::finish`], recording the worker's proven, closed
    /// failure cause independently of release proof.
    pub(crate) fn finish_with_cause(
        &self,
        operation: &PendingOperation,
        mut completion: Completion,
        cause: Option<FailureReason>,
    ) -> Result<Status> {
        ensure!(
            Arc::ptr_eq(&self.worker_binding, &operation.binding),
            "invalid VM worker handle"
        );
        self.store.transact(|db| {
            ensure!(store::count(db,
                "SELECT count(*) FROM vm_operations WHERE activity_id=?1 AND binding_kind IN ('recipe','template','snapshot')",
                [operation.activity_id],
            )? == 0, "durable VM worker requires artifact settlement");
            let now = self.clock.now();
            if now.monotonic >= operation.deadline {
                completion = Completion::CleanupUnconfirmed;
            }
            store::settle_with_script(
                db,
                operation.activity_id,
                utc(now)?,
                completion,
                None,
                cause,
            )
        })
    }

    #[allow(dead_code, reason = "foreground script execution is wired in 4d")]
    pub(crate) fn finish_script(
        &self,
        worker: &PendingOperation,
        result: ScriptResult,
    ) -> Result<Status> {
        self.check_worker(worker)?;
        self.store.transact(|db| {
            let clock = self.clock.now();
            let (completion, script) = if clock.monotonic >= worker.deadline {
                (Completion::CleanupUnconfirmed, None)
            } else if result == ScriptResult::Exited(0) {
                (Completion::Succeeded, Some(result))
            } else {
                (Completion::Failed, Some(result))
            };
            ensure!(store::count(db,
                "SELECT count(*) FROM vm_operations WHERE activity_id=?1 AND action=2 AND status=0",
                [worker.activity_id],
            )? == 1, "invalid script worker");
            store::settle_with_script(
                db,
                worker.activity_id,
                utc(clock)?,
                completion,
                script,
                None,
            )
        })
    }

    #[allow(dead_code, reason = "foreground MCP projection is wired in 4d")]
    pub(crate) fn operation_status(
        &self,
        principal: &str,
        id: Id,
    ) -> Result<Result<OperationStatus, Refusal>> {
        if validate_principal(principal).is_err() {
            return Ok(Err(Refusal::NotFound));
        }
        let (status, advance_to) = self.store.read_only(|db| {
            let now = utc(self.clock.now())?;
            let status = store::operation_status(db, principal, id, now)?;
            let advance_to = if status.is_none()
                && store::operation_expiry_needs_clock_advance(db, principal, id, now)?
            {
                Some(now)
            } else {
                None
            };
            Ok((status, advance_to))
        })?;
        if let Some(now) = advance_to {
            // Persist the time observed by the poll even if UTC moved back
            // while acquiring the writer. retry_time also preserves newer writes.
            self.store.transact(|db| store::retry_time(db, now))?;
        }
        Ok(status.ok_or(Refusal::NotFound))
    }

    #[allow(dead_code, reason = "foreground MCP projection is wired in 4d")]
    pub(crate) fn list_status(
        &self,
        principal: &str,
        after: Option<Id>,
        limit: u32,
    ) -> Result<Result<Vec<VmStatus>, Refusal>> {
        if validate_principal(principal).is_err() || !(1..=20).contains(&limit) {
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
                None,
            )?))
        })
    }

    #[allow(dead_code, reason = "foreground MCP projection is wired in 4d")]
    pub(crate) fn get_status(&self, principal: &str, id: Id) -> Result<Result<VmStatus, Refusal>> {
        if validate_principal(principal).is_err() {
            return Ok(Err(Refusal::NotFound));
        }
        self.store.transact(|db| {
            let now = utc(self.clock.now())?;
            if let Some(item) =
                store::vm_status_rows(db, principal, Some(id), None, 1, now, None)?.pop()
            {
                return Ok(Ok(item));
            }
            store::purge_tombstones(db, now)?;
            // Correlation comes only from the attributed expiry receipt.
            let proof = store::tombstone_proof(db, principal, id)?;
            Ok(store::expired_status(db, principal, id)?
                .map(|row| VmStatus {
                    id,
                    template: None,
                    guest: None,
                    state: "expired",
                    ready: false,
                    expires_at_ms: None,
                    expired_at_ms: Some(row.expired_at_ms),
                    cleanup: proof.and_then(|(_, confirmed)| confirmed).map(|confirmed| {
                        if confirmed {
                            "confirmed"
                        } else {
                            "unconfirmed"
                        }
                    }),
                    snapshots: [],
                    cleanup_activity: proof.map(|(activity, _)| activity),
                })
                .ok_or(Refusal::NotFound))
        })
    }

    pub(crate) fn admit_build(
        &self,
        request: BuildRequest<'_>,
        host: HostObservation,
        resources: Resources,
        verify_sealed: impl FnOnce(Id, PairSlots) -> Option<[ArtifactEvidence; 2]>,
    ) -> Result<Result<BuildAdmission, Refusal>> {
        if validate_principal(request.principal).is_err()
            || request.recipe.len() != 32
            || !request
                .recipe
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Ok(Err(Refusal::Invalid));
        }
        let closed = self
            .gate
            .lock()
            .map_err(|_| anyhow::anyhow!("VM gate unavailable"))?;
        map_full(self.store.transact(|db| {
            let clock = self.clock.now();
            let now = utc(clock)?;
            let binding = store::Binding {
                principal: request.principal,
                key: request.key,
                subject: Subject::Recipe(request.recipe, Some(request.digest)),
                action: BUILD_ACTION,
            };
            let decision = self.reserve_build(
                db,
                request,
                &binding,
                clock,
                closed.rejects_fresh() || store::has_failed_clone_cleanup(db)?,
                host,
                resources,
                verify_sealed,
            )?;
            if let Err(reason) = decision {
                store::refusal_for(db, request.principal, None, BUILD_ACTION, now, reason)?;
            }
            Ok(decision)
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn reserve_build(
        &self,
        db: &Connection,
        request: BuildRequest<'_>,
        binding: &store::Binding<'_>,
        clock: ClockReading,
        closed: bool,
        host: HostObservation,
        resources: Resources,
        verify_sealed: impl FnOnce(Id, PairSlots) -> Option<[ArtifactEvidence; 2]>,
    ) -> Result<Result<BuildAdmission, Refusal>> {
        let now = utc(clock)?;
        match binding.replay(db, now, closed)? {
            Ok(Some(prior)) => return Ok(Ok(BuildAdmission::Existing(prior.operation))),
            Err(reason) => return Ok(Err(reason)),
            Ok(None) => {}
        }
        if let Some((template, slots)) = store::sealed_pair(db, request.recipe, request.digest)? {
            // Only a bounded read through the qualified runtime is permitted here.
            let Some([disk, vars]) = verify_sealed(template, slots) else {
                return Ok(Err(Refusal::Busy));
            };
            if !store::evidence_matches(db, slots.disk, disk, "sealed")?
                || !store::evidence_matches(db, slots.vars, vars, "sealed")?
            {
                return Ok(Err(Refusal::Busy));
            }
            let mut operation = binding.record(db, now, None, None)?;
            store::finish(
                db,
                operation.receipt.activity_id,
                Status::Succeeded,
                now,
                Some(true),
            )?;
            store::require_headroom(db)?;
            operation.receipt.status = Status::Succeeded;
            return Ok(Ok(BuildAdmission::Existing(operation)));
        }
        if store::count(db, "SELECT count(*) FROM vm_operations WHERE status=0", [])?
            >= store::MAX_CALLER_PENDING
        {
            return Ok(Err(Refusal::PendingFull));
        }
        if store::count(
            db,
            "SELECT EXISTS(SELECT 1 FROM vm_build_intents WHERE state<>'sealed')
                 OR EXISTS(SELECT 1 FROM vm_instances WHERE state IN (2,3,4))
                 OR EXISTS(SELECT 1 FROM vm_static_instances WHERE state IN (0,2,3))
                 OR EXISTS(SELECT 1 FROM vm_operations WHERE status=0
                     AND (action=3 OR binding_kind='template'))",
            [],
        )? != 0
        {
            return Ok(Err(Refusal::Busy));
        }
        if store::count(db, "SELECT count(*) FROM vm_templates", [])? >= 4 {
            return Ok(Err(Refusal::TemplateLimit));
        }
        if request.retained.images == 0
            || request.retained.staging != 0
            || request.transient.images == 0
        {
            return Ok(Err(Refusal::Invalid));
        }
        let Some(peak) = request
            .retained
            .total()
            .and_then(|bytes| bytes.checked_add(request.transient.total()?))
            .filter(|bytes| i64::try_from(*bytes).is_ok())
        else {
            return Ok(Err(Refusal::Disk));
        };
        let capacity = match self.policy.host(host, resources) {
            Ok(capacity) => capacity,
            Err(reason) => return Ok(Err(reason)),
        };
        if let Err(reason) = self.validate_disk(
            db,
            capacity,
            DiskClaim {
                staging: peak,
                ..DiskClaim::default()
            },
        )? {
            return Ok(Err(reason));
        }
        // Windows measures its install deadline from first launch. Allow
        // bounded preparation and settlement around that separate cutoff.
        let seconds = match Self::build_guest(request.recipe) {
            Guest::UbuntuX86_64 => 3_900,
            Guest::WindowsX86_64 => template::WINDOWS_BUILD_LIMIT.as_secs() + 300,
        };
        let pending = self.worker(clock, seconds)?;
        let operation = binding.record(db, now, None, None)?;
        let slots = store::reserve_build(db, request, operation, peak)?;
        store::require_headroom(db)?;
        let mut recipe_id = [0; 16];
        hex::decode_to_slice(request.recipe, &mut recipe_id)?;
        let effect = AdmittedEffect::Build {
            recipe_id,
            digest: request.digest,
        };
        let mut admitted = Admitted::new(binding, operation.id, effect);
        admitted.build = Some((slots, request.retained, request.transient));
        Ok(Ok(BuildAdmission::Fresh(
            Box::new(slots),
            PendingOperation {
                activity_id: operation.receipt.activity_id,
                admitted: Some(admitted),
                ..pending
            },
            operation,
        )))
    }

    pub(crate) fn admit_linked_clone(
        &self,
        request: Request<'_>,
        host: HostObservation,
        resources: Resources,
        golden: PairSlots,
        proof: [ArtifactEvidence; 2],
    ) -> Result<Result<CloneAdmission, Refusal>> {
        self.admit_linked_clone_observing(
            request,
            resources,
            golden,
            proof,
            |_, _| host,
            |_, _, _| Ok(()),
        )
    }

    pub(super) fn admit_linked_clone_observing(
        &self,
        mut request: Request<'_>,
        resources: Resources,
        golden: PairSlots,
        proof: [ArtifactEvidence; 2],
        observe: impl FnOnce(VmPolicy, &C) -> HostObservation,
        bind: impl FnOnce(&PendingOperation, PairSlots, OperationRef) -> Result<()>,
    ) -> Result<Result<CloneAdmission, Refusal>> {
        let Operation::Clone {
            template,
            lease_seconds,
        } = request.operation
        else {
            return Ok(Err(Refusal::Invalid));
        };
        let seconds = lease_seconds.unwrap_or(DEFAULT_LEASE_SECONDS);
        if validate_principal(request.principal).is_err() || lease(0, Some(seconds)).is_err() {
            return Ok(Err(Refusal::Invalid));
        }
        let digest = Sha256::new()
            .chain_update(b"arxcovo.clone.ttl.v1\0")
            .chain_update(seconds.to_be_bytes())
            .finalize()
            .into();
        let mut gate = self
            .gate
            .lock()
            .map_err(|_| anyhow::anyhow!("VM gate unavailable"))?;
        self.drain_untouched_clone(&mut gate)?;
        let admitted = map_full(self.store.transact(|db| {
            let clock = self.clock.now();
            let now = utc(clock)?;
            let binding = store::Binding {
                principal: request.principal,
                key: request.request_id,
                subject: Subject::Template(template, digest),
                action: Action::Clone as i64,
            };
            match binding.replay(
                db, now, gate.rejects_fresh() || store::has_failed_clone_cleanup(db)?,
            )? {
                    Ok(Some(prior)) => return Ok(Ok(CloneAdmission::Existing(prior.operation))),
                    Err(reason) => return Ok(Err(reason)),
                    Ok(None) => {}
                }
                if store::count(db, "SELECT count(*) FROM vm_operations WHERE status=0", [])?
                    >= store::MAX_CALLER_PENDING
                {
                    return Ok(Err(Refusal::PendingFull));
                }
                if store::count(db,
                    "SELECT EXISTS(SELECT 1 FROM vm_build_intents WHERE state<>'sealed')
                     OR EXISTS(SELECT 1 FROM vm_static_instances WHERE state IN (0,2,3))
                     OR EXISTS(SELECT 1 FROM vm_operations WHERE status=0 AND binding_kind='template')",
                    [],
                )? != 0 {
                    return Ok(Err(Refusal::Busy));
                }
                if golden.disk.generation != golden.vars.generation || store::count(db,
                    "SELECT count(*) FROM vm_build_intents b JOIN vm_generations g ON g.build_id=b.id
                     WHERE b.template_id=?1 AND b.state='sealed' AND g.active=1 AND g.id=?2",
                    params![template, golden.disk.generation],
                )? != 1
                    || !store::evidence_matches(db, golden.disk, proof[0], "sealed")?
                    || !store::evidence_matches(db, golden.vars, proof[1], "sealed")?
                {
                    return Ok(Err(Refusal::NotFound));
                }
                let capacity = match self.policy.host(observe(self.policy, &self.clock), resources) {
                    Ok(capacity) => capacity,
                    Err(reason) => return Ok(Err(reason)),
                };
                if let Err(reason) = self.validate_disk(db, capacity, request.disk)? {
                    return Ok(Err(reason));
                }
                let pending = self.worker(clock, 120)?;
                request.vm = store::new_id()?;
                let target = match target(db, &request, now)? {
                    Ok(target) => target,
                    Err(reason) => return Ok(Err(reason)),
                };
                let Target::Clone { expires, .. } = target else {
                    anyhow::bail!("invalid linked clone target");
                };
                let operation = binding.record(db, now, Some(request.vm), Some(expires))?;
                target.insert(db, &request, operation.receipt.activity_id, resources)?;
                let slots = store::plan_clone(db, request.vm)?;
                store::require_headroom(db)?;
                Ok(Ok(CloneAdmission::Fresh(request.vm, slots, PendingOperation {
                    activity_id: operation.receipt.activity_id,
                    admitted: Some(Admitted::new(
                        &binding,
                        operation.id,
                        AdmittedEffect::Clone {
                            template,
                            golden: golden.disk.generation,
                        },
                    )),
                    ..pending
                }, operation)))
        }))?;
        if let Ok(admission) = &admitted {
            self.bind_committed_clone(&mut gate, admission, bind)?;
        }
        Ok(admitted)
    }

    fn bind_committed_clone(
        &self,
        gate: &mut AdmissionGate,
        admission: &CloneAdmission,
        bind: impl FnOnce(&PendingOperation, PairSlots, OperationRef) -> Result<()>,
    ) -> Result<()> {
        // The issuer must see the committed keys. Admission remains serialized
        // and the controller retains the worker until this pre-effect bind succeeds.
        if let CloneAdmission::Fresh(vm, slots, worker, operation) = admission
            && let Err(error) = bind(worker, *slots, *operation)
        {
            gate.untouched_clone = Some(UntouchedClone {
                vm: *vm,
                last_expiry_failure: None,
                operation: operation.id,
                activity: worker.activity_id,
                slots: *slots,
            });
            self.drain_untouched_clone(gate)?;
            return Err(error);
        }
        Ok(())
    }

    fn drain_untouched_clone(&self, gate: &mut AdmissionGate) -> Result<()> {
        if let Some(clone) = &gate.untouched_clone {
            self.store.transact(|db| {
                store::fail_untouched_clone(
                    db,
                    clone.operation,
                    clone.activity,
                    clone.slots,
                    utc(self.clock.now())?,
                )
            })?;
            // The transaction can roll back at commit even after all SQL succeeds.
            gate.untouched_clone = None;
        }
        Ok(())
    }

    /// Run a bounded filesystem edge while the controller and ledger still hold the clone.
    /// The callback uses the supplied ledger connection and performs no nested transaction.
    #[allow(dead_code, reason = "the Linux TEST writer is not wired yet")]
    pub(super) fn with_linked_clone_effect<T>(
        &self,
        worker: &PendingOperation,
        operation: Id,
        slots: PairSlots,
        disk: DiskClaim,
        observe: impl FnOnce(&Connection, VmPolicy, &C) -> Option<Capacity>,
        effect: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<Result<T, Refusal>> {
        self.check_worker(worker)?;
        let Some(admitted) = worker.admitted.as_ref().filter(|admitted| {
            admitted.operation == operation && admitted.action == Action::Clone as i64
        }) else {
            return Ok(Err(Refusal::CleanupUnconfirmed));
        };
        let AdmittedEffect::Clone { template, .. } = admitted.effect else {
            return Ok(Err(Refusal::CleanupUnconfirmed));
        };
        if slots.disk.role != "disk"
            || slots.vars.role != "vars"
            || slots.disk.generation != slots.vars.generation
        {
            return Ok(Err(Refusal::CleanupUnconfirmed));
        }
        let gate = self
            .gate
            .lock()
            .map_err(|_| anyhow::anyhow!("VM gate unavailable"))?;
        if gate.rejects_fresh() {
            return Ok(Err(Refusal::Shutdown));
        }
        self.store.transact(|db| {
            if self.clock.now().monotonic >= worker.deadline {
                return Ok(Err(Refusal::Expired));
            }
            let expires: Option<i64> = db.query_row(
                "SELECT v.expires_ms FROM vm_operations o
                 JOIN vm_instances v ON v.id=o.vm AND v.principal=o.principal AND v.template=o.subject_id
                 JOIN vm_disk_claims c ON c.vm=v.id AND c.activity_id=o.activity_id
                 JOIN activity r ON r.id=o.activity_id AND r.vm=v.id AND r.principal=o.principal
                 JOIN vm_generations g ON g.vm_id=v.id AND g.id=?3
                 JOIN vm_artifacts d ON d.generation_id=g.id AND d.role='disk' AND d.object_key=?4
                 JOIN vm_artifacts f ON f.generation_id=g.id AND f.role='vars' AND f.object_key=?5
                 WHERE o.operation_id=?1 AND o.activity_id=?2 AND o.action=1
                   AND o.binding_kind='template' AND o.status=0 AND v.state=0 AND g.active=0
                   AND d.state='planned' AND f.state='planned'
                   AND c.snapshot IS NULL AND c.persistent=?6 AND c.staging=?7
                   AND o.principal=?8 AND o.request_key=?9 AND r.action=1 AND r.status=0
                   AND v.cleanup_id IS NULL AND v.cleanup_route IS NULL AND o.subject_id=?10",
                params![
                    operation, worker.activity_id, slots.disk.generation, slots.disk.key,
                    slots.vars.key, disk.persistent(), disk.staging,
                    admitted.principal, admitted.request.key, template,
                ],
                |row| row.get(0),
            ).optional()?;
            let Some(expires) = expires else {
                return Ok(Err(Refusal::CleanupUnconfirmed));
            };
            if utc(self.clock.now())? >= expires {
                return Ok(Err(Refusal::Expired));
            }
            let Some(capacity) = observe(db, self.policy, &self.clock) else {
                return Ok(Err(Refusal::DiskCeilingUnverified));
            };
            let now = self.clock.now();
            if now.monotonic >= worker.deadline || utc(now)? >= expires {
                return Ok(Err(Refusal::Expired));
            }
            // The existing charge already contributes both persistent and
            // staging bytes to disk_bytes.
            if let Err(refusal) = self.validate_disk(db, capacity, DiskClaim::default())? {
                return Ok(Err(refusal));
            }
            // Retirement and shutdown must wait until this synchronous edge
            // releases the ledger and admission gate.
            Ok(Ok(effect(db)?))
        })
    }

    #[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
    pub(super) fn linked_clone_origin(&self, worker: &PendingOperation) -> Result<(Id, Id)> {
        self.check_worker(worker)?;
        let Some(admitted) = worker.admitted.as_ref() else {
            anyhow::bail!("Linux TEST clone admission missing");
        };
        let AdmittedEffect::Clone { golden, .. } = admitted.effect else {
            anyhow::bail!("Linux TEST clone admission changed");
        };
        Ok((admitted.request.key, golden))
    }

    #[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
    pub(super) fn linux_test_context(&self) -> (VmPolicy, &C) {
        (self.policy, &self.clock)
    }

    fn worker(&self, clock: ClockReading, seconds: u64) -> Result<PendingOperation> {
        Ok(PendingOperation {
            activity_id: 0,
            deadline: clock
                .monotonic
                .checked_add(Duration::from_secs(seconds))
                .ok_or_else(|| anyhow::anyhow!("invalid VM deadline"))?,
            binding: Arc::clone(&self.worker_binding),
            admitted: None,
            intent_minted: AtomicBool::new(false),
        })
    }

    fn check_worker(&self, worker: &PendingOperation) -> Result<()> {
        ensure!(
            Arc::ptr_eq(&self.worker_binding, &worker.binding),
            "invalid VM worker handle"
        );
        Ok(())
    }

    pub(crate) fn build_evidence(
        &self,
        worker: &PendingOperation,
        build: Id,
        entries: &[(ArtifactSlot, Option<ArtifactEvidence>)],
    ) -> Result<()> {
        self.check_worker(worker)?;
        self.store.transact(|db| {
            for &(slot, evidence) in entries {
                ensure!(store::count(db,
                    "SELECT count(*) FROM vm_build_intents b JOIN vm_operations o USING(operation_id)
                     JOIN vm_generations g ON g.build_id=b.id WHERE b.id=?1 AND o.activity_id=?2
                       AND b.state='pending' AND o.status=0 AND g.id=?3 AND g.active=0",
                    params![build, worker.activity_id, slot.generation],
                )? == 1, "invalid build artifact binding");
                if let Some(evidence) = evidence {
                    store::identify(db, slot, evidence)?;
                } else {
                    store::created(db, slot)?;
                }
            }
            store::require_headroom(db)
        })
    }

    pub(crate) fn finish_build(
        &self,
        worker: &PendingOperation,
        slots: BuildSlots,
        request: BuildRequest<'_>,
        proof: [ArtifactEvidence; 2],
    ) -> Result<Status> {
        self.check_worker(worker)?;
        self.store.transact(|db| {
            let clock = self.clock.now();
            let now = utc(clock)?;
            if clock.monotonic >= worker.deadline {
                store::abandon_build(db, slots.id, worker.activity_id, now)?;
                return Ok(Status::Interrupted);
            }
            store::publish_build(
                db,
                worker.activity_id,
                slots,
                request,
                Self::build_guest(request.recipe),
                proof,
                now,
            )?;
            Ok(Status::Succeeded)
        })
    }

    /// Seal the native build while its exact primary writer exclusions are held.
    #[cfg(all(windows, target_arch = "x86_64"))]
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "the closed TEST installation lands in 7c 16")
    )]
    pub(crate) fn finish_native_build(
        &self,
        worker: &PendingOperation,
        slots: BuildSlots,
        request: BuildRequest<'_>,
        seal: &super::qualification::BuildSeal<'_>,
        check: impl Fn() -> bool,
    ) -> Result<Status> {
        self.check_worker(worker)?;
        let admitted = worker
            .admitted()
            .ok_or_else(|| anyhow::anyhow!("missing build admission"))?;
        ensure!(
            admitted.build == Some((slots, request.retained, request.transient)),
            "invalid native build claim"
        );
        self.store.transact(|db| {
            ensure!(check(), "native build interrupted");
            let reading = self.clock.now();
            ensure!(
                reading.monotonic < worker.deadline,
                "native build interrupted"
            );
            let (scope, proof) = seal.evidence(slots.pair)?;
            store::publish_native_build(
                db,
                worker.activity_id,
                slots,
                request,
                Self::build_guest(request.recipe),
                scope,
                proof,
                utc(reading)?,
            )?;
            ensure!(
                check() && self.clock.now().monotonic < worker.deadline,
                "native build interrupted"
            );
            Ok(Status::Succeeded)
        })
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn commit_static_build(
        &self,
        worker: &PendingOperation,
        slots: BuildSlots,
        request: BuildRequest<'_>,
        scope: store::native::Scope,
        proof: [ArtifactEvidence; 2],
        current: impl Fn() -> bool,
    ) -> Result<()> {
        self.check_worker(worker)?;
        self.store.transact(|db| {
            let live = || current() && self.clock.now().monotonic < worker.deadline;
            ensure!(live(), "static build retired");
            store::publish_native_build(
                db,
                worker.activity_id,
                slots,
                request,
                Guest::UbuntuX86_64,
                scope,
                proof,
                utc(self.clock.now())?,
            )?;
            ensure!(live(), "static build retired");
            Ok(())
        })
    }

    /// Whether the controller's clock has reached the worker's deadline.
    #[cfg(all(windows, target_arch = "x86_64"))]
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "the closed TEST installation lands in 7c 16")
    )]
    pub(crate) fn worker_expired(&self, worker: &PendingOperation) -> bool {
        self.clock.now().monotonic >= worker.deadline
    }

    pub(crate) fn fail_build(
        &self,
        worker: &PendingOperation,
        slots: BuildSlots,
        untouched: bool,
    ) -> Result<()> {
        self.fail_build_with(worker, slots, untouched, None)
    }

    /// As [`VmController::fail_build`]. A staged build failure records the
    /// worker's proven cause; an untouched build stays a cancellation.
    pub(crate) fn fail_build_with(
        &self,
        worker: &PendingOperation,
        slots: BuildSlots,
        untouched: bool,
        cause: Option<FailureReason>,
    ) -> Result<()> {
        self.check_worker(worker)?;
        self.store.transact(|db| {
            let now = utc(self.clock.now())?;
            if untouched {
                store::cancel_untouched_build(db, slots, worker.activity_id, now)
            } else {
                store::abandon_build_with(db, slots.id, worker.activity_id, now, cause)
            }
        })
    }

    #[cfg(test)]
    pub(crate) fn finish_linked_clone(
        &self,
        worker: &PendingOperation,
        slots: PairSlots,
        proof: Option<[ArtifactEvidence; 2]>,
    ) -> Result<Status> {
        self.finish_linked_clone_with(worker, slots, proof.ok_or(None))
    }

    /// As [`VmController::finish_linked_clone`]; a failed clone may carry
    /// its worker's proven cause.
    pub(crate) fn finish_linked_clone_with(
        &self,
        worker: &PendingOperation,
        slots: PairSlots,
        outcome: Result<[ArtifactEvidence; 2], Option<FailureReason>>,
    ) -> Result<Status> {
        self.check_worker(worker)?;
        self.store.transact(|db| {
            let clock = self.clock.now();
            let (proof, cause) = match outcome {
                Ok(pair) => (Some(pair), None),
                Err(cause) => (None, cause),
            };
            store::settle_clone(
                db,
                worker.activity_id,
                slots,
                proof,
                clock.monotonic < worker.deadline,
                utc(clock)?,
                cause,
            )
        })
    }

    /// Record an already sealed template and its retained bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the admission gate lock is poisoned or the store transaction fails.
    pub fn seal_template(
        &self,
        template: &SealedTemplate,
        host: HostObservation,
        resources: Resources,
    ) -> Result<Result<(), Refusal>> {
        self.record_sealed_template(template, self.policy.host(host, resources))
    }

    /// Record retained bytes under the normal gate, ledger limits and disk policy.
    /// The installed catalog already has a sealed golden and needs only storage
    /// capacity. This transaction cannot admit a clone or start a worker.
    pub(super) fn record_sealed_template(
        &self,
        template: &SealedTemplate,
        capacity: Result<Capacity, Refusal>,
    ) -> Result<Result<(), Refusal>> {
        let closed = self
            .gate
            .lock()
            .map_err(|_| anyhow::anyhow!("VM gate unavailable"))?;
        if closed.rejects_fresh() {
            return Ok(Err(Refusal::Shutdown));
        }
        let result = self.store.transact(|db| {
            if store::has_failed_clone_cleanup(db)? {
                return Ok(Err(Refusal::Shutdown));
            }
            store::require_headroom(db)?;
            let now = utc(self.clock.now())?;
            let capacity = match capacity {
                Ok(capacity) => capacity,
                Err(reason) => return Ok(Err(reason)),
            };
            if template.disk.images == 0 || template.disk.staging != 0 {
                return Ok(Err(Refusal::Invalid));
            }
            if let Err(reason) = self.validate_disk(db, capacity, template.disk)? {
                return Ok(Err(reason));
            }
            if store::count(
                db,
                "SELECT (SELECT count(*) FROM vm_templates)
                + (SELECT count(*) FROM vm_build_intents WHERE state<>'sealed')",
                [],
            )? >= 4
            {
                return Ok(Err(Refusal::TemplateLimit));
            }
            let written = db.execute(
                "INSERT INTO vm_templates VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT DO NOTHING",
                params![
                    template.id,
                    template.guest as i64,
                    template.recipe_digest,
                    template.disk_digest,
                    template.vars_digest,
                    template.disk.persistent()
                ],
            )?;
            if written == 0 {
                return Ok(Err(Refusal::Busy));
            }
            let id = store::activity(db, "arxd", template.id, Action::SealTemplate, now)?;
            store::finish(db, id, Status::Succeeded, now, None)?;
            store::require_headroom(db)?;
            Ok(Ok(()))
        });
        map_full(result)
    }

    /// Extend relative to the current UTC time. A due or claimed instance
    /// cannot be revived through extension. An admitted retry returns the
    /// expiry recorded by the original request, even when its TTL changes.
    ///
    /// # Errors
    ///
    /// Returns an error if the admission gate lock is poisoned or the store transaction fails.
    pub fn extend_lease(
        &self,
        principal: &str,
        vm: Id,
        request_id: RequestId,
        seconds: u64,
    ) -> Result<Result<i64, Refusal>> {
        let closed = self
            .gate
            .lock()
            .map_err(|_| anyhow::anyhow!("VM gate unavailable"))?;
        if validate_principal(principal).is_err() {
            return Ok(Err(Refusal::Invalid));
        }
        let result = self.store.transact(|db| {
            let now = utc(self.clock.now())?;
            let binding = store::Binding {
                principal,
                subject: Subject::Vm(vm),
                key: request_id,
                action: Action::Extend as i64,
            };
            match binding.replay(db, now, closed.closed)? {
                Ok(Some(prior)) => {
                    ensure!(
                        prior.operation.receipt.status == Status::Succeeded,
                        "invalid extension receipt"
                    );
                    return Ok(Ok(prior
                        .lease_end
                        .ok_or_else(|| anyhow::anyhow!("missing extension result"))?));
                }
                Err(reason) => {
                    store::refusal(db, principal, vm, Action::Extend, now, reason)?;
                    return Ok(Err(reason));
                }
                Ok(None) => {}
            }
            store::purge_tombstones(db, now)?;
            let requested = lease(now, Some(seconds));
            let decision = match (owned_vm(db, principal, vm)?, requested) {
                (_, Err(reason)) => Err(reason),
                (None, _) if store::expired_status(db, principal, vm)?.is_some() => {
                    Err(Refusal::Expired)
                }
                (None, _) => Err(Refusal::NotFound),
                (Some(lease), Ok(end)) => match lease.check(now) {
                    Err(reason) => Err(reason),
                    Ok(()) if closed.custody_uncertain || store::has_failed_clone_cleanup(db)? => {
                        Err(Refusal::Shutdown)
                    }
                    Ok(()) if end < lease.expires => Err(Refusal::Invalid),
                    Ok(()) => {
                        db.execute(
                            "UPDATE vm_instances SET expires_ms=?2 WHERE id=?1",
                            params![vm, end],
                        )?;
                        let id = binding
                            .record(db, now, Some(vm), Some(end))?
                            .receipt
                            .activity_id;
                        store::finish(db, id, Status::Succeeded, now, None)?;
                        store::require_headroom(db)?;
                        Ok(end)
                    }
                },
            };
            if let Err(reason) = decision {
                store::refusal(db, principal, vm, Action::Extend, now, reason)?;
            }
            Ok(decision)
        });
        map_full(result)
    }

    #[cfg(test)]
    pub(super) fn reaper_test_store(&self) -> &VmStore {
        &self.store
    }

    /// Seal fresh admission while letting workers settle and callers replay.
    ///
    /// # Errors
    ///
    /// Returns an error if the admission gate lock is poisoned.
    pub fn close_admission(&self) -> Result<()> {
        #[cfg(any(test, target_os = "linux"))]
        self.admission_closed
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let mut gate = self
            .gate
            .lock()
            .map_err(|_| anyhow::anyhow!("VM gate unavailable"))?;
        gate.closed = true;
        Ok(())
    }

    /// Called after the supervisor has joined the runner and drained workers.
    /// Mark residual metadata interrupted without invalidating a live worker.
    ///
    /// # Errors
    ///
    /// Returns an error if admission has not been closed, locks are poisoned, or recovery fails.
    pub fn recover_after_drain(&self) -> Result<()> {
        let _sweep = self
            .sweeps
            .lock()
            .map_err(|_| anyhow::anyhow!("VM reaper unavailable"))?;
        let mut gate = self
            .gate
            .lock()
            .map_err(|_| anyhow::anyhow!("VM gate unavailable"))?;
        ensure!(gate.closed, "close VM admission before recovery");
        self.drain_untouched_clone(&mut gate)?;
        self.store
            .transact(|db| store::recover(db, utc(self.clock.now())?))
    }

    fn validate_disk(
        &self,
        db: &Connection,
        capacity: Capacity,
        disk: DiskClaim,
    ) -> Result<Result<(), Refusal>> {
        let Some(additional) = disk.total().filter(|n| i64::try_from(*n).is_ok()) else {
            return Ok(Err(Refusal::Disk));
        };
        let Some(charged) = store::disk_bytes(db)? else {
            return Ok(Err(Refusal::Disk));
        };
        Ok(self.policy.disk(capacity, charged, additional))
    }
}

fn map_full<T>(result: Result<Result<T, Refusal>>) -> Result<Result<T, Refusal>> {
    match result {
        Err(error) if store::full(&error) => Ok(Err(Refusal::StateHeadroom)),
        result => result,
    }
}

fn utc(clock: ClockReading) -> Result<i64> {
    ensure!((0..=MAX_UTC_MS).contains(&clock.utc_ms), "invalid VM clock");
    Ok(clock.utc_ms)
}

fn timeout(operation: &Operation<'_>) -> Result<u64, Refusal> {
    match operation {
        Operation::Script {
            script,
            timeout_seconds,
        } => {
            if script.is_empty()
                || script.len() > 4096
                || script.as_bytes().contains(&0)
                || !(1..=120).contains(timeout_seconds)
            {
                return Err(Refusal::Invalid);
            }
            Ok(*timeout_seconds)
        }
        _ => Ok(120),
    }
}

struct VmLease {
    state: i64,
    expires: i64,
    cleanup_uncertain: bool,
}

impl VmLease {
    fn check(&self, now: i64) -> Result<(), Refusal> {
        if self.cleanup_uncertain {
            Err(Refusal::CleanupUnconfirmed)
        } else if self.state == 4 || self.expires <= now {
            Err(Refusal::Expired)
        } else {
            Ok(())
        }
    }
}

fn owned_vm(db: &Connection, principal: &str, vm: Id) -> Result<Option<VmLease>> {
    Ok(db
        .query_row(
            "SELECT state,expires_ms,coalesce(cleanup_route<>'lease',0)
             FROM vm_instances WHERE id=?1 AND principal=?2
               AND id NOT IN (SELECT vm FROM linux_test_qualification_v1)",
            params![vm, principal],
            |row| {
                Ok(VmLease {
                    state: row.get(0)?,
                    expires: row.get(1)?,
                    cleanup_uncertain: row.get(2)?,
                })
            },
        )
        .optional()?)
}

enum Target {
    Existing,
    Static,
    Clone { template: Id, expires: i64 },
}

impl Target {
    fn insert(
        self,
        db: &Connection,
        request: &Request<'_>,
        id: i64,
        resources: Resources,
    ) -> Result<()> {
        match self {
            Self::Existing => {}
            Self::Static => return Ok(()),
            Self::Clone { template, expires } => {
                db.execute("INSERT INTO vm_instances(id,template,principal,expires_ms,dashboard_cpus,dashboard_memory)
                    VALUES(?1,?2,?3,?4,?5,?6)",
                    params![request.vm, template, request.principal, expires,
                        (resources.vcpus <= 1024).then_some(resources.vcpus),
                        (resources.guest_ram <= 9_007_199_254_740_991).then_some(resources.guest_ram)])?;
            }
        }
        if request.disk.total().is_some_and(|n| n > 0) {
            db.execute(
                "INSERT INTO vm_disk_claims VALUES(?1,?2,?3,?4,?5)",
                params![
                    id,
                    request.vm,
                    Option::<Id>::None,
                    request.disk.persistent(),
                    request.disk.staging
                ],
            )?;
        }
        Ok(())
    }
}

fn target(db: &Connection, request: &Request<'_>, now: i64) -> Result<Result<Target, Refusal>> {
    if let Operation::Clone {
        template,
        lease_seconds,
    } = request.operation
    {
        let expires = match lease(now, lease_seconds) {
            Ok(expires) if request.disk.images > 0 => expires,
            _ => return Ok(Err(Refusal::Invalid)),
        };
        if store::count(
            db,
            "SELECT EXISTS(SELECT 1 FROM vm_templates WHERE id=?1)",
            [template],
        )? == 0
            || store::static_vm::is_compose_template(db, template)?
        {
            return Ok(Err(Refusal::NotFound));
        }
        if store::static_vm::instance_count(db)? >= store::MAX_INSTANCES {
            return Ok(Err(Refusal::InstanceLimit));
        }
        store::purge_tombstones(db, now)?;
        if store::count(
            db,
            "SELECT EXISTS(SELECT 1 FROM vm_instances WHERE id=?1)
            OR EXISTS(SELECT 1 FROM linux_test_qualification_v1 WHERE vm=?1)
            OR EXISTS(SELECT 1 FROM vm_tombstones WHERE id=?1)
            OR EXISTS(SELECT 1 FROM vm_static_instances WHERE id=?1)",
            [request.vm],
        )? != 0
        {
            return Ok(Err(Refusal::Busy));
        }
        return Ok(Ok(Target::Clone { template, expires }));
    }
    if let Some(state) = store::static_vm::owned_state(db, request.principal, request.vm)? {
        return static_target(db, request, state);
    }
    let Some(lease) = owned_vm(db, request.principal, request.vm)? else {
        return Ok(Err(Refusal::NotFound));
    };
    if let Err(reason) = lease.check(now) {
        return Ok(Err(reason));
    }
    let state = lease.state;
    if !matches!(state, 1 | 2) || store::snapshot::has_pending_vm_activity(db, request.vm)? {
        return Ok(Err(Refusal::Busy));
    }
    if request.disk.images != 0 || request.disk.metadata != 0 {
        return Ok(Err(Refusal::Invalid));
    }
    if store::snapshot::unsettled(db, request.vm)? {
        return Ok(Err(Refusal::CleanupUnconfirmed));
    }
    match request.operation {
        Operation::Start if state == 1 => {
            if store::count(
                db,
                "SELECT EXISTS(SELECT 1 FROM vm_instances WHERE state IN (2,3,4))
                OR EXISTS(SELECT 1 FROM vm_static_instances WHERE state IN (0,2,3))
                OR EXISTS(SELECT 1 FROM activity WHERE action=3 AND status=0)
                OR EXISTS(SELECT 1 FROM vm_build_intents WHERE state<>'sealed')
                OR EXISTS(SELECT 1 FROM vm_operations WHERE status=0 AND binding_kind='template')",
                [],
            )? != 0
            {
                return Ok(Err(Refusal::Busy));
            }
            Ok(Ok(Target::Existing))
        }
        Operation::Stop | Operation::Script { .. } if state == 2 => Ok(Ok(Target::Existing)),
        _ => Ok(Err(Refusal::Busy)),
    }
}

#[cfg(test)]
impl<C: Clock> VmController<C> {
    /// Direct store access for pressure and ledger witnesses.
    pub(crate) fn store_for_test(&self) -> &VmStore {
        &self.store
    }
}

#[cfg(test)]
impl<C: Clock> VmController<C> {
    pub(crate) fn finish_fixture_stop(
        &self,
        worker: &PendingOperation,
        vm: Id,
        epoch: Id,
        pair: Option<store::snapshot::Pair>,
        disposition: super::runtime::StopDisposition,
    ) -> Result<Status> {
        use super::runtime::StopDisposition;
        self.check_worker(worker)?;
        self.store.transact(|db| {
            let now = self.clock.now();
            let before_deadline = now.monotonic < worker.deadline;
            ensure!(store::count(db,
                "SELECT count(*) FROM vm_operations WHERE activity_id=?1 AND vm=?2 AND action=4 AND status=0",
                params![worker.activity_id, vm],
            )? == 1, "invalid offline release worker");
            match disposition {
                StopDisposition::CleanRelease => {
                    let completion = if before_deadline {
                        Completion::Succeeded
                    } else {
                        Completion::CleanupUnconfirmed
                    };
                    let status =
                        store::settle_operation(db, worker.activity_id, utc(now)?, completion)?;
                    if status == Status::Succeeded
                        && let Some(pair) = pair
                    {
                        store::snapshot::prove_stop(db, vm, epoch, pair, disposition)?;
                    }
                    Ok(status)
                }
                StopDisposition::DirtyRelease => {
                    // Safely released after a failed graceful stop: settle the
                    // stop operation as unconfirmed/dirty recovery, and persist
                    // the typed dirty release disposition independently of
                    // generic cleanup confirmation.
                    let is_static = store::count(
                        db,
                        "SELECT EXISTS(SELECT 1 FROM vm_static_instances WHERE id=?1)",
                        [vm],
                    )? != 0;
                    let completion = if is_static && before_deadline {
                        Completion::Failed
                    } else {
                        Completion::CleanupUnconfirmed
                    };
                    let status = store::settle_with_script(
                        db,
                        worker.activity_id,
                        utc(now)?,
                        completion,
                        None,
                        Some(FailureReason::DirtyStop),
                    )?;
                    if let Some(pair) = pair {
                        store::snapshot::prove_stop(db, vm, epoch, pair, disposition)?;
                    }
                    Ok(status)
                }
                StopDisposition::ChargedQuarantine => store::settle_with_script(
                    db,
                    worker.activity_id,
                    utc(now)?,
                    Completion::CleanupUnconfirmed,
                    None,
                    Some(FailureReason::DirtyStop),
                ),
            }
        })
    }
}

#[cfg(test)]
mod snapshot_tests;
#[cfg(test)]
mod static_compose_tests;
#[cfg(test)]
mod tests;
