#![forbid(unsafe_code)]

use crate::{
    service::application::tests::private_temp,
    store::vm::{
        count,
        installed_linux::{
            BootIntent, EnrollmentInput, HeldWriterEpoch, InstalledScope,
            InstalledStorageAdmission, OutboxKind, OutboxRecord, OutboxState, PreparationMember,
            PreparedCloneCustody, RestartMediaProof, StartReconciliationStatus, StorageAllocation,
            StorageScopeCustody, StorageWriterCustody, boot_intent, load_vm_storage_meta,
        },
        linux_committed::proof::CommittedClone,
        linux_test::{BootEpoch, current_boot_with_release, record_release},
    },
    vm::{
        Action, ArtifactEvidence, Capacity, Clock, ClockReading, Completion, DiskClaim,
        ExpiryClaim, FailureReason, HostObservation, Id, InstalledCreateAdmission,
        InstalledCreatePlan, InstalledCreateRequest, InstalledRunAdmission, InstalledRunPlan,
        InstalledRunRequest, PairSlots, Refusal, RequestId, Resources, RunSettlement, Status,
        VmController, VmPolicy,
        paths::{ArtifactPin, FileIdentity},
        pre_recover_run_in_tx,
    },
};
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use std::{
    sync::{
        Arc,
        atomic::{AtomicI64, AtomicU32, Ordering},
    },
    time::Instant,
};

mod expiry_race;
mod refused_start;
#[path = "tests/storage.rs"]
mod storage;
mod tx1_tx2;

const T0: i64 = 1_760_000_000_000;

/// Typed fixture custody for a single clone admission. `reserve` counts, borrows the writer epoch
/// inside the admission transaction (see [`borrow_writer_epoch`]), then selects the scope.
pub(crate) struct TypedCustodyStorage<'a> {
    writer: Box<dyn Fn() -> Result<StorageWriterCustody> + Send + Sync + 'a>,
    allocate: Box<dyn Fn(Id) -> Result<StorageScopeCustody> + Send + Sync + 'a>,
    pub(crate) reserves: AtomicU32,
}

pub(crate) type FixtureStorage = TypedCustodyStorage<'static>;

impl<'a> TypedCustodyStorage<'a> {
    pub(crate) fn new(
        writer: impl Fn() -> Result<StorageWriterCustody> + Send + Sync + 'a,
        allocate: impl Fn(Id) -> Result<StorageScopeCustody> + Send + Sync + 'a,
    ) -> Self {
        Self {
            writer: Box::new(writer),
            allocate: Box::new(allocate),
            reserves: AtomicU32::new(0),
        }
    }
}

impl crate::store::vm::installed_linux::CreateSession for TypedCustodyStorage<'_> {
    fn verify_prepared(
        &self,
        _: &Connection,
        _: &InstalledCreatePlan,
        _: &PreparedCloneCustody,
    ) -> Result<()> {
        Ok(())
    }
    fn published(&self) {}
    fn checkpointed(&self) -> bool {
        false
    }
}

impl InstalledStorageAdmission for TypedCustodyStorage<'_> {
    fn reserve(
        &self,
        db: &Connection,
        allocation: StorageAllocation,
    ) -> Result<Result<(HeldWriterEpoch, StorageScopeCustody), Refusal>> {
        self.reserves.fetch_add(1, Ordering::SeqCst);
        let held = match borrow_writer_epoch(db, (self.writer)()?)? {
            Ok(held) => held,
            Err(reason) => return Ok(Err(reason)),
        };
        Ok(Ok((held, (self.allocate)(allocation.vm)?)))
    }
}

/// Borrow the typed writer epoch inside the admission transaction. The same journal, boot and
/// binding reuse the current epoch unchanged; otherwise F-2a's `StorageWriter::acquire` rule
/// (`linux_storage/writer.rs`) applies with no verified prior-boot recovery: a first writer
/// inserts epoch 1, the same binding on a new boot or a new boot with no held allocation bumps
/// it, and another binding on the same boot, or on a new boot while an allocation is held, is
/// refused.
pub(crate) fn borrow_writer_epoch(
    db: &Connection,
    writer: StorageWriterCustody,
) -> Result<Result<HeldWriterEpoch, Refusal>> {
    anyhow::ensure!(
        writer.journal != [0; 32] && writer.boot_id != [0; 16] && writer.binding != [0; 32],
        "invalid F-2a writer custody"
    );
    let ids = params![writer.journal, writer.boot_id, writer.binding];
    let current = db
        .query_row(
            "SELECT epoch FROM linux_test_writer_v1
             WHERE singleton=1 AND journal=?1 AND boot_id=?2 AND binding=?3",
            ids,
            |r| r.get(0),
        )
        .optional()?;
    let epoch = match current {
        Some(epoch) => Some(epoch),
        None => db
            .query_row(
                "INSERT INTO linux_test_writer_v1 VALUES (1,?1,?2,?3,1)
                 ON CONFLICT(singleton) DO UPDATE SET
                    boot_id=excluded.boot_id,binding=excluded.binding,epoch=epoch+1
                 WHERE journal=excluded.journal AND epoch<9223372036854775807
                   AND (binding=excluded.binding OR (boot_id<>excluded.boot_id
                     AND NOT EXISTS(SELECT 1 FROM linux_test_allocation_v1
                                    WHERE held_generation IS NOT NULL)))
                 RETURNING epoch",
                ids,
                |r| r.get(0),
            )
            .optional()?,
    };
    Ok(epoch
        .map(|epoch| HeldWriterEpoch {
            journal: writer.journal,
            binding: writer.binding,
            epoch,
        })
        .ok_or(Refusal::CleanupUnconfirmed))
}

pub(crate) const FIXTURE_WRITER: StorageWriterCustody = StorageWriterCustody {
    journal: [0x51; 32],
    boot_id: [0x52; 16],
    binding: [0x53; 32],
};

pub(crate) fn fixture_storage(
    writer: StorageWriterCustody,
    claim: Id,
    key: u8,
    gid: u32,
) -> FixtureStorage {
    let scope = StorageScopeCustody {
        id: claim,
        gid,
        anchor: [key; 16],
        baseline_objects: 8,
        baseline_bytes: 1024,
    };
    TypedCustodyStorage::new(move || Ok(writer), move |_| Ok(scope))
}

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

#[derive(Clone)]
pub(crate) struct FakeClock(Arc<AtomicI64>);
impl FakeClock {
    fn set(&self, ms: i64) {
        self.0.store(ms, Ordering::SeqCst);
    }
    fn ms(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}
impl Clock for FakeClock {
    fn now(&self) -> ClockReading {
        ClockReading {
            utc_ms: self.ms(),
            monotonic: Instant::now(),
        }
    }
}

fn test_host() -> (HostObservation, Resources, DiskClaim) {
    let cap = Capacity {
        free_bytes: 200 * GIB,
        managed_bytes: 0,
    };
    (
        HostObservation {
            owner_idle: Some(true),
            logical_cpus: Some(16),
            available_ram: Some(48 * GIB),
            capacity: Some(cap),
        },
        Resources {
            vcpus: 2,
            guest_ram: 2 * GIB,
            overhead_ram: 256 * MIB,
        },
        DiskClaim {
            staging: 128 * MIB,
            images: 2 * GIB,
            metadata: 64 * MIB,
        },
    )
}

fn prepared_custody(tag: u8) -> PreparedCloneCustody {
    let (d, f1, f2) = (
        [tag; 16],
        [tag.wrapping_add(1); 16],
        [tag.wrapping_add(2); 16],
    );
    let m = |file: Id, i: u8| PreparationMember {
        volume: 7,
        file,
        created_secs: 1_760_000_000,
        created_nanos: 123,
        incarnation: [i; 16],
    };
    let ev = |file: Id, size: u64, s: u8| {
        let (identity, pin) = (
            FileIdentity { volume: 7, file },
            ArtifactPin {
                size,
                sha256: [s; 32],
            },
        );
        ArtifactEvidence {
            identity,
            directory: d,
            pin,
        }
    };
    let seed = ArtifactPin {
        size: 4096,
        sha256: [0xA3; 32],
    };
    PreparedCloneCustody {
        evidence: [ev(f1, 16 * MIB, 0xA1), ev(f2, 2 * MIB, 0xA2)],
        seed,
        root: m([0x90; 16], 1),
        slot: m(d, 2),
        seed_member: m([0x91; 16], 3),
        disk_member: m(f1, 4),
        vars_member: m(f2, 5),
    }
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[test]
fn first_create_and_start_consume_logind_idle_before_any_boot_record() -> Result<()> {
    let setup = Setup::open()?;
    let (controller, scope) = (&setup.ctrl, &setup.scope);
    let record = setup.dir.path().join("guest/linux-test-guest.v1");
    assert!(!record.exists());
    let [idle, ..] = crate::service::guest_bus::pre_boot_readings();
    let host = HostObservation {
        owner_idle: idle,
        logical_cpus: Some(32),
        available_ram: Some(22 * GIB),
        capacity: Some(Capacity {
            managed_bytes: 20 * GIB,
            free_bytes: 170 * GIB,
        }),
    };
    let vm = [0x31; 16];
    let (mut create, storage) = setup.new_req(vm, [0x32; 16], 11, 2001);
    create.host = host;
    let InstalledCreateAdmission::Fresh(plan) = controller
        .installed_admit_create(scope, &create, &storage, |_| Ok(()))?
        .expect("admission")
    else {
        anyhow::bail!("expected a fresh create")
    };
    assert_eq!(storage.reserves.load(Ordering::SeqCst), 1);
    let prepared = prepared_custody(21);
    let (status, _) = controller
        .installed_publish_create_guarded(scope, &plan, &prepared, &storage, |_| Ok(()))?
        .expect("publish");
    assert_eq!(status, Status::Succeeded);
    controller.installed_mark_enrolling(vm)?;
    controller.installed_mark_outbox(
        scope,
        &setup.outbox(plan.operation.id)?,
        OutboxState::Settled,
    )?;
    let mut start = setup.run_req(Action::Start, vm, 12);
    start.host = host;
    let InstalledRunAdmission::Fresh(run) = controller
        .installed_admit_start_stop(scope, &start, |_| Ok(()))?
        .expect("start")
    else {
        anyhow::bail!("expected a fresh start")
    };
    assert!(!record.exists());
    setup.rec_first(&run, [0x33; 16])?;
    Ok(())
}

/// Installed controller fixture shared with the release-gate concurrency tests.
pub(crate) struct Setup {
    dir: tempfile::TempDir,
    clock: FakeClock,
    pub(crate) ctrl: VmController<FakeClock>,
    pub(crate) scope: InstalledScope,
    golden: (PairSlots, [ArtifactEvidence; 2]),
}

impl Setup {
    pub(crate) fn open() -> Result<Self> {
        Self::open_for("alice", 1000, 1000)
    }

    pub(in crate::vm) fn open_for(principal: &str, uid: u32, gid: u32) -> Result<Self> {
        let (dir, clock) = (private_temp(), FakeClock(Arc::new(AtomicI64::new(T0))));
        let ctrl = VmController::open(dir.path(), VmPolicy::default(), clock.clone())?;
        let (tpl, ggen) = ([0x10; 16], [0x20; 16]);
        ctrl.installed_seed_template(tpl, ggen, "ubuntu-test", [0x33; 32])?;
        let scope = ctrl.installed_ensure_enrollment(&EnrollmentInput {
            principal,
            uid,
            gid,
            credential_incarnation: 1,
            template_id: tpl,
            golden_generation: ggen,
            binding_digest: [0x44; 32],
        })?;
        let golden = ctrl.installed_sealed_golden(&scope)?.expect("golden");
        let catalog = ctrl.installed_catalog_template(&scope)?;
        assert_eq!(catalog.as_deref(), Some("ubuntu-test"));
        Ok(Self {
            dir,
            clock,
            ctrl,
            scope,
            golden,
        })
    }

    /// The fixture on a fresh store that has no catalog rows: `publish` must create the
    /// sealed golden itself, as the installed route does on a new install.
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    pub(in crate::vm) fn open_published(
        publish: impl FnOnce(&VmController<FakeClock>, &InstalledScope) -> Result<()>,
    ) -> Result<Self> {
        let (dir, clock) = (private_temp(), FakeClock(Arc::new(AtomicI64::new(T0))));
        let ctrl = VmController::open(dir.path(), VmPolicy::default(), clock.clone())?;
        let scope = ctrl.installed_ensure_enrollment(&EnrollmentInput {
            principal: "alice",
            uid: 1000,
            gid: 1000,
            credential_incarnation: 1,
            template_id: [0x10; 16],
            golden_generation: [0x20; 16],
            binding_digest: [0x44; 32],
        })?;
        anyhow::ensure!(
            ctrl.installed_catalog_template(&scope)?.is_none()
                && ctrl.installed_sealed_golden(&scope)?.is_none(),
            "the fresh store already has a golden"
        );
        publish(&ctrl, &scope)?;
        let golden = ctrl.installed_sealed_golden(&scope)?.expect("golden");
        Ok(Self {
            dir,
            clock,
            ctrl,
            scope,
            golden,
        })
    }

    /// Request plus typed-custody storage for the fixture writer.
    pub(crate) fn new_req(
        &self,
        vm: Id,
        claim: Id,
        key: u8,
        gid: u32,
    ) -> (InstalledCreateRequest, FixtureStorage) {
        (
            self.request(vm, key),
            fixture_storage(FIXTURE_WRITER, claim, key, gid),
        )
    }

    pub(crate) fn request(&self, vm: Id, key: u8) -> InstalledCreateRequest {
        let (host, resources, disk) = test_host();
        InstalledCreateRequest {
            vm_id: vm,
            request_id: RequestId {
                key: [key; 16],
                issued_at_ms: self.clock.ms(),
            },
            template_id: self.scope.template_id,
            ttl_seconds: 3600,
            disk,
            host,
            resources,
            golden: self.golden,
        }
    }

    fn run_req(&self, action: Action, vm_id: Id, key: u8) -> InstalledRunRequest {
        let (host, resources, _) = test_host();
        let request_id = RequestId {
            key: [key; 16],
            issued_at_ms: self.clock.ms(),
        };
        InstalledRunRequest {
            action,
            vm_id,
            request_id,
            host,
            resources,
        }
    }

    pub(in crate::vm) fn create_and_publish(
        &self,
        vm_id: Id,
        claim_id: Id,
        key: u8,
    ) -> Result<InstalledCreatePlan> {
        self.create_and_publish_with_writer(vm_id, claim_id, key, FIXTURE_WRITER)
    }

    pub(in crate::vm) fn create_and_publish_with_writer(
        &self,
        vm_id: Id,
        claim_id: Id,
        key: u8,
        writer: StorageWriterCustody,
    ) -> Result<InstalledCreatePlan> {
        self.publish_with_members(vm_id, claim_id, key, writer, |_| {})
    }

    pub(in crate::vm) fn publish_with_members(
        &self,
        vm_id: Id,
        claim_id: Id,
        key: u8,
        writer: StorageWriterCustody,
        prepare: impl FnOnce(&mut PreparedCloneCustody),
    ) -> Result<InstalledCreatePlan> {
        let (c, sc) = (&self.ctrl, &self.scope);
        let req = self.request(vm_id, key);
        let storage = fixture_storage(writer, claim_id, key, 2001);
        let admit = || c.installed_admit_create(sc, &req, &storage, |_| Ok(()));
        let InstalledCreateAdmission::Fresh(plan) = admit()?.expect("admit") else {
            anyhow::bail!("fresh create");
        };
        let mut cust = prepared_custody(key.wrapping_add(10));
        prepare(&mut cust);
        let (st, _) = c
            .installed_publish_create_guarded(sc, &plan, &cust, &storage, |_| Ok(()))?
            .expect("pub");
        assert_eq!(st, Status::Succeeded);
        let InstalledCreateAdmission::Existing(op, lease) = admit()?.expect("replay") else {
            anyhow::bail!("replay");
        };
        assert_eq!((op.id, lease), (plan.operation.id, Some(plan.expires_ms)));
        assert!(c.installed_vm_is_unstarted_for_expiry(vm_id)?);
        c.installed_mark_enrolling(vm_id)?;
        assert!(!c.installed_vm_is_unstarted_for_expiry(vm_id)?);
        c.installed_mark_outbox(sc, &self.outbox(plan.operation.id)?, OutboxState::Settled)?;
        Ok(plan)
    }

    pub(in crate::vm) fn outbox(&self, op: Id) -> Result<OutboxRecord> {
        let rows = self.ctrl.installed_pending_outbox(&self.scope)?;
        Ok(*rows.iter().find(|r| r.operation_id == op).expect("row"))
    }

    fn foreign(&self) -> Result<InstalledScope> {
        self.ctrl.installed_ensure_enrollment(&EnrollmentInput {
            principal: "bob",
            uid: 1001,
            gid: 1001,
            credential_incarnation: 1,
            template_id: self.scope.template_id,
            golden_generation: self.scope.golden_generation,
            binding_digest: [0x99; 32],
        })
    }

    pub(in crate::vm) fn admit_run(
        &self,
        action: Action,
        vm_id: Id,
        key: u8,
    ) -> Result<InstalledRunPlan> {
        let (c, sc, req) = (&self.ctrl, &self.scope, self.run_req(action, vm_id, key));
        let admit = || c.installed_admit_start_stop(sc, &req, |_| Ok(()));
        let InstalledRunAdmission::Fresh(plan) = admit()?.expect("admit") else {
            anyhow::bail!("fresh run");
        };
        let InstalledRunAdmission::Existing(op) = admit()?.expect("replay") else {
            anyhow::bail!("replay run");
        };
        assert_eq!(op.id, plan.operation.id);
        Ok(plan)
    }

    pub(in crate::vm) fn rec_first(&self, plan: &InstalledRunPlan, boot: Id) -> Result<BootIntent> {
        let (c, sc, no_restart) = (&self.ctrl, &self.scope, |_: &_, _| anyhow::bail!("r"));
        let r = c.installed_record_boot_epoch(sc, plan, boot, no_restart, |_| Ok(()))?;
        Ok(r.expect("intent"))
    }

    /// Restart with real held media; `vars` overrides the checkpoint size, `shift` the epoch.
    fn rec_restart(
        &self,
        plan: &InstalledRunPlan,
        boot: Id,
        vars: Option<u64>,
        shift: i64,
    ) -> Result<BootIntent> {
        let dir = self.dir.path();
        let media = |name: &str, len: u64| -> Result<std::fs::File> {
            let f = std::fs::File::create(dir.join(format!("{name}-{}", hex::encode(boot))))?;
            f.set_len(len)?;
            Ok(f)
        };
        let checkpoint = |c: &CommittedClone, mut prior: BootEpoch| {
            assert_eq!(
                self.ctrl
                    .installed_verify_stop_boot(c.vm, prior.request.boot)?,
                prior
            );
            let vars = media("vars", vars.unwrap_or(c.pair[1].pin.size))?;
            prior.epoch += shift;
            RestartMediaProof::hold(c, prior, media("disk", MIB)?, vars)
        };
        let (c, sc) = (&self.ctrl, &self.scope);
        let res = c.installed_record_boot_epoch(sc, plan, boot, checkpoint, |_| Ok(()))?;
        Ok(res.expect("restart"))
    }

    fn vm_state(&self, vm: Id) -> Result<&'static str> {
        Ok(self.ctrl.installed_get(&self.scope, vm)?.expect("vm").state)
    }
    fn boot_row(&self, claim: Id) -> Result<Option<(BootEpoch, Option<i64>)>> {
        self.ctrl
            .store
            .read_only(|db| current_boot_with_release(db, claim))
    }
    fn recon(&self, op: Id) -> Result<Option<StartReconciliationStatus>> {
        self.ctrl
            .installed_start_reconciliation_status(&self.scope, op)
    }
    fn reopen_with(
        &mut self,
        f: impl FnOnce(&rusqlite::Connection, i64) -> Result<()>,
    ) -> Result<()> {
        let (p, tmp) = (self.dir.path().to_path_buf(), private_temp());
        let dummy = VmController::open(tmp.path(), VmPolicy::default(), self.clock.clone())?;
        drop(std::mem::replace(&mut self.ctrl, dummy));
        self.ctrl =
            VmController::open_with_pre_recovery(&p, VmPolicy::default(), self.clock.clone(), f)?;
        Ok(())
    }
    fn reopen(&mut self) -> Result<()> {
        self.reopen_with(|_, _| Ok(()))
    }
}

pub(in crate::vm) fn settle(
    vm_id: Id,
    plan: &InstalledRunPlan,
    kind: OutboxKind,
    boot_id: Option<Id>,
) -> RunSettlement {
    let (activity_id, operation_id) = (plan.operation.receipt.activity_id, plan.operation.id);
    RunSettlement {
        vm_id,
        activity_id,
        operation_id,
        kind,
        boot_id,
        completion: Completion::Succeeded,
        cause: None,
    }
}

fn verify_first_start_undo(s: &mut Setup, vm_id: Id, claim_id: Id) -> Result<()> {
    let start1 = s.admit_run(Action::Start, vm_id, 2)?;
    let boot1 = [0xB1; 16];
    let intent1 = s.rec_first(&start1, boot1)?;
    assert_eq!((intent1.tentative.epoch, intent1.prior), (1, None));
    assert_eq!(s.rec_first(&start1, boot1)?, intent1);
    let fail = |sc: &InstalledScope, b: Id| {
        s.ctrl
            .installed_record_boot_epoch(sc, &start1, b, |_, _| anyhow::bail!("x"), |_| Ok(()))
    };
    assert!(fail(&s.scope, [0xB2; 16]).is_err());
    let foreign = s.foreign()?;
    assert!(fail(&foreign, boot1).is_err());
    // Generic outbox writes bind the exact scoped row and never consume a Start intent.
    let (row, c, st) = (
        s.outbox(start1.operation.id)?,
        &s.ctrl,
        OutboxState::Settled,
    );
    let refused =
        |sc: &InstalledScope, r: OutboxRecord| c.installed_mark_outbox(sc, &r, st).is_err();
    let (mut other, mut missing) = (row, row);
    (other.enrollment_id, other.owner_id) = (foreign.enrollment_id, foreign.owner_id);
    (other.boot_intent, missing.boot_intent, missing.operation_id) = (None, None, [0xEE; 16]);
    assert!(refused(&foreign, row) && refused(&foreign, other) && refused(&s.scope, missing));
    assert!(refused(&s.scope, row));
    let unc1 = StartReconciliationStatus::Uncertain {
        intent: Some(intent1),
    };
    assert_eq!(s.recon(start1.operation.id)?, Some(unc1));
    let st1 = s.ctrl.installed_reconcile_start_non_delivery(
        &s.scope,
        start1.operation.id,
        Some(FailureReason::BootFailed),
    )?;
    assert_eq!(
        (st1, s.recon(start1.operation.id)?),
        (
            Status::Interrupted,
            Some(StartReconciliationStatus::ConfirmedNonDelivery)
        )
    );
    // A late completion cannot overwrite confirmed non-delivery.
    let all = [
        Completion::Succeeded,
        Completion::Failed,
        Completion::CleanupUnconfirmed,
    ];
    let late = settle(vm_id, &start1, OutboxKind::Start, Some(boot1));
    for completion in all {
        let replay = RunSettlement { completion, ..late };
        assert!(s.ctrl.installed_settle_run(replay).is_err());
    }
    for _ in 0..2 {
        s.reopen()?;
        assert_eq!(
            (s.vm_state(vm_id)?, s.boot_row(claim_id)?),
            ("stopped", None)
        );
    }
    Ok(())
}

#[test]
fn first_and_restart_boot_intent_record_replay_undo_and_reopen() -> Result<()> {
    let mut s = Setup::open()?;
    let (vm_id, claim_id) = ([0x61; 16], [0x71; 16]);
    let _created = s.create_and_publish(vm_id, claim_id, 1)?;
    s.ctrl.installed_verify_store_custody(s.dir.path())?;
    let list_len = s
        .ctrl
        .installed_list(&s.scope, None, 10)?
        .expect("list")
        .len();
    let live_len = s.ctrl.installed_live_vms(&s.scope)?.len();
    let owned_id = s
        .ctrl
        .installed_owned_vm(&s.scope, vm_id)?
        .expect("owned")
        .vm_id;
    assert_eq!((list_len, live_len, owned_id), (1, 1, vm_id));
    verify_first_start_undo(&mut s, vm_id, claim_id)?;

    // Start #2: accepted in-flight (b1) -> reopen -> pre_recover_run_in_tx (b2) -> exact boot recovery.
    s.clock.set(T0 + 100);
    let start2 = s.admit_run(Action::Start, vm_id, 3)?;
    let boot2 = [0xB3; 16];
    let intent2 = s.rec_first(&start2, boot2)?;
    let acc2 = s
        .ctrl
        .installed_reconcile_start_accepted(&s.scope, start2.operation.id, boot2)?;
    assert_eq!(acc2, intent2);
    // The accepted Start reached the guest, whose reservation spends the permission.
    s.ctrl.store.transact(|db| {
        crate::store::vm::linux_test::start_permit::settle_for_fixture(db, boot2, true)
    })?;
    let in_flight2 = Some(StartReconciliationStatus::AcceptedInFlight { intent: intent2 });
    assert_eq!(s.recon(start2.operation.id)?, in_flight2);
    assert!(
        s.ctrl
            .installed_reconcile_start_non_delivery(&s.scope, start2.operation.id, None)
            .is_err()
    );
    s.reopen()?;
    assert_eq!(s.recon(start2.operation.id)?, in_flight2);
    let s2_settle = settle(vm_id, &start2, OutboxKind::Start, Some(boot2));
    s.reopen_with(|db, now| {
        assert_eq!(
            pre_recover_run_in_tx(db, s2_settle, now)?,
            Status::Succeeded
        );
        Ok(())
    })?;
    let done2 = Some(StartReconciliationStatus::Completed {
        status: Status::Succeeded,
    });
    assert_eq!(
        (s.recon(start2.operation.id)?, s.vm_state(vm_id)?),
        (done2, "recovering")
    );
    assert!(
        s.ctrl
            .installed_complete_recovery(vm_id, None, T0 + 150)
            .is_err()
    );
    assert!(
        s.ctrl
            .installed_complete_recovery(vm_id, Some([0xFF; 16]), T0 + 150)
            .is_err()
    );
    s.ctrl
        .installed_complete_recovery(vm_id, Some(boot2), T0 + 150)?;
    assert_eq!(s.vm_state(vm_id)?, "stopped");
    let prior_owner = s
        .boot_row(claim_id)?
        .expect("epoch 1")
        .1
        .expect("release_owner");
    verify_restart_undo_and_live_stop(&mut s, vm_id, claim_id, intent2, prior_owner)
}

fn verify_restart_undo_and_live_stop(
    s: &mut Setup,
    vm_id: Id,
    claim_id: Id,
    intent2: BootIntent,
    prior_owner: i64,
) -> Result<()> {
    // Start #3 (Restart): the opaque media proof must match the committed clone and prior epoch.
    s.clock.set(T0 + 300);
    let start3 = s.admit_run(Action::Start, vm_id, 5)?;
    let boot3 = [0xB4; 16];
    assert!(s.rec_restart(&start3, boot3, Some(MIB), 0).is_err());
    assert!(s.rec_restart(&start3, boot3, None, 1).is_err());
    let intent3 = s.rec_restart(&start3, boot3, None, 0)?;
    assert_eq!(
        (intent3.tentative.epoch, intent3.prior),
        (2, Some((intent2.tentative, prior_owner)))
    );

    // Crash cut after VM commit -> reopen undoes restart & restores exact prior epoch 1; second reopen confirms!
    let sc = s.scope.clone();
    s.reopen_with(|db, now| {
        let st = boot_intent::reconcile_start_non_delivery_in_tx(
            db,
            &sc,
            start3.operation.id,
            None,
            now,
        )?;
        assert_eq!(st, Status::Interrupted);
        Ok(())
    })?;
    s.reopen()?;
    assert_eq!(
        s.boot_row(claim_id)?,
        Some((intent2.tentative, Some(prior_owner)))
    );
    assert_eq!(s.vm_state(vm_id)?, "stopped");
    assert_eq!(
        s.recon(start3.operation.id)?,
        Some(StartReconciliationStatus::ConfirmedNonDelivery)
    );

    // Fresh Restart (Start #4) succeeds at epoch 2, settles running, and live Stop releases epoch 2!
    s.clock.set(T0 + 400);
    let start4 = s.admit_run(Action::Start, vm_id, 6)?;
    let boot4 = [0xB5; 16];
    let intent4 = s.rec_restart(&start4, boot4, None, 0)?;
    assert_eq!(
        (intent4.tentative.epoch, intent4.prior),
        (2, Some((intent2.tentative, prior_owner)))
    );
    let r4 = settle(vm_id, &start4, OutboxKind::Start, Some(boot4));
    assert_eq!(s.ctrl.installed_settle_run(r4)?, Status::Succeeded);
    // Matching replay returns the stored status unchanged; a conflicting replay is refused.
    assert_eq!(s.ctrl.installed_settle_run(r4)?, Status::Succeeded);
    let conflict = RunSettlement {
        completion: Completion::Failed,
        ..r4
    };
    assert!(s.ctrl.installed_settle_run(conflict).is_err());
    let stop2 = s.admit_run(Action::Stop, vm_id, 7)?;
    assert_eq!(
        s.ctrl.installed_verify_stop_boot(vm_id, boot4)?,
        intent4.tentative
    );
    let st2 = settle(vm_id, &stop2, OutboxKind::Stop, Some(boot4));
    assert_eq!(s.ctrl.installed_settle_run(st2)?, Status::Succeeded);
    s.ctrl.fence_admission();
    let stop_req = s.run_req(Action::Stop, vm_id, 99);
    let fenced = s
        .ctrl
        .installed_admit_start_stop(&s.scope, &stop_req, |_| Ok(()))?;
    assert!(matches!(fenced, Err(Refusal::Shutdown)));
    Ok(())
}

#[test]
fn uncertain_retention_corrupt_payload_and_headroom_failure() -> Result<()> {
    let mut s = Setup::open()?;
    let (vm_id, claim_id) = ([0x62; 16], [0x72; 16]);
    let _created = s.create_and_publish(vm_id, claim_id, 11)?;
    let start1 = s.admit_run(Action::Start, vm_id, 12)?;
    let intent1 = s.rec_first(&start1, [0xC1; 16])?;
    let exp = StartReconciliationStatus::Uncertain {
        intent: Some(intent1),
    };
    let u = s
        .ctrl
        .installed_reconcile_start_uncertain(&s.scope, start1.operation.id)?;
    assert_eq!(u, exp);
    s.reopen()?;
    assert_eq!(
        (s.recon(start1.operation.id)?, s.boot_row(claim_id)?),
        (Some(exp), Some((intent1.tentative, None)))
    );

    // Corrupt boot_intent payload fails closed.
    let set_blob = |ctrl: &VmController<FakeClock>, blob: Vec<u8>| -> Result<()> {
        ctrl.store.transact(|db| {
            let sql = "UPDATE installed_linux_outbox SET boot_intent=?1 WHERE operation_id=?2";
            db.execute(sql, params![blob, start1.operation.id])?;
            Ok(())
        })
    };
    let mut bad = intent1.encode()?;
    bad[0] = 99;
    set_blob(&s.ctrl, bad)?;
    assert!(
        s.ctrl.installed_pending_outbox(&s.scope).is_err() && s.recon(start1.operation.id).is_err()
    );

    // Restore intent, undo, then verify headroom failure rolls back record_boot_epoch.
    set_blob(&s.ctrl, intent1.encode()?)?;
    s.ctrl
        .installed_reconcile_start_non_delivery(&s.scope, start1.operation.id, None)?;
    let start2 = s.admit_run(Action::Start, vm_id, 13)?;
    s.ctrl.store.transact(|db| {
        let pages: u64 = db.pragma_query_value(None, "page_count", |r| r.get(0))?;
        db.pragma_update(None, "max_page_count", pages + 10)?;
        Ok(())
    })?;
    let hr = s.ctrl.installed_record_boot_epoch(
        &s.scope,
        &start2,
        [0xC2; 16],
        |_, _| anyhow::bail!("x"),
        |_| Ok(()),
    )?;
    assert_eq!(
        (hr, s.boot_row(claim_id)?),
        (Err(Refusal::StateHeadroom), None)
    );
    Ok(())
}

#[test]
fn create_pruning_incomplete_prep_expiry_owner_and_retry_clock_rollback() -> Result<()> {
    let s = Setup::open()?;
    let (c, sc) = (&s.ctrl, &s.scope);
    let (vm_id, claim_id) = ([0x63; 16], [0x73; 16]);
    let created = s.create_and_publish(vm_id, claim_id, 21)?;

    // 1. Start boot at T0+500 and leave it unreleased before retry-window & lease expiry.
    s.clock.set(T0 + 500);
    let start_unrel = s.admit_run(Action::Start, vm_id, 22)?;
    let _ = s.rec_first(&start_unrel, [0xD1; 16])?;

    // 2. Guarded retry-clock rollback on refused installed_operation; clone association survives receipt expiry.
    let exp = T0 + crate::vm::RETRY_WINDOW_MS + 10_000;
    s.clock.set(exp);
    let hw_sql = "SELECT high_water_ms FROM vm_retry_clock";
    let high_water = || {
        c.store
            .read_only(|db| Ok(db.query_row(hw_sql, [], |r| r.get(0))?))
    };
    let before: i64 = high_water()?;
    let r_miss = c.installed_operation(sc, created.operation.id, |_| {
        Err::<(), Refusal>(Refusal::QualificationMissing)
    })?;
    let missing = (Err(Refusal::QualificationMissing), before);
    assert_eq!((r_miss, high_water()?), missing);
    assert_eq!(
        c.installed_operation(sc, created.operation.id, |_| Ok(()))?,
        Err(Refusal::NotFound)
    );
    let meta = c.store.read_only(|db| load_vm_storage_meta(db, vm_id))?;
    assert_eq!(
        meta,
        Some((created.operation.id, claim_id, created.owned_vm.generation))
    );

    // 3. Expiry disposal requires exact boot release & release owner proof.
    let claim = c.installed_begin_expiry(sc, exp)?[0].1;
    for boot in [None, Some([0xFF; 16])] {
        assert!(c.installed_complete_expiry(sc, claim, boot, exp).is_err());
    }
    let epoch = s.boot_row(claim_id)?.expect("epoch").0;
    let owner_act = start_unrel.operation.receipt.activity_id;
    c.store
        .transact(|db| record_release(db, claim_id, epoch, owner_act))?;
    let bad = ExpiryClaim {
        vm: vm_id,
        activity_id: claim.activity_id + 999,
    };
    let orphan = ExpiryClaim {
        vm: [0xEE; 16],
        ..claim
    };
    let foreign = s.foreign()?;
    for (scope, cl) in [(sc, bad), (sc, orphan), (&foreign, claim)] {
        assert!(
            c.installed_complete_expiry(scope, cl, Some([0xD1; 16]), exp)
                .is_err()
        );
    }
    c.installed_complete_expiry(sc, claim, Some([0xD1; 16]), exp)?;
    let tomb = c.installed_get(sc, vm_id)?.expect("tomb");
    assert_eq!(
        (tomb.state, tomb.cleanup_activity),
        ("expired", Some(claim.activity_id))
    );

    // 4. Incomplete preparation preserves all 5 members, recovering=1, held_generation, CleanupUnconfirmed.
    let (vm2, claim2) = ([0x64; 16], [0x74; 16]);
    let (req2, storage2) = s.new_req(vm2, claim2, 23, 2002);
    let InstalledCreateAdmission::Fresh(plan2) = c
        .installed_admit_create(sc, &req2, &storage2, |_| Ok(()))?
        .expect("vm2")
    else {
        anyhow::bail!("fresh create");
    };
    let cust2 = prepared_custody(33);
    let st = c.installed_fail_create(
        &plan2,
        Some(&cust2),
        false,
        Some(FailureReason::CloneFailed),
    )?;
    assert_eq!(st, Status::Interrupted);
    c.store.read_only(|db| {
        crate::vm::linux_storage::verify_recorded_preparation(db, claim2)?;
        let q = "SELECT count(*) FROM linux_test_allocation_v1 WHERE operation=?1 AND recovering=1 AND held_generation IS NOT NULL";
        assert_eq!(count(db, q, [plan2.operation.id])?, 1);
        Ok(())
    })
}
