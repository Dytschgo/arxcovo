//! Offline TEST snapshot capture, restore and ordinary expiry through real
//! NTFS custody, the VM ledger, the production issuer bodies and the shared
//! resumable disposal route (7c 15: I11, I16–I19, I22–I24, T35, T51,
//! T61–T74). A fixture stands in for the read-only qemu-img child only;
//! every other edge is the production code.

use super::super::clone::tests::{
    Golden, SIZE, backed_header, fresh_key, golden_backing, host, resources, seal_golden,
};
use super::super::disposal::tests::{Fault, NOW, OfflineReaper, SweepFixture, exists};
use super::*;
use crate::service::Shutdown;
use crate::store::vm::{
    self as store, Binding,
    native::{Origin, release::Target},
};
use crate::vm::reaper::{CleanupArtifact, CleanupKind, CleanupWork};
use crate::vm::runtime::{Quiesced, ReaperRuntime};
use crate::vm::snapshot::Request;
use crate::vm::test_issuer::tests::{FakeSource, assert_admission_closed, config};
use crate::vm::test_issuer::{Installation, NativeTarget, TestIssuer};
use crate::vm::{OperationRef, RequestId, Status, Subject, VaultTestCleanup};
use rusqlite::params;
use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;

#[path = "snapshot_tests/capture_restore.rs"]
mod capture_restore;
#[path = "snapshot_tests/copy_authority.rs"]
mod copy_authority;
#[path = "snapshot_tests/copy_recovery.rs"]
mod copy_recovery;
#[path = "snapshot_tests/expiry_and_deletion.rs"]
mod expiry_and_deletion;

const MINUTE_MS: i64 = 60_000;
/// The fake-time lease: expiry is claimed on the first sweep after it.
const LEASE_MS: i64 = 30 * MINUTE_MS;
/// The fake-time point at which the ordinary sweep runs.
const SWEEP_AT_MS: i64 = 40 * MINUTE_MS;
const VM_CLAIM: u64 = 1 << 30;
const CLONE_VARS: &[u8] = b"clone vars, same length";
const FIRMWARE: ArtifactPin = ArtifactPin {
    size: 4096,
    sha256: [0x46; 32],
};

fn vm_id(nonce: u8) -> Id {
    let mut vm = [0xb0; 16];
    vm[15] = nonce;
    vm
}

/// A valid clone overlay over the golden, tagged so captures differ.
fn clone_disk(fx: &SweepFixture, golden: &Golden, tag: u8) -> Vec<u8> {
    let mut disk = backed_header(SIZE, golden_backing(fx, golden).as_str());
    disk[60_000] = tag;
    disk
}

/// A stopped native TEST VM over the sealed golden, staged through the real
/// custody checkpoints and the clone settlement, with its exact charge.
fn active_vm(
    fx: &SweepFixture,
    golden: &Golden,
    nonce: u8,
    principal: &'static str,
    lease_ms: i64,
) -> Id {
    let vm = vm_id(nonce);
    let (activity, slots) = fx
        .store()
        .transact(|db| {
            db.execute(
                "INSERT INTO vm_instances(id,template,principal,expires_ms) VALUES(?1,?2,?3,?4)",
                params![vm, golden.template, principal, NOW + lease_ms],
            )?;
            let activity = Binding {
                principal,
                key: RequestId::parse(&format!("{:032x}", 0x700 + u32::from(nonce))).unwrap(),
                subject: Subject::Template(golden.template, [nonce; 32]),
                action: 1,
            }
            .record(db, NOW, Some(vm), Some(NOW + lease_ms))?
            .receipt
            .activity_id;
            db.execute(
                "INSERT INTO vm_disk_claims(activity_id,vm,persistent,staging) VALUES(?1,?2,?3,0)",
                params![activity, vm, VM_CLAIM],
            )?;
            Ok((activity, store::plan_clone(db, vm)?))
        })
        .unwrap();
    let ledger = LedgerCheckpoints {
        store: fx.store(),
        origin: Origin::Clone,
    };
    let ws = reserve_workspace_under(
        &fx.production,
        fx.owner_sid().0,
        slots.disk.generation,
        &ledger,
    )
    .unwrap();
    let evidence = [
        fx.stage_slot(&ws, &ledger, slots.disk, &clone_disk(fx, golden, nonce)),
        fx.stage_slot(&ws, &ledger, slots.vars, CLONE_VARS),
    ];
    drop(ws);
    fx.store()
        .transact(|db| {
            assert_eq!(
                store::settle_clone(db, activity, slots, Some(evidence), true, NOW, None)?,
                Status::Succeeded
            );
            Ok(())
        })
        .unwrap();
    vm
}

fn active(fx: &SweepFixture, vm: Id) -> crate::store::vm::snapshot::Active {
    fx.store()
        .transact(|db| store::snapshot::active(db, vm, false))
        .unwrap()
        .expect("released active pair")
}

fn scope_of(fx: &SweepFixture, generation: Id) -> WorkspaceBinding {
    bound_scope(&LedgerDisposal { store: fx.store() }, generation).unwrap()
}

fn lease_free(fx: &SweepFixture, scope: WorkspaceBinding) -> bool {
    hold_workspace_under(&fx.production, fx.owner_sid().0, scope).is_ok()
}

fn disk_bytes(fx: &SweepFixture) -> u64 {
    fx.store()
        .transact(|db| store::disk_bytes(db))
        .unwrap()
        .unwrap()
}

fn query<T: rusqlite::types::FromSql>(fx: &SweepFixture, sql: &str, id: Id) -> T {
    fx.store()
        .transact(|db| Ok(db.query_row(sql, [id], |row| row.get(0))?))
        .unwrap()
}

/// A stale ledger view while the inputs are held: another epoch released
/// the same bytes.
fn move_release(fx: &SweepFixture, vm: Id, epoch: Id) {
    fx.store()
        .transact(|db| {
            store::snapshot::invalidate_release(db, vm, epoch)?;
            db.execute(
                "UPDATE vm_snapshot_release SET disposition='clean' WHERE epoch=?1",
                [epoch],
            )?;
            Ok(())
        })
        .unwrap();
}

/// A new writer epoch over the active pair, before any write.
fn begin_epoch(fx: &SweepFixture, vm: Id, epoch: Id) {
    fx.store()
        .transact(|db| store::snapshot::invalidate_release(db, vm, epoch))
        .unwrap();
}

/// The exact release commit (7c 06) for `epoch` from a held proof of the
/// current pair, without a stop receipt.
fn commit_release(fx: &SweepFixture, vm: Id, epoch: Id, clean: bool) {
    let (slots, evidence) = fx
        .store()
        .transact(|db| {
            let generation: Id = db.query_row(
                "SELECT id FROM vm_generations WHERE vm_id=?1 AND active=1",
                [vm],
                |row| row.get(0),
            )?;
            let mut stmt = db.prepare(
                "SELECT object_key,volume_id,file_id FROM vm_artifacts
                 WHERE generation_id=?1 ORDER BY role",
            )?;
            let rows = stmt
                .query_map([generation], |row| {
                    Ok((
                        row.get::<_, Id>(0)?,
                        u64::from_be_bytes(row.get(1)?),
                        row.get::<_, Id>(2)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let slot = |role, at: usize| ArtifactSlot {
                generation,
                role,
                key: rows[at].0,
            };
            let id = |at: usize| FileIdentity {
                volume: rows[at].1,
                file: rows[at].2,
            };
            Ok((
                PairSlots {
                    disk: slot("disk", 0),
                    vars: slot("vars", 1),
                },
                [id(0), id(1)],
            ))
        })
        .unwrap();
    let ws = hold_workspace_under(
        &fx.production,
        fx.owner_sid().0,
        scope_of(fx, slots.disk.generation),
    )
    .unwrap();
    let disposition = if clean {
        StopDisposition::CleanRelease
    } else {
        StopDisposition::DirtyRelease
    };
    let proof = super::super::release_tests::proof(&ws, slots, evidence, disposition);
    proof
        .observe_test_release(
            Target {
                vm,
                generation: slots.disk.generation,
                epoch,
            },
            Instant::now() + Duration::from_secs(10),
            &|| false,
        )
        .unwrap()
        .commit(fx.store(), None, || fx.clock.now())
        .unwrap();
}

/// One offline guest run: a new writer epoch, new disk content in the same
/// object, then the exact clean release of that epoch.
fn run_guest(fx: &SweepFixture, golden: &Golden, vm: Id, tag: u8) {
    let epoch = [0xe0 ^ tag; 16];
    let disk = active(fx, vm).pair.0.disk;
    begin_epoch(fx, vm, epoch);
    std::fs::write(fx.slot_file(disk), clone_disk(fx, golden, tag)).unwrap();
    commit_release(fx, vm, epoch, true);
}

struct Admitted {
    work: Work,
    worker: PendingOperation,
    operation: OperationRef,
    key: RequestId,
}

fn admit(fx: &SweepFixture, vm: Id, number: u32, request: &Request) -> Admitted {
    let action = match request {
        Request::Create(_) => 5,
        Request::Restore(_) => 6,
        Request::Delete(_) => 18,
    };
    let key = fresh_key(number);
    let (work, worker, operation) = fx
        .ctl()
        .admit_snapshot("alice", key, vm, action, request, None, host(), resources())
        .unwrap()
        .unwrap_or_else(|reason| panic!("snapshot admission refused: {reason:?}"));
    Admitted {
        work,
        worker,
        operation,
        key,
    }
}

fn same_work(work: &Work) -> Work {
    Work { ..*work }
}

/// Stands in for the sealed read-only `qemu-img info` child: it reads the
/// held disk's first cluster and reports what the pinned helper would.
type InspectionCheck<'a> = dyn Fn(&InspectTarget<'_>, &SnapshotInfo<'_>, &CopyBudget<'_>) + 'a;

pub(in crate::vm::windows::qualification::production) struct FixtureInspector<'a> {
    calls: u32,
    fail: bool,
    check: &'a InspectionCheck<'a>,
}

impl<'a> FixtureInspector<'a> {
    pub(in crate::vm::windows::qualification::production) fn checking(
        check: &'a InspectionCheck<'a>,
    ) -> Self {
        Self {
            calls: 0,
            fail: false,
            check,
        }
    }
}

impl SnapshotInspector for FixtureInspector<'_> {
    fn inspect(
        &mut self,
        target: InspectTarget<'_>,
        info: &SnapshotInfo<'_>,
        output: &mut [u8],
        budget: &CopyBudget<'_>,
    ) -> Result<usize, copy::Refusal> {
        budget.check()?;
        self.calls += 1;
        let path = info.path().as_str();
        if self.fail
            || info.args() != ["info", "--output=json", "-f", "qcow2", path]
            || slot_path(&target.workspace.root.path, target.slot).as_ref() != Ok(info.path())
        {
            return Err(copy::Refusal::Inspection);
        }
        (self.check)(&target, info, budget);
        let mut header = vec![0; crate::vm::qemu_img::CLUSTER];
        read_exact_at(target.file, 0, &mut header)?;
        let golden = info
            .golden()
            .map(|golden| golden.path_for(ArtifactRole::Golden).cloned())
            .transpose()
            .map_err(|_| copy::Refusal::Inspection)?;
        let virtual_size = crate::vm::qemu_img::inspect_header(&header, golden.as_ref())
            .map_err(|_| copy::Refusal::Inspection)?;
        let actual = target.file.metadata().map_err(|_| copy::Refusal::Io)?.len();
        let mut body = serde_json::json!({
            "filename": path,
            "format": "qcow2",
            "virtual-size": virtual_size,
            "actual-size": actual,
            "dirty-flag": false,
        });
        if let Some(golden) = golden {
            body["backing-filename"] = serde_json::json!(golden.as_str());
            body["full-backing-filename"] = serde_json::json!(golden.as_str());
            body["backing-filename-format"] = serde_json::json!("qcow2");
        }
        let encoded = serde_json::to_vec(&body).map_err(|_| copy::Refusal::Inspection)?;
        output
            .get_mut(..encoded.len())
            .ok_or(copy::Refusal::Inspection)?
            .copy_from_slice(&encoded);
        Ok(encoded.len())
    }
}

/// What the settlement saw while the worker still owned, or no longer
/// owned, its holds.
#[derive(Debug, Default)]
struct Observed {
    holds: u32,
    checkpoints: u32,
    inspections: u32,
    commit_holds_live: Option<bool>,
    fail_holds_free: Option<bool>,
    failed: Option<[StagedLeaf; 2]>,
}

/// Wraps the production controller ledger to observe hold lifetimes and to
/// lose a settlement, as a crash would.
struct Recording<'a> {
    inner: ControllerSnapshot<'a, super::super::disposal::tests::FakeClock>,
    fx: &'a SweepFixture,
    scopes: Vec<WorkspaceBinding>,
    candidate: Id,
    seen: RefCell<Observed>,
    before_commit: &'a dyn Fn(),
    lose_commit: bool,
    lose_failure: bool,
}

impl Recording<'_> {
    fn scopes(&self) -> Vec<WorkspaceBinding> {
        let mut scopes = self.scopes.clone();
        if let Ok(candidate) = bound_scope(
            &LedgerDisposal {
                store: self.fx.store(),
            },
            self.candidate,
        ) {
            scopes.push(candidate);
        }
        scopes
    }
}

impl SnapshotLedger for Recording<'_> {
    fn checkpoint(&self) -> anyhow::Result<()> {
        self.seen.borrow_mut().checkpoints += 1;
        self.inner.checkpoint()
    }

    fn leaf_verified(&self, slot: ArtifactSlot, evidence: ArtifactEvidence) -> anyhow::Result<()> {
        self.inner.leaf_verified(slot, evidence)
    }

    fn commit(&self, proof: [ArtifactEvidence; 2]) -> anyhow::Result<()> {
        let live = self
            .scopes()
            .into_iter()
            .all(|scope| !lease_free(self.fx, scope));
        self.seen.borrow_mut().commit_holds_live = Some(live);
        (self.before_commit)();
        if self.lose_commit {
            anyhow::bail!("the process ended before the commit");
        }
        self.inner.commit(proof)
    }

    fn fail(&self, leaves: [StagedLeaf; 2]) -> anyhow::Result<()> {
        let free = self
            .scopes()
            .into_iter()
            .all(|scope| lease_free(self.fx, scope));
        let mut seen = self.seen.borrow_mut();
        seen.fail_holds_free = Some(free);
        seen.failed = Some(leaves);
        drop(seen);
        if self.lose_failure {
            return Ok(());
        }
        self.inner.fail(leaves)
    }
}

#[derive(Default)]
struct InspectionFlags {
    fails: bool,
    checked: bool,
}

struct Case<'c> {
    /// Replaces the admitted work the adapter receives.
    work: Option<Work>,
    /// Runs right after every input's lease and writer exclusion are held.
    after_hold: &'c dyn Fn(),
    /// Runs inside the settlement, just before the commit transaction.
    before_commit: &'c dyn Fn(),
    /// Mints and consumes the copy authority for this content instead.
    copy_content: Option<ArtifactPin>,
    custody: Option<&'c dyn CustodyCheckpoints>,
    inspection: InspectionFlags,
    inspection_driver: Option<&'c tokio::runtime::Handle>,
    cancelled: &'c dyn Fn() -> bool,
    lose_commit: bool,
    lose_failure: bool,
}

impl Default for Case<'_> {
    fn default() -> Self {
        Self {
            work: None,
            after_hold: &|| {},
            before_commit: &|| {},
            copy_content: None,
            custody: None,
            inspection: InspectionFlags::default(),
            inspection_driver: None,
            cancelled: &|| false,
            lose_commit: false,
            lose_failure: false,
        }
    }
}

fn vm_effect_cutoff(fx: &SweepFixture, vm: Id) -> Instant {
    let reading = fx.clock.now();
    let expires: i64 = query(fx, "SELECT expires_ms FROM vm_instances WHERE id=?1", vm);
    let left = u64::try_from(expires - reading.utc_ms).unwrap_or(0);
    reading.monotonic + Duration::from_millis(left)
}

fn verify_checked_inspection<S: crate::vm::test_issuer::SelectedSource, C: crate::vm::Clock>(
    intent: &crate::vm::test_issuer::Intent<'_, S, C>,
    target: &InspectTarget<'_>,
    info: &SnapshotInfo<'_>,
    budget: &CopyBudget<'_>,
) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("qemu-img.exe");
    std::fs::write(&path, b"fixture image").unwrap();
    let image = LocalPath::parse(path.to_str().unwrap()).unwrap();
    let pin = PathPin::open(&image, false, false).unwrap();
    let image = launch::artifact(ArtifactRole::QemuImg, &pin).unwrap();
    let cwd = LocalPath::parse(dir.path().to_str().unwrap()).unwrap();
    let ws = target.workspace;
    let lease = OfflineLease::for_inspection(ws, target.slot, target.identity);
    let plan = offline_snapshot_info(&lease, &image, info).unwrap();
    assert_eq!(
        helper::check_helper_lease(plan.kind(), Some(&lease), ws, None, plan.inputs()),
        Ok(())
    );
    assert!(
        helper::check_helper_lease(PlanKind::Mutate, Some(&lease), ws, None, plan.inputs())
            .is_err()
    );
    let pins = hold_plan_inputs(&plan, budget.deadline(), &|| false).unwrap();
    assert!(pins.iter().all(|pin| !pin.mutable));
    assert_eq!(pins[1].identity, target.identity);
    let binding = ws.binding();
    let launch_target = inspection_launch_target(&plan, ws, &cwd);
    let permit = intent.launch(binding, &launch_target).unwrap();
    assert!(
        permit
            .consume(inspection_launch_target(&plan, ws, &cwd))
            .is_ok()
    );
    assert!(
        intent
            .launch(binding, &inspection_launch_target(&plan, ws, &cwd))
            .is_err()
    );
    let wrong = ArtifactSlot {
        role: "vars",
        ..target.slot
    };
    let wrong_lease = OfflineLease::for_inspection(ws, wrong, target.identity);
    let wrong_plan = offline_snapshot_info(&wrong_lease, &image, info).unwrap();
    assert!(
        helper::check_helper_lease(
            wrong_plan.kind(),
            Some(&wrong_lease),
            ws,
            None,
            wrong_plan.inputs()
        )
        .is_err()
    );
    assert!(
        intent
            .launch(binding, &inspection_launch_target(&wrong_plan, ws, &cwd))
            .is_err()
    );
}

/// Runs one admitted copy through the production adapter, the real issuer
/// and the controller ledger.
fn run(
    fx: &SweepFixture,
    source: &FakeSource,
    admitted: &Admitted,
    case: Case<'_>,
) -> (anyhow::Result<()>, Observed) {
    let issuer = TestIssuer::open(&Installation::fixture(), fx.ctl(), source, &config()).unwrap();
    let cancel = Shutdown::default();
    let candidate = admitted.work.candidate.unwrap();
    let intent = issuer
        .intent(
            &admitted.worker,
            NativeTarget {
                generation: candidate.disk.generation,
                writer_epoch: None,
            },
            &cancel,
        )
        .unwrap();
    let work = case.work.unwrap_or_else(|| same_work(&admitted.work));
    let restore_ledger = LedgerCheckpoints {
        store: fx.store(),
        origin: Origin::Restore,
    };
    let custody: &dyn CustodyCheckpoints = case.custody.unwrap_or(&restore_ledger);
    let disposal = LedgerDisposal { store: fx.store() };
    let owner = fx.owner_sid().0;
    let effect_cutoff = vm_effect_cutoff(fx, work.vm);
    let stopped = || cancel.is_cancelled() || (case.cancelled)();
    let request = SnapshotRequest {
        work: &work,
        worker: &admitted.worker,
        production: &fx.production,
        owner,
        firmware: FIRMWARE,
        effect_cutoff,
        cancelled: &stopped,
    };
    let mut scopes = vec![
        scope_of(fx, admitted.work.active.pair.0.disk.generation),
        scope_of(fx, admitted.work.active.golden.unwrap().0.disk.generation),
    ];
    if admitted.work.action == 6 {
        scopes.push(scope_of(fx, admitted.work.source.0.disk.generation));
    }
    let host_now = host;
    let ledger = Recording {
        inner: ControllerSnapshot {
            controller: fx.ctl(),
            worker: &admitted.worker,
            work: &admitted.work,
            host: &host_now,
            resources: resources(),
        },
        fx,
        scopes,
        candidate: candidate.disk.generation,
        seen: RefCell::default(),
        before_commit: case.before_commit,
        lose_commit: case.lose_commit,
        lose_failure: case.lose_failure,
    };
    let holds = Cell::new(0);
    let check_inspection =
        |target: &InspectTarget<'_>, info: &SnapshotInfo<'_>, budget: &CopyBudget<'_>| {
            if let Some(driver) = case.inspection_driver {
                // Matches the production inspector's synchronous bridge to
                // the active foreground runtime that owns the helper I/O.
                driver.block_on(async { tokio::time::sleep(Duration::from_millis(1)).await });
            }
            if case.inspection.checked {
                verify_checked_inspection(&intent, target, info, budget);
            }
        };
    let mut inspector = FixtureInspector {
        calls: 0,
        fail: case.inspection.fails,
        check: &check_inspection,
    };
    let result = copy_offline_snapshot(
        &request,
        || {
            holds.set(holds.get() + 1);
            let held = Holds::hold(
                &fx.production,
                owner,
                &restore_ledger,
                &disposal,
                &work,
                request.cutoff(),
                request.cancelled,
            )?;
            (case.after_hold)();
            Ok(held)
        },
        || reserve_workspace_under(&fx.production, owner, candidate.disk.generation, custody),
        custody,
        |slot, content| {
            let named = case.copy_content.unwrap_or(content);
            intent.copy(slot, named)?.consume(slot, named)
        },
        &mut inspector,
        &ledger,
    );
    let mut seen = ledger.seen.into_inner();
    seen.holds = holds.get();
    seen.inspections = inspector.calls;
    (result, seen)
}

/// One ordinary sweep turn after any retry backoff.
fn sweep(fx: &SweepFixture) {
    fx.clock.advance(0, 61);
    assert!(fx.sweep(None));
}

fn receipt_status(fx: &SweepFixture, activity: i64) -> i64 {
    fx.store()
        .transact(|db| {
            Ok(db.query_row(
                "SELECT status FROM activity WHERE id=?1",
                [activity],
                |row| row.get(0),
            )?)
        })
        .unwrap()
}

fn generation_rows(fx: &SweepFixture, generation: Id) -> i64 {
    fx.store()
        .transact(|db| {
            store::count(
                db,
                "SELECT (SELECT count(*) FROM vm_generations WHERE id=?1)
                    +(SELECT count(*) FROM vm_native_generations WHERE generation=?1)
                    +(SELECT count(*) FROM vm_native_slots WHERE generation=?1)
                    +(SELECT count(*) FROM vm_artifacts WHERE generation_id=?1)",
                [generation],
            )
        })
        .unwrap()
}

/// A4/A5 at a quiescent end state: the production root holds exactly these
/// generation directories, each with exactly its disk, VARS and lease, and
/// the ledger binds native custody for exactly these generations.
fn assert_exact_inventory(fx: &SweepFixture, expected: &[PairSlots]) {
    let names = |dir: &std::path::Path| -> BTreeSet<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect()
    };
    let root = std::path::Path::new(fx.production.path.as_str());
    let wanted: BTreeSet<String> = expected
        .iter()
        .map(|pair| hex::encode(pair.disk.generation))
        .collect();
    assert_eq!(names(root), wanted, "exact generation directory set");
    for pair in expected {
        let generation = pair.disk.generation;
        let _workspace =
            hold_workspace_under(&fx.production, fx.owner_sid().0, scope_of(fx, generation))
                .unwrap();
        let leaves: BTreeSet<String> = [
            super::super::disposal::leaf_name(pair.disk),
            super::super::disposal::leaf_name(pair.vars),
            GENERATION_LEASE.to_owned(),
        ]
        .into_iter()
        .collect();
        assert_eq!(names(&fx.gen_dir(pair.disk.generation)), leaves);
    }
    let count = i64::try_from(expected.len()).expect("length fits in i64");
    assert_eq!(
        fx.count("SELECT count(*) FROM vm_native_generations"),
        count
    );
    assert_eq!(fx.count("SELECT count(*) FROM vm_generations"), count);
    assert_eq!(fx.count("SELECT count(*) FROM vm_artifacts"), 2 * count);
    assert_eq!(fx.count("SELECT count(*) FROM vm_native_slots"), 2 * count);
}

/// Builds the expiry scenario: two points and a pending retired pair.
fn points_and_retired(
    fx: &SweepFixture,
    source: &FakeSource,
    golden: &Golden,
    vm: Id,
) -> (Vec<PairSlots>, Id, PairSlots) {
    let first = admit(fx, vm, 1, &Request::Create(None));
    run(fx, source, &first, Case::default()).0.unwrap();
    run_guest(fx, golden, vm, 0x91);
    let second = admit(fx, vm, 2, &Request::Create(None));
    run(fx, source, &second, Case::default()).0.unwrap();
    run_guest(fx, golden, vm, 0x92);
    let retired = active(fx, vm).pair.0.disk.generation;
    let restored = admit(fx, vm, 3, &Request::Restore(first.work.target));
    run(fx, source, &restored, Case::default()).0.unwrap();
    (
        vec![
            first.work.candidate.unwrap(),
            second.work.candidate.unwrap(),
        ],
        retired,
        restored.work.candidate.unwrap(),
    )
}

/// The snapshot issuer admits read-only inspection of exactly the source
/// and candidate, including a sealed restore point as the restore source.
#[test]
fn checked_inspection_admits_source_and_candidate_but_refuses_writers() {
    assert_admission_closed();
    let fx = SweepFixture::new();
    let source = FakeSource::new(Instant::now());
    let golden = seal_golden(&fx, 14);
    let vm = active_vm(&fx, &golden, 14, "alice", LEASE_MS);
    let admitted = admit(&fx, vm, 1, &Request::Create(None));
    let check = || Case {
        inspection: InspectionFlags {
            checked: true,
            ..InspectionFlags::default()
        },
        ..Case::default()
    };
    let (result, seen) = run(&fx, &source, &admitted, check());
    result.unwrap();
    assert_eq!(seen.inspections, 2);

    let restored = admit(&fx, vm, 2, &Request::Restore(admitted.work.target));
    let (result, seen) = run(&fx, &source, &restored, check());
    result.unwrap();
    assert_eq!(seen.inspections, 2);
}

fn fixture_inspection_release<'a>(
    binding: crate::vm::windows::qualification::production::WorkspaceBinding,
    custody: WorkspaceCustody<'a>,
    pins: &std::sync::Arc<[PathPin]>,
    kind: PlanKind,
    inputs: &[(ArtifactRole, FileIdentity)],
) -> ReleasedGeneration<'a> {
    let guards = if kind == PlanKind::Mutate {
        vec![pins[0].reopen_without_writer().unwrap()]
    } else {
        Vec::new()
    };
    ReleasedGeneration::checked(
        binding,
        ReleaseTargets::Helper {
            kind,
            inputs: inputs.to_vec(),
        },
        custody,
        (pins.clone(), guards),
    )
    .expect("fixture release")
}

fn assert_inspection_settlement_refusals(
    binding: crate::vm::windows::qualification::production::WorkspaceBinding,
    custody: WorkspaceCustody<'_>,
    pins: &std::sync::Arc<[PathPin]>,
    inputs: &[(ArtifactRole, FileIdentity); 2],
    deadline: tokio::time::Instant,
    cancel: &Shutdown,
    budget: &CopyBudget<'_>,
) {
    let proof = |kind, list: &[(ArtifactRole, FileIdentity)]| {
        fixture_inspection_release(binding, custody, pins, kind, list)
    };
    let exact = || Some(proof(PlanKind::InspectWritable, inputs));
    let clean = |released| HelperSettlement {
        output: Ok(b"info".to_vec()),
        disposition: StopDisposition::CleanRelease,
        released,
    };
    let accept = |settlement, expected_workspace| {
        let mut output = [0xff; 5];
        let result = accept_inspection(
            settlement,
            expected_workspace,
            inputs,
            deadline,
            cancel,
            budget,
            &mut output,
        );
        (result, output)
    };
    let refused = (Err(copy::Refusal::Inspection), [0xff; 5]);
    assert_eq!(accept(clean(exact()), binding), (Ok(4), *b"info\xff"));
    for disposition in [
        StopDisposition::DirtyRelease,
        StopDisposition::ChargedQuarantine,
    ] {
        let settlement = HelperSettlement {
            disposition,
            ..clean(exact())
        };
        assert_eq!(accept(settlement, binding), refused, "{disposition:?}");
    }
    let mut wrong_workspace = binding;
    wrong_workspace.generation = [0x73; 16];
    let mut wrong_inputs = *inputs;
    wrong_inputs.swap(0, 1);
    for (case, settlement, expected_workspace) in [
        ("missing proof", clean(None), binding),
        (
            "wrong kind",
            clean(Some(proof(PlanKind::Mutate, inputs))),
            binding,
        ),
        (
            "wrong inputs",
            clean(Some(proof(PlanKind::InspectWritable, &wrong_inputs))),
            binding,
        ),
        ("wrong workspace", clean(exact()), wrong_workspace),
        (
            "oversized output",
            HelperSettlement {
                output: Ok(vec![0; 6]),
                ..clean(exact())
            },
            binding,
        ),
        (
            "failed output",
            HelperSettlement {
                output: Err(NativeRefusal::JobUnverified),
                ..clean(exact())
            },
            binding,
        ),
    ] {
        assert_eq!(accept(settlement, expected_workspace), refused, "{case}");
    }
}

#[tokio::test(start_paused = true)]
async fn checked_inspection_accepts_only_bounded_output_with_an_exact_clean_release() {
    use super::super::tests::held_test_workspace;

    assert_admission_closed();
    let temp = tempfile::tempdir().unwrap();
    let (_production, workspace, _, _) = held_test_workspace(temp.path(), [0x71; 16]);
    let binding = workspace.binding();
    let path = workspace.root.path.join("inspection-disk").unwrap();
    std::fs::write(path.as_str(), b"held disk").unwrap();
    let pin = PathPin::open(&path, false, false).unwrap();
    let inputs = [
        (
            ArtifactRole::QemuImg,
            FileIdentity {
                file: [0x72; 16],
                ..pin.identity
            },
        ),
        (ArtifactRole::SnapshotStagingDisk, pin.identity),
    ];
    let custody = WorkspaceCustody::production(&workspace.root, &workspace.lease).unwrap();
    let pins: std::sync::Arc<[PathPin]> = vec![pin].into();
    let exact = || {
        Some(fixture_inspection_release(
            binding,
            custody,
            &pins,
            PlanKind::InspectWritable,
            &inputs,
        ))
    };
    let clean = |released| HelperSettlement {
        output: Ok(b"info".to_vec()),
        disposition: StopDisposition::CleanRelease,
        released,
    };

    let tick = Duration::from_millis(1);
    let deadline = tokio::time::Instant::now() + tick;
    let budget_now = Instant::now();
    let now = || budget_now;
    let cancelled = Cell::new(false);
    let budget_cancelled = || cancelled.get();
    let budget_end = budget_now + Duration::from_secs(1);
    let budget = CopyBudget::fixture(budget_end, &budget_cancelled, &now);
    let cancel = Shutdown::default();
    assert_inspection_settlement_refusals(
        binding, custody, &pins, &inputs, deadline, &cancel, &budget,
    );

    let accept = |settlement, budget: &CopyBudget<'_>| {
        let mut output = [0xff; 5];
        let result = accept_inspection(
            settlement,
            binding,
            &inputs,
            deadline,
            &cancel,
            budget,
            &mut output,
        );
        (result, output)
    };
    let refused = (Err(copy::Refusal::Inspection), [0xff; 5]);

    cancelled.set(true);
    assert_eq!(
        accept(clean(exact()), &budget),
        (Err(copy::Refusal::Cancelled), [0xff; 5]),
    );
    cancelled.set(false);
    let expired = || budget_end;
    let spent_budget = CopyBudget::fixture(budget_end, &budget_cancelled, &expired);
    assert_eq!(
        accept(clean(exact()), &spent_budget),
        (Err(copy::Refusal::Deadline), [0xff; 5]),
    );

    let stopped = Shutdown::default();
    stopped.cancel();
    let mut output = [0xff; 5];
    assert_eq!(
        accept_inspection(
            clean(exact()),
            binding,
            &inputs,
            deadline,
            &stopped,
            &budget,
            &mut output
        ),
        Err(copy::Refusal::Inspection),
    );
    assert_eq!(output, [0xff; 5]);

    tokio::time::advance(tick).await;
    assert_eq!(tokio::time::Instant::now(), deadline);
    assert_eq!(accept(clean(exact()), &budget), refused, "at cutoff");
    tokio::time::advance(tick).await;
    assert_eq!(tokio::time::Instant::now(), deadline + tick);
    assert_eq!(
        accept(clean(exact()), &budget),
        refused,
        "one tick after cutoff"
    );
}

#[test]
fn checked_inspection_rejects_a_different_held_file_identity() {
    use super::super::tests::held_test_workspace;

    assert_admission_closed();
    let temp = tempfile::tempdir().unwrap();
    let (_production, workspace, _, _) = held_test_workspace(temp.path(), [0x74; 16]);
    let slot = ArtifactSlot {
        generation: workspace.binding().generation,
        role: "disk",
        key: [0x75; 16],
    };
    let path = slot_path(&workspace.root.path, slot).unwrap();
    let other = workspace.root.path.join("different").unwrap();
    for path in [&path, &other] {
        std::fs::write(path.as_str(), b"identical bytes").unwrap();
    }
    let disk = PathPin::open(&path, false, false).unwrap();
    let unrelated = PathPin::open(&other, false, false).unwrap();
    let target = InspectTarget {
        workspace: &workspace,
        slot,
        identity: disk.identity,
        file: &disk.leaf,
    };
    assert_eq!(target.verify_identity(), Ok(()));
    let swapped = InspectTarget {
        file: &unrelated.leaf,
        ..target
    };
    assert_eq!(swapped.verify_identity(), Err(copy::Refusal::Identity));
}
