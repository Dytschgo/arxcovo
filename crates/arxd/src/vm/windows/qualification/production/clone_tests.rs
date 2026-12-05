//! Linked clone staging through real NTFS custody, the VM ledger, the
//! production issuer bodies and the shared disposal route (7c 11: I05–I10,
//! I15, I18, I20, I24, T09–T12, T19–T22, T24–T27, T35). A fixture stands in
//! for the qemu-img child only; every other edge is the production code.

#[path = "clone_tests/authorization.rs"]
mod authorization;
#[path = "clone_tests/staging.rs"]
mod staging;

use super::super::disposal::tests::{NOW, SweepFixture, build_request, exists};
use super::super::tests::unbacked_qcow2_header;
use super::*;
use crate::service::Shutdown;
use crate::store::vm::{
    self as store, Binding,
    native::{Leaf, Origin, disposal::GenerationState},
};
use crate::vm::paths::ArtifactPin;
use crate::vm::test_issuer::tests::{FakeSource, assert_admission_closed, config};
use crate::vm::test_issuer::{Installation, Intent, NativeTarget, TestIssuer};
use crate::vm::{
    BuildRequest, Capacity, CloneAdmission, DiskClaim, Guest, HostObservation, Operation,
    OperationRef, PendingOperation, Refusal, Request, RequestId, Resources, Subject,
};
use std::cell::Cell;

type FxClock = super::super::disposal::tests::FakeClock;
type Issuer<'f> = TestIssuer<'f, &'f FakeSource, FxClock>;

pub(in crate::vm::windows::qualification::production) const SIZE: u64 = 1 << 30;
const TTL: u64 = 3_600;
pub(in crate::vm::windows::qualification::production) const GOLDEN_VARS: &[u8] =
    b"sealed golden vars";

#[derive(Clone, Copy)]
pub(in crate::vm::windows::qualification::production) struct Golden {
    pub template: Id,
    pub scope: WorkspaceBinding,
    pub slots: PairSlots,
    pub evidence: [ArtifactEvidence; 2],
}

/// A sealed native golden through the real build ledger and transient
/// disposal: a valid unbacked qcow2 disk and private VARS.
pub(in crate::vm::windows::qualification::production) fn seal_golden(
    fx: &SweepFixture,
    nonce: u8,
) -> Golden {
    let claim = DiskClaim {
        images: 1 << 20,
        metadata: 0,
        staging: 0,
    };
    let request = BuildRequest {
        retained: claim,
        transient: claim,
        ..build_request(nonce)
    };
    let (activity, slots) = fx
        .store()
        .transact(|db| {
            let operation = Binding {
                principal: request.principal,
                key: request.key,
                subject: Subject::Recipe(request.recipe, Some(request.digest)),
                action: 11,
            }
            .record(db, NOW, None, None)?;
            let activity = operation.receipt.activity_id;
            Ok((
                activity,
                store::reserve_build(db, request, operation, 2 << 20)?,
            ))
        })
        .unwrap();
    let ledger = LedgerCheckpoints {
        store: fx.store(),
        origin: Origin::Build,
    };
    let owner = fx.owner_sid().0;
    let primary =
        reserve_workspace_under(&fx.production, owner, slots.pair.disk.generation, &ledger)
            .unwrap();
    let disk = fx.stage_slot(
        &primary,
        &ledger,
        slots.pair.disk,
        &unbacked_qcow2_header(SIZE),
    );
    let vars = fx.stage_slot(&primary, &ledger, slots.pair.vars, GOLDEN_VARS);
    fx.stage_slot(&primary, &ledger, slots.seed, b"seed");
    drop(primary);
    let verify = reserve_workspace_under(
        &fx.production,
        owner,
        slots.verification.disk.generation,
        &ledger,
    )
    .unwrap();
    fx.stage_slot(&verify, &ledger, slots.verification.disk, b"verify-overlay");
    fx.stage_slot(&verify, &ledger, slots.verification.vars, b"verify-vars");
    drop(verify);
    let guards = GenerationGuards::default();
    fx.disposal(&LedgerDisposal { store: fx.store() }, &guards)
        .dispose_build_transient(activity, slots, Instant::now() + Duration::from_secs(30))
        .unwrap();
    fx.store()
        .transact(|db| {
            store::publish_build(
                db,
                activity,
                slots,
                request,
                Guest::UbuntuX86_64,
                [disk, vars],
                NOW,
            )
        })
        .unwrap();
    let generation = slots.pair.disk.generation;
    let (template, state) = fx
        .store()
        .transact(|db| {
            let template = db.query_row(
                "SELECT template_id FROM vm_build_intents WHERE id=?1",
                [slots.id],
                |row| row.get(0),
            )?;
            Ok((
                template,
                store::native::disposal::generation_state(db, generation)?,
            ))
        })
        .unwrap();
    let GenerationState::Bound { scope, .. } = state else {
        panic!("sealed golden keeps its bound native custody");
    };
    Golden {
        template,
        scope: super::super::disposal::binding_from_scope(scope),
        slots: slots.pair,
        evidence: [disk, vars],
    }
}

/// A request key stamped with the fixture's UTC time.
pub(in crate::vm::windows::qualification::production) fn fresh_key(number: u32) -> RequestId {
    RequestId::parse(&format!("{NOW:016x}{number:016x}")).unwrap()
}

pub(in crate::vm::windows::qualification::production) fn host() -> HostObservation {
    HostObservation {
        owner_idle: Some(true),
        logical_cpus: Some(8),
        available_ram: Some(32 * GIB),
        capacity: Some(Capacity {
            free_bytes: 400 * GIB,
            managed_bytes: 0,
        }),
    }
}

pub(in crate::vm::windows::qualification::production) fn resources() -> Resources {
    Resources {
        vcpus: 2,
        guest_ram: 4 * GIB,
        overhead_ram: 256 << 20,
    }
}

/// The fixture clone's retained claim: the overlay plan's peak for `SIZE`
/// plus the VARS copy fits.
const CLONE_CLAIM: u64 = 2 * GIB;

fn clone_request(golden: &Golden, key: u16, ttl: u64, images: u64) -> Request<'static> {
    Request {
        principal: "alice",
        request_id: fresh_key(0x9000 + u32::from(key)),
        vm: [0; 16],
        operation: Operation::Clone {
            template: golden.template,
            lease_seconds: Some(ttl),
        },
        disk: DiskClaim {
            images,
            metadata: 0,
            staging: 0,
        },
    }
}

struct Admitted {
    vm: Id,
    slots: PairSlots,
    worker: PendingOperation,
    operation: OperationRef,
}

fn admit(fx: &SweepFixture, golden: &Golden, key: u16, ttl: u64) -> Admitted {
    admit_with(fx, golden, key, ttl, CLONE_CLAIM)
}

fn admit_with(fx: &SweepFixture, golden: &Golden, key: u16, ttl: u64, images: u64) -> Admitted {
    match fx
        .ctl()
        .admit_linked_clone(
            clone_request(golden, key, ttl, images),
            host(),
            resources(),
            golden.slots,
            golden.evidence,
        )
        .unwrap()
        .unwrap()
    {
        CloneAdmission::Fresh(vm, slots, worker, operation) => Admitted {
            vm,
            slots,
            worker,
            operation,
        },
        CloneAdmission::Existing(_) => panic!("fresh clone admission required"),
    }
}

/// The golden's workspace lease is free again.
fn golden_released(fx: &SweepFixture, golden: &Golden) -> bool {
    hold_workspace_under(&fx.production, fx.owner_sid().0, golden.scope).is_ok()
}

/// The exact backing name a clone of this golden must carry.
pub(in crate::vm::windows::qualification::production) fn golden_backing(
    fx: &SweepFixture,
    golden: &Golden,
) -> LocalPath {
    let ws = hold_workspace_under(&fx.production, fx.owner_sid().0, golden.scope).unwrap();
    slot_path(&ws.root.path, golden.slots.disk).unwrap()
}

/// An unbacked header plus the qcow2 backing-format extension and the
/// backing name, as the pinned qemu-img create writes it.
pub(in crate::vm::windows::qualification::production) fn backed_header(
    size: u64,
    backing: &str,
) -> Vec<u8> {
    let mut cluster = unbacked_qcow2_header(size);
    cluster[104..108].copy_from_slice(&0xe279_2acau32.to_be_bytes());
    cluster[108..112].copy_from_slice(&5u32.to_be_bytes());
    cluster[112..117].copy_from_slice(b"qcow2");
    let name = backing.as_bytes();
    cluster[8..16].copy_from_slice(&128u64.to_be_bytes());
    cluster[16..20]
        .copy_from_slice(&(u32::try_from(name.len()).expect("length fits in u32")).to_be_bytes());
    cluster[128..128 + name.len()].copy_from_slice(name);
    cluster
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Mode {
    Clean,
    /// The helper ran and released, but exited non-zero.
    ExitNonzero,
    /// Output, but the release was never proven.
    NoRelease,
    /// A release proof for other inputs than the planned ones.
    WrongInputs,
    /// Cancellation lands after a valid release sample.
    CancelAfterRelease,
    /// The written overlay names another backing file.
    WrongBacking,
    /// The checked creation consumes a plan with a substituted backing.
    SubstitutedBacking,
}

/// The real issuer for the fixture's controller and the admitted worker.
struct Run<'f> {
    image: Artifact,
    cwd: LocalPath,
    _dir: tempfile::TempDir,
    issuer: Issuer<'f>,
    cancel: Shutdown,
}

impl<'f> Run<'f> {
    fn new(fx: &'f SweepFixture, source: &'f FakeSource) -> Self {
        let dir = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
        let file = dir.path().join("qemu-img.exe");
        std::fs::write(&file, b"pinned qemu-img").unwrap();
        let path = LocalPath::parse(file.to_str().unwrap()).unwrap();
        let pin = PathPin::open(&path, false, false).unwrap();
        let image = launch::artifact(ArtifactRole::QemuImg, &pin).unwrap();
        let cwd = LocalPath::parse(dir.path().to_str().unwrap()).unwrap();
        let issuer =
            TestIssuer::open(&Installation::fixture(), fx.ctl(), source, &config()).unwrap();
        Self {
            image,
            cwd,
            _dir: dir,
            issuer,
            cancel: Shutdown::default(),
        }
    }

    fn intent<'r>(&'r self, admitted: &'r Admitted) -> Intent<'r, &'f FakeSource, FxClock> {
        self.issuer
            .intent(
                &admitted.worker,
                NativeTarget {
                    generation: admitted.slots.disk.generation,
                    writer_epoch: None,
                },
                &self.cancel,
            )
            .unwrap()
    }
}

/// Stands in for the qemu-img child behind the checked creation: it mints
/// for the stage's plan through the real intent, consumes at create through
/// `consume_checked`, writes only after a consumed permit, and reports the
/// release the core would.
struct FixtureOverlay<'f, 'i> {
    run: &'f Run<'f>,
    intent: &'f Intent<'i, &'f FakeSource, FxClock>,
    mode: Mode,
    writes: &'f Cell<u32>,
    cancelled: &'f Cell<bool>,
    before_consume: &'f dyn Fn(),
}

pub(in crate::vm::windows::qualification::production) fn held_release(
    workspace: &ProductionWorkspace,
    slot: ArtifactSlot,
    identity: FileIdentity,
    inputs: Vec<(ArtifactRole, FileIdentity)>,
) -> ReleasedGeneration<'_> {
    let pin = workspace.pin_slot(slot, identity, true).unwrap();
    let guard = pin.reopen_without_writer().unwrap();
    ReleasedGeneration::checked(
        workspace.binding(),
        ReleaseTargets::Helper {
            kind: PlanKind::Mutate,
            inputs,
        },
        WorkspaceCustody::production(&workspace.root, &workspace.lease).unwrap(),
        (vec![pin].into(), vec![guard]),
    )
    .unwrap()
}

impl OverlayHelper for FixtureOverlay<'_, '_> {
    async fn create<'a>(
        self,
        prepared: &'a PreparedHelper<'a, 'a>,
        plan: CommandPlan<'a>,
    ) -> HelperSettlement<'a>
    where
        Self: 'a,
    {
        let binding = prepared.workspace().binding();
        let permit = match self
            .intent
            .launch(binding, &prepared.launch_target(&plan, &self.run.cwd))
        {
            Ok(permit) => permit,
            Err(reason) => return HelperSettlement::quarantined(Err(reason)),
        };
        (self.before_consume)();
        let staging = prepared.staging().unwrap();
        let backing = plan
            .inputs()
            .iter()
            .find(|(role, _)| *role == ArtifactRole::Golden)
            .map(|(_, input)| input.clone())
            .unwrap();
        let other = Artifact::new(
            ArtifactRole::Golden,
            staging.path_for(ArtifactRole::Staging).unwrap().clone(),
        )
        .unwrap()
        .with_identity(prepared.identity())
        .with_pin(backing.pin().unwrap());
        let substituted = crate::vm::qemu_img::create(
            prepared.lease(),
            &self.run.image,
            &staging,
            Some((&other, &unbacked_qcow2_header(SIZE))),
            SIZE,
            CLONE_CLAIM,
        )
        .unwrap();
        // The checked creation's own handoff at create.
        let seal = config().selection().seal_sha256;
        let consumed = if self.mode == Mode::SubstitutedBacking {
            consume_checked(
                permit,
                prepared.launch_target(&substituted, &self.run.cwd),
                binding,
                seal,
            )
        } else {
            consume_checked(
                permit,
                prepared.launch_target(&plan, &self.run.cwd),
                binding,
                seal,
            )
        };
        if let Err(reason) = consumed {
            return HelperSettlement::quarantined(Err(reason));
        }
        let name = backing
            .path_for(ArtifactRole::Golden)
            .unwrap()
            .as_str()
            .to_owned();
        let name = match self.mode {
            Mode::WrongBacking => format!("{name}.other"),
            _ => name,
        };
        let target = slot_path(&prepared.workspace().root.path, prepared.slot()).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(target.as_str())
            .and_then(|mut file| {
                use std::io::Write;
                file.write_all(&backed_header(SIZE, &name))
            })
            .unwrap();
        self.writes.set(self.writes.get() + 1);
        let mut inputs: Vec<_> = plan
            .inputs()
            .iter()
            .map(|(role, input)| (*role, input.identity().unwrap()))
            .collect();
        if self.mode == Mode::WrongInputs {
            inputs.retain(|(role, _)| *role != ArtifactRole::Golden);
        }
        let proof = held_release(
            prepared.workspace(),
            prepared.slot(),
            prepared.identity(),
            inputs,
        );
        let clean = |output| HelperSettlement {
            output,
            disposition: StopDisposition::CleanRelease,
            released: Some(proof),
        };
        match self.mode {
            Mode::ExitNonzero => clean(Err(NativeRefusal::JobUnverified)),
            Mode::NoRelease => HelperSettlement::quarantined(Ok(Vec::new())),
            Mode::CancelAfterRelease => {
                self.cancelled.set(true);
                clean(Ok(Vec::new()))
            }
            _ => clean(Ok(Vec::new())),
        }
    }
}

/// The observations a settlement makes while the worker still owns, or no
/// longer owns, its holds.
#[derive(Default)]
struct Observed {
    golden_lease_free: Option<bool>,
    clone_lease_free: Option<bool>,
    golden_writable: Option<bool>,
    overlay_writable: Option<bool>,
    vars_writable: Option<bool>,
}

struct Case<'f> {
    fx: &'f SweepFixture,
    golden: &'f Golden,
    mode: Mode,
    /// Wraps the settlement, for example to tamper with the pair.
    tamper: Option<&'f dyn Fn([ArtifactEvidence; 2]) -> [ArtifactEvidence; 2]>,
    before_consume: &'f dyn Fn(),
    before_vars: &'f dyn Fn(),
    /// Runs inside the settlement, just before the controller decides.
    before_settle: &'f dyn Fn(),
    /// Cancels right after the copy permit is consumed.
    cancel_after_copy: bool,
    /// Mints and consumes the copy authority for this content instead.
    copy_content: Option<ArtifactPin>,
    /// Cancels inside the settlement, just before the controller decides.
    cancel_at_settle: bool,
    /// Replaces the lease-derived effect cutoff.
    effect_cutoff: Option<Duration>,
    ledger: Option<&'f dyn CustodyCheckpoints>,
    settle_fault: Option<SettleFault>,
}

/// A lost settlement: nothing committed, or committed with a lost reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SettleFault {
    BeforeCommit,
    AfterCommit,
}

impl<'f> Case<'f> {
    fn new(fx: &'f SweepFixture, golden: &'f Golden, mode: Mode) -> Self {
        Self {
            fx,
            golden,
            mode,
            tamper: None,
            before_consume: &|| {},
            before_vars: &|| {},
            before_settle: &|| {},
            cancel_after_copy: false,
            copy_content: None,
            cancel_at_settle: false,
            effect_cutoff: None,
            ledger: None,
            settle_fault: None,
        }
    }

    /// Stages and settles one admitted clone; returns the settlement status,
    /// the overlay writes and the observations made during settlement.
    async fn stage(
        &self,
        run: &Run<'_>,
        admitted: &Admitted,
    ) -> (anyhow::Result<Status>, u32, Observed) {
        let fx = self.fx;
        let intent = run.intent(admitted);
        let writes = Cell::new(0);
        let cancelled = Cell::new(false);
        let observed = std::cell::RefCell::new(Observed::default());
        let clone_ledger = LedgerCheckpoints {
            store: fx.store(),
            origin: Origin::Clone,
        };
        let ledger: &dyn CustodyCheckpoints = self.ledger.unwrap_or(&clone_ledger);
        let is_cancelled = || cancelled.get();
        let request = CloneRequest {
            slots: admitted.slots,
            size: SIZE,
            worker_deadline: admitted.worker.deadline(),
            effect_cutoff: clone_effect_cutoff(fx, admitted.vm, self.effect_cutoff),
            owner: fx.owner_sid().0,
            cancelled: &is_cancelled,
        };
        let helper = FixtureOverlay {
            run,
            intent: &intent,
            mode: self.mode,
            writes: &writes,
            cancelled: &cancelled,
            before_consume: self.before_consume,
        };
        let golden = self.golden;
        let owner = fx.owner_sid().0;
        let clone_generation = admitted.slots.disk.generation;
        let status = stage_linked_clone(
            || {
                fx.ctl()
                    .admitted_sealed_golden(&admitted.worker)
                    .ok()
                    .flatten()
                    .ok_or(PATH)
            },
            |sealed| {
                HeldGolden::hold(
                    &fx.production,
                    owner,
                    ledger,
                    golden.scope,
                    sealed,
                    Instant::now() + Duration::from_secs(30),
                    &|| false,
                )
            },
            || reserve_workspace_under(&fx.production, owner, clone_generation, ledger),
            ledger,
            &request,
            &run.image,
            helper,
            |slot, content| {
                (self.before_vars)();
                let named = self.copy_content.unwrap_or(content);
                let authority = intent.copy(slot, named)?.consume(slot, named)?;
                if self.cancel_after_copy {
                    cancelled.set(true);
                }
                Ok(authority)
            },
            |outcome, gate| {
                *observed.borrow_mut() =
                    self.observe_before_settle(admitted, clone_generation, owner);
                (self.before_settle)();
                if self.cancel_at_settle {
                    cancelled.set(true);
                }
                let outcome = match (outcome, self.tamper) {
                    (Ok(pair), Some(tamper)) => Ok(tamper(pair)),
                    (outcome, _) => outcome,
                };
                let finish = |outcome, gate| {
                    fx.ctl()
                        .finish_native_clone(&admitted.worker, admitted.slots, outcome, gate)
                };
                match self.settle_fault {
                    Some(SettleFault::BeforeCommit) => anyhow::bail!("settlement lost"),
                    Some(SettleFault::AfterCommit) => {
                        finish(outcome, &gate)?;
                        anyhow::bail!("acknowledgement lost")
                    }
                    None => finish(outcome, &gate),
                }
            },
        )
        .await;
        (status, writes.get(), observed.into_inner())
    }

    fn observe_before_settle(
        &self,
        admitted: &Admitted,
        clone_generation: Id,
        owner: super::super::PSID,
    ) -> Observed {
        let fx = self.fx;
        let mut seen = Observed::default();
        let state = fx
            .store()
            .transact(|db| store::native::disposal::generation_state(db, clone_generation))
            .unwrap();
        seen.golden_lease_free = Some(golden_released(fx, self.golden));
        if let GenerationState::Bound { scope, .. } = state {
            let binding = super::super::disposal::binding_from_scope(scope);
            seen.clone_lease_free =
                Some(hold_workspace_under(&fx.production, owner, binding).is_ok());
        }
        seen.golden_writable = Some(
            std::fs::OpenOptions::new()
                .write(true)
                .open(fx.slot_file(self.golden.slots.disk))
                .is_ok(),
        );
        seen.overlay_writable = Some(
            std::fs::OpenOptions::new()
                .write(true)
                .open(fx.slot_file(admitted.slots.disk))
                .is_ok(),
        );
        seen.vars_writable = Some(
            exists(&fx.slot_file(admitted.slots.vars))
                && std::fs::OpenOptions::new()
                    .write(true)
                    .open(fx.slot_file(admitted.slots.vars))
                    .is_ok(),
        );
        seen
    }
}

fn clone_effect_cutoff(fx: &SweepFixture, vm: Id, override_cutoff: Option<Duration>) -> Instant {
    let expires: i64 = fx
        .store()
        .transact(|db| {
            Ok(db.query_row(
                "SELECT expires_ms FROM vm_instances WHERE id=?1",
                [vm],
                |row| row.get(0),
            )?)
        })
        .unwrap();
    let reading = crate::vm::Clock::now(&fx.clock);
    let left = u64::try_from(expires - reading.utc_ms).unwrap_or(0);
    reading.monotonic + override_cutoff.unwrap_or(Duration::from_millis(left))
}

fn digest_file(path: &std::path::Path) -> [u8; 32] {
    crate::vm::qualification_record::digest(&std::fs::read(path).unwrap())
}

fn count(fx: &SweepFixture, sql: &str, vm: Id) -> i64 {
    fx.store()
        .transact(|db| store::count(db, sql, [vm]))
        .unwrap()
}

fn claims(fx: &SweepFixture, vm: Id) -> i64 {
    count(fx, "SELECT count(*) FROM vm_disk_claims WHERE vm=?1", vm)
}

/// Sweeps until the staging route settles or the bound is reached.
fn sweep_until_retired(fx: &SweepFixture, vm: Id) -> bool {
    for _ in 0..6 {
        fx.clock.advance(0, 900);
        assert!(fx.sweep(None));
        if count(fx, "SELECT count(*) FROM vm_instances WHERE id=?1", vm) == 0 {
            return true;
        }
    }
    false
}

/// The golden pair and its sealed rows are unchanged.
fn assert_golden_intact(fx: &SweepFixture, golden: &Golden) {
    assert_eq!(
        digest_file(&fx.slot_file(golden.slots.disk)),
        golden.evidence[0].pin.sha256
    );
    assert_eq!(
        digest_file(&fx.slot_file(golden.slots.vars)),
        golden.evidence[1].pin.sha256
    );
    let sealed = fx
        .store()
        .transact(|db| {
            Ok(
                store::evidence_matches(db, golden.slots.disk, golden.evidence[0], "sealed")?
                    && store::evidence_matches(
                        db,
                        golden.slots.vars,
                        golden.evidence[1],
                        "sealed",
                    )?,
            )
        })
        .unwrap();
    assert!(sealed, "the golden stays sealed");
    assert!(
        golden_released(fx, golden),
        "the golden is released after the worker"
    );
}
