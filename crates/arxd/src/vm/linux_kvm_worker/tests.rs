mod custody;
mod recovery;

use crate::vm::qemu_distribution::test_linux_distribution;
use std::{
    cell::{Cell, RefCell},
    path::PathBuf,
    rc::Rc,
};

use rusqlite::{Connection, OpenFlags};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufStream, duplex};

use super::{recovery::CommitFault, *};
use crate::service::application::tests::private_temp;

const ID: AttemptId = AttemptId([1; 16]);
const POLICY: Digest = QUALIFIER_POLICY_SHA256;
const LEAF: LeafKey = LeafKey {
    kind: LeafKind::Cgroup2Domain,
    directory: DirectoryKey {
        mount: 20,
        device: 31,
        inode: 41,
    },
    limits: Limits {
        pids: 50,
        memory: 1024,
        swap: 0,
    },
    ancestor_pids_reserve: 100,
    ancestor_memory_reserve: 4096,
    cpu_policy: Some([0x33; 32]),
};

fn scope() -> Scope {
    Scope {
        host: [2; 16],
        boot: [3; 16],
        policy_generation: 1,
        unit: "arxcovo.service".into(),
        invocation: [4; 16],
        delegation: "system.slice/arxcovo.service".into(),
        parent: DirectoryKey {
            inode: LEAF.directory.inode - 1,
            ..LEAF.directory
        },
        cgroup_namespace: 31,
        pid_namespace: 50,
        owner_provenance: Some([0x44; 32]),
        owner: Owner {
            uid: 1000,
            gid: 1000,
        },
    }
}

fn plan() -> Plan {
    let qemu = Asset {
        file: FileKey {
            device: 1,
            inode: 2,
        },
        size: 1024,
        sha256: [3; 32],
        verity_sha256: [4; 32],
    };
    let bios = Asset {
        file: FileKey {
            device: 1,
            inode: 3,
        },
        sha256: [5; 32],
        verity_sha256: [6; 32],
        ..qemu
    };
    Plan {
        attempt: ID,
        claim: [7; 16],
        charge: 1024,
        limits: LEAF.limits,
        qemu,
        bios,
        runtime_generation: 1,
        firmware_generation: 2,
        policy_sha256: POLICY,
        worker_generation: 3,
        challenge: [8; 16],
    }
}

fn process() -> ProcessKey {
    let scope = scope();
    ProcessKey {
        attempt: ID,
        boot: scope.boot,
        pid_namespace: scope.pid_namespace,
        pid: 123,
        start_ticks: 700,
        leaf: LEAF.directory,
    }
}

const SIBLING: (u32, u64, DirectoryKey, bool) = (
    321,
    701,
    DirectoryKey {
        inode: 42,
        ..LEAF.directory
    },
    true,
);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Effect {
    Create,
    Clone,
    Go,
    Handoff,
    Revoke,
    Kill,
    Wait,
    Empty,
    Release,
    VerifyReleased,
    Remove,
}

#[derive(Clone, Copy, Debug)]
struct Audit {
    effect: Effect,
    target: Option<DirectoryKey>,
    phase: i64,
    verdict: i64,
    charged: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    WorkerDead,
    ReadyPending,
    InvalidPolicy,
    MissingPolicy,
    NoKvm,
    ForeignProcess,
    ForeignLeafMember,
    PreCloneForeignMember,
    ForeignBinding,
    ReplacedImage,
    LeafNeverCreated,
    GoUnknownDelivered,
    GoUnknownDropped,
    GoNeverSent,
    SpawnUnknown,
    CloneNeverCreated,
    WaitBlocked,
    WaitError,
    WaitLost,
    ObserverPending,
    EventsMalformed,
    KillUnknown,
    Exited,
    Sigsys,
    PidReused,
    HiddenProcfs,
    UnitRebound,
    UnitMismatch,
    AttestUnavailable,
    AttestInvalid,
    MissingOwnerProvenance,
    ZeroOwnerProvenance,
    MissingCpuPolicy,
    ZeroCpuPolicy,
    PopulatedForeign,
    PopulatedOnly,
    LostEnrollment,
    ReleaseBlocked,
    ReleaseAckLost,
    RemovalBlocked,
}

#[derive(Clone, Copy)]
struct Task {
    owner_issuer: u64,
    process: ProcessKey,
    exec: bool,
    zombie: bool,
}

struct HeldAssets(AttemptId);

struct Kernel {
    scope: Scope,
    asset_anchor: Option<AttemptId>,
    leaf: Option<LeafKey>,
    task: Option<Task>,
    sibling: (u32, u64, DirectoryKey, bool),
    audit: Vec<Audit>,
    faults: Vec<Fault>,
    execs: u32,
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    bios: Option<(std::fs::File, std::fs::File)>,
}

impl Kernel {
    fn new() -> Self {
        Self {
            scope: scope(),
            asset_anchor: None,
            leaf: None,
            task: None,
            sibling: SIBLING,
            audit: Vec::new(),
            faults: Vec::new(),
            execs: 0,
            #[cfg(all(
                target_os = "linux",
                target_arch = "x86_64",
                target_pointer_width = "64",
                any(target_env = "gnu", target_env = "musl")
            ))]
            bios: None,
        }
    }

    fn effected(&self, effect: Effect) -> usize {
        self.audit
            .iter()
            .filter(|item| item.effect == effect)
            .count()
    }
}

struct Host {
    kernel: Rc<RefCell<Kernel>>,
    db: PathBuf,
    issuer: u64,
    report: Option<WorkerReport>,
    leaf_foreign: Cell<bool>,
    ambiguous_spawn: bool,
    observer_pending: Cell<bool>,
    retired: Vec<AttemptId>,
}

impl Host {
    fn fault(&self, fault: Fault) -> bool {
        self.kernel.borrow().faults.contains(&fault)
    }

    fn audit(&self, effect: Effect, target: Option<DirectoryKey>) {
        let db = Connection::open_with_flags(&self.db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let (phase, verdict, charged) = db
            .query_row(
                "SELECT phase, verdict, charged FROM attempt WHERE id = ?1",
                [ID.0],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        self.kernel.borrow_mut().audit.push(Audit {
            effect,
            target,
            phase,
            verdict,
            charged,
        });
    }
}

impl SupervisorQualifierHost for Host {
    type Assets = HeldAssets;
    type Leaf = LeafKey;
    type Child = Task;

    fn attest_scope(&mut self) -> Result<Scope, Error> {
        if self.fault(Fault::AttestUnavailable) {
            return Err(Error::Stale);
        }
        let mut scope = self.kernel.borrow().scope.clone();
        if self.fault(Fault::AttestInvalid) {
            scope.host = [0; 16];
            return Ok(scope);
        }
        if self.fault(Fault::MissingOwnerProvenance) {
            scope.owner_provenance = None;
        } else if self.fault(Fault::ZeroOwnerProvenance) {
            scope.owner_provenance = Some([0; 32]);
        }
        if self.fault(Fault::UnitRebound) {
            scope.invocation = [70; 16];
        }
        if self.fault(Fault::UnitMismatch) {
            scope.unit = "other.service".into();
        }
        Ok(scope)
    }

    fn pin_assets(&mut self, requested: &Plan) -> Result<Self::Assets, Error> {
        assert_eq!(requested.qemu, plan().qemu);
        assert_eq!(requested.bios, plan().bios);
        assert!(self.kernel.borrow().asset_anchor.is_none());
        self.kernel.borrow_mut().asset_anchor = Some(requested.attempt);
        Ok(HeldAssets(requested.attempt))
    }

    fn create_leaf(
        &mut self,
        scope: &Scope,
        name: &str,
        limits: Limits,
    ) -> LeafCreation<Self::Leaf> {
        assert_eq!(scope, &self.kernel.borrow().scope);
        assert_eq!(name, ID.leaf());
        assert_eq!(limits, LEAF.limits);
        if self.kernel.borrow().leaf.is_some() {
            return LeafCreation::Collision;
        }
        if self.fault(Fault::LeafNeverCreated) {
            return LeafCreation::NeverCreated;
        }
        self.audit(Effect::Create, Some(LEAF.directory));
        let mut leaf = LEAF;
        if self.fault(Fault::MissingCpuPolicy) {
            leaf.cpu_policy = None;
        } else if self.fault(Fault::ZeroCpuPolicy) {
            leaf.cpu_policy = Some([0; 32]);
        }
        self.kernel.borrow_mut().leaf = Some(leaf);
        LeafCreation::Bound(leaf, leaf)
    }

    fn bind_leaf(
        &mut self,
        scope: &Scope,
        name: &str,
        key: Option<LeafKey>,
    ) -> LeafBinding<Self::Leaf> {
        assert_eq!(scope, &self.kernel.borrow().scope);
        assert_eq!(name, ID.leaf());
        // Model a fresh temporary leaf handle constructed on each replay.
        self.leaf_foreign.set(false);
        match self.kernel.borrow().leaf {
            Some(leaf) if Some(leaf) == key => LeafBinding::Exact(leaf),
            Some(_) => LeafBinding::Collision,
            None => LeafBinding::Missing,
        }
    }

    fn clone_gated(
        &mut self,
        leaf: &Self::Leaf,
        assets: &Self::Assets,
        binding: WorkerBinding,
        _deadline: Instant,
    ) -> Spawn<Self::Child> {
        assert_eq!(*leaf, LEAF);
        assert_eq!(assets.0, ID);
        assert_eq!(binding, plan().binding());
        assert!(self.kernel.borrow().task.is_none());
        if self.fault(Fault::PreCloneForeignMember) {
            self.leaf_foreign.set(true);
            return Spawn::NeverCreated;
        }
        self.audit(Effect::Clone, Some(leaf.directory));
        if self.fault(Fault::CloneNeverCreated) {
            return Spawn::NeverCreated;
        }
        let mut task = Task {
            owner_issuer: self.issuer,
            process: process(),
            exec: false,
            zombie: false,
        };
        if self.fault(Fault::SpawnUnknown) {
            task.zombie = true;
            self.kernel.borrow_mut().task = Some(task);
            self.ambiguous_spawn = true;
            return Spawn::Unknown;
        }
        self.kernel.borrow_mut().task = Some(task);
        Spawn::Child(task)
    }

    fn identify(&mut self, child: &Self::Child) -> Option<ProcessKey> {
        Some(child.process)
    }

    fn read_ready(&mut self, child: &Self::Child) -> Poll<Option<Ready>> {
        if self.fault(Fault::ReadyPending) {
            return Poll::Pending;
        }
        let mut ready = Ready {
            binding: plan().binding(),
            process: child.process,
            owner: scope().owner,
            api_version: 12,
            policy_sha256: POLICY,
        };
        for (fault, update) in [
            (
                Fault::InvalidPolicy,
                (|r: &mut Ready| r.policy_sha256 = [9; 32]) as fn(&mut Ready),
            ),
            (Fault::MissingPolicy, |r| r.policy_sha256 = [0; 32]),
            (Fault::NoKvm, |r| r.api_version = 0),
            (Fault::ForeignProcess, |r| r.process.start_ticks += 1),
            (Fault::ForeignBinding, |r| r.binding.challenge[0] ^= 1),
        ] {
            if self.fault(fault) {
                update(&mut ready);
            }
        }
        Poll::Ready(Some(ready))
    }

    fn worker_alive(&mut self, binding: WorkerBinding) -> bool {
        assert_eq!(binding, plan().binding());
        !self.fault(Fault::WorkerDead)
    }

    fn issue_go(
        &mut self,
        child: &Self::Child,
        binding: WorkerBinding,
        deadline: Instant,
    ) -> GoDelivery {
        assert_eq!(binding, plan().binding());
        assert!(Instant::now() < deadline);
        self.audit(Effect::Go, Some(child.process.leaf));
        if self.fault(Fault::GoNeverSent) {
            return GoDelivery::NeverSent;
        }
        if self.fault(Fault::GoUnknownDropped) {
            return GoDelivery::Unknown;
        }
        let mut kernel = self.kernel.borrow_mut();
        let task = kernel.task.as_mut().unwrap();
        assert!(!task.exec);
        assert!(!task.zombie);
        task.exec = true;
        kernel.execs += 1;
        drop(kernel);
        if self.fault(Fault::GoUnknownDelivered) {
            GoDelivery::Unknown
        } else {
            GoDelivery::Sent
        }
    }

    fn observe_exec(&mut self, child: &Self::Child) -> Poll<Option<ExecIdentity>> {
        let task = self.kernel.borrow().task.unwrap();
        assert_eq!(task.process, child.process);
        let owner = scope().owner;
        let mut image = plan().qemu;
        #[cfg(all(
            target_os = "linux",
            target_arch = "x86_64",
            target_pointer_width = "64",
            any(target_env = "gnu", target_env = "musl")
        ))]
        if let Some((directory, pin)) = &self.kernel.borrow().bios
            && !crate::vm::linux_kvm_paused::native::ActorQualifier::check_bios_fixture(
                directory, pin,
            )
        {
            return Poll::Ready(None);
        }
        if self.fault(Fault::ReplacedImage) {
            image.file.inode += 1;
        }
        Poll::Ready((task.exec && !task.zombie).then_some(ExecIdentity {
            process: task.process,
            uids: [owner.uid; 3],
            gids: [owner.gid; 3],
            image,
        }))
    }

    fn handoff_qmp(
        &mut self,
        child: &Self::Child,
        binding: WorkerBinding,
        _deadline: Instant,
    ) -> Result<(), Error> {
        assert_eq!(binding, plan().binding());
        self.audit(Effect::Handoff, Some(child.process.leaf));
        Ok(())
    }

    fn worker_report(&mut self, binding: WorkerBinding) -> WorkerPoll {
        assert_eq!(binding, plan().binding());
        if self.fault(Fault::WorkerDead) {
            return WorkerPoll::Lost;
        }
        self.report
            .take()
            .map_or(WorkerPoll::Pending, WorkerPoll::Report)
    }

    fn close_channels(&mut self, binding: WorkerBinding, child: Option<&Self::Child>) {
        assert_eq!(binding, plan().binding());
        self.audit(Effect::Revoke, child.map(|child| child.process.leaf));
    }

    fn kill_leaf(&mut self, leaf: &Self::Leaf, exact_child: ProcessKey) -> Result<Kill, Error> {
        assert_eq!(self.kernel.borrow().leaf, Some(*leaf));
        assert_eq!(leaf.directory, LEAF.directory);
        if self.fault(Fault::KillUnknown) {
            return Err(Error::Storage);
        }
        if self.fault(Fault::ForeignLeafMember) {
            self.kernel.borrow_mut().task.as_mut().unwrap().zombie = true;
            return Ok(Kill::ForeignMembership);
        }
        self.audit(Effect::Kill, Some(leaf.directory));
        let mut kernel = self.kernel.borrow_mut();
        let task = kernel.task.as_mut().unwrap();
        assert_eq!(exact_child, task.process);
        let was_zombie = task.zombie;
        task.zombie = true;
        Ok(if was_zombie {
            Kill::UncertainCause
        } else {
            Kill::Expected
        })
    }

    fn foreign_membership(&self, _: &Self::Leaf) -> bool {
        self.leaf_foreign.get()
    }

    fn ready_for_start(&self) -> bool {
        !self.ambiguous_spawn && !self.observer_pending.get()
    }

    fn retire_quarantined(&mut self, attempt: AttemptId) {
        if self.fault(Fault::ObserverPending) {
            self.observer_pending.set(true);
            return;
        }
        self.observer_pending.set(false);
        self.retired.push(attempt);
    }

    fn try_reap(&mut self, child: &Self::Child) -> Wait {
        assert_eq!(child.owner_issuer, self.issuer);
        let task = self.kernel.borrow().task.unwrap();
        assert_eq!(task.owner_issuer, self.issuer);
        assert_eq!(child.process, task.process);
        if self.fault(Fault::WaitError) {
            return Wait::Error;
        }
        if self.fault(Fault::WaitLost) {
            return Wait::LostCustody;
        }
        if self.fault(Fault::WaitBlocked) || !task.zombie {
            return Wait::Pending;
        }
        self.audit(Effect::Wait, Some(task.process.leaf));
        self.kernel.borrow_mut().task = None;
        let (code, status) = if self.fault(Fault::Exited) {
            (WaitCode::Exited, 0)
        } else if self.fault(Fault::Sigsys) {
            (WaitCode::Dumped, 31)
        } else {
            (WaitCode::Killed, 9)
        };
        Wait::Consumed(Reap {
            process: task.process,
            code,
            status,
        })
    }

    fn populated(&mut self, leaf: &Self::Leaf, _occupancy: LeafOccupancy) -> Option<bool> {
        assert_eq!(self.kernel.borrow().leaf, Some(*leaf));
        self.audit(Effect::Empty, Some(leaf.directory));
        if self.fault(Fault::PopulatedOnly) {
            // Deliberately do NOT set self.leaf_foreign: test that recovery
            // treats positive population on a no-clone leaf as foreign evidence.
            return Some(true);
        }
        if self.fault(Fault::PopulatedForeign) {
            self.leaf_foreign.set(true);
            return Some(true);
        }
        if self.fault(Fault::EventsMalformed) || self.fault(Fault::ObserverPending) {
            return None;
        }
        Some(self.kernel.borrow().task.is_some_and(|task| !task.zombie))
    }

    fn classify_process(&mut self, scope: &Scope, child: ProcessKey) -> ProcessState {
        assert_eq!(scope, &self.kernel.borrow().scope);
        if self.fault(Fault::PidReused) {
            return ProcessState::Collision;
        }
        if self.fault(Fault::HiddenProcfs) {
            return ProcessState::Unknown;
        }
        match self.kernel.borrow().task {
            Some(task) if task.process != child => ProcessState::Collision,
            Some(task) if task.zombie => ProcessState::Zombie,
            Some(_) => ProcessState::Live,
            None => ProcessState::Absent,
        }
    }

    fn prove_no_spawn(&mut self, attempt: AttemptId) -> bool {
        assert_eq!(attempt, ID);
        self.fault(Fault::CloneNeverCreated)
    }

    fn reconcile_holds(&mut self, original: &Scope, current: &Scope, requested: &Plan) -> bool {
        self.anchor_scope(original, current)
            && *requested == plan()
            && !self.fault(Fault::LostEnrollment)
    }

    fn release_holds(
        &mut self,
        original: &Scope,
        current: &Scope,
        requested: &Plan,
        assets: &mut Option<Self::Assets>,
    ) -> bool {
        assert_eq!(*original, scope());
        assert_eq!(*requested, plan());
        if !self.anchor_scope(original, current) {
            return false;
        }
        assert!(
            assets
                .as_ref()
                .is_none_or(|assets| assets.0 == requested.attempt)
        );
        if self.fault(Fault::ReleaseBlocked) || self.fault(Fault::ObserverPending) {
            return false;
        }
        let anchor = self.kernel.borrow_mut().asset_anchor.take();
        assert!(anchor.is_none_or(|id| id == requested.attempt));
        *assets = None;
        if anchor.is_some() {
            self.audit(Effect::Release, None);
            !self.fault(Fault::ReleaseAckLost)
        } else {
            self.audit(Effect::VerifyReleased, None);
            true
        }
    }

    fn remove_if_same_empty(&mut self, scope: &Scope, name: &str, key: LeafKey) -> bool {
        assert_eq!(scope, &self.kernel.borrow().scope);
        assert_eq!(name, ID.leaf());
        assert!(self.kernel.borrow().asset_anchor.is_none());
        if self.fault(Fault::RemovalBlocked) {
            return false;
        }
        match self.kernel.borrow().leaf {
            Some(leaf) if leaf != key => return false,
            None => return true,
            Some(_) => {}
        }
        assert!(self.kernel.borrow().task.is_none());
        self.audit(Effect::Remove, Some(key.directory));
        self.kernel.borrow_mut().leaf = None;
        true
    }
}

impl Host {
    fn anchor_scope(&self, original: &Scope, current: &Scope) -> bool {
        let kernel = self.kernel.borrow();
        *original == scope()
            && *current == kernel.scope
            && original.host == current.host
            && (original == current || (original.boot != current.boot && kernel.task.is_none()))
    }
}

struct TestStorage(PathBuf);

impl JournalAuthority for TestStorage {
    type Permit<'a> = ();

    fn journal_permit(&self, directory: &Path) -> Result<(), Error> {
        if self.0 == directory {
            Ok(())
        } else {
            Err(Error::Storage)
        }
    }
}

struct Fixture {
    actor: Option<Supervisor<Host, TestStorage>>,
    observer: Option<Observer>,
    kernel: Rc<RefCell<Kernel>>,
    directory: TempDir,
    issuer: u64,
}

impl Fixture {
    fn new() -> Self {
        Self::with_capacity(1024)
    }

    fn with_capacity(capacity: u64) -> Self {
        let mut fixture = Self {
            actor: None,
            observer: None,
            kernel: Rc::new(RefCell::new(Kernel::new())),
            directory: private_temp(),
            issuer: 0,
        };
        fixture.open_with_capacity(capacity);
        fixture
    }

    fn open(&mut self) {
        self.open_with_capacity(1024);
    }

    fn open_with_capacity(&mut self, capacity: u64) {
        assert!(self.actor.is_none());
        self.issuer += 1;
        self.actor = Some(
            Supervisor::open(self.host(), self.storage(), self.directory.path(), capacity).unwrap(),
        );
    }

    fn host(&self) -> Host {
        Host {
            kernel: Rc::clone(&self.kernel),
            db: self.directory.path().join("attempts.sqlite3"),
            issuer: self.issuer,
            report: None,
            leaf_foreign: Cell::new(false),
            ambiguous_spawn: false,
            observer_pending: Cell::new(false),
            retired: Vec::new(),
        }
    }

    fn storage(&self) -> TestStorage {
        TestStorage(self.directory.path().to_path_buf())
    }

    fn actor(&mut self) -> &mut Supervisor<Host, TestStorage> {
        self.actor.as_mut().unwrap()
    }

    fn start(&mut self) {
        self.observer = Some(self.actor().start(plan(), Instant::now() + SETUP).unwrap());
    }

    fn restart(&mut self, reboot: bool) {
        self.actor = None;
        self.observer = None;
        if reboot {
            let mut kernel = self.kernel.borrow_mut();
            kernel.scope.boot = [21; 16];
            kernel.task = None;
            // The current boot can have a same-path lookalike.
            kernel.leaf = Some(LeafKey {
                directory: DirectoryKey {
                    inode: LEAF.directory.inode + 2,
                    ..LEAF.directory
                },
                ..LEAF
            });
        }
        self.open();
    }

    fn fault(&self, fault: Fault) {
        self.kernel.borrow_mut().faults.push(fault);
    }

    fn clear(&self, fault: Fault) {
        self.kernel
            .borrow_mut()
            .faults
            .retain(|item| *item != fault);
    }

    fn step(&mut self) -> Option<Receipt> {
        self.actor().step().unwrap()
    }

    fn record(&mut self) -> Record {
        self.actor()
            .journal
            .read_access(|journal| journal.get(ID))
            .unwrap()
            .unwrap()
    }

    fn to(&mut self, phase: Phase) {
        for _ in 0..64 {
            if self.record().phase == phase {
                return;
            }
            self.step();
        }
        panic!("did not reach {phase:?}");
    }

    fn finish(&mut self) -> Receipt {
        for _ in 0..64 {
            if let Some(receipt) = self.step() {
                assert_eq!(receipt.attempt(), ID);
                return receipt;
            }
        }
        panic!("attempt did not reach terminal");
    }

    fn charged(&self) -> bool {
        Connection::open_with_flags(&self.host().db, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap()
            .query_row("SELECT charged FROM attempt WHERE id = ?1", [ID.0], |row| {
                row.get(0)
            })
            .unwrap()
    }

    fn assert_no_release(&self) {
        assert!(self.charged());
        assert_eq!(self.kernel.borrow().effected(Effect::Release), 0);
        assert_eq!(self.kernel.borrow().effected(Effect::VerifyReleased), 0);
        assert_eq!(self.kernel.borrow().effected(Effect::Remove), 0);
    }

    fn assert_count(&self, effect: Effect, count: usize) {
        assert_eq!(self.kernel.borrow().effected(effect), count, "{effect:?}");
    }

    async fn report(&mut self, peer: Peer) {
        self.to(Phase::Observing);
        self.step();
        let deadline = self.actor().live.as_ref().unwrap().deadline;
        let cancel = Shutdown::default();
        let (worker, qemu) = duplex(4096);
        let (report, ()) = tokio::join!(
            observe_prelaunch(
                plan().binding(),
                worker,
                test_linux_distribution(),
                &cancel,
                deadline
            ),
            serve(qemu, peer),
        );
        self.actor().host.report = Some(report);
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let kernel = self.kernel.borrow();
        assert_eq!(kernel.sibling, SIBLING);
        for effect in &kernel.audit {
            assert!(effect.target.is_none_or(|target| target == LEAF.directory));
            if matches!(
                effect.effect,
                Effect::Release | Effect::VerifyReleased | Effect::Remove
            ) {
                let prior_boot_release = effect.verdict == 0
                    && matches!(effect.effect, Effect::Release | Effect::VerifyReleased)
                    && kernel.scope.boot != scope().boot;
                if !prior_boot_release {
                    assert_eq!(effect.phase, Phase::Terminal as i64);
                    assert!((1..=4).contains(&effect.verdict));
                }
                assert_eq!(effect.charged, prior_boot_release);
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Peer {
    Valid,
    Eof,
    Malformed,
    Silent,
    Tcg,
    WrongMicro(u8),
}

async fn serve(qemu: tokio::io::DuplexStream, peer: Peer) {
    let mut qemu = BufStream::new(qemu);
    match peer {
        Peer::Eof => return,
        Peer::Malformed => {
            qemu.write_all(b"not JSON\r\n").await.unwrap();
            qemu.flush().await.unwrap();
            return;
        }
        Peer::Silent => {
            let mut line = String::new();
            assert_eq!(qemu.read_line(&mut line).await.unwrap(), 0);
            return;
        }
        Peer::Valid | Peer::Tcg | Peer::WrongMicro(_) => {}
    }
    let micro = match peer {
        Peer::WrongMicro(micro) => micro,
        _ => 4,
    };
    let hello = serde_json::json!({"QMP":{
        "version":{"qemu":{"major":11,"minor":1,"micro":micro},"package":""},
        "capabilities":[]
    }});
    qemu.write_all(format!("{hello}\r\n").as_bytes())
        .await
        .unwrap();
    qemu.flush().await.unwrap();
    let mut line = String::new();
    while qemu.read_line(&mut line).await.unwrap() != 0 {
        let reply = match line.as_str() {
            "{\"execute\":\"qmp_capabilities\",\"id\":1}\r\n" => "{\"return\":{},\"id\":1}\r\n",
            "{\"execute\":\"query-accelerators\",\"id\":2}\r\n" if matches!(peer, Peer::Tcg) => {
                "{\"return\":{\"enabled\":\"tcg\",\"present\":[\"kvm\",\"tcg\"]},\"id\":2}\r\n"
            }
            "{\"execute\":\"query-accelerators\",\"id\":2}\r\n" => {
                "{\"return\":{\"enabled\":\"kvm\",\"present\":[\"kvm\",\"tcg\"]},\"id\":2}\r\n"
            }
            "{\"execute\":\"query-status\",\"id\":3}\r\n" => {
                "{\"return\":{\"running\":false,\"status\":\"prelaunch\"},\"id\":3}\r\n"
            }
            _ => panic!("unexpected qualifier QMP command"),
        };
        qemu.write_all(reply.as_bytes()).await.unwrap();
        qemu.flush().await.unwrap();
        line.clear();
    }
}

#[tokio::test(start_paused = true)]
async fn qualification_orders_kernel_evidence_and_durable_release() {
    use Effect::{Clone, Create, Empty, Go, Handoff, Kill, Release, Remove, Revoke, Wait};
    let mut fx = Fixture::new();
    fx.start();
    fx.report(Peer::Valid).await;
    let receipt = fx.finish();
    assert_eq!(receipt.disposition(), Disposition::Qualified);
    assert_eq!(fx.observer.take().unwrap().wait().await, Some(receipt));
    assert_eq!(fx.actor().receipt(ID).unwrap(), Some(receipt));
    assert!(!fx.charged());
    let audit = &fx.kernel.borrow().audit;
    let effects: Vec<_> = audit
        .iter()
        .map(|entry| (entry.effect, entry.phase))
        .collect();
    assert_eq!(
        effects,
        [
            (Create, Phase::Reserved as i64),
            (Clone, Phase::SpawnIntent as i64),
            (Go, Phase::GoIntent as i64),
            (Handoff, Phase::Observing as i64),
            (Revoke, Phase::Observing as i64),
            (Kill, Phase::Stopping as i64),
            (Wait, Phase::Stopping as i64),
            (Empty, Phase::Reaped as i64),
            // Phase::Empty samples held-leaf occupancy before staging Terminal,
            // and flush_pending re-samples immediately before committing Terminal.
            (Empty, Phase::Empty as i64),
            (Empty, Phase::Empty as i64),
            (Release, Phase::Terminal as i64),
            (Remove, Phase::Terminal as i64),
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn replacement_of_the_executable_before_or_after_qmp_cannot_qualify() {
    for after_qmp in [false, true] {
        let mut fx = Fixture::new();
        fx.start();
        if after_qmp {
            fx.report(Peer::Valid).await;
        } else {
            fx.to(Phase::GoIntent);
        }
        fx.fault(Fault::ReplacedImage);

        let receipt = fx.finish();
        assert_eq!(receipt.disposition(), Disposition::Failed);
        assert_eq!(receipt.cause(), Cause::ProcessIdentity);
        fx.assert_count(Effect::Handoff, usize::from(after_qmp));
        fx.assert_count(Effect::Wait, 1);
    }
}

#[test]
fn dead_worker_before_and_after_go_and_failed_gate_delivery() {
    for (phase, fault, disposition, cause, execs, sends) in [
        (
            Phase::ChildBound,
            Fault::WorkerDead,
            Disposition::Undispatched,
            Cause::WorkerLost,
            0,
            0,
        ),
        (
            Phase::GoIntent,
            Fault::WorkerDead,
            Disposition::Undispatched,
            Cause::WorkerLost,
            0,
            0,
        ),
        (
            Phase::Observing,
            Fault::WorkerDead,
            Disposition::Failed,
            Cause::WorkerLost,
            1,
            1,
        ),
        (
            Phase::GoIntent,
            Fault::GoNeverSent,
            Disposition::Undispatched,
            Cause::GoRejected,
            0,
            1,
        ),
        (
            Phase::GoIntent,
            Fault::GoUnknownDropped,
            Disposition::Failed,
            Cause::GoUnknown,
            0,
            1,
        ),
        (
            Phase::GoIntent,
            Fault::GoUnknownDelivered,
            Disposition::Failed,
            Cause::GoUnknown,
            1,
            1,
        ),
    ] {
        let mut fx = Fixture::new();
        fx.start();
        fx.to(phase);
        fx.fault(fault);
        let receipt = fx.finish();
        assert_eq!(
            (receipt.disposition(), receipt.cause()),
            (disposition, cause)
        );
        assert_eq!(fx.kernel.borrow().execs, execs);
        fx.assert_count(Effect::Clone, 1);
        fx.assert_count(Effect::Go, sends);
        fx.assert_count(Effect::Kill, 1);
        fx.assert_count(Effect::Wait, 1);
        fx.assert_count(Effect::Release, 1);
    }
}

#[tokio::test(start_paused = true)]
async fn qmp_eof_malformed_timeout_and_non_kvm_refuse() {
    for (peer, expected) in [
        (Peer::Eof, Cause::Peer(ChannelError::Eof)),
        (Peer::Malformed, Cause::Peer(ChannelError::Invalid)),
        (Peer::WrongMicro(3), Cause::Peer(ChannelError::Invalid)),
        (Peer::WrongMicro(5), Cause::Peer(ChannelError::Invalid)),
        (Peer::Tcg, Cause::Peer(ChannelError::Unexpected)),
        (Peer::Silent, Cause::Deadline),
    ] {
        let mut fx = Fixture::new();
        fx.start();
        fx.report(peer).await;
        let receipt = fx.finish();
        assert_eq!(
            (receipt.disposition(), receipt.cause()),
            (Disposition::Failed, expected)
        );
        assert!(fx.record().reap.is_some());
        fx.assert_count(Effect::Go, 1);
    }
}

#[tokio::test(start_paused = true)]
async fn unexpected_exit_or_seccomp_termination_cannot_qualify() {
    for fault in [Fault::Exited, Fault::Sigsys] {
        let mut fx = Fixture::new();
        fx.start();
        fx.report(Peer::Valid).await;
        fx.fault(fault);
        let receipt = fx.finish();
        assert_eq!(receipt.disposition(), Disposition::Failed);
        assert_eq!(receipt.cause(), Cause::UnexpectedTermination);
        fx.assert_count(Effect::Wait, 1);
    }
}

#[test]
fn invalid_ready_and_proven_no_clone_never_open_the_gate() {
    for (fault, cause, waits) in [
        (Fault::InvalidPolicy, Cause::Bootstrap, 1),
        (Fault::MissingPolicy, Cause::Bootstrap, 1),
        (Fault::NoKvm, Cause::Bootstrap, 1),
        (Fault::ForeignProcess, Cause::Bootstrap, 1),
        (Fault::ForeignBinding, Cause::Bootstrap, 1),
        (Fault::CloneNeverCreated, Cause::Spawn, 0),
    ] {
        let mut fx = Fixture::new();
        fx.start();
        fx.fault(fault);
        let receipt = fx.finish();
        assert_eq!(
            (receipt.disposition(), receipt.cause()),
            (Disposition::Undispatched, cause)
        );
        fx.assert_count(Effect::Go, 0);
        fx.assert_count(Effect::Wait, waits);
    }
}

#[test]
fn an_empty_leaf_with_a_zombie_cannot_release_before_parent_wait() {
    let mut fx = Fixture::new();
    fx.start();
    fx.to(Phase::Observing);
    fx.fault(Fault::WorkerDead);
    fx.fault(Fault::WaitBlocked);
    fx.to(Phase::Stopping);
    assert!(fx.step().is_none());
    assert!(fx.kernel.borrow().task.unwrap().zombie);
    assert!(fx.step().is_none());
    fx.assert_no_release();
    fx.assert_count(Effect::Empty, 0);
    fx.clear(Fault::WaitBlocked);
    fx.fault(Fault::EventsMalformed);
    fx.to(Phase::Reaped);
    assert!(fx.record().reap.is_some());
    assert!(fx.step().is_none());
    fx.assert_no_release();
    fx.clear(Fault::EventsMalformed);
    assert_eq!(fx.finish().disposition(), Disposition::Failed);
    fx.assert_count(Effect::Wait, 1);
}

#[tokio::test(start_paused = true)]
async fn write_faults_retain_custody_and_do_not_repeat_consumed_effects() {
    for (phase, fault) in [
        (Phase::GoIntent, CommitFault::Before),
        (Phase::Reaped, CommitFault::Before),
        (Phase::Terminal, CommitFault::Before),
        (Phase::Terminal, CommitFault::After),
        (Phase::Terminal, CommitFault::AfterUnreadable),
    ] {
        let mut fx = Fixture::new();
        fx.start();
        if phase != Phase::GoIntent {
            fx.report(Peer::Valid).await;
        }
        fx.actor().journal.fault(phase, fault);
        if fault != CommitFault::After {
            let failure = (0..64).find_map(|_| fx.actor().step().err());
            assert_eq!(failure, Some(Error::Storage));
            if fault == CommitFault::AfterUnreadable {
                assert!(!fx.charged());
                assert_eq!(fx.actor().receipt(ID), Err(Error::Storage));
                fx.assert_count(Effect::Release, 0);
                fx.assert_count(Effect::Remove, 0);
            } else {
                fx.assert_no_release();
            }
            if phase == Phase::GoIntent {
                fx.assert_count(Effect::Go, 0);
                fx.report(Peer::Valid).await;
            }
        }
        assert_eq!(fx.finish().disposition(), Disposition::Qualified);
        fx.assert_count(Effect::Clone, 1);
        fx.assert_count(Effect::Go, 1);
        fx.assert_count(Effect::Wait, 1);
        fx.assert_count(Effect::Release, 1);
    }
}

#[tokio::test(start_paused = true)]
async fn observer_drop_and_cutoff_are_independent_of_supervisor_custody() {
    for phase in [
        Phase::Reserved,
        Phase::LeafBound,
        Phase::SpawnIntent,
        Phase::ChildBound,
        Phase::Ready,
        Phase::GoIntent,
        Phase::Observing,
        Phase::Stopping,
        Phase::Reaped,
        Phase::Empty,
    ] {
        let mut fx = Fixture::new();
        fx.start();
        if phase.cleaning() {
            fx.report(Peer::Valid).await;
        }
        fx.to(phase);
        drop(fx.observer.take());
        let receipt = fx.finish();
        let expected = if phase.cleaning() || phase == Phase::Observing {
            Disposition::Failed
        } else {
            Disposition::Undispatched
        };
        assert_eq!(receipt.disposition(), expected, "drop at {phase:?}");
        assert_eq!(receipt.cause(), Cause::Cancelled);
        assert!(!fx.charged());
    }

    let mut fx = Fixture::new();
    fx.start();
    fx.report(Peer::Valid).await;
    fx.to(Phase::Empty);
    fx.step(); // Stage the success without committing it.
    tokio::time::advance(SETUP).await;
    let receipt = fx.finish();
    assert_eq!(
        (receipt.disposition(), receipt.cause()),
        (Disposition::Failed, Cause::Deadline)
    );
    assert_eq!(fx.observer.take().unwrap().wait().await, None);
}

#[tokio::test(start_paused = true)]
async fn restart_at_each_durable_phase_fences_issuer_and_never_sends_go_or_waits() {
    let phases = [
        Phase::Reserved,
        Phase::LeafBound,
        Phase::SpawnIntent,
        Phase::ChildBound,
        Phase::Ready,
        Phase::GoIntent,
        Phase::Observing,
        Phase::Stopping,
        Phase::Reaped,
        Phase::Empty,
    ];
    for phase in phases {
        for reboot in [false, true] {
            let mut fx = Fixture::new();
            fx.start();
            if phase.cleaning() {
                fx.report(Peer::Valid).await;
            }
            fx.to(phase);
            let original_waits = fx.kernel.borrow().effected(Effect::Wait);
            let original_go = fx.kernel.borrow().effected(Effect::Go);
            let original_kills = fx.kernel.borrow().effected(Effect::Kill);
            let original_events = fx.kernel.borrow().effected(Effect::Empty);
            fx.restart(reboot);
            assert_eq!(fx.actor().open_attempt().unwrap(), Some(ID));
            assert_eq!(
                fx.actor().start(plan(), Instant::now() + SETUP).err(),
                Some(Error::Busy)
            );
            let receipt = if let Some(receipt) = fx.actor().replay(ID).unwrap() {
                receipt
            } else {
                assert!(!reboot);
                assert!(fx.kernel.borrow().task.unwrap().zombie);
                assert!(fx.actor().replay(ID).unwrap().is_none());
                fx.assert_no_release();
                fx.kernel.borrow_mut().task = None; // External adopter consumes the wait.
                fx.actor().replay(ID).unwrap().unwrap()
            };
            let expected = if reboot {
                Disposition::RecoveredRelease
            } else {
                match phase {
                    Phase::Reserved | Phase::LeafBound | Phase::ChildBound | Phase::Ready => {
                        Disposition::Undispatched
                    }
                    // Post-reap leaf classification marks recovery_issuer so a
                    // same-boot takeover cannot clear the charge after a lost
                    // foreign-occupancy quarantine write; reboot still reconciles.
                    Phase::SpawnIntent | Phase::Reaped | Phase::Empty => Disposition::Quarantined,
                    _ => Disposition::RecoveredRelease,
                }
            };
            assert_eq!(
                receipt.disposition(),
                expected,
                "restart at {phase:?}, reboot = {reboot}"
            );
            assert_eq!(fx.actor().replay(ID).unwrap(), Some(receipt));
            fx.assert_count(Effect::Wait, original_waits);
            fx.assert_count(Effect::Go, original_go);
            if reboot {
                fx.assert_count(Effect::Kill, original_kills);
                fx.assert_count(Effect::Empty, original_events);
                fx.assert_count(Effect::Remove, 0);
                assert!(fx.kernel.borrow().leaf.is_some());
            }
            if expected == Disposition::Quarantined {
                fx.assert_no_release();
            } else {
                assert!(!fx.charged());
                fx.assert_count(Effect::Release, usize::from(phase != Phase::Reserved));
                fx.assert_count(
                    Effect::VerifyReleased,
                    usize::from(phase == Phase::Reserved),
                );
            }
        }
    }
}

#[test]
fn ambiguous_spawn_and_collisions_quarantine_without_adopting() {
    for fault in [
        Fault::SpawnUnknown,
        Fault::PidReused,
        Fault::UnitRebound,
        Fault::HiddenProcfs,
        Fault::LostEnrollment,
    ] {
        let mut fx = Fixture::new();
        fx.start();
        if fault == Fault::SpawnUnknown {
            fx.fault(fault);
            fx.to(Phase::SpawnIntent);
            fx.step(); // Clone might have left a zombie before terminal is persisted.
        } else {
            fx.to(Phase::Observing);
            fx.fault(fault);
        }
        fx.restart(false);
        let receipt = fx.actor().replay(ID).unwrap().unwrap();
        assert_eq!(receipt.disposition(), Disposition::Quarantined);
        fx.assert_no_release();
        fx.assert_count(Effect::Kill, 0);
        fx.assert_count(Effect::Wait, 0);
    }
    for phase in [Phase::Reserved, Phase::LeafBound, Phase::Observing] {
        let mut fx = Fixture::new();
        fx.start();
        fx.to(phase);
        fx.kernel.borrow_mut().leaf = Some(LeafKey {
            directory: DirectoryKey {
                inode: LEAF.directory.inode + 2,
                ..LEAF.directory
            },
            ..LEAF
        });
        fx.restart(false);
        assert_eq!(
            fx.actor().replay(ID).unwrap().unwrap().disposition(),
            Disposition::Quarantined
        );
        fx.assert_no_release();
        fx.assert_count(Effect::Kill, 0);
    }
}

#[test]
fn exclusive_issuer_and_spent_attempt_survive_terminal_and_cleanup_retry() {
    let mut fx = Fixture::new();
    assert!(matches!(
        Supervisor::open(fx.host(), fx.storage(), fx.directory.path(), 1024),
        Err(Error::Busy)
    ));
    fx.start();
    fx.to(Phase::Observing);
    fx.fault(Fault::WorkerDead);
    fx.fault(Fault::RemovalBlocked);
    let prior = fx.finish();
    assert_eq!(prior.disposition(), Disposition::Failed);
    assert_eq!(fx.actor().next_housekeeping(None).unwrap(), Some(ID));
    assert!(!fx.charged());
    fx.assert_count(Effect::Release, 1);
    fx.assert_count(Effect::Remove, 0);
    fx.restart(false);
    fx.clear(Fault::RemovalBlocked);
    assert_eq!(fx.actor().replay(ID).unwrap(), Some(prior));
    assert_eq!(fx.actor().receipt(ID).unwrap(), Some(prior));
    assert_eq!(fx.actor().next_housekeeping(None).unwrap(), None);
    assert_eq!(
        fx.actor().start(plan(), Instant::now() + SETUP).err(),
        Some(Error::Conflict)
    );
    fx.assert_count(Effect::Release, 1);
    fx.assert_count(Effect::Kill, 1);
    fx.assert_count(Effect::Wait, 1);
    fx.assert_count(Effect::Remove, 1);
}

#[test]
fn quarantine_retains_charge_across_restart_and_fences_capacity() {
    let mut fx = Fixture::new();
    fx.start();
    fx.to(Phase::SpawnIntent);
    fx.restart(false);
    let receipt = fx.actor().replay(ID).unwrap().unwrap();
    assert_eq!(receipt.disposition(), Disposition::Quarantined);
    let mut candidate = plan();
    candidate.attempt = AttemptId([2; 16]);
    candidate.claim = [20; 16];
    assert_eq!(
        fx.actor().start(candidate, Instant::now() + SETUP).err(),
        Some(Error::Capacity)
    );
    fx.assert_no_release();
}

/// ADR 0100 X06 contract 4: the P3 settlement reads the journal identity only of a terminal
/// record. An open record and an unknown attempt answer `None`; a terminal quarantine answers
/// its scope and plan.
#[test]
fn terminal_binding_answers_only_for_a_terminal_record() {
    let mut fx = Fixture::new();
    assert_eq!(fx.actor().terminal_binding(ID).unwrap(), None, "no record");
    fx.start();
    fx.to(Phase::SpawnIntent);
    assert_eq!(
        fx.actor().terminal_binding(ID).unwrap(),
        None,
        "open record"
    );
    fx.restart(false);
    let receipt = fx.actor().replay(ID).unwrap().unwrap();
    assert_eq!(receipt.disposition(), Disposition::Quarantined);
    assert_eq!(
        fx.actor().terminal_binding(ID).unwrap(),
        Some((scope(), plan()))
    );
    assert_eq!(
        fx.actor().terminal_binding(AttemptId([2; 16])).unwrap(),
        None
    );
}

#[test]
fn lost_terminal_acknowledgement_requires_hold_release_on_restart() {
    let mut fx = Fixture::new();
    fx.start();
    fx.to(Phase::Observing);
    fx.fault(Fault::WorkerDead);
    fx.to(Phase::Empty);
    fx.step();
    fx.actor()
        .journal
        .fault(Phase::Terminal, CommitFault::AfterUnreadable);
    assert_eq!(fx.actor().step(), Err(Error::Storage));
    assert_eq!(fx.kernel.borrow().asset_anchor, Some(ID));
    fx.assert_count(Effect::Release, 0);
    fx.assert_count(Effect::Remove, 0);
    fx.restart(false);
    fx.fault(Fault::ReleaseBlocked);
    let receipt = fx.actor().replay(ID).unwrap().unwrap();
    assert_eq!(receipt.disposition(), Disposition::Failed);
    assert!(!fx.charged());
    assert_eq!(fx.actor().next_housekeeping(None).unwrap(), Some(ID));
    assert_eq!(fx.kernel.borrow().asset_anchor, Some(ID));
    fx.assert_count(Effect::Release, 0);
    fx.assert_count(Effect::Remove, 0);

    fx.clear(Fault::ReleaseBlocked);
    assert_eq!(fx.actor().replay(ID).unwrap(), Some(receipt));
    assert_eq!(fx.actor().replay(ID).unwrap(), Some(receipt));
    assert_eq!(fx.actor().next_housekeeping(None).unwrap(), None);
    fx.assert_count(Effect::Wait, 1);
    fx.assert_count(Effect::Kill, 1);
    fx.assert_count(Effect::Release, 1);
    fx.assert_count(Effect::Remove, 1);
    let trace = &fx.kernel.borrow().audit;
    let last: Vec<_> = trace
        .iter()
        .rev()
        .take(2)
        .map(|entry| entry.effect)
        .collect();
    assert_eq!(last, [Effect::Remove, Effect::Release]);
}

#[test]
fn restart_after_hold_release_effect_verifies_absence_before_removal() {
    let mut fx = Fixture::new();
    fx.start();
    fx.to(Phase::Observing);
    fx.fault(Fault::WorkerDead);
    fx.to(Phase::Empty);
    fx.step();
    fx.fault(Fault::ReleaseAckLost);
    assert!(fx.step().is_none());
    assert!(!fx.charged());
    assert_eq!(fx.kernel.borrow().asset_anchor, None);
    assert_eq!(fx.actor().next_housekeeping(None).unwrap(), Some(ID));
    let receipt = fx.actor().receipt(ID).unwrap().unwrap();
    fx.assert_count(Effect::Release, 1);
    fx.assert_count(Effect::Remove, 0);

    fx.restart(false);
    assert_eq!(fx.actor().replay(ID).unwrap(), Some(receipt));
    assert_eq!(fx.actor().replay(ID).unwrap(), Some(receipt));
    assert_eq!(fx.actor().next_housekeeping(None).unwrap(), None);
    fx.assert_count(Effect::Release, 1);
    fx.assert_count(Effect::VerifyReleased, 1);
    fx.assert_count(Effect::Remove, 1);
    fx.assert_count(Effect::Wait, 1);
    let trace = &fx.kernel.borrow().audit;
    let last: Vec<_> = trace
        .iter()
        .rev()
        .take(3)
        .map(|entry| entry.effect)
        .collect();
    assert_eq!(
        last,
        [Effect::Remove, Effect::VerifyReleased, Effect::Release]
    );
}

#[test]
fn terminal_without_a_leaf_still_reconciles_persistent_holds() {
    let mut fx = Fixture::new();
    fx.fault(Fault::LeafNeverCreated);
    fx.fault(Fault::ReleaseBlocked);
    fx.start();
    fx.to(Phase::Empty);
    fx.step();
    assert!(fx.step().is_none());
    assert!(fx.kernel.borrow().leaf.is_none());
    assert_eq!(fx.kernel.borrow().asset_anchor, Some(ID));
    assert_eq!(fx.actor().next_housekeeping(None).unwrap(), Some(ID));

    fx.restart(false);
    fx.clear(Fault::ReleaseBlocked);
    let receipt = fx.actor().replay(ID).unwrap().unwrap();
    assert_eq!(receipt.disposition(), Disposition::Undispatched);
    assert_eq!(fx.actor().next_housekeeping(None).unwrap(), None);
    fx.assert_count(Effect::Release, 1);
    fx.assert_count(Effect::Remove, 0);
}

#[test]
fn worker_loss_during_pending_ready_revokes_the_gate() {
    let mut fx = Fixture::new();
    fx.start();
    fx.to(Phase::ChildBound);
    fx.fault(Fault::ReadyPending);
    assert!(fx.step().is_none());
    assert_eq!(fx.record().phase, Phase::ChildBound);
    fx.fault(Fault::WorkerDead);
    let receipt = fx.finish();
    assert_eq!(receipt.disposition(), Disposition::Undispatched);
    fx.assert_count(Effect::Go, 0);
    fx.assert_count(Effect::Revoke, 1);
    fx.assert_count(Effect::Wait, 1);
}

#[tokio::test(start_paused = true)]
async fn failed_sent_gate_write_does_not_send_a_second_token() {
    let mut fx = Fixture::new();
    fx.start();
    fx.to(Phase::GoIntent);
    fx.step();
    fx.assert_count(Effect::Go, 1);
    fx.actor()
        .journal
        .fault(Phase::GoIntent, CommitFault::Before);
    assert_eq!(fx.actor().step(), Err(Error::Storage));
    fx.assert_no_release();
    fx.report(Peer::Valid).await;
    assert_eq!(fx.finish().disposition(), Disposition::Qualified);
    fx.assert_count(Effect::Go, 1);
}

#[tokio::test(start_paused = true)]
async fn failed_kill_write_remains_pending_and_a_retry_cannot_qualify() {
    let mut fx = Fixture::new();
    fx.start();
    fx.report(Peer::Valid).await;
    fx.to(Phase::Stopping);
    fx.fault(Fault::KillUnknown);
    assert!(fx.step().is_none());
    assert!(fx.kernel.borrow().task.is_some_and(|task| !task.zombie));
    fx.assert_no_release();
    fx.assert_count(Effect::Wait, 0);
    fx.clear(Fault::KillUnknown);
    let receipt = fx.finish();
    assert_eq!(receipt.disposition(), Disposition::Failed);
    assert_eq!(receipt.cause(), Cause::UnexpectedTermination);
    fx.assert_count(Effect::Kill, 1);
    fx.assert_count(Effect::Wait, 1);
}

#[test]
fn corrupted_revision_blocks_effects_and_admission() {
    let mut fx = Fixture::new();
    fx.start();
    fx.step(); // Create the leaf and stage its identity write.
    let db = Connection::open(fx.host().db).unwrap();
    db.execute("UPDATE attempt SET revision = revision + 10", [])
        .unwrap();
    drop(db);
    assert_eq!(fx.actor().step(), Err(Error::Storage));
    fx.assert_no_release();
    fx.assert_count(Effect::Clone, 0);
    fx.restart(false);
    assert_eq!(fx.actor().replay(ID), Err(Error::Storage));
    assert_eq!(
        fx.actor().start(plan(), Instant::now() + SETUP).err(),
        Some(Error::Busy)
    );
}

#[test]
fn positive_no_spawn_proof_releases_the_intent_gap() {
    let mut fx = Fixture::new();
    fx.start();
    fx.to(Phase::SpawnIntent);
    fx.fault(Fault::CloneNeverCreated);
    fx.step();
    fx.restart(false);
    assert_eq!(
        fx.actor().replay(ID).unwrap().unwrap().disposition(),
        Disposition::Undispatched,
    );
    fx.assert_count(Effect::Wait, 0);
    fx.assert_count(Effect::Kill, 0);
    fx.assert_count(Effect::Go, 0);
    assert!(!fx.charged());
}

#[tokio::test(start_paused = true)]
async fn cleanup_timeout_returns_unconfirmed_and_leaves_parent_custody_running() {
    let mut fx = Fixture::new();
    fx.start();
    fx.to(Phase::Observing);
    fx.fault(Fault::WorkerDead);
    fx.fault(Fault::WaitBlocked);
    fx.to(Phase::Stopping);
    fx.step();
    tokio::time::advance(CLEANUP).await;
    assert!(fx.step().is_none());
    assert_eq!(fx.observer.take().unwrap().wait().await, None);
    fx.assert_no_release();
    fx.clear(Fault::WaitBlocked);
    assert_eq!(fx.finish().disposition(), Disposition::Failed);
    fx.assert_count(Effect::Release, 1);
    fx.assert_count(Effect::Remove, 1);
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[tokio::test(start_paused = true)]
async fn both_pinned_bios_observations_and_kvm_prelaunch_are_required() {
    use std::{
        fs::{self, File},
        io::{Seek, SeekFrom},
        os::unix::fs::symlink,
    };
    for (cut, peer) in [
        ("valid", Peer::Valid),
        ("before", Peer::Valid),
        ("after", Peer::Valid),
        ("qmp", Peer::Malformed),
        ("tcg", Peer::Tcg),
    ] {
        let mut fx = Fixture::new();
        let root = private_temp();
        fs::create_dir(root.path().join("fd")).unwrap();
        let bios = root.path().join("bios");
        let wrong = root.path().join("replacement");
        let link = root.path().join("fd/3");
        fs::write(&bios, b"firmware").unwrap();
        fs::write(&wrong, b"firmware").unwrap();
        fs::write(root.path().join("cmdline"), b"qemu-system-x86_64\0").unwrap();
        symlink(if cut == "before" { &wrong } else { &bios }, &link).unwrap();
        let mut pin = File::open(&bios).unwrap();
        pin.seek(SeekFrom::Start(1)).unwrap();
        fx.kernel.borrow_mut().bios = Some((File::open(root.path()).unwrap(), pin));
        fx.start();
        if cut != "before" {
            fx.report(peer).await;
            if cut == "after" {
                fs::remove_file(&link).unwrap();
                symlink(&wrong, &link).unwrap();
            }
        }
        let receipt = fx.finish();
        assert_eq!(
            receipt.disposition() == Disposition::Qualified,
            cut == "valid",
            "{cut}"
        );
        if matches!(cut, "before" | "after") {
            assert_eq!(receipt.cause(), Cause::ProcessIdentity);
        }
        fx.assert_count(Effect::Handoff, usize::from(cut != "before"));
        assert_eq!(
            fx.kernel
                .borrow_mut()
                .bios
                .as_mut()
                .unwrap()
                .1
                .stream_position()
                .unwrap(),
            1
        );
    }
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(in crate::vm) async fn observer_peer(stream: tokio::io::DuplexStream) {
    serve(stream, Peer::Valid).await;
}

#[tokio::test(start_paused = true)]
async fn unfinished_observer_blocks_empty_and_release_across_cleanup_timeout() {
    let mut fx = Fixture::new();
    fx.start();
    fx.to(Phase::Observing);
    fx.fault(Fault::WorkerDead);
    fx.fault(Fault::ObserverPending);
    fx.to(Phase::Reaped);
    tokio::time::advance(CLEANUP).await;
    assert!(fx.step().is_none());
    assert_eq!(fx.observer.take().unwrap().wait().await, None);
    assert_eq!(fx.record().phase, Phase::Reaped);
    fx.assert_no_release();
    fx.clear(Fault::ObserverPending);
    assert_eq!(fx.finish().disposition(), Disposition::Failed);
    assert!(!fx.charged());
    fx.assert_count(Effect::Release, 1);
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[tokio::test]
async fn late_qualified_receipt_cannot_authorize_a_live_success_or_reverse_commit() {
    let mut fx = Fixture::new();
    fx.start();
    fx.report(Peer::Valid).await;
    let receipt = fx.finish();
    assert_eq!(receipt.disposition(), Disposition::Qualified);
    crate::vm::linux_installed::late_terminal(receipt);
    assert_eq!(fx.actor().receipt(ID).unwrap(), Some(receipt));
    assert!(!fx.charged());
}
