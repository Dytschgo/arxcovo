#![forbid(unsafe_code)]

pub(super) mod delegated;

use super::*;
use crate::vm::{
    linux_cgroup_spawn::native::spawn_pidfd_only,
    linux_test_admission::{Refusal, Result as AdmissionResult},
};
use rustix::process::{PidfdFlags, WaitId, WaitIdOptions, getpid, pidfd_open, waitid};
use std::{fs::OpenOptions, path::Path, sync::atomic::Ordering, thread};

pub(super) struct AbsentProvider;

impl ControlFence for AbsentProvider {
    type Permit<'a> = ();
    fn permit(&self) -> AdmissionResult<()> {
        Err(Refusal::Binding)
    }
}

impl InstalledQualifier for AbsentProvider {
    fn owner_scope(&self) -> Result<InstalledOwnerScope, Error> {
        Err(Error::Stale)
    }
    fn journal_scope(&self) -> Result<Scope, Error> {
        Err(Error::Invalid)
    }
    fn resources(&self, _: &str, _: &Hierarchy, _: Option<&Birth>) -> Result<Resources, Error> {
        Err(Error::Invalid)
    }
    fn assets(&self, _: &Plan) -> Result<AssetEnrollment, Error> {
        Err(Error::Invalid)
    }
    fn stage_bootstrap(&self, _: Enrollment) -> Result<(), Error> {
        Err(Error::Invalid)
    }
    fn arm_watchdog(
        &self,
        _: WorkerBinding,
        _: &File,
        _: Arc<WatchSlot>,
        _: Instant,
    ) -> Result<(), Error> {
        Err(Error::Invalid)
    }
    fn observe_workload(&self, _: &Birth) -> Result<Option<WorkloadSample>, Error> {
        Err(Error::Invalid)
    }
    fn termination_isolated(&self, _: &Birth) -> bool {
        false
    }
    fn reconcile_anchors(&self, _: &Scope, _: &Scope, _: &Plan, _: bool) -> Result<(), Error> {
        Err(Error::Invalid)
    }
    fn release_anchors(&self, _: &Scope, _: &Scope, _: &Plan, _: bool) -> Result<(), Error> {
        Err(Error::Invalid)
    }
}

fn host(runtime: &Handle, root: &Path) -> NativeQualifierHost<AbsentProvider> {
    NativeQualifierHost::new(
        AbsentProvider,
        File::open(root).unwrap(),
        File::open("/proc").unwrap(),
        OpenOptions::new().write(true).open("/dev/null").unwrap(),
        runtime.clone(),
    )
    .unwrap()
}

#[tokio::test]
async fn absent_installed_enrollment_refuses_scope_and_unknown_custody_keeps_pidfd() {
    let directory = tempfile::tempdir().unwrap();
    let mut host = host(&Handle::current(), directory.path());
    assert_eq!(host.attest_scope(), Err(Error::Stale));
    let attempt = AttemptId([4; 16]);
    let unknown = UncertainSpawn {
        attempt: attempt.0,
        reported_pid: 0,
        pidfd: Some(pidfd_open(getpid(), PidfdFlags::empty()).unwrap()),
        error: io::Error::other("uncertain spawn fixture"),
    };
    assert!(host.ready_for_start());
    assert!(matches!(
        host.record_spawn(
            SpawnOutcome::Unknown(unknown),
            attempt,
            |_, _| unreachable!()
        ),
        Spawn::Unknown
    ));
    assert!(!host.ready_for_start());
    host.close_channels(
        WorkerBinding {
            attempt,
            generation: 1,
            challenge: [1; 16],
        },
        None,
    );
    let Process::Unknown(unknown) = &host.process else {
        panic!("uncertainty lost");
    };
    assert_eq!(unknown.attempt, attempt.0);
    assert!(rustix::io::fcntl_getfd(unknown.pidfd.as_ref().unwrap()).is_ok());
    assert!(matches!(host.try_reap(&attempt), Wait::LostCustody));
    assert!(!host.prove_no_spawn(attempt));
}

fn terminating_child(attempt: AttemptId) -> Option<Child> {
    let image = File::open("/bin/true").unwrap();
    let input = File::open("/dev/null").unwrap();
    let output = OpenOptions::new().write(true).open("/dev/null").unwrap();
    let remap = RemapPlan::new(&[
        RemapEntry {
            destination: 0,
            access: Access::Read,
        },
        RemapEntry {
            destination: 1,
            access: Access::Write,
        },
        RemapEntry {
            destination: 2,
            access: Access::Write,
        },
    ])
    .unwrap();
    let exec = PreparedExec::new(
        image.as_fd(),
        vec![c"true".to_owned()],
        Vec::new(),
        &remap,
        &[input.as_fd(), output.as_fd(), output.as_fd()],
    )
    .unwrap();
    match spawn_pidfd_only(&exec, attempt.0) {
        SpawnOutcome::Created(child) => Some(child),
        SpawnOutcome::NeverCreated {
            error,
            mask_restore_error: None,
        } if matches!(error.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) => {
            eprintln!("clone3 hosting unavailable for qualifier wait fixture");
            None
        }
        other => panic!("qualifier test spawn failed: {other:?}"),
    }
}

fn test_key(child: &Child) -> ProcessKey {
    ProcessKey {
        attempt: AttemptId(child.attempt()),
        boot: [1; 16],
        pid_namespace: 1,
        pid: pid_u32(child.pid()).unwrap(),
        start_ticks: 1,
        leaf: crate::vm::linux_kvm_worker::DirectoryKey {
            mount: 1,
            device: 1,
            inode: 2,
        },
    }
}

#[test]
fn consuming_wait_is_cached_and_unreceipted_echild_stays_unavailable() {
    let Some(mut child) = terminating_child(AttemptId([2; 16])) else {
        return;
    };
    let key = test_key(&child);
    let mut cached = None;
    let mut wait_done = false;
    let until = HostInstant::now() + Duration::from_secs(3);
    loop {
        match reap_child(&mut child, key, &mut cached, &mut wait_done) {
            Wait::Consumed(reap) => {
                assert!(wait_done);
                assert_eq!(reap.status, 0);
                assert_eq!(reap.process, key);
                break;
            }
            Wait::Pending if HostInstant::now() < until => thread::yield_now(),
            _ => panic!("no wait receipt for original pidfd"),
        }
    }
    assert_eq!(
        waitid(
            WaitId::PidFd(child.pidfd()),
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG
        )
        .unwrap_err(),
        Errno::CHILD
    );
    assert!(
        matches!(reap_child(&mut child, key, &mut cached, &mut wait_done), Wait::Consumed(reap) if Some(reap) == cached)
    );

    let mut child = terminating_child(AttemptId([3; 16])).unwrap();
    let key = test_key(&child);
    let until = HostInstant::now() + Duration::from_secs(3);
    while waitid(
        WaitId::PidFd(child.pidfd()),
        WaitIdOptions::EXITED | WaitIdOptions::NOHANG,
    )
    .unwrap()
    .is_none()
    {
        assert!(HostInstant::now() < until);
        thread::yield_now();
    }
    let mut missing = None;
    let mut lost_done = false;
    assert!(matches!(
        reap_child(&mut child, key, &mut missing, &mut lost_done),
        Wait::LostCustody
    ));
    assert!(lost_done);
    assert!(matches!(
        reap_child(&mut child, key, &mut missing, &mut lost_done),
        Wait::LostCustody
    ));
    assert!(missing.is_none());
}
#[test]
fn qmp_handoff_moves_the_only_actor_endpoint() {
    use std::io::{Read, Write};

    let (actor, mut child) = UnixStream::pair().unwrap();
    let child_id = object_id(child.as_fd()).unwrap();
    let (stderr, _writer) = io::pipe().unwrap();
    let mut stdio = Stdio {
        qmp_peer: Some(actor),
        qmp: child_id,
        bios: child_id,
        _stderr: stderr.into(),
    };
    let mut observer = stdio.take_qmp().unwrap();
    assert!(matches!(stdio.take_qmp(), Err(Error::Stale)));
    observer.write_all(b"qmp").unwrap();
    let mut message = [0; 3];
    child.read_exact(&mut message).unwrap();
    assert_eq!(&message, b"qmp");
    assert_eq!(stdio.qmp, child_id);
    drop(observer);
    assert_eq!(child.read(&mut message).unwrap(), 0);
}

#[tokio::test]
async fn foreign_leaf_cache_is_attempt_scoped_and_retires_clean_and_quarantined_entries() {
    let directory = tempfile::tempdir().unwrap();
    let mut host = host(&Handle::current(), directory.path());
    let shared_dir = DirectoryKey {
        mount: 10,
        device: 20,
        inode: 30,
    };
    let attempt_a = AttemptId([0xa1; 16]);
    let attempt_b = AttemptId([0xb2; 16]);

    let flag_a = foreign_flag(&mut host.foreign_leaves, &attempt_a.leaf(), shared_dir);
    flag_a.store(true, Ordering::Release);
    // A future attempt reusing the exact same (mount, device, inode) tuple must
    // not inherit attempt A's positive foreign flag.
    let flag_b = foreign_flag(&mut host.foreign_leaves, &attempt_b.leaf(), shared_dir);
    assert!(!flag_b.load(Ordering::Acquire));

    // Confirmed absence (initial unlink or retry NOENT) erases attempt B's entry.
    clear_foreign_flag(&mut host.foreign_leaves, &attempt_b.leaf(), shared_dir);
    assert_eq!(host.foreign_leaves.len(), 1);

    // Retiring quarantined attempt A once durable removes its flagged entry too.
    host.retire_quarantined(attempt_a);
    assert!(host.foreign_leaves.is_empty());
}

fn fixture_scope(parent: DirectoryKey, unit: &str, delegation: &str) -> Scope {
    Scope {
        host: [1; 16],
        boot: [2; 16],
        policy_generation: 1,
        unit: unit.into(),
        invocation: [3; 16],
        delegation: delegation.into(),
        parent,
        cgroup_namespace: 40,
        pid_namespace: 50,
        owner: crate::vm::linux_kvm_worker::Owner {
            uid: 1000,
            gid: 1000,
        },
        owner_provenance: Some([4; 32]),
    }
}

fn fixture_owner_scope(scope: &Scope) -> InstalledOwnerScope {
    use crate::vm::{
        linux_test_admission::{
            Owner as InstallingOwner,
            owner_custody::{Invocation, fixtures::attest_scope},
        },
        paths::FileIdentity,
    };

    let image = FileIdentity {
        volume: 1,
        file: 2_u128.to_le_bytes(),
    };
    let identity = ScopeIdentity {
        enrollment: [4; 16],
        issuer_epoch: [5; 16],
        service: Invocation {
            id: scope.invocation,
            process: [6; 16],
            image,
        },
        actor: Invocation {
            id: [7; 16],
            process: [8; 16],
            image,
        },
        boot: scope.boot,
        pid_namespace: u128::from(scope.pid_namespace).to_le_bytes(),
        user_namespace: 9_u128.to_le_bytes(),
        cgroup_namespace: u128::from(scope.cgroup_namespace).to_le_bytes(),
        mount_namespace: 10_u128.to_le_bytes(),
        policy_generation: scope.policy_generation,
        workload_policy: [11; 32],
        writer_epoch: [12; 16],
        owner: InstallingOwner {
            uid: scope.owner.uid,
            primary_gid: scope.owner.gid,
            peer: [13; 16],
            session: [14; 16],
        },
    };
    attest_scope(&identity, &identity).unwrap()
}

fn fixture_plan(attempt: AttemptId) -> Plan {
    let qemu = Asset {
        file: crate::vm::linux_kvm_worker::FileKey {
            device: 1,
            inode: 2,
        },
        size: 1024,
        sha256: [3; 32],
        verity_sha256: [4; 32],
    };
    let bios = Asset {
        file: crate::vm::linux_kvm_worker::FileKey {
            device: 1,
            inode: 3,
        },
        sha256: [5; 32],
        verity_sha256: [6; 32],
        ..qemu
    };
    Plan {
        attempt,
        claim: [7; 16],
        charge: 1024,
        limits: Limits {
            pids: 50,
            memory: 1024,
            swap: 0,
        },
        qemu,
        bios,
        runtime_generation: 1,
        firmware_generation: 2,
        policy_sha256: QUALIFIER_POLICY_SHA256,
        worker_generation: 3,
        challenge: [8; 16],
    }
}

fn fixture_leaf(
    host: &mut NativeQualifierHost<AbsentProvider>,
    dir: &Path,
    attempt: AttemptId,
    foreign: bool,
) -> Leaf {
    let fd = File::open(dir).unwrap();
    let dir_key = leaf::key(&fd).unwrap();
    let scope = fixture_scope(
        DirectoryKey {
            inode: dir_key.inode.saturating_sub(1).max(1),
            ..dir_key
        },
        "arxcovo.service",
        "system.slice/arxcovo.service",
    );
    let key = LeafKey {
        kind: crate::vm::linux_kvm_worker::LeafKind::Cgroup2Domain,
        directory: dir_key,
        limits: Limits {
            pids: 50,
            memory: 1024,
            swap: 0,
        },
        ancestor_pids_reserve: 50,
        ancestor_memory_reserve: 4096,
        cpu_policy: Some([9; 32]),
    };
    let reservation = ReservationScope {
        owner: fixture_owner_scope(&scope),
        journal: scope,
    };
    let flag = foreign_flag(&mut host.foreign_leaves, &attempt.leaf(), dir_key);
    flag.store(foreign, Ordering::Release);
    Leaf::with_foreign(&attempt.leaf(), fd, key, reservation, flag)
}

fn fixture_assets(plan: Plan) -> Assets {
    let image = File::open("/dev/null").unwrap();
    let firmware = File::open("/dev/null").unwrap();
    let bootstrap = File::open("/dev/null").unwrap();
    Assets {
        pinned: PinnedAssets {
            image,
            firmware,
            image_identity: crate::vm::paths::FileIdentity {
                volume: 1,
                file: 2_u128.to_le_bytes(),
            },
        },
        bootstrap,
        bootstrap_closure: [1; 32],
        qemu_closure: [2; 32],
        distribution: crate::vm::qemu_distribution::test_linux_distribution(),
        plan,
        copy: Arc::new(()),
    }
}

#[tokio::test]
async fn pre_clone_foreign_leaf_refuses_as_never_created_without_ambiguous_process() {
    let directory = tempfile::tempdir().unwrap();
    let mut host = host(&Handle::current(), directory.path());
    let attempt = AttemptId([0xc1; 16]);
    let plan = fixture_plan(attempt);
    let leaf = fixture_leaf(&mut host, directory.path(), attempt, true);
    let assets = fixture_assets(plan.clone());

    let outcome = host.clone_gated(
        &leaf,
        &assets,
        plan.binding(),
        Instant::now() + Duration::from_secs(5),
    );
    assert!(matches!(outcome, Spawn::NeverCreated));
    assert!(host.foreign_membership(&leaf));
    assert!(host.ready_for_start());
    assert!(matches!(host.process, Process::Empty));
    assert!(!host.prove_no_spawn(attempt));
}

fn observed_actor_scope(
    procfs: &File,
    parent: DirectoryKey,
    unit: &str,
    delegation: &str,
) -> (Scope, Scope, InstalledOwnerScope) {
    use crate::vm::{
        linux_kvm_worker::Owner,
        linux_test_admission::{
            Owner as InstallingOwner,
            owner_custody::{Invocation, fixtures::attest_scope},
        },
        paths::FileIdentity,
    };

    let pid = rustix::process::getpid();
    let process = pid_directory(procfs, pid).unwrap();
    let start = read_stat(&process).unwrap().start;
    let image = object_id(
        process::held(&process, "exe", OFlags::PATH)
            .unwrap()
            .as_fd(),
    )
    .unwrap();
    let namespace = |name| process::namespace(&process, name).unwrap();
    let boot = process::boot_id(procfs).unwrap();
    let actor_image = FileIdentity {
        volume: image.device,
        file: u128::from(image.inode).to_le_bytes(),
    };
    let owner = Owner {
        uid: rustix::process::getuid().as_raw(),
        gid: rustix::process::getgid().as_raw(),
    };
    let service = Invocation {
        id: [1; 16],
        process: [2; 16],
        image: actor_image,
    };
    let scope = Scope {
        host: [3; 16],
        boot,
        policy_generation: 1,
        unit: unit.into(),
        invocation: service.id,
        delegation: delegation.into(),
        parent,
        cgroup_namespace: namespace("ns/cgroup"),
        pid_namespace: namespace("ns/pid"),
        owner,
        owner_provenance: None,
    };
    let identity = ScopeIdentity {
        enrollment: [4; 16],
        issuer_epoch: [5; 16],
        service,
        actor: Invocation {
            id: [6; 16],
            process: birth_id(pid_u32(pid).unwrap(), start),
            image: actor_image,
        },
        boot,
        pid_namespace: u128::from(scope.pid_namespace).to_le_bytes(),
        user_namespace: u128::from(namespace("ns/user")).to_le_bytes(),
        cgroup_namespace: u128::from(scope.cgroup_namespace).to_le_bytes(),
        mount_namespace: u128::from(namespace("ns/mnt")).to_le_bytes(),
        policy_generation: 1,
        workload_policy: [7; 32],
        writer_epoch: [8; 16],
        owner: InstallingOwner {
            uid: owner.uid,
            primary_gid: owner.gid,
            peer: [9; 16],
            session: [10; 16],
        },
    };
    let mut attested_scope = scope.clone();
    attested_scope.owner_provenance = Some(scope_digest(&identity));
    (
        scope,
        attested_scope,
        attest_scope(&identity, &identity).unwrap(),
    )
}

struct PermittedProvider {
    permits: std::sync::atomic::AtomicUsize,
    release: Option<ReleaseFixture>,
    scope: Scope,
    owner: InstalledOwnerScope,
}

impl ControlFence for PermittedProvider {
    type Permit<'a> = ();

    fn permit(&self) -> AdmissionResult<()> {
        self.permits.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

impl InstalledQualifier for PermittedProvider {
    fn owner_scope(&self) -> Result<InstalledOwnerScope, Error> {
        Ok(self.owner)
    }
    fn journal_scope(&self) -> Result<Scope, Error> {
        Ok(self.scope.clone())
    }
    fn resources(&self, _: &str, _: &Hierarchy, _: Option<&Birth>) -> Result<Resources, Error> {
        Err(Error::Invalid)
    }
    fn assets(&self, _: &Plan) -> Result<AssetEnrollment, Error> {
        Err(Error::Invalid)
    }
    fn stage_bootstrap(&self, _: Enrollment) -> Result<(), Error> {
        Err(Error::Invalid)
    }
    fn arm_watchdog(
        &self,
        _: WorkerBinding,
        _: &File,
        _: Arc<WatchSlot>,
        _: Instant,
    ) -> Result<(), Error> {
        Err(Error::Invalid)
    }
    fn observe_workload(&self, _: &Birth) -> Result<Option<WorkloadSample>, Error> {
        Err(Error::Invalid)
    }
    fn termination_isolated(&self, _: &Birth) -> bool {
        false
    }
    fn reconcile_anchors(&self, _: &Scope, _: &Scope, _: &Plan, _: bool) -> Result<(), Error> {
        Err(Error::Invalid)
    }
    fn release_anchors(
        &self,
        original: &Scope,
        current: &Scope,
        plan: &Plan,
        holds_none: bool,
    ) -> Result<(), Error> {
        let release = self.release.as_ref().ok_or(Error::Invalid)?;
        assert_eq!(release.copy.upgrade().is_none(), holds_none);
        let peer = release.peer.lock().unwrap();
        release
            .custody
            .release_anchors(
                original,
                current,
                plan,
                crate::vm::linux_installed::AnchorRoute::Step {
                    peer: *peer,
                    holds_none,
                    open_replay: false,
                },
                HostInstant::now() + Duration::from_secs(5),
            )
            .map_err(|_| Error::Stale)
    }
}

#[tokio::test]
async fn inconsistent_unit_and_non_root_cgroup_leave_candidate_parent_untouched() {
    use std::sync::atomic::AtomicUsize;

    // Scope::valid rejects system/root UIDs (< 1000).
    if rustix::process::getuid().as_raw() < 1000 {
        return;
    }

    let root = tempfile::tempdir().unwrap();
    let candidate_parent = root.path().join("system.slice").join("arxcovo.service");
    std::fs::create_dir_all(&candidate_parent).unwrap();
    let parent_fd = File::open(&candidate_parent).unwrap();
    let parent_key = leaf::key(&parent_fd).unwrap();
    let procfs = File::open("/proc").unwrap();
    let attempt = AttemptId([0xc2; 16]);
    let limits = Limits {
        pids: 50,
        memory: 1024,
        swap: 0,
    };

    // Positive reachability control: with observed current-actor identity and
    // a matching enrolled unit, create_leaf passes permit, birth, namespaces,
    // boot and ancestry checks and reaches root verification before mkdirat.
    let (matching_raw, matching_scope, matching_owner) = observed_actor_scope(
        &procfs,
        parent_key,
        "arxcovo.service",
        "system.slice/arxcovo.service",
    );
    let mut matching_host = NativeQualifierHost::new(
        PermittedProvider {
            permits: AtomicUsize::new(0),
            release: None,
            scope: matching_raw,
            owner: matching_owner,
        },
        File::open(root.path()).unwrap(),
        File::open("/proc").unwrap(),
        OpenOptions::new().write(true).open("/dev/null").unwrap(),
        Handle::current(),
    )
    .unwrap();
    let mut matching_root_checks = 0_usize;
    assert!(matches!(
        matching_host.create_leaf_with(&matching_scope, &attempt.leaf(), limits, |_, _| {
            matching_root_checks += 1;
            Err(Error::Stale)
        }),
        LeafCreation::NeverCreated
    ));
    assert_eq!(matching_host.enrolled.permits.load(Ordering::Relaxed), 1);
    assert_eq!(matching_root_checks, 1);

    // Negative ancestry control: identical observed current-actor identity
    // with a mismatched enrolled unit fails specifically at the ancestry check
    // before root verification or mkdirat, leaving the candidate parent empty.
    let (mismatched_raw, mismatched_scope, mismatched_owner) = observed_actor_scope(
        &procfs,
        parent_key,
        "other.service",
        "system.slice/arxcovo.service",
    );
    let mut mismatched_host = NativeQualifierHost::new(
        PermittedProvider {
            permits: AtomicUsize::new(0),
            release: None,
            scope: mismatched_raw,
            owner: mismatched_owner,
        },
        File::open(root.path()).unwrap(),
        File::open("/proc").unwrap(),
        OpenOptions::new().write(true).open("/dev/null").unwrap(),
        Handle::current(),
    )
    .unwrap();
    let mut mismatched_root_checks = 0_usize;
    assert!(matches!(
        mismatched_host.create_leaf_with(&mismatched_scope, &attempt.leaf(), limits, |_, _| {
            mismatched_root_checks += 1;
            Ok(())
        }),
        LeafCreation::NeverCreated
    ));
    assert_eq!(mismatched_host.enrolled.permits.load(Ordering::Relaxed), 1);
    assert_eq!(mismatched_root_checks, 0);
    assert!(
        std::fs::read_dir(&candidate_parent)
            .unwrap()
            .next()
            .is_none()
    );
}

#[tokio::test]
async fn quarantine_retirement_waits_for_observer_completion_before_freeing_slot() {
    use std::io::Read;

    let attempt = AttemptId([0xc3; 16]);
    let Some(mut child) = terminating_child(attempt) else {
        return;
    };
    let key = test_key(&child);
    let mut cached = None;
    let mut wait_done = false;
    let until = HostInstant::now() + Duration::from_secs(3);
    let receipt = loop {
        match reap_child(&mut child, key, &mut cached, &mut wait_done) {
            Wait::Consumed(reap) => break reap,
            Wait::Pending if HostInstant::now() < until => thread::yield_now(),
            _ => panic!("no wait receipt for fixture child"),
        }
    };
    assert!(wait_done);
    let directory = tempfile::tempdir().unwrap();
    let mut host = host(&Handle::current(), directory.path());
    let plan = fixture_plan(attempt);
    let leaf = fixture_leaf(&mut host, directory.path(), attempt, true);
    let assets = fixture_assets(plan.clone());

    let (actor_qmp, mut peer_qmp) = UnixStream::pair().unwrap();
    peer_qmp.set_nonblocking(true).unwrap();
    let (_tx, result) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let _held_endpoint = actor_qmp;
        std::future::pending::<()>().await;
    });

    host.process = Process::Child(Box::new(Current {
        child,
        birth: None,
        cutoff: Instant::now() + Duration::from_secs(5),
        leaf,
        binding: plan.binding(),
        assets,
        bootstrap: Bootstrap::Closed,
        stdio: None,
        worker: Some(Observation { result, task }),
        cancel: Shutdown::default(),
        receipt: Some(receipt),
        wait_done,
        go_sent: true,
        watch: WatchSlot::new(
            attempt,
            File::open("/proc").unwrap(),
            Arc::new(AtomicBool::new(false)),
        ),
    }));

    // Synchronously calling retire_quarantined aborts the observer task, but
    // before the runtime polls cancellation to completion the slot must remain
    // held and ready_for_start() must stay false.
    host.retire_quarantined(attempt);
    assert!(!host.ready_for_start());
    assert!(matches!(host.process, Process::Child(_)));
    assert_eq!(host.foreign_leaves.len(), 1);
    let mut buf = [0_u8; 1];
    assert_eq!(
        peer_qmp.read(&mut buf).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );

    // Yield until the aborted observer task finishes and drops its QMP stream.
    for _ in 0..32 {
        tokio::task::yield_now().await;
        if let Process::Child(current) = &host.process
            && current.transports_closed()
        {
            break;
        }
    }
    assert_eq!(peer_qmp.read(&mut buf).unwrap(), 0);

    // Retrying retire_quarantined now frees the slot and clears attempt flags.
    host.retire_quarantined(attempt);
    assert!(host.ready_for_start());
    assert!(matches!(host.process, Process::Empty));
    assert!(host.foreign_leaves.is_empty());
}

struct ReleaseFixture {
    custody: Arc<dyn crate::vm::linux_installed::QualifierCustody>,
    peer: std::sync::Mutex<Option<crate::vm::linux_installed::Peer>>,
    copy: Weak<()>,
}

fn observer_host(
    runtime: &tokio::runtime::Runtime,
    root: &Path,
    plan: &Plan,
    worker: Option<Observation>,
) -> (NativeQualifierHost<PermittedProvider>, Assets) {
    let attempt = plan.attempt;
    let mut child = Child::for_wait_test(
        attempt.0,
        std::process::Command::new("/bin/true").spawn().unwrap(),
    );
    let key = test_key(&child);
    let mut cached = None;
    let mut wait_done = false;
    let until = HostInstant::now() + Duration::from_secs(3);
    let receipt = loop {
        match reap_child(&mut child, key, &mut cached, &mut wait_done) {
            Wait::Consumed(reap) => break reap,
            Wait::Pending if HostInstant::now() < until => thread::yield_now(),
            _ => panic!("fixture reap"),
        }
    };
    let mut base = host(runtime.handle(), root);
    let leaf = fixture_leaf(&mut base, root, attempt, false);
    let mut actor = NativeQualifierHost::new(
        PermittedProvider {
            permits: std::sync::atomic::AtomicUsize::new(0),
            release: None,
            scope: leaf.scope.journal.clone(),
            owner: leaf.scope.owner,
        },
        File::open(root).unwrap(),
        File::open("/proc").unwrap(),
        OpenOptions::new().write(true).open("/dev/null").unwrap(),
        runtime.handle().clone(),
    )
    .unwrap();
    actor.fixture_scope = Some(leaf.scope.clone());
    let assets = fixture_assets(plan.clone());
    actor.copies.insert(attempt.0, Arc::downgrade(&assets.copy));
    actor.process = Process::Child(Box::new(Current {
        child,
        birth: None,
        cutoff: Instant::now() + Duration::from_secs(5),
        watch: WatchSlot::new(attempt, File::open("/proc").unwrap(), leaf.foreign_flag()),
        leaf,
        binding: plan.binding(),
        assets: assets.duplicate().unwrap(),
        bootstrap: Bootstrap::Closed,
        stdio: None,
        worker,
        cancel: Shutdown::default(),
        receipt: Some(receipt),
        wait_done,
        go_sent: true,
    }));
    (actor, assets)
}

#[test]
fn release_drops_both_live_copies_and_current_before_the_custody_decision() {
    use crate::vm::{
        linux_installed::Peer, linux_storage::native::installed::InstalledStorageCustody,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    InstalledStorageCustody::with_qualifier(None, |dir, handle, custody, _, _| {
        for extra in [false, true] {
            let active = handle.0.plan().unwrap();
            let plan: Plan = serde_json::from_slice(&active.json).unwrap();
            let (mut actor, assets) = observer_host(&runtime, dir, &plan, None);
            let scope = actor.attest_scope().unwrap();
            let peer = Peer {
                registration: [0xe3; 16],
                generation: 43,
            };
            drop(
                handle
                    .0
                    .qualifier_assets(
                        plan.attempt,
                        &scope,
                        peer,
                        HostInstant::now() + Duration::from_secs(5),
                    )
                    .unwrap(),
            );
            let remaining = extra.then(|| assets.duplicate().unwrap());
            let copy = Arc::downgrade(&assets.copy);
            actor.enrolled.release = Some(ReleaseFixture {
                custody: handle.0.clone(),
                peer: std::sync::Mutex::new(extra.then_some(peer)),
                copy: copy.clone(),
            });
            let mut held = Some(assets);
            assert_eq!(copy.strong_count(), 2 + usize::from(extra));
            assert!(!actor.release_holds(&scope, &scope, &plan, &mut held));
            assert!(held.is_none() && matches!(actor.process, Process::Empty));
            assert_eq!(copy.strong_count(), usize::from(extra));
            assert_eq!(
                custody.qualifier_anchor_outstanding().unwrap(),
                Some(plan.attempt.0)
            );
            drop(remaining);
            *actor
                .enrolled
                .release
                .as_ref()
                .unwrap()
                .peer
                .lock()
                .unwrap() = Some(peer);
            assert!(actor.release_holds(&scope, &scope, &plan, &mut held));
            assert_eq!(custody.qualifier_anchor_outstanding().unwrap(), None);
        }
    });
}

#[test]
fn registered_poll_drives_prelaunch_and_close_confirms_only_finished_observers() {
    use crate::vm::{linux_installed::drive_native_observer, linux_kvm_worker::observer_peer};
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for mode in ["report", "pending", "stuck"] {
        let root = tempfile::tempdir().unwrap();
        let plan = fixture_plan(AttemptId([0xb2; 16]));
        let binding = plan.binding();
        let (sender, result) = tokio::sync::oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let (started, waiting) = std::sync::mpsc::channel();
        let task = match mode {
            "report" => runtime.spawn(async move {
                let (stream, peer) = tokio::io::duplex(4096);
                let cancel = Shutdown::default();
                let deadline = Instant::now() + Duration::from_secs(2);
                let (report, ()) = tokio::join!(
                    observe_prelaunch(
                        binding,
                        stream,
                        crate::vm::qemu_distribution::test_linux_distribution(),
                        &cancel,
                        deadline
                    ),
                    observer_peer(peer)
                );
                let _ = sender.send(report);
            }),
            "pending" => runtime.spawn(async move {
                let _held = sender;
                std::future::pending::<()>().await;
            }),
            _ => runtime.spawn_blocking(move || {
                let _held = sender;
                started.send(()).unwrap();
                let _ = blocked.recv_timeout(Duration::from_secs(5));
            }),
        };
        if mode == "stuck" {
            waiting.recv_timeout(Duration::from_secs(2)).unwrap();
        }
        let (actor, assets) = observer_host(
            &runtime,
            root.path(),
            &plan,
            Some(Observation { result, task }),
        );
        let mut opaque = OpaqueHost::new(actor).unwrap();
        drive_native_observer(
            &mut opaque,
            binding,
            &runtime,
            mode == "report",
            mode == "stuck",
        );
        let mut actor = opaque.into_inner();
        let current = actor.current(plan.attempt).unwrap();
        assert_eq!(current.transports_closed(), mode != "stuck");
        if mode == "stuck" {
            let leaf = current.leaf.duplicate().unwrap();
            let scope = leaf.scope.journal.clone();
            let mut held = Some(assets);
            assert_eq!(actor.populated(&leaf, LeafOccupancy::ReapedChild), None);
            assert!(!actor.release_holds(&scope, &scope, &plan, &mut held));
            assert!(held.is_some());
            release.send(()).unwrap();
            let until = HostInstant::now() + Duration::from_secs(2);
            while !actor.observers_finished(binding) {
                assert!(HostInstant::now() < until);
                thread::yield_now();
            }
            assert!(actor.current(plan.attempt).unwrap().transports_closed());
        }
    }
}
