//! Opaque qualifier proxy: session-scoped handles, the pinned seccomp digest, the durable
//! Qualified terminal plus attributable reap, and the installed actor factory.
#![forbid(unsafe_code)]

use std::task::Poll;

use tokio::{runtime::Handle as Runtime, time::Instant};

use super::{super::tests::AbsentProvider, OpaqueHost, Ref, open_installed};
use crate::vm::{
    linux_kvm_seccomp::QUALIFIER_POLICY_SHA256,
    linux_kvm_worker::{
        Asset, AttemptId, DirectoryKey, Disposition, Error, ExecIdentity, FileKey, GoDelivery,
        Kill, LeafBinding, LeafCreation, LeafKey, LeafKind, LeafOccupancy, Limits, Owner, Plan,
        ProcessKey, ProcessState, Ready, Reap, Scope, Spawn, SupervisorQualifierHost, Wait,
        WaitCode, WorkerBinding, WorkerPoll,
    },
};

const ATTEMPT: AttemptId = AttemptId([0x0a; 16]);
const DIR: DirectoryKey = DirectoryKey {
    mount: 1,
    device: 2,
    inode: 3,
};
const LIMITS: Limits = Limits {
    pids: 8,
    memory: 1 << 20,
    swap: 0,
};
const KEY: LeafKey = LeafKey {
    kind: LeafKind::Cgroup2Domain,
    directory: DIR,
    limits: LIMITS,
    ancestor_pids_reserve: 1,
    ancestor_memory_reserve: 1,
    cpu_policy: None,
};

fn scope() -> Scope {
    Scope {
        host: [2; 16],
        boot: [3; 16],
        policy_generation: 1,
        unit: "arxcovo.service".into(),
        invocation: [4; 16],
        delegation: "system.slice/arxcovo.service".into(),
        parent: DIR,
        cgroup_namespace: 5,
        pid_namespace: 6,
        owner: Owner {
            uid: 1000,
            gid: 1000,
        },
        owner_provenance: Some([7; 32]),
    }
}

fn plan(attempt: AttemptId) -> Plan {
    let asset = Asset {
        file: FileKey {
            device: 1,
            inode: 9,
        },
        size: 1024,
        sha256: [8; 32],
        verity_sha256: [9; 32],
    };
    Plan {
        attempt,
        claim: [1; 16],
        charge: 1024,
        limits: LIMITS,
        qemu: asset,
        bios: asset,
        runtime_generation: 1,
        firmware_generation: 1,
        policy_sha256: QUALIFIER_POLICY_SHA256,
        worker_generation: 1,
        challenge: [2; 16],
    }
}

fn process(attempt: AttemptId) -> ProcessKey {
    ProcessKey {
        attempt,
        boot: [3; 16],
        pid_namespace: 6,
        pid: 77,
        start_ticks: 99,
        leaf: DIR,
    }
}

/// Records every inner effect; handles are plain values the proxy must never expose.
#[derive(Default)]
struct Fake {
    effects: Vec<&'static str>,
    policy: [u8; 32],
    reap_attempt: Option<AttemptId>,
    released: Option<u8>,
}

impl SupervisorQualifierHost for Fake {
    type Assets = u8;
    type Leaf = u16;
    type Child = AttemptId;

    fn attest_scope(&mut self) -> Result<Scope, Error> {
        Ok(scope())
    }
    fn pin_assets(&mut self, _: &Plan) -> Result<u8, Error> {
        Ok(0xa5)
    }
    fn create_leaf(&mut self, _: &Scope, _: &str, _: Limits) -> LeafCreation<u16> {
        LeafCreation::Bound(0x1eaf, KEY)
    }
    fn bind_leaf(&mut self, _: &Scope, _: &str, _: Option<LeafKey>) -> LeafBinding<u16> {
        LeafBinding::Exact(0x1eaf)
    }
    fn clone_gated(
        &mut self,
        leaf: &u16,
        assets: &u8,
        b: WorkerBinding,
        _: Instant,
    ) -> Spawn<AttemptId> {
        assert_eq!((*leaf, *assets), (0x1eaf, 0xa5));
        self.effects.push("clone");
        Spawn::Child(b.attempt)
    }
    fn identify(&mut self, child: &AttemptId) -> Option<ProcessKey> {
        self.effects.push("identify");
        Some(process(*child))
    }
    fn read_ready(&mut self, child: &AttemptId) -> Poll<Option<Ready>> {
        Poll::Ready(Some(Ready {
            binding: plan(*child).binding(),
            process: process(*child),
            owner: scope().owner,
            api_version: 12,
            policy_sha256: self.policy,
        }))
    }
    fn worker_alive(&mut self, _: WorkerBinding) -> bool {
        true
    }
    fn issue_go(&mut self, _: &AttemptId, _: WorkerBinding, _: Instant) -> GoDelivery {
        self.effects.push("go");
        GoDelivery::Sent
    }
    fn observe_exec(&mut self, _: &AttemptId) -> Poll<Option<ExecIdentity>> {
        self.effects.push("exec");
        Poll::Pending
    }
    fn handoff_qmp(&mut self, _: &AttemptId, _: WorkerBinding, _: Instant) -> Result<(), Error> {
        self.effects.push("handoff");
        Ok(())
    }
    fn worker_report(&mut self, _: WorkerBinding) -> WorkerPoll {
        WorkerPoll::Pending
    }
    fn close_channels(&mut self, _: WorkerBinding, child: Option<&AttemptId>) {
        self.effects.push(if child.is_some() {
            "close-held"
        } else {
            "close"
        });
    }
    fn kill_leaf(&mut self, _: &u16, _: ProcessKey) -> Result<Kill, Error> {
        self.effects.push("kill");
        Ok(Kill::Expected)
    }
    fn foreign_membership(&self, _: &u16) -> bool {
        false
    }
    fn try_reap(&mut self, child: &AttemptId) -> Wait {
        let attempt = self.reap_attempt.unwrap_or(*child);
        Wait::Consumed(Reap {
            process: process(attempt),
            code: WaitCode::Killed,
            status: 9,
        })
    }
    fn populated(&mut self, _: &u16, _: LeafOccupancy) -> Option<bool> {
        Some(false)
    }
    fn classify_process(&mut self, _: &Scope, _: ProcessKey) -> ProcessState {
        ProcessState::Absent
    }
    fn prove_no_spawn(&mut self, _: AttemptId) -> bool {
        true
    }
    fn reconcile_holds(&mut self, _: &Scope, _: &Scope, _: &Plan) -> bool {
        true
    }
    fn release_holds(&mut self, _: &Scope, _: &Scope, _: &Plan, held: &mut Option<u8>) -> bool {
        self.released = held.take();
        true
    }
    fn remove_if_same_empty(&mut self, _: &Scope, _: &str, _: LeafKey) -> bool {
        true
    }
}

fn host() -> OpaqueHost<Fake> {
    OpaqueHost::new(Fake {
        policy: QUALIFIER_POLICY_SHA256,
        ..Fake::default()
    })
    .unwrap()
}

fn spawn(host: &mut OpaqueHost<Fake>, attempt: AttemptId) -> (Ref, Ref, Ref) {
    let assets = host.pin_assets(&plan(attempt)).unwrap();
    let LeafCreation::Bound(leaf, key) = host.create_leaf(&scope(), "lh02", LIMITS) else {
        panic!("leaf");
    };
    assert_eq!(key, KEY);
    let binding = plan(attempt).binding();
    let Spawn::Child(child) = host.clone_gated(&leaf, &assets, binding, Instant::now()) else {
        panic!("child");
    };
    (assets, leaf, child)
}

#[test]
fn opaque_handles_are_session_scoped_and_foreign_refs_refuse() {
    let (mut a, mut b) = (host(), host());
    let (assets, leaf, child) = spawn(&mut a, ATTEMPT);
    let (b_assets, b_leaf, b_child) = spawn(&mut b, ATTEMPT);
    let binding = plan(ATTEMPT).binding();
    let now = Instant::now();
    // Another session's handles resolve nothing and reach no inner effect.
    assert!(matches!(
        a.clone_gated(&leaf, &b_assets, binding, now),
        Spawn::NeverCreated
    ));
    assert!(matches!(
        a.clone_gated(&b_leaf, &assets, binding, now),
        Spawn::NeverCreated
    ));
    assert!(a.identify(&b_child).is_none());
    assert!(matches!(a.read_ready(&b_child), Poll::Ready(None)));
    assert!(matches!(
        a.issue_go(&b_child, binding, now),
        GoDelivery::NeverSent
    ));
    assert!(matches!(a.observe_exec(&b_child), Poll::Ready(None)));
    assert_eq!(a.handoff_qmp(&b_child, binding, now), Err(Error::Invalid));
    assert!(a.kill_leaf(&b_leaf, process(ATTEMPT)).is_err());
    assert!(
        a.foreign_membership(&b_leaf),
        "unresolvable leaf is never proven clean"
    );
    assert_eq!(a.populated(&b_leaf, LeafOccupancy::ReapedChild), None);
    assert!(matches!(a.try_reap(&b_child), Wait::Error));
    a.close_channels(binding, Some(&b_child));
    assert_eq!(a.inner.effects, ["clone"]);
    // The session's own handles reach the held objects.
    assert_eq!(a.identify(&child), Some(process(ATTEMPT)));
    assert!(matches!(a.issue_go(&child, binding, now), GoDelivery::Sent));
    assert!(matches!(a.observe_exec(&child), Poll::Pending));
    assert_eq!(a.handoff_qmp(&child, binding, now), Ok(()));
    assert!(matches!(
        a.kill_leaf(&leaf, process(ATTEMPT)),
        Ok(Kill::Expected)
    ));
    assert!(!a.foreign_membership(&leaf));
    assert_eq!(a.populated(&leaf, LeafOccupancy::ReapedChild), Some(false));
    a.close_channels(binding, Some(&child));
    let LeafBinding::Exact(rebound) = a.bind_leaf(&scope(), "lh02", Some(KEY)) else {
        panic!("rebind");
    };
    assert_eq!(
        a.populated(&rebound, LeafOccupancy::NoAuthorizedMember),
        Some(false)
    );
    // Forwarded queries keep the inner answers.
    assert_eq!(a.attest_scope(), Ok(scope()));
    assert!(a.worker_alive(binding) && a.ready_for_start() && a.prove_no_spawn(ATTEMPT));
    assert!(matches!(a.worker_report(binding), WorkerPoll::Pending));
    assert!(matches!(
        a.classify_process(&scope(), process(ATTEMPT)),
        ProcessState::Absent
    ));
    assert!(a.reconcile_holds(&scope(), &scope(), &plan(ATTEMPT)));
    assert!(a.remove_if_same_empty(&scope(), "lh02", KEY));
    // Releasing consumes the held assets once; the stale handle then refuses a clone.
    let mut held = Some(assets);
    assert!(a.release_holds(&scope(), &scope(), &plan(ATTEMPT), &mut held));
    assert!(held.is_none() && a.inner.released == Some(0xa5));
    let fresh = a.pin_assets(&plan(ATTEMPT)).unwrap();
    // A foreign handle reports no release and never reaches the inner host (which would
    // record its `None`).
    let mut foreign = Some(b_assets);
    assert!(!a.release_holds(&scope(), &scope(), &plan(ATTEMPT), &mut foreign));
    assert!(foreign.is_some() && a.inner.released == Some(0xa5));
    assert!(matches!(
        a.clone_gated(&leaf, &fresh, binding, now),
        Spawn::Child(_)
    ));
    a.bind_cancel(crate::service::Shutdown::default());
    a.retire_quarantined(ATTEMPT);
    assert!(
        a.identify(&child).is_none(),
        "retired child handles resolve nothing"
    );
}

#[test]
fn qualified_requires_durable_terminal_policy_digest_and_reaped_child() {
    let mut host = host();
    let (_, _, child) = spawn(&mut host, ATTEMPT);
    // A Ready with another seccomp digest is refused and never counts.
    host.inner.policy = [0x66; 32];
    assert!(matches!(host.read_ready(&child), Poll::Ready(None)));
    assert!(matches!(host.try_reap(&child), Wait::Consumed(_)));
    assert_eq!(
        host.qualified(ATTEMPT, Disposition::Qualified),
        Err(Error::Invalid)
    );

    let mut host = self::host();
    let (_, _, child) = spawn(&mut host, ATTEMPT);
    assert!(matches!(host.read_ready(&child), Poll::Ready(Some(_))));
    assert_eq!(
        host.qualified(ATTEMPT, Disposition::Qualified),
        Err(Error::Invalid),
        "no reap yet"
    );
    // A reap attributed to another attempt is not this child's reap.
    host.inner.reap_attempt = Some(AttemptId([0x0b; 16]));
    assert!(matches!(host.try_reap(&child), Wait::Consumed(_)));
    assert_eq!(
        host.qualified(ATTEMPT, Disposition::Qualified),
        Err(Error::Invalid)
    );
    host.inner.reap_attempt = None;
    assert!(matches!(host.try_reap(&child), Wait::Consumed(_)));
    for disposition in [
        Disposition::Failed,
        Disposition::Undispatched,
        Disposition::RecoveredRelease,
        Disposition::Quarantined,
    ] {
        assert_eq!(host.qualified(ATTEMPT, disposition), Err(Error::Invalid));
    }
    assert_eq!(host.qualified(ATTEMPT, Disposition::Qualified), Ok(()));
    // An attempt this session never spawned (recovery or earlier) cannot qualify.
    assert_eq!(
        host.qualified(AttemptId([0x0c; 16]), Disposition::Qualified),
        Err(Error::Invalid)
    );
}

#[tokio::test]
async fn installed_factory_holds_kernel_roots_for_the_provider() {
    let cgroup2 =
        rustix::fs::statfs("/sys/fs/cgroup").is_ok_and(|fs| fs.f_type == libc::CGROUP2_SUPER_MAGIC);
    let built = open_installed(AbsentProvider, Runtime::current());
    if !cgroup2 {
        assert_eq!(built.err(), Some(Error::Invalid));
        return;
    }
    let mut actor = OpaqueHost::new(built.unwrap()).unwrap();
    // The absent protected provider still refuses scope attestation through the proxy.
    assert_eq!(actor.attest_scope(), Err(Error::Stale));
}
