//! Dormant native port for the journaled pause-only qualifier.
#![forbid(unsafe_code)]

// Installed actor factory and the service's opaque qualifier proxy; F-3b composes them.
mod installed;
mod leaf;
mod process;
#[cfg(test)]
mod tests;
mod watch;

use std::{
    collections::HashMap,
    ffi::CString,
    fs::File,
    io,
    os::{
        fd::{AsFd, OwnedFd},
        unix::net::UnixStream,
    },
    sync::{Arc, Weak, atomic::AtomicBool},
    task::Poll,
    time::{Duration, Instant as HostInstant},
};

use rustix::{
    fs::{self, FileType, OFlags},
    io::Errno,
    process::{Signal, pidfd_send_signal},
};
use sha2::{Digest as _, Sha256};
use tokio::{runtime::Handle, task::JoinHandle, time::Instant};

use super::{
    ArtifactPin, PinnedAssets,
    assets::{EnrolledAsset, check_held, from_start},
};
use crate::{
    service::Shutdown,
    vm::{
        linux_bootstrap::{
            channel::{
                AwaitReady, BootstrapChannel, OwnerIds, ReadyPoll, SendGo, Session,
                Wait as ChannelWait,
            },
            manifest::{Layout, Manifest, ObjectId, QualifierPins, native::object_id},
            native::Enrollment,
            wire::{Binding as WireBinding, Role},
        },
        linux_cgroup_controls::ControlFence,
        linux_cgroup_spawn::{
            Access, RemapEntry, RemapPlan, SpawnOutcome, WaitOutcome,
            native::{Child, PreparedExec, UncertainSpawn, spawn},
        },
        linux_kvm_seccomp::QUALIFIER_POLICY_SHA256,
        linux_kvm_worker::{
            Asset, AttemptId, Digest, DirectoryKey, Error, ExecIdentity, GoDelivery, Kill,
            LeafBinding, LeafCreation, LeafKey, LeafOccupancy, Limits, Plan, ProcessKey,
            ProcessState, Ready, Reap, Scope, Spawn, SupervisorQualifierHost, Token, Wait,
            WaitCode, WorkerBinding, WorkerPoll, WorkerReport, observe_prelaunch,
        },
        linux_test_admission::{
            Hierarchy,
            owner_custody::{InstalledOwnerScope, ScopeIdentity},
        },
        qemu_distribution::EnrolledLinuxDistribution,
        qmp::ChannelError,
    },
};
pub(in crate::vm) use installed::{ActorQualifier, OpaqueHost, Ref, open_installed};
pub(in crate::vm) use leaf::Resources;
use leaf::{Gate, Leaf, Members};
pub(in crate::vm) use process::Birth;
use process::{birth_id, check_namespaces, invalid, live, pid_directory, pid_u32, read_stat};
pub(in crate::vm) use watch::WatchSlot;

/// The protected provider owns the manager-started actor enrollment, loaded
/// policies, durable asset anchors and independent live observations. No
/// provider may derive this authority from CLI arguments, a stock unit, or
/// the user's UID. This slice supplies no installed provider or dispatch.
pub(in crate::vm) trait InstalledQualifier: ControlFence {
    /// Obtain a fresh attestation from the protected issuer. Its writer
    /// epoch must be the one excluded from turnover by the current permit.
    fn owner_scope(&self) -> Result<InstalledOwnerScope, Error>;
    fn journal_scope(&self) -> Result<Scope, Error>;
    fn resources(
        &self,
        leaf: &str,
        hierarchy: &Hierarchy,
        child: Option<&Birth>,
    ) -> Result<Resources, Error>;
    fn assets(&self, plan: &Plan) -> Result<AssetEnrollment, Error>;
    /// Stage a private, one-use enrollment before cloning. The early helper
    /// consumes it through protected installed state bound to fd 0's cookie.
    fn stage_bootstrap(&self, enrollment: Enrollment) -> Result<(), Error>;
    #[cfg(test)]
    fn bootstrap_fixture_env(&self, _: &Enrollment, _: &QualifierPins) -> Option<CString> {
        None
    }
    /// Arm the installed watchdog with independent execution before any
    /// birth (ADR 0100 X06 contract 6). The host publishes the original
    /// pidfd and key into `slot` right after `clone3`, before `Go`. At the
    /// deadline the watchdog writes `cgroup.kill` only when the leaf provably
    /// holds exactly the original; otherwise it latches `foreign` and signals
    /// only the original pidfd. The watchdog is an actor thread and dies with
    /// the actor; containment after actor loss is the service's retirement
    /// teardown, which reaps the whole `actor/` subtree.
    fn arm_watchdog(
        &self,
        binding: WorkerBinding,
        leaf: &File,
        slot: Arc<WatchSlot>,
        deadline: Instant,
    ) -> Result<(), Error>;
    /// Bound this sample to the live original process and current loaded
    /// closure. The BIOS observation must witness actual consumption.
    fn observe_workload(&self, birth: &Birth) -> Result<Option<WorkloadSample>, Error>;
    /// Check the enforcing policy and competing termination sources under
    /// the writer fence. A non-positive observation can never qualify a kill.
    fn termination_isolated(&self, birth: &Birth) -> bool;
    /// Reconcile the exact durable asset/peer anchors. Refuse ambiguous
    /// persistence or an absent producer. Release is idempotent after commit.
    /// The original scope identifies the durable anchors. The current one
    /// authorizes the writer, including prior-boot release after a restart.
    /// Reconciliation accepts proved, synced absence on an idempotent retry.
    /// `holds_none` states that this actor holds no copy of the attempt's
    /// descriptors and no `Current` for it (ADR 0100 X06 contract 4 (a)).
    fn reconcile_anchors(
        &self,
        original: &Scope,
        current: &Scope,
        plan: &Plan,
        holds_none: bool,
    ) -> Result<(), Error>;
    fn release_anchors(
        &self,
        original: &Scope,
        current: &Scope,
        plan: &Plan,
        holds_none: bool,
    ) -> Result<(), Error>;
}

/// One enrolled descriptor the provider owns, with its pin.
pub(in crate::vm) struct EnrolledFile {
    pub(in crate::vm) file: File,
    pub(in crate::vm) pin: ArtifactPin,
    pub(in crate::vm) verity_sha256: [u8; 32],
}

impl EnrolledFile {
    fn enrolled(&self) -> EnrolledAsset<'_> {
        EnrolledAsset {
            anchor: &self.file,
            pin: self.pin,
            verity_sha256: self.verity_sha256,
        }
    }
}

/// The provider's one asset answer (ADR 0100 X06 contract 0): QEMU, SeaBIOS and the
/// bootstrap, with the closures, generations and distribution delivered with them.
pub(in crate::vm) struct AssetEnrollment {
    pub(in crate::vm) qemu: EnrolledFile,
    pub(in crate::vm) bios: EnrolledFile,
    pub(in crate::vm) bootstrap: EnrolledFile,
    pub(in crate::vm) bootstrap_closure: Digest,
    pub(in crate::vm) qemu_closure: Digest,
    pub(in crate::vm) runtime_generation: u64,
    pub(in crate::vm) firmware_generation: u64,
    pub(in crate::vm) distribution: EnrolledLinuxDistribution,
}

pub(in crate::vm) struct WorkloadSample {
    pub(in crate::vm) process: ProcessKey,
    pub(in crate::vm) policy: Digest,
    pub(in crate::vm) loaded_closure: Digest,
    pub(in crate::vm) consumed_bios: Option<ObjectId>,
    pub(in crate::vm) qualifier_filter: Option<Digest>,
}

pub(in crate::vm) struct Assets {
    pinned: PinnedAssets<File>,
    bootstrap: File,
    bootstrap_closure: Digest,
    qemu_closure: Digest,
    distribution: EnrolledLinuxDistribution,
    plan: Plan,
    // Every copy shares this token; the host's weak reference tells whether any copy of the
    // attempt's descriptors is still open (contract 4 (a)).
    copy: Arc<()>,
}

fn bios_matches(
    pinned: ObjectId,
    descriptor: Option<ObjectId>,
    observed: Option<ObjectId>,
) -> bool {
    descriptor == Some(pinned) && observed == Some(pinned)
}

struct Stdio {
    qmp_peer: Option<UnixStream>,
    qmp: ObjectId,
    bios: ObjectId,
    _stderr: OwnedFd,
}

impl Stdio {
    fn take_qmp(&mut self) -> Result<UnixStream, Error> {
        self.qmp_peer.take().ok_or(Error::Stale)
    }
}

struct LaunchIo {
    channel: BootstrapChannel,
    setup: Session,
    qmp_actor: UnixStream,
    qmp_peer: UnixStream,
    qmp: ObjectId,
    bios: ObjectId,
    stderr_read: OwnedFd,
    stderr_write: OwnedFd,
}

enum Bootstrap {
    Fresh(LaunchIo),
    AwaitReady(AwaitReady<OwnedFd>),
    Ready(SendGo<OwnedFd>),
    Closed,
}

enum Process {
    Empty,
    Child(Box<Current>),
    // The syscall returned an ambiguous outcome. Keep even a possibly
    // unclassifiable pidfd, with no authority to reopen or reap by number.
    Unknown(UncertainSpawn),
}

#[derive(Clone, Eq, PartialEq)]
struct ReservationScope {
    journal: Scope,
    owner: InstalledOwnerScope,
}

struct Current {
    child: Child,
    birth: Option<Birth>,
    cutoff: Instant,
    leaf: Leaf,
    binding: WorkerBinding,
    assets: Assets,
    bootstrap: Bootstrap,
    stdio: Option<Stdio>,
    worker: Option<Observation>,
    cancel: Shutdown,
    receipt: Option<Reap>,
    wait_done: bool,
    go_sent: bool,
    watch: Arc<WatchSlot>,
}

type ForeignLeafKey = (String, u64, u64, u64);

struct Observation {
    result: tokio::sync::oneshot::Receiver<WorkerReport>,
    task: JoinHandle<()>,
}

pub(in crate::vm) struct NativeQualifierHost<E: InstalledQualifier> {
    enrolled: E,
    cgroup: File,
    procfs: File,
    null: File,
    runtime: Handle,
    process: Process,
    attempt_cancel: Shutdown,
    never_created: Option<AttemptId>,
    foreign_leaves: HashMap<ForeignLeafKey, Arc<AtomicBool>>,
    copies: HashMap<Token, Weak<()>>,
    poisoned: bool,
    #[cfg(test)]
    fixture_scope: Option<ReservationScope>,
}

impl<E: InstalledQualifier> NativeQualifierHost<E> {
    pub(in crate::vm) fn new(
        enrolled: E,
        cgroup: File,
        procfs: File,
        null: File,
        runtime: Handle,
    ) -> Result<Self, Error> {
        let root_is_proc =
            fs::fstatfs(&procfs).is_ok_and(|stat| stat.f_type == libc::PROC_SUPER_MAGIC);
        let null_stat = fs::fstat(&null).map_err(|_| Error::Invalid)?;
        let flags = fs::fcntl_getfl(&null).map_err(|_| Error::Invalid)?;
        if !root_is_proc
            || FileType::from_raw_mode(null_stat.st_mode) != FileType::CharacterDevice
            || (fs::major(null_stat.st_rdev), fs::minor(null_stat.st_rdev)) != (1, 3)
            || flags.intersects(OFlags::PATH)
            || flags & OFlags::ACCMODE != OFlags::WRONLY
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            enrolled,
            cgroup,
            procfs,
            null,
            runtime,
            process: Process::Empty,
            attempt_cancel: Shutdown::default(),
            never_created: None,
            foreign_leaves: HashMap::new(),
            copies: HashMap::new(),
            poisoned: false,
            #[cfg(test)]
            fixture_scope: None,
        })
    }

    fn scope(&self) -> Result<ReservationScope, Error> {
        #[cfg(test)]
        if let Some(scope) = &self.fixture_scope {
            return Ok(scope.clone());
        }
        self.scope_with(leaf::verify_cgroup_root)
    }

    fn scope_with(
        &self,
        mut verify_root: impl FnMut(&File, &File) -> Result<(), Error>,
    ) -> Result<ReservationScope, Error> {
        if self.poisoned {
            return Err(Error::Stale);
        }
        let attested = self.enrolled.owner_scope()?;
        let owner = attested.identity();
        let mut scope = self.enrolled.journal_scope()?;
        let pid = rustix::process::getpid();
        let actual = pid_directory(&self.procfs, pid).map_err(|_| Error::Stale)?;
        let stat = read_stat(&actual).map_err(|_| Error::Stale)?;
        let image = object_id(
            process::held(&actual, "exe", OFlags::PATH)
                .map_err(|_| Error::Stale)?
                .as_fd(),
        )
        .map_err(|_| Error::Stale)?;
        check_namespaces(&actual, &owner).map_err(|_| Error::Stale)?;
        if scope.invocation != owner.service.id
            || owner.actor.process != birth_id(pid_u32(pid).map_err(|_| Error::Stale)?, stat.start)
            || owner.actor.image.volume != image.device
            || owner.actor.image.file != u128::from(image.inode).to_le_bytes()
            || scope.boot != owner.boot
            || scope.boot != process::boot_id(&self.procfs).map_err(|_| Error::Stale)?
            || scope.pid_namespace == 0
            || u128::from(scope.pid_namespace).to_le_bytes() != owner.pid_namespace
            || u128::from(scope.cgroup_namespace).to_le_bytes() != owner.cgroup_namespace
            || scope.policy_generation != owner.policy_generation
            || (scope.owner.uid, scope.owner.gid) != (owner.owner.uid, owner.owner.primary_gid)
        {
            return Err(Error::Stale);
        }
        scope.owner_provenance = Some(scope_digest(&owner));
        leaf::parent_with(&self.cgroup, &scope, || {
            verify_root(&self.cgroup, &self.procfs)
        })?;
        process::credentials(&actual, &owner, false).map_err(|_| Error::Stale)?;
        let actual_ids = (
            rustix::process::getuid().as_raw(),
            rustix::process::getgid().as_raw(),
        );
        if actual_ids != (scope.owner.uid, scope.owner.gid) {
            return Err(Error::Stale);
        }
        Ok(ReservationScope {
            journal: scope,
            owner: attested,
        })
    }

    fn current(&self, attempt: AttemptId) -> Option<&Current> {
        match &self.process {
            Process::Child(current) if current.binding.attempt == attempt => Some(current),
            _ => None,
        }
    }

    fn current_mut(&mut self, attempt: AttemptId) -> Option<&mut Current> {
        match &mut self.process {
            Process::Child(current) if current.binding.attempt == attempt => Some(current),
            _ => None,
        }
    }

    fn leaf_key<T>(
        &self,
        scope: &Scope,
        leaf: &File,
        name: &str,
        limits: Limits,
        permit: &T,
        gate: Gate<'_>,
    ) -> Result<LeafKey, Error> {
        leaf::validate(
            &self.cgroup,
            &self.procfs,
            scope,
            (leaf, name, limits),
            |hierarchy| self.enrolled.resources(name, hierarchy, gate.child()),
            permit,
            gate,
        )
    }

    fn create_leaf_with(
        &mut self,
        scope: &Scope,
        name: &str,
        limits: Limits,
        mut verify_root: impl FnMut(&File, &File) -> Result<(), Error>,
    ) -> LeafCreation<Leaf> {
        let Ok(permit) = self.enrolled.permit() else {
            return LeafCreation::NeverCreated;
        };
        let Ok(actual) = self.scope_with(&mut verify_root) else {
            return LeafCreation::NeverCreated;
        };
        if actual.journal != *scope || !leaf::attempt_name(name) {
            return LeafCreation::NeverCreated;
        }
        let Ok(parent) = leaf::parent_with(&self.cgroup, scope, || {
            verify_root(&self.cgroup, &self.procfs)
        }) else {
            return LeafCreation::NeverCreated;
        };
        match leaf::create(&parent, name) {
            Ok(()) => {}
            Err(Errno::EXIST) => return LeafCreation::Collision,
            Err(Errno::INTR | Errno::IO) => return LeafCreation::Unknown,
            Err(_) => return LeafCreation::NeverCreated,
        }
        let Ok(fd) = leaf::open_dir(&parent, name) else {
            return LeafCreation::Unknown;
        };
        let Ok(key) = self.leaf_key(scope, &fd, name, limits, &permit, Gate::Install) else {
            return LeafCreation::Unknown;
        };
        let leaf = Leaf::with_foreign(
            name,
            fd,
            key,
            actual,
            foreign_flag(&mut self.foreign_leaves, name, key.directory),
        );
        if leaf.foreign() || leaf.check_empty_no_member().ok() != Some(true) {
            return LeafCreation::Unknown;
        }
        LeafCreation::Bound(leaf, key)
    }

    fn verify_current(&self, current: &Current, owner: &ScopeIdentity) -> Result<(), Error> {
        let birth = current.birth.as_ref().ok_or(Error::Stale)?;
        birth
            .check(&current.child, owner)
            .map_err(|_| Error::Stale)?;
        current
            .leaf
            .rebind(&self.cgroup, &self.procfs, &current.leaf.scope.journal)?;
        if current.leaf.members(Some(birth.key().pid)).ok() != Some(Members::Exact)
            || current.leaf.foreign()
        {
            return Err(Error::Stale);
        }
        birth.check(&current.child, owner).map_err(|_| Error::Stale)
    }

    fn workload(
        &self,
        current: &Current,
        owner: &ScopeIdentity,
        stage: ImageStage,
    ) -> Result<Option<ExecIdentity>, Error> {
        let birth = current.birth.as_ref().ok_or(Error::Stale)?;
        let Some(observed) = self.enrolled.observe_workload(birth)? else {
            return Ok(None);
        };
        let (expected, closure) = match stage {
            ImageStage::BeforeReady | ImageStage::AfterReady => {
                (&current.assets.bootstrap, current.assets.bootstrap_closure)
            }
            ImageStage::Qemu => (&current.assets.pinned.image, current.assets.qemu_closure),
        };
        let image = object_id(expected.as_fd()).map_err(|_| Error::Stale)?;
        if birth.image().ok() != Some(image)
            || observed.process != birth.key()
            || observed.policy != owner.workload_policy
            || observed.loaded_closure != closure
        {
            return Err(Error::Stale);
        }
        let filtered = stage != ImageStage::BeforeReady;
        if filtered && observed.qualifier_filter != Some(QUALIFIER_POLICY_SHA256) {
            return Err(Error::Stale);
        }
        let creds =
            process::credentials(birth.directory(), owner, filtered).map_err(|_| Error::Stale)?;
        if stage == ImageStage::Qemu {
            let stdio = current.stdio.as_ref().ok_or(Error::Stale)?;
            if birth.object("fd/0").ok() != Some(stdio.qmp)
                || birth.object("fd/1").ok() != Some(stdio.qmp)
                || !bios_matches(
                    stdio.bios,
                    birth.object("fd/3").ok(),
                    observed.consumed_bios,
                )
            {
                return Err(Error::Stale);
            }
        }
        self.verify_current(current, owner)?;
        Ok(Some(ExecIdentity {
            process: birth.key(),
            uids: [creds.uids[0]; 3],
            gids: [creds.gids[0]; 3],
            image: current.assets.plan.qemu,
        }))
    }

    fn prepare_launch(
        &self,
        assets: &Assets,
        scope: &Scope,
        leaf: &Leaf,
        worker: WorkerBinding,
    ) -> Result<(PreparedExec, LaunchIo), Error> {
        let (channel, child, cookie) = BootstrapChannel::pair().map_err(|_| Error::Stale)?;
        let (qmp_actor, qmp_peer) = UnixStream::pair().map_err(|_| Error::Stale)?;
        let (stderr_read, stderr_write) = io::pipe().map_err(|_| Error::Stale)?;
        fs::fcntl_setfl(&stderr_write, OFlags::NONBLOCK).map_err(|_| Error::Stale)?;
        let (stderr_read, stderr_write) = (stderr_read.into(), OwnedFd::from(stderr_write));
        let identify = |fd| object_id(fd).map_err(|_| Error::Stale);
        let qmp = identify(qmp_peer.as_fd())?;
        let bios = identify(assets.pinned.firmware.as_fd())?;
        let pins = QualifierPins {
            qemu: identify(assets.pinned.image.as_fd())?,
            qmp,
            stderr: identify(stderr_write.as_fd())?,
            bios,
        };
        let manifest = Manifest::qualifier(&pins).map_err(|_| Error::Stale)?;
        let plan =
            serde_json::to_vec(&(&assets.plan, scope, leaf.key, cookie, qmp.inode, qmp.mount))
                .map_err(|_| Error::Invalid)?;
        let binding = WireBinding {
            role: Role::Qualifier,
            attempt: worker.attempt.0,
            challenge: worker.challenge,
            generation: worker.generation,
            plan_digest: Sha256::digest(plan).into(),
        };
        let setup = Session::new(Layout::Qualifier, binding).map_err(|_| Error::Stale)?;
        let remap = RemapPlan::new(&[
            RemapEntry {
                destination: 0,
                access: Access::ReadWrite,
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
        .map_err(|_| Error::Invalid)?;
        let argv = std::iter::once("qemu-system-x86_64")
            .chain(super::Launch::<File>::ARGS.iter().copied())
            .map(CString::new)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| Error::Invalid)?;
        let enrollment = Enrollment {
            binding,
            manifest,
            actor: rustix::process::getpid(),
            child_cookie: cookie,
            owner: ids(scope),
            argv,
            envp: Vec::new(),
        };
        let (bootstrap_args, bootstrap_env) = (
            vec![c"arxd".to_owned(), c"--linux-test-bootstrap".to_owned()],
            Vec::new(),
        );
        #[cfg(test)]
        let (bootstrap_args, bootstrap_env) = self
            .enrolled
            .bootstrap_fixture_env(&enrollment, &pins)
            .map_or((bootstrap_args, bootstrap_env), |env| {
                tests::delegated::bootstrap_args(env)
            });
        let exec = PreparedExec::new(
            assets.bootstrap.as_fd(),
            bootstrap_args,
            bootstrap_env,
            &remap,
            &[child.as_fd(), self.null.as_fd(), self.null.as_fd()],
        )
        .map_err(|_| Error::Stale)?;
        self.enrolled.stage_bootstrap(enrollment)?;
        Ok((
            exec,
            LaunchIo {
                channel,
                setup,
                qmp_actor,
                qmp_peer,
                qmp,
                bios,
                stderr_read,
                stderr_write,
            },
        ))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ImageStage {
    BeforeReady,
    AfterReady,
    Qemu,
}

fn foreign_leaf_key(name: &str, directory: DirectoryKey) -> ForeignLeafKey {
    (
        name.to_owned(),
        directory.mount,
        directory.device,
        directory.inode,
    )
}

fn foreign_flag(
    leaves: &mut HashMap<ForeignLeafKey, Arc<AtomicBool>>,
    name: &str,
    directory: DirectoryKey,
) -> Arc<AtomicBool> {
    leaves
        .entry(foreign_leaf_key(name, directory))
        .or_default()
        .clone()
}

fn clear_foreign_flag(
    leaves: &mut HashMap<ForeignLeafKey, Arc<AtomicBool>>,
    name: &str,
    directory: DirectoryKey,
) {
    leaves.remove(&foreign_leaf_key(name, directory));
}

fn retire_attempt_foreign_flags(
    leaves: &mut HashMap<ForeignLeafKey, Arc<AtomicBool>>,
    attempt: AttemptId,
) {
    let leaf_name = attempt.leaf();
    leaves.retain(|(name, _, _, _), _| *name != leaf_name);
}

fn scope_digest(scope: &ScopeIdentity) -> Digest {
    let mut digest = Sha256::new();
    for id in [
        scope.enrollment,
        scope.issuer_epoch,
        scope.service.id,
        scope.service.process,
        scope.actor.id,
        scope.actor.process,
        scope.boot,
        scope.pid_namespace,
        scope.user_namespace,
        scope.cgroup_namespace,
        scope.mount_namespace,
        scope.writer_epoch,
        scope.owner.peer,
        scope.owner.session,
    ] {
        digest.update(id);
    }
    for image in [scope.service.image, scope.actor.image] {
        digest.update(image.volume.to_le_bytes());
        digest.update(image.file);
    }
    digest.update(scope.owner.uid.to_le_bytes());
    digest.update(scope.owner.primary_gid.to_le_bytes());
    digest.update(scope.policy_generation.to_le_bytes());
    digest.update(scope.workload_policy);
    digest.finalize().into()
}

fn ids(scope: &Scope) -> OwnerIds {
    OwnerIds {
        uid: rustix::process::Uid::from_raw(scope.owner.uid),
        gid: rustix::process::Gid::from_raw(scope.owner.gid),
    }
}

fn matches_asset(enrolled: &EnrolledAsset<'_>, asset: Asset) -> bool {
    let Ok(actual) = object_id(enrolled.anchor.as_fd()) else {
        return false;
    };
    (actual.device, actual.inode) == (asset.file.device, asset.file.inode)
        && enrolled.pin
            == (ArtifactPin {
                size: asset.size,
                sha256: asset.sha256,
            })
        && enrolled.verity_sha256 == asset.verity_sha256
}

impl Assets {
    fn duplicate(&self) -> io::Result<Self> {
        Ok(Self {
            pinned: PinnedAssets {
                image: self.pinned.image.try_clone()?,
                firmware: self.pinned.firmware.try_clone()?,
                image_identity: self.pinned.image_identity,
            },
            bootstrap: self.bootstrap.try_clone()?,
            bootstrap_closure: self.bootstrap_closure,
            qemu_closure: self.qemu_closure,
            distribution: self.distribution,
            plan: self.plan.clone(),
            copy: Arc::clone(&self.copy),
        })
    }
}

impl Current {
    fn contain_child(&self, birth: &Birth, owner: &ScopeIdentity) {
        if birth.check(&self.child, owner).is_ok() {
            let _ = pidfd_send_signal(self.child.pidfd(), Signal::KILL);
        }
    }

    fn matches_scope(&self, scope: &ReservationScope) -> bool {
        self.leaf.scope == *scope
    }

    fn transports_closed(&self) -> bool {
        self.stdio.is_none()
            && matches!(self.bootstrap, Bootstrap::Closed)
            && self
                .worker
                .as_ref()
                .is_none_or(|worker| worker.task.is_finished())
    }

    fn close(&mut self) {
        self.bootstrap = Bootstrap::Closed;
        self.stdio = None;
        self.cancel.cancel();
        if let Some(worker) = &self.worker {
            worker.task.abort();
        }
    }
}
impl<E: InstalledQualifier> SupervisorQualifierHost for NativeQualifierHost<E> {
    type Assets = Assets;
    type Leaf = Leaf;
    type Child = AttemptId;

    fn attest_scope(&mut self) -> Result<Scope, Error> {
        let _permit = self.enrolled.permit().map_err(|_| Error::Stale)?;
        self.scope().map(|scope| scope.journal)
    }

    fn bind_cancel(&mut self, cancel: Shutdown) {
        self.attempt_cancel = cancel;
    }

    fn pin_assets(&mut self, plan: &Plan) -> Result<Assets, Error> {
        let _permit = self.enrolled.permit().map_err(|_| Error::Stale)?;
        let enrolled = self.enrolled.assets(plan)?;
        if !matches_asset(&enrolled.qemu.enrolled(), plan.qemu)
            || !matches_asset(&enrolled.bios.enrolled(), plan.bios)
            || enrolled.bootstrap_closure == [0; 32]
            || enrolled.qemu_closure == [0; 32]
            || enrolled.runtime_generation != plan.runtime_generation
            || enrolled.firmware_generation != plan.firmware_generation
        {
            return Err(Error::Stale);
        }
        let pinned = PinnedAssets::verify_held(
            (
                enrolled.qemu.file.try_clone().map_err(|_| Error::Stale)?,
                enrolled.qemu.enrolled(),
            ),
            (
                enrolled.bios.file.try_clone().map_err(|_| Error::Stale)?,
                enrolled.bios.enrolled(),
            ),
        )
        .map_err(|_| Error::Stale)?;
        let bootstrap = enrolled
            .bootstrap
            .file
            .try_clone()
            .map_err(|_| Error::Stale)?;
        if object_id(bootstrap.as_fd()).ok() == object_id(pinned.image.as_fd()).ok()
            || check_held(&bootstrap, &enrolled.bootstrap.enrolled()).is_none()
            || !enrolled
                .bootstrap
                .pin
                .verify(from_start(&bootstrap), super::MAX_IMAGE)
                .unwrap_or(false)
        {
            return Err(Error::Stale);
        }
        let copy = Arc::new(());
        self.copies.retain(|_, weak| weak.strong_count() > 0);
        self.copies.insert(plan.attempt.0, Arc::downgrade(&copy));
        Ok(Assets {
            pinned,
            bootstrap,
            bootstrap_closure: enrolled.bootstrap_closure,
            qemu_closure: enrolled.qemu_closure,
            plan: plan.clone(),
            distribution: enrolled.distribution,
            copy,
        })
    }

    fn create_leaf(&mut self, scope: &Scope, name: &str, limits: Limits) -> LeafCreation<Leaf> {
        self.create_leaf_with(scope, name, limits, leaf::verify_cgroup_root)
    }

    fn bind_leaf(
        &mut self,
        scope: &Scope,
        name: &str,
        expected: Option<LeafKey>,
    ) -> LeafBinding<Leaf> {
        self.bind_leaf_inner(scope, name, expected)
            .unwrap_or(LeafBinding::Unknown)
    }

    fn clone_gated(
        &mut self,
        leaf: &Leaf,
        assets: &Assets,
        binding: WorkerBinding,
        deadline: Instant,
    ) -> Spawn<AttemptId> {
        if !matches!(self.process, Process::Empty) {
            return Spawn::Unknown;
        }
        let prepared = (|| {
            let permit = self.enrolled.permit().ok()?;
            let actual = self.scope().ok()?;
            let scope = &actual.journal;
            if actual != leaf.scope
                || assets.plan.binding() != binding
                || binding.attempt.leaf() != leaf.name
                || !scope.binds(leaf.key, assets.plan.limits)
                || self
                    .leaf_key(
                        scope,
                        &leaf.fd,
                        &leaf.name,
                        leaf.key.limits,
                        &permit,
                        Gate::BeforeBirth,
                    )
                    .ok()
                    != Some(leaf.key)
                || leaf.check_empty_no_member().ok() != Some(true)
            {
                return None;
            }
            let target = leaf.target().ok()?;
            let held_leaf = leaf.duplicate().ok()?;
            let assets = assets.duplicate().ok()?;
            let (exec, io) = self.prepare_launch(&assets, scope, leaf, binding).ok()?;
            let watch = WatchSlot::new(
                binding.attempt,
                self.procfs.try_clone().ok()?,
                leaf.foreign_flag(),
            );
            self.enrolled
                .arm_watchdog(binding, &leaf.fd, Arc::clone(&watch), deadline)
                .ok()?;
            let cancelled = self.attempt_cancel.cancel_state();
            if *cancelled || Instant::now() >= deadline {
                return None;
            }
            let outcome =
                watch.before_birth(deadline, || spawn(&target, &exec, binding.attempt.0))?;
            // PreparedExec owns a child socket duplicate. It must disappear
            // before the actor waits for Ready or expects EOF on cancellation.
            drop(exec);
            Some((
                outcome,
                held_leaf,
                assets,
                io,
                watch,
                (scope.boot, scope.pid_namespace),
            ))
        })();
        let Some((outcome, leaf, assets, io, watch, namespace)) = prepared else {
            if !leaf.foreign() {
                self.never_created = Some(binding.attempt);
            }
            return Spawn::NeverCreated;
        };
        let spawned = self.record_spawn(outcome, binding.attempt, |child, cancel| Current {
            child,
            birth: None,
            cutoff: deadline,
            leaf,
            binding,
            assets,
            bootstrap: Bootstrap::Fresh(io),
            stdio: None,
            worker: None,
            cancel,
            receipt: None,
            wait_done: false,
            go_sent: false,
            watch,
        });
        // Even a failed arm has a real child. Keep its handle for the sole
        // waiter. The failed slot is fenced and identify must quarantine it.
        if matches!(spawned, Spawn::Child(_)) {
            self.publish_original(binding.attempt, namespace);
        }
        spawned
    }

    fn identify(&mut self, attempt: &AttemptId) -> Option<ProcessKey> {
        let _permit = self.enrolled.permit().ok()?;
        let actual = self.scope().ok()?;
        let scope = &actual.journal;
        let owner = actual.owner.identity();
        let Process::Child(current) = &mut self.process else {
            return None;
        };
        if !current.watch.active()
            || current.binding.attempt != *attempt
            || !current.matches_scope(&actual)
        {
            return None;
        }
        current
            .leaf
            .rebind(&self.cgroup, &self.procfs, scope)
            .ok()?;
        let birth = Birth::observe(
            &current.child,
            &self.procfs,
            scope,
            &owner,
            current.leaf.key.directory,
        )
        .ok()?;
        let key = birth.key();
        let members = current.leaf.members(Some(key.pid)).ok()?;
        birth.check(&current.child, &owner).ok()?;
        if current
            .birth
            .as_ref()
            .is_some_and(|previous| previous.key() != key)
        {
            return None;
        }
        // The key published right after clone must be this birth (contract 6).
        if !current
            .watch
            .arm(current.child.pidfd(), Some(key), current.cutoff)
        {
            return None;
        }
        current.birth = Some(birth);
        if members == Members::Empty {
            let _ = pidfd_send_signal(current.child.pidfd(), Signal::KILL);
            return None;
        }
        Some(key)
    }

    fn read_ready(&mut self, attempt: &AttemptId) -> Poll<Option<Ready>> {
        let result = (|| {
            let _permit = self.enrolled.permit().ok()?;
            let actual = self.scope().ok()?;
            let owner = actual.owner.identity();
            let current = self.current(*attempt)?;
            if !current.matches_scope(&actual) || self.attempt_cancel.is_cancelled() {
                return None;
            }
            self.verify_current(current, &owner).ok()?;
            let birth = current.birth.as_ref()?;
            let image = birth.image().ok()?;
            let actor_image = owner.actor.image;
            if matches!(current.bootstrap, Bootstrap::Fresh(_))
                && (image.device, u128::from(image.inode).to_le_bytes())
                    == (actor_image.volume, actor_image.file)
                && image != object_id(current.assets.bootstrap.as_fd()).ok()?
            {
                return Some(Poll::Pending);
            }
            if self
                .workload(current, &owner, ImageStage::BeforeReady)
                .ok()?
                .is_none()
            {
                return Some(Poll::Pending);
            }
            let Process::Child(current) = &mut self.process else {
                return None;
            };
            let cancelled = || self.attempt_cancel.is_cancelled();
            let result = current.poll_bootstrap(&cancelled)?;
            if matches!(result, Poll::Ready(Some(_))) {
                let confirmed = self.current(*attempt)?;
                self.workload(confirmed, &owner, ImageStage::AfterReady)
                    .ok()??;
            }
            Some(result)
        })();
        result.unwrap_or(Poll::Ready(None))
    }

    fn worker_alive(&mut self, binding: WorkerBinding) -> bool {
        let Ok(_permit) = self.enrolled.permit() else {
            return false;
        };
        match &self.process {
            Process::Empty => self.scope().is_ok(),
            Process::Unknown(_) => false,
            Process::Child(current) => {
                current.binding == binding
                    && !self.attempt_cancel.is_cancelled()
                    && self
                        .scope()
                        .is_ok_and(|scope| current.matches_scope(&scope))
            }
        }
    }

    fn issue_go(
        &mut self,
        attempt: &AttemptId,
        binding: WorkerBinding,
        deadline: Instant,
    ) -> GoDelivery {
        // Supervisor holds the cancellation read lock across this one send.
        let Ok(permit) = self.enrolled.permit() else {
            return GoDelivery::NeverSent;
        };
        let Ok(actual) = self.scope() else {
            return GoDelivery::NeverSent;
        };
        let scope = &actual.journal;
        let owner = actual.owner.identity();
        let Some(current) = self.current(*attempt) else {
            return GoDelivery::NeverSent;
        };
        let Some(birth) = current.birth.as_ref() else {
            return GoDelivery::NeverSent;
        };
        if binding != current.binding
            || !current.matches_scope(&actual)
            || deadline != current.cutoff
            || self.verify_current(current, &owner).is_err()
            || self
                .leaf_key(
                    scope,
                    &current.leaf.fd,
                    &current.leaf.name,
                    current.leaf.key.limits,
                    &permit,
                    Gate::AfterBirth(birth),
                )
                .ok()
                != Some(current.leaf.key)
            || !self
                .workload(current, &owner, ImageStage::AfterReady)
                .is_ok_and(|evidence| evidence.is_some())
        {
            return GoDelivery::NeverSent;
        }
        let Process::Child(current) = &mut self.process else {
            return GoDelivery::NeverSent;
        };
        let Bootstrap::Ready(go) = std::mem::replace(&mut current.bootstrap, Bootstrap::Closed)
        else {
            return GoDelivery::NeverSent;
        };
        if !current.watch.active() || Instant::now() >= deadline {
            return GoDelivery::NeverSent;
        }
        let wait = ChannelWait::new(deadline.into_std(), &|| false).immediate();
        let result = go.send_go(&wait, || {
            let _held = &permit;
            current
                .leaf
                .rebind(&self.cgroup, &self.procfs, scope)
                .map_err(|_| invalid())?;
            let birth = current.birth.as_ref().ok_or_else(invalid)?;
            if current.leaf.members(Some(birth.key().pid))? != Members::Exact
                || current.leaf.foreign()
                || !current.watch.active()
                || Instant::now() >= deadline
            {
                return Err(invalid());
            }
            birth.check(&current.child, &owner)
        });
        current.go_sent = result.is_ok();
        if result.is_ok() {
            GoDelivery::Sent
        } else {
            GoDelivery::Unknown
        }
    }

    fn observe_exec(&mut self, attempt: &AttemptId) -> Poll<Option<ExecIdentity>> {
        let observed = (|| {
            let permit = self.enrolled.permit().ok()?;
            let actual = self.scope().ok()?;
            let scope = &actual.journal;
            let owner = actual.owner.identity();
            let current = self.current(*attempt)?;
            if !current.go_sent
                || !current.matches_scope(&actual)
                || self.attempt_cancel.is_cancelled()
                || Instant::now() >= current.cutoff
            {
                return None;
            }
            self.verify_current(current, &owner).ok()?;
            let birth = current.birth.as_ref()?;
            if birth.image().ok()? == object_id(current.assets.bootstrap.as_fd()).ok()? {
                return Some(Poll::Pending);
            }
            if self
                .leaf_key(
                    scope,
                    &current.leaf.fd,
                    &current.leaf.name,
                    current.leaf.key.limits,
                    &permit,
                    Gate::AfterBirth(birth),
                )
                .ok()?
                != current.leaf.key
            {
                return None;
            }
            Some(match self.workload(current, &owner, ImageStage::Qemu) {
                Ok(None) => Poll::Pending,
                Ok(Some(exec)) => Poll::Ready(Some(exec)),
                Err(_) => Poll::Ready(None),
            })
        })();
        observed.unwrap_or(Poll::Ready(None))
    }

    fn handoff_qmp(
        &mut self,
        attempt: &AttemptId,
        binding: WorkerBinding,
        deadline: Instant,
    ) -> Result<(), Error> {
        if !matches!(self.observe_exec(attempt), Poll::Ready(Some(_))) {
            return Err(Error::Stale);
        }
        let runtime = self.runtime.clone();
        let current = self.current_mut(*attempt).ok_or(Error::Stale)?;
        if current.binding != binding || current.cutoff != deadline || current.worker.is_some() {
            return Err(Error::Stale);
        }
        let peer = current.stdio.as_mut().ok_or(Error::Stale)?.take_qmp()?;
        peer.set_nonblocking(true).map_err(|_| Error::Stale)?;
        let distribution = current.assets.distribution;
        let cancel = current.cancel.clone();
        let (sender, result) = tokio::sync::oneshot::channel();
        let task = runtime.spawn(async move {
            let report = match tokio::net::UnixStream::from_std(peer) {
                Ok(peer) => observe_prelaunch(binding, peer, distribution, &cancel, deadline).await,
                Err(_) => WorkerReport {
                    binding,
                    completed: Instant::now(),
                    result: Err(ChannelError::Closed),
                },
            };
            let _ = sender.send(report);
        });
        current.worker = Some(Observation { result, task });
        Ok(())
    }

    fn worker_report(&mut self, binding: WorkerBinding) -> WorkerPoll {
        let Some(worker) = self
            .current_mut(binding.attempt)
            .filter(|current| current.binding == binding)
            .and_then(|current| current.worker.as_mut())
        else {
            return WorkerPoll::Lost;
        };
        match worker.result.try_recv() {
            Ok(report) => WorkerPoll::Report(report),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty) => WorkerPoll::Pending,
            Err(tokio::sync::oneshot::error::TryRecvError::Closed) => WorkerPoll::Lost,
        }
    }

    fn close_channels(&mut self, binding: WorkerBinding, _: Option<&AttemptId>) {
        if let Some(current) = self
            .current_mut(binding.attempt)
            .filter(|current| current.binding == binding)
        {
            current.close();
        }
    }

    fn kill_leaf(&mut self, leaf: &Leaf, exact: ProcessKey) -> Result<Kill, Error> {
        let _permit = self.enrolled.permit().map_err(|_| Error::Stale)?;
        let actual = self.scope()?;
        let scope = &actual.journal;
        let owner = actual.owner.identity();
        let current = self.current(exact.attempt).ok_or(Error::Stale)?;
        let birth = current
            .birth
            .as_ref()
            .filter(|birth| birth.key() == exact)
            .ok_or(Error::Stale)?;
        if !current.matches_scope(&actual)
            || leaf.key.directory != exact.leaf
            || leaf.key != current.leaf.key
        {
            return Err(Error::Stale);
        }
        leaf.rebind(&self.cgroup, &self.procfs, scope)?;
        let members = leaf.members(Some(exact.pid)).map_err(|_| Error::Stale)?;
        if leaf.foreign() {
            current.contain_child(birth, &owner);
            return Ok(Kill::ForeignMembership);
        }
        match members {
            Members::Empty if !live(&current.child).map_err(|_| Error::Stale)? => {
                Ok(Kill::UncertainCause)
            }
            Members::Foreign | Members::Empty => {
                leaf.mark_foreign();
                current.contain_child(birth, &owner);
                Ok(Kill::ForeignMembership)
            }
            Members::Exact => {
                let exclusive = birth.check(&current.child, &owner).is_ok()
                    && self.enrolled.termination_isolated(birth);
                // Recheck original PID object and membership just before the
                // fenced group write. Death in this window loses kill credit.
                let latest = leaf.members(Some(exact.pid)).map_err(|_| Error::Stale)?;
                if leaf.foreign() {
                    current.contain_child(birth, &owner);
                    return Ok(Kill::ForeignMembership);
                }
                if latest != Members::Exact {
                    if !live(&current.child).map_err(|_| Error::Stale)? {
                        return Ok(Kill::UncertainCause);
                    }
                    leaf.mark_foreign();
                    current.contain_child(birth, &owner);
                    return Ok(Kill::ForeignMembership);
                }
                if birth.check(&current.child, &owner).is_err() {
                    return Ok(Kill::UncertainCause);
                }
                leaf.kill().map_err(|_| Error::Stale)?;
                Ok(if exclusive {
                    Kill::Expected
                } else {
                    Kill::UncertainCause
                })
            }
        }
    }

    fn foreign_membership(&self, leaf: &Leaf) -> bool {
        leaf.foreign()
    }

    fn ready_for_start(&self) -> bool {
        !self.poisoned && matches!(self.process, Process::Empty)
    }

    fn try_reap(&mut self, attempt: &AttemptId) -> Wait {
        if let Some(current) = self.current(*attempt)
            && current.leaf.foreign()
            && current.receipt.is_none()
            && let Some(birth) = &current.birth
            && let Ok(_permit) = self.enrolled.permit()
            && let Ok(scope) = self.scope()
            && current.matches_scope(&scope)
        {
            current.contain_child(birth, &scope.owner.identity());
        }
        self.current_mut(*attempt)
            .map_or(Wait::LostCustody, |current| {
                // The watchdog's reap exclusion: while it samples, the original cannot be
                // reaped and its PID cannot be reused (contract 6).
                let watch = Arc::clone(&current.watch);
                let Some(_exclusion) = watch.try_exclude() else {
                    return Wait::Pending;
                };
                let Some(birth) = &current.birth else {
                    // A successful clone returned an original waitable handle
                    // even when identity classification failed. Keep polling on
                    // Pending or retryable errors; only consumed terminal status
                    // or definitive ECHILD finishes waiting.
                    return match current
                        .child
                        .wait(HostInstant::now() + Duration::from_millis(1))
                    {
                        Ok(WaitOutcome::Pending) => Wait::Pending,
                        Ok(
                            WaitOutcome::Exited(_)
                            | WaitOutcome::Killed(_)
                            | WaitOutcome::Dumped(_)
                            | WaitOutcome::Unknown,
                        ) => {
                            current.wait_done = true;
                            Wait::ConsumedUnidentifiable
                        }
                        Ok(WaitOutcome::LostCustody | WaitOutcome::NeverCreated) => {
                            current.wait_done = true;
                            Wait::LostCustody
                        }
                        Err(_) => Wait::Error,
                    };
                };
                reap_child(
                    &mut current.child,
                    birth.key(),
                    &mut current.receipt,
                    &mut current.wait_done,
                )
            })
    }

    fn populated(&mut self, leaf: &Leaf, occupancy: LeafOccupancy) -> Option<bool> {
        let _permit = self.enrolled.permit().ok()?;
        let actual = self.scope().ok()?;
        if leaf.scope != actual {
            return None;
        }
        if occupancy == LeafOccupancy::ReapedChild
            && let Process::Child(current) = &self.process
            && current.leaf.key == leaf.key
            && !current.transports_closed()
        {
            return None;
        }
        leaf.rebind(&self.cgroup, &self.procfs, &actual.journal)
            .ok()?;
        let members = if occupancy == LeafOccupancy::NoAuthorizedMember {
            leaf.members(None).ok()?
        } else if let Process::Child(current) = &self.process
            && current.leaf.key == leaf.key
        {
            let pid = if current.receipt.is_some() {
                None
            } else {
                Some(current.birth.as_ref()?.key().pid)
            };
            leaf.members(pid).ok()?
        } else {
            leaf.members(None).ok()?
        };
        if leaf.foreign() {
            return None;
        }
        let populated = leaf.populated().ok()?;
        if populated && occupancy == LeafOccupancy::NoAuthorizedMember {
            leaf.mark_foreign();
            return Some(true);
        }
        match (populated, members) {
            (false, Members::Empty) => Some(false),
            (true, _) => Some(true),
            _ => None,
        }
    }

    fn retire_quarantined(&mut self, attempt: AttemptId) {
        if let Process::Child(current) = &mut self.process
            && current.binding.attempt == attempt
            && (current.receipt.is_some() || current.wait_done)
        {
            current.close();
            if current.transports_closed() {
                current.watch.retire();
                self.process = Process::Empty;
            }
        }
        if !matches!(&self.process, Process::Child(current) if current.binding.attempt == attempt) {
            retire_attempt_foreign_flags(&mut self.foreign_leaves, attempt);
        }
    }

    fn classify_process(&mut self, scope: &Scope, key: ProcessKey) -> ProcessState {
        let Some(current) = self
            .current(key.attempt)
            .filter(|child| child.leaf.scope.journal == *scope)
        else {
            return ProcessState::Unknown;
        };
        if current.birth.as_ref().map(Birth::key) != Some(key) {
            return ProcessState::Collision;
        }
        match live(&current.child) {
            Ok(true) => ProcessState::Live,
            Ok(false) if current.receipt.is_some() => ProcessState::Absent,
            Ok(false) | Err(_) => ProcessState::Unknown,
        }
    }

    fn prove_no_spawn(&mut self, attempt: AttemptId) -> bool {
        self.never_created == Some(attempt) && matches!(self.process, Process::Empty)
    }

    fn reconcile_holds(&mut self, original: &Scope, current: &Scope, plan: &Plan) -> bool {
        let Ok(_permit) = self.enrolled.permit() else {
            return false;
        };
        let holds_none = Self::holds_none(&mut self.copies, &self.process, plan.attempt);
        self.can_access_anchors(original, current)
            && self
                .enrolled
                .reconcile_anchors(original, current, plan, holds_none)
                .is_ok()
    }

    fn release_holds(
        &mut self,
        original: &Scope,
        current: &Scope,
        plan: &Plan,
        assets: &mut Option<Assets>,
    ) -> bool {
        let Ok(_permit) = self.enrolled.permit() else {
            return false;
        };
        if !self.can_access_anchors(original, current) {
            return false;
        }
        match &self.process {
            Process::Unknown(_) => return false,
            Process::Child(current)
                if current.binding.attempt != plan.attempt
                    || current.leaf.scope.journal != *original
                    || current.leaf.foreign()
                    || current.receipt.is_none()
                    || !current.transports_closed() =>
            {
                return false;
            }
            _ => {}
        }
        // Contract 4 (a): close both copies and clear `Current` first, then forward the
        // release stating what is held. A refused release leaves nothing open, and a retry
        // meets the same case again.
        if let Process::Child(child) = &self.process {
            child.watch.retire();
        }
        *assets = None;
        self.process = Process::Empty;
        let holds_none = Self::holds_none(&mut self.copies, &self.process, plan.attempt);
        if self
            .enrolled
            .release_anchors(original, current, plan, holds_none)
            .is_err()
        {
            return false;
        }
        self.never_created = None;
        true
    }

    fn remove_if_same_empty(&mut self, scope: &Scope, name: &str, key: LeafKey) -> bool {
        self.remove_if_same_empty_inner(scope, name, key) == Some(true)
    }
}

impl<E: InstalledQualifier> NativeQualifierHost<E> {
    fn bind_leaf_inner(
        &mut self,
        scope: &Scope,
        name: &str,
        expected: Option<LeafKey>,
    ) -> Result<LeafBinding<Leaf>, Error> {
        let permit = self.enrolled.permit().map_err(|_| Error::Stale)?;
        let actual = self.scope()?;
        if actual.journal != *scope || !leaf::attempt_name(name) {
            return Err(Error::Stale);
        }
        let parent = leaf::parent(&self.cgroup, &self.procfs, scope)?;
        let fd = match leaf::open_dir(&parent, name) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(LeafBinding::Missing),
            Err(_) => return Err(Error::Stale),
        };
        let Some(key) = expected else {
            return Ok(LeafBinding::Collision);
        };
        if leaf::key(&fd)? != key.directory {
            return Ok(LeafBinding::Collision);
        }
        let leaf = Leaf::with_foreign(
            name,
            fd,
            key,
            actual,
            foreign_flag(&mut self.foreign_leaves, name, key.directory),
        );
        // Latch any foreign, oversized, or populated membership before resource validation.
        if leaf.foreign() || leaf.check_empty_no_member().ok() != Some(true) {
            return Err(Error::Stale);
        }
        let observed = self.leaf_key(
            scope,
            &leaf.fd,
            name,
            key.limits,
            &permit,
            Gate::BeforeBirth,
        )?;
        if observed != key {
            return Err(Error::Stale);
        }
        // Restart cannot invent parentage for a surviving numeric PID.
        if leaf.check_empty_no_member().ok() == Some(true) {
            Ok(LeafBinding::Exact(leaf))
        } else {
            Err(Error::Stale)
        }
    }

    fn remove_if_same_empty_inner(
        &mut self,
        scope: &Scope,
        name: &str,
        key: LeafKey,
    ) -> Option<bool> {
        let _permit = self.enrolled.permit().ok()?;
        let actual = self.scope().ok()?;
        if actual.journal != *scope {
            return None;
        }
        let parent = leaf::parent(&self.cgroup, &self.procfs, scope).ok()?;
        if !leaf::attempt_name(name) || key.cpu_policy.is_none() {
            return None;
        }
        let fd = match leaf::open_dir(&parent, name) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => {
                clear_foreign_flag(&mut self.foreign_leaves, name, key.directory);
                return Some(true);
            }
            Err(_) => return None,
        };
        let leaf = Leaf::with_foreign(
            name,
            fd,
            key,
            actual,
            foreign_flag(&mut self.foreign_leaves, name, key.directory),
        );
        if leaf.foreign() {
            return None;
        }
        leaf.rebind(&self.cgroup, &self.procfs, scope).ok()?;
        if leaf.check_empty_no_member().ok() != Some(true) {
            return None;
        }
        leaf::remove(&parent, name).ok()?;
        let removed = matches!(leaf::open_dir(&parent, name), Err(Errno::NOENT));
        if removed {
            clear_foreign_flag(&mut self.foreign_leaves, name, key.directory);
        }
        Some(removed)
    }
    fn record_spawn(
        &mut self,
        outcome: SpawnOutcome<Child, UncertainSpawn>,
        attempt: AttemptId,
        ready: impl FnOnce(Child, Shutdown) -> Current,
    ) -> Spawn<AttemptId> {
        match outcome {
            SpawnOutcome::Created(child) => {
                self.process = Process::Child(Box::new(ready(child, Shutdown::default())));
                Spawn::Child(attempt)
            }
            SpawnOutcome::NeverCreated {
                mask_restore_error, ..
            } => {
                self.never_created = Some(attempt);
                self.poisoned = mask_restore_error.is_some();
                Spawn::NeverCreated
            }
            SpawnOutcome::Unknown(unknown) => {
                self.process = Process::Unknown(unknown);
                Spawn::Unknown
            }
        }
    }

    /// Every observer task of `binding` has finished (ADR 0100 X06 contract 5): the bridge
    /// drives the runtime after `Close` until this holds or its cutoff passes.
    pub(in crate::vm) fn observers_finished(&self, binding: WorkerBinding) -> bool {
        match &self.process {
            Process::Child(current) if current.binding == binding => current
                .worker
                .as_ref()
                .is_none_or(|worker| worker.task.is_finished()),
            _ => true,
        }
    }

    /// No `Current` for the attempt and no open copy of its descriptors anywhere in this actor.
    /// It borrows only the copies and the process, so the caller keeps the enrolled permit
    /// held across the answer.
    fn holds_none(
        copies: &mut HashMap<Token, Weak<()>>,
        process: &Process,
        attempt: AttemptId,
    ) -> bool {
        copies.retain(|_, weak| weak.strong_count() > 0);
        !copies.contains_key(&attempt.0)
            && !matches!(process, Process::Child(current) if current.binding.attempt == attempt)
            && !matches!(process, Process::Unknown(_))
    }

    /// Right after `clone3`, publish the original pidfd and its key into the attempt's
    /// watchdog slot. An unreadable birth leaves the slot empty; the watchdog then never
    /// writes `cgroup.kill`.
    fn publish_original(&self, attempt: AttemptId, (boot, pid_namespace): (Token, u64)) {
        let Process::Child(current) = &self.process else {
            return;
        };
        let key = (|| {
            let dir = pid_directory(&self.procfs, current.child.pid()).ok()?;
            let stat = read_stat(&dir).ok()?;
            (stat.parent == pid_u32(rustix::process::getpid()).ok()?).then_some(ProcessKey {
                attempt,
                boot,
                pid_namespace,
                pid: pid_u32(current.child.pid()).ok()?,
                start_ticks: stat.start,
                leaf: current.leaf.key.directory,
            })
        })();
        if !current
            .watch
            .arm(current.child.pidfd(), key, current.cutoff)
        {
            current.leaf.mark_foreign();
        }
    }

    fn can_access_anchors(&self, original: &Scope, current: &Scope) -> bool {
        original.valid()
            && original.owner_provenance.is_some()
            && original.host == current.host
            && (original == current || original.boot != current.boot)
            && self.scope().is_ok_and(|scope| scope.journal == *current)
            && !matches!(self.process, Process::Unknown(_))
            && (original.boot == current.boot || matches!(self.process, Process::Empty))
    }
}

impl Current {
    fn poll_bootstrap(&mut self, cancelled: &dyn Fn() -> bool) -> Option<Poll<Option<Ready>>> {
        let wait = ChannelWait::new(self.cutoff.into_std(), cancelled).immediate();
        let stage = std::mem::replace(&mut self.bootstrap, Bootstrap::Closed);
        let ready = match stage {
            Bootstrap::Fresh(io) => {
                let ready = io
                    .channel
                    .send_setup_owned(
                        io.setup,
                        &self.child,
                        ids(&self.leaf.scope.journal),
                        &[
                            self.assets.pinned.image.as_fd(),
                            io.qmp_peer.as_fd(),
                            io.stderr_write.as_fd(),
                            self.assets.pinned.firmware.as_fd(),
                        ],
                        &wait,
                    )
                    .ok()?;
                self.stdio = Some(Stdio {
                    qmp_peer: Some(io.qmp_actor),
                    qmp: io.qmp,
                    bios: io.bios,
                    _stderr: io.stderr_read,
                });
                ready
            }
            Bootstrap::AwaitReady(ready) => ready,
            Bootstrap::Ready(_) | Bootstrap::Closed => return None,
        };
        match ready.poll_ready(&wait).ok()? {
            ReadyPoll::Pending(ready) => {
                self.bootstrap = Bootstrap::AwaitReady(ready);
                Some(Poll::Pending)
            }
            ReadyPoll::Ready(go) => {
                self.bootstrap = Bootstrap::Ready(go);
                Some(Poll::Ready(Some(Ready {
                    binding: self.binding,
                    process: self.birth.as_ref()?.key(),
                    owner: self.leaf.scope.journal.owner,
                    api_version: 12,
                    policy_sha256: QUALIFIER_POLICY_SHA256,
                })))
            }
        }
    }
}

fn reap_child(
    child: &mut Child,
    process: ProcessKey,
    cached: &mut Option<Reap>,
    wait_done: &mut bool,
) -> Wait {
    if let Some(reap) = *cached {
        return Wait::Consumed(reap);
    }
    let (code, status) = match child.wait(HostInstant::now() + Duration::from_millis(1)) {
        Ok(WaitOutcome::Pending) => return Wait::Pending,
        Ok(WaitOutcome::Exited(code)) => (WaitCode::Exited, code),
        Ok(WaitOutcome::Killed(signal)) => (WaitCode::Killed, signal),
        Ok(WaitOutcome::Dumped(signal)) => (WaitCode::Dumped, signal),
        Ok(WaitOutcome::Unknown) => {
            *wait_done = true;
            return Wait::ConsumedUnidentifiable;
        }
        Ok(WaitOutcome::LostCustody | WaitOutcome::NeverCreated) => {
            *wait_done = true;
            return Wait::LostCustody;
        }
        Err(_) => return Wait::Error,
    };
    *wait_done = true;
    let Ok(status) = u8::try_from(status) else {
        return Wait::ConsumedUnidentifiable;
    };
    let reap = Reap {
        process,
        code,
        status,
    };
    *cached = Some(reap);
    Wait::Consumed(reap)
}
