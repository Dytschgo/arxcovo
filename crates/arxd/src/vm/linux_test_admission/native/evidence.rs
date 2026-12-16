//! Snapshot assembly for the native guest fence over F-3 producer seams.
//! Producers affect admission evidence only: no method returns a closure
//! fact, and every production default refuses with `GateClosed`.
#![forbid(unsafe_code)]

use std::{
    ffi::CString,
    fs::File,
    io::{self, Read},
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::fs::FileExt,
    },
    sync::Arc,
};

use rustix::fs::{self as rfs, AtFlags, Mode, OFlags};

use super::super::{
    Binding, BootSubject, ChannelCustody, Channels, Check, Child, ClockReading, Cpus, Disposition,
    EndpointBinding, FileIdentity, GuestAck, HeldImmutable, HostSample, Id, Idle, Owner,
    PausedProof, Refusal, Result, Rights, ScopeRole, Sharing, Snapshot, StorageSample, TimePair,
    VerityRole,
    network::NetworkReceipt,
    owner_custody::{
        AttemptKey, ChildClosureReceipt, EndpointObservationStage as Stage, EndpointRetirement,
    },
};
use super::{
    ClosedAttemptEvidence, GuestMedia, ReplayQuery, ReserveAttempt, ResourceCharge,
    StorageWriterGrant,
    birth::{GuestPipes, LeafMembership, Staged, classify_leaf},
    fence::{GuestWriterFence, NativeLinuxFence, Placement},
    gates::MonitorSlot,
};
use crate::{
    mcp::vm::linux_test_run::{BootIdentity, OfflineTestVm},
    service::linux_test_installed::peer::OperationContext,
    vm::{
        VmPolicy,
        linux_bootstrap::channel::SendGo,
        linux_cgroup_controls::{HeldCgroup, TRAVERSE, directory_key, open_component},
        linux_cgroup_spawn::native::CgroupLeaf,
        qemu_distribution::EnrolledLinuxDistribution,
    },
};

const CLOSED: Refusal = Refusal::GateClosed;
const DENY: Refusal = Refusal::CleanupUnconfirmed;
const HIER: Refusal = Refusal::Hierarchy;
const WRITE_FLAGS: OFlags = OFlags::WRONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const DIR_FLAGS: OFlags = OFlags::RDONLY.union(OFlags::DIRECTORY);

/// Kernel facts about the original child from the installed observer. The
/// identity and the rights proof always come from the issuer instead.
#[derive(Clone)]
pub(in crate::vm) struct ChildProbe {
    pub(in crate::vm) uids: [u32; 4],
    pub(in crate::vm) gids: [u32; 4],
    pub(in crate::vm) kvm_probe_process: Id,
    pub(in crate::vm) kvm_api: u32,
    pub(in crate::vm) affinity: Cpus,
}

/// A candidate cgroup root and leaf parent. The fence re-walks it with its
/// own descriptors and accepts it only if it reproduces the bound hierarchy.
pub(in crate::vm) struct CgroupRootCandidate {
    pub(in crate::vm) root: File,
    pub(in crate::vm) namespace: Id,
    pub(in crate::vm) path: Vec<(String, ScopeRole, Sharing)>,
}

/// Independent runtime-quiescence watchdog. A fired watchdog never re-arms.
pub(in crate::vm) trait GuestWatchdog: Send + Sync {
    fn arm(&self, deadline: TimePair) -> Result<()>;
    fn renew(&self, deadline: TimePair) -> Result<()>;
    fn fired(&self) -> bool;
}

/// Held media and launcher custody (F-3: `linux_storage::native::installed`).
pub(in crate::vm) trait GuestMediaSource: Send + Sync {
    /// The original description; the fence reads it positionally from zero.
    fn held_immutable(&self, binding: &Binding, role: VerityRole) -> Result<(HeldImmutable, File)>;
    fn birth_media(&self, binding: &Binding) -> Result<GuestMedia>;
    fn birth_media_until(&self, binding: &Binding, _: std::time::Instant) -> Result<GuestMedia> {
        self.birth_media(binding)
    }
    /// The enrolled bootstrap ELF and its fixed arguments.
    fn launcher(&self, binding: &Binding) -> Result<(File, Vec<CString>)>;
    /// R1's guest storage disposal after boot closure; true only once the
    /// original claim settlement is committed and replayable.
    fn dispose(&self, offline: &OfflineTestVm) -> Result<bool>;
}

/// Fallible external facts for admission. F-3 supplies real producers.
pub(in crate::vm) trait GuestProducers: Send + Sync {
    fn clock(&self) -> Result<ClockReading>;
    fn subject(&self, boot: &BootIdentity) -> Result<(Owner, BootSubject, VmPolicy)>;
    fn query(&self, owner: Owner, subject: &BootSubject) -> Result<ReplayQuery>;
    fn binding(&self, query: &ReplayQuery) -> Result<Binding>;
    fn reservation(&self, binding: &Binding) -> Result<ReserveAttempt>;
    fn writer(&self) -> Result<StorageWriterGrant>;
    fn host(&self, binding: &Binding) -> Result<HostSample>;
    fn idle(&self, binding: &Binding) -> Result<Idle>;
    fn storage(&self, binding: &Binding) -> Result<StorageSample>;
    fn network(&self, binding: &Binding) -> Result<NetworkReceipt>;
    fn child(&self, binding: &Binding, child: Id) -> Result<ChildProbe>;
    fn watchdog(&self, binding: &Binding) -> Result<Arc<dyn GuestWatchdog>>;
    fn media(&self) -> Result<Arc<dyn GuestMediaSource>>;
    fn cgroup_root(&self, binding: &Binding) -> Result<CgroupRootCandidate>;
    fn distribution(&self, binding: &Binding) -> Result<EnrolledLinuxDistribution>;
}

/// The production default: every external fact is unavailable.
pub(in crate::vm) struct UnavailableGuestProducers;

impl GuestProducers for UnavailableGuestProducers {
    fn clock(&self) -> Result<ClockReading> {
        Err(CLOSED)
    }
    fn subject(&self, _: &BootIdentity) -> Result<(Owner, BootSubject, VmPolicy)> {
        Err(CLOSED)
    }
    fn query(&self, _: Owner, _: &BootSubject) -> Result<ReplayQuery> {
        Err(CLOSED)
    }
    fn binding(&self, _: &ReplayQuery) -> Result<Binding> {
        Err(CLOSED)
    }
    fn reservation(&self, _: &Binding) -> Result<ReserveAttempt> {
        Err(CLOSED)
    }
    fn writer(&self) -> Result<StorageWriterGrant> {
        Err(CLOSED)
    }
    fn host(&self, _: &Binding) -> Result<HostSample> {
        Err(CLOSED)
    }
    fn idle(&self, _: &Binding) -> Result<Idle> {
        Err(CLOSED)
    }
    fn storage(&self, _: &Binding) -> Result<StorageSample> {
        Err(CLOSED)
    }
    fn network(&self, _: &Binding) -> Result<NetworkReceipt> {
        Err(CLOSED)
    }
    fn child(&self, _: &Binding, _: Id) -> Result<ChildProbe> {
        Err(CLOSED)
    }
    fn watchdog(&self, _: &Binding) -> Result<Arc<dyn GuestWatchdog>> {
        Err(CLOSED)
    }
    fn media(&self) -> Result<Arc<dyn GuestMediaSource>> {
        Err(CLOSED)
    }
    fn cgroup_root(&self, _: &Binding) -> Result<CgroupRootCandidate> {
        Err(CLOSED)
    }
    fn distribution(&self, _: &Binding) -> Result<EnrolledLinuxDistribution> {
        Err(CLOSED)
    }
}

/// Reads the original description from offset zero with `pread`, so the
/// child's shared file offset never moves.
pub(super) struct AtZero {
    file: File,
    position: u64,
}

impl AtZero {
    pub(super) fn new(file: File) -> Self {
        Self { file, position: 0 }
    }
}

impl Read for AtZero {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = self.file.read_at(buf, self.position)?;
        self.position += u64::try_from(count).map_err(io::Error::other)?;
        Ok(count)
    }
}

/// Stage-specific issuer facts the fence gathered under its own custody.
pub(super) struct Held {
    pub(super) endpoints: EndpointBinding,
    pub(super) custody: ChannelCustody,
    pub(super) child: Option<(Id, Rights)>,
    pub(super) paused: Option<PausedProof>,
    pub(super) argv: Vec<String>,
    /// The operation the child and endpoint samples were taken under (ADR 0101 A.5).
    pub(super) operation: Option<OperationContext>,
}

/// The held samples' operation is still valid: uncancelled, unrevoked, before its cutoff.
fn operation_valid(operation: Option<&OperationContext>) -> Result<()> {
    operation.map_or(Ok(()), |op| {
        op.check(std::time::Instant::now())
            .map_err(|_| Refusal::Cancelled)
    })
}

/// Assembles one stage snapshot: a freshly re-derived binding that must
/// equal the held one, then producer samples bounded by their source capture.
pub(super) fn snapshot(
    producers: &dyn GuestProducers,
    query: &ReplayQuery,
    bound: &Binding,
    stage: Check,
    held: Held,
    clock: impl Fn() -> Result<ClockReading>,
) -> Result<Snapshot> {
    operation_valid(held.operation.as_ref())?;
    let binding = producers.binding(query)?;
    if binding != *bound {
        return Err(Refusal::Binding);
    }
    // Installed producers reject capture rollback. Read the shared lower
    // bound first so even a refresh between Host and Storage cannot extend
    // the older observation's lifetime. Receipt time is only a clock check.
    let idle = producers.idle(&binding)?;
    let mut host = producers.host(&binding)?;
    let stamp = idle.source_capture;
    if stamp.monotonic > clock()?.monotonic {
        return Err(Refusal::Freshness);
    }
    let child = match held.child {
        Some((identity, rights)) => {
            let probe = producers.child(&binding, identity)?;
            host.child_affinity = Some(probe.affinity);
            Some(Child {
                identity,
                leaf: binding
                    .hierarchy
                    .scopes()
                    .last()
                    .ok_or(Refusal::Child)?
                    .directory,
                uids: probe.uids,
                gids: probe.gids,
                kvm_probe_process: probe.kvm_probe_process,
                kvm_api: probe.kvm_api,
                rights,
            })
        }
        None => None,
    };
    let peer = match stage {
        Check::Reserve | Check::Exec => None,
        Check::Resume | Check::Running => Some(child.as_ref().ok_or(Refusal::Child)?.identity),
    };
    let channels = Channels {
        qmp_endpoint: held.endpoints.monitor,
        guest_endpoint: held.endpoints.guest,
        peer,
        custody: held.custody,
        publication_disabled: true,
    };
    operation_valid(held.operation.as_ref())?;
    Ok(Snapshot {
        idle: Some(idle),
        storage: producers.storage(&binding)?,
        network: Some(producers.network(&binding)?),
        descriptors: binding.plan.descriptors.clone(),
        paused: held.paused.filter(|_| stage == Check::Resume),
        argv: held.argv,
        binding,
        host,
        stamp,
        channels,
        child,
    })
}

/// Per-attempt custody held by the original actor across operations.
pub(super) struct GuestEntry {
    pub(super) binding: Box<Binding>,
    pub(super) query: ReplayQuery,
    pub(super) endpoints: EndpointBinding,
    pub(super) cgroup_path: String,
    pub(super) record: Option<(Id, i64)>,
    pub(super) leaf: GuestLeaf,
    pub(super) placement: Placement,
    pub(super) staged: Option<Staged>,
    pub(super) go: Option<SendGo<OwnedFd>>,
    pub(super) spent: (bool, bool),
    pub(super) pipes: Option<GuestPipes>,
    pub(super) leased: Option<EndpointRetirement>,
    pub(super) receipt: Option<ChildClosureReceipt>,
    pub(super) closed: Option<ClosedAttemptEvidence>,
    pub(super) paused: Option<PausedProof>,
    /// The operation whose shared section published `paused` (ADR 0101 A.6).
    pub(super) paused_operation: Option<OperationContext>,
    pub(super) watchdog: Option<Arc<dyn GuestWatchdog>>,
    pub(super) ack: Option<GuestAck>,
    pub(super) monitor: Option<MonitorSlot>,
    pub(super) settled: Option<Disposition>,
}

impl GuestEntry {
    pub(super) fn new(
        binding: Binding,
        query: ReplayQuery,
        ends: EndpointBinding,
        leaf: GuestLeaf,
    ) -> Self {
        Self {
            binding: Box::new(binding),
            query,
            endpoints: ends,
            cgroup_path: String::new(),
            record: None,
            leaf,
            placement: Placement::Unplaced,
            staged: None,
            go: None,
            spent: (false, false),
            pipes: None,
            leased: None,
            receipt: None,
            closed: None,
            paused: None,
            paused_operation: None,
            watchdog: None,
            ack: None,
            monitor: None,
            settled: None,
        }
    }
    pub(super) fn key(&self) -> AttemptKey {
        AttemptKey::from_subject(self.binding.subject)
    }
}

/// The fence-held original leaf. Each effect first re-binds the held leaf to
/// its identity and re-resolves its name under the held parent.
pub(super) struct GuestLeaf {
    parent: File,
    leaf: File,
    name: String,
    identity: FileIdentity,
    mount: u64,
    foreign: Option<Vec<u8>>,
}

impl GuestLeaf {
    /// Requires a held cgroup2 parent (**unverified on real hardware**).
    pub(super) fn open(parent: File, name: &str, expected: FileIdentity) -> Result<Self> {
        let magic = rfs::fstatfs(&parent).map_err(|_| HIER)?.f_type;
        if magic != libc::CGROUP2_SUPER_MAGIC {
            return Err(HIER);
        }
        Self::hold(parent, name, expected)
    }

    /// Fake control files in a tempdir: the classifier and reader stay real.
    #[cfg(test)]
    pub(super) fn fake(parent: File, name: &str) -> Result<Self> {
        let leaf = open_component(&parent, name, DIR_FLAGS).map_err(|_| HIER)?;
        Self::hold(parent, name, directory_key(&leaf).map_err(|_| HIER)?.0)
    }

    fn hold(parent: File, name: &str, expected: FileIdentity) -> Result<Self> {
        let leaf = open_component(&parent, name, DIR_FLAGS).map_err(|_| HIER)?;
        let (identity, mount) = directory_key(&leaf).map_err(|_| HIER)?;
        let parent_mount = directory_key(&parent).map_err(|_| HIER)?.1;
        if identity != expected || mount != parent_mount {
            return Err(HIER);
        }
        let name = name.to_owned();
        let foreign = None;
        Ok(Self {
            parent,
            leaf,
            name,
            identity,
            mount,
            foreign,
        })
    }

    pub(super) fn identity(&self) -> FileIdentity {
        self.identity
    }
    pub(super) fn dir(&self) -> BorrowedFd<'_> {
        self.leaf.as_fd()
    }
    pub(super) fn foreign(&self) -> Option<&[u8]> {
        self.foreign.as_deref()
    }

    pub(super) fn rebind(&self) -> Result<()> {
        let held = directory_key(&self.leaf).map_err(|_| HIER)?;
        let named = open_component(&self.parent, &self.name, DIR_FLAGS)
            .and_then(|f| directory_key(&f))
            .map_err(|_| HIER)?;
        (held == (self.identity, self.mount) && named == held)
            .then_some(())
            .ok_or(HIER)
    }

    /// Rebinds, then classifies; a foreign result latches for this leaf.
    pub(super) fn classify(&mut self, child: Option<u32>) -> Result<LeafMembership> {
        if let Some(evidence) = &self.foreign {
            return Ok(LeafMembership::Foreign(evidence.clone()));
        }
        self.rebind()?;
        let membership = classify_leaf(self.leaf.as_fd(), child)?;
        if let LeafMembership::Foreign(evidence) = &membership {
            self.foreign = Some(evidence.clone());
        }
        Ok(membership)
    }

    /// `cgroup.kill` only while the original child is the sole member.
    pub(super) fn kill(&mut self, child: u32) -> Result<()> {
        if self.classify(Some(child))? != LeafMembership::Original {
            return Err(DENY);
        }
        let fd =
            rfs::openat(&self.leaf, "cgroup.kill", WRITE_FLAGS, Mode::empty()).map_err(|_| DENY)?;
        let wrote = rustix::io::write(&fd, b"1").map_err(|_| DENY)?;
        (wrote == 1).then_some(()).ok_or(DENY)
    }

    /// Best-effort removal of the empty leaf after durable settlement.
    pub(super) fn remove(&self) -> bool {
        self.rebind().is_ok()
            && rfs::unlinkat(&self.parent, self.name.as_str(), AtFlags::REMOVEDIR).is_ok()
    }

    pub(super) fn placement(&self) -> io::Result<CgroupLeaf> {
        CgroupLeaf::new(OwnedFd::from(self.leaf.try_clone()?))
    }
}

impl NativeLinuxFence {
    /// One context spans the child and endpoint samples and stays with the `Held`.
    pub(super) fn held(&self, e: &GuestEntry, stage: Check) -> Result<Held> {
        let operation = self.operation();
        let _op = self.entered()?;
        let issuer = &self.parts.issuer;
        let key = e.key();
        let (custody, child) = if stage == Check::Reserve {
            (issuer.endpoints(&e.binding, Stage::PreExec, key)?, None)
        } else {
            let Placement::Registered { identity, .. } = e.placement else {
                return Err(Refusal::Child);
            };
            let observe = if stage == Check::Exec {
                Stage::PreExec
            } else {
                Stage::Connected
            };
            let rights = Rights::InstallingOwner(Box::new(issuer.child(&e.binding, key)?));
            (
                issuer.endpoints(&e.binding, observe, key)?,
                Some((identity, rights)),
            )
        };
        let custody = ChannelCustody::InstallingOwnerChannels(Box::new(custody));
        let argv = e
            .binding
            .plan
            .arguments(&e.binding.peak, &e.binding.assets)?;
        let (endpoints, paused) = (e.endpoints, e.paused);
        operation_valid(operation.as_ref())?;
        Ok(Held {
            endpoints,
            custody,
            child,
            paused,
            argv,
            operation,
        })
    }
}

pub(super) fn verify_root(
    c: CgroupRootCandidate,
    b: &Binding,
    fence: GuestWriterFence,
) -> Result<(HeldCgroup<GuestWriterFence>, GuestLeaf, String)> {
    let walk: Vec<_> = c
        .path
        .iter()
        .map(|(n, r, s)| (n.as_str(), *r, *s))
        .collect();
    let root = c.root.try_clone().map_err(|_| HIER)?;
    let held = HeldCgroup::open(root, b.hierarchy.boot, c.namespace, &walk, fence)?;
    held.verify_path()?;
    let ((name, ..), parents) = walk.split_last().ok_or(HIER)?;
    if held.hierarchy() != &b.hierarchy {
        return Err(HIER);
    }
    // Ancestors such as the root-owned `0711` `actor` are search-only for the installed actor;
    // the leaf parent is only an `*at`/`statx`/`fstatfs` anchor, so every hop is path-only.
    let mut parent = c.root;
    for (n, ..) in parents {
        parent = open_component(&parent, n, TRAVERSE).map_err(|_| HIER)?;
    }
    let leaf = GuestLeaf::open(parent, name, b.hierarchy.leaf()?)?;
    let path = walk.iter().fold(String::new(), |p, (n, ..)| p + "/" + n);
    Ok((held, leaf, path))
}

/// Charge held by the ledger for a binding's peak demand.
pub(in crate::vm) fn charge(b: &Binding) -> Result<ResourceCharge> {
    let p = &b.peak;
    let overhead = p
        .leaf_overhead
        .unwrap_or(0)
        .checked_add(p.external_overhead.unwrap_or(0))
        .ok_or(Refusal::Ram)?;
    Ok(ResourceCharge {
        vcpus: p.vcpus,
        memory_bytes: p.guest_bytes.checked_add(overhead).ok_or(Refusal::Ram)?,
        tasks: p.tasks,
        disk_bytes: p.disk_bytes,
        inodes: p.inodes,
    })
}
