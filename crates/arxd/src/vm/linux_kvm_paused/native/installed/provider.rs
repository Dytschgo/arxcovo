//! The actor's protected qualifier provider (F-3d). Owner scope, the journal scope, resource
//! reads, the leaf watchdog, workload observation and termination isolation are real kernel
//! observations over the actor's held cgroup hierarchy and procfs. The writer permit and anchor
//! reconciliation are nested `Journal` requests, and the held assets one nested `Media` request,
//! answered by the service's qualifier step server while a `QualifierStep` is served (ADR 0100
//! X06 contracts 0, 3 and 4). It never sends guest Resume: the qualifier path stops at the
//! paused child. Every path here is **unverified on real hardware**.
#![forbid(unsafe_code)]

use std::{
    collections::HashMap,
    fs::File,
    io::Read,
    os::fd::OwnedFd,
    sync::{Arc, Mutex, PoisonError},
};

use rustix::fs::{self as rfs, FileType, Mode, OFlags};
use sha2::{Digest as _, Sha256};
use tokio::time::Instant;

use super::super::{
    AssetEnrollment, Birth, EnrolledFile, InstalledQualifier, Resources, WatchSlot, WorkloadSample,
    leaf, process,
};
use crate::vm::{
    VmPolicy,
    linux_bootstrap::{
        handoff,
        manifest::{ObjectId, native::object_id},
        native::Enrollment,
    },
    linux_cgroup_controls::{ControlFence, open_component},
    linux_installed::{
        ActorCgroup, ActorChannel, AnchorStep, AssetReply, AssetRequest, BootstrapStager,
        StepAnswer, StepRequest, enrolled_distribution, read_at, status_field,
    },
    linux_kvm_seccomp::QUALIFIER_POLICY_SHA256,
    linux_kvm_worker::{Asset, Digest, Error, Owner, Plan, Scope, WorkerBinding},
    linux_test_admission::{
        Counts, Cpus, Hierarchy, HostSample, Peak, Rate, Refusal as AdmissionRefusal,
        Result as AdmissionResult, ScopeAccounting,
        owner_custody::{InstalledIssuer, InstalledOwnerScope},
    },
    paths::ArtifactPin,
    qemu_args::KVM_PAUSED_ARGS,
};

const TEXT_MAX: u64 = 64 * 1024;
/// Largest executable the provider hashes for its loaded-closure observation.
const IMAGE_MAX: u64 = 512 * 1024 * 1024;
const DIGESTS_MAX: usize = 8;
const QEMU_ARGV0: &[u8] = b"qemu-system-x86_64";
const DIR: OFlags = OFlags::RDONLY.union(OFlags::DIRECTORY);

/// The value following `flag` in the reviewed paused-qualifier argv.
fn paused_arg(flag: &str) -> Option<&'static str> {
    let at = KVM_PAUSED_ARGS.iter().position(|a| *a == flag)?;
    KVM_PAUSED_ARGS.get(at + 1).copied()
}

/// Guest RAM and vCPUs exactly as the reviewed argv requests them.
fn paused_peak() -> Result<(u64, u32), Error> {
    let mib: u64 = paused_arg("-m")
        .and_then(|m| m.strip_suffix('M'))
        .and_then(|m| m.parse().ok())
        .ok_or(Error::Invalid)?;
    let vcpus = paused_arg("-smp")
        .and_then(|v| v.parse().ok())
        .ok_or(Error::Invalid)?;
    Ok((mib.checked_mul(1024 * 1024).ok_or(Error::Invalid)?, vcpus))
}

fn read_abs(path: &str) -> Result<String, Error> {
    let file = File::from(
        rfs::open(path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())
            .map_err(|_| Error::Stale)?,
    );
    process::read_text(file, TEXT_MAX).map_err(|_| Error::Stale)
}

fn cpus(text: &str) -> Result<Cpus, Error> {
    Cpus::parse(text.trim().as_bytes()).map_err(|_| Error::Stale)
}

fn number(dir: &File, name: &str) -> Result<u64, Error> {
    read_at(dir, name)
        .map_err(|_| Error::Stale)?
        .trim()
        .parse()
        .map_err(|_| Error::Stale)
}

/// A cgroup v2 limit read afresh: `max` is no limit (`None`), anything else a number.
fn limit(dir: &File, name: &str) -> Result<Option<u64>, Error> {
    parse_limit(&read_at(dir, name).map_err(|_| Error::Stale)?)
}

fn parse_limit(text: &str) -> Result<Option<u64>, Error> {
    match text.trim() {
        "max" => Ok(None),
        value => value.parse().map(Some).map_err(|_| Error::Stale),
    }
}

fn child_status(birth: &Birth) -> Result<String, Error> {
    let file =
        process::held(birth.directory(), "status", OFlags::RDONLY).map_err(|_| Error::Stale)?;
    process::read_text(file, TEXT_MAX).map_err(|_| Error::Stale)
}

/// The kernel page size of the actor's first mapping (`KernelPageSize:` in its smaps).
fn page_size() -> Result<u64, Error> {
    let file = File::from(
        rfs::open(
            "/proc/self/smaps",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| Error::Stale)?,
    );
    let mut head = String::new();
    file.take(4096)
        .read_to_string(&mut head)
        .map_err(|_| Error::Stale)?;
    let kib: u64 = head
        .lines()
        .find_map(|l| l.strip_prefix("KernelPageSize:"))
        .and_then(|v| v.trim().strip_suffix("kB"))
        .and_then(|v| v.trim().parse().ok())
        .ok_or(Error::Stale)?;
    kib.checked_mul(1024)
        .filter(|b| b.is_power_of_two())
        .ok_or(Error::Stale)
}

/// The stable host token: `/etc/machine-id` as 16 bytes, never zero.
fn host_token() -> Result<[u8; 16], Error> {
    let text = read_abs("/etc/machine-id")?;
    let mut host = [0; 16];
    hex::decode_to_slice(text.trim(), &mut host).map_err(|_| Error::Stale)?;
    (host != [0; 16]).then_some(host).ok_or(Error::Stale)
}

/// Sleeps until `deadline`, then runs the slot's deadline sequence against the held leaf
/// (contract 6). A settled attempt is never sampled or signalled.
fn watch_leaf(leaf: &File, slot: &WatchSlot, deadline: std::time::Instant) {
    loop {
        let now = std::time::Instant::now();
        if now >= deadline {
            break;
        }
        std::thread::sleep(deadline - now);
    }
    slot.fire(leaf);
}

/// The actor's protected qualifier provider.
pub(in crate::vm) struct ActorQualifier {
    issuer: Arc<InstalledIssuer>,
    stager: Arc<dyn BootstrapStager>,
    cgroup: Option<Arc<ActorCgroup>>,
    channel: ActorChannel,
    digests: Mutex<HashMap<(u64, u64, u64), Digest>>,
}

impl ActorQualifier {
    pub(in crate::vm) fn receive_assets(
        channel: &ActorChannel,
        plan: &Plan,
    ) -> Result<AssetEnrollment, Error> {
        let body = serde_json::to_vec(&AssetRequest {
            attempt: plan.attempt,
        })
        .map_err(|_| Error::Invalid)?;
        let (reply, rights) = channel.qualifier_media(body).map_err(|_| Error::Stale)?;
        let reply: AssetReply = serde_json::from_slice(&reply).map_err(|_| Error::Stale)?;
        let [qemu, bios, bootstrap]: [OwnedFd; 3] = rights.try_into().map_err(|_| Error::Stale)?;
        if reply.attempt != plan.attempt {
            return Err(Error::Stale);
        }
        for (fd, expected) in [(&qemu, plan.qemu.file), (&bios, plan.bios.file)] {
            let stat = rfs::fstat(fd).map_err(|_| Error::Stale)?;
            if (stat.st_dev, stat.st_ino) != (expected.device, expected.inode) {
                return Err(Error::Stale);
            }
        }
        let distribution = enrolled_distribution(reply.distribution).ok_or(Error::Stale)?;
        Ok(AssetEnrollment {
            qemu: enrolled(qemu, pinned(plan.qemu), plan.qemu.verity_sha256),
            bios: enrolled(bios, pinned(plan.bios), plan.bios.verity_sha256),
            bootstrap: enrolled(
                bootstrap,
                ArtifactPin {
                    size: reply.bootstrap_length,
                    sha256: reply.bootstrap_closure,
                },
                reply.bootstrap_verity_sha256,
            ),
            bootstrap_closure: reply.bootstrap_closure,
            qemu_closure: reply.qemu_closure,
            runtime_generation: reply.enrollment_generation,
            firmware_generation: reply.enrollment_generation,
            distribution,
        })
    }

    /// Without the held cgroup hierarchy every kernel read refuses. `channel` carries the
    /// nested requests the service's qualifier step server answers.
    pub(in crate::vm) fn new(
        issuer: Arc<InstalledIssuer>,
        stager: Arc<dyn BootstrapStager>,
        cgroup: Option<Arc<ActorCgroup>>,
        channel: ActorChannel,
    ) -> Self {
        Self {
            issuer,
            stager,
            cgroup,
            channel,
            digests: Mutex::default(),
        }
    }

    /// One byte-only nested `Journal` request; anything but `Granted` refuses.
    fn ask(&self, request: &StepRequest) -> Result<(), Error> {
        let body = serde_json::to_vec(request).map_err(|_| Error::Invalid)?;
        let reply = self
            .channel
            .journal(None, body, &[])
            .map_err(|_| Error::Stale)?;
        match serde_json::from_slice(&reply) {
            Ok(StepAnswer::Granted) => Ok(()),
            _ => Err(Error::Stale),
        }
    }

    fn cgroup(&self) -> Result<&ActorCgroup, Error> {
        self.cgroup.as_deref().ok_or(Error::Invalid)
    }

    /// SHA-256 of the child's executable as loaded (cached per exact object identity).
    fn image_digest(&self, birth: &Birth) -> Result<Digest, Error> {
        let image = birth.image().map_err(|_| Error::Stale)?;
        let key = (image.device, image.inode, image.mount);
        let mut digests = self.digests.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(digest) = digests.get(&key) {
            return Ok(*digest);
        }
        let exe =
            process::held(birth.directory(), "exe", OFlags::RDONLY).map_err(|_| Error::Stale)?;
        if object_id(rustix::fd::AsFd::as_fd(&exe)).map_err(|_| Error::Stale)? != image {
            return Err(Error::Stale);
        }
        let mut hasher = Sha256::new();
        let copied =
            std::io::copy(&mut exe.take(IMAGE_MAX + 1), &mut hasher).map_err(|_| Error::Stale)?;
        if copied > IMAGE_MAX {
            return Err(Error::Stale);
        }
        let digest: Digest = hasher.finalize().into();
        if digests.len() >= DIGESTS_MAX {
            digests.clear();
        }
        digests.insert(key, digest);
        Ok(digest)
    }

    #[cfg(test)]
    pub(in crate::vm) fn check_bios_fixture(proc_dir: &File, pinned: &File) -> bool {
        use std::os::fd::AsFd;
        let Ok(expected) = object_id(pinned.as_fd()) else {
            return false;
        };
        let Ok(fd) = process::held(proc_dir, "fd/3", OFlags::PATH) else {
            return false;
        };
        super::super::bios_matches(
            expected,
            object_id(fd.as_fd()).ok(),
            bios_witness(proc_dir).ok().flatten(),
        )
    }

    /// For QEMU, the `O_PATH` identity of the regular file installed as fd 3, which the
    /// supervisor requires to equal the held SeaBIOS before and after the QMP `prelaunch`
    /// report (ADR 0100 X06 contract 7); for the bootstrap helper there is no BIOS observation.
    /// No `fdinfo` offset is read: QEMU's `-bios /proc/self/fd/3` opens a new description.
    fn consumed_bios(birth: &Birth) -> Result<Option<ObjectId>, Error> {
        bios_witness(birth.directory())
    }
}

/// The contract 7 witness over a held proc directory: `None` unless argv0 is the reviewed QEMU;
/// otherwise fd 3 must be a non-empty regular file, and its identity is taken from the very
/// `O_PATH` handle that was checked.
fn bios_witness(dir: &File) -> Result<Option<ObjectId>, Error> {
    let cmdline = process::held(dir, "cmdline", OFlags::RDONLY).map_err(|_| Error::Stale)?;
    let mut argv0 = Vec::new();
    cmdline
        .take(256)
        .read_to_end(&mut argv0)
        .map_err(|_| Error::Stale)?;
    if argv0.split(|b| *b == 0).next() != Some(QEMU_ARGV0) {
        return Ok(None);
    }
    let bios = process::held(dir, "fd/3", OFlags::PATH).map_err(|_| Error::Stale)?;
    let st = rfs::fstat(&bios).map_err(|_| Error::Stale)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile || st.st_size <= 0 {
        return Err(Error::Stale);
    }
    object_id(rustix::fd::AsFd::as_fd(&bios))
        .map(Some)
        .map_err(|_| Error::Stale)
}

/// One enrolled descriptor from the asset reply with the pin it must match.
fn enrolled(fd: OwnedFd, pin: ArtifactPin, verity_sha256: Digest) -> EnrolledFile {
    EnrolledFile {
        file: File::from(fd),
        pin,
        verity_sha256,
    }
}

fn pinned(asset: Asset) -> ArtifactPin {
    ArtifactPin {
        size: asset.size,
        sha256: asset.sha256,
    }
}

impl ControlFence for ActorQualifier {
    type Permit<'a> = ();
    /// The X05 writer permit as one nested `permit` request, answered under the service's
    /// turnover guard (ADR 0100 X06 contract 3). Any refusal is `GateClosed`. The permit
    /// carries no handle, lock or descriptor.
    fn permit(&self) -> AdmissionResult<()> {
        self.ask(&StepRequest::Permit)
            .map_err(|_| AdmissionRefusal::GateClosed)
    }
}

impl InstalledQualifier for ActorQualifier {
    fn owner_scope(&self) -> Result<InstalledOwnerScope, Error> {
        self.issuer.scope().map_err(|_| Error::Stale)
    }

    /// The journal scope from the attested owner scope and the held delegated parent; the
    /// supervisor re-verifies every field against its own kernel reads.
    fn journal_scope(&self) -> Result<Scope, Error> {
        let cgroup = self.cgroup()?;
        let owner = self.owner_scope()?.identity();
        let pid_namespace = rfs::stat("/proc/self/ns/pid")
            .map_err(|_| Error::Stale)?
            .st_ino;
        Ok(Scope {
            host: host_token()?,
            boot: owner.boot,
            policy_generation: owner.policy_generation,
            unit: cgroup.unit().to_owned(),
            invocation: owner.service.id,
            delegation: cgroup.delegation(),
            parent: leaf::key(cgroup.parent())?,
            cgroup_namespace: cgroup.namespace(),
            pid_namespace,
            owner: Owner {
                uid: owner.owner.uid,
                gid: owner.owner.primary_gid,
            },
            owner_provenance: None,
        })
    }

    /// Host CPUs and memory, the delegated parent's effective CPUs, the leaf's own counters and
    /// limits, and the child's affinity. The single qualifier attempt holds the scope's only
    /// reservation, so no other committed growth is outstanding.
    fn resources(
        &self,
        name: &str,
        hierarchy: &Hierarchy,
        child: Option<&Birth>,
    ) -> Result<Resources, Error> {
        let cgroup = self.cgroup()?;
        let (guest_bytes, vcpus) = paused_peak()?;
        let effective =
            read_at(cgroup.parent(), "cpuset.cpus.effective").map_err(|_| Error::Stale)?;
        let first = effective
            .trim()
            .split([',', '-'])
            .next()
            .ok_or(Error::Stale)?;
        let meminfo = read_abs("/proc/meminfo")?;
        let mem_available_kib = status_field(&meminfo, "MemAvailable:")
            .and_then(|v| v.split_ascii_whitespace().next())
            .and_then(|v| v.parse().ok())
            .ok_or(Error::Stale)?;
        let own = read_abs("/proc/self/status")?;
        let leaf = open_component(cgroup.parent(), name, DIR).map_err(|_| Error::Stale)?;
        let used = Counts {
            bytes: number(&leaf, "memory.current")?,
            tasks: number(&leaf, "pids.current")?,
        };
        let memory_max = limit(&leaf, "memory.max")?;
        let leaf_id = hierarchy.scopes().last().ok_or(Error::Stale)?.directory;
        let accounting = hierarchy
            .scopes()
            .iter()
            .map(|scope| ScopeAccounting {
                directory: scope.directory,
                outstanding: Counts::default(),
                bandwidth: Rate {
                    quota: 0,
                    period: 1,
                },
                materialized: (scope.directory == leaf_id).then_some((used, used)),
            })
            .collect();
        let child_affinity = child
            .map(|birth| {
                let status = child_status(birth)?;
                cpus(status_field(&status, "Cpus_allowed_list:").ok_or(Error::Stale)?)
            })
            .transpose()?;
        Ok(Resources {
            generation: self.owner_scope()?.identity().policy_generation,
            host: HostSample {
                possible_cpus: cpus(&read_abs("/sys/devices/system/cpu/possible")?)?,
                online: cpus(&read_abs("/sys/devices/system/cpu/online")?)?,
                owner_eligible: cpus(
                    status_field(&own, "Cpus_allowed_list:").ok_or(Error::Stale)?,
                )?,
                child_affinity,
                mem_available_kib,
                page_size: page_size()?,
                outstanding_host_bytes: 0,
                materialized_host_bytes: 0,
                accounting,
            },
            peak: Peak {
                vcpus,
                cpus: cpus(first)?,
                guest_bytes,
                leaf_overhead: memory_max.and_then(|max| max.checked_sub(guest_bytes)),
                external_overhead: Some(0),
                tasks: limit(&leaf, "pids.max")?.unwrap_or(u64::MAX),
                disk_bytes: 0,
                inodes: 0,
            },
            policy: VmPolicy::default(),
            recipe_ram: guest_bytes,
        })
    }

    /// One nested `Media` request naming the step's attempt; the one reply carries QEMU,
    /// SeaBIOS and the bootstrap, in that order, with their closures, the enrollment
    /// generation and the distribution (ADR 0100 X06 contract 0). `pin_assets` then checks
    /// every descriptor against the plan and the reply's bootstrap pin.
    fn assets(&self, plan: &Plan) -> Result<AssetEnrollment, Error> {
        Self::receive_assets(&self.channel, plan)
    }

    /// Stages the one-use record for the child end's `SO_COOKIE` before `clone3`; the staged
    /// argv must be exactly the reviewed paused-qualifier plan.
    fn stage_bootstrap(&self, enrollment: Enrollment) -> Result<(), Error> {
        if !handoff::reviewed(&enrollment) {
            return Err(Error::Invalid);
        }
        let record = handoff::encode(&enrollment).map_err(|_| Error::Invalid)?;
        self.stager
            .stage(
                enrollment.child_cookie,
                &record,
                &enrollment.argv,
                KVM_PAUSED_ARGS,
            )
            .map_err(|_| Error::Invalid)
    }

    /// An independent thread holding its own leaf descriptor and the attempt's attribution
    /// slot runs the contract 6 deadline sequence at `deadline`. It dies with the actor; the
    /// service's retirement teardown then reaps the whole `actor/` subtree.
    fn arm_watchdog(
        &self,
        binding: WorkerBinding,
        leaf: &File,
        slot: Arc<WatchSlot>,
        deadline: Instant,
    ) -> Result<(), Error> {
        if slot.attempt() != binding.attempt {
            return Err(Error::Invalid);
        }
        let held = leaf.try_clone().map_err(|_| Error::Stale)?;
        let deadline = deadline.into_std();
        std::thread::Builder::new()
            .name("arx-qualifier-watchdog".into())
            .spawn(move || watch_leaf(&held, &slot, deadline))
            .map(drop)
            .map_err(|_| Error::Stale)
    }

    /// The live original child's image digest, its BIOS consumption and its seccomp filter
    /// stack relative to the actor's.
    fn observe_workload(&self, birth: &Birth) -> Result<Option<WorkloadSample>, Error> {
        let consumed_bios = Self::consumed_bios(birth)?;
        let loaded_closure = self.image_digest(birth)?;
        let filters = |status: &str| -> Result<u32, Error> {
            status_field(status, "Seccomp_filters:")
                .and_then(|v| v.parse().ok())
                .ok_or(Error::Stale)
        };
        let filtered = filters(&child_status(birth)?)? > filters(&read_abs("/proc/self/status")?)?;
        Ok(Some(WorkloadSample {
            process: birth.key(),
            policy: self.owner_scope()?.identity().workload_policy,
            loaded_closure,
            consumed_bios,
            qualifier_filter: filtered.then_some(QUALIFIER_POLICY_SHA256),
        }))
    }

    /// The child runs under an enforcing seccomp filter with no-new-privileges and no tracer
    /// (no competing stop or kill source); any unreadable fact is not isolated.
    fn termination_isolated(&self, birth: &Birth) -> bool {
        child_status(birth).is_ok_and(|status| {
            status_field(&status, "Seccomp:") == Some("2")
                && status_field(&status, "NoNewPrivs:") == Some("1")
                && status_field(&status, "TracerPid:") == Some("0")
        })
    }

    /// One nested `reconcile` request under the outer `Reconcile` step (contract 4).
    fn reconcile_anchors(
        &self,
        original: &Scope,
        current: &Scope,
        plan: &Plan,
        holds_none: bool,
    ) -> Result<(), Error> {
        self.ask(&StepRequest::Reconcile(AnchorStep {
            original: original.clone(),
            current: current.clone(),
            plan: plan.clone(),
            holds_none,
        }))
    }

    /// One nested `release` request, sent after both copies are closed and `Current` cleared.
    fn release_anchors(
        &self,
        original: &Scope,
        current: &Scope,
        plan: &Plan,
        holds_none: bool,
    ) -> Result<(), Error> {
        self.ask(&StepRequest::Release(AnchorStep {
            original: original.clone(),
            current: current.clone(),
            plan: plan.clone(),
            holds_none,
        }))
    }
}

#[cfg(test)]
#[path = "tests/provider.rs"]
mod tests;
