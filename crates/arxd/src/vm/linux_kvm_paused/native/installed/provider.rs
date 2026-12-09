//! The actor's protected qualifier provider (F-3d). Owner scope, the journal scope, resource
//! reads, the leaf watchdog, workload observation and termination isolation are real kernel
//! observations over the actor's held cgroup hierarchy and procfs. The writer permit, the held
//! asset anchors and anchor reconciliation are storage-custody dependencies (F-3e) and the
//! permit composition is F-3f; they refuse, so no qualification can run and nothing is spawned.
//! It never sends guest Resume: the qualifier path stops at the paused child. Every path here is
//! **unverified on real hardware**.
#![forbid(unsafe_code)]

use std::{
    collections::HashMap,
    fs::File,
    io::{Read, Write},
    sync::{Arc, Mutex, PoisonError},
};

use rustix::fs::{self as rfs, FileType, Mode, OFlags};
use sha2::{Digest as _, Sha256};
use tokio::time::Instant;

use super::super::{
    AssetEnrollment, Birth, InstalledQualifier, Resources, WorkloadSample, leaf, process,
};
use crate::vm::{
    VmPolicy,
    linux_bootstrap::{
        handoff,
        manifest::{ObjectId, native::object_id},
        native::Enrollment,
    },
    linux_cgroup_controls::{ControlFence, open_component},
    linux_installed::{ActorCgroup, BootstrapStager, read_at, status_field},
    linux_kvm_seccomp::QUALIFIER_POLICY_SHA256,
    linux_kvm_worker::{Digest, Error, Owner, Plan, Scope, WorkerBinding},
    linux_test_admission::{
        Counts, Cpus, Hierarchy, HostSample, Peak, Rate, Refusal as AdmissionRefusal,
        Result as AdmissionResult, ScopeAccounting,
        owner_custody::{InstalledIssuer, InstalledOwnerScope},
    },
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

/// Kills every member of a held leaf at `deadline` through its own `cgroup.kill`. A removed
/// leaf has no `cgroup.kill` to open, so a settled attempt is never signalled.
fn watch_leaf(leaf: &File, deadline: std::time::Instant) {
    loop {
        let now = std::time::Instant::now();
        if now >= deadline {
            break;
        }
        std::thread::sleep(deadline - now);
    }
    let kill = rfs::openat(
        leaf,
        "cgroup.kill",
        OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    );
    if let Ok(kill) = kill {
        let _ = File::from(kill).write_all(b"1");
    }
}

/// The child's BIOS observation: still being read, or consumed (`None` when it has no BIOS).
enum Bios {
    Pending,
    Consumed(Option<ObjectId>),
}

/// The actor's protected qualifier provider.
pub(in crate::vm) struct ActorQualifier {
    issuer: Arc<InstalledIssuer>,
    stager: Arc<dyn BootstrapStager>,
    cgroup: Option<Arc<ActorCgroup>>,
    digests: Mutex<HashMap<(u64, u64, u64), Digest>>,
}

impl ActorQualifier {
    /// Without the held cgroup hierarchy every kernel read refuses.
    pub(in crate::vm) fn new(
        issuer: Arc<InstalledIssuer>,
        stager: Arc<dyn BootstrapStager>,
        cgroup: Option<Arc<ActorCgroup>>,
    ) -> Self {
        Self {
            issuer,
            stager,
            cgroup,
            digests: Mutex::default(),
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

    /// For QEMU, the BIOS on fd 3 has been read to its end (pending until then); for the
    /// bootstrap helper there is no BIOS observation.
    fn consumed_bios(birth: &Birth) -> Result<Bios, Error> {
        let cmdline = process::held(birth.directory(), "cmdline", OFlags::RDONLY)
            .map_err(|_| Error::Stale)?;
        let mut argv0 = Vec::new();
        cmdline
            .take(256)
            .read_to_end(&mut argv0)
            .map_err(|_| Error::Stale)?;
        if argv0.split(|b| *b == 0).next() != Some(QEMU_ARGV0) {
            return Ok(Bios::Consumed(None));
        }
        let bios =
            process::held(birth.directory(), "fd/3", OFlags::RDONLY).map_err(|_| Error::Stale)?;
        let st = rfs::fstat(&bios).map_err(|_| Error::Stale)?;
        let info = process::held(birth.directory(), "fdinfo/3", OFlags::RDONLY)
            .map_err(|_| Error::Stale)?;
        let info = process::read_text(info, 4096).map_err(|_| Error::Stale)?;
        let pos: i64 = status_field(&info, "pos:")
            .and_then(|p| p.parse().ok())
            .ok_or(Error::Stale)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile || st.st_size <= 0 {
            return Err(Error::Stale);
        }
        if pos < st.st_size {
            return Ok(Bios::Pending);
        }
        Ok(Bios::Consumed(Some(
            birth.object("fd/3").map_err(|_| Error::Stale)?,
        )))
    }
}

impl ControlFence for ActorQualifier {
    type Permit<'a> = ();
    /// The writer permit is composed from the installed storage writer custody (F-3e/F-3f).
    fn permit(&self) -> AdmissionResult<()> {
        Err(AdmissionRefusal::GateClosed)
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
        let memory_max = number(&leaf, "memory.max")?;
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
                leaf_overhead: memory_max.checked_sub(guest_bytes),
                external_overhead: Some(0),
                tasks: number(&leaf, "pids.max")?,
                disk_bytes: 0,
                inodes: 0,
            },
            policy: VmPolicy::default(),
            recipe_ram: guest_bytes,
        })
    }

    /// Asset anchors come from the installed storage custody (F-3e).
    fn assets(&self, _: &Plan) -> Result<AssetEnrollment<'_>, Error> {
        Err(Error::Invalid)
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

    /// An independent thread holding its own leaf descriptor kills the leaf at `deadline`. If
    /// the actor dies the manager stops the unit, and the leaf dies with it.
    fn arm_watchdog(&self, _: WorkerBinding, leaf: &File, deadline: Instant) -> Result<(), Error> {
        let held = leaf.try_clone().map_err(|_| Error::Stale)?;
        let deadline = deadline.into_std();
        std::thread::Builder::new()
            .name("arx-qualifier-watchdog".into())
            .spawn(move || watch_leaf(&held, deadline))
            .map(drop)
            .map_err(|_| Error::Stale)
    }

    /// The live original child's image digest, its BIOS consumption and its seccomp filter
    /// stack relative to the actor's.
    fn observe_workload(&self, birth: &Birth) -> Result<Option<WorkloadSample>, Error> {
        let Bios::Consumed(consumed_bios) = Self::consumed_bios(birth)? else {
            return Ok(None);
        };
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

    fn reconcile_anchors(&self, _: &Scope, _: &Scope, _: &Plan) -> Result<(), Error> {
        Err(Error::Invalid)
    }

    fn release_anchors(&self, _: &Scope, _: &Scope, _: &Plan) -> Result<(), Error> {
        Err(Error::Invalid)
    }
}

#[cfg(test)]
#[path = "tests/provider.rs"]
mod tests;
