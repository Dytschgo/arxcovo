//! Stage-driven deployment facts (F-3f; spec §1 "Fixed inputs and authority", §2 storage row).
//!
//! Every fact comes from the authenticated private stage the control exchange pinned at `ACK`,
//! or from a live observation of an object that stage names: transaction, deployment,
//! candidate digest, policy fingerprint, source revision, recovery key, enrollment and asset
//! generations, the actor unit and the workload policy from the stage; the running ELF, the
//! public preimage and the workspace mount identity observed live on every acquisition; the
//! writer epoch and writer/endpoint identities from the installed storage writer lease.
//!
//! Before any producer is consulted, [`InstalledStorage::open`] holds the enrolled workspace and
//! the stage's pinned storage role directories (outer filesystem, claim anchor, runtime) and
//! compares each live identity with the staged storage profile, which F-3e checks as a
//! `StorageProfile`; any mismatch is [`StorageClosed::Profile`]. The writer lease is issued only
//! through F-3e's `StorageFactory`, which needs two external host producers: a coherent Btrfs
//! allocator snapshot under balance exclusion and the enrolled read-only ext4 quota observer.
//! Neither ships inside arxd; each is a reviewed package artifact enrolled by the private
//! installer. Without them [`InstalledStorage::open`] refuses with
//! [`StorageClosed::AllocatorUnavailable`] and TEST stays closed. There is no fallback
//! observer, no default identity and no sentinel.
//!
//! The sealed golden is published through the controller's `seal_template` with the stage's
//! pinned template, recipe and disk/VARS digests ([`StagedDeployment`]'s `publication`), and
//! binds only when the sealed LH-04 build reads back with exactly those digests.
//!
//! Host observation and the clone claim come from the stage workload pins and live
//! `/proc/meminfo`, the schedulable CPU set and the workspace filesystem, minus the owner
//! reserve (16 GiB and half the CPUs stay with the owner).
#![forbid(unsafe_code)]

use super::{
    super::{
        release::selection_preimage_digest,
        release_store::{DisabledFile, Preparation, PublicPreimage},
        witness::{
            DeploymentFacts, DeploymentRecord, host_boot_id, running_elf_digest, service_invocation,
        },
    },
    ServiceComposition,
};
use crate::{
    service::{
        layout::Layout,
        native::{PrivateStage, read_public_selection},
    },
    vm::{
        Capacity, DiskClaim, Guest, HostObservation, Id, Resources, SealedTemplate,
        linux_installed::{
            GoldenPublication, QualifierCustody, QualifierInputs, ServiceLedger, StorageSettlement,
        },
        linux_storage::native::installed::{HeldRoles, ProfilePins},
    },
};
use anyhow::{Context, Result, anyhow, ensure};
use rustix::fs::{Mode, OFlags};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Read,
    os::fd::{AsFd, OwnedFd},
    path::Path,
    sync::Arc,
};

/// Owner RAM reserve kept outside every TEST admission.
const OWNER_RESERVE_RAM: u64 = 16 << 30;
const MEMINFO_MAX: u64 = 64 << 10;
const PUBLIC_MAX: u64 = 16_384;

/// Why the installed storage writer custody is closed. None converts into evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StorageClosed {
    /// The enrolled workspace cannot be held as a local directory.
    Workspace,
    /// The staged storage profile is incoherent or a held role directory differs from it.
    Profile,
    /// No qualified allocator-snapshot / quota-observer producer is enrolled (F-3e).
    AllocatorUnavailable,
    /// An enrolled producer answered with identities that do not bind this workspace.
    Incoherent,
}

/// The enrolled external storage producers (allocator snapshot, read-only quota observer and
/// supervisor writer journal) as one authenticated set. arxd ships no implementation.
pub(crate) trait StorageProducers: Send + Sync {
    /// `(writer epoch, writer identity, endpoint identity)` of the lease bound to the held
    /// workspace whose identity is `mount`.
    fn writer_lease(&self, mount: [u8; 32]) -> Result<([u8; 16], [u8; 32], [u8; 32])>;
    /// The guest ledger with its ledger authority over the private VM store, under the lease.
    fn ledger(&self) -> Result<ServiceLedger>;
    /// The service's own storage settlement for disposed TEST generations.
    fn settlement(&self) -> Result<Arc<dyn StorageSettlement>>;
    /// The installed writer's qualifier journal permit and the held asset-anchor plan.
    fn qualifier(&self) -> Result<Arc<dyn QualifierCustody>>;
    /// The F-3e `lh03` probe of at most `bytes` and `objects` under the lease.
    fn probe(&self, bytes: u64, objects: u64) -> Result<()>;
}

/// The staged storage roles: `(outer absolute path, anchor name, runtime name)`.
pub(crate) type StagedRoles<'a> = (&'a Path, &'a str, Option<&'a str>);

/// The held workspace, its verified role directories and the identities of its writer lease.
pub(crate) struct InstalledStorage {
    workspace: OwnedFd,
    roles: HeldRoles,
    mount: [u8; 32],
    lease: ([u8; 16], [u8; 32], [u8; 32]),
    producers: Arc<dyn StorageProducers>,
}

impl InstalledStorage {
    /// Holds the enrolled workspace, verifies the staged role directories against `profile`,
    /// and only then binds its writer lease through `producers`.
    pub(crate) fn open(
        workspace: &Path,
        (profile, (outer, anchor, runtime)): (&ProfilePins, StagedRoles<'_>),
        producers: Option<Arc<dyn StorageProducers>>,
    ) -> std::result::Result<Self, StorageClosed> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = rustix::fs::open(workspace, flags, Mode::empty())
            .map_err(|_| StorageClosed::Workspace)?;
        let mount = mount_identity(&fd).ok_or(StorageClosed::Workspace)?;
        let roles = HeldRoles::hold(fd.as_fd(), profile, outer, (anchor, runtime))
            .map_err(|_| StorageClosed::Profile)?;
        let producers = producers.ok_or(StorageClosed::AllocatorUnavailable)?;
        let lease = producers
            .writer_lease(mount)
            .map_err(|_| StorageClosed::Incoherent)?;
        if lease.0 == [0; 16] || lease.1 == [0; 32] || lease.2 == [0; 32] {
            return Err(StorageClosed::Incoherent);
        }
        Ok(Self {
            workspace: fd,
            roles,
            mount,
            lease,
            producers,
        })
    }

    /// The storage-backed custody for the service composition: its ledger, settlement and the
    /// live qualifier inputs over the producers' writer permit and plan.
    pub(crate) fn compose(&self) -> Result<ServiceComposition> {
        self.live_mount()?;
        let p = &self.producers;
        Ok(ServiceComposition {
            ledger: Some(p.ledger()?),
            storage: p.settlement()?,
            qualifier: Some(QualifierInputs::from_custody(p.qualifier()?)),
        })
    }

    fn probe(&self, bytes: u64, objects: u64) -> Result<()> {
        self.live_mount()?;
        self.producers.probe(bytes, objects)
    }

    /// Re-observes the held workspace and its role directories; drift refuses.
    fn live_mount(&self) -> Result<[u8; 32]> {
        let now = mount_identity(&self.workspace).context("workspace identity")?;
        ensure!(now == self.mount, "workspace identity drifted");
        self.roles
            .recheck(self.workspace.as_fd())
            .map_err(|closed| anyhow!("storage roles drifted: {closed:?}"))?;
        Ok(now)
    }
}

/// The F-3e profile values for `stage`, bound to this service invocation and host boot.
pub(crate) fn profile_pins(stage: &PrivateStage) -> Result<ProfilePins> {
    let v = stage.storage_profile();
    let candidate = stage.candidate();
    let (quota_bytes, quota_objects, _, _) = stage.storage();
    Ok(ProfilePins {
        binding: v.binding,
        journal: v.journal,
        issuer: v.issuer,
        invocation: service_invocation()?,
        boot: host_boot_id()?,
        workspace: v.workspace,
        outer: v.outer,
        outer_fsid: v.outer_fsid,
        metadata_profile: v.metadata_profile,
        ext4_uuid: v.ext4_uuid,
        workspace_incarnation: v.workspace_incarnation,
        owner: (candidate.uid(), candidate.primary_gid()),
        scope: v.scope,
        limits: (quota_objects, quota_bytes),
        obligated_bytes: v.obligated_bytes,
        metadata_floor: v.metadata_floor,
    })
}

/// The staged Ubuntu golden as a sealed template: the pinned template, recipe and disk/VARS
/// digests, and the clone claim without staging (a sealed golden holds no staging copy).
fn sealed_golden(
    template: Id,
    recipe: [u8; 32],
    media: ([u8; 32], [u8; 32]),
    claim: DiskClaim,
) -> SealedTemplate {
    SealedTemplate {
        id: template,
        guest: Guest::UbuntuX86_64,
        recipe_digest: recipe,
        disk_digest: media.0,
        vars_digest: media.1,
        disk: DiskClaim {
            staging: 0,
            ..claim
        },
    }
}

/// Domain-separated identity of the held directory and its filesystem.
fn mount_identity(fd: &OwnedFd) -> Option<[u8; 32]> {
    let st = rustix::fs::fstat(fd).ok()?;
    let fs = rustix::fs::fstatfs(fd).ok()?;
    let is_dir = rustix::fs::FileType::from_raw_mode(st.st_mode) == rustix::fs::FileType::Directory;
    is_dir.then(|| {
        Sha256::new_with_prefix(b"arxcovo/linux-test/workspace-mount/v1\0")
            .chain_update(st.st_dev.to_le_bytes())
            .chain_update(st.st_ino.to_le_bytes())
            .chain_update(fs.f_type.to_le_bytes())
            .finalize()
            .into()
    })
}

/// Deployment facts of one authenticated stage generation and its held storage.
pub(crate) struct StagedDeployment {
    stage: PrivateStage,
    storage: InstalledStorage,
    layout: Layout,
}

impl StagedDeployment {
    pub(crate) fn new(
        layout: &Layout,
        stage: PrivateStage,
        storage: InstalledStorage,
    ) -> Result<Self> {
        layout.config().parent().context("config parent")?;
        Ok(Self {
            stage,
            storage,
            layout: layout.clone(),
        })
    }

    pub(crate) fn stage(&self) -> &PrivateStage {
        &self.stage
    }

    /// The pinned recipe resources and the checked per-clone claim.
    pub(crate) fn workload(&self) -> (Resources, DiskClaim) {
        let (vcpus, guest_ram, overhead_ram, images, metadata, staging) = self.stage.workload();
        let resources = Resources {
            vcpus,
            guest_ram,
            overhead_ram,
        };
        let claim = DiskClaim {
            staging,
            images,
            metadata,
        };
        (resources, claim)
    }

    /// Live host observation minus the owner reserve; any unreadable input is `None`.
    pub(crate) fn host_observation(&self) -> HostObservation {
        let (resources, _) = self.workload();
        let cpus = std::thread::available_parallelism()
            .ok()
            .and_then(|n| u32::try_from(n.get()).ok());
        let ram = mem_available().ok();
        let quota = self.stage.storage().0;
        let free = rustix::fs::fstatvfs(self.storage.workspace.as_fd())
            .ok()
            .and_then(|v| v.f_bavail.checked_mul(v.f_frsize));
        observe(resources, cpus, ram, free, quota)
    }
}

/// Applies the owner reserve to raw live readings.
fn observe(
    want: Resources,
    cpus: Option<u32>,
    ram: Option<u64>,
    free: Option<u64>,
    quota: u64,
) -> HostObservation {
    let spare_cpus = cpus.map(|n| n / 2);
    let spare_ram = ram.map(|r| r.saturating_sub(OWNER_RESERVE_RAM));
    let need = want.guest_ram.saturating_add(want.overhead_ram);
    let reserve_intact = spare_cpus
        .zip(spare_ram)
        .map(|(c, r)| c >= want.vcpus && r >= need);
    HostObservation {
        owner_idle: reserve_intact,
        logical_cpus: spare_cpus,
        available_ram: spare_ram,
        capacity: free.map(|free_bytes| Capacity {
            free_bytes: free_bytes.min(quota),
            managed_bytes: quota,
        }),
    }
}

/// `MemAvailable` in bytes from a bounded read of `/proc/meminfo`.
fn mem_available() -> Result<u64> {
    let mut text = String::new();
    File::open("/proc/meminfo")?
        .take(MEMINFO_MAX)
        .read_to_string(&mut text)?;
    parse_mem_available(&text).context("MemAvailable")
}

fn parse_mem_available(text: &str) -> Option<u64> {
    let line = text.lines().find(|l| l.starts_with("MemAvailable:"))?;
    let mut parts = line.split_ascii_whitespace().skip(1);
    let kib: u64 = parts.next()?.parse().ok()?;
    (parts.next() == Some("kB") && parts.next().is_none()).then_some(())?;
    kib.checked_mul(1024)
}

impl StagedDeployment {
    /// The public selection through the held-parent checked reader (pinned parent, ancestors,
    /// `O_NOFOLLOW`, single link, protection, unchanged identity/length/times), required to be
    /// exactly the staged inactive preimage: absent, or the disabled bytes. A foreign file
    /// refuses; the daemon never writes `/etc`.
    fn observe_public(&self) -> Result<PublicPreimage> {
        let seen = read_public_selection(&self.layout)
            .map_err(|e| anyhow!("public selection refused the checked read: {e:?}"))?;
        let file = match seen.file {
            Some(f) => {
                ensure!(
                    u64::try_from(f.bytes.len())? <= PUBLIC_MAX,
                    "public selection bound"
                );
                Some(DisabledFile {
                    sha256: Sha256::digest(&f.bytes).into(),
                    bytes: f.bytes,
                    mode: f.mode,
                    uid: f.uid,
                    gid: f.gid,
                    leaf: [f.leaf.0, f.leaf.1],
                })
            }
            None => None,
        };
        ensure!(
            file.as_ref().map(|f| f.sha256) == self.stage.preimage_sha256(),
            "public selection differs from the staged preimage"
        );
        Ok(PublicPreimage {
            parent: [seen.parent.0, seen.parent.1],
            file,
        })
    }
}

impl DeploymentFacts for StagedDeployment {
    fn current(&self) -> Result<DeploymentRecord> {
        let (source, policy, recovery, elf) = self.stage.release();
        ensure!(
            running_elf_digest()? == elf,
            "running ELF differs from the release pin"
        );
        self.verify_preimage()?;
        let (_, transaction_id, deployment_id, _, candidate_digest, _, _) =
            self.stage.preparation();
        let (writer_epoch, writer_identity, endpoint_identity) = self.storage.lease;
        let (_, generation) = self.stage.host();
        Ok(DeploymentRecord {
            transaction_id,
            deployment_id,
            candidate_digest,
            policy_clearance_digest: policy,
            source_revision: source,
            enrollment_generation: generation,
            asset_generation: self.stage.asset_generation(),
            storage_mount_identity: self.storage.live_mount()?,
            writer_identity,
            endpoint_identity,
            public_preimage_digest: selection_preimage_digest(None),
            recovery_public_key: recovery,
            actor_unit: self.stage.actor_unit().to_owned(),
            writer_epoch,
            policy_generation: generation,
            workload_policy: self.stage.policy().0,
        })
    }

    fn verify_preimage(&self) -> Result<()> {
        self.observe_public().map(drop)
    }

    fn public_preimage(&self) -> Result<PublicPreimage> {
        self.observe_public()
    }

    fn workload(&self) -> Result<(Resources, DiskClaim)> {
        Ok(Self::workload(self))
    }

    fn host_observation(&self) -> HostObservation {
        Self::host_observation(self)
    }

    fn preparation(&self) -> Result<Preparation> {
        let (nonce, transaction_id, deployment_id, release_digest, candidate_digest, utc, mono) =
            self.stage.preparation();
        Ok(Preparation {
            nonce,
            transaction_id,
            deployment_id,
            release_digest,
            candidate_digest,
            invocation_id: service_invocation()?,
            boot_id: host_boot_id()?,
            deadline_utc_ms: utc,
            deadline_monotonic_ms: mono,
        })
    }

    fn qualify_budget(&self) -> Option<std::time::Duration> {
        Some(std::time::Duration::from_millis(
            self.stage.qualify_cutoff_ms(),
        ))
    }

    fn probe(&self) -> Result<()> {
        let (_, _, bytes, objects) = self.stage.storage();
        self.storage.probe(bytes, objects)
    }

    /// The staged sealed Ubuntu golden, published through `seal_template` and bound only when
    /// the sealed build reads back with exactly these disk and VARS digests.
    fn publication(&self) -> Result<Option<GoldenPublication>> {
        let (recipe, template, _, _) = self.stage.golden();
        let (resources, claim) = self.workload();
        Ok(Some(GoldenPublication {
            template: sealed_golden(template, recipe, self.stage.golden_media(), claim),
            host: self.host_observation(),
            resources,
        }))
    }

    fn golden(&self) -> Result<(Id, Id, String, [u8; 32])> {
        let (recipe, template, generation, media) = self.stage.golden();
        let digest = Sha256::new_with_prefix(b"arxcovo/linux-test/staged-golden/v1\0")
            .chain_update(recipe)
            .chain_update(template)
            .chain_update(generation)
            .chain_update(media.to_le_bytes())
            .finalize()
            .into();
        Ok((template, generation, hex::encode(recipe), digest))
    }
}

#[cfg(test)]
mod tests;
