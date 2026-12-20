//! Stage-driven deployment facts and live observations of held storage.
#![forbid(unsafe_code)]

use super::super::{
    release::selection_preimage_digest,
    release_store::{DisabledFile, Preparation, PublicPreimage},
    witness::{
        DeploymentFacts, DeploymentRecord, host_boot_id, running_elf_digest, service_invocation,
    },
};
use crate::{
    service::{
        guest_bus::Activity,
        layout::Layout,
        native::{PrivateStage, read_public_selection},
    },
    vm::{
        Capacity, DiskClaim, Guest, HostObservation, Id, Resources, SealedTemplate,
        linux_installed::GoldenPublication,
        linux_storage::native::installed::{
            Closed, HostStorageProducers, InstalledStorageCustody, ProfilePins, StageCustodyPins,
        },
    },
};
use anyhow::{Context, Result, anyhow, ensure};
use sha2::{Digest, Sha256};
use std::{fs::File, io::Read, os::fd::AsFd, sync::Arc};

mod golden;

const MEMINFO_MAX: u64 = 64 << 10;
const PUBLIC_MAX: u64 = 16_384;

/// P0 qualifies manager-held descriptors. Missing stock producers close TEST
/// before the supervisor attempts to use storage.
pub(super) fn qualify_storage(
    (profile, pins): (&ProfilePins, StageCustodyPins),
    (anchor, runtime): (&str, Option<&str>),
) -> Result<InstalledStorageCustody, Closed> {
    let activation = HostStorageProducers::stock(profile, &pins, runtime.is_some());
    InstalledStorageCustody::qualify(profile, (anchor, runtime), pins, activation)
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

/// Deployment facts of one authenticated stage generation and its held storage.
pub(crate) struct StagedDeployment {
    pub(super) export: Arc<crate::vm::linux_installed::Export>,
    activity: Activity,
    stage: PrivateStage,
    storage: Arc<InstalledStorageCustody>,
    layout: Layout,
}

impl StagedDeployment {
    pub(crate) fn new(
        layout: &Layout,
        stage: PrivateStage,
        activity: Activity,
        storage: InstalledStorageCustody,
    ) -> Result<Self> {
        layout.config().parent().context("config parent")?;
        Ok(Self {
            export: Arc::new(crate::vm::linux_installed::Export::new(
                stage.publisher_pins().clone(),
            )?),
            activity,
            stage,
            storage: Arc::new(storage),
            layout: layout.clone(),
        })
    }

    pub(super) fn custody(&self) -> &Arc<InstalledStorageCustody> {
        &self.storage
    }

    pub(super) fn stage_directory(&self) -> Result<&std::path::Path> {
        self.layout.config().parent().context("config parent")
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

    /// Pre-boot E3 has no selected guest yet. Only the shared logind
    /// sampler can establish inactivity here. Reserve still checks the record.
    pub(crate) fn host_observation(&self) -> HostObservation {
        let cpus = std::thread::available_parallelism()
            .ok()
            .and_then(|n| u32::try_from(n.get()).ok());
        let ram = mem_available().ok();
        let capacity = self
            .storage
            .observation(None)
            .ok()
            .and_then(|(_, _, cap)| cap);
        observe(self.activity.idle(), cpus, ram, capacity)
    }
}

fn observe(
    owner_idle: Option<bool>,
    logical_cpus: Option<u32>,
    available_ram: Option<u64>,
    capacity: Option<Capacity>,
) -> HostObservation {
    HostObservation {
        owner_idle,
        logical_cpus,
        available_ram,
        capacity,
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
    fn current(&self, db: Option<&rusqlite::Connection>) -> Result<DeploymentRecord> {
        let (source, policy, recovery, elf) = self.stage.release();
        ensure!(
            running_elf_digest()? == elf,
            "running ELF differs from the release pin"
        );
        self.verify_preimage()?;
        let (_, transaction_id, deployment_id, _, candidate_digest, _, _) =
            self.stage.preparation();
        let (storage_mount_identity, endpoint_identity, _) = self.storage.observation(db)?;
        let writer_identity = self.storage.writer_identity().unwrap_or_default();
        let writer_epoch = self.storage.writer_epoch_id().unwrap_or_default();
        let (_, generation) = self.stage.host();
        Ok(DeploymentRecord {
            transaction_id,
            deployment_id,
            candidate_digest,
            policy_clearance_digest: policy,
            source_revision: source,
            enrollment_generation: generation,
            asset_generation: self.stage.asset_generation(),
            storage_mount_identity,
            writer_identity,
            endpoint_identity,
            public_preimage_digest: selection_preimage_digest(None),
            recovery_public_key: recovery,
            launch: self.stage.launch(),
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

    /// The staged sealed Ubuntu golden, charged against held storage and bound only when
    /// the sealed build reads back with exactly these slots, identities and digests. The
    /// slots and evidence come from P0's held, pin-verified golden directory.
    fn publication(&self) -> Result<Option<GoldenPublication>> {
        let (recipe, template, generation, media_generation) = self.stage.golden();
        let (_, claim) = self.workload();
        let (_, _, capacity) = self.storage.observation(None)?;
        let pins = self.stage.custody_pins();
        let media = self.stage.golden_media();
        let [_, held, _] = self.storage.guest_directories()?;
        let (slots, evidence) = golden::inspect(
            held.as_fd(),
            &pins.golden_dir,
            generation,
            media,
            pins.hard_bound_bytes,
            &golden::PRODUCTION,
        )
        .context("held golden directory")?;
        Ok(Some(GoldenPublication {
            template: sealed_golden(template, recipe, (media[0].sha256, media[1].sha256), claim),
            generation,
            media_generation,
            recipe_id: hex::encode(recipe),
            slots,
            evidence,
            capacity: capacity.context("golden storage capacity unavailable")?,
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
