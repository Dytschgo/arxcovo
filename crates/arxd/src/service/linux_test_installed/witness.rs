//! Phase-specific live witness acquisition for the installed release (alignment §4.11). Every
//! field comes from a live observation or the enrolled custody, and every observation is
//! fallible: an unavailable or zero value is an error, never a `-1`/`0` stand-in. The paired
//! clock must sample in every phase. Release and qualification additionally require the actor
//! session to be alive, the storage writer custody and the public preimage digest; deployment,
//! writer and preimage facts come from [`DeploymentFacts`], whose production source is the
//! authenticated private stage plus the installed storage lease (`native::StagedDeployment`).
#![forbid(unsafe_code)]

use super::{
    clock::PairedClock,
    release::LiveWitnesses,
    release_store::{Preparation, PublicPreimage},
};
use crate::{
    service::{
        linux_test_vm_enrollment::ValidatedLinuxTestVmEnrollment, owner_cli::linux_test::NonzeroHex,
    },
    vm::{
        DiskClaim, HostObservation, Id, Resources,
        linux_installed::{ActorRpc, GoldenPublication},
    },
};
use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use std::{fs::File, io::Read};

const ELF_MAX: u64 = 1 << 30;
const TEXT_MAX: u64 = 4_096;

/// Which installed transition the witnesses are taken for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Phase {
    Admission,
    Release,
    Qualification,
}

/// Deployment, writer and preimage custody facts (storage and deployment slices).
pub(crate) struct DeploymentRecord {
    pub(crate) transaction_id: [u8; 16],
    pub(crate) deployment_id: [u8; 16],
    pub(crate) candidate_digest: [u8; 32],
    pub(crate) policy_clearance_digest: [u8; 32],
    pub(crate) source_revision: [u8; 32],
    pub(crate) enrollment_generation: u64,
    pub(crate) asset_generation: [u8; 32],
    pub(crate) storage_mount_identity: [u8; 32],
    pub(crate) writer_identity: [u8; 32],
    pub(crate) endpoint_identity: [u8; 32],
    pub(crate) public_preimage_digest: [u8; 32],
    pub(crate) recovery_public_key: [u8; 32],
    /// The manager-started actor unit's cgroup v2 path.
    pub(crate) actor_unit: String,
    pub(crate) writer_epoch: [u8; 16],
    pub(crate) policy_generation: u64,
    pub(crate) workload_policy: [u8; 32],
}

pub(crate) trait DeploymentFacts: Send + Sync {
    fn current(&self, db: Option<&rusqlite::Connection>) -> Result<DeploymentRecord>;
    /// A verified golden to publish through the controller's `seal_template` before binding,
    /// or `None` to bind an already sealed row only.
    fn publication(&self) -> Result<Option<GoldenPublication>> {
        Ok(None)
    }
    /// The public selection is still exactly the staged inactive preimage.
    fn verify_preimage(&self) -> Result<()> {
        bail!("no staged public preimage to verify")
    }
    /// The exact inactive public preimage (absence, or the disabled file with its metadata and
    /// parent/leaf identity) a tracked activation journals and its inverse must find unchanged.
    fn public_preimage(&self) -> Result<PublicPreimage> {
        bail!("no staged public preimage")
    }
    /// The pinned recipe resources and checked per-clone claim.
    fn workload(&self) -> Result<(Resources, DiskClaim)> {
        bail!("no staged workload pins")
    }
    /// Live host observation minus the owner reserve; unknown readings stay `None`.
    fn host_observation(&self) -> HostObservation {
        HostObservation {
            owner_idle: None,
            logical_cpus: None,
            available_ram: None,
            capacity: None,
        }
    }
    /// The staged one-use preparation the qualification commit consumes.
    fn preparation(&self) -> Result<Preparation> {
        bail!("no staged preparation")
    }
    /// The approved qualify cutoff; `None` keeps the route's fixed budget.
    fn qualify_budget(&self) -> Option<std::time::Duration> {
        None
    }
    /// The F-3e `lh03` storage probe through the installed storage custody.
    fn probe(&self) -> Result<()> {
        bail!("no installed storage custody to probe")
    }
    /// Staged golden `(template id, generation, recipe id, enrollment binding digest)`; the
    /// sealed catalog row is read back against it once the private VM ledger opens.
    fn golden(&self) -> Result<(Id, Id, String, [u8; 32])> {
        bail!("no staged golden pins")
    }
}

/// Uncomposed deployment double for tests: every acquisition refuses.
#[cfg(test)]
pub(crate) struct Unwired;

#[cfg(test)]
impl DeploymentFacts for Unwired {
    fn current(&self, _: Option<&rusqlite::Connection>) -> Result<DeploymentRecord> {
        bail!("installed deployment and storage writer custody are not composed (F-3e)")
    }
}

fn nz<const N: usize>(bytes: [u8; N], what: &str) -> Result<NonzeroHex<N>> {
    hex::encode(bytes)
        .parse()
        .map_err(|_| anyhow::anyhow!("{what} is unavailable"))
}

fn text(path: &str) -> Result<String> {
    let mut out = String::new();
    File::open(path)?
        .take(TEXT_MAX + 1)
        .read_to_string(&mut out)?;
    ensure!(u64::try_from(out.len())? <= TEXT_MAX, "{path} bound");
    Ok(out)
}

/// The kernel boot id from procfs.
pub(crate) fn host_boot_id() -> Result<[u8; 16]> {
    let raw = text("/proc/sys/kernel/random/boot_id")?;
    let hex: String = raw.trim().chars().filter(|c| *c != '-').collect();
    let mut id = [0; 16];
    hex::decode_to_slice(&hex, &mut id).context("boot id")?;
    ensure!(id != [0; 16], "boot id");
    Ok(id)
}

/// SHA-256 of the running executable image, read through `/proc/self/exe`.
pub(crate) fn running_elf_digest() -> Result<[u8; 32]> {
    let mut file = File::open("/proc/self/exe")?;
    let mut hasher = Sha256::new();
    let copied = std::io::copy(&mut (&mut file).take(ELF_MAX + 1), &mut hasher)?;
    ensure!(copied > 0 && copied <= ELF_MAX, "running image size");
    Ok(hasher.finalize().into())
}

/// The service's own systemd invocation id.
pub(crate) fn service_invocation() -> Result<[u8; 16]> {
    let v = std::env::var("INVOCATION_ID").context("service INVOCATION_ID")?;
    super::actor::parse_invocation(&v)
}

/// Identity of the service's own cgroup v2 path.
pub(crate) fn cgroup_identity() -> Result<[u8; 32]> {
    let path = super::actor::parse_cgroup(&text("/proc/self/cgroup")?)?;
    Ok(Sha256::new()
        .chain_update(b"arxcovo/service-cgroup/v1\0")
        .chain_update(path.as_bytes())
        .finalize()
        .into())
}

/// The live sources of one native effects instance.
pub(crate) struct WitnessSources<'a> {
    pub(crate) clock: &'a PairedClock,
    pub(crate) actor: &'a dyn ActorRpc,
    pub(crate) enrollment: &'a ValidatedLinuxTestVmEnrollment,
    /// The bound sealed golden generation (read back, or the staged pin before binding).
    pub(crate) golden_generation: [u8; 16],
    pub(crate) deployment: &'a dyn DeploymentFacts,
}

/// Acquires a full witness set for `phase`, or refuses. `custody_intact` is true only when
/// every live check of the phase passed.
pub(crate) fn acquire(
    phase: Phase,
    s: &WitnessSources<'_>,
    db: Option<&rusqlite::Connection>,
) -> Result<LiveWitnesses> {
    s.clock.sample().context("paired clock")?;
    let live = s.actor.alive();
    if phase != Phase::Admission {
        ensure!(live, "actor session is not alive");
    }
    let d = s.deployment.current(db)?;
    if phase != Phase::Admission {
        ensure!(
            d.writer_identity != [0; 32] && d.public_preimage_digest != [0; 32],
            "writer custody or preimage is unavailable"
        );
    }
    ensure!(d.enrollment_generation != 0, "enrollment generation");
    Ok(LiveWitnesses {
        transaction_id: nz(d.transaction_id, "transaction id")?,
        deployment_id: nz(d.deployment_id, "deployment id")?,
        candidate_digest: nz(d.candidate_digest, "candidate digest")?,
        policy_clearance_digest: nz(d.policy_clearance_digest, "policy clearance")?,
        running_elf_digest: nz(running_elf_digest()?, "running ELF")?,
        source_revision: d.source_revision,
        host_boot_id: nz(host_boot_id()?, "host boot id")?,
        service_invocation_id: nz(service_invocation()?, "service invocation")?,
        principal: s.enrollment.principal().to_owned(),
        uid: s.enrollment.uid(),
        gid: s.enrollment.primary_gid(),
        enrollment_generation: d.enrollment_generation,
        golden_generation: s.golden_generation,
        asset_generation: d.asset_generation,
        cgroup_identity: cgroup_identity()?,
        storage_mount_identity: d.storage_mount_identity,
        writer_identity: d.writer_identity,
        endpoint_identity: d.endpoint_identity,
        public_preimage_digest: d.public_preimage_digest,
        recovery_public_key: d.recovery_public_key,
        custody_intact: live,
    })
}

#[cfg(test)]
#[path = "tests/witness.rs"]
pub(crate) mod tests;
