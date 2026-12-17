//! The private TEST stage set (F-3 staging contract).
//!
//! Five fixed root-owned siblings of `arxd.json` are read as one coherent generation under the
//! same pinned parent and shared publisher lock as the inventory and the public selection:
//! `linux-test-{candidate,distribution,host,release,preparation}.json`. Each leaf is a regular
//! single-link 0600 file bounded to 16,384 bytes plus one overflow probe and verified again
//! after parsing. Schemas are strict: unknown fields, duplicate keys and trailing data refuse.
//! Host, release and preparation are version 4 together (ADR 0104): the host record names
//! the fixed relative `actor_leaf`, the full `arxcovo-b1` asset pin and the canonical launch
//! closure over that image and the release's `arxd` ELF. Each manager has an image digest
//! and its own exact capability bounding set (P0 `0x80005`, writer `0x80004`); any other
//! mask refuses. The retired `actor_unit` refuses.
//! Every file binds the next by length and digest, the release and preparation pin the exact
//! inactive public preimage (absent, or disabled bytes), the preparation names the current
//! manager invocation and boot, and a consumed nonce never stages again. The host record pins
//! owner/service/role identities and the actor leaf, assets (length, full and verity
//! digests), exec and launch closures, the sealed golden, storage limits and probe charges and policy digests; the
//! release pins the expected ELF, the monotonic clock domain and phase cutoffs; the
//! preparation names its enrolled peer; the workload block pins the recipe's guest resources
//! and checked image/metadata/staging maxima. A partial set refuses; an absent set is `None`.
//! Ordinary startup never calls this reader, so absent and disabled startup do no stage I/O;
//! only an `ARXQ` peer that resolved kernel credentials reaches it (F-3f).
#![forbid(unsafe_code)]

#[path = "stage/custody.rs"]
mod custody;
#[path = "stage/guest.rs"]
mod guest;
#[cfg(all(
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[path = "stage/install.rs"]
pub(in crate::service) mod install;
#[path = "stage/profile.rs"]
mod profile;
#[cfg(test)]
#[path = "stage/tests.rs"]
mod tests;

use std::{ffi::CStr, fs::File, os::fd::AsFd, sync::Arc};

use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use sha2::{Digest, Sha256};

use super::{
    Error, INVENTORY, Layout, Leaf, Policy, SELECTION, ServiceConfig, checked, named, protect,
    verify_parent,
};
use crate::{
    service::{
        config::Resolver,
        launch::{ActorLeaf, ImagePin, LaunchPins},
        layout::Platform,
        linux_test_vm_enrollment::{LinuxTestVmEnrollment, ValidatedLinuxTestVmEnrollment},
    },
    unix_ffi::flock,
    vm::{paths::ArtifactPin, qemu_distribution::EnrolledLinuxDistribution},
};
use profile::{HostPolicy, Storage, StorageProfile, Workload};

const NAMES: [&CStr; 5] = [
    c"linux-test-candidate.json",
    c"linux-test-distribution.json",
    c"linux-test-host.json",
    c"linux-test-release.json",
    c"linux-test-preparation.json",
];
const VERSION: u8 = 4;

/// A lowercase, exact-length, nonzero hex identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Hex<const N: usize>(pub(super) [u8; N]);

impl<'de, const N: usize> Deserialize<'de> for Hex<N> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        let mut out = [0; N];
        let ok = text.len() == 2 * N
            && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && hex::decode_to_slice(&text, &mut out).is_ok()
            && out != [0; N];
        ok.then_some(Self(out))
            .ok_or_else(|| serde::de::Error::custom("identity"))
    }
}

/// Length and SHA-256 of one bound file.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Pin {
    length: u64,
    pub(super) sha256: Hex<32>,
}

impl Pin {
    fn of(bytes: &[u8]) -> Self {
        Self {
            length: bytes.len() as u64,
            sha256: Hex(Sha256::digest(bytes).into()),
        }
    }
}

/// The exact inactive public selection the stage was prepared against.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Preimage {
    Absent,
    Disabled(Pin),
}

/// One pinned protected asset: exact length, full SHA-256 and fs-verity digest.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct AssetPin {
    pub(super) length: u64,
    pub(super) sha256: Hex<32>,
    pub(super) verity_sha256: Hex<32>,
}

/// Enumerated roles; no arbitrary command, caller path or unclassified descriptor is accepted.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "snake_case")]
pub(super) enum Role {
    Qualifier,
    Guest,
    Storage,
    Observer,
    Watchdog,
}
const ROLES: [Role; 5] = [
    Role::Qualifier,
    Role::Guest,
    Role::Storage,
    Role::Observer,
    Role::Watchdog,
];
const SERVICE_UNIT: &str = "arxd.service";

/// Host owner and service identities, the fixed actor leaf and the exact role set. The actor
/// is a child of `arxd.service` (M1), so there is no actor unit.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Identities {
    pub(super) owner_uid: u32,
    pub(super) owner_gid: u32,
    pub(super) service_unit: String,
    /// Exactly `actor/process` beneath the manager's unit cgroup; never a path or prefix.
    pub(super) actor_leaf: ActorLeaf,
    pub(super) roles: Vec<Role>,
}

/// Both managers use the installed `arxd` with distinct commands and unit bounds.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct ManagerPin {
    sha256: Hex<32>,
    capability_bounding_set: u64,
}

/// The P0 manager's exact unit bound: `CAP_CHOWN | CAP_DAC_READ_SEARCH | CAP_SYS_PTRACE`.
/// Only P0 needs `CAP_CHOWN` to assign the observer handoff group.
const P0_MANAGER_CAPABILITIES: u64 = 0x80005;
/// The writer manager's exact unit bound: `CAP_DAC_READ_SEARCH | CAP_SYS_PTRACE`.
const WRITER_MANAGER_CAPABILITIES: u64 = 0x80004;

impl ManagerPin {
    fn values(self) -> ([u8; 32], u64) {
        (self.sha256.0, self.capability_bounding_set)
    }

    /// The pin names `elf` and exactly `mask`; any wider or narrower bound refuses.
    fn is(self, elf: [u8; 32], mask: u64) -> bool {
        self.values() == (elf, mask)
    }
}

/// D2's standalone publisher consumes the same strict pins under guest.publisher.
use crate::service::guest_config::Pins as PublisherPin;

impl super::PrivateStage {
    pub(in crate::service) fn publisher_pins(&self) -> &PublisherPin {
        &self.0.host_pins.assets.publisher
    }
}

/// Pinned qualifier, guest, bootstrap and B1 assets plus the exec and launch closures.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Assets {
    pub(super) qemu: AssetPin,
    pub(super) seabios: AssetPin,
    pub(super) ovmf_code: AssetPin,
    pub(super) bootstrap: AssetPin,
    pub(super) b1_attestor: AssetPin,
    pub(super) qualifier_closure: Hex<32>,
    pub(super) guest_closure: Hex<32>,
    /// The canonical M1 launch closure (`service::launch::closure`).
    pub(super) launch_closure: Hex<32>,
    pub(super) p0_manager: ManagerPin,
    pub(super) writer_manager: ManagerPin,
    pub(super) publisher: PublisherPin,
}

/// The sealed LH-04 golden: recipe, template, golden and media generations, media digests.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Golden {
    pub(super) recipe: Hex<32>,
    pub(super) template: Hex<16>,
    pub(super) generation: Hex<16>,
    pub(super) media_generation: u64,
    pub(super) disk_length: u64,
    pub(super) vars_length: u64,
    pub(super) disk_sha256: Hex<32>,
    pub(super) vars_sha256: Hex<32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HostRecord {
    version: u8,
    deployment: Hex<16>,
    host: Hex<16>,
    enrollment_generation: u64,
    distribution: Pin,
    identities: Identities,
    assets: Assets,
    golden: Golden,
    storage: Storage,
    storage_profile: StorageProfile,
    custody: custody::Custody,
    guest: guest::Guest,
    qualifier: guest::Qualifier,
    workload: Workload,
    policy: HostPolicy,
}

/// The expected host profile; observed proofs still come from the held objects.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct HostPins {
    pub(super) identities: Identities,
    pub(super) assets: Assets,
    pub(super) golden: Golden,
    pub(super) storage: Storage,
    pub(super) profile: StorageProfile,
    custody: custody::Custody,
    guest: guest::Guest,
    qualifier: guest::Qualifier,
    pub(super) workload: Workload,
    pub(super) policy: HostPolicy,
}

impl HostPins {
    fn coherent(&self, candidate: &ValidatedLinuxTestVmEnrollment) -> bool {
        let ids = &self.identities;
        let mut roles = ids.roles.clone();
        roles.sort_unstable();
        roles.dedup();
        let a = &self.assets;
        let st = self.storage;
        ids.owner_uid != 0
            && ids.owner_gid != 0
            && (ids.owner_uid, ids.owner_gid) == (candidate.uid(), candidate.primary_gid())
            && ids.service_unit == SERVICE_UNIT
            && ids.actor_leaf == ActorLeaf::FIXED
            && roles.len() == ids.roles.len()
            && roles == ROLES
            && [a.qemu, a.seabios, a.ovmf_code, a.bootstrap, a.b1_attestor]
                .iter()
                .all(|pin| pin.length > 0)
            && self.golden.media_generation != 0
            && (1..=self.custody.hard_bound.bytes).contains(&self.golden.disk_length)
            && (1..=self.custody.hard_bound.bytes).contains(&self.golden.vars_length)
            && self.golden.disk_sha256 != self.golden.vars_sha256
            && self.custody.coherent(&self.profile, st, ids.owner_gid)
            && self.guest.coherent()
            && self.qualifier.coherent()
            && self.guest.publisher == a.publisher
            && st.coherent()
            && self.workload.coherent(st)
            && self
                .profile
                .coherent(st, ids.owner_gid, candidate.paths().0)
    }
}

/// The approved clock domain for every deadline and receipt time.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(super) enum ClockDomain {
    ClockMonotonic,
}

/// Approved per-phase cutoffs (milliseconds) within the CLI's fixed control budgets.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Cutoffs {
    #[serde(rename = "qualify_ms")]
    pub(super) qualify: u64,
    #[serde(rename = "activate_ms")]
    pub(super) activate: u64,
    #[serde(rename = "revoke_ms")]
    pub(super) revoke: u64,
}
const QUALIFY_BUDGET_MS: u64 = 60_000;
const CONTROL_BUDGET_MS: u64 = 15_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    version: u8,
    transaction: Hex<16>,
    deployment: Hex<16>,
    candidate: Pin,
    host: Pin,
    expected_elf: Hex<32>,
    source_revision: Hex<32>,
    policy_fingerprint: Hex<32>,
    recovery_key: Hex<32>,
    clock_domain: ClockDomain,
    cutoffs: Cutoffs,
    public_preimage: Preimage,
}

impl Release {
    fn coherent(&self) -> bool {
        let c = self.cutoffs;
        matches!(self.clock_domain, ClockDomain::ClockMonotonic)
            && (1..=QUALIFY_BUDGET_MS).contains(&c.qualify)
            && (1..=CONTROL_BUDGET_MS).contains(&c.activate)
            && (1..=CONTROL_BUDGET_MS).contains(&c.revoke)
    }
}

/// The enrolled peer the private stager named for this preparation.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrolledPeer {
    uid: u32,
    gid: u32,
    principal: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Purpose {
    Prepare,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Preparation {
    version: u8,
    purpose: Purpose,
    transaction: Hex<16>,
    deployment: Hex<16>,
    release: Pin,
    candidate_sha256: Hex<32>,
    nonce: Hex<32>,
    invocation: Hex<16>,
    boot: Hex<16>,
    enrolled_peer: EnrolledPeer,
    public_preimage: Preimage,
    deadline_utc_ms: i64,
    deadline_monotonic_ms: i64,
}

/// The one-use preparation as staged; the private release DB consumes it by insert-unique.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct StagedPreparation {
    pub(super) nonce: [u8; 32],
    pub(super) transaction_id: [u8; 16],
    pub(super) deployment_id: [u8; 16],
    pub(super) release_digest: [u8; 32],
    pub(super) candidate_digest: [u8; 32],
    pub(super) deadline_utc_ms: i64,
    pub(super) deadline_monotonic_ms: i64,
}

/// One authenticated, immutable stage generation.
pub(super) struct Stage {
    pub(super) candidate: Arc<ValidatedLinuxTestVmEnrollment>,
    pub(super) distribution: EnrolledLinuxDistribution,
    /// Stable host identity and enrollment generation.
    pub(super) host: ([u8; 16], u64),
    /// Owner/service/role identities, actor leaf, assets, golden, storage and policy pins.
    pub(super) host_pins: HostPins,
    /// The typed M1 launch tuple: actor leaf, B1 pin, release `arxd` and launch closure.
    pub(super) launch: LaunchPins,
    /// Expected source revision, policy fingerprint and recovery Ed25519 public key.
    pub(super) release: ([u8; 32], [u8; 32], [u8; 32]),
    /// Expected running ELF digest and the approved monotonic phase cutoffs.
    pub(super) expected_elf: [u8; 32],
    pub(super) cutoffs: Cutoffs,
    pub(super) preimage: Preimage,
    pub(super) preparation: StagedPreparation,
    /// Digest over all five file pins, pinned on the control exchange at ACK.
    pub(super) digest: [u8; 32],
}

/// What the current manager expects of a stage it may act on.
pub(super) struct Expected<'a, R> {
    pub(super) layout: &'a Layout,
    pub(super) resolver: &'a R,
    pub(super) invocation: [u8; 16],
    pub(super) boot: [u8; 16],
    pub(super) consumed: &'a dyn Fn(&[u8; 32]) -> bool,
}

/// Reads the installed stage set; `None` when no private file exists.
pub(super) fn read_stage<R: Resolver>(expected: &Expected<'_, R>) -> Result<Option<Stage>, Error> {
    let layout = expected.layout;
    if layout.platform() != Platform::Linux
        || layout.config().file_name() != Some("arxd.json".as_ref())
    {
        return Err(Error::Layout);
    }
    let path = layout.config().parent().ok_or(Error::Layout)?;
    let parent = checked(path, true, Policy::PrivateDirectory, false)?;
    read_set(
        &parent.file,
        |file| protect(file, Policy::PrivateFile),
        || verify_parent(path, &parent),
        |inventory, public, set| parse_stage(expected, inventory, public, set),
    )
}

fn read_set<T>(
    parent: &File,
    check_leaf: impl Fn(&File) -> Result<(), Error>,
    verify_parent: impl Fn() -> Result<(), Error>,
    parse: impl FnOnce(&[u8], Option<&[u8]>, [&[u8]; 5]) -> Result<T, Error>,
) -> Result<Option<T>, Error> {
    flock(parent.as_fd(), libc::LOCK_SH | libc::LOCK_NB).map_err(|_| Error::Layout)?;
    verify_parent()?;
    let mut leaves = Vec::with_capacity(NAMES.len());
    for name in NAMES {
        leaves.push(Leaf::open(parent, name)?);
    }
    let present = leaves.iter().filter(|leaf| leaf.is_some()).count();
    if present == 0 {
        verify_parent()?;
        return Ok(None);
    }
    let mut leaves: Vec<Leaf> = leaves.into_iter().flatten().collect();
    if leaves.len() != NAMES.len() {
        return Err(Error::Config);
    }
    let mut inventory = Leaf::open(parent, INVENTORY)?.ok_or(Error::Layout)?;
    let mut public = Leaf::open(parent, SELECTION)?;
    let inventory_bytes = inventory.read(&check_leaf)?;
    let public_bytes = public
        .as_mut()
        .map(|leaf| leaf.read(&check_leaf))
        .transpose()?;
    let mut set = Vec::with_capacity(NAMES.len());
    for leaf in &mut leaves {
        set.push(leaf.read(&check_leaf)?);
    }
    let parsed = parse(
        &inventory_bytes,
        public_bytes.as_deref(),
        [&set[0], &set[1], &set[2], &set[3], &set[4]],
    );
    inventory.verify(parent, INVENTORY, &check_leaf)?;
    match &public {
        Some(leaf) => leaf.verify(parent, SELECTION, &check_leaf)?,
        None if named(parent, SELECTION)?.is_some() => return Err(Error::Layout),
        None => {}
    }
    for (leaf, name) in leaves.iter().zip(NAMES) {
        leaf.verify(parent, name, &check_leaf)?;
    }
    verify_parent()?;
    parsed.map(Some)
}

fn strict<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    if bytes.trim_ascii_start().first() != Some(&b'{') {
        return Err(Error::Config);
    }
    serde_json::from_slice(bytes).map_err(|_| Error::Config)
}

/// The typed M1 tuple: the host's leaf, B1 pin and closure with the release's `arxd` ELF.
fn launch_pins(host: &HostRecord, release: &Release) -> LaunchPins {
    let b1 = host.assets.b1_attestor;
    LaunchPins {
        actor_leaf: host.identities.actor_leaf,
        b1_attestor: ImagePin {
            length: b1.length,
            sha256: b1.sha256.0,
            verity_sha256: b1.verity_sha256.0,
        },
        arxd: release.expected_elf.0,
        launch_closure: host.assets.launch_closure.0,
    }
}

fn parse_stage<R: Resolver>(
    expected: &Expected<'_, R>,
    inventory: &[u8],
    public: Option<&[u8]>,
    [candidate, distribution, host, release, preparation]: [&[u8]; 5],
) -> Result<Stage, Error> {
    let config = ServiceConfig::parse_inventory(inventory, expected.layout, expected.resolver)?;
    let enrollment = |bytes| {
        LinuxTestVmEnrollment::parse(bytes)
            .and_then(|e| e.validate(expected.layout, &config, expected.resolver))
            .map_err(|_| Error::Config)
    };
    // The public selection must be the exact inactive preimage; an enabled one refuses.
    let observed = match public {
        None => Preimage::Absent,
        Some(bytes) if enrollment(bytes)?.is_none() => Preimage::Disabled(Pin::of(bytes)),
        Some(_) => return Err(Error::Config),
    };
    let candidate_enrollment = enrollment(candidate)?.ok_or(Error::Config)?;
    let host_record: HostRecord = strict(host)?;
    let release_record: Release = strict(release)?;
    let prep: Preparation = strict(preparation)?;
    let approved = ArtifactPin {
        size: host_record.distribution.length,
        sha256: host_record.distribution.sha256.0,
    };
    let enrolled = EnrolledLinuxDistribution::from_receipt(Some(approved), distribution)
        .ok_or(Error::Config)?;
    let launch = launch_pins(&host_record, &release_record);
    let host_pins = HostPins {
        identities: host_record.identities,
        assets: host_record.assets,
        golden: host_record.golden,
        storage: host_record.storage,
        profile: host_record.storage_profile,
        custody: host_record.custody,
        guest: host_record.guest,
        qualifier: host_record.qualifier,
        workload: host_record.workload,
        policy: host_record.policy,
    };
    let coherent = [host_record.version, release_record.version, prep.version] == [VERSION; 3]
        && host_pins
            .assets
            .p0_manager
            .is(release_record.expected_elf.0, P0_MANAGER_CAPABILITIES)
        && host_pins
            .assets
            .writer_manager
            .is(release_record.expected_elf.0, WRITER_MANAGER_CAPABILITIES)
        && matches!(prep.purpose, Purpose::Prepare)
        && host_record.enrollment_generation != 0
        && host_pins.coherent(&candidate_enrollment)
        && launch.coherent()
        && release_record.coherent()
        && candidate_enrollment.matches_peer(
            prep.enrolled_peer.uid,
            prep.enrolled_peer.gid,
            &prep.enrolled_peer.principal,
        )
        && release_record.deployment == host_record.deployment
        && prep.deployment == host_record.deployment
        && prep.transaction == release_record.transaction
        && release_record.candidate == Pin::of(candidate)
        && release_record.host == Pin::of(host)
        && prep.release == Pin::of(release)
        && prep.candidate_sha256 == Pin::of(candidate).sha256
        && release_record.public_preimage == observed
        && prep.public_preimage == observed
        && prep.deadline_utc_ms > 0
        && prep.deadline_monotonic_ms > 0
        && (prep.invocation.0, prep.boot.0) == (expected.invocation, expected.boot)
        && !(expected.consumed)(&prep.nonce.0);
    if !coherent {
        return Err(Error::Config);
    }
    let mut digest = Sha256::new();
    for bytes in [candidate, distribution, host, release, preparation] {
        let pin = Pin::of(bytes);
        digest.update(pin.length.to_le_bytes());
        digest.update(pin.sha256.0);
    }
    Ok(Stage {
        candidate: Arc::new(candidate_enrollment),
        distribution: enrolled,
        host: (host_record.host.0, host_record.enrollment_generation),
        host_pins,
        launch,
        expected_elf: release_record.expected_elf.0,
        cutoffs: release_record.cutoffs,
        release: (
            release_record.source_revision.0,
            release_record.policy_fingerprint.0,
            release_record.recovery_key.0,
        ),
        preimage: observed,
        preparation: StagedPreparation {
            nonce: prep.nonce.0,
            transaction_id: prep.transaction.0,
            deployment_id: prep.deployment.0,
            release_digest: prep.release.sha256.0,
            candidate_digest: prep.candidate_sha256.0,
            deadline_utc_ms: prep.deadline_utc_ms,
            deadline_monotonic_ms: prep.deadline_monotonic_ms,
        },
        digest: digest.finalize().into(),
    })
}
