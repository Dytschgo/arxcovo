//! The private TEST stage set (F-3 staging contract).
//!
//! Five fixed root-owned siblings of `arxd.json` are read as one coherent generation under the
//! same pinned parent and shared publisher lock as the inventory and the public selection:
//! `linux-test-{candidate,distribution,host,release,preparation}.json`. Each leaf is a regular
//! single-link 0600 file bounded to 16,384 bytes plus one overflow probe and verified again
//! after parsing. Schemas are strict: unknown fields, duplicate keys and trailing data refuse.
//! Every file binds the next by length and digest, the release and preparation pin the exact
//! inactive public preimage (absent, or disabled bytes), the preparation names the current
//! manager invocation and boot, and a consumed nonce never stages again. A partial set refuses;
//! an absent set is `None`. Ordinary startup never calls this reader, so absent and disabled
//! startup do no stage I/O. F-3b composes it behind the private qualify control exchange.
#![forbid(unsafe_code)]

#[cfg(test)]
#[path = "stage/tests.rs"]
mod tests;

use std::{ffi::CStr, fs::File, os::fd::AsFd};

use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use sha2::{Digest, Sha256};

use super::{
    Error, INVENTORY, Layout, Leaf, NativeResolver, Policy, SELECTION, ServiceConfig, checked,
    named, protect, verify_parent,
};
use crate::{
    service::{
        config::Resolver,
        layout::Platform,
        linux_test_vm_enrollment::{LinuxTestVmEnrollment, ValidatedLinuxTestVmEnrollment},
    },
    unix_ffi::flock,
    vm::{paths::ArtifactPin, qemu_distribution::EnrolledLinuxDistribution},
};

const NAMES: [&CStr; 5] = [
    c"linux-test-candidate.json",
    c"linux-test-distribution.json",
    c"linux-test-host.json",
    c"linux-test-release.json",
    c"linux-test-preparation.json",
];
const VERSION: u8 = 1;

/// A lowercase, exact-length, nonzero hex identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Hex<const N: usize>([u8; N]);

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
    sha256: Hex<32>,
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HostRecord {
    version: u8,
    deployment: Hex<16>,
    host: Hex<16>,
    enrollment_generation: u64,
    distribution: Pin,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    version: u8,
    transaction: Hex<16>,
    deployment: Hex<16>,
    candidate: Pin,
    host: Pin,
    source_revision: Hex<32>,
    policy_fingerprint: Hex<32>,
    recovery_key: Hex<32>,
    public_preimage: Preimage,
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
    pub(super) candidate: ValidatedLinuxTestVmEnrollment,
    pub(super) distribution: EnrolledLinuxDistribution,
    /// Stable host identity and enrollment generation.
    pub(super) host: ([u8; 16], u64),
    /// Expected source revision, policy fingerprint and recovery Ed25519 public key.
    pub(super) release: ([u8; 32], [u8; 32], [u8; 32]),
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
pub(super) fn read_stage(expected: &Expected<'_, NativeResolver>) -> Result<Option<Stage>, Error> {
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
    let coherent = [host_record.version, release_record.version, prep.version] == [VERSION; 3]
        && matches!(prep.purpose, Purpose::Prepare)
        && host_record.enrollment_generation != 0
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
        candidate: candidate_enrollment,
        distribution: enrolled,
        host: (host_record.host.0, host_record.enrollment_generation),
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
