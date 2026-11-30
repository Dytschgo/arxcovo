use super::{
    AggregateBackingCap, CollectMode, ExecutionProfile, FileIdentity, GIB, NativeRefusal,
    RAM_RESERVE, ReleaseEnrollment, ReleaseImage, WitnessEnrollment, host_resources,
    hypervisor_present, launch, measured_host_memory, test,
};
use crate::vm::qualification_record::digest;
use serde::{Deserialize, Serialize};

const DECISION_DATE: &str = "2026-11-30";
const DECISION_REASON: &str = "owner-approved-16-gib-reserve";
const DEFAULT_TEST_FLOOR: u64 = RAM_RESERVE + 7 * GIB;
const FREE_COMMIT_FLOOR: u64 = 10 * GIB;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum TestRamPolicy {
    #[default]
    Standard,
    OwnerWaiver,
}

impl TestRamPolicy {
    pub(super) fn apply_waiver(self, default: u64) -> u64 {
        match self {
            Self::Standard => default,
            Self::OwnerWaiver => RAM_RESERVE,
        }
    }

    fn check_ram(self, cpus: u32, free_ram: u64) -> Result<(), NativeRefusal> {
        if cpus < 2 || free_ram < self.apply_waiver(DEFAULT_TEST_FLOOR) {
            return Err(NativeRefusal::ReservesUnverified);
        }
        Ok(())
    }

    fn check_preflight(
        self,
        cpus: u32,
        free_ram: u64,
        free_commit: u64,
    ) -> Result<(), NativeRefusal> {
        self.check_ram(cpus, free_ram)?;
        // A direct pinned invocation also honors the wrapper's admission commit floor.
        if self == Self::OwnerWaiver && free_commit < FREE_COMMIT_FLOOR {
            return Err(NativeRefusal::ReservesUnverified);
        }
        Ok(())
    }

    pub(super) fn check_preflight_host(self) -> Result<(u32, u64), NativeRefusal> {
        let reason = NativeRefusal::ReservesUnverified;
        let (cpus, memory) = measured_host_memory().map_err(|_| reason)?;
        // Windows reports the smaller of system-wide and process commit headroom.
        self.check_preflight(cpus, memory.ullAvailPhys, memory.ullAvailPageFile)?;
        Ok((cpus, memory.ullAvailPhys))
    }

    pub(super) fn check_live(self) -> Result<(), NativeRefusal> {
        let (cpus, ram) = host_resources()?;
        self.check_ram(cpus, ram)?;
        hypervisor_present()?
            .then_some(())
            .ok_or(NativeRefusal::ReservesUnverified)
    }

    pub(super) fn claim_json(self) -> Result<Vec<u8>, serde_json::Error> {
        #[derive(Serialize)]
        struct Receipt {
            claim: &'static str,
            free_ram_floor_bytes: u64,
            owner_waiver: Option<OwnerWaiver>,
        }

        serde_json::to_vec(&Receipt {
            claim: "arx-vm-qualify",
            free_ram_floor_bytes: self.apply_waiver(DEFAULT_TEST_FLOOR),
            owner_waiver: (self == Self::OwnerWaiver).then(|| OwnerWaiver {
                date: DECISION_DATE.to_owned(),
                reason: DECISION_REASON.to_owned(),
                free_ram_floor_bytes: RAM_RESERVE,
            }),
        })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct OwnerWaiver {
    date: String,
    reason: String,
    free_ram_floor_bytes: u64,
}

fn read_waiver<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<OwnerWaiver>, D::Error> {
    let waiver = OwnerWaiver::deserialize(deserializer)?;
    if waiver.date != DECISION_DATE
        || waiver.reason != DECISION_REASON
        || waiver.free_ram_floor_bytes != RAM_RESERVE
    {
        return Err(serde::de::Error::custom("invalid owner RAM waiver"));
    }
    Ok(Some(waiver))
}

/// Parse the same held bytes matched to the wrapper's enrollment pin. Review
/// and daemon readback may reuse the enrollment without inheriting a waiver.
pub(super) fn read_enrollment(
    bytes: &[u8],
    full_test: bool,
    mode: CollectMode<'_>,
) -> Result<(Enrollment, TestRamPolicy), NativeRefusal> {
    let reason = NativeRefusal::QualificationMissing;
    if let CollectMode::Qualifier(Some(pin)) = mode
        && (!full_test || digest(bytes) != pin)
    {
        return Err(reason);
    }
    let enrollment: Enrollment = serde_json::from_slice(bytes).map_err(|_| reason)?;
    let policy = match (enrollment.owner_waiver.is_some(), mode) {
        (true, CollectMode::Qualifier(Some(_))) => TestRamPolicy::OwnerWaiver,
        (true, CollectMode::Qualifier(None)) => return Err(reason),
        _ => TestRamPolicy::Standard,
    };
    Ok((enrollment, policy))
}

/// Private local enrollment. Only the validated waiver enters the receipt.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Enrollment {
    pub(super) owner_sid: String,
    /// Early diagnostic enrollments predate explicit mode and release pins.
    pub(super) execution_profile: Option<ExecutionProfile>,
    #[serde(default, deserialize_with = "read_waiver")]
    owner_waiver: Option<OwnerWaiver>,
    pub(super) release: Option<ReleaseEnrollment>,
    pub(super) storage: Option<test::StorageEnrollment>,
    #[serde(default)]
    pub(super) aggregate_backing_cap_bytes: AggregateBackingCap,
    pub(super) network: Option<test::NetworkEnrollment>,
    pub(super) windows_setup_vars: Option<ReleaseImage>,
    pub(super) windows_recipe: Option<launch::WindowsEnrollment>,
    pub(super) ubuntu_guest: Option<ReleaseImage>,
    /// Enrolled witness account for the full TEST console-switch prompt loop.
    pub(super) witness_session: Option<WitnessEnrollment>,
    pub(super) stock_bundle: String,
    pub(super) trial_root: String,
    pub(super) trial_volume: VolumePin,
    /// The mount manager's `\\?\Volume{GUID}\` name of the trial volume.
    pub(super) trial_volume_guid: String,
    pub(super) trial_identity: VolumePin,
    pub(super) outer_root: String,
    pub(super) backing_file: String,
    pub(super) backing_identity: VolumePin,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct VolumePin {
    volume: u64,
    file: [u8; 16],
}

impl VolumePin {
    pub(super) fn matches(&self, id: FileIdentity) -> bool {
        self.volume == id.volume && self.file == id.file
    }
}

#[cfg(test)]
mod tests;
