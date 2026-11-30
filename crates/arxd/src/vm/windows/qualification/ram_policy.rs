use super::{
    AggregateBackingCap, CollectMode, ExecutionProfile, FileIdentity, GIB, NativeRefusal,
    RAM_RESERVE, ReleaseEnrollment, ReleaseImage, WitnessEnrollment, boot, host_resources,
    hypervisor_present, launch, measured_host_memory, test,
};
use crate::vm::qualification_record::{Hash, MAX_VALIDITY, digest};
use serde::{Deserialize, Serialize, de};

const WAIVER_REASON: &str = "owner-approved-16-gib-reserve";
const DEFAULT_FLOOR: u64 = RAM_RESERVE + 7 * GIB;
const FREE_COMMIT_FLOOR: u64 = 10 * GIB;
// Common range for UTC Unix seconds in Rust and PowerShell's DateTimeOffset.
const MAX_UTC: u64 = 253_402_300_799;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct RamPolicy(Option<OwnerWaiver>);

impl RamPolicy {
    pub(super) fn is_waived(self) -> bool {
        self.0.is_some()
    }

    pub(super) fn apply_waiver(self, default: u64) -> u64 {
        if self.is_waived() {
            RAM_RESERVE
        } else {
            default
        }
    }

    pub(super) fn validate_current(self, now: u64) -> Result<(), NativeRefusal> {
        if let Some(waiver) = self.0
            && !(waiver.valid_from..waiver.valid_until).contains(&now)
        {
            return Err(NativeRefusal::QualificationMissing);
        }
        Ok(())
    }

    pub(super) fn for_collection(
        waiver: Option<OwnerWaiver>,
        pinned: bool,
        now: u64,
    ) -> Result<Self, NativeRefusal> {
        let policy = Self(waiver);
        if policy.is_waived() && !pinned {
            return Err(NativeRefusal::QualificationMissing);
        }
        policy.validate_current(now)?;
        Ok(policy)
    }

    fn check_ram(self, cpus: u32, free_ram: u64) -> Result<(), NativeRefusal> {
        if cpus < 2 || free_ram < self.apply_waiver(DEFAULT_FLOOR) {
            return Err(NativeRefusal::ReservesUnverified);
        }
        Ok(())
    }

    fn check_preflight(
        self,
        cpus: u32,
        free_ram: u64,
        free_commit: u64,
        now: u64,
    ) -> Result<(), NativeRefusal> {
        self.validate_current(now)?;
        self.check_ram(cpus, free_ram)?;
        // A direct pinned invocation also honors the wrapper's admission commit floor.
        if self.is_waived() && free_commit < FREE_COMMIT_FLOOR {
            return Err(NativeRefusal::ReservesUnverified);
        }
        Ok(())
    }

    pub(super) fn check_preflight_host(self) -> Result<(u32, u64), NativeRefusal> {
        let reason = NativeRefusal::ReservesUnverified;
        let (cpus, memory) = measured_host_memory().map_err(|_| reason)?;
        // Windows reports the smaller of system-wide and process commit headroom.
        self.check_preflight(
            cpus,
            memory.ullAvailPhys,
            memory.ullAvailPageFile,
            boot::now().utc,
        )?;
        Ok((cpus, memory.ullAvailPhys))
    }

    pub(super) fn check_live(self) -> Result<(), NativeRefusal> {
        let (cpus, ram) = host_resources()?;
        self.validate_current(boot::now().utc)?;
        self.check_ram(cpus, ram)?;
        hypervisor_present()?
            .then_some(())
            .ok_or(NativeRefusal::ReservesUnverified)
    }

    pub(super) fn claim_json(self) -> Result<Vec<u8>, serde_json::Error> {
        #[derive(Serialize)]
        struct WaiverReceipt {
            reason: &'static str,
            free_ram_floor_bytes: u64,
            #[serde(flatten)]
            window: OwnerWaiver,
        }

        #[derive(Serialize)]
        struct Receipt {
            claim: &'static str,
            free_ram_floor_bytes: u64,
            owner_waiver: Option<WaiverReceipt>,
        }

        serde_json::to_vec(&Receipt {
            claim: "arx-vm-qualify",
            free_ram_floor_bytes: self.apply_waiver(DEFAULT_FLOOR),
            owner_waiver: self.0.map(|window| WaiverReceipt {
                reason: WAIVER_REASON,
                free_ram_floor_bytes: RAM_RESERVE,
                window,
            }),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub(super) struct OwnerWaiver {
    valid_from: u64,
    valid_until: u64,
}

pub(super) fn read_waiver<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<OwnerWaiver>, D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawWaiver {
        reason: String,
        free_ram_floor_bytes: u64,
        valid_from: u64,
        valid_until: u64,
    }

    struct Object;
    impl<'de> de::Visitor<'de> for Object {
        type Value = RawWaiver;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("an owner RAM waiver object")
        }

        fn visit_map<M: de::MapAccess<'de>>(self, map: M) -> Result<RawWaiver, M::Error> {
            RawWaiver::deserialize(de::value::MapAccessDeserializer::new(map))
        }
    }
    let RawWaiver {
        reason,
        free_ram_floor_bytes,
        valid_from,
        valid_until,
    } = deserializer.deserialize_map(Object)?;
    if reason != WAIVER_REASON
        || free_ram_floor_bytes != RAM_RESERVE
        || valid_from == 0
        || valid_until <= valid_from
        || valid_until > MAX_UTC
        || valid_until - valid_from > MAX_VALIDITY
    {
        return Err(de::Error::custom("invalid owner RAM waiver"));
    }
    Ok(Some(OwnerWaiver {
        valid_from,
        valid_until,
    }))
}

pub(super) fn verify_pin(bytes: &[u8], pin: Option<Hash>) -> Result<(), NativeRefusal> {
    if pin.is_some_and(|pin| digest(bytes) != pin) {
        return Err(NativeRefusal::QualificationMissing);
    }
    Ok(())
}

/// Parse the same held bytes matched to the wrapper's enrollment pin. Review
/// and daemon readback may reuse the enrollment without inheriting a waiver.
pub(super) fn read_enrollment(
    bytes: &[u8],
    full_test: bool,
    mode: CollectMode<'_>,
    now: u64,
) -> Result<(Enrollment, RamPolicy), NativeRefusal> {
    let reason = NativeRefusal::QualificationMissing;
    let pin = match mode {
        CollectMode::Qualifier(pin) if full_test || pin.is_none() => pin,
        CollectMode::Qualifier(_) => return Err(reason),
        _ => None,
    };
    verify_pin(bytes, pin)?;
    let enrollment: Enrollment = serde_json::from_slice(bytes).map_err(|_| reason)?;
    let policy = if mode.is_qualifier() {
        RamPolicy::for_collection(enrollment.owner_waiver, pin.is_some(), now)?
    } else {
        RamPolicy::default()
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
pub(super) mod tests;
