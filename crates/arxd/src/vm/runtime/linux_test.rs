use super::{NativeRefusal, fresh_observation};
use crate::vm::{linux_kvm::KvmDeviceEvidence, linux_kvm_paused::Owner};
use anyhow::{Result, ensure};
use std::time::Instant;

pub(in crate::vm) fn check_preflight(
    kvm: &KvmDeviceEvidence,
    owner: Owner,
    now: Instant,
) -> Result<()> {
    ensure!(
        owner.valid() && kvm.owner() == owner,
        "Linux TEST KVM owner changed"
    );
    fresh_observation(
        kvm.observed_since(),
        now,
        NativeRefusal::QualificationMissing,
    )
    .map_err(|reason| anyhow::anyhow!("Linux TEST KVM qualification refused: {reason:?}"))
}
