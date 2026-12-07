//! Diskless pause-only KVM qualification. Installed dispatch stays dormant.

use std::{
    io::{self, Read, Seek},
    time::{Duration, Instant as HostInstant},
};

use tokio::{
    io::split,
    time::{Instant, timeout_at},
};

use super::{
    paths::{ArtifactPin, FileIdentity},
    qemu_args::KVM_PAUSED_ARGS,
    qemu_distribution::EnrolledLinuxDistribution,
    qmp::{ChannelError, Qmp, bounded, check_observation_cutoff},
};
use crate::service::Shutdown;

const MAX_IMAGE: u64 = 512 * 1024 * 1024;
const MAX_FIRMWARE: u64 = 16 * 1024 * 1024;
const SETUP: Duration = Duration::from_secs(10);
const CLEANUP: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Owner {
    pub uid: u32,
    pub gid: u32,
}

impl Owner {
    pub(super) fn valid(self) -> bool {
        (1000..u32::MAX).contains(&self.uid) && (1..u32::MAX).contains(&self.gid)
    }
}

/// An API-version-checked device observation from the launch worker.
pub(super) struct OwnerKvmEvidence {
    owner: Owner,
    observed_since: HostInstant,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl From<super::linux_kvm::KvmDeviceEvidence> for OwnerKvmEvidence {
    fn from(device: super::linux_kvm::KvmDeviceEvidence) -> Self {
        Self {
            owner: device.owner(),
            observed_since: device.observed_since(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Failure {
    ImagePin,
    FirmwarePin,
    ImageCustody,
    FirmwareCustody,
    Owner,
    OwnerKvm,
    Transport,
    Start,
    ChildIdentity,
    CustodyUsed,
    PauseUnconfirmed,
    Channel(ChannelError),
    Cleanup,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Release {
    Undispatched,
    Reaped,
    Unconfirmed,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Refusal {
    pub reason: Failure,
    pub release: Release,
}

impl From<ChannelError> for Failure {
    fn from(error: ChannelError) -> Self {
        Self::Channel(error)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct AssetEvidence {
    identity: FileIdentity,
    verity_sha256: [u8; 32],
}

/// Owns the same held objects checked for the launch, including writer
/// exclusion on each object from before its byte-pin check.
pub(super) struct PinnedAssets<A> {
    image: A,
    firmware: A,
    image_identity: FileIdentity,
}

impl<A: Read + Seek> PinnedAssets<A> {
    fn verify(
        (image, image_pin, expected_image): (A, ArtifactPin, AssetEvidence),
        (firmware, firmware_pin, expected_firmware): (A, ArtifactPin, AssetEvidence),
        inspect: impl Fn(&A) -> Option<AssetEvidence>,
    ) -> Result<Self, Failure> {
        if inspect(&image) != Some(expected_image) {
            return Err(Failure::ImageCustody);
        }
        if expected_firmware.identity == expected_image.identity
            || inspect(&firmware) != Some(expected_firmware)
        {
            return Err(Failure::FirmwareCustody);
        }
        Ok(Self {
            image: verify_asset(image, image_pin, MAX_IMAGE).ok_or(Failure::ImagePin)?,
            firmware: verify_asset(firmware, firmware_pin, MAX_FIRMWARE)
                .ok_or(Failure::FirmwarePin)?,
            image_identity: expected_image.identity,
        })
    }
}

fn verify_asset<A: Read + Seek>(mut asset: A, pin: ArtifactPin, limit: u64) -> Option<A> {
    asset.rewind().ok()?;
    if !pin.verify(&mut asset, limit).ok()? {
        return None;
    }
    asset.rewind().ok()?;
    Some(asset)
}

pub(super) struct Launch<A> {
    assets: PinnedAssets<A>,
    pub owner: Owner,
}

impl<A> Launch<A> {
    pub(super) const ARGS: &[&str] = KVM_PAUSED_ARGS;

    pub(super) fn handles(&self) -> (&A, &A) {
        (&self.assets.image, &self.assets.firmware)
    }
}

pub(super) struct ChildObservation {
    pub uids: [u32; 3],
    pub gids: [u32; 3],
    /// Filesystem object observed on this live child.
    pub executable: FileIdentity,
}

#[cfg(not(test))]
type ChildTransport = std::os::unix::net::UnixStream;
#[cfg(not(test))]
type ParentTransport = tokio::net::UnixStream;
#[cfg(test)]
type ChildTransport = tokio::io::DuplexStream;
#[cfg(test)]
type ParentTransport = tokio::io::DuplexStream;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn private_pair() -> io::Result<(tokio::net::UnixStream, std::os::unix::net::UnixStream)> {
    // No listener or filesystem name. Only the parent end is nonblocking.
    let (parent, child) = std::os::unix::net::UnixStream::pair()?;
    parent.set_nonblocking(true)?;
    Ok((tokio::net::UnixStream::from_std(parent)?, child))
}

/// Independent cleanup evidence for the retained child. The pause result
/// covers the entire launch through termination, including after QMP closes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReapEvidence {
    Undispatched,
    ReapedPaused,
    ReapedPauseUnconfirmed,
    Unconfirmed,
}

impl ReapEvidence {
    fn release(self) -> Release {
        match self {
            Self::Undispatched => Release::Undispatched,
            Self::ReapedPaused | Self::ReapedPauseUnconfirmed => Release::Reaped,
            Self::Unconfirmed => Release::Unconfirmed,
        }
    }
}

/// Internal contract for an already confined, one-use owner worker. There is
/// intentionally no native implementation in this slice.
pub(super) trait HeldChild {
    type Asset;

    /// Probe in the exact execution context that will start QEMU. This stage
    /// creates no QEMU process and must be safe to cancel.
    async fn owner_kvm(&mut self, owner: Owner) -> Option<OwnerKvmEvidence>;

    /// Arm owned custody before any child can run. The qualifier retains the
    /// original descriptors. Use them with the fixed argv, read-only BIOS on
    /// fd 3 and QMP peer on stdin/stdout. Keep stderr separate, clear the
    /// environment and inherit no other descriptors.
    /// Dispatch only with an independently enforced hold that prevents any
    /// guest execution until the child is dead. QMP observations alone cannot
    /// establish that hold. Check the cutoff and cancellation before dispatch.
    /// Dropping this future must leave any partial launch under this custody.
    async fn start(
        &mut self,
        plan: &Launch<Self::Asset>,
        qmp_peer: ChildTransport,
        cancel: &Shutdown,
        deadline: Instant,
    ) -> Result<(), Failure>;

    /// A nonblocking observation of the retained, live child, using its
    /// actual credentials and the executable bound to that launch.
    fn observe(&mut self) -> Option<ChildObservation>;

    /// Nonblocking, idempotent termination of this custody, including on drop.
    fn terminate(&mut self);

    /// Report whether a child or peer entered custody and whether the child was
    /// reaped and its containment is empty. Report pause separately from reap.
    /// Keep adapter-owned holds and peer identity even if this future is dropped
    /// or returns before the caller accepts the receipt. A worker abandoned
    /// before confirmation remains responsible for recovery of its custody.
    async fn reap(&mut self) -> ReapEvidence;

    /// Release adapter-owned holds and peer identity after a confirmed reap.
    fn release_holds(&mut self);
}

enum CustodyState<A> {
    Fresh,
    Pending(Launch<A>),
    Settled(ReapEvidence),
}

/// One launch per adapter. A cancelled or unsettled attempt keeps its
/// original custody here and cannot be overwritten by another attempt.
pub(super) struct Custody<C: HeldChild> {
    child: C,
    state: CustodyState<C::Asset>,
}

impl<C: HeldChild> Custody<C> {
    pub(super) fn new(child: C) -> Self {
        Self {
            child,
            state: CustodyState::Fresh,
        }
    }

    /// Retry bounded confirmation on this custody after a dropped or
    /// unconfirmed qualification. Until confirmed, retain this wrapper and
    /// its holds for recovery. A settled wrapper cannot launch again.
    pub(super) async fn settle(&mut self) -> ReapEvidence {
        match self.state {
            CustodyState::Fresh => return ReapEvidence::Undispatched,
            CustodyState::Settled(evidence) => return evidence,
            CustodyState::Pending(_) => {}
        }
        let deadline = Instant::now() + CLEANUP;
        let Ok(evidence) = timeout_at(deadline, self.child.reap()).await else {
            return ReapEvidence::Unconfirmed;
        };
        if Instant::now() >= deadline || evidence == ReapEvidence::Unconfirmed {
            return ReapEvidence::Unconfirmed;
        }
        if evidence.release() == Release::Reaped {
            self.child.release_holds();
        }
        self.state = CustodyState::Settled(evidence);
        evidence
    }
}

struct TerminateOnDrop<'a, C: HeldChild>(&'a mut C);

impl<C: HeldChild> Drop for TerminateOnDrop<'_, C> {
    fn drop(&mut self) {
        self.0.terminate();
    }
}

/// Qualify the paused child using a private QMP observation and independent
/// custody evidence that the startup hold lasted through termination.
pub(super) async fn qualify<C: HeldChild>(
    custody: &mut Custody<C>,
    assets: Result<PinnedAssets<C::Asset>, Failure>,
    owner: Owner,
    distribution: EnrolledLinuxDistribution,
    cancel: &Shutdown,
    cutoff: Instant,
) -> Result<(), Refusal> {
    #[cfg(not(test))]
    let pair = private_pair;
    // Tokio's auto-advancing test clock can outrun kernel socket readiness.
    #[cfg(test)]
    let pair = || Ok(tokio::io::duplex(4096));
    qualify_with_transport(custody, assets, owner, distribution, cancel, cutoff, pair).await
}

async fn qualify_with_transport<C: HeldChild>(
    custody: &mut Custody<C>,
    assets: Result<PinnedAssets<C::Asset>, Failure>,
    owner: Owner,
    distribution: EnrolledLinuxDistribution,
    cancel: &Shutdown,
    cutoff: Instant,
    pair: impl FnOnce() -> io::Result<(ParentTransport, ChildTransport)>,
) -> Result<(), Refusal> {
    let release = match custody.state {
        CustodyState::Fresh => None,
        CustodyState::Pending(_) => Some(Release::Unconfirmed),
        CustodyState::Settled(evidence) => Some(evidence.release()),
    };
    if let Some(release) = release {
        return Err(Refusal {
            reason: Failure::CustodyUsed,
            release,
        });
    }
    let deadline = cutoff.min(Instant::now() + SETUP);
    let undispatched = |reason| Refusal {
        reason,
        release: Release::Undispatched,
    };
    check_observation_cutoff(cancel, deadline).map_err(|error| undispatched(error.into()))?;
    if !owner.valid() {
        return Err(undispatched(Failure::Owner));
    }
    let assets = assets.map_err(undispatched)?;
    let probe_start = HostInstant::now();
    let evidence = bounded(cancel, deadline, async {
        Ok(custody.child.owner_kvm(owner).await)
    })
    .await
    .map_err(|error| undispatched(error.into()))?
    .ok_or_else(|| undispatched(Failure::OwnerKvm))?;
    if evidence.owner != owner
        || !(probe_start..=HostInstant::now()).contains(&evidence.observed_since)
    {
        return Err(undispatched(Failure::OwnerKvm));
    }

    let (parent, peer) = pair().map_err(|_| undispatched(Failure::Transport))?;
    check_observation_cutoff(cancel, deadline).map_err(|error| undispatched(error.into()))?;
    let image = assets.image_identity;
    custody.state = CustodyState::Pending(Launch { assets, owner });
    let CustodyState::Pending(plan) = &custody.state else {
        unreachable!()
    };
    let child = TerminateOnDrop(&mut custody.child);
    let paused = async {
        bounded(cancel, deadline, async {
            check_observation_cutoff(cancel, deadline)?;
            Ok(child.0.start(plan, peer, cancel, deadline).await)
        })
        .await??;
        check_child(child.0, owner, image)?;
        let (reader, writer) = split(parent);
        let mut qmp = Qmp::handshake_prelaunch_with_distribution(
            reader,
            writer,
            cancel,
            deadline,
            distribution,
        )
        .await?;
        qmp.observe_kvm_prelaunch(cancel, deadline).await?;
        check_child(child.0, owner, image)
    }
    .await;

    drop(child);
    let evidence = custody.settle().await;
    let release = evidence.release();
    let observed = paused.and_then(|()| {
        if release != Release::Reaped {
            return Err(Failure::Cleanup);
        }
        if evidence != ReapEvidence::ReapedPaused {
            return Err(Failure::PauseUnconfirmed);
        }
        check_observation_cutoff(cancel, deadline).map_err(Failure::from)
    });
    observed.map_err(|reason| Refusal { reason, release })
}

fn check_child(
    child: &mut impl HeldChild,
    owner: Owner,
    image: FileIdentity,
) -> Result<(), Failure> {
    let observed = child.observe().ok_or(Failure::ChildIdentity)?;
    if observed.uids != [owner.uid; 3]
        || observed.gids != [owner.gid; 3]
        || observed.executable != image
    {
        return Err(Failure::ChildIdentity);
    }
    Ok(())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(super) mod assets;

#[cfg(test)]
mod tests;

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(super) mod native;
