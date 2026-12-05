//! Diskless pause-only KVM qualification. The installed owner worker has no
//! adapter for this transaction yet.

use std::{
    io::{self, Read, Seek},
    time::{Duration, Instant as HostInstant},
};

use tokio::{
    io::split,
    time::{Instant, timeout_at},
};

use super::{
    paths::ArtifactPin,
    qemu_args::KVM_PAUSED_ARGS,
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

/// Owns the same held objects checked for the launch. The adapter must obtain
/// them under writer exclusion, which a matching digest alone cannot supply.
pub(super) struct PinnedAssets<A> {
    image: A,
    firmware: A,
    image_pin: ArtifactPin,
}

impl<A: Read + Seek> PinnedAssets<A> {
    /// Prepare the held, bounded inputs before entering the startup deadline.
    pub(super) fn verify(
        (image, image_pin): (A, ArtifactPin),
        (firmware, firmware_pin): (A, ArtifactPin),
    ) -> Result<Self, Failure> {
        Ok(Self {
            image: verify_asset(image, image_pin, MAX_IMAGE).ok_or(Failure::ImagePin)?,
            firmware: verify_asset(firmware, firmware_pin, MAX_FIRMWARE)
                .ok_or(Failure::FirmwarePin)?,
            image_pin,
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

    pub(super) fn into_handles(self) -> (A, A) {
        (self.assets.image, self.assets.firmware)
    }
}

pub(super) struct ChildObservation {
    pub uids: [u32; 3],
    pub gids: [u32; 3],
    pub executable: ArtifactPin,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
type ChildTransport = std::os::unix::net::UnixStream;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
type ParentTransport = tokio::net::UnixStream;
#[cfg(all(test, not(all(target_os = "linux", target_arch = "x86_64"))))]
type ChildTransport = tokio::io::DuplexStream;
#[cfg(all(test, not(all(target_os = "linux", target_arch = "x86_64"))))]
type ParentTransport = tokio::io::DuplexStream;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn private_pair() -> io::Result<(ParentTransport, ChildTransport)> {
    // No listener or filesystem name. Only the parent end is nonblocking.
    let (parent, child) = ChildTransport::pair()?;
    parent.set_nonblocking(true)?;
    Ok((ParentTransport::from_std(parent)?, child))
}

#[cfg(all(test, not(all(target_os = "linux", target_arch = "x86_64"))))]
fn private_pair() -> io::Result<(ParentTransport, ChildTransport)> {
    Ok(tokio::io::duplex(4096))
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

    /// Arm owned custody and retain both assets before any child can run.
    /// Use only the held executable, fixed argv, read-only BIOS on fd 3, QMP
    /// peer on stdin/stdout. Keep stderr separate, clear the environment and
    /// inherit no other descriptors.
    /// Dispatch only with an independently enforced hold that prevents any
    /// guest execution until the child is dead. QMP observations alone cannot
    /// establish that hold. Check the cutoff and cancellation before dispatch.
    /// Dropping this future must leave any partial launch under this custody.
    async fn start(
        &mut self,
        plan: Launch<Self::Asset>,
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
    /// Keep the asset holds and peer identity even if this future is dropped
    /// or returns before the caller accepts the receipt. A worker abandoned
    /// before confirmation remains responsible for recovery of its custody.
    async fn reap(&mut self) -> ReapEvidence;

    /// Release the retained assets and peer identity after a confirmed reap.
    fn release_holds(&mut self);
}

#[derive(Clone, Copy)]
enum CustodyState {
    Fresh,
    Pending,
    Settled(ReapEvidence),
}

/// One launch per adapter. A cancelled or unsettled attempt keeps its
/// original custody here and cannot be overwritten by another attempt.
pub(super) struct Custody<C> {
    child: C,
    state: CustodyState,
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
            CustodyState::Pending => {}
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
    assets: PinnedAssets<C::Asset>,
    owner: Owner,
    cancel: &Shutdown,
    cutoff: Instant,
) -> Result<(), Refusal> {
    qualify_with_transport(custody, assets, owner, cancel, cutoff, private_pair).await
}

async fn qualify_with_transport<C: HeldChild>(
    custody: &mut Custody<C>,
    assets: PinnedAssets<C::Asset>,
    owner: Owner,
    cancel: &Shutdown,
    cutoff: Instant,
    pair: impl FnOnce() -> io::Result<(ParentTransport, ChildTransport)>,
) -> Result<(), Refusal> {
    let release = match custody.state {
        CustodyState::Fresh => None,
        CustodyState::Pending => Some(Release::Unconfirmed),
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
    let image = assets.image_pin;
    let plan = Launch { assets, owner };
    custody.state = CustodyState::Pending;
    let child = TerminateOnDrop(&mut custody.child);
    let paused = async {
        bounded(cancel, deadline, async {
            check_observation_cutoff(cancel, deadline)?;
            Ok(child.0.start(plan, peer, cancel, deadline).await)
        })
        .await??;
        check_child(child.0, owner, image)?;
        let (reader, writer) = split(parent);
        let mut qmp = Qmp::handshake_prelaunch(reader, writer, cancel, deadline).await?;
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
    image: ArtifactPin,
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

#[cfg(test)]
mod tests;
