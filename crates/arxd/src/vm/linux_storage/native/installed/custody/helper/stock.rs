//! Import the installer's private activation and keep quota authority in the
//! separately confined observer. No path lookup in the owner's workspace.
#![forbid(unsafe_code)]

mod census;
mod observer;
pub(crate) use observer::observer_entry;

use super::{
    super::{HostStorageProducers, ManagerStorageRoles, StageCustodyPins, descriptors::directory},
    manager,
    peer::LivePeer,
    resource::sealed_bytes,
};
use crate::vm::{
    Id,
    linux_storage::{
        DirectoryIdentity, UNKNOWN,
        clone::enrollment::{FilesystemType, HardBound, LiveProvisioning},
        native::{
            installed::{ProfilePins, StorageProfile, UNCONFIRMED},
            provisioning::mounts::QuotaViewPin,
            stock::{allocator::StockAllocatorIssuer, trim::StockTrimPolicy},
        },
    },
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    num::NonZeroU64,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    time::{Duration, Instant},
};

const TIMEOUT: Duration = Duration::from_secs(5);

/// Each private unit gets a connected root manager endpoint on standard input.
/// Bind every response to the live kernel peer, unit invocation and a fresh nonce.
struct Activation {
    socket: OwnedFd,
    peer: LivePeer,
    invocation: Id,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Request {
    version: u8,
    role: Role,
    invocation: Id,
    challenge: Id,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Role {
    Storage,
    Census,
    QuotaObserver,
}

impl Activation {
    fn open() -> Result<Self> {
        let stdin = std::io::stdin();
        let fd = stdin.as_fd();
        let peer = manager::root_peer(&fd)?;
        rustix::io::fcntl_setfd(fd, rustix::io::FdFlags::CLOEXEC)?;
        let socket = fd.try_clone_to_owned()?;
        let mut invocation = [0; 16];
        hex::decode_to_slice(std::env::var("INVOCATION_ID")?, &mut invocation)?;
        ensure!(invocation != [0; 16], UNCONFIRMED);
        Ok(Self {
            socket,
            peer,
            invocation,
        })
    }

    fn request<const N: usize>(&self, role: Role, by: Instant) -> Result<[OwnedFd; N]> {
        let request = Request {
            version: 1,
            role,
            invocation: self.invocation,
            challenge: manager::challenge()?,
        };
        self.peer.check()?;
        manager::send_record(&self.socket, &request, &[], by)?;
        let (echo, rights): (Request, _) = manager::receive(&self.socket, &self.peer, by)?;
        ensure!(echo == request, UNCONFIRMED);
        Ok(rights)
    }
}

/// Independently provisioned boot and hard bound, in a sealed read-only record.
/// The original custody checks compare the entire result with the private stage.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bound {
    boot: Id,
    revision: Id,
    workspace: DirectoryIdentity,
    outer: DirectoryIdentity,
    workspace_uuid: Id,
    outer_metadata_floor: NonZeroU64,
    bytes: u64,
    authority_revision: Id,
    census_roots: Vec<String>,
}

impl HostStorageProducers {
    /// Before the first clone, require the actual private root provisioning
    /// endpoint and invocation. This consumes no packet or stage. P0 still
    /// authenticates the endpoint again and verifies every role and pin.
    pub(crate) fn launch_capable() -> bool {
        Activation::open().is_ok()
    }

    pub(crate) fn stock(
        profile: &ProfilePins,
        pins: &StageCustodyPins,
        runtime: bool,
    ) -> Option<(ManagerStorageRoles, Self)> {
        let activation = Activation::open().ok()?;
        Self::import(activation, profile, pins, runtime).ok()
    }

    fn import(
        activation: Activation,
        profile: &ProfilePins,
        pins: &StageCustodyPins,
        runtime: bool,
    ) -> Result<(ManagerStorageRoles, Self)> {
        let by = Instant::now() + TIMEOUT;
        let checked = StorageProfile::from_pins(profile).map_err(|_| UNCONFIRMED)?;
        ensure!(activation.invocation == profile.invocation, UNCONFIRMED);
        // Nine roles in ManagerDescriptors order, optional runtime, writer
        // manager, then the independently provisioned sealed bound.
        let mut descriptors: Vec<OwnedFd> = if runtime {
            activation.request::<12>(Role::Storage, by)?.into()
        } else {
            activation.request::<11>(Role::Storage, by)?.into()
        };
        let record = descriptors.pop().ok_or(UNCONFIRMED)?;
        let writer_manager = descriptors.pop().ok_or(UNCONFIRMED)?;
        let bound: Bound = serde_json::from_slice(&sealed_bytes(&record, 16_384)?)?;
        ensure!(
            bound.authority_revision == pins.authority_revision && bound.boot == profile.boot,
            UNCONFIRMED
        );
        let manager_peer = manager::root_peer(&writer_manager)?;
        manager::send_eligibility(&writer_manager, by)?;
        manager_peer.check()?;
        let provisioning = LiveProvisioning {
            boot: bound.boot,
            hard_bound: Some(HardBound {
                revision: bound.revision,
                workspace: bound.workspace,
                outer: bound.outer,
                filesystem: FilesystemType::Ext4,
                workspace_uuid: bound.workspace_uuid,
                outer_metadata_floor: bound.outer_metadata_floor,
                bytes: bound.bytes,
            }),
        };
        let allocator = Self::stock_writer(descriptors[1].as_fd(), pins.metadata_margin_bytes)
            .ok_or(UNCONFIRMED)?;
        let quota_pin = QuotaViewPin {
            identity: directory(&pins.quota_view),
            path: pins.quota_view.path.clone(),
        };
        let roots = bound.census_roots;
        let owner = profile.owner;
        let trim = StockTrimPolicy::new(
            (checked.enrollment.workspace, pins.workspace_path.clone()),
            pins.trim.mount_unit.clone(),
            pins.trim.unit_sha256,
            pins.authority_revision,
            descriptors[8].try_clone()?,
            quota_pin,
            move || census::observe(&activation, &roots, owner).map_err(|_| UNKNOWN),
        )
        .map_err(|_| UNCONFIRMED)?;
        ensure!(Instant::now() < by, UNCONFIRMED);
        Ok((
            ManagerStorageRoles {
                descriptors,
                writer_manager,
                provisioning,
            },
            Self {
                allocator: Box::new(allocator),
                trim: Box::new(trim),
            },
        ))
    }

    // The helper receives only its own outer directory. Trim is re-observed
    // through ScopedVolume and ARXQ is served by the separate observer.
    pub(in crate::vm::linux_storage::native::installed::custody) fn stock_writer(
        outer: BorrowedFd<'_>,
        margin: u64,
    ) -> Option<StockAllocatorIssuer> {
        StockAllocatorIssuer::new(outer, margin).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn self_connected_activation_cannot_impersonate_the_provisioner() {
        use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
        let (socket, _peer) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        assert!(manager::root_peer(&socket).is_err());
    }
}
