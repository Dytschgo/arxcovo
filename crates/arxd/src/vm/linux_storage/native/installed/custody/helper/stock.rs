//! Import the installer's private activation and keep quota authority in the
//! separately confined observer. No path lookup in the owner's workspace.
#![forbid(unsafe_code)]

pub(super) mod census;
pub(super) mod channel;
use channel::{Connection, Endpoint};
pub(super) mod observer;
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
            provisioning::mounts::{MountSource, QuotaViewPin},
            stock::{allocator::StockAllocatorIssuer, trim::StockTrimPolicy},
        },
    },
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    num::NonZeroU64,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

const TIMEOUT: Duration = Duration::from_secs(5);

// Empty after the sole P0 attempt, including on failure. Never reconnect.
static LAUNCH: OnceLock<Mutex<Option<(Connection, Id)>>> = OnceLock::new();

/// Bind every response to the live kernel peer, unit invocation and a fresh nonce.
struct Activation {
    socket: OwnedFd,
    peer: LivePeer,
    invocation: Id,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    pub(super) version: u8,
    pub(super) role: Role,
    pub(super) invocation: Id,
    pub(super) challenge: Id,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Role {
    Storage,
    Census,
    QuotaObserver,
}

impl Activation {
    /// Pin the proc directory while the exact P0 peer is still alive. Subsequent
    /// reads relative to this fd cannot follow a recycled numeric PID.
    fn mount_source(&self) -> Result<MountSource> {
        self.peer.check()?;
        let source = MountSource::open(self.peer.credentials.pid).map_err(|_| UNCONFIRMED)?;
        self.peer.check()?;
        Ok(source)
    }

    fn invocation() -> Result<Id> {
        let mut invocation = [0; 16];
        hex::decode_to_slice(std::env::var("INVOCATION_ID")?, &mut invocation)?;
        ensure!(invocation != [0; 16], UNCONFIRMED);
        Ok(invocation)
    }

    fn open() -> Result<(Connection, Id)> {
        ensure!(
            rustix::thread::gettid() == rustix::process::getpid(),
            UNCONFIRMED
        );
        let invocation = Self::invocation()?;
        let connection = Connection::open(Endpoint::P0, None, Instant::now() + TIMEOUT)?;
        Ok((connection, invocation))
    }

    fn resume(pins: &StageCustodyPins, by: Instant) -> Result<Self> {
        let (connection, invocation) = LAUNCH
            .get()
            .ok_or(UNCONFIRMED)?
            .lock()
            .map_err(|_| UNCONFIRMED)?
            .take()
            .ok_or(UNCONFIRMED)?;
        ensure!(
            crate::service::linux_test_installed::launch::installed_launch_port().is_some(),
            UNCONFIRMED
        );
        let (socket, peer) = connection.resume(pins.p0_manager, by)?;
        Ok(Self {
            socket,
            peer,
            invocation,
        })
    }

    // Only the quota observer receives a connected endpoint on stdin.
    fn observer() -> Result<Self> {
        let stdin = std::io::stdin();
        let fd = stdin.as_fd();
        let peer = manager::root_peer(&fd)?;
        rustix::io::fcntl_setfd(fd, rustix::io::FdFlags::CLOEXEC)?;
        let socket = fd.try_clone_to_owned()?;
        let invocation = Self::invocation()?;
        Ok(Self {
            socket,
            peer,
            invocation,
        })
    }

    fn storage(&self, runtime: bool, by: Instant) -> Result<(Vec<OwnedFd>, OwnedFd)> {
        let mut descriptors: Vec<_> = if runtime {
            self.request::<12>(Role::Storage, by)?.into()
        } else {
            self.request::<11>(Role::Storage, by)?.into()
        };
        let record = descriptors.pop().ok_or(UNCONFIRMED)?;
        ensure!(
            descriptors.iter().all(|fd| rustix::fs::fstat(fd)
                .is_ok_and(|st| rustix::fs::FileType::from_raw_mode(st.st_mode)
                    != rustix::fs::FileType::Socket)),
            UNCONFIRMED
        );
        Ok((descriptors, record))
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

// Reject the legacy writer socket even when its count aliases the new
// runtime shape. The full identity checks still run in Held::open. Index 9 is
// the guest asset anchor; the optional runtime directory follows it.
pub(super) fn check_roles(descriptors: &[OwnedFd], runtime: bool) -> Result<()> {
    use rustix::fs::{self, FileType};
    ensure!(descriptors.len() == 10 + usize::from(runtime), UNCONFIRMED);
    for (index, fd) in descriptors.iter().enumerate() {
        let expected = match index {
            4 | 5 => FileType::RegularFile,
            7 => FileType::BlockDevice,
            _ => FileType::Directory,
        };
        ensure!(
            FileType::from_raw_mode(fs::fstat(fd)?.st_mode) == expected,
            UNCONFIRMED
        );
    }
    Ok(())
}

/// Independently provisioned boot and hard bound, in a sealed read-only record.
/// The original custody checks compare the entire result with the private stage.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Bound {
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

impl Bound {
    pub(super) fn seal(
        profile: &ProfilePins,
        pins: &StageCustodyPins,
        census_roots: Vec<String>,
    ) -> Result<OwnedFd> {
        let checked = StorageProfile::from_pins(profile).map_err(|_| UNCONFIRMED)?;
        super::provision::seal_record(
            &Self {
                boot: profile.boot,
                revision: pins.hard_bound_revision,
                workspace: checked.enrollment.workspace,
                outer: checked.enrollment.outer,
                workspace_uuid: profile.ext4_uuid,
                outer_metadata_floor: NonZeroU64::new(profile.metadata_floor).ok_or(UNCONFIRMED)?,
                bytes: pins.hard_bound_bytes,
                authority_revision: pins.authority_revision,
                census_roots,
            },
            16_384,
        )
    }
}

impl HostStorageProducers {
    /// Before the first clone, require the actual private root provisioning
    /// endpoint and invocation. This consumes no packet or stage. P0 still
    /// authenticates the endpoint again and verifies every role and pin.
    pub(crate) fn launch_capable() -> bool {
        let mut eligible = false;
        LAUNCH.get_or_init(|| {
            let connection = Activation::open().ok();
            eligible = connection.is_some();
            Mutex::new(connection)
        });
        eligible
    }

    pub(crate) fn stock(
        profile: &ProfilePins,
        pins: &StageCustodyPins,
        runtime: bool,
    ) -> Option<(ManagerStorageRoles, Self)> {
        Self::import(profile, pins, runtime).ok()
    }

    fn import(
        profile: &ProfilePins,
        pins: &StageCustodyPins,
        runtime: bool,
    ) -> Result<(ManagerStorageRoles, Self)> {
        let by = Instant::now() + TIMEOUT;
        let activation = Activation::resume(pins, by)?;
        let checked = StorageProfile::from_pins(profile).map_err(|_| UNCONFIRMED)?;
        ensure!(activation.invocation == profile.invocation, UNCONFIRMED);
        let (descriptors, record) = activation.storage(runtime, by)?;
        check_roles(&descriptors, runtime)?;
        let bound: Bound = serde_json::from_slice(&sealed_bytes(&record, 16_384)?)?;
        ensure!(
            bound.authority_revision == pins.authority_revision
                && bound.boot == profile.boot
                && bound.revision == pins.hard_bound_revision
                && bound.bytes == pins.hard_bound_bytes,
            UNCONFIRMED
        );
        let writer = Connection::open(Endpoint::Writer, Some(pins.writer_manager), by)?;
        manager::send_eligibility(&writer.socket, writer.peer, activation.invocation, by)?;
        activation.peer.check()?;
        let writer_manager = writer.socket;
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
            activation.mount_source()?,
            (descriptors[8].try_clone()?, quota_pin),
            move || {
                census::observe(&activation, &roots, owner).map_err(|_| {
                    let _ = rustix::net::shutdown(&activation.socket, rustix::net::Shutdown::Both);
                    UNKNOWN
                })
            },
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
