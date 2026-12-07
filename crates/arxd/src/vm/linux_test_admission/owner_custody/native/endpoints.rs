//! Private endpoint slot derivation, peer credential and role binding.
#![forbid(unsafe_code)]

use std::{fs::File, os::unix::net::UnixStream, path::Path};

use rustix::{
    fs::{self, AtFlags},
    io::Errno,
    net::sockopt,
};
use sha2::{Digest, Sha256};

use super::{
    super::{
        super::{BootSubject, EndpointBinding, FileIdentity, Id, Owner, Refusal, Result},
        EndpointEvidence, EndpointStage, EndpointWitness, InstalledOwnerScope, ScopeIdentity,
    },
    child::{AttemptKey, ChildSnapshotSource, RegisteredChild},
};

pub(super) const QMP_SOCKET_NAME: &str = "qmp.sock";
pub(super) const GUEST_SOCKET_NAME: &str = "guest.sock";

/// Stage at which the sealed issuer observes private guest endpoints.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) enum EndpointObservationStage {
    PreExec,
    Connected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct SocketPeerInfo {
    pub(super) pid: u32,
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) local_inode: FileIdentity,
    pub(super) listener_inode: FileIdentity,
    pub(super) named_role_match: bool,
}

pub(super) struct ConnectedEndpoints {
    pub(super) key: AttemptKey,
    pub(super) child_pid: u32,
    pub(super) child_identity: Id,
    pub(super) runtime_identity: FileIdentity,
    pub(super) monitor: Option<PinnedStream>,
    pub(super) guest: Option<PinnedStream>,
}

pub(super) struct PinnedStream {
    pub(super) stream: UnixStream,
    pub(super) local_inode: FileIdentity,
    pub(super) listener_inode: FileIdentity,
    pub(super) expected_name: &'static str,
}

pub(super) trait EndpointObserver: Send + Sync {
    fn verify_pre_exec(
        &self,
        runtime_dir: &File,
        expected: FileIdentity,
        owner: Owner,
    ) -> Result<()>;

    fn observe_connected_stream(
        &self,
        runtime_dir: &File,
        pinned: &PinnedStream,
        owner: Owner,
    ) -> Result<SocketPeerInfo>;
}

pub(super) struct KernelEndpointObserver;

impl EndpointObserver for KernelEndpointObserver {
    fn verify_pre_exec(
        &self,
        runtime_dir: &File,
        expected: FileIdentity,
        owner: Owner,
    ) -> Result<()> {
        verify_runtime_directory(runtime_dir, expected, owner)?;
        verify_socket_absent(runtime_dir, QMP_SOCKET_NAME)?;
        verify_socket_absent(runtime_dir, GUEST_SOCKET_NAME)?;
        Ok(())
    }

    fn observe_connected_stream(
        &self,
        runtime_dir: &File,
        pinned: &PinnedStream,
        owner: Owner,
    ) -> Result<SocketPeerInfo> {
        let listener_before = stat_listener_socket(runtime_dir, pinned.expected_name, owner)?;
        let local_stat = fs::fstat(&pinned.stream).map_err(|_| Refusal::Network)?;
        let local_inode = FileIdentity {
            volume: local_stat.st_dev,
            file: u128::from(local_stat.st_ino).to_le_bytes(),
        };
        let peer_addr = pinned.stream.peer_addr().map_err(|_| Refusal::Network)?;
        let named_role_match = peer_addr
            .as_pathname()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            == Some(pinned.expected_name);
        let creds = sockopt::socket_peercred(&pinned.stream).map_err(|_| Refusal::Network)?;
        let pid = u32::try_from(creds.pid.as_raw_nonzero().get()).map_err(|_| Refusal::Network)?;
        let listener_after = stat_listener_socket(runtime_dir, pinned.expected_name, owner)?;
        if listener_before != listener_after {
            return Err(Refusal::Network);
        }
        Ok(SocketPeerInfo {
            pid,
            uid: creds.uid.as_raw(),
            gid: creds.gid.as_raw(),
            local_inode,
            listener_inode: listener_after,
            named_role_match,
        })
    }
}

pub(super) fn derive_endpoints(
    scope: &ScopeIdentity,
    subject: BootSubject,
    runtime_dir: FileIdentity,
) -> Result<EndpointBinding> {
    let monitor = derive_role_id(
        b"arxcovo.linux-guest-endpoint.monitor.v1\0",
        scope,
        subject,
        runtime_dir,
    );
    let guest = derive_role_id(
        b"arxcovo.linux-guest-endpoint.guest.v1\0",
        scope,
        subject,
        runtime_dir,
    );
    if monitor == [0; 16] || guest == [0; 16] || monitor == guest {
        return Err(Refusal::Network);
    }
    Ok(EndpointBinding { monitor, guest })
}

fn derive_role_id(
    domain: &[u8],
    scope: &ScopeIdentity,
    subject: BootSubject,
    runtime_dir: FileIdentity,
) -> Id {
    let digest = Sha256::new()
        .chain_update(domain)
        .chain_update(scope.enrollment)
        .chain_update(scope.issuer_epoch)
        .chain_update(scope.boot)
        .chain_update(subject.store)
        .chain_update(subject.operation)
        .chain_update(subject.phase)
        .chain_update(subject.vm)
        .chain_update(subject.generation)
        .chain_update(subject.boot_nonce)
        .chain_update(runtime_dir.volume.to_le_bytes())
        .chain_update(runtime_dir.file)
        .finalize();
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    id
}

pub(super) fn verify_runtime_directory(
    dir: &File,
    expected: FileIdentity,
    owner: Owner,
) -> Result<()> {
    let stat = fs::fstat(dir).map_err(|_| Refusal::Network)?;
    let actual = FileIdentity {
        volume: stat.st_dev,
        file: u128::from(stat.st_ino).to_le_bytes(),
    };
    if stat.st_mode & libc::S_IFMT != libc::S_IFDIR
        || stat.st_uid != owner.uid
        || stat.st_gid != owner.primary_gid
        || stat.st_mode & 0o7777 != 0o700
        || stat.st_nlink < 2
        || actual != expected
    {
        return Err(Refusal::Network);
    }
    Ok(())
}

fn verify_socket_absent(dir: &File, name: &str) -> Result<()> {
    match fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => Ok(()),
        _ => Err(Refusal::Network),
    }
}

pub(super) fn stat_listener_socket(dir: &File, name: &str, owner: Owner) -> Result<FileIdentity> {
    let stat = fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| Refusal::Network)?;
    if stat.st_mode & libc::S_IFMT != libc::S_IFSOCK
        || stat.st_uid != owner.uid
        || stat.st_gid != owner.primary_gid
    {
        return Err(Refusal::Network);
    }
    Ok(FileIdentity {
        volume: stat.st_dev,
        file: u128::from(stat.st_ino).to_le_bytes(),
    })
}

pub(super) fn pin_connected_stream(
    runtime_dir: &File,
    stream: UnixStream,
    expected_name: &'static str,
    owner: Owner,
) -> Result<PinnedStream> {
    let listener_inode = stat_listener_socket(runtime_dir, expected_name, owner)?;
    let local_stat = fs::fstat(&stream).map_err(|_| Refusal::Network)?;
    if local_stat.st_mode & libc::S_IFMT != libc::S_IFSOCK {
        return Err(Refusal::Network);
    }
    let peer_addr = stream.peer_addr().map_err(|_| Refusal::Network)?;
    let matched = peer_addr
        .as_pathname()
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        == Some(expected_name);
    if !matched {
        return Err(Refusal::Network);
    }
    let local_inode = FileIdentity {
        volume: local_stat.st_dev,
        file: u128::from(local_stat.st_ino).to_le_bytes(),
    };
    Ok(PinnedStream {
        stream,
        local_inode,
        listener_inode,
        expected_name,
    })
}

pub(super) struct NativeEndpointWitness<'a> {
    pub(super) scope: InstalledOwnerScope,
    pub(super) subject: BootSubject,
    pub(super) endpoints: EndpointBinding,
    pub(super) stage: EndpointObservationStage,
    pub(super) runtime_dir: &'a File,
    pub(super) runtime_identity: FileIdentity,
    pub(super) observer: &'a dyn EndpointObserver,
    pub(super) child_source: &'a dyn ChildSnapshotSource,
    pub(super) child: Option<&'a RegisteredChild>,
    pub(super) connected: Option<&'a ConnectedEndpoints>,
}

impl EndpointWitness for NativeEndpointWitness<'_> {
    fn observe_endpoints(&self) -> Result<EndpointEvidence> {
        let scope_id = self.scope.identity();
        let stage = match self.stage {
            EndpointObservationStage::PreExec => {
                self.observer.verify_pre_exec(
                    self.runtime_dir,
                    self.runtime_identity,
                    scope_id.owner,
                )?;
                EndpointStage::Private
            }
            EndpointObservationStage::Connected => {
                let child = self.child.ok_or(Refusal::Network)?;
                let connected = self.connected.ok_or(Refusal::Network)?;
                let monitor = connected.monitor.as_ref().ok_or(Refusal::Network)?;
                let guest = connected.guest.as_ref().ok_or(Refusal::Network)?;
                if connected.key != child.key
                    || connected.child_pid != child.pid
                    || connected.child_identity != child.identity
                    || connected.runtime_identity != self.runtime_identity
                    || monitor.expected_name != QMP_SOCKET_NAME
                    || guest.expected_name != GUEST_SOCKET_NAME
                {
                    return Err(Refusal::Network);
                }
                if !self
                    .child_source
                    .is_live(child)
                    .map_err(|_| Refusal::Network)?
                {
                    return Err(Refusal::Network);
                }
                verify_runtime_directory(self.runtime_dir, self.runtime_identity, scope_id.owner)?;
                let mon_peer = self.observer.observe_connected_stream(
                    self.runtime_dir,
                    monitor,
                    scope_id.owner,
                )?;
                let guest_peer = self.observer.observe_connected_stream(
                    self.runtime_dir,
                    guest,
                    scope_id.owner,
                )?;
                validate_connected_pair(
                    child,
                    scope_id.owner,
                    monitor,
                    guest,
                    mon_peer,
                    guest_peer,
                )?;
                if !self
                    .child_source
                    .is_live(child)
                    .map_err(|_| Refusal::Network)?
                {
                    return Err(Refusal::Network);
                }
                EndpointStage::Connected {
                    monitor_peer: child.identity,
                    guest_peer: child.identity,
                }
            }
        };
        Ok(EndpointEvidence {
            scope: self.scope,
            subject: self.subject,
            endpoints: self.endpoints,
            stage,
        })
    }
}

fn validate_connected_pair(
    child: &RegisteredChild,
    owner: Owner,
    monitor: &PinnedStream,
    guest: &PinnedStream,
    mon_peer: SocketPeerInfo,
    guest_peer: SocketPeerInfo,
) -> Result<()> {
    let valid_one = |pinned: &PinnedStream, peer: SocketPeerInfo| -> bool {
        peer.named_role_match
            && peer.pid == child.pid
            && peer.uid == owner.uid
            && peer.gid == owner.primary_gid
            && peer.local_inode == pinned.local_inode
            && peer.listener_inode == pinned.listener_inode
    };
    if !valid_one(monitor, mon_peer)
        || !valid_one(guest, guest_peer)
        || mon_peer.local_inode == guest_peer.local_inode
        || mon_peer.listener_inode == guest_peer.listener_inode
    {
        return Err(Refusal::Network);
    }
    Ok(())
}
