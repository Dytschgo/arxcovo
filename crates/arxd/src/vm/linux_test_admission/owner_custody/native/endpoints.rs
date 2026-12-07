//! Private endpoint slot derivation, peer credential and role binding.
#![forbid(unsafe_code)]

use std::{
    fs::File,
    os::{
        fd::{AsFd, AsRawFd},
        unix::net::UnixStream,
    },
    path::PathBuf,
};

use rustix::{
    fs::{self, AtFlags, Mode, OFlags},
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
    scope::PinnedRuntimeDir,
};

pub(super) const QMP_SOCKET_NAME: &str = "qmp.sock";
pub(super) const GUEST_SOCKET_NAME: &str = "guest.sock";
const MNT_STATX: u32 = libc::STATX_TYPE | libc::STATX_INO | libc::STATX_MNT_ID_UNIQUE;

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
    pub(super) runtime_mount_id: u64,
    pub(super) monitor: Option<PinnedStream>,
    pub(super) guest: Option<PinnedStream>,
}

pub(super) struct PinnedStream {
    pub(super) stream: UnixStream,
    pub(super) local_inode: FileIdentity,
    pub(super) listener_inode: FileIdentity,
    pub(super) expected_name: &'static str,
    pub(super) expected_full_path: PathBuf,
}

pub(super) trait EndpointObserver: Send + Sync {
    fn verify_pre_exec(&self, runtime: &PinnedRuntimeDir, owner: Owner) -> Result<()>;
    fn observe_connected_stream(
        &self,
        runtime: &PinnedRuntimeDir,
        pinned: &PinnedStream,
        owner: Owner,
    ) -> Result<SocketPeerInfo>;
}

pub(super) struct KernelEndpointObserver;

impl EndpointObserver for KernelEndpointObserver {
    fn verify_pre_exec(&self, runtime: &PinnedRuntimeDir, owner: Owner) -> Result<()> {
        verify_runtime_directory(runtime, owner)?;
        verify_socket_absent(&runtime.dir, QMP_SOCKET_NAME)?;
        verify_socket_absent(&runtime.dir, GUEST_SOCKET_NAME)
    }

    fn observe_connected_stream(
        &self,
        rt: &PinnedRuntimeDir,
        pinned: &PinnedStream,
        owner: Owner,
    ) -> Result<SocketPeerInfo> {
        let before = stat_listener_socket(&rt.dir, rt.mount_id, pinned.expected_name, owner)?;
        let st = fs::fstat(&pinned.stream).map_err(net)?;
        let local_inode = FileIdentity {
            volume: st.st_dev,
            file: u128::from(st.st_ino).to_le_bytes(),
        };
        let named_role_match = pinned.stream.peer_addr().map_err(net)?.as_pathname()
            == Some(pinned.expected_full_path.as_path());
        let c = sockopt::socket_peercred(&pinned.stream).map_err(net)?;
        let pid = u32::try_from(c.pid.as_raw_nonzero().get()).map_err(net)?;
        let after = stat_listener_socket(&rt.dir, rt.mount_id, pinned.expected_name, owner)?;
        if before != after {
            return Err(Refusal::Network);
        }
        Ok(SocketPeerInfo {
            pid,
            uid: c.uid.as_raw(),
            gid: c.gid.as_raw(),
            local_inode,
            listener_inode: after,
            named_role_match,
        })
    }
}

fn net<E>(_: E) -> Refusal {
    Refusal::Network
}

pub(super) fn derive_endpoints(
    scope: &ScopeIdentity,
    subject: BootSubject,
    runtime_dir: FileIdentity,
) -> Result<EndpointBinding> {
    let role = |domain: &[u8]| -> Id {
        let mut h = Sha256::new();
        h.update(domain);
        for id in [
            scope.enrollment,
            scope.issuer_epoch,
            scope.boot,
            subject.store,
            subject.operation,
            subject.phase,
            subject.vm,
            subject.generation,
            subject.boot_nonce,
        ] {
            h.update(id);
        }
        h.update(runtime_dir.volume.to_le_bytes());
        h.update(runtime_dir.file);
        let mut id = [0; 16];
        id.copy_from_slice(&h.finalize()[..16]);
        id
    };
    let monitor = role(b"arxcovo.linux-guest-endpoint.monitor.v1\0");
    let guest = role(b"arxcovo.linux-guest-endpoint.guest.v1\0");
    if monitor == [0; 16] || guest == [0; 16] || monitor == guest {
        return Err(Refusal::Network);
    }
    Ok(EndpointBinding { monitor, guest })
}

pub(super) fn verify_runtime_directory(rt: &PinnedRuntimeDir, owner: Owner) -> Result<()> {
    let st = fs::fstat(&rt.dir).map_err(net)?;
    let stx = crate::unix_ffi::storage::statx(rt.dir.as_fd(), MNT_STATX).map_err(net)?;
    let actual = FileIdentity {
        volume: st.st_dev,
        file: u128::from(st.st_ino).to_le_bytes(),
    };
    let ok = st.st_mode & libc::S_IFMT == libc::S_IFDIR
        && (st.st_uid, st.st_gid) == (owner.uid, owner.primary_gid)
        && st.st_mode & 0o7777 == 0o700
        && st.st_nlink >= 2
        && stx.stx_mask & MNT_STATX == MNT_STATX
        && stx.stx_mnt_id == rt.mount_id
        && stx.stx_mnt_id != 0
        && actual == rt.identity;
    ok.then_some(()).ok_or(Refusal::Network)
}

fn verify_socket_absent(dir: &File, name: &str) -> Result<()> {
    match fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => Ok(()),
        _ => Err(Refusal::Network),
    }
}

pub(super) fn stat_listener_socket(
    dir: &File,
    expected_mount: u64,
    name: &str,
    owner: Owner,
) -> Result<FileIdentity> {
    let pin = File::from(
        fs::openat(
            dir,
            name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(net)?,
    );
    let st = fs::fstat(&pin).map_err(net)?;
    let stx = crate::unix_ffi::storage::statx(pin.as_fd(), MNT_STATX).map_err(net)?;
    let ok = st.st_mode & libc::S_IFMT == libc::S_IFSOCK
        && (st.st_uid, st.st_gid) == (owner.uid, owner.primary_gid)
        && stx.stx_mask & MNT_STATX == MNT_STATX
        && stx.stx_mnt_id == expected_mount
        && stx.stx_mnt_id != 0;
    ok.then_some(FileIdentity {
        volume: st.st_dev,
        file: u128::from(st.st_ino).to_le_bytes(),
    })
    .ok_or(Refusal::Network)
}

pub(super) fn connect_pinned_stream(
    rt: &PinnedRuntimeDir,
    procfs: &File,
    expected_name: &'static str,
    child_pid: u32,
    owner: Owner,
) -> Result<PinnedStream> {
    if fs::fstatfs(procfs).map_err(net)?.f_type != libc::PROC_SUPER_MAGIC {
        return Err(Refusal::Network);
    }
    verify_runtime_directory(rt, owner)?;
    let before = stat_listener_socket(&rt.dir, rt.mount_id, expected_name, owner)?;
    let stream = UnixStream::connect(format!(
        "/proc/self/fd/{}/{expected_name}",
        rt.dir.as_raw_fd()
    ))
    .map_err(net)?;
    let pinned = pin_connected_stream(rt, stream, expected_name, child_pid, owner)?;
    (pinned.listener_inode == before)
        .then_some(pinned)
        .ok_or(Refusal::Network)
}

pub(super) fn pin_connected_stream(
    rt: &PinnedRuntimeDir,
    stream: UnixStream,
    expected_name: &'static str,
    child_pid: u32,
    owner: Owner,
) -> Result<PinnedStream> {
    let listener_inode = stat_listener_socket(&rt.dir, rt.mount_id, expected_name, owner)?;
    let st = fs::fstat(&stream).map_err(net)?;
    let expected_full_path = rt.path.join(expected_name);
    let c = sockopt::socket_peercred(&stream).map_err(net)?;
    let peer_pid = u32::try_from(c.pid.as_raw_nonzero().get()).map_err(net)?;
    if st.st_mode & libc::S_IFMT != libc::S_IFSOCK
        || stream.peer_addr().map_err(net)?.as_pathname() != Some(expected_full_path.as_path())
        || (peer_pid, c.uid.as_raw(), c.gid.as_raw()) != (child_pid, owner.uid, owner.primary_gid)
    {
        return Err(Refusal::Network);
    }
    Ok(PinnedStream {
        stream,
        local_inode: FileIdentity {
            volume: st.st_dev,
            file: u128::from(st.st_ino).to_le_bytes(),
        },
        listener_inode,
        expected_name,
        expected_full_path,
    })
}

pub(super) struct NativeEndpointWitness<'a> {
    pub(super) scope: InstalledOwnerScope,
    pub(super) subject: BootSubject,
    pub(super) endpoints: EndpointBinding,
    pub(super) stage: EndpointObservationStage,
    pub(super) runtime: &'a PinnedRuntimeDir,
    pub(super) observer: &'a dyn EndpointObserver,
    pub(super) child_source: &'a dyn ChildSnapshotSource,
    pub(super) child: Option<&'a RegisteredChild>,
    pub(super) connected: Option<&'a ConnectedEndpoints>,
}

impl EndpointWitness for NativeEndpointWitness<'_> {
    fn observe_endpoints(&self) -> Result<EndpointEvidence> {
        let owner = self.scope.identity().owner;
        let stage = match self.stage {
            EndpointObservationStage::PreExec => {
                self.observer.verify_pre_exec(self.runtime, owner)?;
                EndpointStage::Private
            }
            EndpointObservationStage::Connected => {
                let child = self.child.ok_or(Refusal::Network)?;
                let conn = self.connected.ok_or(Refusal::Network)?;
                let (mon, gst) = (
                    conn.monitor.as_ref().ok_or(Refusal::Network)?,
                    conn.guest.as_ref().ok_or(Refusal::Network)?,
                );
                if conn.key != child.key
                    || (conn.child_pid, conn.child_identity) != (child.pid, child.identity)
                    || (conn.runtime_identity, conn.runtime_mount_id)
                        != (self.runtime.identity, self.runtime.mount_id)
                    || (mon.expected_name, gst.expected_name)
                        != (QMP_SOCKET_NAME, GUEST_SOCKET_NAME)
                    || !self.child_source.is_live(child).map_err(net)?
                {
                    return Err(Refusal::Network);
                }
                verify_runtime_directory(self.runtime, owner)?;
                let mp = self
                    .observer
                    .observe_connected_stream(self.runtime, mon, owner)?;
                let gp = self
                    .observer
                    .observe_connected_stream(self.runtime, gst, owner)?;
                validate_connected_pair(child, owner, mon, gst, mp, gp)?;
                if !self.child_source.is_live(child).map_err(net)? {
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
    mon: &PinnedStream,
    gst: &PinnedStream,
    mp: SocketPeerInfo,
    gp: SocketPeerInfo,
) -> Result<()> {
    let ok = |p: &PinnedStream, info: SocketPeerInfo| {
        info.named_role_match
            && (info.pid, info.uid, info.gid) == (child.pid, owner.uid, owner.primary_gid)
            && info.local_inode == p.local_inode
            && info.listener_inode == p.listener_inode
    };
    (ok(mon, mp)
        && ok(gst, gp)
        && mp.local_inode != gp.local_inode
        && mp.listener_inode != gp.listener_inode)
        .then_some(())
        .ok_or(Refusal::Network)
}
