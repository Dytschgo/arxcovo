//! The supervisor end of the manager's private writer rendezvous.
#![forbid(unsafe_code)]

mod peer;
mod wire;

use super::{anchor::anchor_matches, session::Target};
use crate::vm::{
    Id,
    linux_storage::{
        DirectoryIdentity,
        clone::writer::ClaimScope,
        native::{directory_identity, installed::UNCONFIRMED},
    },
};
use anyhow::{Result, ensure};
use peer::LivePeer;
use rustix::{
    fs::{OFlags, fcntl_getfl},
    net::{AddressFamily, SocketFlags, SocketType, accept_with, sockopt},
    process::Pid,
};
use std::{
    os::fd::{AsFd, OwnedFd},
    time::Instant,
};

/// The protected manager activates only the assignment named by custody.
/// The supervisor treats successful qualification as read-only evidence.
pub(super) trait WriterManager: Send {
    /// Return the pinned rendezvous for the selected scope. Earlier
    /// invocations with unsettled writer custody must remain fenced.
    fn rendezvous(&self, target: Target, by: Instant) -> Result<WriterOffer>;
}

/// All the values in an offer come from manager enrollment or its live launch
/// record. In particular, no actor request supplies a PID, socket or anchor.
pub(super) struct WriterOffer {
    pub(super) scope: ClaimScope,
    pub(super) anchor: OwnedFd,
    pub(super) listener: OwnedFd,
    pub(super) peer: PeerEnrollment,
}

pub(super) struct PeerEnrollment {
    pub(super) pid: Pid,
    pub(super) start_ticks: u64,
    pub(super) invocation: Id,
    pub(super) cgroup: String,
    pub(super) executable: OwnedFd,
}

pub(super) fn qualify(
    offer: WriterOffer,
    target: Target,
    workspace: DirectoryIdentity,
    owner: (u32, u32),
    invocation: Id,
    by: Instant,
) -> Result<()> {
    let WriterOffer {
        scope,
        anchor,
        listener,
        peer: enrollment,
    } = offer;
    ensure!(scope == target.scope, UNCONFIRMED);
    let anchor_identity = directory_identity(anchor.as_fd()).map_err(|_| UNCONFIRMED)?;
    ensure!(
        anchor_identity.mount == workspace.mount
            && anchor_identity.device == workspace.device
            && anchor_identity.inode != workspace.inode
            && !fcntl_getfl(&anchor)?.intersects(OFlags::PATH | OFlags::ACCMODE)
            && anchor_matches(anchor.as_fd(), workspace.mount, scope)?,
        UNCONFIRMED
    );
    let listener = &listener;
    ensure!(
        sockopt::socket_type(listener)? == SocketType::SEQPACKET
            && sockopt::socket_domain(listener)? == AddressFamily::UNIX
            && sockopt::socket_acceptconn(listener)?
            && fcntl_getfl(listener)?.contains(OFlags::NONBLOCK),
        UNCONFIRMED
    );
    // Enable credential delivery on the listener so packets queued during
    // accept cannot arrive without sender credentials.
    sockopt::set_socket_passcred(listener, true)?;
    wire::wait(listener, rustix::event::PollFlags::IN, by)?;
    let socket = accept_with(listener, SocketFlags::CLOEXEC | SocketFlags::NONBLOCK)?;
    sockopt::set_socket_passcred(&socket, true)?;
    let peer = LivePeer::authenticate(&socket, &enrollment, owner, scope.gid)?;
    let request = wire::Qualification {
        supervisor: invocation,
        helper: enrollment.invocation,
        scope,
        anchor: anchor_identity,
    };
    wire::exchange(&socket, &peer, &request, by)
}
