//! Bounded, credential-bearing records for the private writer channel.
#![forbid(unsafe_code)]

use super::peer::LivePeer;
use crate::vm::{
    Id,
    linux_storage::{DirectoryIdentity, clone::writer::ClaimScope, native::installed::UNCONFIRMED},
};
use anyhow::{Result, ensure};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::Errno,
    net::{
        RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
        SendAncillaryMessage, SendFlags, UCred, recvmsg, send, sendmsg,
    },
};
use std::{
    io::{IoSlice, IoSliceMut},
    mem::MaybeUninit,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    time::Instant,
};

const TAG: [u8; 8] = *b"ARXWRT01";
const HEADER: usize = 160;
pub(super) const MAX_BODY: usize = 4096;
pub(super) const MAX_RIGHTS: usize = 16;
const CONTROL: usize = rustix::cmsg_space!(ScmCredentials(1), ScmRights(MAX_RIGHTS));
const QUALIFY: u8 = 1;
const REQUEST: u8 = 1;
const REPLY: u8 = 2;

pub(super) struct Qualification {
    pub(super) supervisor: Id,
    pub(super) helper: Id,
    pub(super) scope: ClaimScope,
    pub(super) anchor: DirectoryIdentity,
}

impl Qualification {
    pub(super) fn identity_header(&self) -> [u8; 116] {
        let mut identity = [0; 116];
        identity.copy_from_slice(&self.frame(REQUEST)[..116]);
        identity
    }

    fn frame(&self, direction: u8) -> [u8; HEADER] {
        let mut bytes = [0; HEADER];
        bytes[..8].copy_from_slice(&TAG);
        bytes[8] = QUALIFY;
        bytes[9] = direction;
        // Qualification has no epoch, lease, grant or body. Sequence 1 is the
        // only exchange on this read-only connection.
        bytes[16..24].copy_from_slice(&1_u64.to_le_bytes());
        bytes[24..40].copy_from_slice(&self.supervisor);
        bytes[40..56].copy_from_slice(&self.helper);
        bytes[56..72].copy_from_slice(&self.scope.id);
        bytes[72..76].copy_from_slice(&self.scope.gid.to_le_bytes());
        bytes[76..92].copy_from_slice(&self.scope.anchor);
        bytes[92..100].copy_from_slice(&self.anchor.mount.to_le_bytes());
        bytes[100..104].copy_from_slice(&self.anchor.device.0.to_le_bytes());
        bytes[104..108].copy_from_slice(&self.anchor.device.1.to_le_bytes());
        bytes[108..116].copy_from_slice(&self.anchor.inode.to_le_bytes());
        bytes
    }
}

pub(super) fn wait(fd: &impl AsFd, event: PollFlags, by: Instant) -> Result<()> {
    let mut fds = [PollFd::new(fd, event)];
    loop {
        let remaining = by.saturating_duration_since(Instant::now());
        ensure!(!remaining.is_zero(), UNCONFIRMED);
        let timeout = Timespec {
            tv_sec: remaining.as_secs().try_into()?,
            tv_nsec: i64::from(remaining.subsec_nanos()),
        };
        match poll(&mut fds, Some(&timeout)) {
            Ok(1) if fds[0].revents().contains(event) && Instant::now() < by => return Ok(()),
            Err(Errno::INTR) => {}
            _ => return Err(UNCONFIRMED.into()),
        }
    }
}

pub(super) fn exchange(
    socket: &impl AsFd,
    peer: &LivePeer,
    qualification: &Qualification,
    by: Instant,
) -> Result<()> {
    let mut challenge = [0; 16];
    getrandom::fill(&mut challenge).map_err(|_| UNCONFIRMED)?;
    let mut request = qualification.frame(REQUEST);
    let mut reply = qualification.frame(REPLY);
    request[144..160].copy_from_slice(&challenge);
    reply[144..160].copy_from_slice(&challenge);
    wait(socket, PollFlags::OUT, by)?;
    peer.check()?;
    let bytes = send(socket, &request, SendFlags::NOSIGNAL | SendFlags::DONTWAIT)?;
    ensure!(bytes == HEADER, UNCONFIRMED);
    wait(socket, PollFlags::IN, by)?;
    peer.check()?;
    let result = receive(socket, peer.credentials, &reply);
    peer.check()?;
    ensure!(Instant::now() < by, UNCONFIRMED);
    result
}

fn receive(socket: &impl AsFd, peer: UCred, expected: &[u8; HEADER]) -> Result<()> {
    let mut frame = [0; HEADER];
    let (length, _) = packet(socket, peer, &mut frame, 0)?;
    ensure!(length == HEADER && frame == *expected, UNCONFIRMED);
    Ok(())
}

pub(super) fn packet(
    socket: &impl AsFd,
    peer: UCred,
    body: &mut [u8],
    fd_limit: usize,
) -> Result<(usize, Vec<OwnedFd>)> {
    let mut storage = [MaybeUninit::uninit(); CONTROL];
    let mut ancillary = RecvAncillaryBuffer::new(&mut storage);
    let result = recvmsg(
        socket,
        &mut [IoSliceMut::new(body)],
        &mut ancillary,
        RecvFlags::CMSG_CLOEXEC | RecvFlags::DONTWAIT,
    )?;
    let mut sender = None;
    let mut valid = true;
    let mut descriptors = Vec::new();
    let mut saw_rights = false;
    for item in ancillary.drain() {
        match item {
            RecvAncillaryMessage::ScmCredentials(cred) => {
                valid &= sender.replace(cred).is_none();
            }
            RecvAncillaryMessage::ScmRights(rights) => {
                valid &= !saw_rights;
                saw_rights = true;
                descriptors.extend(rights);
            }
            _ => valid = false,
        }
    }
    ensure!(
        valid
            && sender == Some(peer)
            && !result
                .flags
                .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC)
            && result.bytes > 0
            && descriptors.len() <= fd_limit,
        UNCONFIRMED
    );
    Ok((result.bytes, descriptors))
}

pub(super) fn send_packet(socket: &impl AsFd, body: &[u8], by: Instant) -> Result<()> {
    wait(socket, PollFlags::OUT, by)?;
    let sent = send(socket, body, SendFlags::NOSIGNAL | SendFlags::DONTWAIT)?;
    ensure!(sent == body.len() && Instant::now() < by, UNCONFIRMED);
    Ok(())
}

pub(super) fn send_with_fd(
    socket: &impl AsFd,
    body: &[u8],
    fd: Option<BorrowedFd<'_>>,
    by: Instant,
    authorize: impl FnOnce() -> Result<()>,
) -> Result<()> {
    send_rights_guarded(socket, body, fd.as_slice(), by, authorize)
}

pub(super) fn send_rights(
    socket: &impl AsFd,
    body: &[u8],
    fds: &[BorrowedFd<'_>],
    by: Instant,
) -> Result<()> {
    send_rights_guarded(socket, body, fds, by, || Ok(()))
}

pub(super) fn send_rights_guarded(
    socket: &impl AsFd,
    body: &[u8],
    fds: &[BorrowedFd<'_>],
    by: Instant,
    authorize: impl FnOnce() -> Result<()>,
) -> Result<()> {
    wait(socket, PollFlags::OUT, by)?;
    if fds.is_empty() {
        authorize()?;
        let sent = send(socket, body, SendFlags::NOSIGNAL | SendFlags::DONTWAIT)?;
        ensure!(sent == body.len() && Instant::now() < by, UNCONFIRMED);
        return Ok(());
    }
    ensure!(fds.len() <= MAX_RIGHTS, UNCONFIRMED);
    let mut storage = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_RIGHTS))];
    let mut ancillary = SendAncillaryBuffer::new(&mut storage);
    ensure!(
        ancillary.push(SendAncillaryMessage::ScmRights(fds)),
        UNCONFIRMED
    );
    authorize()?;
    let sent = sendmsg(
        socket,
        &[IoSlice::new(body)],
        &mut ancillary,
        SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
    )?;
    ensure!(sent == body.len() && Instant::now() < by, UNCONFIRMED);
    Ok(())
}

pub(super) fn respond(
    socket: &impl AsFd,
    supervisor: &LivePeer,
    qualification: &Qualification,
    by: Instant,
    check: impl FnOnce() -> Result<()>,
) -> Result<()> {
    wait(socket, PollFlags::IN, by)?;
    supervisor.check()?;
    let mut received = [0; HEADER];
    let (len, _) = packet(socket, supervisor.credentials, &mut received, 0)?;
    let mut request = qualification.frame(REQUEST);
    let mut reply = qualification.frame(REPLY);
    ensure!(len == HEADER && received[144..] != [0; 16], UNCONFIRMED);
    request[144..].copy_from_slice(&received[144..]);
    reply[144..].copy_from_slice(&received[144..]);
    ensure!(received == request, UNCONFIRMED);
    check()?;
    supervisor.check()?;
    send_packet(socket, &reply, by)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair, sockopt};

    fn qualification() -> Qualification {
        Qualification {
            supervisor: [1; 16],
            helper: [2; 16],
            scope: ClaimScope {
                id: [3; 16],
                gid: 1002,
                anchor: [4; 16],
                baseline_objects: 1,
                baseline_bytes: 4096,
            },
            anchor: DirectoryIdentity {
                mount: 5,
                device: (7, 0),
                inode: 8,
            },
        }
    }

    #[test]
    fn packet_rejects_wrong_peer_stale_binding_trailing_bytes_and_rights() {
        let (sender, receiver) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        sockopt::set_socket_passcred(&receiver, true).unwrap();
        let credentials = sockopt::socket_peercred(&receiver).unwrap();
        let expected = qualification().frame(REPLY);
        let send_frame = |frame: &[u8]| send(&sender, frame, SendFlags::NOSIGNAL).unwrap();
        send_frame(&expected);
        receive(&receiver, credentials, &expected).unwrap();
        send_frame(&expected);
        let other = UCred {
            gid: rustix::process::Gid::from_raw(credentials.gid.as_raw().wrapping_add(1)),
            ..credentials
        };
        assert_ne!(other, credentials);
        assert!(receive(&receiver, other, &expected).is_err());

        for offset in [8, 9, 16, 24, 40, 56, 72, 76, 108, 116, 144] {
            let mut wrong = expected;
            wrong[offset] ^= 1;
            send_frame(&wrong);
            assert!(receive(&receiver, credentials, &expected).is_err());
        }
        let mut oversized = expected.to_vec();
        oversized.extend([0; MAX_BODY + 1]);
        send_frame(&oversized);
        assert!(receive(&receiver, credentials, &expected).is_err());

        let (held, transferred) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let mut storage = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let rights = [transferred.as_fd()];
        let mut ancillary = SendAncillaryBuffer::new(&mut storage);
        assert!(ancillary.push(SendAncillaryMessage::ScmRights(&rights)));
        sendmsg(
            &sender,
            &[IoSlice::new(&expected)],
            &mut ancillary,
            SendFlags::NOSIGNAL,
        )
        .unwrap();
        drop(transferred);
        assert!(receive(&receiver, credentials, &expected).is_err());
        let mut byte = [0; 1];
        assert_eq!(
            rustix::net::recv(&held, &mut byte, RecvFlags::DONTWAIT)
                .unwrap()
                .0,
            0,
        );
    }
}
