//! Session framing with exact descriptor roles, and the actor's dedicated control lane
//! (F-3 §2 "Cap … FD roles/counts", alignment §4.5).
//!
//! A frame may carry at most [`MAX_FDS`] descriptors as one `SCM_RIGHTS` message attached to
//! the first byte of its length prefix; the receiver reads that prefix with `recvmsg`, so a
//! descriptor can never ride along unseen, and refuses truncated control data, a second rights
//! vector or any other ancillary type. Which verb may carry which descriptor role is decided by
//! the receiving role (the service journal server), never by the sender.
//!
//! The control lane is a separate enrolled connection with its own session challenge and
//! sequence space. It carries only `Grant` (issue or heartbeat renewal), `Revoke(epoch)` and
//! `Reconcile(boot)` (guest link state), so none of them waits behind a long guest Start or
//! Stop on the request lane.
#![forbid(unsafe_code)]

use super::{GuestLinks, is_eof, revoke};
use crate::{
    mcp::vm::linux_test_run::BootIdentity,
    service::linux_test_installed::{
        clock::PairedClock,
        protocol::{Frame, HEADER, MAX_FRAME, Session, Verb, read_frame, write_frame},
    },
    vm::linux_test_live::native::PublicEffects,
};
use anyhow::{Result, ensure};
use rustix::{
    io::Errno,
    net::{
        RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
        SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
    },
};
use std::{
    io::{self, IoSlice, IoSliceMut, Read},
    mem::MaybeUninit,
    os::{
        fd::{BorrowedFd, OwnedFd},
        unix::net::UnixStream,
    },
    sync::{Arc, PoisonError},
};

/// Most descriptors one frame may carry (one role per verb in practice).
pub(crate) const MAX_FDS: usize = 2;
const CONTROL: usize = rustix::cmsg_space!(ScmRights(MAX_FDS));

/// Writes one length-prefixed frame; `fds` ride on its first byte as one `SCM_RIGHTS` message.
pub(crate) fn send_frame(stream: &UnixStream, frame: &Frame, fds: &[BorrowedFd<'_>]) -> Result<()> {
    ensure!(fds.len() <= MAX_FDS, "actor frame descriptor count");
    let bytes = frame.encode()?;
    let mut out = u32::try_from(bytes.len())?.to_be_bytes().to_vec();
    out.extend_from_slice(&bytes);
    let mut space = [MaybeUninit::uninit(); CONTROL];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    ensure!(
        fds.is_empty() || ancillary.push(SendAncillaryMessage::ScmRights(fds)),
        "actor frame descriptor control"
    );
    let mut sent = 0;
    while sent < out.len() {
        match sendmsg(
            stream,
            &[IoSlice::new(&out[sent..])],
            &mut ancillary,
            SendFlags::NOSIGNAL,
        ) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero).into()),
            Ok(n) => sent += n,
            Err(Errno::INTR) => continue,
            Err(e) => return Err(io::Error::from(e).into()),
        }
        // The descriptors went with the first accepted byte; never resend them.
        ancillary.clear();
    }
    Ok(())
}

/// Reads one length-prefixed frame and the descriptors attached to its first byte.
pub(crate) fn recv_frame(stream: &mut UnixStream) -> Result<(Frame, Vec<OwnedFd>)> {
    let mut len = [0; 4];
    let mut space = [MaybeUninit::uninit(); CONTROL];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    let msg = loop {
        match recvmsg(
            &*stream,
            &mut [IoSliceMut::new(&mut len)],
            &mut ancillary,
            RecvFlags::CMSG_CLOEXEC,
        ) {
            Ok(msg) => break msg,
            Err(Errno::INTR) => {}
            Err(e) => return Err(io::Error::from(e).into()),
        }
    };
    let (mut fds, mut vectors, mut unexpected) = (Vec::new(), 0_usize, false);
    for message in ancillary.drain() {
        match message {
            RecvAncillaryMessage::ScmRights(rights) => {
                vectors += 1;
                fds.extend(rights);
            }
            _ => unexpected = true,
        }
    }
    ensure!(
        !unexpected
            && vectors <= 1
            && fds.len() <= MAX_FDS
            && !msg
                .flags
                .intersects(ReturnFlags::CTRUNC | ReturnFlags::TRUNC),
        "actor frame descriptors"
    );
    if msg.bytes == 0 {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
    }
    stream.read_exact(&mut len[msg.bytes..])?;
    let len = usize::try_from(u32::from_be_bytes(len))?;
    ensure!((HEADER..=MAX_FRAME).contains(&len), "actor frame size");
    let mut bytes = vec![0; len];
    stream.read_exact(&mut bytes)?;
    Ok((Frame::decode(&bytes)?, fds))
}

/// The actor's end of the control lane: its own stream, session and single reader.
pub(crate) struct ControlLane {
    stream: UnixStream,
    session: Session,
    clock: Arc<PairedClock>,
}

impl ControlLane {
    pub(crate) fn new(stream: UnixStream, session: Session, clock: Arc<PairedClock>) -> Self {
        Self {
            stream,
            session,
            clock,
        }
    }

    /// Serves control requests until the service closes the lane.
    pub(super) fn serve(mut self, effects: &PublicEffects, links: &GuestLinks) -> Result<()> {
        loop {
            let frame = match read_frame(&mut self.stream) {
                Ok(frame) => frame,
                Err(e) if is_eof(&e) => return Ok(()),
                Err(e) => return Err(e),
            };
            let now = self.clock.sample()?.release().monotonic_ms;
            self.session.accept(&frame, now)?;
            let (verb, body) =
                control_reply(effects, links, &frame).unwrap_or((Verb::Refused, Vec::new()));
            let reply = self
                .session
                .next(verb, frame.scope, frame.deadline_mono_ms, body)?;
            write_frame(&mut self.stream, &reply)?;
        }
    }
}

/// One control verb; anything else (including every guest or qualifier verb) refuses.
pub(super) fn control_reply(
    effects: &PublicEffects,
    links: &GuestLinks,
    frame: &Frame,
) -> Option<(Verb, Vec<u8>)> {
    match frame.verb {
        Verb::Grant => effects.accept(&frame.body).then(|| (Verb::Status, vec![1])),
        Verb::Revoke => revoke(effects, &frame.body),
        Verb::Reconcile => {
            let boot: BootIdentity = serde_json::from_slice(&frame.body).ok()?;
            Some((Verb::Observation, vec![u8::from(link_up(links, &boot))]))
        }
        _ => None,
    }
}

/// The boot's guest stream is still connected: its monitor holds the sole sender, which drops
/// on disconnect, loss of monitoring or release. An unknown or closed boot is disconnected, and
/// a closed one is forgotten so it never reads as connected again.
pub(super) fn link_up(links: &GuestLinks, boot: &BootIdentity) -> bool {
    let mut map = links.lock().unwrap_or_else(PoisonError::into_inner);
    let up = map.get(boot).is_some_and(|rx| rx.has_changed().is_ok());
    if !up {
        map.remove(boot);
    }
    up
}
