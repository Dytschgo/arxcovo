//! The Linux [`Channel`] over one side's retained registration `SOCK_SEQPACKET` socket
//! (D2-2 C5). **Unverified on real hardware.**
//!
//! Every record is received with `arxcovo_b1::net::receive` and zero expected rights: one
//! `SCM_CREDENTIALS` set exactly, any `SCM_RIGHTS` or unknown control, data or control
//! truncation, a record past [`MAX_LEN`], EOF and the cutoff all refuse. The sender is then
//! checked by the state machine against its original credentials, and [`Channel::peer_live`]
//! checks that the peer's **original** pidfd is live and still the task the socket's
//! `SO_PEERPIDFD` names. The supervisor's channel also flags the one window in which record
//! 11 may be waiting, so the pair's idle loss watch treats any other unread byte (before
//! record 10 or after record 11) as loss.
#![forbid(unsafe_code)]

use super::{Channel, Credentials, MAX_LEN, Packet};
use anyhow::{Context, Result, anyhow, ensure};
use arxcovo_b1::net;
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    net::{RecvFlags, sockopt},
};
use std::{
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

/// `CLOCK_MONOTONIC` in milliseconds, the clock of every Phase 2 cutoff.
///
/// # Errors
///
/// Never in practice; an out-of-range clock refuses.
pub(crate) fn monotonic_ms() -> Result<u64> {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    let secs = u64::try_from(t.tv_sec)?;
    let nanos = u64::try_from(t.tv_nsec)?;
    secs.checked_mul(1_000)
        .and_then(|ms| ms.checked_add(nanos / 1_000_000))
        .context("monotonic clock overflow")
}

/// Nothing unread, no hangup and no error on `socket` now.
pub(crate) fn unread_free(socket: BorrowedFd<'_>) -> bool {
    let mut fds = [PollFd::from_borrowed_fd(
        socket,
        PollFlags::IN | PollFlags::RDHUP | PollFlags::HUP | PollFlags::ERR,
    )];
    matches!(poll(&mut fds, Some(&Timespec::default())), Ok(0))
}

/// The registration channel's idle-watch verdict: no hangup or error, and no unread record
/// unless Phase 2 is waiting for record 11 right now.
pub(crate) fn channel_intact(socket: BorrowedFd<'_>, expecting: &AtomicBool) -> bool {
    let hung = {
        let mut fds = [PollFd::from_borrowed_fd(
            socket,
            PollFlags::RDHUP | PollFlags::HUP | PollFlags::ERR,
        )];
        !matches!(poll(&mut fds, Some(&Timespec::default())), Ok(0))
    };
    !hung && (expecting.load(Ordering::SeqCst) || unread_free(socket))
}

/// One side's Phase 2 channel: its own description of the retained registration socket and
/// the peer's original pidfd.
pub(crate) struct KernelChannel {
    socket: OwnedFd,
    peer: OwnedFd,
    peer_id: (u64, u64),
    /// The supervisor's flag for its idle loss watch; `None` on the actor.
    expecting: Option<Arc<AtomicBool>>,
}

impl KernelChannel {
    /// Adopts `socket` with the peer's original pidfd `peer`, which must be live and the
    /// socket's `SO_PEERPIDFD` task now.
    ///
    /// # Errors
    ///
    /// Not a connected Unix `SOCK_SEQPACKET` socket, or a dead or different peer.
    pub(crate) fn new(
        socket: OwnedFd,
        peer: OwnedFd,
        expecting: Option<Arc<AtomicBool>>,
    ) -> Result<Self> {
        ensure!(net::is_unix_seqpacket(&socket), "registration channel type");
        ensure!(
            sockopt::socket_passcred(&socket)?,
            "registration SO_PASSCRED"
        );
        let peer_id = net::pidfd_identity(&peer)?;
        let mut channel = Self {
            socket,
            peer,
            peer_id,
            expecting,
        };
        channel.peer_live()?;
        Ok(channel)
    }

    fn expect(&self, waiting: bool) {
        if let Some(flag) = &self.expecting {
            flag.store(waiting, Ordering::SeqCst);
        }
    }
}

impl Channel for KernelChannel {
    fn receive(&mut self, cutoff_ms: u64) -> Result<Packet> {
        let received = monotonic_ms()
            .and_then(|now| {
                cutoff_ms
                    .checked_sub(now)
                    .filter(|ms| *ms > 0)
                    .context("issuer-ready cutoff")
            })
            .and_then(|left| {
                Ok(sockopt::set_socket_timeout(
                    &self.socket,
                    sockopt::Timeout::Recv,
                    Some(Duration::from_millis(left)),
                )?)
            })
            .and_then(|()| {
                net::receive(&self.socket, MAX_LEN, 0, RecvFlags::empty())
                    .map_err(|e| anyhow!("issuer-ready record: {e:?}"))
            });
        // The one Phase 2 reader is done: unread data is loss again from here on.
        self.expect(false);
        let reset = sockopt::set_socket_timeout(&self.socket, sockopt::Timeout::Recv, None);
        let m = received?;
        reset?;
        Ok(Packet {
            bytes: m.bytes,
            sender: Credentials {
                pid: m.credentials.pid.as_raw_nonzero().get().cast_unsigned(),
                uid: m.credentials.uid.as_raw(),
                gid: m.credentials.gid.as_raw(),
            },
            rights: m.fds.len(),
        })
    }

    fn send(&mut self, record: &[u8]) -> Result<()> {
        // Record 11 may arrive as soon as record 10 leaves.
        self.expect(true);
        let sent = net::send(&self.socket, record, &[]);
        if sent.is_err() {
            self.expect(false);
        }
        Ok(sent?)
    }

    fn quiet(&mut self) -> Result<()> {
        ensure!(
            unread_free(self.socket.as_fd()),
            "registration channel not quiet"
        );
        Ok(())
    }

    fn peer_live(&mut self) -> Result<()> {
        let named = net::peer_pidfd(&self.socket)?;
        ensure!(
            net::pidfd_live(&self.peer)
                && net::pidfd_identity(&named)? == self.peer_id
                && net::pidfd_identity(&self.peer)? == self.peer_id,
            "registration peer pidfd"
        );
        Ok(())
    }

    fn now_ms(&mut self) -> Result<u64> {
        monotonic_ms()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::{
        net::{AddressFamily, SocketFlags, SocketType, socketpair},
        process::{PidfdFlags, getpid, pidfd_open},
    };

    fn pair() -> (KernelChannel, OwnedFd, Arc<AtomicBool>) {
        let (near, far) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        sockopt::set_socket_passcred(&near, true).unwrap();
        let flag = Arc::new(AtomicBool::new(false));
        let me = pidfd_open(getpid(), PidfdFlags::empty()).unwrap();
        let channel = KernelChannel::new(near, me, Some(Arc::clone(&flag))).unwrap();
        (channel, far, flag)
    }

    fn me() -> Credentials {
        Credentials {
            pid: std::process::id(),
            uid: rustix::process::getuid().as_raw(),
            gid: rustix::process::getgid().as_raw(),
        }
    }

    #[test]
    fn a_record_carries_its_actual_sender_and_no_rights() {
        let (mut channel, far, flag) = pair();
        channel.quiet().unwrap();
        channel.send(b"ten").unwrap();
        assert!(flag.load(Ordering::SeqCst), "record 11 window open");
        net::send(&far, b"eleven", &[]).unwrap();
        let p = channel.receive(monotonic_ms().unwrap() + 5_000).unwrap();
        assert!(!flag.load(Ordering::SeqCst), "window closed after the read");
        assert_eq!(
            (p.bytes.as_slice(), p.sender, p.rights),
            (&b"eleven"[..], me(), 0)
        );
        channel.quiet().unwrap();
        channel.peer_live().unwrap();
    }

    #[test]
    fn rights_truncation_eof_and_the_cutoff_refuse() {
        let (mut channel, far, _) = pair();
        let file = std::fs::File::open("/proc/self/exe").unwrap();
        net::send(&far, b"x", &[file.as_fd()]).unwrap();
        assert!(
            channel.receive(monotonic_ms().unwrap() + 5_000).is_err(),
            "rights"
        );
        net::send(&far, &vec![0; MAX_LEN + 1], &[]).unwrap();
        assert!(
            channel.receive(monotonic_ms().unwrap() + 5_000).is_err(),
            "truncated"
        );
        let started = std::time::Instant::now();
        assert!(
            channel.receive(monotonic_ms().unwrap() + 50).is_err(),
            "cutoff"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(channel.receive(monotonic_ms().unwrap()).is_err(), "expired");
        drop(far);
        assert!(
            channel.receive(monotonic_ms().unwrap() + 5_000).is_err(),
            "EOF"
        );
        assert!(channel.quiet().is_err(), "hangup is not quiet");
    }

    #[test]
    fn the_idle_watch_tolerates_unread_data_only_while_record_11_is_expected() {
        let (channel, far, flag) = pair();
        let socket = channel.socket.as_fd();
        assert!(channel_intact(socket, &flag), "quiet and idle");
        net::send(&far, b"stray", &[]).unwrap();
        assert!(!channel_intact(socket, &flag), "unsolicited data is loss");
        flag.store(true, Ordering::SeqCst);
        assert!(channel_intact(socket, &flag), "record 11 may be waiting");
        drop(far);
        assert!(!channel_intact(socket, &flag), "hangup is always loss");
    }

    #[test]
    fn a_peer_that_is_not_the_original_pidfd_refuses() {
        let (near, _far) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        sockopt::set_socket_passcred(&near, true).unwrap();
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let other = pidfd_open(
            rustix::process::Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap(),
            PidfdFlags::empty(),
        )
        .unwrap();
        child.wait().unwrap();
        assert!(KernelChannel::new(near, other, None).is_err());
    }
}
