//! The Linux [`Channel`] over one side's retained registration `SOCK_SEQPACKET` socket
//! (D2-2 C5). **Unverified on real hardware.**
//!
//! Every record is received with `arxcovo_b1::net::receive` and zero expected rights: one
//! `SCM_CREDENTIALS` set exactly, any `SCM_RIGHTS` or unknown control, data or control
//! truncation, a record past [`MAX_LEN`], EOF and the cutoff all refuse. The sender is then
//! checked by the state machine against its original credentials, and [`Channel::peer_live`]
//! checks that the peer's **original** pidfd is live and still the task the socket's
//! `SO_PEERPIDFD` names. Each side shares its one receive [`Window`] with its live census
//! and, on the supervisor, the idle loss watch. A probe that overlaps a window transition
//! defers the unread-data verdict to the next probe. Hangups and errors always refuse.
#![forbid(unsafe_code)]

use super::{Channel, Credentials, MAX_LEN, Packet};
use crate::service::launch::registration::Channel as RegistrationChannel;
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
        atomic::{AtomicU64, Ordering},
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

/// The actor awaits record 10 after control enrollment. The supervisor awaits record 11
/// as record 10 leaves. Each window is odd while open and counts every transition.
#[derive(Debug, Default)]
pub(crate) struct Window(AtomicU64);

impl Window {
    fn set(&self, open: bool) {
        // One Phase 2 writer; `fetch_update` keeps every transition a single increment.
        let _ = self
            .0
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |version| {
                (Self::is_open(version) != open).then(|| version.wrapping_add(1))
            });
    }

    pub(crate) fn open(&self) {
        self.set(true);
    }

    pub(crate) fn close(&self) {
        self.set(false);
    }

    fn version(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }

    fn is_open(version: u64) -> bool {
        version & 1 == 1
    }

    /// Probe without consuming the awaited record. Only unread data can be excused.
    ///
    /// # Errors
    ///
    /// A failed socket probe, even during the receive window.
    pub(crate) fn channel(
        &self,
        socket: BorrowedFd<'_>,
    ) -> rustix::io::Result<RegistrationChannel> {
        let before = self.version();
        Ok(match net::channel_state(socket)? {
            net::Channel::Quiet => RegistrationChannel::Quiet,
            net::Channel::HungUp => RegistrationChannel::HungUp,
            net::Channel::Unsolicited if Self::is_open(before) || self.version() != before => {
                RegistrationChannel::Quiet
            }
            net::Channel::Unsolicited => RegistrationChannel::Unsolicited,
        })
    }
}

/// The registration channel's idle-watch verdict: no hangup or error, and no unread record
/// unless Phase 2 is waiting for record 11 right now.
pub(crate) fn channel_intact(socket: BorrowedFd<'_>, window: &Window) -> bool {
    let hangup_free = || {
        let mut fds = [PollFd::from_borrowed_fd(
            socket,
            PollFlags::RDHUP | PollFlags::HUP | PollFlags::ERR,
        )];
        matches!(poll(&mut fds, Some(&Timespec::default())), Ok(0))
    };
    intact(window, hangup_free, || unread_free(socket))
}

/// The idle-watch decision over its two probes. The window's version is read before either
/// probe: open, unread data is the awaited record 11; closed, unread data is loss only if the
/// window still has that same version after the probe. A window that opened (and maybe a
/// valid record 11 that arrived) while the watch was suspended between the read and the
/// poll is never classified as stray; loss is still seen on the next tick once the window is
/// closed and stable.
fn intact(
    window: &Window,
    hangup_free: impl FnOnce() -> bool,
    unread_free: impl FnOnce() -> bool,
) -> bool {
    let before = window.version();
    if !hangup_free() {
        return false;
    }
    Window::is_open(before) || unread_free() || window.version() != before
}

/// One side's Phase 2 channel: its own description of the retained registration socket and
/// the peer's original pidfd.
pub(crate) struct KernelChannel {
    socket: OwnedFd,
    peer: OwnedFd,
    peer_id: (u64, u64),
    /// Taken on the one receive, so sending the actor's reply cannot reopen it.
    window: Option<Arc<Window>>,
}

impl KernelChannel {
    /// Adopts `socket` with the peer's original pidfd `peer`, which must be live and the
    /// socket's `SO_PEERPIDFD` task now.
    ///
    /// # Errors
    ///
    /// Not a connected Unix `SOCK_SEQPACKET` socket, or a dead or different peer.
    pub(crate) fn new(socket: OwnedFd, peer: OwnedFd, window: Option<Arc<Window>>) -> Result<Self> {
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
            window,
        };
        channel.peer_live()?;
        Ok(channel)
    }

    fn open_window(&self) {
        if let Some(window) = &self.window {
            window.open();
        }
    }

    fn close_window(&mut self) {
        if let Some(window) = self.window.take() {
            window.close();
        }
    }
}

impl Drop for KernelChannel {
    fn drop(&mut self) {
        self.close_window();
    }
}

impl Channel for KernelChannel {
    fn expect_challenge(&mut self) {
        self.open_window();
    }

    fn receive(&mut self, cutoff_ms: u64) -> Result<Packet> {
        let received = monotonic_ms()
            .and_then(|now| {
                cutoff_ms
                    .checked_sub(now)
                    .filter(|ms| *ms > 0)
                    .context(super::READY_CUTOFF)
            })
            .and_then(|left| {
                Ok(sockopt::set_socket_timeout(
                    &self.socket,
                    sockopt::Timeout::Recv,
                    Some(Duration::from_millis(left)),
                )?)
            })
            .and_then(|()| {
                net::receive(&self.socket, MAX_LEN, 0, RecvFlags::empty()).map_err(|e| match e {
                    net::RecvError::Os(rustix::io::Errno::AGAIN) => {
                        anyhow!(super::JoinExpired("issuer-ready record cutoff"))
                    }
                    _ => anyhow!("issuer-ready record: {e:?}"),
                })
            });
        // The one Phase 2 reader is done: unread data is loss again from here on.
        self.close_window();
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
        self.open_window();
        let sent = net::send(&self.socket, record, &[]);
        if sent.is_err() {
            self.close_window();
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

/// A retained census descriptor and its one-shot Phase 2 reader on the same socket.
#[cfg(test)]
pub(crate) fn census_pair() -> (OwnedFd, KernelChannel, OwnedFd, Arc<Window>) {
    use rustix::{
        net::{AddressFamily, SocketFlags, SocketType, socketpair},
        process::{PidfdFlags, getpid, pidfd_open},
    };
    let (near, far) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    sockopt::set_socket_passcred(&near, true).unwrap();
    let flag = Arc::new(Window::default());
    let me = pidfd_open(getpid(), PidfdFlags::empty()).unwrap();
    let channel =
        KernelChannel::new(near.try_clone().unwrap(), me, Some(Arc::clone(&flag))).unwrap();
    (near, channel, far, flag)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::{
        net::{AddressFamily, SocketFlags, SocketType, socketpair},
        process::{PidfdFlags, pidfd_open},
    };

    fn pair() -> (KernelChannel, OwnedFd, Arc<Window>) {
        let (_, channel, far, flag) = census_pair();
        (channel, far, flag)
    }

    #[test]
    fn abandoning_or_failing_the_read_closes_the_window() {
        let (mut channel, _far, flag) = pair();
        channel.expect_challenge();
        assert!(Window::is_open(flag.version()));
        drop(channel);
        assert!(!Window::is_open(flag.version()));

        let (mut channel, _far, flag) = pair();
        channel.expect_challenge();
        assert!(channel.receive(0).is_err());
        assert!(!Window::is_open(flag.version()));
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
        assert!(Window::is_open(flag.version()), "record 11 window open");
        net::send(&far, b"eleven", &[]).unwrap();
        let p = channel.receive(monotonic_ms().unwrap() + 5_000).unwrap();
        assert!(
            !Window::is_open(flag.version()),
            "window closed after the read"
        );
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
        flag.open();
        assert!(channel_intact(socket, &flag), "record 11 may be waiting");
        drop(far);
        assert!(!channel_intact(socket, &flag), "hangup is always loss");
    }

    /// Fix 1/3 #4: the watch reads the window closed and is suspended before its poll;
    /// meanwhile record 10 opens the window and a valid record 11 arrives. Resumed, the
    /// watch sees unread data but must not take it for a stray record, and Phase 2 still
    /// accepts that record 11. Once the window is closed and stable, unread data (a
    /// duplicate) and a hangup are loss again.
    #[test]
    fn a_window_opened_while_the_watch_was_suspended_is_never_stray() {
        let (mut channel, far, window) = pair();
        let socket = channel.socket.try_clone().unwrap();
        // The watch reads the version (closed) first; the poll probe stands for its
        // resumption after the suspension in which the window opened and record 11 arrived.
        let verdict = intact(
            &window,
            || true,
            || {
                assert!(!Window::is_open(window.version()), "read closed first");
                channel.send(b"ten").unwrap();
                net::send(&far, b"eleven", &[]).unwrap();
                assert!(!unread_free(socket.as_fd()), "record 11 is waiting");
                unread_free(socket.as_fd())
            },
        );
        assert!(
            verdict,
            "a valid record 11 after an unseen open is not stray"
        );
        assert!(
            channel_intact(socket.as_fd(), &window),
            "open: still intact"
        );
        let p = channel.receive(monotonic_ms().unwrap() + 5_000).unwrap();
        assert_eq!(p.bytes, b"eleven", "Phase 2 accepts the record 11");
        assert!(channel_intact(socket.as_fd(), &window), "closed and quiet");

        // Closed and stable: a duplicate is loss, also when read closed before the poll.
        net::send(&far, b"eleven", &[]).unwrap();
        assert!(
            !channel_intact(socket.as_fd(), &window),
            "duplicate is loss"
        );
        assert!(
            !intact(&window, || true, || unread_free(socket.as_fd())),
            "a stable closed window classifies unread data as stray"
        );
        drop(far);
        assert!(!channel_intact(socket.as_fd(), &window), "hangup is loss");
    }

    #[test]
    fn the_window_counts_every_transition_once() {
        let window = Window::default();
        assert_eq!(window.version(), 0);
        window.close();
        assert_eq!(
            window.version(),
            0,
            "closing a closed window is no transition"
        );
        window.open();
        window.open();
        assert_eq!(window.version(), 1, "opened once");
        window.close();
        assert_eq!(window.version(), 2, "closed once");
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
