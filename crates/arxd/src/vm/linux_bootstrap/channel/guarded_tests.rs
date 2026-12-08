//! Guest guarded Go send: refusal before transfer, guard lifetime, typed
//! uncertainty after a possible transfer, and the unchanged qualifier path.
#![forbid(unsafe_code)]

use std::{
    cell::Cell,
    io::{self, IoSlice},
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    rc::Rc,
    time::{Duration, Instant},
};

use rustix::{
    io::{Errno, fcntl_dupfd_cloexec},
    net::{SendAncillaryBuffer, SendFlags, Shutdown, sendmsg, shutdown, sockopt},
    process::{PidfdFlags, getgid, getpid, getuid, pidfd_open},
};

use super::{BootstrapChannel, GuardedSend, Link, OwnerIds, Peer, SendGo, Session, Wait, packet};
use crate::vm::linux_bootstrap::{
    manifest::Layout,
    tests::BINDING,
    wire::{Binding, FRAME_SIZE, Record, Role},
};

const GUEST: Binding = Binding {
    role: Role::Guest,
    ..BINDING
};
const FILLER: [u8; FRAME_SIZE] = [0x42; FRAME_SIZE];

/// Actor-side Go endpoint over a fresh pair, plus the child end and an
/// observation duplicate of the actor socket.
fn go(layout: Layout, binding: Binding) -> (SendGo<OwnedFd>, OwnedFd, OwnedFd) {
    let (actor, child, _) = BootstrapChannel::pair().unwrap();
    let observer = fcntl_dupfd_cloexec(&actor.0, 3).unwrap();
    let pid = getpid();
    let owner = OwnerIds {
        uid: getuid(),
        gid: getgid(),
    };
    let peer = Peer {
        credentials: owner.credentials(pid),
        pidfd: pidfd_open(pid, PidfdFlags::empty()).unwrap(),
        direct_parent: false,
    };
    let session = Session::new(layout, binding).unwrap();
    let link = Link {
        fd: actor.0,
        peer,
        session,
    };
    (SendGo(link), child, observer)
}

fn fill(fd: BorrowedFd<'_>) -> usize {
    sockopt::set_socket_send_buffer_size(fd, 4096).unwrap();
    let mut empty = SendAncillaryBuffer::default();
    for count in 0..128 {
        match sendmsg(
            fd,
            &[IoSlice::new(&FILLER)],
            &mut empty,
            SendFlags::NOSIGNAL,
        ) {
            Ok(bytes) => assert_eq!(bytes, FRAME_SIZE),
            Err(Errno::AGAIN) if count != 0 => return count,
            other => panic!("unexpected filler send: {other:?}"),
        }
    }
    panic!("queue never filled");
}

/// Drains `fillers` filler records and returns the number of Go records left.
fn received_go(fd: BorrowedFd<'_>, fillers: usize, binding: Binding) -> usize {
    for _ in 0..fillers {
        assert_eq!(packet(fd).unwrap().frame, FILLER);
    }
    let mut count = 0;
    while let Ok(p) = packet(fd) {
        if p.bytes == 0 {
            break;
        }
        Record::Go.verify(&p.frame[..p.bytes], binding).unwrap();
        count += 1;
    }
    count
}

/// A guest Go sender over a fresh pair and its child end, for native gates.
pub(in crate::vm) fn guest_go() -> (SendGo<OwnedFd>, OwnedFd) {
    let (sender, child, _) = go(Layout::Guest, GUEST);
    (sender, child)
}

/// Like `guest_go`, but the actor's write side is shut, so the single
/// `sendmsg` fails after the guard (EPIPE): an uncertain delivery.
pub(in crate::vm) fn guest_go_shut() -> (SendGo<OwnedFd>, OwnedFd) {
    let (sender, child, observer) = go(Layout::Guest, GUEST);
    shutdown(&observer, Shutdown::Write).unwrap();
    (sender, child)
}

/// Verified guest Go records queued on `child`.
pub(in crate::vm) fn guest_go_count(child: BorrowedFd<'_>) -> usize {
    received_go(child, 0, GUEST)
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

/// Counts acquisitions and whether a guard is currently alive.
struct Probe {
    acquired: Cell<u32>,
    live: Rc<Cell<bool>>,
}

struct Guard(Rc<Cell<bool>>);

impl Drop for Guard {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

impl Probe {
    fn new() -> Self {
        Self {
            acquired: Cell::new(0),
            live: Rc::new(Cell::new(false)),
        }
    }
    fn acquire(&self) -> Guard {
        assert!(!self.live.replace(true), "one guard at a time");
        self.acquired.set(self.acquired.get() + 1);
        Guard(Rc::clone(&self.live))
    }
}

#[test]
fn guarded_send_zero_bytes_when_predicate_expires_after_peer_check() {
    let (sender, child, _observer) = go(Layout::Guest, GUEST);
    let checked = Cell::new(false);
    let wait = Wait::new(deadline(), &|| false);
    let result = sender.send_go_guarded(&wait, || {
        checked.set(true);
        Err::<(), _>(io::Error::new(io::ErrorKind::PermissionDenied, "expired"))
    });
    assert!(
        matches!(result, GuardedSend::Refused(e) if e.kind() == io::ErrorKind::PermissionDenied)
    );
    assert!(checked.get());
    assert_eq!(received_go(child.as_fd(), 0, GUEST), 0);
}

#[test]
fn guard_live_through_sendmsg_and_dropped_before_wait() {
    let (sender, child, observer) = go(Layout::Guest, GUEST);
    let fillers = fill(observer.as_fd());
    let probe = Probe::new();
    let polls = Cell::new(0);
    let after_poll = || {
        // The EAGAIN sendmsg returned and its guard was dropped before this wait.
        assert!(!probe.live.get());
        polls.set(polls.get() + 1);
        for _ in 0..fillers {
            assert_eq!(packet(child.as_fd()).unwrap().frame, FILLER);
        }
    };
    let mut wait = Wait::new(deadline(), &|| false);
    wait.after_poll = Some(&after_poll);
    let result = sender.send_go_guarded(&wait, || Ok(probe.acquire()));
    assert!(matches!(result, GuardedSend::Delivered));
    assert!(!probe.live.get() && probe.acquired.get() == 2 && polls.get() == 1);
    assert_eq!(received_go(child.as_fd(), 0, GUEST), 1);
}

#[test]
fn eagain_immediate_is_refused() {
    let (sender, child, observer) = go(Layout::Guest, GUEST);
    let fillers = fill(observer.as_fd());
    let probe = Probe::new();
    let wait = Wait::new(deadline(), &|| false).immediate();
    let again = Some(Errno::AGAIN.raw_os_error());
    let result = sender.send_go_guarded(&wait, || Ok(probe.acquire()));
    assert!(matches!(result, GuardedSend::Refused(e) if e.raw_os_error() == again));
    assert!(!probe.live.get() && probe.acquired.get() == 1);
    assert_eq!(received_go(child.as_fd(), fillers, GUEST), 0);
}

#[test]
fn partial_or_unknown_errno_is_uncertain_and_consumes_sender() {
    // SOCK_SEQPACKET never sends partially; an unexpected errno after the
    // guard (EPIPE once the actor's write side is shut) is uncertain.
    let (sender, child, observer) = go(Layout::Guest, GUEST);
    shutdown(&observer, Shutdown::Write).unwrap();
    let probe = Probe::new();
    let wait = Wait::new(deadline(), &|| false);
    let result = sender.send_go_guarded(&wait, || Ok(probe.acquire()));
    let pipe = |e: &std::io::Error| e.kind() == std::io::ErrorKind::BrokenPipe;
    assert!(matches!(result, GuardedSend::Uncertain(ref e) if pipe(e)));
    assert!(!probe.live.get() && probe.acquired.get() == 1);
    assert_eq!(received_go(child.as_fd(), 0, GUEST), 0);
    // Cancellation before the syscall stays a refusal with no acquisition.
    let (sender, child, _observer) = go(Layout::Guest, GUEST);
    let probe = Probe::new();
    let wait = Wait::new(deadline(), &|| true);
    let result = sender.send_go_guarded(&wait, || Ok(probe.acquire()));
    assert!(matches!(result, GuardedSend::Refused(e) if e.kind() == io::ErrorKind::Interrupted));
    assert_eq!(
        (probe.acquired.get(), received_go(child.as_fd(), 0, GUEST)),
        (0, 0)
    );
}

#[test]
fn qualifier_send_go_unchanged() {
    let (sender, child, _observer) = go(Layout::Qualifier, BINDING);
    let permits = Cell::new(0);
    let wait = Wait::new(deadline(), &|| false);
    sender
        .send_go(&wait, || {
            permits.set(permits.get() + 1);
            Ok(())
        })
        .unwrap();
    assert_eq!(permits.get(), 1);
    assert_eq!(received_go(child.as_fd(), 0, BINDING), 1);
    // The guarded overload is guest-only and refuses a qualifier session.
    let (sender, child, _observer) = go(Layout::Qualifier, BINDING);
    let probe = Probe::new();
    let result = sender.send_go_guarded(&wait, || Ok(probe.acquire()));
    assert!(matches!(result, GuardedSend::Refused(_)));
    assert_eq!(
        (probe.acquired.get(), received_go(child.as_fd(), 0, BINDING)),
        (0, 0)
    );
}
