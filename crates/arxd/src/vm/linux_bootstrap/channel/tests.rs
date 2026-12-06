#![forbid(unsafe_code)]

use super::{
    BootstrapChannel, Link, OwnerIds, Packet, Peer, SendGo, Session, Wait, is_unnamed_address,
    is_unnamed_pair, matches_autobind_name, packet, verify_endpoint,
};
use crate::vm::linux_bootstrap::{
    manifest::Layout,
    tests::BINDING,
    wire::{Binding, FRAME_SIZE, Record, Role, ready_policy},
};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::OFlags,
    io::{Errno, FdFlags, fcntl_dupfd_cloexec, fcntl_getfd},
    net::{
        AddressFamily, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketAddrUnix,
        SocketFlags, SocketType, bind, connect, getpeername, getsockname, listen, sendmsg,
        socket_with, socketpair, sockopt,
    },
    process::{PidfdFlags, getgid, getpid, getuid, pidfd_open},
};
use std::{
    cell::Cell,
    fs,
    io::{self, IoSlice},
    mem::MaybeUninit,
    os::fd::{AsFd, BorrowedFd},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const COPY_FIXTURE: &str = "ARX_BOOTSTRAP_COPIED_ENDPOINT";
const COPY_TEST: &str = "vm::linux_bootstrap::channel::tests::copied_endpoint_fixture";

fn session() -> Session {
    Session::new(Layout::Qualifier, BINDING).unwrap()
}

fn peer() -> Peer<std::os::fd::OwnedFd> {
    let pid = getpid();
    Peer {
        credentials: OwnerIds {
            uid: getuid(),
            gid: getgid(),
        }
        .credentials(pid),
        pidfd: pidfd_open(pid, PidfdFlags::empty()).unwrap(),
        direct_parent: false,
    }
}

fn send_raw(fd: BorrowedFd<'_>, bytes: &[u8], fds: &[BorrowedFd<'_>]) {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(64))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() {
        assert!(ancillary.push(SendAncillaryMessage::ScmRights(fds)));
    }
    assert_eq!(
        sendmsg(
            fd,
            &[IoSlice::new(bytes)],
            &mut ancillary,
            SendFlags::NOSIGNAL
        )
        .unwrap(),
        bytes.len()
    );
}

#[test]
fn raw_unix_address_length_distinguishes_unnamed_from_empty_abstract() {
    for kind in [SocketType::SEQPACKET, SocketType::STREAM] {
        let (_peer, endpoint) =
            socketpair(AddressFamily::UNIX, kind, SocketFlags::CLOEXEC, None).unwrap();
        assert!(is_unnamed_pair(endpoint.as_fd(), kind).unwrap());
        let unnamed = getsockname(&endpoint).unwrap();
        assert!(is_unnamed_address(&unnamed));
        assert!(!matches_autobind_name(unnamed.clone()));
        let converted = SocketAddrUnix::try_from(unnamed).unwrap();
        // Pinned rustix 1.1.6 decodes Linux's family-only address as empty.
        assert!(!converted.is_unnamed());
        assert_eq!(converted.path_bytes(), None);
        assert_eq!(converted.abstract_name(), Some(b"".as_slice()));
    }

    let empty: super::SocketAddrAny = SocketAddrUnix::new_abstract_name(b"").unwrap().into();
    assert!(!is_unnamed_address(&empty));
    assert!(!matches_autobind_name(empty));
}

#[test]
fn inherited_control_accepts_only_its_enrolled_endpoint_after_autobind() {
    let (actor, child, cookie) = BootstrapChannel::pair().unwrap();
    verify_endpoint(child.as_fd(), cookie).unwrap();
    send_raw(
        actor.0.as_fd(),
        &Record::Setup.encode(BINDING).unwrap(),
        &[],
    );
    let actor_name = getpeername(&child).unwrap().unwrap();
    assert!(!is_unnamed_address(&actor_name));
    assert!(matches_autobind_name(actor_name.clone()));
    let actor_name = SocketAddrUnix::try_from(actor_name).unwrap();
    assert_eq!(actor_name.path_bytes(), None);
    assert_eq!(actor_name.abstract_name().unwrap().len(), 5);
    verify_endpoint(child.as_fd(), cookie).unwrap();

    let (substitute_actor, substitute_child, _) = BootstrapChannel::pair().unwrap();
    send_raw(substitute_actor.0.as_fd(), b"x", &[]);
    assert!(matches_autobind_name(
        getpeername(&substitute_child).unwrap().unwrap()
    ));
    assert!(verify_endpoint(substitute_child.as_fd(), cookie).is_err());
    assert!(verify_endpoint(actor.0.as_fd(), cookie).is_err());

    let seqpacket = || {
        socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            None,
        )
        .unwrap()
    };
    let listener = seqpacket();
    bind(&listener, &SocketAddrUnix::new_unnamed()).unwrap();
    listen(&listener, 1).unwrap();
    let connected = seqpacket();
    connect(&connected, &getsockname(&listener).unwrap()).unwrap();
    sockopt::set_socket_passcred(&connected, true).unwrap();
    assert!(matches_autobind_name(
        getpeername(&connected).unwrap().unwrap()
    ));
    assert!(verify_endpoint(connected.as_fd(), cookie).is_err());
}

#[test]
fn unexpected_abstract_and_pathname_peers_are_refused() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("actor.sock");
    assert!(path.as_os_str().len() < 107);
    for address in [
        SocketAddrUnix::new_abstract_name(b"explicit-bootstrap").unwrap(),
        SocketAddrUnix::new(&path).unwrap(),
    ] {
        let (actor, child, cookie) = BootstrapChannel::pair().unwrap();
        bind(&actor.0, &address).unwrap();
        let bound = getpeername(&child).unwrap().unwrap();
        assert_eq!(bound.address_family(), AddressFamily::UNIX);
        assert!((bound.addr_len() as usize) < size_of::<libc::sa_family_t>() + 108);
        assert!(!is_unnamed_address(&bound));
        assert!(!matches_autobind_name(bound.clone()));
        let converted = SocketAddrUnix::try_from(bound).unwrap();
        assert_eq!(converted.abstract_name(), address.abstract_name());
        assert_eq!(converted.path_bytes(), address.path_bytes());
        assert!(!is_unnamed_pair(child.as_fd(), SocketType::SEQPACKET).unwrap());
        assert!(verify_endpoint(child.as_fd(), cookie).is_err());
    }
}

#[test]
fn maximum_width_pathname_peer_is_refused() {
    const SUN_PATH_LEN: usize = 108;
    let root = tempfile::tempdir().unwrap();
    let name_len = SUN_PATH_LEN - root.path().as_os_str().len() - 1;
    let path = root.path().join("s".repeat(name_len));
    assert_eq!(path.as_os_str().len(), SUN_PATH_LEN);

    let (actor, child, cookie) = BootstrapChannel::pair().unwrap();
    bind(&actor.0, &SocketAddrUnix::new(&path).unwrap()).unwrap();
    let peer = getpeername(&child).unwrap().unwrap();
    // Linux appends the terminator in the larger returned sockaddr storage.
    assert_eq!(
        peer.addr_len() as usize,
        size_of::<libc::sa_family_t>() + SUN_PATH_LEN + 1
    );
    assert!(!matches_autobind_name(peer));
    assert_eq!(
        verify_endpoint(child.as_fd(), cookie).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn real_descriptors_arrive_cloexec_and_credentials_are_kernel_supplied() {
    let (actor, child, cookie) = BootstrapChannel::pair().unwrap();
    verify_endpoint(child.as_fd(), cookie).unwrap();
    for fd in [actor.0.as_fd(), child.as_fd()] {
        assert!(fcntl_getfd(fd).unwrap().contains(FdFlags::CLOEXEC));
        assert!(
            rustix::fs::fcntl_getfl(fd)
                .unwrap()
                .contains(OFlags::NONBLOCK)
        );
    }
    let file = tempfile::tempfile().unwrap();
    let (writer, receiver) = (
        Link {
            fd: actor.0,
            peer: peer(),
            session: session(),
        },
        Link {
            fd: child,
            peer: peer(),
            session: session(),
        },
    );
    let wait = Wait::new(Instant::now() + Duration::from_secs(5), &|| false);
    writer
        .send(Record::Setup, &[file.as_fd()], &wait, || Ok(()))
        .unwrap();
    let rights = receiver.receive(Record::Setup, 1, &wait).unwrap();
    assert_eq!(rights.len(), 1);
    assert!(fcntl_getfd(&rights[0]).unwrap().contains(FdFlags::CLOEXEC));
    assert_eq!(
        rustix::fs::fstat(&file).unwrap().st_ino,
        rustix::fs::fstat(&rights[0]).unwrap().st_ino
    );
}

#[test]
fn refused_datagrams_release_all_rights_even_on_truncation() {
    let (actor, child, _) = BootstrapChannel::pair().unwrap();
    let fixture = tempfile::NamedTempFile::new().unwrap();
    let fd = fixture.as_file().as_fd();
    let count = || {
        fs::read_dir("/proc/self/fd")
            .unwrap()
            .flatten()
            .filter_map(|entry| fs::read_link(entry.path()).ok())
            .filter(|path| path == fixture.path())
            .count()
    };
    let setup = Record::Setup.encode(BINDING).unwrap();
    let ready = Record::Ready(ready_policy(Role::Qualifier))
        .encode(BINDING)
        .unwrap();
    let go = Record::Go.encode(BINDING).unwrap();
    let oversized = [0; FRAME_SIZE + 1];
    for (wire, rights, expected, expected_count, truncated) in [
        (&setup[..FRAME_SIZE - 1], vec![fd], Record::Setup, 1, false),
        (&oversized[..], vec![fd], Record::Setup, 1, true),
        (&setup, vec![fd; 64], Record::Setup, 1, true),
        (&setup, vec![], Record::Setup, 1, false),
        (&setup, vec![fd; 2], Record::Setup, 1, false),
        (
            &ready,
            vec![fd],
            Record::Ready(ready_policy(Role::Qualifier)),
            0,
            false,
        ),
        (&go, vec![fd], Record::Go, 0, false),
    ] {
        assert_eq!(count(), 1);
        send_raw(actor.0.as_fd(), wire, &rights);
        let inbound = packet(child.as_fd()).unwrap();
        assert_eq!(inbound.truncated, truncated);
        assert!(
            inbound
                .validate(expected, BINDING, peer().credentials, expected_count)
                .is_err()
        );
        assert_eq!(count(), 1);
    }
    sockopt::set_socket_passcred(&child, false).unwrap();
    send_raw(actor.0.as_fd(), &setup, &[fd]);
    let inbound = packet(child.as_fd()).unwrap();
    assert!(inbound.credentials.is_none());
    assert!(
        inbound
            .validate(Record::Setup, BINDING, peer().credentials, 1)
            .is_err()
    );
    assert_eq!(count(), 1);
}

#[test]
fn binding_errors_replay_and_wrong_credentials_close_the_stage() {
    let (actor, child, _) = BootstrapChannel::pair().unwrap();
    let ready = Record::Ready(ready_policy(Role::Qualifier));
    let peer = peer();
    for wrong in [
        Binding {
            role: Role::Guest,
            ..BINDING
        },
        Binding {
            generation: BINDING.generation + 1,
            ..BINDING
        },
        Binding {
            challenge: [7; 16],
            ..BINDING
        },
        Binding {
            attempt: [7; 16],
            ..BINDING
        },
        Binding {
            plan_digest: [7; 32],
            ..BINDING
        },
    ] {
        send_raw(actor.0.as_fd(), &Record::Setup.encode(wrong).unwrap(), &[]);
        assert!(
            packet(child.as_fd())
                .unwrap()
                .validate(Record::Setup, BINDING, peer.credentials, 0)
                .is_err()
        );
    }
    for wrong_peer in [
        rustix::net::UCred {
            uid: rustix::process::Uid::from_raw(peer.credentials.uid.as_raw() ^ 1),
            ..peer.credentials
        },
        rustix::net::UCred {
            gid: rustix::process::Gid::from_raw(peer.credentials.gid.as_raw() ^ 1),
            ..peer.credentials
        },
    ] {
        send_raw(actor.0.as_fd(), &Record::Go.encode(BINDING).unwrap(), &[]);
        assert!(
            packet(child.as_fd())
                .unwrap()
                .validate(Record::Go, BINDING, wrong_peer, 0)
                .is_err()
        );
    }
    send_raw(
        actor.0.as_fd(),
        &Record::Setup.encode(BINDING).unwrap(),
        &[],
    );
    assert!(
        packet(child.as_fd())
            .unwrap()
            .validate(ready, BINDING, peer.credentials, 0)
            .is_err()
    );

    let link = Link {
        fd: child.as_fd(),
        peer,
        session: session(),
    };
    let wait = Wait::new(Instant::now() + Duration::from_secs(5), &|| false);
    let go = Record::Go.encode(BINDING).unwrap();
    send_raw(actor.0.as_fd(), &go, &[]);
    send_raw(actor.0.as_fd(), &go, &[]);
    assert!(super::AwaitGo(link).receive_go(&wait).is_err());
}

#[test]
fn copied_endpoint_fixture() {
    if std::env::var_os(COPY_FIXTURE).is_some() {
        let frame = Record::Ready(ready_policy(Role::Qualifier))
            .encode(BINDING)
            .unwrap();
        send_raw(io::stdin().as_fd(), &frame, &[]);
    }
}

#[test]
fn copied_channel_does_not_authenticate_another_same_uid_pid() {
    let (actor, child, _) = BootstrapChannel::pair().unwrap();
    let expected = peer();
    let copied = fcntl_dupfd_cloexec(&actor.0, 3).unwrap();
    let mut impostor = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", COPY_TEST, "--test-threads=1"])
        .env(COPY_FIXTURE, "1")
        .stdin(Stdio::from(copied))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    assert!(impostor.wait().unwrap().success());
    assert_eq!(
        sockopt::socket_peercred(&child).unwrap(),
        expected.credentials
    );
    let inbound = packet(child.as_fd()).unwrap();
    let actual = inbound.credentials.unwrap();
    assert_eq!(actual.uid, expected.credentials.uid);
    assert_eq!(actual.gid, expected.credentials.gid);
    assert_ne!(actual.pid, expected.credentials.pid);
    assert!(
        inbound
            .validate(
                Record::Ready(ready_policy(Role::Qualifier)),
                BINDING,
                expected.credentials,
                0
            )
            .is_err()
    );
}

#[test]
fn every_receive_stage_respects_deadline_and_cancellation_during_a_wait() {
    let (_actor, child, _) = BootstrapChannel::pair().unwrap();
    let receiver = Link {
        fd: child,
        peer: peer(),
        session: session(),
    };
    for record in [
        Record::Setup,
        Record::Ready(ready_policy(Role::Qualifier)),
        Record::Go,
    ] {
        let elapsed = Wait::new(Instant::now() + Duration::from_millis(15), &|| false);
        assert_eq!(
            receiver.receive(record, 0, &elapsed).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        let start = Instant::now();
        let cancelled = || start.elapsed() >= Duration::from_millis(15);
        let wait = Wait::new(start + Duration::from_secs(5), &cancelled);
        assert_eq!(
            receiver.receive(record, 0, &wait).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
    }
}

const FILLER: [u8; FRAME_SIZE] = [0x42; FRAME_SIZE];

fn fill_send_queue(fd: BorrowedFd<'_>) -> usize {
    sockopt::set_socket_send_buffer_size(fd, 4096).unwrap();
    for count in 0..128 {
        match sendmsg(
            fd,
            &[IoSlice::new(&FILLER)],
            &mut SendAncillaryBuffer::default(),
            SendFlags::NOSIGNAL,
        ) {
            Ok(bytes) => assert_eq!(bytes, FILLER.len()),
            Err(Errno::AGAIN) if count != 0 => return count,
            result => panic!("unexpected send while filling bootstrap queue: {result:?}"),
        }
    }
    panic!("bootstrap send queue never filled");
}

fn drain_fillers(fd: BorrowedFd<'_>, count: usize) {
    for _ in 0..count {
        let received = packet(fd).unwrap();
        assert_eq!(received.bytes, FILLER.len());
        assert_eq!(received.frame, FILLER);
        assert!(received.rights.is_empty());
    }
    assert_eq!(packet(fd).err(), Some(Errno::AGAIN));
}

#[test]
fn backpressured_send_respects_cancellation_and_deadline() {
    let (actor, child, _) = BootstrapChannel::pair().unwrap();
    let sender = Link {
        fd: actor.0,
        peer: peer(),
        session: session(),
    };
    let bios = tempfile::tempfile().unwrap();
    for expected in [io::ErrorKind::Interrupted, io::ErrorKind::TimedOut] {
        let count = fill_send_queue(sender.fd.as_fd());
        let polled = Cell::new(false);
        let cancelled = || expected == io::ErrorKind::Interrupted && polled.get();
        let observe_poll = || polled.set(true);
        let mut wait = Wait::new(Instant::now() + Duration::from_secs(1), &cancelled);
        wait.after_poll = Some(&observe_poll);
        assert_eq!(
            sender
                .send(Record::Setup, &[bios.as_fd()], &wait, || Ok(()))
                .unwrap_err()
                .kind(),
            expected
        );
        // Only the EAGAIN branch enters send's polling retry.
        assert!(polled.get());
        drain_fillers(child.as_fd(), count);
    }
}

#[test]
fn go_revalidates_the_permit_after_backpressure_clears() {
    let (actor, child, _) = BootstrapChannel::pair().unwrap();
    let count = fill_send_queue(actor.0.as_fd());
    // Keep a reference to the sending endpoint for the writable and empty
    // queue assertions, since send_go consumes its reference on refusal.
    let observer = fcntl_dupfd_cloexec(&actor.0, 3).unwrap();
    let peer = peer();
    let go = SendGo(Link {
        fd: actor.0,
        peer: Peer {
            credentials: peer.credentials,
            pidfd: peer.pidfd.as_fd(),
            direct_parent: peer.direct_parent,
        },
        session: session(),
    });
    let invalidated = Cell::new(false);
    let observe_poll = || {
        assert!(!invalidated.replace(true));
        drain_fillers(child.as_fd(), count);
        let mut fds = [PollFd::new(&observer, PollFlags::OUT)];
        assert_eq!(poll(&mut fds, Some(&Timespec::default())).unwrap(), 1);
        assert!(fds[0].revents().contains(PollFlags::OUT));
    };
    let mut wait = Wait::new(Instant::now() + Duration::from_secs(5), &|| false);
    wait.after_poll = Some(&observe_poll);
    let permit_checks = Cell::new(0);
    let error = go
        .send_go(&wait, || {
            permit_checks.set(permit_checks.get() + 1);
            if invalidated.get() {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "permit revoked",
                ))
            } else {
                Ok(())
            }
        })
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(permit_checks.get(), 2);
    assert!(invalidated.get());
    assert_eq!(packet(child.as_fd()).err(), Some(Errno::AGAIN));
}

// Probe the decoded representation too. The Linux kernel can coalesce
// ancillary messages before exposing the resulting record to recvmsg.
#[test]
fn unexpected_control_state_refuses_an_otherwise_valid_packet() {
    let frame = Record::Setup.encode(BINDING).unwrap();
    let credentials = peer().credentials;
    let inbound = Packet {
        frame,
        bytes: frame.len(),
        truncated: false,
        credentials: Some(credentials),
        rights: vec![],
        rights_vectors: 0,
        unexpected: true,
    };
    assert!(
        inbound
            .validate(Record::Setup, BINDING, credentials, 0)
            .is_err()
    );
}
