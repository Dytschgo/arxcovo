#![forbid(unsafe_code)]

use super::{
    BootstrapChannel, Link, OwnerIds, Packet, Peer, Session, Wait, packet, verify_endpoint,
};
use crate::vm::linux_bootstrap::{
    manifest::Layout,
    tests::BINDING,
    wire::{Binding, FRAME_SIZE, Record, Role, ready_policy},
};
use rustix::{
    fs::OFlags,
    io::{Errno, FdFlags, fcntl_dupfd_cloexec, fcntl_getfd},
    net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg, sockopt},
    process::{PidfdFlags, getgid, getpid, getuid, pidfd_open},
};
use std::{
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
fn real_descriptors_arrive_cloexec_and_credentials_are_kernel_supplied() {
    let (actor, child) = BootstrapChannel::pair().unwrap();
    for fd in [actor.0.as_fd(), child.as_fd()] {
        verify_endpoint(fd).unwrap();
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
    let wait = Wait {
        until: Instant::now() + Duration::from_secs(5),
        cancelled: &|| false,
    };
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
    let (actor, child) = BootstrapChannel::pair().unwrap();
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
    let (actor, child) = BootstrapChannel::pair().unwrap();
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
    let wait = Wait {
        until: Instant::now() + Duration::from_secs(5),
        cancelled: &|| false,
    };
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
    let (actor, child) = BootstrapChannel::pair().unwrap();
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
fn every_stage_respects_deadline_and_cancellation_during_a_wait() {
    let (actor, child) = BootstrapChannel::pair().unwrap();
    let receiver = Link {
        fd: child,
        peer: peer(),
        session: session(),
    };
    let sender = Link {
        fd: actor.0,
        peer: peer(),
        session: session(),
    };
    for record in [
        Record::Setup,
        Record::Ready(ready_policy(Role::Qualifier)),
        Record::Go,
    ] {
        let elapsed = Wait {
            until: Instant::now() + Duration::from_millis(15),
            cancelled: &|| false,
        };
        assert_eq!(
            receiver.receive(record, 0, &elapsed).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            sender
                .send(record, &[], &elapsed, || Ok(()))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        let start = Instant::now();
        let cancelled = Wait {
            until: start + Duration::from_secs(5),
            cancelled: &|| start.elapsed() >= Duration::from_millis(15),
        };
        assert_eq!(
            receiver.receive(record, 0, &cancelled).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        assert_eq!(
            sender
                .send(record, &[], &cancelled, || Ok(()))
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
    }
    assert_eq!(packet(receiver.fd.as_fd()).err(), Some(Errno::AGAIN));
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
