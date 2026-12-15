//! Credential-checked spans on real kernel sockets: the original sender on every span,
//! another process refused, descriptors only where permitted, EOF and absolute deadlines.
#![forbid(unsafe_code)]

use super::*;
use std::{
    os::fd::OwnedFd,
    process::{Command, Stdio},
    thread,
    time::Duration,
};

/// A lane armed before traffic and adopted for `sender`, as the authorities adopt one.
fn adopted(stream: UnixStream, sender: Sender) -> PeerStream {
    arm_credentials(&stream).unwrap();
    let pidfd = rustix::process::pidfd_open(
        rustix::process::getpid(),
        rustix::process::PidfdFlags::empty(),
    )
    .unwrap();
    PeerStream::adopt(stream, sender, pidfd).unwrap()
}

fn me() -> Sender {
    Sender {
        pid: std::process::id(),
        uid: rustix::process::getuid().as_raw(),
        gid: rustix::process::getgid().as_raw(),
    }
}

#[test]
fn an_unarmed_lane_is_never_adopted() {
    let (_a, b) = UnixStream::pair().unwrap();
    assert!(require_armed(&b).is_err());
    let pidfd = rustix::process::pidfd_open(
        rustix::process::getpid(),
        rustix::process::PidfdFlags::empty(),
    )
    .unwrap();
    assert!(PeerStream::adopt(b, me(), pidfd).is_err());
}

#[test]
fn credentials_are_armed_and_read_back() {
    let (a, b) = UnixStream::pair().unwrap();
    arm_credentials(&a).unwrap();
    assert!(rustix::net::sockopt::socket_passcred(&a).unwrap());
    assert_eq!(peer_credentials(&b).unwrap(), me());
}

#[test]
fn every_span_of_the_original_sender_is_accepted_even_fragmented() {
    let (a, b) = UnixStream::pair().unwrap();
    let mut reader = adopted(b, me());
    assert!(reader.peer_pidfd().is_some());
    reader.set_until(Some(Instant::now() + Duration::from_secs(5)));
    let writer = PeerStream::local(a).unwrap();
    let sent = thread::spawn(move || {
        for chunk in [&b"he"[..], b"l", b"lo"] {
            writer.send_with(chunk, &[]).unwrap();
            thread::sleep(Duration::from_millis(5));
        }
        writer
    });
    let mut got = [0; 5];
    reader.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"hello");
    drop(sent.join().unwrap());
    let mut more = [0; 1];
    assert_eq!(reader.read(&mut more).unwrap(), 0, "EOF");
}

/// Linux attaches synthetic `SCM_CREDENTIALS` (pid 0) to the 0-byte read of a closed armed
/// stream; a clean close by drop or by `shutdown(Write)` must still be plain EOF (never
/// "control without data"), on the credential-only and the rights-permitting path, with and
/// without a deadline, and stay EOF on every later read.
#[test]
fn a_clean_peer_close_of_an_armed_lane_is_eof() {
    for shutdown_only in [false, true] {
        for deadline in [false, true] {
            let (a, b) = UnixStream::pair().unwrap();
            let mut reader = adopted(b, me());
            reader.set_until(deadline.then(|| Instant::now() + Duration::from_secs(5)));
            let writer = PeerStream::local(a).unwrap();
            writer.send_with(b"x", &[]).unwrap();
            let kept = if shutdown_only {
                writer
                    .get_ref()
                    .shutdown(std::net::Shutdown::Write)
                    .unwrap();
                Some(writer)
            } else {
                drop(writer);
                None
            };
            let mut byte = [0; 1];
            assert_eq!(reader.read(&mut byte).unwrap(), 1);
            assert_eq!(&byte, b"x");
            for _ in 0..2 {
                assert_eq!(reader.read(&mut byte).unwrap(), 0, "credential-only EOF");
                let (n, fds) = reader.recv_head(&mut byte).unwrap();
                assert_eq!((n, fds.len()), (0, 0), "rights-permitting EOF");
            }
            drop(kept);
        }
    }
}

#[test]
fn a_span_from_another_process_refuses() {
    let (a, b) = UnixStream::pair().unwrap();
    let mut reader = adopted(b, me());
    reader.set_until(Some(Instant::now() + Duration::from_secs(5)));
    let mut child = Command::new("sh")
        .args(["-c", "printf abc"])
        .stdout(Stdio::from(OwnedFd::from(a)))
        .spawn()
        .unwrap();
    let mut got = [0; 3];
    let refused = reader.read_exact(&mut got).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
    child.wait().unwrap();
}

#[test]
fn descriptors_ride_only_on_a_permitted_first_span() {
    let (a, b) = UnixStream::pair().unwrap();
    let (x, _y) = UnixStream::pair().unwrap();
    let writer = PeerStream::local(a).unwrap();
    let mut reader = PeerStream::local(b).unwrap();
    reader.set_until(Some(Instant::now() + Duration::from_secs(5)));
    writer.send_with(b"ab", &[x.as_fd(); MAX_FDS]).unwrap();
    let mut head = [0; 1];
    let (n, fds) = reader.recv_head(&mut head).unwrap();
    assert_eq!((n, fds.len(), head), (1, MAX_FDS, *b"a"));
    let mut rest = [0; 1];
    reader.read_exact(&mut rest).unwrap();
    assert_eq!(&rest, b"b");

    // The same frame where no rights are permitted: the control does not fit and refuses.
    writer.send_with(b"cd", &[x.as_fd()]).unwrap();
    let mut tail = [0; 2];
    assert_eq!(
        reader.read(&mut tail).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        send_span(writer.as_fd(), b"e", &[x.as_fd(); MAX_FDS + 1], None)
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied,
        "over the descriptor cap"
    );
}

#[test]
fn an_absolute_deadline_is_not_extended_by_a_dripping_peer() {
    let (a, b) = UnixStream::pair().unwrap();
    let mut reader = PeerStream::local(b).unwrap();
    let writer = PeerStream::local(a).unwrap();
    let started = Instant::now();
    reader.set_until(Some(started + Duration::from_millis(150)));
    let drip = thread::spawn(move || {
        for _ in 0..40 {
            if writer.send_with(b"x", &[]).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
    });
    let mut got = [0; 64];
    let error = reader.read_exact(&mut got).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(2));
    drop(reader);
    drip.join().unwrap();
}

#[test]
fn an_idle_peer_times_out_at_the_deadline() {
    let (_a, b) = UnixStream::pair().unwrap();
    let mut reader = PeerStream::local(b).unwrap();
    reader.set_until(Some(Instant::now() + Duration::from_millis(50)));
    let mut byte = [0; 1];
    assert_eq!(
        reader.read(&mut byte).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
}
