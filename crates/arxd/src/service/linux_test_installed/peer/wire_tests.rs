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

fn me() -> Sender {
    Sender {
        pid: std::process::id(),
        uid: rustix::process::getuid().as_raw(),
        gid: rustix::process::getgid().as_raw(),
    }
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
    let mut reader = PeerStream::arm(b, me()).unwrap();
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

#[test]
fn a_span_from_another_process_refuses() {
    let (a, b) = UnixStream::pair().unwrap();
    let mut reader = PeerStream::arm(b, me()).unwrap();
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
    writer.send_with(b"ab", &[x.as_fd()]).unwrap();
    let mut head = [0; 2];
    let (n, fds) = reader.recv_head(&mut head).unwrap();
    assert_eq!((n, fds.len()), (2, 1));

    // The same frame where no rights are permitted: the control does not fit and refuses.
    writer.send_with(b"cd", &[x.as_fd()]).unwrap();
    let mut tail = [0; 2];
    assert_eq!(
        reader.read(&mut tail).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(
        send_span(
            writer.as_fd(),
            b"e",
            &[x.as_fd(), x.as_fd(), x.as_fd()],
            None
        )
        .is_err(),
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
