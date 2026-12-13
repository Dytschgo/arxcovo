//! Offline Hello reply replay (ADR 0101 option 1). Private Linux socket pairs
//! only: no system bus, dbus-daemon, deployed unit, account lookup or root.
//! Each peer accepts SASL like the pinned dbus-daemon, then misbehaves after
//! the Hello call. Every refusal must report hello-reply (164) or
//! name-acquired (168) with errno class zero, never a later or earlier step.
use super::{super::native_transport::ready, *};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    net::{self, RecvFlags, SendAncillaryBuffer, SendAncillaryMessage, SendFlags},
    process::geteuid,
};
use std::{
    io::{ErrorKind, IoSlice, Read, Write},
    mem::MaybeUninit,
    net::Shutdown,
    os::{
        fd::{AsFd, OwnedFd},
        unix::net::UnixStream,
    },
    thread,
    time::Duration,
};
use wire::{DRIVER, DRIVER_PATH, finish, number_field, string, text_field};

const CLIENT: &str = ":1.72";
const HELLO_REPLY: Option<i32> = Some(164);
const NAME_ACQUIRED: Option<i32> = Some(168);

#[derive(Clone, Copy)]
enum V {
    S(&'static str),
    U(u32),
}

const REPLY: [(u8, V); 4] = [
    (5, V::U(1)),
    (6, V::S(CLIENT)),
    (7, V::S(DRIVER)),
    (8, V::S("s")),
];
const SIGNAL: [(u8, V); 6] = [
    (1, V::S(DRIVER_PATH)),
    (2, V::S(DRIVER)),
    (3, V::S("NameAcquired")),
    (6, V::S(CLIENT)),
    (7, V::S(DRIVER)),
    (8, V::S("s")),
];

fn fields(kind: u8, list: &[(u8, V)]) -> Vec<u8> {
    let mut out = vec![0; 16];
    out[..4].copy_from_slice(&[b'l', kind, 1, 1]);
    for &(code, value) in list {
        match value {
            V::S(text) => text_field(&mut out, code, text),
            V::U(number) => number_field(&mut out, code, number),
        }
    }
    out
}

fn name(value: &str) -> Vec<u8> {
    let mut body = Vec::new();
    string(&mut body, value);
    body
}

fn frame(kind: u8, serial: u32, list: &[(u8, V)], body: &[u8]) -> Vec<u8> {
    finish(fields(kind, list), serial, body)
}

fn welcome() -> Vec<u8> {
    frame(2, 2, &REPLY, &name(CLIENT))
}

fn acquired() -> Vec<u8> {
    frame(4, 3, &SIGNAL, &name(CLIENT))
}

fn replaced(list: &[(u8, V)], code: u8, value: V) -> Vec<(u8, V)> {
    let mut out = list.to_vec();
    out.iter_mut().find(|(c, _)| *c == code).unwrap().1 = value;
    out
}

fn without(list: &[(u8, V)], code: u8) -> Vec<(u8, V)> {
    list.iter().copied().filter(|(c, _)| *c != code).collect()
}

fn with(list: &[(u8, V)], extra: (u8, V)) -> Vec<(u8, V)> {
    let mut out = list.to_vec();
    out.push(extra);
    out
}

fn pair() -> (OwnedFd, UnixStream) {
    let (client, server) = UnixStream::pair().unwrap();
    client.set_nonblocking(true).unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    server
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    (client.into(), server)
}

fn expect(server: &mut UnixStream, bytes: &[u8]) {
    let mut actual = vec![0; bytes.len()];
    server.read_exact(&mut actual).unwrap();
    assert_eq!(actual, bytes);
}

// The pinned dbus-daemon accepts AUTH EXTERNAL and NEGOTIATE_UNIX_FD for the
// static identity too. Only the bytes after BEGIN differ between cases.
fn accept(server: &mut UnixStream) {
    let uid = hex::encode(geteuid().as_raw().to_string());
    expect(server, format!("\0AUTH EXTERNAL {uid}\r\n").as_bytes());
    server
        .write_all(b"OK 11223344556677889900aabbccddeeff\r\n")
        .unwrap();
    expect(server, b"NEGOTIATE_UNIX_FD\r\n");
    server.write_all(b"AGREE_UNIX_FD\r\n").unwrap();
    expect(server, b"BEGIN\r\n");
}

fn read_hello(server: &mut UnixStream) {
    let hello = Method {
        destination: DRIVER,
        path: DRIVER_PATH,
        interface: DRIVER,
        member: "Hello",
        input: "",
        output: "s",
    }
    .encode(1, &[]);
    expect(server, &hello);
}

// Keep the peer open until the client closes. A refusal is then never caused
// by POLLHUP unless the case itself closes the stream. A client that refuses
// with reply bytes still queued resets the stream instead of a plain EOF.
fn hold(mut server: UnixStream) {
    match server.read(&mut [0; 64]) {
        Ok(0) => {}
        Err(e) if e.kind() == ErrorKind::ConnectionReset => {}
        other => panic!("peer saw {other:?} instead of the client closing"),
    }
}

type Peer = Box<dyn FnOnce(UnixStream) + Send>;

fn peer(run: impl FnOnce(UnixStream) + Send + 'static) -> Peer {
    Box::new(run)
}

fn answer(chunks: Vec<Vec<u8>>, pause: bool) -> impl FnOnce(UnixStream) + Send + 'static {
    move |mut server| {
        read_hello(&mut server);
        for chunk in chunks {
            server.write_all(&chunk).unwrap();
            if pause {
                thread::sleep(Duration::from_micros(200));
            }
        }
        hold(server);
    }
}

fn replay(limit_ms: u64, peer: impl FnOnce(UnixStream) + Send + 'static) -> Option<i32> {
    let (client, mut server) = pair();
    let worker = thread::spawn(move || {
        accept(&mut server);
        peer(server);
    });
    let until = Monotonic.now().unwrap() + limit_ms * 1_000_000;
    // A successful exchange must also leave nothing queued after NameAcquired.
    let (result, status) = trace::capture(|| Bus::authenticate(client, until)?.quiet(until));
    worker.join().unwrap();
    assert_eq!(result.is_ok(), status.is_none());
    status
}

fn reply_then(bytes: Vec<u8>) -> Option<i32> {
    replay(5_000, answer(vec![bytes], false))
}

fn rights(server: &UnixStream, byte: u8) {
    let (_keep, sent) = UnixStream::pair().unwrap();
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut controls = SendAncillaryBuffer::new(&mut space);
    let fds = [sent.as_fd()];
    assert!(controls.push(SendAncillaryMessage::ScmRights(&fds)));
    let sent = net::sendmsg(
        server,
        &[IoSlice::new(&[byte])],
        &mut controls,
        SendFlags::NOSIGNAL,
    )
    .unwrap();
    assert_eq!(sent, 1);
}

#[test]
fn well_formed_reply_and_name_acquired_pass_in_any_segmentation() {
    let both = [welcome(), acquired()].concat();
    let split = |at: usize| vec![both[..at].to_vec(), both[at..].to_vec()];
    for (chunks, pause) in [
        (vec![both.clone()], false),
        (vec![welcome(), acquired()], true),
        (split(7), true),
        (split(16), true),
        (split(welcome().len() + 3), true),
        (both.iter().map(|b| vec![*b]).collect(), true),
    ] {
        assert_eq!(replay(5_000, answer(chunks, pause)), None);
    }
}

#[test]
fn peer_loss_before_a_complete_reply_is_a_hello_reply_refusal() {
    let reply = welcome();
    let partial = |len: usize, eof: bool| {
        let part = reply[..len].to_vec();
        peer(move |mut s| {
            read_hello(&mut s);
            s.write_all(&part).unwrap();
            if eof {
                s.shutdown(Shutdown::Write).unwrap();
                hold(s);
            }
        })
    };
    let (first, rest) = (reply[0], reply[1..].to_vec());
    let cases: Vec<(&str, Peer)> = vec![
        // dbus-daemon's getpwuid_r refusal: disconnect without a byte (POLLHUP).
        ("close after Hello", peer(|mut s| read_hello(&mut s))),
        // The Hello call is still queued at the peer: Linux resets (POLLERR).
        (
            "close with Hello unread",
            peer(|s| {
                let mut byte = [0u8; 1];
                assert_eq!(net::recv(&s, &mut byte[..], RecvFlags::PEEK).unwrap().0, 1);
            }),
        ),
        ("EOF", partial(0, true)),
        ("close mid-header", partial(7, false)),
        ("EOF mid-header", partial(15, true)),
        ("close mid-body", partial(reply.len() - 1, false)),
        ("EOF mid-body", partial(20, true)),
        (
            "unexpected descriptor",
            peer(move |mut s| {
                read_hello(&mut s);
                rights(&s, first);
                s.write_all(&rest).unwrap();
                hold(s);
            }),
        ),
    ];
    for (case, peer) in cases {
        assert_eq!(replay(5_000, peer), HELLO_REPLY, "{case}");
    }
}

#[test]
fn silent_or_stalled_peer_expires_at_hello_reply() {
    let part = welcome()[..9].to_vec();
    for chunks in [vec![], vec![part]] {
        let started = Monotonic.now().unwrap();
        assert_eq!(replay(500, answer(chunks, false)), HELLO_REPLY);
        assert!(Monotonic.now().unwrap() - started >= 400_000_000);
    }
}

#[test]
fn queued_reply_never_outlives_peer_hangup_or_reset() {
    for unread in [false, true] {
        let (client, mut server) = pair();
        if unread {
            assert_eq!(
                net::send(&client, b"Hello", SendFlags::NOSIGNAL).unwrap(),
                5
            );
        }
        let queued = [welcome(), acquired()].concat();
        server.write_all(&queued).unwrap();
        drop(server);
        let mut fds = [PollFd::new(&client, PollFlags::IN)];
        assert_eq!(poll(&mut fds, Some(&Timespec::default())).unwrap(), 1);
        let seen = fds[0].revents();
        assert!(seen.contains(PollFlags::IN | PollFlags::HUP));
        assert_eq!(seen.contains(PollFlags::ERR), unread);
        let until = Monotonic.now().unwrap() + 5_000_000_000;
        let (result, status) = trace::capture(|| {
            trace::Step::HelloReply.enter();
            ready(&client, PollFlags::IN, None, false, until)
        });
        assert!(result.is_err());
        assert_eq!(status, HELLO_REPLY);
        if !unread {
            // The complete valid reply was still queued: only the hangup refused it.
            let mut left = vec![0; queued.len() + 1];
            assert_eq!(
                rustix::io::read(&client, &mut left[..]).unwrap(),
                queued.len()
            );
            assert_eq!(left[..queued.len()], queued);
        }
    }
}

#[test]
fn every_header_length_refusal_is_a_hello_reply_refusal() {
    let reply = welcome();
    let edits: [(&str, usize, &[u8]); 11] = [
        ("error type", 1, &[3]),
        ("method call type", 1, &[1]),
        ("invalid type 0", 1, &[0]),
        ("big endian", 0, b"B"),
        ("version 2", 3, &[2]),
        ("unknown flag", 2, &[8]),
        ("serial 0", 8, &[0; 4]),
        ("empty body", 4, &[0; 4]),
        ("oversized body", 4, &4096u32.to_le_bytes()),
        ("empty fields", 12, &[0; 4]),
        ("oversized fields", 12, &4097u32.to_le_bytes()),
    ];
    for (case, at, value) in edits {
        let mut bytes = reply.clone();
        bytes[at..at + value.len()].copy_from_slice(value);
        let head: [u8; 16] = bytes[..16].try_into().unwrap();
        assert!(wire::length(&head).is_err(), "{case}");
        assert_eq!(reply_then(bytes), HELLO_REPLY, "{case}");
    }
}

#[test]
fn every_decode_refusal_is_a_hello_reply_refusal() {
    let body = name(CLIENT);
    let mut cases = vec![
        (
            "destination mismatch",
            frame(2, 2, &replaced(&REPLY, 6, V::S(":1.73")), &body),
        ),
        (
            "destination missing",
            frame(2, 2, &without(&REPLY, 6), &body),
        ),
        (
            "non-unique name",
            frame(2, 2, &replaced(&REPLY, 6, V::S(":2.72")), &name(":2.72")),
        ),
        (
            "empty unique number",
            frame(2, 2, &replaced(&REPLY, 6, V::S(":1.")), &name(":1.")),
        ),
        (
            "wrong sender",
            frame(2, 2, &replaced(&REPLY, 7, V::S("org.example.Bus")), &body),
        ),
        ("sender missing", frame(2, 2, &without(&REPLY, 7), &body)),
        (
            "wrong signature",
            frame(2, 2, &replaced(&REPLY, 8, V::S("u")), &body),
        ),
        (
            "wrong reply serial",
            frame(2, 2, &replaced(&REPLY, 5, V::U(2)), &body),
        ),
        (
            "reply serial missing",
            frame(2, 2, &without(&REPLY, 5), &body),
        ),
        (
            "duplicate field",
            frame(2, 2, &with(&REPLY, (7, V::S(DRIVER))), &body),
        ),
        (
            "unknown field",
            frame(2, 2, &with(&REPLY, (10, V::U(0))), &body),
        ),
        (
            "invalid field 0",
            frame(2, 2, &with(&REPLY, (0, V::U(0))), &body),
        ),
        (
            "error name",
            frame(
                2,
                2,
                &with(&REPLY, (4, V::S("org.freedesktop.DBus.Error.AccessDenied"))),
                &body,
            ),
        ),
        ("unix fds", frame(2, 2, &with(&REPLY, (9, V::U(1))), &body)),
        (
            "method path on a reply",
            frame(2, 2, &with(&REPLY, (1, V::S(DRIVER_PATH))), &body),
        ),
        (
            "trailing body byte",
            frame(2, 2, &REPLY, &[body.clone(), vec![0]].concat()),
        ),
        ("name acquired before reply", acquired()),
    ];
    let mut padded = welcome();
    let end = 16 + u32::from_le_bytes(padded[12..16].try_into().unwrap()) as usize;
    assert_ne!(end % 8, 0);
    padded[end] = 1;
    cases.push(("non-zero header padding", padded));
    let gap = fields(2, &REPLY[..2]).len();
    assert_ne!(gap % 8, 0);
    let mut padded = welcome();
    padded[gap] = 1;
    cases.push(("non-zero field padding", padded));
    for (case, bytes) in cases {
        let head: [u8; 16] = bytes[..16].try_into().unwrap();
        assert!(wire::length(&head).is_ok(), "{case}");
        assert!(
            wire::decode(
                &bytes,
                "",
                wire::Expected::Reply {
                    serial: 1,
                    sender: DRIVER,
                    signature: "s",
                }
            )
            .is_err(),
            "{case}"
        );
        // The same peer also queues a valid NameAcquired. It is never reached.
        assert_eq!(
            reply_then([bytes, acquired()].concat()),
            HELLO_REPLY,
            "{case}"
        );
    }
    assert!(
        wire::decode(
            &welcome(),
            "",
            wire::Expected::Reply {
                serial: 1,
                sender: DRIVER,
                signature: "s",
            }
        )
        .is_ok()
    );
}

#[test]
fn valid_reply_then_missing_or_wrong_name_acquired_is_its_own_step() {
    let body = name(CLIENT);
    for (case, signal) in [
        (
            "member",
            frame(4, 3, &replaced(&SIGNAL, 3, V::S("NameLost")), &body),
        ),
        ("path", frame(4, 3, &replaced(&SIGNAL, 1, V::S("/")), &body)),
        (
            "interface",
            frame(4, 3, &replaced(&SIGNAL, 2, V::S("org.example.Bus")), &body),
        ),
        (
            "sender",
            frame(4, 3, &replaced(&SIGNAL, 7, V::S("org.example.Bus")), &body),
        ),
        (
            "destination",
            frame(4, 3, &replaced(&SIGNAL, 6, V::S(":1.73")), &body),
        ),
        ("acquired name", frame(4, 3, &SIGNAL, &name(":1.73"))),
        ("reply type", frame(2, 3, &SIGNAL, &body)),
        (
            "reply serial",
            frame(4, 3, &with(&SIGNAL, (5, V::U(1))), &body),
        ),
        ("second reply", welcome()),
    ] {
        assert_eq!(
            reply_then([welcome(), signal].concat()),
            NAME_ACQUIRED,
            "{case}"
        );
    }
    // Missing: end of stream, an unexpected descriptor, or the deadline.
    let eof = |mut s: UnixStream| {
        read_hello(&mut s);
        s.write_all(&welcome()).unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        hold(s);
    };
    assert_eq!(replay(5_000, eof), NAME_ACQUIRED);
    let descriptor = |mut s: UnixStream| {
        read_hello(&mut s);
        s.write_all(&welcome()).unwrap();
        let signal = acquired();
        rights(&s, signal[0]);
        s.write_all(&signal[1..]).unwrap();
        hold(s);
    };
    assert_eq!(replay(5_000, descriptor), NAME_ACQUIRED);
    assert_eq!(replay(500, answer(vec![welcome()], false)), NAME_ACQUIRED);
}
