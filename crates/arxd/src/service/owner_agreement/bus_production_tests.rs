use super::super::production_wire::{finish, number_field, string, text_field, variant_string};
use super::*;
use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    thread,
};

const CLIENT: &str = ":1.42";
const SYSTEMD_OWNER: &str = ":1.1";
const BUS_ID: &str = "00112233445566778899aabbccddeeff";

/// The two daemons' frame styles. Both send the `Hello` reply before
/// `NameAcquired`; they differ in header field order, flags, serials and
/// whether the two frames arrive in one write.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Style {
    /// `dbus-daemon`: separate writes, no flags, small serials.
    Daemon,
    /// `dbus-broker`: one coalesced write, `NO_REPLY_EXPECTED` on driver
    /// messages, serial `u32::MAX`, reordered fields and `UNIX_FDS=0`.
    Broker,
}

pub(crate) struct Call {
    pub(crate) serial: u32,
    pub(crate) path: String,
    pub(crate) member: String,
    destination: String,
    pub(crate) body: Vec<u8>,
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn read_call(stream: &mut UnixStream) -> Option<Call> {
    let mut head = [0; 16];
    // The client hung up between calls.
    if !matches!(stream.read(&mut head[..1]), Ok(1)) {
        return None;
    }
    stream.read_exact(&mut head[1..]).unwrap();
    assert_eq!(&head[..4], &[b'l', 1, 2, 1], "METHOD_CALL | NO_AUTO_START");
    let body_len = usize::try_from(u32_at(&head, 4)).unwrap();
    let fields_len = usize::try_from(u32_at(&head, 12)).unwrap();
    let total = 16 + fields_len.next_multiple_of(8) + body_len;
    let mut message = head.to_vec();
    message.resize(total, 0);
    stream.read_exact(&mut message[16..]).unwrap();
    let (mut member, mut destination) = (String::new(), String::new());
    let mut path = String::new();
    let mut at = 16;
    while at < 16 + fields_len {
        at = at.next_multiple_of(8);
        let code = message[at];
        let sig = message[at + 2];
        at += 4;
        let value = match sig {
            b's' | b'o' => {
                let len = usize::try_from(u32_at(&message, at)).unwrap();
                let text = String::from_utf8(message[at + 4..at + 4 + len].to_vec()).unwrap();
                at += 4 + len + 1;
                text
            }
            b'g' => {
                let len = usize::from(message[at]);
                at += 1 + len + 1;
                String::new()
            }
            b'u' => {
                at += 4;
                String::new()
            }
            other => panic!("unexpected field type {other}"),
        };
        match code {
            1 => path = value,
            3 => member = value,
            6 => destination = value,
            _ => {}
        }
    }
    Some(Call {
        serial: u32_at(&head, 8),
        path,
        member,
        destination,
        body: message[16 + fields_len.next_multiple_of(8)..].to_vec(),
    })
}

pub(crate) fn reply(
    style: Style,
    to: &Call,
    sender: &str,
    client: &str,
    signature: &str,
    body: &[u8],
) -> Vec<u8> {
    let driver = sender == "org.freedesktop.DBus";
    let flags = u8::from(style == Style::Broker && driver);
    let mut out = vec![b'l', 2, flags, 1];
    out.extend([0; 12]);
    match style {
        Style::Daemon => {
            text_field(&mut out, 6, client);
            text_field(&mut out, 7, sender);
            number_field(&mut out, 5, to.serial);
            text_field(&mut out, 8, signature);
        }
        Style::Broker => {
            text_field(&mut out, 7, sender);
            number_field(&mut out, 5, to.serial);
            text_field(&mut out, 6, client);
            text_field(&mut out, 8, signature);
            number_field(&mut out, 9, 0);
        }
    }
    let serial = if style == Style::Broker && driver {
        u32::MAX
    } else {
        7
    };
    finish(out, serial, body)
}

/// Answer calls on a `Bus::over_test_socket` stream until the manager drops it.
pub(in super::super) fn serve_manager(
    mut stream: UnixStream,
    mut answer: impl FnMut(&str, &[u8]) -> (&'static str, Vec<u8>),
) {
    let mut serial = 0;
    while let Some(call) = read_call(&mut stream) {
        serial += 1;
        assert_eq!(call.serial, serial);
        let (signature, body) = answer(&call.member, &call.body);
        let frame = reply(
            Style::Daemon,
            &call,
            &call.destination,
            ":1.9",
            signature,
            &body,
        );
        stream.write_all(&frame).unwrap();
    }
}

fn acquired(style: Style) -> Vec<u8> {
    let mut out = vec![b'l', 4, u8::from(style == Style::Broker), 1];
    out.extend([0; 12]);
    text_field(&mut out, 1, "/org/freedesktop/DBus");
    text_field(&mut out, 2, "org.freedesktop.DBus");
    text_field(&mut out, 3, "NameAcquired");
    text_field(&mut out, 6, CLIENT);
    text_field(&mut out, 7, "org.freedesktop.DBus");
    text_field(&mut out, 8, "s");
    let mut body = Vec::new();
    string(&mut body, CLIENT);
    finish(
        out,
        if style == Style::Broker { u32::MAX } else { 2 },
        &body,
    )
}

fn read_line(stream: &mut UnixStream) -> Vec<u8> {
    let mut line = Vec::new();
    let mut byte = [0];
    while !line.ends_with(b"\r\n") {
        stream.read_exact(&mut byte).unwrap();
        line.push(byte[0]);
    }
    line
}

/// A D-Bus error reply to `to` from `sender`, as systemd sends for a peer
/// that already exited or is in no unit.
pub(crate) fn error(to: &Call, sender: &str, client: &str) -> Vec<u8> {
    let mut out = vec![b'l', 3, 1, 1];
    out.extend([0; 12]);
    text_field(&mut out, 4, "org.freedesktop.systemd1.NoUnitForPID");
    number_field(&mut out, 5, to.serial);
    text_field(&mut out, 6, client);
    text_field(&mut out, 7, sender);
    text_field(&mut out, 8, "s");
    let mut body = Vec::new();
    string(&mut body, "PID 4242 does not belong to any loaded unit.");
    finish(out, 9, &body)
}

/// One scripted bus peer. `pid` and `uid` are the systemd owner's
/// reported credentials. `extra` is sent after the last reply.
fn serve(style: Style, stream: UnixStream, pid: u32, uid: u32, extra: Option<Vec<u8>>) {
    serve_with(style, stream, (pid, uid), extra, 0);
}

/// [`serve`], answering the first `rejected` `Get` calls with an error.
fn serve_with(
    style: Style,
    stream: UnixStream,
    credentials: (u32, u32),
    extra: Option<Vec<u8>>,
    mut rejected: usize,
) {
    serve_scripted(style, stream, credentials, extra, |call| {
        assert_eq!(call.member, "Get");
        assert_eq!(call.path, UNIT_OBJECT);
        if rejected > 0 {
            rejected -= 1;
            return Some(error(call, SYSTEMD_OWNER, CLIENT));
        }
        let mut expected = Vec::new();
        string(&mut expected, "org.freedesktop.systemd1.Unit");
        string(&mut expected, "ActiveState");
        assert_eq!(call.body, expected);
        let value = variant_string("activating");
        Some(reply(style, call, SYSTEMD_OWNER, CLIENT, "v", &value))
    })
}

pub(crate) fn serve_scripted(
    style: Style,
    mut stream: UnixStream,
    (pid, uid): (u32, u32),
    extra: Option<Vec<u8>>,
    mut respond: impl FnMut(&Call) -> Option<Vec<u8>>,
) {
    let auth = read_line(&mut stream);
    let uid_text = hex::encode(geteuid().as_raw().to_string());
    assert_eq!(auth, format!("\0AUTH EXTERNAL {uid_text}\r\n").into_bytes());
    stream
        .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
        .unwrap();
    assert_eq!(read_line(&mut stream), b"NEGOTIATE_UNIX_FD\r\n");
    stream.write_all(b"AGREE_UNIX_FD\r\n").unwrap();
    assert_eq!(read_line(&mut stream), b"BEGIN\r\n");
    let driver = "org.freedesktop.DBus";
    while let Some(call) = read_call(&mut stream) {
        let mut body = Vec::new();
        let frames = match call.member.as_str() {
            "Hello" => {
                string(&mut body, CLIENT);
                // The Hello reply is already addressed to the new name.
                let hello = reply(style, &call, driver, CLIENT, "s", &body);
                if style == Style::Broker {
                    vec![[hello, acquired(style)].concat()]
                } else {
                    vec![hello, acquired(style)]
                }
            }
            "GetId" => {
                string(&mut body, BUS_ID);
                vec![reply(style, &call, driver, CLIENT, "s", &body)]
            }
            "GetNameOwner" => {
                string(&mut body, SYSTEMD_OWNER);
                vec![reply(style, &call, driver, CLIENT, "s", &body)]
            }
            "GetConnectionUnixProcessID" => {
                vec![reply(style, &call, driver, CLIENT, "u", &pid.to_le_bytes())]
            }
            "GetConnectionUnixUser" => {
                vec![reply(style, &call, driver, CLIENT, "u", &uid.to_le_bytes())]
            }
            _ => {
                assert_eq!(call.destination, SYSTEMD_OWNER);
                let Some(frame) = respond(&call) else { return };
                vec![frame]
            }
        };
        for frame in frames {
            // The client's own deadline may close it before a late answer.
            if stream.write_all(&frame).is_err() {
                return;
            }
        }
        if call.member == "Get"
            && let Some(extra) = extra.as_ref()
        {
            stream.write_all(extra).unwrap();
        }
    }
}

fn until() -> Ns {
    Monotonic.now().unwrap() + 5_000_000_000
}

fn pair(
    style: Style,
    pid: u32,
    uid: u32,
    extra: Option<Vec<u8>>,
) -> (OwnedFd, thread::JoinHandle<()>) {
    let (client, server) = UnixStream::pair().unwrap();
    let peer = thread::spawn(move || serve(style, server, pid, uid, extra));
    (OwnedFd::from(client), peer)
}

const UNIT_OBJECT: &str = "/org/freedesktop/systemd1/unit/arxd_2eservice";

fn get(bus: &mut Bus) -> Observation<Vec<u8>> {
    let mut body = Vec::new();
    string(&mut body, "org.freedesktop.systemd1.Unit");
    string(&mut body, "ActiveState");
    bus.call(
        &Method {
            destination: SYSTEMD_OWNER,
            path: UNIT_OBJECT,
            interface: "org.freedesktop.DBus.Properties",
            member: "Get",
            input: "ss",
            output: "v",
        },
        &body,
        None,
        until(),
    )
}

#[test]
fn dbus_daemon_and_dbus_broker_frames_both_authenticate_and_identify_pid_one() {
    for style in [Style::Daemon, Style::Broker] {
        let (fd, peer) = pair(style, 1, 0, None);
        let mut bus = Bus::authenticate(fd, until()).unwrap();
        assert_eq!(bus.client, CLIENT);
        let (id, owner) = bus.identity(until()).unwrap();
        assert_eq!(hex::encode(id), BUS_ID);
        assert_eq!(owner, SYSTEMD_OWNER);
        assert_eq!(get(&mut bus).unwrap(), variant_string("activating"));
        assert!(bus.quiet(until()).is_ok());
        drop(bus);
        peer.join().unwrap();
    }
}

#[test]
fn a_systemd_owner_that_is_not_pid_one_as_root_refuses() {
    for style in [Style::Daemon, Style::Broker] {
        for (pid, uid) in [(2, 0), (1, 1000)] {
            let (fd, peer) = pair(style, pid, uid, None);
            let mut bus = Bus::authenticate(fd, until()).unwrap();
            assert!(bus.identity(until()).is_err());
            drop(bus);
            peer.join().unwrap();
        }
    }
}

#[test]
fn an_unsolicited_frame_after_a_reply_is_never_quiet() {
    for style in [Style::Daemon, Style::Broker] {
        let (fd, peer) = pair(style, 1, 0, Some(acquired(style)));
        let mut bus = Bus::authenticate(fd, until()).unwrap();
        bus.identity(until()).unwrap();
        assert!(get(&mut bus).is_ok());
        // The extra frame was written right after the reply.
        let deadline = until();
        let mut quiet = bus.quiet(deadline).is_ok();
        for _ in 0..100 {
            if !quiet {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(5));
            quiet = bus.quiet(deadline).is_ok();
        }
        assert!(!quiet);
        drop(bus);
        peer.join().unwrap();
    }
}

#[test]
fn an_expired_deadline_refuses_before_any_byte() {
    let (client, mut server) = UnixStream::pair().unwrap();
    assert!(Bus::authenticate(OwnedFd::from(client), 0).is_err());
    // The refused client end is closed: the server sees either an empty
    // queue or end of stream, and never a byte.
    let mut byte = [0];
    server.set_nonblocking(true).unwrap();
    let read = server.read(&mut byte);
    assert!(
        matches!(read, Ok(0)) || read.is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock),
        "a byte was sent before the deadline refused"
    );
}

#[test]
fn a_method_error_refuses_only_that_call_and_keeps_the_stream() {
    fn get_or_reject(bus: &mut Bus) -> Observation<Option<Vec<u8>>> {
        let mut body = Vec::new();
        string(&mut body, "org.freedesktop.systemd1.Unit");
        string(&mut body, "ActiveState");
        bus.call_or_reject(
            &Method {
                destination: SYSTEMD_OWNER,
                path: UNIT_OBJECT,
                interface: "org.freedesktop.DBus.Properties",
                member: "Get",
                input: "ss",
                output: "v",
            },
            &body,
            None,
            until(),
        )
    }
    for style in [Style::Daemon, Style::Broker] {
        let (client, server) = UnixStream::pair().unwrap();
        let peer = thread::spawn(move || serve_with(style, server, (1, 0), None, 2));
        let mut bus = Bus::authenticate(OwnedFd::from(client), until()).unwrap();
        bus.identity(until()).unwrap();
        // A well-formed error reply is a complete answer to that call alone.
        assert_eq!(get_or_reject(&mut bus).unwrap(), None);
        assert!(bus.quiet(until()).is_ok());
        // The plain call reports it as a refusal, still in step.
        assert!(get(&mut bus).is_err());
        assert!(bus.quiet(until()).is_ok());
        // The next request on the same stream proceeds.
        assert_eq!(
            get_or_reject(&mut bus).unwrap(),
            Some(variant_string("activating"))
        );
        assert_eq!(get(&mut bus).unwrap(), variant_string("activating"));
        drop(bus);
        peer.join().unwrap();
    }
}

#[test]
fn error_frames_must_answer_exactly_this_call() {
    let call = Call {
        serial: 5,
        path: String::new(),
        member: String::new(),
        destination: String::new(),
        body: Vec::new(),
    };
    let good = error(&call, SYSTEMD_OWNER, CLIENT);
    assert!(error_reply(&good, CLIENT, 5, SYSTEMD_OWNER).is_ok());
    // Another serial, sender or destination, or a truncated frame, refuses.
    assert!(error_reply(&good, CLIENT, 6, SYSTEMD_OWNER).is_err());
    assert!(error_reply(&good, CLIENT, 5, ":1.2").is_err());
    assert!(error_reply(&good, ":1.43", 5, SYSTEMD_OWNER).is_err());
    assert!(error_reply(&good[..good.len() - 1], CLIENT, 5, SYSTEMD_OWNER).is_err());
    // A method return or signal header is not an error frame.
    let mut not_error = good.clone();
    not_error[1] = 2;
    assert!(error_reply(&not_error, CLIENT, 5, SYSTEMD_OWNER).is_err());
    // An error without a name refuses.
    let mut out = vec![b'l', 3, 1, 1];
    out.extend([0; 12]);
    number_field(&mut out, 5, 5);
    text_field(&mut out, 6, CLIENT);
    text_field(&mut out, 7, SYSTEMD_OWNER);
    let nameless = finish(out, 9, &[]);
    assert!(error_reply(&nameless, CLIENT, 5, SYSTEMD_OWNER).is_err());
}

#[test]
fn a_wrong_sasl_answer_refuses() {
    for answer in [
        &b"REJECTED EXTERNAL\r\n"[..],
        b"OK 0123456789abcdef0123456789abcdeX\r\n",
        b"OK 0123456789abcdef0123456789abcdef\n\n",
    ] {
        let (client, mut server) = UnixStream::pair().unwrap();
        let answer = answer.to_vec();
        let peer = thread::spawn(move || {
            read_line(&mut server);
            let _ = server.write_all(&answer);
            let _ = server.write_all(&[0; 64]);
        });
        assert!(Bus::authenticate(OwnedFd::from(client), until()).is_err());
        peer.join().unwrap();
    }
}

#[test]
fn exactly_one_caller_class_per_role() {
    assert!(Caller::Root.admits(0, 0));
    for (uid, euid) in [(0, 1000), (1000, 0), (982, 982), (u32::MAX, u32::MAX)] {
        assert!(!Caller::Root.admits(uid, euid));
    }
    assert!(Caller::Service.admits(982, 982));
    for (uid, euid) in [(0, 0), (982, 0), (0, 982), (982, 983), (u32::MAX, u32::MAX)] {
        assert!(!Caller::Service.admits(uid, euid));
    }
    // This process is exactly one class; the other refuses before any
    // socket exists.
    let (uid, euid) = (getuid().as_raw(), geteuid().as_raw());
    let mine = if uid == 0 {
        Caller::Root
    } else {
        Caller::Service
    };
    let other = if mine == Caller::Root {
        Caller::Service
    } else {
        Caller::Root
    };
    if uid == euid {
        assert!(mine.admits(uid, euid));
    }
    assert!(Bus::open(other, until()).is_err());
}
