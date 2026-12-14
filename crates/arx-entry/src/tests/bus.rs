//! The Decision B1 private bus client: peer checks, SASL, framing, signals,
//! deadlines and descriptor passing.

use std::boxed::Box;
use std::vec;
use std::vec::Vec;

use super::dbus::{self, Head, Val};
use super::mock::{Action, Server, Wire};
use super::{Fixture, INVOCATION, PID, accepts, invocation_bytes, refuses};
use crate::Token;
use crate::host::PeerCred;
use crate::refuse::Refuse;

fn both_roles() -> [Fixture; 2] {
    [Fixture::role1(), Fixture::role2()]
}

fn token(f: &Fixture) -> Token {
    if f.argv[2] == b"run" {
        Token::ServiceRun
    } else {
        Token::StopCleanup
    }
}

/// Answer call `at` (0-based) with `reply(server, call)` instead.
fn on_call(
    f: &mut Fixture,
    at: usize,
    reply: impl Fn(&mut Server, &dbus::Call) -> Vec<Vec<u8>> + 'static,
) {
    f.w.bus.hook = Some(Box::new(move |server, call, index| {
        if index == at {
            Action::Send(reply(server, call))
        } else {
            Action::Answer
        }
    }));
}

#[test]
fn the_client_speaks_only_the_fixed_protocol() {
    for f in both_roles() {
        let (result, h) = f.run();
        assert!(result.is_ok(), "{result:?}");
        let w = h.w.borrow();
        assert_eq!(
            w.bus.sasl,
            vec![
                b"AUTH EXTERNAL 30\r\n".to_vec(),
                b"NEGOTIATE_UNIX_FD\r\n".to_vec(),
                b"BEGIN\r\n".to_vec()
            ]
        );
        // Serial, destination, no Hello: asserted by the server on every call.
        // Every pidfd passed names this process, once per round.
        assert_eq!(w.bus.passed, vec![PID, PID]);
        for call in &w.bus.calls {
            if call.member == b"Get" {
                assert_eq!(call.signature, b"ss");
                assert_eq!(call.unix_fds, 0);
            }
        }
    }
}

/// `BEGIN` goes out with `NEGOTIATE_UNIX_FD` in one write, before entry reads
/// `AGREE_UNIX_FD`, so the first call (carrying the pidfd) can never share a
/// PID 1 read with `BEGIN` while PID 1 is still authenticating.
#[test]
fn begin_is_pipelined_with_negotiate_unix_fd() {
    for f in both_roles() {
        let (result, h) = f.run();
        assert!(result.is_ok(), "{result:?}");
        let w = h.w.borrow();
        assert_eq!(
            w.bus.wire[..4],
            [
                Wire::Sent(b"\0AUTH EXTERNAL 30\r\n".to_vec()),
                Wire::Received(w.bus.ok_line.clone()),
                Wire::Sent(b"NEGOTIATE_UNIX_FD\r\nBEGIN\r\n".to_vec()),
                Wire::Received(b"AGREE_UNIX_FD\r\n".to_vec()),
            ]
        );
        // The next write is the first D-Bus call, not a separate `BEGIN`.
        match &w.bus.wire[4] {
            Wire::Sent(call) => assert_eq!(call.first(), Some(&b'l'), "{call:?}"),
            other @ Wire::Received(_) => panic!("expected the first call, got {other:?}"),
        }
        let begins = w
            .bus
            .wire
            .iter()
            .filter(|t| matches!(t, Wire::Sent(d) if d.windows(5).any(|x| x == b"BEGIN")))
            .count();
        assert_eq!(begins, 1);
    }
}

#[test]
fn peer_must_be_pid1_as_root() {
    for cred in [
        Ok(PeerCred {
            pid: 2,
            uid: 0,
            gid: 0,
        }),
        Ok(PeerCred {
            pid: 1,
            uid: 1000,
            gid: 0,
        }),
        Ok(PeerCred {
            pid: 0,
            uid: 0,
            gid: 0,
        }),
        Err(95),
    ] {
        let mut f = Fixture::role1();
        f.w.bus.cred = cred;
        refuses(f, Refuse::BusPeer);
    }
}

#[test]
fn peer_pidfd_must_name_pid1() {
    let mut f = Fixture::role1();
    f.w.bus.peer_pidfd = Err(92);
    refuses(f, Refuse::BusPeerPidfd);
    let mut f = Fixture::role2();
    f.w.bus.peer_pidfd = Ok(77);
    refuses(f, Refuse::BusPeerPidfd);
    for text in [
        &b"pos:\t0\nPid:\t10\n"[..],
        b"pos:\t0\nPid:\t1",
        b"pos:\t0\n",
        b"pos:\t0\nPid:\t-1\nNSpid:\t1\n",
        b"Pid:\t 1\n",
        b"",
    ] {
        let mut f = Fixture::role1();
        f.w.bus.peer_fdinfo = Some(text.to_vec());
        refuses(f, Refuse::BusPeerPidfd);
    }
}

#[test]
fn socket_and_connect_failures_refuse() {
    let mut f = Fixture::role1();
    f.w.bus.socket_error = Some(24);
    refuses(f, Refuse::BusSocket);
    let mut f = Fixture::role2();
    f.w.bus.connect_result = -111;
    refuses(f, Refuse::BusConnect);
}

#[test]
fn sasl_replies_must_be_exact() {
    for line in [
        &b"OK 0123456789ABCDEF0123456789abcdef\r\n"[..],
        b"OK 0123456789abcdef0123456789abcde\r\n",
        b"OK 0123456789abcdef0123456789abcdef\n",
        b"REJECTED EXTERNAL\r\n",
        b"DATA\r\n",
        b"OK  0123456789abcdef0123456789abcdef\r\n",
    ] {
        let mut f = Fixture::role1();
        f.w.bus.ok_line = line.to_vec();
        let outcome = f.outcome();
        assert!(
            outcome == Err(Refuse::BusAuth) || outcome == Err(Refuse::Timeout),
            "{line:?}: {outcome:?}"
        );
    }
    for line in [
        &b"ERROR\r\n"[..],
        b"AGREE_UNIX_FD \r\n",
        b"OK 0123456789abcdef0123456789abcdef\r\n",
    ] {
        let mut f = Fixture::role1();
        f.w.bus.agree_line = line.to_vec();
        refuses(f, Refuse::BusAuth);
    }
    // An endless line is cut off.
    let mut f = Fixture::role1();
    f.w.bus.ok_line = vec![b'O'; 300];
    refuses(f, Refuse::BusAuth);
}

/// PID 1 is still authenticating after `OK`, so nothing may share its read;
/// entry refuses before it sends `NEGOTIATE_UNIX_FD` and `BEGIN`.
#[test]
fn nothing_may_follow_ok() {
    for extra in [
        dbus::signal(1, 8),
        b"AGREE_UNIX_FD\r\n".to_vec(),
        b"DATA\r\n".to_vec(),
        b"\0".to_vec(),
    ] {
        for mut f in both_roles() {
            f.w.bus.after_ok = extra.clone();
            let h = refuses(f, Refuse::BusAuth);
            let w = h.w.borrow();
            assert_eq!(w.bus.sasl, vec![b"AUTH EXTERNAL 30\r\n".to_vec()]);
            assert!(w.bus.calls.is_empty());
        }
    }
}

/// `recv` limits that end the `AGREE_UNIX_FD` read `split` bytes into what
/// follows it (`None`: one read takes it all).
fn agree_reads(f: &mut Fixture, split: Option<usize>) {
    if let Some(k) = split {
        let ok = f.w.bus.ok_line.len();
        let agree = f.w.bus.agree_line.len();
        f.w.bus.recv_script = [ok, agree + k].into();
    }
}

/// PID 1 is RUNNING once it writes `AGREE_UNIX_FD` and subscribes a private
/// connection to its signals, so a signal may share that read or start in it
/// and end in the next one. Either way the reader skips it.
#[test]
fn a_signal_after_agree_unix_fd_is_skipped() {
    for signal in [dbus::signal(9, 8), dbus::signal(9, 5000)] {
        let splits = [
            None,
            Some(0),
            Some(5),
            Some(16),
            Some(20),
            Some(signal.len() - 1),
        ];
        for split in splits {
            for mut f in both_roles() {
                let want = token(&f);
                f.w.bus.after_agree = signal.clone();
                agree_reads(&mut f, split);
                let ok = f.w.bus.ok_line.len();
                let h = accepts(f, want);
                let w = h.w.borrow();
                let Wire::Received(read) = &w.bus.wire[3] else {
                    panic!("expected the AGREE_UNIX_FD read, got {:?}", w.bus.wire[3]);
                };
                let agree = b"AGREE_UNIX_FD\r\n";
                assert!(read.starts_with(agree), "{read:?}");
                // The read ends where the script or the receive buffer ends it.
                let room = crate::client::IN_CAP - ok - agree.len();
                let k = split.unwrap_or(signal.len()).min(room);
                assert_eq!(&read[agree.len()..], &signal[..k], "{split:?}");
                // The first call goes out before the rest of the signal is read.
                assert!(matches!(&w.bus.wire[4], Wire::Sent(c) if c.first() == Some(&b'l')));
                if k < signal.len() {
                    let Wire::Received(next) = &w.bus.wire[5] else {
                        panic!("expected a read, got {:?}", w.bus.wire[5]);
                    };
                    let rest = &signal[k..];
                    let n = next.len().min(rest.len());
                    assert_eq!(&next[..n], &rest[..n], "{split:?}");
                }
            }
        }
    }
}

/// Bytes after `AGREE_UNIX_FD` that are not a well-formed signal refuse,
/// whether they share its read or not.
#[test]
fn anything_else_after_agree_unix_fd_refuses() {
    let string_body = |s: &[u8]| {
        let mut e = dbus::Enc::default();
        e.string(s);
        e.buf
    };
    let unsolicited = |mangle: fn(&mut Head)| {
        let mut h = Head::reply(5, 1, b"v");
        mangle(&mut h);
        dbus::message(&h, &dbus::variant_body(&Val::As(vec![])))
    };
    let error = {
        let mut h = Head::reply(5, 1, b"s");
        h.kind = 3;
        h.error_name = Some(b"org.freedesktop.DBus.Error.Failed".to_vec());
        dbus::message(&h, &string_body(b"no"))
    };
    let cases: Vec<(Vec<u8>, Refuse)> = vec![
        (
            unsolicited(|h| h.reply_serial = Some(999)),
            Refuse::BusReplySerial,
        ),
        (
            unsolicited(|h| h.reply_serial = Some(0)),
            Refuse::BusReplySerial,
        ),
        (unsolicited(|h| h.serial = 0), Refuse::BusMessage),
        (unsolicited(|h| h.kind = 1), Refuse::BusMessage),
        (error, Refuse::BusErrorReply),
        (dbus::signal(0, 8), Refuse::BusMessage),
        (b"DATA\r\n".to_vec(), Refuse::BusMessage),
        (b"AGREE_UNIX_FD\r\n".to_vec(), Refuse::BusMessage),
        (
            b"OK 0123456789abcdef0123456789abcdef\r\n".to_vec(),
            Refuse::BusMessage,
        ),
    ];
    for (extra, why) in cases {
        for split in [None, Some(3)] {
            for mut f in both_roles() {
                f.w.bus.after_agree = extra.clone();
                agree_reads(&mut f, split);
                let h = refuses(f, why);
                assert!(h.w.borrow().bus.calls.len() <= 1, "{extra:?}");
            }
        }
    }
}

#[test]
fn hangup_and_ancillary_data_refuse() {
    let mut f = Fixture::role1();
    f.w.bus.ok_line = Vec::new();
    f.w.bus.eof = true;
    refuses(f, Refuse::BusEof);
    for at in [0, 1, 5] {
        let mut f = Fixture::role2();
        f.w.bus.eof_after = Some(at);
        refuses(f, Refuse::BusEof);
    }
    let mut f = Fixture::role1();
    f.w.bus.ancillary = true;
    refuses(f, Refuse::BusAncillary);
}

#[test]
fn fragmented_and_partial_io_is_accepted() {
    for size in [1, 3, 7, 16, 100] {
        for mut f in both_roles() {
            let want = token(&f);
            f.w.bus.fragment = size;
            f.w.bus.send_limit = size;
            accepts(f, want);
        }
    }
    for mut f in both_roles() {
        let want = token(&f);
        f.w.bus.flaky = true;
        f.w.bus.fragment = 5;
        accepts(f, want);
    }
}

#[test]
fn signals_are_skipped_within_the_budget() {
    for sizes in [vec![0], vec![8, 64], vec![5000], vec![20_000, 1]] {
        for mut f in both_roles() {
            let want = token(&f);
            f.w.bus.signals = sizes.clone();
            f.w.bus.fragment = 1500;
            accepts(f, want);
        }
    }
}

#[test]
fn signal_bytes_beyond_the_skip_budget_refuse() {
    // About 30 replies, each after a 200 KiB signal: more than 4 MiB.
    let mut f = Fixture::role2();
    f.w.bus.signals = vec![200 << 10];
    refuses(f, Refuse::BusSkipLimit);
}

#[test]
fn oversized_messages_refuse() {
    // A signal larger than any message the reader will skip.
    let mut f = Fixture::role1();
    on_call(&mut f, 2, |_, _| vec![dbus::signal(1, (1 << 20) + 16)]);
    refuses(f, Refuse::BusMessage);
    // A reply larger than the receive buffer.
    let mut f = Fixture::role1();
    on_call(&mut f, 2, |_, call| {
        let mut e = dbus::Enc::default();
        let v = Val::As(vec!["x".repeat(5000)]);
        e.sig(b"as");
        v.put(&mut e);
        vec![dbus::message(&Head::reply(7, call.serial, b"v"), &e.buf)]
    });
    refuses(f, Refuse::BusOverflow);
}

#[test]
fn malformed_replies_refuse() {
    type Mangle = fn(&mut Head);
    let cases: [(Mangle, Refuse); 7] = [
        (|h| h.endian = b'B', Refuse::BusMessage),
        (|h| h.version = 2, Refuse::BusMessage),
        (|h| h.kind = 1, Refuse::BusMessage),
        (|h| h.reply_serial = Some(999), Refuse::BusReplySerial),
        (|h| h.signature = Some(b"s".to_vec()), Refuse::BusSignature),
        (|h| h.unix_fds = Some(1), Refuse::BusSignature),
        (
            |h| h.extra.push((10, b"s".to_vec(), Val::S("x".into()))),
            Refuse::BusMessage,
        ),
    ];
    for (mangle, why) in cases {
        let mut f = Fixture::role1();
        on_call(&mut f, 3, move |server, call| {
            let good = server.reply(call);
            let len = good.len();
            let (fields_end, body_len) = header_bounds(&good);
            let mut h = Head::reply(1, call.serial, b"v");
            mangle(&mut h);
            let body = good[fields_end..len].to_vec();
            assert_eq!(body.len(), body_len);
            vec![dbus::message(&h, &body)]
        });
        refuses(f, why);
    }
    // A reply without a signature.
    let mut f = Fixture::role1();
    on_call(&mut f, 3, |_, call| {
        let mut h = Head::reply(1, call.serial, b"");
        h.signature = None;
        vec![dbus::message(&h, &[])]
    });
    refuses(f, Refuse::BusSignature);
    // A header field with the wrong type.
    let mut f = Fixture::role1();
    on_call(&mut f, 3, |_, call| {
        let mut h = Head::reply(1, call.serial, b"v");
        h.extra.push((7, b"u".to_vec(), Val::U(1)));
        vec![dbus::message(&h, &dbus::variant_body(&Val::As(vec![])))]
    });
    refuses(f, Refuse::BusMessage);
    // Nonzero padding inside the body (after the `a(sb)` signature of
    // `EnvironmentFiles`, call 5).
    let mut f = Fixture::role1();
    on_call(&mut f, 5, |_, call| {
        let mut body = dbus::variant_body(&Val::Asb(vec![]));
        assert_eq!(body[7], 0);
        body[7] = 1;
        vec![dbus::message(&Head::reply(1, call.serial, b"v"), &body)]
    });
    refuses(f, Refuse::BusMessage);
    // A string with an interior NUL (Manager `Environment`, call 3).
    let mut f = Fixture::role1();
    on_call(&mut f, 3, |_, call| {
        let body = dbus::variant_body(&Val::As(vec!["LANG=C\0UTF-8".into()]));
        vec![dbus::message(&Head::reply(1, call.serial, b"v"), &body)]
    });
    refuses(f, Refuse::BusMessage);
    // A boolean that is neither 0 nor 1.
    let mut f = Fixture::role1();
    f.w.bus.service(
        "MemoryAccounting",
        Val::Raw(b"b".to_vec(), vec![0, 2, 0, 0, 0]),
    );
    refuses(f, Refuse::BusMessage);
    // Trailing bytes after the value.
    let mut f = Fixture::role2();
    f.w.bus
        .service("User", Val::Raw(b"s".to_vec(), vec![0, 0, 0, 0, 0, 0, 7]));
    refuses(f, Refuse::PropertyShape);
}

/// `(fields end rounded to 8, body length)` of an encoded message.
fn header_bounds(m: &[u8]) -> (usize, usize) {
    let body = u32::from_le_bytes(m[4..8].try_into().unwrap()) as usize;
    let fields = u32::from_le_bytes(m[12..16].try_into().unwrap()) as usize;
    (16 + fields.div_ceil(8) * 8, body)
}

#[test]
fn error_replies_and_missing_properties_refuse() {
    for name in ["NotifyAccess", "MainPID", "ExecStopPost", "RestartMode"] {
        let mut f = Fixture::role2();
        f.w.bus.props.retain(|k, _| k.2 != name.as_bytes());
        refuses(f, Refuse::BusErrorReply);
    }
}

#[test]
fn variant_types_are_exact() {
    for (name, v) in [
        ("MainPID", Val::T(PID as u64)),
        ("ControlPID", Val::I(0)),
        ("ExecMainStartTimestampMonotonic", Val::U(5)),
        ("MemoryAccounting", Val::U(1)),
        ("RuntimeDirectory", Val::S("arxcovo".into())),
        ("EnvironmentFiles", Val::As(vec![])),
        ("NotifyAccess", Val::Ay(b"main".to_vec())),
    ] {
        let mut f = Fixture::role1();
        f.w.bus.service(name, v);
        refuses(f, Refuse::VariantType);
    }
    let mut f = Fixture::role1();
    f.w.bus.unit("InvocationID", Val::S(INVOCATION.into()));
    f.w.bus.unit_invocation = vec![invocation_bytes(INVOCATION)];
    refuses(f, Refuse::VariantType);
}

#[test]
fn a_silent_pid1_times_out() {
    for at in [0, 1, 4] {
        for mut f in both_roles() {
            f.w.bus.hook = Some(Box::new(move |_, _, index| {
                if index == at {
                    Action::Silent
                } else {
                    Action::Answer
                }
            }));
            refuses(f, Refuse::Timeout);
        }
    }
}

#[test]
fn unit_by_pidfd_must_name_the_pinned_unit_and_invocation() {
    let mut f = Fixture::role1();
    f.w.bus.unit_id = b"arxd-old.service".to_vec();
    refuses(f, Refuse::UnitByPidfd);
    let mut f = Fixture::role2();
    f.w.bus.unit_object = b"/org/freedesktop/systemd1/unit/arxd_2eservice2".to_vec();
    refuses(f, Refuse::UnitByPidfd);
    let mut f = Fixture::role1();
    f.w.bus.unit_invocation = vec![vec![0; 16]];
    refuses(f, Refuse::InvocationMismatch);
    let mut f = Fixture::role1();
    f.w.bus.unit_invocation = vec![invocation_bytes(INVOCATION)[..15].to_vec()];
    refuses(f, Refuse::InvocationMismatch);
    // The process belongs to another unit (another process's pidfd answers).
    let mut f = Fixture::role2();
    f.w.bus.hook = Some(Box::new(|server, _, index| {
        if index == 0 {
            server.passed[0] = 1;
        }
        Action::Answer
    }));
    refuses(f, Refuse::UnitByPidfd);
    let mut f = Fixture::role1();
    f.w.pidfd_open_error = Some(3);
    refuses(f, Refuse::UnitByPidfd);
}

#[test]
fn invocation_id_must_match_in_both_rounds() {
    let other = invocation_bytes("ffffffffffffffffffffffffffffffff");
    let mut f = Fixture::role1();
    f.w.bus.unit("InvocationID", Val::Ay(other.clone()));
    f.w.bus.unit_invocation = vec![invocation_bytes(INVOCATION)];
    refuses(f, Refuse::InvocationMismatch);
    // A restart between the rounds: the closing round sees a new invocation.
    for mut f in both_roles() {
        f.w.bus.unit_invocation = vec![invocation_bytes(INVOCATION), other.clone()];
        let h = refuses(f, Refuse::InvocationMismatch);
        assert_eq!(h.w.borrow().bus.passed.len(), 2);
    }
    // The InvocationID property changes after the opening round.
    for mut f in both_roles() {
        let replacement = other.clone();
        f.w.bus.hook = Some(Box::new(move |server, _, index| {
            if index == 2 {
                server.unit("InvocationID", Val::Ay(replacement.clone()));
            }
            Action::Answer
        }));
        f.w.bus.unit_invocation = vec![invocation_bytes(INVOCATION)];
        refuses(f, Refuse::InvocationMismatch);
    }
}

#[test]
fn the_opening_round_precedes_every_property_read() {
    for f in both_roles() {
        let (result, h) = f.run();
        assert!(result.is_ok());
        let reads = h.w.borrow().bus.reads();
        assert_eq!(&reads[..2], ["GetUnitByPIDFD", "InvocationID"]);
        assert_eq!(
            &reads[reads.len() - 2..],
            ["GetUnitByPIDFD", "InvocationID"]
        );
        assert_eq!(reads.iter().filter(|r| *r == "GetUnitByPIDFD").count(), 2);
    }
}

/// Answer call 3 with PID 1's reply re-encoded under `mangle`d headers.
fn mangled_reply(f: &mut Fixture, mangle: fn(&mut Head, u32)) {
    on_call(f, 3, move |server, call| {
        let good = server.reply(call);
        let (fields_end, _) = header_bounds(&good);
        let mut h = Head::reply(1, call.serial, b"v");
        mangle(&mut h, call.serial);
        vec![dbus::message(&h, &good[fields_end..])]
    });
}

#[test]
fn every_incoming_message_needs_a_nonzero_serial() {
    for mut f in both_roles() {
        mangled_reply(&mut f, |h, _| h.serial = 0);
        refuses(f, Refuse::BusMessage);
    }
    // A signal the reader would otherwise skip.
    for mut f in both_roles() {
        on_call(&mut f, 3, |server, call| {
            vec![dbus::signal(0, 8), server.reply(call)]
        });
        refuses(f, Refuse::BusMessage);
    }
    // The same signal with a serial is skipped.
    for mut f in both_roles() {
        let want = token(&f);
        on_call(&mut f, 3, |server, call| {
            vec![dbus::signal(77, 8), server.reply(call)]
        });
        accepts(f, want);
    }
}

#[test]
fn header_field_codes_appear_at_most_once() {
    let cases: [fn(&mut Head, u32); 6] = [
        |h, serial| h.extra.push((5, b"u".to_vec(), Val::U(serial))),
        |h, _| {
            h.extra
                .push((8, b"g".to_vec(), Val::Raw(b"g".to_vec(), vec![1, b'v', 0])));
        },
        // `UNIX_FDS=1` then `UNIX_FDS=0`: the later value may not hide the first.
        |h, _| {
            h.unix_fds = Some(1);
            h.extra.push((9, b"u".to_vec(), Val::U(0)));
        },
        |h, _| {
            h.sender = Some(b":1.1".to_vec());
            h.extra.push((7, b"s".to_vec(), Val::S(":1.2".into())));
        },
        |h, _| {
            h.path = Some(b"/a".to_vec());
            h.extra.push((1, b"o".to_vec(), Val::S("/b".into())));
        },
        // Code 0 is not a header field.
        |h, _| h.extra.push((0, b"s".to_vec(), Val::S("x".into()))),
    ];
    for mangle in cases {
        for mut f in both_roles() {
            mangled_reply(&mut f, mangle);
            refuses(f, Refuse::BusMessage);
        }
    }
    // One of each, as a reply may carry them, is accepted.
    for mut f in both_roles() {
        let want = token(&f);
        mangled_reply(&mut f, |h, _| {
            h.sender = Some(b":1.1".to_vec());
            h.unix_fds = Some(0);
        });
        accepts(f, want);
    }
}

#[test]
fn connect_retries_eagain_and_eintr_within_the_deadline() {
    use std::collections::VecDeque;
    for mut f in both_roles() {
        let want = token(&f);
        f.w.bus.connect_script = VecDeque::from([-11, -4, -11, -4]);
        let h = accepts(f, want);
        let w = h.w.borrow();
        assert_eq!(w.bus.connects, 5);
        // Each EAGAIN pauses once, briefly; EINTR retries at once.
        assert_eq!(w.bus.pauses.len(), 2);
        assert!(w.bus.pauses.iter().all(|&ns| ns > 0 && ns <= 1 << 22));
    }
    // A backlog that never drains: the shared deadline ends the retries.
    for mut f in both_roles() {
        f.w.bus.connect_result = -11;
        let h = refuses(f, Refuse::Timeout);
        let w = h.w.borrow();
        assert!(w.bus.connects > 1 && w.bus.connects < 4096);
        assert!(w.bus.calls.is_empty());
    }
    // Endless EINTR without a clock that runs out: the attempt cap ends it.
    for mut f in both_roles() {
        f.w.bus.connect_result = -4;
        let h = refuses(f, Refuse::BusConnect);
        assert_eq!(h.w.borrow().bus.connects, 4096);
    }
    // Any other error refuses at once.
    for mut f in both_roles() {
        f.w.bus.connect_result = -111;
        let h = refuses(f, Refuse::BusConnect);
        assert_eq!(h.w.borrow().bus.connects, 1);
    }
}
