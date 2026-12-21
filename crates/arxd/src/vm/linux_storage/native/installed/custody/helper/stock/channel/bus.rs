//! Bounded PID 1 private-bus queries. Use B1's codec and the original socket pidfd.
#![forbid(unsafe_code)]

use super::{Facts, UNCONFIRMED, Unit, wire};
use anyhow::{Result, ensure};
use arxcovo_b1::{
    manager::{self as dbus, Arg, SERVICE_INTERFACE, UNIT, Value},
    net,
};
use rustix::{
    event::PollFlags,
    net::{
        AddressFamily, RecvFlags, SocketAddrUnix, SocketFlags, SocketType, connect, recv,
        socket_with, sockopt,
    },
    process::Pid,
};
use std::{
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    time::Instant,
};

struct Bus {
    socket: OwnedFd,
    by: Instant,
    serial: u32,
    /// Unsolicited message bytes skipped over this connection.
    skipped: usize,
}

impl Bus {
    fn open(by: Instant) -> Result<Self> {
        ensure!(Instant::now() < by, UNCONFIRMED);
        let socket = socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )?;
        connect(&socket, &SocketAddrUnix::new(dbus::PRIVATE_SOCKET)?)?;
        let cred = sockopt::socket_peercred(&socket)?;
        ensure!(
            cred.pid == Pid::INIT && cred.uid.is_root() && cred.gid.as_raw() == 0,
            UNCONFIRMED
        );
        Self::authenticate(socket, by)
    }

    /// SASL `EXTERNAL` as root, then `NEGOTIATE_UNIX_FD` and `BEGIN` in one write
    /// ([`dbus::NEGOTIATE_AND_BEGIN`]) before the exact `AGREE_UNIX_FD` is read, so PID
    /// 1's sd-bus is `RUNNING` before the first call's pidfd arrives. Anything after
    /// `AGREE_UNIX_FD` stays in the socket for [`Self::call`].
    fn authenticate(socket: OwnedFd, by: Instant) -> Result<Self> {
        let bus = Self {
            socket,
            by,
            serial: 0,
            skipped: 0,
        };
        net::send(&bus.socket, &dbus::auth_request(0), &[])?;
        let mut ok = [0; 37];
        bus.read(&mut ok)?;
        ensure!(dbus::auth_ok(&ok), UNCONFIRMED);
        net::send(&bus.socket, dbus::NEGOTIATE_AND_BEGIN, &[])?;
        let mut agree = [0; dbus::AGREE_UNIX_FD.len()];
        bus.read(&mut agree)?;
        ensure!(agree == dbus::AGREE_UNIX_FD, UNCONFIRMED);
        Ok(bus)
    }

    fn read(&self, mut bytes: &mut [u8]) -> Result<()> {
        while !bytes.is_empty() {
            wire::wait(&self.socket, PollFlags::IN, self.by)?;
            let (n, _) = recv(&self.socket, &mut *bytes, RecvFlags::DONTWAIT)?;
            ensure!(n > 0, UNCONFIRMED);
            bytes = &mut bytes[n..];
        }
        Ok(())
    }

    fn call(
        &mut self,
        path: &str,
        interface: &str,
        method: &str,
        args: &[Arg<'_>],
        fds: &[BorrowedFd<'_>],
        output: &str,
    ) -> Result<Vec<u8>> {
        self.serial += 1;
        ensure!(Instant::now() < self.by, UNCONFIRMED);
        net::send(
            &self.socket,
            &dbus::call(self.serial, path, interface, method, args),
            fds,
        )?;
        // PID 1 subscribes a direct private connection to its signals, so any number may
        // precede the return. Skip them within the connection's byte budget and `by`; an
        // error, a call, another serial or signature, or a malformed message refuses.
        loop {
            let mut message = vec![0; 16];
            self.read(&mut message)?;
            message.resize(dbus::message_len(&message).ok_or(UNCONFIRMED)?, 0);
            self.read(&mut message[16..])?;
            match dbus::parse(&message) {
                Some(dbus::Reply::Return {
                    serial,
                    signature,
                    body,
                }) if serial == self.serial && signature == output => return Ok(body),
                Some(dbus::Reply::Other) => {
                    self.skipped = self.skipped.saturating_add(message.len());
                    ensure!(self.skipped <= dbus::SKIP_BUDGET, UNCONFIRMED);
                }
                _ => return Err(UNCONFIRMED.into()),
            }
        }
    }

    fn unit(&mut self, fd: &OwnedFd) -> Result<dbus::UnitOf> {
        let bytes = self.call(
            dbus::MANAGER_OBJECT,
            dbus::MANAGER,
            "GetUnitByPIDFD",
            &[Arg::Fd(0)],
            &[fd.as_fd()],
            "osay",
        )?;
        dbus::unit_of(&bytes).ok_or_else(|| UNCONFIRMED.into())
    }

    fn get(&mut self, path: &str, interface: &str, property: &str) -> Result<Vec<u8>> {
        self.call(
            path,
            dbus::PROPERTIES,
            "Get",
            &[Arg::Str(interface), Arg::Str(property)],
            &[],
            "v",
        )
    }

    fn property(&mut self, path: &str, interface: &str, property: &str) -> Result<Value> {
        dbus::variant(&self.get(path, interface, property)?).ok_or_else(|| UNCONFIRMED.into())
    }

    fn number(&mut self, path: &str, property: &str) -> Result<u64> {
        let data = self.get(path, SERVICE_INTERFACE, property)?;
        let raw = data
            .strip_prefix(&[1, b't', 0, 0, 0, 0, 0, 0])
            .ok_or(UNCONFIRMED)?;
        Ok(u64::from_le_bytes(raw.try_into()?))
    }
}

// Exact a(sasbttttuii) variant for one non-ignored command. Only timestamps,
// recorded process ID and exit status vary. Reject any additional command.
fn exec_matches(body: &[u8], argv: &[&str]) -> bool {
    fn string(out: &mut Vec<u8>, text: &str) {
        out.resize(out.len().next_multiple_of(4), 0);
        out.extend(u32::try_from(text.len()).unwrap_or(u32::MAX).to_le_bytes());
        out.extend(text.as_bytes());
        out.push(0);
    }
    let mut expected = b"\x0ea(sasbttttuii)\0".to_vec();
    expected.resize(24, 0);
    string(&mut expected, argv[0]);
    let mut args = Vec::new();
    for arg in argv {
        string(&mut args, arg);
    }
    expected.resize(expected.len().next_multiple_of(4), 0);
    expected.extend(u32::try_from(args.len()).unwrap_or(u32::MAX).to_le_bytes());
    expected.extend(args);
    expected.resize(
        (expected.len().next_multiple_of(4) + 4).next_multiple_of(8),
        0,
    );
    let length = u32::try_from(expected.len() - 24 + 44).unwrap_or(u32::MAX);
    expected[16..20].copy_from_slice(&length.to_le_bytes());
    body.len() == expected.len() + 44 && body.starts_with(&expected)
}

fn definition(unit: Unit, fragment: &Value, drop_ins: &Value, exec: &[u8]) -> bool {
    fragment == &Value::Str(unit.fragment())
        && drop_ins == &Value::Strs(unit.drop_ins())
        && exec_matches(exec, unit.argv())
}

pub(super) fn main_pid(unit: Unit, by: Instant) -> Result<rustix::process::Pid> {
    let Value::U32(pid) = Bus::open(by)?.property(&unit.object(), SERVICE_INTERFACE, "MainPID")?
    else {
        return Err(UNCONFIRMED.into());
    };
    rustix::process::Pid::from_raw(i32::try_from(pid)?).ok_or_else(|| UNCONFIRMED.into())
}

pub(super) fn observe(pidfd: &OwnedFd, expected: Unit, by: Instant) -> Result<Facts> {
    let mut bus = Bus::open(by)?;
    let first = bus.unit(pidfd)?;
    let (path, name, invocation) = &first;
    ensure!(
        name == expected.name() && path == &expected.object(),
        UNCONFIRMED
    );
    let invocation: super::Id = invocation.as_slice().try_into()?;
    let Value::U32(main) = bus.property(path, SERVICE_INTERFACE, "MainPID")? else {
        return Err(UNCONFIRMED.into());
    };
    let active = bus.property(path, UNIT, "ActiveState")?;
    ensure!(
        bus.property(path, UNIT, "Id")? == Value::Str(name.clone())
            && bus.property(path, UNIT, "LoadState")? == Value::Str("loaded".into())
            && (active == Value::Str("active".into())
                || expected == Unit::Supervisor && active == Value::Str("activating".into()))
            && bus.property(path, UNIT, "InvocationID")? == Value::Bytes(Vec::from(invocation))
            && bus.property(path, SERVICE_INTERFACE, "Type")? == Value::Str("notify".into())
            && definition(
                expected,
                &bus.property(path, UNIT, "FragmentPath")?,
                &bus.property(path, UNIT, "DropInPaths")?,
                &bus.get(path, SERVICE_INTERFACE, "ExecStart")?
            ),
        UNCONFIRMED
    );
    let Value::Bool(reload) = bus.property(path, UNIT, "NeedDaemonReload")? else {
        return Err(UNCONFIRMED.into());
    };
    let (status, started, capabilities) = if expected == Unit::Supervisor {
        (String::new(), 0, 0)
    } else {
        ensure!(
            bus.property(path, SERVICE_INTERFACE, "NotifyAccess")? == Value::Str("main".into()),
            UNCONFIRMED
        );
        let Value::Str(status) = bus.property(path, SERVICE_INTERFACE, "StatusText")? else {
            return Err(UNCONFIRMED.into());
        };
        (
            status,
            bus.number(path, "ExecMainStartTimestamp")?,
            bus.number(path, "CapabilityBoundingSet")?,
        )
    };
    ensure!(
        bus.property(path, SERVICE_INTERFACE, "MainPID")? == Value::U32(main)
            && bus.unit(pidfd)? == first
            && Instant::now() < by,
        UNCONFIRMED
    );
    Ok(Facts {
        unit: expected,
        main,
        invocation,
        reload,
        status,
        started,
        capabilities,
    })
}

#[cfg(test)]
mod tests {
    use super::super::Endpoint;
    use super::*;
    use rustix::net::{SendFlags, send, socketpair};
    use std::time::Duration;

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    /// `kind` keeps (SEQPACKET) or merges (STREAM) the client's writes.
    fn bus_pair(kind: SocketType) -> (OwnedFd, OwnedFd) {
        let (client, manager) =
            socketpair(AddressFamily::UNIX, kind, SocketFlags::CLOEXEC, None).unwrap();
        rustix::io::ioctl_fionbio(&client, true).unwrap();
        sockopt::set_socket_timeout(
            &manager,
            sockopt::Timeout::Recv,
            Some(Duration::from_secs(5)),
        )
        .unwrap();
        (client, manager)
    }

    fn receive(socket: &OwnedFd) -> Vec<u8> {
        let mut chunk = vec![0; 4096];
        let (read, _) = recv(socket, &mut chunk[..], RecvFlags::empty()).unwrap();
        chunk.truncate(read);
        chunk
    }

    fn ok() -> Vec<u8> {
        [b"OK ", &[b'a'; 32][..], b"\r\n"].concat()
    }

    /// One whole little-endian message of `kind` answering `serial`.
    fn answer(kind: u8, serial: u32, signature: &str, body: &[u8]) -> Vec<u8> {
        let mut fields = vec![5, 1, b'u', 0];
        fields.extend(serial.to_le_bytes());
        fields.extend([8, 1, b'g', 0, u8::try_from(signature.len()).unwrap()]);
        fields.extend(signature.as_bytes());
        fields.push(0);
        let mut out = vec![b'l', kind, 1, 1];
        out.extend(u32::try_from(body.len()).unwrap().to_le_bytes());
        out.extend(serial.wrapping_add(1000).to_le_bytes());
        out.extend(u32::try_from(fields.len()).unwrap().to_le_bytes());
        out.extend(fields);
        out.resize(out.len().next_multiple_of(8), 0);
        out.extend(body);
        out
    }

    /// A `v` return of `MainPID` 77 for `serial`.
    fn main_pid(serial: u32) -> Vec<u8> {
        answer(2, serial, "v", &[1, b'u', 0, 0, 77, 0, 0, 0])
    }

    /// An unsolicited signal carrying `padding` bytes.
    fn signal(padding: usize) -> Vec<u8> {
        let filler = "x".repeat(padding);
        let mut message = dbus::call(
            9,
            "/org/freedesktop/systemd1/unit/other_2eservice",
            dbus::PROPERTIES,
            "PropertiesChanged",
            &[Arg::Str(&filler)],
        );
        message[1] = 4;
        assert_eq!(dbus::parse(&message), Some(dbus::Reply::Other));
        message
    }

    /// A signal with a one-byte body that no signature describes.
    fn unsigned_body() -> Vec<u8> {
        let mut message = dbus::call(9, "/", dbus::UNIT, "Changed", &[]);
        message[1] = 4;
        assert_eq!(dbus::parse(&message), Some(dbus::Reply::Other));
        message[4] = 1;
        message.push(0);
        assert_eq!(dbus::message_len(&message), Some(message.len()));
        message
    }

    /// A signal whose `field` (code and signature) turned into a sender.
    fn signal_without(field: [u8; 4]) -> Vec<u8> {
        let mut message = signal(64);
        let at = (16..message.len())
            .step_by(8)
            .find(|&at| message[at..].starts_with(&field))
            .unwrap();
        message[at..at + 4].copy_from_slice(&[7, 1, b's', 0]);
        message
    }

    fn query(bus: &mut Bus) -> Result<Value> {
        bus.property(dbus::MANAGER_OBJECT, SERVICE_INTERFACE, "MainPID")
    }

    #[test]
    fn negotiate_and_begin_travel_in_one_write_before_agree_is_read() {
        // SOCK_SEQPACKET keeps write boundaries: one record is one client write.
        let (client, manager) = bus_pair(SocketType::SEQPACKET);
        let server = std::thread::spawn(move || {
            assert_eq!(receive(&manager), dbus::auth_request(0));
            send(&manager, &ok(), SendFlags::empty()).unwrap();
            // Nothing has answered NEGOTIATE_UNIX_FD yet: the whole pipelined
            // request is already here, in a single record.
            assert_eq!(receive(&manager), b"NEGOTIATE_UNIX_FD\r\nBEGIN\r\n");
            send(&manager, dbus::AGREE_UNIX_FD, SendFlags::empty()).unwrap();
            assert_eq!(receive(&manager)[1], 1, "the first call follows BEGIN");
            // `Bus::call` reads the 16-byte header, then the rest. A SEQPACKET
            // record longer than one read would be truncated, so send the
            // reply as the two records the stream reader asks for.
            let reply = main_pid(1);
            send(&manager, &reply[..16], SendFlags::empty()).unwrap();
            send(&manager, &reply[16..], SendFlags::empty()).unwrap();
        });
        let mut bus = Bus::authenticate(client, deadline()).unwrap();
        assert_eq!(query(&mut bus).unwrap(), Value::U32(77));
        server.join().unwrap();
    }

    #[test]
    fn a_refused_negotiation_never_reaches_running() {
        let (client, manager) = bus_pair(SocketType::SEQPACKET);
        let server = std::thread::spawn(move || {
            receive(&manager);
            send(&manager, &ok(), SendFlags::empty()).unwrap();
            assert_eq!(receive(&manager), dbus::NEGOTIATE_AND_BEGIN);
            send(&manager, b"ERROR\r\n", SendFlags::empty()).unwrap();
        });
        assert!(Bus::authenticate(client, deadline()).is_err());
        server.join().unwrap();
    }

    #[test]
    fn unsolicited_signals_are_skipped_within_the_connection_budget() {
        let (client, manager) = bus_pair(SocketType::STREAM);
        let server = std::thread::spawn(move || {
            receive(&manager);
            send(&manager, &ok(), SendFlags::empty()).unwrap();
            receive(&manager);
            // AGREE_UNIX_FD and a first signal share one write, then 40 more
            // signals (beyond any fixed cap of 16) precede the return.
            let mut sent = [dbus::AGREE_UNIX_FD, &signal(64)].concat();
            for _ in 0..40 {
                sent.extend(signal(64));
            }
            sent.extend(main_pid(1));
            send(&manager, &sent, SendFlags::empty()).unwrap();
            manager
        });
        let mut bus = Bus::authenticate(client, deadline()).unwrap();
        assert_eq!(query(&mut bus).unwrap(), Value::U32(77));
        assert_eq!(bus.skipped, 41 * signal(64).len());
        drop(server.join().unwrap());
    }

    fn bus_with(
        replies: impl FnOnce() -> Vec<Vec<u8>> + Send + 'static,
    ) -> (Bus, std::thread::JoinHandle<()>) {
        let (client, manager) = bus_pair(SocketType::STREAM);
        let server = std::thread::spawn(move || {
            receive(&manager);
            send(&manager, &ok(), SendFlags::empty()).unwrap();
            receive(&manager);
            send(&manager, dbus::AGREE_UNIX_FD, SendFlags::empty()).unwrap();
            // The bus refuses partway; its close ends these writes with EPIPE.
            for reply in replies() {
                if send(&manager, &reply, SendFlags::NOSIGNAL).is_err() {
                    break;
                }
            }
        });
        (Bus::authenticate(client, deadline()).unwrap(), server)
    }

    #[test]
    fn exceeding_the_skip_budget_refuses_even_across_calls() {
        let size = signal(60_000).len();
        let within = dbus::SKIP_BUDGET / size;
        let (mut bus, server) = bus_with(move || {
            let mut replies = vec![signal(60_000); within];
            replies.push(main_pid(1));
            // One more signal exceeds the connection's budget before call 2's return.
            replies.extend([signal(60_000), main_pid(2)]);
            replies
        });
        assert_eq!(query(&mut bus).unwrap(), Value::U32(77));
        assert_eq!(bus.skipped, within * size);
        assert!(query(&mut bus).is_err());
        drop(bus);
        server.join().unwrap();
    }

    #[test]
    fn errors_wrong_serials_signatures_and_malformed_messages_still_refuse() {
        let mut malformed = main_pid(1);
        malformed[0] = b'B';
        let mut method_call = signal(64);
        method_call[1] = 1;
        let mut zero_serial = signal(64);
        zero_serial[8..12].fill(0);
        for (name, bad) in [
            ("error", answer(3, 1, "", &[])),
            ("wrong serial", main_pid(2)),
            ("wrong signature", answer(2, 1, "u", &[77, 0, 0, 0])),
            ("big-endian", malformed),
            ("no path", signal_without([1, 1, b'o', 0])),
            ("no interface", signal_without([2, 1, b's', 0])),
            ("no member", signal_without([3, 1, b's', 0])),
            ("method call", method_call),
            ("zero serial", zero_serial),
            ("body without a signature", unsigned_body()),
        ] {
            let (mut bus, server) = bus_with(move || vec![signal(64), bad, main_pid(1)]);
            assert!(query(&mut bus).is_err(), "{name}");
            drop(bus);
            server.join().unwrap();
        }
    }

    #[test]
    fn signals_cannot_outlast_the_deadline() {
        let (client, manager) = bus_pair(SocketType::STREAM);
        let server = std::thread::spawn(move || {
            receive(&manager);
            send(&manager, &ok(), SendFlags::empty()).unwrap();
            receive(&manager);
            send(&manager, dbus::AGREE_UNIX_FD, SendFlags::empty()).unwrap();
            receive(&manager);
            // A trickle of signals and never a return.
            while send(&manager, &signal(64), SendFlags::NOSIGNAL).is_ok() {
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        let by = Instant::now() + Duration::from_millis(300);
        let mut bus = Bus::authenticate(client, by).unwrap();
        assert!(query(&mut bus).is_err());
        assert!(Instant::now() >= by);
        drop(bus);
        server.join().unwrap();
    }

    // Independent serialization of the ExecStart property, including the
    // four systemd timestamps and the process and exit fields.
    fn exec(argv: &[&str]) -> Vec<u8> {
        let mut data = b"\x0ea(sasbttttuii)\0".to_vec();
        let pad = |v: &mut Vec<u8>, align| v.resize(v.len().next_multiple_of(align), 0);
        let string = |v: &mut Vec<u8>, s: &str| {
            pad(v, 4);
            v.extend(u32::try_from(s.len()).unwrap().to_le_bytes());
            v.extend_from_slice(s.as_bytes());
            v.push(0);
        };
        data.extend([0; 8]);
        string(&mut data, argv[0]);
        pad(&mut data, 4);
        let count = data.len();
        data.extend([0; 4]);
        for arg in argv {
            string(&mut data, arg);
        }
        let size = u32::try_from(data.len() - count - 4).unwrap();
        data[count..count + 4].copy_from_slice(&size.to_le_bytes());
        pad(&mut data, 4);
        data.extend(0u32.to_le_bytes());
        pad(&mut data, 8);
        data.extend([1; 44]);
        let size = u32::try_from(data.len() - 24).unwrap();
        data[16..20].copy_from_slice(&size.to_le_bytes());
        data
    }

    #[test]
    fn exact_fragment_drop_ins_and_single_command() {
        for unit in [
            Unit::Supervisor,
            Unit::Manager(Endpoint::P0),
            Unit::Manager(Endpoint::Writer),
        ] {
            let path = Value::Str(unit.fragment());
            let drops = Value::Strs(unit.drop_ins());
            let mut command = exec(unit.argv());
            assert!(definition(unit, &path, &drops, &command));
            assert!(!definition(
                unit,
                &Value::Str("/other".into()),
                &drops,
                &command
            ));
            assert!(!definition(
                unit,
                &path,
                &Value::Strs(vec!["other".into()]),
                &command
            ));
            assert!(!definition(
                unit,
                &path,
                &drops,
                &exec(&[unit.argv()[0], "wrong"])
            ));
            command.extend_from_within(24..);
            let size = u32::try_from(command.len() - 24).unwrap();
            command[16..20].copy_from_slice(&size.to_le_bytes());
            assert!(!definition(unit, &path, &drops, &command));
        }
    }
}
