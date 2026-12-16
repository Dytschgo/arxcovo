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
        let bus = Self {
            socket,
            by,
            serial: 0,
        };
        net::send(&bus.socket, &dbus::auth_request(0), &[])?;
        let mut ok = [0; 37];
        bus.read(&mut ok)?;
        ensure!(dbus::auth_ok(&ok), UNCONFIRMED);
        net::send(&bus.socket, dbus::NEGOTIATE_UNIX_FD, &[])?;
        let mut agree = [0; dbus::AGREE_UNIX_FD.len()];
        bus.read(&mut agree)?;
        ensure!(agree == dbus::AGREE_UNIX_FD, UNCONFIRMED);
        net::send(&bus.socket, dbus::BEGIN, &[])?;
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
        let mut message = vec![0; 16];
        self.read(&mut message)?;
        message.resize(dbus::message_len(&message).ok_or(UNCONFIRMED)?, 0);
        self.read(&mut message[16..])?;
        let Some(dbus::Reply::Return {
            serial,
            signature,
            body,
        }) = dbus::parse(&message)
        else {
            return Err(UNCONFIRMED.into());
        };
        ensure!(serial == self.serial && signature == output, UNCONFIRMED);
        Ok(body)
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
