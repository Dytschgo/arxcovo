//! ADR 0101 D2-2 production system bus client. Dormant at `d2-1`.
//!
//! One private connection to the fixed system bus socket, served by either
//! `dbus-daemon` or `dbus-broker`. No environment, address parser,
//! autolaunch, library loading or reconnect. The frame profile is the
//! untouched pure codec of the proof guest, re-included read-only.
//!
//! Exactly one caller class per role: static `arxd` is the root candidate
//! (`uid == euid == 0`) and `arx-lookup` is the non-root service
//! (`uid == euid != 0`). The systemd owner must be PID 1 as UID 0.
#![forbid(unsafe_code)]

use super::{
    super::transport_uapi as uapi,
    Clock, FileId, Id, Missing, Ns, Observation, Role,
    native_transport::{Monotonic, Pidfd, ready},
};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    net::{
        self, AddressFamily, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketAddrUnix,
        SocketFlags, SocketType,
    },
    process::{geteuid, getuid},
};
use std::{
    io::IoSlice,
    mem::MaybeUninit,
    os::{
        fd::{AsFd, OwnedFd},
        unix::fs::{FileTypeExt, MetadataExt},
    },
};

use super::production_wire::{self as wire, DRIVER, DRIVER_PATH, Expected, Method, require};

const PATH: &str = "/run/dbus/system_bus_socket";
const SYSTEMD: &str = "org.freedesktop.systemd1";

/// The one admitted local caller class per role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Caller {
    /// Static `arxd`: real and effective UID 0.
    Root,
    /// `arx-lookup`: the same non-root real and effective UID.
    Service,
}

impl Caller {
    pub(super) fn of(role: Role) -> Self {
        match role {
            Role::Candidate => Self::Root,
            Role::Service => Self::Service,
        }
    }

    pub(super) fn admits(self, uid: u32, euid: u32) -> bool {
        uid == euid
            && match self {
                Self::Root => uid == 0,
                Self::Service => !matches!(uid, 0 | u32::MAX),
            }
    }
}

// Check each component without following the leaf.
fn protected() -> Observation<FileId> {
    for path in ["/", "/run", "/run/dbus"] {
        let m = std::fs::symlink_metadata(path).map_err(|_| Missing)?;
        require(m.is_dir() && m.uid() == 0 && m.gid() == 0 && m.mode() & 0o022 == 0)?;
    }
    let m = std::fs::symlink_metadata(PATH).map_err(|_| Missing)?;
    require(m.file_type().is_socket() && m.uid() == 0 && m.gid() == 0 && m.nlink() == 1)?;
    Ok(FileId {
        dev: m.dev(),
        ino: m.ino(),
    })
}

fn connect(caller: Caller, until: Ns) -> Observation<OwnedFd> {
    require(Monotonic.now()? < until && caller.admits(getuid().as_raw(), geteuid().as_raw()))?;
    let socket = protected()?;
    let fd = net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?;
    require(Monotonic.now()? < until)?;
    net::connect(&fd, &SocketAddrUnix::new(PATH)?)?;
    // The listener's credentials are those of the process that called
    // listen(): PID 1 for the socket-activated `dbus.socket` of either daemon,
    // or a daemon that listens before it drops privileges. Both are root.
    let peer = uapi::peer_credentials(&fd)?;
    require(peer.pid > 0 && peer.uid == 0 && peer.gid == 0 && protected()? == socket)?;
    require(Monotonic.now()? < until)?;
    Ok(fd)
}

pub(super) struct Bus {
    fd: OwnedFd,
    client: String,
    serial: u32,
}

impl Bus {
    pub(super) fn open(caller: Caller, until: Ns) -> Observation<Self> {
        Self::authenticate(connect(caller, until)?, until)
    }

    pub(super) fn owner(&mut self, until: Ns) -> Observation<String> {
        let reply = self.driver("GetNameOwner", Some(SYSTEMD), "s", until)?;
        let owner = wire::single_string(&reply)?;
        require(wire::unique(owner) && owner != self.client)?;
        Ok(owner.to_owned())
    }

    /// The bus ID and the systemd owner, which must be PID 1 as UID 0.
    pub(super) fn identity(&mut self, until: Ns) -> Observation<(Id, String)> {
        let id = wire::bus_id(&self.driver("GetId", None, "s", until)?)?;
        let owner = self.owner(until)?;
        let pid = self.driver("GetConnectionUnixProcessID", Some(&owner), "u", until)?;
        require(pid == 1u32.to_le_bytes())?;
        let uid = self.driver("GetConnectionUnixUser", Some(&owner), "u", until)?;
        require(uid == 0u32.to_le_bytes())?;
        require(self.owner(until)? == owner)?;
        self.quiet(until)?;
        Ok((id, owner))
    }

    fn send(&self, bytes: &[u8], pass: Option<&Pidfd>, until: Ns) -> Observation<()> {
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut controls = SendAncillaryBuffer::new(&mut space);
        let rights;
        if let Some(original) = pass {
            rights = [original.as_fd()];
            require(controls.push(SendAncillaryMessage::ScmRights(&rights)))?;
        }
        ready(&self.fd, PollFlags::OUT, pass, false, until)?;
        let n = net::sendmsg(
            &self.fd,
            &[IoSlice::new(bytes)],
            &mut controls,
            SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
        )?;
        // Refuse a short write. In particular never send a second copy of the fd.
        require(n == bytes.len() && Monotonic.now()? < until)
    }

    fn read(&self, mut out: &mut [u8], until: Ns) -> Observation<()> {
        while !out.is_empty() {
            ready(&self.fd, PollFlags::IN, None, false, until)?;
            // recvmsg throughout, including SASL, so unexpected rights on any
            // byte are closed even on truncation or failure.
            let r = uapi::receive(&self.fd, out)?;
            require(
                r.bytes > 0
                    && r.bytes <= out.len()
                    && r.controls == 0
                    && !r.unexpected
                    && !r.control_truncated
                    && !r.truncated,
            )?;
            out = &mut out[r.bytes..];
        }
        require(Monotonic.now()? < until)
    }

    fn frame(&self, expected: Expected<'_>, until: Ns) -> Observation<Vec<u8>> {
        let mut packet = [0; wire::MAX];
        let mut head = [0; 16];
        self.read(&mut head, until)?;
        let len = wire::length(&head)?;
        packet[..16].copy_from_slice(&head);
        self.read(&mut packet[16..len], until)?;
        Ok(wire::decode(&packet[..len], &self.client, expected)?.to_vec())
    }

    /// Nothing unread and no hangup: no signal, error or second reply.
    pub(super) fn quiet(&self, until: Ns) -> Observation<()> {
        let mut fds = [PollFd::new(&self.fd, PollFlags::IN | PollFlags::RDHUP)];
        require(poll(&mut fds, Some(&Timespec::default()))? == 0 && Monotonic.now()? < until)
    }

    /// SASL `EXTERNAL` with the real effective UID, fd passing, `Hello` and
    /// the driver's one directed `NameAcquired`. Both daemons send the
    /// `Hello` reply before that signal, possibly in one write.
    pub(super) fn authenticate(fd: OwnedFd, until: Ns) -> Observation<Self> {
        let mut bus = Self {
            fd,
            client: String::new(),
            serial: 0,
        };
        let uid = hex::encode(geteuid().as_raw().to_string());
        bus.send(format!("\0AUTH EXTERNAL {uid}\r\n").as_bytes(), None, until)?;
        // The SASL server GUID and the ID of the message bus need not match.
        let mut ok = [0; 37];
        bus.read(&mut ok, until)?;
        require(
            ok.starts_with(b"OK ")
                && ok.ends_with(b"\r\n")
                && ok[3..35].iter().all(u8::is_ascii_hexdigit),
        )?;
        bus.send(b"NEGOTIATE_UNIX_FD\r\n", None, until)?;
        let mut agree = *b"AGREE_UNIX_FD\r\n";
        bus.read(&mut agree, until)?;
        require(&agree == b"AGREE_UNIX_FD\r\n")?;
        bus.send(b"BEGIN\r\n", None, until)?;
        let hello = bus.driver("Hello", None, "s", until)?;
        wire::single_string(&hello)?.clone_into(&mut bus.client);
        bus.frame(Expected::Acquired, until)?;
        Ok(bus)
    }

    fn driver(
        &mut self,
        member: &str,
        name: Option<&str>,
        output: &str,
        until: Ns,
    ) -> Observation<Vec<u8>> {
        let mut body = Vec::new();
        if let Some(name) = name {
            wire::string(&mut body, name);
        }
        self.call(
            &Method {
                destination: DRIVER,
                path: DRIVER_PATH,
                interface: DRIVER,
                member,
                input: if name.is_some() { "s" } else { "" },
                output,
            },
            &body,
            None,
            until,
        )
    }

    pub(super) fn call(
        &mut self,
        method: &Method<'_>,
        body: &[u8],
        pass: Option<&Pidfd>,
        until: Ns,
    ) -> Observation<Vec<u8>> {
        require((method.input == "h") == pass.is_some())?;
        self.serial = self.serial.checked_add(1).ok_or(Missing)?;
        let bytes = method.encode(self.serial, body);
        require(bytes.len() <= wire::MAX)?;
        self.send(&bytes, pass, until)?;
        self.frame(
            Expected::Reply {
                serial: self.serial,
                sender: method.destination,
                signature: method.output,
            },
            until,
        )
    }
}

#[cfg(test)]
#[path = "bus_production_tests.rs"]
mod tests;
