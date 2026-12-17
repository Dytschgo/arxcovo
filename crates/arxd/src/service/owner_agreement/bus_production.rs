//! ADR 0101 D2-2 production system bus client. Live at `d2-2`.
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
    native_transport::{Monotonic, Pidfd, ready, ready_or_refuse},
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

#[cfg(feature = "full")]
#[path = "system_bus.rs"]
pub(crate) mod system_bus;

const PATH: &str = "/run/dbus/system_bus_socket";
const SYSTEMD: &str = "org.freedesktop.systemd1";
/// D-Bus message type `ERROR`.
const ERROR: u8 = 3;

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
    /// A bus over an already connected test socket, with no authentication.
    #[cfg(test)]
    pub(super) fn over_test_socket(fd: OwnedFd) -> Self {
        Self {
            fd,
            client: ":1.9".into(),
            serial: 0,
        }
    }

    pub(super) fn open(caller: Caller, until: Ns) -> Observation<Self> {
        Self::authenticate(connect(caller, until)?, until)
    }

    pub(super) fn owner(&mut self, until: Ns) -> Observation<String> {
        self.owner_if_ready(until)?.ok_or(Missing)
    }

    pub(super) fn owner_if_ready(&mut self, until: Ns) -> Observation<Option<String>> {
        let Some(reply) = self.driver("GetNameOwner", Some(SYSTEMD), "s", until)? else {
            return Ok(None);
        };
        let owner = wire::single_string(&reply)?;
        require(wire::unique(owner) && owner != self.client)?;
        Ok(Some(owner.to_owned()))
    }

    /// The bus ID and the systemd owner, which must be PID 1 as UID 0.
    pub(super) fn identity(&mut self, until: Ns) -> Observation<(Id, String)> {
        let id = wire::bus_id(&self.driver("GetId", None, "s", until)?.ok_or(Missing)?)?;
        let owner = self.owner(until)?;
        let pid = self
            .driver("GetConnectionUnixProcessID", Some(&owner), "u", until)?
            .ok_or(Missing)?;
        require(pid == 1u32.to_le_bytes())?;
        let uid = self
            .driver("GetConnectionUnixUser", Some(&owner), "u", until)?
            .ok_or(Missing)?;
        require(uid == 0u32.to_le_bytes())?;
        require(self.owner(until)? == owner)?;
        self.quiet(until)?;
        Ok((id, owner))
    }

    fn send(&self, bytes: &[u8], pass: Option<&Pidfd>, until: Ns) -> Observation<Option<()>> {
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut controls = SendAncillaryBuffer::new(&mut space);
        let rights;
        if let Some(original) = pass {
            rights = [original.as_fd()];
            require(controls.push(SendAncillaryMessage::ScmRights(&rights)))?;
        }
        if ready_or_refuse(&self.fd, PollFlags::OUT, pass, false, until)?.is_none() {
            return Ok(None);
        }
        let n = net::sendmsg(
            &self.fd,
            &[IoSlice::new(bytes)],
            &mut controls,
            SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
        )?;
        // Refuse a short write. In particular never send a second copy of the fd.
        require(n == bytes.len() && Monotonic.now()? < until)?;
        Ok(Some(()))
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
        self.frame_or_error(expected, until)?.ok_or(Missing)
    }

    // One whole frame. `None` is a well-formed error reply to exactly the
    // expected call from its destination, so the stream stays in step.
    fn frame_or_error(&self, expected: Expected<'_>, until: Ns) -> Observation<Option<Vec<u8>>> {
        let mut packet = [0; wire::MAX];
        let mut head = [0; 16];
        self.read(&mut head, until)?;
        if head[1] == ERROR {
            let Expected::Reply { serial, sender, .. } = expected else {
                return Err(Missing);
            };
            let len = error_length(&head)?;
            packet[..16].copy_from_slice(&head);
            self.read(&mut packet[16..len], until)?;
            error_reply(&packet[..len], &self.client, serial, sender)?;
            return Ok(None);
        }
        let len = wire::length(&head)?;
        packet[..16].copy_from_slice(&head);
        self.read(&mut packet[16..len], until)?;
        Ok(Some(
            wire::decode(&packet[..len], &self.client, expected)?.to_vec(),
        ))
    }

    /// Nothing unread and no hangup: no signal, error or second reply.
    pub(super) fn quiet(&self, until: Ns) -> Observation<()> {
        self.quiet_before(until)?.ok_or(Missing)
    }

    pub(super) fn quiet_before(&self, until: Ns) -> Observation<Option<()>> {
        let mut fds = [PollFd::new(&self.fd, PollFlags::IN | PollFlags::RDHUP)];
        require(poll(&mut fds, Some(&Timespec::default()))? == 0)?;
        Ok((Monotonic.now()? < until).then_some(()))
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
        // D-Bus EXTERNAL uses the hex encoding of the decimal UID
        // bytes. ASCII '0' through '9' encode as "30" through "39".
        let uid = geteuid().as_raw().to_string();
        let uid: String = uid.chars().flat_map(|digit| ['3', digit]).collect();
        bus.send(format!("\0AUTH EXTERNAL {uid}\r\n").as_bytes(), None, until)?
            .ok_or(Missing)?;
        // The SASL server GUID and the ID of the message bus need not match.
        let mut ok = [0; 37];
        bus.read(&mut ok, until)?;
        require(
            ok.starts_with(b"OK ")
                && ok.ends_with(b"\r\n")
                && ok[3..35].iter().all(u8::is_ascii_hexdigit),
        )?;
        bus.send(b"NEGOTIATE_UNIX_FD\r\n", None, until)?
            .ok_or(Missing)?;
        let mut agree = *b"AGREE_UNIX_FD\r\n";
        bus.read(&mut agree, until)?;
        require(&agree == b"AGREE_UNIX_FD\r\n")?;
        bus.send(b"BEGIN\r\n", None, until)?.ok_or(Missing)?;
        let hello = bus.driver("Hello", None, "s", until)?.ok_or(Missing)?;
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
    ) -> Observation<Option<Vec<u8>>> {
        let mut body = Vec::new();
        if let Some(name) = name {
            wire::string(&mut body, name);
        }
        self.call_if_ready(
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

    #[cfg(any(feature = "full", test))]
    pub(super) fn call(
        &mut self,
        method: &Method<'_>,
        body: &[u8],
        pass: Option<&Pidfd>,
        until: Ns,
    ) -> Observation<Vec<u8>> {
        self.call_or_reject(method, body, pass, until)?
            .ok_or(Missing)
    }

    /// A strict method reply is required once written. Only a request
    /// refused before the first byte leaves the socket returns `None`.
    pub(super) fn call_if_ready(
        &mut self,
        method: &Method<'_>,
        body: &[u8],
        pass: Option<&Pidfd>,
        until: Ns,
    ) -> Observation<Option<Vec<u8>>> {
        self.start_call(method, body, pass, until)?
            .map(|expected| self.frame(expected, until))
            .transpose()
    }

    /// A pre-write refusal or a complete, matching D-Bus error reply
    /// refuses this request alone. Once sent, any framing failure is fatal.
    pub(super) fn call_or_reject(
        &mut self,
        method: &Method<'_>,
        body: &[u8],
        pass: Option<&Pidfd>,
        until: Ns,
    ) -> Observation<Option<Vec<u8>>> {
        let Some(expected) = self.start_call(method, body, pass, until)? else {
            return Ok(None);
        };
        self.frame_or_error(expected, until)
    }

    fn start_call<'a>(
        &mut self,
        method: &Method<'a>,
        body: &[u8],
        pass: Option<&Pidfd>,
        until: Ns,
    ) -> Observation<Option<Expected<'a>>> {
        require((method.input == "h") == pass.is_some())?;
        let serial = self.serial.checked_add(1).ok_or(Missing)?;
        let bytes = method.encode(serial, body);
        require(bytes.len() <= wire::MAX)?;
        if self.send(&bytes, pass, until)?.is_none() {
            return Ok(None);
        }
        self.serial = serial;
        Ok(Some(Expected::Reply {
            serial,
            sender: method.destination,
            signature: method.output,
        }))
    }
}

fn u32_le(bytes: &[u8]) -> Observation<u32> {
    Ok(u32::from_le_bytes(bytes.try_into().map_err(|_| Missing)?))
}

/// The length of a little-endian version-1 `ERROR` frame within the codec
/// bound. Its body may be empty.
fn error_length(head: &[u8; 16]) -> Observation<usize> {
    require(head[0] == b'l' && head[1] == ERROR && head[2] & !7 == 0 && head[3] == 1)?;
    require(u32_le(&head[8..12])? != 0)?;
    let body = usize::try_from(u32_le(&head[4..8])?).map_err(|_| Missing)?;
    let fields = usize::try_from(u32_le(&head[12..])?).map_err(|_| Missing)?;
    require((1..=wire::MAX).contains(&fields) && body <= wire::MAX)?;
    let len = 16 + fields.next_multiple_of(8) + body;
    require(len <= wire::MAX)?;
    Ok(len)
}

fn take<'a>(bytes: &mut &'a [u8], len: usize) -> Observation<&'a [u8]> {
    let (value, rest) = bytes.split_at_checked(len).ok_or(Missing)?;
    *bytes = rest;
    Ok(value)
}

fn field_text<'a>(bytes: &mut &'a [u8], short: bool) -> Observation<&'a str> {
    let len = if short {
        usize::from(take(bytes, 1)?[0])
    } else {
        usize::try_from(u32_le(take(bytes, 4)?)?).map_err(|_| Missing)?
    };
    let value = take(bytes, len)?;
    require(!value.contains(&0) && take(bytes, 1)? == [0])?;
    std::str::from_utf8(value).map_err(|_| Missing)
}

/// A complete error reply to `serial` from `sender`, addressed to `client`:
/// an error name, no path, interface or member, no fds, and either no body
/// or exactly one string.
fn error_reply(bytes: &[u8], client: &str, serial: u32, sender: &str) -> Observation<()> {
    let head = bytes.first_chunk::<16>().ok_or(Missing)?;
    require(error_length(head)? == bytes.len())?;
    let end = 16 + usize::try_from(u32_le(&head[12..])?).map_err(|_| Missing)?;
    let padded = end.next_multiple_of(8);
    require(bytes[end..padded].iter().all(|b| *b == 0))?;
    let mut fields = &bytes[16..end];
    let body = &bytes[padded..];
    let mut seen = [false; 10];
    let mut texts = [""; 10];
    let mut reply = 0;
    while !fields.is_empty() {
        let code = usize::from(take(&mut fields, 1)?[0]);
        require(code < seen.len() && !seen[code])?;
        seen[code] = true;
        let kind = take(&mut fields, 3)?;
        match code {
            4 | 6 | 7 => {
                require(kind == b"\x01s\0")?;
                texts[code] = field_text(&mut fields, false)?;
            }
            8 => {
                require(kind == b"\x01g\0")?;
                texts[code] = field_text(&mut fields, true)?;
            }
            5 | 9 => {
                require(kind == b"\x01u\0")?;
                let n = u32_le(take(&mut fields, 4)?)?;
                if code == 5 {
                    reply = n;
                } else {
                    require(n == 0)?;
                }
            }
            _ => return Err(Missing),
        }
        if !fields.is_empty() {
            let used = end - fields.len();
            let padding = used.next_multiple_of(8) - used;
            require(take(&mut fields, padding)?.iter().all(|b| *b == 0) && !fields.is_empty())?;
        }
    }
    let name = texts[4];
    require(
        serial != 0
            && reply == serial
            && name.len() <= 255
            && name.contains('.')
            && !name.starts_with('.')
            && !name.ends_with('.')
            && texts[6] == client
            && wire::unique(client)
            && texts[7] == sender,
    )?;
    match (seen[8], texts[8]) {
        (false, _) => require(body.is_empty()),
        (true, "s") => wire::single_string(body).map(|_| ()),
        _ => Err(Missing),
    }
}

#[cfg(test)]
#[path = "bus_production_tests.rs"]
pub(super) mod tests;
