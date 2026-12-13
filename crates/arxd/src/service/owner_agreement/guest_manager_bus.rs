//! One private connection to the fixed guest system bus. No environment,
//! address parser, autolaunch, library loading or reconnect.
use super::{
    super::{super::transport_uapi as uapi, native_transport::ready},
    Clock, FileId, Id, Missing, Monotonic, Ns, Observation, Pidfd, SYSTEMD,
    trace::{self, Step},
    wire::{self, DRIVER, DRIVER_PATH, Expected, Method, require},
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

const PATH: &str = "/run/dbus/system_bus_socket";

fn metadata_error(error: std::io::Error) -> Missing {
    if let Some(code) = error.raw_os_error() {
        trace::errno(code);
    }
    Missing
}

// Check each component without following the leaf. The proof also requires
// a stable mount namespace and a qualified bus image, policy and listener.
fn protected() -> Observation<FileId> {
    for path in ["/", "/run", "/run/dbus"] {
        let m = std::fs::symlink_metadata(path).map_err(metadata_error)?;
        require(m.is_dir() && m.uid() == 0 && m.gid() == 0 && m.mode() & 0o022 == 0)?;
    }
    let m = std::fs::symlink_metadata(PATH).map_err(metadata_error)?;
    require(m.file_type().is_socket() && m.uid() == 0 && m.gid() == 0 && m.nlink() == 1)?;
    Ok(FileId {
        dev: m.dev(),
        ino: m.ino(),
    })
}

pub(super) fn connect(until: Ns) -> Observation<OwnedFd> {
    require(Monotonic.now()? < until && !geteuid().is_root() && geteuid() == getuid())?;
    let socket = protected()?;
    Step::SocketOpen.enter();
    let fd = net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?;
    require(Monotonic.now()? < until)?;
    Step::SocketConnect.enter();
    net::connect(&fd, &SocketAddrUnix::new(PATH)?)?;
    Step::PeerCredentials.enter();
    let peer = uapi::peer_credentials(&fd)?;
    Step::PeerCheck.enter();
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
    pub(super) fn open(until: Ns) -> Observation<Self> {
        Self::authenticate(connect(until)?, until)
    }

    pub(super) fn owner(&mut self, until: Ns) -> Observation<String> {
        let reply = self.driver("GetNameOwner", Some(SYSTEMD), "s", until)?;
        let owner = wire::single_string(&reply)?;
        require(wire::unique(owner) && owner != self.client)?;
        Ok(owner.to_owned())
    }

    pub(super) fn identity(&mut self, until: Ns) -> Observation<(Id, String)> {
        Step::GetId.enter();
        let id = wire::bus_id(&self.driver("GetId", None, "s", until)?)?;
        Step::GetNameOwner.enter();
        let owner = self.owner(until)?;
        // A unique name cannot transfer between connections on this bus.
        Step::GetConnectionUnixProcessId.enter();
        let pid = self.driver("GetConnectionUnixProcessID", Some(&owner), "u", until)?;
        Step::VerifyPidOne.enter();
        require(pid == 1u32.to_le_bytes())?;
        Step::GetConnectionUnixUser.enter();
        let uid = self.driver("GetConnectionUnixUser", Some(&owner), "u", until)?;
        Step::VerifyRoot.enter();
        require(uid == 0u32.to_le_bytes())?;
        Step::GetNameOwnerRecheck.enter();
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

    pub(super) fn quiet(&self, until: Ns) -> Observation<()> {
        let mut fds = [PollFd::new(&self.fd, PollFlags::IN | PollFlags::RDHUP)];
        require(poll(&mut fds, Some(&Timespec::default()))? == 0 && Monotonic.now()? < until)
    }

    pub(super) fn authenticate(fd: OwnedFd, until: Ns) -> Observation<Self> {
        let mut bus = Self {
            fd,
            client: String::new(),
            serial: 0,
        };
        let uid = hex::encode(geteuid().as_raw().to_string());
        Step::AuthExternalSend.enter();
        bus.send(format!("\0AUTH EXTERNAL {uid}\r\n").as_bytes(), None, until)?;
        // The SASL server GUID and the ID of the message bus need not match.
        let mut ok = [0; 37];
        Step::AuthExternalReply.enter();
        bus.read(&mut ok, until)?;
        require(
            ok.starts_with(b"OK ")
                && ok.ends_with(b"\r\n")
                && ok[3..35].iter().all(u8::is_ascii_hexdigit),
        )?;
        Step::NegotiateFd.enter();
        bus.send(b"NEGOTIATE_UNIX_FD\r\n", None, until)?;
        let mut agree = *b"AGREE_UNIX_FD\r\n";
        bus.read(&mut agree, until)?;
        require(&agree == b"AGREE_UNIX_FD\r\n")?;
        bus.send(b"BEGIN\r\n", None, until)?;
        Step::HelloSend.enter();
        let hello = bus.driver("Hello", None, "s", until)?;
        bus.client = wire::single_string(&hello)?.to_owned();
        // dbus-daemon queues this directed signal with the Hello reply.
        // Consume it once, even when both frames arrived in one write.
        Step::NameAcquired.enter();
        bus.frame(Expected::Acquired, until)?;
        Ok(bus)
    }

    pub(super) fn driver(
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
            Method {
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
        method: Method<'_>,
        body: &[u8],
        pass: Option<&Pidfd>,
        until: Ns,
    ) -> Observation<Vec<u8>> {
        require((method.input == "h") == pass.is_some())?;
        self.serial = self.serial.checked_add(1).ok_or(Missing)?;
        let bytes = method.encode(self.serial, body);
        require(bytes.len() <= wire::MAX)?;
        self.send(&bytes, pass, until)?;
        if method.member == "Hello" {
            Step::HelloReply.enter();
        }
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
