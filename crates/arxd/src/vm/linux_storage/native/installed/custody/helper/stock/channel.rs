//! ADR 0104 direct channels. Authenticate the listening or connecting task,
//! then bind every packet to the same kernel credentials.
#![forbid(unsafe_code)]

mod bus;
pub(in super::super) mod path;
#[cfg(test)]
mod tests;

use super::super::{peer, wire};
use super::{Id, LivePeer, Request, Role, UNCONFIRMED, manager};
use crate::service::{owner_plan, owner_query, release_manifest};
use anyhow::{Result, ensure};
use arxcovo_b1::net;
use rustix::{
    event::{PollFd, PollFlags, poll},
    fs::{self, Mode, OFlags, ResolveFlags},
    net::sockopt,
};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Read,
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    time::{Duration, Instant},
};

const EXE: &str = "/usr/local/libexec/arxcovo/arxd";
/// ADR 0104: each connect has one second for the socket and PID 1's answers.
const WINDOW: Duration = Duration::from_secs(1);
type Pin = ([u8; 32], u64);
/// `(dev, ino, ctime, ctime_nsec, len)` of a name, without following it.
type Stamp = (u64, u64, i64, i64, u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) enum Endpoint {
    P0,
    Writer,
}

impl Endpoint {
    fn directory(self) -> &'static str {
        match self {
            Self::P0 => "p0",
            Self::Writer => "writer",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unit {
    Supervisor,
    Manager(Endpoint),
}

impl Unit {
    fn name(self) -> &'static str {
        match self {
            Self::Supervisor => "arxd.service",
            Self::Manager(Endpoint::P0) => "arxcovo-p0-manager.service",
            Self::Manager(Endpoint::Writer) => "arxcovo-writer-manager.service",
        }
    }
    fn object(self) -> String {
        format!(
            "/org/freedesktop/systemd1/unit/{}",
            self.name().replace('-', "_2d").replace('.', "_2e")
        )
    }
    fn fragment(self) -> String {
        format!("/etc/systemd/system/{}", self.name())
    }
    fn drop_ins(self) -> Vec<String> {
        match self {
            Self::Supervisor => vec![owner_query::DROPIN_PATH.into()],
            Self::Manager(_) => vec![],
        }
    }
    fn argv(self) -> &'static [&'static str] {
        match self {
            Self::Supervisor => &[EXE, "service", "run", "--unit-abi=d2-2"],
            Self::Manager(Endpoint::P0) => &[EXE, "linux-test-p0-manager"],
            Self::Manager(Endpoint::Writer) => &[EXE, "linux-test-writer-manager"],
        }
    }
}

#[derive(Clone)]
struct Facts {
    unit: Unit,
    main: u32,
    invocation: Id,
    reload: bool,
    status: String,
    started: u64,
    capabilities: u64,
}

impl Facts {
    fn verify(&self, unit: Unit, peer: &LivePeer, invocation: Id) -> Result<()> {
        ensure!(
            self.unit == unit
                && !self.reload
                && self.main > 1
                && self.main == peer.credentials.pid.as_raw_nonzero().get().cast_unsigned()
                && self.invocation != [0; 16]
                && self.invocation == invocation,
            UNCONFIRMED
        );
        peer.check()
    }

    fn generation(&self, image: &Image, unit_change: u64, pin: Option<Pin>) -> Result<()> {
        ensure!(
            self.started > image.changed
                && self.started > unit_change
                && self.status == format!("generation={}", hex::encode(image.digest))
                && pin.is_none_or(|value| value == (image.digest, self.capabilities)),
            UNCONFIRMED
        );
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Image {
    identity: (u64, u64),
    changed: u64,
    digest: [u8; 32],
    /// The name's stamp while it was hashed.
    stamp: Stamp,
}

fn stamp_of(m: &std::fs::Metadata) -> Stamp {
    (m.dev(), m.ino(), m.ctime(), m.ctime_nsec(), m.len())
}

/// The stamp `path` names now. Equal to an [`Image`]'s stamp, the name still is
/// the file that was hashed, unchanged since.
fn stamp(path: &str) -> Result<Stamp> {
    Ok(stamp_of(&std::fs::symlink_metadata(path)?))
}

fn installed(path: &str, by: Instant) -> Result<Image> {
    let mut file = File::from(fs::openat2(
        fs::CWD,
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?);
    let before = file.metadata()?;
    let limit = if path == EXE { 512 << 20 } else { 64 << 10 };
    ensure!(
        before.is_file()
            && before.nlink() == 1
            && before.uid() == 0
            && before.gid() == 0
            && before.mode() & 0o6022 == 0
            && (1..=limit).contains(&before.len())
            && (path != EXE || before.mode() & 0o111 != 0),
        UNCONFIRMED
    );
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 64 << 10];
    let mut left = before.len();
    while left > 0 {
        ensure!(Instant::now() < by, UNCONFIRMED);
        let n = usize::try_from(left.min(64 << 10))?;
        file.read_exact(&mut buffer[..n])?;
        hasher.update(&buffer[..n]);
        left -= u64::try_from(n)?;
    }
    let named = stamp(path)?;
    ensure!(
        stamp_of(&before) == named && Instant::now() < by,
        UNCONFIRMED
    );
    let micros =
        |s: i64, ns: i64| u64::try_from(i128::from(s) * 1_000_000 + i128::from(ns) / 1_000);
    Ok(Image {
        identity: (before.dev(), before.ino()),
        changed: micros(before.ctime(), before.ctime_nsec())?
            .max(micros(before.mtime(), before.mtime_nsec())?),
        digest: hasher.finalize().into(),
        stamp: named,
    })
}

fn ticks(peer: &LivePeer) -> Result<u64> {
    let start = peer::start_ticks(&format!("/proc/{}", peer.credentials.pid.as_raw_nonzero()))?;
    ensure!(start != 0, UNCONFIRMED);
    peer.check()?;
    Ok(start)
}

fn connected(socket: &OwnedFd, owner: (u32, u32)) -> Result<LivePeer> {
    ensure!(
        net::is_unix_seqpacket(socket)
            && !sockopt::socket_acceptconn(socket)?
            && sockopt::socket_passcred(socket)?,
        UNCONFIRMED
    );
    let credentials = sockopt::socket_peercred(socket)?;
    ensure!(
        (credentials.uid.as_raw(), credentials.gid.as_raw()) == owner
            && credentials.pid != rustix::process::getpid(),
        UNCONFIRMED
    );
    LivePeer::from_socket(socket, credentials)
}

pub(super) struct Connection {
    pub(super) socket: OwnedFd,
    pub(super) peer: LivePeer,
    endpoint: Endpoint,
    invocation: Id,
    start: u64,
    image: Image,
}

impl Connection {
    pub(super) fn open(endpoint: Endpoint, pin: Option<Pin>, cutoff: Instant) -> Result<Self> {
        Self::open_with(
            endpoint,
            pin,
            cutoff,
            [EXE, &Unit::Manager(endpoint).fragment()],
            installed,
            |by| {
                let socket = path::Tree::installed()?.connect(endpoint, by)?;
                let peer = connected(&socket, (0, 0))?;
                Ok((socket, peer))
            },
            bus::observe,
        )
    }

    /// Hash the installed image and unit fragment under the caller's `cutoff`,
    /// then open the one-second [`WINDOW`] for the socket and PID 1's answers.
    /// Before the window closes both names must still carry the stamps they
    /// had while hashed, so a swapped file refuses without a second read.
    fn open_with(
        endpoint: Endpoint,
        pin: Option<Pin>,
        cutoff: Instant,
        [exe, fragment]: [&str; 2],
        read: impl Fn(&str, Instant) -> Result<Image>,
        connect: impl FnOnce(Instant) -> Result<(OwnedFd, LivePeer)>,
        observe: impl FnOnce(&OwnedFd, Unit, Instant) -> Result<Facts>,
    ) -> Result<Self> {
        let image = read(exe, cutoff)?;
        let definition = read(fragment, cutoff)?;
        let by = cutoff.min(Instant::now() + WINDOW);
        let (socket, peer) = connect(by)?;
        let start = ticks(&peer)?;
        let unit = Unit::Manager(endpoint);
        let facts = observe(&peer.pidfd, unit, by)?;
        ensure!(
            stamp(exe)? == image.stamp && stamp(fragment)? == definition.stamp,
            UNCONFIRMED
        );
        let connection = Self {
            socket,
            peer,
            endpoint,
            start,
            invocation: facts.invocation,
            image,
        };
        connection.confirm(&facts, &image, definition.changed, pin)?;
        ensure!(Instant::now() < by, UNCONFIRMED);
        Ok(connection)
    }

    fn confirm(
        &self,
        facts: &Facts,
        image: &Image,
        unit_change: u64,
        pin: Option<Pin>,
    ) -> Result<()> {
        facts.verify(Unit::Manager(self.endpoint), &self.peer, self.invocation)?;
        facts.generation(image, unit_change, pin)?;
        ensure!(
            self.image == *image && self.start == ticks(&self.peer)?,
            UNCONFIRMED
        );
        Ok(())
    }

    pub(super) fn resume(self, pin: Pin, by: Instant) -> Result<(OwnedFd, LivePeer)> {
        let socket = self.socket.try_clone()?;
        let peer = connected(&socket, (0, 0))?;
        ensure!(
            peer.credentials == self.peer.credentials
                && net::pidfd_identity(&peer.pidfd)? == net::pidfd_identity(&self.peer.pidfd)?,
            UNCONFIRMED
        );
        let unit = Unit::Manager(self.endpoint);
        let facts = bus::observe(&peer.pidfd, unit, by)?;
        self.confirm(
            &facts,
            &installed(EXE, by)?,
            installed(&unit.fragment(), by)?.changed,
            Some(pin),
        )?;
        ensure!(Instant::now() < by, UNCONFIRMED);
        Ok((socket, peer))
    }
}

/// Authenticate P0 again on the provisioning leg before forwarding the
/// supervisor's read-only eligibility descriptor.
pub(in super::super) fn verify_provisioner(socket: &OwnedFd, by: Instant) -> Result<()> {
    let peer = connected(socket, (0, 0))?;
    let unit = Unit::Manager(Endpoint::P0);
    let facts = bus::observe(&peer.pidfd, unit, by)?;
    facts.verify(unit, &peer, facts.invocation)?;
    facts.generation(
        &installed(EXE, by)?,
        installed(&unit.fragment(), by)?.changed,
        None,
    )
}

/// PID 1 accepts the private provisioning socket. The packet sender must
/// instead be the fixed, live writer manager verified against the stage.
pub(in super::super) fn writer_peer(pin: Pin, by: Instant) -> Result<LivePeer> {
    let unit = Unit::Manager(Endpoint::Writer);
    let pid = bus::main_pid(unit, by)?;
    let peer = LivePeer::pin(rustix::net::UCred {
        pid,
        uid: rustix::process::Uid::ROOT,
        gid: rustix::process::Gid::ROOT,
    })?;
    let facts = bus::observe(&peer.pidfd, unit, by)?;
    facts.verify(unit, &peer, facts.invocation)?;
    facts.generation(
        &installed(EXE, by)?,
        installed(&unit.fragment(), by)?.changed,
        Some(pin),
    )?;
    Ok(peer)
}

/// The E5 process owns both listen and accept. No inherited supervisor fd.
pub(in super::super) struct Server {
    listener: path::Listener,
    release: [u8; 32],
}

impl Server {
    pub(in super::super) fn ready(endpoint: Endpoint) -> Result<Self> {
        crate::service::owner_unix::require_owner()?;
        let release = release_manifest::verify_running_arxd()?.manifest.arxd;
        let listener = path::Tree::installed()?.listen(endpoint)?;
        let notification = format!("READY=1\nSTATUS=generation={}", hex::encode(release));
        crate::service::unix::Notify::send_to(
            &std::env::var_os("NOTIFY_SOCKET").ok_or(UNCONFIRMED)?,
            notification.as_bytes(),
        )?;
        Ok(Self { listener, release })
    }

    pub(in super::super) fn accept(&self) -> Result<Client> {
        let mut fds = [PollFd::new(&self.listener.fd, PollFlags::IN)];
        ensure!(
            poll(&mut fds, None)? == 1 && fds[0].revents() == PollFlags::IN,
            UNCONFIRMED
        );
        let socket = self.listener.accept()?;
        let by = Instant::now() + super::TIMEOUT;
        let peer = connected(&socket, (0, 0))?;
        let start = ticks(&peer)?;
        let facts = bus::observe(&peer.pidfd, Unit::Supervisor, by)?;
        let base = format!("/proc/{}", peer.credentials.pid.as_raw_nonzero());
        let invocation = peer::read_invocation(File::open(format!("{base}/environ"))?)?;
        let live = fs::stat(format!("{base}/exe"))?;
        let image = installed(EXE, by)?;
        ensure!(
            installed(owner_query::UNIT_PATH, by)?.digest
                == <[u8; 32]>::from(Sha256::digest(owner_plan::UNIT))
                && installed(owner_query::DROPIN_PATH, by)?.digest
                    == <[u8; 32]>::from(Sha256::digest(owner_plan::DROPIN)),
            UNCONFIRMED
        );
        let client = Client {
            socket,
            peer,
            invocation,
            start,
            refused: std::cell::Cell::new(false),
            #[cfg(test)]
            injected: None,
        };
        client.authenticate(&facts, &image, (live.st_dev, live.st_ino), self.release)?;
        ensure!(Instant::now() < by, UNCONFIRMED);
        Ok(client)
    }
}

pub(in super::super) struct Client {
    pub(in super::super) socket: OwnedFd,
    pub(in super::super) peer: LivePeer,
    pub(in super::super) invocation: Id,
    start: u64,
    refused: std::cell::Cell<bool>,
    #[cfg(test)]
    injected: Option<Facts>,
}

impl Client {
    /// D3 supplies the role descriptors, never the transport or authentication.
    /// Consume this client before the caller accepts the next P0 connection.
    pub(in super::super) fn serve_p0(
        self,
        mut provision: impl FnMut(Role, Id, Instant) -> Result<Vec<OwnedFd>>,
    ) -> Result<()> {
        let mut storage = true;
        loop {
            self.peer.wait_for_request(&self.socket)?;
            let by = Instant::now() + super::TIMEOUT;
            let mut byte = [0; 1];
            if rustix::net::recv(
                &self.socket,
                &mut byte,
                rustix::net::RecvFlags::DONTWAIT | rustix::net::RecvFlags::PEEK,
            )?
            .0 == 0
            {
                return Ok(());
            }
            let (request, []): (Request, _) = manager::receive(&self.socket, &self.peer, by)?;
            ensure!(
                request.version == 1
                    && request.challenge != [0; 16]
                    && matches!(
                        (&request.role, storage),
                        (Role::Storage, true) | (Role::Census, false)
                    ),
                UNCONFIRMED
            );
            self.check(request.invocation, by)?;
            let role = if storage { Role::Storage } else { Role::Census };
            let rights = provision(role, request.invocation, by)?;
            ensure!(
                if storage {
                    matches!(rights.len(), 11 | 12)
                } else {
                    rights.len() == 1
                },
                UNCONFIRMED
            );
            let borrowed = rights.iter().map(AsFd::as_fd).collect::<Vec<_>>();
            self.grant(&self.socket, &request, &borrowed, by)?;
            storage = false;
        }
    }

    fn authenticate(
        &self,
        facts: &Facts,
        image: &Image,
        live: (u64, u64),
        release: [u8; 32],
    ) -> Result<()> {
        ensure!(
            image.identity == live && image.digest == release,
            UNCONFIRMED
        );
        self.validate(facts, self.invocation)
    }

    fn validate(&self, facts: &Facts, request: Id) -> Result<()> {
        ensure!(
            request == self.invocation && self.start == ticks(&self.peer)?,
            UNCONFIRMED
        );
        facts.verify(Unit::Supervisor, &self.peer, self.invocation)
    }

    pub(in super::super) fn grant(
        &self,
        socket: &impl AsFd,
        message: &impl serde::Serialize,
        rights: &[BorrowedFd<'_>],
        by: Instant,
    ) -> Result<()> {
        let bytes = serde_json::to_vec(message)?;
        ensure!(bytes.len() <= wire::MAX_BODY, UNCONFIRMED);
        wire::send_rights_guarded(socket, &bytes, rights, by, || {
            self.check(self.invocation, by)
        })
    }

    pub(in super::super) fn check(&self, request: Id, by: Instant) -> Result<()> {
        // In particular a refused pre-launch check cannot be converted into
        // a NotSubmitted reply by a subsequent successful observation.
        ensure!(!self.refused.replace(true), UNCONFIRMED);
        self.peer.check()?;
        #[cfg(test)]
        if let Some(facts) = &self.injected {
            ensure!(Instant::now() < by, UNCONFIRMED);
            self.validate(facts, request)?;
            self.refused.set(false);
            return Ok(());
        }
        let facts = bus::observe(&self.peer.pidfd, Unit::Supervisor, by)?;
        self.validate(&facts, request)?;
        ensure!(Instant::now() < by, UNCONFIRMED);
        self.refused.set(false);
        Ok(())
    }
}
