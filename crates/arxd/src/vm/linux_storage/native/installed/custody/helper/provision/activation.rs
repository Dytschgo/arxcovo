//! Only the provisioning leg uses socket activation. An Accept=yes unit is
//! necessarily an instance, so it passes the accepted fd, without proxying
//! packets, to the fixed writer manager authenticated on the direct channel.
#![forbid(unsafe_code)]

use super::super::wire;
use super::{Id, LivePeer, TIMEOUT, UNCONFIRMED, manager, responder};
use anyhow::{Result, ensure};
use rustix::{
    event::PollFlags,
    fs::{self, FileType, Mode, OFlags, ResolveFlags},
    net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType, sockopt},
    process::Pid,
};
use serde::{Deserialize, Serialize};
use std::{
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::process::CommandExt,
    },
    process::{Command, Stdio},
    time::Instant,
};

const FLAGS: SocketFlags = SocketFlags::CLOEXEC.union(SocketFlags::NONBLOCK);
const WRITER: &[u8] = b"arxcovo-writer-provision-v1";
const OBSERVER: &[u8] = b"arxcovo-observer-provision-v1";

fn socket() -> Result<OwnedFd> {
    let fd = net::socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, FLAGS, None)?;
    sockopt::set_socket_passcred(&fd, true)?;
    Ok(fd)
}

pub(super) fn pair() -> Result<(OwnedFd, OwnedFd)> {
    let (a, b) = net::socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, FLAGS, None)?;
    for fd in [&a, &b] {
        sockopt::set_socket_passcred(fd, true)?;
    }
    Ok((a, b))
}

pub(super) fn connect(by: Instant) -> Result<OwnedFd> {
    let dir = fs::openat2(
        fs::CWD,
        c"/run/arxcovo-provision",
        OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?;
    let leaf = fs::openat2(
        &dir,
        c"writer.sock",
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?;
    for (fd, kind, mode) in [
        (&dir, FileType::Directory, 0o700),
        (&leaf, FileType::Socket, 0o600),
    ] {
        let st = fs::fstat(fd)?;
        ensure!(
            (st.st_uid, st.st_gid, st.st_mode & 0o7777) == (0, 0, mode)
                && FileType::from_raw_mode(st.st_mode) == kind
                && (kind == FileType::Directory || st.st_nlink == 1),
            UNCONFIRMED
        );
        for acl in [c"system.posix_acl_access", c"system.posix_acl_default"] {
            ensure!(
                fs::getxattr_query(format!("/proc/self/fd/{}", fd.as_raw_fd()), acl)
                    == Err(rustix::io::Errno::NODATA),
                UNCONFIRMED
            );
        }
    }
    let fd = socket()?;
    let path = format!("/proc/self/fd/{}/writer.sock", dir.as_raw_fd());
    net::connect(&fd, &SocketAddrUnix::new(path.as_str())?)?;
    let cred = sockopt::socket_peercred(&fd)?;
    let live = fs::stat(path)?;
    let pin = fs::fstat(&leaf)?;
    ensure!(
        cred.pid == Pid::INIT
            && cred.uid.is_root()
            && cred.gid.as_raw() == 0
            && (live.st_dev, live.st_ino) == (pin.st_dev, pin.st_ino)
            && Instant::now() < by,
        UNCONFIRMED
    );
    Ok(fd)
}

fn listen(name: &[u8]) -> Result<OwnedFd> {
    let listener = socket()?;
    net::bind(&listener, &SocketAddrUnix::new_abstract_name(name)?)?;
    net::listen(&listener, 4)?;
    Ok(listener)
}

fn root(name: &[u8]) -> Result<(OwnedFd, LivePeer)> {
    let fd = socket()?;
    net::connect(&fd, &SocketAddrUnix::new_abstract_name(name)?)?;
    let peer = manager::root_peer(&fd)?;
    Ok((fd, peer))
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Transfer {
    challenge: Id,
}

pub(in super::super) enum Writer {
    Inherited(OwnedFd),
    Listener(OwnedFd),
}

impl Writer {
    pub(in super::super) fn listen() -> Result<Self> {
        let output = std::io::stdout();
        if arxcovo_b1::net::is_unix_seqpacket(&output) {
            let fd = output.as_fd().try_clone_to_owned()?;
            manager::root_peer(&fd)?;
            let input = std::io::stdin();
            for descriptor in [input.as_fd(), output.as_fd()] {
                rustix::io::fcntl_setfd(descriptor, rustix::io::FdFlags::CLOEXEC)?;
            }
            return Ok(Self::Inherited(fd));
        }
        Ok(Self::Listener(listen(WRITER)?))
    }

    pub(in super::super) fn receive(self, by: Instant) -> Result<OwnedFd> {
        let listener = match self {
            Self::Inherited(fd) => return Ok(fd),
            Self::Listener(listener) => listener,
        };
        wire::wait(&listener, PollFlags::IN, by)?;
        let fd = net::accept_with(&listener, FLAGS)?;
        let peer = manager::root_peer(&fd)?;
        let (hello, [activation]): (Transfer, _) = manager::receive(&fd, &peer, by)?;
        ensure!(hello.challenge != [0; 16], UNCONFIRMED);
        manager::root_peer(&activation)?;
        manager::send_record(&fd, &hello, &[], by)?;
        Ok(activation)
    }
}

pub(super) fn forward() -> Result<()> {
    crate::service::owner_unix::require_owner()?;
    let by = Instant::now() + TIMEOUT;
    let input = std::io::stdin();
    responder::require_null(&input, &std::io::stdout())?;
    manager::root_peer(&input)?;
    let (socket, peer) = root(WRITER)?;
    let hello = Transfer {
        challenge: manager::challenge()?,
    };
    manager::send_record(&socket, &hello, &[input.as_fd()], by)?;
    let (reply, []): (Transfer, _) = manager::receive(&socket, &peer, by)?;
    ensure!(reply == hello, UNCONFIRMED);
    Ok(())
}

pub(super) fn observer_listener() -> Result<OwnedFd> {
    listen(OBSERVER)
}

pub(super) fn deliver(
    listener: &OwnedFd,
    peer: &LivePeer,
    end: &OwnedFd,
    by: Instant,
) -> Result<()> {
    wire::wait(listener, PollFlags::IN, by)?;
    let fd = net::accept_with(listener, FLAGS)?;
    ensure!(
        sockopt::socket_peercred(&fd)? == peer.credentials,
        UNCONFIRMED
    );
    peer.check()?;
    manager::send_record(
        &fd,
        &Transfer {
            challenge: manager::challenge()?,
        },
        &[end.as_fd()],
        by,
    )
}

/// Exec preserves the enrolled unit's MainPID, groups, capability bounds
/// and invocation. Only the P0-created socketpair end becomes stdin.
pub(super) fn observer_stdin() -> Result<()> {
    super::super::peer::current_writer()?;
    let (socket, peer) = root(OBSERVER)?;
    let (hello, [stdin]): (Transfer, _) =
        manager::receive(&socket, &peer, Instant::now() + TIMEOUT)?;
    ensure!(
        hello.challenge != [0; 16] && manager::root_peer(&stdin)?.credentials == peer.credentials,
        UNCONFIRMED
    );
    Err(Command::new("/usr/local/libexec/arxcovo/arxd")
        .arg("linux-test-quota-observer")
        .stdin(Stdio::from(stdin))
        .exec()
        .into())
}
