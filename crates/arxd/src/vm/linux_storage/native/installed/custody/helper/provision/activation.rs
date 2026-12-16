//! Only the provisioning leg uses socket activation. An Accept=yes unit is
//! necessarily an instance, so it passes the accepted fd, without proxying
//! packets, to the fixed writer manager authenticated on the direct channel.
#![forbid(unsafe_code)]

#[cfg(test)]
mod tests;

use super::stock::channel::{
    self,
    path::{Listener, Target, Tree},
};
use super::{Id, LivePeer, TIMEOUT, UNCONFIRMED, manager, responder};
use anyhow::{Result, ensure};
use rustix::{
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
    time::{Duration, Instant},
};

const FLAGS: SocketFlags = SocketFlags::CLOEXEC.union(SocketFlags::NONBLOCK);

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

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Transfer {
    challenge: Id,
}

pub(in super::super) enum Writer {
    Inherited(OwnedFd),
    Listener(Listener),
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
        Ok(Self::Listener(Tree::installed()?.listen(Target::Relay)?))
    }

    pub(in super::super) fn receive(self, by: Instant) -> Result<OwnedFd> {
        match self {
            Self::Inherited(fd) => {
                channel::verify_provisioner(&fd, by)?;
                Ok(fd)
            }
            Self::Listener(listener) => receive_relay(&listener, by, channel::verify_provisioner),
        }
    }
}

fn receive_relay(
    listener: &Listener,
    by: Instant,
    verify: impl Fn(&OwnedFd, Instant) -> Result<()>,
) -> Result<OwnedFd> {
    let (_, activation) = listener.accept_verified(by, |fd| {
        let peer = listener.root_peer(fd)?;
        // A silent relay must not consume the entire admission window.
        let hello_by = by.min(Instant::now() + Duration::from_millis(250));
        let (hello, [activation]): (Transfer, _) = manager::receive(fd, &peer, hello_by)?;
        ensure!(hello.challenge != [0; 16], UNCONFIRMED);
        verify(&activation, by)?;
        manager::send_record(fd, &hello, &[], by)?;
        Ok(activation)
    })?;
    Ok(activation)
}

pub(super) fn forward() -> Result<()> {
    crate::service::owner_unix::require_owner()?;
    let by = Instant::now() + TIMEOUT;
    let input = std::io::stdin();
    responder::require_null(&input, &std::io::stdout())?;
    manager::root_peer(&input)?;
    forward_fd(&Tree::installed()?, &input, by)
}

fn forward_fd(tree: &Tree, input: &impl AsFd, by: Instant) -> Result<()> {
    let socket = tree.connect(Target::Relay, by)?;
    let peer = tree.root_peer(&socket)?;
    let hello = Transfer {
        challenge: manager::challenge()?,
    };
    manager::send_record(&socket, &hello, &[input.as_fd()], by)?;
    let (reply, []): (Transfer, _) = manager::receive(&socket, &peer, by)?;
    ensure!(reply == hello, UNCONFIRMED);
    Ok(())
}

pub(super) fn observer_listener(scope: Id, gid: u32) -> Result<Listener> {
    ensure!(gid != 0, UNCONFIRMED);
    Tree::installed()?.listen(Target::Observer { scope, gid })
}

fn same_process(peer: &LivePeer, expected: &LivePeer) -> Result<()> {
    use arxcovo_b1::net::pidfd_identity;
    ensure!(
        peer.credentials == expected.credentials
            && pidfd_identity(&peer.pidfd)? == pidfd_identity(&expected.pidfd)?,
        UNCONFIRMED
    );
    expected.check()
}

pub(super) fn deliver(
    listener: &Listener,
    peer: &LivePeer,
    end: &OwnedFd,
    by: Instant,
    verify_unit: impl Fn() -> Result<()>,
) -> Result<()> {
    let (fd, ()) = listener.accept_verified(by, |fd| {
        let credentials = sockopt::socket_peercred(fd)?;
        ensure!(credentials == peer.credentials, UNCONFIRMED);
        same_process(&LivePeer::from_socket(fd, credentials)?, peer)?;
        verify_unit()?;
        peer.check()
    })?;
    manager::send_record(
        &fd,
        &Transfer {
            challenge: manager::challenge()?,
        },
        &[end.as_fd()],
        by,
    )
}

fn observer_input(tree: &Tree, scope: Id, gid: u32, by: Instant) -> Result<OwnedFd> {
    let socket = tree.connect(Target::Observer { scope, gid }, by)?;
    let peer = tree.root_peer(&socket)?;
    let (hello, [stdin]): (Transfer, _) = manager::receive(&socket, &peer, by)?;
    ensure!(hello.challenge != [0; 16], UNCONFIRMED);
    same_process(&tree.root_peer(&stdin)?, &peer)?;
    Ok(stdin)
}

/// Exec preserves the enrolled unit's MainPID, groups, capability bounds
/// and invocation. Only the P0-created socketpair end becomes stdin.
pub(super) fn observer_stdin() -> Result<()> {
    let ((_, gid), _) = super::super::peer::current_writer()?;
    let value = std::env::var("ARXCOVO_OBSERVER_SCOPE")?;
    let mut scope = [0; 16];
    hex::decode_to_slice(&value, &mut scope)?;
    ensure!(value == hex::encode(scope), UNCONFIRMED);
    let stdin = observer_input(&Tree::installed()?, scope, gid, Instant::now() + TIMEOUT)?;
    Err(Command::new("/usr/local/libexec/arxcovo/arxd")
        .arg("linux-test-quota-observer")
        .stdin(Stdio::from(stdin))
        .exec()
        .into())
}
