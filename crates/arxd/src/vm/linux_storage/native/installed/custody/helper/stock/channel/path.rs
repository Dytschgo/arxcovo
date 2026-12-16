//! Root-controlled runtime names. Keep the whole walk live across connect/bind.
#![forbid(unsafe_code)]

use super::{Endpoint, Id, LivePeer, UNCONFIRMED};
use anyhow::{Result, ensure};
use rustix::{
    fs::{self, AtFlags, FileType, FlockOperation, Mode, OFlags, ResolveFlags, StatxFlags},
    io::Errno,
    net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType, sockopt},
    process::Gid,
};
use std::{
    os::fd::{AsRawFd, OwnedFd},
    path::PathBuf,
    time::Instant,
};

/// Each listener has an independent directory lock, including the two
/// listeners held concurrently by the writer manager.
#[derive(Clone, Copy)]
pub(in super::super::super) enum Target {
    Direct(Endpoint),
    Relay,
    Observer { scope: Id, gid: u32 },
}

impl From<Endpoint> for Target {
    fn from(endpoint: Endpoint) -> Self {
        Self::Direct(endpoint)
    }
}

impl Target {
    fn name(self) -> &'static str {
        match self {
            Self::Direct(_) => "manager.sock",
            Self::Relay => "provision.sock",
            Self::Observer { .. } => "handoff.sock",
        }
    }

    fn access(self, root_gid: u32) -> (u32, u32) {
        match self {
            Self::Observer { gid, .. } => (gid, 0o660),
            _ => (root_gid, 0o600),
        }
    }
}

const FLAGS: SocketFlags = SocketFlags::CLOEXEC.union(SocketFlags::NONBLOCK);
const DIR: OFlags = OFlags::DIRECTORY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const BELOW: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_XDEV);

fn proc_path(fd: &OwnedFd) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

fn identity(fd: &OwnedFd) -> Result<(u64, u64)> {
    let mask = StatxFlags::INO | StatxFlags::MNT_ID;
    let stat = fs::statx(fd, "", AtFlags::EMPTY_PATH, mask)?;
    ensure!(
        StatxFlags::from_bits_retain(stat.stx_mask).contains(mask)
            && stat.stx_mnt_id != 0
            && stat.stx_ino != 0,
        UNCONFIRMED
    );
    Ok((stat.stx_mnt_id, stat.stx_ino))
}

fn socket() -> Result<OwnedFd> {
    let fd = net::socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, FLAGS, None)?;
    sockopt::set_socket_passcred(&fd, true)?;
    Ok(fd)
}

pub(in super::super::super) struct Tree {
    root: OwnedFd,
    #[cfg(test)]
    fixture: bool,
}

impl Tree {
    pub(in super::super::super) fn installed() -> Result<Self> {
        Ok(Self {
            root: fs::open("/", DIR, Mode::empty())?,
            #[cfg(test)]
            fixture: false,
        })
    }

    #[cfg(test)]
    pub(in super::super::super) fn fixture(root: &std::path::Path) -> Result<Self> {
        Ok(Self {
            root: fs::open(root, DIR, Mode::empty())?,
            fixture: true,
        })
    }

    fn owner(&self) -> (u32, u32) {
        #[cfg(test)]
        if self.fixture {
            return (
                rustix::process::getuid().as_raw(),
                rustix::process::getgid().as_raw(),
            );
        }
        (0, 0)
    }

    fn check(&self, fd: &OwnedFd, kind: FileType, gid: u32, mode: Option<u32>) -> Result<()> {
        let st = fs::fstat(fd)?;
        ensure!(
            (st.st_uid, st.st_gid) == (self.owner().0, gid)
                && FileType::from_raw_mode(st.st_mode) == kind
                && match mode {
                    Some(expected) => st.st_mode & 0o7777 == expected,
                    None if kind == FileType::Directory => st.st_mode & 0o022 == 0,
                    // A freshly bound socket is still subject to the creator's umask.
                    None => st.st_mode & 0o7000 == 0,
                }
                && (kind == FileType::Directory || st.st_nlink == 1),
            UNCONFIRMED
        );
        for acl in [c"system.posix_acl_access", c"system.posix_acl_default"] {
            ensure!(
                fs::getxattr_query(proc_path(fd), acl) == Err(Errno::NODATA),
                UNCONFIRMED
            );
        }
        Ok(())
    }

    fn child(
        &self,
        parent: &OwnedFd,
        name: &str,
        mode: u32,
        gid: u32,
        create: bool,
    ) -> Result<OwnedFd> {
        let created = if create {
            match fs::mkdirat(parent, name, Mode::from_raw_mode(mode)) {
                Ok(()) => true,
                Err(Errno::EXIST) => false,
                Err(error) => return Err(error.into()),
            }
        } else {
            false
        };
        // The observer can search its directory but cannot list or lock it.
        let flags = if create { DIR } else { DIR | OFlags::PATH };
        let dir = fs::openat2(parent, name, flags, Mode::empty(), BELOW)?;
        if created {
            if gid != self.owner().1 {
                fs::fchown(&dir, None, Some(Gid::from_raw(gid)))?;
            }
            fs::fchmod(&dir, Mode::from_raw_mode(mode))?;
        }
        self.check(&dir, FileType::Directory, gid, Some(mode))?;
        Ok(dir)
    }

    fn directory(&self, target: Target, create: bool) -> Result<OwnedFd> {
        let root_gid = self.owner().1;
        self.check(&self.root, FileType::Directory, root_gid, None)?;
        let run = fs::openat(&self.root, "run", DIR, Mode::empty())?;
        self.check(&run, FileType::Directory, root_gid, None)?;
        let separate = identity(&run)?.0 != identity(&self.root)?.0;
        #[cfg(test)]
        let separate = separate || self.fixture;
        ensure!(separate, UNCONFIRMED);
        let arxcovo = self.child(&run, "arxcovo", 0o755, root_gid, create)?;
        let base = self.child(&arxcovo, "installed", 0o755, root_gid, create)?;
        let name = match target {
            Target::Direct(endpoint) => endpoint.directory(),
            Target::Relay => "writer-provision",
            Target::Observer { scope, gid } => {
                ensure!(scope != [0; 16] && gid != u32::MAX, UNCONFIRMED);
                let parent = self.child(&base, "observer", 0o711, root_gid, create)?;
                return self.child(&parent, &hex::encode(scope), 0o710, gid, create);
            }
        };
        self.child(&base, name, 0o700, root_gid, create)
    }

    fn pin(&self, target: Target, dir: &OwnedFd) -> Result<OwnedFd> {
        let fd = leaf(dir, target)?;
        let (gid, mode) = target.access(self.owner().1);
        self.check(&fd, FileType::Socket, gid, Some(mode))?;
        Ok(fd)
    }

    pub(in super::super::super) fn root_peer(&self, socket: &OwnedFd) -> Result<LivePeer> {
        super::connected(socket, self.owner())
    }

    fn recheck(&self, target: Target, dir: &OwnedFd, pin: &OwnedFd) -> Result<()> {
        let current = self.directory(target, false)?;
        ensure!(
            identity(&current)? == identity(dir)?
                && identity(&self.pin(target, &current)?)? == identity(pin)?,
            UNCONFIRMED
        );
        Ok(())
    }

    pub(in super::super::super) fn connect(
        &self,
        target: impl Into<Target>,
        by: Instant,
    ) -> Result<OwnedFd> {
        let target = target.into();
        ensure!(Instant::now() < by, UNCONFIRMED);
        let dir = self.directory(target, false)?;
        let pin = self.pin(target, &dir)?;
        let addr = address(&dir, target)?;
        let fd = loop {
            let fd = socket()?;
            match net::connect(&fd, &addr) {
                Ok(()) => break fd,
                // Only the observer shares its connect permission with a group.
                // Allow P0 to drain earlier connections without extending its deadline.
                Err(Errno::AGAIN) if matches!(target, Target::Observer { .. }) => {
                    let remaining = by.saturating_duration_since(Instant::now());
                    ensure!(!remaining.is_zero(), UNCONFIRMED);
                    std::thread::sleep(remaining.min(std::time::Duration::from_millis(5)));
                    ensure!(Instant::now() < by, UNCONFIRMED);
                    self.recheck(target, &dir, &pin)?;
                }
                Err(error) => return Err(error.into()),
            }
        };
        self.recheck(target, &dir, &pin)?;
        ensure!(Instant::now() < by, UNCONFIRMED);
        Ok(fd)
    }

    pub(in super::super::super) fn listen(self, target: impl Into<Target>) -> Result<Listener> {
        let target = target.into();
        let (gid, mode) = target.access(self.owner().1);
        let dir = self.directory(target, true)?;
        fs::flock(&dir, FlockOperation::NonBlockingLockExclusive)?;
        let addr = address(&dir, target)?;
        match leaf(&dir, target) {
            Ok(pin) => {
                self.check(&pin, FileType::Socket, gid, Some(mode))?;
                ensure!(
                    net::connect(socket()?, &addr) == Err(Errno::CONNREFUSED),
                    UNCONFIRMED
                );
                self.recheck(target, &dir, &pin)?;
                fs::unlinkat(&dir, target.name(), AtFlags::empty())?;
            }
            Err(Errno::NOENT) => {}
            Err(error) => return Err(error.into()),
        }
        let fd = socket()?;
        net::bind(&fd, &addr)?;
        let pin = leaf(&dir, target)?;
        self.check(&pin, FileType::Socket, self.owner().1, None)?;
        if gid != self.owner().1 {
            fs::chown(proc_path(&pin), None, Some(Gid::from_raw(gid)))?;
        }
        fs::chmod(proc_path(&pin), Mode::from_raw_mode(mode))?;
        self.recheck(target, &dir, &pin)?;
        let listener = Listener {
            tree: self,
            target,
            dir,
            pin,
            fd,
        };
        net::listen(&listener.fd, 1)?;
        Ok(listener)
    }
}

fn address(dir: &OwnedFd, target: Target) -> Result<SocketAddrUnix> {
    Ok(SocketAddrUnix::new(
        proc_path(dir).join(target.name()).as_path(),
    )?)
}

fn leaf(dir: &OwnedFd, target: Target) -> rustix::io::Result<OwnedFd> {
    fs::openat2(
        dir,
        target.name(),
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        BELOW,
    )
}

pub(in super::super::super) struct Listener {
    tree: Tree,
    target: Target,
    dir: OwnedFd,
    pin: OwnedFd,
    pub(super) fd: OwnedFd,
}

impl Listener {
    pub(in super::super::super) fn accept_verified<T>(
        &self,
        by: Instant,
        authenticate: impl Fn(&OwnedFd) -> Result<T>,
    ) -> Result<(OwnedFd, T)> {
        super::super::super::accept_enrolled(&self.fd, by, |fd| {
            self.tree.recheck(self.target, &self.dir, &self.pin)?;
            sockopt::set_socket_passcred(fd, true)?;
            authenticate(fd)
        })
    }

    pub(in super::super::super) fn root_peer(&self, socket: &OwnedFd) -> Result<LivePeer> {
        self.tree.root_peer(socket)
    }

    pub(super) fn accept(&self) -> Result<OwnedFd> {
        self.tree.recheck(self.target, &self.dir, &self.pin)?;
        let fd = net::accept_with(&self.fd, FLAGS)?;
        sockopt::set_socket_passcred(&fd, true)?;
        ensure!(sockopt::socket_passcred(&fd)?, UNCONFIRMED);
        Ok(fd)
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        if self.tree.recheck(self.target, &self.dir, &self.pin).is_ok() {
            let _ = fs::unlinkat(&self.dir, self.target.name(), AtFlags::empty());
        }
    }
}
