//! Root-controlled runtime names. Keep the whole walk live across connect/bind.
#![forbid(unsafe_code)]

use super::{Endpoint, UNCONFIRMED};
use anyhow::{Result, ensure};
use rustix::{
    fs::{self, AtFlags, FileType, FlockOperation, Mode, OFlags, ResolveFlags, StatxFlags},
    io::Errno,
    net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType, sockopt},
};
use std::{
    os::fd::{AsRawFd, OwnedFd},
    path::PathBuf,
    time::Instant,
};

const LEAF: &str = "manager.sock";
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

pub(super) struct Tree {
    root: OwnedFd,
    #[cfg(test)]
    fixture: bool,
}

impl Tree {
    pub(super) fn installed() -> Result<Self> {
        Ok(Self {
            root: fs::open("/", DIR, Mode::empty())?,
            #[cfg(test)]
            fixture: false,
        })
    }

    #[cfg(test)]
    pub(super) fn fixture(root: &std::path::Path) -> Result<Self> {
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

    fn check(&self, fd: &OwnedFd, kind: FileType, mode: Option<u32>) -> Result<()> {
        let st = fs::fstat(fd)?;
        ensure!(
            (st.st_uid, st.st_gid) == self.owner()
                && FileType::from_raw_mode(st.st_mode) == kind
                && mode.map_or(st.st_mode & 0o022 == 0, |m| st.st_mode & 0o7777 == m)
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

    fn directory(&self, endpoint: Endpoint, create: bool) -> Result<OwnedFd> {
        self.check(&self.root, FileType::Directory, None)?;
        let mut dir = fs::openat(&self.root, "run", DIR, Mode::empty())?;
        self.check(&dir, FileType::Directory, None)?;
        let separate = identity(&dir)?.0 != identity(&self.root)?.0;
        #[cfg(test)]
        let separate = separate || self.fixture;
        ensure!(separate, UNCONFIRMED);
        for (name, mode) in [
            ("arxcovo", 0o755),
            ("installed", 0o755),
            (endpoint.directory(), 0o700),
        ] {
            let created = if create {
                match fs::mkdirat(&dir, name, Mode::from_raw_mode(mode)) {
                    Ok(()) => true,
                    Err(Errno::EXIST) => false,
                    Err(error) => return Err(error.into()),
                }
            } else {
                false
            };
            dir = fs::openat2(&dir, name, DIR, Mode::empty(), BELOW)?;
            if created {
                fs::fchmod(&dir, Mode::from_raw_mode(mode))?;
            }
            self.check(&dir, FileType::Directory, Some(mode))?;
        }
        Ok(dir)
    }

    fn pin(&self, dir: &OwnedFd) -> Result<OwnedFd> {
        let fd = leaf(dir)?;
        self.check(&fd, FileType::Socket, Some(0o600))?;
        Ok(fd)
    }

    fn recheck(&self, endpoint: Endpoint, dir: &OwnedFd, pin: &OwnedFd) -> Result<()> {
        let current = self.directory(endpoint, false)?;
        ensure!(
            identity(&current)? == identity(dir)?
                && identity(&self.pin(&current)?)? == identity(pin)?,
            UNCONFIRMED
        );
        Ok(())
    }

    pub(super) fn connect(&self, endpoint: Endpoint, by: Instant) -> Result<OwnedFd> {
        ensure!(Instant::now() < by, UNCONFIRMED);
        let dir = self.directory(endpoint, false)?;
        let pin = self.pin(&dir)?;
        let fd = socket()?;
        // AF_UNIX reports a full backlog synchronously (EAGAIN). Never retry.
        net::connect(&fd, &address(&dir)?)?;
        self.recheck(endpoint, &dir, &pin)?;
        ensure!(Instant::now() < by, UNCONFIRMED);
        Ok(fd)
    }

    pub(super) fn listen(self, endpoint: Endpoint) -> Result<Listener> {
        let dir = self.directory(endpoint, true)?;
        fs::flock(&dir, FlockOperation::NonBlockingLockExclusive)?;
        let addr = address(&dir)?;
        match leaf(&dir) {
            Ok(pin) => {
                self.check(&pin, FileType::Socket, Some(0o600))?;
                ensure!(
                    net::connect(socket()?, &addr) == Err(Errno::CONNREFUSED),
                    UNCONFIRMED
                );
                self.recheck(endpoint, &dir, &pin)?;
                fs::unlinkat(&dir, LEAF, AtFlags::empty())?;
            }
            Err(Errno::NOENT) => {}
            Err(error) => return Err(error.into()),
        }
        let fd = socket()?;
        net::bind(&fd, &addr)?;
        let pin = leaf(&dir)?;
        fs::chmod(proc_path(&pin), Mode::from_raw_mode(0o600))?;
        self.recheck(endpoint, &dir, &pin)?;
        let listener = Listener {
            tree: self,
            endpoint,
            dir,
            pin,
            fd,
        };
        net::listen(&listener.fd, 1)?;
        Ok(listener)
    }
}

fn address(dir: &OwnedFd) -> Result<SocketAddrUnix> {
    Ok(SocketAddrUnix::new(proc_path(dir).join(LEAF).as_path())?)
}

fn leaf(dir: &OwnedFd) -> rustix::io::Result<OwnedFd> {
    fs::openat2(
        dir,
        LEAF,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        BELOW,
    )
}

pub(super) struct Listener {
    tree: Tree,
    endpoint: Endpoint,
    dir: OwnedFd,
    pin: OwnedFd,
    pub(super) fd: OwnedFd,
}

impl Listener {
    pub(super) fn accept(&self) -> Result<OwnedFd> {
        self.tree.recheck(self.endpoint, &self.dir, &self.pin)?;
        let fd = net::accept_with(&self.fd, FLAGS)?;
        sockopt::set_socket_passcred(&fd, true)?;
        ensure!(sockopt::socket_passcred(&fd)?, UNCONFIRMED);
        Ok(fd)
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        if self
            .tree
            .recheck(self.endpoint, &self.dir, &self.pin)
            .is_ok()
        {
            let _ = fs::unlinkat(&self.dir, LEAF, AtFlags::empty());
        }
    }
}
