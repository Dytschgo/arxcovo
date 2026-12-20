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
/// Only for opening an existing `/run/arxcovo`, always with `same_superblock`.
const RUNTIME: ResolveFlags = ResolveFlags::BENEATH.union(ResolveFlags::NO_SYMLINKS);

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

/// A bind mount keeps its filesystem's device number. Every other filesystem,
/// including a separate tmpfs, has its own.
fn same_superblock(parent: &OwnedFd, dir: &OwnedFd) -> Result<()> {
    ensure!(
        fs::fstat(parent)?.st_dev == fs::fstat(dir)?.st_dev,
        UNCONFIRMED
    );
    Ok(())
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

    /// The `run -> arxcovo` hop. `RuntimeDirectory=arxcovo` makes systemd bind
    /// that directory onto itself in the daemon's private mount namespace, so
    /// opening it may cross a mount but never leave the `/run` filesystem.
    /// Creation happens in the host namespace and may not cross any mount.
    fn runtime(&self, run: &OwnedFd, name: &str, create: bool) -> Result<OwnedFd> {
        let gid = self.owner().1;
        if create {
            return self.child(run, name, 0o755, gid, true);
        }
        let dir = fs::openat2(run, name, DIR | OFlags::PATH, Mode::empty(), RUNTIME)?;
        same_superblock(run, &dir)?;
        self.check(&dir, FileType::Directory, gid, Some(0o755))?;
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
        let arxcovo = self.runtime(&run, "arxcovo", create)?;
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
        let fd = leaf(dir, target.name())?;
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
        match leaf(&dir, target.name()) {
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
        let pin = leaf(&dir, target.name())?;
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

fn leaf(dir: &OwnedFd, name: &str) -> rustix::io::Result<OwnedFd> {
    fs::openat2(
        dir,
        name,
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

#[cfg(test)]
mod tests {
    //! Mount boundaries here are real and need no root. `/proc` and `/run` are
    //! other filesystems mounted below `/`. A second mount namespace gives the
    //! same files a different mount ID, as systemd's bind mount does.
    use super::*;
    use std::{
        fmt::Debug,
        io::{Read, Write},
        os::unix::fs::{PermissionsExt, symlink},
        path::Path,
        process::{Child, Command, Stdio},
        time::Duration,
    };

    const TARGET: Target = Target::Direct(Endpoint::P0);

    fn open(path: &Path) -> Result<OwnedFd> {
        Ok(fs::open(path, DIR, Mode::empty())?)
    }

    fn slash() -> Result<OwnedFd> {
        open(Path::new("/"))
    }

    fn device(fd: &OwnedFd) -> Result<u64> {
        Ok(fs::fstat(fd)?.st_dev)
    }

    /// The kernel refused, rather than one of our own checks.
    fn errno<T: Debug>(result: Result<T>) -> Option<Errno> {
        result.unwrap_err().downcast_ref::<Errno>().copied()
    }

    fn mode(path: &Path, value: u32) -> Result<()> {
        Ok(std::fs::set_permissions(
            path,
            std::fs::Permissions::from_mode(value),
        )?)
    }

    fn fixture() -> Result<tempfile::TempDir> {
        let temp = tempfile::tempdir()?;
        mode(temp.path(), 0o700)?;
        std::fs::create_dir(temp.path().join("run"))?;
        mode(&temp.path().join("run"), 0o755)?;
        Ok(temp)
    }

    /// A process in its own mount namespace. It exits when its stdin closes.
    struct Namespace(Child);

    impl Namespace {
        fn new() -> Result<Self> {
            // Creating both namespaces together needs no privilege. Ubuntu
            // withholds later capabilities, so ask for no mapping or mount.
            let mut child = Command::new("unshare")
                .args(["--user", "--mount", "--propagation", "unchanged", "cat"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?;
            // An echo proves `cat` runs, and so that the namespace exists.
            child.stdin.as_mut().unwrap().write_all(b"x")?;
            child.stdout.as_mut().unwrap().read_exact(&mut [0])?;
            Ok(Self(child))
        }

        fn path(&self, path: &Path) -> Result<PathBuf> {
            Ok(PathBuf::from(format!("/proc/{}/root", self.0.id())).join(path.strip_prefix("/")?))
        }
    }

    impl Drop for Namespace {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn runtime_hop_refuses_a_foreign_filesystem_the_kernel_would_open() -> Result<()> {
        let root = slash()?;
        let tree = Tree::installed()?;
        for name in ["proc", "run"] {
            // Without NO_XDEV the kernel crosses this mount.
            let foreign = fs::openat2(&root, name, DIR | OFlags::PATH, Mode::empty(), RUNTIME)?;
            assert_ne!(identity(&foreign)?.0, identity(&root)?.0);
            assert_ne!(device(&foreign)?, device(&root)?);
            assert!(same_superblock(&root, &foreign).is_err());
            let refused = tree.runtime(&root, name, false);
            assert!(refused.is_err());
            assert_eq!(errno(refused), None);
        }
        // `/run` has the exact type, owner, mode and ACLs that the hop wants.
        // Its device number is the only thing left to refuse it.
        let run = open(Path::new("/run"))?;
        tree.check(&run, FileType::Directory, 0, Some(0o755))?;
        Ok(())
    }

    #[test]
    fn creating_the_runtime_directory_still_refuses_every_mount_crossing() -> Result<()> {
        let root = slash()?;
        let tree = Tree::installed()?;
        for name in ["proc", "run"] {
            assert_eq!(errno(tree.runtime(&root, name, true)), Some(Errno::XDEV));
        }
        Ok(())
    }

    #[test]
    fn steps_below_the_runtime_directory_still_refuse_every_mount_crossing() -> Result<()> {
        let root = slash()?;
        let tree = Tree::installed()?;
        for name in ["proc", "run"] {
            for create in [false, true] {
                assert_eq!(
                    errno(tree.child(&root, name, 0o755, 0, create)),
                    Some(Errno::XDEV)
                );
            }
            assert_eq!(leaf(&root, name).unwrap_err(), Errno::XDEV);
        }
        Ok(())
    }

    #[test]
    fn runtime_hop_refuses_symlinks_and_wrong_modes() -> Result<()> {
        assert_eq!(RUNTIME, ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS);
        assert_eq!(BELOW, RUNTIME | ResolveFlags::NO_XDEV);
        let temp = fixture()?;
        let tree = Tree::fixture(temp.path())?;
        let path = temp.path().join("run");
        let run = open(&path)?;
        let made = tree.runtime(&run, "arxcovo", true)?;
        let found = tree.runtime(&run, "arxcovo", false)?;
        assert_eq!(identity(&found)?, identity(&made)?);

        mode(&path.join("arxcovo"), 0o775)?;
        assert!(tree.runtime(&run, "arxcovo", false).is_err());
        mode(&path.join("arxcovo"), 0o755)?;

        std::fs::rename(path.join("arxcovo"), path.join("moved"))?;
        symlink("moved", path.join("arxcovo"))?;
        for create in [false, true] {
            let refused = errno(tree.runtime(&run, "arxcovo", create));
            assert!(matches!(refused, Some(Errno::LOOP | Errno::NOTDIR)));
        }
        Ok(())
    }

    #[test]
    fn another_mount_of_the_same_filesystem_is_accepted_but_stays_pinned() -> Result<()> {
        let temp = fixture()?;
        let here = Tree::fixture(temp.path())?;
        let _listener = Tree::fixture(temp.path())?.listen(TARGET)?;
        let namespace = Namespace::new()?;
        let there = Tree::fixture(&namespace.path(temp.path())?)?;

        // The same inode on the same filesystem, reached through another mount.
        let run = open(&temp.path().join("run"))?;
        let other = open(&namespace.path(&temp.path().join("run"))?)?;
        assert_ne!(identity(&run)?.0, identity(&other)?.0);
        assert_eq!(identity(&run)?.1, identity(&other)?.1);
        let arxcovo = there.runtime(&other, "arxcovo", false)?;
        assert_ne!(identity(&run)?.0, identity(&arxcovo)?.0);
        same_superblock(&run, &arxcovo)?;

        // Each walk matches itself. Neither the directory nor the socket may
        // come from the other mount, though both name the same files.
        let dir = here.directory(TARGET, false)?;
        let pin = here.pin(TARGET, &dir)?;
        let other_dir = there.directory(TARGET, false)?;
        let other_pin = there.pin(TARGET, &other_dir)?;
        assert_eq!(identity(&dir)?.1, identity(&other_dir)?.1);
        assert_eq!(identity(&pin)?.1, identity(&other_pin)?.1);
        here.recheck(TARGET, &dir, &pin)?;
        there.recheck(TARGET, &other_dir, &other_pin)?;
        assert!(here.recheck(TARGET, &other_dir, &pin).is_err());
        assert!(here.recheck(TARGET, &dir, &other_pin).is_err());
        assert!(there.recheck(TARGET, &dir, &other_pin).is_err());
        assert!(there.recheck(TARGET, &other_dir, &pin).is_err());
        there.connect(TARGET, Instant::now() + Duration::from_secs(5))?;
        Ok(())
    }

    #[test]
    fn recheck_refuses_a_replaced_directory_on_the_same_mount() -> Result<()> {
        let temp = fixture()?;
        let tree = Tree::fixture(temp.path())?;
        let _listener = Tree::fixture(temp.path())?.listen(TARGET)?;
        let dir = tree.directory(TARGET, false)?;
        let pin = tree.pin(TARGET, &dir)?;
        tree.recheck(TARGET, &dir, &pin)?;
        let arxcovo = temp.path().join("run/arxcovo");
        std::fs::rename(&arxcovo, temp.path().join("run/moved"))?;
        let _replacement = Tree::fixture(temp.path())?.listen(TARGET)?;
        let current = tree.directory(TARGET, false)?;
        assert_eq!(identity(&current)?.0, identity(&dir)?.0);
        assert_ne!(identity(&current)?.1, identity(&dir)?.1);
        assert!(tree.recheck(TARGET, &dir, &pin).is_err());
        Ok(())
    }
}
