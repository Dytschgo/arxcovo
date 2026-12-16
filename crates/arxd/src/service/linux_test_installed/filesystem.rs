//! Descriptor-bound filesystem custody for the installed TEST listener and enrollment.
#![forbid(unsafe_code)]

use super::actor::{ENROLLMENT_FILE, ENROLLMENT_LEN};
use anyhow::{Context, Result, ensure};
use rustix::{
    fs::{self, AtFlags, FileType, FlockOperation, Mode, OFlags, StatxFlags, XattrFlags},
    io::Errno,
};
use std::{
    ffi::CStr,
    fs::File,
    io::Write,
    os::{fd::AsRawFd, unix::net::UnixListener},
    path::{Component, Path, PathBuf},
};

const ACCESS: &CStr = c"system.posix_acl_access";
const DEFAULT: &CStr = c"system.posix_acl_default";
const SOCKET: &str = "actor.sock";
/// ADR 0101 M1: the root-only registration directory and socket under `installed/`.
const REGISTRATION: &str = "registration";
const LAUNCH_SOCKET: &str = "launch.sock";
const DIR: OFlags = OFlags::RDONLY.union(OFlags::DIRECTORY);
const PIN: OFlags = OFlags::PATH;
const NO_FOLLOW: OFlags = OFlags::NOFOLLOW.union(OFlags::CLOEXEC);

#[derive(Clone, Copy, Eq, PartialEq)]
struct Identity {
    mount: u64,
    device: (u32, u32),
    inode: u64,
}

fn identity(file: &File) -> Result<Identity> {
    let stat = fs::statx(
        file,
        "",
        AtFlags::EMPTY_PATH,
        StatxFlags::INO | StatxFlags::MNT_ID,
    )?;
    let mask = StatxFlags::from_bits_retain(stat.stx_mask);
    ensure!(
        mask.contains(StatxFlags::INO | StatxFlags::MNT_ID)
            && stat.stx_mnt_id != 0
            && stat.stx_ino != 0,
        "missing inode or mount identity"
    );
    Ok(Identity {
        mount: stat.stx_mnt_id,
        device: (stat.stx_dev_major, stat.stx_dev_minor),
        inode: stat.stx_ino,
    })
}

pub(super) fn same_name(parent: &File, name: &str, held: &File) -> Result<()> {
    let named = open(parent, name, PIN)?;
    let held_id = identity(held)?;
    ensure!(
        identity(&named)? == held_id && identity(parent)?.mount == held_id.mount,
        "listener or enrollment name changed"
    );
    Ok(())
}

fn open(parent: &File, name: &str, flags: OFlags) -> Result<File> {
    Ok(fs::openat(parent, name, flags | NO_FOLLOW, Mode::empty())?.into())
}

fn proc_name(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

fn require_type(file: &File, kind: FileType, ids: (u32, u32), mode: u32) -> Result<()> {
    let info = fs::fstat(file)?;
    ensure!(
        FileType::from_raw_mode(info.st_mode) == kind
            && (info.st_uid, info.st_gid) == ids
            && info.st_mode & 0o7777 == mode
            && (kind == FileType::Directory || info.st_nlink == 1),
        "unexpected protected filesystem metadata"
    );
    Ok(())
}

fn require_absent(
    probe: impl FnOnce() -> Result<usize, Errno>,
    reason: &'static str,
) -> Result<()> {
    ensure!(probe() == Err(Errno::NODATA), reason);
    Ok(())
}

fn unlink(directory: &File, name: &str) -> Result<()> {
    fs::unlinkat(directory, name, AtFlags::empty()).with_context(|| format!("unlink {name}"))
}

fn sync(directory: &File, what: &str) -> Result<()> {
    directory.sync_all().with_context(|| format!("sync {what}"))
}

/// The exact leaf's unlink, then every parent sync in order. The first failure is returned
/// and nothing after it is claimed.
fn retire_steps(
    unlink: impl FnOnce() -> Result<()>,
    syncs: [&dyn Fn() -> Result<()>; 2],
) -> Result<()> {
    unlink()?;
    for sync in syncs {
        sync()?;
    }
    Ok(())
}

fn require_ungranted_dir(file: &File) -> Result<()> {
    for name in [ACCESS, DEFAULT] {
        require_absent(|| fs::fgetxattr_query(file, name), "protected ancestry ACL")?;
    }
    Ok(())
}

fn require_root_ancestor(file: &File) -> Result<()> {
    let info = fs::fstat(file)?;
    ensure!(
        FileType::from_raw_mode(info.st_mode) == FileType::Directory
            && (info.st_uid, info.st_gid) == (0, 0)
            && info.st_mode & 0o022 == 0,
        "listener ancestry is not root controlled"
    );
    require_ungranted_dir(file)
}

pub(super) fn root_ancestry(path: &Path) -> Result<Vec<File>> {
    ensure!(path.is_absolute(), "protected path is not absolute");
    let root: File = fs::open("/", DIR | NO_FOLLOW, Mode::empty())?.into();
    require_root_ancestor(&root)?;
    let mut chain = vec![root];
    for part in path.components().skip(1) {
        let Component::Normal(part) = part else {
            anyhow::bail!("invalid protected directory component");
        };
        let current = fs::openat(
            chain.last().context("missing filesystem root")?,
            part,
            DIR | NO_FOLLOW,
            Mode::empty(),
        )?
        .into();
        require_root_ancestor(&current)?;
        chain.push(current);
    }
    Ok(chain)
}

#[derive(Clone, Copy)]
enum Acl {
    Record,
    Directory,
    Socket,
}

impl Acl {
    fn entries(self, owner: u32) -> [u8; 44] {
        let (user, named): (u16, u16) = match self {
            Self::Record => (4, 4),
            Self::Directory => (7, 1),
            Self::Socket => (6, 2),
        };
        let mut bytes = [0; 44];
        bytes[..4].copy_from_slice(&2_u32.to_le_bytes());
        let undefined = u32::MAX;
        for (dst, (tag, perm, id)) in bytes[4..].chunks_exact_mut(8).zip([
            (0x01_u16, user, undefined),
            (0x02, named, owner),
            (0x04, 0, undefined),
            (0x10, named, undefined),
            (0x20, 0, undefined),
        ]) {
            dst[..2].copy_from_slice(&tag.to_le_bytes());
            dst[2..4].copy_from_slice(&perm.to_le_bytes());
            dst[4..].copy_from_slice(&id.to_le_bytes());
        }
        bytes
    }

    fn mode(self) -> u32 {
        match self {
            Self::Record => 0o440,
            Self::Directory => 0o710,
            Self::Socket => 0o620,
        }
    }

    fn verify(self, file: &File, ids: (u32, u32), owner: u32) -> Result<()> {
        let kind = match self {
            Self::Record => FileType::RegularFile,
            Self::Directory => FileType::Directory,
            Self::Socket => FileType::Socket,
        };
        require_type(file, kind, ids, self.mode())?;
        let mut buf = [0; 45];
        let read = if matches!(self, Self::Socket) {
            // Linux fgetxattr rejects O_PATH. The procfs link addresses the held
            // socket inode, including across a rename of the public name.
            fs::getxattr(proc_name(file), ACCESS, &mut buf[..])?
        } else {
            fs::fgetxattr(file, ACCESS, &mut buf[..])?
        };
        ensure!(
            buf.get(..read) == Some(&self.entries(owner)[..]),
            "protected ACL shape"
        );
        if matches!(self, Self::Directory) {
            require_absent(
                || fs::fgetxattr_query(file, DEFAULT),
                "listener default ACL",
            )?;
        }
        Ok(())
    }

    fn apply(self, file: &File, ids: (u32, u32), owner: u32) -> Result<()> {
        let bytes = self.entries(owner);
        if matches!(self, Self::Socket) {
            fs::setxattr(proc_name(file), ACCESS, &bytes, XattrFlags::empty())?;
        } else {
            fs::fsetxattr(file, ACCESS, &bytes, XattrFlags::empty())?;
        }
        self.verify(file, ids, owner)
    }
}

/// The exact `system.posix_acl_access` bytes of a published enrollment record for the
/// enrolled `owner` UID (the B2 service witness compares them independently).
pub(crate) fn record_acl(owner: u32) -> [u8; 44] {
    Acl::Record.entries(owner)
}

pub(super) fn verify_ancestry(path: &Path, held: &[File]) -> Result<()> {
    let named = root_ancestry(path)?;
    ensure!(
        held.len() == named.len(),
        "filesystem ancestry length changed"
    );
    for (held, named) in held.iter().zip(&named) {
        ensure!(
            identity(held)? == identity(named)?,
            "filesystem ancestry changed"
        );
    }
    Ok(())
}

pub(super) struct OwnerRuntime {
    installed_path: Option<PathBuf>,
    installed: Vec<File>,
    directory: File,
    owner: (u32, u32),
}

impl OwnerRuntime {
    pub(super) fn open(path: &Path, owner: (u32, u32)) -> Result<Self> {
        ensure!(
            path.file_name().is_some_and(|leaf| leaf == "runtime"),
            "owner runtime name"
        );
        let installed_path = path.parent().context("owner runtime parent")?.to_path_buf();
        let installed = root_ancestry(&installed_path)?;
        Self::pin(Some(installed_path), installed, owner)
    }

    #[cfg(test)]
    pub(super) fn fixture(path: &Path, owner: (u32, u32)) -> Result<Self> {
        ensure!(
            path.file_name().is_some_and(|leaf| leaf == "runtime"),
            "owner runtime name"
        );
        let parent = path.parent().context("owner runtime parent")?;
        let installed = vec![fs::open(parent, DIR | NO_FOLLOW, Mode::empty())?.into()];
        Self::pin(None, installed, owner)
    }

    fn pin(
        installed_path: Option<PathBuf>,
        installed: Vec<File>,
        owner: (u32, u32),
    ) -> Result<Self> {
        let directory = open(
            installed.last().context("owner runtime parent")?,
            "runtime",
            DIR,
        )?;
        let pin = Self {
            installed_path,
            installed,
            directory,
            owner,
        };
        pin.verify()?;
        Ok(pin)
    }

    fn verify(&self) -> Result<()> {
        if let Some(path) = &self.installed_path {
            verify_ancestry(path, &self.installed)?;
        }
        let parent = self.installed.last().context("owner runtime parent")?;
        same_name(parent, "runtime", &self.directory)?;
        require_type(&self.directory, FileType::Directory, self.owner, 0o700)?;
        require_ungranted_dir(&self.directory)
    }

    pub(super) fn publish_handoff(&self, name: &str, bytes: &[u8]) -> Result<()> {
        self.verify()?;
        let mut file: File = fs::openat(
            &self.directory,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | NO_FOLLOW,
            Mode::RUSR,
        )?
        .into();
        require_type(&file, FileType::RegularFile, self.owner, 0o400)?;
        same_name(&self.directory, name, &file)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        self.directory.sync_all()?;
        self.verify()
    }
}

pub(super) struct PublishedEnrollment {
    pin: File,
    bytes: [u8; ENROLLMENT_LEN],
}

impl PublishedEnrollment {
    /// A duplicate of the published record's pinned inode.
    pub(super) fn pin(&self) -> Result<std::os::fd::OwnedFd> {
        Ok(self.pin.try_clone()?.into())
    }

    /// The exact bytes `publish` wrote.
    pub(super) fn bytes(&self) -> [u8; ENROLLMENT_LEN] {
        self.bytes
    }
}

pub(super) struct ListenerCustody {
    ancestry: Vec<File>,
    installed: File,
    parent: File,
    leaf: Option<File>,
    /// The registration directory and `launch.sock` pin, held under the same lock.
    registration: Option<(File, File)>,
    export: Option<(File, File)>,
    ids: (u32, u32),
    owner: u32,
    origin_mode: Option<u32>,
    base_path: Option<PathBuf>,
    #[cfg(test)]
    check_fixture_umask: bool,
    // Drop the lock after the held pathname and directory descriptions.
    _lock: File,
}

impl ListenerCustody {
    pub(super) fn installed(base: &Path, state: &Path, owner: (u32, u32)) -> Result<Self> {
        ensure!(
            owner.0 != 0 && owner.0 != u32::MAX && owner.1 != 0,
            "listener owner"
        );
        let lock_chain = root_ancestry(state)?;
        let custody = Self::open(
            || root_ancestry(base),
            lock_chain
                .last()
                .context("missing installation state directory")?,
            (0, 0),
            owner,
            Some(base),
        )?;
        verify_ancestry(state, &lock_chain)?;
        Ok(custody)
    }

    #[cfg(test)]
    pub(super) fn fixture(base: &Path, owner: (u32, u32)) -> Result<Self> {
        let directory: File = fs::open(base, DIR | NO_FOLLOW, Mode::empty())?.into();
        let ids = (
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
        );
        Self::open(
            || Ok(vec![directory.try_clone()?]),
            &directory,
            ids,
            owner,
            None,
        )
    }

    fn open(
        open_ancestry: impl FnOnce() -> Result<Vec<File>>,
        state: &File,
        ids: (u32, u32),
        owner: (u32, u32),
        base_path: Option<&Path>,
    ) -> Result<Self> {
        let lock: File = fs::openat(
            state,
            "actor-listeners.lock",
            OFlags::RDWR | OFlags::CREATE | OFlags::NONBLOCK | NO_FOLLOW,
            Mode::RUSR | Mode::WUSR,
        )?
        .into();
        require_type(&lock, FileType::RegularFile, ids, 0o600)?;
        require_absent(
            || fs::fgetxattr_query(&lock, ACCESS),
            "installation lock ACL",
        )?;
        fs::flock(&lock, FlockOperation::NonBlockingLockExclusive)?;
        same_name(state, "actor-listeners.lock", &lock)?;

        let ancestry = open_ancestry()?;
        let base = ancestry.last().context("missing installed listener base")?;
        // The private manager provisions the owner runtime before the service starts.
        // The fixture has no manager and prepares its private temporary directory here.
        let installed = if base_path.is_none() {
            match fs::mkdirat(base, "installed", Mode::RWXU) {
                Ok(()) => {
                    let dir = open(base, "installed", DIR)?;
                    fs::fchmod(&dir, Mode::from_raw_mode(0o755))?;
                    fs::mkdirat(&dir, "runtime", Mode::RWXU)?;
                    dir
                }
                Err(Errno::EXIST) => open(base, "installed", DIR)?,
                Err(error) => return Err(error.into()),
            }
        } else {
            open(base, "installed", DIR)?
        };
        same_name(base, "installed", &installed)?;
        require_type(&installed, FileType::Directory, ids, 0o755)?;
        require_ungranted_dir(&installed)?;
        let runtime = open(&installed, "runtime", PIN)?;
        let runtime_ids = if base_path.is_some() { owner } else { ids };
        require_type(&runtime, FileType::Directory, runtime_ids, 0o700)?;
        same_name(&installed, "runtime", &runtime)?;

        let created = match fs::mkdirat(&installed, "service", Mode::RWXU) {
            Ok(()) => true,
            Err(Errno::EXIST) => false,
            Err(error) => return Err(error.into()),
        };
        let parent = open(&installed, "service", DIR)?;
        same_name(&installed, "service", &parent)?;
        if created {
            require_type(&parent, FileType::Directory, ids, 0o700)?;
            require_ungranted_dir(&parent)?;
            Acl::Directory.apply(&parent, ids, owner.0)?;
            parent.sync_all()?;
            installed.sync_all()?;
        }
        Acl::Directory.verify(&parent, ids, owner.0)?;
        Ok(Self {
            _lock: lock,
            ancestry,
            installed,
            parent,
            leaf: None,
            registration: None,
            export: None,
            ids,
            owner: owner.0,
            origin_mode: None,
            base_path: base_path.map(Path::to_path_buf),
            #[cfg(test)]
            check_fixture_umask: false,
        })
    }

    fn verify_parent(&self) -> Result<()> {
        if let Some(path) = &self.base_path {
            verify_ancestry(path, &self.ancestry)?;
        }
        let base = self.ancestry.last().context("missing listener ancestry")?;
        same_name(base, "installed", &self.installed)?;
        require_type(&self.installed, FileType::Directory, self.ids, 0o755)?;
        require_ungranted_dir(&self.installed)?;
        same_name(&self.installed, "service", &self.parent)?;
        Acl::Directory.verify(&self.parent, self.ids, self.owner)
    }

    /// Binds `service/actor.sock`. `SO_PASSCRED` is armed and read back before `listen`, so
    /// every accepted lane inherits it before any byte can be queued (ADR 0101 A).
    pub(super) fn bind(&mut self) -> Result<UnixListener> {
        use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType, sockopt};
        self.verify_parent()?;
        ensure!(self.leaf.is_none(), "listener already bound");
        let socket = net::socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )?;
        sockopt::set_socket_passcred(&socket, true)?;
        ensure!(
            sockopt::socket_passcred(&socket)?,
            "actor listener SO_PASSCRED"
        );
        // bind fails on every preexisting leaf, including a same-shape stale socket.
        let path = proc_name(&self.parent).join(SOCKET);
        net::bind(&socket, &SocketAddrUnix::new(path.as_path())?)?;
        net::listen(&socket, 128)?;
        let listener = UnixListener::from(socket);
        let pin = open(&self.parent, SOCKET, PIN)?;
        same_name(&self.parent, SOCKET, &pin)?;
        // A 0077 umask leaves traversal closed until the final socket ACL is applied.
        let mode = fs::fstat(&pin)?.st_mode & 0o7777;
        let private = mode & 0o077 == 0;
        #[cfg(test)]
        let private = private || (self.base_path.is_none() && !self.check_fixture_umask);
        ensure!(private, "listener bound without private umask");
        require_type(&pin, FileType::Socket, self.ids, mode)?;
        self.leaf = Some(pin);
        self.origin_mode = Some(mode);
        let pin = self.leaf.as_ref().context("missing new listener pin")?;
        Acl::Socket.apply(pin, self.ids, self.owner)?;
        self.origin_mode = None;
        same_name(&self.parent, SOCKET, pin)?;
        self.parent.sync_all()?;
        listener.set_nonblocking(true)?;
        Ok(listener)
    }

    // Reached only through the closed C2 launch gate.
    #[cfg_attr(not(test), allow(dead_code))]
    /// Binds the root-only registration listener `installed/registration/launch.sock`
    /// (ADR 0101 M1, D2-2 C2) under this custody's installation lock: a `0700` directory
    /// and `0600` `SOCK_SEQPACKET` socket owned by the service IDs, with no ACL, armed with
    /// `SO_PASSCRED` before `listen` and a backlog of one. A preexisting leaf is never
    /// reclaimed: `bind` fails on it.
    pub(super) fn bind_registration(&mut self) -> Result<std::os::fd::OwnedFd> {
        self.bind_private(REGISTRATION, LAUNCH_SOCKET, false)
    }

    pub(super) fn bind_export(&mut self) -> Result<std::os::fd::OwnedFd> {
        self.bind_private("guest-export", "facts.sock", true)
    }

    fn bind_private(
        &mut self,
        folder: &str,
        name: &str,
        facts: bool,
    ) -> Result<std::os::fd::OwnedFd> {
        use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType, sockopt};
        self.verify_parent()?;
        ensure!(
            if facts {
                self.export.is_none()
            } else {
                self.registration.is_none()
            },
            "registration listener already bound"
        );
        match fs::mkdirat(&self.installed, folder, Mode::RWXU) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(error) => return Err(error.into()),
        }
        let directory = open(&self.installed, folder, DIR)?;
        same_name(&self.installed, folder, &directory)?;
        require_type(&directory, FileType::Directory, self.ids, 0o700)?;
        require_ungranted_dir(&directory)?;
        let socket = net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )?;
        sockopt::set_socket_passcred(&socket, true)?;
        let path = proc_name(&directory).join(name);
        net::bind(&socket, &SocketAddrUnix::new(path.as_path())?)?;
        let pin = open(&directory, name, PIN)?;
        same_name(&directory, name, &pin)?;
        let held = (|| {
            fs::chmod(proc_name(&pin), Mode::from_raw_mode(0o600))?;
            require_type(&pin, FileType::Socket, self.ids, 0o600)?;
            require_absent(
                || fs::getxattr_query(proc_name(&pin), ACCESS),
                "registration socket ACL",
            )?;
            same_name(&directory, name, &pin)?;
            directory.sync_all()?;
            self.installed.sync_all()?;
            ensure!(
                sockopt::socket_passcred(&socket)?,
                "registration SO_PASSCRED"
            );
            net::listen(&socket, 1)?;
            Ok(())
        })();
        if let Err(error) = held {
            // Roll back only the exact leaf this call bound; a failed comparison, unlink or
            // parent sync is an incomplete rollback and travels with the error.
            drop(socket);
            let rollback = same_name(&directory, name, &pin).and_then(|()| {
                retire_steps(
                    || unlink(&directory, name),
                    [&|| sync(&directory, "registration directory"), &|| {
                        sync(&self.installed, "installed directory")
                    }],
                )
            });
            return Err(match rollback {
                Ok(()) => error,
                Err(rollback) => error.context(format!("rollback failed: {rollback:#}")),
            });
        }
        if facts {
            self.export = Some((directory, pin));
        } else {
            self.registration = Some((directory, pin));
        }
        Ok(socket)
    }

    /// Retires `launch.sock` under the lock (ADR 0101 completed stop or failed open): the
    /// ancestry, the held directory and the held socket are revalidated against their pins,
    /// IDs, modes and ACLs, the exact held leaf alone is unlinked, and both parents are
    /// synced. A failed comparison, unlink or sync is an incomplete cleanup and an error;
    /// the pins are kept, so every later retirement refuses too. The caller closes its
    /// listening description first. Idempotent once retired.
    pub(super) fn retire_registration(&mut self) -> Result<()> {
        self.retire_private(REGISTRATION, LAUNCH_SOCKET, false)
    }

    fn retire_private(&mut self, folder: &str, name: &str, facts: bool) -> Result<()> {
        let held = if facts {
            &self.export
        } else {
            &self.registration
        };
        let Some((directory, pin)) = held.as_ref() else {
            return Ok(());
        };
        self.verify_parent()?;
        same_name(&self.installed, folder, directory)?;
        require_type(directory, FileType::Directory, self.ids, 0o700)?;
        require_ungranted_dir(directory)?;
        same_name(directory, name, pin)?;
        require_type(pin, FileType::Socket, self.ids, 0o600)?;
        require_absent(
            || fs::getxattr_query(proc_name(pin), ACCESS),
            "registration socket ACL",
        )?;
        retire_steps(
            || unlink(directory, name),
            [&|| sync(directory, "registration directory"), &|| {
                sync(&self.installed, "installed directory")
            }],
        )?;
        if facts {
            self.export.take();
        } else {
            self.registration.take();
        }
        Ok(())
    }

    /// The caller closes its listening description before cleanup.
    pub(super) fn retire_leaf(&mut self) -> Result<()> {
        self.retire_private("guest-export", "facts.sock", true)?;
        let Some(pin) = self.leaf.as_ref() else {
            return Ok(());
        };
        self.verify_parent()?;
        same_name(&self.parent, SOCKET, pin)?;
        if Acl::Socket.verify(pin, self.ids, self.owner).is_err() {
            let mode = self.origin_mode.context("listener ACL changed")?;
            require_type(pin, FileType::Socket, self.ids, mode)?;
            require_absent(
                || fs::getxattr_query(proc_name(pin), ACCESS),
                "unpublished listener ACL changed",
            )?;
        }
        fs::unlinkat(&self.parent, SOCKET, AtFlags::empty())?;
        self.parent.sync_all()?;
        self.leaf.take();
        Ok(())
    }

    pub(super) fn publish(&self, bytes: &[u8; ENROLLMENT_LEN]) -> Result<PublishedEnrollment> {
        self.verify_parent()?;
        let mut random = [0_u8; 16];
        getrandom::fill(&mut random).map_err(|_| anyhow::anyhow!("record nonce unavailable"))?;
        let name = format!(".owner-enrollment.{}.tmp", hex::encode(random));
        let mut writable: File = fs::openat(
            &self.installed,
            name.as_str(),
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | NO_FOLLOW,
            Mode::RUSR | Mode::WUSR,
        )?
        .into();
        let result = (|| {
            require_type(&writable, FileType::RegularFile, self.ids, 0o600)?;
            writable.write_all(bytes)?;
            Acl::Record.apply(&writable, self.ids, self.owner)?;
            verify_record(&writable, bytes)?;
            writable.sync_all()?;
            same_name(&self.installed, &name, &writable)?;
            fs::renameat(
                &self.installed,
                name.as_str(),
                &self.installed,
                ENROLLMENT_FILE,
            )?;
            self.installed.sync_all()?;
            same_name(&self.installed, ENROLLMENT_FILE, &writable)?;
            let pin = open(
                &self.installed,
                ENROLLMENT_FILE,
                OFlags::RDONLY | OFlags::NONBLOCK,
            )?;
            ensure!(
                identity(&pin)? == identity(&writable)?,
                "published record changed"
            );
            let published = PublishedEnrollment { pin, bytes: *bytes };
            self.verify_enrollment(&published)?;
            Ok(published)
        })();
        if result.is_err() && same_name(&self.installed, &name, &writable).is_ok() {
            let _ = fs::unlinkat(&self.installed, name.as_str(), AtFlags::empty());
        }
        result
    }

    /// A duplicate of the held installed root directory.
    pub(super) fn installed_root(&self) -> Result<std::os::fd::OwnedFd> {
        Ok(self.installed.try_clone()?.into())
    }

    pub(super) fn verify_enrollment(&self, enrollment: &PublishedEnrollment) -> Result<()> {
        self.verify_parent()?;
        let named = open(
            &self.installed,
            ENROLLMENT_FILE,
            OFlags::RDONLY | OFlags::NONBLOCK,
        )?;
        same_name(&self.installed, ENROLLMENT_FILE, &named)?;
        ensure!(
            identity(&named)? == identity(&enrollment.pin)?,
            "enrollment inode substitution"
        );
        Acl::Record.verify(&named, self.ids, self.owner)?;
        verify_record(&named, &enrollment.bytes)
    }
}

fn verify_record(file: &File, bytes: &[u8; ENROLLMENT_LEN]) -> Result<()> {
    ensure!(
        fs::fstat(file)?.st_size == ENROLLMENT_LEN as i64,
        "invalid record size"
    );
    let mut observed = [0; ENROLLMENT_LEN];
    use std::os::unix::fs::FileExt;
    file.read_exact_at(&mut observed, 0)?;
    ensure!(observed == *bytes, "invalid record bytes");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::{fs::MetadataExt, net::UnixStream},
        path::Path,
    };

    fn with_custody(base: &Path) -> ListenerCustody {
        let ids = (
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
        );
        ListenerCustody::fixture(base, ids).unwrap()
    }

    #[test]
    fn exact_acl_and_atomic_publication_distinguish_equal_bytes() {
        let base = tempfile::tempdir().unwrap();
        let mut custody = with_custody(base.path());
        let listener = custody.bind().unwrap();
        let path = base.path().join("installed/service/actor.sock");
        let stream = UnixStream::connect(&path).unwrap();
        drop(stream);
        assert!(ListenerCustody::fixture(base.path(), (custody.owner, custody.ids.1)).is_err());
        let record = [0xaa; ENROLLMENT_LEN];
        let first = custody.publish(&record).unwrap();
        let second = custody.publish(&record).unwrap();
        assert!(custody.verify_enrollment(&first).is_err());
        custody.verify_enrollment(&second).unwrap();
        let named = base.path().join("installed").join(ENROLLMENT_FILE);
        assert_eq!(std::fs::read(named).unwrap(), record);
        drop(listener);
        custody.retire_leaf().unwrap();
        assert!(!path.exists());
        drop(custody);
        assert!(with_custody(base.path()).bind().is_ok());
    }

    fn seqpacket_client(path: &Path) -> std::os::fd::OwnedFd {
        use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
        let client = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        rustix::net::connect(&client, &SocketAddrUnix::new(path).unwrap()).unwrap();
        client
    }

    #[test]
    fn a_registered_pairs_cleanup_retires_launch_sock_and_the_next_bind_succeeds() {
        let base = tempfile::tempdir().unwrap();
        let path = base.path().join("installed/registration/launch.sock");
        let mut custody = with_custody(base.path());
        let listener = custody.bind_registration().unwrap();
        // B1's connection was accepted and the nine records completed.
        let registered = seqpacket_client(&path);
        // Record 9: the registration closes its listener and retires the name under the
        // lock (`Registration::retire_listener`), keeping the registered connection.
        drop(listener);
        custody.retire_registration().unwrap();
        assert!(!path.exists(), "a registered pair leaves no name behind");
        // The pair's cleanup retires again (`Registration::refuse`): already clean.
        custody.retire_registration().unwrap();
        drop(registered);
        // The same custodian binds `launch.sock` again cleanly.
        let rebound = custody.bind_registration().unwrap();
        drop(seqpacket_client(&path));
        drop(rebound);
        custody.retire_registration().unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn a_replaced_leaf_or_a_failed_unlink_or_sync_is_an_explicit_retirement_error() {
        let base = tempfile::tempdir().unwrap();
        let path = base.path().join("installed/registration/launch.sock");
        let mut custody = with_custody(base.path());
        drop(custody.bind_registration().unwrap());
        // Another inode now holds the name: never unlinked, always an error.
        std::fs::remove_file(&path).unwrap();
        let impostor = std::os::unix::net::UnixListener::bind(&path).unwrap();
        assert!(custody.retire_registration().is_err());
        assert!(path.exists(), "the impostor survives");
        assert!(
            custody.retire_registration().is_err(),
            "the pins are kept, so the cleanup stays incomplete"
        );
        drop(impostor);

        let synced = std::cell::Cell::new(false);
        let failed = retire_steps(
            || anyhow::bail!("unlink launch.sock: EROFS"),
            [
                &|| {
                    synced.set(true);
                    Ok(())
                },
                &|| Ok(()),
            ],
        );
        assert!(format!("{:#}", failed.unwrap_err()).contains("unlink launch.sock"));
        assert!(!synced.get(), "nothing is claimed after a failed unlink");
        let failed = retire_steps(
            || Ok(()),
            [&|| Ok(()), &|| {
                Err(anyhow::anyhow!("EIO")).context("sync installed directory")
            }],
        );
        assert!(
            format!("{:#}", failed.unwrap_err()).contains("sync installed directory"),
            "a failed parent sync is an error"
        );
        // The real step names its failure: there is no such leaf to unlink.
        let dir = File::open(base.path().join("installed/registration")).unwrap();
        assert!(
            format!("{:#}", unlink(&dir, "absent.sock").unwrap_err())
                .contains("unlink absent.sock")
        );
    }

    fn socket_identity(path: &Path) -> (u64, u64) {
        use std::os::unix::fs::FileTypeExt;

        let leaf = std::fs::symlink_metadata(path).unwrap();
        assert!(leaf.file_type().is_socket());
        (leaf.dev(), leaf.ino())
    }

    #[test]
    fn crash_before_record_9_preserves_both_socket_inodes_across_refused_binds() {
        let base = tempfile::tempdir().unwrap();
        let actor = base.path().join("installed/service/actor.sock");
        let launch = base.path().join("installed/registration/launch.sock");
        let mut custody = with_custody(base.path());
        let service = custody.bind().unwrap();
        let registration = custody.bind_registration().unwrap();
        let identities = || (socket_identity(&actor), socket_identity(&launch));
        let original = identities();

        // Lose the installation lock while the listener is still live. Even a
        // failed successor's cleanup must leave that listener reachable.
        drop(custody);
        let mut next = with_custody(base.path());
        assert!(next.bind_registration().is_err());
        assert_eq!(identities(), original);
        next.retire_registration().unwrap();
        assert_eq!(identities(), original);
        drop(seqpacket_client(&launch));
        drop(next);

        // Simulate process exit before record 9 without retiring either name.
        drop((registration, service));
        assert_eq!(identities(), original);
        let mut restarted = with_custody(base.path());
        assert!(restarted.bind_registration().is_err());
        assert_eq!(identities(), original);
        assert!(restarted.bind().is_err());
        assert_eq!(identities(), original);
    }

    #[test]
    fn facts_name_is_exclusive_and_removed_by_clean_retirement() {
        use rustix::net::{SocketType, sockopt};
        let base = tempfile::tempdir().unwrap();
        let mut custody = with_custody(base.path());
        let dir = base.path().join("installed/guest-export");
        let leaf = dir.join("facts.sock");
        assert!(!leaf.exists());
        let fd = custody.bind_export().unwrap();
        assert_eq!(sockopt::socket_type(&fd).unwrap(), SocketType::SEQPACKET);
        assert!(sockopt::socket_passcred(&fd).unwrap());
        assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o7777, 0o700);
        assert_eq!(std::fs::metadata(&leaf).unwrap().mode() & 0o7777, 0o600);
        drop(fd);
        custody.retire_leaf().unwrap();
        assert!(!leaf.exists());
        std::fs::write(&leaf, b"foreign").unwrap();
        assert!(custody.bind_export().is_err());
        assert_eq!(std::fs::read(&leaf).unwrap(), b"foreign");
    }

    #[test]
    fn registration_listener_is_root_only_seqpacket_and_never_reclaims_a_leaf() {
        use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, sockopt};
        let base = tempfile::tempdir().unwrap();
        let mut custody = with_custody(base.path());
        let listener = custody.bind_registration().unwrap();
        assert!(
            custody.bind_registration().is_err(),
            "one registration listener"
        );
        assert!(sockopt::socket_passcred(&listener).unwrap());
        assert_eq!(
            sockopt::socket_type(&listener).unwrap(),
            SocketType::SEQPACKET
        );
        let dir = base.path().join("installed/registration");
        let path = dir.join("launch.sock");
        assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o7777, 0o700);
        assert_eq!(
            std::fs::symlink_metadata(&path).unwrap().mode() & 0o7777,
            0o600
        );
        let client = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        rustix::net::connect(&client, &SocketAddrUnix::new(path.as_path()).unwrap()).unwrap();
        let original = socket_identity(&path);
        drop((client, listener));
        // A leftover leaf from a lost custody is never reclaimed.
        drop(custody);
        assert!(path.exists());
        let mut next = with_custody(base.path());
        assert!(next.bind_registration().is_err());
        assert_eq!(socket_identity(&path), original);
        std::fs::remove_file(&path).unwrap();
        let listener = next.bind_registration().unwrap();
        drop(listener);
        next.retire_registration().unwrap();
        assert!(!path.exists());
        next.retire_registration().unwrap();
    }

    #[test]
    fn distinct_enrolled_uid_has_exact_kernel_acls_with_packaged_umask() {
        const HELPER: &str = "ARX_TEST_LISTENER_ACL_SUBPROCESS";
        if std::env::var_os(HELPER).is_none() {
            // umask is process-wide, so set it only in this single-test process.
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    concat!(
                        module_path!(),
                        "::distinct_enrolled_uid_has_exact_kernel_acls_with_packaged_umask"
                    )
                    .split_once("::")
                    .unwrap()
                    .1,
                    "--nocapture",
                ])
                .env(HELPER, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&child.stdout);
            assert!(
                child.status.success() && stdout.contains("1 passed"),
                "{stdout}\n{}",
                String::from_utf8_lossy(&child.stderr)
            );
            return;
        }
        crate::unix_ffi::umask(0o077);
        let base = tempfile::tempdir().unwrap();
        let uid = rustix::process::geteuid().as_raw();
        let gid = rustix::process::getegid().as_raw();
        let enrolled_uid = if uid == 16001 { 16002 } else { 16001 };
        let mut custody = ListenerCustody::fixture(base.path(), (enrolled_uid, gid)).unwrap();
        custody.check_fixture_umask = true;
        let listener = custody.bind().unwrap();
        custody.publish(&[0x27; ENROLLMENT_LEN]).unwrap();
        let installed = base.path().join("installed");
        let service = installed.join("service");
        for (path, mode, owner_permissions, enrolled_permissions) in [
            (service.clone(), 0o710, 7, 1),
            (service.join("actor.sock"), 0o620, 6, 2),
            (installed.join("owner-enrollment.v1"), 0o440, 4, 4),
        ] {
            let stat = std::fs::symlink_metadata(&path).unwrap();
            assert_eq!(
                (stat.uid(), stat.gid(), stat.mode() & 0o7777),
                (uid, gid, mode)
            );
            let mut raw = [0_u8; 64];
            let len = fs::getxattr(&path, c"system.posix_acl_access", &mut raw[..]).unwrap();
            assert_eq!(len, 44);
            assert_eq!(u32::from_le_bytes(raw[..4].try_into().unwrap()), 2);
            let entries: Vec<_> = raw[4..len]
                .chunks_exact(8)
                .map(|entry| {
                    (
                        u16::from_le_bytes(entry[..2].try_into().unwrap()),
                        u16::from_le_bytes(entry[2..4].try_into().unwrap()),
                        u32::from_le_bytes(entry[4..].try_into().unwrap()),
                    )
                })
                .collect();
            assert_eq!(
                entries,
                [
                    (1, owner_permissions, u32::MAX),
                    (2, enrolled_permissions, enrolled_uid),
                    (4, 0, u32::MAX),
                    (16, enrolled_permissions, u32::MAX),
                    (32, 0, u32::MAX),
                ]
            );
        }
        assert_eq!(
            fs::getxattr_query(service, c"system.posix_acl_default"),
            Err(Errno::NODATA)
        );
        drop(listener);
        custody.retire_leaf().unwrap();
    }

    #[test]
    fn refuse_same_shape_socket_substitution_and_leave_the_foreign_inode() {
        let base = tempfile::tempdir().unwrap();
        let mut custody = with_custody(base.path());
        let listener = custody.bind().unwrap();
        let path = base.path().join("installed/service/actor.sock");
        std::fs::rename(&path, path.with_file_name("old")).unwrap();
        let foreign = UnixListener::bind(&path).unwrap();
        let pin = open(&custody.parent, SOCKET, PIN).unwrap();
        Acl::Socket.apply(&pin, custody.ids, custody.owner).unwrap();
        drop(listener);
        assert!(custody.retire_leaf().is_err());
        assert!(path.exists());
        drop(custody);
        assert!(with_custody(base.path()).bind().is_err());
        drop(foreign);
        assert!(path.exists());
    }

    #[test]
    fn refuse_bare_mode_wrong_qualifier_and_default_acl() {
        let base = tempfile::tempdir().unwrap();
        let mut custody = with_custody(base.path());
        let listener = custody.bind().unwrap();
        let record = [7; ENROLLMENT_LEN];
        let published = custody.publish(&record).unwrap();
        fs::fremovexattr(&published.pin, ACCESS).unwrap();
        fs::fchmod(&published.pin, Mode::from_raw_mode(0o440)).unwrap();
        assert!(custody.verify_enrollment(&published).is_err());
        let expected = Acl::Record.entries(custody.owner);
        let mut extra_group = expected.to_vec();
        let mut group_entry = [0; 8];
        group_entry[..2].copy_from_slice(&0x08_u16.to_le_bytes());
        group_entry[4..].copy_from_slice(&custody.ids.1.wrapping_add(1).to_le_bytes());
        extra_group.splice(28..28, group_entry);
        fs::fsetxattr(&published.pin, ACCESS, &extra_group, XattrFlags::empty()).unwrap();
        assert!(custody.verify_enrollment(&published).is_err());
        let wrong = Acl::Record.entries(custody.owner.wrapping_add(1));
        fs::fsetxattr(&published.pin, ACCESS, &wrong, XattrFlags::empty()).unwrap();
        assert!(custody.verify_enrollment(&published).is_err());
        fs::fsetxattr(
            &custody.parent,
            DEFAULT,
            &Acl::Directory.entries(custody.owner),
            XattrFlags::empty(),
        )
        .unwrap();
        assert!(custody.publish(&record).is_err());
        drop(listener);
        assert!(custody.retire_leaf().is_err());
    }
}
