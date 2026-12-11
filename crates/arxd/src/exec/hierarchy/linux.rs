//! Inactive Linux descriptor adapter. No service wiring or provisioning.
use super::setup::{
    CGROUP_MAGIC, CgroupFs, Created, FsError, FsResult, PROC_MAGIC, ProcFile, RawEntry, Stat,
};
use rustix::{
    fs::{self, AtFlags, CWD, Mode, OFlags, StatVfsMountFlags},
    io::Errno,
};
use std::{
    ffi::{CStr, CString},
    fs::File,
    io::{self, Read, Write},
    os::fd::{AsFd, AsRawFd, BorrowedFd, IntoRawFd, OwnedFd},
    process,
};

const TEXT_MAX: usize = 4096;
const STATUS_MAX: usize = 8192;
const RECORD_MAX: usize = 512;
const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
// NONBLOCK prevents a substituted FIFO from hanging before fstat rejects it.
const FILE_FLAGS: OFlags = OFlags::NOFOLLOW
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);
pub(crate) struct Dir(OwnedFd);
impl Dir {
    pub(crate) fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }

    pub(crate) fn read_only(&self) -> FsResult<bool> {
        let stat = fs::fstatvfs(self.as_fd()).map_err(errno)?;
        Ok(stat.f_flag.contains(StatVfsMountFlags::RDONLY))
    }

    pub(crate) fn inode(&self) -> FsResult<(u64, u64)> {
        let stat = fs::fstat(self.as_fd()).map_err(errno)?;
        Ok((stat.st_dev, stat.st_ino))
    }
}
pub(crate) struct LinuxFs {
    uid: u32,
    proc_magic: u64,
    cgroup_magic: u64,
    #[cfg(test)]
    owned: bool,
    #[cfg(test)]
    observer: Option<fn(BorrowedFd<'_>, BorrowedFd<'_>)>,
}
fn error(code: Option<i32>) -> FsError {
    match code {
        Some(libc::ENOENT) => FsError::Missing,
        Some(libc::EBUSY) => FsError::Busy,
        Some(libc::EFBIG | libc::ERANGE) => FsError::TooBig,
        Some(libc::EINVAL) => FsError::Invalid,
        Some(libc::ELOOP | libc::ENOTDIR | libc::EACCES | libc::EPERM) => FsError::Refused,
        _ => FsError::Io,
    }
}
fn last() -> FsError {
    error(io::Error::last_os_error().raw_os_error())
}
fn errno(e: Errno) -> FsError {
    error(Some(e.raw_os_error()))
}
fn component(name: &[u8]) -> FsResult<CString> {
    if name.is_empty()
        || name.len() > 255
        || name == b"."
        || name == b".."
        || name.iter().any(|b| b"/\\\0".contains(b))
    {
        return Err(FsError::Invalid);
    }
    CString::new(name).map_err(|_| FsError::Invalid)
}
fn open(parent: BorrowedFd<'_>, name: &CStr, flags: OFlags) -> FsResult<OwnedFd> {
    fs::openat(parent, name, flags, Mode::empty()).map_err(errno)
}
fn facts(fd: BorrowedFd<'_>) -> FsResult<Stat> {
    let st = fs::fstat(fd).map_err(errno)?;
    let fs = fs::fstatfs(fd).map_err(errno)?;
    Ok(Stat {
        uid: st.st_uid,
        mode: st.st_mode,
        magic: u64::from_ne_bytes(fs.f_type.to_ne_bytes()),
    })
}
fn close_checked(fd: OwnedFd) -> FsResult<()> {
    // Linux releases the fd even on EINTR. Never retry close on a reused number.
    // SAFETY: into_raw_fd transfers ownership, so this is its only close.
    if unsafe { libc::close(fd.into_raw_fd()) } == 0 {
        Ok(())
    } else {
        Err(last())
    }
}
fn text(fd: OwnedFd, max: usize) -> FsResult<Vec<u8>> {
    let mut file = File::from(fd);
    let mut bytes = Vec::new();
    let result = (&mut file)
        .take((max + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| error(e.raw_os_error()));
    let closed = close_checked(file.into());
    result?;
    closed?;
    if bytes.len() > max {
        return Err(FsError::TooBig);
    }
    Ok(bytes)
}
impl LinuxFs {
    /// Dormant A4 only. All handles remain owned; no raw descriptor export.
    #[cfg(test)]
    pub(crate) fn seed_a4(&self, location: &super::parse::Location) -> FsResult<(Dir, Dir)> {
        let (runs, leaf) = self.seed_a5(location)?;
        let unit = super::fake::a5::preflight(self, location)?;
        super::fake::a4::limits(self, &unit, &runs, &leaf)?;
        super::fake::a5::empty(self, &leaf)?;
        Ok((runs, leaf))
    }
    #[cfg(test)]
    pub(crate) fn place_a4(&self, runs: &Dir, leaf: &Dir, pid: u32) -> FsResult<()> {
        let fresh = self.open_child(runs, b"arx-0-0")?;
        if fresh.inode()? != leaf.inode()? {
            return Err(FsError::Refused);
        }
        super::fake::a5::empty(self, leaf)?;
        self.write(leaf, "cgroup.procs", pid.to_string().as_bytes())
    }
    /// Failure-only A4 cleanup, after retained-identity reap. No adoption.
    #[cfg(test)]
    pub(crate) fn retained_a4(&self, runs: &Dir, leaf: &Dir) -> FsResult<()> {
        self.trust(runs.as_fd(), libc::S_IFDIR, Some(CGROUP_MAGIC))?;
        let fresh = self.open_child(runs, b"arx-0-0")?;
        let inode = |d: &Dir| -> FsResult<(u64, u64)> {
            self.trust(d.as_fd(), libc::S_IFDIR, Some(CGROUP_MAGIC))?;
            d.inode()
        };
        if inode(&fresh)? != inode(leaf)? {
            return Err(FsError::Refused);
        }
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn cleanup_a4(&self, runs: &Dir, leaf: &Dir) -> FsResult<()> {
        self.retained_a4(runs, leaf)?;
        super::fake::a5::empty(self, leaf)?;
        for (file, expected) in [("cgroup.procs", false), ("cgroup.events", true)] {
            let b = self.read(runs, file, 4096)?;
            let s = std::str::from_utf8(&b).map_err(|_| FsError::Invalid)?;
            if if expected {
                super::parse::events(s) != Some(false)
            } else {
                super::parse::pids(s) != Some(vec![])
            } {
                return Err(FsError::Refused);
            }
        }
        self.rmdir(runs, b"arx-0-0")?;
        if !matches!(self.open_child(runs, b"arx-0-0"), Err(FsError::Missing)) {
            return Err(FsError::Refused);
        }
        super::fake::a5::empty(self, runs)
    }
    /// Dormant A5 only: no adoption, path input, raw-fd export or setup call.
    #[cfg(test)]
    pub(crate) fn seed_a5(&self, location: &super::parse::Location) -> FsResult<(Dir, Dir)> {
        use super::fake::a5;
        let unit = a5::preflight(self, location)?;
        if self.mkdir_runs(&unit)? != Created::Created {
            return Err(FsError::Refused);
        }
        let runs = self.open_child(&unit, b"runs")?;
        self.trust(runs.as_fd(), libc::S_IFDIR, Some(CGROUP_MAGIC))?;
        if self.stat(&runs)?.mode & 0o777 != 0o700 {
            return Err(FsError::Refused);
        }
        a5::empty(self, &runs)?;
        if !super::parse::leaf_name(b"arx-0-0") {
            return Err(FsError::Invalid);
        }
        // mkdirat is exclusive: EEXIST is failure, never reuse a leaf.
        fs::mkdirat(runs.as_fd(), c"arx-0-0", Mode::RWXU).map_err(errno)?;
        let leaf = self.open_child(&runs, b"arx-0-0")?;
        self.trust(leaf.as_fd(), libc::S_IFDIR, Some(CGROUP_MAGIC))?;
        a5::empty(self, &leaf)?;
        Ok((runs, leaf))
    }
    pub(crate) fn system() -> Self {
        Self {
            uid: 0,
            proc_magic: PROC_MAGIC,
            cgroup_magic: CGROUP_MAGIC,
            #[cfg(test)]
            owned: false,
            #[cfg(test)]
            observer: None,
        }
    }
    #[cfg(test)]
    fn owned(uid: u32) -> Self {
        Self {
            uid,
            owned: true,
            ..Self::system()
        }
    }
    fn bypass(&self) -> bool {
        #[cfg(test)]
        {
            self.owned
        }
        #[cfg(not(test))]
        {
            false
        }
    }
    fn trust(&self, fd: BorrowedFd<'_>, kind: u32, magic: Option<u64>) -> FsResult<Stat> {
        let st = facts(fd)?;
        if st.mode & libc::S_IFMT != kind
            || st.mode & 0o022 != 0
            || (!self.bypass() && (st.uid != self.uid || magic.is_some_and(|m| st.magic != m)))
        {
            return Err(FsError::Refused);
        }
        Ok(st)
    }
    fn root(&self) -> FsResult<Dir> {
        let fd = open(CWD, c"/", DIR_FLAGS)?;
        self.trust(fd.as_fd(), libc::S_IFDIR, None)?;
        Ok(Dir(fd))
    }
    fn directory(&self, parent: &Dir, name: &CStr, magic: Option<u64>) -> FsResult<Dir> {
        let fd = open(parent.as_fd(), name, DIR_FLAGS)?;
        self.trust(fd.as_fd(), libc::S_IFDIR, magic)?;
        Ok(Dir(fd))
    }
    fn control(&self, dir: &Dir, file: &str, write: bool) -> FsResult<OwnedFd> {
        self.trust(dir.as_fd(), libc::S_IFDIR, Some(self.cgroup_magic))?;
        let fd = open(
            dir.as_fd(),
            &component(file.as_bytes())?,
            FILE_FLAGS
                | if write {
                    OFlags::WRONLY
                } else {
                    OFlags::RDONLY
                },
        )?;
        self.trust(fd.as_fd(), libc::S_IFREG, Some(self.cgroup_magic))?;
        Ok(fd)
    }
    fn proc_file(&self, name: &CStr, max: usize) -> FsResult<ProcFile> {
        let root = self.root()?;
        let proc = self.directory(&root, c"proc", Some(self.proc_magic))?;
        // /proc/self is a kernel symlink: bind our numeric PID directory instead.
        let pid = component(process::id().to_string().as_bytes())?;
        let own = open(proc.as_fd(), &pid, DIR_FLAGS)?;
        let st = facts(own.as_fd())?;
        if st.mode & libc::S_IFMT != libc::S_IFDIR || st.magic != self.proc_magic {
            return Err(FsError::Refused);
        }
        let fd = open(own.as_fd(), name, FILE_FLAGS | OFlags::RDONLY)?;
        let st = facts(fd.as_fd())?;
        if st.mode & libc::S_IFMT != libc::S_IFREG || st.magic != self.proc_magic {
            return Err(FsError::Refused);
        }
        Ok(ProcFile {
            magic: st.magic,
            bytes: text(fd, max)?,
        })
    }
}
// The stream owns only the fresh listing description. rustix's directory
// iterators erase unrecognized d_type values and cannot report close errors.
struct Stream(*mut libc::DIR);
impl Stream {
    fn finish(mut self) -> FsResult<()> {
        let ptr = std::mem::replace(&mut self.0, std::ptr::null_mut());
        // SAFETY: ptr is this stream's live DIR. Drop sees null after the transfer.
        if unsafe { libc::closedir(ptr) } == 0 {
            Ok(())
        } else {
            Err(last())
        }
    }
}
impl Drop for Stream {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: finish clears the pointer, so a non-null DIR is still owned here.
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
}
impl CgroupFs for LinuxFs {
    type Dir = Dir;
    fn proc_cgroup(&self) -> FsResult<ProcFile> {
        self.proc_file(c"cgroup", TEXT_MAX)
    }
    fn proc_status(&self) -> FsResult<ProcFile> {
        self.proc_file(c"status", STATUS_MAX)
    }
    fn identity(&self) -> FsResult<(u32, u32)> {
        Ok((
            crate::unix_ffi::real_uid(),
            crate::unix_ffi::effective_uid(),
        ))
    }
    fn pid(&self) -> FsResult<u32> {
        Ok(process::id())
    }
    fn open_root(&self) -> FsResult<Dir> {
        let mut dir = self.root()?;
        for part in [c"sys", c"fs"] {
            dir = self.directory(&dir, part, None)?;
        }
        self.directory(&dir, c"cgroup", Some(self.cgroup_magic))
    }
    fn open_child(&self, dir: &Dir, name: &[u8]) -> FsResult<Dir> {
        self.trust(dir.as_fd(), libc::S_IFDIR, Some(self.cgroup_magic))?;
        self.directory(dir, &component(name)?, Some(self.cgroup_magic))
    }
    fn stat(&self, dir: &Dir) -> FsResult<Stat> {
        facts(dir.as_fd())
    }
    fn read(&self, dir: &Dir, file: &str, max: usize) -> FsResult<Vec<u8>> {
        text(self.control(dir, file, false)?, max.min(TEXT_MAX))
    }
    fn write(&self, dir: &Dir, file: &str, bytes: &[u8]) -> FsResult<()> {
        if bytes.is_empty() || bytes.len() > TEXT_MAX {
            return Err(FsError::TooBig);
        }
        let mut file = File::from(self.control(dir, file, true)?);
        // One kernel control transaction; never retry a short write.
        let result = match file.write(bytes) {
            Ok(n) if n == bytes.len() => Ok(()),
            Ok(_) => Err(FsError::Io),
            Err(e) => Err(error(e.raw_os_error())),
        };
        let closed = close_checked(file.into());
        result.and(closed)
    }
    fn xattr_delegate(&self, dir: &Dir) -> FsResult<Option<Vec<u8>>> {
        self.trust(dir.as_fd(), libc::S_IFDIR, Some(self.cgroup_magic))?;
        let mut bytes = [0u8; 2];
        match fs::fgetxattr(dir.as_fd(), c"user.delegate", &mut bytes) {
            Ok(n) => Ok(Some(bytes[..n].to_vec())),
            Err(Errno::NODATA) => Ok(None),
            Err(e) => Err(errno(e)),
        }
    }
    fn mkdir_runs(&self, dir: &Dir) -> FsResult<Created> {
        self.trust(dir.as_fd(), libc::S_IFDIR, Some(self.cgroup_magic))?;
        match fs::mkdirat(dir.as_fd(), c"runs", Mode::RWXU) {
            Ok(()) => Ok(Created::Created),
            Err(Errno::EXIST) => Ok(Created::Exists),
            Err(e) => Err(errno(e)),
        }
    }
    fn list(&self, dir: &Dir, max_records: usize) -> FsResult<Vec<RawEntry>> {
        self.trust(dir.as_fd(), libc::S_IFDIR, Some(self.cgroup_magic))?;
        let fd = open(dir.as_fd(), c".", DIR_FLAGS)?;
        self.trust(fd.as_fd(), libc::S_IFDIR, Some(self.cgroup_magic))?;
        #[cfg(test)]
        if let Some(observe) = self.observer {
            observe(dir.as_fd(), fd.as_fd());
        }
        // SAFETY: fd is a fresh, owned directory description. On success the stream
        // takes ownership and we disarm the OwnedFd below.
        let stream = unsafe { libc::fdopendir(fd.as_raw_fd()) };
        if stream.is_null() {
            return Err(last());
        }
        let _transferred = fd.into_raw_fd();
        let stream = Stream(stream);
        let mut records = Vec::new();
        loop {
            // SAFETY: errno is thread-local and writable. Clear it to distinguish EOF.
            unsafe {
                *libc::__errno_location() = 0;
            }
            // SAFETY: the stream remains open and is exclusively used by this loop.
            let entry = unsafe { libc::readdir(stream.0) };
            if entry.is_null() {
                if io::Error::last_os_error().raw_os_error() != Some(0) {
                    return Err(last());
                }
                break;
            }
            if records.len() >= max_records.min(RECORD_MAX) {
                return Err(FsError::TooBig);
            }
            // SAFETY: the non-null entry and its terminated name are valid until the next read.
            let (name, d_type) = unsafe {
                (
                    CStr::from_ptr((&raw const (*entry).d_name).cast()),
                    (*entry).d_type,
                )
            };
            let mode = if d_type == libc::DT_UNKNOWN {
                Some(
                    fs::statat(dir.as_fd(), name, AtFlags::SYMLINK_NOFOLLOW)
                        .map(|st| st.st_mode)
                        .map_err(|_| ()),
                )
            } else {
                None
            };
            records.push(RawEntry {
                name: name.to_bytes().to_vec(),
                d_type,
                fstatat_mode: mode,
            });
        }
        stream.finish()?;
        Ok(records)
    }
    fn rmdir(&self, dir: &Dir, name: &[u8]) -> FsResult<()> {
        self.trust(dir.as_fd(), libc::S_IFDIR, Some(self.cgroup_magic))?;
        let name = component(name)?;
        fs::unlinkat(dir.as_fd(), name.as_c_str(), AtFlags::REMOVEDIR).map_err(errno)
    }
    fn open_ro(&self, dir: &Dir, file: &str) -> FsResult<()> {
        close_checked(self.control(dir, file, false)?)
    }
}

#[cfg(test)]
mod tests {
    use super::super::parse::{self, Entry};
    use super::*;
    use crate::unix_ffi::effective_uid;
    use rustix::{
        fs::{SeekFrom, XattrFlags},
        io::{FdFlags, fcntl_getfd},
    };
    use std::{
        os::unix::{
            ffi::OsStrExt,
            fs::{PermissionsExt, symlink},
            net::UnixListener,
        },
        path::Path,
    };
    fn ordinary() -> bool {
        if effective_uid() == 0 {
            eprintln!("SKIP E3 owned native tests: root");
            false
        } else {
            true
        }
    }
    fn fixture() -> Option<(tempfile::TempDir, LinuxFs, Dir)> {
        if !ordinary() {
            return None;
        }
        let temp = tempfile::tempdir().unwrap();
        let name = CString::new(temp.path().as_os_str().as_bytes()).unwrap();
        let fd = open(CWD, &name, DIR_FLAGS).unwrap();
        Some((temp, LinuxFs::owned(effective_uid()), Dir(fd)))
    }
    fn file(path: &Path) {
        std::fs::write(path, b"safe").unwrap();
    }
    #[test]
    fn l1_read_limit_leaves_excess_pipe_bytes_unread() {
        if !ordinary() {
            return;
        }
        let (reader, mut writer) = io::pipe().unwrap();
        for fd in [reader.as_fd(), writer.as_fd()] {
            assert!(fcntl_getfd(fd).unwrap().contains(FdFlags::CLOEXEC));
        }
        let mut remaining = reader.try_clone().unwrap();
        writer.write_all(&[b'x'; 32]).unwrap();
        drop(writer);
        assert!(matches!(text(reader.into(), 7), Err(FsError::TooBig)));
        let mut unread = Vec::new();
        remaining.read_to_end(&mut unread).unwrap();
        assert_eq!(unread, vec![b'x'; 24]);
    }
    #[test]
    fn l1_bounds_and_bounded_writes() {
        let Some((t, fs, dir)) = fixture() else {
            return;
        };
        let p = t.path().join("cgroup.events");
        std::fs::write(&p, vec![b'x'; 4096]).unwrap();
        assert!(fs.read(&dir, "cgroup.events", 4096).unwrap().len() == 4096);
        std::fs::write(&p, vec![b'x'; 4097]).unwrap();
        assert!(matches!(
            fs.read(&dir, "cgroup.events", 4096),
            Err(FsError::TooBig)
        ));
        let fd = fs.control(&dir, "cgroup.events", false).unwrap();
        assert!(matches!(text(fd, 4096), Err(FsError::TooBig)));
        assert!(matches!(
            fs.write(&dir, "cgroup.events", &vec![0; 4097]),
            Err(FsError::TooBig)
        ));
        assert!(std::fs::read(&p).unwrap().len() == 4097);
        fs.write(&dir, "cgroup.events", b"ok").unwrap();
        assert!(std::fs::read(&p).unwrap().starts_with(b"ok"));
        assert!(matches!(
            fs.read(&dir, "../escape", 4),
            Err(FsError::Invalid)
        ));
    }
    #[test]
    fn l2_nofollow_and_nonblocking_fifo() {
        let Some((t, fs, dir)) = fixture() else {
            return;
        };
        file(&t.path().join("target"));
        symlink("target", t.path().join("cgroup.events")).unwrap();
        std::fs::create_dir(t.path().join("child")).unwrap();
        symlink("child", t.path().join("alias")).unwrap();
        assert!(matches!(
            fs.read(&dir, "cgroup.events", 4096),
            Err(FsError::Refused)
        ));
        assert!(matches!(
            fs.write(&dir, "cgroup.events", b"bad"),
            Err(FsError::Refused)
        ));
        assert!(matches!(
            fs.open_child(&dir, b"alias"),
            Err(FsError::Refused)
        ));
        assert!(std::fs::read(t.path().join("target")).unwrap() == b"safe");
        fs::mkfifoat(dir.as_fd(), c"fifo", Mode::RUSR | Mode::WUSR).unwrap();
        assert!(matches!(fs.read(&dir, "fifo", 4096), Err(FsError::Refused)));
        assert!(matches!(fs.open_ro(&dir, "fifo"), Err(FsError::Refused)));
        assert!(matches!(fs.write(&dir, "fifo", b"x"), Err(FsError::Io)));
    }
    #[test]
    fn l3_raw_budget_includes_dots() {
        let Some((t, fs, dir)) = fixture() else {
            return;
        };
        for n in 0..510 {
            file(&t.path().join(format!("control.{n}")));
        }
        let records = fs.list(&dir, 512).unwrap();
        assert!(records.len() == 512);
        assert!(records.iter().any(|r| r.name == b"."));
        assert!(records.iter().any(|r| r.name == b".."));
        file(&t.path().join("extra.control"));
        assert!(matches!(fs.list(&dir, 512), Err(FsError::TooBig)));
    }
    #[test]
    fn l4_entry_kinds() {
        for (kind, mode, expected) in [
            (libc::DT_DIR, None, Entry::Child),
            (libc::DT_REG, None, Entry::Control),
            (libc::DT_LNK, None, Entry::Refused),
            (libc::DT_UNKNOWN, Some(Ok(libc::S_IFDIR)), Entry::Child),
            (libc::DT_UNKNOWN, Some(Ok(libc::S_IFLNK)), Entry::Refused),
            (libc::DT_UNKNOWN, Some(Err(())), Entry::Refused),
        ] {
            assert!(parse::classify_entry(b"cgroup.events", kind, mode) == expected);
        }
    }
    #[test]
    fn l5_system_constants_and_shared_mode_trust() {
        let fs = LinuxFs::system();
        assert!(
            fs.uid == 0 && fs.proc_magic == 0x9fa0 && fs.cgroup_magic == 0x63677270 && !fs.bypass()
        );
        let Some((t, owned, dir)) = fixture() else {
            return;
        };
        assert!(fs.stat(&dir).unwrap().uid == effective_uid());
        assert!(fs.trust(dir.as_fd(), libc::S_IFDIR, None).is_err());
        std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o720)).unwrap();
        assert!(owned.list(&dir, 512).is_err());
        std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(owned.mkdir_runs(&dir).unwrap() == Created::Created);
        let runs = owned.open_child(&dir, b"runs").unwrap();
        assert!(owned.stat(&runs).unwrap().mode & 0o777 == 0o700);
        assert!(owned.mkdir_runs(&dir).unwrap() == Created::Exists);
        owned.rmdir(&dir, b"runs").unwrap();
        assert!(matches!(
            owned.open_child(&dir, b"runs"),
            Err(FsError::Missing)
        ));
    }
    #[test]
    fn l7_xattr_bounded() {
        let Some((_t, fs, dir)) = fixture() else {
            return;
        };
        let name = c"user.delegate";
        let set = |value: &[u8]| fs::fsetxattr(dir.as_fd(), name, value, XattrFlags::empty());
        if let Err(e) = set(b"1") {
            if matches!(e, Errno::NOTSUP | Errno::PERM | Errno::ACCESS) {
                eprintln!("SKIP L7: user xattrs refused");
                return;
            }
            panic!("xattr fixture failure");
        }
        assert!(fs.xattr_delegate(&dir).unwrap().as_deref() == Some(b"1"));
        set(b"").unwrap();
        assert!(fs.xattr_delegate(&dir).unwrap().as_deref() == Some(b""));
        set(b"11").unwrap();
        assert!(fs.xattr_delegate(&dir).unwrap().as_deref() == Some(b"11"));
        set(b"111").unwrap();
        assert!(matches!(fs.xattr_delegate(&dir), Err(FsError::TooBig)));
        fs::fremovexattr(dir.as_fd(), name).unwrap();
        assert!(fs.xattr_delegate(&dir).unwrap().is_none());
    }
    fn observe(handle: BorrowedFd<'_>, listing: BorrowedFd<'_>) {
        assert!(handle.as_raw_fd() != listing.as_raw_fd());
        assert!(fcntl_getfd(listing).unwrap().contains(FdFlags::CLOEXEC));
        assert!(fs::seek(handle, SeekFrom::Current(0)).unwrap() == 0);
    }
    #[test]
    fn l9_fresh_descriptions_and_owned_lifetime() {
        let Some((t, mut fs, dir)) = fixture() else {
            return;
        };
        fs.observer = Some(observe);
        for n in ["one", "two", "three"] {
            file(&t.path().join(n));
        }
        for _ in 0..2 {
            assert!(fs.list(&dir, 512).unwrap().len() == 5);
        }
        file(&t.path().join("four"));
        assert!(
            fs.list(&dir, 512)
                .unwrap()
                .iter()
                .any(|r| r.name == b"four")
        );
        std::fs::remove_file(t.path().join("two")).unwrap();
        assert!(!fs.list(&dir, 512).unwrap().iter().any(|r| r.name == b"two"));
        observe(
            dir.as_fd(),
            open(dir.as_fd(), c".", DIR_FLAGS).unwrap().as_fd(),
        );
        // The owned handle remains bound when its path entry is renamed.
        let moved = t.path().with_extension("moved");
        std::fs::rename(t.path(), &moved).unwrap();
        assert!(fs.list(&dir, 512).unwrap().len() == 5);
        std::fs::rename(&moved, t.path()).unwrap();
    }
    #[test]
    fn l10_real_entry_kinds() {
        let Some((t, fs, dir)) = fixture() else {
            return;
        };
        std::fs::create_dir(t.path().join("child")).unwrap();
        for n in ["cgroup.events", "arx-1-2", "target"] {
            file(&t.path().join(n));
        }
        symlink("target", t.path().join("memory.max")).unwrap();
        fs::mkfifoat(dir.as_fd(), c"fifo", Mode::RUSR | Mode::WUSR).unwrap();
        let _socket = UnixListener::bind(t.path().join("socket")).unwrap();
        let records = fs.list(&dir, 512).unwrap();
        for (name, expected) in [
            (b"child".as_slice(), Entry::Child),
            (b"cgroup.events", Entry::Control),
            (b"arx-1-2", Entry::Refused),
            (b"memory.max", Entry::Refused),
            (b"fifo", Entry::Refused),
            (b"socket", Entry::Refused),
        ] {
            let r = records.iter().find(|r| r.name == name).unwrap();
            assert!(parse::classify_entry(&r.name, r.d_type, r.fstatat_mode) == expected);
        }
        assert!(std::fs::read(t.path().join("target")).unwrap() == b"safe");
    }
    struct Count {
        fs: LinuxFs,
        changes: std::cell::Cell<usize>,
        status_reads: std::cell::Cell<usize>,
    }
    // Any observation beyond S0 is an error in L8; all mutations are counted.
    impl CgroupFs for Count {
        type Dir = Dir;
        fn proc_status(&self) -> FsResult<ProcFile> {
            self.status_reads.set(self.status_reads.get() + 1);
            self.fs.proc_status()
        }
        fn proc_cgroup(&self) -> FsResult<ProcFile> {
            panic!("L8 beyond S0");
        }
        fn identity(&self) -> FsResult<(u32, u32)> {
            panic!("L8 beyond S0");
        }
        fn pid(&self) -> FsResult<u32> {
            panic!("L8 beyond S0");
        }
        fn open_root(&self) -> FsResult<Dir> {
            panic!("L8 beyond S0");
        }
        fn open_child(&self, _: &Dir, _: &[u8]) -> FsResult<Dir> {
            panic!("L8 beyond S0");
        }
        fn stat(&self, _: &Dir) -> FsResult<Stat> {
            panic!("L8 beyond S0");
        }
        fn read(&self, _: &Dir, _: &str, _: usize) -> FsResult<Vec<u8>> {
            panic!("L8 beyond S0");
        }
        fn write(&self, _: &Dir, _: &str, _: &[u8]) -> FsResult<()> {
            self.changes.set(self.changes.get() + 1);
            Err(FsError::Io)
        }
        fn mkdir_runs(&self, _: &Dir) -> FsResult<Created> {
            self.changes.set(self.changes.get() + 1);
            Err(FsError::Io)
        }
        fn rmdir(&self, _: &Dir, _: &[u8]) -> FsResult<()> {
            self.changes.set(self.changes.get() + 1);
            Err(FsError::Io)
        }
        fn list(&self, _: &Dir, _: usize) -> FsResult<Vec<RawEntry>> {
            panic!("L8 beyond S0");
        }
        fn xattr_delegate(&self, _: &Dir) -> FsResult<Option<Vec<u8>>> {
            panic!("L8 beyond S0");
        }
        fn open_ro(&self, _: &Dir, _: &str) -> FsResult<()> {
            panic!("L8 beyond S0");
        }
    }
    struct NoWait;
    impl super::super::setup::Clock for NoWait {
        fn now(&self) -> std::time::Duration {
            panic!("L8 beyond S0");
        }
        fn sleep(&self, _: std::time::Duration) {
            panic!("L8 beyond S0");
        }
    }
    #[test]
    fn l8_unprivileged_hardening_zero_changes() {
        if !ordinary() {
            return;
        }
        let fs = LinuxFs::system();
        let status = fs.proc_status().unwrap();
        if parse::hardening(&status.bytes, parse::R4Profile::InstalledService)
            == parse::Hardening::Standard
        {
            eprintln!("SKIP L8: unexpected Standard hardening");
            return;
        }
        let count = Count {
            fs,
            changes: 0.into(),
            status_reads: 0.into(),
        };
        let location = parse::locate(b"0::/arxd.service/supervisor\n").unwrap();
        let result = super::super::setup::setup(
            &count,
            &location,
            &NoWait,
            &crate::development::Cancellation::default(),
        );
        assert!(
            result
                == super::super::setup::SetupOutcome::Unavailable(
                    super::super::setup::SetupFailure::Hardening
                )
        );
        assert!(count.changes.get() == 0 && count.status_reads.get() == 1);
    }
}
