use super::{ClientError, ClientHandle, PostCreateOps};
use std::{
    ffi::CString,
    fs::File,
    io,
    os::{
        fd::{AsFd, OwnedFd},
        unix::fs::OpenOptionsExt,
    },
    path::Path,
};
#[cfg(test)]
fn cv(value: i32) -> io::Result<()> {
    if value == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
fn stat(fd: ClientHandle<'_>) -> io::Result<libc::stat> {
    crate::unix_ffi::fstat(fd)
}
pub(super) fn elevated() -> Result<bool, ClientError> {
    Ok(elevated_ids(
        crate::unix_ffi::real_uid(),
        crate::unix_ffi::effective_uid(),
        crate::unix_ffi::real_gid(),
        crate::unix_ffi::effective_gid(),
    ))
}
pub(super) fn elevated_ids(
    uid: libc::uid_t,
    euid: libc::uid_t,
    gid: libc::gid_t,
    egid: libc::gid_t,
) -> bool {
    uid == 0 || euid == 0 || uid != euid || gid != egid
}
fn open_at(
    fd: ClientHandle<'_>,
    name: &CString,
    flags: i32,
    mode: libc::mode_t,
) -> io::Result<OwnedFd> {
    let flags = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    if (flags & libc::O_CREAT) == 0 {
        crate::unix_ffi::openat(fd, name, flags)
    } else {
        crate::unix_ffi::openat_create(fd, name, flags, mode)
    }
}
fn open_traversal_start(path: &Path) -> io::Result<OwnedFd> {
    // OpenOptions retries EINTR. Keep the directory, no-follow and close-on-exec flags.
    File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map(OwnedFd::from)
}
pub(super) struct Parent {
    pins: Vec<OwnedFd>,
    name: CString,
}
impl Parent {
    pub(super) fn open(out: &str) -> Result<Self, ClientError> {
        let mut names: Vec<_> = out[1..].split('/').collect();
        let name = CString::new(names.pop().ok_or(ClientError::Argument)?)
            .map_err(|_| ClientError::Argument)?;
        let root = open_traversal_start(Path::new("/")).map_err(|_| ClientError::Parent)?;
        let mut pins = vec![root];
        for (i, part) in names.iter().enumerate() {
            let c = CString::new(*part).map_err(|_| ClientError::Argument)?;
            let fd = pins.last().unwrap().as_fd();
            let opened = open_at(fd, &c, libc::O_RDONLY | libc::O_DIRECTORY, 0);
            let (next, created) = match opened {
                Ok(f) => (f, false),
                Err(e) if e.kind() == io::ErrorKind::NotFound && i + 1 == names.len() => {
                    let made = match crate::unix_ffi::mkdirat(fd, &c, 0o700) {
                        Ok(()) => true,
                        Err(error) if error.raw_os_error() == Some(libc::EEXIST) => false,
                        Err(_) => return Err(ClientError::Parent),
                    };
                    (
                        open_at(fd, &c, libc::O_RDONLY | libc::O_DIRECTORY, 0)
                            .map_err(|_| ClientError::Parent)?,
                        made,
                    )
                }
                Err(_) => return Err(ClientError::Parent),
            };
            if i + 1 == names.len() {
                private_directory(next.as_fd()).map_err(|_| ClientError::Parent)?;
                if created {
                    crate::unix_ffi::fchmod(next.as_fd(), 0o700)
                        .map_err(|_| ClientError::Parent)?;
                }
            }
            pins.push(next);
        }
        // Root as immediate parent is never private for a non-root caller.
        private_directory(pins.last().unwrap().as_fd()).map_err(|_| ClientError::Parent)?;
        Ok(Self { pins, name })
    }
    pub(super) fn handle(&self) -> ClientHandle<'_> {
        self.pins.last().unwrap().as_fd()
    }
    pub(super) fn create(&self) -> Result<File, ClientError> {
        open_at(
            self.handle(),
            &self.name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o600,
        )
        .map(File::from)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::EEXIST) {
                ClientError::Exists
            } else {
                ClientError::Io
            }
        })
    }
}
fn private_directory(fd: ClientHandle<'_>) -> io::Result<()> {
    let s = stat(fd)?;
    if s.st_mode & libc::S_IFMT != libc::S_IFDIR
        || s.st_uid != crate::unix_ffi::effective_uid()
        || s.st_mode & 0o077 != 0
    {
        return Err(io::Error::other("private directory"));
    }
    Ok(())
}
pub(super) struct NativeFileOps {
    uid: libc::uid_t,
}
impl NativeFileOps {
    pub(super) fn new() -> io::Result<Self> {
        Ok(Self {
            uid: crate::unix_ffi::effective_uid(),
        })
    }
    pub(super) fn verify_with(
        &self,
        facts: impl FnOnce() -> io::Result<libc::stat>,
        expected: u64,
    ) -> io::Result<()> {
        let s = facts()?;
        if s.st_mode & libc::S_IFMT != libc::S_IFREG
            || s.st_uid != self.uid
            || s.st_nlink != 1
            || s.st_mode & 0o777 != 0o600
            || s.st_size < 0
            || s.st_size as u64 != expected
        {
            return Err(io::Error::other("private file"));
        }
        Ok(())
    }
}
impl PostCreateOps for NativeFileOps {
    fn mode(&mut self, f: ClientHandle<'_>) -> io::Result<()> {
        crate::unix_ffi::fchmod(f, 0o600)
    }
    fn flush(&mut self, f: ClientHandle<'_>) -> io::Result<()> {
        crate::unix_ffi::fsync(f)
    }
    fn sync_parent(&mut self, f: ClientHandle<'_>) -> io::Result<()> {
        crate::unix_ffi::fsync(f)
    }
    fn verify(&mut self, f: &File, expected: u64) -> io::Result<()> {
        self.verify_with(|| stat(f.as_fd()), expected)
    }
}

#[cfg(test)]
#[test]
fn native_mode_sync_conversion() {
    assert!(cv(-1).is_err(), "failed native return");
    assert!(cv(0).is_ok(), "successful native return");
}

#[cfg(test)]
#[test]
fn traversal_starts_with_a_read_only_noninheritable_directory() {
    use std::os::unix::fs::{MetadataExt, symlink};

    let root = open_traversal_start(Path::new("/")).unwrap();
    let same = open_at(
        root.as_fd(),
        &CString::new(".").unwrap(),
        libc::O_DIRECTORY,
        0,
    )
    .unwrap();
    let flags = crate::unix_ffi::status_flags(root.as_fd()).unwrap();
    assert_eq!(flags & libc::O_ACCMODE, libc::O_RDONLY);
    super::tests::assert_close_on_exec(root.as_fd());
    let expected = std::fs::metadata("/").unwrap();
    for fd in [root, same] {
        let observed = File::from(fd).metadata().unwrap();
        assert!(observed.is_dir());
        assert_eq!(observed.dev(), expected.dev());
        assert_eq!(observed.ino(), expected.ino());
    }

    let fixture = super::tests::private_temp_dir();
    assert!(open_traversal_start(fixture.path()).is_ok());
    let regular = fixture.path().join("regular");
    File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&regular)
        .unwrap();
    assert!(open_traversal_start(&regular).is_err());

    let link = fixture.path().join("directory-link");
    symlink(".", &link).unwrap();
    assert!(link.is_dir());
    assert!(open_traversal_start(&link).is_err());
}
