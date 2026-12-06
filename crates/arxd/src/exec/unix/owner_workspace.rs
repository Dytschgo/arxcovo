//! Standalone owner workspace custody. The supervisor only pins a configured
//! directory with O_PATH. The switched child opens and enters its own cwd.
use std::{
    ffi::CStr,
    io,
    os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
};

const NO_LINKS: u64 = 0x04;
const BENEATH: u64 = 0x08;
const NO_MOUNT_CROSSING: u64 = 0x01;
const DIRECTORY: i32 = libc::O_DIRECTORY | libc::O_CLOEXEC;

pub(crate) struct Workspace {
    // Holding the inode prevents reuse of the (device, inode) pair.
    _held: OwnedFd,
    observation: Observation,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Observation {
    uid: libc::uid_t,
    gid: libc::gid_t,
    device: libc::dev_t,
    inode: libc::ino_t,
    mode: libc::mode_t,
}

impl Observation {
    fn read(directory: &OwnedFd, uid: u32) -> io::Result<Self> {
        let stat = crate::unix_ffi::fstat(directory.as_fd())?;
        if stat.st_uid != uid || stat.st_mode & 0o022 != 0 {
            return Err(errno_permission());
        }
        Ok(Self {
            uid: stat.st_uid,
            gid: stat.st_gid,
            device: stat.st_dev,
            inode: stat.st_ino,
            mode: stat.st_mode,
        })
    }

    pub(crate) fn cwd(self, path: &CStr, relative: &CStr, uid: u32) -> io::Result<OwnedFd> {
        let directory = open_workspace(libc::AT_FDCWD, path, DIRECTORY | libc::O_RDONLY, NO_LINKS)?;
        if Self::read(&directory, uid)? != self {
            return Err(errno_permission());
        }
        open_workspace(
            directory.as_raw_fd(),
            relative,
            DIRECTORY | libc::O_RDONLY,
            NO_LINKS | BENEATH | NO_MOUNT_CROSSING,
        )
    }
}

impl Workspace {
    pub(crate) fn pin(path: &std::path::Path, uid: u32) -> io::Result<Self> {
        use std::{ffi::CString, os::unix::ffi::OsStrExt};
        let path = CString::new(path.as_os_str().as_bytes())?;
        let held = open_workspace(libc::AT_FDCWD, &path, DIRECTORY | libc::O_PATH, NO_LINKS)?;
        Ok(Self {
            observation: Observation::read(&held, uid)?,
            _held: held,
        })
    }

    pub(crate) fn stamp(&self) -> (u64, u64, u32, u32, u32) {
        let o = self.observation;
        (o.device, o.inode, o.uid, o.gid, o.mode)
    }

    pub(crate) fn observation(&self) -> Observation {
        self.observation
    }
}

fn errno_permission() -> io::Error {
    io::Error::from_raw_os_error(libc::EPERM)
}

#[cfg(target_os = "linux")]
pub(crate) fn open_workspace(
    fd: i32,
    path: &std::ffi::CStr,
    flags: i32,
    resolve: u64,
) -> std::io::Result<OwnedFd> {
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    let how = OpenHow {
        flags: flags as u64,
        mode: 0,
        resolve,
    };
    let raw = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            fd,
            path.as_ptr(),
            &how,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if raw < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(raw as i32) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        ffi::CString,
        fs,
        os::unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, PermissionsExt},
        },
    };

    #[test]
    fn linux_owner_workspace_fences_identity_inode_mode_and_cwd_links() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let root = dir.path().join("workspace");
        let child = root.join("child");
        for path in [&root, &child] {
            fs::create_dir(path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        std::os::unix::fs::symlink("child", root.join("alias")).unwrap();
        let path = CString::new(root.as_os_str().as_bytes()).unwrap();
        let uid = crate::unix_ffi::real_uid();
        assert!(Workspace::pin(&root, uid.wrapping_add(1)).is_err());
        let held = Workspace::pin(&root, uid).unwrap();
        let pin = held.observation();
        assert!(pin.cwd(&path, c"child", uid).is_ok());
        assert!(pin.cwd(&path, c"alias", uid).is_err());
        assert!(pin.cwd(&path, c"..", uid).is_err());
        fs::set_permissions(&root, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(pin.cwd(&path, c".", uid).is_err());
        fs::set_permissions(&root, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(pin.cwd(&path, c".", uid).is_err());
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(pin.cwd(&path, c".", uid).is_ok());
        let original = fs::metadata(&root).unwrap();
        fs::rename(&root, dir.path().join("original")).unwrap();
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let replacement = fs::metadata(&root).unwrap();
        assert_eq!(replacement.mode(), original.mode());
        assert_ne!(replacement.ino(), original.ino());
        assert!(pin.cwd(&path, c".", uid).is_err());
    }
}

#[cfg(test)]
mod runner_tests {
    use super::Workspace;
    use crate::{
        exec::{Cancellation, NotStarted, OwnerConfig, RunError, RunSpec, Runner},
        owner_exec::{LinuxOwnerInvocation, LinuxOwnerPhase, LinuxOwnerRunFailure},
    };
    use std::os::fd::AsFd;
    use std::time::Duration;

    #[test]
    fn linux_owner_runner_refuses_unprivileged_supervisor_before_touching_cgroups() {
        if crate::unix_ffi::real_uid() == 0 || crate::unix_ffi::effective_uid() == 0 {
            eprintln!("owner runner refusal requires an ordinary Linux test user");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let uid = crate::unix_ffi::real_uid();
        let workspace = Workspace::pin(dir.path(), uid).unwrap();
        let runs = std::fs::File::open(dir.path()).unwrap();
        let runner = Runner::new(OwnerConfig {
            account: uid.to_string(),
            uid,
            gid: crate::unix_ffi::real_gid(),
            workspace: dir.path().into(),
            protected_directories: vec![dir.path().with_extension("private")],
            environment: std::collections::BTreeMap::new(),
            admin: false,
            cgroup_parent: None,
            memory_bytes: 16 * 1024 * 1024,
            pids: 1,
        })
        .unwrap();
        let spec = RunSpec {
            executable: "/never-invoked".into(),
            arguments: vec!["tool-probe".into()],
            cwd: std::path::PathBuf::new(),
            timeout: Duration::from_secs(1),
            output_bytes: 4096,
        };
        assert!(matches!(
            runner.run_linux_owner(
                (&workspace, runs.as_fd()),
                &spec,
                &Cancellation::default(),
                &Cancellation::default(),
                LinuxOwnerInvocation {
                    phase: LinuxOwnerPhase::Qualification,
                    environment: &std::collections::BTreeMap::new(),
                }
            ),
            Err(LinuxOwnerRunFailure {
                phase: RunError::NotStarted(NotStarted::ServiceIdentity),
                ..
            })
        ));
        assert!(!runner.cleanup_residue());
    }
}
