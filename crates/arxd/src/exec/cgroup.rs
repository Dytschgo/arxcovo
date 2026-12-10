//! Root-controlled cgroup v2 delegation. Never enable controllers or alter owner
//! delegation. Missing facilities are an unavailable capability, not a fallback.
use super::{
    ExecError, OwnerConfig,
    unix::{control, put, trusted_root},
};
use rustix::{
    fs::{self, AtFlags, Mode, OFlags},
    io::Errno,
};
use std::{
    ffi::{CStr, CString},
    fs::File,
    io::{self, Read},
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
static SERIAL: AtomicU64 = AtomicU64::new(0);
pub(super) struct Group {
    parent: OwnedFd,
    dir: OwnedFd,
    name: CString,
    pub procs: File,
    removed: std::cell::Cell<bool>,
    residue: Arc<AtomicBool>,
}
fn release_leaf(parent: impl AsFd, name: &CStr, residue: &AtomicBool) -> rustix::io::Result<()> {
    fs::unlinkat(parent, name, AtFlags::REMOVEDIR).inspect_err(|_| {
        residue.store(true, Ordering::Release);
    })
}
fn text(fd: BorrowedFd<'_>, name: &CStr) -> io::Result<String> {
    let mut s = String::new();
    control(fd, name, false)?
        .take(4097)
        .read_to_string(&mut s)?;
    if s.len() > 4096 {
        return Err(io::Error::from(Errno::FBIG));
    }
    Ok(s)
}
/// Owner execution supplies the same directory object that passed admission.
pub(super) struct Parent<'a> {
    pub config: &'a OwnerConfig,
    pub held: Option<BorrowedFd<'a>>,
}

impl Group {
    pub fn create(parent: Parent<'_>, residue: Arc<AtomicBool>) -> Result<Self, ExecError> {
        let c = parent.config;
        let path = c.cgroup_parent.as_ref().ok_or(ExecError::Unavailable(
            "verified Linux cgroup delegation required",
        ))?;
        if !super::clean_path(path, true) {
            return Err(ExecError::Invalid("cgroup path"));
        }
        let parent = match parent.held {
            Some(dir) => dir.try_clone_to_owned()?,
            None => trusted_root(path)?,
        };
        let statfs = fs::fstatfs(&parent).map_err(io::Error::from)?;
        let st = fs::fstat(&parent).map_err(io::Error::from)?;
        if statfs.f_type != 0x6367_7270 || st.st_uid != 0 || st.st_mode & 0o022 != 0 {
            return Err(ExecError::Unavailable(
                "cgroup parent must be protected root-owned cgroup2",
            ));
        }
        let controllers = text(parent.as_fd(), c"cgroup.subtree_control")?;
        if !["pids", "memory"]
            .iter()
            .all(|c| controllers.split_whitespace().any(|x| x == *c))
            || !text(parent.as_fd(), c"cgroup.procs")?.trim().is_empty()
        {
            return Err(ExecError::Unavailable(
                "empty delegated subtree with pids+memory required",
            ));
        }
        let Ok(name) = CString::new(format!(
            "arx-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        )) else {
            unreachable!("numeric name")
        };
        fs::mkdirat(&parent, name.as_c_str(), Mode::from_raw_mode(0o700))
            .map_err(io::Error::from)?;
        let dir = match fs::openat(
            &parent,
            name.as_c_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(dir) => dir,
            Err(error) => {
                // As before, a failed cleanup takes precedence over the open error.
                let error = release_leaf(&parent, &name, &residue)
                    .err()
                    .unwrap_or(error);
                return Err(io::Error::from(error).into());
            }
        };
        let setup = || -> io::Result<File> {
            let fd = dir.as_fd();
            put(fd, c"pids.max", c.pids.to_string().as_bytes())?;
            put(fd, c"memory.max", c.memory_bytes.to_string().as_bytes())?;
            // Prevent swap from escaping the configured resident-memory quota.
            put(fd, c"memory.swap.max", b"0")?;
            // Verify the required kill interface exists before any process starts.
            let _ = control(fd, c"cgroup.kill", true)?;
            control(fd, c"cgroup.procs", true)
        };
        match setup() {
            Ok(procs) => Ok(Self {
                parent,
                dir,
                name,
                procs,
                removed: std::cell::Cell::new(false),
                residue,
            }),
            Err(e) => {
                let _ = release_leaf(&parent, &name, &residue);
                Err(e.into())
            }
        }
    }
    pub fn kill_and_confirm(&self) -> bool {
        if self.removed.get() {
            return true;
        }
        let fd = self.dir.as_fd();
        if put(fd, c"cgroup.kill", b"1").is_err() {
            return false;
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match text(fd, c"cgroup.events") {
                Ok(s) if s.lines().any(|l| l == "populated 0") => {
                    let removed =
                        fs::unlinkat(&self.parent, self.name.as_c_str(), AtFlags::REMOVEDIR)
                            .is_ok();
                    self.removed.set(removed);
                    return removed;
                }
                Err(_) => return false,
                _ => (),
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}
impl Drop for Group {
    fn drop(&mut self) {
        if !self.kill_and_confirm() {
            self.residue.store(true, Ordering::Release);
        }
        // Normal completion reports removal failure through kill_and_confirm.
        // Error unwinding remains best effort; caller must quarantine errors.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    impl Group {
        #[cfg(all(test, target_os = "linux"))]
        pub(crate) fn owned_test_group(base: &tempfile::TempDir, residue: Arc<AtomicBool>) -> Self {
            let leaf = base.path().join("leaf");
            std::fs::create_dir(&leaf).unwrap();
            std::fs::write(leaf.join("cgroup.kill"), b"").unwrap();
            std::fs::write(leaf.join("cgroup.events"), b"populated 0\n").unwrap();
            Self {
                parent: File::open(base.path()).unwrap().into(),
                dir: File::open(&leaf).unwrap().into(),
                name: CString::new("leaf").unwrap(),
                procs: File::open(leaf.join("cgroup.events")).unwrap(),
                removed: std::cell::Cell::new(false),
                residue,
            }
        }
    }

    #[test]
    fn release_leaf_returns_cleanup_error_and_keeps_residue_monotone() {
        let base = tempfile::tempdir().unwrap();
        let parent = File::open(base.path()).unwrap();
        let flag = AtomicBool::new(false);
        std::fs::create_dir(base.path().join("empty")).unwrap();
        release_leaf(&parent, c"empty", &flag).unwrap();
        assert!(!base.path().join("empty").exists());
        assert!(!flag.load(Ordering::Acquire));

        std::fs::create_dir(base.path().join("full")).unwrap();
        std::fs::write(base.path().join("full/owned-file"), b"").unwrap();
        assert_eq!(release_leaf(&parent, c"full", &flag), Err(Errno::NOTEMPTY));
        assert!(flag.load(Ordering::Acquire));
        assert!(base.path().join("full/owned-file").exists());

        // A later confirmed removal cannot clear earlier uncertainty.
        std::fs::create_dir(base.path().join("later")).unwrap();
        release_leaf(&parent, c"later", &flag).unwrap();
        assert!(!base.path().join("later").exists());
        assert!(flag.load(Ordering::Acquire));
    }

    #[test]
    fn group_drop_signals_nonempty_leaf_but_not_already_removed() {
        for removed in [false, true] {
            let base = tempfile::tempdir().unwrap();
            let leaf = base.path().join("leaf");
            std::fs::create_dir(&leaf).unwrap();
            std::fs::write(leaf.join("cgroup.kill"), b"").unwrap();
            std::fs::write(leaf.join("cgroup.events"), b"populated 0\n").unwrap();
            let residue = Arc::new(AtomicBool::new(false));
            let group = Group {
                parent: File::open(base.path()).unwrap().into(),
                dir: File::open(&leaf).unwrap().into(),
                name: CString::new("leaf").unwrap(),
                procs: File::open(leaf.join("cgroup.events")).unwrap(),
                removed: std::cell::Cell::new(removed),
                residue: residue.clone(),
            };
            drop(group);
            assert_eq!(residue.load(Ordering::Acquire), !removed);
            assert_eq!(
                std::fs::read(leaf.join("cgroup.kill")).unwrap(),
                if removed {
                    b"".as_slice()
                } else {
                    b"1".as_slice()
                }
            );
        }
    }
    #[test]
    fn populated_zero_with_removal_failure_is_not_confirmed() {
        // Ordinary temporary files only; never a real cgroup or privileged write.
        let base = std::env::temp_dir().join(format!(
            "arx-cgroup-test-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&base).unwrap();
        let leaf = base.join("leaf");
        std::fs::create_dir(&leaf).unwrap();
        std::fs::write(leaf.join("cgroup.kill"), b"").unwrap();
        std::fs::write(leaf.join("cgroup.events"), b"populated 0\n").unwrap();
        let group = Group {
            parent: File::open(&base).unwrap().into(),
            dir: File::open(&leaf).unwrap().into(),
            name: CString::new("leaf").unwrap(),
            procs: File::open(leaf.join("cgroup.events")).unwrap(),
            removed: std::cell::Cell::new(false),
            residue: Arc::new(AtomicBool::new(false)),
        };
        assert!(!group.kill_and_confirm());
        drop(group);
        std::fs::remove_dir_all(base).unwrap();
    }
}
