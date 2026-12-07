use super::{CLOSE, LayoutPass, object, overlaps, refusal};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const MAX_FRAME: usize = 128 * 1024;

type Object = (u64, u64);

/// Ordinary service roots may be private to root or the build account. The
/// cluster worker receives namespace observations without access to their data.
#[derive(Deserialize, Serialize)]
pub(super) struct OrdinaryRoots(Vec<OrdinaryRoot>);

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct OrdinaryRoot {
    path: PathBuf,
    // Known prefix, beginning at /. Absent suffixes carry no object identity.
    prefix: Vec<Object>,
    exists: bool,
}

impl OrdinaryRoots {
    pub(super) fn observe<'a>(paths: impl IntoIterator<Item = &'a Path>) -> anyhow::Result<Self> {
        let mut pass = LayoutPass::new()?;
        let roots = paths
            .into_iter()
            .map(|path| OrdinaryRoot::observe(&mut pass, path))
            .collect::<anyhow::Result<_>>()?;
        Ok(Self(roots))
    }

    pub(super) fn add_workspace(&mut self, path: &Path, uid: u32, gid: u32) -> anyhow::Result<()> {
        let root = observe_workspace(path, uid, gid)?;
        self.0.push(root);
        Ok(())
    }

    pub(super) fn disjoint<'a>(
        &self,
        protected: &LayoutPass,
        paths: impl IntoIterator<Item = &'a Path>,
    ) -> anyhow::Result<()> {
        let paths: Vec<_> = paths.into_iter().collect();
        for ordinary in &self.0 {
            // Refuse if the two passes saw different objects at a shared
            // ancestor, including across the workspace identity switch.
            let dirs: Vec<_> = ordinary.path.ancestors().collect();
            for (dir, identity) in dirs.into_iter().rev().zip(&ordinary.prefix) {
                if protected
                    .0
                    .get(dir)
                    .is_some_and(|(_, m)| object(m) != *identity)
                {
                    return Err(refusal());
                }
            }
            for &path in &paths {
                let entry = object(&protected.0[path].1);
                if overlaps(path, &ordinary.path)
                    || ordinary.prefix.contains(&entry)
                    || (ordinary.exists
                        && path.ancestors().any(|ancestor| {
                            Some(&object(&protected.0[ancestor].1)) == ordinary.prefix.last()
                        }))
                {
                    return Err(refusal());
                }
            }
        }
        Ok(())
    }

    pub(super) fn encode(&self) -> Result<Vec<u8>, ()> {
        let mut frame = vec![0; 4];
        serde_json::to_writer(&mut frame, self).map_err(|_| ())?;
        let size = frame.len() - 4;
        if size > MAX_FRAME {
            return Err(());
        }
        let size = u32::try_from(size).map_err(|_| ())?;
        frame[..4].copy_from_slice(&size.to_be_bytes());
        Ok(frame)
    }

    pub(super) async fn receive(stream: &mut tokio::net::UnixStream) -> Result<Self, ()> {
        use tokio::io::AsyncReadExt;

        tokio::time::timeout(CLOSE, async {
            let size = stream.read_u32().await.map_err(|_| ())? as usize;
            if size == 0 || size > MAX_FRAME {
                return Err(());
            }
            let mut data = vec![0; size];
            stream.read_exact(&mut data).await.map_err(|_| ())?;
            let roots: Self = serde_json::from_slice(&data).map_err(|_| ())?;
            if roots.0.is_empty()
                || roots.0.iter().any(|root| {
                    let depth = root.path.ancestors().count();
                    !root.path.is_absolute()
                        || root.prefix.is_empty()
                        || root.prefix.len() > depth
                        || root.exists != (root.prefix.len() == depth)
                })
            {
                return Err(());
            }
            Ok(roots)
        })
        .await
        .map_err(|_| ())?
    }
}

fn observe_workspace(path: &Path, uid: u32, gid: u32) -> anyhow::Result<OrdinaryRoot> {
    let observe = || OrdinaryRoot::observe(&mut LayoutPass::new()?, path);
    match observe() {
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied) =>
        {
            // Linux filesystem IDs are per thread. This short-lived
            // thread only opens O_PATH handles and never reuses its
            // changed credentials for any other service work.
            std::thread::scope(|scope| {
                std::thread::Builder::new()
                    .spawn_scoped(scope, || {
                        // SAFETY: scalar Linux filesystem identity calls.
                        unsafe {
                            libc::setfsgid(gid);
                            libc::setfsuid(uid);
                            if libc::setfsuid(u32::MAX).cast_unsigned() != uid
                                || libc::setfsgid(u32::MAX).cast_unsigned() != gid
                            {
                                return Err(refusal());
                            }
                        }
                        observe()
                    })
                    .map_err(|_| refusal())?
                    .join()
                    .map_err(|_| refusal())?
            })
        }
        result => result,
    }
}

impl OrdinaryRoot {
    fn observe(pass: &mut LayoutPass, path: &Path) -> anyhow::Result<Self> {
        let exists = pass.open(path, false)?;
        let dirs: Vec<_> = path.ancestors().collect();
        let prefix = dirs
            .into_iter()
            .rev()
            .map_while(|dir| pass.0.get(dir).map(|(_, metadata)| object(metadata)))
            .collect();
        Ok(Self {
            path: path.into(),
            prefix,
            exists,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    fn filesystem_ids() -> (u32, u32) {
        // SAFETY: the reserved ID queries the current filesystem IDs.
        unsafe {
            (
                libc::setfsuid(u32::MAX).cast_unsigned(),
                libc::setfsgid(u32::MAX).cast_unsigned(),
            )
        }
    }

    // The kernel capability change is confined to this scoped thread and
    // its descendants. Linux v3 uses effective/permitted/inheritable triples.
    fn without_capabilities(removed: u32, check: impl FnOnce() + Send) {
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    #[repr(C)]
                    struct CapHeader {
                        version: u32,
                        pid: i32,
                    }
                    let header = CapHeader {
                        version: 0x2008_0522,
                        pid: 0,
                    };
                    let mut data = [0u32; 6];
                    // SAFETY: the header selects six u32s and the current thread.
                    unsafe {
                        assert_eq!(
                            libc::syscall(libc::SYS_capget, &header, data.as_mut_ptr()),
                            0
                        );
                        if data[1] & removed != 0 {
                            data[0] &= !removed;
                            data[1] &= !removed;
                            assert_eq!(libc::syscall(libc::SYS_capset, &header, data.as_ptr()), 0);
                        }
                    }
                    check();
                })
                .join()
                .unwrap();
        });
    }

    const DAC_BYPASS: u32 = (1 << 1) | (1 << 2); // DAC_OVERRIDE, DAC_READ_SEARCH
    const SETUID: u32 = 1 << 7;

    fn assert_workspace_search_denied(workspace: &Path) {
        let error = OrdinaryRoot::observe(&mut LayoutPass::new().unwrap(), workspace)
            .err()
            .unwrap();
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .map(std::io::Error::kind),
            Some(std::io::ErrorKind::PermissionDenied)
        );
    }

    #[test]
    fn workspace_refuses_unassumable_identity_and_preserves_caller_ids() {
        let parent = tempfile::tempdir().unwrap();
        let workspace = parent.path().join("workspace");
        fs::set_permissions(parent.path(), fs::Permissions::from_mode(0o000)).unwrap();

        without_capabilities(DAC_BYPASS | SETUID, || {
            assert_workspace_search_denied(&workspace);
            let before = filesystem_ids();
            let (mut real, mut effective, mut saved) = (0, 0, 0);
            // SAFETY: every pointer refers to separate writable UID storage.
            assert_eq!(
                unsafe { libc::getresuid(&raw mut real, &raw mut effective, &raw mut saved) },
                0
            );
            let denied = (65531..=65535)
                .find(|uid| ![real, effective, saved, before.0].contains(uid))
                .unwrap();
            let mut roots = OrdinaryRoots(Vec::new());
            let error = roots
                .add_workspace(&workspace, denied, before.1)
                .unwrap_err();
            // The refusal came from verifying the requested ID. A plain
            // workspace lookup failure would still carry its io::Error.
            assert!(error.downcast_ref::<std::io::Error>().is_none());
            assert!(roots.0.is_empty());
            assert_eq!(filesystem_ids(), before);
        });
        fs::set_permissions(parent.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn workspace_observes_all_components_and_preserves_caller_ids() {
        let root = tempfile::tempdir().unwrap();
        let private = root.path().join("private");
        let workspace = private.join("workspace");
        fs::create_dir_all(&workspace).unwrap();

        let before = filesystem_ids();
        let root_caller = crate::unix_ffi::effective_uid() == 0;
        let build = if root_caller {
            assert_eq!(before.0, 0);
            fs::set_permissions(root.path(), fs::Permissions::from_mode(0o711)).unwrap();
            for path in [&private, &workspace] {
                std::os::unix::fs::chown(path, Some(65534), Some(65534)).unwrap();
            }
            (65534, 65534)
        } else {
            // Ordinary nextest runs unprivileged. Exercise successful
            // observation under that caller's own filesystem identity.
            before
        };
        for path in [&private, &workspace] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let expected: Vec<_> = workspace
            .ancestors()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .map(|p| object(&fs::metadata(p).unwrap()))
            .collect();

        without_capabilities(DAC_BYPASS, || {
            if root_caller {
                assert_workspace_search_denied(&workspace);
            }
            let mut roots = OrdinaryRoots(Vec::new());
            roots.add_workspace(&workspace, build.0, build.1).unwrap();
            let [observed] = roots.0.as_slice() else {
                panic!("expected one workspace observation");
            };
            assert!(observed.exists);
            assert_eq!(observed.path, workspace);
            assert_eq!(observed.prefix, expected);
            assert_eq!(filesystem_ids(), before);
        });
    }

    #[test]
    fn disjoint_refuses_replaced_shared_ancestor() {
        let root = tempfile::tempdir().unwrap();
        let shared = root.path().join("shared");
        let ordinary = shared.join("ordinary");
        let protected = shared.join("protected");
        fs::create_dir_all(&ordinary).unwrap();
        fs::create_dir(&protected).unwrap();
        let roots = OrdinaryRoots::observe([ordinary.as_path()]).unwrap();
        let check = || {
            let mut pass = LayoutPass::new().unwrap();
            assert!(pass.open(&protected, false).unwrap());
            roots.disjoint(&pass, [protected.as_path()])
        };
        assert!(check().is_ok());

        // Keep the original directory alive so its inode cannot be reused.
        fs::rename(&shared, root.path().join("original")).unwrap();
        fs::create_dir_all(&protected).unwrap();
        assert!(check().is_err());
    }

    #[test]
    fn ordinary_aliases_refuse_in_both_directions() {
        let dir = tempfile::tempdir().unwrap();
        let ordinary = dir.path().join("ordinary");
        let protected = dir.path().join("protected");
        let private = protected.join("private");
        std::fs::create_dir(&ordinary).unwrap();
        std::fs::create_dir_all(&private).unwrap();
        let mut pass = LayoutPass::new().unwrap();
        assert!(pass.open(&private, false).unwrap());

        let check = |roots: &OrdinaryRoots| roots.disjoint(&pass, [private.as_path()]);
        let mut roots = OrdinaryRoots::observe([ordinary.as_path()]).unwrap();
        assert!(check(&roots).is_ok());

        // Model an ordinary mount naming a protected ancestor.
        let alias = roots.0[0].prefix.last_mut().unwrap();
        *alias = object(&pass.0[&protected].1);
        assert!(check(&roots).is_err());

        // Model an ordinary ancestor aliasing the protected root, even
        // though the ordinary workspace beneath it has not been created.
        let absent = ordinary.join("absent");
        let mut roots = OrdinaryRoots::observe([absent.as_path()]).unwrap();
        assert!(check(&roots).is_ok());
        *roots.0[0].prefix.last_mut().unwrap() = object(&pass.0[&private].1);
        assert!(check(&roots).is_err());
    }
}
