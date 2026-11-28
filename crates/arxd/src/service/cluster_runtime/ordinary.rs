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
        let observe = || OrdinaryRoot::observe(&mut LayoutPass::new()?, path);
        let root = match observe() {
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
                                if libc::setfsuid(u32::MAX) as u32 != uid
                                    || libc::setfsgid(u32::MAX) as u32 != gid
                                {
                                    return Err(refusal());
                                }
                            }
                            observe()
                        })
                        .map_err(|_| refusal())?
                        .join()
                        .map_err(|_| refusal())?
                })?
            }
            result => result?,
        };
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
        frame[..4].copy_from_slice(&(size as u32).to_be_bytes());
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
