#![cfg_attr(not(test), allow(dead_code))]

use std::{
    fs::File,
    io::{Read, Write},
};

use rustix::{
    fs::{self, AtFlags, FileType, Mode, OFlags, ResolveFlags, StatxFlags},
    io::Errno,
};

use super::{
    Id,
    linux_test_admission::{
        Control, HeldControls, Hierarchy, Refusal, Result, Scope, ScopeRole, Sharing,
    },
    paths::FileIdentity,
};

const LIMIT: u64 = 4096;
const MAX_DEPTH: usize = 64;
/// Traversal-only directory handles. `O_PATH` needs search permission on the parent alone, so
/// the root-owned search-only (`0711`) `actor` and inaccessible (`0700`) `actor/process` of
/// ADR 0101 D2-2 stay walkable by the non-root installed actor, where `O_RDONLY` is `EACCES`.
/// Such a handle anchors `*at` calls, `statx` and `fstatfs`, never `getdents`: a directory
/// that is enumerated must be opened `O_RDONLY`.
pub(super) const TRAVERSE: OFlags = OFlags::PATH.union(OFlags::DIRECTORY);

/// The writer permit must exclude replacement, migration and competing writes
/// against the enrolled hierarchy. The kernel path walk establishes object
/// identity independently of that installed policy.
pub(super) trait ControlFence {
    type Permit<'a>
    where
        Self: 'a;

    fn permit(&self) -> Result<Self::Permit<'_>>;
}

struct Directory {
    name: String,
    held: File,
    identity: FileIdentity,
}

pub(super) struct HeldCgroup<F> {
    ancestors: Vec<Directory>,
    hierarchy: Hierarchy,
    fence: F,
}

impl<F: ControlFence> HeldCgroup<F> {
    pub(super) fn open(
        root: File,
        boot: Id,
        namespace: Id,
        path: &[(&str, ScopeRole, Sharing)],
        fence: F,
    ) -> Result<Self> {
        if fs::fstatfs(&root).map_err(|_| Refusal::Hierarchy)?.f_type != libc::CGROUP2_SUPER_MAGIC {
            return Err(Refusal::Hierarchy);
        }
        Self::walk(root, boot, namespace, path, fence)
    }

    /// The no-follow, beneath-only, same-mount walk under an already verified root. Every
    /// ancestor is a [`TRAVERSE`] handle: controls are opened relative to it.
    fn walk(
        root: File,
        boot: Id,
        namespace: Id,
        path: &[(&str, ScopeRole, Sharing)],
        fence: F,
    ) -> Result<Self> {
        if !(2..MAX_DEPTH).contains(&path.len()) {
            return Err(Refusal::Hierarchy);
        }
        let (root_id, mount) = directory_key(&root).map_err(|_| Refusal::Hierarchy)?;
        let mut ancestors = vec![Directory {
            name: String::new(),
            held: root,
            identity: root_id,
        }];
        let mut scopes = vec![Scope {
            directory: root_id,
            parent: None,
            role: ScopeRole::HostRoot,
            sharing: Sharing::Owner,
        }];
        for &(name, role, sharing) in path {
            let parent = ancestors.last().ok_or(Refusal::Hierarchy)?;
            let held =
                open_component(&parent.held, name, TRAVERSE).map_err(|_| Refusal::Hierarchy)?;
            let (identity, actual_mount) = directory_key(&held).map_err(|_| Refusal::Hierarchy)?;
            if actual_mount != mount {
                return Err(Refusal::Hierarchy);
            }
            scopes.push(Scope {
                directory: identity,
                parent: Some(parent.identity),
                role,
                sharing,
            });
            ancestors.push(Directory {
                name: name.into(),
                held,
                identity,
            });
        }
        let hierarchy =
            Hierarchy::from_held_path(boot, namespace, u128::from(mount).to_le_bytes(), scopes)?;
        Ok(Self {
            ancestors,
            hierarchy,
            fence,
        })
    }

    pub(super) fn hierarchy(&self) -> &Hierarchy {
        &self.hierarchy
    }

    pub(super) fn verify_path(&self) -> Result<()> {
        let [root, rest @ ..] = self.ancestors.as_slice() else {
            return Err(Refusal::Hierarchy);
        };
        let (_, mount) = directory_key(&root.held).map_err(|_| Refusal::Hierarchy)?;
        let mut parent = root;
        for child in rest {
            let current = open_component(&parent.held, &child.name, TRAVERSE)
                .map_err(|_| Refusal::Hierarchy)?;
            if directory_key(&current).map_err(|_| Refusal::Hierarchy)? != (child.identity, mount) {
                return Err(Refusal::Hierarchy);
            }
            parent = child;
        }
        Ok(())
    }
}

impl<F: ControlFence> HeldControls for HeldCgroup<F> {
    fn read(&self, directory: FileIdentity, control: Control) -> Result<impl Read> {
        let directory = self
            .ancestors
            .iter()
            .find(|entry| entry.identity == directory)
            .ok_or(Refusal::Hierarchy)?;
        let file = open_component(&directory.held, control.filename(), OFlags::RDONLY)
            .map_err(|_| Refusal::Control)?;
        Ok(file.take(LIMIT + 1))
    }

    fn write_leaf(&mut self, leaf: FileIdentity, control: Control, value: &str) -> Result<()> {
        let directory = self.ancestors.last().ok_or(Refusal::Hierarchy)?;
        if directory.identity != leaf {
            return Err(Refusal::Hierarchy);
        }
        if !control.valid_leaf_value(value) {
            return Err(Refusal::Control);
        }
        let _permit = self.fence.permit()?;
        self.verify_path()?;
        let mut file = open_component(&directory.held, control.filename(), OFlags::WRONLY)
            .map_err(|_| Refusal::Control)?;
        let count = file.write(value.as_bytes()).map_err(|_| Refusal::Control)?;
        if count != value.len() {
            return Err(Refusal::Control);
        }
        Ok(())
    }
}

pub(super) fn open_component(at: &File, name: &str, flags: OFlags) -> rustix::io::Result<File> {
    if name.is_empty() || matches!(name, "." | "..") || name.contains('/') {
        return Err(Errno::INVAL);
    }
    // `openat2` refuses `O_PATH` with anything beyond `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
    let nonblock = if flags.contains(OFlags::PATH) {
        OFlags::empty()
    } else {
        OFlags::NONBLOCK
    };
    fs::openat2(
        at,
        name,
        flags | OFlags::NOFOLLOW | OFlags::CLOEXEC | nonblock,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )
    .map(File::from)
}

pub(super) fn directory_key(file: &File) -> rustix::io::Result<(FileIdentity, u64)> {
    let mask = StatxFlags::TYPE | StatxFlags::INO | StatxFlags::MNT_ID;
    let stat = fs::statx(file, c"", AtFlags::EMPTY_PATH, mask)?;
    if stat.stx_mask & mask.bits() != mask.bits()
        || FileType::from_raw_mode(stat.stx_mode.into()) != FileType::Directory
        || stat.stx_ino == 0
        || stat.stx_mnt_id == 0
    {
        return Err(Errno::INVAL);
    }
    Ok((
        FileIdentity {
            volume: fs::makedev(stat.stx_dev_major, stat.stx_dev_minor),
            file: u128::from(stat.stx_ino).to_le_bytes(),
        },
        stat.stx_mnt_id,
    ))
}

#[cfg(test)]
mod tests;
