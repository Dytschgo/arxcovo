//! Child of service::native. No additional accessors on Observed.
#![forbid(unsafe_code)]
#[path = "owner_io.rs"]
mod owner_io;
use super::{File, Observed, os};
use crate::service::layout::{Error, Policy, Protection, check_protection, check_unix_ancestor};
use std::path::Path;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Stamp {
    pub(super) device: (u32, u32),
    pub(super) inode: u64,
    pub(super) mount: u64,
    pub(super) directory: bool,
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) mode: u32,
    pub(super) links: u32,
    pub(super) size: u64,
    pub(super) changed: (i64, u32),
    pub(super) modified: (i64, u32),
}

impl Stamp {
    fn aliases(self, other: Self) -> bool {
        (self.device, self.inode) == (other.device, other.inode)
    }
}

fn inspect<O: Origin>(file: &File, directory: bool) -> Result<Stamp, Error> {
    let before = owner_io::stamp(file)?;
    os::local(file)?;
    let facts = os::protection(file)?; // Includes the access ACL check.
    O::check_owner(directory, &facts)?;
    let Protection::Unix { uid, gid, mode } = facts else {
        return Err(Error::Identity);
    };
    if before.directory != directory
        || before.mount == 0
        || before.inode == 0
        || before.links == 0
        || (!directory && before.links != 1)
        || before.changed.1 >= 1_000_000_000
        || before.modified.1 >= 1_000_000_000
        || (before.uid, before.gid, before.mode) != (uid, gid, mode)
        || before != owner_io::stamp(file)?
    {
        return Err(Error::Identity);
    }
    Ok(before)
}

#[derive(Clone, Copy)]
pub(in crate::service) enum Database {
    Passwd,
    Group,
}

impl Database {
    fn path(self) -> &'static str {
        match self {
            Self::Passwd => "/etc/passwd",
            Self::Group => "/etc/group",
        }
    }
}

pub(in crate::service) trait Origin: Clone {
    fn walk(&self, which: Database) -> Result<Observed, Error>;
    fn check_owner(directory: bool, facts: &Protection) -> Result<(), Error>;
}

#[derive(Clone, Copy)]
pub(in crate::service) struct FixedAccounts;
impl Origin for FixedAccounts {
    fn walk(&self, which: Database) -> Result<Observed, Error> {
        os::open(Path::new(which.path()), false, true, true)
    }

    fn check_owner(directory: bool, facts: &Protection) -> Result<(), Error> {
        if directory {
            check_unix_ancestor(os::PLATFORM, facts)
        } else {
            check_protection(os::PLATFORM, Policy::BinaryIntegrity, true, facts)
        }
    }
}

#[derive(PartialEq, Eq)]
struct Walk {
    root: Stamp,
    etc: Stamp,
    leaf: Stamp,
}

fn inspect_walk<O: Origin>(pin: &Observed) -> Result<Walk, Error> {
    let [root, etc] = pin._ancestors.as_slice() else {
        return Err(Error::Identity);
    };
    let root = inspect::<O>(root, true)?;
    let etc = inspect::<O>(etc, true)?;
    if root.aliases(etc) {
        return Err(Error::Identity);
    }
    let leaf = inspect::<O>(&pin.file, false)?;
    if !matches!(pin.protection(), Protection::Unix {uid, gid, mode}
        if (*uid, *gid, *mode) == (leaf.uid, leaf.gid, leaf.mode))
    {
        return Err(Error::Identity);
    }
    Ok(Walk { root, etc, leaf })
}

/// Fixed order: root, etc, passwd, group. dev is Linux st_dev.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::service) struct Object {
    pub(in crate::service) dev: u64,
    pub(in crate::service) ino: u64,
    pub(in crate::service) mount: u64,
}

pub(in crate::service) struct Handles<O> {
    origin: O,
    passwd: Observed,
    group: Observed,
    walks: [Walk; 2],
}

impl<O: Origin> Handles<O> {
    pub(in crate::service) fn objects(&self) -> [Object; 4] {
        let [p, g] = &self.walks;
        [p.root, p.etc, p.leaf, g.leaf].map(|s| Object {
            dev: owner_io::device(s.device),
            ino: s.inode,
            mount: s.mount,
        })
    }

    pub(in crate::service) fn open(
        origin: O,
        check: &mut impl FnMut() -> Result<(), Error>,
    ) -> Result<Self, Error> {
        check()?;
        let passwd = origin.walk(Database::Passwd)?;
        check()?;
        let group = origin.walk(Database::Group)?;
        check()?;
        let p = inspect_walk::<O>(&passwd)?;
        let g = inspect_walk::<O>(&group)?;
        if p.root != g.root || p.etc != g.etc || p.leaf.aliases(g.leaf) {
            return Err(Error::Identity);
        }
        Ok(Self {
            origin,
            passwd,
            group,
            walks: [p, g],
        })
    }

    pub(in crate::service) fn verify(&self) -> Result<(), Error> {
        if inspect_walk::<O>(&self.passwd)? != self.walks[0]
            || inspect_walk::<O>(&self.group)? != self.walks[1]
        {
            return Err(Error::Identity);
        }
        Ok(())
    }

    pub(in crate::service) fn reopen(
        &self,
        check: &mut impl FnMut() -> Result<(), Error>,
    ) -> Result<Self, Error> {
        let fresh = Self::open(self.origin.clone(), check)?;
        if fresh.walks != self.walks {
            return Err(Error::Identity);
        }
        Ok(fresh)
    }

    // Read exactly the observed length from offset zero, then require actual
    // EOF. A short read is allowed, a short file or an unreadable tail is not.
    pub(in crate::service) fn read(
        &self,
        which: Database,
        limit: usize,
        check: &mut impl FnMut() -> Result<(), Error>,
    ) -> Result<Vec<u8>, Error> {
        let (file, walk) = match which {
            Database::Passwd => (&self.passwd.file, &self.walks[0]),
            Database::Group => (&self.group.file, &self.walks[1]),
        };
        let len = usize::try_from(walk.leaf.size).map_err(|_| Error::Identity)?;
        if len == 0 || len > limit || len > 1 << 20 {
            return Err(Error::Identity);
        }
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(len).map_err(|_| Error::Identity)?;
        bytes.resize(len, 0);
        let mut offset = 0;
        while offset < len {
            check()?;
            let n = owner_io::read_at(file, &mut bytes[offset..], offset as u64)?;
            if n == 0 || n > len - offset {
                return Err(Error::Identity);
            }
            offset += n;
        }
        check()?;
        if owner_io::read_at(file, &mut [0], len as u64)? != 0 {
            return Err(Error::Identity);
        }
        check()?;
        Ok(bytes)
    }
}
#[cfg(test)]
#[path = "owner_handles_tests.rs"]
mod tests;
#[cfg(test)]
pub(in crate::service) use tests::AccountFixture;
