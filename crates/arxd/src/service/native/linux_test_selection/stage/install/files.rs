//! Descriptor-relative publication. Retain the old leaf until the checked rename.
#![forbid(unsafe_code)]

use super::{Error, File, Leaf, NAMES, Result};
use crate::service::{
    config::MAX_CONFIG_BYTES,
    native::{
        linux_test_selection::{regular_single_link, stat, verify_child},
        os,
    },
};
use rustix::fs::{self, AtFlags, Mode, OFlags, RenameFlags};
use std::{
    ffi::{CStr, CString},
    io::Write,
    os::unix::fs::FileExt,
};
use zeroize::Zeroizing;

pub(super) const PRIVATE: u32 = 0o600;
pub(super) const UNIT: u32 = 0o644;
const SECRET: u32 = 0o400;
const KEY: &CStr = c"linux-test-recovery.seed";

#[derive(Clone, Copy)]
pub(super) struct Dir<'a> {
    pub(super) file: &'a File,
    #[cfg(test)]
    pub(super) owner: (u32, u32),
}

impl Dir<'_> {
    fn rights(self, file: &File, mode: u32) -> Result<()> {
        os::protection(file)?; // Refuse even a masked access ACL.
        let st = stat(file)?;
        #[cfg(test)]
        let owner = self.owner;
        #[cfg(not(test))]
        let owner = (0, 0);
        if (st.st_uid, st.st_gid) != owner || st.st_mode & 0o7777 != mode {
            return Err(Error::Permissions);
        }
        Ok(())
    }

    pub(super) fn directory(self, mode: u32) -> Result<()> {
        self.rights(self.file, mode)?;
        if stat(self.file)?.st_mode & libc::S_IFMT != libc::S_IFDIR
            || fs::fgetxattr_query(self.file, c"system.posix_acl_default")
                != Err(rustix::io::Errno::NODATA)
        {
            return Err(Error::Permissions);
        }
        Ok(())
    }

    fn check(self, file: &File, mode: u32) -> Result<()> {
        self.rights(file, mode)?;
        let st = stat(file)?;
        if !regular_single_link(&st)
            || st.st_dev != stat(self.file)?.st_dev
            || usize::try_from(st.st_size).map_err(|_| Error::Layout)? > MAX_CONFIG_BYTES
        {
            return Err(Error::Layout);
        }
        Ok(())
    }

    pub(super) fn read(self, name: &CStr, mode: u32) -> Result<Option<Vec<u8>>> {
        let Some(mut leaf) = Leaf::open(self.file, name)? else {
            return Ok(None);
        };
        let check = |file: &File| self.check(file, mode);
        let bytes = leaf.read(&check)?;
        leaf.verify(self.file, name, &check)?;
        Ok(Some(bytes))
    }

    pub(super) fn input(self, name: &CStr) -> Result<Vec<u8>> {
        self.read(name, PRIVATE)?.ok_or(Error::Config)
    }

    pub(super) fn key(self) -> Result<Option<Zeroizing<[u8; 32]>>> {
        let Some(leaf) = Leaf::open(self.file, KEY)? else {
            return Ok(None);
        };
        let check = |file: &File| self.check(file, SECRET);
        check(&leaf.file)?;
        if leaf.initial.st_size != 32 {
            return Err(Error::Config);
        }
        let mut seed = Zeroizing::new([0; 32]);
        leaf.file
            .read_exact_at(&mut seed[..], 0)
            .map_err(|_| Error::Layout)?;
        leaf.verify(self.file, KEY, &check)?;
        if *seed == [0; 32] {
            return Err(Error::Config);
        }
        Ok(Some(seed))
    }

    pub(super) fn create_key(self, seed: &[u8; 32]) -> Result<()> {
        self.publish(KEY, SECRET, seed)?;
        if self.key()?.is_none_or(|stored| *stored != *seed) {
            return Err(Error::Config);
        }
        Ok(())
    }

    /// Remove the one-use preparation and return the exact bytes removed, read
    /// from the same checked leaf that is then verified and unlinked.
    pub(super) fn withdraw(self) -> Result<Option<Vec<u8>>> {
        let name = NAMES[4];
        let Some(mut old) = Leaf::open(self.file, name)? else {
            return Ok(None);
        };
        let check = |f: &File| self.check(f, PRIVATE);
        let bytes = old.read(&check)?;
        old.verify(self.file, name, &check)?;
        fs::unlinkat(self.file, name, AtFlags::empty()).map_err(|_| Error::Layout)?;
        self.sync()?;
        Ok(Some(bytes))
    }

    fn sync(self) -> Result<()> {
        self.file.sync_all().map_err(|_| Error::Layout)
    }

    pub(super) fn replace(self, name: &CStr, mode: u32, bytes: &[u8]) -> Result<()> {
        self.publish(name, mode, bytes)?;
        if self.read(name, mode)?.as_deref() != Some(bytes) {
            return Err(Error::Layout);
        }
        Ok(())
    }

    fn publish(self, name: &CStr, mode: u32, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() || bytes.len() > MAX_CONFIG_BYTES {
            return Err(Error::Config);
        }
        let old = Leaf::open(self.file, name)?;
        if old.is_some() && (name == KEY || name == NAMES[4]) {
            return Err(Error::Layout);
        }
        let mut random = [0; 16];
        getrandom::fill(&mut random).map_err(|_| Error::Layout)?;
        let temp =
            CString::new(format!(".stage-{}", hex::encode(random))).map_err(|_| Error::Layout)?;
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        let file = File::from(
            fs::openat(self.file, &temp, flags, Mode::from_raw_mode(mode))
                .map_err(|_| Error::Layout)?,
        );
        let write = || -> Result<()> {
            fs::fchmod(&file, Mode::from_raw_mode(mode)).map_err(|_| Error::Layout)?;
            self.check(&file, mode)?;
            (&file).write_all(bytes).map_err(|_| Error::Layout)?;
            file.sync_all().map_err(|_| Error::Layout)?;
            self.check(&file, mode)?;
            verify_child(self.file, &file, &temp)?;
            let flags = if let Some(leaf) = old {
                leaf.verify(self.file, name, &|f| self.check(f, mode))?;
                RenameFlags::empty()
            } else {
                RenameFlags::NOREPLACE
            };
            fs::renameat_with(self.file, &temp, self.file, name, flags).map_err(|_| Error::Layout)
        };
        if let Err(e) = write() {
            if verify_child(self.file, &file, &temp).is_ok() {
                let _ = fs::unlinkat(self.file, &temp, AtFlags::empty());
            }
            return Err(e);
        }
        self.sync()?;
        verify_child(self.file, &file, name)?;
        self.check(&file, mode)
    }
}
