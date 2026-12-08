//! Read the installed inventory and TEST selection under the config writer lock.
#![forbid(unsafe_code)]

use super::{
    Error, Layout, NativeResolver, Observed, Policy, ServiceConfig, bounded_read, check_protection,
    checked, components, os,
};
use crate::{
    service::{
        layout::{Platform, check_unix_ancestor},
        linux_test_vm_enrollment::{LinuxTestVmEnrollment, ValidatedLinuxTestVmEnrollment},
    },
    unix_ffi::{flock, fstat, fstatat, openat},
};
use std::{
    ffi::{CStr, CString},
    fs::File,
    os::fd::AsFd,
    path::Path,
};

const INVENTORY: &CStr = c"arxd.json";
const SELECTION: &CStr = c"linux-test-vm.json";

pub(in crate::service) fn read_installed_config(
    layout: &Layout,
) -> Result<(ServiceConfig, Option<ValidatedLinuxTestVmEnrollment>), Error> {
    if layout.platform() != Platform::Linux
        || layout.config().file_name() != Some("arxd.json".as_ref())
    {
        return Err(Error::Layout);
    }
    let path = layout.config().parent().ok_or(Error::Layout)?;
    let parent = checked(path, true, Policy::PrivateDirectory, false)?;
    read_pair(
        &parent.file,
        |file| protect(file, Policy::PrivateFile),
        || verify_parent(path, &parent),
        |inventory, selection| parse_pair(layout, &NativeResolver, inventory, selection),
    )
}

fn parse_pair(
    layout: &Layout,
    resolver: &impl super::Resolver,
    inventory: &[u8],
    selection: Option<&[u8]>,
) -> Result<(ServiceConfig, Option<ValidatedLinuxTestVmEnrollment>), Error> {
    let config = ServiceConfig::parse_inventory(inventory, layout, resolver)?;
    let enrollment = match selection {
        Some(bytes) => LinuxTestVmEnrollment::parse(bytes)
            .and_then(|input| input.validate(layout, &config, resolver))
            .map_err(|_| Error::Config)?,
        None => None,
    };
    if enrollment.is_some() && !cfg!(target_arch = "x86_64") {
        return Err(Error::Config);
    }
    Ok((config, enrollment))
}

fn read_pair<T>(
    parent: &File,
    check_leaf: impl Fn(&File) -> Result<(), Error>,
    verify_parent: impl Fn() -> Result<(), Error>,
    parse: impl FnOnce(&[u8], Option<&[u8]>) -> Result<T, Error>,
) -> Result<T, Error> {
    // The owner publisher holds LOCK_EX on this directory. A concurrent
    // publication refuses startup instead of mixing the two generations.
    flock(parent.as_fd(), libc::LOCK_SH | libc::LOCK_NB).map_err(|_| Error::Layout)?;
    verify_parent()?;
    let mut inventory = Leaf::open(parent, INVENTORY)?.ok_or(Error::Layout)?;
    let mut selection = Leaf::open(parent, SELECTION)?;
    let inventory_bytes = inventory.read(&check_leaf)?;
    let selection_bytes = selection
        .as_mut()
        .map(|leaf| leaf.read(&check_leaf))
        .transpose()?;
    let parsed = parse(&inventory_bytes, selection_bytes.as_deref());
    inventory.verify(parent, INVENTORY, &check_leaf)?;
    match &selection {
        Some(leaf) => leaf.verify(parent, SELECTION, &check_leaf)?,
        None if named(parent, SELECTION)?.is_some() => return Err(Error::Layout),
        None => {}
    }
    verify_parent()?;
    parsed
}

fn protect(file: &File, policy: Policy) -> Result<(), Error> {
    check_protection(Platform::Linux, policy, true, &os::protection(file)?)
}

fn verify_parent(path: &Path, parent: &Observed) -> Result<(), Error> {
    let Observed {
        _ancestors: ancestors,
        file,
        ..
    } = parent;
    let names = components(path, false)?;
    if names.len() != ancestors.len() {
        return Err(Error::Layout);
    }
    let children = ancestors.iter().skip(1).chain([file]);
    for ((ancestor, child), name) in ancestors.iter().zip(children).zip(names) {
        os::local(ancestor)?;
        check_unix_ancestor(Platform::Linux, &os::protection(ancestor)?)?;
        let name = CString::new(name).map_err(|_| Error::Layout)?;
        verify_child(ancestor, child, &name)?;
    }
    os::local(file)?;
    protect(file, Policy::PrivateDirectory)
}

fn verify_child(parent: &File, child: &File, name: &CStr) -> Result<(), Error> {
    let held = stat(child)?;
    if !named(parent, name)?.is_some_and(|entry| same_object(&held, &entry)) {
        return Err(Error::Layout);
    }
    Ok(())
}

fn named(parent: &File, name: &CStr) -> Result<Option<libc::stat>, Error> {
    match fstatat(parent.as_fd(), name, libc::AT_SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(stat)),
        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(_) => Err(Error::Layout),
    }
}

fn stat(file: &File) -> Result<libc::stat, Error> {
    fstat(file.as_fd()).map_err(|_| Error::Layout)
}

fn same_object(before: &libc::stat, after: &libc::stat) -> bool {
    (before.st_dev, before.st_ino) == (after.st_dev, after.st_ino)
}

fn regular_single_link(stat: &libc::stat) -> bool {
    stat.st_mode & libc::S_IFMT == libc::S_IFREG && stat.st_nlink == 1
}

struct Leaf {
    file: File,
    initial: libc::stat,
}

impl Leaf {
    fn open(parent: &File, name: &CStr) -> Result<Option<Self>, Error> {
        // Inspect the entry before opening for data so a configured device
        // cannot execute its open handler. Recheck the opened object as well.
        let before = named(parent, name)?;
        if before
            .as_ref()
            .is_some_and(|entry| !regular_single_link(entry))
        {
            return Err(Error::Layout);
        }
        let file = match openat(
            parent.as_fd(),
            name,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        ) {
            Ok(fd) => File::from(fd),
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) && before.is_none() => {
                return Ok(None);
            }
            Err(_) => return Err(Error::Layout),
        };
        os::local(&file)?;
        let initial = stat(&file)?;
        if !regular_single_link(&initial)
            || !before.is_some_and(|entry| same_object(&entry, &initial))
        {
            return Err(Error::Layout);
        }
        Ok(Some(Self { file, initial }))
    }

    fn read(&mut self, check: &impl Fn(&File) -> Result<(), Error>) -> Result<Vec<u8>, Error> {
        check(&self.file)?;
        bounded_read(&mut self.file, Error::Layout)
    }

    fn verify(
        &self,
        parent: &File,
        name: &CStr,
        check: &impl Fn(&File) -> Result<(), Error>,
    ) -> Result<(), Error> {
        os::local(&self.file)?;
        let current = stat(&self.file)?;
        if !regular_single_link(&current) || !same_object(&current, &self.initial) {
            return Err(Error::Layout);
        }
        check(&self.file)?;
        let version = |st: &libc::stat| {
            (
                st.st_size,
                st.st_mtime,
                st.st_mtime_nsec,
                st.st_ctime,
                st.st_ctime_nsec,
            )
        };
        if version(&current) != version(&self.initial) {
            return Err(Error::Layout);
        }
        verify_child(parent, &self.file, name)
    }
}

// The private stage set reader; F-3b composes it behind the qualify control exchange.
#[cfg(test)]
#[path = "linux_test_selection/stage.rs"]
mod stage;
#[cfg(test)]
#[path = "linux_test_selection/tests.rs"]
pub(super) mod tests;
