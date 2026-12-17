//! Read the installed inventory and TEST selection under the config writer lock.
#![forbid(unsafe_code)]

use super::{
    Error, Layout, Observed, Policy, Resolver, ServiceConfig, bounded_read, check_protection,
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

/// `resolver` is the service's own (ADR 0101 D2-2): this re-parse runs in
/// `arxd.service`, so its owner lookup is agreed live like every other.
pub(in crate::service) fn read_installed_config(
    layout: &Layout,
    resolver: &impl Resolver,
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
        |inventory, selection| parse_pair(layout, resolver, inventory, selection),
    )
}

fn parse_pair(
    layout: &Layout,
    resolver: &impl Resolver,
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

/// The public selection seen through the held config parent: its `(dev, ino)` and either the
/// proven absence of `linux-test-vm.json` or that single-link regular file.
pub(in crate::service) struct PublicObservation {
    pub(in crate::service) parent: (u64, u64),
    pub(in crate::service) file: Option<PublicFile>,
}

/// One observed public file: leaf `(dev, ino)`, permission bits, owner and exact bytes.
pub(in crate::service) struct PublicFile {
    pub(in crate::service) leaf: (u64, u64),
    pub(in crate::service) mode: u32,
    pub(in crate::service) uid: u32,
    pub(in crate::service) gid: u32,
    pub(in crate::service) bytes: Vec<u8>,
}

/// Reads the public selection with the same checked reader as startup: the pinned config
/// parent and every ancestor re-verified before and after, the publisher's shared lock, no
/// symlink at any component (`O_NOFOLLOW` relative to the held parent), a single-link regular
/// protected leaf whose identity, length and times do not change across the read.
pub(in crate::service) fn read_public_selection(
    layout: &Layout,
) -> Result<PublicObservation, Error> {
    let path = layout.config().parent().ok_or(Error::Layout)?;
    let parent = checked(path, true, Policy::PrivateDirectory, false)?;
    read_public_at(
        &parent.file,
        |file| protect(file, Policy::PrivateFile),
        || verify_parent(path, &parent),
    )
}

fn read_public_at(
    parent: &File,
    check_leaf: impl Fn(&File) -> Result<(), Error>,
    verify_parent: impl Fn() -> Result<(), Error>,
) -> Result<PublicObservation, Error> {
    flock(parent.as_fd(), libc::LOCK_SH | libc::LOCK_NB).map_err(|_| Error::Layout)?;
    verify_parent()?;
    let held = stat(parent)?;
    let file = match Leaf::open(parent, SELECTION)? {
        Some(mut leaf) => {
            let bytes = leaf.read(&check_leaf)?;
            leaf.verify(parent, SELECTION, &check_leaf)?;
            let st = leaf.initial;
            Some(PublicFile {
                leaf: (st.st_dev, st.st_ino),
                mode: st.st_mode & 0o7777,
                uid: st.st_uid,
                gid: st.st_gid,
                bytes,
            })
        }
        None if named(parent, SELECTION)?.is_some() => return Err(Error::Layout),
        None => None,
    };
    verify_parent()?;
    Ok(PublicObservation {
        parent: (held.st_dev, held.st_ino),
        file,
    })
}

// The private stage set reader, reached only from an `ARXQ` peer whose kernel credentials
// resolved (F-3f); ordinary startup never calls it.
#[path = "linux_test_selection/stage.rs"]
mod stage;
#[cfg(all(
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(in crate::service) use stage::install::{install_entry, recovery_entry};

/// One authenticated, immutable private stage generation. The service pins its digest on the
/// control exchange at `ACK` and composes the installed effects from these pins only.
pub(in crate::service) struct PrivateStage(stage::Stage);

/// Reads the locked private stage set for this manager invocation and host boot; `None` when
/// no private file exists. The one-use preparation is spent durably in the private release DB
/// by insert-unique before any qualifier birth; `consumed` reads that DB, so a spent
/// preparation never stages again. Mere presence here starts no work. `resolver` is the
/// service's own live-agreement resolver (ADR 0101 D2-2).
pub(in crate::service) fn read_private_stage(
    layout: &Layout,
    resolver: &impl Resolver,
    invocation: [u8; 16],
    boot: [u8; 16],
    consumed: &dyn Fn(&[u8; 32]) -> bool,
) -> Result<Option<PrivateStage>, Error> {
    let expected = stage::Expected {
        layout,
        resolver,
        invocation,
        boot,
        consumed,
    };
    Ok(stage::read_stage(&expected)?.map(PrivateStage))
}

/// `(nonce, transaction, deployment, release digest, candidate digest, deadline UTC ms,
/// deadline CLOCK_MONOTONIC ms)` of the one-use preparation marker.
pub(in crate::service) type PreparationPins =
    ([u8; 32], [u8; 16], [u8; 16], [u8; 32], [u8; 32], i64, i64);

impl PrivateStage {
    pub(in crate::service) fn digest(&self) -> [u8; 32] {
        self.0.digest
    }
    /// The validated candidate enrollment; the strict selection shares exactly this `Arc`.
    pub(in crate::service) fn candidate(&self) -> &std::sync::Arc<ValidatedLinuxTestVmEnrollment> {
        &self.0.candidate
    }
    /// The one-use preparation marker ([`PreparationPins`]).
    pub(in crate::service) fn preparation(&self) -> PreparationPins {
        let p = self.0.preparation;
        let deadlines = (p.deadline_utc_ms, p.deadline_monotonic_ms);
        let ids = (p.nonce, p.transaction_id, p.deployment_id);
        (
            ids.0,
            ids.1,
            ids.2,
            p.release_digest,
            p.candidate_digest,
            deadlines.0,
            deadlines.1,
        )
    }
    /// SHA-256 of the exact inactive public file, or `None` for its proven absence.
    pub(in crate::service) fn preimage_sha256(&self) -> Option<[u8; 32]> {
        match self.0.preimage {
            stage::Preimage::Absent => None,
            stage::Preimage::Disabled(pin) => Some(pin.sha256.0),
        }
    }
    /// Expected source revision, policy fingerprint, recovery key and running ELF digest.
    pub(in crate::service) fn release(&self) -> ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) {
        let (source, policy, key) = self.0.release;
        (source, policy, key, self.0.expected_elf)
    }
    /// Stable host id and enrollment generation.
    pub(in crate::service) fn host(&self) -> ([u8; 16], u64) {
        self.0.host
    }
    /// The typed M1 launch tuple (stage v3): fixed actor leaf, full B1 pin, release `arxd`
    /// digest and the launch closure already checked against both images.
    pub(in crate::service) fn launch(&self) -> crate::service::launch::LaunchPins {
        self.0.launch
    }
    /// Domain-separated digest over the four workload asset pins (length, full and verity
    /// digests), the qualifier and guest exec closures and the enrolled QEMU distribution: the
    /// asset generation receipts bind. The v3 `b1_attestor` pin and `launch_closure` are not
    /// part of it; they travel separately in [`Self::launch`] (`LaunchPins`).
    pub(in crate::service) fn asset_generation(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let a = &self.0.host_pins.assets;
        let mut h = Sha256::new_with_prefix(b"arxcovo/linux-test/asset-generation/v1\0");
        for pin in [a.qemu, a.seabios, a.ovmf_code, a.bootstrap] {
            h.update(pin.length.to_le_bytes());
            h.update(pin.sha256.0);
            h.update(pin.verity_sha256.0);
        }
        h.update(a.qualifier_closure.0);
        h.update(a.guest_closure.0);
        let d = self.0.distribution.pin();
        for part in [
            d.distribution,
            d.package,
            d.package_release,
            d.machine,
            d.accelerator,
        ] {
            h.update(u64::try_from(part.len()).unwrap_or(u64::MAX).to_le_bytes());
            h.update(part.as_bytes());
        }
        d.qmp_version.iter().for_each(|v| h.update(v.to_le_bytes()));
        h.finalize().into()
    }
    /// `(recipe digest, template id, golden generation, media generation)`.
    pub(in crate::service) fn golden(&self) -> ([u8; 32], [u8; 16], [u8; 16], u64) {
        let g = self.0.host_pins.golden;
        (g.recipe.0, g.template.0, g.generation.0, g.media_generation)
    }
    /// `(quota bytes, quota objects, probe bytes, probe objects)`.
    pub(in crate::service) fn storage(&self) -> (u64, u64, u64, u64) {
        let s = self.0.host_pins.storage;
        (
            s.quota_bytes,
            s.quota_objects,
            s.probe_bytes,
            s.probe_objects,
        )
    }
    /// `(vcpus, guest RAM bytes, overhead RAM bytes, image, metadata, staging bytes)`.
    pub(in crate::service) fn workload(&self) -> (u32, u64, u64, u64, u64, u64) {
        let w = self.0.host_pins.workload;
        let mib = |v: u64| v.saturating_mul(1 << 20);
        let ram = (mib(w.guest_ram_mib), mib(w.overhead_ram_mib));
        let disk = (w.image_bytes, w.metadata_bytes, w.staging_bytes);
        (w.vcpus, ram.0, ram.1, disk.0, disk.1, disk.2)
    }
    /// `(workload, network, hierarchy)` policy digests.
    pub(in crate::service) fn policy(&self) -> ([u8; 32], [u8; 32], [u8; 32]) {
        let p = self.0.host_pins.policy;
        (p.workload.0, p.network.0, p.hierarchy.0)
    }
    /// The approved qualify cutoff in `CLOCK_MONOTONIC` milliseconds.
    pub(in crate::service) fn qualify_cutoff_ms(&self) -> u64 {
        self.0.cutoffs.qualify
    }
}
#[cfg(test)]
#[path = "linux_test_selection/tests.rs"]
pub(super) mod tests;
