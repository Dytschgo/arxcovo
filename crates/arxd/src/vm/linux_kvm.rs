//! Point-in-time Linux x86-64 KVM device access in the calling context.

use std::{
    ffi::CString,
    fs::{File, OpenOptions},
    io,
    mem::MaybeUninit,
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::fs::OpenOptionsExt,
    },
    time::Instant,
};

use super::linux_kvm_paused::Owner;
use crate::unix_ffi::{fstat, openat};

// Linux UAPI: _IO(KVMIO = 0xAE, 0x00) on x86-64.
const KVM_GET_API_VERSION: libc::Ioctl = 0xAE00;
const KVM_API_VERSION: i32 = 12;
// Linux misc device assignment for KVM.
const KVM_DEVICE: (u32, u32) = (10, 232);

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum KvmProbeRefusal {
    InvalidOwner,
    CredentialsUnavailable,
    OwnerMismatch,
    DeviceMissing,
    InspectionFailed,
    UnexpectedDevice,
    AccessDenied,
    OpenFailed,
    DeviceChanged,
    ApiQueryFailed,
    UnsupportedApiVersion,
}

/// Device evidence for the calling thread's context. A future worker must
/// attest its provenance through the held service-child channel. A login
/// invocation can produce a local observation of its own access.
pub(crate) struct KvmDeviceEvidence {
    owner: Owner,
    observed_since: Instant,
}

impl KvmDeviceEvidence {
    #[cfg(test)]
    pub(super) fn fixture(owner: Owner, observed_since: Instant) -> Self {
        Self {
            owner,
            observed_since,
        }
    }

    pub(crate) fn api_version(&self) -> i32 {
        KVM_API_VERSION
    }

    pub(super) fn owner(&self) -> Owner {
        self.owner
    }

    /// Start of the observation, for conservative freshness checks in-process.
    pub(crate) fn observed_since(&self) -> Instant {
        self.observed_since
    }
}

/// Probe from the account and namespace the caller is qualifying. Uses a
/// fixed path and one read-only ioctl. The caller is responsible for stable
/// credentials, a trusted mount namespace and any worker deadline.
pub(crate) fn probe_current_owner_kvm(
    owner_uid: u32,
    owner_gid: u32,
) -> Result<KvmDeviceEvidence, KvmProbeRefusal> {
    probe(&Native, owner_uid, owner_gid)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct DeviceNode {
    kind: libc::mode_t,
    device: (u32, u32),
    filesystem: libc::dev_t,
    inode: libc::ino_t,
}

impl DeviceNode {
    fn is_kvm(self) -> bool {
        self.kind == libc::S_IFCHR && self.device == KVM_DEVICE
    }
}

#[derive(Clone, Copy)]
struct Credentials {
    uids: [u32; 3],
    gids: [u32; 3],
}

trait ProbeIo {
    type Handle;

    fn credentials(&self) -> io::Result<Credentials>;
    fn pin_node(&self) -> io::Result<Self::Handle>;
    fn inspect(&self, handle: &Self::Handle) -> io::Result<DeviceNode>;
    fn open_pinned(&self, node: &Self::Handle) -> io::Result<Self::Handle>;
    fn api_version(&self, device: &Self::Handle) -> io::Result<i32>;
}

fn probe(
    io: &impl ProbeIo,
    owner_uid: u32,
    owner_gid: u32,
) -> Result<KvmDeviceEvidence, KvmProbeRefusal> {
    use KvmProbeRefusal::{
        AccessDenied, ApiQueryFailed, CredentialsUnavailable, DeviceChanged, DeviceMissing,
        InspectionFailed, InvalidOwner, OpenFailed, OwnerMismatch, UnexpectedDevice,
        UnsupportedApiVersion,
    };

    // Match the Linux owner profile. Refuse the supervisor before device I/O.
    let owner = Owner {
        uid: owner_uid,
        gid: owner_gid,
    };
    if !owner.valid() {
        return Err(InvalidOwner);
    }
    let observed_since = Instant::now();
    let credentials = io.credentials().map_err(|_| CredentialsUnavailable)?;
    if credentials.uids != [owner_uid; 3] || credentials.gids != [owner_gid; 3] {
        return Err(OwnerMismatch);
    }

    // Pin with O_PATH first so inspecting an unexpected node never opens its
    // driver. Reopen only that pin and verify the exact descriptor before ioctl.
    let pin = io.pin_node().map_err(|error| match error.kind() {
        io::ErrorKind::NotFound => DeviceMissing,
        io::ErrorKind::PermissionDenied => AccessDenied,
        _ => InspectionFailed,
    })?;
    let node = io.inspect(&pin).map_err(|_| InspectionFailed)?;
    if !node.is_kvm() {
        return Err(UnexpectedDevice);
    }
    let device = io.open_pinned(&pin).map_err(|error| match error.kind() {
        io::ErrorKind::PermissionDenied => AccessDenied,
        _ => OpenFailed,
    })?;
    if io.inspect(&device).map_err(|_| InspectionFailed)? != node {
        return Err(DeviceChanged);
    }

    if io.api_version(&device).map_err(|_| ApiQueryFailed)? != KVM_API_VERSION {
        return Err(UnsupportedApiVersion);
    }
    Ok(KvmDeviceEvidence {
        owner,
        observed_since,
    })
}

struct Native;

impl ProbeIo for Native {
    type Handle = OwnedFd;

    fn credentials(&self) -> io::Result<Credentials> {
        let [mut real_uid, mut effective_uid, mut saved_uid] = [0; 3];
        let [mut real_gid, mut effective_gid, mut saved_gid] = [0; 3];
        // SAFETY: the pointers refer to distinct writable UID values.
        if unsafe { libc::getresuid(&mut real_uid, &mut effective_uid, &mut saved_uid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the pointers refer to distinct writable GID values.
        if unsafe { libc::getresgid(&mut real_gid, &mut effective_gid, &mut saved_gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Credentials {
            uids: [real_uid, effective_uid, saved_uid],
            gids: [real_gid, effective_gid, saved_gid],
        })
    }

    fn pin_node(&self) -> io::Result<OwnedFd> {
        let dev = open_path_directory("/dev")?;
        openat(
            dev.as_fd(),
            c"kvm",
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    }

    fn inspect(&self, handle: &OwnedFd) -> io::Result<DeviceNode> {
        let stat = fstat(handle.as_fd())?;
        Ok(DeviceNode {
            kind: stat.st_mode & libc::S_IFMT,
            device: (libc::major(stat.st_rdev), libc::minor(stat.st_rdev)),
            filesystem: stat.st_dev,
            inode: stat.st_ino,
        })
    }

    fn open_pinned(&self, node: &OwnedFd) -> io::Result<OwnedFd> {
        let fd_dir = open_path_directory("/proc/thread-self/fd")?;
        let mut stat = MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: the descriptor stays open and stat points to writable storage.
        if unsafe { libc::fstatfs(fd_dir.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fstatfs succeeded and initialized stat.
        if i128::from(unsafe { stat.assume_init() }.f_type) != i128::from(libc::PROC_SUPER_MAGIC) {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        let fd_name = CString::new(node.as_raw_fd().to_string()).unwrap();
        // The numeric procfs link refers to the O_PATH pin held by node.
        openat(
            fd_dir.as_fd(),
            &fd_name,
            libc::O_RDWR | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY,
        )
    }

    fn api_version(&self, device: &OwnedFd) -> io::Result<i32> {
        // SAFETY: a verified KVM descriptor is borrowed for this scalar ioctl,
        // whose UAPI takes no argument buffer and returns the version directly.
        let result = unsafe {
            libc::ioctl(
                device.as_raw_fd(),
                KVM_GET_API_VERSION,
                std::ptr::null_mut::<libc::c_void>(),
            )
        };
        if result == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(result)
    }
}

fn open_path_directory(path: &str) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

#[cfg(test)]
mod tests;
