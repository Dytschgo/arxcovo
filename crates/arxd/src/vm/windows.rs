//! Candidate Windows mechanisms. The runtime has no production issuer.
#![allow(
    dead_code,
    reason = "private native adapter awaits owner qualification and slice 4 wiring"
)]

#[cfg(test)]
use super::qemu_args::InstallerArtifact;
use super::{
    guest::GuestChannel,
    paths::{ArtifactPin, ArtifactRole, FileIdentity, LocalPath},
    qemu_args::{CommandPlan, PlanKind, SerialName},
    qmp::{ChannelError, Qmp},
    runtime::{
        FRESHNESS, InstallerFailure, InstallerFailureReason, InstallerStage, NativeRefusal,
        StopDisposition, StopEvidence, fresh_observation,
    },
    selection_epoch::Invalidation,
};
#[cfg(test)]
use crate::win32::Attributes;
#[cfg(test)]
pub(super) use crate::win32::{LocalSecurity, TokenUserBuffer, create_directory};
use crate::{
    security::vm_acl,
    service::Shutdown,
    win32::{
        SidRef, active_console_session_id, current_process, current_process_id,
        current_process_token, drive_type, equal_sid, handle_flags, owned, process_exit_code,
        process_signaled as wait, process_token, sid_wide, succeeded, token_data,
    },
};
use std::{
    ffi::OsStr,
    fs::File,
    io,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, OwnedHandle},
    },
    path::Path,
    ptr::{null, null_mut},
    time::Duration,
};
#[cfg(test)]
use std::{fs::OpenOptions, os::windows::fs::OpenOptionsExt};
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
    FILE_SYNCHRONOUS_IO_NONALERT,
};
#[cfg(test)]
use windows_sys::Win32::System::Pipes::*;
#[cfg(test)]
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, CompareObjectHandles, DUPLICATE_SAME_ACCESS, DuplicateHandle,
        ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_SHARING_VIOLATION, GENERIC_WRITE,
    },
    Security::{
        ACL_REVISION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, SID_AND_ATTRIBUTES, TOKEN_OWNER,
        TOKEN_STATISTICS, TokenElevationTypeDefault, TokenElevationTypeFull,
        TokenElevationTypeLimited, TokenGroups, TokenLogonSid, TokenOwner, TokenSessionId,
        TokenStatistics,
    },
    Storage::FileSystem::{
        CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_TYPE_PIPE,
        FILE_WRITE_ATTRIBUTES, GetFileType, GetLogicalDrives, PIPE_ACCESS_DUPLEX, ReadFile,
        WriteFile,
    },
    System::JobObjects::{
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_JOB_MEMORY,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectExtendedLimitInformation,
    },
    System::Threading::{ExitProcess, PROC_THREAD_ATTRIBUTE_JOB_LIST, SetEvent},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES, ERROR_SUCCESS, FreeLibrary, GENERIC_EXECUTE,
        GENERIC_READ, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, LUID, LocalFree, NTSTATUS,
        RtlNtStatusToDosError, WAIT_TIMEOUT,
    },
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
        IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSID, TOKEN_QUERY, TOKEN_USER, TokenUser,
        WinBuiltinAdministratorsSid, WinLocalSystemSid,
    },
    Storage::FileSystem::{
        DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileFullDirectoryInfo,
        FileFullDirectoryRestartInfo, GetDiskFreeSpaceExW, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
        OPEN_EXISTING, SYNCHRONIZE,
    },
    System::IO::IO_STATUS_BLOCK,
    System::JobObjects::{
        IsProcessInJob, JOBOBJECT_ASSOCIATE_COMPLETION_PORT,
        JobObjectAssociateCompletionPortInformation, SetInformationJobObject,
    },
    System::RemoteDesktop::{
        ProcessIdToSessionId, WTS_CURRENT_SESSION, WTS_SESSIONSTATE_LOCK, WTS_SESSIONSTATE_UNLOCK,
        WTSActive, WTSClientProtocolType, WTSDisconnected,
    },
    System::SystemInformation::{
        GetSystemWindowsDirectoryW, GetTickCount64, IMAGE_FILE_MACHINE_AMD64,
        IMAGE_FILE_MACHINE_UNKNOWN, OSVERSIONINFOEXW,
    },
    System::Threading::{
        GetActiveProcessorGroupCount, GetCurrentProcess, GetCurrentProcessId,
        GetProcessAffinityMask, GetProcessMitigationPolicy, IsWow64Process2,
        ProcessChildProcessPolicy, ProcessImageLoadPolicy, QueryFullProcessImageNameW,
    },
};

mod desktop;
mod guarded_stdin;
mod host_memory;
pub(super) mod offline_read;
pub mod qualification;
use host_memory::{measured_host_memory, measured_host_resources};
use qualification::WorkspaceCustody;
mod path_pin;
mod pipe_workers;
mod process;
mod release;
mod token;

pub(in crate::vm::windows) use path_pin::{CustodyCheckError, verify_volume_root_typed};
use path_pin::{
    FileIdentityError, MAX_SETUP_VARS_BYTES, Node, PathPin, bind_installer_pin, file_identity,
    file_identity_typed, guard_setup_vars, open_directory, open_relative, open_relative_delete,
    probe_relative,
};
pub(crate) use path_pin::{
    hold_child_directory, hold_child_file, hold_or_create_publish_directory,
    hold_publish_directory, open_private_child_for_rename, read_private_child, verify_ntfs,
    verify_volume_root,
};
#[cfg(test)]
use pipe_workers::start_output;
use pipe_workers::{
    Dispatch, DispatchGate, PipeInput, PipeOutput, PoisonOnEarlyAttach, Worker, WorkerRelease,
    WorkerSet, WorkerShutdown, WorkerStop, WorkersEnded, attach_stdio_with_guarded, start_stdio,
};
#[cfg(test)]
use process::at;
#[cfg(test)]
pub(crate) use process::wait_on_process_for_test;
use process::{
    Assignment, Child, Job, Launch, PartialChild, SpawnError, SpawnStage, Stdio, connect_serial,
    create_suspended, prove_serial_peer, spawn,
};
pub(super) use process::{anonymous_pipe, quote_arg};
use release::{
    HeldWriters, PoisonOnDroppedRelease, ReleaseChild, release_checked_child,
    retry_shutdown_observation,
};
#[cfg(test)]
use release::{demote_on_live_job, finish_release, finish_release_held};
#[cfg(test)]
use token::{
    Identity, captured_groups, inspect_token_identity_typed, token_entries, verify_groups_typed,
};
use token::{
    LocalSid, TokenCheckError, TokenMode, VmToken, inspect_token_identity, require_unimpersonated,
    wts_session, wts_text,
};

fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain(Some(0)).collect()
}

fn ptr_of<T>(value: &mut T) -> *mut core::ffi::c_void {
    std::ptr::from_mut(value).cast()
}

fn host_resources() -> Result<(u32, u64), NativeRefusal> {
    measured_host_resources().map_err(|_| NativeRefusal::ReservesUnverified)
}

pub(super) fn disk_free(root: &LocalPath) -> Result<(u64, u64), NativeRefusal> {
    let pin = PathPin::open(root, true, false)?;
    let (mut available, mut total, mut free) = (0, 0, 0);
    // The root remains pinned while the name-based API gathers its two free-space observations.
    let result = unsafe {
        GetDiskFreeSpaceExW(
            wide(root.as_str()).as_ptr(),
            &raw mut available,
            &raw mut total,
            &raw mut free,
        )
    };
    drop(pin);
    if result == 0 || free > total || available > total {
        return Err(NativeRefusal::DiskCeilingUnverified);
    }
    Ok((available.min(free), total))
}

fn verify_image(
    child: &Child,
    expected: &LocalPath,
    identity: FileIdentity,
) -> Result<(), NativeRefusal> {
    let reason = NativeRefusal::DistributionUnverified;
    let mut name = [0u16; 512];
    let mut size = u32::try_from(name.len()).expect("process image path buffer fits in u32");
    succeeded(unsafe {
        QueryFullProcessImageNameW(
            child.process.as_raw_handle(),
            0,
            name.as_mut_ptr(),
            &raw mut size,
        )
    })
    .map_err(|_| reason)?;
    let name = String::from_utf16(name.get(..size as usize).ok_or(reason)?).map_err(|_| reason)?;
    if !name.eq_ignore_ascii_case(expected.as_str())
        || PathPin::open(expected, false, false)?.identity != identity
    {
        return Err(reason);
    }
    Ok(())
}

fn verify_child_policy(child: &Child, token: &VmToken) -> Result<(), NativeRefusal> {
    let reason = NativeRefusal::JobUnverified;
    child.verify_live().map_err(|_| reason)?;
    if !matches!(child.job.active(), Ok(1)) {
        return Err(reason);
    }
    let actual = process_token(child.process.as_raw_handle(), TOKEN_QUERY)
        .map_err(|_| NativeRefusal::IdentityUnverified)?;
    token
        .verify(&actual)
        .map_err(|_| NativeRefusal::IdentityUnverified)?;
    for (policy, flags) in [
        (ProcessChildProcessPolicy, 1u32),
        (ProcessImageLoadPolicy, 0b111),
    ] {
        let mut actual = 0u32;
        succeeded(unsafe {
            GetProcessMitigationPolicy(
                child.process.as_raw_handle(),
                policy,
                ptr_of(&mut actual),
                size_of_val(&actual),
            )
        })
        .map_err(|_| reason)?;
        if actual & flags != flags {
            return Err(reason);
        }
    }
    Ok(())
}

fn dns_node_within_bounds(
    addr: usize,
    base: usize,
    valid_len: usize,
    node_size: usize,
    node_align: usize,
) -> bool {
    base.checked_add(valid_len).is_some_and(|end| {
        addr >= base
            && addr
                .checked_add(node_size)
                .is_some_and(|node_end| node_end <= end)
            && addr.is_multiple_of(node_align)
    })
}

#[repr(C)]
struct IpAddrString {
    next: *const IpAddrString,
    ip_address: [u8; 16],
    ip_mask: [u8; 16],
    context: u32,
}

#[repr(C)]
struct FixedInfoHeader {
    host_name: [u8; 132],
    domain_name: [u8; 132],
    current_dns_server: *const IpAddrString,
    dns_server_list: IpAddrString,
}

/// Read the host's configured IPv4 DNS resolvers via `iphlpapi.dll`
/// `GetNetworkParams`, matching libslirp's Windows resolver source for `10.0.2.3`.
fn host_dns_servers() -> io::Result<Vec<std::net::IpAddr>> {
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };

    type GetNetworkParamsFn = unsafe extern "system" fn(*mut u8, *mut u32) -> u32;
    const MAX_BUF: usize = 64 * 1024;
    const ERROR_BUFFER_OVERFLOW: u32 = 111;

    let lib = unsafe {
        LoadLibraryExW(
            wide("iphlpapi.dll").as_ptr(),
            null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if lib.is_null() {
        return Err(io::Error::last_os_error());
    }
    let result = (|| {
        let entry = unsafe { GetProcAddress(lib, c"GetNetworkParams".as_ptr().cast()) }
            .ok_or_else(|| io::Error::other("GetNetworkParams unavailable"))?;
        let query: GetNetworkParamsFn = unsafe { std::mem::transmute(entry) };
        let mut size =
            u32::try_from(size_of::<FixedInfoHeader>()).expect("FixedInfoHeader size fits in u32");
        let mut valid_len = size as usize;
        let mut buf = vec![0u64; valid_len.div_ceil(size_of::<u64>())];
        let query_buffer = |buffer: &mut [u64], size: &mut u32| {
            // SAFETY: both calls size the aligned buffer for the byte count
            // supplied, and the out count is a writable u32.
            unsafe { query(buffer.as_mut_ptr().cast(), size) }
        };
        let mut status = query_buffer(&mut buf, &mut size);
        if status == ERROR_BUFFER_OVERFLOW {
            let needed = size as usize;
            if needed < size_of::<FixedInfoHeader>() || needed > MAX_BUF {
                return Err(io::Error::other("GetNetworkParams buffer out of bounds"));
            }
            valid_len = needed;
            buf.resize(needed.div_ceil(size_of::<u64>()), 0);
            status = query_buffer(&mut buf, &mut size);
        }
        let backing_len = size_of_val(buf.as_slice());
        if status != ERROR_SUCCESS
            || valid_len < size_of::<FixedInfoHeader>()
            || valid_len > backing_len
        {
            return Err(io::Error::from_raw_os_error(status.cast_signed()));
        }
        dns_resolvers(&buf, valid_len)
    })();
    unsafe { FreeLibrary(lib) };
    result
}

/// Decode the chain within the validated byte length from `GetNetworkParams`.
fn dns_resolvers(buf: &[u64], valid_len: usize) -> io::Result<Vec<std::net::IpAddr>> {
    use std::mem::offset_of;

    let out_of_bounds = || io::Error::other("DNS resolver node out of bounds");
    // Fail closed here too: `byte` indexes `buf`, so the claimed length must
    // cover the header and stay inside the physical slice.
    if valid_len < size_of::<FixedInfoHeader>() || valid_len > size_of_val(buf) {
        return Err(out_of_bounds());
    }
    let base = buf.as_ptr() as usize;
    let mut current = base
        .checked_add(offset_of!(FixedInfoHeader, dns_server_list))
        .ok_or_else(out_of_bounds)?;
    let byte = |offset: usize| {
        let width = size_of::<u64>();
        buf[offset / width].to_ne_bytes()[offset % width]
    };
    let mut out = Vec::new();
    for _ in 0..32 {
        if current == 0 {
            break;
        }
        if !dns_node_within_bounds(
            current,
            base,
            valid_len,
            size_of::<IpAddrString>(),
            align_of::<IpAddrString>(),
        ) {
            return Err(out_of_bounds());
        }
        let offset = current - base;
        let address: [u8; 16] =
            std::array::from_fn(|i| byte(offset + offset_of!(IpAddrString, ip_address) + i));
        let len = address
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(address.len());
        if let Ok(text) = std::str::from_utf8(&address[..len])
            && let Ok(ip) = text.trim().parse::<std::net::Ipv4Addr>()
            && !ip.is_unspecified()
        {
            out.push(std::net::IpAddr::V4(ip));
        }
        current = usize::from_ne_bytes(std::array::from_fn(|i| {
            byte(offset + offset_of!(IpAddrString, next) + i)
        }));
    }
    Ok(out)
}

/// The checked stock inventory and protected, empty startup namespace.
struct StockLaunch<'a> {
    bundle: &'a qualification::inventory::Bundle,
    token: &'a VmToken,
    cwd: PathPin,
}

impl StockLaunch<'_> {
    fn recheck(&self) -> Result<(), NativeRefusal> {
        use qualification::inventory;
        require_unimpersonated().map_err(|_| NativeRefusal::IdentityUnverified)?;
        inventory::validate_launch_namespace(
            self.bundle,
            &self.cwd,
            self.token.account.0,
            inventory::safe_dll_search(),
        )
    }

    /// Re-verify bundle, search namespace, workspace custody and every
    /// consumed input pin at the create edge and after prelaunch.
    fn recheck_all(
        &self,
        pins: &[PathPin],
        workspace: Option<&WorkspaceCustody<'_>>,
    ) -> Result<(), NativeRefusal> {
        use qualification::inventory::binding;
        let custody = NativeRefusal::PathCustodyUnverified;
        self.recheck()?;
        if let Some(workspace) = workspace {
            workspace.verify()?;
        }
        for pin in pins {
            binding(pin)?;
            let is_dir = pin.leaf.metadata().map_err(|_| custody)?.is_dir();
            let (current_id, _) = file_identity(&pin.leaf, is_dir).map_err(|_| custody)?;
            if current_id != pin.identity {
                return Err(custody);
            }
            if let Some(expected) = pin.verified_content
                && pin.leaf.metadata().map_err(|_| custody)?.len() != expected.size
            {
                return Err(custody);
            }
        }
        Ok(())
    }

    fn verify_disk_headers(
        golden: Option<&PathPin>,
        images: &[&PathPin],
        docker: bool,
    ) -> Result<(), NativeRefusal> {
        use std::io::{Read, Seek, SeekFrom};

        let custody = NativeRefusal::PathCustodyUnverified;
        let inspect = |pin: &PathPin, backing: Option<&LocalPath>| {
            let mut file = &pin.leaf;
            let mut header = vec![0; super::qemu_img::CLUSTER];
            file.seek(SeekFrom::Start(0))
                .and_then(|_| file.read_exact(&mut header))
                .map_err(|_| custody)?;
            super::qemu_img::inspect_header(&header, backing).map_err(|_| custody)
        };
        let golden_size = golden.map(|pin| inspect(pin, None)).transpose()?;
        for disk in images {
            let size = inspect(disk, golden.map(|pin| &pin.path))?;
            if (docker && size != 32 << 30) || golden_size.is_some_and(|expected| size != expected)
            {
                return Err(custody);
            }
        }
        Ok(())
    }

    fn verify_bundle_binary(
        bundle: &qualification::inventory::Bundle,
        plan: &CommandPlan<'_>,
        role: ArtifactRole,
        artifact: &super::paths::Artifact,
        path: &LocalPath,
        pin: &PathPin,
    ) -> Result<(), NativeRefusal> {
        let custody = NativeRefusal::PathCustodyUnverified;
        let leaf = if role == ArtifactRole::QemuImg {
            "qemu-img.exe"
        } else {
            "qemu-system-x86_64.exe"
        };
        let expected = bundle.root.path.join(leaf).map_err(|_| custody)?;
        if path != &expected
            || path != plan.image()
            || pin.identity != bundle.identity(leaf)?
            || pin.mutable
            || (role == ArtifactRole::PublicEgressQemu
                && (artifact.identity() != Some(pin.identity)
                    || artifact.pin().is_none()
                    || artifact.pin() != pin.verified_content))
        {
            return Err(NativeRefusal::DistributionUnverified);
        }
        Ok(())
    }

    fn verify_inputs(
        bundle: &qualification::inventory::Bundle,
        cwd: &LocalPath,
        plan: &CommandPlan<'_>,
        pins: &[PathPin],
        workspace: &WorkspaceCustody<'_>,
        docker: bool,
    ) -> Result<Vec<usize>, NativeRefusal> {
        use qualification::inventory::binding;

        let custody = NativeRefusal::PathCustodyUnverified;
        workspace.verify()?;
        let workspace_path = workspace.path();
        if cwd == workspace_path {
            return Err(custody);
        }
        if pins.len() != plan.inputs().len() || workspace_path.overlaps(&bundle.root.path) {
            return Err(custody);
        }
        let mut identities = Vec::with_capacity(pins.len());
        let mut writers = Vec::new();
        let mut images = Vec::new();
        let mut golden = None;
        for (role, artifact) in plan.inputs() {
            let role = *role;
            let path = artifact.path_for(role).map_err(|_| custody)?;
            let (i, pin) = pins
                .iter()
                .enumerate()
                .find(|(_, pin)| pin.path == *path)
                .ok_or(custody)?;
            if identities.contains(&pin.identity) || path.overlaps(cwd) {
                return Err(custody);
            }
            identities.push(pin.identity);
            binding(pin)?;
            match role {
                ArtifactRole::Qemu | ArtifactRole::PublicEgressQemu | ArtifactRole::QemuImg
                    if role != ArtifactRole::PublicEgressQemu || docker =>
                {
                    Self::verify_bundle_binary(bundle, plan, role, artifact, path, pin)?;
                }
                ArtifactRole::Data => {
                    let expected = bundle.root.path.join("share").map_err(|_| custody)?;
                    if path != &expected
                        || pin.identity != bundle.directory_identity("share")?
                        || pin.mutable
                    {
                        return Err(NativeRefusal::DistributionUnverified);
                    }
                }
                ArtifactRole::PublicEgressQemu
                | ArtifactRole::PublicEgressPolicy
                | ArtifactRole::StaticDisk
                | ArtifactRole::StaticVars
                    if !docker =>
                {
                    return Err(NativeRefusal::NetworkFenceUnverified);
                }
                ArtifactRole::Scratch | ArtifactRole::Dll => {
                    return Err(NativeRefusal::NetworkFenceUnverified);
                }
                _ => {
                    let inspection = plan.reads_snapshot_disk(role);
                    let writable = role.writable() && !inspection;
                    if artifact.identity() != Some(pin.identity) || pin.mutable != writable {
                        return Err(custody);
                    }
                    if writable || inspection {
                        if !workspace_path.contains(path)
                            || pin.identity.volume != workspace.volume()
                        {
                            return Err(custody);
                        }
                        if writable {
                            writers.push(i);
                        }
                    } else if artifact.pin().is_none() || artifact.pin() != pin.verified_content {
                        return Err(custody);
                    }
                    match role {
                        ArtifactRole::Golden => golden = Some(pin),
                        ArtifactRole::GuestDisk
                        | ArtifactRole::TestInstallDisk
                        | ArtifactRole::StaticDisk
                        | ArtifactRole::SnapshotDisk
                        | ArtifactRole::SnapshotStagingDisk => images.push(pin),
                        ArtifactRole::Staging
                            if !pin.leaf.metadata().is_ok_and(|m| m.len() == 0) =>
                        {
                            return Err(custody);
                        }
                        _ => {}
                    }
                }
            }
        }
        Self::verify_disk_headers(golden, &images, docker)?;
        Ok(writers)
    }
}

struct InstallerBindings {
    finalization: Option<(super::PairSlots, [usize; 2])>,
    setup_vars: Option<(usize, ArtifactPin)>,
}

struct LaunchInputs<'a, 'plan> {
    plan: CommandPlan<'plan>,
    cwd: &'plan LocalPath,
    workspace: WorkspaceCustody<'a>,
    bundle: &'a qualification::inventory::Bundle,
    memory: usize,
    cpu_rate: u32,
    installer: Option<InstallerStage>,
    finalization_slots: Option<super::PairSlots>,
    // The issuer must retain all executable, firmware, DLL/data, media,
    // volume and writable slot custody here, including their ancestors.
    pins: Vec<PathPin>,
}

/// Private checked execution core shared below separate daemon and qualifier
/// entry points. Neither entry can mint or convert into the other's authority.
struct CheckedLaunchCore<'a> {
    child: Child,
    workers: WorkerSet,
    shutdown_observed: Option<(bool, bool)>,
    workers_ended: Option<WorkersEnded>,
    gate: std::sync::Arc<DispatchGate>,
    /// Shared poison latch from the opted-in guarded stdin worker (`None` for
    /// production, installer, and full-profile launches).
    guarded_poisoned: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    pins: std::sync::Arc<[PathPin]>,
    setup_vars_handoff: Option<File>,
    writers: Vec<usize>,
    memory: usize,
    cpu_rate: u32,
    stock: StockLaunch<'a>,
    workspace: WorkspaceCustody<'a>,
    finalization: Option<(super::PairSlots, [usize; 2])>,
    kind: PlanKind,
    installer: Option<InstallerStage>,
}

impl Drop for CheckedLaunchCore<'_> {
    fn drop(&mut self) {
        if self.workers.release == WorkerRelease::GuardedPending
            && let Some(flag) = &self.guarded_poisoned
        {
            flag.store(true, std::sync::atomic::Ordering::Release);
            if !matches!(self.child.job.active(), Ok(0)) {
                let _ = self.child.job.terminate();
            }
        }
    }
}

/// Creation custody comes from the kernel create edge, independent of the
/// refusal reason. Keeping the Job also preserves kill-on-close.
enum LaunchCreation {
    NeverCreated,
    Created(Box<CreatedChild>),
    Unconfirmed {
        job: Job,
        _partial: Option<PartialChild>,
    },
}

struct CreatedChild {
    child: Child,
    /// Retains every unjoined worker handle until settlement drains them.
    workers: WorkerSet,
    worker_failed: bool,
}

impl CreatedChild {
    /// Confirms an exited child, an empty Job and that every stdio worker
    /// ended. Any failure leaves the remaining custody for a later attempt.
    async fn settle(&mut self, deadline: tokio::time::Instant) -> io::Result<()> {
        self.workers.stop();
        if !self.child.exited()? || self.child.job.active()? != 0 {
            self.child.job.terminate()?;
        }
        // Reaping confirms both the child exit and an empty Job.
        self.child.reap(deadline).await?;
        let ended = self.workers.join_all(deadline).await?;
        self.worker_failed |= ended.failed;
        Ok(())
    }
}

struct HoldRefusal {
    reason: NativeRefusal,
    creation: LaunchCreation,
}

impl From<NativeRefusal> for HoldRefusal {
    fn from(reason: NativeRefusal) -> Self {
        Self {
            reason,
            creation: LaunchCreation::NeverCreated,
        }
    }
}

impl HoldRefusal {
    fn from_spawn((error, job): (SpawnError, Job)) -> Self {
        let reason = NativeRefusal::JobUnverified;
        if error.stage == SpawnStage::Verify || !matches!(job.active(), Ok(0)) {
            let _ = job.terminate();
            Self {
                reason,
                creation: LaunchCreation::Unconfirmed {
                    job,
                    _partial: error.partial,
                },
            }
        } else {
            reason.into()
        }
    }

    fn created(reason: NativeRefusal, child: Child, workers: WorkerSet) -> Self {
        workers.stop();
        let _ = child.job.terminate();
        Self {
            reason,
            creation: LaunchCreation::Created(Box::new(CreatedChild {
                child,
                workers,
                worker_failed: false,
            })),
        }
    }
}

fn attach_checked_child(
    child: Child,
    verify: impl FnOnce(&Child) -> Result<(), NativeRefusal>,
    attach: impl FnOnce(&mut WorkerSet) -> Result<BootIo, NativeRefusal>,
) -> Result<(Child, WorkerSet, BootIo), HoldRefusal> {
    let mut workers = WorkerSet::default();
    match verify(&child).and_then(|()| attach(&mut workers)) {
        Ok(io) => Ok((child, workers, io)),
        Err(reason) => Err(HoldRefusal::created(reason, child, workers)),
    }
}

impl<'a> CheckedLaunchCore<'a> {
    fn hold_checked<T>(
        token: &'a VmToken,
        inputs: LaunchInputs<'a, '_>,
        refresh: impl FnOnce(&CommandPlan<'_>) -> Result<(std::time::Instant, T), NativeRefusal>,
        before_spawn: impl FnOnce() -> Result<(), NativeRefusal>,
    ) -> Result<(Self, BootIo, T), HoldRefusal> {
        Self::hold_checked_for(token, inputs, refresh, before_spawn, false)
    }

    fn hold_checked_for<T>(
        token: &'a VmToken,
        inputs: LaunchInputs<'a, '_>,
        refresh: impl FnOnce(&CommandPlan<'_>) -> Result<(std::time::Instant, T), NativeRefusal>,
        before_spawn: impl FnOnce() -> Result<(), NativeRefusal>,
        docker: bool,
    ) -> Result<(Self, BootIo, T), HoldRefusal> {
        Self::hold_checked_with_guarded_stdin(token, inputs, refresh, before_spawn, docker, None)
    }

    fn validate_launch_policy(
        kind: PlanKind,
        installer: Option<InstallerStage>,
        docker: bool,
        has_guarded_stdin: bool,
    ) -> Result<(), NativeRefusal> {
        if has_guarded_stdin && (!docker || kind != PlanKind::PublicEgressBoot) {
            return Err(NativeRefusal::NetworkFenceUnverified);
        }
        // ADR 0064: a public-egress plan also stays closed until its patched
        // build, policy custody and route evidence have native qualification.
        if matches!(
            kind,
            PlanKind::StaticWebBoot
                | PlanKind::PublicEgressBoot
                | PlanKind::StaticComposeInstaller
                | PlanKind::StaticComposeDetached
        ) && !docker
        {
            return Err(NativeRefusal::NetworkFenceUnverified);
        }
        match (kind, installer) {
            (PlanKind::InstallerBoot(phase), Some(stage))
                if phase == stage.phase() && tokio::time::Instant::now() >= stage.deadline() =>
            {
                Err(NativeRefusal::InstallerDeadlineExpired)
            }
            (PlanKind::InstallerBoot(phase), Some(stage)) if phase == stage.phase() => Ok(()),
            (PlanKind::StaticComposeInstaller, Some(stage))
                if stage.phase() == super::runtime::InstallerPhase::UbuntuInstall
                    && tokio::time::Instant::now() < stage.deadline() =>
            {
                Ok(())
            }
            (PlanKind::InstallerBoot(_) | PlanKind::StaticComposeInstaller, _) | (_, Some(_)) => {
                Err(NativeRefusal::InstallerPhaseMismatch)
            }
            _ => Ok(()),
        }
    }

    fn resolve_installer_bindings(
        kind: PlanKind,
        plan: &CommandPlan<'_>,
        pins: &[PathPin],
        finalization_slots: Option<super::PairSlots>,
    ) -> Result<InstallerBindings, NativeRefusal> {
        use super::runtime::InstallerPhase;

        let finalization = match (kind, finalization_slots) {
            (PlanKind::InstallerBoot(InstallerPhase::WindowsFinalize), Some(slots)) => {
                let index = |role| {
                    plan.installer_artifacts()
                        .iter()
                        .find(|input| input.role == role)
                        .and_then(|input| pins.iter().position(|pin| pin.path == *input.path))
                        .ok_or(NativeRefusal::PathCustodyUnverified)
                };
                Some((
                    slots,
                    [
                        index(ArtifactRole::TestInstallDisk)?,
                        index(ArtifactRole::Vars)?,
                    ],
                ))
            }
            (PlanKind::InstallerBoot(InstallerPhase::WindowsFinalize), None) | (_, Some(_)) => {
                return Err(NativeRefusal::InstallerPhaseMismatch);
            }
            (_, None) => None,
        };
        let mut setup_vars = None;
        for expected in plan.installer_artifacts() {
            let (index, setup_digest) = bind_installer_pin(expected, pins)?;
            if let Some(digest) = setup_digest {
                setup_vars = Some((index, digest));
            }
        }
        if matches!(
            kind,
            PlanKind::InstallerBoot(InstallerPhase::UbuntuInstall)
                | PlanKind::StaticComposeInstaller
                | PlanKind::Boot
        ) {
            // The foreground preparation pins the initial stock VARS bytes,
            // or an installed boot pins its authorized VARS copy. Retain
            // writer exclusion until QEMU opens its writable copy.
            let vars_role = if kind == PlanKind::StaticComposeInstaller {
                ArtifactRole::StaticVars
            } else {
                ArtifactRole::Vars
            };
            if let Some((_, vars)) = plan.inputs().iter().find(|(role, _)| *role == vars_role)
                && let Some(digest) = vars.pin()
            {
                let path = vars
                    .path_for(vars_role)
                    .map_err(|_| NativeRefusal::PathCustodyUnverified)?;
                let index = pins
                    .iter()
                    .position(|pin| &pin.path == path)
                    .ok_or(NativeRefusal::PathCustodyUnverified)?;
                setup_vars = Some((index, digest));
            }
        }
        Ok(InstallerBindings {
            finalization,
            setup_vars,
        })
    }

    fn verify_spawned_child(
        child: &Child,
        kind: PlanKind,
        bundle: &qualification::inventory::Bundle,
        plan_image: &LocalPath,
        token: &VmToken,
        memory: usize,
        cpu_rate: u32,
    ) -> Result<(), NativeRefusal> {
        child
            .verify_live()
            .map_err(|_| NativeRefusal::JobUnverified)?;
        let program = if matches!(
            kind,
            PlanKind::Boot
                | PlanKind::StaticWebBoot
                | PlanKind::InstallerBoot(_)
                | PlanKind::PublicEgressBoot
                | PlanKind::StaticComposeInstaller
                | PlanKind::StaticComposeDetached
        ) {
            "qemu-system-x86_64.exe"
        } else {
            "qemu-img.exe"
        };
        let expected_image = bundle.identity(program)?;
        verify_image(child, plan_image, expected_image)?;
        verify_child_policy(child, token)?;
        child
            .job
            .verify_limits(memory, Some(cpu_rate), Some(1))
            .map_err(|_| NativeRefusal::JobUnverified)
    }

    fn spawn_at_create_edge<T>(
        stock: &StockLaunch<'_>,
        inputs: &LaunchInputs<'_, '_>,
        environment: &[u16],
        job: Job,
        stdio: Stdio,
        refresh: impl FnOnce(&CommandPlan<'_>) -> Result<(std::time::Instant, T), NativeRefusal>,
        before_spawn: impl FnOnce() -> Result<(), NativeRefusal>,
    ) -> Result<(Child, T), HoldRefusal> {
        if inputs
            .installer
            .is_some_and(|stage| tokio::time::Instant::now() >= stage.deadline())
        {
            return Err(NativeRefusal::InstallerDeadlineExpired.into());
        }
        // Recheck all consumed inputs, bundle and workspace custody right at
        // the actual process-creation edge.
        stock.recheck_all(&inputs.pins, Some(&inputs.workspace))?;
        let (captured, authority) = refresh(&inputs.plan)?;
        // The checked Job is unnamed, owned by this stack frame, omitted
        // from stdio inheritance and assigned by the kernel at creation.
        job.verify_empty_noninheritable()
            .map_err(|_| NativeRefusal::JobUnverified)?;
        before_spawn()?;
        fresh_observation(
            captured,
            std::time::Instant::now(),
            NativeRefusal::ReservesUnverified,
        )?;
        let child = spawn(
            &Launch::Restricted {
                token: stock.token,
                plan: &inputs.plan,
            },
            Path::new(inputs.cwd.as_str()),
            environment,
            job,
            stdio,
        )
        .map_err(HoldRefusal::from_spawn)?;
        Ok((child, authority))
    }

    fn hold_checked_with_guarded_stdin<T>(
        token: &'a VmToken,
        inputs: LaunchInputs<'a, '_>,
        refresh: impl FnOnce(&CommandPlan<'_>) -> Result<(std::time::Instant, T), NativeRefusal>,
        before_spawn: impl FnOnce() -> Result<(), NativeRefusal>,
        docker: bool,
        guarded_stdin: Option<super::qmp::guarded_stdin::GuardedStdinQueue>,
    ) -> Result<(Self, BootIo, T), HoldRefusal> {
        let mut early_poison = PoisonOnEarlyAttach(
            guarded_stdin
                .as_ref()
                .map(|queue| std::sync::Arc::clone(&queue.poisoned)),
        );
        let kind = inputs.plan.kind();
        Self::validate_launch_policy(kind, inputs.installer, docker, guarded_stdin.is_some())?;
        let stock = StockLaunch {
            bundle: inputs.bundle,
            token,
            cwd: PathPin::open(inputs.cwd, true, false)?,
        };
        let writers = StockLaunch::verify_inputs(
            stock.bundle,
            &stock.cwd.path,
            &inputs.plan,
            &inputs.pins,
            &inputs.workspace,
            docker,
        )?;
        let InstallerBindings {
            finalization,
            setup_vars,
        } = Self::resolve_installer_bindings(
            kind,
            &inputs.plan,
            &inputs.pins,
            inputs.finalization_slots,
        )?;
        let gate = std::sync::Arc::new(DispatchGate::default());
        let (stdio, parent) = token.stdio().map_err(|_| NativeRefusal::QmpUnverified)?;
        let job = Job::with_process_limit(inputs.memory, Some(inputs.cpu_rate), Some(1))
            .map_err(|_| NativeRefusal::JobUnverified)?;
        let environment = qualification::inventory::restricted_environment(inputs.cwd)?;
        let setup_vars_handoff = setup_vars
            .map(|(index, digest)| guard_setup_vars(&inputs.pins[index], digest))
            .transpose()?;
        let (child, authority) = Self::spawn_at_create_edge(
            &stock,
            &inputs,
            &environment,
            job,
            stdio,
            refresh,
            before_spawn,
        )?;
        let (child, workers, boot_io) = attach_checked_child(
            child,
            |child| {
                Self::verify_spawned_child(
                    child,
                    kind,
                    inputs.bundle,
                    inputs.plan.image(),
                    token,
                    inputs.memory,
                    inputs.cpu_rate,
                )
            },
            |workers| {
                attach_stdio_with_guarded(parent, gate.clone(), guarded_stdin, workers)
                    .map_err(|_| NativeRefusal::QmpUnverified)
            },
        )?;
        let guarded_poisoned = early_poison.take();
        Ok((
            Self {
                child,
                workers,
                shutdown_observed: None,
                workers_ended: None,
                gate,
                guarded_poisoned,
                pins: inputs.pins.into(),
                setup_vars_handoff,
                writers,
                memory: inputs.memory,
                cpu_rate: inputs.cpu_rate,
                stock,
                workspace: inputs.workspace,
                finalization,
                kind,
                installer: inputs.installer,
            },
            boot_io,
            authority,
        ))
    }
}

type PipeQmp = Qmp<PipeOutput, PipeInput>;
type SerialGuest = GuestChannel<tokio::net::windows::named_pipe::NamedPipeClient>;
type BootIo = (PipeOutput, PipeInput);
type HeldRelease = (StopDisposition, Option<HeldWriters>);

const LIVE_POLL: Duration = Duration::from_secs(1);

/// Keep polling the same operation and prefer refusal over a simultaneous
/// result. The caller owns teardown after this future releases its I/O borrows.
async fn monitor_running<T, E>(
    work: impl std::future::Future<Output = Result<T, E>>,
    mut observe: impl FnMut() -> Result<(), E>,
    cancel: &Shutdown,
    deadline: tokio::time::Instant,
    interrupted: impl Fn(ChannelError) -> E,
) -> Result<T, E> {
    use tokio::time::Instant;
    tokio::pin!(work);
    let check = || {
        if cancel.is_cancelled() {
            Err(interrupted(ChannelError::Cancelled))
        } else if Instant::now() >= deadline {
            Err(interrupted(ChannelError::Timeout))
        } else {
            Ok(())
        }
    };
    check()?;
    // An observer refusal, like a work result, still takes the terminal
    // sample and yields to cancellation or expiry before it is returned.
    let result = match observe() {
        Err(error) => Err(error),
        Ok(()) => loop {
            check()?;
            tokio::select! {
                biased;
                () = cancel.cancelled() => break Err(interrupted(ChannelError::Cancelled)),
                () = tokio::time::sleep_until(deadline) => break Err(interrupted(ChannelError::Timeout)),
                () = tokio::time::sleep(LIVE_POLL) => {
                    if let Err(error) = observe() {
                        break Err(error);
                    }
                }
                result = &mut work => break result,
            }
        },
    };
    let terminal = observe();
    check()?;
    result.and_then(|value| terminal.map(|()| value))
}

/// Runs the installed setup phase under the live monitor. The setup future
/// stamps its accepted `cont` itself, so the monitor's terminal sample and
/// any later scheduling count against the guest-ready budget it returns.
async fn monitor_setup<T>(
    setup: impl std::future::Future<Output = Result<T, NativeRefusal>>,
    observe: impl FnMut() -> Result<(), NativeRefusal>,
    cancel: &Shutdown,
    setup_by: tokio::time::Instant,
    boot_by: tokio::time::Instant,
) -> Result<(T, tokio::time::Instant), NativeRefusal> {
    let (value, accepted) = monitor_running(
        async {
            let value = setup.await?;
            Ok::<_, NativeRefusal>((value, tokio::time::Instant::now()))
        },
        observe,
        cancel,
        setup_by,
        |_| NativeRefusal::QmpUnverified,
    )
    .await?;
    Ok((value, guest_ready_cutoff(boot_by, accepted)))
}

/// Release keeps its own teardown budget so custody evidence is collected
/// after a refusal too. Output is accepted only if a host sample taken after
/// release settles succeeds and its capture time is still fresh, and then
/// cancellation and the original cutoff, checked after that sample, still
/// allow it; this is the same order as the common monitor tail. The held
/// release is returned in either case.
async fn accept_after_release<T, E, R, S>(
    result: Result<T, E>,
    release: impl std::future::Future<Output = R>,
    cancel: &Shutdown,
    deadline: tokio::time::Instant,
    recheck: impl FnOnce() -> S,
    stale: E,
    interrupted: impl Fn(ChannelError) -> E,
) -> (Result<T, E>, R)
where
    S: std::future::Future<Output = Result<std::time::Instant, E>>,
{
    let release = release.await;
    let result = match result {
        Ok(value) => {
            let sample = recheck().await.and_then(|captured| {
                fresh_observation(
                    captured,
                    std::time::Instant::now(),
                    NativeRefusal::ReservesUnverified,
                )
                .map_err(|_| stale)
            });
            if cancel.is_cancelled() {
                Err(interrupted(ChannelError::Cancelled))
            } else if tokio::time::Instant::now() >= deadline {
                Err(interrupted(ChannelError::Timeout))
            } else {
                sample.map(|()| value)
            }
        }
        Err(error) => Err(error),
    };
    (result, release)
}

trait InstallerChild {
    fn observe(&self, captured: std::time::Instant) -> Result<(), NativeRefusal>;
    async fn dispatch(
        &self,
        qmp: &mut PipeQmp,
        cancel: &Shutdown,
        stage: InstallerStage,
        refresh: impl FnMut() -> Result<std::time::Instant, NativeRefusal>,
    ) -> Result<(), InstallerFailureReason>;
    async fn exit(&self, by: tokio::time::Instant) -> Result<(), InstallerFailureReason>;
}

impl InstallerChild for CheckedLaunchCore<'_> {
    fn observe(&self, captured: std::time::Instant) -> Result<(), NativeRefusal> {
        self.check_running(|| Ok(captured), true)
    }

    async fn dispatch(
        &self,
        qmp: &mut PipeQmp,
        cancel: &Shutdown,
        stage: InstallerStage,
        mut refresh: impl FnMut() -> Result<std::time::Instant, NativeRefusal>,
    ) -> Result<(), InstallerFailureReason> {
        self.dispatch_cont(qmp, cancel, &mut refresh, Some(stage.deadline()))
            .await
    }

    async fn exit(&self, by: tokio::time::Instant) -> Result<(), InstallerFailureReason> {
        self.child
            .reap(by)
            .await
            .map_err(|_| InstallerFailureReason::ReleaseUnverified)?;
        (self.child.exit_code() == Ok(0))
            .then_some(())
            .ok_or(InstallerFailureReason::ProcessFailed)
    }
}

async fn installer_session(
    child: &impl InstallerChild,
    stage: InstallerStage,
    (read, write): BootIo,
    cancel: &Shutdown,
    refresh: impl FnMut() -> Result<std::time::Instant, NativeRefusal>,
) -> Result<(), InstallerFailureReason> {
    use InstallerFailureReason as Failure;
    use tokio::time::Instant;
    let refresh = std::cell::RefCell::new(refresh);
    monitor_running(
        async {
            let mut qmp = Qmp::installer_handshake(read, write, cancel, stage).await?;
            qmp.verify_whpx(cancel).await.map_err(|error| match error {
                ChannelError::Timeout | ChannelError::Cancelled => Failure::from(error),
                _ => Failure::Native(NativeRefusal::WhpxUnverified),
            })?;
            child
                .dispatch(&mut qmp, cancel, stage, || refresh.borrow_mut()())
                .await?;
            qmp.observe_installer_shutdown(cancel).await?;
            // Keep QMP stdin open until the owned child exits.
            let by = stage
                .deadline()
                .min(Instant::now() + Duration::from_secs(2));
            let exited = tokio::time::timeout_at(by, child.exit(by))
                .await
                .map_err(|_| Failure::Timeout)?;
            // Expiry wins: an exit observed at or after the grace cutoff is
            // late even when it was already ready when polled.
            if Instant::now() >= by {
                return Err(Failure::Timeout);
            }
            exited
        },
        || {
            refresh.borrow_mut()()
                .and_then(|captured| child.observe(captured))
                .map_err(Failure::Native)
        },
        cancel,
        stage.deadline(),
        Failure::from,
    )
    .await
}

enum BootOutcome {
    Installed(Box<(PipeQmp, SerialGuest)>),
    InstallerReleased(Option<offline_read::ReleasedPair>, HeldWriters),
}

enum BootFailure {
    Native(NativeRefusal),
    Installer(InstallerFailure, Option<HeldWriters>),
}

impl From<ChannelError> for InstallerFailureReason {
    fn from(error: ChannelError) -> Self {
        match error {
            ChannelError::Timeout => Self::Timeout,
            ChannelError::Cancelled => Self::Cancelled,
            error => Self::Protocol(error),
        }
    }
}

fn helper_release_deadline(
    kind: PlanKind,
    now: tokio::time::Instant,
    deadline: tokio::time::Instant,
) -> tokio::time::Instant {
    let release_by = now + Duration::from_secs(5);
    if kind == PlanKind::InspectWritable {
        release_by.min(deadline)
    } else {
        release_by
    }
}

impl CheckedLaunchCore<'_> {
    fn guarded_stdin_poisoned(&self) -> bool {
        self.guarded_poisoned
            .as_ref()
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire))
    }

    fn check_running(
        &self,
        refresh: impl FnOnce() -> Result<std::time::Instant, NativeRefusal>,
        allow_exited: bool,
    ) -> Result<(), NativeRefusal> {
        let job_error = NativeRefusal::JobUnverified;
        if self.guarded_stdin_poisoned() {
            return Err(job_error);
        }
        let captured = refresh()?;
        self.stock.recheck_all(&self.pins, Some(&self.workspace))?;
        self.child
            .job
            .verify_limits(self.memory, Some(self.cpu_rate), Some(1))
            .map_err(|_| job_error)?;
        let live = self
            .child
            .verify_live()
            .map_err(|_| job_error)
            .and_then(|_| verify_child_policy(&self.child, self.stock.token));
        if let Err(reason) = live
            && !(allow_exited
                && self.child.exited().is_ok_and(|exited| exited)
                && matches!(self.child.job.active(), Ok(0)))
        {
            return Err(reason);
        }
        fresh_observation(
            captured,
            std::time::Instant::now(),
            NativeRefusal::ReservesUnverified,
        )
    }

    async fn helper(
        &mut self,
        io: BootIo,
        cancel: &Shutdown,
        deadline: tokio::time::Instant,
        refresh: impl FnMut() -> Result<std::time::Instant, NativeRefusal>,
        verify_release: impl FnOnce() -> bool + Send + 'static,
    ) -> (Result<Vec<u8>, NativeRefusal>, StopDisposition) {
        let (output, (disposition, _)) = self
            .helper_held(io, cancel, deadline, refresh, verify_release)
            .await;
        (output, disposition)
    }

    async fn helper_held(
        &mut self,
        (mut read, write): BootIo,
        cancel: &Shutdown,
        deadline: tokio::time::Instant,
        mut refresh: impl FnMut() -> Result<std::time::Instant, NativeRefusal>,
        verify_release: impl FnOnce() -> bool + Send + 'static,
    ) -> (Result<Vec<u8>, NativeRefusal>, HeldRelease) {
        use tokio::io::AsyncReadExt;
        let refused = NativeRefusal::JobUnverified;
        let work = async {
            if !matches!(
                self.kind,
                PlanKind::Inspect
                    | PlanKind::QualifierCreate
                    | PlanKind::InspectWritable
                    | PlanKind::Mutate
            ) {
                return Err(NativeRefusal::QualificationMissing);
            }
            self.stock.recheck_all(&self.pins, Some(&self.workspace))?;
            self.child
                .resume_checked_by(cancel, deadline, &mut refresh)?;
            monitor_running(
                async {
                    let mut output = Vec::new();
                    (&mut read)
                        .take(16 * 1024 + 1)
                        .read_to_end(&mut output)
                        .await
                        .map_err(|_| refused)?;
                    self.child.reap(deadline).await.map_err(|_| refused)?;
                    if output.len() > 16 * 1024 || self.child.exit_code()? != 0 {
                        return Err(refused);
                    }
                    Ok(output)
                },
                || self.check_running(&mut refresh, true),
                cancel,
                deadline,
                |_| refused,
            )
            .await
        };
        let result = work.await;
        drop(write);
        if result.is_err() && self.child.job.terminate().is_err() {
            return (result, (StopDisposition::ChargedQuarantine, None));
        }
        let successful = result.is_ok();
        let release_by = helper_release_deadline(self.kind, tokio::time::Instant::now(), deadline);
        accept_after_release(
            result,
            self.release_evidence_held(successful, successful, release_by, verify_release),
            cancel,
            deadline,
            || std::future::ready(refresh()),
            NativeRefusal::ReservesUnverified,
            |_| refused,
        )
        .await
    }

    async fn boot(
        &mut self,
        endpoint: Option<(&VmToken, &SerialName)>,
        io: BootIo,
        cancel: &Shutdown,
        revalidate: impl FnMut() -> Result<std::time::Instant, NativeRefusal>,
        verify_release: impl FnOnce() -> bool + Send + 'static,
    ) -> Result<BootOutcome, BootFailure> {
        let cutoff =
            tokio::time::Instant::now() + Duration::from_mins(1) + super::guest::GUEST_READY_BUDGET;
        self.boot_until(
            endpoint.map(|(token, serial)| (token, serial, cutoff)),
            io,
            cancel,
            revalidate,
            verify_release,
        )
        .await
    }

    async fn boot_until(
        &mut self,
        endpoint: Option<(&VmToken, &SerialName, tokio::time::Instant)>,
        io: BootIo,
        cancel: &Shutdown,
        mut revalidate: impl FnMut() -> Result<std::time::Instant, NativeRefusal>,
        verify_release: impl FnOnce() -> bool + Send + 'static,
    ) -> Result<BootOutcome, BootFailure> {
        if let Some(stage) = self.installer {
            return self
                .boot_installer(stage, io, cancel, &mut revalidate, verify_release)
                .await
                .map_err(|(failure, held)| BootFailure::Installer(failure, held));
        }
        let (token, serial, boot_by) = endpoint
            .filter(|_| self.kind == PlanKind::Boot)
            .ok_or(BootFailure::Native(NativeRefusal::QmpUnverified))?;
        let setup_by = setup_cutoff(boot_by, tokio::time::Instant::now());
        self.child
            .resume_checked_with_handoff(cancel, Some(setup_by), &mut revalidate, || {
                // A pinned VARS copy stays writer-excluded until QEMU opens
                // its writable pflash by name after resume.
                drop(self.setup_vars_handoff.take());
            })
            .map_err(BootFailure::Native)?;
        let refresh = std::cell::RefCell::new(revalidate);
        let ((mut qmp, pipe), ready_by) = monitor_setup(
            async {
                // QEMU can wait for a serial client before sending QMP greeting.
                let pipe = connect_serial(
                    serial,
                    &self.child,
                    token.account.0,
                    &token.entries(),
                    cancel,
                    setup_by.min(tokio::time::Instant::now() + Duration::from_secs(10)),
                )
                .await?;
                let (read, write) = io;
                let mut qmp = Qmp::handshake(read, write, cancel)
                    .await
                    .map_err(|_| NativeRefusal::QmpUnverified)?;
                qmp.verify_whpx(cancel)
                    .await
                    .map_err(|_| NativeRefusal::WhpxUnverified)?;
                self.dispatch_cont(
                    &mut qmp,
                    cancel,
                    &mut || refresh.borrow_mut()(),
                    Some(setup_by),
                )
                .await
                .map_err(|error| match error {
                    InstallerFailureReason::Native(reason) => reason,
                    _ => NativeRefusal::QmpUnverified,
                })?;
                Ok((qmp, pipe))
            },
            || self.check_running(&mut *refresh.borrow_mut(), false),
            cancel,
            setup_by,
            boot_by,
        )
        .await
        .map_err(BootFailure::Native)?;
        // The guest-ready phase started at the accepted `cont`.
        let guest = Box::pin(monitor_running(
            async {
                GuestChannel::ready(pipe, &mut qmp, cancel)
                    .await
                    .map_err(|_| NativeRefusal::GuestEndpointUnverified)
            },
            || self.check_running(&mut *refresh.borrow_mut(), false),
            cancel,
            ready_by,
            |_| NativeRefusal::GuestEndpointUnverified,
        ))
        .await
        .map_err(BootFailure::Native)?;
        Ok(BootOutcome::Installed(Box::new((qmp, guest))))
    }

    async fn dispatch_cont(
        &self,
        qmp: &mut PipeQmp,
        cancel: &Shutdown,
        revalidate: &mut impl FnMut() -> Result<std::time::Instant, NativeRefusal>,
        cutoff: Option<tokio::time::Instant>,
    ) -> Result<(), InstallerFailureReason> {
        // Resample between the prelaunch status receipt and `cont`, rechecking
        // bundle, search namespace and all consumed input pins before arming.
        let mut refused = None;
        let gate = self.gate.clone();
        let released = qmp
            .release_startup_hold(cancel, || {
                let armed = self
                    .stock
                    .recheck_all(&self.pins, Some(&self.workspace))
                    .and_then(|()| revalidate())
                    .and_then(|captured| match cutoff {
                        Some(deadline) => gate.arm_until(captured, Some(deadline.into_std())),
                        None => gate.arm(captured),
                    });
                match armed {
                    Ok(()) => true,
                    Err(reason) => {
                        refused = Some(reason);
                        false
                    }
                }
            })
            .await;
        released.map_err(|error| {
            refused.map_or_else(|| error.into(), InstallerFailureReason::Native)
        })?;
        // The acknowledgement does not touch the gate. Accept it only once the
        // worker has finished its write and recorded it as in time.
        let grace = Duration::from_secs(2);
        if let Some(deadline) = cutoff {
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(InstallerFailureReason::Cancelled),
                () = tokio::time::sleep_until(deadline) => return Err(InstallerFailureReason::Timeout),
                result = self.gate.settle(grace) => result,
            }
        } else {
            self.gate.settle(grace).await
        }
        .map_err(InstallerFailureReason::Native)
    }

    async fn monitor_cont_guarded(
        &self,
        handoff: guarded_stdin::GuardedContHandoff<PipeOutput, PipeInput>,
        cancel: &Shutdown,
        revalidate: &mut impl FnMut() -> Result<std::time::Instant, NativeRefusal>,
        observe: impl FnMut() -> Result<(), NativeRefusal>,
        cutoff: super::qmp::guarded_stdin::TrialCutoff,
    ) -> Result<PipeQmp, NativeRefusal> {
        guarded_stdin::monitor_cont_and_enter_guarded(
            &self.gate,
            handoff,
            cancel,
            &mut || {
                self.stock
                    .recheck_all(&self.pins, Some(&self.workspace))
                    .and_then(|()| revalidate())
            },
            observe,
            cutoff,
        )
        .await
    }

    async fn boot_installer(
        &mut self,
        stage: InstallerStage,
        io: BootIo,
        cancel: &Shutdown,
        revalidate: &mut impl FnMut() -> Result<std::time::Instant, NativeRefusal>,
        verify_release: impl FnOnce() -> bool + Send + 'static,
    ) -> Result<BootOutcome, (InstallerFailure, Option<HeldWriters>)> {
        use InstallerFailureReason as Failure;
        use tokio::time::Instant;
        let grace = Duration::from_secs(2);
        let deadline = stage.deadline();
        let result = async {
            if cancel.is_cancelled() {
                return Err(Failure::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(Failure::Timeout);
            }
            self.child
                .resume_checked_with_handoff(cancel, Some(deadline), revalidate, || {
                    // QEMU opens writable pflash by name after resume. The
                    // original object and ancestry pin stays held across it.
                    drop(self.setup_vars_handoff.take());
                })
                .map_err(Failure::Native)?;
            installer_session(self, stage, io, cancel, &mut *revalidate).await
        }
        .await;

        let release_by = match result {
            Ok(()) => deadline.min(Instant::now() + grace),
            Err(reason) => {
                // Failure teardown has an independent bound after stage expiry.
                if self.child.job.terminate().is_err() {
                    return Err((
                        InstallerFailure {
                            phase: stage.phase(),
                            reason,
                            recovery: StopDisposition::ChargedQuarantine,
                        },
                        None,
                    ));
                }
                Instant::now() + grace
            }
        };
        let successful = result.is_ok();
        let mut result = result;
        let (observed, held) = {
            let release =
                self.release_evidence_held(successful, successful, release_by, verify_release);
            tokio::pin!(release);
            // Schedule the next sample after the previous one returns so a
            // slow observation cannot starve the independently bounded release.
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled(), if result.is_ok() => result = Err(Failure::Cancelled),
                    () = tokio::time::sleep(LIVE_POLL), if result.is_ok() => {
                        result = revalidate().map(|_| ()).map_err(Failure::Native);
                    }
                    proof = &mut release => break proof,
                }
            }
        };
        if result.is_ok() {
            result = self
                .check_running(revalidate, true)
                .map_err(Failure::Native);
        }
        if let Err(failure) = stage.complete(result, observed, cancel.is_cancelled()) {
            return Err((failure, held));
        }
        let unverified = || {
            (
                InstallerFailure {
                    phase: stage.phase(),
                    reason: Failure::ReleaseUnverified,
                    recovery: StopDisposition::ChargedQuarantine,
                },
                None,
            )
        };
        let held = held.ok_or_else(unverified)?;
        let released = match self.finalization {
            Some((slots, indices)) => {
                let readers =
                    offline_read::ReleasedPair::hold(slots, self.pins.clone(), indices, observed)
                        .map_err(|_| unverified())?;
                Some(readers)
            }
            None => None,
        };
        Ok(BootOutcome::InstallerReleased(released, held))
    }

    /// Every caller, including a failed boot, must reconcile this owned launch.
    /// On inconclusive evidence the caller retains the pinned generation.
    async fn stop(
        &mut self,
        qmp: Option<PipeQmp>,
        cancel: &Shutdown,
        verify_release: impl FnOnce() -> bool + Send + 'static,
    ) -> StopDisposition {
        self.stop_held(qmp, cancel, verify_release).await.0
    }

    async fn stop_held(
        &mut self,
        qmp: Option<PipeQmp>,
        cancel: &Shutdown,
        verify_release: impl FnOnce() -> bool + Send + 'static,
    ) -> (StopDisposition, Option<HeldWriters>) {
        let (guest_shutdown, clean_process_exit) = if self.shutdown_observed.is_some() {
            if self.guarded_stdin_poisoned() {
                self.shutdown_observed = Some((false, false));
            }
            let job_empty = matches!(self.child.job.active(), Ok(0));
            let (workers, job) = (&self.workers, &self.child.job);
            match retry_shutdown_observation(&mut self.shutdown_observed, job_empty, || {
                workers.stop();
                job.terminate()
            }) {
                Some(observed) => observed,
                None => return (StopDisposition::ChargedQuarantine, None),
            }
        } else {
            let guest_shutdown = if self.guarded_stdin_poisoned() {
                false
            } else {
                match qmp {
                    Some(qmp) => qmp.powerdown(cancel).await.is_ok(),
                    None => false,
                }
            };
            let grace = tokio::time::Instant::now() + Duration::from_secs(2);
            let clean_process_exit = if guest_shutdown && self.child.reap(grace).await.is_ok() {
                self.child.exit_code() == Ok(0)
            } else {
                self.workers.stop();
                if !matches!(self.child.job.active(), Ok(0)) && self.child.job.terminate().is_err()
                {
                    return (StopDisposition::ChargedQuarantine, None);
                }
                false
            };
            self.shutdown_observed = Some((guest_shutdown, clean_process_exit));
            (guest_shutdown, clean_process_exit)
        };
        self.release_evidence_held(
            guest_shutdown,
            clean_process_exit,
            tokio::time::Instant::now() + Duration::from_secs(2),
            verify_release,
        )
        .await
    }

    fn writer_reopener(&self) -> impl Fn() -> io::Result<HeldWriters> + Clone + Send + 'static {
        let pins = self.pins.clone();
        let writers = self.writers.clone();
        move || {
            let guards = writers
                .iter()
                .map(|&index| pins[index].reopen_without_writer())
                .collect::<io::Result<Vec<_>>>()?;
            // Keep every pin and the additional writer exclusions
            // through the read-only generation check.
            Ok((pins.clone(), guards))
        }
    }

    async fn release_evidence_held(
        &mut self,
        guest_shutdown: bool,
        clean_process_exit: bool,
        deadline: tokio::time::Instant,
        verify_release: impl FnOnce() -> bool + Send + 'static,
    ) -> (StopDisposition, Option<HeldWriters>) {
        let reopen = self.writer_reopener();
        release_checked_child(
            ReleaseChild {
                child: &mut self.child,
                workers: &mut self.workers,
                workers_ended: &mut self.workers_ended,
                guarded_poisoned: self.guarded_poisoned.as_deref(),
            },
            guest_shutdown,
            clean_process_exit,
            deadline,
            reopen,
            verify_release,
        )
        .await
    }
}

/// The installed setup phase (resume through accepted `cont`) never outlives
/// 60 seconds or the start's own cutoff.
fn setup_cutoff(boot_by: tokio::time::Instant, now: tokio::time::Instant) -> tokio::time::Instant {
    boot_by.min(now + Duration::from_mins(1))
}

/// The guest-ready phase starts at the accepted `cont` and never outlives
/// `GUEST_READY_BUDGET` or the start's own cutoff.
fn guest_ready_cutoff(
    boot_by: tokio::time::Instant,
    accepted: tokio::time::Instant,
) -> tokio::time::Instant {
    boot_by.min(accepted + super::guest::GUEST_READY_BUDGET)
}

fn launch_environment(loader: &LocalPath, scratch: &LocalPath) -> io::Result<Vec<u16>> {
    // Use the system directory API instead of an inherited environment value.
    let root = crate::win32::system_windows_directory(260)
        .map_err(|_| io::Error::other("unavailable system root"))?;
    let root = String::from_utf16(&root).map_err(io::Error::other)?;
    let mut environment = Vec::new();
    for (key, value) in [
        ("PATH", format!("{};{root}\\System32", loader.as_str())),
        ("SystemRoot", root.clone()),
        ("TEMP", scratch.as_str().to_owned()),
        ("TMP", scratch.as_str().to_owned()),
        ("WINDIR", root),
    ] {
        environment.extend(format!("{key}={value}").encode_utf16());
        environment.push(0);
    }
    environment.push(0);
    Ok(environment)
}

fn allocated_under(root: &LocalPath, expected: u64, limit: usize) -> Result<u64, NativeRefusal> {
    let reason = NativeRefusal::DiskCeilingUnverified;
    let mut todo = vec![root.clone()];
    let mut count = 0;
    let mut total = 0u64;
    while let Some(directory) = todo.pop() {
        let dir = PathPin::open(&directory, true, false).map_err(|_| reason)?;
        if dir.identity.volume != expected {
            return Err(reason);
        }
        total = total.checked_add(dir.allocated).ok_or(reason)?;
        for entry in std::fs::read_dir(directory.as_str()).map_err(|_| reason)? {
            count += 1;
            if count > limit.min(16_384) {
                return Err(reason);
            }
            let entry = entry.map_err(|_| reason)?;
            let name = entry.file_name();
            let path = directory
                .join(name.to_str().ok_or(reason)?)
                .map_err(|_| reason)?;
            if entry.file_type().map_err(|_| reason)?.is_dir() {
                todo.push(path);
            } else {
                let leaf = PathPin::open(&path, false, true).map_err(|_| reason)?;
                if leaf.identity.volume != expected {
                    return Err(reason);
                }
                total = total.checked_add(leaf.allocated).ok_or(reason)?;
            }
        }
    }
    Ok(total)
}

#[cfg(test)]
#[test]
fn dns_node_bounds_reject_alignment_padding_overrun() {
    let base = 0x1000_usize;
    let node_size = 48_usize;
    let node_align = 8_usize;
    let valid_len = 367_usize;
    let aligned_backing = valid_len.div_ceil(size_of::<u64>()) * size_of::<u64>();
    assert_eq!(aligned_backing, 368);
    assert!(!dns_node_within_bounds(
        base + 320,
        base,
        valid_len,
        node_size,
        node_align
    ));
    assert!(dns_node_within_bounds(
        base + 320,
        base,
        aligned_backing,
        node_size,
        node_align
    ));
    assert!(!dns_node_within_bounds(
        base + 316,
        base,
        valid_len,
        node_size,
        node_align
    ));
    assert!(!dns_node_within_bounds(
        usize::MAX - 16,
        base,
        valid_len,
        node_size,
        node_align
    ));
}

#[cfg(test)]
mod monitor_tests;

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(super) use tests::fixture_junction;
#[cfg(test)]
use tests::{assert_admission_closed, open_test_epoch, unused_drive_root};

#[test]
fn dns_resolver_chain_reads_only_complete_aligned_records() {
    use std::{mem::offset_of, net::Ipv4Addr};

    let first = offset_of!(FixedInfoHeader, dns_server_list);
    let second = first + size_of::<IpAddrString>();
    let length = second + size_of::<IpAddrString>();
    let mut buffer = vec![0u64; length.div_ceil(size_of::<u64>())];
    let second_address = buffer.as_ptr() as usize + second;
    let mut put = |offset: usize, data: &[u8]| {
        let width = size_of::<u64>();
        for (i, &byte) in data.iter().enumerate() {
            let at = offset + i;
            let word = &mut buffer[at / width];
            let mut bytes = word.to_ne_bytes();
            bytes[at % width] = byte;
            *word = u64::from_ne_bytes(bytes);
        }
    };
    put(
        first + offset_of!(IpAddrString, next),
        &second_address.to_ne_bytes(),
    );
    put(first + offset_of!(IpAddrString, ip_address), b"0.0.0.0");
    put(
        second + offset_of!(IpAddrString, ip_address),
        b" 192.0.2.53 ",
    );
    assert_eq!(
        dns_resolvers(&buffer, length).unwrap(),
        [std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53))]
    );
    let error = dns_resolvers(&buffer, length - 1).unwrap_err();
    assert_eq!(error.to_string(), "DNS resolver node out of bounds");
}

#[test]
fn dns_resolver_lengths_outside_the_slice_or_header_fail_closed() {
    use std::mem::offset_of;

    let header = size_of::<FixedInfoHeader>();
    let buffer = vec![0u64; header.div_ceil(size_of::<u64>())];
    let physical = size_of_val(buffer.as_slice());
    // A zeroed header is a valid, empty chain at its exact physical length.
    assert!(dns_resolvers(&buffer, physical).unwrap().is_empty());
    let short = &buffer[..offset_of!(FixedInfoHeader, dns_server_list) / size_of::<u64>()];
    for (slice, length) in [
        (buffer.as_slice(), physical + 1),
        (buffer.as_slice(), usize::MAX),
        (buffer.as_slice(), header - 1),
        (short, size_of_val(short)),
        (short, header),
        (&[][..], 0),
        (&[][..], header),
    ] {
        let error = dns_resolvers(slice, length).unwrap_err();
        assert_eq!(error.to_string(), "DNS resolver node out of bounds");
    }
}
