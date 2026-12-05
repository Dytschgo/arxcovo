//! Read-only capacity observations for the enrolled disposable volume.
//! Never attaches, enumerates or opens a physical disk, and every handle used
//! for a query is retained for the life of the preflight.
//!
//! Each volume is anchored once: its drive letter is resolved to a GUID root
//! that is held for the run, every leaf is walked from that held root, and
//! the VHD and device queries use names derived from the same held objects.
//! A drive-letter rebinding therefore cannot join observations of two
//! volumes; a rebinding seen after the observations closes them.

use super::{
    AsRawHandle, CustodyCheckError, DISK_CEILING, ERROR_SUCCESS, FILE_SHARE_READ, FILE_SHARE_WRITE,
    File, FileIdentity, FileIdentityError, IO_STATUS_BLOCK, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
    JOB_CPU_RATE, JOB_MEMORY_BYTES, Limits, LocalPath, NativeRefusal, Node, OPEN_EXISTING,
    OUTER_FLOOR, OwnedHandle, PathPin, drive_type, file_identity, file_identity_typed, io, null,
    null_mut, open_directory, open_relative, owned, parse_guid, ptr_of, verify_ntfs, wide,
};
#[cfg(test)]
use super::{GIB, Instant, Invalidation, assert_admission_closed, open_test_epoch};
use windows_sys::Wdk::Storage::FileSystem::{
    FileFsFullSizeInformation, NtQueryVolumeInformationFile,
};
use windows_sys::Wdk::System::SystemServices::FILE_FS_FULL_SIZE_INFORMATION;
use windows_sys::Win32::{
    Foundation::NTSTATUS,
    Storage::Vhd::{
        GET_VIRTUAL_DISK_INFO, GET_VIRTUAL_DISK_INFO_0, GET_VIRTUAL_DISK_INFO_0_0 as VhdSize,
        GET_VIRTUAL_DISK_INFO_PROVIDER_SUBTYPE, GET_VIRTUAL_DISK_INFO_SIZE,
        GET_VIRTUAL_DISK_INFO_VERSION, GetVirtualDiskInformation, GetVirtualDiskPhysicalPath,
        OPEN_VIRTUAL_DISK_FLAG_NO_PARENTS, OPEN_VIRTUAL_DISK_PARAMETERS,
        OPEN_VIRTUAL_DISK_PARAMETERS_0, OPEN_VIRTUAL_DISK_PARAMETERS_0_0,
        OPEN_VIRTUAL_DISK_RW_DEPTH_DEFAULT, OPEN_VIRTUAL_DISK_VERSION_1, OpenVirtualDisk,
        VIRTUAL_DISK_ACCESS_GET_INFO, VIRTUAL_STORAGE_TYPE, VIRTUAL_STORAGE_TYPE_DEVICE_VHDX,
        VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
    },
    System::{
        IO::{DeviceIoControl, IO_STATUS_BLOCK_0},
        Ioctl::{DISK_EXTENT, VOLUME_DISK_EXTENTS},
    },
};

/// Provider subtype 2 denotes a fixed VHDX.
const FIXED_SUBTYPE: u32 = 2;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Free {
    pub caller: u64,
    pub total_available: u64,
    pub total: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct CapacitySample {
    pub provider_subtype: u32,
    pub vhd_virtual: u64,
    pub vhd_physical: u64,
    pub sector: u32,
    pub extent_start: i64,
    pub extent_length: i64,
    pub inner: Free,
    pub outer: Free,
    pub backing_length: u64,
    pub backing_allocated: u64,
}

/// Every comparison is a separate refusal condition.
pub(super) fn check_capacity(s: &CapacitySample) -> Result<Limits, NativeRefusal> {
    let reason = NativeRefusal::DiskCeilingUnverified;
    let start = u64::try_from(s.extent_start).map_err(|_| reason)?;
    let extent = u64::try_from(s.extent_length).map_err(|_| reason)?;
    let end = start.checked_add(extent).ok_or(reason)?;
    if s.provider_subtype != FIXED_SUBTYPE
        || s.vhd_virtual == 0
        || s.vhd_virtual > DISK_CEILING
        || s.vhd_physical < s.vhd_virtual
        || !matches!(s.sector, 512 | 4096)
        || extent == 0
        || end > s.vhd_virtual
        || s.inner.total == 0
        || s.inner.caller > s.inner.total_available
        || s.inner.total_available > s.inner.total
        || s.inner.total > extent
        || s.outer.caller > s.outer.total_available
        || s.outer.total_available > s.outer.total
        // Caller-available is the lower bound (caller <= total free is
        // checked above), so this floor also covers total free space.
        || s.outer.caller < OUTER_FLOOR
        || s.backing_length < s.vhd_virtual
        || s.backing_allocated < s.backing_length
    {
        return Err(reason);
    }
    Ok(Limits {
        inner_caller_free_bytes: s.inner.caller,
        inner_total_free_bytes: s.inner.total_available,
        inner_total_bytes: s.inner.total,
        inner_extent_bytes: extent,
        vhd_virtual_bytes: s.vhd_virtual,
        outer_caller_free_bytes: s.outer.caller,
        outer_total_free_bytes: s.outer.total_available,
        backing_allocated_bytes: s.backing_allocated,
        backing_length_bytes: s.backing_length,
        disk_ceiling_bytes: DISK_CEILING,
        outer_floor_bytes: OUTER_FLOOR,
        disk_budget_bytes: DISK_CEILING.min(extent),
        empty_job_memory_limit_bytes: JOB_MEMORY_BYTES as u64,
        empty_job_cpu_rate: JOB_CPU_RATE,
    })
}

/// Caller-available and total free space through the held directory handle
/// itself, never by reopening a name.
pub(super) fn held_free(dir: &File) -> Result<Free, NativeRefusal> {
    let mut info = FILE_FS_FULL_SIZE_INFORMATION::default();
    let mut status = IO_STATUS_BLOCK {
        Anonymous: IO_STATUS_BLOCK_0 {
            Pointer: null_mut(),
        },
        Information: 0,
    };
    // SAFETY: the held file stays live and both output buffers match the
    // fixed-size information class for this synchronous query.
    let result = unsafe {
        NtQueryVolumeInformationFile(
            dir.as_raw_handle(),
            &raw mut status,
            ptr_of(&mut info),
            u32::try_from(size_of_val(&info)).expect("size fits in u32"),
            FileFsFullSizeInformation,
        )
    };
    free_from_query(result, &info)
}

fn free_from_query(
    result: NTSTATUS,
    info: &FILE_FS_FULL_SIZE_INFORMATION,
) -> Result<Free, NativeRefusal> {
    let reason = NativeRefusal::DiskCeilingUnverified;
    if result < 0 {
        return Err(reason);
    }
    let unit = u64::from(info.SectorsPerAllocationUnit)
        .checked_mul(u64::from(info.BytesPerSector))
        .filter(|&unit| unit > 0)
        .ok_or(reason)?;
    let bytes = |units: i64| {
        u64::try_from(units)
            .ok()
            .and_then(|units| units.checked_mul(unit))
            .ok_or(reason)
    };
    Ok(Free {
        caller: bytes(info.CallerAvailableAllocationUnits)?,
        total_available: bytes(info.ActualAvailableAllocationUnits)?,
        total: bytes(info.TotalAllocationUnits)?,
    })
}

/// Name resolution behind every volume anchor. Production asks the mount
/// manager and the held handle itself; tests inject rebinding.
pub(super) trait VolumeNames {
    /// The `\\?\Volume{GUID}\` name currently mounted at a drive root.
    fn drive_guid(&self, drive: &str) -> Option<String>;
    /// The GUID-form final path of a held handle.
    fn final_guid_path(&self, file: &File) -> Option<String>;
    /// The resolved NTFS root object identity of a volume GUID path.
    fn root_identity(&self, guid: &str) -> Result<FileIdentity, FileIdentityError> {
        let root = open_directory(guid).map_err(FileIdentityError::Io)?;
        Ok(file_identity_typed(&root, true)?.0)
    }
}

pub(super) struct MountManager;

impl VolumeNames for MountManager {
    fn drive_guid(&self, drive: &str) -> Option<String> {
        volume_guid(drive)
    }

    fn final_guid_path(&self, file: &File) -> Option<String> {
        use std::os::windows::io::AsHandle;
        // The buffer is sized in UTF-16 units; a longer name is refused.
        let path = crate::win32::final_path_guid(file.as_handle(), 1024).ok()?;
        String::from_utf16(&path).ok()
    }
}

/// A volume root opened once through its GUID name and held for the run.
/// Every later leaf on this volume is walked from `root`.
pub(super) struct AnchoredVolume {
    pub drive: String,
    pub guid: String,
    pub guid_bytes: [u8; 16],
    pub root: File,
    pub identity: FileIdentity,
}

/// Resolve the drive letter once and hold the GUID root it named.
pub(super) fn anchor_volume(
    names: &impl VolumeNames,
    drive: &str,
) -> Result<AnchoredVolume, NativeRefusal> {
    let reason = NativeRefusal::PathCustodyUnverified;
    let letter = drive.as_bytes();
    if letter.len() != 3 || !letter[0].is_ascii_alphabetic() || &letter[1..] != b":\\" {
        return Err(reason);
    }
    let guid = names
        .drive_guid(drive)
        .filter(|guid| guid_spelling(guid))
        .ok_or(reason)?;
    let guid_bytes = parse_guid(&guid[11..47]).ok_or(reason)?;
    // Only a fixed local volume (drive type 3) can hold the trial store.
    if drive_type(&wide(&guid)) != 3 {
        return Err(reason);
    }
    let root = open_directory(&guid).map_err(|_| reason)?;
    let (identity, _) = file_identity(&root, true).map_err(|_| reason)?;
    verify_ntfs(&root).map_err(|_| reason)?;
    Ok(AnchoredVolume {
        drive: drive.to_ascii_uppercase(),
        guid,
        guid_bytes,
        root,
        identity,
    })
}

/// `actual` is the GUID-form name of `relative` on the volume `guid`.
fn on_volume(actual: &str, guid: &str, relative: &str) -> bool {
    actual.len() == guid.len() + relative.len()
        && actual
            .get(..guid.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(guid))
        && actual
            .get(guid.len()..)
            .is_some_and(|rest| rest.eq_ignore_ascii_case(relative))
}

/// Walk `path` from the anchored root's held handle, never from its drive
/// letter, so the leaf provably descends from that exact root. The OS's own
/// GUID-form name for the held leaf must also lie on the anchored volume.
pub(super) fn walk(
    names: &impl VolumeNames,
    volume: &AnchoredVolume,
    path: &LocalPath,
    directory: bool,
    mutable: bool,
) -> Result<PathPin, NativeRefusal> {
    let reason = NativeRefusal::PathCustodyUnverified;
    let raw = path.as_str();
    if raw.len() <= 3 || !raw[..3].eq_ignore_ascii_case(&volume.drive) {
        return Err(reason);
    }
    let relative = &raw[3..];
    let components: Vec<&str> = relative.split('\\').collect();
    let mut ancestors = vec![volume.root.try_clone().map_err(|_| reason)?];
    for (index, name) in components.iter().enumerate() {
        let last = index + 1 == components.len();
        let node = if last && !directory {
            Node::File
        } else {
            Node::Directory
        };
        let parent = ancestors.last().expect("the anchored root is held");
        let file = open_relative(parent, name, node, last && mutable, false).map_err(|_| reason)?;
        let (identity, allocated) =
            file_identity(&file, node == Node::Directory).map_err(|_| reason)?;
        if identity.volume != volume.identity.volume {
            return Err(reason);
        }
        if !last {
            ancestors.push(file);
            continue;
        }
        // Reopen through the same held parent and compare the object.
        let check = open_relative(parent, name, node, mutable, false).map_err(|_| reason)?;
        if file_identity(&check, directory).map_err(|_| reason)?.0 != identity
            || !names
                .final_guid_path(&file)
                .is_some_and(|actual| on_volume(&actual, &volume.guid, relative))
        {
            return Err(reason);
        }
        return Ok(PathPin {
            ancestors,
            leaf: file,
            identity,
            allocated,
            path: path.clone(),
            mutable,
            verified_content: None,
        });
    }
    Err(reason)
}

/// The drive letter still names the anchored volume and its root object.
/// Checked after enrollment and capacity observations that derive GUID-form
/// query paths from `volume.guid`: a rebinding during them closes the run.
pub(super) fn still_bound(names: &impl VolumeNames, volume: &AnchoredVolume) -> bool {
    names.drive_guid(&volume.drive).is_some_and(|guid| {
        guid_spelling(&guid)
            && guid.eq_ignore_ascii_case(&volume.guid)
            && check_root_identity(names, &guid, volume).is_ok()
    })
}

/// Typed volume-binding check for the selection epoch. Windows may return a
/// different `\\?\Volume{GUID}\` alias for the same volume, so the GUID path
/// is used only to locate and open the volume root; the resolved `FileIdentity`
/// is authoritative. Same safe root identity passes (`Ok(())`); a genuinely
/// different root identity or unsafe root state is `Mismatch` (`Confirmed`);
/// an unreadable mount-manager or directory query is `Unavailable`
/// (`Indeterminate`).
pub(super) fn check_still_bound(
    names: &impl VolumeNames,
    volume: &AnchoredVolume,
) -> Result<(), CustodyCheckError> {
    let guid = names
        .drive_guid(&volume.drive)
        .filter(|guid| guid_spelling(guid))
        .ok_or_else(|| {
            CustodyCheckError::Unavailable(io::Error::other("volume GUID unavailable"))
        })?;
    check_root_identity(names, &guid, volume)
}

fn check_root_identity(
    names: &impl VolumeNames,
    guid: &str,
    volume: &AnchoredVolume,
) -> Result<(), CustodyCheckError> {
    let identity = names.root_identity(guid).map_err(CustodyCheckError::from)?;
    if identity != volume.identity {
        return Err(CustodyCheckError::Mismatch);
    }
    Ok(())
}

pub(super) struct VhdFacts {
    pub provider_subtype: u32,
    pub virtual_size: u64,
    pub physical_size: u64,
    pub sector: u32,
    pub disk: u32,
}

/// The name the VHD API opens: the held backing leaf's own GUID-form name,
/// on the anchored outer volume, at exactly the enrolled location. A drive
/// letter is never reparsed for the query.
pub(super) fn vhd_query_path(
    names: &impl VolumeNames,
    outer: &AnchoredVolume,
    backing: &PathPin,
) -> Option<String> {
    let raw = backing.path.as_str();
    if !raw.get(..3)?.eq_ignore_ascii_case(&outer.drive)
        || backing.identity.volume != outer.identity.volume
    {
        return None;
    }
    names
        .final_guid_path(&backing.leaf)
        .filter(|path| on_volume(path, &outer.guid, &raw[3..]))
}

/// Query the enrolled VHDX through the held backing object's GUID-form
/// name. The held leaf and its ancestors refuse rename for the whole run,
/// and the name is compared again after the query.
pub(super) fn fixed_vhd(
    names: &impl VolumeNames,
    outer: &AnchoredVolume,
    backing: &PathPin,
) -> Result<(OwnedHandle, VhdFacts), NativeRefusal> {
    let reason = NativeRefusal::DiskCeilingUnverified;
    let path = vhd_query_path(names, outer, backing).ok_or(reason)?;
    let storage_type = VIRTUAL_STORAGE_TYPE {
        DeviceId: VIRTUAL_STORAGE_TYPE_DEVICE_VHDX,
        VendorId: VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
    };
    let parameters = OPEN_VIRTUAL_DISK_PARAMETERS {
        Version: OPEN_VIRTUAL_DISK_VERSION_1,
        Anonymous: OPEN_VIRTUAL_DISK_PARAMETERS_0 {
            Version1: OPEN_VIRTUAL_DISK_PARAMETERS_0_0 {
                RWDepth: OPEN_VIRTUAL_DISK_RW_DEPTH_DEFAULT,
            },
        },
    };
    let mut handle = null_mut();
    // SAFETY: the NUL-terminated path, parameters, and output slot live
    // through the call. This opens only information access, with no parents.
    let status = unsafe {
        OpenVirtualDisk(
            &raw const storage_type,
            wide(&path).as_ptr(),
            VIRTUAL_DISK_ACCESS_GET_INFO,
            OPEN_VIRTUAL_DISK_FLAG_NO_PARENTS,
            &raw const parameters,
            &raw mut handle,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(reason);
    }
    // SAFETY: a successful open transfers one fresh handle.
    let handle = unsafe { owned(handle) }.map_err(|_| reason)?;
    let subtype = vhd_info::<VhdProviderSubtype>(&handle).ok_or(reason)?;
    let size = vhd_info::<VhdSize>(&handle).ok_or(reason)?;
    let mut physical = [0u16; 64];
    let mut physical_bytes = u32::try_from(size_of_val(&physical)).expect("size fits in u32");
    // SAFETY: the handle and UTF-16 buffer are live, with the capacity in bytes.
    let status = unsafe {
        GetVirtualDiskPhysicalPath(
            handle.as_raw_handle(),
            &raw mut physical_bytes,
            physical.as_mut_ptr(),
        )
    };
    if status != ERROR_SUCCESS
        || vhd_query_path(names, outer, backing).as_deref() != Some(path.as_str())
    {
        return Err(reason);
    }
    let disk = disk_number(&physical).ok_or(reason)?;
    Ok((
        handle,
        VhdFacts {
            provider_subtype: subtype.value,
            virtual_size: size.VirtualSize,
            physical_size: size.PhysicalSize,
            sector: size.SectorSize,
            disk,
        },
    ))
}

/// The fixed-size views we pass to the VHD API. Both retain the full size
/// and alignment of the SDK union, with the selected member at its start.
#[repr(C)]
struct VhdInfo<T> {
    version: GET_VIRTUAL_DISK_INFO_VERSION,
    payload: T,
}

#[derive(Default)]
#[repr(C, align(8))]
struct VhdProviderSubtype {
    value: u32,
    _reserved: [u8; size_of::<GET_VIRTUAL_DISK_INFO_0>() - size_of::<u32>()],
}

const _: () = assert!(std::mem::offset_of!(VhdProviderSubtype, value) == 0);

/// Private to these two integer-only SDK members. Even a partial or failed
/// native write must leave a valid Rust value in the selected view.
trait VhdInfoPayload: Default {
    const VERSION: GET_VIRTUAL_DISK_INFO_VERSION;
}

impl VhdInfoPayload for VhdProviderSubtype {
    const VERSION: GET_VIRTUAL_DISK_INFO_VERSION = GET_VIRTUAL_DISK_INFO_PROVIDER_SUBTYPE;
}

impl VhdInfoPayload for VhdSize {
    const VERSION: GET_VIRTUAL_DISK_INFO_VERSION = GET_VIRTUAL_DISK_INFO_SIZE;
}

impl<T: VhdInfoPayload> VhdInfo<T> {
    const ASSERT_LAYOUT: () = {
        use std::mem::{align_of, offset_of};

        assert!(size_of::<Self>() == size_of::<GET_VIRTUAL_DISK_INFO>());
        assert!(align_of::<Self>() == align_of::<GET_VIRTUAL_DISK_INFO>());
        assert!(offset_of!(Self, version) == offset_of!(GET_VIRTUAL_DISK_INFO, Version));
        assert!(offset_of!(Self, payload) == offset_of!(GET_VIRTUAL_DISK_INFO, Anonymous));
    };

    fn new() -> Self {
        Self {
            version: T::VERSION,
            payload: T::default(),
        }
    }

    fn into_payload(self, status: u32) -> Option<T> {
        (status == ERROR_SUCCESS && self.version == T::VERSION).then_some(self.payload)
    }
}

const _: () = {
    let () = VhdInfo::<VhdProviderSubtype>::ASSERT_LAYOUT;
    let () = VhdInfo::<VhdSize>::ASSERT_LAYOUT;
};

fn vhd_info<T: VhdInfoPayload>(handle: &OwnedHandle) -> Option<T> {
    let mut value = VhdInfo::<T>::new();
    let mut bytes = u32::try_from(size_of_val(&value)).expect("size fits in u32");
    // SAFETY: the held handle and in/out buffers are live for the call. The
    // view matches the SDK layout and the selected arms contain only integers.
    let status = unsafe {
        GetVirtualDiskInformation(
            handle.as_raw_handle(),
            &raw mut bytes,
            (&raw mut value).cast(),
            null_mut(),
        )
    };
    value.into_payload(status)
}

fn disk_number(buffer: &[u16]) -> Option<u32> {
    let end = buffer.iter().position(|&byte| byte == 0)?;
    let path = String::from_utf16(&buffer[..end]).ok()?;
    let number = path.strip_prefix(r"\\.\PhysicalDrive")?;
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    number.parse().ok()
}

/// The trial volume's device, opened through the anchored GUID name and
/// retained with the single extent it reported.
pub(super) struct HeldDevice {
    _device: OwnedHandle,
    pub extent_start: i64,
    pub extent_length: i64,
}

#[cfg(test)]
impl HeldDevice {
    pub(super) fn test_dummy(file: &File) -> Self {
        Self {
            _device: OwnedHandle::from(file.try_clone().unwrap()),
            extent_start: 0,
            extent_length: 0,
        }
    }
}

fn volume_guid(drive_root: &str) -> Option<String> {
    // The fixed buffer exceeds the 49-unit `\\?\Volume{GUID}\` name.
    let name = crate::win32::volume_name_for_mount(&wide(drive_root), 64).ok()?;
    let guid = String::from_utf16(&name).ok()?;
    guid_spelling(&guid).then_some(guid)
}

fn guid_spelling(name: &str) -> bool {
    name.len() == 49
        && name.starts_with(r"\\?\Volume{")
        && name.ends_with(r"}\")
        && name[11..47].bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

/// Read the single extent of the anchored volume through a device handle
/// opened by the same GUID name; the drive letter is never consulted.
pub(super) fn volume_extent(
    volume: &AnchoredVolume,
    disk: u32,
) -> Result<HeldDevice, NativeRefusal> {
    let reason = NativeRefusal::DiskCeilingUnverified;
    // `\\?\Volume{GUID}` without the trailing separator names the device.
    let device_name = wide(&volume.guid[..volume.guid.len() - 1]);
    // No data access is needed for the read-only extent query.
    let device = crate::win32::create_file(
        &device_name,
        0,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        None,
        false,
        OPEN_EXISTING,
        0,
    )
    .map_err(|_| reason)?;
    let mut extents = VOLUME_DISK_EXTENTS::default();
    let mut written = 0;
    // SAFETY: the held device is synchronous, and the single-extent buffer
    // and byte count stay live for the call. There is no input buffer.
    let ok = unsafe {
        DeviceIoControl(
            device.as_raw_handle(),
            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
            null(),
            0,
            ptr_of(&mut extents),
            u32::try_from(size_of_val(&extents)).expect("size fits in u32"),
            &raw mut written,
            null_mut(),
        )
    };
    let extent = extent_from_query(ok, written, &extents, disk)?;
    Ok(HeldDevice {
        _device: device,
        extent_start: extent.StartingOffset,
        extent_length: extent.ExtentLength,
    })
}

fn extent_from_query(
    ok: windows_sys::core::BOOL,
    written: u32,
    extents: &VOLUME_DISK_EXTENTS,
    disk: u32,
) -> Result<DISK_EXTENT, NativeRefusal> {
    let [extent] = extents.Extents;
    if ok == 0
        || written as usize != size_of::<VOLUME_DISK_EXTENTS>()
        || extents.NumberOfDiskExtents != 1
        || extent.DiskNumber != disk
    {
        return Err(NativeRefusal::DiskCeilingUnverified);
    }
    Ok(extent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn physical_drive_parser_accepts_only_bounded_device_numbers() {
        assert_eq!(disk_number(&wide(r"\\.\PhysicalDrive14")), Some(14));
        let max = wide(r"\\.\PhysicalDrive4294967295");
        assert_eq!(disk_number(&max), Some(u32::MAX));
        assert_eq!(disk_number(&max[..max.len() - 1]), None);
        let mut invalid_utf16 = wide(r"\\.\PhysicalDrive1");
        let digit = invalid_utf16.len() - 2;
        invalid_utf16[digit] = 0xd800;
        assert_eq!(disk_number(&invalid_utf16), None);
        for bad in [
            r"\\.\PhysicalDrive",
            r"\\.\PhysicalDrive+2",
            r"\\.\PhysicalDrive4294967296",
            r"\\?\PhysicalDrive1",
        ] {
            assert_eq!(disk_number(&wide(bad)), None);
        }
    }

    #[test]
    fn held_free_query_converts_allocation_units_and_refuses_invalid_results() {
        let info = FILE_FS_FULL_SIZE_INFORMATION {
            TotalAllocationUnits: 37,
            CallerAvailableAllocationUnits: 13,
            ActualAvailableAllocationUnits: 19,
            SectorsPerAllocationUnit: 8,
            BytesPerSector: 512,
        };
        assert_eq!(
            free_from_query(1, &info),
            Ok(Free {
                caller: 13 * 4096,
                total_available: 19 * 4096,
                total: 37 * 4096,
            })
        );
        let refused = Err(NativeRefusal::DiskCeilingUnverified);
        assert_eq!(free_from_query(-1, &info), refused);
        for invalid in [
            FILE_FS_FULL_SIZE_INFORMATION {
                SectorsPerAllocationUnit: 0,
                ..info
            },
            FILE_FS_FULL_SIZE_INFORMATION {
                ActualAvailableAllocationUnits: -1,
                ..info
            },
            FILE_FS_FULL_SIZE_INFORMATION {
                TotalAllocationUnits: i64::MAX,
                ..info
            },
        ] {
            assert_eq!(free_from_query(0, &invalid), refused);
        }
    }

    #[test]
    fn vhd_queries_return_the_typed_member_only_on_success_with_matching_version() {
        let mut subtype = VhdInfo::<VhdProviderSubtype>::new();
        assert_eq!(subtype.version, GET_VIRTUAL_DISK_INFO_PROVIDER_SUBTYPE);
        subtype.payload.value = FIXED_SUBTYPE;
        assert_eq!(
            subtype.into_payload(ERROR_SUCCESS).unwrap().value,
            FIXED_SUBTYPE
        );

        for (status, version, accepted) in [
            (ERROR_SUCCESS, GET_VIRTUAL_DISK_INFO_SIZE, true),
            (ERROR_SUCCESS, GET_VIRTUAL_DISK_INFO_PROVIDER_SUBTYPE, false),
            (5, GET_VIRTUAL_DISK_INFO_SIZE, false),
        ] {
            let mut size = VhdInfo::<VhdSize>::new();
            assert_eq!(size.version, GET_VIRTUAL_DISK_INFO_SIZE);
            size.version = version;
            size.payload.VirtualSize = 100 * GIB;
            size.payload.PhysicalSize = 100 * GIB + 8192;
            size.payload.BlockSize = 1 << 20;
            size.payload.SectorSize = 4096;
            assert_eq!(
                size.into_payload(status).map(|size| (
                    size.VirtualSize,
                    size.PhysicalSize,
                    size.BlockSize,
                    size.SectorSize
                )),
                accepted.then_some((100 * GIB, 100 * GIB + 8192, 1 << 20, 4096))
            );
        }
    }

    #[test]
    fn extent_query_requires_one_complete_extent_on_the_requested_disk() {
        let mut extents = VOLUME_DISK_EXTENTS {
            NumberOfDiskExtents: 1,
            Extents: [DISK_EXTENT {
                DiskNumber: 14,
                StartingOffset: 1 << 20,
                ExtentLength: (99 * GIB).cast_signed(),
            }],
        };
        let bytes = u32::try_from(size_of::<VOLUME_DISK_EXTENTS>()).unwrap();
        let extent = extent_from_query(-1, bytes, &extents, 14).unwrap();
        assert_eq!(extent.StartingOffset, 1 << 20);
        assert_eq!(extent.ExtentLength, (99 * GIB).cast_signed());

        let refused = Some(NativeRefusal::DiskCeilingUnverified);
        for (ok, written, count, disk) in [
            (0, bytes, 1, 14),
            (1, bytes - 1, 1, 14),
            (1, bytes + 1, 1, 14),
            (1, bytes, 0, 14),
            (1, bytes, 2, 14),
            (1, bytes, 1, 15),
        ] {
            extents.NumberOfDiskExtents = count;
            assert_eq!(
                extent_from_query(ok, written, &extents, disk).err(),
                refused
            );
        }
    }

    #[test]
    fn volume_guid_spelling_is_exact() {
        assert!(guid_spelling(
            r"\\?\Volume{0123abcd-4567-89ab-cdef-0123456789ab}\"
        ));
        for bad in [
            r"\\?\Volume{0123abcd-4567-89ab-cdef-0123456789ab}",
            r"\\?\Volume{0123abcd-4567-89ab-cdef-0123456789ag}\",
            r"\\?\Volume{0123abcd_4567-89ab-cdef-0123456789ab}\",
            r"\\.\Volume{0123abcd-4567-89ab-cdef-0123456789ab}\",
            r"C:\",
        ] {
            assert!(!guid_spelling(bad), "{bad}");
        }
    }

    type Mutation = (&'static str, fn(&mut CapacitySample));

    fn good() -> CapacitySample {
        let free = |caller, total_available, total| Free {
            caller,
            total_available,
            total,
        };
        CapacitySample {
            provider_subtype: FIXED_SUBTYPE,
            vhd_virtual: 100 * GIB,
            vhd_physical: 100 * GIB + 4096,
            sector: 4096,
            extent_start: 1 << 20,
            extent_length: (99 * GIB).cast_signed(),
            inner: free(80 * GIB, 81 * GIB, 98 * GIB),
            outer: free(60 * GIB, 61 * GIB, 400 * GIB),
            backing_length: 100 * GIB + 8192,
            backing_allocated: 100 * GIB + 8192,
        }
    }

    #[test]
    fn capacity_accepts_a_fixed_bounded_volume_and_applies_the_lower_budget() {
        let limits = check_capacity(&good()).unwrap();
        assert_eq!(limits.disk_budget_bytes, 99 * GIB);
        assert_eq!(limits.inner_caller_free_bytes, 80 * GIB);
        assert_eq!(limits.outer_total_free_bytes, 61 * GIB);
    }

    #[test]
    fn each_capacity_comparison_refuses_independently() {
        let cases: [Mutation; 17] = [
            ("dynamic subtype", |s| s.provider_subtype = 3),
            ("zero virtual", |s| s.vhd_virtual = 0),
            ("over ceiling", |s| {
                s.vhd_virtual = DISK_CEILING + 1;
                s.vhd_physical = DISK_CEILING + 1;
                s.backing_length = DISK_CEILING + 1;
                s.backing_allocated = DISK_CEILING + 1;
            }),
            ("physical below virtual", |s| {
                s.vhd_physical = s.vhd_virtual - 1;
            }),
            ("sector", |s| s.sector = 1024),
            ("negative extent start", |s| s.extent_start = -1),
            ("extent beyond virtual", |s| {
                s.extent_start = (2 * GIB).cast_signed();
            }),
            ("zero inner total", |s| s.inner.total = 0),
            ("inner caller over free", |s| {
                s.inner.caller = s.inner.total_available + 1;
            }),
            ("inner free over total", |s| {
                s.inner.total_available = s.inner.total + 1;
            }),
            ("inner total over extent", |s| s.inner.total = 99 * GIB + 1),
            ("outer caller over free", |s| {
                s.outer.caller = s.outer.total_available + 1;
            }),
            ("outer free over total", |s| {
                s.outer.total_available = s.outer.total + 1;
            }),
            ("caller floor", |s| s.outer.caller = OUTER_FLOOR - 1),
            ("total free below the floor, hence caller too", |s| {
                s.outer.total_available = OUTER_FLOOR - 1;
                s.outer.caller = OUTER_FLOOR - 1;
            }),
            ("backing shorter than virtual", |s| {
                s.backing_length = s.vhd_virtual - 1;
            }),
            ("backing not fully allocated", |s| {
                s.backing_allocated = s.backing_length - 1;
            }),
        ];
        for (name, mutate) in cases {
            let mut sample = good();
            mutate(&mut sample);
            assert_eq!(
                check_capacity(&sample).map(|_| ()),
                Err(NativeRefusal::DiskCeilingUnverified),
                "{name}"
            );
        }
    }

    #[test]
    fn held_free_space_reads_both_bounds_from_a_handle() {
        let dir = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
        let file = open_directory(dir.path().to_str().unwrap()).unwrap();
        let free = held_free(&file).unwrap();
        assert!(free.total > 0);
        assert!(free.caller <= free.total_available && free.total_available <= free.total);
    }

    /// A fresh directory named by its long, normalized path: walks compare
    /// the OS's own name, so 8.3 aliases in a runner's temp path are expanded.
    fn long_temp() -> (tempfile::TempDir, LocalPath) {
        let dir = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
        let long = std::fs::canonicalize(dir.path()).unwrap();
        let text = long
            .to_str()
            .unwrap()
            .strip_prefix(r"\\?\")
            .unwrap()
            .to_owned();
        (dir, LocalPath::parse(&text).unwrap())
    }

    const OTHER: &str = r"\\?\Volume{00000000-0000-0000-0000-000000000001}\";

    #[test]
    fn legacy_binding_checks_the_root_of_its_only_drive_lookup() {
        struct ObservedNames {
            guid: Option<&'static str>,
            identity: Option<FileIdentity>,
            drive_calls: Cell<u32>,
            root_called: Cell<bool>,
        }

        impl VolumeNames for ObservedNames {
            fn drive_guid(&self, drive: &str) -> Option<String> {
                assert_eq!(drive, r"X:\");
                self.drive_calls.set(self.drive_calls.get() + 1);
                self.guid.map(str::to_owned)
            }

            fn final_guid_path(&self, _: &File) -> Option<String> {
                unreachable!("the binding check does not query a held path")
            }

            fn root_identity(&self, guid: &str) -> Result<FileIdentity, FileIdentityError> {
                assert_eq!(Some(guid), self.guid);
                assert!(!self.root_called.replace(true));
                self.identity
                    .ok_or_else(|| FileIdentityError::Io(io::Error::other("root unavailable")))
            }
        }

        let identity = FileIdentity {
            volume: 42,
            file: [0; 16],
        };
        let volume = AnchoredVolume {
            drive: r"X:\".to_owned(),
            guid: r"\\?\Volume{0123abcd-4567-89ab-cdef-0123456789ab}\".to_owned(),
            guid_bytes: [0; 16],
            root: tempfile::tempfile().unwrap(),
            identity,
        };
        let observed_guid = r"\\?\Volume{0123ABCD-4567-89AB-CDEF-0123456789AB}\";
        let malformed_guid = r"\\?\volume{0123abcd-4567-89ab-cdef-0123456789ab}\";
        let changed = FileIdentity {
            file: [1; 16],
            ..identity
        };

        for (guid, identity, reads_root, bound) in [
            (Some(observed_guid), Some(identity), true, true),
            (Some(observed_guid), Some(changed), true, false),
            (Some(observed_guid), None, true, false),
            (Some(OTHER), Some(identity), false, false),
            (Some(malformed_guid), Some(identity), false, false),
            (None, Some(identity), false, false),
        ] {
            let names = ObservedNames {
                guid,
                identity,
                drive_calls: Cell::new(0),
                root_called: Cell::new(false),
            };
            assert_eq!(still_bound(&names, &volume), bound);
            assert_eq!(names.drive_calls.get(), 1);
            assert_eq!(names.root_called.get(), reads_root);
        }
    }

    /// Real names, except where a test injects a rebinding.
    #[derive(Default)]
    struct Rebinding {
        drive_calls: Cell<u32>,
        /// Every drive resolution after the first names this volume.
        later_drive: Option<&'static str>,
        /// Every held leaf is reported under this volume instead.
        leaf_volume: Option<&'static str>,
    }

    impl VolumeNames for Rebinding {
        fn drive_guid(&self, drive: &str) -> Option<String> {
            let calls = self.drive_calls.get();
            self.drive_calls.set(calls + 1);
            match self.later_drive {
                Some(volume) if calls > 0 => Some(volume.to_owned()),
                _ => MountManager.drive_guid(drive),
            }
        }

        fn final_guid_path(&self, file: &File) -> Option<String> {
            let actual = MountManager.final_guid_path(file)?;
            match self.leaf_volume {
                Some(volume) => Some(format!("{volume}{}", actual.get(49..)?)),
                None => Some(actual),
            }
        }
    }

    #[test]
    fn a_leaf_walked_from_the_guid_anchor_is_the_object_its_name_reaches() {
        let (_dir, path) = long_temp();
        let drive = &path.as_str()[..3];
        let volume = anchor_volume(&MountManager, drive).unwrap();
        assert_eq!(volume.drive, drive.to_ascii_uppercase());
        let pin = walk(&MountManager, &volume, &path, true, false).unwrap();
        assert_eq!(
            pin.identity,
            PathPin::open(&path, true, false).unwrap().identity
        );
        assert!(still_bound(&MountManager, &volume));
        // A path on another drive letter cannot be walked from this anchor.
        let elsewhere = LocalPath::parse(r"Q:\elsewhere").unwrap();
        assert_eq!(
            walk(&MountManager, &volume, &elsewhere, true, false).err(),
            Some(NativeRefusal::PathCustodyUnverified)
        );
    }

    #[test]
    fn a_drive_letter_rebound_after_anchoring_closes_the_observation() {
        let (_dir, path) = long_temp();
        let names = Rebinding {
            later_drive: Some(OTHER),
            ..Rebinding::default()
        };
        let volume = anchor_volume(&names, &path.as_str()[..3]).unwrap();
        // The walk uses only the held root, so the rebinding cannot redirect it.
        assert!(walk(&names, &volume, &path, true, false).is_ok());
        assert!(!still_bound(&names, &volume));
    }

    #[test]
    fn a_leaf_the_os_places_on_another_volume_is_refused() {
        let (_dir, path) = long_temp();
        let names = Rebinding {
            leaf_volume: Some(OTHER),
            ..Rebinding::default()
        };
        let volume = anchor_volume(&names, &path.as_str()[..3]).unwrap();
        assert_eq!(
            walk(&names, &volume, &path, true, false).err(),
            Some(NativeRefusal::PathCustodyUnverified)
        );
    }

    #[test]
    fn the_vhd_query_names_the_held_backing_on_the_anchored_volume() {
        let (dir, parent) = long_temp();
        std::fs::write(dir.path().join("trial.vhdx"), b"synthetic").unwrap();
        let path = parent.join("trial.vhdx").unwrap();
        let volume = anchor_volume(&MountManager, &path.as_str()[..3]).unwrap();
        let backing = walk(&MountManager, &volume, &path, false, true).unwrap();
        let name = vhd_query_path(&MountManager, &volume, &backing).unwrap();
        assert!(on_volume(&name, &volume.guid, &path.as_str()[3..]));
        // The same held leaf reported on another volume is never queried.
        let rebound = Rebinding {
            leaf_volume: Some(OTHER),
            ..Rebinding::default()
        };
        assert_eq!(vhd_query_path(&rebound, &volume, &backing), None);
    }

    #[test]
    fn guid_form_names_must_match_volume_and_location_exactly() {
        let guid = r"\\?\Volume{0123abcd-4567-89ab-cdef-0123456789ab}\";
        let upper = r"\\?\VOLUME{0123ABCD-4567-89AB-CDEF-0123456789AB}\";
        assert!(on_volume(
            &format!(r"{guid}Arx\t.vhdx"),
            guid,
            r"Arx\t.vhdx"
        ));
        assert!(on_volume(
            &format!(r"{upper}ARX\T.VHDX"),
            guid,
            r"Arx\t.vhdx"
        ));
        for actual in [
            format!(r"{OTHER}Arx\t.vhdx"),
            format!(r"{guid}Arx\t.vhdx.bak"),
            format!(r"{guid}Other\t.vhdx"),
            format!(r"{guid}Arx"),
            r"D:\Arx\t.vhdx".to_owned(),
        ] {
            assert!(!on_volume(&actual, guid, r"Arx\t.vhdx"), "{actual}");
        }
    }

    #[derive(Clone, Copy)]
    enum RootReply {
        Real,
        Identity(FileIdentity),
        IoError,
    }

    struct ToggleNames {
        response: Cell<Option<&'static str>>,
        root: Cell<RootReply>,
    }

    impl VolumeNames for ToggleNames {
        fn drive_guid(&self, drive: &str) -> Option<String> {
            match self.response.get() {
                Some("") => None,
                Some(other) => Some(other.to_owned()),
                None => MountManager.drive_guid(drive),
            }
        }
        fn final_guid_path(&self, file: &File) -> Option<String> {
            MountManager.final_guid_path(file)
        }
        fn root_identity(&self, guid: &str) -> Result<FileIdentity, FileIdentityError> {
            match self.root.get() {
                RootReply::Real => MountManager.root_identity(guid),
                RootReply::Identity(id) => Ok(id),
                RootReply::IoError => {
                    Err(FileIdentityError::Io(io::Error::other("root open failed")))
                }
            }
        }
    }

    fn refresh_bound_epoch(
        epoch: &crate::vm::selection_epoch::SelectionEpoch,
        sample: crate::vm::selection_epoch::Sample,
        names: &ToggleNames,
        volume: &AnchoredVolume,
    ) -> Result<Instant, Invalidation> {
        epoch.refresh(
            || {
                check_still_bound(names, volume).map_err(|error| {
                    error.into_invalidation(NativeRefusal::PathCustodyUnverified)
                })?;
                Ok(sample)
            },
            || sample.captured,
        )
    }

    #[test]
    fn still_bound_confirms_drift_keeps_io_indeterminate_and_latches_reverted_rebind() {
        const CUSTODY: NativeRefusal = NativeRefusal::PathCustodyUnverified;
        let (_dir, path) = long_temp();
        let volume = anchor_volume(&MountManager, &path.as_str()[..3]).unwrap();
        let mut wrong_id = volume.identity;
        wrong_id.file[0] ^= 0xff;
        let names = ToggleNames {
            response: Cell::new(None),
            root: Cell::new(RootReply::Real),
        };
        assert!(check_still_bound(&names, &volume).is_ok());

        // Real Win32 MountManager path: a mismatched pinned root identity is Confirmed.
        let mut wrong_volume = anchor_volume(&MountManager, &path.as_str()[..3]).unwrap();
        wrong_volume.identity.file[0] ^= 0xff;
        assert_eq!(
            check_still_bound(&MountManager, &wrong_volume)
                .err()
                .unwrap()
                .into_invalidation(CUSTODY),
            Invalidation::Confirmed(CUSTODY)
        );

        // Same volume with two different GUID path strings: resolves to the
        // same safe root identity, so `check_still_bound` passes and
        // consecutive refreshes succeed while the alternate alias persists.
        // Legacy name-based `still_bound` keeps its exact-GUID enrollment gate.
        let (alias_epoch, sample) = open_test_epoch();
        names.response.set(Some(OTHER));
        names.root.set(RootReply::Identity(volume.identity));
        assert!(!still_bound(&names, &volume));
        assert!(check_still_bound(&names, &volume).is_ok());
        for _ in 0..2 {
            assert_eq!(
                refresh_bound_epoch(&alias_epoch, sample, &names, &volume),
                Ok(sample.captured)
            );
            assert!(!alias_epoch.effects_revoked());
        }
        names.response.set(None);
        names.root.set(RootReply::Real);
        assert!(refresh_bound_epoch(&alias_epoch, sample, &names, &volume).is_ok());

        // Different GUID path whose root cannot be read (I/O failure) -> Indeterminate.
        names.response.set(Some(OTHER));
        names.root.set(RootReply::IoError);
        assert_eq!(
            check_still_bound(&names, &volume)
                .err()
                .unwrap()
                .into_invalidation(CUSTODY),
            Invalidation::Indeterminate(CUSTODY)
        );

        // Same GUID path with root-open / handle-query I/O failure -> Indeterminate.
        names.response.set(None);
        names.root.set(RootReply::IoError);
        assert_eq!(
            check_still_bound(&names, &volume)
                .err()
                .unwrap()
                .into_invalidation(CUSTODY),
            Invalidation::Indeterminate(CUSTODY)
        );

        // Same GUID path with a different root object identity -> Confirmed.
        names.response.set(None);
        names.root.set(RootReply::Identity(wrong_id));
        assert_eq!(
            check_still_bound(&names, &volume)
                .err()
                .unwrap()
                .into_invalidation(CUSTODY),
            Invalidation::Confirmed(CUSTODY)
        );

        // Mount-manager resolution failure (`drive_guid` -> None) stays
        // Indeterminate and does not revoke the SelectionEpoch.
        let (io_epoch, sample) = open_test_epoch();
        names.response.set(Some(""));
        names.root.set(RootReply::Real);
        assert_eq!(
            refresh_bound_epoch(&io_epoch, sample, &names, &volume),
            Err(Invalidation::Indeterminate(CUSTODY))
        );
        assert!(!io_epoch.effects_revoked());
        names.response.set(None);
        assert!(refresh_bound_epoch(&io_epoch, sample, &names, &volume).is_ok());

        // Observed-then-reverted drive-letter rebind to a genuinely different
        // volume latches Confirmed and leaves the epoch unusable after revert.
        let (drift_epoch, sample) = open_test_epoch();
        names.response.set(Some(OTHER));
        names.root.set(RootReply::Identity(wrong_id));
        assert_eq!(
            refresh_bound_epoch(&drift_epoch, sample, &names, &volume),
            Err(Invalidation::Confirmed(CUSTODY))
        );
        assert!(drift_epoch.effects_revoked());

        // Revert the drive letter back to the anchored volume.
        names.response.set(None);
        names.root.set(RootReply::Real);
        assert!(check_still_bound(&names, &volume).is_ok());
        assert_eq!(
            drift_epoch.refresh(
                || {
                    check_still_bound(&names, &volume)
                        .map_err(|error| error.into_invalidation(CUSTODY))?;
                    Ok(sample)
                },
                || sample.captured,
            ),
            Err(Invalidation::Confirmed(NativeRefusal::QualificationMissing))
        );
        assert!(drift_epoch.effects_revoked());
        assert_admission_closed();
    }
}
