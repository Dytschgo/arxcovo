//! Relative no-follow open for the M4 ledger acceptance test.
//! The daemon uses the same contract from `arxd::win32::nt_open_child`.
use std::{
    io,
    os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    ptr::{null, null_mut},
};

/// Relative `NtCreateFile` that does not follow a reparse point in `name`.
#[must_use = "the opened handle or the open error"]
pub(super) fn nt_open_child(
    parent: BorrowedHandle<'_>,
    name: &[u16],
    access: u32,
    file_attributes: u32,
    share: u32,
    disposition: u32,
    options: u32,
) -> io::Result<OwnedHandle> {
    use windows_sys::Wdk::{Foundation::OBJECT_ATTRIBUTES, Storage::FileSystem::NtCreateFile};
    use windows_sys::Win32::{
        Foundation::{
            INVALID_HANDLE_VALUE, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, RtlNtStatusToDosError,
            UNICODE_STRING,
        },
        System::IO::IO_STATUS_BLOCK,
    };
    if name.len() > usize::from(u16::MAX) / 2 {
        return Err(io::Error::other("name too long"));
    }
    let bytes = u16::try_from(name.len() * 2).map_err(io::Error::other)?;
    let mut units = name.to_vec();
    // SAFETY: `units` and `parent` live through `NtCreateFile`. Success
    // transfers one fresh handle. The DOS error is read before either drops.
    unsafe {
        let object = UNICODE_STRING {
            Length: bytes,
            MaximumLength: bytes,
            Buffer: units.as_mut_ptr(),
        };
        let attributes = OBJECT_ATTRIBUTES {
            Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).expect("size fits in u32"),
            RootDirectory: parent.as_raw_handle(),
            ObjectName: &raw const object,
            Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
            SecurityDescriptor: null(),
            SecurityQualityOfService: null(),
        };
        let mut status_block: IO_STATUS_BLOCK = std::mem::zeroed();
        let mut handle = null_mut();
        let status = NtCreateFile(
            &raw mut handle,
            access,
            &raw const attributes,
            &raw mut status_block,
            null(),
            file_attributes,
            share,
            disposition,
            options,
            null(),
            0,
        );
        if status < 0 {
            let code = RtlNtStatusToDosError(status);
            return Err(io::Error::from_raw_os_error(
                i32::try_from(code).unwrap_or(i32::MAX),
            ));
        }
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedHandle::from_raw_handle(handle))
    }
}
