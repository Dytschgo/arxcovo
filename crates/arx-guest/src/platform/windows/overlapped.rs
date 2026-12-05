//! Cancellation and completion for overlapped port and stdin I/O.

use std::io;
use std::os::windows::io::{AsHandle, AsRawHandle, OwnedHandle};
use std::ptr::null_mut;
use std::time::Instant;

use windows_sys::Win32::Foundation::{ERROR_IO_PENDING, HANDLE};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

use super::CLEANUP_BUDGET;
use super::native::{Wait, event, signaled, succeeded, wait_for};

#[derive(Debug)]
pub(super) enum TransferError {
    Os(io::Error),
    Deadline,
    Cancelled,
    Undrained,
}

/// The two allocations Windows may write while an operation is in flight. They
/// are held only as raw pointers from `Box::into_raw`. No `&` or `&mut` to them
/// exists between submission and confirmed completion.
struct InFlight {
    overlapped: *mut OVERLAPPED,
    buffer: *mut [u8],
}

impl InFlight {
    fn new(event: HANDLE, bytes: Vec<u8>) -> Self {
        Self {
            overlapped: Box::into_raw(Box::new(OVERLAPPED {
                hEvent: event,
                ..Default::default()
            })),
            buffer: Box::into_raw(bytes.into_boxed_slice()),
        }
    }

    /// Takes back both allocations.
    ///
    /// # Safety
    /// The operation never started, or its completion has been observed through
    /// the private event, so the kernel no longer references either allocation.
    unsafe fn reclaim(self) -> Vec<u8> {
        // SAFETY: both pointers came from Box::into_raw and are reclaimed exactly once.
        unsafe {
            drop(Box::from_raw(self.overlapped));
            Box::from_raw(self.buffer).into_vec()
        }
    }
}

pub(super) fn read(
    reader: &OwnedHandle,
    cancel: &OwnedHandle,
    deadline: Option<Instant>,
    capacity: usize,
) -> Result<Vec<u8>, TransferError> {
    transfer(
        reader,
        cancel,
        deadline,
        vec![0; capacity],
        |device, bytes, size, pending| {
            // SAFETY: transfer holds the mutable read buffer until completion.
            unsafe { ReadFile(device, bytes, size, null_mut(), pending) }
        },
    )
}

pub(super) fn write(
    writer: &OwnedHandle,
    cancel: &OwnedHandle,
    deadline: Instant,
    bytes: Vec<u8>,
) -> Result<usize, TransferError> {
    transfer(
        writer,
        cancel,
        Some(deadline),
        bytes,
        |device, bytes, size, pending| {
            // SAFETY: transfer keeps the device, write buffer and OVERLAPPED
            // live for submission and retains the allocations until completion.
            unsafe { WriteFile(device, bytes, size, null_mut(), pending) }
        },
    )
    .map(|bytes| bytes.len())
}

/// Starts one overlapped operation and waits for it. `None` waits without a
/// deadline, only for completion or cancellation. The start callback must pass
/// a null byte-count pointer, as Microsoft recommends for overlapped calls; the
/// count always comes from `GetOverlappedResult`.
pub(super) fn transfer(
    device: &OwnedHandle,
    cancel: &OwnedHandle,
    deadline: Option<Instant>,
    bytes: Vec<u8>,
    start: impl FnOnce(HANDLE, *mut u8, u32, *mut OVERLAPPED) -> i32,
) -> Result<Vec<u8>, TransferError> {
    if signaled(cancel.as_handle(), 0).map_err(TransferError::Os)? {
        return Err(TransferError::Cancelled);
    }
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        return Err(TransferError::Deadline);
    }
    let capacity = u32::try_from(bytes.len())
        .map_err(|_| TransferError::Os(io::Error::from(io::ErrorKind::InvalidInput)))?;
    let event = event().map_err(TransferError::Os)?;
    let io = InFlight::new(event.as_raw_handle(), bytes);
    let device = device.as_raw_handle();
    if start(device, io.buffer.cast::<u8>(), capacity, io.overlapped) == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_IO_PENDING.cast_signed()) {
            // SAFETY: the operation did not start, so nothing references the allocations.
            drop(unsafe { io.reclaim() });
            return Err(TransferError::Os(error));
        }
        let wait = wait_for(event.as_handle(), cancel.as_handle(), deadline);
        if !matches!(wait, Ok(Wait::Ready)) {
            // SAFETY: the raw pointer used at submission names only this
            // operation. A normal completion can race the cancellation.
            unsafe { CancelIoEx(device, io.overlapped) };
            if !signaled(
                event.as_handle(),
                u32::try_from(CLEANUP_BUDGET.as_millis()).expect("cleanup budget fits in u32"),
            )
            .unwrap_or(false)
            {
                // The kernel may still write both allocations and signal the
                // event. Relinquish all three without forming a reference:
                // `InFlight` has no Drop, so returning leaks its allocations. The
                // service exits on Undrained and the OS reclaims them.
                std::mem::forget(event);
                return Err(TransferError::Undrained);
            }
        }
        match wait {
            Ok(Wait::Ready) => {}
            other => {
                // SAFETY: the private event signaled after CancelIoEx: completed.
                drop(unsafe { io.reclaim() });
                return Err(match other {
                    Ok(Wait::Cancelled) => TransferError::Cancelled,
                    Ok(Wait::Deadline) => TransferError::Deadline,
                    Err(error) => TransferError::Os(error),
                    Ok(Wait::Ready) => unreachable!(),
                });
            }
        }
    }
    let mut count = 0;
    // SAFETY: the operation completed synchronously or its private event
    // signaled; the raw OVERLAPPED pointer is still the submitted one.
    let result =
        succeeded(unsafe { GetOverlappedResult(device, io.overlapped, &raw mut count, 0) });
    // SAFETY: completion was observed above, so the kernel is done with both.
    let mut bytes = unsafe { io.reclaim() };
    result.map_err(TransferError::Os)?;
    if count as usize > bytes.len() {
        return Err(TransferError::Os(io::ErrorKind::InvalidData.into()));
    }
    bytes.truncate(count as usize);
    Ok(bytes)
}
