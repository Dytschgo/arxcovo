//! Cancellation and completion for overlapped port and stdin I/O.

use std::io;
use std::mem::ManuallyDrop;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::time::Instant;

use windows_sys::Win32::Foundation::ERROR_IO_PENDING;
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::IO::{
    CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED,
};

use super::CLEANUP_BUDGET;
use super::native::{Wait, event, signaled, succeeded, wait_for};

const PORT_INFO_IOCTL: u32 = 0x0022_2002;
const MAX_PORT_INFO: usize = 512;

#[derive(Debug)]
pub(super) enum TransferError {
    Os(io::Error),
    Deadline,
    Cancelled,
    Undrained,
}

#[derive(Clone, Copy)]
enum Operation {
    Read,
    Write,
    PortInfo,
}

/// The two allocations Windows may write while an operation is in flight. They
/// are held only as raw pointers from `Box::into_raw`. No `&` or `&mut` to them
/// exists between submission and confirmed completion.
struct Buffers {
    overlapped: *mut OVERLAPPED,
    data: *mut [u8],
}

impl Buffers {
    fn new(event: &OwnedHandle, bytes: Vec<u8>) -> Self {
        Self {
            overlapped: Box::into_raw(Box::new(OVERLAPPED {
                hEvent: event.as_raw_handle(),
                ..Default::default()
            })),
            data: Box::into_raw(bytes.into_boxed_slice()),
        }
    }

    /// # Safety
    /// The operation never started or its completion has been observed, so the
    /// kernel no longer references either allocation.
    unsafe fn reclaim(self) -> Vec<u8> {
        // SAFETY: both pointers came from Box::into_raw and are reclaimed exactly once.
        unsafe {
            drop(Box::from_raw(self.overlapped));
            Box::from_raw(self.data).into_vec()
        }
    }
}

/// Owns the private event and buffers until the submission is known to have
/// stopped. If that cannot be verified, including on unwind, keep them alive.
struct Submitted<'a> {
    device: BorrowedHandle<'a>,
    event: ManuallyDrop<OwnedHandle>,
    buffers: Buffers,
    submission: io::Result<()>,
}

impl<'a> Submitted<'a> {
    fn start(
        device: BorrowedHandle<'a>,
        cancel: &OwnedHandle,
        deadline: Option<Instant>,
        operation: Operation,
        bytes: Vec<u8>,
    ) -> Result<Self, TransferError> {
        if signaled(cancel.as_handle(), 0).map_err(TransferError::Os)? {
            return Err(TransferError::Cancelled);
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(TransferError::Deadline);
        }
        let capacity = u32::try_from(bytes.len())
            .map_err(|_| TransferError::Os(io::Error::from(io::ErrorKind::InvalidInput)))?;
        let event = ManuallyDrop::new(event().map_err(TransferError::Os)?);
        let buffers = Buffers::new(&event, bytes);
        let handle = device.as_raw_handle();
        let data = buffers.data.cast::<u8>();
        let overlapped = buffers.overlapped;
        // SAFETY: device remains borrowed, and the buffer and OVERLAPPED
        // allocations (including their private event) stay live until a
        // failed submission or confirmed completion. Each operation uses
        // the same checked buffer length and gets its count at completion.
        let submission = succeeded(unsafe {
            match operation {
                Operation::Read => ReadFile(handle, data, capacity, null_mut(), overlapped),
                Operation::Write => WriteFile(handle, data, capacity, null_mut(), overlapped),
                Operation::PortInfo => DeviceIoControl(
                    handle,
                    PORT_INFO_IOCTL,
                    null(),
                    0,
                    data.cast(),
                    capacity,
                    null_mut(),
                    overlapped,
                ),
            }
        });
        Ok(Self {
            device,
            event,
            buffers,
            submission,
        })
    }

    fn finish(
        self,
        cancel: &OwnedHandle,
        deadline: Option<Instant>,
    ) -> Result<Vec<u8>, TransferError> {
        let Self {
            device,
            event,
            buffers,
            submission,
        } = self;
        let handle = device.as_raw_handle();
        let completion = match submission {
            Ok(()) => Ok(()),
            Err(error) if io_pending(&error) => {
                let wait = wait_for(event.as_handle(), cancel.as_handle(), deadline);
                if !matches!(wait, Ok(Wait::Ready)) {
                    // SAFETY: this is the live device and OVERLAPPED from submission.
                    unsafe { CancelIoEx(handle, buffers.overlapped) };
                    if !signaled(
                        event.as_handle(),
                        u32::try_from(CLEANUP_BUDGET.as_millis())
                            .expect("cleanup budget fits in u32"),
                    )
                    .unwrap_or(false)
                    {
                        // The service exits on Undrained and the OS reclaims the
                        // event and allocations that Windows may still reference.
                        return Err(TransferError::Undrained);
                    }
                }
                match wait {
                    Ok(Wait::Ready) => Ok(()),
                    Ok(Wait::Cancelled) => Err(TransferError::Cancelled),
                    Ok(Wait::Deadline) => Err(TransferError::Deadline),
                    Err(error) => Err(TransferError::Os(error)),
                }
            }
            Err(error) => Err(TransferError::Os(error)),
        };
        let mut count = 0;
        let result = completion.and_then(|()| {
            // SAFETY: the operation completed on this live device and
            // OVERLAPPED. The byte count is a writable DWORD for this call.
            succeeded(unsafe { GetOverlappedResult(handle, buffers.overlapped, &raw mut count, 0) })
                .map_err(TransferError::Os)
        });
        // SAFETY: every path here either failed to submit or confirmed completion.
        let mut bytes = unsafe { buffers.reclaim() };
        drop(ManuallyDrop::into_inner(event));
        result?;
        if count as usize > bytes.len() {
            return Err(TransferError::Os(io::ErrorKind::InvalidData.into()));
        }
        bytes.truncate(count as usize);
        Ok(bytes)
    }
}

fn io_pending(error: &io::Error) -> bool {
    error.raw_os_error() == Some(ERROR_IO_PENDING.cast_signed())
}

pub(super) fn read(
    reader: &OwnedHandle,
    cancel: &OwnedHandle,
    deadline: Option<Instant>,
    capacity: usize,
) -> Result<Vec<u8>, TransferError> {
    Submitted::start(
        reader.as_handle(),
        cancel,
        deadline,
        Operation::Read,
        vec![0; capacity],
    )?
    .finish(cancel, deadline)
}

pub(super) fn write(
    writer: &OwnedHandle,
    cancel: &OwnedHandle,
    deadline: Instant,
    bytes: Vec<u8>,
) -> Result<usize, TransferError> {
    Submitted::start(
        writer.as_handle(),
        cancel,
        Some(deadline),
        Operation::Write,
        bytes,
    )?
    .finish(cancel, Some(deadline))
    .map(|bytes| bytes.len())
}

pub(super) fn read_port_info(
    device: &OwnedHandle,
    cancel: &OwnedHandle,
    deadline: Instant,
) -> Result<Vec<u8>, TransferError> {
    Submitted::start(
        device.as_handle(),
        cancel,
        Some(deadline),
        Operation::PortInfo,
        vec![0; MAX_PORT_INFO],
    )?
    .finish(cancel, Some(deadline))
}

#[cfg(test)]
pub(super) fn write_observing_pending(
    writer: &OwnedHandle,
    cancel: &OwnedHandle,
    deadline: Instant,
    bytes: Vec<u8>,
    on_pending: impl FnOnce(),
) -> Result<usize, TransferError> {
    let transfer = Submitted::start(
        writer.as_handle(),
        cancel,
        Some(deadline),
        Operation::Write,
        bytes,
    )
    .expect("overlapped write reached submission before expiry");
    assert!(
        matches!(&transfer.submission, Err(error) if io_pending(error)),
        "expected pending write, got {:?}",
        transfer.submission
    );
    on_pending();
    transfer
        .finish(cancel, Some(deadline))
        .map(|bytes| bytes.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::windows::native::signal;
    use std::time::Duration;

    #[test]
    fn port_info_obeys_preflight_and_rejects_a_non_device_handle() {
        let not_a_device = event().unwrap();
        let stop = event().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        assert!(matches!(
            read_port_info(&not_a_device, &stop, deadline),
            Err(TransferError::Os(_))
        ));
        let expired = Instant::now();
        assert!(matches!(
            read_port_info(&not_a_device, &stop, expired),
            Err(TransferError::Deadline)
        ));
        signal(&stop);
        assert!(matches!(
            read_port_info(&not_a_device, &stop, expired),
            Err(TransferError::Cancelled)
        ));
    }
}
