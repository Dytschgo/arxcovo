//! Win32 file opens, handle ownership, events and bounded waits.

use std::io;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::ptr::{from_ref, null, null_mut};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_MODE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects, WaitForSingleObject,
};

use super::CLEANUP_UNKNOWN;

pub(super) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

pub(super) fn succeeded(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub(super) fn handle(raw: HANDLE) -> io::Result<OwnedHandle> {
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: callers pass a freshly returned, CloseHandle-owned handle.
        Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
    }
}

pub(super) fn inheritable() -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).expect("size fits in u32"),
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    }
}

#[derive(Clone, Copy)]
pub(super) enum HandleInheritance {
    Disabled,
    Enabled,
}

pub(super) fn open_existing(
    name: &[u16],
    access: u32,
    share: FILE_SHARE_MODE,
    flags: FILE_FLAGS_AND_ATTRIBUTES,
    inheritance: HandleInheritance,
) -> io::Result<OwnedHandle> {
    if name.last() != Some(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let security = match inheritance {
        HandleInheritance::Disabled => None,
        HandleInheritance::Enabled => Some(inheritable()),
    };
    // SAFETY: name is NUL-terminated and the optional attributes are live,
    // initialized, and carry a null security descriptor.
    handle(unsafe {
        CreateFileW(
            name.as_ptr(),
            access,
            share,
            security.as_ref().map_or(null(), from_ref),
            OPEN_EXISTING,
            flags,
            null_mut(),
        )
    })
}

pub(super) fn event() -> io::Result<OwnedHandle> {
    create_event(None, HandleInheritance::Disabled)
}

pub(super) fn create_event(
    name: Option<&str>,
    inheritance: HandleInheritance,
) -> io::Result<OwnedHandle> {
    let name = name.map(wide);
    let attributes = matches!(inheritance, HandleInheritance::Enabled).then(inheritable);
    // SAFETY: the optional UTF-16 name is NUL-terminated, and the optional
    // attributes are initialized with a null security descriptor.
    handle(unsafe {
        CreateEventW(
            attributes.as_ref().map_or(null(), from_ref),
            1,
            0,
            name.as_ref().map_or(null(), Vec::as_ptr),
        )
    })
}

pub(super) fn signal(event: &OwnedHandle) {
    // SAFETY: the event remains owned for the duration of this call.
    if unsafe { SetEvent(event.as_raw_handle()) } == 0 {
        std::process::abort();
    }
}

pub(super) fn millis_left(deadline: Instant) -> u32 {
    let left = deadline.saturating_duration_since(Instant::now());
    finite_wait_millis(left.as_nanos().div_ceil(1_000_000))
}

pub(super) fn finite_wait_millis(millis: u128) -> u32 {
    u32::try_from(millis.min(u128::from(INFINITE - 1))).expect("millis fit in u32")
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Wait {
    Ready,
    Cancelled,
    Deadline,
}

const CANCELLED_INDEX: u32 = WAIT_OBJECT_0 + 1;

/// `INFINITE` is only reachable through an explicit `None` deadline, because
/// `millis_left` saturates below it. Readiness takes priority when both signal.
pub(super) fn wait_for(
    ready: BorrowedHandle<'_>,
    cancel: BorrowedHandle<'_>,
    deadline: Option<Instant>,
) -> io::Result<Wait> {
    let millis = deadline.map_or(INFINITE, millis_left);
    let handles = [ready.as_raw_handle(), cancel.as_raw_handle()];
    // SAFETY: the borrows keep both handles live for the wait.
    match unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, millis) } {
        WAIT_OBJECT_0 => Ok(Wait::Ready),
        CANCELLED_INDEX => Ok(Wait::Cancelled),
        WAIT_TIMEOUT => Ok(Wait::Deadline),
        _ => Err(io::Error::last_os_error()),
    }
}

pub(super) fn signaled(handle: BorrowedHandle<'_>, millis: u32) -> io::Result<bool> {
    // SAFETY: the borrow keeps the handle live for the wait.
    match unsafe { WaitForSingleObject(handle.as_raw_handle(), millis) } {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        _ => Err(io::Error::last_os_error()),
    }
}

pub(super) fn join_ready<T>(worker: JoinHandle<T>) -> Result<T, &'static str> {
    // The caller has observed the Windows thread handle signal. Joining therefore
    // also proves the producer has dropped its inputs and native I/O handles.
    worker.join().map_err(|_| CLEANUP_UNKNOWN)
}

pub(super) enum Bounded<T> {
    Done(T),
    Unstarted,
    Missed,
}

/// The latest instant a cancelled step is still awaited: `cancel_grace` after
/// cancellation, but never past the absolute `limit`.
pub(super) fn cancel_deadline(
    cancelled_at: Instant,
    cancel_grace: Duration,
    limit: Instant,
) -> Instant {
    cancelled_at
        .checked_add(cancel_grace)
        .map_or(limit, |grace| grace.min(limit))
}

/// Runs one filesystem step on a worker that holds no port handle and no
/// child. Waits until `by`; after cancellation, at most `cancel_grace` more and
/// never past `limit`. A missed step keeps running detached, and the caller
/// retires the session, so nothing waits on it or uses its result.
pub(super) fn bounded<T: Send + 'static>(
    stop: &OwnedHandle,
    by: Instant,
    cancel_grace: Duration,
    limit: Instant,
    task: impl FnOnce() -> T + Send + 'static,
) -> Bounded<T> {
    let Ok(worker) = thread::Builder::new().spawn(task) else {
        return Bounded::Unstarted;
    };
    let finished = match wait_for(worker.as_handle(), stop.as_handle(), Some(by.min(limit))) {
        Ok(Wait::Ready) => true,
        Ok(Wait::Cancelled) => signaled(
            worker.as_handle(),
            millis_left(cancel_deadline(Instant::now(), cancel_grace, limit)),
        )
        .unwrap_or(false),
        Ok(Wait::Deadline) | Err(_) => false,
    };
    if !finished {
        return Bounded::Missed;
    }
    join_ready(worker).map_or(Bounded::Missed, Bounded::Done)
}
