//! Win32 file opens, handle ownership, events and bounded waits.

use std::io;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::ptr::{from_ref, null, null_mut};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
#[cfg(test)]
use windows_sys::Win32::Storage::FileSystem::CREATE_NEW;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_CREATION_DISPOSITION, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_MODE,
    OPEN_EXISTING,
};
use windows_sys::Win32::System::SystemServices::MAXIMUM_WAIT_OBJECTS;
use windows_sys::Win32::System::Threading::{
    CreateEventW, INFINITE, OpenProcess, PROCESS_ACCESS_RIGHTS, SetEvent, WaitForMultipleObjects,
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

/// Adopts a handle returned by Win32, or captures the last OS error for a failure sentinel.
///
/// # Safety
/// Unless `raw` is null or `INVALID_HANDLE_VALUE`, it must be a live handle
/// that can be closed with `CloseHandle`. The caller transfers sole ownership
/// and must relinquish responsibility for closing the handle.
pub(super) unsafe fn handle(raw: HANDLE) -> io::Result<OwnedHandle> {
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: the caller transferred exclusive CloseHandle ownership.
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

#[derive(Clone, Copy)]
enum HandleSource<'a> {
    File {
        name: &'a [u16],
        access: u32,
        share: FILE_SHARE_MODE,
        disposition: FILE_CREATION_DISPOSITION,
        flags: FILE_FLAGS_AND_ATTRIBUTES,
    },
    Event(Option<&'a [u16]>),
}

fn acquire(source: HandleSource<'_>, inheritance: HandleInheritance) -> io::Result<OwnedHandle> {
    let name = match source {
        HandleSource::File { name, .. } => Some(name),
        HandleSource::Event(name) => name,
    };
    if name.is_some_and(|name| name.last() != Some(&0)) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let attributes = matches!(inheritance, HandleInheritance::Enabled).then(inheritable);
    let security = attributes.as_ref().map_or(null(), from_ref);

    // SAFETY: any supplied name is NUL-terminated. The optional security
    // attributes have a null descriptor and stay live across the call. Both
    // constructors return a new CloseHandle-owned handle or a failure sentinel.
    // Ownership of a successful result transfers directly to handle.
    unsafe {
        let raw = match source {
            HandleSource::File {
                name,
                access,
                share,
                disposition,
                flags,
            } => CreateFileW(
                name.as_ptr(),
                access,
                share,
                security,
                disposition,
                flags,
                null_mut(),
            ),
            HandleSource::Event(name) => {
                CreateEventW(security, 1, 0, name.map_or(null(), <[u16]>::as_ptr))
            }
        };
        handle(raw)
    }
}

pub(super) fn open_existing(
    name: &[u16],
    access: u32,
    share: FILE_SHARE_MODE,
    flags: FILE_FLAGS_AND_ATTRIBUTES,
    inheritance: HandleInheritance,
) -> io::Result<OwnedHandle> {
    acquire(
        HandleSource::File {
            name,
            access,
            share,
            disposition: OPEN_EXISTING,
            flags,
        },
        inheritance,
    )
}

/// Creates a file that must not already exist, through the same audited
/// constructor and inheritance choice as [`open_existing`].
#[cfg(test)]
pub(super) fn create_new(
    name: &[u16],
    access: u32,
    share: FILE_SHARE_MODE,
    flags: FILE_FLAGS_AND_ATTRIBUTES,
    inheritance: HandleInheritance,
) -> io::Result<OwnedHandle> {
    acquire(
        HandleSource::File {
            name,
            access,
            share,
            disposition: CREATE_NEW,
            flags,
        },
        inheritance,
    )
}

/// Opens a non-inheritable handle to process `pid` with exactly `access`.
pub(super) fn open_process(access: PROCESS_ACCESS_RIGHTS, pid: u32) -> io::Result<OwnedHandle> {
    // SAFETY: OpenProcess reads no caller memory. With inheritance disabled it
    // returns null or a new non-inheritable CloseHandle-owned handle from this
    // call, whose sole ownership transfers directly to handle.
    unsafe { handle(OpenProcess(access, 0, pid)) }
}

pub(super) fn event() -> io::Result<OwnedHandle> {
    create_event(None, HandleInheritance::Disabled)
}

pub(super) fn create_event(
    name: Option<&str>,
    inheritance: HandleInheritance,
) -> io::Result<OwnedHandle> {
    let name = name.map(wide);
    acquire(HandleSource::Event(name.as_deref()), inheritance)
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

/// The one native wait. Returns the lowest signaled index, or `None` once
/// `millis` elapse. The array length is checked at compile time against the
/// Win32 limit, and the borrows keep every handle live through the wait.
/// Abandoned mutexes and failures are errors, never readiness.
fn wait_any<const N: usize>(
    handles: [BorrowedHandle<'_>; N],
    millis: u32,
) -> io::Result<Option<usize>> {
    const { assert!(N >= 1 && N <= MAXIMUM_WAIT_OBJECTS as usize) }
    let count = u32::try_from(N).expect("wait count fits in u32");
    let raw = handles.map(|handle| handle.as_raw_handle());
    // SAFETY: `raw` holds `count` initialized handles kept live by their
    // borrows, and WaitForMultipleObjects only reads the array.
    match unsafe { WaitForMultipleObjects(count, raw.as_ptr(), 0, millis) } {
        WAIT_TIMEOUT => Ok(None),
        result => result
            .checked_sub(WAIT_OBJECT_0)
            .and_then(|index| usize::try_from(index).ok())
            .filter(|&index| index < N)
            .map(Some)
            .ok_or_else(io::Error::last_os_error),
    }
}

/// `INFINITE` is only reachable through an explicit `None` deadline, because
/// `millis_left` saturates below it. Readiness takes priority when both signal.
pub(super) fn wait_for(
    ready: BorrowedHandle<'_>,
    cancel: BorrowedHandle<'_>,
    deadline: Option<Instant>,
) -> io::Result<Wait> {
    let millis = deadline.map_or(INFINITE, millis_left);
    Ok(match wait_any([ready, cancel], millis)? {
        Some(0) => Wait::Ready,
        Some(_) => Wait::Cancelled,
        None => Wait::Deadline,
    })
}

pub(super) fn signaled(handle: BorrowedHandle<'_>, millis: u32) -> io::Result<bool> {
    Ok(wait_any([handle], millis)?.is_some())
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

#[cfg(test)]
mod tests {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::IntoRawHandle;

    use windows_sys::Win32::Foundation::{
        ERROR_FILE_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_SHARING_VIOLATION,
        GENERIC_READ, GENERIC_WRITE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, SYNCHRONIZE,
    };
    use windows_sys::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION;

    use super::*;

    #[test]
    fn acquire_preserves_file_open_and_error_semantics() {
        let path = std::env::current_exe().unwrap();
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let open =
            |name: &[u16]| open_existing(name, GENERIC_READ, share, 0, HandleInheritance::Enabled);
        let mut name: Vec<_> = path.as_os_str().encode_wide().collect();
        assert_eq!(open(&name).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        name.push(0);
        let file = std::fs::File::from(open(&name).unwrap());
        assert!(file.metadata().unwrap().len() > 0);

        let missing = path.with_extension("arx-guest-missing-file");
        let name: Vec<_> = missing.as_os_str().encode_wide().chain([0]).collect();
        assert_eq!(
            open(&name).unwrap_err().raw_os_error(),
            Some(ERROR_FILE_NOT_FOUND.cast_signed())
        );
    }

    #[test]
    fn create_new_refuses_an_existing_file_and_keeps_the_share_mode() {
        let path =
            std::env::temp_dir().join(format!("arx-guest-create-new-{}.tmp", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let name: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
        let create = |inheritance| {
            create_new(
                &name,
                GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_DELETE,
                0,
                inheritance,
            )
        };
        assert_eq!(
            create_new(
                &name[..name.len() - 1],
                GENERIC_WRITE,
                0,
                0,
                HandleInheritance::Disabled
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidInput
        );
        let file = create(HandleInheritance::Enabled).unwrap();
        // FILE_SHARE_WRITE was not granted, so a second writer is refused.
        assert_eq!(
            std::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap_err()
                .raw_os_error(),
            Some(ERROR_SHARING_VIOLATION.cast_signed())
        );
        drop(file);
        assert_eq!(
            create(HandleInheritance::Disabled)
                .unwrap_err()
                .raw_os_error(),
            Some(ERROR_FILE_EXISTS.cast_signed())
        );
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn open_process_owns_a_query_handle_and_reports_os_errors() {
        let current = open_process(
            SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
            std::process::id(),
        )
        .unwrap();
        assert!(!signaled(current.as_handle(), 0).unwrap());
        // The System Idle Process (PID 0) cannot be opened.
        assert_eq!(
            open_process(PROCESS_QUERY_LIMITED_INFORMATION, 0)
                .unwrap_err()
                .raw_os_error(),
            Some(ERROR_INVALID_PARAMETER.cast_signed())
        );
    }

    #[test]
    fn raw_adoption_rejects_failure_sentinels_and_owns_the_event() {
        let raw = event().unwrap().into_raw_handle();
        // SAFETY: the first two inputs are failure sentinels. into_raw_handle
        // has relinquished sole ownership of the third input.
        let [null, invalid, ready] =
            [null_mut(), INVALID_HANDLE_VALUE, raw].map(|raw| unsafe { handle(raw) });
        assert!(null.is_err());
        assert!(invalid.is_err());
        let ready = ready.unwrap();
        let cancel = event().unwrap();
        let poll = || wait_for(ready.as_handle(), cancel.as_handle(), Some(Instant::now()));
        assert_eq!(poll().unwrap(), Wait::Deadline);
        signal(&ready);
        assert_eq!(poll().unwrap(), Wait::Ready);
        assert!(signaled(ready.as_handle(), 0).unwrap());
    }

    #[test]
    fn wait_any_reports_the_lowest_signaled_index_or_timeout() {
        let [first, second, third] = [(); 3].map(|()| event().unwrap());
        let handles = || [first.as_handle(), second.as_handle(), third.as_handle()];
        assert_eq!(wait_any(handles(), 0).unwrap(), None);
        signal(&third);
        assert_eq!(wait_any(handles(), 0).unwrap(), Some(2));
        signal(&second);
        assert_eq!(wait_any(handles(), 0).unwrap(), Some(1));
        assert!(!signaled(first.as_handle(), 0).unwrap());
        // Readiness wins over a concurrent cancellation.
        signal(&first);
        let both = wait_for(first.as_handle(), second.as_handle(), None).unwrap();
        assert_eq!(both, Wait::Ready);
        let idle = event().unwrap();
        assert_eq!(
            wait_for(idle.as_handle(), second.as_handle(), None).unwrap(),
            Wait::Cancelled
        );
    }

    #[test]
    fn bounded_returns_a_quick_step_and_misses_a_stalled_one() {
        let stop = event().unwrap();
        let now = Instant::now();
        let limit = now + Duration::from_secs(10);
        let done = bounded(&stop, limit, Duration::ZERO, limit, || 7);
        assert!(matches!(done, Bounded::Done(7)));
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let missed = bounded(
            &stop,
            Instant::now() + Duration::from_millis(20),
            Duration::ZERO,
            limit,
            move || wait.recv().is_ok(),
        );
        assert!(matches!(missed, Bounded::Missed));
        drop(release);
    }
}
