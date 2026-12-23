use std::{
    ffi::OsStr,
    io,
    os::windows::{ffi::OsStrExt, io::OwnedHandle},
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::ERROR_INVALID_NAME, Security::SECURITY_ATTRIBUTES, System::Threading::CreateEventW,
};

use super::owned;

/// Unnamed event. `inherit` marks the handle inheritable.
#[must_use = "the event or the creation error"]
pub(crate) fn create_event(
    manual_reset: bool,
    initial_state: bool,
    inherit: bool,
) -> io::Result<OwnedHandle> {
    create(None, manual_reset, initial_state, inherit)
}

/// A named event used by a child-process fixture. The kernel may open an
/// existing event with this name, in which case its state and reset mode persist.
#[must_use = "the event or the creation error"]
pub(crate) fn create_named_event(
    name: &OsStr,
    manual_reset: bool,
    initial_state: bool,
    inherit: bool,
) -> io::Result<OwnedHandle> {
    create(Some(name), manual_reset, initial_state, inherit)
}

fn create(
    name: Option<&OsStr>,
    manual_reset: bool,
    initial_state: bool,
    inherit: bool,
) -> io::Result<OwnedHandle> {
    let wide_name = if let Some(name) = name {
        let mut wide: Vec<u16> = name.encode_wide().collect();
        if wide.contains(&0) {
            return Err(io::Error::from_raw_os_error(
                ERROR_INVALID_NAME.cast_signed(),
            ));
        }
        wide.push(0);
        Some(wide)
    } else {
        None
    };
    let attributes = inherit.then(|| SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).expect("size fits in u32"),
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    });
    // SAFETY: the name is null or a pointer into our live NUL-terminated
    // UTF-16 buffer. The optional attributes live through the call and
    // contain no descriptor pointer. Success returns a fresh handle even when
    // opening an existing named event. `owned` captures the last error
    // immediately on failure and adopts the handle on success.
    unsafe {
        owned(CreateEventW(
            attributes.as_ref().map_or(null(), std::ptr::from_ref),
            i32::from(manual_reset),
            i32::from(initial_state),
            wide_name.as_ref().map_or(null(), Vec::as_ptr),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::win32::{handle_flags, signaled};
    use std::os::windows::io::{AsHandle, AsRawHandle};
    use windows_sys::Win32::Foundation::HANDLE_FLAG_INHERIT;

    #[test]
    fn unnamed_event_preserves_inheritance_and_reset_mode() {
        let manual = create_event(true, true, true).unwrap();
        let auto = create_event(false, true, false).unwrap();
        assert_eq!(
            handle_flags(manual.as_handle()).unwrap() & HANDLE_FLAG_INHERIT,
            HANDLE_FLAG_INHERIT
        );
        assert_eq!(
            handle_flags(auto.as_handle()).unwrap() & HANDLE_FLAG_INHERIT,
            0
        );
        assert!(signaled(manual.as_handle(), 0).unwrap());
        assert!(signaled(manual.as_handle(), 0).unwrap());
        assert!(signaled(auto.as_handle(), 0).unwrap());
        assert!(!signaled(auto.as_handle(), 0).unwrap());
    }

    #[test]
    fn named_event_handles_close_independently_and_release_the_name() {
        let name = format!(r"Local\Arxcovo-event-{:032x}", rand::random::<u128>());
        let name = OsStr::new(&name);
        let first = create_named_event(name, true, true, true).unwrap();
        let second = create_named_event(name, false, false, false).unwrap();
        assert_ne!(first.as_raw_handle(), second.as_raw_handle());
        assert_eq!(
            handle_flags(first.as_handle()).unwrap() & HANDLE_FLAG_INHERIT,
            HANDLE_FLAG_INHERIT
        );
        assert_eq!(
            handle_flags(second.as_handle()).unwrap() & HANDLE_FLAG_INHERIT,
            0
        );
        drop(first);
        assert!(signaled(second.as_handle(), 0).unwrap());
        assert!(signaled(second.as_handle(), 0).unwrap());
        drop(second);
        let recreated = create_named_event(name, true, false, false).unwrap();
        assert!(!signaled(recreated.as_handle(), 0).unwrap());
    }

    #[test]
    fn named_event_rejects_interior_nul_and_preserves_native_failure() {
        let name = format!(
            "Local\\Arxcovo-event-{:032x}\0suffix",
            rand::random::<u128>()
        );
        let error = create_named_event(OsStr::new(&name), true, false, false).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(ERROR_INVALID_NAME.cast_signed()));
        let error = create_named_event(OsStr::new("Local\\"), true, false, false).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(ERROR_INVALID_NAME.cast_signed()));
    }
}
