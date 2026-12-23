use std::{
    io,
    os::windows::io::OwnedHandle,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{Security::SECURITY_ATTRIBUTES, System::Threading::CreateEventW};

use super::owned;

/// Unnamed event. `inherit` publishes it to children; otherwise the attributes
/// pointer is null.
#[must_use = "the event or the creation error"]
pub(crate) fn create_event(
    manual_reset: bool,
    initial_state: bool,
    inherit: bool,
) -> io::Result<OwnedHandle> {
    let attributes = inherit.then(|| SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).expect("size fits in u32"),
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    });
    // SAFETY: optional attributes live through the call. Success transfers one
    // fresh event handle. No name is published.
    unsafe {
        owned(CreateEventW(
            attributes.as_ref().map_or(null(), std::ptr::from_ref),
            i32::from(manual_reset),
            i32::from(initial_state),
            null(),
        ))
    }
}
