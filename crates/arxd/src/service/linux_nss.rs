//! Default Linux libc calls shared by native service lookups and the
//! proof harness. Callers own all storage and decide which results to accept.
//! Returned record pointers are for identity comparisons only.
use std::{ffi::CStr, ptr::null_mut};

pub(super) enum PasswdKey<'a> {
    Name(&'a CStr),
    Uid(u32),
}

pub(super) enum GroupKey {
    Gid(u32),
    Name(&'static CStr),
}

pub(super) fn empty_passwd() -> libc::passwd {
    libc::passwd {
        pw_name: null_mut(),
        pw_passwd: null_mut(),
        pw_uid: u32::MAX,
        pw_gid: u32::MAX,
        pw_gecos: null_mut(),
        pw_dir: null_mut(),
        pw_shell: null_mut(),
    }
}

pub(super) fn empty_group() -> libc::group {
    libc::group {
        gr_name: null_mut(),
        gr_passwd: null_mut(),
        gr_gid: u32::MAX,
        gr_mem: null_mut(),
    }
}

pub(super) fn passwd(
    key: PasswdKey<'_>,
    record: &mut libc::passwd,
    buffer: &mut [u8],
) -> (i32, *mut libc::passwd) {
    let mut result = null_mut();
    let buf = buffer.as_mut_ptr().cast();
    let len = buffer.len();
    // SAFETY: the optional name is a live C string. The record, byte slice
    // and result slot are distinct and writable for the duration of the call.
    let status = unsafe {
        match key {
            PasswdKey::Name(name) => libc::getpwnam_r(name.as_ptr(), record, buf, len, &mut result),
            PasswdKey::Uid(uid) => libc::getpwuid_r(uid, record, buf, len, &mut result),
        }
    };
    (status, result)
}

pub(super) fn group(
    key: GroupKey,
    record: &mut libc::group,
    buffer: &mut [u8],
) -> (i32, *mut libc::group) {
    let mut result = null_mut();
    let buf = buffer.as_mut_ptr().cast();
    let len = buffer.len();
    // SAFETY: the optional group name is NUL terminated. The record, byte
    // slice and result slot are separate and live. No gr_mem is dereferenced.
    let status = unsafe {
        match key {
            GroupKey::Gid(gid) => libc::getgrgid_r(gid, record, buf, len, &mut result),
            GroupKey::Name(name) => libc::getgrnam_r(name.as_ptr(), record, buf, len, &mut result),
        }
    };
    (status, result)
}

pub(super) fn groups(login: &CStr, primary: u32, output: &mut [u32; 1024], count: &mut i32) -> i32 {
    *count = output.len() as i32;
    // SAFETY: login is NUL terminated. The count is initialized to the exact
    // writable capacity and cannot alias output. Callers check the result.
    unsafe { libc::getgrouplist(login.as_ptr(), primary, output.as_mut_ptr(), count) }
}
