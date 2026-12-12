//! Linux x86_64 socket and pidfd operations missing from pinned rustix.
//! Control bytes come from AF_UNIX recvmsg. The kernel installs descriptors
//! only for SCM_RIGHTS and SCM_PIDFD, including on a truncated record.

use super::account_exchange::Credentials;
use rustix::io::{Errno, Result};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

const SCM_PIDFD: libc::c_int = 4;
const HEADER_BYTES: usize = 16;
// Space for credentials, a pidfd and one unexpected SCM_RIGHTS descriptor.
const CONTROL_BYTES: usize = 80;
const PID_FS_MAGIC: rustix::fs::FsWord = 0x5049_4446;

pub(super) fn is_pidfs(magic: rustix::fs::FsWord) -> bool {
    magic == PID_FS_MAGIC
}

pub(super) fn enable_passpidfd(fd: &OwnedFd) -> Result<()> {
    let enabled: libc::c_int = 1;
    // SAFETY: SOL_SOCKET/SO_PASSPIDFD reads exactly one initialized c_int.
    let status = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PASSPIDFD,
            (&raw const enabled).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    zero_status(status)
}

fn socket_option(fd: &OwnedFd, option: libc::c_int, value: &mut [u8]) -> Result<usize> {
    let mut len = libc::socklen_t::try_from(value.len()).map_err(|_| Errno::INVAL)?;
    // SAFETY: The SOL_SOCKET option receives the capacity of a live writable
    // buffer. Callers supply the exact output size and validate the result.
    let status = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            value.as_mut_ptr().cast(),
            &raw mut len,
        )
    };
    zero_status(status)?;
    Ok(len as usize)
}

pub(super) fn passpidfd(fd: &OwnedFd) -> Result<bool> {
    let mut value = [0; 4];
    if socket_option(fd, libc::SO_PASSPIDFD, &mut value)? != value.len() {
        return Err(Errno::INVAL);
    }
    Ok(i32::from_ne_bytes(value) == 1)
}

pub(super) fn peer_pidfd(fd: &OwnedFd) -> Result<OwnedFd> {
    let mut value = (-1i32).to_ne_bytes();
    let len = socket_option(fd, libc::SO_PEERPIDFD, &mut value)?;
    let pidfd = take_fd(i32::from_ne_bytes(value))?;
    if len != value.len() {
        return Err(Errno::INVAL);
    }
    Ok(pidfd)
}

pub(super) fn peer_credentials(fd: &OwnedFd) -> Result<Credentials> {
    // A peer outside the visible PID namespace can report PID zero. Decode
    // the kernel integers before checking the credential invariants.
    let mut value = [[0; 4]; 3];
    let size = size_of_val(&value);
    if socket_option(fd, libc::SO_PEERCRED, value.as_flattened_mut())? != size {
        return Err(Errno::INVAL);
    }
    let [pid, uid, gid] = value.map(u32::from_ne_bytes);
    Ok(Credentials { pid, uid, gid })
}

pub(super) fn task_info(fd: BorrowedFd<'_>) -> Result<libc::pidfd_info> {
    // SAFETY: pidfd_info has only integer fields. With a zero request mask
    // the ioctl writes the base identity into this correctly sized object.
    let (info, status) = unsafe {
        let mut info: libc::pidfd_info = std::mem::zeroed();
        let status = libc::ioctl(fd.as_raw_fd(), libc::PIDFD_GET_INFO, &raw mut info);
        (info, status)
    };
    zero_status(status)?;
    let required = u64::from(libc::PIDFD_INFO_PID | libc::PIDFD_INFO_CREDS);
    if info.mask & required != required {
        return Err(Errno::INVAL);
    }
    Ok(info)
}

fn os_error() -> Errno {
    Errno::from_io_error(&std::io::Error::last_os_error()).unwrap_or(Errno::IO)
}

fn zero_status(status: libc::c_int) -> Result<()> {
    if status != 0 {
        return Err(os_error());
    }
    Ok(())
}

// Only called with descriptors obtained from the kernel by the two receiving
// operations above/below. The peer's integers are never descriptor numbers in
// this process. A negative SCM_PIDFD value signals allocation failure.
fn take_fd(raw: RawFd) -> Result<OwnedFd> {
    if raw < 0 {
        return Err(Errno::INVAL);
    }
    // SAFETY: On success the kernel installed this fd and transferred its
    // sole ownership to this receiver. Every returned fd is consumed once.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

#[derive(Default)]
pub(super) struct Record {
    pub(super) bytes: usize,
    pub(super) truncated: bool,
    pub(super) control_truncated: bool,
    pub(super) controls: usize,
    pub(super) unexpected: bool,
    pub(super) credentials: Option<Credentials>,
    pub(super) sender: Option<OwnedFd>,
}

#[repr(align(8))]
struct Control([u8; CONTROL_BYTES]);

// Linux x86_64 user_msghdr. The kernel uses size_t for both lengths,
// independent of the libc-specific representation exposed by recvmsg.
#[repr(C)]
struct RecvHeader {
    name: *mut libc::c_void,
    name_len: libc::c_int,
    iov: *mut libc::iovec,
    iov_len: usize,
    control: *mut libc::c_void,
    control_len: usize,
    flags: libc::c_uint,
}

pub(super) fn receive(fd: &OwnedFd, out: &mut [u8]) -> Result<Record> {
    let mut control = Control([0; CONTROL_BYTES]);
    let mut data = libc::iovec {
        iov_base: out.as_mut_ptr().cast(),
        iov_len: out.len(),
    };
    let mut msg = RecvHeader {
        name: std::ptr::null_mut(),
        name_len: 0,
        iov: &raw mut data,
        iov_len: 1,
        control: control.0.as_mut_ptr().cast(),
        control_len: CONTROL_BYTES,
        flags: 0,
    };
    // SAFETY: Linux x86_64 recvmsg takes this header and one iovec. Each
    // capacity describes a live writable buffer. Consume the record once
    // and acquire all installed descriptors with CLOEXEC set atomically.
    let bytes = unsafe {
        libc::syscall(
            libc::SYS_recvmsg,
            fd.as_raw_fd(),
            &raw mut msg,
            libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC,
        )
    };
    if bytes < 0 {
        return Err(os_error());
    }

    let flags = msg.flags.cast_signed();
    let mut record = Record {
        bytes: usize::try_from(bytes).map_err(|_| Errno::INVAL)?,
        truncated: flags & libc::MSG_TRUNC != 0,
        control_truncated: flags & libc::MSG_CTRUNC != 0,
        unexpected: flags & !(libc::MSG_TRUNC | libc::MSG_CTRUNC | libc::MSG_CMSG_CLOEXEC) != 0,
        ..Record::default()
    };
    let len = msg.control_len;
    record.unexpected |= len > CONTROL_BYTES;
    decode_controls(&control.0[..len.min(CONTROL_BYTES)], &mut record);
    Ok(record)
}

fn decode_controls(mut bytes: &[u8], record: &mut Record) {
    while !bytes.is_empty() {
        // Linux x86_64 cmsghdr has an eight-byte length followed by two
        // four-byte integers. An incomplete final padding area is legal.
        let Some(header) = bytes.first_chunk::<HEADER_BYTES>() else {
            record.unexpected = true;
            return;
        };
        let len = usize::from_ne_bytes(header[..8].try_into().expect("cmsg_len width"));
        let level = i32::from_ne_bytes(header[8..12].try_into().expect("cmsg_level width"));
        let kind = i32::from_ne_bytes(header[12..16].try_into().expect("cmsg_type width"));
        let Some(payload) = bytes.get(HEADER_BYTES..len) else {
            record.unexpected = true;
            return;
        };
        record.controls += 1;

        // An attacker can cause SCM_RIGHTS and CTRUNC together. Adopt even
        // those installed descriptors before reporting the record as invalid.
        match (level, kind) {
            (libc::SOL_SOCKET, libc::SCM_RIGHTS) => {
                record.unexpected = true;
                for value in payload.as_chunks::<4>().0 {
                    drop(take_fd(i32::from_ne_bytes(*value)));
                }
            }
            (libc::SOL_SOCKET, SCM_PIDFD) => {
                let mut descriptors = payload.as_chunks::<4>().0.iter();
                let sender = descriptors
                    .next()
                    .and_then(|raw| take_fd(i32::from_ne_bytes(*raw)).ok());
                if payload.len() != 4 || sender.is_none() || record.sender.is_some() {
                    record.unexpected = true;
                    for raw in descriptors {
                        drop(take_fd(i32::from_ne_bytes(*raw)));
                    }
                } else {
                    record.sender = sender;
                }
            }
            (libc::SOL_SOCKET, libc::SCM_CREDENTIALS) if record.credentials.is_none() => {
                if let ([pid, uid, gid], []) = payload.as_chunks::<4>() {
                    record.credentials = Some(Credentials {
                        pid: u32::from_ne_bytes(*pid),
                        uid: u32::from_ne_bytes(*uid),
                        gid: u32::from_ne_bytes(*gid),
                    });
                } else {
                    record.unexpected = true;
                }
            }
            _ => record.unexpected = true,
        }
        bytes = &bytes[len.next_multiple_of(8).min(bytes.len())..];
    }
}
