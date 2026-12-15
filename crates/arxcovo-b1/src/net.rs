//! Strict Unix-socket records with credentials and rights, shared by B1, the supervisor
//! and Role 4 (and usable on stream sockets by C3). Safe `rustix` throughout except the
//! one missing option, `SO_PEERPIDFD` (pinned rustix 1.1.6 lacks it).
//!
//! [`receive`] sizes the control buffer for exactly one `SCM_CREDENTIALS` set and exactly
//! the expected `SCM_RIGHTS` count, with `MSG_CMSG_CLOEXEC`. Every other control, an extra
//! credential set or two descriptors past the count does not fit and sets `MSG_CTRUNC`, so
//! the record refuses even though rustix's typed drain skips unknown types. A missing or
//! duplicated credential set, any other rights count, data or control truncation, EOF and
//! an oversized record all refuse; every received descriptor is owned and closed on refusal.
//! The P1 account-exchange receiver, which rejects every right, is separate and unchanged.

use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{self, FileType},
    io::Errno,
    net::{
        RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
        SendAncillaryMessage, SendFlags, UCred, recvmsg, sendmsg,
    },
};
use std::{
    io::{IoSlice, IoSliceMut},
    mem::MaybeUninit,
    os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
};

/// Linux UAPI `SO_PEERPIDFD`.
const SO_PEERPIDFD: libc::c_int = 77;
/// Linux UAPI `PID_FS_MAGIC`.
const PID_FS_MAGIC: u64 = 0x5049_4446;
/// The most descriptors any one record carries.
pub const RIGHTS_MAX: usize = 8;

/// One received record.
pub struct Message {
    pub bytes: Vec<u8>,
    pub credentials: UCred,
    pub fds: Vec<OwnedFd>,
}

/// Why a record refused. Every descriptor it carried is already closed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecvError {
    Os(Errno),
    /// The peer closed the connection (zero-length read).
    Eof,
    /// Data truncation or a record longer than the caller's bound.
    Truncated,
    /// Control truncation: an extra or unknown control or surplus descriptors.
    ControlTruncated,
    /// Not exactly one `SCM_CREDENTIALS` set.
    Credentials,
    /// Not exactly the expected descriptor count, or more than one rights message.
    Rights,
}

/// Exactly one record of at most `max_len` bytes with exactly `rights` descriptors and one
/// credential set. `flags` may add `DONTWAIT`; `CMSG_CLOEXEC` is always set.
///
/// # Errors
///
/// The first [`RecvError`].
pub fn receive(
    socket: impl AsFd,
    max_len: usize,
    rights: usize,
    flags: RecvFlags,
) -> Result<Message, RecvError> {
    if rights > RIGHTS_MAX {
        return Err(RecvError::Rights);
    }
    let space = if rights == 0 {
        rustix::cmsg_space!(ScmCredentials(1))
    } else {
        rustix::cmsg_space!(ScmCredentials(1), ScmRights(rights))
    };
    let mut control = vec![MaybeUninit::<u8>::uninit(); space];
    let mut control = RecvAncillaryBuffer::new(&mut control);
    let mut bytes = vec![0_u8; max_len + 1];
    let received = recvmsg(
        &socket,
        &mut [IoSliceMut::new(&mut bytes)],
        &mut control,
        flags | RecvFlags::CMSG_CLOEXEC,
    )
    .map_err(RecvError::Os)?;
    let mut credentials = Vec::new();
    let mut fds = Vec::new();
    let mut rights_messages = 0;
    for message in control.drain() {
        match message {
            RecvAncillaryMessage::ScmCredentials(c) => credentials.push(c),
            RecvAncillaryMessage::ScmRights(iter) => {
                rights_messages += 1;
                fds.extend(iter);
            }
            _ => return Err(RecvError::ControlTruncated),
        }
    }
    if received.flags.contains(ReturnFlags::CTRUNC) {
        return Err(RecvError::ControlTruncated);
    }
    if received.flags.contains(ReturnFlags::TRUNC) || received.bytes > max_len {
        return Err(RecvError::Truncated);
    }
    if received.bytes == 0 && credentials.is_empty() && fds.is_empty() {
        return Err(RecvError::Eof);
    }
    let [credentials] = credentials[..] else {
        return Err(RecvError::Credentials);
    };
    if fds.len() != rights || rights_messages > 1 {
        return Err(RecvError::Rights);
    }
    bytes.truncate(received.bytes);
    Ok(Message {
        bytes,
        credentials,
        fds,
    })
}

/// Sends one whole record with `fds` (none when empty).
///
/// # Errors
///
/// The kernel error, or `EMSGSIZE` for a short send.
pub fn send(socket: impl AsFd, bytes: &[u8], fds: &[BorrowedFd<'_>]) -> rustix::io::Result<()> {
    let mut space = vec![MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(RIGHTS_MAX))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty()
        && (fds.len() > RIGHTS_MAX || !control.push(SendAncillaryMessage::ScmRights(fds)))
    {
        return Err(Errno::INVAL);
    }
    let sent = sendmsg(
        &socket,
        &[IoSlice::new(bytes)],
        &mut control,
        SendFlags::NOSIGNAL,
    )?;
    if sent == bytes.len() {
        Ok(())
    } else {
        Err(Errno::MSGSIZE)
    }
}

/// The peer's pidfd from `SO_PEERPIDFD`: the task that connected (or listened), pinned by
/// the kernel at connect time.
///
/// # Errors
///
/// The `getsockopt` error, or `EINVAL` for a short or negative result.
pub fn peer_pidfd(socket: impl AsFd) -> rustix::io::Result<OwnedFd> {
    let mut value: libc::c_int = -1;
    let mut len = libc::socklen_t::try_from(size_of::<libc::c_int>()).map_err(|_| Errno::INVAL)?;
    // SAFETY: SOL_SOCKET/SO_PEERPIDFD writes at most `len` bytes into the live, exclusively
    // borrowed c_int and updates `len`. On success (status 0) with a nonnegative value the
    // kernel installed a new pidfd in this descriptor table whose sole ownership transfers to
    // this call; it is adopted exactly once, here, and never on failure.
    let fd = unsafe {
        let status = libc::getsockopt(
            socket.as_fd().as_raw_fd(),
            libc::SOL_SOCKET,
            SO_PEERPIDFD,
            (&raw mut value).cast(),
            &raw mut len,
        );
        (status == 0 && value >= 0).then(|| OwnedFd::from_raw_fd(value))
    };
    let Some(fd) = fd else {
        return Err(Errno::from_io_error(&std::io::Error::last_os_error()).unwrap_or(Errno::INVAL));
    };
    if usize::try_from(len).ok() != Some(size_of::<libc::c_int>()) {
        return Err(Errno::INVAL);
    }
    Ok(fd)
}

/// `(device, inode)` of a pidfd on pidfs: the same kernel task has the same identity in
/// every pidfd for it, and no other task does while it is pinned.
///
/// # Errors
///
/// `EINVAL` for a descriptor that is not a pidfs pidfd.
pub fn pidfd_identity(pidfd: impl AsFd) -> rustix::io::Result<(u64, u64)> {
    // `f_type` is a signed word on some targets; compare its bit pattern.
    #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
    let magic = fs::fstatfs(&pidfd)?.f_type as u64;
    if magic != PID_FS_MAGIC {
        return Err(Errno::INVAL);
    }
    let st = fs::fstat(&pidfd)?;
    Ok((st.st_dev, st.st_ino))
}

/// The pidfd's task has not exited (no `POLLIN`, `POLLHUP` or error now).
#[must_use]
pub fn pidfd_live(pidfd: impl AsFd) -> bool {
    let mut fds = [PollFd::new(&pidfd, PollFlags::IN)];
    matches!(poll(&mut fds, Some(&Timespec::default())), Ok(0)) && fds[0].revents().is_empty()
}

/// The socket is a connected Unix `SOCK_SEQPACKET` socket.
#[must_use]
pub fn is_unix_seqpacket(socket: impl AsFd) -> bool {
    use rustix::net::{AddressFamily, SocketType, sockopt};
    matches!(sockopt::socket_domain(&socket), Ok(AddressFamily::UNIX))
        && matches!(sockopt::socket_type(&socket), Ok(SocketType::SEQPACKET))
        && matches!(fs::fstat(&socket), Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Socket)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair, sockopt};

    fn pair() -> (OwnedFd, OwnedFd) {
        let (a, b) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        sockopt::set_socket_passcred(&b, true).unwrap();
        (a, b)
    }

    #[test]
    fn exact_rights_and_one_credential_set_are_required() {
        let (a, b) = pair();
        let file = std::fs::File::open("/proc/self/exe").unwrap();
        send(&a, b"one", &[file.as_fd(), file.as_fd()]).unwrap();
        let m = receive(&b, 16, 2, RecvFlags::DONTWAIT).unwrap();
        assert_eq!((m.bytes.as_slice(), m.fds.len()), (&b"one"[..], 2));
        assert_eq!(m.credentials.pid, rustix::process::getpid());
        for fd in &m.fds {
            assert!(
                rustix::io::fcntl_getfd(fd)
                    .unwrap()
                    .contains(rustix::io::FdFlags::CLOEXEC)
            );
        }
        send(&a, b"two", &[file.as_fd()]).unwrap();
        assert_eq!(
            receive(&b, 16, 2, RecvFlags::DONTWAIT).err(),
            Some(RecvError::Rights)
        );
        send(&a, b"three", &[file.as_fd(); 4]).unwrap();
        assert_eq!(
            receive(&b, 16, 1, RecvFlags::DONTWAIT).err(),
            Some(RecvError::ControlTruncated)
        );
        send(&a, b"four", &[file.as_fd()]).unwrap();
        assert_eq!(
            receive(&b, 16, 0, RecvFlags::DONTWAIT).err(),
            Some(RecvError::ControlTruncated)
        );
        send(&a, b"toolongrecord", &[]).unwrap();
        assert_eq!(
            receive(&b, 4, 0, RecvFlags::DONTWAIT).err(),
            Some(RecvError::Truncated)
        );
        drop(a);
        assert_eq!(
            receive(&b, 16, 0, RecvFlags::DONTWAIT).err(),
            Some(RecvError::Eof)
        );
    }

    #[test]
    fn credentials_are_required_on_every_record() {
        let (a, b) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        send(&a, b"x", &[]).unwrap();
        assert_eq!(
            receive(&b, 4, 0, RecvFlags::DONTWAIT).err(),
            Some(RecvError::Credentials)
        );
    }

    #[test]
    fn peer_pidfd_names_this_process_on_pidfs() {
        let (a, _b) = pair();
        let Ok(pidfd) = peer_pidfd(&a) else {
            // A pre-6.5 kernel has no SO_PEERPIDFD; the launch refuses there.
            return;
        };
        assert!(pidfd_live(&pidfd));
        let own = rustix::process::pidfd_open(
            rustix::process::getpid(),
            rustix::process::PidfdFlags::empty(),
        )
        .unwrap();
        match (pidfd_identity(&pidfd), pidfd_identity(&own)) {
            (Ok(x), Ok(y)) => assert_eq!(x, y),
            // Pre-pidfs kernels: the launch refuses there.
            (Err(_), Err(_)) => {}
            other => panic!("{other:?}"),
        }
        assert!(is_unix_seqpacket(&a));
    }
}
