//! The kernel interface the entry validator reads through.
//!
//! The types and constants of the host interface, and `Sys`, the one host
//! type Layer A is compiled against.

/// The fields of `struct stat` that entry grounding compares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}

/// `struct ucred` from `SO_PEERCRED`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

/// The two integer socket options entry reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SockOpt {
    /// `SO_DOMAIN`
    Domain,
    /// `SO_TYPE`
    Type,
}

pub const S_IFMT: u32 = 0o170_000;
pub const S_IFSOCK: u32 = 0o140_000;
pub const S_IFDIR: u32 = 0o040_000;
pub const S_IFREG: u32 = 0o100_000;
pub const AF_UNIX: i32 = 1;
pub const SOCK_STREAM: i32 = 1;
pub const POLLIN: i16 = 0x1;
pub const POLLOUT: i16 = 0x4;
pub const EINTR: i64 = 4;
pub const EAGAIN: i64 = 11;
/// `recv` returned ancillary data or a truncation. The host has already closed
/// every descriptor it received, and the caller refuses.
pub const E_ANCILLARY: i64 = -100_000;
/// Longest argument or environment entry the host returns.
pub const MAX_STRING: usize = 4096;
/// The host's `envc` saturates one past this.
pub const ENV_SCAN_CAP: usize = 64;

// The host interface. `Sys` is the one host type Layer A is compiled
// against: the raw-syscall `linux_raw::LinuxHost` in the entry, or the
// offline `tests::mock::Host` under `cfg(test)`. Both provide these inherent
// methods with these exact signatures, so dispatch is static and no trait
// object, function pointer or trait-impl call exists on the entry path.
// (rustc keeps every trait-impl method externally visible, and a PIC rlib
// calls such a method through the GOT, an indirect jump the audit refuses.)
//
//   argc(&self) -> usize                     `argc` from the initial stack.
//   arg(&self, i) -> Option<&[u8]>           `argv[i]` without its NUL; None
//                                            when i >= argc, null, or longer
//                                            than MAX_STRING.
//   envc(&self) -> usize                     entries before envp's NULL, at
//                                            most ENV_SCAN_CAP + 1.
//   env(&self, i) -> Option<&[u8]>           `envp[i]`, bounded like `arg`.
//   getpid / getuid / geteuid(&self) -> i64
//   monotonic_ns(&self) -> Option<u64>       CLOCK_MONOTONIC in nanoseconds.
//   open_read(&self, path, directory) -> i64 openat(AT_FDCWD, path, O_RDONLY
//                                            | O_CLOEXEC | O_NOFOLLOW
//                                            [| O_DIRECTORY]); `path` ends
//                                            with its NUL.
//   read / getdents64(&self, fd, &mut [MaybeUninit<u8>]) -> i64
//   close(&self, fd) -> i64
//   lstat(&self, path) -> Result<Stat, i64>  `path` ends with its NUL.
//   fstat(&self, fd) -> Result<Stat, i64>
//   socket_unix_stream(&self) -> i64         AF_UNIX, SOCK_STREAM |
//                                            SOCK_NONBLOCK | SOCK_CLOEXEC.
//   connect_unix(&self, fd, path) -> i64     pathname socket, no NUL.
//   peer_cred(&self, fd) -> Result<PeerCred, i64>   SO_PEERCRED.
//   peer_pidfd(&self, fd) -> i64             SO_PEERPIDFD: a new pidfd.
//   sock_opt(&self, fd, SockOpt) -> Result<i32, i64>
//   peer_path(&self, fd, buf) -> i64         getpeername of an AF_UNIX
//                                            socket: the pathname without
//                                            its trailing NUL, and its length.
//   pidfd_open(&self, pid) -> i64
//   send(&self, fd, data, pass_fd) -> i64    non-blocking sendmsg; pass_fd
//                                            >= 0 attaches it by SCM_RIGHTS.
//   recv(&self, fd, buf) -> i64              non-blocking recvmsg; returns
//                                            E_ANCILLARY when any ancillary
//                                            data arrived, after closing
//                                            every received descriptor.
//   poll(&self, fd, events, timeout_ns) -> i64   ready count, 0 on timeout.
//
// Results follow the kernel convention: non-negative on success, -errno on
// failure.

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "musl",
    not(test)
))]
pub(crate) use crate::linux_raw::LinuxHost as Sys;
#[cfg(test)]
pub(crate) use crate::tests::mock::Host as Sys;
