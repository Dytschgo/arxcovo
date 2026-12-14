//! Layer B: the raw-syscall [`Host`], the refusal, the role gate object and
//! the `_arx_entry` trampolines (Linux `x86_64` musl only).
//!
//! Every function here sits in `.text.arx_entry` and runs before relocation.
//! Each syscall wrapper loads its own immediate number into `%eax` in the
//! same basic block as its `syscall`, and every number is in
//! `verify_entry.py`'s `SYSCALL_ALLOWLIST`. Kernel structures are built with
//! volatile stores so that LLVM cannot merge them into SSE zero stores or
//! `memset` calls.

use core::arch::asm;
use core::mem::MaybeUninit;
use core::ptr::{read_volatile, write_volatile};

use crate::host::{E_ANCILLARY, ENV_SCAN_CAP, MAX_STRING, PeerCred, SockOpt, Stat};
use crate::roles::{classify_arxd, classify_b1};

/// The entry gate object. Only the `_arx_entry` success edges write it, each
/// with its own role token, directly before the handoff to `_start`. Ordinary
/// dispatch leaves it zero. Role-gate callers read it; nothing else may.
#[unsafe(no_mangle)]
pub static mut ARX_ENTRY_ROLE_GATE: u64 = 0;

const AT_FDCWD: i64 = -100;
const O_RDONLY: i64 = 0;
const O_NOFOLLOW: i64 = 0o400_000;
const O_DIRECTORY: i64 = 0o200_000;
const O_CLOEXEC: i64 = 0o2_000_000;
const SOCK_NONBLOCK: i64 = 0o4_000;
const SOCK_CLOEXEC: i64 = 0o2_000_000;
const SOL_SOCKET: i64 = 1;
const SO_TYPE: i64 = 3;
const SO_PEERCRED: i64 = 17;
const SO_DOMAIN: i64 = 39;
const SO_PEERPIDFD: i64 = 77;
const SCM_RIGHTS: u64 = 1;
const MSG_TRUNC: u64 = 0x20;
const MSG_CTRUNC: u64 = 0x8;
const MSG_DONTWAIT: i64 = 0x40;
const MSG_NOSIGNAL: i64 = 0x4000;
const MSG_CMSG_CLOEXEC: i64 = 0x4000_0000;
const CLOCK_MONOTONIC: i64 = 1;
const EINVAL: i64 = 22;
/// `sizeof(struct sockaddr_un)`.
const SOCKADDR_UN: usize = 110;
/// Bytes of the receive control buffer.
const CONTROL: usize = 64;

// ---------------------------------------------------------------------------
// Syscall wrappers. One per number; the number is an immediate in the asm.

macro_rules! syscall_fn {
    ($name:ident, $nr:literal, ($($arg:ident : $reg:tt),*)) => {
        #[unsafe(link_section = ".text.arx_entry")]
        #[inline(never)]
        unsafe fn $name($($arg: i64),*) -> i64 {
            let ret: i64;
            // SAFETY: the caller passes valid pointers and lengths for this
            // syscall; the kernel clobbers only %rcx and %r11.
            unsafe {
                asm!(
                    concat!("mov eax, ", $nr),
                    "syscall",
                    out("rax") ret,
                    $(in($reg) $arg,)*
                    lateout("rcx") _,
                    lateout("r11") _,
                    options(nostack),
                );
            }
            ret
        }
    };
}

syscall_fn!(sys_read, 0, (fd: "rdi", buf: "rsi", len: "rdx"));
syscall_fn!(sys_close, 3, (fd: "rdi"));
syscall_fn!(sys_fstat, 5, (fd: "rdi", st: "rsi"));
syscall_fn!(sys_lstat, 6, (path: "rdi", st: "rsi"));
syscall_fn!(sys_poll, 7, (fds: "rdi", nfds: "rsi", timeout: "rdx"));
syscall_fn!(sys_getpid, 39, ());
syscall_fn!(sys_socket, 41, (domain: "rdi", kind: "rsi", protocol: "rdx"));
syscall_fn!(sys_connect, 42, (fd: "rdi", addr: "rsi", len: "rdx"));
syscall_fn!(sys_sendmsg, 46, (fd: "rdi", msg: "rsi", flags: "rdx"));
syscall_fn!(sys_recvmsg, 47, (fd: "rdi", msg: "rsi", flags: "rdx"));
syscall_fn!(sys_getpeername, 52, (fd: "rdi", addr: "rsi", len: "rdx"));
syscall_fn!(sys_getsockopt, 55, (fd: "rdi", level: "rsi", name: "rdx", value: "r10", len: "r8"));
syscall_fn!(sys_getuid, 102, ());
syscall_fn!(sys_geteuid, 107, ());
syscall_fn!(sys_getdents64, 217, (fd: "rdi", buf: "rsi", len: "rdx"));
syscall_fn!(sys_clock_gettime, 228, (clock: "rdi", ts: "rsi"));
syscall_fn!(sys_openat, 257, (dir: "rdi", path: "rsi", flags: "rdx", mode: "r10"));
syscall_fn!(sys_pidfd_open, 434, (pid: "rdi", flags: "rsi"));

/// `exit_group(3)` followed by `ud2`: every entry refusal.
#[unsafe(link_section = ".text.arx_entry")]
#[inline(never)]
pub(crate) fn refuse() -> ! {
    // SAFETY: exit_group does not return; ud2 traps if it ever did.
    unsafe {
        asm!(
            "mov edi, 3",
            "mov eax, 231",
            "syscall",
            "ud2",
            options(noreturn, nostack),
        );
    }
}

// ---------------------------------------------------------------------------
// Volatile buffer access.

#[unsafe(link_section = ".text.arx_entry")]
#[inline(always)]
fn put_word(words: &mut [MaybeUninit<u64>], i: usize, v: u64) {
    if i < words.len() {
        // SAFETY: `i < words.len()`.
        unsafe { write_volatile(words.as_mut_ptr().add(i).cast::<u64>(), v) }
    }
}

/// Word `i` of a buffer the kernel or [`put_word`] filled.
#[unsafe(link_section = ".text.arx_entry")]
#[inline(always)]
fn word(words: &[MaybeUninit<u64>], i: usize) -> u64 {
    if i < words.len() {
        // SAFETY: `i < words.len()`; the slot was written before it is read.
        unsafe { read_volatile(words.as_ptr().add(i).cast::<u64>()) }
    } else {
        0
    }
}

#[unsafe(link_section = ".text.arx_entry")]
#[inline(always)]
fn put_byte(bytes: &mut [MaybeUninit<u8>], i: usize, v: u8) -> bool {
    if i < bytes.len() {
        // SAFETY: `i < bytes.len()`.
        unsafe { write_volatile(bytes.as_mut_ptr().add(i).cast::<u8>(), v) }
        true
    } else {
        false
    }
}

#[unsafe(link_section = ".text.arx_entry")]
#[inline(always)]
fn get_byte(bytes: &[MaybeUninit<u8>], i: usize) -> u8 {
    if i < bytes.len() {
        // SAFETY: `i < bytes.len()`; the byte was written before it is read.
        unsafe { read_volatile(bytes.as_ptr().add(i).cast::<u8>()) }
    } else {
        0
    }
}

/// A NUL-terminated process string of at most [`MAX_STRING`] bytes.
#[unsafe(link_section = ".text.arx_entry")]
#[inline(never)]
unsafe fn c_string<'a>(p: *const u8) -> Option<&'a [u8]> {
    if p.is_null() {
        return None;
    }
    let mut n = 0;
    while n <= MAX_STRING {
        // SAFETY: the kernel placed a NUL-terminated string at `p`; this
        // reads up to and including its NUL.
        if unsafe { read_volatile(p.add(n)) } == 0 {
            // SAFETY: `p[..n]` is inside that string.
            return Some(unsafe { core::slice::from_raw_parts(p, n) });
        }
        n += 1;
    }
    None
}

#[unsafe(link_section = ".text.arx_entry")]
#[inline(never)]
fn stat_of(buf: &[MaybeUninit<u64>]) -> Stat {
    // struct stat (x86_64): st_dev @0, st_ino @8, st_nlink @16,
    // st_mode u32 @24, st_uid u32 @28, st_gid u32 @32.
    let mode_uid = word(buf, 3);
    Stat {
        dev: word(buf, 0),
        ino: word(buf, 1),
        mode: mode_uid as u32,
        uid: (mode_uid >> 32) as u32,
        gid: word(buf, 4) as u32,
    }
}

// ---------------------------------------------------------------------------
// The raw-syscall host.

/// The process as the kernel handed it over: the initial stack and syscalls.
pub(crate) struct LinuxHost {
    sp: *const usize,
    argc: usize,
    envc: usize,
}

// Every method takes `&self`, as the host interface (`crate::host`) and the
// offline mock do, even where the raw syscall needs no process state.
#[allow(clippy::unused_self)]
impl LinuxHost {
    /// # Safety
    ///
    /// `sp` must be the initial stack pointer the kernel passed to the ELF
    /// entry: `argc`, `argv[]`, NULL, `envp[]`, NULL.
    #[unsafe(link_section = ".text.arx_entry")]
    #[inline(never)]
    pub(crate) unsafe fn from_initial_stack(sp: *const usize) -> LinuxHost {
        // SAFETY: the kernel's initial stack layout.
        let argc = unsafe { read_volatile(sp) };
        let argc = if argc > 0x10_0000 { 0x10_0000 } else { argc };
        let mut envc = 0;
        while envc <= ENV_SCAN_CAP {
            // SAFETY: envp[] follows argv[] and its NULL; the scan stops at
            // envp's NULL.
            if unsafe { read_volatile(sp.add(argc + 2 + envc)) } == 0 {
                break;
            }
            envc += 1;
        }
        LinuxHost { sp, argc, envc }
    }

    #[unsafe(link_section = ".text.arx_entry")]
    #[inline(always)]
    fn slot(&self, i: usize) -> *const u8 {
        // SAFETY: callers pass an index inside argv[] or envp[].
        unsafe { read_volatile(self.sp.add(i)) as *const u8 }
    }

    // The host interface (`crate::host`), one inherent method per call.

    #[unsafe(link_section = ".text.arx_entry")]
    #[inline(never)]
    pub(crate) fn argc(&self) -> usize {
        self.argc
    }

    #[unsafe(link_section = ".text.arx_entry")]
    #[inline(never)]
    pub(crate) fn arg(&self, i: usize) -> Option<&[u8]> {
        if i >= self.argc {
            return None;
        }
        // SAFETY: argv[i] with i < argc is a kernel string pointer.
        unsafe { c_string(self.slot(1 + i)) }
    }

    #[unsafe(link_section = ".text.arx_entry")]
    #[inline(never)]
    pub(crate) fn envc(&self) -> usize {
        self.envc
    }

    #[unsafe(link_section = ".text.arx_entry")]
    #[inline(never)]
    pub(crate) fn env(&self, i: usize) -> Option<&[u8]> {
        if i >= self.envc {
            return None;
        }
        // SAFETY: envp[i] with i < envc is a kernel string pointer.
        unsafe { c_string(self.slot(self.argc + 2 + i)) }
    }

    #[unsafe(link_section = ".text.arx_entry")]
    #[inline(never)]
    pub(crate) fn getpid(&self) -> i64 {
        // SAFETY: no arguments.
        unsafe { sys_getpid() }
    }

    #[unsafe(link_section = ".text.arx_entry")]
    #[inline(never)]
    pub(crate) fn getuid(&self) -> i64 {
        // SAFETY: no arguments.
        unsafe { sys_getuid() }
    }

    #[unsafe(link_section = ".text.arx_entry")]
    #[inline(never)]
    pub(crate) fn geteuid(&self) -> i64 {
        // SAFETY: no arguments.
        unsafe { sys_geteuid() }
    }

    #[unsafe(link_section = ".text.arx_entry")]
    #[inline(never)]
    pub(crate) fn monotonic_ns(&self) -> Option<u64> {
        let mut ts = [const { MaybeUninit::<u64>::uninit() }; 2];
        // SAFETY: `ts` is a writable struct timespec.
        let r = unsafe { sys_clock_gettime(CLOCK_MONOTONIC, ts.as_mut_ptr() as i64) };
        if r != 0 {
            return None;
        }
        let (sec, nsec) = (word(&ts, 0), word(&ts, 1));
        if sec >= 1 << 33 || nsec >= 1_000_000_000 {
            return None;
        }
        Some(sec * 1_000_000_000 + nsec)
    }

    #[unsafe(link_section = ".text.arx_entry")]
    #[inline(never)]
    pub(crate) fn open_read(&self, path: &[u8], directory: bool) -> i64 {
        if path.is_empty() || crate::text::byte(path, path.len() - 1) != 0 {
            return -EINVAL;
        }
        let mut flags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW;
        if directory {
            flags |= O_DIRECTORY;
        }
        // SAFETY: `path` is NUL-terminated.
        unsafe { sys_openat(AT_FDCWD, path.as_ptr() as i64, flags, 0) }
    }

    #[unsafe(link_section = ".text.arx_entry")]
    #[inline(never)]
    pub(crate) fn read(&self, fd: i32, buf: &mut [MaybeUninit<u8>]) -> i64 {
        // SAFETY: `buf` is writable for its length.
        unsafe { sys_read(i64::from(fd), buf.as_mut_ptr() as i64, buf.len() as i64) }
    }

    #[unsafe(link_section = ".text.arx_entry")]
    #[inline(never)]
    pub(crate) fn getdents64(&self, fd: i32, buf: &mut [MaybeUninit<u8>]) -> i64 {
        // SAFETY: `buf` is writable for its length.
        unsafe { sys_getdents64(i64::from(fd), buf.as_mut_ptr() as i64, buf.len() as i64) }
    }

    #[unsafe(link_section = ".text.arx_entry")]
    #[inline(never)]
    pub(crate) fn close(&self, fd: i32) -> i64 {
        // SAFETY: closing a descriptor entry opened.
        unsafe { sys_close(i64::from(fd)) }
    }

    #[unsafe(link_section = ".text.arx_entry")]
    #[inline(never)]
    pub(crate) fn lstat(&self, path: &[u8]) -> Result<Stat, i64> {
        if path.is_empty() || crate::text::byte(path, path.len() - 1) != 0 {
            return Err(-EINVAL);
        }
        let mut st = [const { MaybeUninit::<u64>::uninit() }; 18];
        // SAFETY: `path` is NUL-terminated and `st` is a struct stat.
        let r = unsafe { sys_lstat(path.as_ptr() as i64, st.as_mut_ptr() as i64) };
        if r != 0 {
            return Err(if r < 0 { r } else { -EINVAL });
        }
        Ok(stat_of(&st))
    }

    #[unsafe(link_section = ".text.arx_entry")]
    #[inline(never)]
    pub(crate) fn fstat(&self, fd: i32) -> Result<Stat, i64> {
        let mut st = [const { MaybeUninit::<u64>::uninit() }; 18];
        // SAFETY: `st` is a struct stat.
        let r = unsafe { sys_fstat(i64::from(fd), st.as_mut_ptr() as i64) };
        if r != 0 {
            return Err(if r < 0 { r } else { -EINVAL });
        }
        Ok(stat_of(&st))
    }

    #[unsafe(link_section = ".text.arx_entry")]
    #[inline(never)]
    pub(crate) fn socket_unix_stream(&self) -> i64 {
        // SAFETY: no pointers.
        unsafe { sys_socket(1, 1 | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) }
    }

    #[unsafe(link_section = ".text.arx_entry")]
    #[inline(never)]
    pub(crate) fn connect_unix(&self, fd: i32, path: &[u8]) -> i64 {
        let mut addr = [const { MaybeUninit::<u8>::uninit() }; SOCKADDR_UN];
        if path.len() + 3 > SOCKADDR_UN {
            return -EINVAL;
        }
        put_byte(&mut addr, 0, 1); // AF_UNIX, little-endian sa_family_t
        put_byte(&mut addr, 1, 0);
        let mut i = 0;
        while i < path.len() {
            put_byte(&mut addr, 2 + i, crate::text::byte(path, i));
            i += 1;
        }
        put_byte(&mut addr, 2 + path.len(), 0);
        let len = 2 + path.len() + 1;
        // SAFETY: `addr` holds a sockaddr_un of `len` bytes.
        unsafe { sys_connect(i64::from(fd), addr.as_ptr() as i64, len as i64) }
    }

    #[unsafe(link_section = ".text.arx_entry")]
    #[inline(never)]
    pub(crate) fn peer_cred(&self, fd: i32) -> Result<PeerCred, i64> {
        // struct ucred is 12 bytes; the kernel writes only those. Zero both
        // words first, so reading word 1 never reads uninitialised bytes.
        let mut cred = [const { MaybeUninit::<u64>::uninit() }; 2];
        put_word(&mut cred, 0, 0);
        put_word(&mut cred, 1, 0);
        let mut len = [const { MaybeUninit::<u64>::uninit() }; 1];
        put_word(&mut len, 0, 12);
        // SAFETY: `cred` holds a struct ucred and `len` its socklen_t.
        let r = unsafe {
            sys_getsockopt(
                i64::from(fd),
                SOL_SOCKET,
                SO_PEERCRED,
                cred.as_mut_ptr() as i64,
                len.as_mut_ptr() as i64,
            )
        };
        if r != 0 {
            return Err(if r < 0 { r } else { -EINVAL });
        }
        if word(&len, 0) as u32 != 12 {
            return Err(-EINVAL);
        }
        let (pid_uid, gid) = (word(&cred, 0), word(&cred, 1));
        Ok(PeerCred {
            pid: pid_uid as u32 as i32,
            uid: (pid_uid >> 32) as u32,
            gid: gid as u32,
        })
    }

    #[unsafe(link_section = ".text.arx_entry")]
    #[inline(never)]
    pub(crate) fn peer_pidfd(&self, fd: i32) -> i64 {
        match int_option(fd, SO_PEERPIDFD) {
            Ok(v) => i64::from(v),
            Err(e) => e,
        }
    }

    #[unsafe(link_section = ".text.arx_entry")]
    #[inline(never)]
    pub(crate) fn sock_opt(&self, fd: i32, opt: SockOpt) -> Result<i32, i64> {
        let name = match opt {
            SockOpt::Domain => SO_DOMAIN,
            SockOpt::Type => SO_TYPE,
        };
        int_option(fd, name)
    }

    #[unsafe(link_section = ".text.arx_entry")]
    #[inline(never)]
    pub(crate) fn peer_path(&self, fd: i32, buf: &mut [MaybeUninit<u8>]) -> i64 {
        let mut addr = [const { MaybeUninit::<u8>::uninit() }; SOCKADDR_UN + 2];
        let mut len = [const { MaybeUninit::<u64>::uninit() }; 1];
        put_word(&mut len, 0, SOCKADDR_UN as u64);
        // SAFETY: `addr` holds a sockaddr_un and `len` its socklen_t.
        let r = unsafe {
            sys_getpeername(
                i64::from(fd),
                addr.as_mut_ptr() as i64,
                len.as_mut_ptr() as i64,
            )
        };
        if r != 0 {
            return if r < 0 { r } else { -EINVAL };
        }
        let total = word(&len, 0) as u32 as usize;
        if total < 2 || total > SOCKADDR_UN || get_byte(&addr, 0) != 1 || get_byte(&addr, 1) != 0 {
            return -EINVAL;
        }
        let mut n = total - 2;
        if n > 0 && get_byte(&addr, 2 + n - 1) == 0 {
            n -= 1;
        }
        let mut i = 0;
        while i < n {
            if !put_byte(buf, i, get_byte(&addr, 2 + i)) {
                return -EINVAL;
            }
            i += 1;
        }
        n as i64
    }

    #[unsafe(link_section = ".text.arx_entry")]
    #[inline(never)]
    pub(crate) fn pidfd_open(&self, pid: i64) -> i64 {
        // SAFETY: no pointers.
        unsafe { sys_pidfd_open(pid, 0) }
    }

    #[unsafe(link_section = ".text.arx_entry")]
    #[inline(never)]
    pub(crate) fn send(&self, fd: i32, data: &[u8], pass_fd: i32) -> i64 {
        let mut iov = [const { MaybeUninit::<u64>::uninit() }; 2];
        put_word(&mut iov, 0, data.as_ptr() as u64);
        put_word(&mut iov, 1, data.len() as u64);
        // One SCM_RIGHTS cmsg: cmsg_len = CMSG_LEN(4) = 20, level, type, fd.
        let mut control = [const { MaybeUninit::<u64>::uninit() }; 3];
        put_word(&mut control, 0, 20);
        put_word(&mut control, 1, (SOL_SOCKET as u64) | (SCM_RIGHTS << 32));
        put_word(&mut control, 2, u64::from(pass_fd as u32));
        let mut msg = [const { MaybeUninit::<u64>::uninit() }; 7];
        put_word(&mut msg, 0, 0); // msg_name
        put_word(&mut msg, 1, 0); // msg_namelen
        put_word(&mut msg, 2, iov.as_ptr() as u64);
        put_word(&mut msg, 3, 1);
        if pass_fd >= 0 {
            put_word(&mut msg, 4, control.as_ptr() as u64);
            put_word(&mut msg, 5, 24); // CMSG_SPACE(4)
        } else {
            put_word(&mut msg, 4, 0);
            put_word(&mut msg, 5, 0);
        }
        put_word(&mut msg, 6, 0); // msg_flags
        // SAFETY: `msg` is a struct msghdr whose pointers outlive the call.
        unsafe {
            sys_sendmsg(
                i64::from(fd),
                msg.as_ptr() as i64,
                MSG_NOSIGNAL | MSG_DONTWAIT,
            )
        }
    }

    #[unsafe(link_section = ".text.arx_entry")]
    #[inline(never)]
    pub(crate) fn recv(&self, fd: i32, buf: &mut [MaybeUninit<u8>]) -> i64 {
        let mut iov = [const { MaybeUninit::<u64>::uninit() }; 2];
        put_word(&mut iov, 0, buf.as_mut_ptr() as u64);
        put_word(&mut iov, 1, buf.len() as u64);
        let mut control = [const { MaybeUninit::<u8>::uninit() }; CONTROL];
        let mut msg = [const { MaybeUninit::<u64>::uninit() }; 7];
        put_word(&mut msg, 0, 0);
        put_word(&mut msg, 1, 0);
        put_word(&mut msg, 2, iov.as_ptr() as u64);
        put_word(&mut msg, 3, 1);
        put_word(&mut msg, 4, control.as_mut_ptr() as u64);
        put_word(&mut msg, 5, CONTROL as u64);
        put_word(&mut msg, 6, 0);
        // SAFETY: `msg` is a struct msghdr whose buffers outlive the call.
        let r = unsafe {
            sys_recvmsg(
                i64::from(fd),
                msg.as_mut_ptr() as i64,
                MSG_CMSG_CLOEXEC | MSG_DONTWAIT,
            )
        };
        if r < 0 {
            return r;
        }
        let control_len = word(&msg, 5);
        let flags = word(&msg, 6) & 0xffff_ffff;
        if control_len != 0 || flags & (MSG_TRUNC | MSG_CTRUNC) != 0 {
            close_passed(&control, control_len);
            return E_ANCILLARY;
        }
        r
    }

    #[unsafe(link_section = ".text.arx_entry")]
    #[inline(never)]
    pub(crate) fn poll(&self, fd: i32, events: i16, timeout_ns: u64) -> i64 {
        let ms = (timeout_ns >> 20) + 1;
        let ms = if ms > 0x7fff_ffff { 0x7fff_ffff } else { ms };
        let mut pfd = [const { MaybeUninit::<u64>::uninit() }; 1];
        put_word(
            &mut pfd,
            0,
            u64::from(fd as u32) | (u64::from(events as u16) << 32),
        );
        // SAFETY: `pfd` is one struct pollfd.
        unsafe { sys_poll(pfd.as_mut_ptr() as i64, 1, ms as i64) }
    }
}

#[unsafe(link_section = ".text.arx_entry")]
#[inline(never)]
fn int_option(fd: i32, name: i64) -> Result<i32, i64> {
    let mut value = [const { MaybeUninit::<u64>::uninit() }; 1];
    let mut len = [const { MaybeUninit::<u64>::uninit() }; 1];
    put_word(&mut value, 0, 0);
    put_word(&mut len, 0, 4);
    // SAFETY: `value` holds an int and `len` its socklen_t.
    let r = unsafe {
        sys_getsockopt(
            i64::from(fd),
            SOL_SOCKET,
            name,
            value.as_mut_ptr() as i64,
            len.as_mut_ptr() as i64,
        )
    };
    if r != 0 {
        return Err(if r < 0 { r } else { -EINVAL });
    }
    if word(&len, 0) as u32 != 4 {
        return Err(-EINVAL);
    }
    Ok(word(&value, 0) as u32 as i32)
}

/// Close every descriptor a refused `recvmsg` carried.
#[unsafe(link_section = ".text.arx_entry")]
#[inline(never)]
fn close_passed(control: &[MaybeUninit<u8>], control_len: u64) {
    let total = if control_len > CONTROL as u64 {
        CONTROL
    } else {
        control_len as usize
    };
    let mut off = 0;
    while off + 16 <= total {
        let len = le_u64(control, off) as usize;
        let level = le_u32(control, off + 8);
        let kind = le_u32(control, off + 12);
        if len < 16 || len > total - off {
            return;
        }
        if u64::from(level) == SOL_SOCKET as u64 && u64::from(kind) == SCM_RIGHTS {
            let mut at = off + 16;
            while at + 4 <= off + len {
                // SAFETY: closing a descriptor the kernel just installed.
                unsafe { sys_close(i64::from(le_u32(control, at) as i32)) };
                at += 4;
            }
        }
        off += (len + 7) & !7;
    }
}

#[unsafe(link_section = ".text.arx_entry")]
#[inline(never)]
fn le_u32(b: &[MaybeUninit<u8>], at: usize) -> u32 {
    u32::from(get_byte(b, at))
        | (u32::from(get_byte(b, at + 1)) << 8)
        | (u32::from(get_byte(b, at + 2)) << 16)
        | (u32::from(get_byte(b, at + 3)) << 24)
}

#[unsafe(link_section = ".text.arx_entry")]
#[inline(never)]
fn le_u64(b: &[MaybeUninit<u8>], at: usize) -> u64 {
    u64::from(le_u32(b, at)) | (u64::from(le_u32(b, at + 4)) << 32)
}

// ---------------------------------------------------------------------------
// Entry checks called by the `_arx_entry` trampolines.

/// Classify the `arxd` vector. Returns the role token; refuses otherwise.
///
/// # Safety
///
/// `sp` must be the kernel's initial stack pointer.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.arx_entry")]
#[inline(never)]
pub unsafe extern "C" fn arx_entry_check_arxd(sp: *const usize) -> u64 {
    // SAFETY: forwarded from the entry.
    let host = unsafe { LinuxHost::from_initial_stack(sp) };
    match classify_arxd(&host) {
        Ok(token) => token as u64,
        Err(_) => refuse(),
    }
}

/// Classify the `arxcovo-b1` vector. Returns token 3; refuses otherwise.
///
/// # Safety
///
/// `sp` must be the kernel's initial stack pointer.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.arx_entry")]
#[inline(never)]
pub unsafe extern "C" fn arx_entry_check_b1(sp: *const usize) -> u64 {
    // SAFETY: forwarded from the entry.
    let host = unsafe { LinuxHost::from_initial_stack(sp) };
    match classify_b1(&host) {
        Ok(token) => token as u64,
        Err(_) => refuse(),
    }
}

// ---------------------------------------------------------------------------
// Trampolines. The binaries expand these so that `_arx_entry` and the
// role-gate callers land in their own link units.

/// The guard before the entry section: nothing falls or slides into its
/// first byte. Sixteen bytes of `ud2`, so no padding sits between them.
#[doc(hidden)]
#[macro_export]
macro_rules! __arx_entry_guard {
    () => {
        concat!(
            ".pushsection .text.arx_entry_guard,\"ax\",@progbits\n",
            ".p2align 4\n",
            "ud2\nud2\nud2\nud2\nud2\nud2\nud2\nud2\n",
            ".popsection\n",
        )
    };
}

/// The `_arx_entry` ELF entry of `arxd` (Roles 1, 2 and 4, or ordinary).
///
/// It passes the initial stack pointer to `arx_entry_check_arxd`, which
/// refuses with `exit_group(3)` + `ud2` or returns a token. Each role's
/// success edge clears the scratch registers, stores its token in
/// `ARX_ENTRY_ROLE_GATE` and jumps to `_start` with the initial `%rsp`.
/// Ordinary dispatch leaves the gate at zero.
#[macro_export]
macro_rules! arx_entry_arxd {
    () => {
        ::core::arch::global_asm!(
            $crate::__arx_entry_guard!(),
            ".pushsection .text.arx_entry,\"ax\",@progbits",
            ".globl _arx_entry",
            ".type _arx_entry,@function",
            ".p2align 4",
            "_arx_entry:",
            "mov %rsp, %rdi",
            "call arx_entry_check_arxd",
            "cmp $1, %rax",
            "je 2f",
            "cmp $2, %rax",
            "je 3f",
            "cmp $4, %rax",
            "je 4f",
            "test %rax, %rax",
            "jne 9f",
            $crate::__arx_entry_clear!(),
            "jmp _start",
            "2:",
            $crate::__arx_entry_clear!(),
            "movq $1, ARX_ENTRY_ROLE_GATE(%rip)",
            "jmp _start",
            "3:",
            $crate::__arx_entry_clear!(),
            "movq $2, ARX_ENTRY_ROLE_GATE(%rip)",
            "jmp _start",
            "4:",
            $crate::__arx_entry_clear!(),
            "movq $4, ARX_ENTRY_ROLE_GATE(%rip)",
            "jmp _start",
            "9:",
            "mov $3, %edi",
            "mov $231, %eax",
            "syscall",
            "ud2",
            ".size _arx_entry, .-_arx_entry",
            ".popsection",
            options(att_syntax)
        );
    };
}

/// The `_arx_entry` ELF entry of `arxcovo-b1` (Role 3 only).
#[macro_export]
macro_rules! arx_entry_b1 {
    () => {
        ::core::arch::global_asm!(
            $crate::__arx_entry_guard!(),
            ".pushsection .text.arx_entry,\"ax\",@progbits",
            ".globl _arx_entry",
            ".type _arx_entry,@function",
            ".p2align 4",
            "_arx_entry:",
            "mov %rsp, %rdi",
            "call arx_entry_check_b1",
            "cmp $3, %rax",
            "jne 9f",
            $crate::__arx_entry_clear!(),
            "movq $3, ARX_ENTRY_ROLE_GATE(%rip)",
            "jmp _start",
            "9:",
            "mov $3, %edi",
            "mov $231, %eax",
            "syscall",
            "ud2",
            ".size _arx_entry, .-_arx_entry",
            ".popsection",
            options(att_syntax)
        );
    };
}

/// Clear every register the check may have left, as at process entry.
#[doc(hidden)]
#[macro_export]
macro_rules! __arx_entry_clear {
    () => {
        concat!(
            "xor %eax, %eax\n",
            "xor %ecx, %ecx\n",
            "xor %edx, %edx\n",
            "xor %esi, %esi\n",
            "xor %edi, %edi\n",
            "xor %r8d, %r8d\n",
            "xor %r9d, %r9d\n",
            "xor %r10d, %r10d\n",
            "xor %r11d, %r11d",
        )
    };
}

/// A role-gate caller and its gated target.
///
/// `CALLER` loads `ARX_ENTRY_ROLE_GATE`, compares it with `TOKEN` and jumps to
/// `TARGET` only on equality; otherwise it calls `exit_group(3)` + `ud2`, which
/// also keeps anything from falling into `TARGET`. `TARGET` tail-jumps to
/// `BODY`, an `extern "C"` function, with the caller's arguments and return
/// address intact. `verify_entry --role-gate TARGET=CALLER:TOKEN` audits that
/// only `CALLER` reaches `TARGET`.
#[macro_export]
macro_rules! arx_entry_role_gate {
    ($caller:literal, $target:literal, $token:literal, $body:path) => {
        ::core::arch::global_asm!(
            concat!(".pushsection .text.arx_role_gate.", $caller, ",\"ax\",@progbits"),
            ".p2align 4",
            concat!(".globl ", $caller),
            concat!(".type ", $caller, ",@function"),
            concat!($caller, ":"),
            "movq ARX_ENTRY_ROLE_GATE(%rip), %rax",
            concat!("cmpq $", $token, ", %rax"),
            concat!("je ", $target),
            "mov $3, %edi",
            "mov $231, %eax",
            "syscall",
            "ud2",
            concat!(".size ", $caller, ", .-", $caller),
            concat!(".type ", $target, ",@function"),
            concat!($target, ":"),
            "jmp {body}",
            concat!(".size ", $target, ", .-", $target),
            ".popsection",
            body = sym $body,
            options(att_syntax)
        );
    };
}
