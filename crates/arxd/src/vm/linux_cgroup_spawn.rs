//! Held-image execution and direct-child custody for Linux TEST VMs.
#![allow(dead_code, reason = "wired in Slice F-2a native adapters")]

use std::{
    io,
    mem::{align_of, offset_of, size_of},
};

#[repr(C, align(8))]
#[derive(Default)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
}

const CLONE_PIDFD: u64 = 0x1000;
const CLONE_INTO_CGROUP: u64 = 0x0000_0002_0000_0000;
const SPAWN_FLAGS: u64 = CLONE_INTO_CGROUP | CLONE_PIDFD;

const _: () = {
    assert!(size_of::<CloneArgs>() == 88);
    assert!(align_of::<CloneArgs>() == 8);
    assert!(offset_of!(CloneArgs, flags) == 0);
    assert!(offset_of!(CloneArgs, pidfd) == 8);
    assert!(offset_of!(CloneArgs, child_tid) == 16);
    assert!(offset_of!(CloneArgs, parent_tid) == 24);
    assert!(offset_of!(CloneArgs, exit_signal) == 32);
    assert!(offset_of!(CloneArgs, stack) == 40);
    assert!(offset_of!(CloneArgs, stack_size) == 48);
    assert!(offset_of!(CloneArgs, tls) == 56);
    assert!(offset_of!(CloneArgs, set_tid) == 64);
    assert!(offset_of!(CloneArgs, set_tid_size) == 72);
    assert!(offset_of!(CloneArgs, cgroup) == 80);
    assert!(SPAWN_FLAGS == 0x0000_0002_0000_1000);
    assert!(SPAWN_FLAGS.trailing_zeros() >= 8);
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Access {
    Read,
    Write,
    ReadWrite,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct RemapEntry {
    pub(crate) destination: i32,
    pub(crate) access: Access,
}

#[derive(Debug)]
pub(crate) struct RemapPlan {
    entries: Vec<RemapEntry>,
    source_floor: i32,
}

impl RemapPlan {
    pub(crate) fn new(entries: &[RemapEntry]) -> io::Result<Self> {
        const DESTINATIONS: usize = 1024;
        let mut seen = [false; DESTINATIONS];
        let mut highest = 2;
        if entries.len() > 64 {
            return Err(invalid("too many descriptor mappings"));
        }
        for entry in entries {
            let slot = usize::try_from(entry.destination)
                .ok()
                .and_then(|index| seen.get_mut(index))
                .ok_or_else(|| invalid("descriptor destination out of range"))?;
            if *slot {
                return Err(invalid("duplicate descriptor destination"));
            }
            *slot = true;
            highest = highest.max(entry.destination);
            if matches!(
                (entry.destination, entry.access),
                (0, Access::Write) | (1 | 2, Access::Read)
            ) {
                return Err(invalid("descriptor access does not match stdio role"));
            }
        }
        if !seen[0] || !seen[1] || !seen[2] {
            return Err(invalid("each stdio descriptor needs an explicit mapping"));
        }
        Ok(Self {
            entries: entries.to_vec(),
            source_floor: highest + 1,
        })
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[derive(Debug)]
pub(crate) enum SpawnOutcome<Child, Uncertain> {
    NeverCreated {
        error: io::Error,
        mask_restore_error: Option<io::Error>,
    },
    Created(Child),
    Unknown(Uncertain),
}

impl<Child, Uncertain> SpawnOutcome<Child, Uncertain> {
    fn refused(error: io::Error) -> Self {
        Self::NeverCreated {
            error,
            mask_restore_error: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WaitOutcome {
    NeverCreated,
    Pending,
    Exited(i32),
    Killed(i32),
    Dumped(i32),
    LostCustody,
    Unknown,
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) mod native {
    use super::{CloneArgs, RemapPlan, SPAWN_FLAGS, SpawnOutcome, WaitOutcome, invalid};
    use crate::vm::Id;
    use rustix::{
        fs::{self, FileType, Mode, OFlags},
        io::{Errno, fcntl_dupfd_cloexec},
        process::{Pid, WaitId, WaitIdOptions, WaitIdStatus, waitid},
    };
    use std::{
        arch::asm,
        ffi::{CString, c_char},
        io,
        mem::{MaybeUninit, size_of},
        os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd},
        ptr,
        time::Instant,
    };

    #[cfg(test)]
    pub(super) const FIXTURE_ENV: &str = "ARX_CGROUP_SPAWN_FIXTURE";

    #[derive(Debug)]
    pub(crate) struct CgroupLeaf(OwnedFd);

    impl CgroupLeaf {
        /// The adapter must independently verify the leaf's identity, exclusivity and limits.
        pub(crate) fn new(fd: OwnedFd) -> io::Result<Self> {
            if FileType::from_raw_mode(fs::fstat(&fd)?.st_mode) != FileType::Directory
                || fs::fstatfs(&fd)?.f_type != libc::CGROUP2_SUPER_MAGIC
            {
                return Err(invalid("placement requires a held cgroup2 directory"));
            }
            let kind = fs::openat(
                &fd,
                c"cgroup.type",
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
            )?;
            let mut buf = [0; 32];
            let size = rustix::io::read(&kind, &mut buf)?;
            if buf.get(..size) != Some(b"domain\n") {
                return Err(invalid("placement requires a cgroup2 domain"));
            }
            Ok(Self(fd))
        }
    }

    #[derive(Debug)]
    struct Remap {
        source: OwnedFd,
        destination: RawFd,
    }

    #[derive(Debug)]
    pub(crate) struct PreparedExec {
        image: OwnedFd,
        remaps: Vec<Remap>,
        argv: Vec<CString>,
        envp: Vec<CString>,
    }

    impl PreparedExec {
        /// The adapter must supply an already enrolled ELF and its approved arguments.
        /// Sources are positional in `plan` and duplicated with CLOEXEC before any clone.
        pub(crate) fn new(
            image: BorrowedFd<'_>,
            argv: Vec<CString>,
            envp: Vec<CString>,
            plan: &RemapPlan,
            sources: &[BorrowedFd<'_>],
        ) -> io::Result<Self> {
            validate_args(&argv, &envp)?;
            if FileType::from_raw_mode(fs::fstat(image)?.st_mode) != FileType::RegularFile {
                return Err(invalid("held executable must be a regular file"));
            }
            if plan.entries.len() != sources.len() {
                return Err(invalid("descriptor source count differs from plan"));
            }
            let image = fcntl_dupfd_cloexec(image, plan.source_floor)?;
            let mut remaps = Vec::with_capacity(sources.len());
            for (&source, entry) in sources.iter().zip(&plan.entries) {
                use super::Access;
                let flags = fs::fcntl_getfl(source)?;
                let mode = flags & OFlags::ACCMODE;
                let expected = match entry.access {
                    Access::Read => OFlags::RDONLY,
                    Access::Write => OFlags::WRONLY,
                    Access::ReadWrite => OFlags::RDWR,
                };
                if flags.contains(OFlags::PATH) || mode != expected {
                    return Err(invalid("source access must match the descriptor plan"));
                }
                remaps.push(Remap {
                    source: fcntl_dupfd_cloexec(source, plan.source_floor)?,
                    destination: entry.destination,
                });
            }
            Ok(Self {
                image,
                remaps,
                argv,
                envp,
            })
        }

        /// Replaces the fresh single-threaded bootstrap with the next enrolled ELF.
        /// This marks the calling process's descriptor table close-on-exec.
        pub(crate) fn exec(&self) -> ! {
            exec_held_or_exit(&ExecCall::new(self))
        }
    }

    fn validate_args(argv: &[CString], envp: &[CString]) -> io::Result<()> {
        if argv.len() > 128 || argv.first().is_none_or(|arg| arg.is_empty()) || envp.len() > 4 {
            return Err(invalid("invalid exec argument or environment count"));
        }
        let mut budget = 64 * 1024_usize;
        for value in argv.iter().chain(envp) {
            budget = budget
                .checked_sub(value.as_bytes_with_nul().len())
                .ok_or_else(|| invalid("exec strings exceed size bound"))?;
        }
        let mut keys = Vec::new();
        for value in envp {
            let bytes = value.as_bytes();
            let separator = bytes
                .iter()
                .position(|&byte| byte == b'=')
                .ok_or_else(|| invalid("environment entry lacks a value"))?;
            let key = &bytes[..separator];
            let allowed = matches!(key, b"LANG" | b"LC_ALL" | b"TZ");
            #[cfg(test)]
            let allowed = allowed || key == FIXTURE_ENV.as_bytes();
            if !allowed || keys.contains(&key) {
                return Err(invalid("unapproved or duplicate environment key"));
            }
            keys.push(key);
        }
        Ok(())
    }

    fn terminated_ptrs(strings: &[CString]) -> Vec<*const c_char> {
        strings
            .iter()
            .map(|s| s.as_ptr())
            .chain([ptr::null()])
            .collect()
    }

    struct ExecCall<'a> {
        exec: &'a PreparedExec,
        argv: Vec<*const c_char>,
        envp: Vec<*const c_char>,
    }

    impl<'a> ExecCall<'a> {
        fn new(exec: &'a PreparedExec) -> Self {
            Self {
                exec,
                argv: terminated_ptrs(&exec.argv),
                envp: terminated_ptrs(&exec.envp),
            }
        }
    }

    #[derive(Debug)]
    pub(crate) struct Child {
        attempt: Id,
        pid: Pid,
        pidfd: OwnedFd,
        receipt: Option<WaitOutcome>,
    }

    impl Child {
        // The native observer and descriptor tests need real direct-parent
        // wait custody even on hosted runners that disable clone3. The process
        // has never been waited, so its PID is still reserved by the kernel.
        #[cfg(test)]
        pub(in crate::vm) fn for_wait_test(attempt: Id, mut process: std::process::Child) -> Self {
            use rustix::process::{PidfdFlags, pidfd_open};
            let pid = Pid::from_raw(i32::try_from(process.id()).unwrap()).unwrap();
            let pidfd = pidfd_open(pid, PidfdFlags::empty()).unwrap_or_else(|err| {
                let _ = process.wait();
                panic!("fixture pidfd: {err}");
            });
            Self {
                attempt,
                pid,
                pidfd,
                receipt: None,
            }
        }

        pub(crate) fn attempt(&self) -> Id {
            self.attempt
        }

        pub(crate) fn pid(&self) -> Pid {
            self.pid
        }

        /// For observation or signaling. Only `wait` may consume the child's status.
        pub(crate) fn pidfd(&self) -> BorrowedFd<'_> {
            self.pidfd.as_fd()
        }

        pub(crate) fn wait(&mut self, until: Instant) -> io::Result<WaitOutcome> {
            if let Some(receipt) = self.receipt {
                return Ok(receipt);
            }
            let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG;
            while Instant::now() < until {
                let receipt = match waitid(WaitId::PidFd(self.pidfd()), options) {
                    Ok(None) => return Ok(WaitOutcome::Pending),
                    Ok(Some(status)) => terminal(&status),
                    Err(Errno::INTR) => continue,
                    Err(Errno::CHILD) => WaitOutcome::LostCustody,
                    Err(error) => return Err(error.into()),
                };
                self.receipt = Some(receipt);
                return Ok(receipt);
            }
            Ok(WaitOutcome::Pending)
        }
    }

    fn terminal(status: &WaitIdStatus) -> WaitOutcome {
        // P_PIDFD selects the original kernel PID object, including after exec.
        // No numeric-PID lookup or reuse can substitute a different wait target.
        if status.raw_signo() != libc::SIGCHLD || status.raw_errno() != 0 {
            return WaitOutcome::Unknown;
        }
        if let Some(code) = status.exit_status() {
            return WaitOutcome::Exited(code);
        }
        match status.terminating_signal() {
            Some(signal) if status.dumped() => WaitOutcome::Dumped(signal),
            Some(signal) => WaitOutcome::Killed(signal),
            None => WaitOutcome::Unknown,
        }
    }

    #[derive(Debug)]
    pub(crate) struct UncertainSpawn {
        pub(crate) attempt: Id,
        pub(crate) reported_pid: libc::c_long,
        pub(crate) pidfd: Option<OwnedFd>,
        pub(crate) error: io::Error,
    }

    impl SpawnOutcome<Child, UncertainSpawn> {
        pub(crate) fn wait(&mut self, until: Instant) -> io::Result<WaitOutcome> {
            match self {
                Self::NeverCreated { .. } => Ok(WaitOutcome::NeverCreated),
                Self::Created(child) => child.wait(until),
                Self::Unknown(_) => Ok(WaitOutcome::Unknown),
            }
        }
    }

    #[derive(Clone, Copy)]
    enum Placement<'a> {
        Cgroup(&'a CgroupLeaf),
        #[cfg(test)]
        PidfdOnly,
    }

    /// Call from a custody actor with a reserved slot and durable intent. The actor
    /// owns SIGCHLD disposition and excludes competing waiters for the child's lifetime.
    /// Keep the original leaf and pidfd under custody through any later journal error.
    pub(crate) fn spawn(
        leaf: &CgroupLeaf,
        exec: &PreparedExec,
        attempt: Id,
    ) -> SpawnOutcome<Child, UncertainSpawn> {
        spawn_in(Placement::Cgroup(leaf), exec, attempt)
    }

    #[cfg(test)]
    pub(in crate::vm) fn spawn_pidfd_only(
        exec: &PreparedExec,
        attempt: Id,
    ) -> SpawnOutcome<Child, UncertainSpawn> {
        // Hosted kernel exercise only. This supplies no cgroup placement evidence.
        spawn_in(Placement::PidfdOnly, exec, attempt)
    }

    fn spawn_in(
        placement: Placement<'_>,
        exec: &PreparedExec,
        attempt: Id,
    ) -> SpawnOutcome<Child, UncertainSpawn> {
        let (flags, cgroup) = match placement {
            Placement::Cgroup(leaf) => (SPAWN_FLAGS, u64::from(leaf.0.as_raw_fd().cast_unsigned())),
            #[cfg(test)]
            Placement::PidfdOnly => (super::CLONE_PIDFD, 0),
        };
        let call = ExecCall::new(exec);
        let mut out_fd: libc::c_int = -1;
        let clone_args = CloneArgs {
            flags,
            pidfd: ptr::addr_of_mut!(out_fd).expose_provenance() as u64,
            exit_signal: u64::from(libc::SIGCHLD.cast_unsigned()),
            cgroup,
            ..CloneArgs::default()
        };
        let blocked = u64::MAX;
        let mut old_mask = 0_u64;
        let mut action = MaybeUninit::<libc::sigaction>::zeroed();

        // SAFETY: sigaction receives correctly sized, aligned, zeroed storage.
        // After success, read only the two fields libc writes on GNU and musl.
        // rt_sigprocmask takes Linux's live eight-byte masks on LP64.
        // The raw mask includes libc-reserved signals and the kernel excludes
        // SIGSTOP/SIGKILL. The actor excludes concurrent disposition changes and
        // competing reapers. clone3 reads 88 initialized aligned bytes and may
        // write one distinct, aligned, exclusively writable live c_int. Held FDs
        // and immutable exec inputs remain live across the syscall. The child has
        // a private stack, address space and FD table, with no inherited handler
        // able to run in the raw interval. Its zero return goes straight to the
        // divergent leaf. A positive parent return alone publishes the new pidfd
        // to this table and transfers it once. Save errno before restoring the
        // original signal mask on every parent return from clone3.
        let (pid, pidfd, clone_error, restore_error) = unsafe {
            let action = action.as_mut_ptr();
            if libc::sigaction(libc::SIGCHLD, ptr::null(), action) != 0 {
                return SpawnOutcome::refused(io::Error::last_os_error());
            }
            let handler = (&raw const (*action).sa_sigaction).read();
            let flags = (&raw const (*action).sa_flags).read();
            if handler != libc::SIG_DFL || flags & libc::SA_NOCLDWAIT != 0 {
                return SpawnOutcome::refused(invalid(
                    "custody requires default SIGCHLD without SA_NOCLDWAIT",
                ));
            }
            if libc::syscall(
                libc::SYS_rt_sigprocmask,
                libc::SIG_SETMASK,
                &raw const blocked,
                &raw mut old_mask,
                size_of::<u64>(),
            ) != 0
            {
                return SpawnOutcome::refused(io::Error::last_os_error());
            }
            let pid = libc::syscall(
                libc::SYS_clone3,
                &raw const clone_args,
                size_of::<CloneArgs>(),
            );
            if pid == 0 {
                exec_held_or_exit(&call);
            }
            let pidfd = (pid > 0 && out_fd >= 0).then(|| OwnedFd::from_raw_fd(out_fd));
            let clone_error = (pid < 0).then(io::Error::last_os_error);
            let restored = libc::syscall(
                libc::SYS_rt_sigprocmask,
                libc::SIG_SETMASK,
                &raw const old_mask,
                ptr::null_mut::<u64>(),
                size_of::<u64>(),
            );
            (
                pid,
                pidfd,
                clone_error,
                (restored != 0).then(io::Error::last_os_error),
            )
        };

        if let Some(error) = clone_error {
            return SpawnOutcome::NeverCreated {
                error,
                mask_restore_error: restore_error,
            };
        }
        let child_pid = i32::try_from(pid)
            .ok()
            .filter(|pid| *pid > 0)
            .and_then(Pid::from_raw);
        match (child_pid, pidfd, restore_error) {
            (Some(pid), Some(pidfd), None) => SpawnOutcome::Created(Child {
                attempt,
                pid,
                pidfd,
                receipt: None,
            }),
            (_, pidfd, error) => SpawnOutcome::Unknown(UncertainSpawn {
                attempt,
                reported_pid: pid,
                pidfd,
                error: error.unwrap_or_else(|| io::Error::other("inconsistent clone3 success")),
            }),
        }
    }

    fn exec_held_or_exit(call: &ExecCall<'_>) -> ! {
        let image = call.exec.image.as_raw_fd();
        let mut result: libc::c_long;

        // SAFETY: ExecCall builds pointer arrays to the live, unchanged
        // NUL-terminated CStrings and appends NULL. The child inherits the
        // backing mappings. All sources and the held ELF are owned, distinct
        // from every validated destination and above the entire target range.
        // close_range changes descriptor flags without closing those sources.
        // dup3 exposes only explicit targets, including all three stdio FDs.
        // The Linux x86-64 syscall ABI preserves the stack and clobbers rcx/r11;
        // kernel memory effects are allowed. Inline syscalls avoid libc symbol
        // resolution and errno/TLS access on the child side. Only iteration
        // without indexing, raw FD reads and these nonallocating calls run here.
        // Failed calls always reach exit_group(127), the Linux _exit operation.
        unsafe {
            'exec: {
                asm!(
                    "syscall",
                    inlateout("rax") libc::SYS_close_range => result,
                    in("rdi") 3_usize,
                    in("rsi") u32::MAX,
                    in("rdx") libc::CLOSE_RANGE_CLOEXEC,
                    lateout("rcx") _, lateout("r11") _,
                    options(nostack),
                );
                if result < 0 {
                    break 'exec;
                }
                for remap in &call.exec.remaps {
                    asm!(
                        "syscall",
                        inlateout("rax") libc::SYS_dup3 => result,
                        in("rdi") remap.source.as_raw_fd(),
                        in("rsi") remap.destination,
                        in("rdx") 0_usize,
                        lateout("rcx") _, lateout("r11") _,
                        options(nostack),
                    );
                    if result < 0 {
                        break 'exec;
                    }
                }
                asm!(
                    "syscall",
                    inlateout("rax") libc::SYS_execveat => _,
                    in("rdi") image,
                    in("rsi") c"".as_ptr(),
                    in("rdx") call.argv.as_ptr(),
                    in("r10") call.envp.as_ptr(),
                    in("r8") libc::AT_EMPTY_PATH,
                    lateout("rcx") _, lateout("r11") _,
                    options(nostack),
                );
            }
            asm!(
                "syscall",
                "ud2", // No Rust return even if a host filter refuses _exit.
                in("rax") libc::SYS_exit_group,
                in("rdi") 127_usize,
                options(noreturn, nostack),
            );
        }
    }
}

#[cfg(test)]
mod tests;
