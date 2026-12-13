//! Test guest only. All installable programs are fixed here. No caller
//! supplies instructions, flags, syscall numbers or pointers.
use super::account_exchange::{Missing, Observation};
use libc::{sock_filter, sock_fprog};

const ARCH: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64
const LOAD: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
const EQ: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
const GE: u16 = 0x35; // BPF_JMP | BPF_JGE | BPF_K
const RET: u16 = 0x06; // BPF_RET | BPF_K
const DENY: u32 = libc::SECCOMP_RET_ERRNO | 1; // EPERM
const ALLOW: u32 = libc::SECCOMP_RET_ALLOW;
const EXECVE: u32 = 59;
const EXECVEAT: u32 = 322;

const _: () = {
    assert!(libc::EPERM == 1);
    assert!(libc::SYS_execve == 59 && libc::SYS_execveat == 322);
    assert!(std::mem::offset_of!(libc::seccomp_data, arch) == 4);
    assert!(std::mem::offset_of!(libc::seccomp_data, nr) == 0);
};

const fn insn(code: u16, k: u32, jt: u8, jf: u8) -> sock_filter {
    sock_filter { code, jt, jf, k }
}

// Jumps are relative to the following instruction. Exclude other ABIs
// (including int 0x80), x32 and the legacy untagged x32 range 512..=547.
const PROGRAM: [sock_filter; 10] = [
    insn(LOAD, 4, 0, 0),
    insn(EQ, ARCH, 0, 7),
    insn(LOAD, 0, 0, 0),
    insn(GE, 0x4000_0000, 5, 0),
    insn(GE, 512, 0, 1),
    insn(GE, 548, 2, 3),
    insn(EQ, EXECVE, 2, 0),
    insn(EQ, EXECVEAT, 1, 0),
    insn(RET, ALLOW, 0, 0),
    insn(RET, DENY, 0, 0),
];

fn synchronized(result: libc::c_long) -> Observation<()> {
    // A positive result is the TID that prevented synchronization.
    (result == 0).then_some(()).ok_or(Missing)
}

#[cfg(test)]
const OPENAT2_NOSYS: [sock_filter; 6] = {
    assert!(libc::SYS_openat2 == 437 && libc::ENOSYS == 38);
    [
        insn(LOAD, 4, 0, 0),
        insn(EQ, ARCH, 0, 3),
        insn(LOAD, 0, 0, 0),
        insn(EQ, 437, 0, 1),
        insn(RET, libc::SECCOMP_RET_ERRNO | 38, 0, 0),
        insn(RET, ALLOW, 0, 0),
    ]
};

enum FixedFilter {
    Exec,
    #[cfg(test)]
    Openat2Nosys,
}

pub(super) fn install() -> Observation<()> {
    install_fixed(FixedFilter::Exec)
}

// Model only the native openat2 errno from systemd v259.5 RestrictSUIDSGID.
// This is an additional filter for the disposable host test child only.
#[cfg(test)]
pub(super) fn deny_openat2_for_test() -> Observation<()> {
    install_fixed(FixedFilter::Openat2Nosys)
}

fn install_fixed(which: FixedFilter) -> Observation<()> {
    let mut exec = PROGRAM;
    #[cfg(test)]
    let mut denial = OPENAT2_NOSYS;
    let program: &mut [sock_filter] = match which {
        FixedFilter::Exec => &mut exec,
        #[cfg(test)]
        FixedFilter::Openat2Nosys => &mut denial,
    };
    let filter = sock_fprog {
        len: u16::try_from(program.len()).map_err(|_| Missing)?,
        filter: program.as_mut_ptr(),
    };
    // SAFETY: SET_MODE_FILTER synchronously copies the live C-layout header
    // and its exact number of initialized instructions. No pointer escapes.
    // TSYNC_ESRCH also fails closed for a failing TID invisible to the caller.
    let result = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_TSYNC | libc::SECCOMP_FILTER_FLAG_TSYNC_ESRCH,
            &raw const filter,
        )
    };
    synchronized(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::process::{Pid, getegid, geteuid, getgid, getppid, getuid};
    use std::{io, process::Command, sync::mpsc, thread};

    fn action(arch: u32, nr: u32) -> u32 {
        let mut a = 0;
        let mut pc = 0;
        loop {
            let i = PROGRAM[pc];
            pc += 1;
            match i.code {
                LOAD => a = [nr, arch][usize::try_from(i.k / 4).unwrap()],
                EQ | GE => {
                    let jump = if i.code == EQ { a == i.k } else { a >= i.k };
                    pc += usize::from(if jump { i.jt } else { i.jf });
                }
                RET => return i.k,
                _ => panic!("unknown instruction"),
            }
        }
    }

    #[test]
    fn only_native_non_exec_calls_pass_and_tsync_must_return_zero() {
        for nr in 0..=548 {
            let denied = matches!(nr, 59 | 322 | 512..=547);
            assert_eq!(action(ARCH, nr), if denied { DENY } else { ALLOW });
            assert_eq!(action(ARCH, 0x4000_0000 | nr), DENY);
            assert_eq!(action(0x4000_0003, nr), DENY);
        }
        synchronized(0).unwrap();
        assert!(synchronized(-1).is_err());
        assert!(synchronized(123).is_err());
    }

    // Empty paths without AT_EMPTY_PATH cannot run an image even if the
    // guard is broken. Calibrate both kernel calls before installing it.
    fn probe(expected: i32) {
        let empty = c"".as_ptr();
        let args = [empty, std::ptr::null()];
        let env = [std::ptr::null::<libc::c_char>()];
        // SAFETY: Both calls read a live empty C string and terminated
        // argument/environment arrays. Neither operation retains pointers.
        unsafe {
            assert_eq!(libc::execve(empty, args.as_ptr(), env.as_ptr()), -1);
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(expected));
            assert_eq!(
                libc::syscall(
                    libc::SYS_execveat,
                    libc::AT_FDCWD,
                    empty,
                    args.as_ptr(),
                    env.as_ptr(),
                    0_u32,
                ),
                -1
            );
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(expected));
        }
    }

    #[test]
    fn disposable_nonroot_process_locks_existing_and_future_threads() {
        const PARENT: &str = "ARX_EXEC_GUARD_TEST_PARENT";
        const DONE: i32 = 73;
        if getuid().is_root()
            || getgid().is_root()
            || getuid() != geteuid()
            || getgid() != getegid()
        {
            return;
        }
        let (_, module) = module_path!().split_once("::").unwrap();
        let name =
            format!("{module}::disposable_nonroot_process_locks_existing_and_future_threads");
        let args = ["--exact", name.as_str()];
        let Ok(parent) = std::env::var(PARENT) else {
            let status = Command::new(std::env::current_exe().unwrap())
                .args(args)
                .env_clear()
                .env(PARENT, std::process::id().to_string())
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(DONE));
            return;
        };
        assert!(std::env::args().skip(1).eq(args));
        assert_eq!(parent, Pid::as_raw(getppid()).to_string());
        // Ordinary test hosts need not have PID 1 as parent or an empty
        // bounding set. Exercise only the fixed kernel operation here.
        probe(libc::ENOENT);
        let (ready, started) = mpsc::sync_channel(0);
        let (send, recv) = mpsc::sync_channel(0);
        let existing = thread::spawn(move || {
            probe(libc::ENOENT);
            ready.send(()).unwrap();
            recv.recv().unwrap();
            probe(libc::EPERM);
        });
        started.recv().unwrap();
        rustix::thread::set_no_new_privs(true).unwrap();
        install().unwrap();
        send.send(()).unwrap();
        existing.join().unwrap();
        probe(libc::EPERM);
        thread::spawn(|| probe(libc::EPERM)).join().unwrap();
        std::process::exit(DONE);
    }
}
