//! Real-kernel proofs. Every filter installation happens in a re-executed
//! test process, never in the harness that runs the other tests.

use super::super::{SUPERVISOR_POLICY_SHA256, install_supervisor_filter};
use rustix::process::{Pid, WaitOptions, waitpid};
use std::{
    env, io,
    process::{Command, Output, Stdio},
    thread,
};

const MODE_ENV: &str = "ARX_SUPERVISOR_SECCOMP_TEST_MODE";
const TEST: &str = "service::supervisor_seccomp::tests::hosted::supervisor_filter_is_enforced_and_inherited_by_the_kernel";

const PR_SET_KEEPCAPS: u64 = 8;
const PR_GET_SECCOMP: u64 = 21;
const PR_SET_SECUREBITS: u64 = 28;
const PR_SET_NO_NEW_PRIVS: u64 = 38;
const PR_GET_NO_NEW_PRIVS: u64 = 39;
const PR_CAP_AMBIENT: u64 = 47;
const HIGH: u64 = 1 << 32;
const SIGCHLD: u64 = 17;
// Larger than any capability the kernel knows: an unfiltered RAISE is EINVAL.
const INVALID_CAP: u64 = 63;
const CLONE_NEWUSER: u64 = 0x1000_0000;
const NAMESPACE_BITS: [u64; 8] = [
    0x80,
    0x0002_0000,
    0x0200_0000,
    0x0400_0000,
    0x0800_0000,
    CLONE_NEWUSER,
    0x2000_0000,
    0x4000_0000,
];

/// One raw probe syscall. It allocates nothing, so a forked child may use it.
fn probe(nr: libc::c_long, args: [u64; 5]) -> Result<i64, i32> {
    assert!(matches!(
        nr,
        libc::SYS_prctl | libc::SYS_unshare | libc::SYS_setns | libc::SYS_clone | libc::SYS_clone3
    ));
    // SAFETY: the allowed numbers take only integers here, apart from clone3,
    // whose null pointer with size 0 is rejected before any access. A clone
    // child only reaches `refuse_clone`, which exits it immediately.
    let result = unsafe { libc::syscall(nr, args[0], args[1], args[2], args[3], args[4]) };
    if result < 0 {
        Err(io::Error::last_os_error().raw_os_error().unwrap_or(-1))
    } else {
        Ok(result)
    }
}

fn prctl(option: u64, arg2: u64, arg3: u64) -> Result<i64, i32> {
    probe(libc::SYS_prctl, [option, arg2, arg3, 0, 0])
}

fn exit_now(code: i32) -> ! {
    // SAFETY: _exit only terminates this process.
    unsafe { libc::_exit(code) }
}

fn refuse_clone(flags: u64) -> Result<(), &'static str> {
    match probe(libc::SYS_clone, [flags | SIGCHLD, 0, 0, 0, 0]) {
        Err(libc::EPERM) => Ok(()),
        // The filter failed and this is the new child: leave at once.
        Ok(0) => exit_now(99),
        Ok(pid) => {
            let pid = i32::try_from(pid).ok().and_then(Pid::from_raw);
            let _ = waitpid(pid, WaitOptions::empty());
            Err("clone with a namespace flag created a task")
        }
        Err(_) => Err("clone with a namespace flag did not return EPERM"),
    }
}

/// Every refusal and every allowance the supervisor filter promises, checked
/// against the live kernel. It allocates nothing and is safe after fork.
fn check_filtered() -> Result<(), &'static str> {
    let expect = |result: Result<i64, i32>, wanted: Result<i64, i32>, what| {
        if result == wanted { Ok(()) } else { Err(what) }
    };
    let eperm = Err(libc::EPERM);
    expect(prctl(PR_GET_SECCOMP, 0, 0), Ok(2), "seccomp mode")?;
    expect(prctl(PR_GET_NO_NEW_PRIVS, 0, 0), Ok(1), "NNP")?;
    expect(prctl(PR_SET_SECUREBITS, 0, 0), eperm, "SECUREBITS(0)")?;
    expect(
        prctl(PR_SET_SECUREBITS | HIGH, 0, 0),
        eperm,
        "SECUREBITS hi",
    )?;
    expect(prctl(PR_SET_KEEPCAPS, 1, 0), eperm, "KEEPCAPS(1)")?;
    expect(prctl(PR_SET_KEEPCAPS, HIGH, 0), eperm, "KEEPCAPS(1<<32)")?;
    expect(prctl(PR_SET_KEEPCAPS, 0, 0), Ok(0), "KEEPCAPS(0)")?;
    expect(prctl(PR_CAP_AMBIENT, 2, 0), eperm, "AMBIENT_RAISE")?;
    expect(prctl(PR_CAP_AMBIENT, 2, INVALID_CAP), eperm, "RAISE(63)")?;
    expect(prctl(PR_CAP_AMBIENT, 1, 0), Ok(0), "AMBIENT_IS_SET")?;
    expect(prctl(PR_CAP_AMBIENT, 3, 0), Ok(0), "AMBIENT_LOWER")?;
    expect(prctl(PR_CAP_AMBIENT, 4, 0), Ok(0), "AMBIENT_CLEAR_ALL")?;
    let unshare = probe(libc::SYS_unshare, [CLONE_NEWUSER, 0, 0, 0, 0]);
    expect(unshare, eperm, "unshare(CLONE_NEWUSER)")?;
    expect(probe(libc::SYS_unshare, [0; 5]), eperm, "unshare(0)")?;
    // Seccomp answers before the kernel validates the descriptor (EBADF).
    let setns = probe(libc::SYS_setns, [u64::from(u32::MAX), 0, 0, 0, 0]);
    expect(setns, eperm, "setns(-1, 0)")?;
    for bit in NAMESPACE_BITS {
        refuse_clone(bit)?;
    }
    // clone3 reaches the kernel, which rejects the undersized argument.
    let clone3 = probe(libc::SYS_clone3, [0; 5]);
    expect(clone3, Err(libc::EINVAL), "clone3 reached the kernel")
}

fn rerun(mode: &str) -> Output {
    Command::new(env::current_exe().unwrap())
        .args(["--exact", TEST, "--test-threads=1", "--nocapture"])
        .env(MODE_ENV, mode)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn forked(child: impl FnOnce() -> i32) -> i32 {
    // SAFETY: the child runs only non-allocating probes, or glibc-fork-safe
    // code, and leaves through _exit without unwinding into the harness.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
    if pid == 0 {
        exit_now(child());
    }
    let (_, status) = waitpid(Pid::from_raw(pid), WaitOptions::empty())
        .unwrap()
        .unwrap();
    status.exit_status().expect("forked probe was signalled")
}

fn filtered() {
    // Unfiltered controls: these differ from the filtered answers, so the
    // later EPERMs come from the filter and not from missing privilege.
    assert_eq!(prctl(PR_SET_KEEPCAPS, 1, 0), Ok(0));
    assert_eq!(prctl(PR_SET_KEEPCAPS, 0, 0), Ok(0));
    let setns = probe(libc::SYS_setns, [u64::from(u32::MAX), 0, 0, 0, 0]);
    assert_eq!(setns, Err(libc::EBADF));
    assert_eq!(prctl(PR_CAP_AMBIENT, 2, INVALID_CAP), Err(libc::EINVAL));
    assert_eq!(prctl(PR_GET_SECCOMP, 0, 0), Ok(0));

    assert_eq!(prctl(PR_SET_NO_NEW_PRIVS, 1, 0), Ok(0));
    assert_eq!(
        install_supervisor_filter().unwrap(),
        SUPERVISOR_POLICY_SHA256
    );
    check_filtered().unwrap();

    // A later Rust thread and a forked child inherit the filter.
    thread::spawn(check_filtered).join().unwrap().unwrap();
    assert_eq!(forked(|| i32::from(check_filtered().is_err())), 0);

    // fork + exec: a fresh image keeps the filter.
    let output = rerun("inherited");
    assert!(output.status.success(), "exec'd probe: {output:?}");
}

fn inherited() {
    check_filtered().unwrap();
    thread::spawn(check_filtered).join().unwrap().unwrap();
}

fn precondition() {
    if prctl(PR_GET_NO_NEW_PRIVS, 0, 0) == Ok(1) {
        println!("the runner already sets NNP; the NNP precondition is not observable");
        return;
    }
    let error = install_supervisor_filter().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
    assert_eq!(prctl(PR_GET_SECCOMP, 0, 0), Ok(0));
}

/// A single-threaded child can enter a user namespace, gain `CAP_SETPCAP` there
/// and prove both the securebits precondition and a distinguishing refusal.
fn userns() -> i32 {
    if probe(libc::SYS_unshare, [CLONE_NEWUSER, 0, 0, 0, 0]).is_err() {
        return 2;
    }
    if prctl(PR_SET_SECUREBITS, 0, 0).is_err() {
        return 3;
    }
    let result = (|| {
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0).map_err(|_| 10)?;
        // SECBIT_NOROOT: the precondition refuses any nonzero securebits.
        prctl(PR_SET_SECUREBITS, 1, 0).map_err(|_| 11)?;
        if install_supervisor_filter().is_ok() {
            return Err(12);
        }
        prctl(PR_SET_SECUREBITS, 0, 0).map_err(|_| 13)?;
        match install_supervisor_filter() {
            Ok(digest) if digest == SUPERVISOR_POLICY_SHA256 => {}
            _ => return Err(14),
        }
        check_filtered().map_err(|_| 15)
    })();
    result.err().unwrap_or(0)
}

#[test]
fn supervisor_filter_is_enforced_and_inherited_by_the_kernel() {
    match env::var(MODE_ENV).as_deref() {
        Ok("filtered") => return filtered(),
        Ok("inherited") => return inherited(),
        Ok("precondition") => return precondition(),
        Ok("userns") => {
            let code = forked(userns);
            println!("userns probe exit {code}");
            assert!(matches!(code, 0 | 2 | 3), "userns probe failed with {code}");
            return;
        }
        Ok(mode) => panic!("unknown mode {mode}"),
        Err(_) => {}
    }
    for mode in ["filtered", "precondition", "userns"] {
        let output = rerun(mode);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{mode}: {:?}\n{stdout}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        if mode == "userns" {
            // 0: distinguished in a user namespace; 2/3: the runner forbids
            // unprivileged user namespaces or their capabilities.
            let line = stdout.lines().find(|l| l.starts_with("userns probe exit"));
            println!("{}", line.unwrap_or("userns probe exit missing"));
        }
    }
}
