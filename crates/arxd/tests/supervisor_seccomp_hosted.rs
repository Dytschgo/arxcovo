//! Real-kernel proofs for the inherited supervisor seccomp filter.
//!
//! This binary has no libtest harness, so `main` runs on the only thread.
//! The parent never installs a filter and never forks: it re-executes this
//! binary through `std::process::Command` once per mode, and each child
//! checks that it is still single-threaded before it touches the kernel.
//!
//! The parent speaks just enough of the libtest list/exact protocol for
//! cargo-nextest to see one test named `supervisor_seccomp_hosted`.

#[cfg(not(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64"
)))]
fn main() {}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64"
))]
fn main() {
    hosted::main();
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64"
))]
mod hosted {
    use arxd::service::install_supervisor_filter_for_hosted_test as install;
    use std::{
        env, fs, io,
        process::{self, Command, Stdio},
        thread,
    };

    const TEST_NAME: &str = "supervisor_seccomp_hosted";
    const MODE_ENV: &str = "ARX_SUPERVISOR_SECCOMP_HOSTED_MODE";
    /// The reviewed pin of the production policy, restated independently.
    const PINNED_DIGEST: &str = "ffd637ed5acc84ff3b3e3214b7a58cffeb11711092fe929b1d470b2de32ab756";
    /// The only exit status that means "verified expected userns restriction".
    const USERNS_SKIP_EXIT: i32 = 77;
    const USERNS_PASS: &str = "supervisor_seccomp_userns=pass";
    const USERNS_SKIP_PREFIX: &str = "supervisor_seccomp_userns=skipped ";
    const USERNS_STAGES: [&str; 5] = [
        "unshare",
        "setgroups",
        "uid_map",
        "gid_map",
        "unfiltered_securebits",
    ];
    /// Errnos a host uses to restrict unprivileged user namespaces.
    const USERNS_RESTRICTED: [i32; 4] = [libc::EPERM, libc::EACCES, libc::ENOSPC, libc::EUSERS];
    /// Errnos an LSM (Ubuntu's AppArmor `unprivileged_userns` profile) uses
    /// to deny `CAP_SETPCAP` inside a namespace that was otherwise created.
    const SECUREBITS_RESTRICTED: [i32; 2] = [libc::EPERM, libc::EACCES];

    const PR_SET_KEEPCAPS: u64 = 8;
    const PR_GET_SECCOMP: u64 = 21;
    const PR_SET_SECUREBITS: u64 = 28;
    const PR_SET_NO_NEW_PRIVS: u64 = 38;
    const PR_GET_NO_NEW_PRIVS: u64 = 39;
    const PR_CAP_AMBIENT: u64 = 47;
    const AMBIENT_IS_SET: u64 = 1;
    const AMBIENT_RAISE: u64 = 2;
    const AMBIENT_LOWER: u64 = 3;
    const AMBIENT_CLEAR_ALL: u64 = 4;
    const SECBIT_NOROOT: u64 = 1;
    const HIGH: u64 = 1 << 32;
    // Larger than any capability the kernel knows: an unfiltered RAISE is EINVAL.
    const INVALID_CAP: u64 = 63;
    // A CSIGNAL bit, which unshare never accepts: an unfiltered call is EINVAL.
    const UNSHARE_INVALID: u64 = 0x1;
    const CLONE_VM: u64 = 0x100;
    const CLONE_SIGHAND: u64 = 0x800;
    const CLONE_THREAD: u64 = 0x1_0000;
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

    type Probe = Result<i64, i32>;

    /// The single raw syscall entry for every probe in this binary.
    ///
    /// It takes only integer arguments and refuses any number outside the
    /// probe set. A legacy `clone` must carry `CLONE_THREAD` without
    /// `CLONE_SIGHAND` or `CLONE_VM`: the kernel rejects that combination
    /// with `EINVAL` before it copies anything, so no probe ever creates a
    /// task, whatever the filter does.
    fn syscall(nr: libc::c_long, args: [u64; 5]) -> Probe {
        assert!(matches!(
            nr,
            libc::SYS_prctl
                | libc::SYS_unshare
                | libc::SYS_setns
                | libc::SYS_clone
                | libc::SYS_clone3
        ));
        if nr == libc::SYS_clone {
            assert_eq!(
                args[0] & (CLONE_THREAD | CLONE_SIGHAND | CLONE_VM),
                CLONE_THREAD
            );
        }
        if nr == libc::SYS_clone3 {
            assert_eq!(
                args, [0; 5],
                "clone3 is probed only with a null, empty argument"
            );
        }
        // SAFETY: every accepted call passes integers only, so the kernel
        // reads and writes no memory of this process. clone3's null pointer
        // with size 0 is rejected as undersized before any access, and the
        // legacy clone flags checked above make copy_process fail with
        // EINVAL before a task exists. The remaining calls change only this
        // disposable child's own credentials or namespaces.
        let result = unsafe { libc::syscall(nr, args[0], args[1], args[2], args[3], args[4]) };
        if result < 0 {
            Err(io::Error::last_os_error().raw_os_error().unwrap_or(-1))
        } else {
            Ok(result)
        }
    }

    fn prctl(option: u64, arg2: u64, arg3: u64) -> Probe {
        syscall(libc::SYS_prctl, [option, arg2, arg3, 0, 0])
    }

    fn unshare(flags: u64) -> Probe {
        syscall(libc::SYS_unshare, [flags, 0, 0, 0, 0])
    }

    fn setns_invalid() -> Probe {
        syscall(libc::SYS_setns, [u64::from(u32::MAX), 0, 0, 0, 0])
    }

    /// Legacy clone with one namespace bit. The filter matches the bit, the
    /// kernel would reject the thread flags without the SIGHAND/VM pair.
    fn clone_namespace(bit: u64) -> Probe {
        syscall(libc::SYS_clone, [bit | CLONE_THREAD, 0, 0, 0, 0])
    }

    fn clone3_empty() -> Probe {
        syscall(libc::SYS_clone3, [0; 5])
    }

    fn assert_single_threaded() {
        let status = fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
        let threads = status
            .lines()
            .find_map(|line| line.strip_prefix("Threads:"))
            .map(str::trim);
        assert_eq!(
            threads,
            Some("1"),
            "the child mode must run single-threaded"
        );
    }

    /// Unfiltered answers. Each differs from its filtered answer, so the
    /// later `EPERM`s come from the filter and not from missing privilege.
    fn control() {
        assert_single_threaded();
        assert_eq!(prctl(PR_GET_SECCOMP, 0, 0), Ok(0), "seccomp mode");
        assert_eq!(prctl(PR_SET_KEEPCAPS, 1, 0), Ok(0), "KEEPCAPS(1)");
        assert_eq!(prctl(PR_SET_KEEPCAPS, HIGH, 0), Err(libc::EINVAL));
        assert_eq!(prctl(PR_SET_KEEPCAPS, 0, 0), Ok(0), "KEEPCAPS(0)");
        let raise = prctl(PR_CAP_AMBIENT, AMBIENT_RAISE, INVALID_CAP);
        assert_eq!(raise, Err(libc::EINVAL), "RAISE(63)");
        assert_eq!(prctl(PR_CAP_AMBIENT, AMBIENT_IS_SET, 0), Ok(0));
        assert_eq!(prctl(PR_CAP_AMBIENT, AMBIENT_LOWER, 0), Ok(0));
        assert_eq!(prctl(PR_CAP_AMBIENT, AMBIENT_CLEAR_ALL, 0), Ok(0));
        assert_eq!(unshare(0), Ok(0), "unshare(0)");
        for bit in NAMESPACE_BITS {
            let flags = bit | UNSHARE_INVALID;
            assert_eq!(unshare(flags), Err(libc::EINVAL), "unshare({flags:#x})");
            assert_eq!(clone_namespace(bit), Err(libc::EINVAL), "clone({bit:#x})");
        }
        assert_eq!(setns_invalid(), Err(libc::EBADF), "setns(-1, 0)");
        assert_eq!(clone3_empty(), Err(libc::EINVAL), "clone3(NULL, 0)");
    }

    /// Without NNP the production installer refuses and installs nothing.
    fn nnp_precondition() {
        assert_single_threaded();
        if prctl(PR_GET_NO_NEW_PRIVS, 0, 0) == Ok(1) {
            println!("the runner already sets NNP; the NNP precondition is not observable");
            return;
        }
        let error = install().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        assert_eq!(prctl(PR_GET_SECCOMP, 0, 0), Ok(0));
    }

    /// Every refusal and every allowance the supervisor filter promises.
    fn check_filtered() {
        let eperm = Err(libc::EPERM);
        assert_eq!(prctl(PR_GET_SECCOMP, 0, 0), Ok(2), "seccomp mode");
        assert_eq!(prctl(PR_GET_NO_NEW_PRIVS, 0, 0), Ok(1), "NNP");
        assert_eq!(prctl(PR_SET_SECUREBITS, 0, 0), eperm, "SECUREBITS(0)");
        let high = prctl(PR_SET_SECUREBITS | HIGH, 0, 0);
        assert_eq!(high, eperm, "SECUREBITS high option word");
        assert_eq!(prctl(PR_SET_KEEPCAPS, 1, 0), eperm, "KEEPCAPS(1)");
        assert_eq!(prctl(PR_SET_KEEPCAPS, HIGH, 0), eperm, "KEEPCAPS(1<<32)");
        assert_eq!(prctl(PR_SET_KEEPCAPS, 0, 0), Ok(0), "KEEPCAPS(0)");
        let raise = prctl(PR_CAP_AMBIENT, AMBIENT_RAISE, 0);
        assert_eq!(raise, eperm, "AMBIENT_RAISE");
        let raise = prctl(PR_CAP_AMBIENT, AMBIENT_RAISE, INVALID_CAP);
        assert_eq!(raise, eperm, "RAISE(63)");
        assert_eq!(prctl(PR_CAP_AMBIENT, AMBIENT_IS_SET, 0), Ok(0));
        assert_eq!(prctl(PR_CAP_AMBIENT, AMBIENT_LOWER, 0), Ok(0));
        assert_eq!(prctl(PR_CAP_AMBIENT, AMBIENT_CLEAR_ALL, 0), Ok(0));
        assert_eq!(unshare(CLONE_NEWUSER), eperm, "unshare(CLONE_NEWUSER)");
        assert_eq!(unshare(0), eperm, "unshare(0)");
        for bit in NAMESPACE_BITS {
            let flags = bit | UNSHARE_INVALID;
            assert_eq!(unshare(flags), eperm, "unshare({flags:#x})");
            assert_eq!(clone_namespace(bit), eperm, "clone({bit:#x})");
        }
        // Seccomp answers before the kernel validates the descriptor (EBADF).
        assert_eq!(setns_invalid(), eperm, "setns(-1, 0)");
        // clone3 reaches the kernel, which rejects the undersized argument.
        assert_eq!(clone3_empty(), Err(libc::EINVAL), "clone3(NULL, 0)");
    }

    fn check_filtered_here_and_in_a_thread() {
        check_filtered();
        // A thread spawned under the filter (glibc uses clone3 or a thread
        // clone) is allowed, and the kernel copies the filter to it.
        thread::spawn(check_filtered)
            .join()
            .expect("filtered thread");
    }

    fn filter_and_inheritance() {
        assert_single_threaded();
        assert_eq!(prctl(PR_GET_SECCOMP, 0, 0), Ok(0));
        assert_eq!(prctl(PR_SET_NO_NEW_PRIVS, 1, 0), Ok(0));
        let digest = install().expect("install under NNP with zero securebits");
        assert_eq!(hex::encode(digest), PINNED_DIGEST);
        check_filtered_here_and_in_a_thread();
        // The filtered process may still spawn and exec, and the new image
        // keeps the filter.
        let output = run("reexec-child");
        assert!(
            output.status.success(),
            "re-exec'd child: {}",
            render(&output)
        );
    }

    fn reexec_child() {
        assert_single_threaded();
        check_filtered_here_and_in_a_thread();
    }

    /// Distinguishes the filter's `PR_SET_SECUREBITS` refusal from the
    /// kernel's own: only inside a user namespace does this child hold
    /// `CAP_SETPCAP`, so only there does an unfiltered call succeed.
    fn userns_securebits() -> i32 {
        assert_single_threaded();
        let skip = |stage: &str, errno: i32| -> i32 {
            assert!(
                restricted(stage, errno),
                "userns setup failed at {stage} with unexpected errno {errno}"
            );
            println!("{USERNS_SKIP_PREFIX}stage={stage} errno={errno}");
            USERNS_SKIP_EXIT
        };
        let uid = rustix::process::getuid().as_raw();
        let gid = rustix::process::getgid().as_raw();
        if let Err(errno) = unshare(CLONE_NEWUSER) {
            return skip("unshare", errno);
        }
        for (stage, path, contents) in [
            ("setgroups", "/proc/self/setgroups", "deny".to_owned()),
            ("uid_map", "/proc/self/uid_map", format!("0 {uid} 1")),
            ("gid_map", "/proc/self/gid_map", format!("0 {gid} 1")),
        ] {
            if let Err(error) = fs::write(path, contents) {
                let Some(errno) = error.raw_os_error() else {
                    panic!("userns setup failed at {stage}: {error}");
                };
                return skip(stage, errno);
            }
        }

        // (a) Unfiltered, CAP_SETPCAP in the namespace sets a securebit. No
        // filter is active yet, so a refusal here is the kernel's or an
        // LSM's: Ubuntu 24.04's AppArmor `unprivileged_userns` profile lets
        // the namespace and its maps be created but denies CAP_SETPCAP.
        assert_eq!(prctl(PR_GET_SECCOMP, 0, 0), Ok(0), "no filter before (a)");
        match prctl(PR_SET_SECUREBITS, SECBIT_NOROOT, 0) {
            Ok(0) => {}
            Err(errno) if SECUREBITS_RESTRICTED.contains(&errno) => {
                return skip("unfiltered_securebits", errno);
            }
            set => panic!("unfiltered SECUREBITS(NOROOT) in the userns: {set:?}"),
        }
        // (b) NNP alone is not enough while a securebit is set.
        assert_eq!(prctl(PR_SET_NO_NEW_PRIVS, 1, 0), Ok(0));
        let error = install().expect_err("installer accepted nonzero securebits");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        assert_eq!(
            prctl(PR_GET_SECCOMP, 0, 0),
            Ok(0),
            "a refusal installed nothing"
        );
        // (c) With securebits cleared and NNP set, installation succeeds.
        assert_eq!(prctl(PR_SET_SECUREBITS, 0, 0), Ok(0), "clear securebits");
        let digest = install().expect("install with zero securebits");
        assert_eq!(hex::encode(digest), PINNED_DIGEST);
        // (d) The same call that just succeeded is now the filter's EPERM.
        let set = prctl(PR_SET_SECUREBITS, SECBIT_NOROOT, 0);
        assert_eq!(set, Err(libc::EPERM), "filtered SECUREBITS(NOROOT)");
        check_filtered();
        println!("{USERNS_PASS}");
        0
    }

    /// Whether `errno` is an accepted restriction at this userns stage.
    fn restricted(stage: &str, errno: i32) -> bool {
        if stage == "unfiltered_securebits" {
            SECUREBITS_RESTRICTED.contains(&errno)
        } else {
            USERNS_RESTRICTED.contains(&errno)
        }
    }

    fn run(mode: &str) -> process::Output {
        Command::new(env::current_exe().expect("current_exe"))
            .env(MODE_ENV, mode)
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|error| panic!("spawn {mode}: {error}"))
    }

    fn render(output: &process::Output) -> String {
        format!(
            "{:?}\n--- stdout\n{}--- stderr\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    }

    /// The exact userns outcome line, valid only with its own exit status.
    fn userns_outcome(output: &process::Output) -> Result<String, String> {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut markers = stdout
            .lines()
            .filter(|line| line.starts_with("supervisor_seccomp_userns="));
        let (Some(line), None) = (markers.next(), markers.next()) else {
            return Err("expected exactly one userns outcome line".to_owned());
        };
        let code = output.status.code();
        if line == USERNS_PASS {
            return if code == Some(0) {
                Ok(line.to_owned())
            } else {
                Err(format!("pass marker with exit {code:?}"))
            };
        }
        let Some(rest) = line.strip_prefix(USERNS_SKIP_PREFIX) else {
            return Err(format!("unrecognized userns outcome {line:?}"));
        };
        let parsed = rest.split_once(' ').and_then(|(stage, errno)| {
            let stage = stage.strip_prefix("stage=")?;
            let errno: i32 = errno.strip_prefix("errno=")?.parse().ok()?;
            Some((stage, errno))
        });
        match parsed {
            Some((stage, errno))
                if USERNS_STAGES.contains(&stage)
                    && restricted(stage, errno)
                    && rest == format!("stage={stage} errno={errno}") =>
            {
                if code == Some(USERNS_SKIP_EXIT) {
                    Ok(line.to_owned())
                } else {
                    Err(format!("skip marker with exit {code:?}"))
                }
            }
            _ => Err(format!("malformed userns skip line {line:?}")),
        }
    }

    fn parent() {
        for mode in ["control", "nnp-precondition", "filter-and-inheritance"] {
            let output = run(mode);
            assert!(output.status.success(), "{mode}: {}", render(&output));
            println!("supervisor_seccomp_hosted mode={mode} ok");
        }
        let output = run("userns-securebits");
        match userns_outcome(&output) {
            Ok(line) => println!("{line}"),
            Err(problem) => panic!("userns-securebits: {problem}: {}", render(&output)),
        }
    }

    /// Whether the libtest-style arguments select the single test.
    fn selected(args: &[String]) -> bool {
        let exact = args.iter().any(|arg| arg == "--exact");
        let matches = |pattern: &str| {
            if exact {
                pattern == TEST_NAME
            } else {
                TEST_NAME.contains(pattern)
            }
        };
        let mut filters = Vec::new();
        let mut skips = Vec::new();
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            if arg == "--skip" {
                skips.extend(iter.next().map(String::as_str));
            } else if matches!(
                arg.as_str(),
                "--test-threads" | "--format" | "--color" | "-Z" | "--logfile"
            ) {
                iter.next();
            } else if !arg.starts_with('-') {
                filters.push(arg.as_str());
            }
        }
        !skips.iter().any(|skip| matches(skip))
            && (filters.is_empty() || filters.iter().any(|filter| matches(filter)))
    }

    pub(super) fn main() {
        let code = match env::var(MODE_ENV).as_deref() {
            Ok("control") => {
                control();
                0
            }
            Ok("nnp-precondition") => {
                nnp_precondition();
                0
            }
            Ok("filter-and-inheritance") => {
                filter_and_inheritance();
                0
            }
            Ok("reexec-child") => {
                reexec_child();
                0
            }
            Ok("userns-securebits") => userns_securebits(),
            Ok(mode) => panic!("unknown mode {mode}"),
            Err(_) => {
                let args: Vec<String> = env::args().skip(1).collect();
                let ignored = args.iter().any(|arg| arg == "--ignored");
                if args.iter().any(|arg| arg == "--list") {
                    if !ignored {
                        println!("{TEST_NAME}: test");
                    }
                } else if !ignored && selected(&args) {
                    parent();
                    println!("test {TEST_NAME} ... ok");
                }
                0
            }
        };
        process::exit(code);
    }
}
