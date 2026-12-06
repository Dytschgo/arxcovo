use super::{QUALIFIER_POLICY_SHA256, qualifier_policy, verified_policy_digest};

struct SeccompData {
    nr: u32,
    arch: u32,
    args: [u64; 6],
}

impl SeccompData {
    fn native(nr: u32) -> Self {
        Self {
            nr,
            arch: 0xc000_003e,
            args: [0; 6],
        }
    }

    fn to_le_bytes(&self) -> [u8; 64] {
        let mut bytes = [0; 64];
        bytes[..4].copy_from_slice(&self.nr.to_le_bytes());
        bytes[4..8].copy_from_slice(&self.arch.to_le_bytes());
        // The instruction pointer occupies bytes 8..16 and is zero here.
        for (word, arg) in bytes[16..].chunks_exact_mut(8).zip(self.args) {
            word.copy_from_slice(&arg.to_le_bytes());
        }
        bytes
    }
}

fn interpret(data: &SeccompData) -> u32 {
    let instructions = qualifier_policy().map(super::BpfInsn::to_le_bytes);
    let data = data.to_le_bytes();
    let mut accumulator = 0;
    let mut pc = 0;
    loop {
        let [code_lo, code_hi, jt, jf, k0, k1, k2, k3] = instructions[pc];
        let k = u32::from_le_bytes([k0, k1, k2, k3]);
        pc += 1;
        match u16::from_le_bytes([code_lo, code_hi]) {
            0x20 => {
                let offset = usize::try_from(k).unwrap();
                accumulator = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap());
            }
            0x15 => pc += usize::from(if accumulator == k { jt } else { jf }),
            0x35 => pc += usize::from(if accumulator >= k { jt } else { jf }),
            0x54 => accumulator &= k,
            0x06 => return k,
            code => panic!("unexpected classic BPF opcode {code:#x}"),
        }
    }
}

const KILL: u32 = 0x8000_0000;
const ALLOW: u32 = 0x7fff_0000;
const EPERM: u32 = 0x0005_0001;
const ENOSYS: u32 = 0x0005_0026;

#[test]
fn the_reviewed_program_bytes_match_the_pin() {
    let mut program = qualifier_policy();
    assert_eq!(
        verified_policy_digest(&program),
        Some(QUALIFIER_POLICY_SHA256)
    );
    program[2].k = ALLOW;
    assert_eq!(verified_policy_digest(&program), None);
}

#[test]
fn kvm_run_matches_the_low_request_word_on_every_fd() {
    let mut data = SeccompData::native(16);
    for fd in [0, 7, u64::MAX] {
        data.args[0] = fd;
        for request in [0xae80, 0xffff_ffff_0000_ae80] {
            data.args[1] = request;
            assert_eq!(interpret(&data), KILL, "fd={fd:#x}, request={request:#x}");
        }
    }
    data.args[0] = 0xae80;
    for request in [0xae00, 0x0000_ae80_0000_ae00] {
        data.args[1] = request;
        assert_eq!(interpret(&data), ALLOW);
    }
}

#[test]
fn abi_guard_precedes_other_rules() {
    let mut data = SeccompData::native(0);
    for arch in [0x4000_0003, 0xc000_00b7, 0] {
        data.arch = arch;
        assert_eq!(interpret(&data), KILL);
    }
    for nr in [0x4000_0000, 0x4000_0010, 0x4000_0202, u32::MAX] {
        assert_eq!(interpret(&SeccompData::native(nr)), KILL);
    }
    assert_eq!(interpret(&SeccompData::native(0x3fff_ffff)), ALLOW);
}

#[test]
fn historical_untagged_x32_range_is_killed() {
    for nr in 512..=547 {
        assert_eq!(interpret(&SeccompData::native(nr)), KILL, "syscall {nr}");
    }
    for nr in [511, 548] {
        assert_eq!(interpret(&SeccompData::native(nr)), ALLOW, "syscall {nr}");
    }
}

#[test]
fn fork_and_process_clone_are_refused_and_clone3_requests_fallback() {
    for nr in [57, 58] {
        assert_eq!(interpret(&SeccompData::native(nr)), EPERM);
    }
    assert_eq!(interpret(&SeccompData::native(435)), ENOSYS);

    let mut data = SeccompData::native(56);
    let glibc_pthread_flags = 0x003d_0f00;
    for missing in [0x100, 0x200, 0x400, 0x800, 0x0001_0000] {
        data.args[0] = glibc_pthread_flags & !missing;
        assert_eq!(interpret(&data), EPERM, "missing clone flag {missing:#x}");
    }
    data.args[0] = 0x0001_0f00_0000_0011; // SIGCHLD and no low-word thread flags
    assert_eq!(interpret(&data), EPERM);
    for flags in [0x0001_0f00, glibc_pthread_flags, 0x8000_0000_0001_0f00] {
        data.args[0] = flags;
        assert_eq!(interpret(&data), ALLOW);
    }
}

#[test]
fn ordinary_native_syscalls_are_allowed() {
    for nr in [0, 1, 60, 202, 231] {
        let mut data = SeccompData::native(nr);
        data.args[1] = 0xae80;
        assert_eq!(interpret(&data), ALLOW);
    }
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64"
))]
mod hosted {
    use super::super::{QUALIFIER_POLICY_SHA256, install_qualifier_filter};
    use std::{
        env, fs,
        os::unix::process::{CommandExt, ExitStatusExt},
        path::Path,
        process::{Child, Command, ExitStatus, Stdio},
        thread,
        time::{Duration, Instant},
    };

    const MODE_ENV: &str = "ARX_QUALIFIER_SECCOMP_TEST_MODE";
    const PROBE_ENV: &str = "ARX_QUALIFIER_SECCOMP_TEST_PROBE";

    // The helper keeps raw probe syscalls out of Rust FFI. It only uses an
    // invalid FD and can run on a hosted runner with no KVM device. Disable
    // dumping in the exec'd image before deliberately triggering SIGSYS.
    const PROBE: &str = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stddef.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

static void *run_kvm(void *unused) {
    (void)unused;
    (void)ioctl(-1, 0xae80UL, (void *)0);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 2 || prctl(PR_SET_DUMPABLE, 0UL, 0UL, 0UL, 0UL) != 0) {
        return 10;
    }
    if (strcmp(argv[1], "allowed") == 0) {
        if (ioctl(-1, 0xae00UL, (void *)0) != -1 || errno != EBADF) {
            return 11;
        }
        if (syscall(SYS_clone3, NULL, 0UL) != -1 || errno != ENOSYS) {
            return 12;
        }
        if (prctl(PR_GET_NO_NEW_PRIVS, 0UL, 0UL, 0UL, 0UL) != 1 ||
            prctl(PR_GET_SECCOMP, 0UL, 0UL, 0UL, 0UL) != 2) {
            return 17;
        }
        return 0;
    }
    if (strcmp(argv[1], "run") == 0) {
        run_kvm(NULL);
        return 13;
    }
    if (strcmp(argv[1], "run-from-pthread") == 0) {
        pthread_t thread;
        if (pthread_create(&thread, NULL, run_kvm, NULL) != 0 ||
            pthread_join(thread, NULL) != 0) {
            return 14;
        }
        return 15;
    }
    return 16;
}
"#;

    fn exec_probe(probe: &Path, mode: &str) {
        let error = Command::new(probe).arg(mode).exec();
        panic!("could not exec seccomp probe: {error}");
    }

    fn wait_for_probe(mut child: Child, mode: &str) -> ExitStatus {
        let deadline = Instant::now() + Duration::from_secs(10);
        let failure = loop {
            match child.try_wait() {
                Ok(Some(status)) => return status,
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
                Ok(None) => break "exceeded its 10-second deadline".to_owned(),
                Err(error) => break format!("could not be polled: {error}"),
            }
        };
        let killed = child.kill();
        let reaped = child.wait();
        panic!("seccomp probe {mode} {failure} (kill: {killed:?}, reap: {reaped:?})");
    }

    #[test]
    fn production_filter_survives_exec_and_thread_creation() {
        if let Ok(mode) = env::var(MODE_ENV) {
            let probe = env::var_os(PROBE_ENV).unwrap();
            let probe = Path::new(&probe);
            // Libtest runs this body on a worker. The probe replaces the
            // subprocess and inherits the calling thread's filter at exec.
            assert_eq!(install_qualifier_filter().unwrap(), QUALIFIER_POLICY_SHA256);
            if mode == "run-from-rust-thread" {
                let probe = probe.to_path_buf();
                thread::spawn(move || exec_probe(&probe, "run"))
                    .join()
                    .unwrap();
            } else {
                exec_probe(probe, &mode);
            }
            return;
        }

        let scratch = tempfile::tempdir().unwrap();
        let source = scratch.path().join("probe.c");
        let probe = scratch.path().join("probe");
        fs::write(&source, PROBE).unwrap();
        let build = Command::new("cc")
            .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread"])
            .arg(&source)
            .arg("-o")
            .arg(&probe)
            .output()
            .unwrap();
        assert!(
            build.status.success(),
            "seccomp probe compilation failed: {}",
            String::from_utf8_lossy(&build.stderr)
        );

        let child_test = "vm::linux_kvm_seccomp::tests::hosted::production_filter_survives_exec_and_thread_creation";
        for mode in ["allowed", "run", "run-from-rust-thread", "run-from-pthread"] {
            let child = Command::new(env::current_exe().unwrap())
                .args(["--exact", child_test, "--test-threads=1", "--nocapture"])
                .env(MODE_ENV, mode)
                .env(PROBE_ENV, &probe)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            let status = wait_for_probe(child, mode);
            let observed = (status.code(), status.signal());
            let expected = if mode == "allowed" {
                (Some(0), None)
            } else {
                (None, Some(libc::SIGSYS))
            };
            assert_eq!(observed, expected, "seccomp probe {mode}");
        }
    }
}
