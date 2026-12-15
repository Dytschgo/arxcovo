//! Linux sizing runner negative control. Exercise the actual ptrace dump
//! against a filtered child after exec and thread creation. No host elevation.
//! The ordinary runner must get EACCES, never credit for guest filter bytes.

use super::sys::{self, PR_SET_NO_NEW_PRIVS, SYS_PRCTL, syscall4};
use std::io::{self, BufRead, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

#[test]
fn filtered_child() {
    if std::env::var_os("ARX_FILTER_CHILD").is_none() {
        return;
    }
    std::thread::spawn(|| {
        let fields = sys::status_fields("/proc/thread-self/status").unwrap();
        assert_eq!(sys::decimal(&fields, "Seccomp").unwrap(), 2);
        assert_eq!(sys::decimal(&fields, "NoNewPrivs").unwrap(), 1);
        println!("FILTER_CHILD_READY");
        io::stdout().flush().unwrap();
        let mut end = String::new();
        io::stdin().read_line(&mut end).unwrap();
    })
    .join()
    .unwrap();
}

#[test]
fn unprivileged_reader_cannot_claim_a_dump() {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", "filter_test::filtered_child", "--nocapture"])
        .env_clear()
        .env("ARX_FILTER_CHILD", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    // SAFETY: in the child only, set NNP and install one classic BPF
    // RET ALLOW instruction. The aligned program and instruction live
    // through the syscall, and no allocation occurs after fork.
    unsafe {
        command.pre_exec(|| {
            let allow = 0x7fff_0000_0000_0006u64;
            let prog = [1usize, (&raw const allow) as usize];
            if syscall4(SYS_PRCTL, PR_SET_NO_NEW_PRIVS, 1, 0, 0) != 0
                || syscall4(317, 1, 0, prog.as_ptr() as usize, 0) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();
    let mut reader = io::BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    while !line.contains("FILTER_CHILD_READY") {
        assert_ne!(reader.read_line(&mut line).unwrap(), 0);
    }
    let observed = sys::serving(u64::from(child.id())).unwrap();
    drop(child.stdin.take());
    assert!(child.wait().unwrap().success());
    let threads = observed.matches("\"tid\":").count();
    assert!(threads >= 2);
    assert_eq!(observed.matches("\"filter_len\":-13,").count(), threads);
    assert_eq!(observed.matches("\"filter\":\"\"").count(), threads);
}
