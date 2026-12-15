//! Raw x86-64 Linux syscalls the std-only driver needs, the direct-vector
//! syscall trace, and the item 3 serving-thread inspection.
//!
//! Item 3 (ADR 0101 D2-3): after `READY=1`, every thread of the serving
//! `arxd` is seized and stopped (`PTRACE_SEIZE`, `PTRACE_INTERRUPT`, a
//! confirmed `PTRACE_EVENT_STOP`), the thread census is reread while all are
//! stopped, and each thread's own status and seccomp filter are read with a
//! bounded, length-first `PTRACE_SECCOMP_GET_FILTER`. The host hashes the raw
//! instructions. The tracer is this unfiltered root driver; the host requires
//! its own `Seccomp: 0` and `CAP_SYS_ADMIN` from `tracer_self`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::{absent, fail, jobj, jopt};

#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn syscall4(nr: usize, a: usize, b: usize, c: usize, d: usize) -> isize {
    let ret: isize;
    // SAFETY: the caller passes a valid syscall number and arguments.
    unsafe {
        std::arch::asm!(
            "syscall",
            inlateout("rax") nr as isize => ret,
            in("rdi") a, in("rsi") b, in("rdx") c, in("r10") d,
            lateout("rcx") _, lateout("r11") _,
            options(nostack),
        );
    }
    ret
}

pub(crate) const SYS_READ: usize = 0;
pub(crate) const SYS_CLOSE: usize = 3;
pub(crate) const SYS_POLL: usize = 7;
pub(crate) const SYS_RT_SIGPROCMASK: usize = 14;
const SYS_WAIT4: usize = 61;
const SYS_KILL: usize = 62;
const SYS_PTRACE: usize = 101;
pub(crate) const SYS_SETUID: usize = 105;
pub(crate) const SYS_SETGID: usize = 106;
pub(crate) const SYS_SETGROUPS: usize = 116;
pub(crate) const SYS_PRCTL: usize = 157;
const SYS_CLOCK_GETTIME: usize = 228;
pub(crate) const SYS_INOTIFY_ADD_WATCH: usize = 254;
pub(crate) const SYS_SIGNALFD4: usize = 289;
pub(crate) const SYS_INOTIFY_INIT1: usize = 294;
const PTRACE_TRACEME: usize = 0;
const PTRACE_GETREGS: usize = 12;
pub(crate) const PTRACE_SYSCALL: usize = 24;
pub(crate) const PTRACE_DETACH: usize = 17;
const PTRACE_SETOPTIONS: usize = 0x4200;
pub(crate) const PTRACE_GETEVENTMSG: usize = 0x4201;
const PTRACE_SEIZE: usize = 0x4206;
pub(crate) const PTRACE_INTERRUPT: usize = 0x4207;
const PTRACE_SECCOMP_GET_FILTER: usize = 0x420c;
pub(crate) const PTRACE_GET_SYSCALL_INFO: usize = 0x420e;
const PTRACE_O_TRACESYSGOOD: usize = 1;
pub(crate) const PTRACE_O_TRACECLONE: usize = 8;
const PTRACE_O_EXITKILL: usize = 0x10_0000;
pub(crate) const PTRACE_EVENT_CLONE: i32 = 3;
pub(crate) const PTRACE_EVENT_STOP: i32 = 128;
const PR_GET_SECUREBITS: usize = 27;
pub(crate) const PR_SET_NO_NEW_PRIVS: usize = 38;
const WNOHANG: usize = 1;
const WALL: usize = 0x4000_0000;
pub(crate) const SIGTRAP: i32 = 5;
const SIGKILL: usize = 9;
const ECHILD: isize = -10;
pub(crate) const ESRCH: isize = -3;
/// The most filter instructions a length-first read accepts.
const FILTER_MAX: usize = 26;
/// The most threads a census accepts.
const THREADS_MAX: usize = 256;

pub(crate) fn wait4(pid: i32) -> io::Result<i32> {
    let mut status: i32 = 0;
    loop {
        // SAFETY: wait4 writes one int to `status`.
        let r = unsafe { syscall4(SYS_WAIT4, pid as usize, (&raw mut status) as usize, WALL, 0) };
        if r == pid as isize {
            return Ok(status);
        }
        if r != -4 {
            return Err(io::Error::from_raw_os_error(-r as i32));
        }
    }
}

/// One pending child or tracee event, without blocking.
pub(crate) fn wait_any() -> io::Result<Option<(i32, i32)>> {
    let mut status: i32 = 0;
    loop {
        // SAFETY: wait4 writes one int to `status`.
        let r = unsafe {
            syscall4(
                SYS_WAIT4,
                usize::MAX, // -1: any child or tracee
                (&raw mut status) as usize,
                WALL | WNOHANG,
                0,
            )
        };
        match r {
            0 | ECHILD => return Ok(None),
            -4 => continue,
            r if r > 0 => return Ok(Some((r as i32, status))),
            _ => return fail("wait4"),
        }
    }
}

pub(crate) fn ptrace(request: usize, pid: i32, addr: usize, data: usize) -> isize {
    // SAFETY: the requests used here read registers, syscall information or
    // filter instructions into a caller buffer of the stated size, or only
    // attach, stop, resume or detach a tracee.
    unsafe { syscall4(SYS_PTRACE, request, pid as usize, addr, data) }
}

/// `CLOCK_MONOTONIC` in microseconds, PID 1's `*TimestampMonotonic` clock.
pub(crate) fn monotonic_us() -> io::Result<u64> {
    let mut ts = [0i64; 2];
    // SAFETY: clock_gettime writes one timespec.
    let r = unsafe { syscall4(SYS_CLOCK_GETTIME, 1, (&raw mut ts) as usize, 0, 0) };
    if r != 0 || ts[0] < 0 || ts[1] < 0 {
        return fail("clock");
    }
    Ok(ts[0] as u64 * 1_000_000 + ts[1] as u64 / 1_000)
}

pub(crate) fn exited(status: i32) -> bool {
    status & 0x7f != 0x7f
}

/// Bounded `Key:\tvalue` fields of one procfs status file.
pub(crate) fn status_fields(path: &str) -> io::Result<BTreeMap<String, String>> {
    let mut text = String::new();
    fs::File::open(path)?
        .take(64 * 1024 + 1)
        .read_to_string(&mut text)?;
    if text.len() > 64 * 1024 {
        return fail("status size");
    }
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        if let Some((key, value)) = line.split_once(':') {
            fields.insert(key.to_string(), value.trim().to_string());
        }
    }
    Ok(fields)
}

/// A required decimal status field; a missing field fails closed.
pub(crate) fn decimal(fields: &BTreeMap<String, String>, key: &str) -> io::Result<i64> {
    fields
        .get(key)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| io::Error::other("status field"))
}

/// A required hexadecimal capability set.
pub(crate) fn capset(fields: &BTreeMap<String, String>, key: &str) -> io::Result<u64> {
    fields
        .get(key)
        .filter(|v| v.len() == 16)
        .and_then(|v| u64::from_str_radix(v, 16).ok())
        .ok_or_else(|| io::Error::other("capability field"))
}

/// What a traced child did between `execve` and its exit.
pub(crate) struct Trace {
    pub(crate) exit: Option<i32>,
    pub(crate) signal: Option<i32>,
    pub(crate) count: u32,
    pub(crate) distinct: BTreeSet<u64>,
    pub(crate) last: Option<u64>,
    pub(crate) exit_group_arg: Option<u64>,
}

#[derive(Clone, Copy)]
pub(crate) enum Envp {
    Empty,
    One(&'static str),
    Inherit,
    InheritPlus(&'static str),
}

pub(crate) fn traced(path: &str, argv0: &str, args: &[&str], envp: Envp) -> io::Result<Trace> {
    let mut command = Command::new(path);
    command.arg0(argv0).args(args).env_clear();
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut pairs: Vec<(std::ffi::OsString, std::ffi::OsString)> = Vec::new();
    if let Envp::Inherit | Envp::InheritPlus(_) = envp {
        pairs.extend(std::env::vars_os());
    }
    if let Envp::One(pair) | Envp::InheritPlus(pair) = envp {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        pairs.push((k.into(), v.into()));
    }
    command.envs(pairs);
    // SAFETY: the closure only issues one async-signal-safe raw syscall.
    unsafe {
        command.pre_exec(|| {
            if syscall4(SYS_PTRACE, PTRACE_TRACEME, 0, 0, 0) < 0 {
                return Err(io::Error::other("traceme"));
            }
            Ok(())
        });
    }
    let child = command.spawn()?;
    let pid = child.id() as i32;
    // The tracer reaps the child itself; never call Child::wait.
    std::mem::forget(child);
    let mut trace = Trace {
        exit: None,
        signal: None,
        count: 0,
        distinct: BTreeSet::new(),
        last: None,
        exit_group_arg: None,
    };
    let status = wait4(pid)?;
    if status & 0x7f != 0x7f || (status >> 8) & 0xff != SIGTRAP {
        return fail("exec stop");
    }
    if ptrace(
        PTRACE_SETOPTIONS,
        pid,
        0,
        PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL,
    ) < 0
    {
        return fail("setoptions");
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut entering = true;
    let mut resume_signal = 0usize;
    loop {
        if ptrace(PTRACE_SYSCALL, pid, 0, resume_signal) < 0 {
            return fail("ptrace resume");
        }
        resume_signal = 0;
        let status = wait4(pid)?;
        if status & 0x7f == 0 {
            trace.exit = Some((status >> 8) & 0xff);
            return Ok(trace);
        }
        if status & 0x7f != 0x7f {
            trace.signal = Some(status & 0x7f);
            return Ok(trace);
        }
        let stop = (status >> 8) & 0xff;
        if stop == SIGTRAP | 0x80 {
            if entering {
                let mut regs = [0u64; 27];
                if ptrace(PTRACE_GETREGS, pid, 0, regs.as_mut_ptr() as usize) < 0 {
                    return fail("getregs");
                }
                let (nr, rdi) = (regs[15], regs[14]);
                trace.count += 1;
                if trace.distinct.len() < 256 {
                    trace.distinct.insert(nr);
                }
                trace.last = Some(nr);
                if nr == 231 {
                    trace.exit_group_arg = Some(rdi);
                }
            }
            entering = !entering;
        } else {
            resume_signal = stop as usize;
        }
        if trace.count > 200_000 || Instant::now() > deadline {
            // SAFETY: kill takes only integers.
            unsafe { syscall4(SYS_KILL, pid as usize, SIGKILL, 0, 0) };
        }
    }
}

// ---------------------------------------------------------------------------
// Seizing every thread of a running process.

/// The sorted thread IDs of `pid`, from `/proc/<pid>/task`.
pub(crate) fn tids(pid: u64) -> io::Result<Vec<i32>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(format!("/proc/{pid}/task"))? {
        let name = entry?.file_name();
        let tid = name
            .to_str()
            .and_then(|s| s.parse::<i32>().ok())
            .filter(|tid| *tid > 0)
            .ok_or_else(|| io::Error::other("tid"))?;
        out.push(tid);
        if out.len() > THREADS_MAX {
            return fail("threads");
        }
    }
    out.sort_unstable();
    Ok(out)
}

fn detach_all(tids: &[i32]) -> io::Result<()> {
    let mut ok = true;
    for &tid in tids {
        ok &= ptrace(PTRACE_DETACH, tid, 0, 0) == 0;
    }
    if !ok {
        return fail("detach");
    }
    Ok(())
}

/// Seize and stop every thread of `pid`, each with a confirmed
/// `PTRACE_EVENT_STOP`, with a census that did not change while all were
/// stopped. Returns (threads, attempts). A thread that started or ended
/// during the attach retries the whole census, at most three times.
pub(crate) fn seize_stopped(pid: u64, options: usize) -> io::Result<(Vec<i32>, u32)> {
    seize_with(pid, options, tids, ptrace, wait4)
}

fn seize_with(
    pid: u64,
    options: usize,
    mut census: impl FnMut(u64) -> io::Result<Vec<i32>>,
    mut trace: impl FnMut(usize, i32, usize, usize) -> isize,
    mut wait: impl FnMut(i32) -> io::Result<i32>,
) -> io::Result<(Vec<i32>, u32)> {
    for attempt in 1..=3 {
        let before = census(pid)?;
        if pid <= 1 || !before.contains(&(pid as i32)) {
            return fail("main thread");
        }
        let mut seized = Vec::new();
        let mut ok = true;
        for &tid in &before {
            // Arm TRACECLONE only after a stable stop. Otherwise a clone
            // event can leave an inherited tracee outside our cleanup list.
            if trace(PTRACE_SEIZE, tid, 0, 0) < 0 {
                ok = false;
                break;
            }
            seized.push(tid);
            if trace(PTRACE_INTERRUPT, tid, 0, 0) < 0 {
                ok = false;
                // Retry the interrupt for cleanup. A dying task may already
                // be gone, in which case wait returns exit status or ECHILD.
                trace(PTRACE_INTERRUPT, tid, 0, 0);
                break;
            }
        }
        let mut stopped = Vec::new();
        let mut cleanup_ok = true;
        for tid in seized {
            match wait(tid) {
                Ok(status) if !exited(status) => {
                    let event = status >> 16;
                    let signal = (status >> 8) & 0xff;
                    ok &= event == PTRACE_EVENT_STOP && signal == SIGTRAP;
                    stopped.push((tid, if event == 0 { signal as usize } else { 0 }));
                }
                Ok(_) => ok = false,
                Err(error) => {
                    ok = false;
                    cleanup_ok &= error.raw_os_error() == Some(-ECHILD as i32);
                }
            }
        }
        if ok
            && census(pid).is_ok_and(|after| after == before)
            && (options == 0
                || before
                    .iter()
                    .all(|&tid| trace(PTRACE_SETOPTIONS, tid, 0, options) == 0))
        {
            return Ok((before, attempt));
        }
        for (tid, signal) in stopped {
            // A waited task can still die from SIGKILL before detach.
            cleanup_ok &= matches!(trace(PTRACE_DETACH, tid, 0, signal), 0 | ESRCH);
        }
        if !cleanup_ok {
            return fail("seize cleanup");
        }
    }
    fail("unstable thread census")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const STOP: i32 = PTRACE_EVENT_STOP << 16 | SIGTRAP << 8 | 0x7f;

    #[test]
    fn partial_attach_drains_stops_before_retry() {
        for failure in [PTRACE_SEIZE, PTRACE_INTERRUPT] {
            let mut failed = false;
            let mut detached = Vec::new();
            let waited = RefCell::new(Vec::new());
            let result = seize_with(
                10,
                PTRACE_O_TRACECLONE,
                |_| Ok(vec![10, 11, 12]),
                |request, tid, _, data| {
                    if request == PTRACE_SEIZE {
                        assert_eq!(data, 0);
                    }
                    if request == failure && tid == 12 && !failed {
                        failed = true;
                        return ESRCH;
                    }
                    if request == PTRACE_DETACH {
                        assert_eq!(
                            waited.borrow().len(),
                            if failure == PTRACE_SEIZE { 2 } else { 3 }
                        );
                        detached.push((tid, data));
                        if tid == 10 {
                            return ESRCH;
                        }
                    }
                    if request == PTRACE_SETOPTIONS {
                        assert_eq!(data, PTRACE_O_TRACECLONE);
                        assert_eq!(detached, [(10, 0), (11, 15)]);
                    }
                    0
                },
                |tid| {
                    let mut seen = waited.borrow_mut();
                    let first = !seen.contains(&tid);
                    seen.push(tid);
                    match (tid, first) {
                        (11, true) => Ok(15 << 8 | 0x7f),
                        (12, true) if failure == PTRACE_INTERRUPT => {
                            Err(io::Error::from_raw_os_error(-ECHILD as i32))
                        }
                        _ => Ok(STOP),
                    }
                },
            );
            assert_eq!(result.unwrap(), (vec![10, 11, 12], 2));
            assert_eq!(detached, [(10, 0), (11, 15)]);
        }
    }

    #[test]
    fn unexpected_stop_does_not_strand_later_threads() {
        let mut detached = Vec::new();
        let mut statuses = [10 << 8 | 0x7f, 0, STOP, STOP, STOP, STOP].into_iter();
        let result = seize_with(
            10,
            0,
            |_| Ok(vec![10, 11, 12]),
            |request, tid, _, data| {
                if request == PTRACE_DETACH {
                    detached.push((tid, data));
                }
                0
            },
            |_| Ok(statuses.next().unwrap()),
        );
        assert_eq!(result.unwrap().1, 2);
        assert_eq!(detached, [(10, 10), (12, 0)]);
        assert!(statuses.next().is_none());
    }
}

/// Item 3 evidence for every thread of the serving `arxd` main process.
pub(crate) fn serving(pid: u64) -> io::Result<String> {
    let (threads, attempts) = seize_stopped(pid, 0)?;
    let result = (|| -> io::Result<Vec<String>> {
        let mut rows = Vec::new();
        for &tid in &threads {
            let s = status_fields(&format!("/proc/{pid}/task/{tid}/status"))?;
            // Length first: a NULL buffer returns the instruction count. Read
            // only a bounded, confirmed count into a buffer of that size.
            let len = ptrace(PTRACE_SECCOMP_GET_FILTER, tid, 0, 0);
            let mut hex = String::new();
            if len == FILTER_MAX as isize {
                let mut buf = [0u64; FILTER_MAX];
                let got = ptrace(PTRACE_SECCOMP_GET_FILTER, tid, 0, buf.as_mut_ptr() as usize);
                if got != len {
                    return fail("filter read");
                }
                for insn in &buf[..len as usize] {
                    for b in insn.to_le_bytes() {
                        hex.push_str(&format!("{b:02x}"));
                    }
                }
            }
            let next = ptrace(PTRACE_SECCOMP_GET_FILTER, tid, 1, 0);
            rows.push(jobj(&[
                ("tid", tid.to_string()),
                ("seccomp", decimal(&s, "Seccomp")?.to_string()),
                ("filters", decimal(&s, "Seccomp_filters")?.to_string()),
                ("nnp", decimal(&s, "NoNewPrivs")?.to_string()),
                ("cap_inh", capset(&s, "CapInh")?.to_string()),
                ("cap_prm", capset(&s, "CapPrm")?.to_string()),
                ("cap_eff", capset(&s, "CapEff")?.to_string()),
                ("cap_bnd", capset(&s, "CapBnd")?.to_string()),
                ("cap_amb", capset(&s, "CapAmb")?.to_string()),
                ("filter_len", len.to_string()),
                ("filter", crate::js(&hex)),
                ("next", next.to_string()),
            ]));
        }
        if tids(pid)? != threads {
            return fail("thread census changed");
        }
        Ok(rows)
    })();
    detach_all(&threads)?;
    let rows = result?;
    let after = tids(pid)?;
    let list = |v: &[i32]| {
        format!(
            "[{}]",
            v.iter().map(i32::to_string).collect::<Vec<_>>().join(",")
        )
    };
    Ok(jobj(&[
        ("attempts", attempts.to_string()),
        ("census", list(&threads)),
        ("census_after", list(&after)),
        ("threads", format!("[{}]", rows.join(","))),
    ]))
}

/// The driver's own tracer and kernel-feature evidence. The host requires
/// an unfiltered tracer with `CAP_SYS_ADMIN`, zero own securebits, and both
/// `CONFIG_SECCOMP_FILTER` (`seccomp/actions_avail`) and
/// `CONFIG_CHECKPOINT_RESTORE` (`ns_last_pid`), whose absence fails closed.
pub(crate) fn tracer_self() -> io::Result<String> {
    let s = status_fields("/proc/self/status")?;
    let required = (1 << 21) | (1 << 19);
    if decimal(&s, "Seccomp")? != 0 || capset(&s, "CapEff")? & required != required {
        return fail("tracer capabilities");
    }
    // SAFETY: prctl(PR_GET_SECUREBITS) takes and returns only integers.
    let securebits = unsafe { syscall4(SYS_PRCTL, PR_GET_SECUREBITS, 0, 0, 0) };
    let scope = match absent(fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope"))? {
        Some(text) => Some(
            text.trim()
                .parse::<i64>()
                .map_err(|_| io::Error::other("ptrace_scope"))?,
        ),
        None => None,
    };
    let present = |path: &str| -> io::Result<bool> { Ok(absent(fs::metadata(path))?.is_some()) };
    Ok(jobj(&[
        ("seccomp", decimal(&s, "Seccomp")?.to_string()),
        ("nnp", decimal(&s, "NoNewPrivs")?.to_string()),
        ("cap_eff", capset(&s, "CapEff")?.to_string()),
        ("securebits", securebits.to_string()),
        ("ptrace_scope", jopt(scope.map(|v| v.to_string()))),
        (
            "seccomp_filter",
            present("/proc/sys/kernel/seccomp/actions_avail")?.to_string(),
        ),
        (
            "checkpoint_restore",
            present("/proc/sys/kernel/ns_last_pid")?.to_string(),
        ),
    ]))
}
