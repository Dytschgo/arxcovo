//! Outside observers that run while the driver polls one activation.
//!
//! PID 1 creates the preserved runtime parent for the driver before any
//! start job. Watch the directory itself, so even a create/unlink between
//! two polls is seen. Loss of the watch invalidates the observation.
//!
//! For disagreement, follow the lookup's accepted socket. At accept exit
//! the lookup is stopped and cannot have replied. Attach to the daemon
//! PID reported by PID 1 then, and observe the complete reply and EOF on
//! the same receiving thread and descriptor. No payload or credential leaves
//! the guest. The tracer never changes registers, arguments or results.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant};

use crate::sys::{
    ESRCH, PTRACE_DETACH, PTRACE_EVENT_CLONE, PTRACE_GET_SYSCALL_INFO, PTRACE_GETEVENTMSG,
    PTRACE_INTERRUPT, PTRACE_O_TRACECLONE, PTRACE_SYSCALL, SIGTRAP, SYS_CLOSE,
    SYS_INOTIFY_ADD_WATCH, SYS_INOTIFY_INIT1, SYS_POLL, SYS_READ, SYS_RT_SIGPROCMASK,
    SYS_SIGNALFD4, decimal, exited, monotonic_us, ptrace, seize_stopped, status_fields, syscall4,
    wait_any,
};
use crate::{Bus, RUNTIME, fail, jobj};

const NONBLOCK_CLOEXEC: usize = 0o4000 | 0o2_000_000;
const IN_MOVED_TO: usize = 0x80;
const IN_CREATE: usize = 0x100;
const IN_Q_OVERFLOW: u32 = 0x4000;
const WATCH_LOST: u32 = 0x400 | 0x800 | 0x2000 | 0x8000;
const EAGAIN: isize = -11;
const EINTR: isize = -4;
const POLLIN: u64 = 1;
const SIGCHLD_MASK: u64 = 1 << (17 - 1);
const SIG_BLOCK: usize = 0;
const SIG_UNBLOCK: usize = 1;
const PTRACE_O_TRACESYSGOOD: usize = 1;
/// The most connections one witness records; more fails closed.
const CONNECTIONS_MAX: usize = 1;
// MSG_CMSG_CLOEXEC | MSG_DONTWAIT from transport_uapi::receive.
const RECEIVE_FLAGS: u64 = 0x4000_0040;
const CHANGED_REPLY_BYTES: i64 = 224;

pub(crate) struct Watcher {
    fd: i32,
    dir: i32,
    pub(crate) published: bool,
    pub(crate) broken: bool,
}

impl Watcher {
    pub(crate) fn arm() -> io::Result<Watcher> {
        // SAFETY: inotify_init1 takes only flags.
        let fd = unsafe { syscall4(SYS_INOTIFY_INIT1, NONBLOCK_CLOEXEC, 0, 0, 0) };
        if fd < 0 {
            return fail("inotify");
        }
        let mut watcher = Watcher {
            fd: fd as i32,
            dir: -1,
            published: false,
            broken: false,
        };
        let dir = fs::symlink_metadata(RUNTIME)?;
        if !dir.is_dir() || dir.uid() != 0 || dir.gid() != 0 || dir.mode() & 0o7777 != 0o755 {
            return fail("runtime owner");
        }
        watcher.dir = watcher.add(b"/run/arxcovo\0")?;
        if fs::read_dir(RUNTIME)?.next().is_some() {
            return fail("runtime not empty");
        }
        Ok(watcher)
    }

    fn add(&self, path: &[u8]) -> io::Result<i32> {
        // SAFETY: `path` is NUL-terminated and outlives the call.
        let wd = unsafe {
            syscall4(
                SYS_INOTIFY_ADD_WATCH,
                self.fd as usize,
                path.as_ptr() as usize,
                IN_CREATE | IN_MOVED_TO | 0x400 | 0x800,
                0,
            )
        };
        if wd < 0 {
            return fail("inotify watch");
        }
        Ok(wd as i32)
    }

    pub(crate) fn fd(&self) -> i32 {
        self.fd
    }

    pub(crate) fn drain(&mut self) -> io::Result<()> {
        let mut buf = [0u8; 4096];
        loop {
            // SAFETY: read writes at most `buf.len()` bytes into `buf`.
            let n = unsafe {
                syscall4(
                    SYS_READ,
                    self.fd as usize,
                    buf.as_mut_ptr() as usize,
                    buf.len(),
                    0,
                )
            };
            if n == EAGAIN {
                return Ok(());
            }
            if n == EINTR {
                continue;
            }
            if n <= 0 {
                return fail("inotify read");
            }
            let n = n as usize;
            let mut p = 0;
            while p + 16 <= n {
                let word = |at: usize| u32::from_le_bytes(buf[at..at + 4].try_into().unwrap());
                let (wd, mask, len) = (word(p) as i32, word(p + 4), word(p + 12) as usize);
                if p + 16 + len > n {
                    return fail("inotify event");
                }
                p += 16 + len;
                if wd != self.dir || mask & (IN_Q_OVERFLOW | WATCH_LOST) != 0 {
                    self.broken = true;
                } else if mask & (IN_CREATE | IN_MOVED_TO) as u32 != 0 {
                    self.published = true;
                }
            }
            if p != n {
                return fail("truncated event");
            }
        }
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        // SAFETY: closes this watcher's own descriptor once.
        unsafe { syscall4(SYS_CLOSE, self.fd as usize, 0, 0, 0) };
    }
}

#[derive(Default)]
struct Connection {
    fd: u64,
    accepted: u64,
    recv: u64,
    recv_calls: u64,
    sent: u64,
    send_calls: u64,
    send_entered: bool,
    sent_at: u64,
    shutdown_at: u64,
    closed_at: u64,
    request_eof: u64,
    client_tid: i32,
    client_fd: u64,
    pending_reply: Option<(i32, u64, u64)>, // tid, fd, receive time before SO_COOKIE
    received: u64,
    received_at: u64,
    eof_at: u64,
    rechecks: u64,
    client_closed_at: u64,
}

#[cfg_attr(test, derive(Default))]
pub(crate) struct Witness {
    pid: i32,
    candidate: u64,
    clients: BTreeSet<i32>,
    leader_exiting: bool,
    exiting_siblings: BTreeSet<i32>,
    client_teardown_esrch: u64,
    signals: i32,
    census: Vec<i32>,
    attempts: u32,
    /// Each traced thread and the syscall entry it is inside, if any.
    threads: BTreeMap<i32, Option<[u64; 4]>>,
    seen: usize,
    connections: Vec<Connection>,
    open: BTreeMap<u64, usize>,
    stops: u64,
    unknown: u64,
    lost: bool,
    overflow: bool,
}

fn sigmask(how: usize) -> io::Result<()> {
    let mask = SIGCHLD_MASK;
    // SAFETY: rt_sigprocmask reads one 8-byte mask.
    if unsafe { syscall4(SYS_RT_SIGPROCMASK, how, (&raw const mask) as usize, 0, 8) } != 0 {
        return fail("sigprocmask");
    }
    Ok(())
}

impl Witness {
    /// Seize every thread of the lookup's main process `pid` and resume each
    /// under syscall tracing. SIGCHLD is blocked and read from a signalfd, so
    /// the driver wakes on every tracee stop without polling.
    pub(crate) fn attach(pid: u64) -> io::Result<Witness> {
        sigmask(SIG_BLOCK)?;
        let mask = SIGCHLD_MASK;
        // SAFETY: signalfd4 reads one 8-byte mask.
        let signals = unsafe {
            syscall4(
                SYS_SIGNALFD4,
                usize::MAX,
                (&raw const mask) as usize,
                8,
                NONBLOCK_CLOEXEC,
            )
        };
        if signals < 0 {
            sigmask(SIG_UNBLOCK)?;
            return fail("signalfd");
        }
        let (census, attempts) = seize_stopped(pid, PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACECLONE)?;
        let mut witness = Witness {
            pid: pid as i32,
            candidate: 0,
            clients: BTreeSet::new(),
            leader_exiting: false,
            exiting_siblings: BTreeSet::new(),
            client_teardown_esrch: 0,
            signals: signals as i32,
            census: census.clone(),
            attempts,
            threads: census.iter().map(|&tid| (tid, None)).collect(),
            seen: census.len(),
            connections: Vec::new(),
            open: BTreeMap::new(),
            stops: 0,
            unknown: 0,
            lost: false,
            overflow: false,
        };
        for &tid in &census {
            if ptrace(PTRACE_SYSCALL, tid, 0, 0) < 0 {
                witness.unknown += 1;
            }
        }
        Ok(witness)
    }

    pub(crate) fn fd(&self) -> i32 {
        self.signals
    }

    pub(crate) fn clear(&mut self) {
        let mut buf = [0u8; 128 * 8];
        // SAFETY: read writes at most `buf.len()` bytes; the fd is nonblocking.
        while unsafe {
            syscall4(
                SYS_READ,
                self.signals as usize,
                buf.as_mut_ptr() as usize,
                buf.len(),
                0,
            )
        } > 0
        {}
    }

    pub(crate) fn drain(&mut self) -> io::Result<()> {
        for _ in 0..100_000 {
            let Some((tid, status)) = wait_any()? else {
                return Ok(());
            };
            self.event(tid, status, false, ptrace)?;
        }
        Ok(())
    }

    // A clone's first stop can arrive before its parent's CLONE event.
    // Never infer "lookup" from absence in clients.
    fn register_stop(
        &mut self,
        tid: i32,
        group: impl FnOnce() -> io::Result<i64>,
    ) -> io::Result<()> {
        if self.threads.contains_key(&tid) {
            return Ok(());
        }
        let tgid = group()?;
        if self.candidate > 1 && tgid == self.candidate as i64 {
            self.clients.insert(tid);
        } else if tgid != i64::from(self.pid) {
            return fail("unexpected tracee");
        }
        self.threads.insert(tid, None);
        self.seen += 1;
        Ok(())
    }

    // exit_group can kill a sibling after its stop was queued. ESRCH alone
    // proves nothing: keep tracing it until wait confirms the group status.
    fn defer_teardown(&mut self, tid: i32, result: isize, detaching: bool) -> bool {
        if result == ESRCH
            && !detaching
            && self.leader_exiting
            && u64::try_from(tid) != Ok(self.candidate)
            && self.clients.contains(&tid)
            && self.connections.first().is_some_and(|c| {
                c.received == CHANGED_REPLY_BYTES as u64
                    && c.eof_at > 0
                    && c.rechecks >= 2
                    && c.client_closed_at > 0
            })
            && self.exiting_siblings.insert(tid)
        {
            self.client_teardown_esrch += 1;
            return true;
        }
        false
    }

    /// Handle one stop and resume (or, when `detaching`, detach) the thread.
    fn event(
        &mut self,
        tid: i32,
        status: i32,
        detaching: bool,
        mut trace: impl FnMut(usize, i32, usize, usize) -> isize,
    ) -> io::Result<()> {
        if exited(status) {
            if (self.exiting_siblings.remove(&tid)
                || self.leader_exiting && u64::try_from(tid) == Ok(self.candidate))
                && status != 0x300
            {
                self.unknown += 1;
            }
            self.threads.remove(&tid);
            self.clients.remove(&tid);
            if tid == self.pid {
                self.lost = true;
            }
            return Ok(());
        }
        if self.exiting_siblings.contains(&tid) {
            self.unknown += 1;
        }
        self.register_stop(tid, || {
            let fields = status_fields(&format!("/proc/{tid}/status"))?;
            decimal(&fields, "Tgid")
        })?;
        let (stop, event) = ((status >> 8) & 0xff, status >> 16);
        let mut inject = 0;
        if stop == SIGTRAP | 0x80 {
            let mut info = [0u64; 12];
            let got = trace(
                PTRACE_GET_SYSCALL_INFO,
                tid,
                std::mem::size_of_val(&info),
                info.as_mut_ptr() as usize,
            );
            self.stops += 1;
            if self.defer_teardown(tid, got, detaching) {
                return Ok(());
            }
            self.record_syscall(tid, got, &info)?;
        } else if event == PTRACE_EVENT_CLONE {
            let mut child = 0u64;
            let result = trace(PTRACE_GETEVENTMSG, tid, 0, (&raw mut child) as usize);
            if self.defer_teardown(tid, result, detaching) {
                return Ok(());
            }
            if result == 0 {
                let child = child as i32;
                if self.clients.contains(&tid) {
                    self.clients.insert(child);
                }
                if !self.threads.contains_key(&child) {
                    self.threads.insert(child, None);
                    self.seen += 1;
                }
                if detaching && trace(PTRACE_INTERRUPT, child, 0, 0) < 0 {
                    self.unknown += 1;
                }
            } else {
                self.unknown += 1;
            }
        } else if event == 0 {
            // A signal-delivery stop: deliver the signal unchanged.
            inject = stop as usize;
        }
        let request = if detaching {
            PTRACE_DETACH
        } else {
            PTRACE_SYSCALL
        };
        let result = trace(request, tid, 0, inject);
        if result < 0 && !self.defer_teardown(tid, result, detaching) {
            self.unknown += 1;
        }
        if detaching {
            self.threads.remove(&tid);
        }
        Ok(())
    }

    fn record_syscall(&mut self, tid: i32, got: isize, info: &[u64; 12]) -> io::Result<()> {
        if got < 33 || info[0] >> 32 != 0xc000_003e {
            self.unknown += 1;
            return Ok(());
        }
        let slot = self.threads.entry(tid).or_insert(None);
        match info[0] & 0xff {
            1 if got >= 80 => {
                *slot = Some([info[3], info[4], info[5], info[6]]);
                if u64::try_from(tid) == Ok(self.candidate) && info[3] == 231 && info[4] == 3 {
                    self.leader_exiting = true;
                }
                // The receive exit can be reaped before the send exit. Only
                // sendto entry necessarily precedes delivery of the reply.
                if info[3] == 44 && !self.clients.contains(&tid) {
                    if let Some(&i) = self.open.get(&info[4]) {
                        self.connections[i].send_entered = true;
                    }
                }
            }
            2 if got >= 33 => {
                if let Some(entry) = slot.take() {
                    if self.clients.contains(&tid) {
                        self.client_exit(tid, entry, info[3] as i64)?;
                    } else {
                        self.exit(entry, info[3] as i64)?;
                    }
                }
            }
            _ => self.unknown += 1,
        }
        Ok(())
    }

    fn attach_candidate(&mut self) -> io::Result<()> {
        let pid = Bus::connect()?.service("MainPID")?.u()?;
        if pid <= 1 || pid == self.pid as u64 || self.candidate != 0 {
            return fail("candidate pid");
        }
        let (threads, _) = seize_stopped(pid, PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACECLONE)?;
        self.candidate = pid;
        for tid in threads {
            self.clients.insert(tid);
            self.threads.insert(tid, None);
            self.seen += 1;
            if ptrace(PTRACE_SYSCALL, tid, 0, 0) < 0 {
                return fail("candidate resume");
            }
        }
        Ok(())
    }

    fn client_exit(
        &mut self,
        tid: i32,
        [nr, fd, option, flags]: [u64; 4],
        ret: i64,
    ) -> io::Result<()> {
        let c = &mut self.connections[0];
        let reply =
            nr == 47 && flags == RECEIVE_FLAGS && c.send_entered && ret == CHANGED_REPLY_BYTES;
        // Attach can miss the opening SO_COOKIE while the daemon is in poll.
        // Keep a provisional receive until packet's closing check. Manager
        // bus frames can match the flags and length but never sample SO_COOKIE.
        if c.client_tid == 0 {
            if nr == 55 && option == 1 && flags == 57 && ret == 0 {
                c.client_tid = tid;
                c.client_fd = fd;
                if let Some((reader, socket, at)) = c.pending_reply.take() {
                    if (reader, socket) == (tid, fd) {
                        c.received = CHANGED_REPLY_BYTES as u64;
                        c.received_at = at;
                    }
                }
            } else if (nr == 3 || nr == 47 && ret >= 0)
                && c.pending_reply.is_some_and(|(_, socket, _)| socket == fd)
            {
                // Do not carry evidence across close/reuse or another record.
                c.pending_reply = None;
            } else if reply {
                c.pending_reply = Some((tid, fd, monotonic_us()?));
            }
        } else if fd == c.client_fd && c.eof_at == 0 {
            if reply && tid == c.client_tid && c.received_at == 0 {
                c.received = ret as u64;
                c.received_at = monotonic_us()?;
            } else if nr == 47
                && flags == RECEIVE_FLAGS
                && tid == c.client_tid
                && c.received_at > 0
                && ret == 0
            {
                c.eof_at = monotonic_us()?;
            } else if nr == 3 || nr == 47 && ret >= 0 {
                self.unknown += 1;
            }
        } else if fd == c.client_fd && c.client_closed_at == 0 && ret == 0 {
            // Session::end follows authenticated EOF with check(), whose
            // opening and closing live() each sample SOL_SOCKET/SO_COOKIE.
            if nr == 55 && option == 1 && flags == 57 && tid == c.client_tid {
                c.rechecks += 1;
            } else if nr == 3 {
                c.client_closed_at = monotonic_us()?;
            }
        }
        Ok(())
    }

    fn exit(&mut self, [nr, fd, how, flags]: [u64; 4], ret: i64) -> io::Result<()> {
        let now = monotonic_us()?;
        let connection = self.open.get(&fd).copied();
        match nr {
            // accept, accept4
            43 | 288 if ret >= 0 => {
                if self.connections.len() >= CONNECTIONS_MAX {
                    self.overflow = true;
                } else {
                    self.attach_candidate()?;
                    self.open.insert(ret as u64, self.connections.len());
                    self.connections.push(Connection {
                        fd: ret as u64,
                        accepted: now,
                        ..Connection::default()
                    });
                }
            }
            47 if flags == RECEIVE_FLAGS && ret == 0 => {
                if let Some(i) = connection {
                    self.connections[i].request_eof = now;
                }
            }
            47 if flags == RECEIVE_FLAGS && ret > 0 => {
                if let Some(i) = connection {
                    let c = &mut self.connections[i];
                    c.recv += ret as u64;
                    c.recv_calls += 1;
                }
            }
            44 if ret > 0 => {
                if let Some(i) = connection {
                    let c = &mut self.connections[i];
                    c.sent += ret as u64;
                    c.send_calls += 1;
                    if c.sent_at == 0 {
                        c.sent_at = now;
                    }
                }
            }
            // shutdown(SHUT_WR)
            48 if ret == 0 && how == 1 => {
                if let Some(i) = connection {
                    let c = &mut self.connections[i];
                    if c.shutdown_at == 0 {
                        c.shutdown_at = now;
                    }
                }
            }
            3 if ret == 0 => {
                if let Some(i) = self.open.remove(&fd) {
                    self.connections[i].closed_at = now;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Stop every traced thread, detach it and report the record.
    pub(crate) fn detach(mut self) -> io::Result<String> {
        for &tid in self.threads.keys() {
            if !self.exiting_siblings.contains(&tid) && ptrace(PTRACE_INTERRUPT, tid, 0, 0) < 0 {
                self.unknown += 1;
            }
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while !self.threads.is_empty() && Instant::now() < deadline {
            if let Some((tid, status)) = wait_any()? {
                self.event(tid, status, true, ptrace)?;
            } else {
                poll(&[self.signals], Duration::from_millis(50))?;
                self.clear();
            }
        }
        // SAFETY: closes the witness's own signalfd once.
        unsafe { syscall4(SYS_CLOSE, self.signals as usize, 0, 0, 0) };
        sigmask(SIG_UNBLOCK)?;
        Ok(self.report())
    }

    fn report(mut self) -> String {
        let detached = self.threads.is_empty();
        if !self.exiting_siblings.is_empty() {
            self.unknown += 1;
        }
        let list = |v: &[i32]| {
            format!(
                "[{}]",
                v.iter().map(i32::to_string).collect::<Vec<_>>().join(",")
            )
        };
        let connections: Vec<String> = self
            .connections
            .iter()
            .map(|c| {
                jobj(&[
                    ("fd", c.fd.to_string()),
                    ("accepted", c.accepted.to_string()),
                    ("recv", c.recv.to_string()),
                    ("recv_calls", c.recv_calls.to_string()),
                    ("sent", c.sent.to_string()),
                    ("send_calls", c.send_calls.to_string()),
                    ("sent_at", c.sent_at.to_string()),
                    ("shutdown_at", c.shutdown_at.to_string()),
                    ("closed_at", c.closed_at.to_string()),
                    ("request_eof", c.request_eof.to_string()),
                    ("client_tid", c.client_tid.to_string()),
                    ("client_fd", c.client_fd.to_string()),
                    ("received", c.received.to_string()),
                    ("received_at", c.received_at.to_string()),
                    ("eof_at", c.eof_at.to_string()),
                    ("rechecks", c.rechecks.to_string()),
                    ("client_closed_at", c.client_closed_at.to_string()),
                ])
            })
            .collect();
        jobj(&[
            ("candidate", self.candidate.to_string()),
            ("census", list(&self.census)),
            ("attempts", self.attempts.to_string()),
            ("threads_seen", self.seen.to_string()),
            ("stops", self.stops.to_string()),
            ("unknown", self.unknown.to_string()),
            (
                "client_teardown_esrch",
                self.client_teardown_esrch.to_string(),
            ),
            ("lost", self.lost.to_string()),
            ("overflow", self.overflow.to_string()),
            ("detached", detached.to_string()),
            ("connections", format!("[{}]", connections.join(","))),
        ])
    }
}

#[cfg(test)]
#[path = "witness_teardown.rs"]
mod teardown;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn teardown_requires_terminal_confirmation() {
        for (stop, request) in teardown::STOPS {
            let mut w = teardown::exiting();
            let mut calls = Vec::new();
            w.event(21, stop, false, |op, tid, _, _| {
                calls.push((op, tid));
                ESRCH
            })
            .unwrap();
            assert_eq!(calls, [(request, 21)]);
            assert_eq!(w.exiting_siblings, BTreeSet::from([21]));
            assert!(w.threads.contains_key(&21) && w.clients.contains(&21));
            assert_eq!((w.unknown, w.client_teardown_esrch), (0, 1));
            w.event(21, 0x300, true, ptrace).unwrap();
            w.event(20, 0x300, false, ptrace).unwrap();
            assert!(w.exiting_siblings.is_empty());
            assert!(!w.threads.contains_key(&21) && !w.clients.contains(&21));
            assert_eq!((w.unknown, w.client_teardown_esrch), (0, 1));
            assert!(w.report().contains("\"client_teardown_esrch\":1,"));
        }
    }

    #[test]
    fn early_clone_stop_uses_thread_group() {
        let mut witness = Witness {
            pid: 10,
            candidate: 20,
            ..Witness::default()
        };
        // No parent CLONE event yet. The initial stop must classify the
        // child before even its first syscall can be dispatched.
        witness.register_stop(21, || Ok(20)).unwrap();
        assert!(witness.threads.contains_key(&21));
        assert!(witness.clients.contains(&21));
        witness
            .register_stop(21, || panic!("already classified"))
            .unwrap();
        witness.register_stop(11, || Ok(10)).unwrap();
        assert!(!witness.clients.contains(&11));
        assert!(witness.register_stop(31, || Ok(30)).is_err());
        assert_eq!(witness.seen, 2);
    }

    const COOKIE: [u64; 4] = [55, 9, 1, 57];
    const REPLY: [u64; 4] = [47, 9, 0, RECEIVE_FLAGS];

    fn exchange() -> Witness {
        Witness {
            clients: BTreeSet::from([21]),
            connections: vec![Connection {
                fd: 5,
                ..Connection::default()
            }],
            open: BTreeMap::from([(5, 0)]),
            ..Witness::default()
        }
    }

    fn enter_send(witness: &mut Witness, tid: i32, fd: u64) {
        let mut info = [0; 12];
        info[0] = 0xc000_003e_0000_0001;
        info[3] = 44;
        info[4] = fd;
        witness.record_syscall(tid, 80, &info).unwrap();
    }

    fn finish_send(witness: &mut Witness) {
        let mut info = [0; 12];
        info[0] = 0xc000_003e_0000_0002;
        info[3] = 224;
        witness.record_syscall(10, 33, &info).unwrap();
    }

    #[test]
    fn bus_frames_cannot_claim_the_exchange() {
        let mut witness = exchange();
        let bus = [47, 7, 0, RECEIVE_FLAGS];
        for entered in [false, true] {
            if entered {
                enter_send(&mut witness, 10, 5);
            }
            witness.client_exit(21, bus, 224).unwrap();
            assert_eq!(witness.connections[0].pending_reply.is_some(), entered);
            assert_eq!(witness.connections[0].client_tid, 0);
            assert_eq!(witness.connections[0].client_fd, 0);
        }
        witness.client_exit(21, COOKIE, 0).unwrap();
        assert!(witness.connections[0].pending_reply.is_none());
        witness.client_exit(21, bus, 48).unwrap();
        witness.client_exit(21, bus, 224).unwrap();
        witness.client_exit(21, bus, 0).unwrap();
        assert_eq!(witness.connections[0].received, 0);
        witness.client_exit(21, REPLY, 224).unwrap();
        finish_send(&mut witness);
        witness.client_exit(21, REPLY, 0).unwrap();
        let c = &witness.connections[0];
        assert_eq!((c.client_tid, c.client_fd, c.received), (21, 9, 224));
        assert!(c.received_at > 0 && c.eof_at >= c.received_at);
        assert_eq!(witness.unknown, 0);
    }

    #[test]
    fn reply_requires_observed_send() {
        for late in [false, true] {
            let mut witness = exchange();
            if !late {
                witness.client_exit(21, COOKIE, 0).unwrap();
            }
            // Neither the client's send nor another lookup fd qualifies.
            enter_send(&mut witness, 21, 5);
            enter_send(&mut witness, 10, 6);
            witness.client_exit(21, REPLY, 224).unwrap();
            assert!(witness.connections[0].pending_reply.is_none());
            assert_eq!(witness.connections[0].received, 0);
            assert_eq!(witness.unknown, if late { 0 } else { 1 });
            // Before binding, the early frame could have been D-Bus. Only
            // the subsequent reply can be confirmed by the closing check.
            if late {
                enter_send(&mut witness, 10, 5);
                finish_send(&mut witness);
                witness.client_exit(21, REPLY, 224).unwrap();
                assert_eq!(witness.connections[0].received, 0);
                witness.client_exit(21, COOKIE, 0).unwrap();
                assert_eq!(witness.connections[0].received, 224);
                assert_eq!(witness.unknown, 0);
            }
        }
    }

    #[test]
    fn reply_before_send_exit_survives_either_cookie_order() {
        for late in [false, true] {
            let mut witness = exchange();
            if !late {
                witness.client_exit(21, COOKIE, 0).unwrap();
            }
            enter_send(&mut witness, 10, 5);
            witness.client_exit(21, REPLY, 224).unwrap();
            if late {
                let c = &witness.connections[0];
                assert_eq!(
                    (c.client_tid, c.client_fd, c.received, c.received_at),
                    (0, 0, 0, 0)
                );
                let (tid, fd, at) = c.pending_reply.unwrap();
                assert_eq!((tid, fd), (21, 9));
                witness.client_exit(21, COOKIE, 0).unwrap();
                assert_eq!(witness.connections[0].received_at, at);
            }
            let c = &witness.connections[0];
            assert_eq!((c.client_tid, c.client_fd, c.received), (21, 9, 224));
            assert!(c.received_at > 0);
            assert_eq!((c.sent_at, c.sent, witness.unknown), (0, 0, 0));

            finish_send(&mut witness);
            let c = &witness.connections[0];
            assert_eq!((c.sent, c.send_calls, witness.unknown), (224, 1, 0));
            assert!(c.sent_at >= c.received_at);
        }
    }

    #[test]
    fn pending_reply_requires_the_same_live_socket_and_thread() {
        for (tid, call, ret) in [
            (21, [55, 9, 1, 57], -1),           // failed SO_COOKIE
            (21, [55, 9, 1, 3], 0),             // another option
            (22, [55, 9, 1, 57], 0),            // another thread
            (21, [55, 7, 1, 57], 0),            // another fd
            (22, [3, 9, 0, 0], 0),              // closed by another thread
            (21, [47, 9, 0, RECEIVE_FLAGS], 0), // premature EOF
        ] {
            let mut witness = exchange();
            enter_send(&mut witness, 10, 5);
            witness.client_exit(21, REPLY, 224).unwrap();
            witness.client_exit(tid, call, ret).unwrap();
            if call[0] != 55 {
                witness.client_exit(21, COOKIE, 0).unwrap();
            }
            let c = &witness.connections[0];
            assert_eq!((c.received, c.received_at), (0, 0));
        }
    }
}

/// Wait up to `timeout` for any of `fds` to become readable.
fn poll(fds: &[i32], timeout: Duration) -> io::Result<()> {
    if fds.is_empty() {
        std::thread::sleep(timeout);
        return Ok(());
    }
    // struct pollfd { int fd; short events; short revents; }, little endian.
    let mut set: Vec<u64> = fds
        .iter()
        .map(|&fd| u64::from(fd as u32) | POLLIN << 32)
        .collect();
    let ms = timeout.as_millis().clamp(1, 60_000) as usize;
    // SAFETY: poll reads and writes `set.len()` pollfd records.
    let r = unsafe { syscall4(SYS_POLL, set.as_mut_ptr() as usize, set.len(), ms, 0) };
    if r < 0 && r != EINTR {
        return fail("poll");
    }
    Ok(())
}

/// The observers of one boot, pumped instead of sleeping between polls.
#[derive(Default)]
pub(crate) struct Observers {
    pub(crate) first_lookup: Option<String>,
    pub(crate) watcher: Option<Watcher>,
    pub(crate) witness: Option<Witness>,
}

impl Observers {
    pub(crate) fn pump(&mut self, wait: Duration) -> io::Result<()> {
        let end = Instant::now() + wait;
        loop {
            if let Some(witness) = &mut self.witness {
                witness.drain()?;
            }
            if let Some(watcher) = &mut self.watcher {
                watcher.drain()?;
            }
            let now = Instant::now();
            if now >= end {
                return Ok(());
            }
            let fds: Vec<i32> = self
                .witness
                .iter()
                .map(Witness::fd)
                .chain(self.watcher.iter().map(Watcher::fd))
                .collect();
            poll(&fds, end - now)?;
            if let Some(witness) = &mut self.witness {
                witness.clear();
            }
        }
    }
}
