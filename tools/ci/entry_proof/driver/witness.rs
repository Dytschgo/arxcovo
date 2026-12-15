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
    PTRACE_DETACH, PTRACE_EVENT_CLONE, PTRACE_GET_SYSCALL_INFO, PTRACE_GETEVENTMSG,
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
    sent_at: u64,
    shutdown_at: u64,
    closed_at: u64,
    request_eof: u64,
    client_tid: i32,
    client_fd: u64,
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
            self.event(tid, status, false)?;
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

    /// Handle one stop and resume (or, when `detaching`, detach) the thread.
    fn event(&mut self, tid: i32, status: i32, detaching: bool) -> io::Result<bool> {
        if exited(status) {
            self.threads.remove(&tid);
            self.clients.remove(&tid);
            if tid == self.pid {
                self.lost = true;
            }
            return Ok(true);
        }
        self.register_stop(tid, || {
            let fields = status_fields(&format!("/proc/{tid}/status"))?;
            decimal(&fields, "Tgid")
        })?;
        let (stop, event) = ((status >> 8) & 0xff, status >> 16);
        let mut inject = 0;
        if stop == SIGTRAP | 0x80 {
            self.syscall(tid)?;
        } else if event == PTRACE_EVENT_CLONE {
            let mut child = 0u64;
            if ptrace(PTRACE_GETEVENTMSG, tid, 0, (&raw mut child) as usize) == 0 {
                let child = child as i32;
                if self.clients.contains(&tid) {
                    self.clients.insert(child);
                }
                if !self.threads.contains_key(&child) {
                    self.threads.insert(child, None);
                    self.seen += 1;
                }
                if detaching {
                    ptrace(PTRACE_INTERRUPT, child, 0, 0);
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
        if ptrace(request, tid, 0, inject) < 0 {
            self.unknown += 1;
        }
        if detaching {
            self.threads.remove(&tid);
        }
        Ok(detaching)
    }

    fn syscall(&mut self, tid: i32) -> io::Result<()> {
        let mut info = [0u64; 12];
        let got = ptrace(
            PTRACE_GET_SYSCALL_INFO,
            tid,
            std::mem::size_of_val(&info),
            info.as_mut_ptr() as usize,
        );
        self.stops += 1;
        if got < 33 || info[0] >> 32 != 0xc000003e {
            self.unknown += 1;
            return Ok(());
        }
        let slot = self.threads.entry(tid).or_insert(None);
        match info[0] & 0xff {
            1 if got >= 80 => *slot = Some([info[3], info[4], info[5], info[6]]),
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
        // Session::packet opens with check(), which samples SO_COOKIE even
        // if the request's SHUT_WR predated attach. The manager bus shares
        // receive flags and can return 224 bytes, but never samples SO_COOKIE.
        if c.client_tid == 0 {
            if nr == 55 && option == 1 && flags == 57 && ret == 0 {
                c.client_tid = tid;
                c.client_fd = fd;
            }
        } else if fd == c.client_fd && c.eof_at == 0 {
            if nr == 47
                && flags == RECEIVE_FLAGS
                && tid == c.client_tid
                && c.sent_at > 0
                && c.received_at == 0
                && ret == CHANGED_REPLY_BYTES
            {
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
            ptrace(PTRACE_INTERRUPT, tid, 0, 0);
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while !self.threads.is_empty() && Instant::now() < deadline {
            match wait_any()? {
                Some((tid, status)) => {
                    self.event(tid, status, true)?;
                }
                None => {
                    poll(&[self.signals], Duration::from_millis(50))?;
                    self.clear();
                }
            }
        }
        let detached = self.threads.is_empty();
        // SAFETY: closes the witness's own signalfd once.
        unsafe { syscall4(SYS_CLOSE, self.signals as usize, 0, 0, 0) };
        sigmask(SIG_UNBLOCK)?;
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
        Ok(jobj(&[
            ("candidate", self.candidate.to_string()),
            ("census", list(&self.census)),
            ("attempts", self.attempts.to_string()),
            ("threads_seen", self.seen.to_string()),
            ("stops", self.stops.to_string()),
            ("unknown", self.unknown.to_string()),
            ("lost", self.lost.to_string()),
            ("overflow", self.overflow.to_string()),
            ("detached", detached.to_string()),
            ("connections", format!("[{}]", connections.join(","))),
        ]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn bus_frames_cannot_claim_the_exchange() {
        let mut witness = Witness {
            connections: vec![Connection::default()],
            ..Witness::default()
        };
        let bus = [47, 7, 0, RECEIVE_FLAGS];
        let reply = [47, 9, 0, RECEIVE_FLAGS];
        for sent in [0, 1] {
            witness.connections[0].sent_at = sent;
            witness.client_exit(21, bus, 224).unwrap();
            witness.client_exit(21, bus, 48).unwrap();
            assert_eq!(witness.connections[0].client_tid, 0);
            assert_eq!(witness.connections[0].client_fd, 0);
        }
        witness.client_exit(21, [55, 9, 1, 57], 0).unwrap();
        witness.client_exit(21, bus, 224).unwrap();
        witness.client_exit(21, bus, 0).unwrap();
        assert_eq!(witness.connections[0].received, 0);
        witness.client_exit(21, reply, 224).unwrap();
        witness.client_exit(21, reply, 0).unwrap();
        let c = &witness.connections[0];
        assert_eq!((c.client_tid, c.client_fd, c.received), (21, 9, 224));
        assert!(c.received_at > 0 && c.eof_at >= c.received_at);
        assert_eq!(witness.unknown, 0);
    }

    #[test]
    fn reply_requires_observed_send() {
        let mut witness = Witness {
            connections: vec![Connection::default()],
            ..Witness::default()
        };
        witness.client_exit(21, [55, 9, 1, 57], 0).unwrap();
        witness
            .client_exit(21, [47, 9, 0, RECEIVE_FLAGS], 224)
            .unwrap();
        assert_eq!(witness.connections[0].received, 0);
        assert_eq!(witness.unknown, 1);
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
