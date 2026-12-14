//! The offline host: a scripted kernel and a fake PID 1 private bus server.
//!
//! It provides the inherent host interface documented in `host.rs` with the
//! same signatures as `linux_raw::LinuxHost`. Descriptors are allocated
//! lowest-free like the kernel, so the tests can prove that entry leaks none.

use core::cell::RefCell;
use core::mem::MaybeUninit;
use std::boxed::Box;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::format;
use std::string::String;
use std::vec;
use std::vec::Vec;

use super::dbus::{self, Call, Head, Val};
use crate::host::{
    E_ANCILLARY, EAGAIN, EINTR, ENV_SCAN_CAP, MAX_STRING, POLLIN, POLLOUT, PeerCred, SockOpt, Stat,
};

const EBADF: i64 = 9;
const ENOENT: i64 = 2;
const ENOTSOCK: i64 = 88;
const ENOTCONN: i64 = 107;

/// One standard descriptor: what `fstat`, `SO_DOMAIN`/`SO_TYPE` and
/// `getpeername` report.
#[derive(Clone, Debug)]
pub(crate) struct StdFd {
    pub stat: Result<Stat, i64>,
    /// `(domain, type)` when the descriptor is a socket.
    pub sock: Option<(i32, i32)>,
    pub peer: Option<Vec<u8>>,
}

/// A file `open_read` can open: its bytes, or an error from `read`.
#[derive(Clone, Debug)]
pub(crate) enum File {
    Data(Vec<u8>),
    ReadError(i64),
}

#[derive(Clone, Debug)]
enum Open {
    Std(usize),
    Inherited,
    File {
        data: Vec<u8>,
        pos: usize,
        error: Option<i64>,
    },
    Dir {
        data: Vec<u8>,
        pos: usize,
    },
    Pidfd(i64),
    Socket {
        connected: bool,
    },
}

/// What the server does instead of answering a call normally.
pub(crate) enum Action {
    /// Answer as PID 1 would.
    Answer,
    /// Send these messages (or raw bytes) instead.
    Send(Vec<Vec<u8>>),
    /// Answer nothing at all.
    Silent,
}

/// `(object path, interface, property)`.
pub(crate) type PropKey = (Vec<u8>, Vec<u8>, Vec<u8>);

pub(crate) type Hook = Box<dyn FnMut(&mut Server, &Call, usize) -> Action>;

/// One bus transfer entry made, as the kernel accepted or returned it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Wire {
    Sent(Vec<u8>),
    Received(Vec<u8>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Nul,
    Auth,
    Negotiate,
    Begin,
    Messages,
}

/// The fake PID 1 private bus endpoint.
#[allow(clippy::struct_excessive_bools)] // independent fault switches
pub(crate) struct Server {
    pub socket_error: Option<i64>,
    /// Results of the first `connect` attempts, in order; then `connect_result`.
    pub connect_script: VecDeque<i64>,
    pub connect_result: i64,
    /// Every `connect` attempt entry made.
    pub connects: usize,
    /// Every descriptor-less `poll` pause entry took, by its timeout.
    pub pauses: Vec<u64>,
    pub cred: Result<PeerCred, i64>,
    /// The PID `SO_PEERPIDFD` names, or an error.
    pub peer_pidfd: Result<i64, i64>,
    /// Replaces the kernel's `/proc/self/fdinfo/<pidfd>` text for the peer pidfd.
    pub peer_fdinfo: Option<Vec<u8>>,
    pub ok_line: Vec<u8>,
    pub agree_line: Vec<u8>,
    /// Bytes the server sends right after `OK`, before `BEGIN`.
    pub after_ok: Vec<u8>,
    /// Bytes the server sends right after `AGREE_UNIX_FD`, once RUNNING.
    pub after_agree: Vec<u8>,
    /// Properties by `(path, interface, name)`.
    pub props: HashMap<PropKey, Val>,
    pub unit_object: Vec<u8>,
    pub unit_id: Vec<u8>,
    /// The invocation ID `GetUnitByPIDFD` returns, per round (the last one
    /// repeats).
    pub unit_invocation: Vec<Vec<u8>>,
    /// Signals of these body sizes precede every reply.
    pub signals: Vec<usize>,
    /// Maximum bytes one `recv` returns (0: no limit).
    pub fragment: usize,
    /// Maximum bytes of each of the next `recv`s, in order, before `fragment`.
    pub recv_script: VecDeque<usize>,
    /// Maximum bytes one `send` accepts (0: no limit).
    pub send_limit: usize,
    /// Every other `send` and `recv` first fails with `EAGAIN`.
    pub flaky: bool,
    flip_send: bool,
    flip_recv: bool,
    /// Report ancillary data on the next `recv`.
    pub ancillary: bool,
    /// Hang up after this many calls.
    pub eof_after: Option<usize>,
    pub hook: Option<Hook>,
    /// The PID the process's own pidfds name.
    pub own_pid: i64,
    /// The server has hung up.
    pub eof: bool,
    /// Every call entry sent, decoded.
    pub calls: Vec<Call>,
    /// The PID of every pidfd passed by `SCM_RIGHTS`, in order.
    pub passed: Vec<i64>,
    /// Every SASL line entry sent.
    pub sasl: Vec<Vec<u8>>,
    /// Every successful `send` and `recv` on the bus, in order.
    pub wire: Vec<Wire>,
    phase: Phase,
    inbuf: Vec<u8>,
    outbox: VecDeque<u8>,
    serial: u32,
    rounds: usize,
}

impl Server {
    fn new() -> Self {
        Server {
            socket_error: None,
            connect_script: VecDeque::new(),
            connect_result: 0,
            connects: 0,
            pauses: Vec::new(),
            cred: Ok(PeerCred {
                pid: 1,
                uid: 0,
                gid: 0,
            }),
            peer_pidfd: Ok(1),
            peer_fdinfo: None,
            ok_line: b"OK 0123456789abcdef0123456789abcdef\r\n".to_vec(),
            agree_line: b"AGREE_UNIX_FD\r\n".to_vec(),
            after_ok: Vec::new(),
            after_agree: Vec::new(),
            props: HashMap::new(),
            unit_object: b"/org/freedesktop/systemd1/unit/arxd_2eservice".to_vec(),
            unit_id: b"arxd.service".to_vec(),
            unit_invocation: Vec::new(),
            signals: Vec::new(),
            fragment: 0,
            recv_script: VecDeque::new(),
            send_limit: 0,
            flaky: false,
            flip_send: false,
            flip_recv: false,
            ancillary: false,
            eof_after: None,
            hook: None,
            own_pid: 0,
            eof: false,
            calls: Vec::new(),
            passed: Vec::new(),
            sasl: Vec::new(),
            wire: Vec::new(),
            phase: Phase::Nul,
            inbuf: Vec::new(),
            outbox: VecDeque::new(),
            serial: 1000,
            rounds: 0,
        }
    }

    pub fn set(&mut self, path: &[u8], interface: &[u8], name: &[u8], v: Val) {
        self.props
            .insert((path.to_vec(), interface.to_vec(), name.to_vec()), v);
    }

    pub fn unit(&mut self, name: &str, v: Val) {
        self.set(UNIT_OBJECT, UNIT_IFACE, name.as_bytes(), v);
    }

    pub fn service(&mut self, name: &str, v: Val) {
        self.set(UNIT_OBJECT, SERVICE_IFACE, name.as_bytes(), v);
    }

    pub fn service_value(&self, name: &str) -> Option<&Val> {
        self.props.get(&(
            UNIT_OBJECT.to_vec(),
            SERVICE_IFACE.to_vec(),
            name.as_bytes().to_vec(),
        ))
    }

    /// The property names of the `Get` calls, `GetUnitByPIDFD` as
    /// `"GetUnitByPIDFD"`.
    pub fn reads(&self) -> Vec<String> {
        self.calls
            .iter()
            .map(|c| {
                if c.member == b"Get" {
                    String::from_utf8(c.args[1].clone()).unwrap()
                } else {
                    String::from_utf8(c.member.clone()).unwrap()
                }
            })
            .collect()
    }

    fn next_serial(&mut self) -> u32 {
        self.serial += 1;
        self.serial
    }

    fn push(&mut self, bytes: &[u8]) {
        self.outbox.extend(bytes.iter().copied());
    }

    fn receive(&mut self, data: &[u8], passed: Option<i64>) {
        if let Some(pid) = passed {
            self.passed.push(pid);
        }
        self.inbuf.extend_from_slice(data);
        loop {
            match self.phase {
                Phase::Nul => {
                    if self.inbuf.is_empty() {
                        return;
                    }
                    assert_eq!(self.inbuf.remove(0), 0, "SASL starts with one NUL byte");
                    self.phase = Phase::Auth;
                }
                Phase::Auth | Phase::Negotiate | Phase::Begin => {
                    let Some(end) = self.inbuf.windows(2).position(|w| w == b"\r\n") else {
                        return;
                    };
                    let line: Vec<u8> = self.inbuf.drain(..end + 2).collect();
                    self.sasl.push(line.clone());
                    match self.phase {
                        Phase::Auth => {
                            assert_eq!(line, b"AUTH EXTERNAL 30\r\n");
                            let ok = self.ok_line.clone();
                            let extra = self.after_ok.clone();
                            self.push(&ok);
                            self.push(&extra);
                            self.phase = Phase::Negotiate;
                        }
                        Phase::Negotiate => {
                            assert_eq!(line, b"NEGOTIATE_UNIX_FD\r\n");
                            let agree = self.agree_line.clone();
                            let extra = self.after_agree.clone();
                            self.push(&agree);
                            self.push(&extra);
                            self.phase = Phase::Begin;
                        }
                        _ => {
                            assert_eq!(line, b"BEGIN\r\n");
                            self.phase = Phase::Messages;
                        }
                    }
                }
                Phase::Messages => {
                    let Some(len) = dbus::complete(&self.inbuf) else {
                        return;
                    };
                    let message: Vec<u8> = self.inbuf.drain(..len).collect();
                    let call = dbus::decode_call(&message);
                    self.answer(&call);
                }
            }
        }
    }

    fn answer(&mut self, call: &Call) {
        assert_eq!(call.destination, b"org.freedesktop.systemd1");
        assert_eq!(
            call.serial as usize,
            self.calls.len() + 1,
            "serials count from 1"
        );
        assert_ne!(call.member, b"Hello", "a private connection sends no Hello");
        let index = self.calls.len();
        self.calls.push(call.clone());
        if self.eof_after.is_some_and(|n| self.calls.len() > n) {
            self.eof = true;
            return;
        }
        for size in self.signals.clone() {
            let serial = self.next_serial();
            self.push(&dbus::signal(serial, size));
        }
        let action = match self.hook.take() {
            Some(mut hook) => {
                let action = hook(self, call, index);
                self.hook = Some(hook);
                action
            }
            None => Action::Answer,
        };
        match action {
            Action::Answer => {
                let reply = self.reply(call);
                self.push(&reply);
            }
            Action::Send(messages) => {
                for m in messages {
                    self.push(&m);
                }
            }
            Action::Silent => {}
        }
    }

    /// PID 1's answer to `call`.
    pub fn reply(&mut self, call: &Call) -> Vec<u8> {
        let serial = self.next_serial();
        if call.member == b"GetUnitByPIDFD" {
            assert_eq!(call.path, MANAGER_OBJECT);
            assert_eq!(call.interface, b"org.freedesktop.systemd1.Manager");
            assert_eq!(call.unix_fds, 1);
            assert_eq!(call.fd_index, Some(0));
            let round = self.rounds;
            self.rounds += 1;
            let pid = self.passed.get(round).copied();
            let (object, id) = if pid == Some(self.own_pid) {
                (self.unit_object.clone(), self.unit_id.clone())
            } else {
                (
                    b"/org/freedesktop/systemd1/unit/other_2eservice".to_vec(),
                    b"other.service".to_vec(),
                )
            };
            let invocation = match self
                .unit_invocation
                .get(round)
                .or(self.unit_invocation.last())
            {
                Some(v) => v.clone(),
                None => self.invocation(),
            };
            let mut e = dbus::Enc::default();
            e.string(&object);
            e.string(&id);
            Val::Ay(invocation).put(&mut e);
            return dbus::message(&Head::reply(serial, call.serial, b"osay"), &e.buf);
        }
        assert_eq!(call.member, b"Get");
        assert_eq!(call.interface, b"org.freedesktop.DBus.Properties");
        let key = (
            call.path.clone(),
            call.args[0].clone(),
            call.args[1].clone(),
        );
        match self.props.get(&key) {
            Some(v) => dbus::message(
                &Head::reply(serial, call.serial, b"v"),
                &dbus::variant_body(v),
            ),
            None => error(serial, call.serial),
        }
    }

    fn invocation(&self) -> Vec<u8> {
        match self.props.get(&(
            UNIT_OBJECT.to_vec(),
            UNIT_IFACE.to_vec(),
            b"InvocationID".to_vec(),
        )) {
            Some(Val::Ay(v)) => v.clone(),
            _ => vec![0; 16],
        }
    }
}

/// An `org.freedesktop.DBus.Error.UnknownProperty` error reply.
pub(crate) fn error(serial: u32, reply_serial: u32) -> Vec<u8> {
    let mut h = Head::reply(serial, reply_serial, b"s");
    h.kind = 3;
    h.error_name = Some(b"org.freedesktop.DBus.Error.UnknownProperty".to_vec());
    let mut e = dbus::Enc::default();
    e.string(b"no such property");
    dbus::message(&h, &e.buf)
}

pub(crate) const UNIT_OBJECT: &[u8] = b"/org/freedesktop/systemd1/unit/arxd_2eservice";
pub(crate) const MANAGER_OBJECT: &[u8] = b"/org/freedesktop/systemd1";
pub(crate) const UNIT_IFACE: &[u8] = b"org.freedesktop.systemd1.Unit";
pub(crate) const SERVICE_IFACE: &[u8] = b"org.freedesktop.systemd1.Service";
pub(crate) const MANAGER_IFACE: &[u8] = b"org.freedesktop.systemd1.Manager";

/// The kernel and PID 1 as one process sees them.
pub(crate) struct World {
    pub pid: i64,
    pub uid: i64,
    pub euid: i64,
    /// `None`: `clock_gettime` fails.
    pub clock: Option<u64>,
    /// Nanoseconds every clock read advances.
    pub tick: u64,
    /// Files `open_read` opens, by path without the NUL. Missing: ENOENT.
    pub files: HashMap<Vec<u8>, Result<File, i64>>,
    pub lstats: HashMap<Vec<u8>, Result<Stat, i64>>,
    pub std: [StdFd; 3],
    /// Descriptors the process inherited beyond 0, 1 and 2.
    pub inherited: Vec<i32>,
    /// Descriptors 0..=2 that are closed.
    pub closed_std: Vec<i32>,
    pub pidfd_open_error: Option<i64>,
    /// The next this many `getdents64` calls fail with `EINTR`.
    pub getdents_eintr: usize,
    pub bus: Server,
    fds: BTreeMap<i32, Open>,
}

impl World {
    pub fn new(pid: i64) -> World {
        let bus = Server::new();
        World {
            pid,
            uid: 0,
            euid: 0,
            clock: Some(1_000_000_000),
            tick: 1_000,
            files: HashMap::new(),
            lstats: HashMap::new(),
            std: [
                StdFd {
                    stat: Ok(Stat {
                        dev: 5,
                        ino: 4,
                        mode: 0o020_666,
                        uid: 0,
                        gid: 0,
                    }),
                    sock: None,
                    peer: None,
                },
                StdFd {
                    stat: Ok(Stat {
                        dev: 8,
                        ino: 1,
                        mode: 0o100_644,
                        uid: 0,
                        gid: 0,
                    }),
                    sock: None,
                    peer: None,
                },
                StdFd {
                    stat: Ok(Stat {
                        dev: 8,
                        ino: 2,
                        mode: 0o100_644,
                        uid: 0,
                        gid: 0,
                    }),
                    sock: None,
                    peer: None,
                },
            ],
            inherited: Vec::new(),
            closed_std: Vec::new(),
            pidfd_open_error: None,
            getdents_eintr: 0,
            bus,
            fds: BTreeMap::new(),
        }
    }

    pub fn file(&mut self, path: &str, data: &[u8]) {
        self.files
            .insert(path.as_bytes().to_vec(), Ok(File::Data(data.to_vec())));
    }

    pub fn lstat(&mut self, path: &str, st: Result<Stat, i64>) {
        self.lstats.insert(path.as_bytes().to_vec(), st);
    }

    fn allocate(&mut self, open: Open) -> i32 {
        let mut fd = 0;
        while self.fds.contains_key(&fd) {
            fd += 1;
        }
        self.fds.insert(fd, open);
        fd
    }

    fn proc_fd_listing(&self) -> Vec<u8> {
        let mut names: Vec<String> = vec![".".into(), "..".into()];
        names.extend(self.fds.keys().map(|fd| format!("{fd}")));
        let mut out = Vec::new();
        for (n, name) in names.iter().enumerate() {
            let reclen = (19 + name.len() + 1).div_ceil(8) * 8;
            let start = out.len();
            out.extend_from_slice(&(1000 + n as u64).to_le_bytes());
            out.extend_from_slice(&(n as i64 + 1).to_le_bytes());
            out.extend_from_slice(&(reclen as u16).to_le_bytes());
            out.push(if name.starts_with('.') { 4 } else { 10 });
            out.extend_from_slice(name.as_bytes());
            out.resize(start + reclen, 0);
        }
        out
    }

    fn fdinfo(&self, fd: i32) -> Option<Vec<u8>> {
        match self.fds.get(&fd)? {
            Open::Pidfd(pid) => {
                if *pid == 1
                    && let Some(text) = &self.bus.peer_fdinfo
                {
                    return Some(text.clone());
                }
                Some(
                    format!(
                        "pos:\t0\nflags:\t02000002\nmnt_id:\t15\nino:\t{}\nPid:\t{pid}\nNSpid:\t{pid}\n",
                        9000 + fd
                    )
                    .into_bytes(),
                )
            }
            _ => None,
        }
    }
}

/// The offline host. `argv` and `envp` are fixed; everything else is the
/// mutable [`World`].
pub(crate) struct Host {
    pub argv: Vec<Vec<u8>>,
    pub envp: Vec<Vec<u8>>,
    pub w: RefCell<World>,
}

fn write(buf: &mut [MaybeUninit<u8>], data: &[u8]) -> usize {
    let n = data.len().min(buf.len());
    for (slot, b) in buf.iter_mut().zip(data) {
        slot.write(*b);
    }
    n
}

fn path_of(path: &[u8]) -> Vec<u8> {
    assert_eq!(path.last(), Some(&0), "entry passes NUL-terminated paths");
    let path = &path[..path.len() - 1];
    assert!(!path.contains(&0), "no interior NUL");
    path.to_vec()
}

impl Host {
    pub fn new(argv: Vec<Vec<u8>>, envp: Vec<Vec<u8>>, mut w: World) -> Host {
        w.bus.own_pid = w.pid;
        for fd in 0..3 {
            if !w.closed_std.contains(&fd) {
                w.fds.insert(fd, Open::Std(fd as usize));
            }
        }
        for fd in w.inherited.clone() {
            w.fds.insert(fd, Open::Inherited);
        }
        Host {
            argv,
            envp,
            w: RefCell::new(w),
        }
    }

    /// The descriptors open now.
    pub fn open_fds(&self) -> Vec<i32> {
        self.w.borrow().fds.keys().copied().collect()
    }

    fn bounded(v: Option<&Vec<u8>>) -> Option<&[u8]> {
        let v = v?;
        (v.len() <= MAX_STRING).then_some(v.as_slice())
    }

    pub(crate) fn argc(&self) -> usize {
        self.argv.len()
    }

    pub(crate) fn arg(&self, i: usize) -> Option<&[u8]> {
        Self::bounded(self.argv.get(i))
    }

    pub(crate) fn envc(&self) -> usize {
        self.envp.len().min(ENV_SCAN_CAP + 1)
    }

    pub(crate) fn env(&self, i: usize) -> Option<&[u8]> {
        if i >= self.envc() {
            return None;
        }
        Self::bounded(self.envp.get(i))
    }

    pub(crate) fn getpid(&self) -> i64 {
        self.w.borrow().pid
    }

    pub(crate) fn getuid(&self) -> i64 {
        self.w.borrow().uid
    }

    pub(crate) fn geteuid(&self) -> i64 {
        self.w.borrow().euid
    }

    pub(crate) fn monotonic_ns(&self) -> Option<u64> {
        let mut w = self.w.borrow_mut();
        let now = w.clock?;
        w.clock = Some(now.saturating_add(w.tick));
        Some(now)
    }

    pub(crate) fn open_read(&self, path: &[u8], directory: bool) -> i64 {
        let path = path_of(path);
        let mut w = self.w.borrow_mut();
        if path == b"/proc/self/fd" {
            assert!(directory);
            let dir = w.allocate(Open::Dir {
                data: Vec::new(),
                pos: 0,
            });
            let data = w.proc_fd_listing();
            w.fds.insert(dir, Open::Dir { data, pos: 0 });
            return i64::from(dir);
        }
        assert!(!directory, "only /proc/self/fd is opened as a directory");
        if let Some(rest) = path.strip_prefix(b"/proc/self/fdinfo/") {
            let fd: i32 = core::str::from_utf8(rest).unwrap().parse().unwrap();
            return match w.fdinfo(fd) {
                Some(data) => i64::from(w.allocate(Open::File {
                    data,
                    pos: 0,
                    error: None,
                })),
                None => -ENOENT,
            };
        }
        match w.files.get(&path).cloned() {
            Some(Ok(File::Data(data))) => i64::from(w.allocate(Open::File {
                data,
                pos: 0,
                error: None,
            })),
            Some(Ok(File::ReadError(e))) => i64::from(w.allocate(Open::File {
                data: Vec::new(),
                pos: 0,
                error: Some(e),
            })),
            Some(Err(e)) => -e,
            None => -ENOENT,
        }
    }

    pub(crate) fn read(&self, fd: i32, buf: &mut [MaybeUninit<u8>]) -> i64 {
        let mut w = self.w.borrow_mut();
        match w.fds.get_mut(&fd) {
            Some(Open::File { error: Some(e), .. }) => -*e,
            Some(Open::File { data, pos, .. }) => {
                let n = write(buf, &data[*pos..]);
                *pos += n;
                n as i64
            }
            _ => -EBADF,
        }
    }

    pub(crate) fn getdents64(&self, fd: i32, buf: &mut [MaybeUninit<u8>]) -> i64 {
        let mut w = self.w.borrow_mut();
        if w.getdents_eintr > 0 {
            w.getdents_eintr -= 1;
            return -EINTR;
        }
        let Some(Open::Dir { data, pos }) = w.fds.get_mut(&fd) else {
            return -EBADF;
        };
        // Whole records only, as the kernel returns them.
        let mut end = *pos;
        while end < data.len() {
            let reclen = usize::from(u16::from_le_bytes([data[end + 16], data[end + 17]]));
            if end + reclen - *pos > buf.len() {
                break;
            }
            end += reclen;
        }
        let n = write(buf, &data[*pos..end]);
        *pos = end;
        n as i64
    }

    pub(crate) fn close(&self, fd: i32) -> i64 {
        match self.w.borrow_mut().fds.remove(&fd) {
            Some(_) => 0,
            None => panic!("entry closed descriptor {fd}, which is not open"),
        }
    }

    pub(crate) fn lstat(&self, path: &[u8]) -> Result<Stat, i64> {
        let path = path_of(path);
        match self.w.borrow().lstats.get(&path) {
            Some(r) => *r,
            None => Err(-ENOENT),
        }
    }

    pub(crate) fn fstat(&self, fd: i32) -> Result<Stat, i64> {
        let w = self.w.borrow();
        match w.fds.get(&fd) {
            Some(Open::Std(i)) => w.std[*i].stat,
            Some(_) => Ok(Stat {
                dev: 0,
                ino: 0,
                mode: 0o100_600,
                uid: 0,
                gid: 0,
            }),
            None => Err(-EBADF),
        }
    }

    pub(crate) fn socket_unix_stream(&self) -> i64 {
        let mut w = self.w.borrow_mut();
        if let Some(e) = w.bus.socket_error {
            return -e;
        }
        i64::from(w.allocate(Open::Socket { connected: false }))
    }

    pub(crate) fn connect_unix(&self, fd: i32, path: &[u8]) -> i64 {
        let mut w = self.w.borrow_mut();
        assert_eq!(path, b"/run/systemd/private");
        w.bus.connects += 1;
        let result = match w.bus.connect_script.pop_front() {
            Some(r) => r,
            None => w.bus.connect_result,
        };
        match w.fds.get_mut(&fd) {
            Some(Open::Socket { connected }) => {
                assert!(!*connected, "connect on a connected socket");
                if result == 0 {
                    *connected = true;
                }
                result
            }
            _ => panic!("connect on descriptor {fd}, which is not entry's socket"),
        }
    }

    fn is_bus(&self, fd: i32) -> bool {
        matches!(
            self.w.borrow().fds.get(&fd),
            Some(Open::Socket { connected: true })
        )
    }

    pub(crate) fn peer_cred(&self, fd: i32) -> Result<PeerCred, i64> {
        assert!(self.is_bus(fd));
        self.w.borrow().bus.cred.map_err(|e| -e)
    }

    pub(crate) fn peer_pidfd(&self, fd: i32) -> i64 {
        assert!(self.is_bus(fd));
        let mut w = self.w.borrow_mut();
        match w.bus.peer_pidfd {
            Ok(pid) => i64::from(w.allocate(Open::Pidfd(pid))),
            Err(e) => -e,
        }
    }

    pub(crate) fn sock_opt(&self, fd: i32, opt: SockOpt) -> Result<i32, i64> {
        let w = self.w.borrow();
        match w.fds.get(&fd) {
            Some(Open::Std(i)) => match w.std[*i].sock {
                Some((domain, kind)) => Ok(if opt == SockOpt::Domain { domain } else { kind }),
                None => Err(-ENOTSOCK),
            },
            _ => Err(-EBADF),
        }
    }

    pub(crate) fn peer_path(&self, fd: i32, buf: &mut [MaybeUninit<u8>]) -> i64 {
        let w = self.w.borrow();
        match w.fds.get(&fd) {
            Some(Open::Std(i)) => match &w.std[*i].peer {
                Some(p) => write(buf, p) as i64,
                None => -ENOTCONN,
            },
            _ => -EBADF,
        }
    }

    pub(crate) fn pidfd_open(&self, pid: i64) -> i64 {
        let mut w = self.w.borrow_mut();
        if let Some(e) = w.pidfd_open_error {
            return -e;
        }
        i64::from(w.allocate(Open::Pidfd(pid)))
    }

    pub(crate) fn send(&self, fd: i32, data: &[u8], pass_fd: i32) -> i64 {
        assert!(self.is_bus(fd));
        let mut w = self.w.borrow_mut();
        if w.bus.flaky {
            w.bus.flip_send = !w.bus.flip_send;
            if w.bus.flip_send {
                return -EAGAIN;
            }
        }
        let passed = if pass_fd >= 0 {
            match w.fds.get(&pass_fd) {
                Some(Open::Pidfd(pid)) => Some(*pid),
                other => panic!("entry passed descriptor {pass_fd} ({other:?}), not a pidfd"),
            }
        } else {
            None
        };
        let n = if w.bus.send_limit == 0 {
            data.len()
        } else {
            data.len().min(w.bus.send_limit)
        };
        w.bus.wire.push(Wire::Sent(data[..n].to_vec()));
        w.bus.receive(&data[..n], passed);
        n as i64
    }

    pub(crate) fn recv(&self, fd: i32, buf: &mut [MaybeUninit<u8>]) -> i64 {
        assert!(self.is_bus(fd));
        let mut w = self.w.borrow_mut();
        if w.bus.ancillary {
            return E_ANCILLARY;
        }
        if w.bus.outbox.is_empty() {
            return if w.bus.eof { 0 } else { -EAGAIN };
        }
        if w.bus.flaky {
            w.bus.flip_recv = !w.bus.flip_recv;
            if w.bus.flip_recv {
                return -EAGAIN;
            }
        }
        let mut n = buf.len().min(w.bus.outbox.len());
        if let Some(limit) = w.bus.recv_script.pop_front() {
            n = n.min(limit);
        } else if w.bus.fragment != 0 {
            n = n.min(w.bus.fragment);
        }
        let chunk: Vec<u8> = w.bus.outbox.drain(..n).collect();
        w.bus.wire.push(Wire::Received(chunk.clone()));
        write(buf, &chunk) as i64
    }

    pub(crate) fn poll(&self, fd: i32, events: i16, timeout_ns: u64) -> i64 {
        assert!(timeout_ns > 0);
        if fd == -1 {
            // No descriptor: the kernel waits out the timeout.
            let mut w = self.w.borrow_mut();
            w.bus.pauses.push(timeout_ns);
            if let Some(now) = w.clock {
                w.clock = Some(now.saturating_add(timeout_ns));
            }
            return 0;
        }
        assert!(self.is_bus(fd));
        let mut w = self.w.borrow_mut();
        if events == POLLOUT {
            return 1;
        }
        assert_eq!(events, POLLIN);
        if !w.bus.outbox.is_empty() || w.bus.eof {
            return 1;
        }
        // Nothing will arrive: the full timeout passes.
        if let Some(now) = w.clock {
            w.clock = Some(now.saturating_add(timeout_ns));
        }
        0
    }
}
