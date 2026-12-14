//! ADR 0101 Proof 3 guest driver and outside observer (static musl, std only).
//!
//! PID 1 starts this program from `arx-entry-proof.service` with the raw
//! virtio port `/dev/vport0p1` as fd 0 (`StandardInput=socket`). It never
//! changes `arxd.service`. It drives the unit only through PID 1's private
//! D-Bus endpoint `/run/systemd/private` and observes every case from outside
//! the entry: PID 1's unit and command records, the runtime and state
//! directories, and, for the direct vectors, a `ptrace` syscall trace of the
//! child from `execve` to its exit.
//!
//! Port protocol (host side: `tools/ci/entry_proof/protocol.py`):
//!   guest -> `ARXENTRY1 READY\n`
//!   host  -> 32 random bytes
//!   guest -> the same 32 bytes, u32be length, JSON summary, `ARXENTRY1 DONE\n`
//!   host  -> `ARXENTRY1 ACK\n`, then the guest exits 0 and PID 1 powers off.
//!
//! The driver reports observations only. The host decides every verdict.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const ARXD: &str = "/usr/local/libexec/arxcovo/arxd";
const B1: &str = "/usr/local/libexec/arxcovo/arxcovo-b1";
const TAG: &str = "--unit-abi=d2-2";
const UNIT: &str = "arxd.service";
const UNIT_OBJECT: &str = "/org/freedesktop/systemd1/unit/arxd_2eservice";
const MANAGER: &str = "/org/freedesktop/systemd1";
const MANAGER_IFACE: &str = "org.freedesktop.systemd1.Manager";
const UNIT_IFACE: &str = "org.freedesktop.systemd1.Unit";
const SERVICE_IFACE: &str = "org.freedesktop.systemd1.Service";
const PRIVATE_BUS: &str = "/run/systemd/private";
const RUNTIME: &str = "/run/arxcovo";
const STATE: &str = "/var/lib/arxcovo";
const HELD: &str = "/var/lib/arxcovo-held";
const STATE_FILES: [&str; 3] = [
    "activity.lock",
    "activity.sqlite3",
    "activity.sqlite3-journal",
];

const READY: &[u8] = b"ARXENTRY1 READY\n";
const DONE: &[u8] = b"ARXENTRY1 DONE\n";
const ACK: &[u8] = b"ARXENTRY1 ACK\n";
const SCHEMA: &str = "arx-entry-proof/1";

const POLL: Duration = Duration::from_millis(100);
/// Pause after a terminal state before the final read. PID 1 sweeps its GC
/// queue on the next loop iteration, so a collected unit would already read
/// back blank (fresh object, empty invocation) and fail `same-activation`.
const SETTLE: Duration = Duration::from_millis(300);
const WAIT: Duration = Duration::from_secs(90);

fn fail<T>(what: &'static str) -> io::Result<T> {
    Err(io::Error::other(what))
}

// ---------------------------------------------------------------------------
// Raw syscalls for ptrace and wait4. std exposes neither.

#[allow(clippy::too_many_arguments)]
unsafe fn syscall4(nr: usize, a: usize, b: usize, c: usize, d: usize) -> isize {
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

const SYS_WAIT4: usize = 61;
const SYS_PTRACE: usize = 101;
const SYS_KILL: usize = 62;
const PTRACE_TRACEME: usize = 0;
const PTRACE_GETREGS: usize = 12;
const PTRACE_SYSCALL: usize = 24;
const PTRACE_SETOPTIONS: usize = 0x4200;
const PTRACE_O_TRACESYSGOOD: usize = 1;
const PTRACE_O_EXITKILL: usize = 0x10_0000;
const WALL: usize = 0x4000_0000;
const SIGTRAP: i32 = 5;
const SIGKILL: usize = 9;

fn wait4(pid: i32) -> io::Result<i32> {
    let mut status: i32 = 0;
    loop {
        // SAFETY: wait4 writes one int to `status`.
        let r = unsafe { syscall4(SYS_WAIT4, pid as usize, (&raw mut status) as usize, WALL, 0) };
        if r == pid as isize {
            return Ok(status);
        }
        if r != -4 {
            return fail("wait4");
        }
    }
}

fn ptrace(request: usize, pid: i32, addr: usize, data: usize) -> isize {
    // SAFETY: the requests used here read registers into a caller buffer or
    // only resume a stopped tracee.
    unsafe { syscall4(SYS_PTRACE, request, pid as usize, addr, data) }
}

/// What a traced child did between `execve` and its exit.
struct Trace {
    exit: Option<i32>,
    signal: Option<i32>,
    count: u32,
    distinct: BTreeSet<u64>,
    last: Option<u64>,
    exit_group_arg: Option<u64>,
}

#[derive(Clone, Copy)]
enum Envp {
    Empty,
    One(&'static str),
    Inherit,
    InheritPlus(&'static str),
}

fn traced(path: &str, argv0: &str, args: &[&str], envp: Envp) -> io::Result<Trace> {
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
// D-Bus wire format (little endian) for PID 1's private endpoint.

#[derive(Clone, Debug)]
enum V {
    U(u64),
    I(i64),
    S(String),
    Bytes(Vec<u8>),
    A(Vec<V>),
    St(Vec<V>),
}

impl V {
    fn u(&self) -> io::Result<u64> {
        match self {
            V::U(v) => Ok(*v),
            _ => fail("expected unsigned"),
        }
    }
    fn i(&self) -> io::Result<i64> {
        match self {
            V::I(v) => Ok(*v),
            _ => fail("expected signed"),
        }
    }
    fn s(&self) -> io::Result<String> {
        match self {
            V::S(v) => Ok(v.clone()),
            _ => fail("expected string"),
        }
    }
    fn strings(&self) -> io::Result<Vec<String>> {
        match self {
            V::A(items) => items.iter().map(V::s).collect(),
            _ => fail("expected string array"),
        }
    }
}

struct W {
    b: Vec<u8>,
}

impl W {
    fn new() -> Self {
        W { b: Vec::new() }
    }
    fn pad(&mut self, n: usize) {
        while self.b.len() % n != 0 {
            self.b.push(0);
        }
    }
    fn u8(&mut self, v: u8) {
        self.b.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.pad(4);
        self.b.extend_from_slice(&v.to_le_bytes());
    }
    fn i32(&mut self, v: i32) {
        self.pad(4);
        self.b.extend_from_slice(&v.to_le_bytes());
    }
    fn string(&mut self, s: &str) {
        self.u32(s.len() as u32);
        self.b.extend_from_slice(s.as_bytes());
        self.b.push(0);
    }
    fn sig(&mut self, s: &str) {
        self.b.push(s.len() as u8);
        self.b.extend_from_slice(s.as_bytes());
        self.b.push(0);
    }
    fn array(&mut self, align: usize, f: impl FnOnce(&mut W)) {
        self.u32(0);
        let at = self.b.len() - 4;
        self.pad(align);
        let start = self.b.len();
        f(self);
        let n = (self.b.len() - start) as u32;
        self.b[at..at + 4].copy_from_slice(&n.to_le_bytes());
    }
    fn strings(&mut self, items: &[&str]) {
        self.array(4, |w| {
            for item in items {
                w.string(item);
            }
        });
    }
}

struct R<'a> {
    b: &'a [u8],
    p: usize,
    depth: u32,
}

impl R<'_> {
    fn align(&mut self, n: usize) -> io::Result<()> {
        let p = self.p.div_ceil(n) * n;
        if p > self.b.len() {
            return fail("short body");
        }
        self.p = p;
        Ok(())
    }
    fn take(&mut self, n: usize) -> io::Result<&[u8]> {
        if self.b.len() - self.p < n {
            return fail("short body");
        }
        let s = &self.b[self.p..self.p + n];
        self.p += n;
        Ok(s)
    }
    fn fixed<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        self.align(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }
    fn string(&mut self, len: usize) -> io::Result<String> {
        if len > 65536 {
            return fail("long string");
        }
        let bytes = self.take(len + 1)?;
        if bytes[len] != 0 {
            return fail("string terminator");
        }
        String::from_utf8(bytes[..len].to_vec()).map_err(|_| io::Error::other("utf8"))
    }
}

fn span(sig: &[u8], i: usize) -> io::Result<usize> {
    let Some(&c) = sig.get(i) else {
        return fail("signature");
    };
    match c {
        b'a' => span(sig, i + 1),
        b'(' | b'{' => {
            let close = if c == b'(' { b')' } else { b'}' };
            let mut j = i + 1;
            while sig.get(j) != Some(&close) {
                j = span(sig, j)? + 1;
            }
            Ok(j)
        }
        b'y' | b'b' | b'n' | b'q' | b'i' | b'u' | b'x' | b't' | b'd' | b'h' | b's' | b'o'
        | b'g' | b'v' => Ok(i),
        _ => fail("signature"),
    }
}

fn alignment(c: u8) -> usize {
    match c {
        b'y' | b'g' | b'v' => 1,
        b'n' | b'q' => 2,
        b'x' | b't' | b'd' | b'(' | b'{' => 8,
        _ => 4,
    }
}

fn parse(r: &mut R<'_>, sig: &[u8], i: usize) -> io::Result<V> {
    r.depth += 1;
    if r.depth > 32 {
        return fail("nesting");
    }
    let v = match sig[i] {
        b'y' => V::U(u64::from(r.take(1)?[0])),
        b'b' | b'u' | b'h' => V::U(u64::from(u32::from_le_bytes(r.fixed()?))),
        b'q' => V::U(u64::from(u16::from_le_bytes(r.fixed()?))),
        b'n' => V::I(i64::from(i16::from_le_bytes(r.fixed()?))),
        b'i' => V::I(i64::from(i32::from_le_bytes(r.fixed()?))),
        b'x' => V::I(i64::from_le_bytes(r.fixed()?)),
        b't' | b'd' => V::U(u64::from_le_bytes(r.fixed()?)),
        b's' | b'o' => {
            let len = u32::from_le_bytes(r.fixed()?) as usize;
            V::S(r.string(len)?)
        }
        b'g' => {
            let len = usize::from(r.take(1)?[0]);
            V::S(r.string(len)?)
        }
        b'v' => {
            let len = usize::from(r.take(1)?[0]);
            let inner = r.string(len)?.into_bytes();
            if inner.is_empty() || span(&inner, 0)? + 1 != inner.len() {
                return fail("variant signature");
            }
            parse(r, &inner, 0)?
        }
        b'a' => {
            let len = u32::from_le_bytes(r.fixed()?) as usize;
            if len > 1 << 22 {
                return fail("long array");
            }
            let elem = i + 1;
            r.align(alignment(sig[elem]))?;
            let end = r.p + len;
            if end > r.b.len() {
                return fail("short array");
            }
            if sig[elem] == b'y' {
                V::Bytes(r.take(len)?.to_vec())
            } else {
                let mut items = Vec::new();
                while r.p < end {
                    items.push(parse(r, sig, elem)?);
                    if items.len() > 4096 {
                        return fail("array items");
                    }
                }
                if r.p != end {
                    return fail("array bounds");
                }
                V::A(items)
            }
        }
        b'(' | b'{' => {
            r.align(8)?;
            let close = if sig[i] == b'(' { b')' } else { b'}' };
            let mut j = i + 1;
            let mut fields = Vec::new();
            while sig[j] != close {
                fields.push(parse(r, sig, j)?);
                j = span(sig, j)? + 1;
            }
            V::St(fields)
        }
        _ => return fail("signature"),
    };
    r.depth -= 1;
    Ok(v)
}

fn parse_body(sig: &str, body: &[u8]) -> io::Result<Vec<V>> {
    let sig = sig.as_bytes();
    let mut r = R {
        b: body,
        p: 0,
        depth: 0,
    };
    let mut out = Vec::new();
    let mut i = 0;
    while i < sig.len() {
        out.push(parse(&mut r, sig, i)?);
        i = span(sig, i)? + 1;
    }
    if r.p != body.len() {
        return fail("trailing body");
    }
    Ok(out)
}

struct Reply {
    signature: String,
    body: Vec<u8>,
}

struct Bus {
    s: UnixStream,
    serial: u32,
}

fn read_line(s: &mut UnixStream) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while line.len() < 512 {
        s.read_exact(&mut byte)?;
        line.push(byte[0]);
        if line.ends_with(b"\r\n") {
            return Ok(line);
        }
    }
    fail("auth line")
}

impl Bus {
    fn connect() -> io::Result<Bus> {
        let mut s = UnixStream::connect(PRIVATE_BUS)?;
        s.set_read_timeout(Some(Duration::from_secs(180)))?;
        s.set_write_timeout(Some(Duration::from_secs(30)))?;
        // `BEGIN` travels with `AUTH`, as sd-bus's own client sends it
        // (systemd v259.5 `bus-socket.c:745-769`). PID 1's sd-bus defers the
        // buffered `BEGIN`, writes `OK`, then rechecks the buffered `BEGIN`
        // and enters RUNNING before it reads again (`bus-socket.c:432-447,
        // 540-555`), so the first call lands in a fresh read. A separate
        // `BEGIN` can share one read with that call; `bus-socket.c:432-447`
        // keeps the trailing bytes in `rbuffer`, and RUNNING waits only on
        // parsed messages (`sd-bus.c:2586-2631`), stranding the call.
        s.write_all(b"\0AUTH EXTERNAL 30\r\nBEGIN\r\n")?;
        if !read_line(&mut s)?.starts_with(b"OK ") {
            return fail("auth");
        }
        Ok(Bus { s, serial: 0 })
    }

    fn call(
        &mut self,
        path: &str,
        iface: &str,
        member: &str,
        sig: &str,
        body: &[u8],
    ) -> io::Result<Reply> {
        self.serial += 1;
        let mut w = W::new();
        for v in [b'l', 1, 0, 1] {
            w.u8(v);
        }
        w.u32(body.len() as u32);
        w.u32(self.serial);
        w.array(8, |w| {
            let field = |w: &mut W, code: u8, kind: &str, value: &str| {
                w.pad(8);
                w.u8(code);
                w.sig(kind);
                if kind == "g" {
                    w.sig(value);
                } else {
                    w.string(value);
                }
            };
            field(w, 1, "o", path);
            field(w, 2, "s", iface);
            field(w, 3, "s", member);
            field(w, 6, "s", "org.freedesktop.systemd1");
            if !sig.is_empty() {
                field(w, 8, "g", sig);
            }
        });
        w.pad(8);
        w.b.extend_from_slice(body);
        self.s.write_all(&w.b)?;
        for _ in 0..100_000 {
            let mut head = [0u8; 16];
            self.s.read_exact(&mut head)?;
            if head[0] != b'l' || head[3] != 1 {
                return fail("message header");
            }
            let body_len = u32::from_le_bytes(head[4..8].try_into().unwrap()) as usize;
            let fields_len = u32::from_le_bytes(head[12..16].try_into().unwrap()) as usize;
            if fields_len > 65536 || body_len > 1 << 24 {
                return fail("message size");
            }
            let fields_end = 16 + fields_len;
            let body_start = fields_end.div_ceil(8) * 8;
            let mut message = head.to_vec();
            message.resize(body_start + body_len, 0);
            self.s.read_exact(&mut message[16..])?;
            let mut r = R {
                b: &message[..fields_end],
                p: 16,
                depth: 0,
            };
            let (mut reply_serial, mut signature) = (None, String::new());
            while r.p < fields_end {
                r.align(8)?;
                let code = r.take(1)?[0];
                let len = usize::from(r.take(1)?[0]);
                let kind = r.string(len)?.into_bytes();
                if kind.is_empty() || span(&kind, 0)? + 1 != kind.len() {
                    return fail("field signature");
                }
                let value = parse(&mut r, &kind, 0)?;
                match code {
                    5 => reply_serial = Some(value.u()?),
                    8 => signature = value.s()?,
                    _ => {}
                }
            }
            if reply_serial != Some(u64::from(self.serial)) {
                continue; // A signal or an unrelated message.
            }
            return match head[1] {
                2 => Ok(Reply {
                    signature,
                    body: message[body_start..].to_vec(),
                }),
                3 => fail("error reply"),
                _ => fail("message type"),
            };
        }
        fail("no reply")
    }

    fn manager(&mut self, member: &str, sig: &str, body: &[u8]) -> io::Result<Reply> {
        self.call(MANAGER, MANAGER_IFACE, member, sig, body)
    }

    fn unit_call(
        &mut self,
        member: &str,
        extra: impl FnOnce(&mut W),
        sig: &str,
    ) -> io::Result<Reply> {
        let mut w = W::new();
        w.string(UNIT);
        extra(&mut w);
        self.manager(member, sig, &w.b)
    }

    fn get(&mut self, path: &str, iface: &str, name: &str) -> io::Result<V> {
        let mut w = W::new();
        w.string(iface);
        w.string(name);
        let reply = self.call(path, "org.freedesktop.DBus.Properties", "Get", "ss", &w.b)?;
        if reply.signature != "v" {
            return fail("property signature");
        }
        let mut values = parse_body("v", &reply.body)?;
        Ok(values.remove(0))
    }
    fn unit(&mut self, name: &str) -> io::Result<V> {
        self.get(UNIT_OBJECT, UNIT_IFACE, name)
    }
    fn service(&mut self, name: &str) -> io::Result<V> {
        self.get(UNIT_OBJECT, SERVICE_IFACE, name)
    }
    fn environment(&mut self) -> io::Result<Vec<String>> {
        self.get(MANAGER, MANAGER_IFACE, "Environment")?.strings()
    }
    fn set_environment(&mut self, member: &str, items: &[&str]) -> io::Result<()> {
        let mut w = W::new();
        w.strings(items);
        self.manager(member, "as", &w.b).map(|_| ())
    }
    fn state(&mut self) -> io::Result<(String, String)> {
        Ok((self.unit("ActiveState")?.s()?, self.unit("SubState")?.s()?))
    }
    fn invocation(&mut self) -> io::Result<String> {
        match self.unit("InvocationID")? {
            V::Bytes(b) => Ok(b.iter().map(|x| format!("{x:02x}")).collect()),
            _ => fail("invocation"),
        }
    }
}

// ---------------------------------------------------------------------------
// Fixed-schema JSON output. Every guest string is printable ASCII or escaped.

fn js(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(c),
            _ => out.push_str(&format!("\\u{:04x}", u32::from(c) & 0xffff)),
        }
    }
    out.push('"');
    out
}

fn jlist(items: &[String]) -> String {
    format!(
        "[{}]",
        items.iter().map(|s| js(s)).collect::<Vec<_>>().join(",")
    )
}

fn jobj(fields: &[(&str, String)]) -> String {
    format!(
        "{{{}}}",
        fields
            .iter()
            .map(|(k, v)| format!("{}:{v}", js(k)))
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn jopt(v: Option<String>) -> String {
    v.unwrap_or_else(|| "null".into())
}

// ---------------------------------------------------------------------------
// Outside observations of arxd.service.

fn snapshot(bus: &mut Bus) -> io::Result<String> {
    let (active, sub) = bus.state()?;
    let mut posts = Vec::new();
    match bus.service("ExecStopPost")? {
        V::A(items) => {
            for item in items {
                let V::St(f) = item else {
                    return fail("ExecStopPost");
                };
                if f.len() != 10 {
                    return fail("ExecStopPost");
                }
                posts.push(jobj(&[
                    ("path", js(&f[0].s()?)),
                    ("argv", jlist(&f[1].strings()?)),
                    ("pid", f[7].u()?.to_string()),
                    ("start", f[4].u()?.to_string()),
                    ("exit", f[6].u()?.to_string()),
                    ("code", f[8].i()?.to_string()),
                    ("status", f[9].i()?.to_string()),
                ]));
            }
        }
        _ => return fail("ExecStopPost"),
    }
    Ok(jobj(&[
        ("active", js(&active)),
        ("sub", js(&sub)),
        ("result", js(&bus.service("Result")?.s()?)),
        ("main_pid", bus.service("MainPID")?.u()?.to_string()),
        ("control_pid", bus.service("ControlPID")?.u()?.to_string()),
        (
            "exec_main_pid",
            bus.service("ExecMainPID")?.u()?.to_string(),
        ),
        (
            "exec_main_code",
            bus.service("ExecMainCode")?.i()?.to_string(),
        ),
        (
            "exec_main_status",
            bus.service("ExecMainStatus")?.i()?.to_string(),
        ),
        (
            "exec_main_start",
            bus.service("ExecMainStartTimestampMonotonic")?
                .u()?
                .to_string(),
        ),
        (
            "exec_main_exit",
            bus.service("ExecMainExitTimestampMonotonic")?
                .u()?
                .to_string(),
        ),
        (
            "inactive_exit",
            bus.unit("InactiveExitTimestampMonotonic")?.u()?.to_string(),
        ),
        (
            "active_enter",
            bus.unit("ActiveEnterTimestampMonotonic")?.u()?.to_string(),
        ),
        ("invocation", js(&bus.invocation()?)),
        ("restart_mode", js(&bus.service("RestartMode")?.s()?)),
        ("n_restarts", bus.service("NRestarts")?.u()?.to_string()),
        ("stop_post", format!("[{}]", posts.join(","))),
    ]))
}

fn terminal(active: &str, sub: &str) -> bool {
    matches!(active, "inactive" | "failed") && matches!(sub, "dead" | "failed")
}

/// PID 1 entered `active/running`: it accepted `READY=1` from the main process.
fn ready(active: &str, sub: &str) -> bool {
    active == "active" && sub == "running"
}

/// Absence is an observation; any other error is a failed observation.
fn absent<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn endpoint_present() -> io::Result<bool> {
    match absent(fs::symlink_metadata(format!("{RUNTIME}/arxd.sock")))? {
        None => Ok(false),
        Some(m) if m.file_type().is_socket() => Ok(true),
        Some(_) => fail("endpoint type"),
    }
}

fn activation_dirs() -> io::Result<u64> {
    let Some(dir) = absent(fs::read_dir(RUNTIME))? else {
        return Ok(0);
    };
    let mut count = 0;
    for entry in dir {
        if entry?.file_name().as_encoded_bytes().starts_with(b".arxd-") {
            count += 1;
        }
    }
    Ok(count)
}

/// Device, inode, size and nanosecond mtime of every provisioned state file.
fn state_fingerprint() -> io::Result<Vec<(String, u64, u64, u64, i64, i64)>> {
    let mut rows = Vec::new();
    // The failed-start case moves the whole directory away.
    let Some(dir) = absent(fs::read_dir(STATE))? else {
        return Ok(rows);
    };
    for entry in dir {
        let entry = entry?;
        let m = entry.metadata()?;
        rows.push((
            entry.file_name().to_string_lossy().into_owned(),
            m.dev(),
            m.ino(),
            m.size(),
            m.mtime(),
            m.mtime_nsec(),
        ));
    }
    rows.sort();
    Ok(rows)
}

#[derive(Clone, Copy, PartialEq)]
enum After {
    /// Expect the main process to exit before `READY=1`.
    SelfExit,
    /// `StopUnit` after `READY=1`.
    Stop,
    /// `KillUnit` main `SIGKILL` after `READY=1`, then the automatic restart.
    Kill,
}

struct Watch {
    seen_running: bool,
}

/// Poll until `done(active, sub)` and return the exact state that satisfied
/// it, or `None` at the deadline. `seen_running` records only a polled
/// `active/running`; the snapshots' `ActiveEnterTimestampMonotonic` is the
/// independent record of a READY that fell between two polls.
fn wait(
    bus: &mut Bus,
    watch: &mut Watch,
    done: impl Fn(&str, &str) -> bool,
) -> io::Result<Option<(String, String)>> {
    let deadline = Instant::now() + WAIT;
    loop {
        let (active, sub) = bus.state()?;
        if ready(&active, &sub) {
            watch.seen_running = true;
        }
        if done(&active, &sub) {
            return Ok(Some((active, sub)));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(POLL);
    }
}

fn is_ready(observed: &Option<(String, String)>) -> bool {
    observed.as_ref().is_some_and(|(a, s)| ready(a, s))
}

fn activation(bus: &mut Bus, after: After, reload: bool) -> io::Result<String> {
    let pre = snapshot(bus)?;
    let state_before = state_fingerprint()?;
    bus.unit_call("ResetFailedUnit", |_| {}, "s")?;
    let reload_before = !reload || reload_manager(bus).is_ok();
    // The baseline is read after any reload, so the reload cannot move it.
    let before_invocation = bus.invocation()?;
    let start_job = bus
        .unit_call("StartUnit", |w| w.string("replace"), "ss")
        .is_ok();
    let mut watch = Watch {
        seen_running: false,
    };
    // The activation begins when PID 1 acquires a new, non-empty invocation ID.
    let deadline = Instant::now() + WAIT;
    let mut began = false;
    while start_job && Instant::now() < deadline {
        let invocation = bus.invocation()?;
        if !invocation.is_empty() && invocation != before_invocation {
            began = true;
            break;
        }
        std::thread::sleep(POLL);
    }
    let settled = if began {
        wait(bus, &mut watch, |a, s| ready(a, s) || terminal(a, s))?
    } else {
        None
    };
    let (mut running, mut crash, mut restart) = (None, None, None);
    let (mut endpoint_live, mut endpoint_at_crash, mut reload_mid) = (false, None, None);
    let mut complete = settled.is_some();
    if is_ready(&settled) {
        running = Some(snapshot(bus)?);
        endpoint_live = endpoint_present()?;
        match after {
            After::SelfExit => {
                // A refusal case reached READY: the host fails it. Stop now
                // instead of waiting out the timeout.
                bus.unit_call("StopUnit", |w| w.string("replace"), "ss")?;
            }
            After::Stop => {
                if reload {
                    reload_mid = Some(reload_manager(bus).is_ok());
                }
                bus.unit_call("StopUnit", |w| w.string("replace"), "ss")?;
            }
            After::Kill => {
                bus.unit_call(
                    "KillUnit",
                    |w| {
                        w.string("main");
                        w.i32(9)
                    },
                    "ssi",
                )?;
                complete = wait(bus, &mut watch, |_, s| s == "auto-restart")?.is_some();
                if complete {
                    crash = Some(snapshot(bus)?);
                    endpoint_at_crash = Some(endpoint_present()?);
                    watch.seen_running = false;
                    let restarted = wait(bus, &mut watch, |a, s| ready(a, s) || terminal(a, s))?;
                    complete = restarted.is_some();
                    if is_ready(&restarted) {
                        restart = Some(snapshot(bus)?);
                    }
                }
                bus.unit_call("StopUnit", |w| w.string("replace"), "ss")?;
            }
        }
    }
    let mut stopped = wait(bus, &mut watch, terminal)?.is_some();
    if !stopped {
        // Never leave a restart loop running into the next case.
        let _ = bus.unit_call("StopUnit", |w| w.string("replace"), "ss");
        stopped = wait(bus, &mut watch, terminal)?.is_some();
        complete = false;
    }
    // The final record must still be this activation's after PID 1's GC
    // sweep (the driver unit's `Before=arxd.service` reference keeps it).
    std::thread::sleep(SETTLE);
    let last = snapshot(bus)?;
    Ok(jobj(&[
        ("start_job", start_job.to_string()),
        ("complete", (complete && stopped).to_string()),
        ("reload_before", reload_before.to_string()),
        ("reload_mid", jopt(reload_mid.map(|v: bool| v.to_string()))),
        ("seen_running", watch.seen_running.to_string()),
        ("endpoint_live", endpoint_live.to_string()),
        (
            "endpoint_at_crash",
            jopt(endpoint_at_crash.map(|v: bool| v.to_string())),
        ),
        ("pre", pre),
        ("running", jopt(running)),
        ("crash", jopt(crash)),
        ("restart", jopt(restart)),
        ("final", last),
        ("endpoint_after", endpoint_present()?.to_string()),
        ("activation_dirs_after", activation_dirs()?.to_string()),
        (
            "state_changed",
            (state_fingerprint()? != state_before).to_string(),
        ),
    ]))
}

fn reload_manager(bus: &mut Bus) -> io::Result<()> {
    let result = bus.manager("Reload", "", &[]).map(|_| ());
    if result.is_err() {
        // PID 1 keeps private connections across a reload; reconnect anyway
        // if this one was lost, and report the failed reply.
        *bus = Bus::connect()?;
    }
    result
}

// ---------------------------------------------------------------------------
// Provisioning the ordinary service state (what the owner install creates).

fn provision() -> io::Result<()> {
    let mut dirs = fs::DirBuilder::new();
    dirs.mode(0o755);
    for dir in ["/var/tmp", "/var/lib"] {
        if fs::symlink_metadata(dir).is_err() {
            dirs.create(dir)?;
        }
    }
    fs::set_permissions("/var/tmp", fs::Permissions::from_mode(0o1777))?;
    fs::DirBuilder::new().mode(0o700).create(STATE)?;
    for name in STATE_FILES {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(format!("{STATE}/{name}"))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------

/// (label, manager entry, key). PID 1's `SetEnvironment` itself strips some
/// keys (`sanitize_environment` in `src/core/manager.c`, systemd 259.5). Of
/// these ten it strips only `MAINPID`; the host requires that filtering, and
/// the entry refusal of `MAINPID` stays covered by
/// `crates/arx-entry/src/tests/environment.rs`.
const ENVIRONMENT: [(&str, &str, &str); 10] = [
    ("lang_altered", "LANG=C", "LANG"),
    ("language", "LANGUAGE=en_US:en", "LANGUAGE"),
    ("lc_all", "LC_ALL=C.UTF-8", "LC_ALL"),
    ("lc_ctype", "LC_CTYPE=C.UTF-8", "LC_CTYPE"),
    ("term", "TERM=linux", "TERM"),
    ("colorterm", "COLORTERM=truecolor", "COLORTERM"),
    ("no_color", "NO_COLOR=1", "NO_COLOR"),
    ("extra_entry", "ARX_PROOF_EXTRA=1", "ARX_PROOF_EXTRA"),
    ("mainpid", "MAINPID=1", "MAINPID"),
    ("mainpidfdid", "MAINPIDFDID=1", "MAINPIDFDID"),
];

/// (label, image, argv[0], remaining argv, envp)
const DIRECT: [(&str, &str, &str, &[&str], Envp); 20] = [
    (
        "role1_outside_unit",
        ARXD,
        ARXD,
        &["service", "run", TAG],
        Envp::Inherit,
    ),
    (
        "role2_outside_post_stop",
        ARXD,
        ARXD,
        &["service", "stop-cleanup", TAG],
        Envp::InheritPlus("SERVICE_RESULT=success"),
    ),
    (
        "run_argv0_mismatch",
        ARXD,
        "arxd",
        &["service", "run", TAG],
        Envp::Inherit,
    ),
    (
        "stop_cleanup_argv0_mismatch",
        ARXD,
        "arxd",
        &["service", "stop-cleanup", TAG],
        Envp::InheritPlus("SERVICE_RESULT=success"),
    ),
    (
        "run_wrong_tag",
        ARXD,
        ARXD,
        &["service", "run", "--unit-abi=d2-0"],
        Envp::Inherit,
    ),
    (
        "run_extra_argument",
        ARXD,
        ARXD,
        &["service", "run", TAG, "extra"],
        Envp::Inherit,
    ),
    (
        "b1_actor_missing_tag",
        ARXD,
        "arxd",
        &["b1-actor"],
        Envp::Empty,
    ),
    (
        "b1_actor_wrong_argv0",
        ARXD,
        ARXD,
        &["b1-actor", TAG],
        Envp::Empty,
    ),
    (
        "b1_actor_environment",
        ARXD,
        "arxd",
        &["b1-actor", TAG],
        Envp::One("A=1"),
    ),
    (
        "b1_actor_extra_argument",
        ARXD,
        "arxd",
        &["b1-actor", TAG, "extra"],
        Envp::Empty,
    ),
    ("role4_exact", ARXD, "arxd", &["b1-actor", TAG], Envp::Empty),
    (
        "test_actor_mixed",
        ARXD,
        "arxd",
        &["linux-test-actor", "service", "run"],
        Envp::Empty,
    ),
    (
        "test_bootstrap_mixed",
        ARXD,
        "arxd",
        &["--linux-test-bootstrap", TAG],
        Envp::Empty,
    ),
    (
        "ordinary_dispatch",
        ARXD,
        "arxd",
        &["service", "bogus"],
        Envp::Empty,
    ),
    ("role3_exact", B1, "arxcovo-b1", &[TAG], Envp::Empty),
    ("b1_missing_tag", B1, "arxcovo-b1", &[], Envp::Empty),
    (
        "b1_wrong_tag",
        B1,
        "arxcovo-b1",
        &["--unit-abi=d2-0"],
        Envp::Empty,
    ),
    (
        "b1_extra_argument",
        B1,
        "arxcovo-b1",
        &[TAG, "x"],
        Envp::Empty,
    ),
    ("b1_wrong_argv0", B1, B1, &[TAG], Envp::Empty),
    ("b1_environment", B1, "arxcovo-b1", &[TAG], Envp::One("A=1")),
];

fn trace_json(trace: &Trace) -> String {
    jobj(&[
        ("exit", jopt(trace.exit.map(|v| v.to_string()))),
        ("signal", jopt(trace.signal.map(|v| v.to_string()))),
        ("count", trace.count.to_string()),
        (
            "syscalls",
            format!(
                "[{}]",
                trace
                    .distinct
                    .iter()
                    .map(u64::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        ),
        ("last", jopt(trace.last.map(|v| v.to_string()))),
        (
            "exit_group_arg",
            jopt(trace.exit_group_arg.map(|v| v.to_string())),
        ),
    ])
}

fn summary(nonce: &[u8]) -> io::Result<String> {
    let mut bus = Bus::connect()?;
    let unit_object = {
        let mut w = W::new();
        w.string(UNIT);
        let reply = bus.manager("LoadUnit", "s", &w.b)?;
        parse_body(&reply.signature, &reply.body)?.remove(0).s()?
    };
    let baseline = bus.environment()?;
    provision()?;

    let mut lifecycle = Vec::new();
    // Ordered: cold_start must be the first activation since boot.
    lifecycle.push(("cold_start", activation(&mut bus, After::Stop, false)?));
    fs::rename(STATE, HELD)?;
    let failed = activation(&mut bus, After::SelfExit, false);
    fs::rename(HELD, STATE)?;
    lifecycle.push(("failed_start", failed?));
    lifecycle.push(("clean_stop", activation(&mut bus, After::Stop, false)?));
    lifecycle.push(("crash_restart", activation(&mut bus, After::Kill, false)?));
    lifecycle.push(("daemon_reload", activation(&mut bus, After::Stop, true)?));

    let mut environment = Vec::new();
    for (label, set, key) in ENVIRONMENT {
        bus.set_environment("SetEnvironment", &[set])?;
        let injected = bus.environment()?;
        // Start only when PID 1 kept the entry. A filtered entry would start
        // an ordinary service that reaches READY, so report no activation.
        let run = if injected.iter().any(|entry| entry == set) {
            Some(activation(&mut bus, After::SelfExit, false)?)
        } else {
            None
        };
        bus.set_environment("UnsetEnvironment", &[key])?;
        let restored = bus.environment()?;
        environment.push((
            label,
            jobj(&[
                ("manager_environment", jlist(&injected)),
                ("activation", jopt(run)),
                ("restored_environment", jlist(&restored)),
            ]),
        ));
    }

    let mut direct = Vec::new();
    for (label, image, argv0, args, envp) in DIRECT {
        direct.push((label, trace_json(&traced(image, argv0, args, envp)?)));
    }

    let nonce_hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    Ok(jobj(&[
        ("schema", js(SCHEMA)),
        ("nonce", js(&nonce_hex)),
        (
            "manager",
            jobj(&[
                ("baseline_environment", jlist(&baseline)),
                ("unit_object", js(&unit_object)),
            ]),
        ),
        ("lifecycle", jobj(&lifecycle)),
        ("environment", jobj(&environment)),
        ("direct", jobj(&direct)),
    ]))
}

fn run() -> io::Result<()> {
    // SAFETY: PID 1 passes the opened virtio port as fd 0 and nothing else
    // in this process uses fd 0.
    let mut port = unsafe { File::from_raw_fd(0) };
    port.write_all(READY)?;
    let mut nonce = [0u8; 32];
    port.read_exact(&mut nonce)?;
    let report = summary(&nonce)?;
    if report.len() > 256 * 1024 {
        return fail("summary size");
    }
    let mut out = nonce.to_vec();
    out.extend_from_slice(&(report.len() as u32).to_be_bytes());
    out.extend_from_slice(report.as_bytes());
    out.extend_from_slice(DONE);
    port.write_all(&out)?;
    let mut ack = [0u8; ACK.len()];
    port.read_exact(&mut ack)?;
    if ack != ACK {
        return fail("ack");
    }
    Ok(())
}

fn main() {
    // Exit status only. PID 1 powers off on either outcome
    // (SuccessAction= and FailureAction=), and nothing reaches the port
    // after a failure, so the host refuses the incomplete transcript.
    std::process::exit(if run().is_ok() { 0 } else { 1 });
}
