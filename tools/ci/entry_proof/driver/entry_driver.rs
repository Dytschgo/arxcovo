//! ADR 0101 Proof 3 guest driver and outside observer (static musl, std only).
//!
//! PID 1 starts this program from `arx-entry-proof.service` with the raw
//! virtio port `/dev/vport0p1` as fd 0 (`StandardInput=socket`). It never
//! changes `arxd.service` or `arx-lookup.service`. It drives the units only
//! through PID 1's private D-Bus endpoint `/run/systemd/private` and observes
//! every case from outside the entry: PID 1's unit, job and command records,
//! the runtime and state directories, an inotify watch for endpoint
//! publication, `ptrace` syscall traces of the direct vectors, the item 3
//! thread inspection and, in boot B, the lookup's exchange syscalls.
//!
//! Two boots (ADR 0101 D2-3 item 6, owner Option P2-A) share the kernel,
//! initrd and root; only the userdb image differs. The driver learns its boot
//! from the unprivileged default NSS observer: primary GID 1072 is boot A
//! (agreement, the full lifecycle), 1073 is boot B (disagreement, one
//! activation). The host requires the boot to match the image it attached.
//!
//! Port protocol (host side: `tools/ci/entry_proof/protocol.py`):
//!   guest -> `ARXENTRY1 READY\n`
//!   host  -> 32 random bytes
//!   guest -> the same 32 bytes, u32be length, JSON summary, `ARXENTRY1 DONE\n`
//!   host  -> `ARXENTRY1 ACK\n`, then the guest exits 0 and PID 1 powers off.
//!
//! The driver reports observations only. The host decides every verdict.

#[cfg(test)]
mod filter_test;
mod sys;
mod witness;

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use sys::{Envp, Trace, syscall4, traced};
use witness::{Observers, Watcher, Witness};

const ARXD: &str = "/usr/local/libexec/arxcovo/arxd";
const B1: &str = "/usr/local/libexec/arxcovo/arxcovo-b1";
const OBSERVER: &str = "/usr/libexec/arxcovo-proof/nss-observer";
/// The overlay's fixed unprivileged `arx-observer` account.
const OBSERVER_ID: usize = 981;
const TAG: &str = "--unit-abi=d2-2";
const UNIT: &str = "arxd.service";
const UNIT_OBJECT: &str = "/org/freedesktop/systemd1/unit/arxd_2eservice";
const LOOKUP_UNIT: &str = "arx-lookup.service";
const LOOKUP_OBJECT: &str = "/org/freedesktop/systemd1/unit/arx_2dlookup_2eservice";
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
/// The activation receipt and commit guard (`service/post_stop_receipt.rs`).
/// The verified receipt is reported, never fingerprinted as a store change.
const RECEIPT: &str = "activation.receipt";
const COMMITTING: &str = "activation.committing";
const RECEIPT_MAX: u64 = 256;
const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";
const AGREE_GID: u64 = 1072;
const DISAGREE_GID: u64 = 1073;
const OBSERVED_PREFIX: &str = "{\"forward\":{\"uid\":1061,\"gid\":";

const READY: &[u8] = b"ARXENTRY1 READY\n";
const DONE: &[u8] = b"ARXENTRY1 DONE\n";
const ACK: &[u8] = b"ARXENTRY1 ACK\n";
const SCHEMA: &str = "arx-entry-proof/2";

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
    /// `JobRemoved` signals seen while reading replies: (job path, result).
    jobs: Vec<(String, String)>,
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
        let mut bus = Bus {
            s,
            serial: 0,
            jobs: Vec::new(),
        };
        // Job completions arrive as `JobRemoved` signals, only to subscribers.
        bus.manager("Subscribe", "", &[])?;
        Ok(bus)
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
            let (mut reply_serial, mut signature, mut name) = (None, String::new(), String::new());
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
                    3 => name = value.s()?,
                    5 => reply_serial = Some(value.u()?),
                    8 => signature = value.s()?,
                    _ => {}
                }
            }
            if head[1] == 4 && name == "JobRemoved" && signature == "uoss" && self.jobs.len() < 4096
            {
                let fields = parse_body("uoss", &message[body_start..])?;
                self.jobs.push((fields[1].s()?, fields[3].s()?));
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
    /// `StartUnit(unit, "replace")`: the queued job's object path.
    fn start(&mut self, unit: &str) -> io::Result<String> {
        let mut w = W::new();
        w.string(unit);
        w.string("replace");
        let reply = self.manager("StartUnit", "ss", &w.b)?;
        parse_body(&reply.signature, &reply.body)?.remove(0).s()
    }
    /// The result PID 1 reported for `job`, or "" before its removal.
    fn job_result(&self, job: &str) -> String {
        self.jobs
            .iter()
            .find(|(path, _)| path == job)
            .map(|(_, result)| result.clone())
            .unwrap_or_default()
    }
    fn load(&mut self, unit: &str) -> io::Result<String> {
        let mut w = W::new();
        w.string(unit);
        let reply = self.manager("LoadUnit", "s", &w.b)?;
        parse_body(&reply.signature, &reply.body)?.remove(0).s()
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
/// The activation receipt is excluded: the host verifies its exact content
/// instead. A leftover commit guard or receipt temp counts as a change.
fn state_fingerprint() -> io::Result<Vec<(String, u64, u64, u64, i64, i64, i64, i64)>> {
    let mut rows = Vec::new();
    // The failed-start case moves the whole directory away.
    let Some(dir) = absent(fs::read_dir(STATE))? else {
        return Ok(rows);
    };
    for entry in dir {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == RECEIPT {
            continue;
        }
        let m = entry.metadata()?;
        rows.push((
            name,
            m.dev(),
            m.ino(),
            m.size(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        ));
    }
    rows.sort();
    Ok(rows)
}

/// The receipt's bytes as printable text, `None` when absent. Anything but a
/// bounded regular file of printable ASCII and newlines is a failed read.
fn receipt() -> io::Result<Option<String>> {
    let path = format!("{STATE}/{RECEIPT}");
    let Some(m) = absent(fs::symlink_metadata(&path))? else {
        return Ok(None);
    };
    if !m.file_type().is_file()
        || m.len() > RECEIPT_MAX
        || m.nlink() != 1
        || m.uid() != 0
        || m.gid() != 0
        || m.mode() & 0o7777 != 0o600
    {
        return fail("receipt type");
    }
    let mut bytes = Vec::new();
    File::open(&path)?
        .take(RECEIPT_MAX + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > RECEIPT_MAX
        || !bytes
            .iter()
            .all(|&b| b == b'\n' || (b' '..=b'~').contains(&b))
    {
        return fail("receipt bytes");
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| io::Error::other("receipt utf8"))
}

fn committing() -> io::Result<bool> {
    Ok(absent(fs::symlink_metadata(format!("{STATE}/{COMMITTING}")))?.is_some())
}

/// Entries inside the manager-owned runtime directory, `None` when absent.
fn runtime_entries() -> io::Result<Option<u64>> {
    let Some(dir) = absent(fs::read_dir(RUNTIME))? else {
        return Ok(None);
    };
    let mut count = 0;
    for entry in dir {
        entry?;
        count += 1;
    }
    Ok(Some(count))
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
/// independent record of a READY that fell between two polls. The observers
/// are pumped between polls, so no tracee stop or inotify event waits.
fn wait(
    bus: &mut Bus,
    obs: &mut Observers,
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
        obs.pump(POLL)?;
    }
}

fn is_ready(observed: &Option<(String, String)>) -> bool {
    observed.as_ref().is_some_and(|(a, s)| ready(a, s))
}

fn stop(bus: &mut Bus) -> io::Result<()> {
    bus.unit_call("StopUnit", |w| w.string("replace"), "ss")
        .map(|_| ())
}

/// One activation of `arxd.service`, observed from outside. `inspect` adds
/// the item 3 thread inspection of the serving main process at READY.
fn activation(
    bus: &mut Bus,
    obs: &mut Observers,
    after: After,
    reload: bool,
    inspect: bool,
) -> io::Result<String> {
    let pre = snapshot(bus)?;
    let receipt_before = receipt()?;
    let state_before = state_fingerprint()?;
    bus.unit_call("ResetFailedUnit", |_| {}, "s")?;
    let reload_before = !reload || reload_manager(bus).is_ok();
    // The baseline is read after any reload, so the reload cannot move it.
    let before_invocation = bus.invocation()?;
    // Armed before the start, kept through cleanup and the settle pause.
    obs.watcher = Some(Watcher::arm()?);
    let job = bus.start(UNIT).ok();
    // Only the packaged Wants/After pulls lookup in. If we miss accept
    // while attaching in B the missing exchange invalidates this boot.
    if obs.first_lookup.is_none() && job.is_some() {
        let pid = lookup_ready(bus)?;
        if after == After::SelfExit {
            obs.witness = Some(Witness::attach(pid)?);
        }
        obs.first_lookup = Some(lookup_snapshot(bus)?);
        if bus.get(LOOKUP_OBJECT, SERVICE_IFACE, "MainPID")?.u()? != pid {
            return fail("lookup replaced");
        }
    }
    let mut watch = Watch {
        seen_running: false,
    };
    // The activation begins when PID 1 acquires a new, non-empty invocation ID.
    let deadline = Instant::now() + WAIT;
    let mut began = false;
    while job.is_some() && Instant::now() < deadline {
        let invocation = bus.invocation()?;
        if !invocation.is_empty() && invocation != before_invocation {
            began = true;
            break;
        }
        obs.pump(POLL)?;
    }
    let settled = if began {
        wait(bus, obs, &mut watch, |a, s| ready(a, s) || terminal(a, s))?
    } else {
        None
    };
    let (mut running, mut crash, mut restart, mut serving) = (None, None, None, None);
    let (mut endpoint_live, mut endpoint_at_crash, mut reload_mid) = (false, None, None);
    let mut restarted_serving = None;
    let mut crash_receipt = None;
    let mut complete = settled.is_some();
    if is_ready(&settled) {
        running = Some(snapshot(bus)?);
        endpoint_live = endpoint_present()?;
        if inspect {
            let main = bus.service("MainPID")?.u()?;
            serving = Some(sys::serving(main)?);
        }
        match after {
            // A refusal case reached READY: the host fails it. Stop now
            // instead of waiting out the timeout.
            After::SelfExit => stop(bus)?,
            After::Stop => {
                if reload {
                    reload_mid = Some(reload_manager(bus).is_ok());
                }
                stop(bus)?;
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
                complete = wait(bus, obs, &mut watch, |_, s| s == "auto-restart")?.is_some();
                if complete {
                    crash = Some(snapshot(bus)?);
                    endpoint_at_crash = Some(endpoint_present()?);
                    crash_receipt = receipt()?;
                    if committing()? {
                        return fail("crash receipt guard");
                    }
                    watch.seen_running = false;
                    let restarted =
                        wait(bus, obs, &mut watch, |a, s| ready(a, s) || terminal(a, s))?;
                    complete = restarted.is_some();
                    if is_ready(&restarted) {
                        restart = Some(snapshot(bus)?);
                        restarted_serving = Some(sys::serving(bus.service("MainPID")?.u()?)?);
                    }
                }
                stop(bus)?;
            }
        }
    }
    let mut stopped = wait(bus, obs, &mut watch, terminal)?.is_some();
    if !stopped {
        // Never leave a restart loop running into the next case.
        let _ = stop(bus);
        stopped = wait(bus, obs, &mut watch, terminal)?.is_some();
        complete = false;
    }
    // The final record must still be this activation's after PID 1's GC
    // sweep (the driver unit's `Before=arxd.service` reference keeps it).
    obs.pump(SETTLE)?;
    let last = snapshot(bus)?;
    let (published, watched) = match obs.watcher.take() {
        Some(mut watcher) => {
            watcher.drain()?;
            (watcher.published, !watcher.broken)
        }
        None => (false, false),
    };
    let job_result = job.as_deref().map(|j| bus.job_result(j));
    Ok(jobj(&[
        ("start_job", job.is_some().to_string()),
        ("job", jopt(job_result.map(|r| js(&r)))),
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
        ("serving", jopt(serving)),
        ("restarted_serving", jopt(restarted_serving)),
        ("crash", jopt(crash)),
        ("crash_receipt", jopt(crash_receipt.map(|r| js(&r)))),
        ("restart", jopt(restart)),
        ("final", last),
        ("endpoint_after", endpoint_present()?.to_string()),
        ("activation_dirs_after", activation_dirs()?.to_string()),
        ("published", published.to_string()),
        ("watch", watched.to_string()),
        (
            "runtime_entries",
            jopt(runtime_entries()?.map(|n| n.to_string())),
        ),
        ("receipt_before", jopt(receipt_before.map(|r| js(&r)))),
        ("receipt", jopt(receipt()?.map(|r| js(&r)))),
        ("committing", committing()?.to_string()),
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

// ---------------------------------------------------------------------------
// The lookup service, the default NSS view and the boot.

/// PID 1's record of `arx-lookup.service`. The host requires one unchanged
/// main process from before the first arxd start to the end of the boot.
fn lookup_snapshot(bus: &mut Bus) -> io::Result<String> {
    let unit = |bus: &mut Bus, name: &str| bus.get(LOOKUP_OBJECT, UNIT_IFACE, name);
    let service = |bus: &mut Bus, name: &str| bus.get(LOOKUP_OBJECT, SERVICE_IFACE, name);
    let invocation = match unit(bus, "InvocationID")? {
        V::Bytes(b) => b.iter().map(|x| format!("{x:02x}")).collect::<String>(),
        _ => return fail("lookup invocation"),
    };
    Ok(jobj(&[
        ("active", js(&unit(bus, "ActiveState")?.s()?)),
        ("sub", js(&unit(bus, "SubState")?.s()?)),
        ("result", js(&service(bus, "Result")?.s()?)),
        ("main_pid", service(bus, "MainPID")?.u()?.to_string()),
        (
            "exec_main_start",
            service(bus, "ExecMainStartTimestampMonotonic")?
                .u()?
                .to_string(),
        ),
        (
            "active_enter",
            unit(bus, "ActiveEnterTimestampMonotonic")?.u()?.to_string(),
        ),
        (
            "inactive_exit",
            unit(bus, "InactiveExitTimestampMonotonic")?
                .u()?
                .to_string(),
        ),
        ("invocation", js(&invocation)),
        ("n_restarts", service(bus, "NRestarts")?.u()?.to_string()),
        ("restart", js(&service(bus, "Restart")?.s()?)),
    ]))
}

/// Wait for the daemon dependency to signal READY (active/running).
fn lookup_ready(bus: &mut Bus) -> io::Result<u64> {
    if bus.load(LOOKUP_UNIT)? != LOOKUP_OBJECT {
        return fail("lookup object");
    }
    let deadline = Instant::now() + WAIT;
    loop {
        let active = bus.get(LOOKUP_OBJECT, UNIT_IFACE, "ActiveState")?.s()?;
        let sub = bus.get(LOOKUP_OBJECT, UNIT_IFACE, "SubState")?.s()?;
        if ready(&active, &sub) {
            break;
        }
        if active == "failed" || Instant::now() >= deadline {
            return fail("lookup readiness");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    bus.get(LOOKUP_OBJECT, SERVICE_IFACE, "MainPID")?.u()
}

/// The unprivileged observer's default NSS view: run as `arx-observer`
/// (981:981, no supplementary groups, `no_new_privs`) with an empty
/// environment. Returns its bounded output and the primary GID it saw.
fn observe_nss() -> io::Result<(String, u64)> {
    let mut command = Command::new(OBSERVER);
    command
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // CommandExt runs pre_exec after its uid/gid changes. Drop all three
    // here so setgroups still has privilege, before dropping GID then UID.
    // SAFETY: only raw syscalls with integer arguments, no allocation.
    unsafe {
        command.pre_exec(|| {
            for (nr, a, b) in [
                (sys::SYS_SETGROUPS, 0, 0),
                (sys::SYS_SETGID, OBSERVER_ID, 0),
                (sys::SYS_SETUID, OBSERVER_ID, 0),
                (sys::SYS_PRCTL, sys::PR_SET_NO_NEW_PRIVS, 1),
            ] {
                let ret = syscall4(nr, a, b, 0, 0);
                if ret < 0 {
                    return Err(io::Error::from_raw_os_error(-ret as i32));
                }
            }
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    let mut out = Vec::new();
    child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("observer stdout"))?
        .take(16 * 1024 + 1)
        .read_to_end(&mut out)?;
    let status = child.wait()?;
    if !status.success() || out.len() > 16 * 1024 || !out.iter().all(|b| (b' '..=b'~').contains(b))
    {
        return fail("observer output");
    }
    let text = String::from_utf8(out).map_err(|_| io::Error::other("observer utf8"))?;
    let Some(rest) = text.strip_prefix(OBSERVED_PREFIX) else {
        return fail("observer shape");
    };
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() || digits.len() > 10 || !rest[digits.len()..].starts_with('}') {
        return fail("observer gid");
    }
    let gid = digits
        .parse()
        .map_err(|_| io::Error::other("observer gid"))?;
    Ok((text, gid))
}

fn boot_id() -> io::Result<String> {
    let mut text = String::new();
    File::open(BOOT_ID)?.take(64).read_to_string(&mut text)?;
    let id: String = text.trim_end().chars().filter(|&c| c != '-').collect();
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return fail("boot id");
    }
    Ok(id.to_ascii_lowercase())
}

/// PID 1's own rights for `arxd.service`, read back for item 3.
fn manager_rights(bus: &mut Bus) -> io::Result<Vec<(&'static str, String)>> {
    Ok(vec![
        ("secure_bits", bus.service("SecureBits")?.i()?.to_string()),
        (
            "no_new_privileges",
            bus.service("NoNewPrivileges")?.u()?.to_string(),
        ),
        (
            "capability_bounding_set",
            bus.service("CapabilityBoundingSet")?.u()?.to_string(),
        ),
        (
            "ambient_capabilities",
            bus.service("AmbientCapabilities")?.u()?.to_string(),
        ),
    ])
}

/// Boot A (agreement): the full lifecycle, the environment and the direct
/// vectors, with item 3 inspected at every READY. `arxd.service` pulls
/// `arx-lookup.service` in itself (`Wants=`, `After=`); the driver never
/// starts it here, and records it once the cold start settled.
fn boot_a(bus: &mut Bus, obs: &mut Observers) -> io::Result<Vec<(&'static str, String)>> {
    let baseline = bus.environment()?;
    let unit_object = bus.load(UNIT)?;

    let mut lifecycle = Vec::new();
    // Ordered: cold_start must be the first activation since boot.
    lifecycle.push((
        "cold_start",
        activation(bus, obs, After::Stop, false, true)?,
    ));
    let lookup_first = obs
        .first_lookup
        .clone()
        .ok_or_else(|| io::Error::other("lookup"))?;
    fs::rename(STATE, HELD)?;
    let failed = activation(bus, obs, After::SelfExit, false, false);
    fs::rename(HELD, STATE)?;
    lifecycle.push(("failed_start", failed?));
    lifecycle.push((
        "clean_stop",
        activation(bus, obs, After::Stop, false, true)?,
    ));
    lifecycle.push((
        "crash_restart",
        activation(bus, obs, After::Kill, false, true)?,
    ));
    lifecycle.push((
        "daemon_reload",
        activation(bus, obs, After::Stop, true, true)?,
    ));

    let mut environment = Vec::new();
    for (label, set, key) in ENVIRONMENT {
        bus.set_environment("SetEnvironment", &[set])?;
        let injected = bus.environment()?;
        // Start only when PID 1 kept the entry. A filtered entry would start
        // an ordinary service that reaches READY, so report no activation.
        let run = if injected.iter().any(|entry| entry == set) {
            Some(activation(bus, obs, After::SelfExit, false, false)?)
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
    let lookup_last = lookup_snapshot(bus)?;
    let mut manager = vec![
        ("baseline_environment", jlist(&baseline)),
        ("unit_object", js(&unit_object)),
    ];
    manager.extend(manager_rights(bus)?);
    Ok(vec![
        ("manager", jobj(&manager)),
        (
            "lookup",
            jobj(&[("first", lookup_first), ("last", lookup_last)]),
        ),
        ("lifecycle", jobj(&lifecycle)),
        ("environment", jobj(&environment)),
        ("direct", jobj(&direct)),
    ])
}

/// Boot B (disagreement): one fresh activation while the lookup's exchange
/// syscalls are witnessed from lookup readiness through daemon cleanup.
fn boot_b(bus: &mut Bus, obs: &mut Observers) -> io::Result<Vec<(&'static str, String)>> {
    let baseline = bus.environment()?;
    let unit_object = bus.load(UNIT)?;
    let run = activation(bus, obs, After::SelfExit, false, false);
    let lookup_first = obs
        .first_lookup
        .take()
        .ok_or_else(|| io::Error::other("lookup"))?;
    let exchange = match obs.witness.take() {
        Some(witness) => witness.detach().ok(),
        None => None,
    };
    let run = run?;
    let lookup_last = lookup_snapshot(bus)?;
    let mut manager = vec![
        ("baseline_environment", jlist(&baseline)),
        ("unit_object", js(&unit_object)),
    ];
    manager.extend(manager_rights(bus)?);
    Ok(vec![
        ("manager", jobj(&manager)),
        (
            "lookup",
            jobj(&[("first", lookup_first), ("last", lookup_last)]),
        ),
        ("activation", run),
        ("exchange", jopt(exchange)),
    ])
}

fn infrastructure(bus: &mut Bus) -> io::Result<()> {
    for name in [
        "dbus.socket",
        "dbus.service",
        "systemd-userdbd.socket",
        "systemd-userdbd.service",
    ] {
        let path = bus.load(name)?;
        if bus.get(&path, UNIT_IFACE, "ActiveState")?.s()? != "active" {
            return fail("infrastructure");
        }
    }
    Ok(())
}

fn summary(nonce: &[u8]) -> io::Result<String> {
    let tracer = sys::tracer_self()?;
    let boot = boot_id()?;
    let mut bus = Bus::connect()?;
    infrastructure(&mut bus)?;
    let (nss, gid) = observe_nss()?;
    let phase = match gid {
        AGREE_GID => "A",
        DISAGREE_GID => "B",
        _ => return fail("observed boot"),
    };
    provision()?;
    let mut obs = Observers::default();
    let body = if phase == "A" {
        boot_a(&mut bus, &mut obs)?
    } else {
        boot_b(&mut bus, &mut obs)?
    };
    infrastructure(&mut bus)?;
    let nonce_hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let mut fields = vec![
        ("schema", js(SCHEMA)),
        ("nonce", js(&nonce_hex)),
        ("phase", js(phase)),
        ("boot_id", js(&boot)),
        ("tracer", tracer),
        ("nss", js(&nss)),
    ];
    fields.extend(body);
    Ok(jobj(&fields))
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
