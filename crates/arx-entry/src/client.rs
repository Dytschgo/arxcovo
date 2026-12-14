//! Decision B1: a bounded client of PID 1's private D-Bus endpoint
//! (`/run/systemd/private`, ADR 0101).
//!
//! It connects by raw syscalls, requires the peer to be PID 1 with UID 0 by
//! `SO_PEERCRED` and `SO_PEERPIDFD`, authenticates with SASL `EXTERNAL` and
//! descriptor passing, and sends only fixed method calls with fixed arguments.
//! It is a peer-to-peer connection, so there is no `Hello`. PID 1 may send
//! signals to every private connection at any time; the reader skips them
//! within a byte budget. Every wait is bounded by one monotonic deadline.

use core::mem::MaybeUninit;

use crate::host::{E_ANCILLARY, EAGAIN, EINTR, POLLIN, POLLOUT, Sys};
use crate::pins;
use crate::refuse::Refuse;
use crate::text::{
    Id128, Stack, byte, eq, filled, id128_bytes, put_decimal, same_id, starts_with, sub_mut,
};
use crate::wire::{self, Out, Rd};

pub(crate) const IN_CAP: usize = 4096;
/// Largest reply entry accepts.
const REPLY_MAX: usize = IN_CAP;
/// Signal bytes the reader may discard over one connection.
const SKIP_BUDGET: usize = 4 << 20;
/// Largest single message the reader will even skip.
const MESSAGE_MAX: usize = 1 << 20;

pub(crate) const MANAGER_INTERFACE: &[u8] = b"org.freedesktop.systemd1.Manager";
pub(crate) const UNIT_INTERFACE: &[u8] = b"org.freedesktop.systemd1.Unit";
pub(crate) const SERVICE_INTERFACE: &[u8] = b"org.freedesktop.systemd1.Service";
const PROPERTIES_INTERFACE: &[u8] = b"org.freedesktop.DBus.Properties";

/// The time left before `deadline`, or a timeout refusal.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
pub(crate) fn remaining(h: &Sys, deadline: u64) -> Result<u64, Refuse> {
    let Some(now) = h.monotonic_ns() else {
        return Err(Refuse::Clock);
    };
    if now >= deadline {
        return Err(Refuse::Timeout);
    }
    Ok(deadline - now)
}

/// Read a small file whole into `buf`. Returns its length.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
pub(crate) fn read_file(h: &Sys, path: &[u8], buf: &mut [MaybeUninit<u8>]) -> Result<usize, i64> {
    let fd = h.open_read(path, false);
    if fd < 0 {
        return Err(fd);
    }
    let fd = fd as i32;
    let mut len: usize = 0;
    let mut rounds = 0;
    let result = loop {
        if rounds == 64 || len >= buf.len() {
            break Err(-27); // EFBIG: the file does not fit
        }
        rounds += 1;
        let Some(rest) = sub_mut(buf, len) else {
            break Err(-27);
        };
        let n = h.read(fd, rest);
        if n == 0 {
            break Ok(len);
        }
        if n == -EINTR {
            continue;
        }
        if n < 0 {
            break Err(n);
        }
        len += n as usize;
    };
    h.close(fd);
    result
}

/// Does `/proc/self/fdinfo` show `Pid:\t1`?
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn fdinfo_is_pid1(info: &[u8]) -> bool {
    let mut line = 0;
    while line < info.len() {
        let mut end = line;
        while end < info.len() && byte(info, end) != b'\n' {
            end += 1;
        }
        if end == info.len() {
            return false; // every fdinfo line ends with a newline
        }
        if let Some(text) = crate::text::sub(info, line, end - line)
            && starts_with(text, b"Pid:\t")
        {
            return eq(text, b"Pid:\t1");
        }
        line = end + 1;
    }
    false
}

/// `SO_PEERPIDFD` must name a live pidfd for PID 1.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn peer_pidfd_is_pid1(h: &Sys, sock: i32) -> Result<(), Refuse> {
    let pidfd = h.peer_pidfd(sock);
    if pidfd < 0 || pidfd > 0x7fff_ffff {
        return Err(Refuse::BusPeerPidfd);
    }
    let pidfd = pidfd as i32;
    let mut path: Stack<48> = Stack::new();
    let built =
        path.put_all(b"/proc/self/fdinfo/") && put_decimal(&mut path, pidfd as u32) && path.put(0);
    let mut info = [const { MaybeUninit::<u8>::uninit() }; 512];
    let result = if built {
        match read_file(h, path.bytes(), &mut info) {
            Ok(n) if fdinfo_is_pid1(filled(&info, n)) => Ok(()),
            _ => Err(Refuse::BusPeerPidfd),
        }
    } else {
        Err(Refuse::BusPeerPidfd)
    };
    h.close(pidfd);
    result
}

/// Connect to `/run/systemd/private` and check the peer. Returns the socket.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
pub(crate) fn connect(h: &Sys, deadline: u64) -> Result<i32, Refuse> {
    let fd = h.socket_unix_stream();
    if fd < 0 || fd > 0x7fff_ffff {
        return Err(Refuse::BusSocket);
    }
    let fd = fd as i32;
    match check_peer(h, fd, deadline) {
        Ok(()) => Ok(fd),
        Err(refuse) => {
            h.close(fd);
            Err(refuse)
        }
    }
}

/// `connect` attempts before refusing, whatever the clock says.
const CONNECT_TRIES: u32 = 4096;
/// The pause after an `EAGAIN` connect: about 4 ms.
const CONNECT_PAUSE_NS: u64 = 1 << 22;

/// Connect the non-blocking socket within `deadline`.
///
/// An `AF_UNIX` stream `connect` never returns `EINPROGRESS`: it connects at
/// once, or fails with `EAGAIN` when the listener's backlog is full and
/// leaves the socket unconnected. So `EAGAIN` pauses and tries again, and
/// `EINTR` tries again at once. Polling the unconnected socket would return
/// at once (`POLLHUP`), so the pause polls no descriptor (`fd = -1`), which
/// waits out its timeout.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn connect_within(h: &Sys, fd: i32, deadline: u64) -> Result<(), Refuse> {
    let mut tries: u32 = 0;
    loop {
        let r = h.connect_unix(fd, pins::PRIVATE_BUS);
        if r == 0 {
            return Ok(());
        }
        if r != -EAGAIN && r != -EINTR {
            return Err(Refuse::BusConnect);
        }
        tries += 1;
        if tries >= CONNECT_TRIES {
            return Err(Refuse::BusConnect);
        }
        let left = remaining(h, deadline)?;
        if r == -EAGAIN {
            let pause = if left < CONNECT_PAUSE_NS {
                left
            } else {
                CONNECT_PAUSE_NS
            };
            let p = h.poll(-1, POLLOUT, pause);
            if p < 0 && p != -EINTR {
                return Err(Refuse::BusConnect);
            }
        }
    }
}

#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn check_peer(h: &Sys, fd: i32, deadline: u64) -> Result<(), Refuse> {
    connect_within(h, fd, deadline)?;
    match h.peer_cred(fd) {
        Ok(cred) if cred.pid == 1 && cred.uid == 0 => {}
        _ => return Err(Refuse::BusPeer),
    }
    peer_pidfd_is_pid1(h, fd)
}

/// One authenticated connection, its receive buffer and the call serial.
pub(crate) struct Bus<'h> {
    h: &'h Sys,
    fd: i32,
    deadline: u64,
    serial: u32,
    skipped: usize,
    start: usize,
    end: usize,
    inbox: [MaybeUninit<u8>; IN_CAP],
}

impl<'h> Bus<'h> {
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(always)]
    pub(crate) fn new(h: &'h Sys, fd: i32, deadline: u64) -> Self {
        // An opaque zero: four adjacent constant-zero stores could otherwise
        // merge into one SSE store, which the entry audit does not admit.
        let zero = core::hint::black_box(0usize);
        Self {
            h,
            fd,
            deadline,
            serial: zero as u32,
            skipped: zero,
            start: zero,
            end: zero,
            inbox: [const { MaybeUninit::uninit() }; IN_CAP],
        }
    }

    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    fn wait(&self, events: i16) -> Result<(), Refuse> {
        let left = remaining(self.h, self.deadline)?;
        let r = self.h.poll(self.fd, events, left);
        if r < 0 && r != -EINTR {
            return Err(Refuse::BusIo);
        }
        Ok(())
    }

    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    fn send_all(&self, data: &[u8], pass_fd: i32) -> Result<(), Refuse> {
        let mut sent = 0;
        let mut pass = pass_fd;
        while sent < data.len() {
            let Some(rest) = crate::text::sub(data, sent, data.len() - sent) else {
                return Err(Refuse::BusIo);
            };
            let n = self.h.send(self.fd, rest, pass);
            if n == -EAGAIN || n == -EINTR {
                self.wait(POLLOUT)?;
                continue;
            }
            if n <= 0 {
                return Err(Refuse::BusIo);
            }
            sent += n as usize;
            pass = -1; // the descriptor travelled with the first byte
        }
        Ok(())
    }

    /// Move the unread bytes to the front of the buffer.
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    fn compact(&mut self) {
        let mut from = self.start;
        let mut to = 0;
        let base = self.inbox.as_mut_ptr().cast::<u8>();
        while from < self.end {
            // SAFETY: `to <= from < self.end <= IN_CAP`; a forward byte copy
            // with `to <= from` is correct for overlapping ranges.
            unsafe {
                let b = core::ptr::read_volatile(base.add(from));
                core::ptr::write_volatile(base.add(to), b);
            }
            from += 1;
            to += 1;
        }
        self.end -= self.start;
        self.start = 0;
    }

    /// Receive more bytes, waiting within the deadline.
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    fn fill(&mut self) -> Result<(), Refuse> {
        if self.end == IN_CAP && self.start > 0 {
            self.compact();
        }
        loop {
            let Some(room) = sub_mut(&mut self.inbox, self.end) else {
                return Err(Refuse::BusOverflow);
            };
            if room.is_empty() {
                return Err(Refuse::BusOverflow);
            }
            let n = self.h.recv(self.fd, room);
            if n > 0 {
                self.end += n as usize;
                return Ok(());
            }
            if n == 0 {
                return Err(Refuse::BusEof);
            }
            if n == E_ANCILLARY {
                return Err(Refuse::BusAncillary);
            }
            if n != -EAGAIN && n != -EINTR {
                return Err(Refuse::BusIo);
            }
            self.wait(POLLIN)?;
        }
    }

    /// Buffer at least `n <= IN_CAP` unread bytes.
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    fn ensure(&mut self, n: usize) -> Result<(), Refuse> {
        if n > IN_CAP {
            return Err(Refuse::BusOverflow);
        }
        if self.start + n > IN_CAP {
            self.compact();
        }
        while self.end - self.start < n {
            self.fill()?;
        }
        Ok(())
    }

    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(always)]
    fn unread(&self) -> &[u8] {
        let all = filled(&self.inbox, self.end);
        match crate::text::sub(all, self.start, self.end - self.start) {
            Some(s) => s,
            None => &[],
        }
    }

    /// Read one SASL line and compare it whole, CRLF included.
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    fn sasl_line(&mut self) -> Result<usize, Refuse> {
        loop {
            let data = self.unread();
            let mut i = 0;
            while i + 1 < data.len() {
                if byte(data, i) == b'\r' && byte(data, i + 1) == b'\n' {
                    return Ok(i + 2);
                }
                i += 1;
            }
            if data.len() >= 256 {
                return Err(Refuse::BusAuth);
            }
            self.fill()?;
        }
    }

    /// SASL `EXTERNAL` for UID 0, then `NEGOTIATE_UNIX_FD` and `BEGIN` together.
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    pub(crate) fn authenticate(&mut self) -> Result<(), Refuse> {
        self.send_all(b"\0AUTH EXTERNAL 30\r\n", -1)?;
        let len = self.sasl_line()?;
        let ok = match crate::text::sub(self.unread(), 0, len) {
            Some(line) => server_ok(line),
            None => false,
        };
        if !ok {
            return Err(Refuse::BusAuth);
        }
        self.start += len;
        if self.start != self.end {
            // PID 1 is still authenticating: nothing may follow `OK`.
            return Err(Refuse::BusAuth);
        }
        // `BEGIN` travels with `NEGOTIATE_UNIX_FD`, as sd-bus's own client
        // sends it (systemd v259.5 `bus-socket.c:745-769`). PID 1's sd-bus
        // defers the buffered `BEGIN`, writes `AGREE_UNIX_FD`, then rechecks
        // the buffered `BEGIN` and enters RUNNING before it reads again
        // (`bus-socket.c:432-447,540-555`). A separate `BEGIN` can share one
        // read with the first call, whose pidfd then arrives while PID 1 is
        // still authenticating; `bus-socket.c:671,584-588` fails that read
        // with `-EIO` and drops the connection.
        self.send_all(b"NEGOTIATE_UNIX_FD\r\nBEGIN\r\n", -1)?;
        let len = self.sasl_line()?;
        let agreed = match crate::text::sub(self.unread(), 0, len) {
            Some(line) => eq(line, b"AGREE_UNIX_FD\r\n"),
            None => false,
        };
        if !agreed {
            return Err(Refuse::BusAuth);
        }
        self.start += len;
        // PID 1 is RUNNING once it has written `AGREE_UNIX_FD`, and it
        // subscribes a direct private connection to its signals
        // (`dbus-manager.c:1394-1409`, `dbus.c:1092-1121`), so one may share
        // this read. Any bytes left here stay for `reply`, whose framing skips
        // signals within the budget and refuses everything else.
        Ok(())
    }

    /// Discard `total` bytes of a message, streaming past the buffer.
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    fn skip(&mut self, total: usize) -> Result<(), Refuse> {
        self.skipped += total;
        if self.skipped > SKIP_BUDGET {
            return Err(Refuse::BusSkipLimit);
        }
        let mut left = total;
        loop {
            let have = self.end - self.start;
            if have >= left {
                self.start += left;
                return Ok(());
            }
            left -= have;
            // Opaque zero: two adjacent constant-zero stores would merge into
            // an SSE `xorps` store, which the entry audit does not admit.
            let zero = core::hint::black_box(0usize);
            self.start = zero;
            self.end = zero;
            self.fill()?;
        }
    }

    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(always)]
    fn next_serial(&mut self) -> u32 {
        self.serial += 1;
        self.serial
    }

    /// The method return for `serial`, checked to carry `signature`.
    /// Returns a reader over its body.
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    fn reply(&mut self, serial: u32, signature: &[u8]) -> Result<Rd<'_>, Refuse> {
        let total = loop {
            self.ensure(16)?;
            let head = self.unread();
            let mut rd = Rd::new(head, 0, 16);
            let endian = rd.u8()?;
            let kind = rd.u8()?;
            let _flags = rd.u8()?;
            let version = rd.u8()?;
            let body = rd.u32()? as usize;
            // Every message, skipped signals included, carries a nonzero
            // serial (the D-Bus specification, "Message Format").
            let message_serial = rd.u32()?;
            let fields = rd.u32()? as usize;
            if endian != b'l'
                || version != 1
                || message_serial == 0
                || fields > MESSAGE_MAX
                || body > MESSAGE_MAX
            {
                return Err(Refuse::BusMessage);
            }
            let total = 16 + ((fields + 7) & !7) + body;
            if kind == wire::SIGNAL {
                self.skip(total)?;
                continue;
            }
            if kind != wire::METHOD_RETURN && kind != wire::ERROR {
                return Err(Refuse::BusMessage);
            }
            if total > REPLY_MAX {
                return Err(Refuse::BusOverflow);
            }
            self.ensure(total)?;
            break total;
        };
        let start = self.start;
        self.start += total;
        let all = filled(&self.inbox, self.end);
        let Some(message) = crate::text::sub(all, start, total) else {
            return Err(Refuse::BusMessage);
        };
        let kind = byte(message, 1);
        let fields_end = 16 + (u32_at(message, 12) as usize);
        let mut rd = Rd::new(message, 16, fields_end);
        let mut reply_serial: u32 = 0;
        let mut unix_fds: u32 = 0;
        let mut found: &[u8] = b"";
        let mut have_signature = false;
        // Header field codes already read: each may appear at most once.
        let mut seen: u32 = 0;
        while !rd.done() {
            rd.align(8)?;
            let code = rd.u8()?;
            if !first_field(&mut seen, code) {
                return Err(Refuse::BusMessage);
            }
            let kind_sig = rd.signature()?;
            let want: &[u8] = if code == wire::FIELD_PATH {
                b"o"
            } else if code == wire::FIELD_SIGNATURE {
                b"g"
            } else if code == wire::FIELD_REPLY_SERIAL || code == wire::FIELD_UNIX_FDS {
                b"u"
            } else if code == wire::FIELD_INTERFACE
                || code == wire::FIELD_MEMBER
                || code == wire::FIELD_ERROR_NAME
                || code == wire::FIELD_DESTINATION
                || code == wire::FIELD_SENDER
            {
                b"s"
            } else {
                return Err(Refuse::BusMessage);
            };
            if !eq(kind_sig, want) {
                return Err(Refuse::BusMessage);
            }
            if code == wire::FIELD_SIGNATURE {
                found = rd.signature()?;
                have_signature = true;
            } else if code == wire::FIELD_REPLY_SERIAL {
                reply_serial = rd.u32()?;
            } else if code == wire::FIELD_UNIX_FDS {
                unix_fds = rd.u32()?;
            } else {
                rd.string()?;
            }
        }
        if kind == wire::ERROR {
            return Err(Refuse::BusErrorReply);
        }
        if reply_serial != serial {
            return Err(Refuse::BusReplySerial);
        }
        if unix_fds != 0 || !have_signature || !eq(found, signature) {
            return Err(Refuse::BusSignature);
        }
        let mut body = Rd::new(message, rd.pos(), total);
        body.align(8)?;
        Ok(body)
    }

    /// `org.freedesktop.DBus.Properties.Get(interface, property)` on `path`.
    /// Returns a reader at the variant's value, checked to have type `want`.
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    pub(crate) fn get(
        &mut self,
        path: &[u8],
        interface: &[u8],
        property: &[u8],
        want: &[u8],
    ) -> Result<Rd<'_>, Refuse> {
        let serial = self.next_serial();
        let mut out: Out = Stack::new();
        let body = wire::method_call(
            &mut out,
            serial,
            path,
            PROPERTIES_INTERFACE,
            b"Get",
            b"ss",
            0,
        )?;
        wire::put_string(&mut out, interface)?;
        wire::put_string(&mut out, property)?;
        wire::finish(&mut out, body)?;
        self.send_all(out.bytes(), -1)?;
        let mut rd = self.reply(serial, b"v")?;
        let found = rd.signature()?;
        if !eq(found, want) {
            return Err(Refuse::VariantType);
        }
        Ok(rd)
    }

    /// `GetUnitByPIDFD` on a fresh `pidfd_open(pid)`, closed as soon as it is
    /// sent. The reply must name the pinned unit and the invocation `id`.
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    pub(crate) fn unit_by_pidfd(&mut self, pid: i64, id: Id128) -> Result<(), Refuse> {
        let serial = self.next_serial();
        let mut out: Out = Stack::new();
        let body = wire::method_call(
            &mut out,
            serial,
            pins::MANAGER_OBJECT,
            MANAGER_INTERFACE,
            b"GetUnitByPIDFD",
            b"h",
            1,
        )?;
        wire::put_body_u32(&mut out, 0)?;
        wire::finish(&mut out, body)?;
        let pidfd = self.h.pidfd_open(pid);
        if pidfd < 0 || pidfd > 0x7fff_ffff {
            return Err(Refuse::UnitByPidfd);
        }
        let pidfd = pidfd as i32;
        let sent = self.send_all(out.bytes(), pidfd);
        self.h.close(pidfd);
        sent?;
        let mut rd = self.reply(serial, b"osay")?;
        let object = rd.string()?;
        let object_ok = eq(object, pins::PINNED_UNIT_OBJECT);
        let unit = rd.string()?;
        let unit_ok = eq(unit, pins::PINNED_UNIT_ID);
        let invocation = id128_bytes(rd.bytes()?);
        if !rd.done() || !object_ok || !unit_ok {
            return Err(Refuse::UnitByPidfd);
        }
        match invocation {
            Some(found) if same_id(found, id) => Ok(()),
            _ => Err(Refuse::InvocationMismatch),
        }
    }

    /// `Unit.InvocationID` of the pinned unit must equal `id`.
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    pub(crate) fn invocation(&mut self, id: Id128) -> Result<(), Refuse> {
        let mut rd = self.get(
            pins::PINNED_UNIT_OBJECT,
            UNIT_INTERFACE,
            b"InvocationID",
            b"ay",
        )?;
        let found = id128_bytes(rd.bytes()?);
        if !rd.done() {
            return Err(Refuse::PropertyShape);
        }
        match found {
            Some(found) if same_id(found, id) => Ok(()),
            _ => Err(Refuse::InvocationMismatch),
        }
    }
}

#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn u32_at(m: &[u8], at: usize) -> u32 {
    u32::from(byte(m, at))
        | (u32::from(byte(m, at + 1)) << 8)
        | (u32::from(byte(m, at + 2)) << 16)
        | (u32::from(byte(m, at + 3)) << 24)
}

/// Records header field `code` in `seen`. False when `code` is not a field
/// code (`1..=9`) or appeared before. A separate function, so the range it
/// proves cannot turn the caller's signature chain into a lookup table in
/// `.data.rel.ro`, which the entry audit refuses before relocation.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn first_field(seen: &mut u32, code: u8) -> bool {
    if code == 0 || code > wire::FIELD_UNIX_FDS {
        return false;
    }
    let bit = 1u32 << code;
    if *seen & bit != 0 {
        return false;
    }
    *seen |= bit;
    true
}

/// `OK <32 lowercase hex server GUID>\r\n`.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn server_ok(line: &[u8]) -> bool {
    if line.len() != 37 || !starts_with(line, b"OK ") {
        return false;
    }
    let mut i = 3;
    while i < 35 {
        let c = byte(line, i);
        if !(c.is_ascii_digit() || c.wrapping_sub(b'a') < 6) {
            return false;
        }
        i += 1;
    }
    byte(line, 35) == b'\r' && byte(line, 36) == b'\n'
}
