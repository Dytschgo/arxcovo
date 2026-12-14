//! Kernel and PID 1 grounding of the Role 1 and Role 2 environment
//! (ADR 0101, the per-key table and "Role and freshness grounding").
//!
//! The order is fixed: the closed allowlist, the kernel facts (descriptor
//! inventory, credentials, profile-independent pinned values, files, cgroup,
//! PSI, journal stream), then one Decision B1 bus session that brackets every
//! property read between two `GetUnitByPIDFD` + `InvocationID` rounds, with
//! `ExecStopPost` read last in Role 2. The session reads Manager `Version`
//! first, selects one row of the two-profile table from it, and only then
//! compares `PATH`, `LANG` and Manager `Environment` with that row. Every
//! descriptor entry opens is closed on every path, and the inventory is
//! checked again at the end.

use core::mem::MaybeUninit;

use crate::client::{self, Bus, MANAGER_INTERFACE, SERVICE_INTERFACE, UNIT_INTERFACE};
use crate::environment::{self as env, Env};
use crate::host::{
    AF_UNIX, EINTR, S_IFDIR, S_IFMT, S_IFREG, S_IFSOCK, SOCK_STREAM, SockOpt, Stat, Sys,
};
use crate::pins;
use crate::profile::Profile;
use crate::refuse::Refuse;
use crate::text::{
    Id128, Stack, byte, eq, filled, find, is, parse_decimal, parse_id128_hex, put_decimal, sub,
};
use crate::wire::Rd;

/// The two PID 1 service roles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Service {
    /// Role 1, `ExecStart`.
    Run,
    /// Role 2, `ExecStopPost`.
    StopCleanup,
}

const CGROUP_ROOT: &[u8] = b"/sys/fs/cgroup";
const MEMORY_PRESSURE_FILE: &[u8] = b"/memory.pressure";
const CGROUP_CAP: usize = 512;

// errno values that `is_pressure_supported` (`basic/psi-util.c:107–125`)
// reads as "no PSI": `ENOENT` and `ERRNO_IS_NOT_SUPPORTED`.
const ENOENT: i64 = 2;
const ENOTTY: i64 = 25;
const ENOSYS: i64 = 38;
const ENOPROTOOPT: i64 = 92;
const EPROTONOSUPPORT: i64 = 93;
const ESOCKTNOSUPPORT: i64 = 94;
const EOPNOTSUPP: i64 = 95;
const EPFNOSUPPORT: i64 = 96;
const EAFNOSUPPORT: i64 = 97;

/// `CLD_EXITED`, `CLD_KILLED`, `CLD_DUMPED`.
const CLD_EXITED: i32 = 1;
const CLD_KILLED: i32 = 2;
const CLD_DUMPED: i32 = 3;

/// `signal_to_string` names 1..=31 (`basic/signal-util.c`), without `SIG`,
/// NUL padded.
const SIGNAL_NAMES: [[u8; 6]; 31] = [
    *b"HUP\0\0\0",
    *b"INT\0\0\0",
    *b"QUIT\0\0",
    *b"ILL\0\0\0",
    *b"TRAP\0\0",
    *b"ABRT\0\0",
    *b"BUS\0\0\0",
    *b"FPE\0\0\0",
    *b"KILL\0\0",
    *b"USR1\0\0",
    *b"SEGV\0\0",
    *b"USR2\0\0",
    *b"PIPE\0\0",
    *b"ALRM\0\0",
    *b"TERM\0\0",
    *b"STKFLT",
    *b"CHLD\0\0",
    *b"CONT\0\0",
    *b"STOP\0\0",
    *b"TSTP\0\0",
    *b"TTIN\0\0",
    *b"TTOU\0\0",
    *b"URG\0\0\0",
    *b"XCPU\0\0",
    *b"XFSZ\0\0",
    *b"VTALRM",
    *b"PROF\0\0",
    *b"WINCH\0",
    *b"IO\0\0\0\0",
    *b"PWR\0\0\0",
    *b"SYS\0\0\0",
];
/// glibc's `SIGRTMIN`: the C library reserves 32 and 33.
const SIGRTMIN: i32 = 34;
const SIGRTMAX: i32 = 64;

/// Validate a Role 1 or Role 2 entry. Activates nothing.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
pub(crate) fn validate(h: &Sys, role: Service) -> Result<(), Refuse> {
    let Some(start) = h.monotonic_ns() else {
        return Err(Refuse::Clock);
    };
    if start > u64::MAX - pins::BUDGET_NS {
        return Err(Refuse::Clock);
    }
    let deadline = start + pins::BUDGET_NS;
    let e = Env::parse(h, role)?;
    fd_inventory(h)?;
    let pid = credentials(h, &e)?;
    let id = pinned_values(h, &e, role)?;
    files(h, role)?;
    let mut unit_cgroup: Stack<CGROUP_CAP> = Stack::new();
    cgroup(h, role, &mut unit_cgroup)?;
    let psi = pressure_supported(h)?;
    journal_stream(h, &e)?;
    memory_pressure_files(h, &e, unit_cgroup.bytes())?;
    let s = Session {
        role,
        pid,
        id,
        psi,
        unit_cgroup: unit_cgroup.bytes(),
    };
    bus_phase(h, &e, &s, deadline)?;
    fd_inventory(h)?;
    client::remaining(h, deadline)?;
    Ok(())
}

/// What the bus session checks PID 1's answers against.
struct Session<'a> {
    role: Service,
    pid: i64,
    id: Id128,
    psi: bool,
    unit_cgroup: &'a [u8],
}

#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn decimal_of(v: Option<&[u8]>) -> Option<u64> {
    match v {
        Some(v) => parse_decimal(v),
        None => None,
    }
}

// ---------------------------------------------------------------------------
// Kernel facts

/// The kernel descriptor inventory is exactly `{0, 1, 2}` (no `LISTEN_*`,
/// no descriptor store).
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
pub(crate) fn fd_inventory(h: &Sys) -> Result<(), Refuse> {
    let dir = h.open_read(b"/proc/self/fd\0", true);
    if dir < 0 || dir > 0x7fff_ffff {
        return Err(Refuse::FdInventory);
    }
    let dir = dir as i32;
    let result = scan_fds(h, dir);
    h.close(dir);
    result
}

#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn scan_fds(h: &Sys, dir: i32) -> Result<(), Refuse> {
    let mut seen: u32 = 0;
    let mut self_seen = false;
    let mut buf = [const { MaybeUninit::<u8>::uninit() }; 1024];
    let mut rounds = 0;
    loop {
        if rounds == 16 {
            return Err(Refuse::FdInventory);
        }
        // Every round counts, interrupted ones included, so a signal storm
        // cannot loop forever.
        rounds += 1;
        let n = h.getdents64(dir, &mut buf);
        if n == -EINTR {
            continue;
        }
        if n < 0 {
            return Err(Refuse::FdInventory);
        }
        if n == 0 {
            break;
        }
        let data = filled(&buf, n as usize);
        let mut pos = 0;
        while pos < data.len() {
            // struct linux_dirent64: d_ino u64, d_off i64, d_reclen u16,
            // d_type u8, d_name[] NUL-terminated.
            let reclen =
                usize::from(byte(data, pos + 16)) | (usize::from(byte(data, pos + 17)) << 8);
            if reclen < 20 || reclen > data.len() - pos {
                return Err(Refuse::FdInventory);
            }
            let Some(record) = sub(data, pos + 19, reclen - 19) else {
                return Err(Refuse::FdInventory);
            };
            let Some(nul) = find(record, 0) else {
                return Err(Refuse::FdInventory);
            };
            let Some(name) = sub(record, 0, nul) else {
                return Err(Refuse::FdInventory);
            };
            pos += reclen;
            if eq(name, b".") || eq(name, b"..") {
                continue;
            }
            let Some(fd) = parse_decimal(name) else {
                return Err(Refuse::FdInventory);
            };
            if fd == dir as u64 && !self_seen {
                self_seen = true;
                continue;
            }
            if fd > 2 || seen & (1 << fd) != 0 {
                return Err(Refuse::FdInventory);
            }
            seen |= 1 << fd;
        }
    }
    if seen != 0b111 || !self_seen {
        return Err(Refuse::FdInventory);
    }
    Ok(())
}

/// `USER=root` grounding by `getuid() == geteuid() == 0`, and
/// `SYSTEMD_EXEC_PID == getpid()`. Returns the PID.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn credentials(h: &Sys, e: &Env) -> Result<i64, Refuse> {
    if h.getuid() != 0 || h.geteuid() != 0 {
        return Err(Refuse::NotRoot);
    }
    let pid = h.getpid();
    if pid <= 1 || pid > 0x3fff_ffff {
        return Err(Refuse::Pid);
    }
    match decimal_of(e.get(h, env::SYSTEMD_EXEC_PID)) {
        Some(v) if v == pid as u64 => Ok(pid),
        _ => Err(Refuse::ExecPidValue),
    }
}

/// The canonical value of every profile-independent pinned key. Returns the
/// invocation ID.
///
/// `PATH` and `LANG` are profile values: the allowlist has already required
/// each exactly once and bounded its syntax, and the bus session compares
/// them with the row that Manager `Version` selects.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn pinned_values(h: &Sys, e: &Env, role: Service) -> Result<Id128, Refuse> {
    let Some(value) = e.get(h, env::INVOCATION_ID) else {
        return Err(Refuse::InvocationId);
    };
    let Some(id) = parse_id128_hex(value) else {
        return Err(Refuse::InvocationId);
    };
    if role == Service::Run && !is(e.get(h, env::NOTIFY_SOCKET), pins::NOTIFY_SOCKET) {
        return Err(Refuse::NotifySocketValue);
    }
    if !is(e.get(h, env::USER), b"root") {
        return Err(Refuse::UserValue);
    }
    if !is(e.get(h, env::RUNTIME_DIRECTORY), pins::RUNTIME_DIRECTORY) {
        return Err(Refuse::RuntimeDirectoryValue);
    }
    if role == Service::StopCleanup {
        match e.get(h, env::SERVICE_RESULT) {
            Some(v) if service_result_token(v) => {}
            _ => return Err(Refuse::ServiceResultValue),
        }
    }
    Ok(id)
}

/// A `service_result_table` token of `systemd v259.5`.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn service_result_token(v: &[u8]) -> bool {
    eq(v, b"success")
        || eq(v, b"resources")
        || eq(v, b"protocol")
        || eq(v, b"timeout")
        || eq(v, b"exit-code")
        || eq(v, b"signal")
        || eq(v, b"core-dump")
        || eq(v, b"watchdog")
        || eq(v, b"start-limit-hit")
        || eq(v, b"oom-kill")
        || eq(v, b"exec-condition")
}

#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn root_owned(st: &Stat, kind: u32) -> bool {
    st.mode & S_IFMT == kind && st.uid == 0 && st.gid == 0
}

/// `lstat` of the notify socket (Role 1) and the runtime directory.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn files(h: &Sys, role: Service) -> Result<(), Refuse> {
    if role == Service::Run {
        match h.lstat(b"/run/systemd/notify\0") {
            Ok(st) if root_owned(&st, S_IFSOCK) => {}
            _ => return Err(Refuse::NotifySocketFile),
        }
    }
    match h.lstat(b"/run/arxcovo\0") {
        Ok(st) if root_owned(&st, S_IFDIR) && st.mode & 0o7777 == 0o755 => Ok(()),
        _ => Err(Refuse::RuntimeDirectoryFile),
    }
}

/// `/proc/self/cgroup` is one cgroup v2 line whose leaf is the role's
/// subgroup. Copies the unit cgroup (the path without the leaf) to `out`.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn cgroup(h: &Sys, role: Service, out: &mut Stack<CGROUP_CAP>) -> Result<(), Refuse> {
    let mut buf = [const { MaybeUninit::<u8>::uninit() }; CGROUP_CAP + 8];
    let Ok(n) = client::read_file(h, b"/proc/self/cgroup\0", &mut buf) else {
        return Err(Refuse::Cgroup);
    };
    let data = filled(&buf, n);
    // "0::<path>\n" and nothing else.
    if data.len() < 6 || !crate::text::starts_with(data, b"0::/") {
        return Err(Refuse::Cgroup);
    }
    if find(data, b'\n') != Some(data.len() - 1) {
        return Err(Refuse::Cgroup);
    }
    let Some(path) = sub(data, 3, data.len() - 4) else {
        return Err(Refuse::Cgroup);
    };
    let mut last = 0;
    let mut i = 0;
    while i < path.len() {
        let c = byte(path, i);
        if c == 0 || (c == b'/' && byte(path, i + 1) == b'/') {
            return Err(Refuse::Cgroup);
        }
        if c == b'/' {
            last = i;
        }
        i += 1;
    }
    if last == 0 {
        return Err(Refuse::CgroupLeaf);
    }
    let leaf: &[u8] = match role {
        Service::Run => b"supervisor",
        Service::StopCleanup => b".control",
    };
    if !is(sub(path, last + 1, path.len() - last - 1), leaf) {
        return Err(Refuse::CgroupLeaf);
    }
    match sub(path, 0, last) {
        Some(unit) if out.put_all(unit) => Ok(()),
        _ => Err(Refuse::Cgroup),
    }
}

#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn psi_unsupported_errno(err: i64) -> bool {
    let e = -err;
    e == ENOENT
        || e == EOPNOTSUPP
        || e == ENOTTY
        || e == ENOSYS
        || e == EAFNOSUPPORT
        || e == EPFNOSUPPORT
        || e == EPROTONOSUPPORT
        || e == ESOCKTNOSUPPORT
        || e == ENOPROTOOPT
}

/// PSI support as PID 1 decides it: every pressure file reads, or one fails
/// with "not supported". Any other failure refuses.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn pressure_supported(h: &Sys) -> Result<bool, Refuse> {
    let mut buf = [const { MaybeUninit::<u8>::uninit() }; 512];
    let mut which = 0;
    while which < 3 {
        let path: &[u8] = if which == 0 {
            b"/proc/pressure/cpu\0"
        } else if which == 1 {
            b"/proc/pressure/io\0"
        } else {
            b"/proc/pressure/memory\0"
        };
        match client::read_file(h, path, &mut buf) {
            Ok(_) => {}
            Err(err) if psi_unsupported_errno(err) => return Ok(false),
            Err(_) => return Err(Refuse::MemoryPressurePresence),
        }
        which += 1;
    }
    Ok(true)
}

/// `(dev, ino)` of `fd` when it is a stream socket connected to
/// `/run/systemd/journal/stdout`.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn journal_fd(h: &Sys, fd: i32) -> Result<Option<(u64, u64)>, Refuse> {
    let Ok(st) = h.fstat(fd) else {
        return Err(Refuse::JournalStream);
    };
    if st.mode & S_IFMT != S_IFSOCK {
        return Ok(None);
    }
    let (Ok(domain), Ok(kind)) = (
        h.sock_opt(fd, SockOpt::Domain),
        h.sock_opt(fd, SockOpt::Type),
    ) else {
        return Err(Refuse::JournalStream);
    };
    if domain != AF_UNIX || kind != SOCK_STREAM {
        return Ok(None);
    }
    let mut peer = [const { MaybeUninit::<u8>::uninit() }; 112];
    let n = h.peer_path(fd, &mut peer);
    if n < 0 {
        return Err(Refuse::JournalStream);
    }
    if !eq(filled(&peer, n as usize), pins::JOURNAL_STDOUT) {
        return Ok(None);
    }
    Ok(Some((st.dev, st.ino)))
}

/// `JOURNAL_STREAM` is present exactly when fd 2 or fd 1 is a journal
/// stream, and names fd 2's when fd 2 is one. Both descriptors are always
/// examined (ADR 0101), so a probe failure on either refuses.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn journal_stream(h: &Sys, e: &Env) -> Result<(), Refuse> {
    let fd2 = journal_fd(h, 2)?;
    let fd1 = journal_fd(h, 1)?;
    let expect = match fd2 {
        Some(found) => Some(found),
        None => fd1,
    };
    let value = e.get(h, env::JOURNAL_STREAM);
    match (expect, value) {
        (None, None) => Ok(()),
        (Some((dev, ino)), Some(v)) => {
            let Some(colon) = find(v, b':') else {
                return Err(Refuse::JournalStreamValue);
            };
            let found_dev = decimal_of(sub(v, 0, colon));
            let found_ino = decimal_of(sub(v, colon + 1, v.len() - colon - 1));
            match (found_dev, found_ino) {
                (Some(found_dev), Some(found_ino)) if found_dev == dev && found_ino == ino => {
                    Ok(())
                }
                (Some(_), Some(_)) => Err(Refuse::JournalStream),
                _ => Err(Refuse::JournalStreamValue),
            }
        }
        _ => Err(Refuse::JournalStream),
    }
}

/// When `MEMORY_PRESSURE_WATCH` is present: its exact path in this unit's
/// cgroup, the default `MEMORY_PRESSURE_WRITE`, and the file PID 1 prepared.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn memory_pressure_files(h: &Sys, e: &Env, unit_cgroup: &[u8]) -> Result<(), Refuse> {
    let Some(watch) = e.get(h, env::MEMORY_PRESSURE_WATCH) else {
        return Ok(());
    };
    let mut path: Stack<{ CGROUP_CAP + 40 }> = Stack::new();
    if !(path.put_all(CGROUP_ROOT)
        && path.put_all(unit_cgroup)
        && path.put_all(MEMORY_PRESSURE_FILE))
    {
        return Err(Refuse::MemoryPressureWatchValue);
    }
    if !eq(watch, path.bytes()) {
        return Err(Refuse::MemoryPressureWatchValue);
    }
    if !is(
        e.get(h, env::MEMORY_PRESSURE_WRITE),
        pins::PINNED_MEMORY_PRESSURE_WRITE,
    ) {
        return Err(Refuse::MemoryPressureWriteValue);
    }
    if !path.put(0) {
        return Err(Refuse::MemoryPressureWatchValue);
    }
    match h.lstat(path.bytes()) {
        Ok(st) if root_owned(&st, S_IFREG) && st.mode & 0o7777 == 0o644 => Ok(()),
        _ => Err(Refuse::MemoryPressureFile),
    }
}

// ---------------------------------------------------------------------------
// PID 1 facts

/// The Role 2 main exit record, as PID 1 reported it.
struct ExecMain {
    pid: u32,
    start: u64,
    exit: u64,
    code: i32,
    status: i32,
}

#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn bus_phase(h: &Sys, e: &Env, s: &Session<'_>, deadline: u64) -> Result<(), Refuse> {
    client::remaining(h, deadline)?;
    let fd = client::connect(h, deadline)?;
    let mut bus = Bus::new(h, fd, deadline);
    let result = session(&mut bus, h, e, s);
    h.close(fd);
    result
}

#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn shape(rd: &Rd<'_>) -> Result<(), Refuse> {
    if rd.done() {
        Ok(())
    } else {
        Err(Refuse::PropertyShape)
    }
}

#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn service_u32(bus: &mut Bus<'_>, name: &[u8]) -> Result<u32, Refuse> {
    let mut rd = bus.get(pins::PINNED_UNIT_OBJECT, SERVICE_INTERFACE, name, b"u")?;
    let v = rd.u32()?;
    shape(&rd)?;
    Ok(v)
}

#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn service_i32(bus: &mut Bus<'_>, name: &[u8]) -> Result<i32, Refuse> {
    let mut rd = bus.get(pins::PINNED_UNIT_OBJECT, SERVICE_INTERFACE, name, b"i")?;
    let v = rd.i32()?;
    shape(&rd)?;
    Ok(v)
}

#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn property_u64(bus: &mut Bus<'_>, interface: &[u8], name: &[u8]) -> Result<u64, Refuse> {
    let mut rd = bus.get(pins::PINNED_UNIT_OBJECT, interface, name, b"t")?;
    let v = rd.u64()?;
    shape(&rd)?;
    Ok(v)
}

/// A string property equal to `want`.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn string_is(
    bus: &mut Bus<'_>,
    interface: &[u8],
    name: &[u8],
    want: &[u8],
    refuse: Refuse,
) -> Result<(), Refuse> {
    let mut rd = bus.get(pins::PINNED_UNIT_OBJECT, interface, name, b"s")?;
    let v = rd.string()?;
    let same = eq(v, want);
    shape(&rd)?;
    if same { Ok(()) } else { Err(refuse) }
}

/// Manager `Version`, mapped to its row of the two-profile table.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn manager_profile(bus: &mut Bus<'_>) -> Result<Profile, Refuse> {
    let mut rd = bus.get(pins::MANAGER_OBJECT, MANAGER_INTERFACE, b"Version", b"s")?;
    let profile = Profile::of_version(rd.string()?);
    shape(&rd)?;
    profile
}

/// The service's `PATH` and `LANG` are the pair of `profile`'s row.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn profile_values(h: &Sys, e: &Env, profile: Profile) -> Result<(), Refuse> {
    if !is(e.get(h, env::PATH), profile.path()) {
        return Err(Refuse::PathValue);
    }
    if !is(e.get(h, env::LANG), profile.lang()) {
        return Err(Refuse::LangValue);
    }
    Ok(())
}

/// An `as` property equal to `want` (`want[i]` for i < count) element by
/// element.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn strings_are(
    rd: &mut Rd<'_>,
    first: Option<&[u8]>,
    second: Option<&[u8]>,
) -> Result<bool, Refuse> {
    let end = rd.array(4)?;
    let mut matched = true;
    let mut count = 0;
    while rd.pos() < end {
        let v = rd.string()?;
        let want = if count == 0 {
            first
        } else if count == 1 {
            second
        } else {
            None
        };
        if !is(want, v) {
            matched = false;
        }
        count += 1;
    }
    if rd.pos() != end {
        return Err(Refuse::BusMessage);
    }
    let expected = if first.is_none() {
        0
    } else if second.is_none() {
        1
    } else {
        2
    };
    Ok(matched && count == expected)
}

#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
#[allow(clippy::too_many_lines)] // one fixed read order, kept in one place
fn session(bus: &mut Bus<'_>, h: &Sys, e: &Env, s: &Session<'_>) -> Result<(), Refuse> {
    bus.authenticate()?;
    // Opening round, before any other property read.
    bus.unit_by_pidfd(s.pid, s.id)?;
    bus.invocation(s.id)?;

    // The profile row, inside the invocation bracket, before any
    // profile-specific value is compared.
    let profile = manager_profile(bus)?;
    profile_values(h, e, profile)?;

    // PATH and LANG: the row's sorted manager environment, and no unit
    // additions.
    {
        let mut rd = bus.get(
            pins::MANAGER_OBJECT,
            MANAGER_INTERFACE,
            b"Environment",
            b"as",
        )?;
        let ok = strings_are(
            &mut rd,
            Some(profile.manager_lang()),
            Some(profile.manager_path()),
        )?;
        shape(&rd)?;
        if !ok {
            return Err(Refuse::ManagerEnvironment);
        }
    }
    {
        let mut rd = bus.get(
            pins::PINNED_UNIT_OBJECT,
            SERVICE_INTERFACE,
            b"Environment",
            b"as",
        )?;
        let ok = strings_are(&mut rd, None, None)?;
        shape(&rd)?;
        if !ok {
            return Err(Refuse::UnitEnvironment);
        }
    }
    {
        let mut rd = bus.get(
            pins::PINNED_UNIT_OBJECT,
            SERVICE_INTERFACE,
            b"EnvironmentFiles",
            b"a(sb)",
        )?;
        // Any element at all refuses; an empty array must end the value.
        let end = rd.array(8)?;
        if end != rd.pos() {
            return Err(Refuse::UnitEnvironment);
        }
        shape(&rd)?;
    }
    {
        let mut rd = bus.get(
            pins::PINNED_UNIT_OBJECT,
            SERVICE_INTERFACE,
            b"PassEnvironment",
            b"as",
        )?;
        let ok = strings_are(&mut rd, None, None)?;
        shape(&rd)?;
        if !ok {
            return Err(Refuse::UnitEnvironment);
        }
    }
    string_is(bus, SERVICE_INTERFACE, b"User", b"", Refuse::DbusUser)?;
    {
        let mut rd = bus.get(
            pins::PINNED_UNIT_OBJECT,
            SERVICE_INTERFACE,
            b"RuntimeDirectory",
            b"as",
        )?;
        let ok = strings_are(&mut rd, Some(pins::RUNTIME_DIRECTORY_NAME), None)?;
        shape(&rd)?;
        if !ok {
            return Err(Refuse::DbusRuntimeDirectory);
        }
    }
    string_is(
        bus,
        SERVICE_INTERFACE,
        b"NotifyAccess",
        b"main",
        Refuse::NotifyAccess,
    )?;
    if service_u32(bus, b"FileDescriptorStoreMax")? != 0 {
        return Err(Refuse::FdStore);
    }
    string_is(
        bus,
        SERVICE_INTERFACE,
        b"ControlGroup",
        s.unit_cgroup,
        Refuse::ControlGroup,
    )?;
    let memory_accounting = {
        let mut rd = bus.get(
            pins::PINNED_UNIT_OBJECT,
            SERVICE_INTERFACE,
            b"MemoryAccounting",
            b"b",
        )?;
        let accounting = rd.boolean()?;
        shape(&rd)?;
        accounting
    };
    let watch = {
        let mut rd = bus.get(
            pins::PINNED_UNIT_OBJECT,
            SERVICE_INTERFACE,
            b"MemoryPressureWatch",
            b"s",
        )?;
        let mode = watch_mode(rd.string()?);
        shape(&rd)?;
        mode
    };
    let threshold = property_u64(bus, SERVICE_INTERFACE, b"MemoryPressureThresholdUSec")?;
    memory_pressure_presence(e, s.psi, watch, memory_accounting, threshold)?;

    // Role grounding.
    let pid = s.pid as u64;
    let main_pid = u64::from(service_u32(bus, b"MainPID")?);
    let control_pid = u64::from(service_u32(bus, b"ControlPID")?);
    let main_ok = match s.role {
        Service::Run => main_pid == pid,
        Service::StopCleanup => main_pid == 0,
    };
    if !main_ok {
        return Err(Refuse::MainPidMismatch);
    }
    let control_ok = match s.role {
        Service::Run => control_pid == 0,
        Service::StopCleanup => control_pid == pid,
    };
    if !control_ok {
        return Err(Refuse::ControlPidMismatch);
    }
    let sub_state: &[u8] = match s.role {
        Service::Run => b"start",
        Service::StopCleanup => b"stop-post",
    };
    string_is(
        bus,
        UNIT_INTERFACE,
        b"SubState",
        sub_state,
        Refuse::SubState,
    )?;

    if s.role == Service::Run {
        let main = u64::from(service_u32(bus, b"ExecMainPID")?);
        let start = property_u64(bus, SERVICE_INTERFACE, b"ExecMainStartTimestampMonotonic")?;
        let exit = property_u64(bus, SERVICE_INTERFACE, b"ExecMainExitTimestampMonotonic")?;
        if main != pid || start == 0 || exit != 0 {
            return Err(Refuse::ExecMainRecord);
        }
        bus.unit_by_pidfd(s.pid, s.id)?;
        return bus.invocation(s.id);
    }

    let Some(result) = e.get(h, env::SERVICE_RESULT) else {
        return Err(Refuse::ServiceResultValue);
    };
    string_is(
        bus,
        SERVICE_INTERFACE,
        b"Result",
        result,
        Refuse::ResultMismatch,
    )?;
    string_is(
        bus,
        SERVICE_INTERFACE,
        b"RestartMode",
        b"normal",
        Refuse::RestartMode,
    )?;
    let record = ExecMain {
        pid: service_u32(bus, b"ExecMainPID")?,
        start: property_u64(bus, SERVICE_INTERFACE, b"ExecMainStartTimestampMonotonic")?,
        exit: property_u64(bus, SERVICE_INTERFACE, b"ExecMainExitTimestampMonotonic")?,
        code: service_i32(bus, b"ExecMainCode")?,
        status: service_i32(bus, b"ExecMainStatus")?,
    };
    let inactive_exit = property_u64(bus, UNIT_INTERFACE, b"InactiveExitTimestampMonotonic")?;
    // Last property read, immediately before the closing round.
    let stop_post_start = stop_post(bus, s.pid)?;
    // Closing round.
    bus.unit_by_pidfd(s.pid, s.id)?;
    bus.invocation(s.id)?;
    exit_record(h, e, &record, inactive_exit, stop_post_start)
}

/// `MemoryPressureWatch`: 0 `no`, 1 `yes`, 2 `auto`, 3 `skip`, 0xff other.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn watch_mode(v: &[u8]) -> u8 {
    if eq(v, b"no") {
        0
    } else if eq(v, b"yes") {
        1
    } else if eq(v, b"auto") {
        2
    } else if eq(v, b"skip") {
        3
    } else {
        0xff
    }
}

/// `ExecStopPost` (`a(sasbttttuii)`) has exactly one entry: the pinned
/// command, run by this PID, started and not exited. Returns its start
/// monotonic timestamp `U`.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn stop_post(bus: &mut Bus<'_>, pid: i64) -> Result<u64, Refuse> {
    let mut rd = bus.get(
        pins::PINNED_UNIT_OBJECT,
        SERVICE_INTERFACE,
        b"ExecStopPost",
        b"a(sasbttttuii)",
    )?;
    let end = rd.array(8)?;
    let mut entries = 0;
    let mut ok = true;
    let mut start: u64 = 0;
    while rd.pos() < end {
        rd.align(8)?;
        let path = rd.string()?;
        ok &= eq(path, pins::ARXD_PATH);
        let argv_end = rd.array(4)?;
        let mut argc = 0;
        while rd.pos() < argv_end {
            let word = rd.string()?;
            let want: &[u8] = if argc == 0 {
                pins::ARXD_PATH
            } else if argc == 1 {
                b"service"
            } else if argc == 2 {
                b"stop-cleanup"
            } else if argc == 3 {
                pins::UNIT_ABI_FLAG
            } else {
                b""
            };
            ok &= argc < 4 && eq(word, want);
            argc += 1;
        }
        if rd.pos() != argv_end {
            return Err(Refuse::BusMessage);
        }
        ok &= argc == 4;
        let ignore = rd.boolean()?;
        ok &= !ignore;
        let _start_realtime = rd.u64()?;
        start = rd.u64()?;
        let _exit_realtime = rd.u64()?;
        let exit = rd.u64()?;
        let entry_pid = rd.u32()?;
        let _code = rd.i32()?;
        let _status = rd.i32()?;
        ok &= u64::from(entry_pid) == pid as u64 && start > 0 && exit == 0;
        entries += 1;
    }
    if rd.pos() != end {
        return Err(Refuse::BusMessage);
    }
    shape(&rd)?;
    if !ok || entries != 1 {
        return Err(Refuse::ExecStopPost);
    }
    Ok(start)
}

/// `MEMORY_PRESSURE_*` is present exactly when PSI is supported and PID 1
/// wants memory pressure (`core/cgroup.h:355–360`), with the default
/// threshold. `MemoryPressureWatch=no` with PSI would make PID 1 pass
/// `/dev/null`, which refuses.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn memory_pressure_presence(
    e: &Env,
    psi: bool,
    watch: u8,
    memory_accounting: bool,
    threshold: u64,
) -> Result<(), Refuse> {
    if watch > 3 {
        return Err(Refuse::MemoryPressureConfig);
    }
    if psi && watch == 0 {
        return Err(Refuse::MemoryPressurePresence);
    }
    let wanted = watch == 1 || (watch == 2 && memory_accounting);
    let present = psi && wanted;
    if e.has(env::MEMORY_PRESSURE_WATCH) != present {
        return Err(Refuse::MemoryPressurePresence);
    }
    if present && threshold != pins::PINNED_MEMORY_PRESSURE_THRESHOLD_USEC {
        return Err(Refuse::MemoryPressureConfig);
    }
    Ok(())
}

/// Role 2: the two accepted `ExecMain*` shapes and their freshness against
/// `I` (`InactiveExitTimestampMonotonic`) and `U` (this post-stop's start).
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
#[allow(clippy::many_single_char_names)] // ADR 0101's I, L, X and U
fn exit_record(h: &Sys, e: &Env, m: &ExecMain, i: u64, u: u64) -> Result<(), Refuse> {
    let has_code = e.has(env::EXIT_CODE);
    if m.pid > 0 && m.start > 0 && m.exit > 0 {
        let (l, x) = (m.start, m.exit);
        if !(0 < i && i < x && x < u && 0 < l && l < x) {
            return Err(Refuse::Freshness);
        }
        if !has_code {
            return Err(Refuse::ExitRecord);
        }
        return exit_values(h, e, m.code, m.status);
    }
    if m.pid == 0 && m.start == 0 && m.exit == 0 && m.code == 0 && m.status == 0 {
        if u == 0 || has_code || is(e.get(h, env::SERVICE_RESULT), b"success") {
            return Err(Refuse::NoMainRecord);
        }
        return Ok(());
    }
    Err(Refuse::ExitRecord)
}

/// `EXIT_CODE` and `EXIT_STATUS` as `core/service.c:1892–1902` formats them.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn exit_values(h: &Sys, e: &Env, code: i32, status: i32) -> Result<(), Refuse> {
    let (Some(code_value), Some(status_value)) =
        (e.get(h, env::EXIT_CODE), e.get(h, env::EXIT_STATUS))
    else {
        return Err(Refuse::ExitRecord);
    };
    let want_code: &[u8] = if code == CLD_EXITED {
        b"exited"
    } else if code == CLD_KILLED {
        b"killed"
    } else if code == CLD_DUMPED {
        b"dumped"
    } else {
        return Err(Refuse::ExitRecord);
    };
    if !eq(code_value, want_code) {
        return Err(Refuse::ExitCodeValue);
    }
    let mut want: Stack<16> = Stack::new();
    let built = if code == CLD_EXITED {
        status >= 0 && status <= 255 && put_decimal(&mut want, status as u32)
    } else {
        signal_name(&mut want, status)
    };
    if !built {
        return Err(Refuse::ExitRecord);
    }
    if !eq(status_value, want.bytes()) {
        return Err(Refuse::ExitStatusValue);
    }
    Ok(())
}

/// `signal_to_string(signo)` for 1..=64 under glibc.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn signal_name(out: &mut Stack<16>, signo: i32) -> bool {
    if signo >= 1 && signo <= 31 {
        let row = (signo - 1) as usize;
        let mut i = 0;
        while i < 6 {
            let c = signal_byte(row, i);
            if c == 0 {
                break;
            }
            if !out.put(c) {
                return false;
            }
            i += 1;
        }
        return true;
    }
    if signo == 32 || signo == 33 {
        return put_decimal(out, signo as u32);
    }
    if signo >= SIGRTMIN && signo <= SIGRTMAX {
        return out.put_all(b"RTMIN+") && put_decimal(out, (signo - SIGRTMIN) as u32);
    }
    false
}

/// Byte `col` of signal name `row`, read as one flat slice.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(always)]
fn signal_byte(row: usize, col: usize) -> u8 {
    let flat: &[u8] = SIGNAL_NAMES.as_flattened();
    if row >= 31 || col >= 6 {
        return 0;
    }
    byte(flat, row * 6 + col)
}
