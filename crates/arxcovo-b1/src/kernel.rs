//! The real Linux x86-64 [`Kernel`] of B1. Safe `rustix` calls throughout except the held
//! `execveat`, which rustix exposes only through its unsupported `runtime` module.
//!
//! Independent supervisor evidence (record 2), read before any owner ID or digest is
//! trusted: the supervisor's own image in record 2's first descriptor is the release
//! `arxd` (digest and `(dev, ino)`); its four namespace handles are `nsfs` handles of the
//! named types that equal this process's own; this image is the release B1; the root-owned
//! `release.sha256` hashes to the bound revision and names both images; the on-disk unit
//! fragment and drop-in hash to the bound unit revision; the boot ID and the invocation PID 1
//! published under `/run/systemd/units` match; the parent is the only process of
//! `<unit>/supervisor`, the unit root holds none, this process sits in `<unit>/actor/process`
//! (the bound leaf identity), and the parent's start ticks and credential profile (root,
//! NNP, inherited filter, bound `0x1c1`) match, all bracketed by the parent's live
//! `SO_PEERPIDFD`.
//!
//! Then the live manager itself ([`crate::manager`]): over PID 1's root-only private bus,
//! `GetUnitByPIDFD` with that socket-derived parent pidfd and with this task's own pidfd,
//! the unit's `MainPID`, invocation, fragment, drop-ins, reload flag and cgroup, still
//! before any owner transition. Role 4 re-checks only what it can hold: the inherited
//! socket's own peer pidfd, its own image, namespaces and placement, and never reopens or
//! re-reads the parent through `/proc` across the UID transition.
//! **Unverified on real hardware.**

use crate::{
    elf, manager,
    net::{self, peer_pidfd, pidfd_live},
    protocol::{
        self, ARXD_PATH, Activation, CLOCK_MONOTONIC, Credentials, DROPIN_PATH, Digest, IMAGE_MAX,
        Kind, LAUNCH_SOCKET, LIBEXEC_COMPONENTS, MANIFEST_MAX, Nonce, SupervisorAttest, UNIT_MAX,
        UNIT_PATH,
    },
    transition::{self, Kernel, Peer, Received},
};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{self, AtFlags, CWD, FileType, Mode, OFlags, StatxFlags},
    io::{Errno, FdFlags},
    net::{AddressFamily, RecvFlags, SocketAddrUnix, SocketFlags, SocketType, sockopt},
    process::{PidfdFlags, getpid, getppid, pidfd_open},
    thread::{CapabilitySet, CapabilitySets},
};
use std::{
    ffi::CString,
    io::Read,
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    time::{Duration, Instant},
};

/// Linux UAPI `NSFS_MAGIC`.
const NSFS_MAGIC: u64 = 0x6e73_6673;
const PROC_SUPER_MAGIC: u64 = 0x9fa0;
const CGROUP2_MAGIC: u64 = 0x6367_7270;
const TEXT_MAX: usize = 8192;
const NAMESPACES: [&str; 4] = ["pid", "user", "cgroup", "mnt"];
const INVOCATION_LINK: &str = "/run/systemd/units/invocation:arxd.service";
const RECEIVE_TIMEOUT: Duration = Duration::from_secs(10);

fn magic(fd: impl AsFd) -> Option<u64> {
    // `f_type` is a signed word on some targets; compare its bit pattern.
    #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
    fs::fstatfs(fd).ok().map(|s| s.f_type as u64)
}

/// A bounded read of one kernel text file on the filesystem with `expected` magic.
fn kernel_text(path: &str, expected: u64) -> Option<String> {
    let fd = fs::open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .ok()?;
    if magic(&fd)? != expected {
        return None;
    }
    let mut text = String::new();
    std::fs::File::from(fd)
        .take(TEXT_MAX as u64 + 1)
        .read_to_string(&mut text)
        .ok()?;
    (text.len() <= TEXT_MAX).then_some(text)
}

fn root_dir(fd: &OwnedFd) -> bool {
    fs::fstat(fd).is_ok_and(|st| {
        FileType::from_raw_mode(st.st_mode) == FileType::Directory
            && (st.st_uid, st.st_gid) == (0, 0)
            && st.st_mode & 0o022 == 0
    })
}

/// Opens `name` beneath `components` of the root, one no-follow component at a time, each
/// directory root-owned and not group- or other-writable.
fn walk(components: &[&str], name: &str, flags: OFlags) -> Option<OwnedFd> {
    let mut dir = fs::open(
        "/",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    if !root_dir(&dir) {
        return None;
    }
    for part in components {
        dir = fs::openat(
            &dir,
            *part,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?;
        if !root_dir(&dir) {
            return None;
        }
    }
    fs::openat(
        &dir,
        name,
        flags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()
}

/// A protected root-owned single-link regular file without set-ID, group/other write or a
/// file capability.
fn protected_file(fd: &OwnedFd) -> bool {
    let Ok(st) = fs::fstat(fd) else {
        return false;
    };
    FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
        && st.st_uid == 0
        && st.st_nlink == 1
        && st.st_mode & 0o6022 == 0
        && fs::fgetxattr(fd, c"security.capability", &mut [0_u8; 64][..]) == Err(Errno::NODATA)
}

fn read_bounded(fd: &OwnedFd, limit: u64) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    let file = std::fs::File::from(fd.try_clone().ok()?);
    file.take(limit + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= limit).then_some(bytes)
}

/// The whole held image, its SHA-256, and its static-PIE shape.
fn image_digest(fd: &OwnedFd) -> Option<Digest> {
    let bytes = read_bounded(fd, IMAGE_MAX)?;
    elf::static_pie(&bytes).ok()?;
    Some(protocol::sha256(&bytes))
}

/// The held image is a static PIE whose whole content hashes to `expected`. The shape check
/// refuses a loader-dependent image even when the pin is that image's own digest.
fn held_image_matches(held: &OwnedFd, expected: &Digest) -> bool {
    image_digest(held) == Some(*expected)
}

fn dev_ino(fd: impl AsFd) -> Option<(u64, u64)> {
    fs::fstat(fd).ok().map(|st| (st.st_dev, st.st_ino))
}

fn root_text(components: &[&str], name: &str, limit: usize) -> Option<Vec<u8>> {
    let fd = walk(components, name, OFlags::RDONLY)?;
    let st = fs::fstat(&fd).ok()?;
    (FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
        && st.st_uid == 0
        && st.st_mode & 0o022 == 0)
        .then(|| read_bounded(&fd, limit as u64))
        .flatten()
}

fn split(path: &str) -> Option<(Vec<&str>, &str)> {
    let mut parts: Vec<&str> = path.strip_prefix('/')?.split('/').collect();
    let name = parts.pop()?;
    Some((parts, name))
}

/// The live B1 kernel.
pub struct Live {
    socket: Option<OwnedFd>,
    parent_pidfd: Option<OwnedFd>,
    parent: u32,
}

impl Live {
    fn socket(&self) -> Option<&OwnedFd> {
        self.socket.as_ref()
    }

    fn namespaces_match(fds: &[OwnedFd], expected: &[(u64, u64); 4]) -> bool {
        fds.len() == 4
            && fds
                .iter()
                .zip(NAMESPACES)
                .zip(expected)
                .all(|((fd, name), want)| {
                    let link = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()));
                    let own = std::fs::metadata(format!("/proc/self/ns/{name}"));
                    magic(fd) == Some(NSFS_MAGIC)
                        && link.is_ok_and(|l| {
                            l.as_os_str()
                                .as_bytes()
                                .starts_with(format!("{name}:[").as_bytes())
                        })
                        && dev_ino(fd) == Some(*want)
                        && own.is_ok_and(|m| {
                            use std::os::unix::fs::MetadataExt;
                            (m.dev(), m.ino()) == *want
                        })
                })
    }
}

/// This task's own unit cgroup: it sits in `<unit>/actor/process`.
fn own_unit() -> Option<String> {
    let own = kernel_text("/proc/self/cgroup", PROC_SUPER_MAGIC)?;
    manager::actor_unit(protocol::unified_cgroup(&own)?).map(str::to_owned)
}

/// The unit-side placement a task in the actor leaf observes through its own cgroup and the
/// cgroup2 tree, never through the parent's `/proc`: the supervisor (`a.supervisor_pid`) is
/// the only process of `<unit>/supervisor`, the unit root is empty, and this task's leaf is
/// the bound `<unit>/actor/process`. B1 and Role 4 are the same task, so both run this.
fn unit_placement(a: &Activation, unit: &str) -> Option<()> {
    let base = format!("/sys/fs/cgroup{unit}");
    (kernel_text(&format!("{base}/supervisor/cgroup.procs"), CGROUP2_MAGIC)?
        == format!("{}\n", a.supervisor_pid))
    .then_some(())?;
    kernel_text(&format!("{base}/cgroup.procs"), CGROUP2_MAGIC)?
        .is_empty()
        .then_some(())?;
    let leaf = fs::open(
        format!("{base}/actor/process"),
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let st = fs::statx(
        &leaf,
        "",
        AtFlags::EMPTY_PATH,
        StatxFlags::INO | StatxFlags::MNT_ID,
    )
    .ok()?;
    let dev = (u64::from(st.stx_dev_major) << 32) | u64::from(st.stx_dev_minor);
    (magic(&leaf) == Some(CGROUP2_MAGIC) && (st.stx_mnt_id, dev, st.stx_ino) == a.leaf)
        .then_some(())
}

/// B1's full placement evidence, as root before any drop: the parent's own cgroup is
/// `<unit>/supervisor` for the unit this task sits beneath, the unit-side placement, and
/// the parent's start ticks and credential profile, bracketed by its live pidfd by the
/// caller.
fn placement(a: &Activation) -> Option<String> {
    let parent = a.supervisor_pid;
    let unit = own_unit()?;
    let theirs = kernel_text(&format!("/proc/{parent}/cgroup"), PROC_SUPER_MAGIC)?;
    (protocol::supervisor_unit(protocol::unified_cgroup(&theirs)?)? == unit).then_some(())?;
    unit_placement(a, &unit)?;
    let stat = kernel_text(&format!("/proc/{parent}/stat"), PROC_SUPER_MAGIC)?;
    (protocol::stat_start_ticks(&stat)? == a.supervisor_start).then_some(())?;
    let status = kernel_text(&format!("/proc/{parent}/status"), PROC_SUPER_MAGIC)?;
    (protocol::status_ids(&status, "Uid:", 0)
        && protocol::status_ids(&status, "Gid:", 0)
        && protocol::status_field(&status, "NoNewPrivs:") == Some("1")
        && protocol::status_field(&status, "Seccomp:") == Some("2")
        && protocol::status_mask(&status, "CapBnd:") == Some(protocol::B1_START))
    .then_some(unit)
}

/// The release, unit, boot and invocation evidence, with this process's own image hashing to
/// `own` (B1 before exec, `arxd` after).
fn release(a: &Activation, own: &Digest) -> Option<()> {
    let manifest = root_text(&LIBEXEC_COMPONENTS, "release.sha256", MANIFEST_MAX)?;
    let (b1, _, arxd) = protocol::parse_manifest(&manifest)?;
    (protocol::sha256(&manifest) == a.release && (b1, arxd) == (a.b1, a.arxd)).then_some(())?;
    let own_exe = fs::open(
        "/proc/self/exe",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    (image_digest(&own_exe)? == *own).then_some(())?;
    let (dirs, name) = split(UNIT_PATH)?;
    let unit = root_text(&dirs, name, UNIT_MAX)?;
    let (dirs, name) = split(DROPIN_PATH)?;
    let dropin = root_text(&dirs, name, UNIT_MAX)?;
    let digest = protocol::unit_definition("arxd.service", &unit, &[(DROPIN_PATH, &dropin)]);
    (digest == a.unit_definition).then_some(())?;
    let boot = kernel_text("/proc/sys/kernel/random/boot_id", PROC_SUPER_MAGIC)?;
    (protocol::parse_boot_id(boot.as_bytes())? == a.boot).then_some(())?;
    let link = fs::statx(
        CWD,
        INVOCATION_LINK,
        AtFlags::SYMLINK_NOFOLLOW,
        StatxFlags::BASIC_STATS,
    )
    .ok()?;
    (FileType::from_raw_mode(u32::from(link.stx_mode)) == FileType::Symlink && link.stx_uid == 0)
        .then_some(())?;
    let target = std::fs::read_link(INVOCATION_LINK).ok()?;
    (protocol::lower_hex::<16>(target.as_os_str().as_bytes())? == a.invocation).then_some(())
}

/// `(device, inode)` of this process's own four namespaces equal `expected`.
fn own_namespaces(expected: &[(u64, u64); 4]) -> bool {
    NAMESPACES.iter().zip(expected).all(|(name, want)| {
        fs::open(
            format!("/proc/self/ns/{name}"),
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()
        .is_some_and(|fd| magic(&fd) == Some(NSFS_MAGIC) && dev_ino(&fd) == Some(*want))
    })
}

/// Role 4's independent check of the supervisor evidence in record 6: the clock domain, an
/// unexpired deadline, the release and unit revisions, boot and invocation, the unit-side
/// placement, its own namespaces, and — because the supervisor and Role 4 run the same
/// installed `arxd` — its own image's `(dev, ino)` and digest. The parent is held only by
/// `parent_pidfd`, the inherited registration socket's own `SO_PEERPIDFD`, which must stay
/// live across every observation; nothing reopens the numeric parent or re-reads its
/// `/proc` entries after the UID transition (B1 read those as root, bracketed by the same
/// socket's pidfd). **Unverified on real hardware.**
#[must_use]
pub fn actor_observes(a: &Activation, parent_pidfd: &OwnedFd, now_ms: u64) -> bool {
    let image = fs::open(
        "/proc/self/exe",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok();
    let checked = a.clock == CLOCK_MONOTONIC
        && now_ms < a.deadline_ms
        && pidfd_live(parent_pidfd)
        && getppid().is_some_and(|p| p.as_raw_nonzero().get().cast_unsigned() == a.supervisor_pid)
        && image.as_ref().and_then(dev_ino) == Some(a.supervisor_image)
        && own_namespaces(&a.namespaces)
        && release(a, &a.arxd).is_some()
        && own_unit().is_some_and(|unit| unit_placement(a, &unit).is_some());
    checked && pidfd_live(parent_pidfd)
}

/// A bounded blocking client of PID 1's private bus.
struct Bus {
    socket: OwnedFd,
    /// The whole time authentication, and then each call, may take.
    window: Duration,
    buffer: Vec<u8>,
    serial: u32,
    /// Unsolicited message bytes skipped over this connection.
    skipped: usize,
}

impl Bus {
    /// Connects to [`manager::PRIVATE_SOCKET`], requires the peer to be PID 1 as root, and
    /// authenticates as root with descriptor passing.
    fn connect() -> Option<Self> {
        let socket = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .ok()?;
        // Every receive waits in `fill`, only for what is left of its call's window.
        sockopt::set_socket_timeout(&socket, sockopt::Timeout::Send, Some(RECEIVE_TIMEOUT)).ok()?;
        rustix::net::connect(&socket, &SocketAddrUnix::new(manager::PRIVATE_SOCKET).ok()?).ok()?;
        let peer = sockopt::socket_peercred(&socket).ok()?;
        (peer.pid.as_raw_nonzero().get() == 1 && peer.uid.as_raw() == 0).then_some(())?;
        Self::authenticate(socket, RECEIVE_TIMEOUT)
    }

    /// SASL `EXTERNAL` as root, then `NEGOTIATE_UNIX_FD` and `BEGIN` in one write
    /// ([`manager::NEGOTIATE_AND_BEGIN`]) before `AGREE_UNIX_FD` is read. Bytes after
    /// `AGREE_UNIX_FD` (a signal PID 1 already sent) stay buffered for [`Self::call`].
    fn authenticate(socket: OwnedFd, window: Duration) -> Option<Self> {
        let by = Instant::now() + window;
        let mut bus = Self {
            socket,
            window,
            buffer: Vec::new(),
            serial: 0,
            skipped: 0,
        };
        bus.send(&manager::auth_request(0), &[])?;
        manager::auth_ok(&bus.line(by)?).then_some(())?;
        bus.send(manager::NEGOTIATE_AND_BEGIN, &[])?;
        (bus.line(by)? == manager::AGREE_UNIX_FD).then_some(())?;
        Some(bus)
    }

    fn send(&self, bytes: &[u8], fds: &[std::os::fd::BorrowedFd<'_>]) -> Option<()> {
        net::send(&self.socket, bytes, fds).ok()
    }

    /// Reads what arrives before `by`, waiting no longer than the time left until then.
    fn fill(&mut self, by: Instant) -> Option<()> {
        loop {
            let left = by
                .checked_duration_since(Instant::now())
                .filter(|left| !left.is_zero())?;
            let mut ready = [PollFd::new(&self.socket, PollFlags::IN)];
            match poll(&mut ready, Some(&Timespec::try_from(left).ok()?)) {
                Ok(0) => return None,
                Ok(_) => break,
                Err(Errno::INTR) => {}
                Err(_) => return None,
            }
        }
        let mut chunk = [0_u8; 4096];
        let (read, _) =
            rustix::net::recv(&self.socket, &mut chunk[..], RecvFlags::DONTWAIT).ok()?;
        (read > 0 && self.buffer.len() + read <= manager::MESSAGE_MAX).then_some(())?;
        self.buffer.extend_from_slice(&chunk[..read]);
        Some(())
    }

    fn line(&mut self, by: Instant) -> Option<Vec<u8>> {
        loop {
            if let Some(end) = self.buffer.windows(2).position(|w| w == b"\r\n") {
                (Instant::now() < by).then_some(())?;
                return Some(self.buffer.drain(..end + 2).collect());
            }
            self.fill(by)?;
        }
    }

    /// One whole message, complete before `by`.
    fn message(&mut self, by: Instant) -> Option<Vec<u8>> {
        while self.buffer.len() < 16 {
            self.fill(by)?;
        }
        let total = manager::message_len(&self.buffer)?;
        while self.buffer.len() < total {
            self.fill(by)?;
        }
        (Instant::now() < by).then_some(())?;
        Some(self.buffer.drain(..total).collect())
    }

    /// One method call; the body of its return when the signature is `signature`.
    fn call(
        &mut self,
        path: &str,
        interface: &str,
        member: &str,
        args: &[manager::Arg<'_>],
        fds: &[std::os::fd::BorrowedFd<'_>],
        signature: &str,
    ) -> Option<Vec<u8>> {
        let by = Instant::now() + self.window;
        self.serial = self.serial.checked_add(1)?;
        let serial = self.serial;
        self.send(&manager::call(serial, path, interface, member, args), fds)?;
        // PID 1 subscribes a direct private connection to its signals, so any number may
        // precede the return. Skip them within the connection's byte budget. One absolute
        // cutoff covers every receive of this call, however the replies are fragmented; an
        // error, another serial or signature, or a malformed message refuses.
        loop {
            let message = self.message(by)?;
            match manager::parse(&message)? {
                manager::Reply::Return {
                    serial: answered,
                    signature: got,
                    body,
                } if answered == serial && got == signature => return Some(body),
                manager::Reply::Other => {
                    self.skipped = self.skipped.checked_add(message.len())?;
                    (self.skipped <= manager::SKIP_BUDGET).then_some(())?;
                }
                _ => return None,
            }
        }
    }

    fn unit_of(&mut self, pidfd: &OwnedFd) -> Option<manager::UnitOf> {
        let body = self.call(
            manager::MANAGER_OBJECT,
            manager::MANAGER,
            "GetUnitByPIDFD",
            &[manager::Arg::Fd(0)],
            &[pidfd.as_fd()],
            "osay",
        )?;
        manager::unit_of(&body)
    }

    fn property(&mut self, (interface, name): (&str, &str)) -> Option<manager::Value> {
        let body = self.call(
            manager::UNIT_OBJECT,
            manager::PROPERTIES,
            "Get",
            &[manager::Arg::Str(interface), manager::Arg::Str(name)],
            &[],
            "v",
        )?;
        manager::variant(&body)
    }
}

/// Everything the live manager answers about the supervisor and this task.
fn manager_facts(parent_pidfd: &OwnedFd) -> Option<manager::Facts> {
    let own = pidfd_open(getpid(), PidfdFlags::empty()).ok()?;
    let mut bus = Bus::connect()?;
    let supervisor = bus.unit_of(parent_pidfd)?;
    let actor = bus.unit_of(&own)?;
    let [a, b, c, d, e, f] = manager::QUERIED;
    Some(manager::Facts {
        supervisor,
        actor,
        properties: [
            bus.property(a)?,
            bus.property(b)?,
            bus.property(c)?,
            bus.property(d)?,
            bus.property(e)?,
            bus.property(f)?,
        ],
    })
}

impl Kernel for Live {
    type Fd = OwnedFd;

    fn vector_exact(&self) -> bool {
        let args: Vec<_> = std::env::args_os().collect();
        args.len() == protocol::ATTESTOR_ARGV.len()
            && args
                .iter()
                .zip(protocol::ATTESTOR_ARGV)
                .all(|(arg, want)| arg.as_bytes() == want)
            && std::env::vars_os().next().is_none()
    }

    fn credentials(&mut self) -> Option<Credentials> {
        Credentials::parse(&kernel_text("/proc/thread-self/status", PROC_SUPER_MAGIC)?)
    }

    fn securebits(&mut self) -> Option<u32> {
        rustix::thread::capabilities_secure_bits()
            .ok()
            .map(|b| b.bits())
    }

    fn pid(&mut self) -> u32 {
        getpid().as_raw_nonzero().get().cast_unsigned()
    }

    fn start_ticks(&mut self) -> Option<u64> {
        protocol::stat_start_ticks(&kernel_text("/proc/self/stat", PROC_SUPER_MAGIC)?)
    }

    fn monotonic_ms(&mut self) -> Option<u64> {
        let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
        let secs = u64::try_from(now.tv_sec).ok()?;
        let ms = u64::try_from(now.tv_nsec).ok()? / 1_000_000;
        secs.checked_mul(1000)?.checked_add(ms)
    }

    fn nonce(&mut self) -> Option<Nonce> {
        let mut nonce = [0_u8; 32];
        let filled =
            rustix::rand::getrandom(&mut nonce, rustix::rand::GetRandomFlags::empty()).ok()?;
        (filled == nonce.len()).then_some(nonce)
    }

    fn drop_chown(&mut self) -> bool {
        let registering = CapabilitySet::from_bits_retain(protocol::B1_REGISTERING);
        rustix::thread::remove_capability_from_bounding_set(CapabilitySet::CHOWN).is_ok()
            && rustix::thread::set_capabilities(
                None,
                CapabilitySets {
                    effective: registering,
                    permitted: registering,
                    inheritable: CapabilitySet::empty(),
                },
            )
            .is_ok()
    }

    fn connect(&mut self) -> Option<Peer> {
        let socket = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .ok()?;
        // The first descriptor after stdio: the only one that survives exec.
        if socket.as_raw_fd() != 3 {
            return None;
        }
        sockopt::set_socket_passcred(&socket, true).ok()?;
        sockopt::set_socket_timeout(&socket, sockopt::Timeout::Recv, Some(RECEIVE_TIMEOUT)).ok()?;
        rustix::net::connect(&socket, &SocketAddrUnix::new(LAUNCH_SOCKET).ok()?).ok()?;
        let parent = getppid()?.as_raw_nonzero().get().cast_unsigned();
        let creds = sockopt::socket_peercred(&socket).ok()?;
        let pidfd = peer_pidfd(&socket).ok()?;
        if !pidfd_live(&pidfd) || net::pidfd_identity(&pidfd).is_err() {
            return None;
        }
        self.parent = parent;
        self.socket = Some(socket);
        self.parent_pidfd = Some(pidfd);
        Some(Peer {
            pid: creds.pid.as_raw_nonzero().get().cast_unsigned(),
            uid: creds.uid.as_raw(),
            parent,
        })
    }

    fn send(&mut self, record: &[u8], fds: &[&OwnedFd]) -> bool {
        let borrowed: Vec<_> = fds.iter().map(|fd| fd.as_fd()).collect();
        self.socket()
            .is_some_and(|s| net::send(s, record, &borrowed).is_ok())
    }

    fn receive(&mut self, kind: Kind) -> Option<Received<OwnedFd>> {
        let message = net::receive(
            self.socket()?,
            kind.wire_len(),
            kind.rights(),
            RecvFlags::empty(),
        )
        .ok()?;
        (message.bytes.len() == kind.wire_len()).then(|| Received {
            bytes: message.bytes,
            pid: message
                .credentials
                .pid
                .as_raw_nonzero()
                .get()
                .cast_unsigned(),
            uid: message.credentials.uid.as_raw(),
            gid: message.credentials.gid.as_raw(),
            fds: message.fds,
        })
    }

    fn verify_supervisor(&mut self, attest: &SupervisorAttest, fds: &[OwnedFd]) -> bool {
        let a = &attest.activation;
        let Some(pidfd) = self.parent_pidfd.as_ref() else {
            return false;
        };
        let [exe, namespaces @ ..] = fds else {
            return false;
        };
        let checked = a.clock == CLOCK_MONOTONIC
            && pidfd_live(pidfd)
            && fs::fstat(exe).is_ok_and(|st| {
                FileType::from_raw_mode(st.st_mode) == FileType::RegularFile && st.st_uid == 0
            })
            && dev_ino(exe) == Some(a.supervisor_image)
            && image_digest(exe) == Some(a.arxd)
            && Self::namespaces_match(namespaces, &a.namespaces)
            && own_namespaces(&a.namespaces)
            && release(a, &a.b1).is_some()
            && placement(a).is_some();
        // The parent stayed the same live task across every observation.
        checked && pidfd_live(pidfd) && a.supervisor_pid == self.parent
    }

    fn manager_attests(&mut self, a: &Activation) -> bool {
        let Some(pidfd) = self.parent_pidfd.as_ref() else {
            return false;
        };
        let own = getpid().as_raw_nonzero().get().cast_unsigned();
        let checked = pidfd_live(pidfd)
            && own_unit().is_some_and(|unit| {
                manager_facts(pidfd).is_some_and(|f| manager::facts_match(&f, a, own, &unit))
            });
        checked && pidfd_live(pidfd) && a.supervisor_pid == self.parent
    }

    fn own_evidence(&mut self) -> Option<[OwnedFd; 5]> {
        let open =
            |path: &str| fs::open(path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).ok();
        Some([
            open("/proc/self/exe")?,
            open("/proc/self/ns/pid")?,
            open("/proc/self/ns/user")?,
            open("/proc/self/ns/cgroup")?,
            open("/proc/self/ns/mnt")?,
        ])
    }

    fn open_arxd(&mut self, expected: &Digest) -> Option<OwnedFd> {
        let (_, name) = split(ARXD_PATH)?;
        let held = walk(&LIBEXEC_COMPONENTS, name, OFlags::RDONLY)?;
        (protected_file(&held) && held_image_matches(&held, expected)).then_some(held)
    }

    fn arxd_still_named(&mut self, held: &OwnedFd) -> bool {
        let (_, name) = split(ARXD_PATH).unwrap_or_default();
        walk(&LIBEXEC_COMPONENTS, name, OFlags::PATH)
            .is_some_and(|named| dev_ino(&named).is_some() && dev_ino(&named) == dev_ino(held))
            && protected_file(held)
    }

    fn set_no_new_privs(&mut self) -> bool {
        rustix::thread::set_no_new_privs(true).is_ok()
    }

    fn clear_groups(&mut self) -> bool {
        rustix::thread::set_thread_groups(&[]).is_ok()
    }

    fn set_gids(&mut self, gid: u32) -> bool {
        let gid = rustix::process::Gid::from_raw(gid);
        rustix::thread::set_thread_res_gid(gid, gid, gid).is_ok()
    }

    fn drop_bounding(&mut self) -> bool {
        let Some(last) = kernel_text("/proc/sys/kernel/cap_last_cap", PROC_SUPER_MAGIC)
            .and_then(|t| t.trim_end().parse::<u32>().ok())
            .filter(|last| (8..64).contains(last))
        else {
            return false;
        };
        let setpcap = CapabilitySet::SETPCAP.bits();
        let bits = (0..=last)
            .map(|bit| 1_u64 << bit)
            .filter(|bit| *bit != setpcap);
        bits.chain([setpcap]).all(|bit| {
            let cap = CapabilitySet::from_bits_retain(bit);
            match rustix::thread::capability_is_in_bounding_set(cap) {
                Ok(true) => rustix::thread::remove_capability_from_bounding_set(cap).is_ok(),
                Ok(false) => true,
                Err(_) => false,
            }
        })
    }

    fn set_uids(&mut self, uid: u32) -> bool {
        let uid = rustix::process::Uid::from_raw(uid);
        rustix::thread::set_thread_res_uid(uid, uid, uid).is_ok()
    }

    fn clear_capabilities(&mut self) -> bool {
        rustix::thread::set_capabilities(
            None,
            CapabilitySets {
                effective: CapabilitySet::empty(),
                permitted: CapabilitySet::empty(),
                inheritable: CapabilitySet::empty(),
            },
        )
        .is_ok()
            && rustix::thread::clear_ambient_capability_set().is_ok()
    }

    fn inherit_registration(&mut self) -> bool {
        self.socket().is_some_and(|s| {
            s.as_raw_fd() == 3 && rustix::io::fcntl_setfd(s, FdFlags::empty()).is_ok()
        })
    }

    fn exec(&mut self, held: &OwnedFd) {
        let args: Vec<CString> = protocol::ACTOR_ARGV
            .iter()
            .filter_map(|arg| CString::new(*arg).ok())
            .collect();
        if args.len() != protocol::ACTOR_ARGV.len() {
            return;
        }
        let mut argv: Vec<*const libc::c_char> = args.iter().map(|a| a.as_ptr()).collect();
        argv.push(std::ptr::null());
        let envp: [*const libc::c_char; 1] = [std::ptr::null()];
        // SAFETY: `held` is a live descriptor of a verified regular file. The path is the
        // empty C string with `AT_EMPTY_PATH`, so the kernel executes the descriptor itself.
        // `argv` points at live NUL-terminated strings owned by `args` and ends in NULL; `envp`
        // is the empty NULL-terminated array. All stay alive across the call, which either
        // replaces this image (and never returns) or fails without side effects.
        unsafe {
            libc::syscall(
                libc::SYS_execveat,
                held.as_raw_fd(),
                c"".as_ptr(),
                argv.as_ptr(),
                envp.as_ptr(),
                libc::AT_EMPTY_PATH,
            );
        }
    }
}

/// B1's body: the whole transition over the live kernel. Returns the exit status of a
/// refusal ([`protocol::BODY_REFUSED`]) or a failed exec ([`protocol::EXEC_FAILED`]).
#[must_use]
pub fn run_role3() -> u8 {
    let mut live = Live {
        socket: None,
        parent_pidfd: None,
        parent: 0,
    };
    transition::run(&mut live).status()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::tests::image;
    use rustix::net::SendFlags;

    /// `PT_INTERP`: the image names a dynamic loader.
    const PT_INTERP: u32 = 3;
    /// `DT_NEEDED`: the image needs a shared library.
    const DT_NEEDED: u64 = 1;

    /// A real, unnamed held descriptor at offset zero, as `open_arxd` holds a fresh open.
    fn held(bytes: &[u8]) -> OwnedFd {
        let fd = fs::memfd_create("arx-held-image", fs::MemfdFlags::CLOEXEC).unwrap();
        assert_eq!(rustix::io::write(&fd, bytes).unwrap(), bytes.len());
        fs::seek(&fd, fs::SeekFrom::Start(0)).unwrap();
        fd
    }

    /// A connected pair with the bus's own receive timeout, so no test can hang.
    fn bus_pair(kind: SocketType) -> (OwnedFd, OwnedFd) {
        let (bus, manager) =
            rustix::net::socketpair(AddressFamily::UNIX, kind, SocketFlags::CLOEXEC, None).unwrap();
        for socket in [&bus, &manager] {
            sockopt::set_socket_timeout(socket, sockopt::Timeout::Recv, Some(RECEIVE_TIMEOUT))
                .unwrap();
        }
        (bus, manager)
    }

    #[test]
    fn each_of_the_four_namespaces_must_be_this_process_s_own() {
        let open = |name: &str| {
            fs::open(
                format!("/proc/self/ns/{name}"),
                OFlags::RDONLY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap()
        };
        let fds = || NAMESPACES.map(open);
        let own = fds().map(|fd| dev_ino(&fd).unwrap());
        assert!(Live::namespaces_match(&fds(), &own));
        assert!(own_namespaces(&own));
        for (at, name) in NAMESPACES.iter().enumerate() {
            // The supervisor claims another namespace here.
            for claimed in [(own[at].0 + 1, own[at].1), (own[at].0, own[at].1 + 1)] {
                let mut other = own;
                other[at] = claimed;
                assert!(!Live::namespaces_match(&fds(), &other), "{name}");
                assert!(!own_namespaces(&other), "{name}");
            }
            // It sent a real namespace of another kind, with or without its true identity.
            let kind = (at + 1) % NAMESPACES.len();
            let mut sent = fds();
            sent[at] = open(NAMESPACES[kind]);
            assert!(!Live::namespaces_match(&sent, &own), "{name}");
            let mut other = own;
            other[at] = own[kind];
            assert!(!Live::namespaces_match(&sent, &other), "{name}");
        }
        assert!(!Live::namespaces_match(&fds()[..3], &own));
    }

    fn ok() -> Vec<u8> {
        [b"OK ", &[b'a'; 32][..], b"\r\n"].concat()
    }

    fn receive(socket: &OwnedFd) -> Vec<u8> {
        let mut chunk = vec![0_u8; 4096];
        let (read, _) = rustix::net::recv(socket, &mut chunk[..], RecvFlags::empty()).unwrap();
        chunk.truncate(read);
        chunk
    }

    /// One whole little-endian message of `kind` answering `serial`.
    fn answer(kind: u8, serial: u32, signature: &str, body: &[u8]) -> Vec<u8> {
        let mut fields = vec![5, 1, b'u', 0];
        fields.extend(serial.to_le_bytes());
        fields.extend([8, 1, b'g', 0, u8::try_from(signature.len()).unwrap()]);
        fields.extend(signature.as_bytes());
        fields.push(0);
        let mut out = vec![b'l', kind, 1, 1];
        out.extend(u32::try_from(body.len()).unwrap().to_le_bytes());
        out.extend(serial.wrapping_add(1000).to_le_bytes());
        out.extend(u32::try_from(fields.len()).unwrap().to_le_bytes());
        out.extend(fields);
        out.resize(out.len().next_multiple_of(8), 0);
        out.extend(body);
        out
    }

    /// A `v` return of `MainPID` 77 for `serial`.
    fn main_pid(serial: u32) -> Vec<u8> {
        answer(2, serial, "v", &[1, b'u', 0, 0, 77, 0, 0, 0])
    }

    /// An unsolicited `PropertiesChanged`-style signal carrying `padding` bytes.
    fn signal(padding: usize) -> Vec<u8> {
        let filler = "x".repeat(padding);
        let mut message = manager::call(
            9,
            "/org/freedesktop/systemd1/unit/other_2eservice",
            manager::PROPERTIES,
            "PropertiesChanged",
            &[manager::Arg::Str(&filler)],
        );
        message[1] = 4;
        assert_eq!(manager::parse(&message), Some(manager::Reply::Other));
        message
    }

    fn main_pid_query(bus: &mut Bus) -> Option<manager::Value> {
        bus.property(manager::QUERIED[0])
    }

    #[test]
    fn negotiate_and_begin_travel_in_one_write_before_agree_is_read() {
        // SOCK_SEQPACKET keeps write boundaries: one record is one client write.
        let (client, manager) = bus_pair(SocketType::SEQPACKET);
        let server = std::thread::spawn(move || {
            assert_eq!(receive(&manager), manager::auth_request(0));
            rustix::net::send(&manager, &ok(), SendFlags::empty()).unwrap();
            // Nothing has answered NEGOTIATE_UNIX_FD yet, so the whole pipelined
            // request must already be here, in a single record.
            assert_eq!(receive(&manager), b"NEGOTIATE_UNIX_FD\r\nBEGIN\r\n");
            rustix::net::send(&manager, manager::AGREE_UNIX_FD, SendFlags::empty()).unwrap();
            let call = receive(&manager);
            assert_eq!(call[1], 1, "the first call follows BEGIN");
            rustix::net::send(&manager, &main_pid(1), SendFlags::empty()).unwrap();
        });
        let mut bus = Bus::authenticate(client, RECEIVE_TIMEOUT).expect("pipelined SASL");
        assert_eq!(main_pid_query(&mut bus), Some(manager::Value::U32(77)));
        server.join().unwrap();
    }

    #[test]
    fn a_refused_negotiation_never_reaches_running() {
        let (client, manager) = bus_pair(SocketType::SEQPACKET);
        let server = std::thread::spawn(move || {
            receive(&manager);
            rustix::net::send(&manager, &ok(), SendFlags::empty()).unwrap();
            assert_eq!(receive(&manager), manager::NEGOTIATE_AND_BEGIN);
            rustix::net::send(&manager, b"ERROR\r\n", SendFlags::empty()).unwrap();
        });
        assert!(Bus::authenticate(client, RECEIVE_TIMEOUT).is_none());
        server.join().unwrap();
    }

    #[test]
    fn unsolicited_signals_are_skipped_within_the_connection_budget() {
        let (client, manager) = bus_pair(SocketType::STREAM);
        let server = std::thread::spawn(move || {
            receive(&manager);
            // AGREE_UNIX_FD and a first signal share one write, then 40 more signals
            // (beyond the old fixed cap of 16) precede the return.
            rustix::net::send(&manager, &ok(), SendFlags::empty()).unwrap();
            receive(&manager);
            let mut sent = [manager::AGREE_UNIX_FD, &signal(64)].concat();
            for _ in 0..40 {
                sent.extend(signal(64));
            }
            sent.extend(main_pid(1));
            rustix::net::send(&manager, &sent, SendFlags::empty()).unwrap();
            manager
        });
        let mut bus = Bus::authenticate(client, RECEIVE_TIMEOUT).expect("SASL");
        assert_eq!(main_pid_query(&mut bus), Some(manager::Value::U32(77)));
        assert_eq!(bus.skipped, 41 * signal(64).len());
        drop(server.join().unwrap());
    }

    fn bus_with(
        replies: impl FnOnce() -> Vec<Vec<u8>> + Send + 'static,
    ) -> (Bus, std::thread::JoinHandle<()>) {
        let (client, manager) = bus_pair(SocketType::STREAM);
        let server = std::thread::spawn(move || {
            receive(&manager);
            rustix::net::send(&manager, &ok(), SendFlags::empty()).unwrap();
            receive(&manager);
            rustix::net::send(&manager, manager::AGREE_UNIX_FD, SendFlags::empty()).unwrap();
            // The bus refuses partway; its close ends these writes with EPIPE.
            for reply in replies() {
                if rustix::net::send(&manager, &reply, SendFlags::NOSIGNAL).is_err() {
                    break;
                }
            }
        });
        (
            Bus::authenticate(client, RECEIVE_TIMEOUT).expect("SASL"),
            server,
        )
    }

    #[test]
    fn exceeding_the_skip_budget_refuses_even_across_calls() {
        // Each signal stays below the reader's 64 KiB message bound.
        let size = signal(60_000).len();
        let within = manager::SKIP_BUDGET / size;
        let (mut bus, server) = bus_with(move || {
            let mut replies = vec![signal(60_000); within];
            replies.push(main_pid(1));
            // One more signal exceeds the connection's budget before call 2's return.
            replies.extend([signal(60_000), main_pid(2)]);
            replies
        });
        assert_eq!(main_pid_query(&mut bus), Some(manager::Value::U32(77)));
        assert_eq!(bus.skipped, within * size);
        assert_eq!(main_pid_query(&mut bus), None);
        drop(bus);
        server.join().unwrap();
    }

    #[test]
    fn errors_wrong_serials_signatures_and_malformed_messages_still_refuse() {
        let mut malformed = main_pid(1);
        malformed[0] = b'B';
        let mut method_call = signal(64);
        method_call[1] = 1;
        let mut zero_serial = signal(64);
        zero_serial[8..12].fill(0);
        for (name, bad) in [
            ("error", answer(3, 1, "", &[])),
            ("wrong serial", main_pid(2)),
            ("wrong signature", answer(2, 1, "u", &[77, 0, 0, 0])),
            ("big-endian", malformed),
            ("no path", signal_without([1, 1, b'o', 0])),
            ("no interface", signal_without([2, 1, b's', 0])),
            ("no member", signal_without([3, 1, b's', 0])),
            ("method call", method_call),
            ("zero serial", zero_serial),
            ("body without a signature", unsigned_body()),
        ] {
            let (mut bus, server) = bus_with(move || vec![signal(64), bad, main_pid(1)]);
            assert_eq!(main_pid_query(&mut bus), None, "{name}");
            drop(bus);
            server.join().unwrap();
        }
    }

    /// A signal with a one-byte body that no signature describes.
    fn unsigned_body() -> Vec<u8> {
        let mut message = manager::call(9, "/", manager::UNIT, "Changed", &[]);
        message[1] = 4;
        assert_eq!(manager::parse(&message), Some(manager::Reply::Other));
        message[4] = 1;
        message.push(0);
        assert_eq!(manager::message_len(&message), Some(message.len()));
        message
    }

    /// A signal whose `field` (code and signature) turned into a sender.
    fn signal_without(field: [u8; 4]) -> Vec<u8> {
        let mut message = signal(64);
        let at = (16..message.len())
            .step_by(8)
            .find(|&at| message[at..].starts_with(&field))
            .unwrap();
        message[at..at + 4].copy_from_slice(&[7, 1, b's', 0]);
        message
    }

    #[test]
    fn one_cutoff_covers_every_fragment_of_a_reply() {
        const WINDOW: Duration = Duration::from_millis(600);
        // Each pause is within the window, but the last fragment lands after the cutoff.
        for signals in [0, 1] {
            let (client, manager) = bus_pair(SocketType::STREAM);
            let server = std::thread::spawn(move || {
                receive(&manager);
                rustix::net::send(&manager, &ok(), SendFlags::empty()).unwrap();
                receive(&manager);
                rustix::net::send(&manager, manager::AGREE_UNIX_FD, SendFlags::empty()).unwrap();
                receive(&manager);
                let reply = [signal(64).repeat(signals), main_pid(1)].concat();
                let (first, last) = reply.split_at(reply.len() - 4);
                for part in [first, last] {
                    std::thread::sleep(WINDOW * 2 / 3);
                    let _ = rustix::net::send(&manager, part, SendFlags::NOSIGNAL);
                }
            });
            let mut bus = Bus::authenticate(client, RECEIVE_TIMEOUT).expect("SASL");
            bus.window = WINDOW;
            let started = Instant::now();
            assert_eq!(main_pid_query(&mut bus), None, "{signals} signals first");
            assert!(started.elapsed() >= WINDOW);
            server.join().unwrap();
        }
    }

    #[test]
    fn one_cutoff_covers_the_whole_authentication() {
        const WINDOW: Duration = Duration::from_millis(600);
        // The peer always completes a valid handshake, with each pause within the short
        // window but its end after it. Only the cutoff can refuse it.
        for (window, accepted) in [(WINDOW, false), (RECEIVE_TIMEOUT, true)] {
            let (client, manager) = bus_pair(SocketType::STREAM);
            let server = std::thread::spawn(move || {
                receive(&manager);
                std::thread::sleep(WINDOW * 2 / 3);
                rustix::net::send(&manager, &ok(), SendFlags::empty()).unwrap();
                assert_eq!(receive(&manager), manager::NEGOTIATE_AND_BEGIN);
                let (first, last) = manager::AGREE_UNIX_FD.split_at(5);
                rustix::net::send(&manager, first, SendFlags::empty()).unwrap();
                std::thread::sleep(WINDOW * 2 / 3);
                let _ = rustix::net::send(&manager, last, SendFlags::NOSIGNAL);
                // Still open: the client never sees an end of stream.
                manager
            });
            let started = Instant::now();
            let bus = Bus::authenticate(client, window);
            assert!(started.elapsed() >= WINDOW);
            assert_eq!(bus.is_some(), accepted, "{window:?}");
            drop(server.join().unwrap());
        }
    }

    #[test]
    fn a_reply_already_received_is_refused_at_the_cutoff() {
        let (mut bus, server) = bus_with(Vec::new);
        server.join().unwrap();
        bus.buffer = main_pid(1);
        assert_eq!(bus.message(Instant::now()), None);
        bus.buffer = main_pid(1);
        let by = Instant::now() + RECEIVE_TIMEOUT;
        assert_eq!(bus.message(by), Some(main_pid(1)));
    }

    #[test]
    fn a_held_loader_image_is_refused_under_its_own_digest_and_a_static_pie_is_held() {
        // The valid static-PIE control passes the same held-image validation.
        let control = image(&[], &[0x6fff_fffb, 7]);
        assert_eq!(elf::static_pie(&control), Ok(()));
        let pin = protocol::sha256(&control);
        assert!(held_image_matches(&held(&control), &pin));
        assert_eq!(image_digest(&held(&control)), Some(pin));
        // A different pin still refuses the control: the digest comparison is live too.
        assert!(!held_image_matches(&held(&control), &[0; 32]));

        // Loader-dependent images, each pinned by its own digest: the digest would match,
        // so only the static-PIE shape check refuses them.
        for (dynamic, shape) in [
            (image(&[(PT_INTERP, 4)], &[]), elf::Shape::Interpreter),
            (image(&[], &[7, DT_NEEDED]), elf::Shape::Needed),
        ] {
            assert_eq!(elf::static_pie(&dynamic), Err(shape));
            let own = protocol::sha256(&dynamic);
            assert_ne!(own, pin);
            assert!(
                !held_image_matches(&held(&dynamic), &own),
                "{shape:?} held under its own digest"
            );
            assert_eq!(image_digest(&held(&dynamic)), None, "{shape:?}");
        }
    }
}
