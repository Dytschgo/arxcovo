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
//! `SO_PEERPIDFD`. The manager's own `MainPID`/`GetUnitByPIDFD` answers need a bus client
//! this static image does not carry; they stay with the supervisor's and C3's checks.
//! **Unverified on real hardware.**

use crate::{
    elf,
    net::{self, peer_pidfd, pidfd_live},
    protocol::{
        self, ARXD_PATH, CLOCK_MONOTONIC, Credentials, DROPIN_PATH, Digest, IMAGE_MAX, Kind,
        LAUNCH_SOCKET, LIBEXEC_COMPONENTS, MANIFEST_MAX, Nonce, SupervisorAttest, UNIT_MAX,
        UNIT_PATH,
    },
    transition::{self, Kernel, Peer, Received},
};
use rustix::{
    fs::{self, AtFlags, CWD, FileType, Mode, OFlags, StatxFlags},
    io::{Errno, FdFlags},
    net::{AddressFamily, RecvFlags, SocketAddrUnix, SocketFlags, SocketType, sockopt},
    process::{getpid, getppid},
    thread::{CapabilitySet, CapabilitySets},
};
use std::{
    ffi::CString,
    io::Read,
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    time::Duration,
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

/// The placement evidence a child of the supervisor observes for itself: the parent is the
/// only process of `<unit>/supervisor`, the unit root is empty, this process sits in the
/// bound `<unit>/actor/process` leaf, and the parent's start ticks and credential profile
/// match. B1 and Role 4 are the same task, so both run this.
fn placement(a: &protocol::Activation) -> Option<()> {
    let parent = a.supervisor_pid;
    let theirs = kernel_text(&format!("/proc/{parent}/cgroup"), PROC_SUPER_MAGIC)?;
    let unit = protocol::supervisor_unit(protocol::unified_cgroup(&theirs)?)?.to_owned();
    let own = kernel_text("/proc/self/cgroup", PROC_SUPER_MAGIC)?;
    (protocol::unified_cgroup(&own)? == format!("{unit}/actor/process")).then_some(())?;
    let base = format!("/sys/fs/cgroup{unit}");
    (kernel_text(&format!("{base}/supervisor/cgroup.procs"), CGROUP2_MAGIC)?
        == format!("{parent}\n"))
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
        .then_some(())?;
    let stat = kernel_text(&format!("/proc/{parent}/stat"), PROC_SUPER_MAGIC)?;
    (protocol::stat_start_ticks(&stat)? == a.supervisor_start).then_some(())?;
    let status = kernel_text(&format!("/proc/{parent}/status"), PROC_SUPER_MAGIC)?;
    (protocol::status_ids(&status, "Uid:", 0)
        && protocol::status_ids(&status, "Gid:", 0)
        && protocol::status_field(&status, "NoNewPrivs:") == Some("1")
        && protocol::status_field(&status, "Seccomp:") == Some("2")
        && protocol::status_mask(&status, "CapBnd:") == Some(protocol::B1_START))
    .then_some(())
}

/// The release, unit, boot and invocation evidence, with this process's own image hashing to
/// `own` (B1 before exec, `arxd` after).
fn release(a: &protocol::Activation, own: &Digest) -> Option<()> {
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
/// unexpired deadline, the release and unit revisions, boot and invocation, the placement
/// and parent profile, its own namespaces, and — because the supervisor and Role 4 run the
/// same installed `arxd` — its own image's `(dev, ino)` and digest. `parent_pidfd` must stay
/// live across every observation. **Unverified on real hardware.**
#[must_use]
pub fn actor_observes(a: &protocol::Activation, parent_pidfd: &OwnedFd, now_ms: u64) -> bool {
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
        && placement(a).is_some();
    checked && pidfd_live(parent_pidfd)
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
        (protected_file(&held) && image_digest(&held) == Some(*expected)).then_some(held)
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
