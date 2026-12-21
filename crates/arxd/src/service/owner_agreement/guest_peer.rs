//! Both ends pin the kernel connection and ask PID 1 about that original handle.
#![forbid(unsafe_code)]
use super::super::{
    super::transport_uapi as kernel, manager_production::exec_start, native_transport::Pidfd,
};
use super::{Bus, Caller, Clock, Method, Monotonic, Observation, property, require, wire};
use crate::service::{guest_config::Pins, owner_artifacts};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Read,
    os::{
        fd::{AsFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    time::Instant,
};

const UNIT: &str = "org.freedesktop.systemd1.Unit";
const SERVICE: &str = "org.freedesktop.systemd1.Service";
const PUBLISHER: &str = "/usr/local/libexec/arxcovo/arxcovo-guest-publisher";
const FRAGMENT: &str = "/etc/systemd/system/arxcovo-guest-publisher.service";
const SOCKET: &str = "/etc/systemd/system/arxcovo-guest-publisher.socket";
const DAEMON: &str = "/usr/local/libexec/arxcovo/arxd";

#[derive(Clone, Copy)]
pub(crate) enum Role<'a> {
    Publisher(&'a Pins),
    Supervisor(&'a str),
}

impl Role<'_> {
    fn unit(self) -> (&'static str, &'static str) {
        match self {
            Self::Publisher(_) => (
                "/org/freedesktop/systemd1/unit/arxcovo_2dguest_2dpublisher_2eservice",
                "arxcovo-guest-publisher.service",
            ),
            Self::Supervisor(_) => (
                "/org/freedesktop/systemd1/unit/arxd_2eservice",
                "arxd.service",
            ),
        }
    }
}

fn manager(role: Role<'_>, pid: u32, fd: &OwnedFd, until: u64) -> Observation<[u8; 16]> {
    let mut bus = Bus::open(Caller::Root, until)?;
    let (bus_id, owner) = bus.identity(until)?;
    let (path, unit) = role.unit();
    let handle = Pidfd::duplicate(fd.as_fd())?;
    let invocation = |bus: &mut Bus| {
        let body = bus.call(
            &Method {
                destination: &owner,
                path: "/org/freedesktop/systemd1",
                interface: "org.freedesktop.systemd1.Manager",
                member: "GetUnitByPIDFD",
                input: "h",
                output: "osay",
            },
            &0u32.to_le_bytes(),
            Some(&handle),
            until,
        )?;
        wire::invocation(&body, path, unit)
    };
    let id = invocation(&mut bus)?;
    let mut get =
        |interface: &str, name: &str| property(&mut bus, &owner, path, interface, name, until);
    properties(role, pid, id, &mut get)?;
    require(invocation(&mut bus)? == id && bus.identity(until)? == (bus_id, owner))?;
    Ok(id)
}

fn properties(
    role: Role<'_>,
    pid: u32,
    id: [u8; 16],
    get: &mut impl FnMut(&str, &str) -> Observation<Vec<u8>>,
) -> Observation<()> {
    let (_, unit) = role.unit();
    let (fragment, dropins, argv): (&str, _, &[&str]) = match role {
        Role::Publisher(_) => (FRAGMENT, vec![2, b'a', b's', 0, 0, 0, 0, 0], &[PUBLISHER]),
        Role::Supervisor(_) => (
            owner_artifacts::UNIT_PATH,
            wire::variant_path(owner_artifacts::DROPIN_PATH),
            &[DAEMON, "service", "run", "--unit-abi=d2-2"],
        ),
    };
    for (interface, key, value) in [
        (UNIT, "Id", wire::variant_string(unit)),
        (UNIT, "InvocationID", wire::variant_id(id)),
        (UNIT, "FragmentPath", wire::variant_string(fragment)),
        (UNIT, "DropInPaths", dropins),
        (UNIT, "NeedDaemonReload", wire::variant_bool(false)),
        (UNIT, "ActiveState", wire::variant_string("active")),
        (UNIT, "SubState", wire::variant_string("running")),
        (SERVICE, "MainPID", wire::variant_u32(pid)),
    ] {
        require(get(interface, key)? == value)?;
    }
    let exec = exec_start(&get(SERVICE, "ExecStart")?)?;
    require(
        matches!(exec.as_slice(),[one] if !one.ignore && one.path==argv[0] && one.argv.iter().map(String::as_str).eq(argv.iter().copied())),
    )
}

fn root(pid: u32, uid: u32, gid: u32) -> bool {
    pid > 1 && uid == 0 && gid == 0
}

fn same_task(ticks: u64, current: Option<u64>, live: bool) -> bool {
    live && ticks != 0 && current == Some(ticks)
}

fn proc_text(pid: u32, leaf: &str) -> Option<String> {
    let mut text = String::new();
    File::open(format!("/proc/{pid}/{leaf}"))
        .ok()?
        .take(65537)
        .read_to_string(&mut text)
        .ok()?;
    (text.len() <= 65536).then_some(text)
}

fn start(pid: u32) -> Option<u64> {
    let stat = proc_text(pid, "stat")?;
    stat.rsplit_once(')')?
        .1
        .split_ascii_whitespace()
        .nth(19)?
        .parse()
        .ok()
        .filter(|&n| n > 0)
}

fn caps_empty(status: &str) -> bool {
    ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"]
        .iter()
        .all(|key| {
            let mut values = status.lines().filter_map(|line| line.strip_prefix(key));
            values.next().map(str::trim) == Some("0000000000000000") && values.next().is_none()
        })
}

fn digest(path: &str, live: bool) -> Option<String> {
    let mut file = if live {
        File::open(path).ok()?
    } else {
        // The publisher runs under RestrictSUIDSGID, which denies openat2.
        File::from(
            crate::unix_ffi::storage::open_no_symlinks(
                path,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::NONBLOCK
                    | rustix::fs::OFlags::CLOEXEC,
            )
            .ok()?,
        )
    };
    let meta = file.metadata().ok()?;
    if !meta.is_file()
        || meta.uid() != 0
        || meta.gid() != 0
        || meta.mode() & 0o022 != 0
        || !(1..=512 << 20).contains(&meta.len())
    {
        return None;
    }
    digest_bytes(&mut file, meta.len())
}

fn digest_bytes(source: impl Read, expected: u64) -> Option<String> {
    let mut hash = Sha256::new();
    let len = std::io::copy(&mut source.take(expected.checked_add(1)?), &mut hash).ok()?;
    (len == expected).then(|| hex::encode(hash.finalize()))
}

fn image(role: Role<'_>, pid: u32) -> Option<()> {
    let ok = match role {
        Role::Publisher(p) => {
            caps_empty(&proc_text(pid, "status")?)
                && digest(&format!("/proc/{pid}/exe"), true)? == p.binary
                && digest(FRAGMENT, false)? == p.service
                && digest(SOCKET, false)? == p.socket
        }
        Role::Supervisor(pin) => {
            proc_text(pid, "cgroup")? == "0::/system.slice/arxd.service/supervisor\n"
                && digest(DAEMON, false)? == pin
                && digest(owner_artifacts::UNIT_PATH, false)?
                    == hex::encode(Sha256::digest(owner_artifacts::UNIT))
                && digest(owner_artifacts::DROPIN_PATH, false)?
                    == hex::encode(Sha256::digest(owner_artifacts::DROPIN))
        }
    };
    ok.then_some(())
}

pub(crate) struct Peer {
    pub(crate) socket: OwnedFd,
    pidfd: OwnedFd,
    pid: u32,
    ticks: u64,
    pub(crate) invocation: [u8; 16],
}

impl Peer {
    pub(crate) fn authenticate(socket: OwnedFd, role: Role<'_>, cutoff: Instant) -> Option<Self> {
        let until = Monotonic.now().ok()?.checked_add(
            u64::try_from(cutoff.checked_duration_since(Instant::now())?.as_nanos()).ok()?,
        )?;
        let cred = kernel::peer_credentials(&socket).ok()?;
        if !root(cred.pid, cred.uid, cred.gid) {
            return None;
        }
        let pid = cred.pid;
        let pidfd = kernel::peer_pidfd(&socket).ok()?;
        let ticks = start(pid)?;
        let invocation = manager(role, pid, &pidfd, until).ok()?;
        image(role, pid)?;
        let peer = Self {
            socket,
            pidfd,
            pid,
            ticks,
            invocation,
        };
        (peer.live() && Instant::now() < cutoff).then_some(peer)
    }
    pub(crate) fn recheck(&self, role: Role<'_>) -> Option<()> {
        let until = Monotonic.now().ok()?.checked_add(1_000_000_000)?;
        if manager(role, self.pid, &self.pidfd, until).ok()? != self.invocation {
            return None;
        }
        image(role, self.pid)?;
        (self.live() && Monotonic.now().ok()? < until).then_some(())
    }
    pub(crate) fn live(&self) -> bool {
        let mut fds = [
            PollFd::new(&self.pidfd, PollFlags::IN),
            PollFd::new(&self.socket, PollFlags::empty()),
        ];
        let Ok(task) = kernel::task_info(self.pidfd.as_fd()) else {
            return false;
        };
        task.pid == self.pid
            && task.tgid == self.pid
            && [task.ruid, task.euid, task.suid, task.fsuid] == [0; 4]
            && [task.rgid, task.egid, task.sgid, task.fsgid] == [0; 4]
            && same_task(
                self.ticks,
                start(self.pid),
                poll(&mut fds, Some(&Timespec::default())) == Ok(0),
            )
    }
    pub(crate) fn receive(&self) -> Option<Vec<u8>> {
        let mut bytes = vec![0; 4096];
        let r = kernel::receive(&self.socket, &mut bytes).ok()?;
        let c = r.credentials?;
        if r.truncated
            || r.control_truncated
            || r.unexpected
            || r.controls != 1
            || r.bytes == 0
            || (c.pid, c.uid, c.gid) != (self.pid, 0, 0)
            || !self.live()
        {
            return None;
        }
        bytes.truncate(r.bytes);
        Some(bytes)
    }
}

#[test]
fn every_capability_set_must_be_empty() {
    let status = "CapInh: 0000000000000000\nCapPrm: 0000000000000000\nCapEff: 0000000000000000\nCapBnd: 0000000000000000\nCapAmb: 0000000000000000\n";
    assert!(caps_empty(status));
    for line in status.lines() {
        assert!(!caps_empty(&status.replace(line, "")));
        assert!(!caps_empty(&status.replace(line, &line.replace('0', "1"))));
    }
}

#[test]
fn peer_must_keep_the_original_identity_and_loaded_unit() {
    let known = hex::encode(Sha256::digest(b"installed"));
    assert_eq!(digest_bytes(&b"installed"[..], 9), Some(known.clone()));
    assert_ne!(digest_bytes(&b"changed!!"[..], 9), Some(known));
    assert!(digest_bytes(&b"installed"[..], 8).is_none());
    assert!(digest_bytes(&b"installed"[..], 10).is_none());
    assert!(root(45, 0, 0));
    for (pid, uid, gid) in [(1, 0, 0), (45, 1, 0), (45, 0, 1)] {
        assert!(!root(pid, uid, gid));
    }
    assert!(same_task(42, Some(42), true));
    for (ticks, live) in [(None, true), (Some(43), true), (Some(42), false)] {
        assert!(!same_task(42, ticks, live));
    }
    let pin = "11".repeat(32);
    let pins: Pins = serde_json::from_value(serde_json::json!({
        "binary":pin, "service":pin, "socket":pin, "kernel":pin, "initramfs":pin,
        "resolver":pin, "agents":[], "cpus":"1", "tasks":12, "inodes":4,
        "external_overhead":1, "management":"192.0.2.1", "lan":"192.0.2.2", "lan6":"2001:db8::1"
    }))
    .unwrap();
    for role in [Role::Publisher(&pins), Role::Supervisor(&pin)] {
        let (fragment, paths, args): (&str, _, &[&str]) = match role {
            Role::Publisher(_) => (FRAGMENT, vec![2, b'a', b's', 0, 0, 0, 0, 0], &[PUBLISHER]),
            Role::Supervisor(_) => (
                owner_artifacts::UNIT_PATH,
                wire::variant_path(owner_artifacts::DROPIN_PATH),
                &[DAEMON, "service", "run", "--unit-abi=d2-2"],
            ),
        };
        let mut exec = Vec::new();
        wire::signature(&mut exec, "a(sasbttttuii)");
        exec.resize(exec.len().next_multiple_of(4), 0);
        let len = exec.len();
        exec.extend([0; 4]);
        exec.resize(exec.len().next_multiple_of(8), 0);
        let begin = exec.len();
        wire::string(&mut exec, args[0]);
        exec.resize(exec.len().next_multiple_of(4), 0);
        let mut argv = Vec::new();
        for arg in args {
            wire::string(&mut argv, arg);
        }
        exec.extend(u32::try_from(argv.len()).unwrap().to_le_bytes());
        exec.extend(argv);
        exec.resize(exec.len().next_multiple_of(4) + 4, 0);
        exec.resize(exec.len().next_multiple_of(8) + 44, 0);
        let n = u32::try_from(exec.len() - begin).unwrap();
        exec[len..len + 4].copy_from_slice(&n.to_le_bytes());
        let values = [
            ("Id", wire::variant_string(role.unit().1)),
            ("InvocationID", wire::variant_id([7; 16])),
            ("FragmentPath", wire::variant_string(fragment)),
            ("DropInPaths", paths),
            ("NeedDaemonReload", wire::variant_bool(false)),
            ("ActiveState", wire::variant_string("active")),
            ("SubState", wire::variant_string("running")),
            ("MainPID", wire::variant_u32(45)),
            ("ExecStart", exec),
        ];
        let check = |wrong: &str| {
            properties(role, 45, [7; 16], &mut |_, key| {
                let mut bytes = values.iter().find(|v| v.0 == key).unwrap().1.clone();
                if key == wrong {
                    bytes[0] ^= 1;
                }
                Ok(bytes)
            })
        };
        assert!(check("").is_ok());
        for (field, _) in &values {
            assert!(check(field).is_err(), "{field}");
        }
    }
}

/// The publisher's unit sets `RestrictSUIDSGID=yes`, whose filter answers `openat2` with
/// `ENOSYS`. In a child with exactly that denial, the fixed-file digest and the shared walk
/// still work, and a symlinked name or cross-mount child still refuses.
#[cfg(test)]
fn digest_under_openat2_enosys() -> Result<(), &'static str> {
    use crate::{service::owner_agreement::guest_exec_uapi, unix_ffi::storage};
    use rustix::fs::{self, Mode, OFlags, ResolveFlags};
    const FIXED: &str = "/etc/passwd";
    let check = |ok: bool, label: &'static str| if ok { Ok(()) } else { Err(label) };
    let calibrate = || {
        fs::openat2(
            fs::CWD,
            FIXED,
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )
    };
    let temp = tempfile::tempdir().map_err(|_| "temp")?;
    let root = temp.path().canonicalize().map_err(|_| "canonical")?;
    let link = root.join("link");
    std::os::unix::fs::symlink(FIXED, &link).map_err(|_| "symlink")?;
    std::fs::write(root.join("events"), b"populated 0\n").map_err(|_| "events")?;
    let expected = hex::encode(Sha256::digest(std::fs::read(FIXED).map_err(|_| "read")?));
    // Calibrate the real lookup first: a host that already denies openat2 proves nothing.
    drop(calibrate().map_err(|_| "openat2 calibration")?);
    rustix::thread::set_no_new_privs(true).map_err(|_| "NNP")?;
    guest_exec_uapi::deny_openat2_for_test().map_err(|_| "openat2 filter")?;
    check(
        calibrate().err() == Some(rustix::io::Errno::NOSYS),
        "openat2 errno",
    )?;
    check(digest(FIXED, false) == Some(expected), "fixed digest")?;
    check(
        digest(link.to_str().ok_or("utf-8")?, false).is_none(),
        "symlink digest",
    )?;
    let dir =
        storage::open_no_symlinks(&root, OFlags::PATH | OFlags::DIRECTORY).map_err(|_| "walk")?;
    storage::open_child_same_mount(&dir, "events", OFlags::RDONLY).map_err(|_| "child")?;
    let top = fs::open("/", OFlags::PATH | OFlags::DIRECTORY, Mode::empty()).map_err(|_| "/")?;
    check(
        storage::open_child_same_mount(&top, "proc", OFlags::PATH).is_err(),
        "cross-mount child",
    )?;
    Ok(())
}

#[test]
fn fixed_digests_need_no_openat2_under_restrict_suid_sgid() {
    use std::process::{Command, Stdio};
    const CHILD: &str = "ARX_GUEST_PEER_OPENAT2_CHILD";
    const COMPLETE: i32 = 93;
    if std::env::var_os(CHILD).is_some() {
        match digest_under_openat2_enosys() {
            Ok(()) => std::process::exit(COMPLETE),
            Err(label) => {
                eprintln!("openat2 denial: {label}");
                std::process::exit(1);
            }
        }
    }
    let (_, module) = module_path!().split_once("::").expect("test module");
    let name = format!("{module}::fixed_digests_need_no_openat2_under_restrict_suid_sgid");
    let status = Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", name.as_str(), "--nocapture"])
        .env(CHILD, "1")
        .stdin(Stdio::null())
        .status()
        .expect("child");
    // A libtest run that selects no test exits 0, never COMPLETE.
    assert_eq!(status.code(), Some(COMPLETE));
}
