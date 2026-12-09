//! Manager-started owner actor entry and the service-side owner enrollment record (F-3 §2,
//! alignment §4.8).
//!
//! Any argv whose first argument is `linux-test-actor` is claimed before Tokio: exactly that
//! argv runs the actor, and extra or altered arguments exit `EXIT_USAGE` (2). It refuses unless
//! its own `/proc/thread-self/status` shows a non-root installing owner with four identical
//! real/effective/saved/filesystem ids, no supplementary groups, `NoNewPrivs: 1` and every
//! capability set empty, as the actor unit's `NoNewPrivileges=yes`, empty
//! `SupplementaryGroups=`, `CapabilityBoundingSet=` and `AmbientCapabilities=` produce. An
//! ordinary shell has `NoNewPrivs: 0`, so a CLI invocation exits before any socket, file or
//! descriptor is touched. Passing the profile mints nothing either: the actor only connects to
//! the service's private runtime socket, refuses unless that socket's `SO_PEERCRED` uid is root
//! (the installed service), and sends `Hello`; the service decides, from kernel
//! peer facts (`SO_PEERCRED` pid/uid/gid, the process start time and the actor unit cgroup),
//! whether to write `owner-enrollment.v1` and answer `Enrolled`. Until the service composes the
//! actor route the socket does not exist and the actor exits unavailable.
//!
//! The record writer publishes the exact 364-byte layout the custody issuer decodes, root
//! owned, mode 0400 (the issuer accepts 0400/0440), single link, atomically by rename with the
//! file and parent synced. `/run/arxcovo/installed` is root 0755 and `runtime/` owner 0700.
#![forbid(unsafe_code)]

use super::protocol::Binding;
use anyhow::{Result, ensure};

pub(crate) const ACTOR_ARG: &str = "linux-test-actor";
#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
pub(crate) const ENROLLMENT_FILE: &str = "owner-enrollment.v1";
#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
pub(crate) const ENROLLMENT_LEN: usize = 364;
/// Exit codes of the actor entry: bad argv, definite refusal, service unavailable.
pub(crate) const EXIT_USAGE: i32 = 2;
pub(crate) const EXIT_REFUSED: i32 = 6;
pub(crate) const EXIT_UNAVAILABLE: i32 = 8;
const STATUS_BOUND: usize = 32 * 1024;

/// The actor's own status profile: `(uid, gid)` of a non-root installing owner, or refusal.
pub(crate) fn check_actor_status(text: &str) -> Result<(u32, u32)> {
    ensure!(
        text.len() <= STATUS_BOUND && text.ends_with('\n'),
        "actor status bound"
    );
    let field = |key: &str| -> Result<&str> {
        let mut values = text.lines().filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            (name == key).then(|| value.trim())
        });
        match (values.next(), values.next()) {
            (Some(value), None) => Ok(value),
            _ => anyhow::bail!("actor status field"),
        }
    };
    let ids = |key: &str| -> Result<u32> {
        let parsed: Vec<u32> = field(key)?
            .split_ascii_whitespace()
            .map(str::parse)
            .collect::<Result<_, _>>()?;
        ensure!(
            parsed.len() == 4 && parsed.iter().all(|v| *v == parsed[0] && *v != 0),
            "actor ids must be one non-root owner"
        );
        Ok(parsed[0])
    };
    let (uid, gid) = (ids("Uid")?, ids("Gid")?);
    ensure!(
        field("Groups")?.is_empty(),
        "actor supplementary groups present"
    );
    ensure!(field("NoNewPrivs")? == "1", "actor requires NoNewPrivs");
    for set in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
        let mask = field(set)?;
        ensure!(
            mask.len() == 16 && u64::from_str_radix(mask, 16)? == 0,
            "actor capabilities present"
        );
    }
    Ok((uid, gid))
}

/// `INVOCATION_ID` as the manager sets it: 32 lowercase hex digits, nonzero.
pub(crate) fn parse_invocation(text: &str) -> Result<[u8; 16]> {
    ensure!(
        text.len() == 32 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "actor invocation id"
    );
    let mut id = [0; 16];
    hex::decode_to_slice(text, &mut id)?;
    ensure!(id != [0; 16], "actor invocation id");
    Ok(id)
}

/// The fixed unframed preamble the service writes first: challenge, installation, boot.
pub(crate) const PREAMBLE: usize = 48;

pub(crate) fn binding_from_preamble(pre: &[u8; PREAMBLE], invocation: [u8; 16]) -> Binding {
    let id = |at: usize| -> [u8; 16] { pre[at..at + 16].try_into().expect("16 bytes") };
    Binding {
        challenge: id(0),
        installation: id(16),
        boot: id(32),
        invocation,
    }
}

/// One process invocation as the issuer observes it.
#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RecordInvocation {
    pub(crate) id: [u8; 16],
    pub(crate) pid: u32,
    pub(crate) start_ticks: u64,
    pub(crate) image: (u64, [u8; 16]),
}

/// Every field of `owner-enrollment.v1`, in layout order.
#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
#[derive(Clone, Copy, Debug)]
pub(crate) struct EnrollmentRecord {
    pub(crate) owner: (u32, u32),
    pub(crate) peer: [u8; 16],
    pub(crate) session: [u8; 16],
    pub(crate) enrollment: [u8; 16],
    pub(crate) issuer_epoch: [u8; 16],
    pub(crate) service: RecordInvocation,
    pub(crate) actor: RecordInvocation,
    /// Boot, then pid, user, cgroup and mount namespace identities.
    pub(crate) namespaces: [[u8; 16]; 5],
    pub(crate) policy_generation: u64,
    pub(crate) workload_policy: [u8; 32],
    pub(crate) writer_epoch: [u8; 16],
    pub(crate) service_ids: (u32, u32),
}

/// The issuer's process birth identity: pid then start ticks, little endian, zero padded.
#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
pub(crate) fn birth_id(pid: u32, start_ticks: u64) -> [u8; 16] {
    let mut id = [0; 16];
    id[..4].copy_from_slice(&pid.to_le_bytes());
    id[4..12].copy_from_slice(&start_ticks.to_le_bytes());
    id
}

#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
impl EnrollmentRecord {
    pub(crate) fn encode(&self) -> Result<[u8; ENROLLMENT_LEN]> {
        let (s, a) = (self.service, self.actor);
        ensure!(
            self.owner.0 != 0
                && self.owner.1 != 0
                && s.pid != 0
                && a.pid != 0
                && s.pid != a.pid
                && s.start_ticks != 0
                && a.start_ticks != 0,
            "enrollment record requires distinct live service and actor"
        );
        let mut out = Vec::with_capacity(ENROLLMENT_LEN);
        out.extend_from_slice(b"ARXENRL1");
        for v in [1, self.owner.0, self.owner.1] {
            out.extend_from_slice(&u32::to_le_bytes(v));
        }
        for id in [self.peer, self.session, self.enrollment, self.issuer_epoch] {
            out.extend_from_slice(&id);
        }
        for inv in [s, a] {
            out.extend_from_slice(&inv.id);
            out.extend_from_slice(&birth_id(inv.pid, inv.start_ticks));
            out.extend_from_slice(&inv.image.0.to_le_bytes());
            out.extend_from_slice(&inv.image.1);
        }
        self.namespaces
            .iter()
            .for_each(|id| out.extend_from_slice(id));
        out.extend_from_slice(&self.policy_generation.to_le_bytes());
        out.extend_from_slice(&self.workload_policy);
        out.extend_from_slice(&self.writer_epoch);
        for v in [s.pid, a.pid] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        for v in [s.start_ticks, a.start_ticks] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        for v in [self.service_ids.0, self.service_ids.1] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.try_into()
            .map_err(|_| anyhow::anyhow!("enrollment record layout"))
    }
}

/// Kernel facts about a connected actor peer, as the service observes them.
#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PeerFacts {
    pub(crate) pid: u32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) start_ticks: u64,
    /// The single cgroup v2 path from `/proc/<pid>/cgroup` (`0::<path>`).
    pub(crate) cgroup: String,
}

/// The connected peer must be the installing owner, alive at its recorded start, inside the
/// actor unit (or its delegated subgroup), and distinct from the service.
#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
pub(crate) fn verify_actor_peer(
    facts: &PeerFacts,
    owner: (u32, u32),
    unit_cgroup: &str,
    service_pid: u32,
) -> Result<()> {
    let inside = facts.cgroup == unit_cgroup
        || facts
            .cgroup
            .strip_prefix(unit_cgroup)
            .is_some_and(|rest| rest.starts_with('/') && !rest.contains(".."));
    ensure!(
        (facts.uid, facts.gid) == owner
            && owner.0 != 0
            && facts.pid != 0
            && facts.pid != service_pid
            && facts.start_ticks != 0
            && unit_cgroup.starts_with('/')
            && unit_cgroup.ends_with(".service")
            && inside,
        "actor peer is not the enrolled actor unit"
    );
    Ok(())
}

/// The single `0::<path>` line of a cgroup v2 `/proc/<pid>/cgroup`.
#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
pub(crate) fn parse_cgroup(text: &str) -> Result<String> {
    let mut lines = text.lines();
    let (Some(line), None) = (lines.next(), lines.next()) else {
        anyhow::bail!("actor cgroup must be one unified line");
    };
    let path = line
        .strip_prefix("0::")
        .ok_or_else(|| anyhow::anyhow!("actor cgroup must be unified"))?;
    ensure!(
        path.starts_with('/') && !path.contains(".."),
        "actor cgroup path"
    );
    Ok(path.to_owned())
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) mod native {
    //! The pre-Tokio actor entry and the installed root layout.
    use super::{
        ACTOR_ARG, EXIT_REFUSED, EXIT_UNAVAILABLE, EXIT_USAGE, PREAMBLE, STATUS_BOUND,
        binding_from_preamble, check_actor_status, parse_invocation,
    };
    use crate::{
        service::linux_test_installed::{
            authority::decode_enrolled,
            clock::{KernelClock, PairedClock},
            protocol::{Role, Scope, Session, Verb, read_frame, write_frame},
        },
        vm::{
            BOOTSTRAP_HANDOFF_MAX, bootstrap_handoff_name,
            linux_installed::{
                ActorChannel, ActorDispatcher, ActorEnv, BootstrapStager, ControlLane,
            },
        },
    };
    use anyhow::{Context, Result, ensure};
    use std::{
        ffi::{CString, OsString},
        fs::File,
        io::Read,
        os::unix::{fs::MetadataExt, net::UnixStream},
        path::{Path, PathBuf},
        sync::Arc,
        time::Duration,
    };

    pub(crate) const ACTOR_SOCKET: &str = "/run/arxcovo/installed/runtime/actor.sock";
    const IO_DEADLINE: Duration = Duration::from_secs(5);

    fn own_status() -> Result<String> {
        let file = File::open("/proc/thread-self/status")?;
        ensure!(
            rustix::fs::fstatfs(&file)?.f_type == rustix::fs::PROC_SUPER_MAGIC,
            "actor status outside procfs"
        );
        let mut text = String::new();
        file.take(STATUS_BOUND as u64 + 1)
            .read_to_string(&mut text)?;
        Ok(text)
    }

    /// Exact argv `["linux-test-actor"]`, selected before any runtime starts.
    pub(crate) fn entry(args: &[OsString]) -> i32 {
        if args.len() != 1 || args[0] != ACTOR_ARG {
            return EXIT_USAGE;
        }
        let Ok(_owner) = own_status().and_then(|s| check_actor_status(&s)) else {
            return EXIT_REFUSED;
        };
        let Ok(invocation) = std::env::var("INVOCATION_ID")
            .map_err(anyhow::Error::from)
            .and_then(|v| parse_invocation(&v))
        else {
            return EXIT_REFUSED;
        };
        match serve(invocation) {
            Ok(()) => 0,
            Err(_) => EXIT_UNAVAILABLE,
        }
    }

    /// The installed service runs as root; its end of the actor socket must say so.
    const SERVICE_UID: u32 = 0;

    fn serve(invocation: [u8; 16]) -> Result<()> {
        serve_on(
            UnixStream::connect(ACTOR_SOCKET)?,
            invocation,
            SERVICE_UID,
            || Ok(UnixStream::connect(ACTOR_SOCKET)?),
        )
    }

    /// The service's preamble, the actor session, and the `Enrolled` body of one connection.
    type Enrollment = ([u8; PREAMBLE], Session, Vec<u8>);

    /// One enrolled connection: refuses unless the peer's `SO_PEERCRED` uid is `service_uid`,
    /// before reading or writing a byte; then sends `Hello` bound to the service's preamble and
    /// reads `Enrolled`. `None` when the service closes before `Enrolled` (no effect).
    fn handshake(
        stream: &mut UnixStream,
        invocation: [u8; 16],
        service_uid: u32,
        clock: &PairedClock,
    ) -> Result<Option<Enrollment>> {
        let peer = rustix::net::sockopt::socket_peercred(&*stream)?;
        ensure!(
            peer.uid.as_raw() == service_uid,
            "actor socket peer is not the installed service"
        );
        stream.set_read_timeout(Some(IO_DEADLINE))?;
        stream.set_write_timeout(Some(IO_DEADLINE))?;
        let mut pre = [0; PREAMBLE];
        stream.read_exact(&mut pre)?;
        let now = || -> Result<u64> { Ok(clock.sample()?.release().monotonic_ms) };
        let mut session = Session::new(Role::Actor, binding_from_preamble(&pre, invocation))?;
        let deadline = now()?
            .checked_add(5_000)
            .ok_or_else(|| anyhow::anyhow!("hello deadline overflow"))?;
        let hello = session.next(Verb::Hello, Scope::default(), deadline, Vec::new())?;
        write_frame(stream, &hello)?;
        let Ok(enrolled) = read_frame(stream) else {
            return Ok(None);
        };
        session.accept(&enrolled, now()?)?;
        ensure!(
            enrolled.verb == Verb::Enrolled,
            "service did not enroll the actor"
        );
        stream.set_read_timeout(None)?;
        Ok(Some((pre, session, enrolled.body)))
    }

    /// Enrolls the request lane, then connects the dedicated authority channel and the control
    /// lane (which must be enrolled for the same installation, boot and `Enrolled` body), opens
    /// the issuer, guest custody and qualifier host, and serves service requests until EOF.
    pub(super) fn serve_on(
        mut stream: UnixStream,
        invocation: [u8; 16],
        service_uid: u32,
        mut connect: impl FnMut() -> Result<UnixStream>,
    ) -> Result<()> {
        let clock = Arc::new(PairedClock::open(Box::new(KernelClock))?);
        let Some((pre, session, enrolled)) =
            handshake(&mut stream, invocation, service_uid, &clock)?
        else {
            return Ok(());
        };
        let (epoch, installation, principal) = decode_enrolled(&enrolled)?;
        let authority = connect()?;
        let mut control = connect()?;
        let (lane_pre, lane, lane_enrolled) =
            handshake(&mut control, invocation, service_uid, &clock)?
                .context("control lane was not enrolled")?;
        ensure!(
            lane_pre[16..] == pre[16..] && lane_enrolled == enrolled,
            "control lane enrolled a different session"
        );
        let owner = (
            rustix::process::getuid().as_raw(),
            rustix::process::getgid().as_raw(),
        );
        let env = ActorEnv {
            invocation,
            installation,
            principal,
            clock: Arc::clone(&clock),
            stager: Arc::new(HandoffStager {
                runtime: Path::new(ACTOR_SOCKET)
                    .parent()
                    .context("actor runtime")?
                    .to_path_buf(),
                owner,
            }),
        };
        let request = stream.try_clone()?;
        let control = ControlLane::new(control, lane, Arc::clone(&clock));
        let channel = ActorChannel::new(stream, session, clock)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        ActorDispatcher::open(
            channel, control, &request, &authority, &env, epoch, &runtime,
        )?
        .serve(&runtime)
    }

    /// Stages the one-use bootstrap record as `runtime/bootstrap-<cookie>.v1`: exclusive,
    /// no-follow, mode 0400, synced with its directory. The argv must be exactly
    /// `qemu-system-x86_64` followed by the reviewed role plan.
    pub(crate) struct HandoffStager {
        pub(crate) runtime: PathBuf,
        pub(crate) owner: (u32, u32),
    }

    impl BootstrapStager for HandoffStager {
        fn stage(
            &self,
            cookie: u64,
            record: &[u8],
            argv: &[CString],
            role_argv: &[&str],
        ) -> Result<()> {
            use std::{io::Write, os::unix::fs::OpenOptionsExt};
            let plan = std::iter::once("qemu-system-x86_64").chain(role_argv.iter().copied());
            ensure!(
                cookie != 0
                    && !record.is_empty()
                    && record.len() <= BOOTSTRAP_HANDOFF_MAX
                    && argv.len() == role_argv.len() + 1
                    && argv
                        .iter()
                        .zip(plan)
                        .all(|(a, b)| a.as_bytes() == b.as_bytes()),
                "staged handoff is not the reviewed role plan"
            );
            let dir = std::fs::symlink_metadata(&self.runtime)?;
            ensure!(
                dir.file_type().is_dir()
                    && dir.mode() & 0o7777 == 0o700
                    && (dir.uid(), dir.gid()) == self.owner,
                "handoff runtime directory identity"
            );
            let path = self.runtime.join(bootstrap_handoff_name(cookie));
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o400)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&path)?;
            file.write_all(record)?;
            file.sync_all()?;
            File::open(&self.runtime)?.sync_all()?;
            Ok(())
        }
    }
    /// Lays out `<base>/installed` (0755) and `installed/runtime` (0700), owned by root and
    /// the owner respectively when run as root; refuses a pre-existing link or wrong type.
    pub(crate) fn prepare_installed_root(
        base: &std::path::Path,
        owner: (u32, u32),
    ) -> Result<std::path::PathBuf> {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        let root = base.join("installed");
        let runtime = root.join("runtime");
        let as_root = rustix::process::geteuid().is_root();
        for (dir, mode, ids) in [(&root, 0o755, (0, 0)), (&runtime, 0o700, owner)] {
            match std::fs::DirBuilder::new().mode(mode).create(dir) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
            let meta = std::fs::symlink_metadata(dir)?;
            ensure!(meta.file_type().is_dir(), "installed root component type");
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode))?;
            if as_root {
                std::os::unix::fs::chown(dir, Some(ids.0), Some(ids.1))?;
            }
            let meta = std::fs::symlink_metadata(dir)?;
            ensure!(
                meta.mode() & 0o7777 == mode && (!as_root || (meta.uid(), meta.gid()) == ids),
                "installed root component mode"
            );
        }
        Ok(root)
    }

    /// Publishes `owner-enrollment.v1` atomically: exclusive temporary, mode 0400, synced,
    /// renamed over the record, parent synced. The issuer requires root ownership when the
    /// service runs as root.
    pub(crate) fn publish_enrollment(
        root: &std::path::Path,
        record: &[u8; super::ENROLLMENT_LEN],
    ) -> Result<()> {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        let tmp = root.join(".owner-enrollment.v1.tmp");
        let _ = std::fs::remove_file(&tmp);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)?;
        file.write_all(record)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, root.join(super::ENROLLMENT_FILE))?;
        File::open(root)?.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/actor.rs"]
mod tests;
