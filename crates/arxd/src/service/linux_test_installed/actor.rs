//! The retired manager-started actor route and the service-side owner enrollment record
//! (F-3 §2, alignment §4.8).
//!
//! Any argv whose first argument is `linux-test-actor` is still claimed before Tokio, but the
//! route no longer executes an actor: the separate actor unit was withdrawn for the M1 fixed
//! child launch (ADR 0101, D2-2 PR C1). Exactly `["linux-test-actor"]` exits `EXIT_REFUSED`
//! (6) and extra or altered arguments exit `EXIT_USAGE` (2), both before any status,
//! environment, socket, file or descriptor is read. The retained actor body
//! (`serve_registered`) and its status profile check (a non-root installing owner with four
//! identical real/effective/saved/filesystem ids, no supplementary groups, `NoNewPrivs: 1` and
//! every capability set empty) stay dormant until D2-2 PR C2's Role 4 enters them after B1
//! registration confirms a fresh launch ID; no route reaches them until then. That body only
//! connects to the service's private listener, refuses unless the socket's `SO_PEERCRED` uid
//! is root, and sends `Hello`; the service decides from kernel peer facts whether to write
//! `owner-enrollment.v1` and answer `Enrolled`.
//!
//! The record writer publishes the exact 364-byte layout the custody issuer decodes, root
//! owned, mode 0440 with an exact enrolled-UID ACL, single link, atomically by rename with the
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
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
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

    /// The service's independent reader of its own published record (ADR 0100 Decision 3,
    /// Step 3c-2): the exact 364-byte layout [`Self::encode`] writes and the custody issuer
    /// decodes, with the same refusals. Each process birth must equal
    /// [`birth_id`]`(pid, start ticks)` of the trailing pid and start fields. The frozen
    /// issuer decoder stays private to the actor's custody.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() == ENROLLMENT_LEN && bytes.starts_with(b"ARXENRL1"),
            "enrollment record layout"
        );
        let mut at = 8;
        let mut take = |n: usize| {
            let field = &bytes[at..at + n];
            at += n;
            field
        };
        let id = |b: &[u8]| -> [u8; 16] { b.try_into().expect("16-byte field") };
        let word = |b: &[u8]| u32::from_le_bytes(b.try_into().expect("4-byte field"));
        let quad = |b: &[u8]| u64::from_le_bytes(b.try_into().expect("8-byte field"));
        let version = word(take(4));
        let owner = (word(take(4)), word(take(4)));
        let [peer, session, enrollment, issuer_epoch] = [(); 4].map(|()| id(take(16)));
        // Each invocation: id, birth id, image volume, image file.
        let mut invocation = || (id(take(16)), id(take(16)), quad(take(8)), id(take(16)));
        let (service, actor) = (invocation(), invocation());
        let namespaces = [(); 5].map(|()| id(take(16)));
        let policy_generation = quad(take(8));
        let workload_policy: [u8; 32] = take(32).try_into().expect("32-byte field");
        let writer_epoch = id(take(16));
        let pids = (word(take(4)), word(take(4)));
        let starts = (quad(take(8)), quad(take(8)));
        let service_ids = (word(take(4)), word(take(4)));
        ensure!(version == 1, "enrollment record version");
        let record = Self {
            owner,
            peer,
            session,
            enrollment,
            issuer_epoch,
            service: RecordInvocation {
                id: service.0,
                pid: pids.0,
                start_ticks: starts.0,
                image: (service.2, service.3),
            },
            actor: RecordInvocation {
                id: actor.0,
                pid: pids.1,
                start_ticks: starts.1,
                image: (actor.2, actor.3),
            },
            namespaces,
            policy_generation,
            workload_policy,
            writer_epoch,
            service_ids,
        };
        ensure!(
            service.1 == birth_id(pids.0, starts.0) && actor.1 == birth_id(pids.1, starts.1),
            "enrollment record births"
        );
        // The writer's own refusals: a nonzero owner and distinct live processes.
        ensure!(
            record.encode()?[..] == *bytes,
            "enrollment record is not canonical"
        );
        Ok(record)
    }

    /// The `ARXAUTH1` grant payload this record derives: epochs, invocations, owner tags,
    /// policy generation and the workload policy, exactly as recorded.
    pub(crate) fn grant(&self) -> [u8; super::peer::AUTH_PAYLOAD] {
        let mut p = [0; super::peer::AUTH_PAYLOAD];
        let ids = [
            self.enrollment,
            self.issuer_epoch,
            self.writer_epoch,
            self.service.id,
            self.actor.id,
            self.peer,
            self.session,
        ];
        for (i, id) in ids.iter().enumerate() {
            p[i * 16..i * 16 + 16].copy_from_slice(id);
        }
        p[112..120].copy_from_slice(&self.policy_generation.to_le_bytes());
        p[120..].copy_from_slice(&self.workload_policy);
        p
    }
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
        binding_from_preamble, check_actor_status,
    };
    use crate::service::linux_test_installed::filesystem::OwnerRuntime;
    use crate::{
        service::launch::issuer_ready::{
            ActorPhase, ActorSide, ActorView, Bound, Channel, Credentials, RoleId, birth_id,
        },
        service::linux_test_installed::{
            authority::{PROVISIONAL, decode_enrolled},
            clock::{KernelClock, PairedClock},
            peer::{
                EXCHANGE_LIMIT, OperationContext, join_issuer_ready,
                registered::{LinkAuthority, LinkFacts, PhaseTwo, connect_authority, connect_lane},
                wire::{self, PeerStream},
            },
            protocol::{Frame, Role, Scope, Session, Verb, read_frame, write_frame},
        },
        vm::{
            BOOTSTRAP_HANDOFF_MAX, bootstrap_handoff_name,
            linux_installed::{
                ActorChannel, ActorDispatcher, ActorEnv, BootstrapStager, ControlLane, OpenIssuer,
                open_issuer,
            },
        },
    };
    use anyhow::{Context, Result, ensure};
    use std::{
        ffi::{CString, OsString},
        fs::File,
        io::Read,
        os::{fd::AsFd, unix::net::UnixStream},
        path::{Path, PathBuf},
        sync::Arc,
        time::{Duration, Instant},
    };

    const INSTALLED: &str = "/run/arxcovo/installed";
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

    /// Exact argv `["linux-test-actor"]` stays reserved for this route (ADR 0101), but its
    /// execution retired with the separate actor unit (M1, D2-2 PR C1). It refuses before
    /// reading any status, environment or socket; no manager `INVOCATION_ID` selects an
    /// actor identity any more.
    pub(crate) fn entry(args: &[OsString]) -> i32 {
        if args.len() != 1 || args[0] != ACTOR_ARG {
            return EXIT_USAGE;
        }
        EXIT_REFUSED
    }

    /// The retained actor body. Role 4 enters it only after B1 registration confirmed the
    /// fresh launch ID and published `link` (D2-2 PR C2/C3). After its `issuer-ready`
    /// acknowledgement the actor waits for the first published lane traffic.
    pub(crate) fn serve_registered(link: &Arc<dyn LinkAuthority>) -> i32 {
        let Ok(_owner) = own_status().and_then(|s| check_actor_status(&s)) else {
            return EXIT_REFUSED;
        };
        let (socket, owner_runtime) = actor_paths(Path::new(INSTALLED));
        // Every lane arms `SO_PASSCRED` before `connect`, so even an immediate preamble
        // carries credentials.
        match serve_on(&**link, &owner_runtime, || {
            Ok(wire::connect_armed(&socket)?)
        }) {
            Ok(()) => 0,
            Err(_) => EXIT_UNAVAILABLE,
        }
    }

    fn actor_paths(installed: &Path) -> (PathBuf, PathBuf) {
        (
            installed.join("service/actor.sock"),
            installed.join("runtime"),
        )
    }

    /// The service's preamble, the actor session, and the `Enrolled` body of one connection.
    type Enrollment = ([u8; PREAMBLE], Session, Vec<u8>);

    /// Reads the service's answer to `Hello`: `None` only for a clean end before its first
    /// byte (the service refused without effect). Any read error, a partial frame or a
    /// malformed one refuses; a read error is never a clean end.
    fn answer(stream: &mut PeerStream) -> Result<Option<Frame>> {
        let mut first = [0; 1];
        if stream.read(&mut first)? == 0 {
            return Ok(None);
        }
        read_frame(&mut (&first[..]).chain(&mut *stream)).map(Some)
    }

    /// One enrolled lane, already authenticated as the registered supervisor before any
    /// byte: the preamble must name the registered installation and boot, then `Hello` is
    /// bound to the registered launch ID (never the manager invocation) and `Enrolled` read,
    /// whose deadline may not extend beyond `Hello`'s. `before_hello` runs after the
    /// preamble and immediately before `Hello` is written; its refusal writes nothing. `None`
    /// only when the service closes cleanly before `Enrolled` (no effect).
    fn handshake(
        stream: &mut PeerStream,
        facts: &LinkFacts,
        clock: &PairedClock,
        before_hello: &mut dyn FnMut() -> Result<()>,
    ) -> Result<Option<Enrollment>> {
        stream.set_until(Some(Instant::now() + IO_DEADLINE));
        let mut pre = [0; PREAMBLE];
        stream.read_exact(&mut pre)?;
        ensure!(
            pre[16..32] == facts.installation && pre[32..] == facts.boot,
            "the preamble names another installation or boot"
        );
        let now = || -> Result<u64> { Ok(clock.sample()?.release().monotonic_ms) };
        let mut session = Session::new(Role::Actor, binding_from_preamble(&pre, facts.launch_id))?;
        let deadline = now()?
            .checked_add(5_000)
            .ok_or_else(|| anyhow::anyhow!("hello deadline overflow"))?;
        let hello = session.next(Verb::Hello, Scope::default(), deadline, Vec::new())?;
        before_hello()?;
        write_frame(stream, &hello)?;
        let Some(enrolled) = answer(stream)? else {
            return Ok(None);
        };
        session.accept(&enrolled, now()?)?;
        ensure!(
            enrolled.verb == Verb::Enrolled,
            "service did not enroll the actor"
        );
        ensure!(
            enrolled.deadline_mono_ms <= deadline && enrolled.scope == Scope::default(),
            "Enrolled extends beyond Hello"
        );
        stream.set_until(None);
        Ok(Some((pre, session, enrolled.body)))
    }

    /// The actor's services to Phase 2: its registration channel, the link and, once open,
    /// the issuer.
    struct ReadyBridge<'a> {
        link: &'a dyn LinkAuthority,
        channel: Box<dyn Channel + Send>,
        issuer: Option<OpenIssuer>,
    }

    impl ActorSide for ReadyBridge<'_> {
        fn channel(&mut self) -> Result<&mut dyn Channel> {
            Ok(&mut *self.channel)
        }

        fn revalidate(&mut self) -> Result<()> {
            self.link.revalidate(Instant::now() + IO_DEADLINE)
        }

        /// The anchored enrollment record and live issuer scope, compared inside VM
        /// visibility under an enrollment-only context that ends at record 10's cutoff.
        fn confirm_issuer(&mut self, bound: &Bound) -> Result<()> {
            let issuer = self.issuer.as_ref().context("issuer not open")?;
            let left = bound
                .cutoff_ms
                .checked_sub(self.channel.now_ms()?)
                .filter(|ms| *ms > 0)
                .context("issuer-ready cutoff")?;
            let facts = self.link.facts();
            let context = OperationContext::enrollment_only(
                facts.launch_id,
                facts.generation,
                Instant::now() + Duration::from_millis(left),
                self.link.revocation(),
            );
            let _scope = context
                .enter()
                .map_err(|fault| anyhow::anyhow!("issuer scope: {fault:?}"))?;
            issuer.confirm_ready(bound)
        }

        fn retire(&mut self) -> Result<()> {
            self.link.invalidate();
            Ok(())
        }
    }

    /// Authenticates and enrolls the request lane, connects the dedicated authority channel
    /// and the control lane (every socket armed before `connect` and fully validated at
    /// connect, the manager included, before any byte, with its original peer pidfd
    /// retained; the control lane must be enrolled into the same session), opens the issuer
    /// under a bounded enrollment-only context, answers `issuer-ready` (records 10–11, C5)
    /// and waits for publication before starting dispatch, guest
    /// custody, the qualifier host or the control reader.
    pub(super) fn serve_on(
        link: &dyn LinkAuthority,
        owner_runtime: &Path,
        mut connect: impl FnMut() -> Result<UnixStream>,
    ) -> Result<()> {
        let facts = link.facts();
        let clock = Arc::new(PairedClock::open(Box::new(KernelClock))?);
        let mut stream = connect_lane(link, connect()?, Instant::now() + IO_DEADLINE)?;
        let Some((pre, session, enrolled)) =
            handshake(&mut stream, &facts, &clock, &mut || Ok(()))?
        else {
            return Ok(());
        };
        let (epoch, installation, principal) = decode_enrolled(&enrolled)?;
        ensure!(
            installation == facts.installation,
            "Enrolled names another installation"
        );
        let (authority, authority_peer) =
            connect_authority(link, connect()?, Instant::now() + IO_DEADLINE)?;
        let PhaseTwo {
            channel,
            transcript,
            generation,
        } = link.issuer_ready_channel()?;
        ensure!(generation == facts.generation, "registration generation");
        let mut ready = ReadyBridge {
            link,
            channel,
            issuer: None,
        };
        // Before the control lane the supervisor cannot send record 10 yet.
        let mut phase = ActorPhase::new();
        phase.before_control(&mut ready)?;
        let mut control = connect_lane(link, connect()?, Instant::now() + IO_DEADLINE)?;
        // A record 10 queued while the control preamble was withheld is still early: the
        // registration channel must be quiet again immediately before the control `Hello`.
        let (lane_pre, lane, lane_enrolled) = handshake(&mut control, &facts, &clock, &mut || {
            phase.before_hello(&mut ready)
        })?
        .context("control lane was not enrolled")?;
        ensure!(
            lane_pre[16..] == pre[16..] && lane_enrolled == enrolled,
            "control lane enrolled a different session"
        );
        let view = ActorView {
            transcript,
            service: RoleId {
                id: facts.invocation,
                birth: birth_id(facts.supervisor.pid, facts.supervisor_start),
            },
            actor: RoleId {
                id: facts.launch_id,
                birth: birth_id(facts.child_pid, facts.child_start),
            },
            generation,
            enrolled_epoch: epoch,
        };
        phase.enrolled(&mut ready, view)?;
        link.revalidate(Instant::now() + IO_DEADLINE)?;
        link.check_pidfd(authority_peer.as_fd())?;
        let issuer = {
            let context = OperationContext::enrollment_only(
                facts.launch_id,
                facts.generation,
                Instant::now() + EXCHANGE_LIMIT,
                link.revocation(),
            );
            let _scope = context
                .enter()
                .map_err(|fault| anyhow::anyhow!("issuer scope: {fault:?}"))?;
            open_issuer(stream.get_ref(), &authority)?
        };
        link.revalidate(Instant::now() + IO_DEADLINE)?;
        link.check_pidfd(authority_peer.as_fd())?;
        ready.issuer = Some(issuer);
        let supervisor = Credentials {
            pid: facts.supervisor.pid,
            uid: facts.supervisor.uid,
            gid: facts.supervisor.gid,
        };
        phase.answer(&mut ready, supervisor)?;
        join_issuer_ready(
            stream.as_fd(),
            control.as_fd(),
            authority.as_fd(),
            link.revocation().as_ref(),
            Instant::now() + PROVISIONAL,
        )?;
        link.revalidate(Instant::now() + IO_DEADLINE)?;
        link.check_pidfd(authority_peer.as_fd())?;
        let issuer = ready.issuer.take().context("issuer not open")?;
        let owner = (
            rustix::process::getuid().as_raw(),
            rustix::process::getgid().as_raw(),
        );
        let env = ActorEnv {
            invocation: facts.launch_id,
            installation,
            principal,
            clock: Arc::clone(&clock),
            stager: Arc::new(HandoffStager {
                runtime: OwnerRuntime::open(owner_runtime, owner)?,
            }),
        };
        let control = ControlLane::new(control, lane, Arc::clone(&clock));
        let channel = ActorChannel::new(stream, session, clock)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        ActorDispatcher::open(channel, control, issuer, &env, epoch, &runtime)?.serve(&runtime)
    }

    /// Stages the one-use bootstrap record as `runtime/bootstrap-<cookie>.v1`: exclusive,
    /// no-follow, mode 0400, synced with its directory. The argv must be exactly
    /// `qemu-system-x86_64` followed by the reviewed role plan.
    struct HandoffStager {
        runtime: OwnerRuntime,
    }

    impl BootstrapStager for HandoffStager {
        fn stage(
            &self,
            cookie: u64,
            record: &[u8],
            argv: &[CString],
            role_argv: &[&str],
        ) -> Result<()> {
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
            self.runtime
                .publish_handoff(&bootstrap_handoff_name(cookie), record)
        }
    }

    #[cfg(test)]
    #[test]
    fn bootstrap_handoff_routes_to_owner_runtime_separate_from_service_socket() {
        use std::os::unix::fs::PermissionsExt;

        let base = tempfile::tempdir().unwrap();
        let installed = base.path().join("installed");
        let service = installed.join("service");
        let runtime = installed.join("runtime");
        std::fs::create_dir_all(&service).unwrap();
        std::fs::create_dir(&runtime).unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
        let (socket_path, handoff_path) = actor_paths(&installed);
        assert_eq!(socket_path, service.join("actor.sock"));
        let _listener = std::os::unix::net::UnixListener::bind(socket_path).unwrap();
        let owner = (
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
        );
        let stager = HandoffStager {
            runtime: OwnerRuntime::fixture(&handoff_path, owner).unwrap(),
        };
        let argv = [c"qemu-system-x86_64".to_owned(), c"-S".to_owned()];
        stager.stage(7, b"handoff", &argv, &["-S"]).unwrap();
        let leaf = bootstrap_handoff_name(7);
        assert_eq!(std::fs::read(runtime.join(&leaf)).unwrap(), b"handoff");
        assert!(!service.join(leaf).exists());
    }
}

#[cfg(test)]
#[path = "tests/actor.rs"]
mod tests;
