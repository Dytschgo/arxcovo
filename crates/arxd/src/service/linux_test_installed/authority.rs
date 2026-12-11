//! Live service–actor authority (F-3 §2, alignment §4.5): the service end of the authenticated
//! private actor route. The service binds `service/actor.sock` (enrolled-UID ACL), and for each actor
//! connection verifies, before reading a byte, the `SO_PEERCRED` owner ids, a pidfd opened for
//! that pid, its start time on both sides of the pidfd open, its single cgroup v2 path inside
//! the actor unit, and its `INVOCATION_ID`. The session binding carries that kernel-observed
//! invocation, so a `Hello` from any other invocation (a forged actor or a CLI process) fails
//! `Session::accept` and nothing is minted: no enrollment record, no epoch, no grant. Only then
//! is `owner-enrollment.v1` (0440, 364 bytes) written atomically and `Enrolled` sent. The second
//! connection from the same live process becomes the dedicated `ARXAUTH1` authority channel and
//! the third the control lane (its own preamble challenge, `Hello` and the same `Enrolled` body),
//! which carries grant renewal, revoke and guest-link polls beside long guest requests. Every
//! accept is bounded: a peer that never connects (or a same-UID process that connects first and
//! fails verification) costs at most the deadline and mints nothing.
#![forbid(unsafe_code)]

use super::{
    actor::{
        EnrollmentRecord, PREAMBLE, PeerFacts, RecordInvocation, binding_from_preamble,
        parse_cgroup, parse_invocation, verify_actor_peer,
    },
    clock::PairedClock,
    filesystem::ListenerCustody,
    protocol::{Frame, Role, Session, Verb, read_frame, write_frame},
    session::{ActorSession, Lane},
};
use anyhow::{Context, Result, bail, ensure};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    net::sockopt,
    process::{Pid, PidfdFlags, pidfd_open},
};
use std::{
    fs::File,
    io::{Read, Write},
    os::{
        fd::{AsFd, OwnedFd},
        unix::{
            fs::MetadataExt,
            net::{UnixListener, UnixStream},
        },
    },
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

pub(crate) const IO_DEADLINE: Duration = Duration::from_secs(5);
/// How long the service waits for the manager-started actor's first connection.
const ACCEPT_DEADLINE: Duration = Duration::from_secs(30);
const PROC_TEXT: u64 = 64 * 1024;
const AUTH_MAGIC: &[u8; 8] = b"ARXAUTH1";
const AUTH_REQUEST: usize = 33;
const AUTH_PAYLOAD: usize = 152;
const VERB_GRANT: u8 = 1;
const PRINCIPAL_MAX: usize = 256;

/// One connected peer as the service observes it in the kernel.
pub(crate) struct Observed {
    pub(crate) facts: PeerFacts,
    pub(crate) pidfd: OwnedFd,
    pub(crate) invocation: [u8; 16],
    pub(crate) image: (u64, [u8; 16]),
}

/// Kernel observation of a connected peer; tests substitute fixture facts.
pub(crate) trait PeerProbe: Send + Sync {
    fn observe(&self, stream: &UnixStream) -> Result<Observed>;
}

fn read_bounded(path: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    File::open(path)?
        .take(PROC_TEXT + 1)
        .read_to_end(&mut out)?;
    ensure!(u64::try_from(out.len())? <= PROC_TEXT, "procfs text bound");
    Ok(out)
}

/// Field 22 of `/proc/<pid>/stat`, parsed after the last `)`.
pub(crate) fn start_ticks(stat: &str) -> Result<u64> {
    let rest = stat.rsplit_once(')').context("stat comm")?.1;
    let ticks = rest
        .split_ascii_whitespace()
        .nth(19)
        .context("stat start")?;
    let ticks: u64 = ticks.parse()?;
    ensure!(ticks != 0, "stat start");
    Ok(ticks)
}

/// The single `INVOCATION_ID` entry of a NUL-separated environment block.
pub(crate) fn environ_invocation(environ: &[u8]) -> Result<[u8; 16]> {
    let mut found = None;
    for entry in environ.split(|b| *b == 0) {
        if let Some(v) = entry.strip_prefix(b"INVOCATION_ID=") {
            ensure!(found.is_none(), "duplicate INVOCATION_ID");
            found = Some(parse_invocation(std::str::from_utf8(v)?)?);
        }
    }
    found.context("peer has no INVOCATION_ID")
}

/// Production probe over `SO_PEERCRED`, `pidfd_open` and procfs.
pub(crate) struct KernelProbe;

impl PeerProbe for KernelProbe {
    fn observe(&self, stream: &UnixStream) -> Result<Observed> {
        let cred = sockopt::socket_peercred(stream)?;
        let raw = cred.pid.as_raw_nonzero().get();
        let pid = u32::try_from(raw)?;
        let stat = |p: u32| -> Result<u64> {
            start_ticks(&String::from_utf8(read_bounded(&format!(
                "/proc/{p}/stat"
            ))?)?)
        };
        let before = stat(pid)?;
        let pidfd = pidfd_open(Pid::from_raw(raw).context("peer pid")?, PidfdFlags::empty())?;
        // The pidfd names the same process only if its start time did not change around it.
        ensure!(stat(pid)? == before, "peer pid was reused");
        let cgroup = parse_cgroup(&String::from_utf8(read_bounded(&format!(
            "/proc/{pid}/cgroup"
        ))?)?)?;
        let invocation = environ_invocation(&read_bounded(&format!("/proc/{pid}/environ"))?)?;
        let exe = std::fs::metadata(format!("/proc/{pid}/exe"))?;
        let image = (exe.dev(), u128::from(exe.ino()).to_le_bytes());
        ensure!(stat(pid)? == before, "peer exited during observation");
        Ok(Observed {
            facts: PeerFacts {
                pid,
                uid: cred.uid.as_raw(),
                gid: cred.gid.as_raw(),
                start_ticks: before,
                cgroup,
            },
            pidfd,
            invocation,
            image,
        })
    }
}

/// The service's own facts recorded into `owner-enrollment.v1`.
#[derive(Clone)]
pub(crate) struct RouteConfig {
    pub(crate) owner: (u32, u32),
    pub(crate) unit_cgroup: String,
    pub(crate) installation: [u8; 16],
    pub(crate) boot: [u8; 16],
    pub(crate) principal: String,
    pub(crate) service: RecordInvocation,
    /// Pid, user, cgroup and mount namespace identities shared by service and actor.
    pub(crate) namespaces: [[u8; 16]; 4],
    pub(crate) writer_epoch: [u8; 16],
    pub(crate) policy_generation: u64,
    pub(crate) workload_policy: [u8; 32],
    pub(crate) service_ids: (u32, u32),
}

fn random16() -> Result<[u8; 16]> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|e| anyhow::anyhow!("random: {e}"))?;
    id[0] |= 1;
    Ok(id)
}

/// The bound owner-only actor listener under the installed root.
pub(crate) struct ActorRoute {
    listener: Option<UnixListener>,
    custody: ListenerCustody,
    cfg: RouteConfig,
    probe: Arc<dyn PeerProbe>,
    clock: Arc<PairedClock>,
}

impl ActorRoute {
    pub(crate) fn bind(
        base: &Path,
        state: &Path,
        cfg: RouteConfig,
        probe: Arc<dyn PeerProbe>,
        clock: Arc<PairedClock>,
    ) -> Result<Self> {
        let custody = ListenerCustody::installed(base, state, cfg.owner)?;
        Self::bind_in(custody, cfg, probe, clock)
    }

    fn bind_in(
        mut custody: ListenerCustody,
        cfg: RouteConfig,
        probe: Arc<dyn PeerProbe>,
        clock: Arc<PairedClock>,
    ) -> Result<Self> {
        ensure!(cfg.owner.0 != 0 && cfg.owner.1 != 0, "actor route owner");
        ensure!(
            !cfg.principal.is_empty() && cfg.principal.len() <= PRINCIPAL_MAX,
            "principal"
        );
        let listener = match custody.bind() {
            Ok(listener) => listener,
            Err(error) => {
                custody
                    .retire_leaf()
                    .context("listener cleanup incomplete after bind failure")?;
                return Err(error);
            }
        };
        Ok(Self {
            listener: Some(listener),
            custody,
            cfg,
            probe,
            clock,
        })
    }

    pub(crate) fn retire(&mut self) -> Result<()> {
        drop(self.listener.take());
        self.custody.retire_leaf()
    }

    pub(crate) fn verify_enrollment(&self, session: &ActorSession) -> Result<()> {
        let enrollment = session
            .enrollment
            .as_ref()
            .context("missing published enrollment")?;
        self.custody.verify_enrollment(enrollment)
    }

    fn now(&self) -> Result<u64> {
        Ok(self.clock.sample()?.release().monotonic_ms)
    }

    /// The next connection within `within`, verified in the kernel before any byte is read.
    fn accept_verified(
        &self,
        within: Duration,
        stop: &AtomicBool,
    ) -> Result<(UnixStream, Observed)> {
        let deadline = Instant::now() + within;
        let listener = self.listener.as_ref().context("actor listener retired")?;
        let stream = loop {
            ensure!(!stop.load(Ordering::SeqCst), "TEST open cancelled");
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    ensure!(!left.is_zero(), "actor accept deadline");
                    let left = left.min(Duration::from_millis(100));
                    let slice = Timespec {
                        tv_sec: i64::try_from(left.as_secs())?,
                        tv_nsec: i64::from(left.subsec_nanos()),
                    };
                    let mut fds = [PollFd::from_borrowed_fd(listener.as_fd(), PollFlags::IN)];
                    match poll(&mut fds, Some(&slice)) {
                        Ok(_) | Err(rustix::io::Errno::INTR) => {}
                        Err(e) => return Err(std::io::Error::from(e).into()),
                    }
                }
                Err(e) => return Err(e.into()),
            }
        };
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(IO_DEADLINE))?;
        stream.set_write_timeout(Some(IO_DEADLINE))?;
        let seen = self.probe.observe(&stream)?;
        verify_actor_peer(
            &seen.facts,
            self.cfg.owner,
            &self.cfg.unit_cgroup,
            self.cfg.service.pid,
        )?;
        Ok((stream, seen))
    }

    /// A further connection of the same enrolled process (same pid, start time and invocation).
    fn accept_same(&self, seen: &Observed, what: &str, stop: &AtomicBool) -> Result<UnixStream> {
        let (stream, again) = self.accept_verified(IO_DEADLINE, stop)?;
        ensure!(
            (again.facts.pid, again.facts.start_ticks, again.invocation)
                == (seen.facts.pid, seen.facts.start_ticks, seen.invocation),
            "{what} from another process"
        );
        Ok(stream)
    }

    /// Writes a fresh preamble and accepts exactly the kernel-observed invocation's `Hello`.
    fn greet(&self, stream: &mut UnixStream, invocation: [u8; 16]) -> Result<(Session, Frame)> {
        let mut pre = [0; PREAMBLE];
        pre[..16].copy_from_slice(&random16()?);
        pre[16..32].copy_from_slice(&self.cfg.installation);
        pre[32..].copy_from_slice(&self.cfg.boot);
        stream.write_all(&pre)?;
        let mut session = Session::new(Role::Service, binding_from_preamble(&pre, invocation))?;
        let hello = read_frame(stream)?;
        session.accept(&hello, self.now()?)?;
        ensure!(
            hello.verb == Verb::Hello && hello.body.is_empty(),
            "actor did not say Hello"
        );
        Ok((session, hello))
    }

    /// Authenticates one actor and enrolls it. Any refusal before the record leaves no record
    /// and mints nothing; a refusal after it leaves no session (the record names no live one).
    pub(crate) fn accept(&self, stop: &AtomicBool) -> Result<ActorSession> {
        let (mut stream, seen) = self.accept_verified(ACCEPT_DEADLINE, stop)?;
        let (mut session, hello) = self.greet(&mut stream, seen.invocation)?;
        let record = EnrollmentRecord {
            owner: self.cfg.owner,
            peer: random16()?,
            session: random16()?,
            enrollment: random16()?,
            issuer_epoch: random16()?,
            service: self.cfg.service,
            actor: RecordInvocation {
                id: seen.invocation,
                pid: seen.facts.pid,
                start_ticks: seen.facts.start_ticks,
                image: seen.image,
            },
            namespaces: [
                self.cfg.boot,
                self.cfg.namespaces[0],
                self.cfg.namespaces[1],
                self.cfg.namespaces[2],
                self.cfg.namespaces[3],
            ],
            policy_generation: self.cfg.policy_generation,
            workload_policy: self.cfg.workload_policy,
            writer_epoch: self.cfg.writer_epoch,
            service_ids: self.cfg.service_ids,
        };
        let encoded = record.encode()?;
        ensure!(self.cfg.writer_epoch != [0; 16], "missing P1 writer epoch");
        ensure!(!stop.load(Ordering::SeqCst), "TEST open cancelled");
        let enrollment = self.custody.publish(&encoded)?;
        let epoch = u64::from_le_bytes(random16()?[..8].try_into()?) | 1;
        let mut body = epoch.to_le_bytes().to_vec();
        body.extend_from_slice(&self.cfg.installation);
        body.extend_from_slice(self.cfg.principal.as_bytes());
        let enrolled = session.next(
            Verb::Enrolled,
            hello.scope,
            hello.deadline_mono_ms,
            body.clone(),
        )?;
        write_frame(&mut stream, &enrolled)?;
        let authority = self.accept_same(&seen, "authority channel", stop)?;
        let mut control = self.accept_same(&seen, "control lane", stop)?;
        let (mut lane, hello) = self.greet(&mut control, seen.invocation)?;
        let again = lane.next(Verb::Enrolled, hello.scope, hello.deadline_mono_ms, body)?;
        ensure!(!stop.load(Ordering::SeqCst), "TEST open cancelled");
        self.custody.verify_enrollment(&enrollment)?;
        write_frame(&mut control, &again)?;
        let authority = AuthorityLane::start(authority, grant_payload(&record))?;
        stream.set_read_timeout(None)?;
        let mut session = ActorSession::assemble(
            Lane::new(stream, session),
            Lane::new(control, lane),
            seen.pidfd,
            Arc::clone(&self.clock),
            (epoch, seen.invocation, seen.facts.pid),
        );
        session.enrollment = Some(enrollment);
        session.authority = Some(authority);
        self.verify_enrollment(&session)?;
        Ok(session)
    }
}

impl Drop for ActorRoute {
    fn drop(&mut self) {
        if self.retire().is_err() {
            eprintln!("arxd: installed TEST listener cleanup incomplete");
        }
    }
}

/// The `ARXAUTH1` grant payload: epochs, invocations, owner tags, policy generation and the
/// workload policy, exactly as recorded.
fn grant_payload(r: &EnrollmentRecord) -> [u8; AUTH_PAYLOAD] {
    let mut p = [0; AUTH_PAYLOAD];
    let ids = [
        r.enrollment,
        r.issuer_epoch,
        r.writer_epoch,
        r.service.id,
        r.actor.id,
        r.peer,
        r.session,
    ];
    for (i, id) in ids.iter().enumerate() {
        p[i * 16..i * 16 + 16].copy_from_slice(id);
    }
    p[112..120].copy_from_slice(&r.policy_generation.to_le_bytes());
    p[120..].copy_from_slice(&r.workload_policy);
    p
}

/// Serves `ARXAUTH1` on the dedicated authority channel. Child bindings need the service's guest
/// ledger attempt bindings, which F-3f composes (declared in its scope); until then every child
/// verb (2) closes the channel and the actor refuses the child.
pub(super) struct AuthorityLane {
    endpoint: UnixStream,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl AuthorityLane {
    fn start(mut stream: UnixStream, grant: [u8; AUTH_PAYLOAD]) -> Result<Self> {
        stream.set_read_timeout(None)?;
        let endpoint = stream.try_clone()?;
        let worker = std::thread::Builder::new()
            .name("arx-actor-authority".into())
            .spawn(move || {
                let mut request = [0; AUTH_REQUEST];
                while stream.read_exact(&mut request).is_ok() {
                    let (verb, arg) = (request[0], &request[17..]);
                    // The child verb (no registered child binding yet), an unknown verb or an
                    // unregistered attempt closes the channel: the actor refuses.
                    let payload =
                        (verb == VERB_GRANT && arg.iter().all(|b| *b == 0)).then_some(grant);
                    let Some(payload) = payload else { return };
                    let mut reply = Vec::with_capacity(8 + 1 + 16 + AUTH_PAYLOAD);
                    reply.extend_from_slice(AUTH_MAGIC);
                    reply.push(verb);
                    reply.extend_from_slice(&request[1..17]);
                    reply.extend_from_slice(&payload);
                    if stream.write_all(&reply).is_err() {
                        return;
                    }
                }
            })?;
        Ok(Self {
            endpoint,
            worker: Some(worker),
        })
    }

    pub(super) fn shutdown(&self) {
        let _ = self.endpoint.shutdown(std::net::Shutdown::Both);
    }
}

impl Drop for AuthorityLane {
    fn drop(&mut self) {
        self.shutdown();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// The actor's view of `Enrolled`: grant epoch, installation and principal.
pub(crate) fn decode_enrolled(body: &[u8]) -> Result<(u64, [u8; 16], String)> {
    ensure!(
        body.len() > 24 && body.len() <= 24 + PRINCIPAL_MAX,
        "Enrolled body"
    );
    let epoch = u64::from_le_bytes(body[..8].try_into()?);
    let installation: [u8; 16] = body[8..24].try_into()?;
    let principal = std::str::from_utf8(&body[24..])?.to_owned();
    if epoch == 0 || installation == [0; 16] {
        bail!("Enrolled body identities");
    }
    Ok((epoch, installation, principal))
}

#[cfg(test)]
#[path = "tests/authority.rs"]
mod tests;
