//! Live service–actor authority (F-3 §2, alignment §4.5): the service end of the authenticated
//! private actor route. The service binds `runtime/actor.sock` (owner-only), and for each actor
//! connection verifies, before reading a byte, the `SO_PEERCRED` owner ids, a pidfd opened for
//! that pid, its start time on both sides of the pidfd open, its single cgroup v2 path inside
//! the actor unit, and its `INVOCATION_ID`. The session binding carries that kernel-observed
//! invocation, so a `Hello` from any other invocation (a forged actor or a CLI process) fails
//! `Session::accept` and nothing is minted: no enrollment record, no epoch, no grant. Only then
//! is `owner-enrollment.v1` (0400, 364 bytes) written atomically and `Enrolled` sent. The second
//! connection from the same live process becomes the dedicated `ARXAUTH1` authority channel.
#![forbid(unsafe_code)]

use super::{
    actor::{
        EnrollmentRecord, PREAMBLE, PeerFacts, RecordInvocation, binding_from_preamble,
        native::{prepare_installed_root, publish_enrollment},
        parse_cgroup, parse_invocation, verify_actor_peer,
    },
    clock::PairedClock,
    grants::{GrantRegistry, RevokeAck, RevokeOutcome},
    protocol::{Frame, Role, Scope, Session, Verb, read_frame, write_frame},
};
use crate::vm::linux_installed::{ActorRpc, JournalServer};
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
            fs::{MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

const IO_DEADLINE: Duration = Duration::from_secs(5);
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
    listener: UnixListener,
    root: PathBuf,
    cfg: RouteConfig,
    probe: Arc<dyn PeerProbe>,
    clock: Arc<PairedClock>,
}

impl ActorRoute {
    /// Lays out `<base>/installed` and binds `runtime/actor.sock` (0600, owned by the owner).
    pub(crate) fn bind(
        base: &Path,
        cfg: RouteConfig,
        probe: Arc<dyn PeerProbe>,
        clock: Arc<PairedClock>,
    ) -> Result<Self> {
        ensure!(cfg.owner.0 != 0 && cfg.owner.1 != 0, "actor route owner");
        ensure!(
            !cfg.principal.is_empty() && cfg.principal.len() <= PRINCIPAL_MAX,
            "principal"
        );
        let root = prepare_installed_root(base, cfg.owner)?;
        let path = root.join("runtime").join("actor.sock");
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        if rustix::process::geteuid().is_root() {
            std::os::unix::fs::chown(&path, Some(cfg.owner.0), Some(cfg.owner.1))?;
        }
        Ok(Self {
            listener,
            root,
            cfg,
            probe,
            clock,
        })
    }

    fn now(&self) -> Result<u64> {
        Ok(self.clock.sample()?.release().monotonic_ms)
    }

    fn accept_verified(&self) -> Result<(UnixStream, Observed)> {
        let (stream, _) = self.listener.accept()?;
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

    /// Authenticates one actor and enrolls it. Any refusal leaves no record and mints nothing.
    pub(crate) fn accept(&self) -> Result<ActorSession> {
        let (mut stream, seen) = self.accept_verified()?;
        let challenge = random16()?;
        let mut pre = [0; PREAMBLE];
        pre[..16].copy_from_slice(&challenge);
        pre[16..32].copy_from_slice(&self.cfg.installation);
        pre[32..].copy_from_slice(&self.cfg.boot);
        stream.write_all(&pre)?;
        let mut session =
            Session::new(Role::Service, binding_from_preamble(&pre, seen.invocation))?;
        let hello = read_frame(&mut stream)?;
        session.accept(&hello, self.now()?)?;
        ensure!(
            hello.verb == Verb::Hello && hello.body.is_empty(),
            "actor did not say Hello"
        );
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
        publish_enrollment(&self.root, &encoded)?;
        let epoch = u64::from_le_bytes(random16()?[..8].try_into()?) | 1;
        let mut body = epoch.to_le_bytes().to_vec();
        body.extend_from_slice(&self.cfg.installation);
        body.extend_from_slice(self.cfg.principal.as_bytes());
        let enrolled = session.next(Verb::Enrolled, hello.scope, hello.deadline_mono_ms, body)?;
        write_frame(&mut stream, &enrolled)?;
        let (authority, again) = self.accept_verified()?;
        ensure!(
            (again.facts.pid, again.facts.start_ticks, again.invocation)
                == (seen.facts.pid, seen.facts.start_ticks, seen.invocation),
            "authority channel from another process"
        );
        spawn_authority(authority, grant_payload(&record))?;
        stream.set_read_timeout(None)?;
        Ok(ActorSession {
            io: Mutex::new((stream, session)),
            pidfd: seen.pidfd,
            failed: AtomicBool::new(false),
            clock: Arc::clone(&self.clock),
            epoch,
            invocation: seen.invocation,
        })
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

/// Serves `ARXAUTH1` on the dedicated authority channel. Child bindings come from the service's
/// guest journal producers (F-3e); until then every child verb (2) closes the channel and the
/// actor refuses the child.
fn spawn_authority(mut stream: UnixStream, grant: [u8; AUTH_PAYLOAD]) -> Result<()> {
    stream.set_read_timeout(None)?;
    std::thread::Builder::new()
        .name("arx-actor-authority".into())
        .spawn(move || {
            let mut request = [0; AUTH_REQUEST];
            while stream.read_exact(&mut request).is_ok() {
                let (verb, arg) = (request[0], &request[17..]);
                // The child verb (no registered child binding yet), an unknown verb or an
                // unregistered attempt closes the channel: the actor refuses.
                let payload = (verb == VERB_GRANT && arg.iter().all(|b| *b == 0)).then_some(grant);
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
    Ok(())
}

/// The service end of one enrolled actor session.
pub(crate) struct ActorSession {
    io: Mutex<(UnixStream, Session)>,
    pidfd: OwnedFd,
    failed: AtomicBool,
    clock: Arc<PairedClock>,
    epoch: u64,
    invocation: [u8; 16],
}

impl ActorSession {
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }

    pub(crate) fn invocation(&self) -> [u8; 16] {
        self.invocation
    }

    fn exchange(
        &self,
        verb: Verb,
        scope: Scope,
        body: Vec<u8>,
        timeout: Duration,
        journal: Option<&dyn JournalServer>,
    ) -> Result<Frame> {
        ensure!(self.alive(), "actor session lost");
        let mut io = self.io.lock().unwrap_or_else(PoisonError::into_inner);
        let (stream, session) = &mut *io;
        let now = self.clock.sample()?.release().monotonic_ms;
        let deadline = now
            .checked_add(u64::try_from(timeout.as_millis())?)
            .context("deadline")?;
        write_frame(stream, &session.next(verb, scope, deadline, body)?)?;
        stream.set_read_timeout(Some(timeout))?;
        loop {
            let frame = read_frame(stream)?;
            session.accept(&frame, self.clock.sample()?.release().monotonic_ms)?;
            if frame.verb != Verb::Journal {
                return Ok(frame);
            }
            let answer = journal.map_or_else(Vec::new, |j| j.serve(&frame.scope, &frame.body));
            let reply = session.next(
                Verb::JournalReply,
                frame.scope,
                frame.deadline_mono_ms,
                answer,
            )?;
            write_frame(stream, &reply)?;
        }
    }

    /// `Revoke(epoch)` and accounting of the actor's ACK; no ACK leaves the charges unconfirmed.
    pub(crate) fn revoke(&self, registry: &GrantRegistry) -> RevokeOutcome {
        registry.close();
        let ack = self
            .call(
                Verb::Revoke,
                Scope::default(),
                self.epoch.to_le_bytes().to_vec(),
                IO_DEADLINE,
                None,
            )
            .ok()
            .filter(|(verb, _)| *verb == Verb::RevokeAck)
            .and_then(|(_, body)| RevokeAck::decode(&body))
            .filter(|ack| ack.epoch == self.epoch);
        match ack {
            Some(ack) => registry.accept_ack(&ack),
            None => registry.accept_ack(&RevokeAck {
                epoch: 0,
                effects: Vec::new(),
            }),
        }
    }
}

impl ActorRpc for ActorSession {
    fn call(
        &self,
        verb: Verb,
        scope: Scope,
        body: Vec<u8>,
        timeout: Duration,
        journal: Option<&dyn JournalServer>,
    ) -> Result<(Verb, Vec<u8>)> {
        match self.exchange(verb, scope, body, timeout, journal) {
            Ok(frame) => Ok((frame.verb, frame.body)),
            Err(e) => {
                self.failed.store(true, Ordering::SeqCst);
                Err(e)
            }
        }
    }

    fn alive(&self) -> bool {
        if self.failed.load(Ordering::SeqCst) {
            return false;
        }
        let mut fds = [PollFd::from_borrowed_fd(self.pidfd.as_fd(), PollFlags::IN)];
        poll(&mut fds, Some(&Timespec::default())).is_ok_and(|n| n == 0)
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
