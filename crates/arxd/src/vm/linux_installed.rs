//! Installed Linux TEST actor route (F-3 §2, alignment §2): the service-side proxies and the
//! actor-side request dispatcher over the authenticated private `SOCK_STREAM` session.
//!
//! The service owns the release, qualifier and guest journals; the manager-started owner actor
//! owns the original children, their waits, leaves and QMP/guest streams. Only typed role
//! messages cross: bounded bodies interpreted per verb, opaque attempt-scoped handle slots
//! for qualifier objects, wire grants, and closure **reports** that the service re-seals against
//! its own observations. No owning proof, original wait, `Instant`, permit, DB handle or
//! executable name is representable on the wire.
//!
//! [`ActorChannel`] is the actor's single reader of the request lane. While one service request
//! is being served, its proxies can send nested journal, producer and media requests (with the
//! descriptor role that exact call needs) on the same stream; outside a served request a nested
//! request refuses without touching the stream. Grants, `Revoke` and guest-link polls use the
//! separate control lane ([`ControlLane`]) so they never wait behind a guest operation.
#![forbid(unsafe_code)]

mod catalog;
mod guest;
mod journal;
mod kernel;
mod lane;
mod leaves;
mod producers;
mod qualifier;

#[cfg(test)]
pub(crate) use catalog::GoldenCatalog;
pub(crate) use catalog::{CatalogBinding, GoldenPublication};
pub(crate) use guest::{ActorBackendProxy, GrantIssuer, StorageSettlement};
#[cfg(test)]
pub(crate) use guest::{UnissuedGrants, UnsettledStorage};
pub(in crate::vm) use journal::WriterGrants;
pub(crate) use journal::{
    Export, GuestInputs, GuestProfile, LedgerView, LiveAuthorization, LocalCancel, ServiceLedger,
    open_server as guest_journal_server, run_publisher,
};
#[cfg(test)]
pub(crate) use journal::{
    ScriptedDispose, composed_server, composed_server_with, dispose_through_records,
};
pub(in crate::vm) use kernel::{ActorCgroup, read_at, status_field};
pub(crate) use lane::{ControlLane, recv_frame, send_frame};
pub(crate) use leaves::LeafRegistry;
pub(in crate::vm) use qualifier::{
    ActivePlan, AnchorRoute, AnchorStep, AssetReply, AssetRequest, Peer, QualifierCustody,
    QualifierTurnoverGuard, RunBinding, StepAnswer, StepRequest, enrolled_distribution,
    proven_teardown,
};
pub(crate) use qualifier::{
    QualifierHandle, QualifierInputs, Recovery, qualify_installed, record_proven_teardown,
    recover_installed, step_scope,
};

use crate::{
    mcp::vm::linux_test_run::BootIdentity,
    service::linux_test_installed::{
        clock::PairedClock,
        peer::{OperationContext, wire::PeerStream},
        protocol::{Frame, Scope, Session, Verb, read_frame, write_frame},
    },
    vm::{
        linux_test_admission::owner_custody::InstalledIssuer,
        linux_test_live::native::{EffectKind, EffectReport, PublicEffects},
    },
};
use anyhow::{Result, bail, ensure};
#[cfg(test)]
pub(in crate::vm) use journal::issue_probe_receipt;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::{
    collections::HashMap,
    ffi::CString,
    io,
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::net::UnixStream,
    },
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::watch;

/// Deadline of one nested journal exchange and of the revoke drain wait.
const NESTED: Duration = Duration::from_secs(5);
const REVOKE_WAIT: Duration = Duration::from_secs(2);
/// Idle poll slice of the actor's request loop (the stream lock is free between slices).
const IDLE_POLL_MS: i64 = 250;

/// Only the installed lane can supply a profile returned by the authenticated
/// service. A plain string from another VM caller cannot select a distribution.
pub(in crate::vm) struct ServiceProfile(String);

impl ServiceProfile {
    pub(in crate::vm) fn name(&self) -> &str {
        &self.0
    }
}

/// Service-side request channel to the one authenticated actor session.
pub(crate) trait ActorRpc: Send + Sync {
    /// One request and its reply. Nested actor requests that arrive before the
    /// reply are answered by `journal`, or refused when it is `None`.
    fn call(
        &self,
        verb: Verb,
        scope: Scope,
        body: Vec<u8>,
        timeout: Duration,
        journal: Option<&dyn JournalServer>,
    ) -> Result<(Verb, Vec<u8>)>;
    /// One request and its reply on the control lane (`Grant`, `Revoke`, `Reconcile`), which
    /// never waits behind an in-flight `call`.
    fn control(
        &self,
        verb: Verb,
        scope: Scope,
        body: Vec<u8>,
        timeout: Duration,
    ) -> Result<(Verb, Vec<u8>)>;
    /// The original actor process is alive and the session has not failed.
    fn alive(&self) -> bool;
    /// The live actor peer's registration `launch_id` and generation (ADR 0100 X06 contract 4
    /// issuance evidence); `None` without a published registration.
    fn peer(&self) -> Option<([u8; 16], u64)> {
        None
    }
    /// An ADR 0100 X06 contract 6 actor-loss trigger holds: the actor is gone or the session
    /// failed, or its generation was revoked (`Acknowledged` included).
    fn lost(&self) -> bool {
        !self.alive()
    }
    /// The contract 6 teardown through the supervisor's existing retirement. `Ok` only when it
    /// proved the reap and recursive `populated 0` of the actor subtree; until then the
    /// attempt stays charged and TEST stays closed.
    fn contain_loss(&self) -> Result<()> {
        bail!("no actor containment authority")
    }
}

/// Service side of nested actor journal requests; always answers with a bounded body. `fds`
/// are the descriptors that arrived with the request; the server decides whether that exact
/// call may carry them and refuses otherwise.
pub(crate) trait JournalServer: Send + Sync {
    /// An enclosing run may expire even while waiting for the request lane.
    fn run_cutoff(&self) -> Option<std::time::Instant> {
        None
    }

    /// Nested evidence requests have no inbound rights. The service's original guest call
    /// supplies the target, including the entire offline identity for disposal.
    fn evidence(
        &self,
        _outer: &Frame,
        _request: &Frame,
        _cutoff: std::time::Instant,
        _deliver: &mut dyn FnMut(Vec<u8>, Vec<OwnedFd>),
    ) {
    }

    /// `scope` is the nested frame's scope, already bound to the outer request, and `cutoff`
    /// its deadline, never later than the outer request's (ADR 0101 A.5).
    fn serve(
        &self,
        scope: &Scope,
        cutoff: std::time::Instant,
        body: &[u8],
        fds: Vec<OwnedFd>,
    ) -> Vec<u8>;
}

/// Actor-side guest link state per boot: the receiver of the backend's monitored guest stream.
pub(super) type GuestLinks = Arc<Mutex<HashMap<BootIdentity, watch::Receiver<()>>>>;

/// Writes the one-use bootstrap handoff for a child end's `SO_COOKIE` (actor side).
pub(crate) trait BootstrapStager: Send + Sync {
    /// `role_argv` is the reviewed role plan's argv; the staged argv must equal it exactly.
    fn stage(&self, cookie: u64, record: &[u8], argv: &[CString], role_argv: &[&str])
    -> Result<()>;
}

/// The actor's own facts, gathered by the pre-Tokio entry before any session.
pub(crate) struct ActorEnv {
    pub(crate) invocation: [u8; 16],
    pub(crate) installation: [u8; 16],
    pub(crate) principal: String,
    pub(crate) clock: Arc<PairedClock>,
    pub(crate) stager: Arc<dyn BootstrapStager>,
}

struct Io {
    stream: PeerStream,
    session: Session,
}

/// The actor's end of the authenticated session: one reader, nested requests only while a
/// service request is being served.
#[derive(Clone)]
pub(crate) struct ActorChannel {
    io: Arc<Mutex<Io>>,
    watch: Arc<OwnedFd>,
    serving: Arc<AtomicBool>,
    /// The served request's own scope and deadline: the local registered session state every
    /// nested journal request is bound to (ADR 0101 A.5).
    served: Arc<Mutex<Option<(Scope, u64)>>>,
    clock: Arc<PairedClock>,
}

impl ActorChannel {
    pub(crate) fn new(
        stream: PeerStream,
        session: Session,
        clock: Arc<PairedClock>,
    ) -> Result<Self> {
        let watch = Arc::new(OwnedFd::from(stream.get_ref().try_clone()?));
        Ok(Self {
            io: Arc::new(Mutex::new(Io { stream, session })),
            watch,
            serving: Arc::default(),
            served: Arc::default(),
            clock,
        })
    }

    fn io(&self) -> std::sync::MutexGuard<'_, Io> {
        self.io.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn now(&self) -> Result<u64> {
        Ok(self.clock.sample()?.release().monotonic_ms)
    }

    /// Blocks until the next service request arrives (`None` on a clean EOF). Readiness is
    /// polled on a duplicate descriptor, so the stream lock is only taken to read the frame.
    pub(crate) fn next_request(&self) -> Result<Option<Frame>> {
        let slice = Timespec {
            tv_sec: 0,
            tv_nsec: IDLE_POLL_MS * 1_000_000,
        };
        loop {
            let mut fds = [PollFd::from_borrowed_fd(self.watch.as_fd(), PollFlags::IN)];
            if poll(&mut fds, Some(&slice))? == 0 {
                continue;
            }
            let mut io = self.io();
            let frame = match read_frame(&mut io.stream) {
                Ok(frame) => frame,
                Err(e) if is_eof(&e) => return Ok(None),
                Err(e) => return Err(e),
            };
            let now = self.now()?;
            io.session.accept(&frame, now)?;
            *self.served.lock().unwrap_or_else(PoisonError::into_inner) =
                Some((frame.scope, frame.deadline_mono_ms));
            self.serving.store(true, Ordering::SeqCst);
            return Ok(Some(frame));
        }
    }
    /// Answers the request being served and ends nested-request eligibility.
    pub(crate) fn reply(&self, request: &Frame, verb: Verb, body: Vec<u8>) -> Result<()> {
        let mut io = self.io();
        self.serving.store(false, Ordering::SeqCst);
        *self.served.lock().unwrap_or_else(PoisonError::into_inner) = None;
        let reply = io
            .session
            .next(verb, request.scope, request.deadline_mono_ms, body)?;
        write_frame(&mut io.stream, &reply)
    }

    /// One nested `Journal` request while a service request is served; `fds` ride on it.
    ///
    /// The frame repeats the served request's own scope (never a fabricated one); a
    /// transition carries its target revision as the expected revision. Its deadline is the
    /// earliest of `NESTED`, the served request's deadline and the cutoff of the operation
    /// entered on this thread (ADR 0101 A.5: a nested exchange never outlives the operation
    /// that issued it); the stream's own bound is restored afterwards, and the reply must echo
    /// that scope and deadline in time.
    pub(crate) fn journal(
        &self,
        revision: Option<u64>,
        body: Vec<u8>,
        fds: &[BorrowedFd<'_>],
    ) -> Result<Vec<u8>> {
        self.nested((Verb::Journal, Verb::JournalReply), revision, body, fds, 0)
            .map(|r| r.0)
    }

    /// The qualifier provider's one nested asset request (ADR 0100 X06 contract 0): the reply
    /// must carry exactly three descriptors, QEMU, SeaBIOS and bootstrap. An empty refusal, or
    /// any other count, is an error.
    pub(in crate::vm) fn qualifier_media(&self, body: Vec<u8>) -> Result<(Vec<u8>, Vec<OwnedFd>)> {
        self.nested((Verb::Media, Verb::MediaReply), None, body, &[], 3)
    }

    fn nested(
        &self,
        verbs: (Verb, Verb),
        revision: Option<u64>,
        body: Vec<u8>,
        fds: &[BorrowedFd<'_>],
        count: usize,
    ) -> Result<(Vec<u8>, Vec<OwnedFd>)> {
        ensure!(
            self.serving.load(Ordering::SeqCst),
            "journal outside a served request"
        );
        let mut io = self.io();
        let (served, outer) = (*self.served.lock().unwrap_or_else(PoisonError::into_inner))
            .ok_or_else(|| anyhow::anyhow!("journal outside a served request"))?;
        let scope = Scope {
            expected_revision: revision.unwrap_or(served.expected_revision),
            ..served
        };
        let operation = OperationContext::current();
        ensure!(
            verbs.0 == Verb::Journal
                || (scope.writer_generation == 1 && scope.expected_revision == 1),
            "invalid producer scope"
        );
        let now = self.now()?;
        ensure!(now < outer, "served request expired");
        let mut limit = NESTED;
        if let Some(op) = &operation {
            let at = std::time::Instant::now();
            ensure!(op.check(at).is_ok(), "journal outside its live operation");
            limit = limit.min(op.cutoff().saturating_duration_since(at));
        }
        let deadline = now
            .checked_add(u64::try_from(limit.as_millis())?)
            .ok_or_else(|| anyhow::anyhow!("journal deadline overflow"))?
            .min(outer);
        ensure!(now < deadline, "journal cutoff passed");
        let request = io.session.next(verbs.0, scope, deadline, body)?;
        let previous = io.stream.until();
        let bound = std::time::Instant::now() + Duration::from_millis(deadline - now);
        io.stream
            .set_until(Some(previous.map_or(bound, |p| p.min(bound))));
        let reply =
            lane::send_frame(&io.stream, &request, fds).and_then(|()| recv_frame(&mut io.stream));
        io.stream.set_until(previous);
        let (reply, carried) = reply?;
        let now = self.now()?;
        ensure!(now < deadline, "journal reply after its cutoff");
        io.session.accept(&reply, now)?;
        ensure!(
            reply.verb == verbs.1
                && carried.len() == count
                && reply.scope == scope
                && reply.deadline_mono_ms == deadline,
            "unexpected journal reply"
        );
        Ok((reply.body, carried))
    }
}

fn is_eof(e: &anyhow::Error) -> bool {
    e.downcast_ref::<io::Error>()
        .is_some_and(|e| e.kind() == io::ErrorKind::UnexpectedEof)
}

/// The actor's opened issuer, before any guest custody or dispatch exists.
pub(crate) struct OpenIssuer(Arc<InstalledIssuer>);

/// Opens the actor's issuer over the request and dedicated authority sockets (D2-2 C3:
/// split from [`ActorDispatcher::open`] so it runs inside a bounded enrollment-only
/// operation context and before the `issuer-ready` join).
///
/// # Errors
///
/// The issuer refused.
pub(crate) fn open_issuer(request: &UnixStream, authority: &UnixStream) -> Result<OpenIssuer> {
    InstalledIssuer::open_installed(request, authority)
        .map(|issuer| OpenIssuer(Arc::new(issuer)))
        .map_err(|r| anyhow::anyhow!("actor issuer refused: {r:?}"))
}

impl OpenIssuer {
    /// The actor's `issuer-ready` comparison (D2-2 C5), inside VM visibility: a fresh scope
    /// attestation (the anchored enrollment record against the live grant and both live
    /// processes) must name exactly record 10's enrollment, issuer and P1 writer epochs and
    /// both role IDs and births. Only the verdict leaves; the scope is never exported. Runs
    /// under the caller's enrollment-only operation context.
    ///
    /// # Errors
    ///
    /// The issuer refused or any identity differs.
    pub(crate) fn confirm_ready(
        &self,
        bound: &crate::service::launch::issuer_ready::Bound,
    ) -> Result<()> {
        let scope = self
            .0
            .scope()
            .map_err(|r| anyhow::anyhow!("issuer scope refused: {r:?}"))?
            .identity();
        let s = &bound.session;
        ensure!(
            scope.enrollment == s.enrollment
                && scope.issuer_epoch == s.issuer_epoch
                && scope.writer_epoch == s.writer_epoch
                && (scope.service.id, scope.service.process) == (s.service.id, s.service.birth)
                && (scope.actor.id, scope.actor.process) == (s.actor.id, s.actor.birth),
            "issuer scope differs from record 10"
        );
        Ok(())
    }
}

/// Actor-side dispatcher: one per authenticated session.
pub(crate) struct ActorDispatcher {
    channel: ActorChannel,
    guest: guest::ActorGuest,
    qualifier: qualifier::ActorQualifierBridge,
}

impl ActorDispatcher {
    /// Opens the actor's issuer over the request and dedicated authority sockets, then the
    /// guest custody and qualifier host, and starts the control lane's own reader thread.
    /// `epoch` is the service's grant epoch from `Enrolled`.
    pub(crate) fn open(
        channel: ActorChannel,
        control: ControlLane,
        issuer: OpenIssuer,
        env: &ActorEnv,
        epoch: u64,
        runtime: &tokio::runtime::Runtime,
    ) -> Result<Self> {
        let OpenIssuer(issuer) = issuer;
        let clock = env.clock.clone();
        let effects = PublicEffects::new(epoch, move || {
            clock
                .sample()
                .map(|s| s.release().monotonic_ms)
                .map_err(io::Error::other)
        })
        .ok_or_else(|| anyhow::anyhow!("grant epoch"))?;
        let cgroup = ActorCgroup::open().ok().map(Arc::new);
        let links = GuestLinks::default();
        let _guard = runtime.enter();
        let guest = guest::ActorGuest::open(
            issuer.clone(),
            channel.clone(),
            env,
            (effects.clone(), Arc::clone(&links), cgroup.clone()),
        )?;
        let qualifier = qualifier::ActorQualifierBridge::open(
            issuer,
            env,
            runtime.handle(),
            cgroup,
            channel.clone(),
        );
        std::thread::Builder::new()
            .name("arx-actor-control".into())
            .spawn(move || control.serve(&effects, &links))?;
        Ok(Self {
            channel,
            guest,
            qualifier,
        })
    }

    /// Serves requests until the service closes the session.
    pub(crate) fn serve(mut self, runtime: &tokio::runtime::Runtime) -> Result<()> {
        while let Some(frame) = self.channel.next_request()? {
            let (verb, body) = self.handle(&frame, runtime);
            self.channel.reply(&frame, verb, body)?;
        }
        Ok(())
    }

    fn handle(&mut self, frame: &Frame, runtime: &tokio::runtime::Runtime) -> (Verb, Vec<u8>) {
        let outcome = match frame.verb {
            Verb::QualifierStep => self.qualifier.handle(frame, runtime),
            Verb::GuestStart
            | Verb::GuestReady
            | Verb::GuestStop
            | Verb::GuestForce
            | Verb::GuestRecover
            | Verb::GuestDispose => self.guest.handle(frame, runtime),
            _ => None,
        };
        outcome.unwrap_or((Verb::Refused, Vec::new()))
    }
}

/// `Revoke(epoch)`: refuse later polls, drain in-flight writes, report each held grant.
fn revoke(effects: &PublicEffects, body: &[u8]) -> Option<(Verb, Vec<u8>)> {
    let epoch = u64::from_le_bytes(body.try_into().ok()?);
    let reports = effects.revoke(epoch, REVOKE_WAIT)?;
    Some((Verb::RevokeAck, encode_ack(epoch, &reports)?))
}

/// The strict ACK wire form the service's `RevokeAck::decode` accepts.
fn encode_ack(epoch: u64, reports: &[([u8; 16], EffectReport)]) -> Option<Vec<u8>> {
    let mut out = epoch.to_le_bytes().to_vec();
    out.extend_from_slice(&u16::try_from(reports.len()).ok()?.to_le_bytes());
    for (id, report) in reports {
        out.extend_from_slice(id);
        out.push(match report {
            EffectReport::Delivered => 1,
            EffectReport::Uncertain => 2,
        });
    }
    Some(out)
}

/// Maps a wire grant kind byte onto the actor fence kind; anything else refuses.
fn effect_kind(code: u8) -> Result<EffectKind> {
    match code {
        2 => Ok(EffectKind::Start),
        3 => Ok(EffectKind::Stop),
        _ => bail!("grant kind"),
    }
}

#[cfg(test)]
pub(crate) fn peer_reaped(registration: [u8; 16], generation: u64) -> bool {
    proven_teardown(Peer {
        registration,
        generation,
    })
}

#[cfg(test)]
pub(crate) use qualifier::with_peer_charge;
#[cfg(test)]
pub(in crate::vm) use qualifier::{drive_native_observer, late_terminal};

#[cfg(test)]
mod tests;
