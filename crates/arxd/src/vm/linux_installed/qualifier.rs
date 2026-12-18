//! Qualifier route (alignment §4.9): the service runs `Supervisor<RemoteQualifierHost, J>` with
//! its own `JournalAuthority`; [`RemoteQualifierHost`] maps each host method onto one
//! `QualifierStep` exchange with the actor's [`OpaqueHost`]. Assets, leaves and children are
//! opaque, non-cloneable slot references the actor validates against its host session; a stale
//! or foreign slot refuses with no effect. Deadlines cross as remaining milliseconds with an
//! exact token, never as an `Instant`, and a worker report's completion time is the service's
//! own receipt time. The qualifier path never sends guest Resume. Every transport failure maps
//! to the conservative answer (unknown, lost, not ready, or foreign membership) and starts the
//! actor-loss teardown.
//!
//! ADR 0100 X06 addendum: every step names its attempt and the actor serves it inside an
//! entered operation context (contract 2); every step and journal commit runs under the run's
//! writer turnover guard (contract 3); nested `permit`, `reconcile` and `release` requests use
//! `Journal` and the asset answer uses `Media` (contracts 0 and 4); the actor drives its
//! runtime around observer steps (contract 5). Every path here is **unverified on real
//! hardware**.
#![forbid(unsafe_code)]

use super::kernel::ActorCgroup;
use super::{ActorChannel, ActorEnv, ActorRpc, JournalServer, NESTED, ServiceProfile};
use crate::{
    service::linux_test_installed::{
        clock::PairedClock,
        peer::{OperationContext, use_time},
        protocol::{Frame, Scope as WireScope, Verb},
    },
    vm::{
        linux_kvm_paused::native::{
            ActorQualifier, InstalledQualifier, NativeQualifierHost, OpaqueHost, Ref,
            open_installed,
        },
        linux_kvm_worker::{
            AttemptId, Digest, Disposition, Error, ExecIdentity, GoDelivery, JournalAuthority,
            Kill, LeafBinding, LeafCreation, LeafKey, LeafOccupancy, Limits, Plan, ProcessKey,
            ProcessState, Ready, Reap, Receipt, Scope, Spawn, Supervisor, SupervisorQualifierHost,
            Token, Wait, WorkerBinding, WorkerPoll, WorkerReport,
        },
        linux_test_admission::owner_custody::InstalledIssuer,
        qemu_distribution::EnrolledLinuxDistribution,
        qmp::ChannelError,
    },
};
use anyhow::{anyhow, ensure};
use serde::{Deserialize, Serialize};
use std::{
    any::Any,
    collections::HashMap,
    os::fd::OwnedFd,
    path::Path,
    sync::{Arc, Mutex, PoisonError},
    task::Poll,
    time::Duration,
};
use tokio::time::Instant;

type Slot = (Token, u64);
/// A coded outcome with the minted slot (and leaf key) it carries, if any.
type Coded = (u8, Option<(Slot, Option<LeafKey>)>);
const STEP_POLL: Duration = Duration::from_millis(20);
/// One runtime slice: every step starts with one, and `Close` drives them until its
/// observers finish (contract 5).
const SLICE: Duration = Duration::from_millis(1);
/// Bound of the actor's deadline cache (one entry per attempt).
const DEADLINES_MAX: usize = 8;

/// One step deadline: the remaining budget, and an exact token for the service's `Instant`.
/// `Clone`, `Go` and `Qmp` carry the attempt's one deadline; the actor maps the token it saw at
/// `Clone` to one `Instant`, so `Go` and `Qmp` meet exactly that cutoff.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Deadline {
    token: u64,
    ms: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum QCall {
    Attest,
    Pin(Plan),
    Create(Scope, String, Limits),
    Bind(Scope, String, Option<LeafKey>),
    Clone(Slot, Slot, WorkerBinding, Deadline),
    Identify(Slot),
    ReadReady(Slot),
    WorkerAlive(WorkerBinding),
    Go(Slot, WorkerBinding, Deadline),
    Exec(Slot),
    Qmp(Slot, WorkerBinding, Deadline),
    Report(WorkerBinding),
    Close(WorkerBinding, Option<Slot>),
    Kill(Slot, ProcessKey),
    Foreign(Slot),
    ReadyForStart,
    Retire(AttemptId),
    Reap(Slot),
    Populated(Slot, bool),
    Classify(Scope, ProcessKey),
    NoSpawn(AttemptId),
    Reconcile(Scope, Scope, Plan),
    Release(Scope, Scope, Plan, Option<Slot>),
    Remove(Scope, String, LeafKey),
    Qualified(AttemptId, Disposition),
}

/// The `QualifierStep` body (contract 2): the attempt the service is driving and the call.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct QStep {
    attempt: AttemptId,
    call: QCall,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum QReply {
    Fail(u8),
    Unit,
    Flag(bool),
    Scope(Scope),
    Slot(Slot),
    Code(u8, Option<(Slot, Option<LeafKey>)>),
    Key(Option<ProcessKey>),
    Pending,
    Ready(Option<Ready>),
    Exec(Option<ExecIdentity>),
    Report(u8, Option<(WorkerBinding, Result<(), ChannelError>)>),
    Reaped(u8, Option<Reap>),
    Populated(Option<bool>),
    Released(bool, Option<Slot>),
}

const ERRORS: [Error; 7] = [
    Error::Invalid,
    Error::Storage,
    Error::Busy,
    Error::Capacity,
    Error::Conflict,
    Error::Stale,
    Error::GateClosed,
];

fn error_code(e: Error) -> u8 {
    ERRORS
        .iter()
        .position(|x| *x == e)
        .and_then(|i| u8::try_from(i).ok())
        .unwrap_or(0)
}

fn error(code: u8) -> Error {
    ERRORS
        .get(usize::from(code))
        .copied()
        .unwrap_or(Error::Invalid)
}

fn budget(deadline: Instant) -> u64 {
    let left = deadline.saturating_duration_since(Instant::now());
    u64::try_from(left.as_millis()).unwrap_or(u64::MAX)
}

/// The scope of every `QualifierStep` frame: the installed producer header, so the nested
/// asset request exercises the actual installed scope (ADR 0100 X06 outer header).
pub(crate) fn step_scope() -> WireScope {
    WireScope {
        writer_generation: 1,
        expected_revision: 1,
        ..WireScope::default()
    }
}

// ---- Nested qualifier requests (actor → service, while one `QualifierStep` is served) ----

/// A byte-only nested `Journal` request of the actor's qualifier provider.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::vm) enum StepRequest {
    /// The X05 writer permit, answered under the held turnover guard (contract 3).
    Permit,
    Reconcile(AnchorStep),
    Release(AnchorStep),
}

/// One anchor decision request (contract 4). `holds_none` states that the actor holds no copy
/// of the attempt's descriptors and no `Current` for it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::vm) struct AnchorStep {
    pub(in crate::vm) original: Scope,
    pub(in crate::vm) current: Scope,
    pub(in crate::vm) plan: Plan,
    pub(in crate::vm) holds_none: bool,
}

/// The service's answer to a [`StepRequest`].
#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::vm) enum StepAnswer {
    Granted,
    Refused,
}

/// The nested `Media` asset request (contract 0).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::vm) struct AssetRequest {
    pub(in crate::vm) attempt: AttemptId,
}

/// The `MediaReply` body that rides with exactly three descriptors: QEMU, SeaBIOS, bootstrap.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::vm) struct AssetReply {
    pub(in crate::vm) attempt: AttemptId,
    pub(in crate::vm) bootstrap_closure: Digest,
    pub(in crate::vm) qemu_closure: Digest,
    pub(in crate::vm) enrollment_generation: u64,
    pub(in crate::vm) distribution: String,
    pub(in crate::vm) bootstrap_length: u64,
    pub(in crate::vm) bootstrap_verity_sha256: Digest,
}

/// The actor's view of the service-authenticated distribution named in an [`AssetReply`].
pub(in crate::vm) fn enrolled_distribution(name: String) -> Option<EnrolledLinuxDistribution> {
    EnrolledLinuxDistribution::from_service_profile(&ServiceProfile(name))
}

// ---- Service custody (contracts 0, 3 and 4) ----

/// The live actor peer: its registration `launch_id` and generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) struct Peer {
    pub(in crate::vm) registration: [u8; 16],
    pub(in crate::vm) generation: u64,
}

/// Who asks for an anchor decision (contract 4).
#[derive(Clone, Copy, Debug)]
pub(in crate::vm) enum AnchorRoute {
    /// A nested request from the step being served. `open_replay` is set only while P3 step 2
    /// replays the attempt that `open_attempt()` returned.
    Step {
        peer: Option<Peer>,
        holds_none: bool,
        open_replay: bool,
    },
    /// Read-only journal match, before requesting a terminal attestation.
    Match,
    /// The P3 terminal settlement, after the journal match and the gate's attestation.
    Terminal,
}

/// The run's recorded writer binding: a digest of the turnover guard's `WriterBinding`
/// (identity, epoch, journal and boot), with its boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) struct RunBinding {
    digest: [u8; 32],
    boot: [u8; 16],
}

impl RunBinding {
    pub(in crate::vm) fn new(digest: [u8; 32], boot: [u8; 16]) -> Self {
        Self { digest, boot }
    }

    pub(in crate::vm) fn boot(self) -> [u8; 16] {
        self.boot
    }
}

/// The shared side of the writer turnover gate with the binding it was taken under. It never
/// crosses to the actor.
pub(in crate::vm) struct QualifierTurnoverGuard {
    _shared: Box<dyn Any + Send + Sync>,
    binding: RunBinding,
}

impl QualifierTurnoverGuard {
    pub(in crate::vm) fn new(shared: impl Any + Send + Sync, binding: RunBinding) -> Self {
        Self {
            _shared: Box::new(shared),
            binding,
        }
    }

    pub(in crate::vm) fn binding(&self) -> RunBinding {
        self.binding
    }
}

/// A minted plan (JSON `Plan`) that stays the custody's single active plan while held.
pub(in crate::vm) struct ActivePlan {
    pub(in crate::vm) json: Vec<u8>,
    pub(in crate::vm) _active: Arc<()>,
}

/// The enrolled storage producers' qualifier custody (ADR 0100 X06: exactly these methods).
pub(in crate::vm) trait QualifierCustody: Send + Sync {
    /// The X05 directory and writer check.
    fn journal_permit(&self, directory: &Path) -> anyhow::Result<()>;
    /// Mints a fresh plan and records it as the active plan (contract 0).
    fn plan(&self) -> anyhow::Result<ActivePlan>;
    /// The X05 permit, answered under `guard`: its binding must still be the published one.
    fn writer_permit(&self, guard: &QualifierTurnoverGuard) -> anyhow::Result<()>;
    /// Takes the shared side and checks the current writer; `expected` is the run's binding.
    fn turnover_guard(
        &self,
        expected: Option<RunBinding>,
    ) -> anyhow::Result<QualifierTurnoverGuard>;
    /// The asset answer for `attempt`: the JSON [`AssetReply`] and QEMU, SeaBIOS and bootstrap.
    fn qualifier_assets(
        &self,
        attempt: AttemptId,
        scope: &Scope,
        peer: Peer,
        cutoff: std::time::Instant,
    ) -> anyhow::Result<(Vec<u8>, Vec<OwnedFd>)>;
    fn reconcile_anchors(
        &self,
        original: &Scope,
        current: &Scope,
        plan: &Plan,
        route: AnchorRoute,
    ) -> anyhow::Result<()>;
    fn release_anchors(
        &self,
        original: &Scope,
        current: &Scope,
        plan: &Plan,
        route: AnchorRoute,
        cutoff: std::time::Instant,
    ) -> anyhow::Result<()>;
}

/// The service's handle on the production qualifier custody.
#[derive(Clone)]
pub(crate) struct QualifierHandle(pub(in crate::vm) Arc<dyn QualifierCustody>);

#[cfg(test)]
impl QualifierHandle {
    /// A handle whose every custody effect refuses, for service tests that never qualify.
    pub(crate) fn refusing() -> Self {
        Self(Arc::new(Refusing))
    }
}

/// A custody that refuses everything.
#[cfg(test)]
struct Refusing;

#[cfg(test)]
impl QualifierCustody for Refusing {
    fn journal_permit(&self, _: &Path) -> anyhow::Result<()> {
        anyhow::bail!("refusing qualifier custody")
    }
    fn plan(&self) -> anyhow::Result<ActivePlan> {
        anyhow::bail!("refusing qualifier custody")
    }
    fn writer_permit(&self, _: &QualifierTurnoverGuard) -> anyhow::Result<()> {
        anyhow::bail!("refusing qualifier custody")
    }
    fn turnover_guard(&self, _: Option<RunBinding>) -> anyhow::Result<QualifierTurnoverGuard> {
        anyhow::bail!("refusing qualifier custody")
    }
    fn qualifier_assets(
        &self,
        _: AttemptId,
        _: &Scope,
        _: Peer,
        _: std::time::Instant,
    ) -> anyhow::Result<(Vec<u8>, Vec<OwnedFd>)> {
        anyhow::bail!("refusing qualifier custody")
    }
    fn reconcile_anchors(
        &self,
        _: &Scope,
        _: &Scope,
        _: &Plan,
        _: AnchorRoute,
    ) -> anyhow::Result<()> {
        anyhow::bail!("refusing qualifier custody")
    }
    fn release_anchors(
        &self,
        _: &Scope,
        _: &Scope,
        _: &Plan,
        _: AnchorRoute,
        _: std::time::Instant,
    ) -> anyhow::Result<()> {
        anyhow::bail!("refusing qualifier custody")
    }
}

/// Peers whose retirement teardown proved the reap in this service invocation (absence case
/// (b) of contract 4). Bounded; losing an old entry only refuses.
static PROVEN: Mutex<Vec<Peer>> = Mutex::new(Vec::new());
const PROVEN_MAX: usize = 64;

/// Records that the contract 6 teardown of `(registration, generation)` proved the reap and
/// recursive `populated 0` of the actor subtree.
pub(crate) fn record_proven_teardown(registration: [u8; 16], generation: u64) {
    let mut proven = PROVEN.lock().unwrap_or_else(PoisonError::into_inner);
    if proven.len() >= PROVEN_MAX {
        proven.remove(0);
    }
    proven.push(Peer {
        registration,
        generation,
    });
}

pub(in crate::vm) fn proven_teardown(peer: Peer) -> bool {
    PROVEN
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .contains(&peer)
}

/// One qualifier run's shared cell: the custody, the binding recorded when the run opened, the
/// attempt being driven, the last attested scope and the P3 step 2 replay.
struct Run {
    cutoff: Instant,
    failure: Mutex<Option<Error>>,
    teardown: Mutex<Option<anyhow::Error>>,
    custody: Arc<dyn QualifierCustody>,
    binding: RunBinding,
    attempt: Mutex<Option<AttemptId>>,
    attested: Mutex<Option<Scope>>,
    open_replay: Mutex<Option<AttemptId>>,
}

fn lock<T>(cell: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    cell.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Clears the bound attempt (and the step 2 marker) when dropped.
struct Bound<'a>(&'a Run);

impl Drop for Bound<'_> {
    fn drop(&mut self) {
        *lock(&self.0.attempt) = None;
        *lock(&self.0.open_replay) = None;
    }
}

fn custody_error(error: anyhow::Error) -> Error {
    if error.is::<crate::vm::linux_storage::native::installed::GateClosed>() {
        Error::GateClosed
    } else {
        Error::Invalid
    }
}

impl Run {
    fn remaining(&self) -> Result<Duration, Error> {
        let remaining = self.cutoff.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::Stale);
        }
        if let Some(error) = *lock(&self.failure) {
            return Err(error);
        }
        Ok(remaining)
    }

    fn poll_live(
        &self,
        mut step: impl FnMut() -> Result<Option<Receipt>, Error>,
    ) -> Result<Receipt, Error> {
        loop {
            self.remaining()?;
            let outcome = step();
            let left = self.remaining()?;
            if let Some(receipt) = outcome? {
                return Ok(receipt);
            }
            std::thread::sleep(STEP_POLL.min(left));
        }
    }

    fn fail(&self, error: Error) {
        lock(&self.failure).get_or_insert(error);
    }

    /// Takes the guard once and records its binding (contract 3).
    fn open(custody: Arc<dyn QualifierCustody>, cutoff: Instant) -> Result<Arc<Self>, Error> {
        if Instant::now() >= cutoff {
            return Err(Error::Stale);
        }
        let binding = custody
            .turnover_guard(None)
            .map_err(custody_error)?
            .binding();
        Ok(Arc::new(Self {
            cutoff,
            failure: Mutex::new(None),
            teardown: Mutex::new(None),
            custody,
            binding,
            attempt: Mutex::new(None),
            attested: Mutex::new(None),
            open_replay: Mutex::new(None),
        }))
    }

    fn bind(&self, attempt: AttemptId) -> Bound<'_> {
        *lock(&self.attempt) = Some(attempt);
        Bound(self)
    }

    fn bind_open(&self, attempt: AttemptId) -> Bound<'_> {
        *lock(&self.open_replay) = Some(attempt);
        self.bind(attempt)
    }

    fn guard(&self) -> Result<QualifierTurnoverGuard, Error> {
        self.remaining()?;
        let guard = self
            .custody
            .turnover_guard(Some(self.binding))
            .map_err(custody_error)?;
        self.remaining()?;
        Ok(guard)
    }
}

/// Service side of the nested requests made while one `QualifierStep` is served. It answers
/// only for that outer verb, under the step's guard, attempt and peer.
struct StepServer<'s> {
    call: &'s QCall,
    run: &'s Run,
    guard: &'s QualifierTurnoverGuard,
    attempt: AttemptId,
    peer: Option<Peer>,
}

impl StepServer<'_> {
    fn answer(&self, body: &[u8], cutoff: std::time::Instant) -> StepAnswer {
        let granted = match serde_json::from_slice(body) {
            Ok(StepRequest::Permit) => self.run.custody.writer_permit(self.guard).is_ok(),
            Ok(StepRequest::Reconcile(step)) => self.anchors(&step, false, cutoff),
            Ok(StepRequest::Release(step)) => self.anchors(&step, true, cutoff),
            Err(_) => false,
        };
        if granted && std::time::Instant::now() < cutoff {
            StepAnswer::Granted
        } else {
            StepAnswer::Refused
        }
    }

    fn anchors(&self, step: &AnchorStep, release: bool, cutoff: std::time::Instant) -> bool {
        let (original, current, plan) = match (self.call, release) {
            (QCall::Reconcile(original, current, plan), false)
            | (QCall::Release(original, current, plan, _), true) => (original, current, plan),
            _ => return false,
        };
        if plan.attempt != self.attempt
            || current.boot != self.run.binding.boot()
            || &step.original != original
            || &step.current != current
            || &step.plan != plan
            || self.run.custody.writer_permit(self.guard).is_err()
            || std::time::Instant::now() >= cutoff
        {
            return false;
        }
        let route = AnchorRoute::Step {
            peer: self.peer,
            holds_none: step.holds_none,
            open_replay: *lock(&self.run.open_replay) == Some(self.attempt),
        };
        let custody = &self.run.custody;
        if release {
            custody.release_anchors(original, current, plan, route, cutoff)
        } else {
            custody.reconcile_anchors(original, current, plan, route)
        }
        .is_ok()
    }
}

impl JournalServer for StepServer<'_> {
    fn run_cutoff(&self) -> Option<std::time::Instant> {
        Some(self.run.cutoff.into_std())
    }

    fn evidence(
        &self,
        outer: &Frame,
        request: &Frame,
        cutoff: std::time::Instant,
        deliver: &mut dyn FnMut(Vec<u8>, Vec<OwnedFd>),
    ) {
        if outer.verb != Verb::QualifierStep
            || !matches!(self.call, QCall::Pin(plan) if plan.attempt == self.attempt)
            || outer.scope != step_scope()
            || request.scope != outer.scope
            || request.verb != Verb::Media
            || std::time::Instant::now() >= cutoff
        {
            return;
        }
        let Ok(AssetRequest { attempt }) = serde_json::from_slice(&request.body) else {
            return;
        };
        let (Some(peer), Some(scope)) = (self.peer, lock(&self.run.attested).clone()) else {
            return;
        };
        if attempt != self.attempt
            || scope.boot != self.run.binding.boot()
            || self.run.custody.writer_permit(self.guard).is_err()
            || std::time::Instant::now() >= cutoff
        {
            return;
        }
        if let Ok((body, rights)) = self
            .run
            .custody
            .qualifier_assets(attempt, &scope, peer, cutoff)
            && std::time::Instant::now() < cutoff
        {
            deliver(body, rights);
        }
    }

    fn serve(
        &self,
        scope: &WireScope,
        cutoff: std::time::Instant,
        body: &[u8],
        fds: Vec<OwnedFd>,
    ) -> Vec<u8> {
        let answer =
            if *scope == step_scope() && fds.is_empty() && std::time::Instant::now() < cutoff {
                self.answer(body, cutoff)
            } else {
                StepAnswer::Refused
            };
        serde_json::to_vec(&answer).unwrap_or_default()
    }
}

/// A service-held reference to one actor-held object; it is not `Clone`.
pub(crate) struct Remote(Slot);

/// Service-side `SupervisorQualifierHost` over the authenticated actor session.
pub(crate) struct RemoteQualifierHost<'r> {
    rpc: &'r dyn ActorRpc,
    scope: WireScope,
    run: Arc<Run>,
    origin: Instant,
}

impl<'r> RemoteQualifierHost<'r> {
    fn new(rpc: &'r dyn ActorRpc, scope: WireScope, run: Arc<Run>) -> Self {
        Self {
            rpc,
            scope,
            run,
            origin: Instant::now(),
        }
    }

    fn deadline(&self, at: Instant) -> Deadline {
        let token = at.saturating_duration_since(self.origin).as_nanos();
        Deadline {
            token: u64::try_from(token).unwrap_or(u64::MAX),
            ms: budget(at),
        }
    }

    /// One step under the run's guard. No bound attempt sends nothing. A transport failure,
    /// a timeout or a lost actor starts the retirement teardown (contract 6); a binding that
    /// changed while the step ran discards the reply (contract 3).
    fn q(&self, call: &QCall) -> Option<QReply> {
        let attempt = (*lock(&self.run.attempt))?;
        if self.rpc.lost() {
            self.contain();
            return None;
        }
        let guard = self
            .run
            .guard()
            .inspect_err(|error| self.run.fail(*error))
            .ok()?;
        let body = serde_json::to_vec(&QStepRef { attempt, call }).ok()?;
        let server = StepServer {
            call,
            run: &self.run,
            guard: &guard,
            attempt,
            peer: self.rpc.peer().map(|(registration, generation)| Peer {
                registration,
                generation,
            }),
        };
        let outcome = self.rpc.call(
            Verb::QualifierStep,
            self.scope,
            body,
            NESTED.min(self.run.remaining().ok()?),
            Some(&server),
        );
        let Some(reply) = outcome.ok().and_then(|(verb, bytes)| {
            (verb == Verb::Status).then_some(())?;
            serde_json::from_slice::<QReply>(&bytes).ok()
        }) else {
            self.contain();
            return None;
        };
        // A waiting writer cannot replace our binding. Validate the existing
        // reader instead of trying to admit a second one behind the writer.
        let invalid = self.run.custody.writer_permit(&guard).err();
        let malformed_pin =
            matches!(call, QCall::Pin(_)) && !matches!(reply, QReply::Slot(_) | QReply::Fail(_));
        if self.rpc.lost() || invalid.is_some() || malformed_pin || self.run.remaining().is_err() {
            if let Some(error) = invalid {
                self.run.fail(custody_error(error));
            }
            self.contain();
            return None;
        }
        if let (QCall::Attest, QReply::Scope(scope)) = (call, &reply) {
            *lock(&self.run.attested) = Some(scope.clone());
        }
        Some(reply)
    }

    fn contain(&self) {
        let error = match self.rpc.contain_loss() {
            Ok(()) => Error::Stale,
            Err(failure) => {
                lock(&self.run.teardown).get_or_insert(failure);
                Error::Storage
            }
        };
        self.run.fail(error);
    }

    fn flag(&self, call: &QCall, otherwise: bool) -> bool {
        match self.q(call) {
            Some(QReply::Flag(v)) => v,
            _ => otherwise,
        }
    }

    fn unit(&self, call: &QCall) -> Result<(), Error> {
        match self.q(call) {
            Some(QReply::Unit) => Ok(()),
            Some(QReply::Fail(c)) => Err(error(c)),
            _ => Err(Error::Invalid),
        }
    }

    fn code(&self, call: &QCall) -> Option<Coded> {
        match self.q(call) {
            Some(QReply::Code(c, slot)) => Some((c, slot)),
            _ => None,
        }
    }

    fn attest(&self) -> Result<Scope, Error> {
        match self.q(&QCall::Attest) {
            Some(QReply::Scope(s)) => Ok(s),
            Some(QReply::Fail(c)) => Err(error(c)),
            _ => Err(Error::Invalid),
        }
    }
}

/// The serialized form of [`QStep`] over a borrowed call.
#[derive(Serialize)]
struct QStepRef<'a> {
    attempt: AttemptId,
    call: &'a QCall,
}

impl SupervisorQualifierHost for RemoteQualifierHost<'_> {
    type Assets = Remote;
    type Leaf = Remote;
    type Child = Remote;

    fn attest_scope(&mut self) -> Result<Scope, Error> {
        self.attest()
    }
    fn pin_assets(&mut self, plan: &Plan) -> Result<Remote, Error> {
        match self.q(&QCall::Pin(plan.clone())) {
            Some(QReply::Slot(s)) => Ok(Remote(s)),
            Some(QReply::Fail(c)) => Err(error(c)),
            _ => Err(Error::Invalid),
        }
    }
    fn create_leaf(&mut self, scope: &Scope, name: &str, limits: Limits) -> LeafCreation<Remote> {
        match self.code(&QCall::Create(scope.clone(), name.to_owned(), limits)) {
            Some((0, Some((s, Some(key))))) => LeafCreation::Bound(Remote(s), key),
            Some((1, None)) => LeafCreation::NeverCreated,
            Some((2, None)) => LeafCreation::Collision,
            _ => LeafCreation::Unknown,
        }
    }
    fn bind_leaf(
        &mut self,
        scope: &Scope,
        name: &str,
        key: Option<LeafKey>,
    ) -> LeafBinding<Remote> {
        match self.code(&QCall::Bind(scope.clone(), name.to_owned(), key)) {
            Some((0, Some((s, None)))) => LeafBinding::Exact(Remote(s)),
            Some((1, None)) => LeafBinding::Missing,
            Some((2, None)) => LeafBinding::Collision,
            _ => LeafBinding::Unknown,
        }
    }
    fn clone_gated(
        &mut self,
        leaf: &Remote,
        assets: &Remote,
        binding: WorkerBinding,
        deadline: Instant,
    ) -> Spawn<Remote> {
        let deadline = self.deadline(deadline);
        match self.code(&QCall::Clone(leaf.0, assets.0, binding, deadline)) {
            Some((0, Some((s, None)))) => Spawn::Child(Remote(s)),
            Some((1, None)) => Spawn::NeverCreated,
            _ => Spawn::Unknown,
        }
    }
    fn identify(&mut self, child: &Remote) -> Option<ProcessKey> {
        match self.q(&QCall::Identify(child.0)) {
            Some(QReply::Key(k)) => k,
            _ => None,
        }
    }
    fn read_ready(&mut self, child: &Remote) -> Poll<Option<Ready>> {
        match self.q(&QCall::ReadReady(child.0)) {
            Some(QReply::Pending) => Poll::Pending,
            Some(QReply::Ready(r)) => Poll::Ready(r),
            _ => Poll::Ready(None),
        }
    }
    fn worker_alive(&mut self, binding: WorkerBinding) -> bool {
        self.flag(&QCall::WorkerAlive(binding), false)
    }
    fn issue_go(
        &mut self,
        child: &Remote,
        binding: WorkerBinding,
        deadline: Instant,
    ) -> GoDelivery {
        let deadline = self.deadline(deadline);
        match self.code(&QCall::Go(child.0, binding, deadline)) {
            Some((0, None)) => GoDelivery::Sent,
            Some((1, None)) => GoDelivery::NeverSent,
            _ => GoDelivery::Unknown,
        }
    }
    fn observe_exec(&mut self, child: &Remote) -> Poll<Option<ExecIdentity>> {
        match self.q(&QCall::Exec(child.0)) {
            Some(QReply::Pending) => Poll::Pending,
            Some(QReply::Exec(e)) => Poll::Ready(e),
            _ => Poll::Ready(None),
        }
    }
    fn handoff_qmp(
        &mut self,
        child: &Remote,
        binding: WorkerBinding,
        deadline: Instant,
    ) -> Result<(), Error> {
        let deadline = self.deadline(deadline);
        self.unit(&QCall::Qmp(child.0, binding, deadline))
    }
    fn worker_report(&mut self, binding: WorkerBinding) -> WorkerPoll {
        match self.q(&QCall::Report(binding)) {
            Some(QReply::Report(0, None)) => WorkerPoll::Pending,
            Some(QReply::Report(2, Some((b, result)))) if b == binding => {
                WorkerPoll::Report(WorkerReport {
                    binding: b,
                    completed: Instant::now(),
                    result,
                })
            }
            _ => WorkerPoll::Lost,
        }
    }
    fn close_channels(&mut self, binding: WorkerBinding, child: Option<&Remote>) {
        let _ = self.q(&QCall::Close(binding, child.map(|c| c.0)));
    }
    fn kill_leaf(&mut self, leaf: &Remote, exact_child: ProcessKey) -> Result<Kill, Error> {
        match self.q(&QCall::Kill(leaf.0, exact_child)) {
            Some(QReply::Code(0, None)) => Ok(Kill::Expected),
            Some(QReply::Code(1, None)) => Ok(Kill::UncertainCause),
            Some(QReply::Code(2, None)) => Ok(Kill::ForeignMembership),
            Some(QReply::Fail(c)) => Err(error(c)),
            _ => Err(Error::Invalid),
        }
    }
    fn foreign_membership(&self, leaf: &Remote) -> bool {
        self.flag(&QCall::Foreign(leaf.0), true)
    }
    fn ready_for_start(&self) -> bool {
        self.flag(&QCall::ReadyForStart, false)
    }
    fn retire_quarantined(&mut self, attempt: AttemptId) {
        let _ = self.q(&QCall::Retire(attempt));
    }
    fn try_reap(&mut self, child: &Remote) -> Wait {
        match self.q(&QCall::Reap(child.0)) {
            Some(QReply::Reaped(0, None)) => Wait::Pending,
            Some(QReply::Reaped(1, Some(r))) => Wait::Consumed(r),
            Some(QReply::Reaped(2, None)) => Wait::ConsumedUnidentifiable,
            Some(QReply::Reaped(4, None)) => Wait::LostCustody,
            _ => Wait::Error,
        }
    }
    fn populated(&mut self, leaf: &Remote, occupancy: LeafOccupancy) -> Option<bool> {
        let reaped = occupancy == LeafOccupancy::ReapedChild;
        match self.q(&QCall::Populated(leaf.0, reaped)) {
            Some(QReply::Populated(p)) => p,
            _ => None,
        }
    }
    fn classify_process(&mut self, scope: &Scope, child: ProcessKey) -> ProcessState {
        match self.code(&QCall::Classify(scope.clone(), child)) {
            Some((0, None)) => ProcessState::Live,
            Some((1, None)) => ProcessState::Zombie,
            Some((2, None)) => ProcessState::Absent,
            Some((3, None)) => ProcessState::Collision,
            _ => ProcessState::Unknown,
        }
    }
    fn prove_no_spawn(&mut self, attempt: AttemptId) -> bool {
        self.flag(&QCall::NoSpawn(attempt), false)
    }
    fn reconcile_holds(&mut self, original: &Scope, current: &Scope, plan: &Plan) -> bool {
        self.flag(
            &QCall::Reconcile(original.clone(), current.clone(), plan.clone()),
            false,
        )
    }
    fn release_holds(
        &mut self,
        original: &Scope,
        current: &Scope,
        plan: &Plan,
        assets: &mut Option<Remote>,
    ) -> bool {
        let held = assets.as_ref().map(|a| a.0);
        match self.q(&QCall::Release(
            original.clone(),
            current.clone(),
            plan.clone(),
            held,
        )) {
            Some(QReply::Released(ok, left)) => {
                *assets = left.map(Remote);
                ok
            }
            _ => false,
        }
    }
    fn remove_if_same_empty(&mut self, scope: &Scope, name: &str, key: LeafKey) -> bool {
        self.flag(&QCall::Remove(scope.clone(), name.to_owned(), key), false)
    }
}

/// The writer permit of one run: the producers' directory and writer check, then the run's
/// turnover guard, held across the whole journal operation (contract 3).
struct CustodyPermit(Arc<Run>);

impl JournalAuthority for CustodyPermit {
    type Permit<'a> = QualifierTurnoverGuard;
    fn journal_permit(&self, directory: &Path) -> Result<QualifierTurnoverGuard, Error> {
        self.0.remaining()?;
        self.0
            .custody
            .journal_permit(directory)
            .map_err(custody_error)?;
        self.0.guard()
    }
}

/// One installed qualifier run: the service-side supervisor plus the actor's release gate,
/// sharing one recorded writer binding.
struct InstalledQualification<'r> {
    supervisor: Supervisor<RemoteQualifierHost<'r>, CustodyPermit>,
    gate: RemoteQualifierHost<'r>,
    run: Arc<Run>,
}

impl<'r> InstalledQualification<'r> {
    /// Records the run binding before `Supervisor::open` (contract 3).
    fn open(
        rpc: &'r dyn ActorRpc,
        scope: WireScope,
        custody: Arc<dyn QualifierCustody>,
        directory: &Path,
        capacity: u64,
        cutoff: Instant,
    ) -> Result<Self, Error> {
        let run = Run::open(custody, cutoff)?;
        let host = RemoteQualifierHost::new(rpc, scope, Arc::clone(&run));
        let permit = CustodyPermit(Arc::clone(&run));
        Ok(Self {
            supervisor: Supervisor::open(host, permit, directory, capacity)?,
            gate: RemoteQualifierHost::new(rpc, scope, Arc::clone(&run)),
            run,
        })
    }

    /// Drives one fresh attempt to its receipt. Only the same attempt's durable `Qualified`
    /// terminal, confirmed by the actor's release gate, qualifies; recovery never does. The
    /// attempt stays bound from before `start` through the gate's `Qualified` call.
    fn qualify(&mut self, plan: Plan, cutoff: Instant) -> Result<(), Error> {
        let attempt = plan.attempt;
        let run = Arc::clone(&self.run);
        let _bound = run.bind(attempt);
        run.remaining()?;
        let started = self.supervisor.start(plan, cutoff);
        run.remaining()?;
        let _observer = started?;
        let receipt = run.poll_live(|| self.supervisor.step())?;
        if receipt.attempt() != attempt || receipt.disposition() != Disposition::Qualified {
            return Err(Error::Invalid);
        }
        self.confirm(attempt)
    }

    fn confirm(&self, attempt: AttemptId) -> Result<(), Error> {
        let run = &self.run;
        run.remaining()?;
        let result = self
            .gate
            .unit(&QCall::Qualified(attempt, Disposition::Qualified));
        run.remaining()?;
        result
    }

    fn check(&self) -> anyhow::Result<()> {
        if self.gate.rpc.lost() && lock(&self.run.failure).is_none() {
            self.gate.contain();
        }
        if let Some(error) = lock(&self.run.teardown).take() {
            return Err(
                error.context("qualifier recovery failed: Storage, actor retirement unconfirmed")
            );
        }
        self.run
            .remaining()
            .map(drop)
            .map_err(|e| anyhow!("qualifier recovery failed: {e:?}"))
    }

    /// One replay bound to `id`; `Ok(None)` is an unresolved attempt.
    fn replay(&mut self, id: AttemptId, open: bool) -> anyhow::Result<()> {
        let run = Arc::clone(&self.run);
        let _bound = if open {
            run.bind_open(id)
        } else {
            run.bind(id)
        };
        self.check()?;
        let result = self.supervisor.replay(id);
        self.check()?;
        result
            .map_err(|e| anyhow!("qualifier replay refused: {e:?}"))?
            .map(drop)
            .ok_or_else(|| anyhow!("qualifier attempt unresolved"))
    }

    /// P3 terminal settlement of one `issued` row (contract 4): the terminal journal record,
    /// the gate's attestation bound to the row's attempt, then absence and release.
    fn settle(&mut self, id: AttemptId) -> anyhow::Result<()> {
        let run = Arc::clone(&self.run);
        self.check()?;
        let guard = run
            .guard()
            .map_err(|e| anyhow!("qualifier settlement refused: {e:?}"))?;
        let (scope, plan) = self
            .supervisor
            .terminal_binding(id)
            .map_err(|e| anyhow!("qualifier journal refused: {e:?}"))?
            .ok_or_else(|| anyhow!("issued qualifier anchor without a terminal record"))?;
        self.check()?;
        run.custody
            .reconcile_anchors(&scope, &scope, &plan, AnchorRoute::Match)?;
        self.check()?;
        let _bound = run.bind(id);
        let attested = self.gate.attest();
        self.check()?;
        let current = attested.map_err(|e| anyhow!("qualifier attestation refused: {e:?}"))?;
        ensure!(
            current.valid() && current.host == scope.host && current.boot == run.binding.boot(),
            "qualifier attestation is not this writer's boot"
        );
        self.check()?;
        run.custody.writer_permit(&guard)?;
        self.check()?;
        run.custody.release_anchors(
            &scope,
            &current,
            &plan,
            AnchorRoute::Terminal,
            run.cutoff.into_std(),
        )?;
        self.check()
    }

    /// ADR 0100 X06 contract 4, P3 steps 2-5.
    fn recover(
        &mut self,
        issued: &dyn Fn() -> anyhow::Result<Option<[u8; 16]>>,
    ) -> anyhow::Result<()> {
        self.check()?;
        let open = self
            .supervisor
            .open_attempt()
            .map_err(|e| anyhow!("qualifier journal refused: {e:?}"))?;
        self.check()?;
        if let Some(id) = open {
            self.replay(id, true)?;
        }
        let outstanding = issued()?;
        self.check()?;
        if let Some(attempt) = outstanding {
            self.settle(AttemptId(attempt))?;
        }
        let mut after = None;
        loop {
            self.check()?;
            let next = self
                .supervisor
                .next_housekeeping(after)
                .map_err(|e| anyhow!("qualifier journal refused: {e:?}"))?;
            self.check()?;
            let Some(id) = next else { break };
            self.replay(id, false)?;
            after = Some(id);
        }
        ensure!(issued()?.is_none(), "an issued qualifier anchor remains");
        self.check()?;
        self.run
            .guard()
            .map_err(|e| anyhow!("qualifier writer changed: {e:?}"))?;
        self.check()
    }
}

/// The recovery run's original binding and absolute cutoff survive the shipping
/// gate. Hold its final reader through publication.
pub(crate) struct Recovery(Arc<Run>);

impl Recovery {
    pub(crate) fn publication(&self, rpc: &dyn ActorRpc) -> anyhow::Result<impl Send + use<>> {
        let guard = self
            .0
            .guard()
            .map_err(|e| anyhow!("qualifier publication refused: {e:?}"))?;
        // Check the live fence under this reader, without admitting another
        // reader ahead of a queued turnover. The store check can block.
        self.0.custody.writer_permit(&guard)?;
        ensure!(
            lock(&self.0.teardown).is_none(),
            "actor retirement unconfirmed before publication"
        );
        ensure!(!rpc.lost(), "actor lost before publication");
        self.0
            .remaining()
            .map_err(|e| anyhow!("qualifier publication refused: {e:?}"))?;
        Ok(guard)
    }
}

type Qualify =
    Arc<dyn Fn(&dyn ActorRpc, WireScope, &Path, Instant) -> Result<(), Error> + Send + Sync>;

/// The service's qualifier inputs: the producers' custody, whose journal permit carries the
/// run's turnover guard and whose plan is the custody's single active plan while the run
/// lasts. Cloning shares them, so a retried qualification starts over with a fresh run.
#[derive(Clone)]
pub(crate) struct QualifierInputs(Qualify);

impl QualifierInputs {
    /// Live inputs from the producers' custody; any producer refusal is `Invalid`. The plan is
    /// minted only after the journal opens, and stops being active when the run returns.
    pub(crate) fn from_custody(custody: QualifierHandle) -> Self {
        Self(Arc::new(move |rpc, scope, directory, cutoff| {
            let capacity = qualifier_capacity().ok_or(Error::Invalid)?;
            let mut run = InstalledQualification::open(
                rpc,
                scope,
                Arc::clone(&custody.0),
                directory,
                capacity,
                cutoff,
            )?;
            run.run.remaining()?;
            let active = custody.0.plan().map_err(custody_error)?;
            run.run.remaining()?;
            let plan = serde_json::from_slice(&active.json).map_err(|_| Error::Invalid)?;
            let result = run.qualify(plan, cutoff);
            drop(active);
            result
        }))
    }
}

/// The qualifier journal's charge capacity: the derived paused-qualifier charge.
pub(in crate::vm) fn qualifier_capacity() -> Option<u64> {
    crate::vm::linux_storage::native::installed::derived_budget().map(|budget| budget.charge_bytes)
}

/// Runs one installed qualification over the actor session, or refuses. Without composed
/// inputs nothing is journaled or spawned.
pub(crate) fn qualify_installed(
    rpc: &dyn ActorRpc,
    scope: WireScope,
    directory: &Path,
    cutoff: Instant,
    inputs: Option<QualifierInputs>,
) -> anyhow::Result<()> {
    let refused = |e: Error| match e {
        Error::GateClosed => {
            anyhow::Error::new(crate::vm::linux_storage::native::installed::GateClosed)
                .context("installed qualification refused: GateClosed")
        }
        _ => anyhow!("installed qualification refused: {e:?}"),
    };
    let QualifierInputs(run) = inputs.ok_or_else(|| {
        anyhow!("installed qualification refused: no journal permit or asset plan")
    })?;
    run(rpc, scope, directory, cutoff).map_err(refused)
}

/// Installed P3 qualifier recovery (ADR 0100 X06 contract 4), after the actor's issuer-ready
/// acknowledgment and before TEST publication: replay the open attempt, settle terminal
/// anchors, run housekeeping, and require that no `issued` anchor row remains. `issued` reads
/// the one outstanding row's attempt. Any failure keeps TEST closed.
pub(crate) fn recover_installed(
    rpc: &dyn ActorRpc,
    directory: &Path,
    cutoff: Instant,
    custody: &QualifierHandle,
    issued: &dyn Fn() -> anyhow::Result<Option<[u8; 16]>>,
) -> anyhow::Result<Recovery> {
    let capacity = qualifier_capacity().ok_or_else(|| anyhow!("qualifier capacity"))?;
    let mut run = InstalledQualification::open(
        rpc,
        step_scope(),
        Arc::clone(&custody.0),
        directory,
        capacity,
        cutoff,
    )
    .map_err(|e| anyhow!("installed qualifier recovery refused: {e:?}"))?;
    run.recover(issued)?;
    Ok(Recovery(run.run))
}

type ActorHost = OpaqueHost<NativeQualifierHost<ActorQualifier>>;

/// Actor side: the one opaque qualifier host of this session, or none when the kernel roots
/// could not be held (every step then refuses).
pub(super) struct ActorQualifierBridge {
    host: Option<ActorHost>,
    clock: Arc<PairedClock>,
    deadlines: HashMap<Token, (u64, Instant)>,
}

/// Drives the actor's `current_thread` runtime for `d`. The sleep is created inside the
/// future, so it is built within the runtime context (contract 5).
fn drive(runtime: &tokio::runtime::Runtime, d: Duration) {
    runtime.block_on(async move { tokio::time::sleep(d).await });
}

/// Drives the runtime one `SLICE` at a time until `finished` holds or `cutoff` passes
/// (contract 5). `true` once `finished` held.
fn drive_until(
    runtime: &tokio::runtime::Runtime,
    cutoff: std::time::Instant,
    finished: impl Fn() -> bool,
) -> bool {
    while !finished() {
        if std::time::Instant::now() >= cutoff {
            return false;
        }
        drive(runtime, SLICE);
    }
    true
}

/// Every attempt the call names equals the step's attempt (contract 2).
fn names_only(call: &QCall, attempt: AttemptId) -> bool {
    let named = match call {
        QCall::Pin(plan) | QCall::Reconcile(_, _, plan) | QCall::Release(_, _, plan, _) => {
            Some(plan.attempt)
        }
        QCall::Clone(_, _, b, _)
        | QCall::Go(_, b, _)
        | QCall::Qmp(_, b, _)
        | QCall::WorkerAlive(b)
        | QCall::Report(b)
        | QCall::Close(b, _) => Some(b.attempt),
        QCall::Kill(_, key) | QCall::Classify(_, key) => Some(key.attempt),
        QCall::Retire(a) | QCall::NoSpawn(a) | QCall::Qualified(a, _) => Some(*a),
        _ => None,
    };
    named.is_none_or(|named| named == attempt)
}

impl ActorQualifierBridge {
    pub(super) fn open(
        issuer: Arc<InstalledIssuer>,
        env: &ActorEnv,
        runtime: &tokio::runtime::Handle,
        cgroup: Option<Arc<ActorCgroup>>,
        channel: ActorChannel,
    ) -> Self {
        let provider = ActorQualifier::new(issuer, Arc::clone(&env.stager), cgroup, channel);
        let host = open_installed(provider, runtime.clone())
            .and_then(OpaqueHost::new)
            .ok();
        Self {
            host,
            clock: Arc::clone(&env.clock),
            deadlines: HashMap::new(),
        }
    }

    pub(super) fn handle(
        &mut self,
        frame: &Frame,
        runtime: &tokio::runtime::Runtime,
    ) -> Option<(Verb, Vec<u8>)> {
        let receipt = std::time::Instant::now();
        // A pending observer abort gets another opportunity to progress (contract 5).
        drive(runtime, SLICE);
        let cutoff = self.cutoff(frame, receipt);
        let host = self.host.as_mut()?;
        let reply = step(host, &mut self.deadlines, frame, cutoff, runtime);
        Some((Verb::Status, serde_json::to_vec(&reply).ok()?))
    }

    /// The frame's deadline mapped onto this actor's clock, capped at receipt plus `NESTED`.
    fn cutoff(&self, frame: &Frame, receipt: std::time::Instant) -> Option<std::time::Instant> {
        Self::map_cutoff(frame, receipt, self.clock.sample().ok()?)
    }

    fn map_cutoff(
        frame: &Frame,
        receipt: std::time::Instant,
        sample: crate::service::linux_test_installed::clock::PairedSample,
    ) -> Option<std::time::Instant> {
        let remaining = frame
            .deadline_mono_ms
            .checked_sub(sample.release().monotonic_ms)?
            .checked_sub(1)?;
        let at = sample
            .vm()
            .monotonic
            .checked_add(Duration::from_millis(remaining))?
            .min(receipt + NESTED);
        (std::time::Instant::now() < at).then_some(at)
    }
}

/// One `QualifierStep` on the actor (contracts 2 and 5): the attempt must be nonzero and equal
/// every attempt the call names, and the call is served inside an entered operation context
/// bound to that attempt. Only `#[cfg(test)]` serves without a published link.
fn step<P: InstalledQualifier>(
    host: &mut OpaqueHost<NativeQualifierHost<P>>,
    deadlines: &mut HashMap<Token, (u64, Instant)>,
    frame: &Frame,
    cutoff: Option<std::time::Instant>,
    runtime: &tokio::runtime::Runtime,
) -> QReply {
    dispatch(frame, cutoff, runtime, |call, cutoff| {
        let closed = match &call {
            QCall::Close(binding, _) => Some(*binding),
            _ => None,
        };
        let reply = serve(host, deadlines, call);
        if let Some(binding) = closed {
            drive_until(runtime, cutoff, || host.inner().observers_finished(binding));
        }
        reply
    })
}

fn dispatch(
    frame: &Frame,
    cutoff: Option<std::time::Instant>,
    runtime: &tokio::runtime::Runtime,
    effect: impl FnOnce(QCall, std::time::Instant) -> QReply,
) -> QReply {
    let invalid = QReply::Fail(error_code(Error::Invalid));
    let Ok(QStep { attempt, call }) = serde_json::from_slice(&frame.body) else {
        return invalid;
    };
    let Some(cutoff) = cutoff else {
        return invalid;
    };
    if std::time::Instant::now() >= cutoff || attempt.0 == [0; 16] || !names_only(&call, attempt) {
        return invalid;
    }
    let context = use_time::operation(attempt.0, attempt.0, cutoff);
    if cfg!(not(test)) && context.is_none() {
        return invalid;
    }
    let Ok(_entered) = context.as_ref().map(OperationContext::enter).transpose() else {
        return invalid;
    };
    if matches!(call, QCall::Report(_) | QCall::WorkerAlive(_)) {
        let left = cutoff.saturating_duration_since(std::time::Instant::now());
        drive(runtime, STEP_POLL.min(left));
    }
    if std::time::Instant::now() >= cutoff {
        return invalid;
    }
    effect(call, cutoff)
}

fn after(ms: u64) -> Instant {
    Instant::now() + Duration::from_millis(ms)
}

/// `Clone` fixes the attempt's one deadline `Instant` for its token (bounded cache).
fn cache_deadline(
    deadlines: &mut HashMap<Token, (u64, Instant)>,
    binding: WorkerBinding,
    deadline: Deadline,
) -> Instant {
    let at = after(deadline.ms);
    if deadlines.len() >= DEADLINES_MAX {
        deadlines.clear();
    }
    deadlines.insert(binding.attempt.0, (deadline.token, at));
    at
}

/// The exact `Instant` the attempt's `Clone` fixed for this deadline token.
fn same(
    deadlines: &HashMap<Token, (u64, Instant)>,
    binding: WorkerBinding,
    deadline: Deadline,
) -> Option<Instant> {
    deadlines
        .get(&binding.attempt.0)
        .filter(|(token, _)| *token == deadline.token)
        .map(|(_, at)| *at)
}

fn coded<T>(r: Result<T, Error>, ok: impl FnOnce(T) -> QReply) -> QReply {
    r.map_or_else(|e| QReply::Fail(error_code(e)), ok)
}

/// One step on the actor's opaque host; every handle is re-validated by `OpaqueHost`.
fn serve<P: InstalledQualifier>(
    h: &mut OpaqueHost<NativeQualifierHost<P>>,
    deadlines: &mut HashMap<Token, (u64, Instant)>,
    call: QCall,
) -> QReply {
    let r = Ref::from_wire;
    match call {
        QCall::Attest => coded(h.attest_scope(), QReply::Scope),
        QCall::Pin(plan) => coded(h.pin_assets(&plan), |a| QReply::Slot(a.wire())),
        QCall::Create(scope, name, limits) => match h.create_leaf(&scope, &name, limits) {
            LeafCreation::Bound(l, key) => QReply::Code(0, Some((l.wire(), Some(key)))),
            LeafCreation::NeverCreated => QReply::Code(1, None),
            LeafCreation::Collision => QReply::Code(2, None),
            LeafCreation::Unknown => QReply::Code(3, None),
        },
        QCall::Bind(scope, name, key) => match h.bind_leaf(&scope, &name, key) {
            LeafBinding::Exact(l) => QReply::Code(0, Some((l.wire(), None))),
            LeafBinding::Missing => QReply::Code(1, None),
            LeafBinding::Collision => QReply::Code(2, None),
            LeafBinding::Unknown => QReply::Code(3, None),
        },
        QCall::Clone(leaf, assets, binding, deadline) => {
            let at = cache_deadline(deadlines, binding, deadline);
            match h.clone_gated(&r(leaf), &r(assets), binding, at) {
                Spawn::Child(c) => QReply::Code(0, Some((c.wire(), None))),
                Spawn::NeverCreated => QReply::Code(1, None),
                Spawn::Unknown => QReply::Code(2, None),
            }
        }
        QCall::Identify(c) => QReply::Key(h.identify(&r(c))),
        QCall::ReadReady(c) => match h.read_ready(&r(c)) {
            Poll::Pending => QReply::Pending,
            Poll::Ready(v) => QReply::Ready(v),
        },
        QCall::WorkerAlive(b) => QReply::Flag(h.worker_alive(b)),
        QCall::Go(c, b, deadline) => match same(deadlines, b, deadline) {
            Some(at) => match h.issue_go(&r(c), b, at) {
                GoDelivery::Sent => QReply::Code(0, None),
                GoDelivery::NeverSent => QReply::Code(1, None),
                GoDelivery::Unknown => QReply::Code(2, None),
            },
            None => QReply::Code(1, None),
        },
        QCall::Exec(c) => match h.observe_exec(&r(c)) {
            Poll::Pending => QReply::Pending,
            Poll::Ready(v) => QReply::Exec(v),
        },
        QCall::Qmp(c, b, deadline) => match same(deadlines, b, deadline) {
            Some(at) => coded(h.handoff_qmp(&r(c), b, at), |()| QReply::Unit),
            None => QReply::Fail(error_code(Error::Invalid)),
        },
        QCall::Report(b) => match h.worker_report(b) {
            WorkerPoll::Pending => QReply::Report(0, None),
            WorkerPoll::Lost => QReply::Report(1, None),
            WorkerPoll::Report(rep) => QReply::Report(2, Some((rep.binding, rep.result))),
        },
        QCall::Close(b, c) => {
            h.close_channels(b, c.map(r).as_ref());
            QReply::Unit
        }
        QCall::Kill(l, key) => coded(h.kill_leaf(&r(l), key), |k| {
            QReply::Code(
                match k {
                    Kill::Expected => 0,
                    Kill::UncertainCause => 1,
                    Kill::ForeignMembership => 2,
                },
                None,
            )
        }),
        QCall::Foreign(l) => QReply::Flag(h.foreign_membership(&r(l))),
        QCall::ReadyForStart => QReply::Flag(h.ready_for_start()),
        QCall::Retire(a) => {
            h.retire_quarantined(a);
            QReply::Unit
        }
        QCall::Reap(c) => match h.try_reap(&r(c)) {
            Wait::Pending => QReply::Reaped(0, None),
            Wait::Consumed(reap) => QReply::Reaped(1, Some(reap)),
            Wait::ConsumedUnidentifiable => QReply::Reaped(2, None),
            Wait::Error => QReply::Reaped(3, None),
            Wait::LostCustody => QReply::Reaped(4, None),
        },
        QCall::Populated(l, reaped) => {
            let occupancy = if reaped {
                LeafOccupancy::ReapedChild
            } else {
                LeafOccupancy::NoAuthorizedMember
            };
            QReply::Populated(h.populated(&r(l), occupancy))
        }
        QCall::Classify(scope, key) => QReply::Code(
            match h.classify_process(&scope, key) {
                ProcessState::Live => 0,
                ProcessState::Zombie => 1,
                ProcessState::Absent => 2,
                ProcessState::Collision => 3,
                ProcessState::Unknown => 4,
            },
            None,
        ),
        QCall::NoSpawn(a) => QReply::Flag(h.prove_no_spawn(a)),
        QCall::Reconcile(o, c, plan) => QReply::Flag(h.reconcile_holds(&o, &c, &plan)),
        QCall::Release(o, c, plan, held) => {
            let mut assets = held.map(r);
            let ok = h.release_holds(&o, &c, &plan, &mut assets);
            QReply::Released(ok, assets.map(|a| a.wire()))
        }
        QCall::Remove(scope, name, key) => QReply::Flag(h.remove_if_same_empty(&scope, &name, key)),
        QCall::Qualified(a, d) => coded(h.qualified(a, d), |()| QReply::Unit),
    }
}

#[cfg(test)]
pub(crate) use tests::with_peer_charge;
#[cfg(test)]
pub(in crate::vm) use tests::{drive_native_observer, late_terminal};

#[cfg(test)]
#[path = "qualifier/tests.rs"]
mod tests;
