//! Qualifier route (alignment §4.9): the service runs `Supervisor<RemoteQualifierHost, J>` with
//! its own `JournalAuthority`; [`RemoteQualifierHost`] maps each host method onto one
//! `QualifierStep` exchange with the actor's [`OpaqueHost`]. Assets, leaves and children are
//! opaque, non-cloneable slot references the actor validates against its host session; a stale
//! or foreign slot refuses with no effect. Deadlines cross as remaining milliseconds, never as
//! an `Instant`, and a worker report's completion time is the service's own receipt time. The
//! qualifier path never sends guest Resume. Every transport failure maps to the conservative
//! answer (unknown, lost, not ready, or foreign membership).
#![forbid(unsafe_code)]

use super::{ActorEnv, ActorRpc, NESTED, kernel::ActorCgroup};
use crate::{
    service::linux_test_installed::protocol::{Scope as WireScope, Verb},
    vm::{
        linux_kvm_paused::native::{ActorQualifier, OpaqueHost, Ref, open_installed},
        linux_kvm_worker::{
            AttemptId, Disposition, Error, ExecIdentity, GoDelivery, JournalAuthority, Kill,
            LeafBinding, LeafCreation, LeafKey, LeafOccupancy, Limits, Plan, ProcessKey,
            ProcessState, Ready, Reap, Scope, Spawn, Supervisor, SupervisorQualifierHost, Token,
            Wait, WorkerBinding, WorkerPoll, WorkerReport,
        },
        linux_test_admission::owner_custody::InstalledIssuer,
        qmp::ChannelError,
    },
};
use serde::{Deserialize, Serialize};
use std::{path::Path, sync::Arc, task::Poll, time::Duration};
use tokio::time::Instant;

type Slot = (Token, u64);
/// A coded outcome with the minted slot (and leaf key) it carries, if any.
type Coded = (u8, Option<(Slot, Option<LeafKey>)>);
const STEP_POLL: Duration = Duration::from_millis(20);

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum QCall {
    Attest,
    Pin(Plan),
    Create(Scope, String, Limits),
    Bind(Scope, String, Option<LeafKey>),
    Clone(Slot, Slot, WorkerBinding, u64),
    Identify(Slot),
    ReadReady(Slot),
    WorkerAlive(WorkerBinding),
    Go(Slot, WorkerBinding, u64),
    Exec(Slot),
    Qmp(Slot, WorkerBinding, u64),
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

const ERRORS: [Error; 6] = [
    Error::Invalid,
    Error::Storage,
    Error::Busy,
    Error::Capacity,
    Error::Conflict,
    Error::Stale,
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

/// A service-held reference to one actor-held object; it is not `Clone`.
pub(crate) struct Remote(Slot);

/// Service-side `SupervisorQualifierHost` over the authenticated actor session.
pub(crate) struct RemoteQualifierHost {
    rpc: Arc<dyn ActorRpc>,
    scope: WireScope,
}

impl RemoteQualifierHost {
    pub(crate) fn new(rpc: Arc<dyn ActorRpc>, scope: WireScope) -> Self {
        Self { rpc, scope }
    }

    fn q(&self, call: &QCall) -> Option<QReply> {
        let body = serde_json::to_vec(call).ok()?;
        let (verb, reply) = self
            .rpc
            .call(Verb::QualifierStep, self.scope, body, NESTED, None)
            .ok()?;
        (verb == Verb::Status).then_some(())?;
        serde_json::from_slice(&reply).ok()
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
}

impl SupervisorQualifierHost for RemoteQualifierHost {
    type Assets = Remote;
    type Leaf = Remote;
    type Child = Remote;

    fn attest_scope(&mut self) -> Result<Scope, Error> {
        match self.q(&QCall::Attest) {
            Some(QReply::Scope(s)) => Ok(s),
            Some(QReply::Fail(c)) => Err(error(c)),
            _ => Err(Error::Invalid),
        }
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
        match self.code(&QCall::Clone(leaf.0, assets.0, binding, budget(deadline))) {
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
        match self.code(&QCall::Go(child.0, binding, budget(deadline))) {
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
        self.unit(&QCall::Qmp(child.0, binding, budget(deadline)))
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

/// One installed qualification: the service-side supervisor plus the actor's release gate.
struct InstalledQualification<J: JournalAuthority> {
    supervisor: Supervisor<RemoteQualifierHost, J>,
    gate: RemoteQualifierHost,
}

impl<J: JournalAuthority> InstalledQualification<J> {
    fn open(
        rpc: &Arc<dyn ActorRpc>,
        scope: WireScope,
        journal: J,
        directory: &Path,
        capacity: u64,
    ) -> Result<Self, Error> {
        let host = RemoteQualifierHost::new(Arc::clone(rpc), scope);
        Ok(Self {
            supervisor: Supervisor::open(host, journal, directory, capacity)?,
            gate: RemoteQualifierHost::new(Arc::clone(rpc), scope),
        })
    }

    /// Drives one fresh attempt to its receipt. Only the same attempt's durable `Qualified`
    /// terminal, confirmed by the actor's release gate, qualifies; recovery never does.
    fn qualify(&mut self, plan: Plan, cutoff: Instant) -> Result<(), Error> {
        let attempt = plan.attempt;
        let _observer = self.supervisor.start(plan, cutoff)?;
        let receipt = loop {
            if let Some(receipt) = self.supervisor.step()? {
                break receipt;
            }
            if Instant::now() >= cutoff {
                return Err(Error::Stale);
            }
            std::thread::sleep(STEP_POLL);
        };
        if receipt.attempt() != attempt || receipt.disposition() != Disposition::Qualified {
            return Err(Error::Invalid);
        }
        self.gate
            .unit(&QCall::Qualified(attempt, Disposition::Qualified))
    }
}

type Qualify =
    Arc<dyn Fn(&Arc<dyn ActorRpc>, WireScope, &Path, Instant) -> Result<(), Error> + Send + Sync>;

/// The service's qualifier inputs: its own journal permit (whose protected writer is the
/// installed storage writer) and the paused-qualifier plan from the held asset anchors. Both
/// are composed by the caller (F-3e); the route never invents either. Cloning shares them, so
/// a retried qualification starts over with a fresh permit and plan.
#[derive(Clone)]
pub(crate) struct QualifierInputs(Qualify);

impl QualifierInputs {
    /// Each attempt opens `journal()` afresh and reads `plan()` only after the journal opens.
    /// The journal's capacity is the derived qualifier charge (ADR 0100 X05 addendum), so it
    /// admits exactly one charged attempt at a time.
    pub(in crate::vm) fn new<J, F, P>(journal: F, plan: P) -> Self
    where
        J: JournalAuthority + 'static,
        F: Fn() -> J + Send + Sync + 'static,
        P: Fn() -> Result<Plan, Error> + Send + Sync + 'static,
    {
        Self(Arc::new(move |rpc, scope, directory, cutoff| {
            let capacity = qualifier_capacity().ok_or(Error::Invalid)?;
            let mut run = InstalledQualification::open(rpc, scope, journal(), directory, capacity)?;
            run.qualify(plan()?, cutoff)
        }))
    }

    /// Live inputs from the producers' custody; any producer refusal is `Invalid`.
    pub(crate) fn from_custody(custody: Arc<dyn QualifierCustody>) -> Self {
        let permit = Arc::clone(&custody);
        let plan = move || serde_json::from_slice(&custody.plan().ok()?).ok();
        Self::new(
            move || CustodyPermit(Arc::clone(&permit)),
            move || plan().ok_or(Error::Invalid),
        )
    }
}

/// The qualifier journal's charge capacity: the derived paused-qualifier charge.
pub(in crate::vm) fn qualifier_capacity() -> Option<u64> {
    crate::vm::linux_storage::native::installed::derived_budget().map(|budget| budget.charge_bytes)
}

/// The enrolled storage producers' qualifier custody: the installed writer's journal permit
/// and the paused-qualifier plan read from the held asset anchors (a JSON `Plan`).
pub(crate) trait QualifierCustody: Send + Sync {
    fn journal_permit(&self, directory: &Path) -> anyhow::Result<()>;
    /// The current-writer exclusivity check alone, without a journal directory (ADR 0100 X05
    /// addendum, X06 `permit`).
    fn writer_permit(&self) -> anyhow::Result<()>;
    fn plan(&self) -> anyhow::Result<Vec<u8>>;
    /// A fresh read-only descriptor of the held SeaBIOS file and its enrollment generation
    /// (ADR 0100 X05 addendum, X06 `Media` role 7).
    fn held_seabios(&self) -> anyhow::Result<(std::fs::File, u64)>;
}
/// The writer permit, checked by the producers' custody on every journal open.
struct CustodyPermit(Arc<dyn QualifierCustody>);

impl JournalAuthority for CustodyPermit {
    type Permit<'a> = ();
    fn journal_permit(&self, directory: &Path) -> Result<(), Error> {
        self.0.journal_permit(directory).map_err(|_| Error::Invalid)
    }
}

/// Runs one installed qualification over the actor session, or refuses. Without composed
/// inputs nothing is journaled or spawned.
pub(crate) fn qualify_installed(
    rpc: &Arc<dyn ActorRpc>,
    scope: WireScope,
    directory: &Path,
    cutoff: Instant,
    inputs: Option<QualifierInputs>,
) -> anyhow::Result<()> {
    let refused = |e: Error| anyhow::anyhow!("installed qualification refused: {e:?}");
    let QualifierInputs(run) = inputs.ok_or_else(|| {
        anyhow::anyhow!("installed qualification refused: no journal permit or asset plan")
    })?;
    run(rpc, scope, directory, cutoff).map_err(refused)
}

type ActorHost =
    OpaqueHost<crate::vm::linux_kvm_paused::native::NativeQualifierHost<ActorQualifier>>;

/// Actor side: the one opaque qualifier host of this session, or none when the kernel roots
/// could not be held (every step then refuses).
pub(super) struct ActorQualifierBridge {
    host: Option<ActorHost>,
}

impl ActorQualifierBridge {
    pub(super) fn open(
        issuer: Arc<InstalledIssuer>,
        env: &ActorEnv,
        runtime: &tokio::runtime::Handle,
        cgroup: Option<Arc<ActorCgroup>>,
    ) -> Self {
        let provider = ActorQualifier::new(issuer, Arc::clone(&env.stager), cgroup);
        let host = open_installed(provider, runtime.clone())
            .and_then(OpaqueHost::new)
            .ok();
        Self { host }
    }

    pub(super) fn handle(&mut self, body: &[u8]) -> Option<(Verb, Vec<u8>)> {
        let call: QCall = serde_json::from_slice(body).ok()?;
        let reply = serve(self.host.as_mut()?, call);
        Some((Verb::Status, serde_json::to_vec(&reply).ok()?))
    }
}

fn after(ms: u64) -> Instant {
    Instant::now() + Duration::from_millis(ms)
}

fn coded<T>(r: Result<T, Error>, ok: impl FnOnce(T) -> QReply) -> QReply {
    r.map_or_else(|e| QReply::Fail(error_code(e)), ok)
}

/// One step on the actor's opaque host; every handle is re-validated by `OpaqueHost`.
fn serve(h: &mut ActorHost, call: QCall) -> QReply {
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
        QCall::Clone(leaf, assets, binding, ms) => {
            match h.clone_gated(&r(leaf), &r(assets), binding, after(ms)) {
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
        QCall::Go(c, b, ms) => match h.issue_go(&r(c), b, after(ms)) {
            GoDelivery::Sent => QReply::Code(0, None),
            GoDelivery::NeverSent => QReply::Code(1, None),
            GoDelivery::Unknown => QReply::Code(2, None),
        },
        QCall::Exec(c) => match h.observe_exec(&r(c)) {
            Poll::Pending => QReply::Pending,
            Poll::Ready(v) => QReply::Exec(v),
        },
        QCall::Qmp(c, b, ms) => coded(h.handoff_qmp(&r(c), b, after(ms)), |()| QReply::Unit),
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
