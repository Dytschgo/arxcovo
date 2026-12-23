//! Guest journal route (alignment §4.7): the actor's `GuestJournal` proxy and the service's
//! journal server. Calls cross as typed data only; the service validates every query again and
//! applies it with its **own** `LedgerAuthority`, ignoring the actor's. `MarkClosed` never
//! crosses: the actor sends a bounded closure report, and the service seals it with
//! `seal_remote_same_boot` against its own held leaf, its own pidfd and its own clock.
//!
//! Descriptor roles are decided here, by the receiver: `Reserve` carries exactly the attempt's
//! leaf directory and `BirthRecorded` exactly the child's pidfd; every other call carries none.
//! Both are verified against the service's own reservation and kernel view before the ledger is
//! touched, and registered with the service's [`LeafRegistry`] only after the ledger accepts.
#![forbid(unsafe_code)]

mod records;
mod wire;
pub(super) use records::RecordsProxy;
pub(crate) use records::{Export, GuestInputs, GuestProfile, run_publisher};

use super::{
    ActorChannel, JournalServer,
    kernel::{ActorCgroup, child_pidfd},
    leaves::LeafRegistry,
};
use crate::{
    mcp::vm::linux_test_run::BootIdentity,
    service::linux_test_installed::protocol::Scope,
    store::vm::{VmStore, linux_test::start_permit::CancelOutcome},
    vm::{
        Id,
        linux_storage::native::installed::InstalledStorageCustody,
        linux_test_admission::{
            AdmissionError, Disposition, Refusal, Result as AdmitResult,
            native::{
                ActiveCapacityCharge, ActorSession, AttemptPhase, AttemptRecord, AttemptTransition,
                ClosedAttemptEvidence, GuestJournal, LedgerAuthority, LocalGuestJournal,
                ReleaseRouteKind, ReplayQuery, ReserveAttempt, ServiceWitness, StorageWriterGrant,
                closure_report, seal_closure_report,
            },
            owner_custody::InstalledOwnerScope,
        },
    },
};
#[cfg(test)]
pub(in crate::vm) use records::issue_probe_receipt;
#[cfg(test)]
pub(crate) use records::{ScriptedDispose, dispose_through_records};
use std::{
    collections::HashMap,
    fs::File,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    sync::{Arc, Mutex, PoisonError},
    time::Instant,
};
#[cfg(test)]
use wire::WireQuery;
use wire::{
    JournalCall, JournalReply, WireTransition, disposition, disposition_code, query, reserve,
    wire_query, wire_reserve,
};

/// Most boots whose last validated query the service remembers per session.
const REMEMBERED_MAX: usize = 64;

/// Actor-side `GuestJournal`: each call is a nested request on the served session. The last
/// query names the record a later closure report belongs to. With the held cgroup hierarchy,
/// `Reserve` carries the reserved leaf found by identity and `BirthRecorded` the child pidfd.
pub(super) struct ActorJournalProxy {
    channel: ActorChannel,
    invocation: Id,
    cgroup: Option<Arc<ActorCgroup>>,
    sequence: Mutex<u64>,
    last_query: Mutex<Option<ReplayQuery>>,
    leaves: Mutex<HashMap<(Id, Id), File>>,
}

impl ActorJournalProxy {
    pub(super) fn new(
        channel: ActorChannel,
        invocation: Id,
        cgroup: Option<Arc<ActorCgroup>>,
    ) -> Self {
        Self {
            channel,
            invocation,
            cgroup,
            sequence: Mutex::new(0),
            last_query: Mutex::new(None),
            leaves: Mutex::default(),
        }
    }

    /// One nested call bound to the served request (ADR 0101 A.5): the channel supplies that
    /// request's own scope and caps the deadline by it; a transition names its revision.
    fn send(&self, call: &JournalCall, fds: &[BorrowedFd<'_>]) -> AdmitResult<JournalReply> {
        let body = serde_json::to_vec(call).map_err(|_| Refusal::GateClosed)?;
        let revision = match call {
            JournalCall::Transition { target, .. } => {
                Some(u64::try_from(target.2).map_err(|_| Refusal::Ledger)?)
            }
            _ => None,
        };
        let reply = self
            .channel
            .journal(revision, body, fds)
            .map_err(|_| Refusal::GateClosed)?;
        serde_json::from_slice(&reply).map_err(|_| Refusal::GateClosed)
    }

    fn remember(&self, q: &ReplayQuery) {
        *self
            .last_query
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(q.clone());
    }

    /// Turns a closure proof into its bounded report; the proof never leaves the actor.
    fn closed(
        &self,
        revision: i64,
        route: ReleaseRouteKind,
        ev: &ClosedAttemptEvidence,
    ) -> AdmitResult<WireTransition> {
        let q = self
            .last_query
            .lock()
            .map_err(|_| Refusal::Hierarchy)?
            .clone()
            .ok_or(Refusal::CleanupUnconfirmed)?;
        let mut seq = self.sequence.lock().map_err(|_| Refusal::Hierarchy)?;
        let report = closure_report(ev, self.invocation, *seq, revision)?;
        *seq = seq.checked_add(1).ok_or(Refusal::Hierarchy)?;
        Ok(WireTransition::Closed(
            route,
            Box::new(wire_query(&q)?),
            report,
        ))
    }

    /// The child pidfd for `BirthRecorded(child)`: the single member of the reserved leaf,
    /// observed by the actor as its own child with exactly that birth id.
    fn birth_pidfd(&self, key: (Id, Id), child: Id) -> AdmitResult<OwnedFd> {
        let leaves = self.leaves.lock().map_err(|_| Refusal::Hierarchy)?;
        let leaf = leaves.get(&key).ok_or(Refusal::Child)?;
        let (born, pidfd) = child_pidfd(leaf).map_err(|_| Refusal::Child)?;
        (born == child).then_some(pidfd).ok_or(Refusal::Child)
    }

    fn transit(
        &self,
        target: (Id, Id, i64),
        reconcile: bool,
        tr: AttemptTransition,
    ) -> AdmitResult<AttemptRecord> {
        let mut pidfd = None;
        let closing = matches!(tr, AttemptTransition::MarkClosed(..));
        let tr = match tr {
            AttemptTransition::LeafConfigured => WireTransition::LeafConfigured,
            AttemptTransition::SpawnIntent => WireTransition::SpawnIntent,
            AttemptTransition::BirthRecorded(id) => {
                pidfd = Some(self.birth_pidfd((target.0, target.1), id)?);
                WireTransition::BirthRecorded(id)
            }
            AttemptTransition::BirthUncertain(id) => WireTransition::BirthUncertain(id),
            AttemptTransition::Ready => WireTransition::Ready,
            AttemptTransition::ExecIntent => WireTransition::ExecIntent,
            AttemptTransition::GoConfirmed => WireTransition::GoConfirmed,
            AttemptTransition::PausedObserved => WireTransition::PausedObserved,
            AttemptTransition::ResumeIntent => WireTransition::ResumeIntent,
            AttemptTransition::RunningConfirmed => WireTransition::RunningConfirmed,
            AttemptTransition::StopIntent(r) => WireTransition::StopIntent(r),
            AttemptTransition::RecordForeignMember(b) => WireTransition::RecordForeignMember(b),
            AttemptTransition::SettleRuntime(d) => {
                WireTransition::SettleRuntime(disposition_code(d))
            }
            AttemptTransition::Quarantine(b) => WireTransition::Quarantine(b),
            AttemptTransition::MarkClosed(route, ev) => self.closed(target.2, route, &ev)?,
        };
        let fds: Vec<BorrowedFd<'_>> = pidfd.iter().map(AsFd::as_fd).collect();
        let call = JournalCall::Transition {
            target,
            reconcile,
            tr,
        };
        match self.send(&call, &fds)? {
            JournalReply::Record(Some(rec)) => {
                if closing && let Ok(mut leaves) = self.leaves.lock() {
                    leaves.remove(&(target.0, target.1));
                }
                Ok(*rec)
            }
            _ => Err(Refusal::Ledger),
        }
    }
}

impl GuestJournal for ActorJournalProxy {
    fn authenticate_replay(
        &self,
        q: &ReplayQuery,
        _: &LedgerAuthority,
    ) -> AdmitResult<Option<Disposition>> {
        self.remember(q);
        match self.send(&JournalCall::Replay(wire_query(q)?), &[])? {
            JournalReply::Disposition(d) => d.map(disposition).transpose(),
            _ => Err(Refusal::Ledger),
        }
    }
    fn read_attempt(
        &self,
        q: &ReplayQuery,
        _: &LedgerAuthority,
    ) -> AdmitResult<Option<AttemptRecord>> {
        self.remember(q);
        match self.send(&JournalCall::Read(wire_query(q)?), &[])? {
            JournalReply::Record(rec) => Ok(rec.map(|r| *r)),
            _ => Err(Refusal::Ledger),
        }
    }
    fn active_charge(
        &self,
        inst: Id,
        _: &LedgerAuthority,
    ) -> AdmitResult<Option<ActiveCapacityCharge>> {
        match self.send(&JournalCall::Charge(inst), &[])? {
            JournalReply::Charge(c) => {
                Ok(
                    c.map(|(charge, phase, sticky_charge)| ActiveCapacityCharge {
                        charge,
                        phase,
                        sticky_charge,
                    }),
                )
            }
            _ => Err(Refusal::Ledger),
        }
    }
    /// The reserved leaf travels with the reservation; without the held hierarchy (or with no
    /// leaf of exactly that identity) nothing is sent and the service refuses.
    fn reserve(
        &self,
        req: &ReserveAttempt,
        _: &LedgerAuthority,
    ) -> Result<AttemptRecord, AdmissionError> {
        self.remember(&req.query);
        let leaf = self
            .cgroup
            .as_ref()
            .and_then(|c| c.find_leaf((req.leaf.volume, req.leaf.file)).ok());
        let fds: Vec<BorrowedFd<'_>> = leaf.iter().map(AsFd::as_fd).collect();
        let call = JournalCall::Reserve(Box::new(wire_reserve(req)?));
        let reply = self.send(&call, &fds)?;
        match reply {
            JournalReply::Record(Some(rec)) => {
                if let Some(leaf) = leaf {
                    self.leaves
                        .lock()
                        .map_err(|_| Refusal::Hierarchy)?
                        .insert((rec.installation, rec.operation_id()), leaf);
                }
                Ok(*rec)
            }
            JournalReply::Replayed(code) => Err(AdmissionError::Replay(disposition(code)?)),
            _ => Err(AdmissionError::Refused(Refusal::Ledger)),
        }
    }
    fn transition(
        &self,
        target: (Id, Id, i64),
        _: &LedgerAuthority,
        tr: AttemptTransition,
    ) -> AdmitResult<AttemptRecord> {
        self.transit(target, false, tr)
    }
    fn reconcile(
        &self,
        target: (Id, Id, i64),
        _: &LedgerAuthority,
        tr: AttemptTransition,
    ) -> AdmitResult<AttemptRecord> {
        self.transit(target, true, tr)
    }
}

/// The service's guest ledger and its own ledger authority: the B2-attested owner scope and
/// the storage custody's current writer grant, read afresh for every use (ADR 0100 Step
/// 3c-2). Without a ledger the journal server refuses every call.
pub(crate) struct ServiceLedger {
    journal: Arc<LocalGuestJournal>,
    scope: InstalledOwnerScope,
    grants: Arc<dyn WriterGrants>,
    live: Arc<dyn LiveAuthorization>,
    sources: records::Sources,
}

/// The storage custody's writer grant cell: always the current writer session's grant, written
/// only by the custody thread. A withdrawn or unhealthy writer refuses.
pub(in crate::vm) trait WriterGrants: Send + Sync {
    fn current(&self) -> AdmitResult<StorageWriterGrant>;
}

/// The service's live authorization of its pair's generation (ADR 0101 A.5): one journal
/// effect runs only while the generation is live, serialized with its revocation.
pub(crate) trait LiveAuthorization: Send + Sync {
    /// Runs `apply` once if live before `until`; `false` if it did not run.
    fn authorize(&self, until: Instant, apply: &mut dyn FnMut()) -> bool;

    fn authorize_guest(
        &self,
        until: Instant,
        _grant: Option<(Id, u8, &[u8])>,
        apply: &mut dyn FnMut(),
    ) -> bool {
        self.authorize(until, apply)
    }

    /// The generation is no longer live: closing, revoked (`Acknowledged` included) or
    /// fenced. One of the ADR 0100 X06 contract 6 actor-loss triggers.
    fn lost_generation(&self) -> bool {
        false
    }
}

impl LiveAuthorization
    for crate::service::linux_test_installed::peer::generation::GenerationWriter
{
    fn authorize(&self, until: Instant, apply: &mut dyn FnMut()) -> bool {
        Self::authorize(self, until, apply).is_ok()
    }

    fn lost_generation(&self) -> bool {
        !self.live()
    }
}

/// Test ledgers' generation: always live.
#[cfg(test)]
struct AlwaysLive;

#[cfg(test)]
impl LiveAuthorization for AlwaysLive {
    fn authorize(&self, until: Instant, apply: &mut dyn FnMut()) -> bool {
        let live = Instant::now() < until;
        if live {
            apply();
        }
        live
    }
}

/// A test ledger's fixed authority's writer grant.
#[cfg(test)]
struct FixedGrant(Box<LedgerAuthority>);

#[cfg(test)]
impl WriterGrants for FixedGrant {
    fn current(&self) -> AdmitResult<StorageWriterGrant> {
        Ok(self.0.storage_writer)
    }
}

/// A composed test's writer grant: the store's own current writer row, re-read at every use.
#[cfg(test)]
struct StoreGrant(Arc<VmStore>);

#[cfg(test)]
impl WriterGrants for StoreGrant {
    fn current(&self) -> AdmitResult<StorageWriterGrant> {
        self.0
            .read_only(|db| {
                Ok(db.query_row(
                    "SELECT binding,epoch FROM linux_test_writer_v1 WHERE singleton=1",
                    [],
                    |r| {
                        Ok(StorageWriterGrant {
                            binding: r.get(0)?,
                            epoch: r.get(1)?,
                        })
                    },
                )?)
            })
            .map_err(|_| Refusal::Binding)
    }
}

/// Composed route tests: the service's own journal server and ledger over `store`'s guest
/// journal, for an attested owner with `(uid, gid)` and the store's current writer.
#[cfg(test)]
pub(crate) fn composed_server(
    store: Arc<VmStore>,
    owner: (u32, u32),
) -> anyhow::Result<(Arc<dyn JournalServer>, Arc<dyn LedgerView>)> {
    composed_server_with(store, owner, None)
}

/// [`composed_server`], and with `disposal` its nested Dispose runs the records path under the
/// given release authorization up to the scripted storage answer.
#[cfg(test)]
pub(crate) fn composed_server_with(
    store: Arc<VmStore>,
    (uid, gid): (u32, u32),
    disposal: Option<(Arc<dyn LiveAuthorization>, records::ScriptedDispose)>,
) -> anyhow::Result<(Arc<dyn JournalServer>, Arc<dyn LedgerView>)> {
    use crate::vm::linux_test_admission::{
        native::tests::make_authority, owner_custody::fixtures::attest_scope,
    };
    let mut id = make_authority(1, [1; 32]).scope.identity();
    (id.owner.uid, id.owner.primary_gid) = (uid, gid);
    let scope = attest_scope(&id, &id).map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let journal = LocalGuestJournal::new(store.clone()).map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let mut ledger = ServiceLedger::with_grants(
        Arc::new(journal),
        &scope,
        Arc::new(StoreGrant(store)),
        Arc::new(AlwaysLive),
    );
    if let Some((release, dispose)) = disposal {
        ledger.sources = records::Sources::composed(release, dispose);
    }
    let leaves = Arc::new(LeafRegistry::new(std::process::id()));
    let server = Arc::new(GuestJournalServer::new(
        ledger,
        leaves,
        id.actor.id,
        id.boot,
    ));
    Ok((server.clone(), server))
}

impl ServiceLedger {
    /// P3 (ADR 0100 Decision 2 and 3): the B2 service witness of the accepted `session`, then
    /// the matching nonzero P1 writer epoch, and only then the custody's writer grants and
    /// the store's guest journal. Every journal effect is serialized with `live`.
    ///
    /// # Errors
    ///
    /// A refused witness, a missing or mismatched P1 writer epoch (no grant or journal is
    /// touched), unavailable writer grants or journal.
    pub(crate) fn attested(
        session: &crate::service::linux_test_installed::ActorSession,
        store: Arc<VmStore>,
        custody: &Arc<InstalledStorageCustody>,
        live: Arc<dyn LiveAuthorization>,
        release: Arc<dyn LiveAuthorization>,
        inputs: GuestInputs,
    ) -> anyhow::Result<Self> {
        let scope = InstalledOwnerScope::attest_accepted(session)
            .map_err(|refusal| anyhow::anyhow!("B2 service witness refused: {refusal:?}"))?;
        let epoch = scope.identity().writer_epoch;
        anyhow::ensure!(
            epoch != [0; 16] && custody.writer_epoch_id() == Some(epoch),
            "missing or mismatched P1 writer epoch"
        );
        anyhow::ensure!(custody.owns_store(&store), "P1 store mismatch");
        let grants = custody.writer_grants()?;
        let sources = records::Sources::installed(
            session.enrolled()?,
            scope,
            store.clone(),
            grants.clone(),
            custody.clone(),
            release,
            inputs,
        )?;
        let journal: Arc<LocalGuestJournal> = Arc::new(
            LocalGuestJournal::new(store)
                .map_err(|refusal| anyhow::anyhow!("guest journal: {refusal:?}"))?,
        );
        Ok(Self {
            journal,
            scope,
            grants,
            live,
            sources,
        })
    }

    /// A ledger over `journal` whose authority is `scope` with the writer `grants`' current
    /// grant at each use.
    #[cfg(test)]
    pub(in crate::vm) fn with_grants(
        journal: Arc<LocalGuestJournal>,
        scope: &InstalledOwnerScope,
        grants: Arc<dyn WriterGrants>,
        live: Arc<dyn LiveAuthorization>,
    ) -> Self {
        Self {
            journal,
            scope: *scope,
            grants,
            live,
            sources: records::Sources::default(),
        }
    }

    /// A fixed-authority test ledger.
    #[cfg(test)]
    pub(in crate::vm) fn new(journal: Arc<LocalGuestJournal>, auth: Box<LedgerAuthority>) -> Self {
        Self::authorized(journal, auth, Arc::new(AlwaysLive))
    }

    /// A fixed-authority test ledger whose every journal effect is serialized with `live`.
    #[cfg(test)]
    pub(in crate::vm) fn authorized(
        journal: Arc<LocalGuestJournal>,
        auth: Box<LedgerAuthority>,
        live: Arc<dyn LiveAuthorization>,
    ) -> Self {
        let scope = auth.scope;
        Self::with_grants(journal, &scope, Arc::new(FixedGrant(auth)), live)
    }

    /// The service's authority now: the attested scope with the current writer grant.
    fn auth(&self) -> AdmitResult<LedgerAuthority> {
        Ok(LedgerAuthority {
            scope: self.scope,
            storage_writer: self.grants.current()?,
        })
    }
}

/// The service ledger's own view of one boot's attempt record (never the actor's word).
pub(crate) trait LedgerView: Send + Sync {
    /// The record is durably closed (or settled released) for exactly this boot.
    fn closed(&self, boot: &BootIdentity) -> bool;
    /// The record is confirmed running for exactly this boot.
    fn running(&self, boot: &BootIdentity) -> bool;
    /// Cancels exactly this registered boot's unused reservation permission under the service's
    /// own current authority, committing before `cutoff` (ADR 0096 addition, 2026-12-23).
    fn cancel_unreserved(&self, boot: &BootIdentity, cutoff: Instant) -> LocalCancel;
}

/// What the service's own ledger established about a boot's unused reservation permission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LocalCancel {
    /// The exact boot's unused permission is cancelled: the boot is released.
    Cancelled,
    /// Nothing was cancelled and nothing contradicts the ordinary attempt route: no permission
    /// (registered before V26, or its scope settled), a reserved one, or a transient failure
    /// (no current writer grant, the store lock, the cutoff, a store error) that read nothing
    /// conclusive. The unchanged actor route decides; its evidence still needs the actor's
    /// `Released` and the ledger's own closed record.
    NotCancelled,
    /// The boot's pending or cancelled permission names another target, fails the shared
    /// verifier, is named by an attempt, or its run is already released. No release evidence
    /// follows and the actor is not asked.
    Contradicted,
}

/// Service-side journal server for one authenticated actor session.
pub(crate) struct GuestJournalServer {
    ledger: ServiceLedger,
    leaves: Arc<LeafRegistry>,
    session: Mutex<ActorSession>,
    queries: Mutex<HashMap<BootIdentity, ReplayQuery>>,
}

/// The served request's own attempt as the service set its scope: `(vm, boot)`. The nested
/// frame's scope is already bound to that request by the service session, so this is local
/// service state, never the actor's word.
#[derive(Clone, Copy)]
struct Served {
    vm: Id,
    boot: Id,
    cutoff: Instant,
}

impl Served {
    fn of(scope: &Scope, cutoff: Instant) -> Self {
        Self {
            vm: scope.operation,
            boot: scope.transaction,
            cutoff,
        }
    }

    fn check(self) -> AdmitResult<()> {
        (Instant::now() < self.cutoff)
            .then_some(())
            .ok_or(Refusal::GateClosed)
    }

    fn names(self, boot: &BootIdentity) -> bool {
        boot.vm.vm_id == self.vm && boot.boot_id == self.boot
    }
}

/// The exact descriptor role a call may carry: one leaf with `Reserve`, one pidfd with
/// `BirthRecorded`, none with anything else.
fn roles_match(call: &JournalCall, fds: usize) -> bool {
    let expected = match call {
        JournalCall::Reserve(_)
        | JournalCall::Transition {
            tr: WireTransition::BirthRecorded(_),
            ..
        } => 1,
        _ => 0,
    };
    fds == expected
}

impl GuestJournalServer {
    /// `invocation` is the verified original actor invocation and `boot` the host boot.
    fn new(ledger: ServiceLedger, leaves: Arc<LeafRegistry>, invocation: Id, boot: Id) -> Self {
        Self {
            ledger,
            leaves,
            session: Mutex::new(ActorSession::authenticated(invocation, boot, 0)),
            queries: Mutex::default(),
        }
    }

    /// Remembers a validated query so the service can read its own record for that boot. A
    /// full table first forgets every boot the service ledger no longer holds live (no record,
    /// closed or settled), so a long actor session never runs out of slots; a closed boot stays
    /// readable for its release until its slot is needed. A ledger read error keeps the entry.
    fn remember(&self, q: &ReplayQuery) {
        let mut queries = self.queries.lock().unwrap_or_else(PoisonError::into_inner);
        if queries.len() >= REMEMBERED_MAX && !queries.contains_key(&q.boot) {
            queries.retain(|boot, kept| {
                !matches!(
                    self.read_phase(kept, boot),
                    Ok(None
                        | Some(
                            AttemptPhase::Closed
                                | AttemptPhase::SettledReleased
                                | AttemptPhase::SettledDirty
                        ))
                )
            });
        }
        if queries.len() < REMEMBERED_MAX || queries.contains_key(&q.boot) {
            queries.insert(q.boot, q.clone());
        }
    }

    /// The phase of the service ledger's own record for exactly `boot` under `q`.
    fn read_phase(
        &self,
        q: &ReplayQuery,
        boot: &BootIdentity,
    ) -> AdmitResult<Option<AttemptPhase>> {
        let rec = self.ledger.journal.read_attempt(q, &self.ledger.auth()?)?;
        Ok(rec.filter(|r| r.boot == *boot).map(|r| r.phase))
    }

    /// `target` is the service ledger's own record of the served attempt: a remembered query
    /// for exactly that boot reads a record with that installation and operation. Another
    /// attempt's record never authorizes, whatever revision it shares.
    fn serves(&self, served: Served, target: (Id, Id, i64)) -> bool {
        let candidates: Vec<ReplayQuery> = self
            .queries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter(|q| served.names(&q.boot))
            .cloned()
            .collect();
        candidates.iter().any(|q| {
            served.check().is_ok()
                && matches!(
                    self.ledger.auth().and_then(|auth| self.ledger.journal.read_attempt(q, &auth)),
                    Ok(Some(rec)) if rec.boot == q.boot
                        && (rec.installation, rec.operation_id()) == (target.0, target.1)
                )
        })
    }

    fn phase(&self, boot: &BootIdentity) -> Option<AttemptPhase> {
        let q = self
            .queries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(boot)
            .cloned()?;
        self.read_phase(&q, boot).ok().flatten()
    }

    fn transition(
        &self,
        (received, served): (Instant, Served),
        tr: WireTransition,
    ) -> AdmitResult<AttemptTransition> {
        Ok(match tr {
            WireTransition::LeafConfigured => AttemptTransition::LeafConfigured,
            WireTransition::SpawnIntent => AttemptTransition::SpawnIntent,
            WireTransition::BirthRecorded(id) => AttemptTransition::BirthRecorded(id),
            WireTransition::BirthUncertain(id) => AttemptTransition::BirthUncertain(id),
            WireTransition::Ready => AttemptTransition::Ready,
            WireTransition::ExecIntent => AttemptTransition::ExecIntent,
            WireTransition::GoConfirmed => AttemptTransition::GoConfirmed,
            WireTransition::PausedObserved => AttemptTransition::PausedObserved,
            WireTransition::ResumeIntent => AttemptTransition::ResumeIntent,
            WireTransition::RunningConfirmed => AttemptTransition::RunningConfirmed,
            WireTransition::StopIntent(r) => AttemptTransition::StopIntent(r),
            WireTransition::RecordForeignMember(b) => AttemptTransition::RecordForeignMember(b),
            WireTransition::SettleRuntime(d) => AttemptTransition::SettleRuntime(disposition(d)?),
            WireTransition::Quarantine(b) => AttemptTransition::Quarantine(b),
            WireTransition::Closed(route, q, report) => {
                let q = query(*q)?;
                if !served.names(&q.boot) {
                    return Err(Refusal::Binding);
                }
                self.remember(&q);
                served.check()?;
                let auth = self.ledger.auth()?;
                let rec = self
                    .ledger
                    .journal
                    .read_attempt(&q, &auth)?
                    .ok_or(Refusal::CleanupUnconfirmed)?;
                served.check()?;
                let (leaf, pidfd) = self
                    .leaves
                    .witness(&rec)
                    .ok_or(Refusal::CleanupUnconfirmed)?;
                served.check()?;
                let witness = ServiceWitness {
                    leaf_dir: leaf.as_fd(),
                    received,
                    pidfd: pidfd.as_ref().map(AsFd::as_fd),
                };
                let mut session = self.session.lock().map_err(|_| Refusal::Hierarchy)?;
                served.check()?;
                let current = auth.scope.identity();
                let ev =
                    seal_closure_report(&mut session, route, &report, &rec, &current, &witness)?;
                AttemptTransition::MarkClosed(route, Box::new(ev))
            }
        })
    }

    /// Validates, checks the reserved leaf, applies with the service's own authority and only
    /// then registers the leaf.
    fn reserve(
        &self,
        served: Served,
        r: wire::WireReserve,
        leaf: OwnedFd,
    ) -> AdmitResult<JournalReply> {
        let (j, a) = (&self.ledger.journal, &self.ledger.auth()?);
        let r = reserve(r)?;
        if !served.names(&r.query.boot) {
            return Err(Refusal::Binding);
        }
        self.ledger.sources.verify_reservation(&r)?;
        self.remember(&r.query);
        served.check()?;
        if !self.leaves.leaf_matches(&leaf, r.leaf) {
            return Err(Refusal::Hierarchy);
        }
        served.check()?;
        let ledger = j.ledger_before(served.cutoff)?;
        served.check()?;
        match ledger.reserve(&r, a) {
            Ok(rec) => {
                let key = (rec.installation, rec.operation_id());
                if !self.leaves.register_leaf(key, r.leaf, leaf) {
                    return Err(Refusal::Hierarchy);
                }
                Ok(JournalReply::Record(Some(Box::new(rec))))
            }
            Err(AdmissionError::Replay(d)) => Ok(JournalReply::Replayed(disposition_code(d))),
            Err(AdmissionError::Refused(r)) => Err(r),
        }
    }

    fn transit(
        &self,
        (received, served): (Instant, Served),
        (target, reconcile, tr): ((Id, Id, i64), bool, WireTransition),
        pidfd: Option<OwnedFd>,
    ) -> AdmitResult<JournalReply> {
        let (j, a) = (&self.ledger.journal, &self.ledger.auth()?);
        if !self.serves(served, target) {
            return Err(Refusal::Binding);
        }
        served.check()?;
        let key = (target.0, target.1);
        let birth = match &tr {
            WireTransition::BirthRecorded(child) => Some(*child),
            _ => None,
        };
        let closing = matches!(tr, WireTransition::Closed(..));
        if let (Some(child), Some(fd)) = (birth, &pidfd)
            && !self.leaves.pidfd_matches(key, child, fd)
        {
            return Err(Refusal::Child);
        }
        served.check()?;
        let tr = self.transition((received, served), tr)?;
        served.check()?;
        let ledger = j.ledger_before(served.cutoff)?;
        served.check()?;
        let rec = if reconcile {
            ledger.reconcile(target.0, target.1, target.2, a, tr)
        } else {
            ledger.transition(target.0, target.1, target.2, a, tr)
        }?;
        if let Some(fd) = pidfd
            && !self.leaves.register_pidfd(key, fd)
        {
            return Err(Refusal::Child);
        }
        if closing {
            self.leaves.forget(key);
        }
        Ok(JournalReply::Record(Some(Box::new(rec))))
    }

    fn apply(
        &self,
        at: (Instant, Served),
        call: JournalCall,
        mut fds: Vec<OwnedFd>,
    ) -> JournalReply {
        if !roles_match(&call, fds.len()) {
            return JournalReply::Refused;
        }
        let Ok(auth) = self.ledger.auth() else {
            return JournalReply::Refused;
        };
        let (j, a) = (&self.ledger.journal, &auth);
        let outcome = match call {
            JournalCall::Replay(q) => query(q)
                .inspect(|q| self.remember(q))
                .and_then(|q| j.authenticate_replay(&q, a))
                .map(|d| JournalReply::Disposition(d.map(disposition_code))),
            JournalCall::Read(q) => query(q)
                .inspect(|q| self.remember(q))
                .and_then(|q| j.read_attempt(&q, a))
                .map(|r| JournalReply::Record(r.map(Box::new))),
            JournalCall::Charge(inst) => j
                .active_charge(inst, a)
                .map(|c| JournalReply::Charge(c.map(|c| (c.charge, c.phase, c.sticky_charge)))),
            JournalCall::Reserve(r) => fds
                .pop()
                .ok_or(Refusal::Hierarchy)
                .and_then(|leaf| self.reserve(at.1, *r, leaf)),
            JournalCall::Transition {
                target,
                reconcile,
                tr,
            } => self.transit(at, (target, reconcile, tr), fds.pop()),
        };
        outcome.unwrap_or(JournalReply::Refused)
    }
}

impl GuestJournalServer {
    /// A transition must name exactly the expected revision its frame carries and the served
    /// request's own attempt; a reservation must be that attempt's. Every call runs only
    /// before the cutoff (the earliest of the request's and its operation's, as the frame
    /// carries it), including while queued behind the generation's live authorization, and
    /// its reply is refused once that cutoff passed.
    fn apply_bound(
        &self,
        received: Instant,
        (scope, cutoff): (&Scope, Instant),
        call: JournalCall,
        fds: Vec<OwnedFd>,
    ) -> JournalReply {
        if let JournalCall::Transition { target, .. } = &call
            && u64::try_from(target.2).ok() != Some(scope.expected_revision)
        {
            return JournalReply::Refused;
        }
        let mut once = Some((call, fds));
        let mut reply = None;
        let authorized = self.ledger.live.authorize(cutoff, &mut || {
            if let Some((call, fds)) = once.take() {
                reply = Some(self.apply((received, Served::of(scope, cutoff)), call, fds));
            }
        });
        match reply {
            Some(reply) if authorized && Instant::now() < cutoff => reply,
            _ => JournalReply::Refused,
        }
    }
}

impl JournalServer for GuestJournalServer {
    fn evidence(
        &self,
        outer: &crate::service::linux_test_installed::protocol::Frame,
        request: &crate::service::linux_test_installed::protocol::Frame,
        cutoff: Instant,
        deliver: &mut dyn FnMut(Vec<u8>, Vec<OwnedFd>),
    ) {
        self.serve_records(outer, request, cutoff, deliver);
    }

    fn serve(&self, scope: &Scope, cutoff: Instant, body: &[u8], fds: Vec<OwnedFd>) -> Vec<u8> {
        let received = Instant::now();
        let reply = match serde_json::from_slice(body) {
            Ok(call) if received < cutoff => self.apply_bound(received, (scope, cutoff), call, fds),
            _ => JournalReply::Refused,
        };
        serde_json::to_vec(&reply).unwrap_or_default()
    }
}

impl LedgerView for GuestJournalServer {
    fn closed(&self, boot: &BootIdentity) -> bool {
        matches!(
            self.phase(boot),
            Some(AttemptPhase::Closed | AttemptPhase::SettledReleased)
        )
    }
    fn running(&self, boot: &BootIdentity) -> bool {
        self.phase(boot) == Some(AttemptPhase::RunningConfirmed)
    }
    fn cancel_unreserved(&self, boot: &BootIdentity, cutoff: Instant) -> LocalCancel {
        let Ok(auth) = self.ledger.auth() else {
            return LocalCancel::NotCancelled;
        };
        match self
            .ledger
            .journal
            .ledger_before(cutoff)
            .and_then(|ledger| ledger.cancel_before_reserve(boot, &auth))
        {
            Ok(CancelOutcome::Cancelled(c)) if c.boot.request.boot == boot.boot_id => {
                LocalCancel::Cancelled
            }
            Ok(CancelOutcome::Cancelled(_) | CancelOutcome::Contradicted) => {
                LocalCancel::Contradicted
            }
            Ok(CancelOutcome::NotCancelled) | Err(_) => LocalCancel::NotCancelled,
        }
    }
}

/// Answers every nested journal request `Refused` and confirms nothing (no service ledger
/// authority is held).
struct RefusedJournal;

impl JournalServer for RefusedJournal {
    fn serve(&self, _: &Scope, _: Instant, _: &[u8], _: Vec<OwnedFd>) -> Vec<u8> {
        serde_json::to_vec(&JournalReply::Refused).unwrap_or_default()
    }
}

impl LedgerView for RefusedJournal {
    fn closed(&self, _: &BootIdentity) -> bool {
        false
    }
    fn running(&self, _: &BootIdentity) -> bool {
        false
    }
    fn cancel_unreserved(&self, _: &BootIdentity, _: Instant) -> LocalCancel {
        LocalCancel::NotCancelled
    }
}

/// The journal server and ledger view for one authenticated actor session over the service's
/// own ledger, or refusing ones when the service holds no ledger authority.
pub(crate) fn open_server(
    invocation: Id,
    boot: Id,
    ledger: Option<ServiceLedger>,
    leaves: Arc<LeafRegistry>,
) -> (Arc<dyn JournalServer>, Arc<dyn LedgerView>) {
    match ledger {
        Some(ledger) => {
            let server = Arc::new(GuestJournalServer::new(ledger, leaves, invocation, boot));
            (server.clone(), server)
        }
        None => (Arc::new(RefusedJournal), Arc::new(RefusedJournal)),
    }
}

#[cfg(test)]
#[path = "tests/journal.rs"]
mod tests;
