//! Guest journal route (alignment §4.7): the actor's `GuestJournal` proxy and the service's
//! journal server. Calls cross as typed data only; the service validates every query again and
//! applies it with its **own** `LedgerAuthority`, ignoring the actor's. `MarkClosed` never
//! crosses: the actor sends a bounded closure report, and the service seals it with
//! `seal_remote_same_boot` against its own held leaf, its own pidfd and its own clock.
#![forbid(unsafe_code)]

use super::{ActorChannel, JournalServer};
use crate::{
    mcp::vm::linux_test_run::BootIdentity,
    service::linux_test_installed::protocol::Scope,
    store::vm::linux_test::{BootEpoch, BootRequest},
    vm::{
        Id,
        linux_test_admission::{
            AdmissionError, BootSubject, Disposition, EndpointBinding, Owner, Refusal,
            Result as AdmitResult,
            native::{
                ActiveCapacityCharge, ActorSession, AttemptPhase, AttemptRecord, AttemptTransition,
                ClosedAttemptEvidence, GuestJournal, LedgerAuthority, ReleaseRouteKind,
                ReplayQuery, ReserveAttempt, ResourceCharge, ServiceWitness, closure_report,
                decode_action, encode_action, seal_closure_report,
            },
        },
        paths::FileIdentity,
    },
};
use serde::{Deserialize, Serialize};
use std::{
    os::fd::{AsFd, OwnedFd},
    sync::{Arc, Mutex, PoisonError},
    time::Instant,
};

pub(super) type WireQuery = (
    Id,
    String,
    (u32, u32, Id, Id),
    BootIdentity,
    (Id, Id, u8, Id, Id, Id, Id),
);
type WireReserve = (
    WireQuery,
    Id,
    (i64, Id, i64, Id, Id, Id),
    (u64, Id),
    ResourceCharge,
    (Id, Id),
);

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) enum WireTransition {
    LeafConfigured,
    SpawnIntent,
    BirthRecorded(Id),
    BirthUncertain(Option<Id>),
    Ready,
    ExecIntent,
    GoConfirmed,
    PausedObserved,
    ResumeIntent,
    RunningConfirmed,
    StopIntent(ReleaseRouteKind),
    RecordForeignMember(Vec<u8>),
    /// A closure **report** and the query naming its record; the service re-seals it.
    Closed(ReleaseRouteKind, Box<WireQuery>, Vec<u8>),
    SettleRuntime(u8),
    Quarantine(Vec<u8>),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) enum JournalCall {
    Replay(WireQuery),
    Read(WireQuery),
    Charge(Id),
    Reserve(Box<WireReserve>),
    Transition {
        target: (Id, Id, i64),
        reconcile: bool,
        tr: WireTransition,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) enum JournalReply {
    Disposition(Option<u8>),
    Record(Option<Box<AttemptRecord>>),
    Charge(Option<(ResourceCharge, AttemptPhase, bool)>),
    Replayed(u8),
    Refused,
}

const DISPOSITIONS: [Disposition; 4] = [
    Disposition::Pending,
    Disposition::Released,
    Disposition::Dirty,
    Disposition::Quarantined,
];

fn disposition_code(d: Disposition) -> u8 {
    match d {
        Disposition::Pending => 0,
        Disposition::Released => 1,
        Disposition::Dirty => 2,
        Disposition::Quarantined => 3,
    }
}

fn disposition(code: u8) -> AdmitResult<Disposition> {
    DISPOSITIONS
        .get(usize::from(code))
        .copied()
        .ok_or(Refusal::Ledger)
}

pub(super) fn wire_query(q: &ReplayQuery) -> AdmitResult<WireQuery> {
    let (o, s) = (q.owner, q.subject);
    let action = encode_action(s.action)?;
    Ok((
        q.installation,
        q.principal.clone(),
        (o.uid, o.primary_gid, o.peer, o.session),
        q.boot,
        (
            s.store,
            s.operation,
            action,
            s.phase,
            s.vm,
            s.generation,
            s.boot_nonce,
        ),
    ))
}

/// Rebuilds and re-validates a query; nothing the actor sends is trusted unvalidated.
pub(super) fn query((installation, principal, o, boot, s): WireQuery) -> AdmitResult<ReplayQuery> {
    let q = ReplayQuery {
        installation,
        principal,
        owner: Owner {
            uid: o.0,
            primary_gid: o.1,
            peer: o.2,
            session: o.3,
        },
        boot,
        subject: BootSubject {
            store: s.0,
            operation: s.1,
            action: decode_action(s.2)?,
            phase: s.3,
            vm: s.4,
            generation: s.5,
            boot_nonce: s.6,
        },
    };
    q.validate()?;
    Ok(q)
}

fn wire_reserve(r: &ReserveAttempt) -> AdmitResult<WireReserve> {
    let (e, req) = (r.run_epoch, r.run_epoch.request);
    Ok((
        wire_query(&r.query)?,
        r.prep_operation,
        (
            e.epoch,
            req.operation,
            req.activity,
            req.boot,
            req.worker,
            req.transport,
        ),
        (r.leaf.volume, r.leaf.file),
        r.charge,
        (r.endpoints.monitor, r.endpoints.guest),
    ))
}

fn reserve((q, prep_operation, e, leaf, charge, ends): WireReserve) -> AdmitResult<ReserveAttempt> {
    Ok(ReserveAttempt {
        query: query(q)?,
        prep_operation,
        run_epoch: BootEpoch {
            epoch: e.0,
            request: BootRequest {
                operation: e.1,
                activity: e.2,
                boot: e.3,
                worker: e.4,
                transport: e.5,
            },
        },
        leaf: FileIdentity {
            volume: leaf.0,
            file: leaf.1,
        },
        charge,
        endpoints: EndpointBinding {
            monitor: ends.0,
            guest: ends.1,
        },
    })
}

/// Actor-side `GuestJournal`: each call is a nested request on the served session. The last
/// query names the record a later closure report belongs to.
pub(super) struct ActorJournalProxy {
    channel: ActorChannel,
    invocation: Id,
    sequence: Mutex<u64>,
    last_query: Mutex<Option<ReplayQuery>>,
}

impl ActorJournalProxy {
    pub(super) fn new(channel: ActorChannel, invocation: Id) -> Self {
        Self {
            channel,
            invocation,
            sequence: Mutex::new(0),
            last_query: Mutex::new(None),
        }
    }

    fn send(&self, call: &JournalCall) -> AdmitResult<JournalReply> {
        let body = serde_json::to_vec(call).map_err(|_| Refusal::GateClosed)?;
        let scope = Scope {
            transaction: self.invocation,
            operation: self.invocation,
            attempt: 1,
            writer_generation: 1,
            expected_revision: 1,
        };
        let reply = self
            .channel
            .journal(scope, body)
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

    fn transit(
        &self,
        target: (Id, Id, i64),
        reconcile: bool,
        tr: AttemptTransition,
    ) -> AdmitResult<AttemptRecord> {
        let tr = match tr {
            AttemptTransition::LeafConfigured => WireTransition::LeafConfigured,
            AttemptTransition::SpawnIntent => WireTransition::SpawnIntent,
            AttemptTransition::BirthRecorded(id) => WireTransition::BirthRecorded(id),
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
        match self.send(&JournalCall::Transition {
            target,
            reconcile,
            tr,
        })? {
            JournalReply::Record(Some(rec)) => Ok(*rec),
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
        match self.send(&JournalCall::Replay(wire_query(q)?))? {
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
        match self.send(&JournalCall::Read(wire_query(q)?))? {
            JournalReply::Record(rec) => Ok(rec.map(|r| *r)),
            _ => Err(Refusal::Ledger),
        }
    }
    fn active_charge(
        &self,
        inst: Id,
        _: &LedgerAuthority,
    ) -> AdmitResult<Option<ActiveCapacityCharge>> {
        match self.send(&JournalCall::Charge(inst))? {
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
    fn reserve(
        &self,
        req: &ReserveAttempt,
        _: &LedgerAuthority,
    ) -> Result<AttemptRecord, AdmissionError> {
        self.remember(&req.query);
        match self.send(&JournalCall::Reserve(Box::new(wire_reserve(req)?)))? {
            JournalReply::Record(Some(rec)) => Ok(*rec),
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

/// The service's own held original leaf and, for a reaped child, its duplicate pidfd.
pub(crate) trait LeafCustody: Send + Sync {
    fn witness(&self, rec: &AttemptRecord) -> Option<(OwnedFd, Option<OwnedFd>)>;
}

/// F-3d production custody: no leaf is registered with the service yet (the descriptor
/// handoff at `BirthRecorded` lands with F-3e), so every closure report refuses.
pub(crate) struct UnregisteredLeaves;

impl LeafCustody for UnregisteredLeaves {
    fn witness(&self, _: &AttemptRecord) -> Option<(OwnedFd, Option<OwnedFd>)> {
        None
    }
}

/// Service-side journal server for one authenticated actor session.
pub(crate) struct GuestJournalServer {
    journal: Arc<dyn GuestJournal>,
    auth: Box<LedgerAuthority>,
    leaves: Arc<dyn LeafCustody>,
    session: Mutex<ActorSession>,
}

impl GuestJournalServer {
    /// `invocation` is the verified original actor invocation and `boot` the host boot.
    fn new(
        journal: Arc<dyn GuestJournal>,
        auth: Box<LedgerAuthority>,
        leaves: Arc<dyn LeafCustody>,
        invocation: Id,
        boot: Id,
    ) -> Self {
        Self {
            journal,
            auth,
            leaves,
            session: Mutex::new(ActorSession::authenticated(invocation, boot, 0)),
        }
    }

    fn transition(&self, received: Instant, tr: WireTransition) -> AdmitResult<AttemptTransition> {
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
                let rec = self
                    .journal
                    .read_attempt(&q, &self.auth)?
                    .ok_or(Refusal::CleanupUnconfirmed)?;
                let (leaf, pidfd) = self
                    .leaves
                    .witness(&rec)
                    .ok_or(Refusal::CleanupUnconfirmed)?;
                let witness = ServiceWitness {
                    leaf_dir: leaf.as_fd(),
                    received,
                    pidfd: pidfd.as_ref().map(AsFd::as_fd),
                };
                let mut session = self.session.lock().map_err(|_| Refusal::Hierarchy)?;
                let current = self.auth.scope.identity();
                let ev =
                    seal_closure_report(&mut session, route, &report, &rec, &current, &witness)?;
                AttemptTransition::MarkClosed(route, Box::new(ev))
            }
        })
    }

    pub(super) fn apply(&self, received: Instant, call: JournalCall) -> JournalReply {
        let (j, a) = (&self.journal, &*self.auth);
        let outcome = match call {
            JournalCall::Replay(q) => query(q)
                .and_then(|q| j.authenticate_replay(&q, a))
                .map(|d| JournalReply::Disposition(d.map(disposition_code))),
            JournalCall::Read(q) => query(q)
                .and_then(|q| j.read_attempt(&q, a))
                .map(|r| JournalReply::Record(r.map(Box::new))),
            JournalCall::Charge(inst) => j
                .active_charge(inst, a)
                .map(|c| JournalReply::Charge(c.map(|c| (c.charge, c.phase, c.sticky_charge)))),
            JournalCall::Reserve(r) => match reserve(*r).map(|r| j.reserve(&r, a)) {
                Ok(Ok(rec)) => Ok(JournalReply::Record(Some(Box::new(rec)))),
                Ok(Err(AdmissionError::Replay(d))) => {
                    Ok(JournalReply::Replayed(disposition_code(d)))
                }
                Ok(Err(AdmissionError::Refused(r))) | Err(r) => Err(r),
            },
            JournalCall::Transition {
                target,
                reconcile,
                tr,
            } => self.transition(received, tr).and_then(|tr| {
                if reconcile {
                    j.reconcile(target, a, tr)
                } else {
                    j.transition(target, a, tr)
                }
                .map(|rec| JournalReply::Record(Some(Box::new(rec))))
            }),
        };
        outcome.unwrap_or(JournalReply::Refused)
    }
}

impl JournalServer for GuestJournalServer {
    fn serve(&self, _: &Scope, body: &[u8]) -> Vec<u8> {
        let received = Instant::now();
        let reply = serde_json::from_slice(body)
            .map_or(JournalReply::Refused, |call| self.apply(received, call));
        serde_json::to_vec(&reply).unwrap_or_default()
    }
}

/// Answers every nested journal request `Refused` (no service ledger authority is held).
struct RefusedJournal;

impl JournalServer for RefusedJournal {
    fn serve(&self, _: &Scope, _: &[u8]) -> Vec<u8> {
        serde_json::to_vec(&JournalReply::Refused).unwrap_or_default()
    }
}

/// The service's guest ledger and its own ledger authority. The authority's storage writer
/// grant comes from the installed storage writer custody (F-3e); until then this refuses.
fn ledger() -> anyhow::Result<(Arc<dyn GuestJournal>, Box<LedgerAuthority>)> {
    anyhow::bail!("installed guest ledger authority requires the storage writer custody (F-3e)")
}

/// The journal server for one authenticated actor session, or a refusing one when the
/// service holds no ledger authority.
pub(crate) fn open_server(invocation: Id, boot: Id) -> Arc<dyn JournalServer> {
    match ledger() {
        Ok((journal, auth)) => Arc::new(GuestJournalServer::new(
            journal,
            auth,
            Arc::new(UnregisteredLeaves),
            invocation,
            boot,
        )),
        Err(_) => Arc::new(RefusedJournal),
    }
}

#[cfg(test)]
#[path = "tests/journal.rs"]
mod tests;
