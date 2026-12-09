//! Guest journal wire forms. Every query, reservation and transition the actor sends is
//! rebuilt and re-validated by the service; no proof, `Instant` or authority crosses.
#![forbid(unsafe_code)]

use crate::{
    mcp::vm::linux_test_run::BootIdentity,
    store::vm::linux_test::{BootEpoch, BootRequest},
    vm::{
        Id,
        linux_test_admission::{
            BootSubject, Disposition, EndpointBinding, Owner, Refusal, Result as AdmitResult,
            native::{
                AttemptPhase, AttemptRecord, ReleaseRouteKind, ReplayQuery, ReserveAttempt,
                ResourceCharge, decode_action, encode_action,
            },
        },
        paths::FileIdentity,
    },
};
use serde::{Deserialize, Serialize};

pub(super) type WireQuery = (
    Id,
    String,
    (u32, u32, Id, Id),
    BootIdentity,
    (Id, Id, u8, Id, Id, Id, Id),
);
pub(super) type WireReserve = (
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

pub(super) fn disposition_code(d: Disposition) -> u8 {
    match d {
        Disposition::Pending => 0,
        Disposition::Released => 1,
        Disposition::Dirty => 2,
        Disposition::Quarantined => 3,
    }
}

pub(super) fn disposition(code: u8) -> AdmitResult<Disposition> {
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

pub(super) fn wire_reserve(r: &ReserveAttempt) -> AdmitResult<WireReserve> {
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

pub(super) fn reserve(
    (q, prep_operation, e, leaf, charge, ends): WireReserve,
) -> AdmitResult<ReserveAttempt> {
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
