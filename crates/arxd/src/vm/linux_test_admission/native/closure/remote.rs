//! Service-side seal for a closure the actor observed in another process (alignment §2).
//!
//! A [`RemoteClosureReport`] is bounded, serializable data and never evidence: it carries no
//! `Instant` and cannot deserialize into `Closure`, `Residue` or `ClosedAttemptEvidence`. The
//! service seals only after an authenticated session check, its **own** fresh observation of
//! the held original leaf taken after the report arrived (service clock, `CLOSURE_FRESHNESS`)
//! and, for a reaped child, a readable duplicate pidfd proving death. The reap receipt and the
//! transport retirement stay actor-attested (ADR 0099); the leaf and the death are re-observed.
#![forbid(unsafe_code)]

use std::{os::fd::BorrowedFd, time::Instant};

use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs as rfs,
};
use serde::{Deserialize, Serialize};

use super::{
    super::{AttemptRecord, ReleaseRouteKind as Route},
    CLOSURE_FRESHNESS, ClosedAttemptEvidence, Closure, DENY, LeafMembership, Residue,
    classify_leaf, pairs,
};
use crate::vm::linux_test_admission::{Id, Result, owner_custody::ScopeIdentity};

#[cfg(test)]
mod tests;

/// Largest accepted encoded report; anything longer is refused before parsing.
pub(in crate::vm::linux_test_admission::native) const REPORT_MAX: usize = 1_024;

/// Actor-attested facts of one same-boot closure, bound to its session sequence and revision.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::vm::linux_test_admission::native) struct RemoteClosureReport {
    pub(in crate::vm::linux_test_admission::native) route: Route,
    pub(in crate::vm::linux_test_admission::native) attempt: Id,
    pub(in crate::vm::linux_test_admission::native) child: Option<Id>,
    pub(in crate::vm::linux_test_admission::native) origin: Option<(Id, Id, u64, Id)>,
    pub(in crate::vm::linux_test_admission::native) leaf: (u64, Id),
    pub(in crate::vm::linux_test_admission::native) endpoints: Option<(Id, Id)>,
    pub(in crate::vm::linux_test_admission::native) drains: u8,
    pub(in crate::vm::linux_test_admission::native) writer_epoch: i64,
    pub(in crate::vm::linux_test_admission::native) issuer_epoch: Id,
    pub(in crate::vm::linux_test_admission::native) invocation: Id,
    pub(in crate::vm::linux_test_admission::native) sequence: u64,
    pub(in crate::vm::linux_test_admission::native) revision: i64,
}

impl RemoteClosureReport {
    pub(in crate::vm::linux_test_admission::native) fn encode(&self) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(self).map_err(|_| DENY)?;
        (bytes.len() <= REPORT_MAX).then_some(bytes).ok_or(DENY)
    }

    pub(in crate::vm::linux_test_admission::native) fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > REPORT_MAX {
            return Err(DENY);
        }
        serde_json::from_slice(bytes).map_err(|_| DENY)
    }
}

/// Service view of the authenticated actor session: the verified original actor invocation,
/// its host boot, the next expected request sequence and the expected journal revision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) struct ActorSession {
    invocation: Id,
    boot: Id,
    next_sequence: u64,
}

impl ActorSession {
    pub(in crate::vm) fn authenticated(invocation: Id, boot: Id, next_sequence: u64) -> Self {
        Self {
            invocation,
            boot,
            next_sequence,
        }
    }
}

/// What the service holds when the report arrives: the original leaf directory it registered,
/// the arrival time on the service clock, and for a reaped child a duplicate pidfd.
pub(in crate::vm) struct ServiceWitness<'a> {
    pub(in crate::vm) leaf_dir: BorrowedFd<'a>,
    pub(in crate::vm) received: Instant,
    pub(in crate::vm) pidfd: Option<BorrowedFd<'a>>,
}

/// Seal a remote same-boot closure for `MarkClosed`. A replayed or reordered sequence, a stale
/// revision, another observer, another leaf, a leaf that is populated now, an observation
/// older than `CLOSURE_FRESHNESS` or a child pidfd that is not yet readable all refuse.
pub(in crate::vm::linux_test_admission::native) fn seal_remote_same_boot(
    session: &mut ActorSession,
    report: &RemoteClosureReport,
    rec: &AttemptRecord,
    current: &ScopeIdentity,
    witness: &ServiceWitness<'_>,
) -> Result<ClosedAttemptEvidence> {
    let (boot, actor, volume, file) = rec.host_actor_leaf;
    let fresh_sequence = report.sequence == session.next_sequence;
    let authenticated = session.invocation == actor
        && report.invocation == actor
        && session.boot == boot
        && current.boot == boot
        && report.revision == rec.revision
        && report.attempt == rec.attempt_id()
        && report.issuer_epoch == current.issuer_epoch
        && report.leaf == (volume, file);
    if !fresh_sequence || !authenticated {
        return Err(DENY);
    }
    session.next_sequence = session.next_sequence.checked_add(1).ok_or(DENY)?;
    let observed = observe_leaf(witness, (volume, file))?;
    let closure = match (report.child, report.origin, witness.pidfd) {
        (Some(child), Some(origin), Some(pidfd)) if origin == rec.host_actor_leaf => {
            if !pidfd_dead(pidfd)? {
                return Err(DENY);
            }
            Closure::Reaped(report.attempt, child, origin)
        }
        (None, None, None) => Closure::NeverPlaced,
        _ => return Err(DENY),
    };
    let residue = Residue::SameBoot {
        observer: report.invocation,
        leaf: report.leaf,
        writer_epoch: report.writer_epoch,
        endpoints: report.endpoints,
        drains: report.drains,
    };
    pairs(closure, residue)
        .then_some(ClosedAttemptEvidence {
            route: report.route,
            closure,
            residue,
            bound: Some((report.attempt, current.boot, current.issuer_epoch)),
            observed,
        })
        .ok_or(DENY)
}

/// Service entry for a journaled report: decode within `REPORT_MAX`, require the transition's
/// route, then [`seal_remote_same_boot`].
pub(in crate::vm) fn seal_closure_report(
    session: &mut ActorSession,
    route: Route,
    bytes: &[u8],
    rec: &AttemptRecord,
    current: &ScopeIdentity,
    witness: &ServiceWitness<'_>,
) -> Result<ClosedAttemptEvidence> {
    let report = RemoteClosureReport::decode(bytes)?;
    if report.route != route {
        return Err(DENY);
    }
    seal_remote_same_boot(session, &report, rec, current, witness)
}

/// Actor side: the bounded report of a same-boot closure proof the actor sealed locally. The
/// proof itself (and its observation `Instant`) never leaves the actor; other-boot closures
/// are not reportable.
pub(in crate::vm) fn closure_report(
    ev: &ClosedAttemptEvidence,
    invocation: Id,
    sequence: u64,
    revision: i64,
) -> Result<Vec<u8>> {
    let Residue::SameBoot {
        observer,
        leaf,
        writer_epoch,
        endpoints,
        drains,
    } = ev.residue
    else {
        return Err(DENY);
    };
    let (attempt, _, issuer_epoch) = ev.bound.ok_or(DENY)?;
    let (child, origin) = match ev.closure {
        Closure::Reaped(a, child, origin) if a == attempt => (Some(child), Some(origin)),
        Closure::NeverPlaced => (None, None),
        _ => return Err(DENY),
    };
    if observer != invocation {
        return Err(DENY);
    }
    RemoteClosureReport {
        route: ev.route,
        attempt,
        child,
        origin,
        leaf,
        endpoints,
        drains,
        writer_epoch,
        issuer_epoch,
        invocation,
        sequence,
        revision,
    }
    .encode()
}

/// The service's own read of the held leaf: same identity, empty now, and taken after the
/// report arrived within `CLOSURE_FRESHNESS` on the service clock.
fn observe_leaf(witness: &ServiceWitness<'_>, leaf: (u64, Id)) -> Result<Instant> {
    let st = rfs::fstat(witness.leaf_dir).map_err(|_| DENY)?;
    if (st.st_dev, u128::from(st.st_ino).to_le_bytes()) != leaf
        || classify_leaf(witness.leaf_dir, None)? != LeafMembership::Empty
    {
        return Err(DENY);
    }
    let observed = Instant::now();
    observed
        .checked_duration_since(witness.received)
        .is_some_and(|age| age <= CLOSURE_FRESHNESS)
        .then_some(observed)
        .ok_or(DENY)
}

/// A pidfd polls readable only once its process has exited.
fn pidfd_dead(pidfd: BorrowedFd<'_>) -> Result<bool> {
    let mut fds = [PollFd::from_borrowed_fd(pidfd, PollFlags::IN)];
    let ready = poll(&mut fds, Some(&Timespec::default())).map_err(|_| DENY)?;
    Ok(ready == 1 && fds[0].revents().contains(PollFlags::IN))
}
