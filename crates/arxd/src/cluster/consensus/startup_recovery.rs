//! Existing-store inspection precedes every create-capable opener. No Engine,
//! credential release, key unseal or runtime handoff is implemented here.
use super::{
    checked_clock::{CheckedClock, HostClock},
    preflight,
};
use crate::cluster::{
    enrollment::{
        ClusterId, NodeId,
        codec::{self, Reader},
    },
    join_receipt::{ExpectedIdentity, PublicIdentity},
    log_store::{MAX_LIVE, VoteLogStore},
    startup_plan::{Mode, Owner, Plan, Refusal},
    state_store::{Entry, Init, LogPos, MembershipBlob, StateStore, StoreError, get_pos, put_pos},
};
use rusqlite::Connection;
#[cfg(test)]
use rusqlite::OpenFlags;
use sha2::{Digest, Sha256};
#[cfg(test)]
use std::fs::OpenOptions;
use std::{fs::File, path::Path};
type Result<T> = std::result::Result<T, Refusal>;

pub(super) struct Prepared {
    owner: Owner,
    pub observation: Observation,
    binding: Option<(ClusterId, NodeId)>,
    fresh_cluster: Option<ClusterId>,
    creation: Creation,
}
enum Creation {
    Ready,
    Begun,
    Failed(Refusal),
}
pub(super) struct StartIntent {
    pub(super) mode: Mode,
    pub(super) cluster: ClusterId,
    pub(super) node: NodeId,
    pub(super) peer: std::net::SocketAddr,
    pub(super) enrollment: std::net::SocketAddr,
}
pub(super) struct Retained {
    owner: Owner,
    observation: Observation,
    intent: StartIntent,
}
pub(super) struct StartInputs<'a> {
    pub(super) dir: &'a Path,
    pub(super) node: NodeId,
    pub(super) init: Init,
    pub(super) peer: std::net::SocketAddr,
    pub(super) enrollment: std::net::SocketAddr,
}
impl Prepared {
    // Exact ownership-return contract: refusal returns the same Prepared inline.
    #[allow(clippy::result_large_err)]
    pub(super) fn handoff(
        mut self,
        intent: StartIntent,
    ) -> std::result::Result<Retained, (Refusal, Self)> {
        let refusal = match self.creation {
            Creation::Failed(r) => Some(r),
            Creation::Begun => Some(Refusal::Store),
            Creation::Ready => None,
        };
        if let Some(r) = refusal {
            return Err((r, self));
        }
        if let Err(r) = self.validate_intent(&intent) {
            return Err((r, self));
        }
        if matches!(self.observation, Observation::Fresh) {
            // Retain Prepared outside the caught mutable borrow on ordinary unwind.
            // Abort/process destruction has no retention guarantee.
            self.creation = Creation::Begun;
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let result = initialize_fresh(&mut self.owner, intent.cluster);
                if let Err(r) = result {
                    self.creation = Creation::Failed(r);
                }
                #[cfg(test)]
                tests::after_creation_result(result);
                result
            }));
            let refusal = match outcome {
                Ok(Ok(())) => None,
                Ok(Err(r)) => Some(r),
                Err(_) => Some(match self.creation {
                    Creation::Failed(r) => r,
                    _ => Refusal::Store,
                }),
            };
            if let Some(r) = refusal {
                self.creation = Creation::Failed(r);
                return Err((r, self));
            }
        }
        if matches!(self.creation, Creation::Begun) {
            self.observation = Observation::UntouchedGenesis {
                cluster: intent.cluster,
            };
        }
        Ok(Retained {
            owner: self.owner,
            observation: self.observation,
            intent,
        })
    }
    fn validate_intent(&self, intent: &StartIntent) -> Result<()> {
        self.owner.recheck()?;
        if intent.mode != self.owner.plan.mode
            || Some(intent.peer) != self.owner.plan.peer.parse().ok()
            || Some(intent.enrollment) != self.owner.plan.enrollment.parse().ok()
        {
            return Err(Refusal::Plan);
        }
        if intent.mode.recovery() {
            if !matches!(self.observation, Observation::Recovered { .. })
                || self.binding != Some((intent.cluster, intent.node))
            {
                return Err(Refusal::Identity);
            }
        } else {
            if intent.mode != Mode::CreateFounder || self.fresh_cluster.is_none() {
                return Err(Refusal::Provenance);
            }
            if self.fresh_cluster != Some(intent.cluster) || intent.node.get() != 1 {
                return Err(Refusal::Identity);
            }
            match self.observation {
                Observation::Fresh => self.owner.fresh_baseline()?,
                Observation::UntouchedGenesis { cluster } if cluster == intent.cluster => {}
                _ => return Err(Refusal::Provenance),
            }
        }
        Ok(())
    }
}
impl Retained {
    pub(super) fn recheck(&self) -> Result<()> {
        self.owner.recheck()
    }
    /// Checked paths only, never an actual-open Engine capability.
    pub(super) fn checked_inputs(&self) -> Result<StartInputs<'_>> {
        self.recheck()?;
        Ok(StartInputs {
            dir: &self.owner.plan.state,
            node: self.intent.node,
            init: Init {
                cluster: self.intent.cluster,
                first_free: NodeId::new(2).unwrap(),
            },
            peer: self.intent.peer,
            enrollment: self.intent.enrollment,
        })
    }
}
fn initialize_fresh(owner: &mut Owner, cluster: ClusterId) -> Result<()> {
    owner.fresh_baseline()?;
    let mut log = VoteLogStore::open(&owner.plan.state, cluster).map_err(|_| Refusal::Store)?;
    #[cfg(test)]
    tests::creation_phase("first-open", owner)?;
    let sm = StateStore::open(
        &owner.plan.state,
        Init {
            cluster,
            first_free: NodeId::new(2).unwrap(),
        },
    )
    .map_err(|_| Refusal::Store)?;
    let untouched =
        crate::cluster::enrollment::EnrollmentState::new(cluster, NodeId::new(2).unwrap());
    let state = log.log_state().map_err(|_| Refusal::Store)?;
    if log.vote().map_err(|_| Refusal::Store)?.is_some()
        || state.last.is_some()
        || state.purged.is_some()
        || log.live().map_err(|_| Refusal::Store)? != 0
        || sm.applied().is_some()
        || sm.membership().is_some()
        || *sm.state() != untouched
    {
        return Err(Refusal::Provenance);
    }
    preflight(&mut log, &sm).map_err(|_| Refusal::Store)?;
    #[cfg(test)]
    tests::creation_phase("before-capture", owner)?;
    owner.capture_created_stores()?;
    #[cfg(test)]
    tests::creation_phase("captured", owner)?;
    drop(sm);
    drop(log);
    #[cfg(test)]
    tests::creation_phase("dropped", owner)?;
    let (inspected, log) = inspect_pair(owner, cluster)?;
    validate_preflight(inspected.applied, &log).map_err(|_| Refusal::Store)?;
    if inspected.applied.is_some()
        || inspected.membership.is_some()
        || log.purged.is_some()
        || log.last.is_some()
        || log.has_vote
        || snapshot_state(&inspected.snapshot).map_err(|_| Refusal::Store)? != untouched
    {
        return Err(Refusal::Provenance);
    }
    #[cfg(test)]
    tests::creation_phase("inspected", owner)?;
    owner.recheck()
}
pub(super) enum Observation {
    Fresh,
    UntouchedGenesis {
        cluster: ClusterId,
    },
    Recovered {
        floor: u64,
        sample: u64,
        applied: Option<LogPos>,
        membership: Option<(LogPos, MembershipBlob)>,
        clock: HostClock,
    },
}
fn prepare_fresh_owner(mut owner: Owner, fresh_cluster: Option<ClusterId>) -> Result<Prepared> {
    if owner.has_stores() {
        let cluster = fresh_cluster.ok_or(Refusal::Provenance)?;
        let (inspected, log) = inspect_pair(&mut owner, cluster)?;
        let StateInspection {
            snapshot,
            applied,
            membership,
        } = inspected;

        let state = snapshot_state(&snapshot).map_err(|_| Refusal::Store)?;
        let untouched = crate::cluster::enrollment::EnrollmentState::new(
            cluster,
            std::num::NonZeroU64::new(2).unwrap(),
        );
        if applied.is_some()
            || membership.is_some()
            || log.last.is_some()
            || log.has_vote
            || state != untouched
        {
            return Err(Refusal::Provenance);
        }
        owner.recheck()?;
        return Ok(Prepared {
            owner,
            observation: Observation::UntouchedGenesis { cluster },
            binding: None,
            fresh_cluster,
            creation: Creation::Ready,
        });
    }
    Ok(Prepared {
        owner,
        observation: Observation::Fresh,
        binding: None,
        fresh_cluster,
        creation: Creation::Ready,
    })
}

/// `expected` and root authentication come from a separately trusted caller.
/// The root's fingerprint is in expected, never trusted from the record alone.
pub(super) fn prepare(
    plan: Plan,
    expected: Option<&ExpectedIdentity>,
    fresh_cluster: Option<ClusterId>,
    require_historical_genesis: bool,
) -> Result<Prepared> {
    if plan.mode.recovery() && require_historical_genesis {
        return Err(Refusal::Provenance);
    }
    if !plan.mode.recovery() && expected.is_some() {
        return Err(Refusal::Identity);
    }
    let mut owner = Owner::acquire(plan)?;
    if !owner.plan.mode.recovery() {
        return prepare_fresh_owner(owner, fresh_cluster);
    }
    let expected = expected.ok_or(Refusal::Identity)?;
    authenticate(&owner, expected)?;
    // Existing SQL locks are held throughout immutable inspection. The outer
    // owner stays held across their release and the current-store openers.
    #[cfg(test)]
    tests::phase("before-inspection", &owner);
    let (state, log) = inspect_pair(&mut owner, expected.cluster)?;
    let StateInspection {
        snapshot,
        applied,
        membership,
    } = state;
    validate_preflight(applied, &log).map_err(|_| Refusal::Store)?;
    if applied.is_none_or(|p| {
        p.index < expected.origin.position().index || p < expected.origin.position()
    }) {
        return Err(Refusal::Identity);
    }
    let inspected = snapshot_state(&snapshot).map_err(|_| Refusal::Store)?;
    inspected
        .authorize_peer(expected.cluster, expected.node, expected.key)
        .map_err(|_| Refusal::Identity)?;
    HostClock::new(inspected.committed_ms())
        .sample_ms()
        .map_err(|_| Refusal::Clock)?;
    #[cfg(test)]
    tests::phase("before-open", &owner);
    owner.recheck()?;
    #[cfg(test)]
    tests::mark_mutable_open();
    let sm = StateStore::open(
        &owner.plan.state,
        Init {
            cluster: expected.cluster,
            first_free: std::num::NonZeroU64::new(2).unwrap(),
        },
    )
    .map_err(|_| Refusal::Store)?;
    if sm.snapshot() != snapshot || sm.membership() != membership.as_ref() {
        return Err(Refusal::Store);
    }
    let mut log =
        VoteLogStore::open(&owner.plan.state, expected.cluster).map_err(|_| Refusal::Store)?;
    preflight(&mut log, &sm).map_err(|_| Refusal::Store)?;
    sm.state()
        .authorize_peer(expected.cluster, expected.node, expected.key)
        .map_err(|_| Refusal::Identity)?;
    let floor = sm.state().committed_ms();
    let clock = HostClock::new(floor);
    let sample = clock.sample_ms().map_err(|_| Refusal::Clock)?;
    drop(log);
    drop(sm);
    #[cfg(test)]
    tests::phase("before-publication", &owner);
    owner.recheck()?;
    Ok(Prepared {
        owner,
        binding: Some((expected.cluster, expected.node)),
        fresh_cluster,
        creation: Creation::Ready,
        observation: Observation::Recovered {
            floor,
            sample,
            applied,
            membership,
            clock,
        },
    })
}
fn inspect_pair(owner: &mut Owner, cluster: ClusterId) -> Result<(StateInspection, LogInspection)> {
    use crate::cluster::bound_open::{BoundFailure, BoundIntent, BoundStores};
    let mut bound = BoundStores::acquire(owner, BoundIntent::Inspect(cluster));
    bound
        .inspect(|state, state_file, log, log_file| {
            inspect_connections(state, state_file, log, log_file, cluster)
                .map_err(|_| StoreError::Corrupt)
        })
        .map_err(|f| match f {
            BoundFailure::Inspection(refusal) => refusal,
            BoundFailure::Layout => Refusal::Layout,
            _ => Refusal::Store,
        })
}
fn authenticate(owner: &Owner, expected: &ExpectedIdentity) -> Result<()> {
    if owner.plan.mode.founder() != expected.origin.founder() {
        return Err(Refusal::Identity);
    }
    let record = PublicIdentity::decode(&owner.read("identity.json", 8192)?)
        .map_err(|_| Refusal::Identity)?;
    let root = owner.read("ca.der", 4096)?;
    if owner.read(record.artifact(), 65536)?.is_empty() {
        return Err(Refusal::Identity);
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Refusal::Clock)?;
    record
        .verify(
            expected,
            &root,
            rustls::pki_types::UnixTime::since_unix_epoch(now),
        )
        .map_err(|_| Refusal::Identity)?;
    owner.recheck()?;
    Ok(())
}
fn inspect_connections(
    state: &Connection,
    state_file: &File,
    log: &Connection,
    log_file: &File,
    cluster: ClusterId,
) -> Result<(StateInspection, LogInspection)> {
    state_schema(state, state_file)?;
    log_schema(log, log_file)?;
    integrity(state)?;
    integrity(log)?;
    let state = inspect_state_rows(state, cluster)?;
    let log = inspect_log_rows(log, cluster)?;
    validate_preflight(state.applied, &log).map_err(|_| Refusal::Store)?;
    Ok((state, log))
}
fn validate_bound_owner(
    owner: &Owner,
    intent: &StartIntent,
    expected: Option<&ExpectedIdentity>,
    recovery: bool,
) -> Result<()> {
    owner.recheck()?;
    if intent.mode != owner.plan.mode
        || Some(intent.peer) != owner.plan.peer.parse().ok()
        || Some(intent.enrollment) != owner.plan.enrollment.parse().ok()
    {
        return Err(Refusal::Plan);
    }
    if recovery {
        let e = expected.ok_or(Refusal::Identity)?;
        if e.cluster != intent.cluster || e.node != intent.node {
            return Err(Refusal::Identity);
        }
        authenticate(owner, e)?;
    } else if intent.mode != Mode::CreateFounder || intent.node.get() != 1 || expected.is_some() {
        return Err(Refusal::Identity);
    }
    Ok(())
}

fn verify_inspected_bound_pair(
    pair: &(StateInspection, LogInspection),
    expected: Option<&ExpectedIdentity>,
    recovery: bool,
    init: Init,
) -> std::result::Result<(), crate::cluster::bound_open::BoundFailure> {
    use crate::cluster::bound_open::BoundFailure;
    if recovery {
        let e = expected.unwrap();
        let state = &pair.0;
        if state
            .applied
            .is_none_or(|p| p.index < e.origin.position().index || p < e.origin.position())
        {
            return Err(BoundFailure::Inspection(Refusal::Identity));
        }
        let image = snapshot_state(&state.snapshot).map_err(BoundFailure::Init)?;
        image
            .authorize_peer(e.cluster, e.node, e.key)
            .map_err(|_| BoundFailure::Inspection(Refusal::Identity))?;
        HostClock::new(image.committed_ms())
            .sample_ms()
            .map_err(|_| BoundFailure::Inspection(Refusal::Clock))?;
    } else {
        let (state, log) = pair;
        if state.applied.is_some()
            || state.membership.is_some()
            || log.last.is_some()
            || log.has_vote
            || snapshot_state(&state.snapshot).map_err(BoundFailure::Init)?
                != crate::cluster::enrollment::EnrollmentState::new(init.cluster, init.first_free)
        {
            return Err(BoundFailure::Inspection(Refusal::Provenance));
        }
    }
    Ok(())
}

/// Closed operational preparation; never calls the terminal offline inspector.
pub(super) fn prepare_bound(
    owner: &mut Owner,
    intent: &StartIntent,
    expected: Option<&ExpectedIdentity>,
) -> (crate::cluster::bound_open::OwnedStores, Option<Observation>) {
    use crate::cluster::bound_open::{BoundFailure, BoundIntent, BoundStores};
    let recovery = owner.plan.mode.recovery();
    let existing = owner.has_stores();
    let cluster = intent.cluster;
    let init = Init {
        cluster,
        first_free: NodeId::new(2).unwrap(),
    };
    let bound_intent = if recovery {
        BoundIntent::Recovery(cluster)
    } else if existing {
        BoundIntent::UntouchedGenesis(init)
    } else {
        BoundIntent::Fresh(init)
    };
    let sample = std::cell::Cell::new(None);
    let (stores, inspected) = BoundStores::operational(
        owner,
        bound_intent,
        |stores| {
            stores.validate_owner_for_start(|owner| {
                validate_bound_owner(owner, intent, expected, recovery)
            })?;
            if !existing {
                return Ok(None);
            }
            let pair = stores.inspect_for_start(cluster, |s, sf, l, lf| {
                inspect_connections(s, sf, l, lf, cluster).map_err(|_| StoreError::Corrupt)
            })?;
            verify_inspected_bound_pair(&pair, expected, recovery, init)?;
            Ok(Some(pair))
        },
        |pair, state, log| {
            if let Some((inspected, _)) = pair
                && (state.snapshot() != inspected.snapshot
                    || state.membership() != inspected.membership.as_ref())
            {
                return Err(BoundFailure::Inspection(Refusal::Store));
            }
            // Exact transferred objects; same unchanged preflight as legacy start.
            preflight(log, state).map_err(BoundFailure::Init)?;
            if let Some(e) = expected {
                state
                    .state()
                    .authorize_peer(e.cluster, e.node, e.key)
                    .map_err(|_| BoundFailure::Inspection(Refusal::Identity))?;
                sample.set(Some(
                    HostClock::new(state.state().committed_ms())
                        .sample_ms()
                        .map_err(|_| BoundFailure::Inspection(Refusal::Clock))?,
                ));
            }
            Ok(())
        },
    );
    let observation = inspected.map(|pair| {
        if recovery {
            let (state, _) = pair.unwrap();
            let image = snapshot_state(&state.snapshot).unwrap();
            let floor = image.committed_ms();
            let clock = HostClock::new(floor);
            // Preserve the actual validated sample.
            Observation::Recovered {
                floor,
                sample: sample.get().unwrap(),
                applied: state.applied,
                membership: state.membership,
                clock,
            }
        } else {
            Observation::UntouchedGenesis { cluster }
        }
    });
    (stores, observation)
}
#[cfg(target_os = "linux")]
pub(super) fn prepare_published_join(
    owner: &mut Owner,
    intent: &StartIntent,
) -> (crate::cluster::bound_open::OwnedStores, Option<()>) {
    use crate::cluster::bound_open::{BoundFailure, BoundIntent, BoundStores};
    BoundStores::operational(
        owner,
        BoundIntent::PublishedJoin(Init {
            cluster: intent.cluster,
            first_free: NodeId::new(2).unwrap(),
        }),
        |stores| {
            stores.validate_owner_for_start(|owner| {
                check_learner_intent(owner, intent, Mode::Join)?;
                owner.published_baseline()
            })
        },
        |(), state, log| preflight(log, state).map_err(BoundFailure::Init),
    )
}

fn check_learner_intent(owner: &Owner, intent: &StartIntent, mode: Mode) -> Result<()> {
    if owner.plan.mode != mode
        || intent.mode != mode
        || intent.node.get() < 2
        || super::peer_transport::endpoint(&owner.plan.peer).ok() != Some(intent.peer)
        || super::peer_transport::endpoint(&owner.plan.enrollment).ok() != Some(intent.enrollment)
    {
        return Err(Refusal::Plan);
    }
    owner.recheck()
}

// D8 completion authority is checked by the dedicated caller under its original
// acquired Owner. This arm handles history on the retained read-only and live pair.
pub(super) fn prepare_strict_joiner(
    owner: &mut Owner,
    intent: &StartIntent,
    expected: &ExpectedIdentity,
) -> (crate::cluster::bound_open::OwnedStores, Option<HostClock>) {
    use super::peer_registry::crossed;
    use crate::cluster::bound_open::{BoundFailure, BoundIntent, BoundStores};
    let sample = std::cell::Cell::new(None);
    let (stores, inspected) = BoundStores::operational(
        owner,
        BoundIntent::Recovery(expected.cluster),
        |stores| {
            stores.validate_owner_for_start(|owner| {
                check_learner_intent(owner, intent, Mode::RecoverJoiner)?;
                if expected.origin.founder()
                    || intent.node != expected.node
                    || intent.cluster != expected.cluster
                {
                    return Err(Refusal::Identity);
                }
                authenticate(owner, expected)
            })?;
            let pair = stores.inspect_for_start(expected.cluster, |s, sf, l, lf| {
                inspect_connections(s, sf, l, lf, expected.cluster).map_err(|_| StoreError::Corrupt)
            })?;
            let (state, log) = &pair;
            let original = expected.origin.position();
            let image = snapshot_state(&state.snapshot).map_err(BoundFailure::Init)?;
            if !state.applied.is_some_and(|applied| {
                crossed(
                    expected,
                    intent.peer,
                    applied,
                    state.membership.as_ref(),
                    &image,
                )
            }) || log
                .rows
                .iter()
                .chain(log.purged.iter())
                .any(|p| p.index == original.index && *p != original)
            {
                return Err(BoundFailure::Inspection(Refusal::Identity));
            }
            HostClock::new(image.committed_ms())
                .sample_ms()
                .map_err(|_| BoundFailure::Inspection(Refusal::Clock))?;
            Ok(pair)
        },
        |(read, inspected_log), state, log| {
            preflight(log, state).map_err(BoundFailure::Init)?;
            let original = expected.origin.position();
            let live = log.log_state().map_err(BoundFailure::Init)?;
            let rows = log
                .entries(0, i64::MAX as u64 + 1, MAX_LIVE)
                .map_err(BoundFailure::Init)?;
            if state.is_poisoned()
                || state.snapshot() != read.snapshot
                || live.last != inspected_log.last
                || live.purged != inspected_log.purged
                || !rows.iter().map(|(p, _)| p).eq(&inspected_log.rows)
                || !state.applied().is_some_and(|applied| {
                    crossed(
                        expected,
                        intent.peer,
                        applied,
                        state.membership(),
                        state.state(),
                    )
                })
                || rows
                    .iter()
                    .map(|(p, _)| p)
                    .chain(live.purged.iter())
                    .any(|p| p.index == original.index && *p != original)
            {
                return Err(BoundFailure::Inspection(Refusal::Identity));
            }
            let clock = HostClock::new(state.state().committed_ms());
            clock
                .sample_ms()
                .map_err(|_| BoundFailure::Inspection(Refusal::Clock))?;
            sample.set(Some(clock));
            Ok(())
        },
    );
    (stores, inspected.and_then(|_| sample.into_inner()))
}

/// The terminal result owns the original outer lock, reopened installation
/// and every acquired store slot regardless of the validation disposition.
#[cfg(target_os = "linux")]
pub(super) struct ProcessRecovery {
    owner: Owner,
    history: Option<crate::cluster::restart_history::Recovering>,
    stores: Option<crate::cluster::bound_open::OwnedStores>,
    ready: Result<HostClock>,
}

/// The constructor stays in the typed startup verifier. Authentication of
/// history alone does not certify the original installed store pair.
#[cfg(target_os = "linux")]
pub(in crate::cluster) struct RecoveryComplete(());

#[cfg(target_os = "linux")]
pub(super) struct HistoryReady {
    pub(super) owner: Owner,
    pub(super) history: crate::cluster::restart_history::RecoveredHistory,
    pub(super) stores: crate::cluster::bound_open::OwnedStores,
    pub(super) clock: std::sync::Arc<HostClock>,
}

#[cfg(target_os = "linux")]
impl ProcessRecovery {
    #[cfg(test)]
    pub(super) fn sqlite_opens(&self) -> usize {
        self.stores
            .as_ref()
            .map_or(0, |stores| stores.io_counts().1)
    }

    pub(super) fn into_ready(self) -> std::result::Result<HistoryReady, Box<Self>> {
        if self.ready.is_err() {
            return Err(Box::new(self));
        }
        let Self {
            owner,
            history,
            stores,
            ready,
        } = self;
        let clock = std::sync::Arc::new(ready.expect("checked clock retained"));
        let history = history
            .expect("validated history retained")
            .complete(RecoveryComplete(()), clock.clone());
        Ok(HistoryReady {
            owner,
            history,
            stores: stores.expect("validated pair retained"),
            clock,
        })
    }
}

#[cfg(target_os = "linux")]
pub(super) fn recover_process(
    mut owner: Owner,
    slot: crate::cluster::restart_history::Slot,
    wrap: &Path,
    custody: &Path,
    require_applied_route: bool,
) -> ProcessRecovery {
    use crate::cluster::restart_history::Recovering;
    let mut history = match Recovering::open(&owner, slot, wrap, custody) {
        Ok(history) => history,
        Err(e) => {
            return ProcessRecovery {
                owner,
                history: None,
                stores: None,
                ready: Err(e),
            };
        }
    };
    let (stores, ready) = match history.authenticate(&owner) {
        Err(e) => (None, Err(e)),
        Ok(()) => {
            let (stores, ready) = historical_pair(&mut owner, &mut history, require_applied_route);
            (Some(stores), ready)
        }
    };
    ProcessRecovery {
        owner,
        history: Some(history),
        stores,
        ready,
    }
}

#[cfg(target_os = "linux")]
fn historical_pair(
    owner: &mut Owner,
    history: &mut crate::cluster::restart_history::Recovering,
    require_applied_route: bool,
) -> (crate::cluster::bound_open::OwnedStores, Result<HostClock>) {
    use crate::cluster::bound_open::{BoundFailure, BoundIntent, BoundStores};
    let cluster = history.verified().unwrap().expected.cluster;
    let address = owner.plan.peer.parse().expect("validated owner peer");
    let (stores, inspected) = BoundStores::operational(
        owner,
        BoundIntent::Recovery(cluster),
        |stores| {
            let (state, log) = stores.inspect_for_start(cluster, |s, sf, l, lf| {
                inspect_connections(s, sf, l, lf, cluster).map_err(|_| StoreError::Corrupt)
            })?;
            let image = snapshot_state(&state.snapshot).map_err(BoundFailure::Init)?;
            let evidence = history.verified().map_err(BoundFailure::Inspection)?;
            check_history_state(
                evidence,
                address,
                require_applied_route,
                state.applied,
                state.membership.as_ref(),
                &image,
                &log,
            )
            .map_err(BoundFailure::Inspection)?;
            let clock = HostClock::new(image.committed_ms());
            let now = clock
                .sample_ms()
                .map_err(|_| BoundFailure::Inspection(Refusal::Clock))?;
            stores.validate_owner_for_start(|owner| history.validate_credentials(owner, now))?;
            Ok((state, log, clock))
        },
        |(inspected, inspected_log, clock), state, log| {
            preflight(log, state).map_err(BoundFailure::Init)?;
            let live = log.log_state().map_err(BoundFailure::Init)?;
            let rows = log
                .entries(0, i64::MAX as u64 + 1, MAX_LIVE)
                .map_err(BoundFailure::Init)?;
            if state.is_poisoned()
                || state.snapshot() != inspected.snapshot
                || state.applied() != inspected.applied
                || state.membership() != inspected.membership.as_ref()
                || live.last != inspected_log.last
                || live.purged != inspected_log.purged
                || !rows
                    .iter()
                    .map(|(position, _)| position)
                    .eq(&inspected_log.rows)
            {
                return Err(BoundFailure::Inspection(Refusal::Provenance));
            }
            clock
                .sample_ms()
                .map_err(|_| BoundFailure::Inspection(Refusal::Clock))?;
            Ok(())
        },
    );
    let result = match inspected {
        Some((_, _, clock)) => clock
            .sample_ms()
            .map_err(|_| Refusal::Clock)
            .and_then(|now| history.validate_credentials(owner, now))
            .map(|()| clock),
        None => Err(stores.first_failure_for_learner()),
    };
    (stores, result)
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn check_history_state(
    history: &crate::cluster::restart_history::Verified,
    address: std::net::SocketAddr,
    require_applied_route: bool,
    applied: Option<LogPos>,
    membership: Option<&(LogPos, MembershipBlob)>,
    state: &crate::cluster::enrollment::EnrollmentState,
    log: &LogInspection,
) -> Result<()> {
    use crate::cluster::restart_history::covers;
    let expected = &history.expected;
    let applied = applied.ok_or(Refusal::Provenance)?;
    let original = expected.origin.position();
    for required in [
        Some(original),
        history.strict_position(),
        history.voter_position(),
    ]
    .into_iter()
    .flatten()
    {
        if !covers(applied, required)
            || log.rows.iter().chain(log.purged.iter()).any(|p| {
                if p.index < required.index {
                    !covers(required, *p)
                } else {
                    !covers(*p, required)
                }
            })
        {
            return Err(Refusal::Provenance);
        }
    }
    // The canonical state image was decoded as a whole and validated with
    // preflight. A truncated retained log must still be compatible with it.
    if !super::peer_registry::crossed(expected, address, applied, membership, state) {
        return Err(Refusal::Identity);
    }
    if expected.origin.founder() || require_applied_route {
        let (_, blob) = membership.ok_or(Refusal::Identity)?;
        let members = super::decode(blob).map_err(|_| Refusal::Identity)?;
        if members
            .get_node(&expected.node.get())
            .is_none_or(|n| n.addr != address.to_string())
        {
            return Err(Refusal::Identity);
        }
    }
    Ok(())
}

fn readonly(db: &Connection, file: &File, max_pages: u64, schema: &[(&str, &str)]) -> Result<()> {
    let len = file.metadata().map_err(|_| Refusal::Store)?.len();
    if len < 4096 || len > max_pages * 4096 {
        return Err(Refusal::Store);
    }
    let mut header = [0u8; 100];
    let mut offset = 0;
    while offset < header.len() {
        #[cfg(windows)]
        let n = {
            use std::os::windows::fs::FileExt;
            file.seek_read(&mut header[offset..], offset as u64)
        };
        #[cfg(unix)]
        let n = {
            use std::os::unix::fs::FileExt;
            file.read_at(&mut header[offset..], offset as u64)
        };
        let n = n.map_err(|_| Refusal::Store)?;
        if n == 0 {
            return Err(Refusal::Store);
        }
        offset += n;
    }
    if &header[..16] != b"SQLite format 3\0" || header[18] != 1 || header[19] != 1 {
        return Err(Refusal::Store);
    }
    let defensive = db
        .set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .map_err(|_| Refusal::Store)?;
    let trusted = db
        .set_db_config(
            rusqlite::config::DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA,
            false,
        )
        .map_err(|_| Refusal::Store)?;
    if !defensive || trusted {
        return Err(Refusal::Store);
    }
    #[cfg(test)]
    tests::observe_schema_expression(db);
    #[cfg(test)]
    crate::cluster::bound_open::tests::application_sql();
    for (key, exact, max) in [
        ("user_version", Some(2), 2),
        ("page_size", Some(4096), 4096),
        ("page_count", None, max_pages),
    ] {
        let n: u64 = db
            .pragma_query_value(None, key, |r| r.get(0))
            .map_err(|_| Refusal::Store)?;
        if n == 0 || n > max || exact.is_some_and(|e| n != e) {
            return Err(Refusal::Store);
        }
        if key == "page_count" && n * 4096 != len {
            return Err(Refusal::Store);
        }
    }
    db.execute_batch("PRAGMA temp_store=MEMORY; PRAGMA query_only=ON;")
        .map_err(|_| Refusal::Store)?;
    let mut stmt = db
        .prepare("SELECT type,substr(name,1,65),substr(sql,1,513) FROM sqlite_schema ORDER BY name LIMIT 4")
        .map_err(|_| Refusal::Store)?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })
        .map_err(|_| Refusal::Store)?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| Refusal::Store)?;
    if rows.len() != schema.len()
        || rows
            .iter()
            .zip(schema)
            .any(|((t, n, s), (name, sql))| t != "table" || n != name || s != sql)
    {
        return Err(Refusal::Store);
    }
    drop(stmt);
    Ok(())
}
fn integrity(db: &Connection) -> Result<()> {
    // Integrity traversal evaluates CHECK expressions. Only the exact bounded
    // current schemas are permitted to reach it, even with trusted_schema off.
    #[cfg(test)]
    tests::mark_integrity();
    let integrity: String = db
        .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))
        .map_err(|_| Refusal::Store)?;
    if integrity != "ok" {
        return Err(Refusal::Store);
    }
    Ok(())
}
struct StateInspection {
    snapshot: Vec<u8>,
    applied: Option<LogPos>,
    membership: Option<(LogPos, MembershipBlob)>,
}
fn state_schema(db: &Connection, file: &File) -> Result<()> {
    readonly(
        db,
        file,
        64,
        &[(
            "sm",
            "CREATE TABLE sm(singleton INTEGER PRIMARY KEY CHECK(singleton=1), snapshot BLOB NOT NULL CHECK(length(snapshot)<=16384))",
        )],
    )
}
#[cfg(test)]
fn inspect_state_bound(
    db: &Connection,
    file: &File,
    cluster: ClusterId,
) -> Result<StateInspection> {
    state_schema(db, file)?;
    integrity(db)?;
    inspect_state_rows(db, cluster)
}
fn inspect_state_rows(db: &Connection, cluster: ClusterId) -> Result<StateInspection> {
    let mut stmt = db
        .prepare("SELECT singleton,snapshot FROM sm LIMIT 2")
        .map_err(|_| Refusal::Store)?;
    let mut rows = stmt.query([]).map_err(|_| Refusal::Store)?;
    let row = rows
        .next()
        .map_err(|_| Refusal::Store)?
        .ok_or(Refusal::Store)?;
    if row.get::<_, i64>(0).map_err(|_| Refusal::Store)? != 1 {
        return Err(Refusal::Store);
    }
    let raw = row
        .get_ref(1)
        .map_err(|_| Refusal::Store)?
        .as_blob()
        .map_err(|_| Refusal::Store)?;
    if raw.len() > 16384 {
        return Err(Refusal::Store);
    }
    let blob = raw.to_vec();
    let (applied, membership) =
        StateStore::inspect_snapshot(&blob, cluster).map_err(|_| Refusal::Store)?;
    if rows.next().map_err(|_| Refusal::Store)?.is_some() {
        return Err(Refusal::Store);
    }
    Ok(StateInspection {
        snapshot: blob,
        applied,
        membership,
    })
}
#[cfg(test)]
fn inspect_state(dir: &Path, cluster: ClusterId) -> Result<StateInspection> {
    let path = dir.join("cluster-state.sqlite3");
    let db = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|_| Refusal::Store)?;
    let file = File::open(path).map_err(|_| Refusal::Store)?;
    inspect_state_bound(&db, &file, cluster)
}
#[cfg(test)]
fn inspect_log(dir: &Path, cluster: ClusterId) -> Result<LogInspection> {
    let path = dir.join("cluster-log.sqlite3");
    let db = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|_| Refusal::Store)?;
    let file = File::open(path).map_err(|_| Refusal::Store)?;
    inspect_log_bound(&db, &file, cluster)
}
fn snapshot_state(
    blob: &[u8],
) -> std::result::Result<crate::cluster::enrollment::EnrollmentState, StoreError> {
    // Called only after inspect_snapshot has validated the complete canonical image.
    let mut r = Reader(&blob[..blob.len() - 32]);
    r.bytes(10)?;
    if r.flag()? {
        get_pos(&mut r)?;
    }
    if r.flag()? {
        get_pos(&mut r)?;
        let n = r.u16()? as usize;
        r.bytes(n)?;
    }
    codec::decode(&mut r)
}
struct LogInspection {
    purged: Option<LogPos>,
    last: Option<LogPos>,
    rows: Vec<LogPos>,
    has_vote: bool,
}
fn reader(b: &[u8], max: usize) -> std::result::Result<Reader<'_>, StoreError> {
    if !(32..=max).contains(&b.len()) {
        return Err(StoreError::Corrupt);
    }
    let (p, h) = b.split_at(b.len() - 32);
    if Sha256::digest(p).as_slice() != h {
        return Err(StoreError::Corrupt);
    }
    Ok(Reader(p))
}
fn position(r: &mut Reader<'_>) -> std::result::Result<LogPos, StoreError> {
    let p = get_pos(r)?;
    if p.index > i64::MAX as u64 {
        return Err(StoreError::Corrupt);
    }
    Ok(p)
}
fn log_schema(db: &Connection, file: &File) -> Result<()> {
    readonly(
        db,
        file,
        2048,
        &[
            (
                "log",
                "CREATE TABLE log(idx INTEGER PRIMARY KEY CHECK(idx>=0), body BLOB NOT NULL CHECK(length(body)<=4163))",
            ),
            (
                "meta",
                "CREATE TABLE meta(singleton INTEGER PRIMARY KEY CHECK(singleton=1), blob BLOB NOT NULL CHECK(length(blob)<=256))",
            ),
        ],
    )
}
#[cfg(test)]
fn inspect_log_bound(db: &Connection, file: &File, cluster: ClusterId) -> Result<LogInspection> {
    log_schema(db, file)?;
    integrity(db)?;
    inspect_log_rows(db, cluster)
}
fn inspect_log_rows(db: &Connection, cluster: ClusterId) -> Result<LogInspection> {
    inspect_log_connection(db, cluster).map_err(|_| Refusal::Store)
}
struct LogMeta {
    has_vote: bool,
    purged: Option<LogPos>,
    tail: Option<(u64, LogPos)>,
}

fn inspect_log_meta_row(
    db: &Connection,
    cluster: ClusterId,
) -> std::result::Result<LogMeta, StoreError> {
    let mut stmt = db.prepare("SELECT singleton,blob FROM meta LIMIT 2")?;
    let mut rows = stmt.query([])?;
    let row = rows.next()?.ok_or(StoreError::Corrupt)?;
    if row.get::<_, i64>(0)? != 1 {
        return Err(StoreError::Corrupt);
    }
    let raw = row.get_ref(1)?;
    let blob = raw.as_blob().map_err(|_| StoreError::Corrupt)?;
    let mut meta_reader = reader(blob, 256)?;
    if meta_reader.bytes(8)? != b"ARXLM1\0\0"
        || meta_reader.u16()? != 2
        || meta_reader.array::<16>()? != cluster
    {
        return Err(StoreError::Corrupt);
    }
    let has_vote = meta_reader.flag()?;
    let mut canonical = b"ARXLM1\0\0".to_vec();
    canonical.extend(2u16.to_be_bytes());
    canonical.extend(cluster);
    canonical.push(u8::from(has_vote));
    if has_vote {
        canonical.extend(meta_reader.u64()?.to_be_bytes());
        canonical.extend(meta_reader.u64()?.to_be_bytes());
        canonical.push(u8::from(meta_reader.flag()?));
    }
    let purged = if meta_reader.flag()? {
        Some(position(&mut meta_reader)?)
    } else {
        None
    };
    let tail = if meta_reader.flag()? {
        let first = meta_reader.u64()?;
        let last = position(&mut meta_reader)?;
        if first > last.index
            || last.index - first >= MAX_LIVE as u64
            || purged.is_some_and(|p| p.index.checked_add(1) != Some(first) || last <= p)
        {
            return Err(StoreError::Corrupt);
        }
        Some((first, last))
    } else {
        None
    };
    canonical.push(u8::from(purged.is_some()));
    if let Some(pos) = purged {
        put_pos(&mut canonical, pos);
    }
    canonical.push(u8::from(tail.is_some()));
    if let Some((first, last)) = tail {
        canonical.extend(first.to_be_bytes());
        put_pos(&mut canonical, last);
    }
    if !meta_reader.0.is_empty()
        || canonical.as_slice() != &blob[..blob.len() - 32]
        || rows.next()?.is_some()
    {
        return Err(StoreError::Corrupt);
    }
    Ok(LogMeta {
        has_vote,
        purged,
        tail,
    })
}

fn inspect_log_entry_row(
    index: i64,
    entry_blob: &[u8],
    prev: Option<LogPos>,
) -> std::result::Result<LogPos, StoreError> {
    let mut row_reader = reader(entry_blob, 4163)?;
    if row_reader.bytes(8)? != b"ARXLE2\0\0" {
        return Err(StoreError::Corrupt);
    }
    let pos = position(&mut row_reader)?;
    if u64::try_from(index).ok() != Some(pos.index)
        || prev.is_some_and(|prev| prev.index.checked_add(1) != Some(pos.index) || prev >= pos)
    {
        return Err(StoreError::Corrupt);
    }
    let entry = match row_reader.bytes(1)?[0] {
        0 => Entry::Blank,
        tag @ (1 | 2 | 4 | 5 | 6) => {
            Entry::Enrollment(codec::decode_command(tag, &mut row_reader)?)
        }
        3 => {
            let len = row_reader.u16()? as usize;
            let membership = MembershipBlob::new(row_reader.bytes(len)?.to_vec())?;
            crate::cluster::membership::Membership::decode(membership.bytes())
                .map_err(|_| StoreError::Membership)?;
            Entry::Membership(membership)
        }
        _ => return Err(StoreError::Corrupt),
    };
    let mut canonical = b"ARXLE2\0\0".to_vec();
    put_pos(&mut canonical, pos);
    match entry {
        Entry::Blank => canonical.push(0),
        Entry::Enrollment(cmd) => codec::encode_command(&cmd, &mut canonical),
        Entry::Membership(membership) => {
            canonical.push(3);
            canonical.extend(
                u16::try_from(membership.bytes().len())
                    .map_err(|_| StoreError::Corrupt)?
                    .to_be_bytes(),
            );
            canonical.extend(membership.bytes());
        }
    }
    if !row_reader.0.is_empty() || canonical.as_slice() != &entry_blob[..entry_blob.len() - 32] {
        return Err(StoreError::Corrupt);
    }
    Ok(pos)
}

fn inspect_log_connection(
    db: &Connection,
    cluster: ClusterId,
) -> std::result::Result<LogInspection, StoreError> {
    let LogMeta {
        has_vote,
        purged,
        tail,
    } = inspect_log_meta_row(db, cluster)?;
    let mut stmt = db.prepare("SELECT idx,body FROM log ORDER BY idx LIMIT 513")?;
    let mut rows = stmt.query([])?;
    let mut positions = Vec::new();
    while let Some(row) = rows.next()? {
        #[cfg(test)]
        tests::scan_row();
        if positions.len() == MAX_LIVE {
            return Err(StoreError::Corrupt);
        }
        let index: i64 = row.get(0)?;
        let raw = row.get_ref(1)?;
        let entry_blob = raw.as_blob().map_err(|_| StoreError::Corrupt)?;
        let pos = inspect_log_entry_row(index, entry_blob, positions.last().copied())?;
        positions.push(pos);
    }
    match (tail, positions.first(), positions.last()) {
        (None, None, None) => {}
        (Some((first, last)), Some(head), Some(end))
            if head.index == first
                && *end == last
                && usize::try_from(last.index - first + 1).ok() == Some(positions.len())
                && purged.is_none_or(|pos| *head > pos) => {}
        _ => return Err(StoreError::Corrupt),
    }
    Ok(LogInspection {
        purged,
        last: tail.map(|(_, l)| l).or(purged),
        rows: positions,
        has_vote,
    })
}
fn validate_preflight(
    applied: Option<LogPos>,
    log: &LogInspection,
) -> std::result::Result<(), StoreError> {
    if applied.is_some_and(|a| a.index > i64::MAX as u64) {
        return Err(StoreError::Corrupt);
    }
    let valid = match applied {
        Some(a) => match log.purged {
            Some(p) if p.index > a.index => false,
            Some(p) if p.index == a.index => p == a,
            _ if log.last.is_none_or(|l| l.index < a.index) => log.last < Some(a),
            _ => log.rows.contains(&a),
        },
        None => log.purged.is_none(),
    };
    valid.then_some(()).ok_or(StoreError::Corrupt)
}

#[cfg(test)]
mod tests;
