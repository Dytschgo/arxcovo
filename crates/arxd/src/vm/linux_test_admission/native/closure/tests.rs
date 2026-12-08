//! Seal, residue and leaf-classifier tests for sealed guest closure evidence.
#![forbid(unsafe_code)]

use std::{
    fs::{self, File},
    os::fd::AsFd,
    path::Path,
    time::{Duration, Instant},
};

use super::{
    BootTurnover, ChildState, ClosedAttemptEvidence, Closure, ClosureEvidence, LeafEmptyEvidence,
    LeafMembership, Residue, TransportsRetired, classify_leaf,
};
use crate::{
    service::application::tests::private_temp,
    store::vm::VmStore,
    vm::{
        Id,
        linux_cgroup_spawn::WaitOutcome,
        linux_test_admission::{
            ChildClosure, Disposition, EndpointBinding, Refusal, Result,
            native::{
                ledger::{
                    AttemptPhase, AttemptRecord, AttemptTransition as T, GuestLedger,
                    LedgerAuthority, ReleaseRouteKind as Route,
                },
                tests::{
                    INSTALLATION, NOW_MS, WRITER_BINDING_1, drive, make_authority, other_boot,
                    sample_reserve, seed_origin, seed_writer, to_running,
                },
            },
            owner_custody::{AttemptKey, ChildClosureReceipt},
        },
        paths::FileIdentity,
    },
};

impl LeafEmptyEvidence {
    pub(in crate::vm::linux_test_admission::native) fn fixture(
        ids: (Id, Id, Id, Id),
        writer_epoch: i64,
        leaf: FileIdentity,
        child: Option<(Id, Id)>,
        observed: Instant,
    ) -> Self {
        let (boot, actor, issuer_epoch, attempt) = ids;
        Self {
            boot,
            observer: actor,
            issuer_epoch,
            writer_epoch,
            attempt,
            leaf,
            child,
            observed,
        }
    }
}

impl TransportsRetired {
    pub(in crate::vm::linux_test_admission::native) fn fixture(
        attempt: Id,
        endpoints: Option<(Id, Id)>,
        drains: u8,
    ) -> Self {
        Self {
            attempt,
            endpoints,
            drains,
        }
    }
}

impl ClosedAttemptEvidence {
    /// A seal whose residue matches `rec` exactly, as the fence would observe.
    pub(in crate::vm::linux_test_admission::native) fn fixture_matching(
        ev: ClosureEvidence,
        rec: &AttemptRecord,
        route: Route,
        writer_epoch: i64,
    ) -> Self {
        let (boot, actor, volume, file) = rec.host_actor_leaf;
        let reaped = matches!(ev.0, Closure::Reaped(..));
        let (residue, bound) = match ev.0 {
            Closure::OtherBoot(current_boot) => (Residue::OtherBoot { current_boot }, None),
            _ => (
                Residue::SameBoot {
                    observer: actor,
                    leaf: (volume, file),
                    writer_epoch,
                    endpoints: reaped.then_some(rec.endpoints),
                    drains: if reaped { 2 } else { 0 },
                },
                Some((rec.attempt_id(), boot, rec.scope.issuer_epoch)),
            ),
        };
        Self {
            route,
            closure: ev.0,
            residue,
            bound,
            observed: Instant::now(),
        }
    }
}

/// Test-only `MarkClosed` built from a residue matching the record exactly.
pub(in super::super) fn mc(
    route: Route,
    ev: ClosureEvidence,
    r: &AttemptRecord,
    a: &LedgerAuthority,
) -> T {
    let sealed = ClosedAttemptEvidence::fixture_matching(ev, r, route, a.storage_writer.epoch);
    T::MarkClosed(route, Box::new(sealed))
}

const DENY: Result<AttemptRecord> = Err(Refusal::CleanupUnconfirmed);
const CHILD: Id = [0xd9; 16];

fn tr(l: &GuestLedger<'_>, a: &LedgerAuthority, r: &AttemptRecord, t: T) -> Result<AttemptRecord> {
    l.transition(INSTALLATION, r.operation_id(), r.revision, a, t)
}

fn receipt(r: &AttemptRecord, child: Id, origin: (Id, Id, u64, Id)) -> ChildClosureReceipt {
    let key = AttemptKey::from_subject(subject_of(r));
    ChildClosureReceipt::fixture((key, child, origin, WaitOutcome::Exited(0)))
}

fn subject_of(r: &AttemptRecord) -> crate::vm::linux_test_admission::BootSubject {
    let (store, operation, _, phase, boot_nonce) = r.subject_meta;
    crate::vm::linux_test_admission::BootSubject {
        store,
        operation,
        action: crate::vm::Action::Start,
        phase,
        vm: r.boot.vm.vm_id,
        generation: r.boot.vm.generation,
        boot_nonce,
    }
}

/// Leaf and transport facts exactly matching `r` for a reap of `child`.
fn facts(r: &AttemptRecord, child: Option<Id>, we: i64) -> (LeafEmptyEvidence, TransportsRetired) {
    let (boot, actor, volume, file) = r.host_actor_leaf;
    let attempt = r.attempt_id();
    let ids = (boot, actor, r.scope.issuer_epoch, attempt);
    let leaf = FileIdentity { volume, file };
    let pair = child.map(|c| (attempt, c));
    let leaf_ev = LeafEmptyEvidence::fixture(ids, we, leaf, pair, Instant::now());
    let (eps, drains) = if child.is_some() {
        (Some(r.endpoints), 2)
    } else {
        (None, 0)
    };
    (leaf_ev, TransportsRetired::fixture(attempt, eps, drains))
}

struct Fx {
    _dir: tempfile::TempDir,
    store: &'static VmStore,
    auth: LedgerAuthority,
}

fn fixture() -> Fx {
    let dir = private_temp();
    // One VmStore per state directory per process; leak for 'static ledgers.
    let store: &'static VmStore = Box::leak(Box::new(VmStore::open(dir.path(), NOW_MS).unwrap()));
    seed_writer(store, 1, WRITER_BINDING_1);
    Fx {
        _dir: dir,
        store,
        auth: make_authority(1, WRITER_BINDING_1),
    }
}

fn stopped(fx: &Fx, salt: u8, route: Route) -> AttemptRecord {
    let ledger = GuestLedger::open_private(fx.store).unwrap();
    let mut req = sample_reserve(salt, &fx.auth);
    seed_origin(fx.store, &mut req, salt);
    let rec = ledger.reserve(&req, &fx.auth).unwrap();
    let mut steps = to_running(CHILD);
    steps.push(T::StopIntent(route));
    drive(&ledger, &fx.auth, rec, steps)
}

#[test]
fn seal_requires_matching_residue_for_each_closure() {
    let fx = fixture();
    let rec = stopped(&fx, 0x11, Route::Force);
    let reaped = ClosureEvidence::reaped(receipt(&rec, CHILD, rec.host_actor_leaf)).unwrap();
    let never = ClosureEvidence::NEVER_PLACED;
    let cold = other_boot(&fx.auth);
    let other = ClosureEvidence::other_boot(&cold.scope);
    let turnover = BootTurnover::observe(&cold.scope, rec.host_actor_leaf.0).unwrap();
    assert_eq!(
        BootTurnover::observe(&fx.auth.scope, rec.host_actor_leaf.0),
        Err(Refusal::CleanupUnconfirmed)
    );
    let (lr, trr) = facts(&rec, Some(CHILD), 1);
    let (ln, trn) = facts(&rec, None, 1);
    let same = ClosedAttemptEvidence::seal_same_boot;
    assert!(same(Route::Force, reaped, &lr, &trr).is_ok());
    assert!(same(Route::Force, never, &ln, &trn).is_ok());
    assert!(ClosedAttemptEvidence::seal_other_boot(Route::Recover, other, turnover).is_ok());
    let deny = Err(Refusal::CleanupUnconfirmed);
    assert_eq!(same(Route::Recover, other, &lr, &trr), deny);
    assert_eq!(same(Route::Force, reaped, &ln, &trn), deny);
    assert_eq!(same(Route::Force, never, &lr, &trr), deny);
    assert_eq!(same(Route::Force, never, &ln, &trr), deny);
    let wrong = |ev| ClosedAttemptEvidence::seal_other_boot(Route::Recover, ev, turnover);
    assert!(wrong(reaped).is_err() && wrong(never).is_err());
    let mut stale = lr.clone();
    stale.observed = Instant::now().checked_sub(Duration::from_secs(3)).unwrap();
    assert_eq!(same(Route::Force, reaped, &stale, &trr), deny);
    let mut short = trr;
    short.drains = 1;
    assert_eq!(same(Route::Force, reaped, &lr, &short), deny);
}

#[test]
fn reaped_seal_requires_leaf_observed_with_that_receipt() {
    let fx = fixture();
    let rec = stopped(&fx, 0x12, Route::Force);
    let reaped = ClosureEvidence::reaped(receipt(&rec, CHILD, rec.host_actor_leaf)).unwrap();
    let (leaf, transports) = facts(&rec, Some(CHILD), 1);
    let attempt = rec.attempt_id();
    let mut cases = Vec::new();
    for child in [Some((attempt, [0xee; 16])), Some(([0xee; 16], CHILD)), None] {
        let mut l = leaf.clone();
        l.child = child;
        cases.push((l, transports.clone()));
    }
    let mut other_attempt = transports.clone();
    other_attempt.attempt = [0xee; 16];
    cases.push((leaf.clone(), other_attempt));
    for (l, t) in cases {
        let sealed = ClosedAttemptEvidence::seal_same_boot(Route::Force, reaped, &l, &t);
        assert_eq!(sealed, Err(Refusal::CleanupUnconfirmed));
    }
    let pending = ChildClosureReceipt::fixture((
        AttemptKey::from_subject(subject_of(&rec)),
        CHILD,
        rec.host_actor_leaf,
        WaitOutcome::Pending,
    ));
    assert_eq!(
        ClosureEvidence::reaped(pending),
        Err(Refusal::CleanupUnconfirmed)
    );
}

type Drift<'a> = dyn Fn(&mut LeafEmptyEvidence, &mut TransportsRetired) + 'a;

#[test]
fn validate_for_rejects_residue_drift() {
    let fx = fixture();
    let ledger = GuestLedger::open_private(fx.store).unwrap();
    let rec = stopped(&fx, 0x13, Route::Graceful);
    let lf = rec.host_actor_leaf;
    let bad = [0xee; 16];
    let close = |ev: ClosureEvidence, l: LeafEmptyEvidence, t: TransportsRetired| {
        let sealed = ClosedAttemptEvidence::seal_same_boot(Route::Graceful, ev, &l, &t).unwrap();
        tr(
            &ledger,
            &fx.auth,
            &rec,
            T::MarkClosed(Route::Graceful, Box::new(sealed)),
        )
    };
    let good = ClosureEvidence::reaped(receipt(&rec, CHILD, lf)).unwrap();
    // R3 note 2: every origin component of the receipt, including the leaf volume.
    for origin in [
        (bad, lf.1, lf.2, lf.3),
        (lf.0, bad, lf.2, lf.3),
        (lf.0, lf.1, lf.2 + 1, lf.3),
        (lf.0, lf.1, lf.2, bad),
    ] {
        let ev = ClosureEvidence::reaped(receipt(&rec, CHILD, origin)).unwrap();
        let (l, t) = facts(&rec, Some(CHILD), 1);
        assert_eq!(close(ev, l, t), DENY);
    }
    let (leaf, transports) = facts(&rec, Some(CHILD), 1);
    let drift: [&Drift<'_>; 7] = [
        &|l, _| l.observer = bad,
        &|l, _| l.boot = bad,
        &|l, _| l.leaf.volume += 1,
        &|l, _| l.leaf.file = bad,
        &|l, _| l.writer_epoch = 7,
        &|l, _| l.issuer_epoch = bad,
        &|_, t| t.endpoints = Some((bad, bad)),
    ];
    for mutate in drift {
        let (mut l, mut t) = (leaf.clone(), transports.clone());
        mutate(&mut l, &mut t);
        assert_eq!(close(good, l, t), DENY);
    }
    let mut aging = leaf.clone();
    aging.observed = Instant::now()
        .checked_sub(Duration::from_millis(1500))
        .unwrap();
    let sealed = ClosedAttemptEvidence::seal_same_boot(Route::Graceful, good, &aging, &transports);
    std::thread::sleep(Duration::from_millis(600));
    let late = tr(
        &ledger,
        &fx.auth,
        &rec,
        T::MarkClosed(Route::Graceful, Box::new(sealed.unwrap())),
    );
    assert_eq!(late, DENY);
    let unchanged = ledger.read_attempt(&sample_reserve(0x13, &fx.auth).query, &fx.auth);
    assert_eq!(unchanged.unwrap().unwrap().phase, AttemptPhase::StopIntent);
    // Fresh facts: the drift loop and the sleep above spent the earlier ones' window.
    let (leaf, transports) = facts(&rec, Some(CHILD), 1);
    let closed = close(good, leaf, transports).unwrap();
    assert_eq!(closed.phase, AttemptPhase::Closed);
    let done = tr(
        &ledger,
        &fx.auth,
        &closed,
        T::SettleRuntime(Disposition::Released),
    );
    assert_eq!(done.unwrap().phase, AttemptPhase::SettledReleased);
}

fn tamper_residue(store: &VmStore, op: Id) {
    store
        .transact(|db| {
            let sql = "SELECT record FROM linux_test_guest_attempt_v1 WHERE operation_id=?1";
            let raw: Vec<u8> = db.query_row(sql, [op], |r| r.get(0))?;
            let mut v: serde_json::Value = serde_json::from_slice(&raw)?;
            v["residue"] = serde_json::Value::Null;
            let upd = "UPDATE linux_test_guest_attempt_v1 SET record=?2 WHERE operation_id=?1";
            db.execute(upd, rusqlite::params![op, serde_json::to_vec(&v)?])?;
            Ok(())
        })
        .unwrap();
}

#[test]
fn settle_runtime_requires_persisted_residue() {
    let fx = fixture();
    let ledger = GuestLedger::open_private(fx.store).unwrap();
    let rec = stopped(&fx, 0x14, Route::Graceful);
    let ev = ClosureEvidence::reaped(receipt(&rec, CHILD, rec.host_actor_leaf)).unwrap();
    let closed = tr(
        &ledger,
        &fx.auth,
        &rec,
        mc(Route::Graceful, ev, &rec, &fx.auth),
    )
    .unwrap();
    assert!(closed.reap_consistent());
    tamper_residue(fx.store, closed.operation_id());
    let query = sample_reserve(0x14, &fx.auth).query;
    let bare = ledger.read_attempt(&query, &fx.auth).unwrap().unwrap();
    assert!(bare.residue.is_none() && bare.closure.is_some() && !bare.reap_consistent());
    let settle = T::SettleRuntime(Disposition::Released);
    assert_eq!(tr(&ledger, &fx.auth, &bare, settle), DENY);
    // The unsettled row keeps the installation's only active slot: use a fresh store.
    let fx = fixture();
    let ledger = GuestLedger::open_private(fx.store).unwrap();
    let rec = stopped(&fx, 0x15, Route::Graceful);
    let ev = ClosureEvidence::reaped(receipt(&rec, CHILD, rec.host_actor_leaf)).unwrap();
    let closed = tr(
        &ledger,
        &fx.auth,
        &rec,
        mc(Route::Graceful, ev, &rec, &fx.auth),
    )
    .unwrap();
    let settled = T::SettleRuntime(Disposition::Released);
    let settled = tr(&ledger, &fx.auth, &closed, settled).unwrap();
    tamper_residue(fx.store, settled.operation_id());
    let query = sample_reserve(0x15, &fx.auth).query;
    assert_eq!(ledger.read_attempt(&query, &fx.auth), Err(Refusal::Ledger));
}

#[test]
fn edited_deserialized_record_authorizes_nothing() {
    let fx = fixture();
    let ledger = GuestLedger::open_private(fx.store).unwrap();
    let mut req = sample_reserve(0x16, &fx.auth);
    seed_origin(fx.store, &mut req, 0x16);
    let rec = ledger.reserve(&req, &fx.auth).unwrap();
    let rec = drive(&ledger, &fx.auth, rec, to_running(CHILD));
    let raw = serde_json::to_vec(&rec).unwrap();
    let mut edited: AttemptRecord = serde_json::from_slice(&raw).unwrap();
    (edited.phase, edited.stop_route) = (AttemptPhase::StopIntent, Some(Route::Graceful));
    edited.flags |= super::super::FLAG_STOP_INTENT;
    let ev = ClosureEvidence::reaped(receipt(&edited, CHILD, edited.host_actor_leaf)).unwrap();
    let forged = mc(Route::Graceful, ev, &edited, &fx.auth);
    assert_eq!(tr(&ledger, &fx.auth, &edited, forged), DENY);
    let durable = ledger.read_attempt(&req.query, &fx.auth).unwrap().unwrap();
    assert_eq!(durable, rec);
    assert_eq!(durable.phase, AttemptPhase::RunningConfirmed);
}

#[test]
fn portable_projection_reflects_only_the_sealed_facts() {
    let fx = fixture();
    let rec = stopped(&fx, 0x17, Route::Force);
    let lf = rec.host_actor_leaf;
    let ev = ClosureEvidence::reaped(receipt(&rec, CHILD, lf)).unwrap();
    let (l, t) = facts(&rec, Some(CHILD), 1);
    let sealed = ClosedAttemptEvidence::seal_same_boot(Route::Force, ev, &l, &t).unwrap();
    let leaf = FileIdentity {
        volume: lf.2,
        file: lf.3,
    };
    let eps = EndpointBinding {
        monitor: rec.endpoints.0,
        guest: rec.endpoints.1,
    };
    let p = sealed.portable(leaf, eps);
    assert!(matches!(p.child, ChildClosure::Reaped(c) if c == CHILD));
    assert!(p.empty_leaf == Some(leaf) && p.closed_endpoints == Some(eps));
    assert!(p.workers_joined && p.forced && sealed.route() == Route::Force);
    let other = FileIdentity { volume: 1, ..leaf };
    assert_eq!(sealed.portable(other, eps).empty_leaf, None);
}

fn write_leaf(dir: &Path, stat: &str, procs: &[u8], events: &str) -> File {
    fs::write(dir.join("cgroup.stat"), stat).unwrap();
    fs::write(dir.join("cgroup.procs"), procs).unwrap();
    fs::write(dir.join("cgroup.events"), events).unwrap();
    File::open(dir).unwrap()
}

#[test]
fn leaf_classifier_bounded_and_foreign_latching() {
    let tmp = tempfile::tempdir().unwrap();
    let ok_stat = "nr_descendants 0\nnr_dying_descendants 0\n";
    let empty = write_leaf(tmp.path(), ok_stat, b"", "populated 0\nfrozen 0\n");
    assert_eq!(
        classify_leaf(empty.as_fd(), None),
        Ok(LeafMembership::Empty)
    );
    let one = write_leaf(tmp.path(), ok_stat, b"4242\n", "populated 1\nfrozen 0\n");
    assert_eq!(
        classify_leaf(one.as_fd(), Some(4242)),
        Ok(LeafMembership::Original)
    );
    let big = vec![b'7'; 4097];
    let foreign: [(&str, &[u8], &str, Option<u32>); 10] = [
        ("nr_descendants 1\n", b"", "populated 0\n", None),
        (ok_stat, b"4242\n", "populated 1\n", None),
        (ok_stat, b"4242\n7777\n", "populated 1\n", Some(4242)),
        (ok_stat, b"7777\n", "populated 1\n", Some(4242)),
        (ok_stat, &big, "populated 1\n", Some(4242)),
        (ok_stat, b"", "populated 1\n", None),
        (ok_stat, b"abc\n", "populated 1\n", None),
        ("nr_descendants\n", b"", "populated 0\n", None),
        (
            "nr_descendants 0\nnr_descendants 0\n",
            b"",
            "populated 0\n",
            None,
        ),
        (ok_stat, b"", "populated 2\n", None),
    ];
    for (stat, procs, events, expected) in foreign {
        let dir = write_leaf(tmp.path(), stat, procs, events);
        match classify_leaf(dir.as_fd(), expected) {
            Ok(LeafMembership::Foreign(ev)) => assert!(!ev.is_empty() && ev.len() <= 512),
            other => panic!("expected foreign latch for {stat:?}/{events:?}: {other:?}"),
        }
    }
    fs::remove_file(tmp.path().join("cgroup.events")).unwrap();
    let missing = File::open(tmp.path()).unwrap();
    assert_eq!(
        classify_leaf(missing.as_fd(), None),
        Err(Refusal::CleanupUnconfirmed)
    );
}

#[test]
fn leaf_empty_observation_binds_held_identity_and_child_state() {
    let tmp = tempfile::tempdir().unwrap();
    let auth = make_authority(1, WRITER_BINDING_1);
    let dir = write_leaf(tmp.path(), "nr_descendants 0\n", b"", "populated 0\n");
    let st = rustix::fs::fstat(&dir).unwrap();
    let leaf = FileIdentity {
        volume: st.st_dev,
        file: u128::from(st.st_ino).to_le_bytes(),
    };
    let key = AttemptKey::from_subject(
        crate::vm::linux_test_admission::tests::make_binding(Instant::now()).subject,
    );
    let rcpt = ChildClosureReceipt::fixture((
        key,
        CHILD,
        ([1; 16], [2; 16], 3, [4; 16]),
        WaitOutcome::Killed(9),
    ));
    let after = ChildState::Reaped(rcpt);
    let ev = LeafEmptyEvidence::observe(dir.as_fd(), leaf, &auth.scope, 1, &after).unwrap();
    let s = auth.scope.identity();
    assert_eq!(
        (ev.observer, ev.boot, ev.writer_epoch),
        (s.actor.id, s.boot, 1)
    );
    assert_eq!(ev.child, Some((key.spawn_attempt_id(), CHILD)));
    let never = ChildState::NeverPlaced(key);
    assert_eq!(
        LeafEmptyEvidence::observe(dir.as_fd(), leaf, &auth.scope, 1, &never)
            .unwrap()
            .child,
        None
    );
    let wrong = FileIdentity { volume: 0, ..leaf };
    let refused = LeafEmptyEvidence::observe(dir.as_fd(), wrong, &auth.scope, 1, &never);
    assert_eq!(refused, Err(Refusal::CleanupUnconfirmed));
    fs::write(tmp.path().join("cgroup.procs"), b"4242\n").unwrap();
    fs::write(tmp.path().join("cgroup.events"), "populated 1\n").unwrap();
    let busy = LeafEmptyEvidence::observe(dir.as_fd(), leaf, &auth.scope, 1, &never);
    assert_eq!(busy, Err(Refusal::CleanupUnconfirmed));
}
