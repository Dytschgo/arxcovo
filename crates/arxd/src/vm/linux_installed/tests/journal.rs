//! Guest journal wire: every query the actor sends is rebuilt and re-validated by the service,
//! descriptor roles are decided by the service, and the service's own ledger (never the
//! actor's wire) decides whether an attempt is running or closed. A forged closure report
//! settles no release and clears no charge; a valid one is sealed by the service and mints
//! release evidence, for as many sequential boots as one actor session serves.
#![forbid(unsafe_code)]

use super::*;
use crate::{
    mcp::vm::linux_test_run::{OwnedTestVm, ReleaseEvidence},
    service::{
        application::tests::private_temp,
        linux_test_installed::{
            clock::{KernelClock, PairedClock},
            protocol::Verb,
            runtime::LiveBackendPort,
        },
    },
    store::vm::VmStore,
    vm::{
        linux_installed::{
            ActorBackendProxy, ActorRpc, UnissuedGrants, UnsettledStorage,
            kernel::{birth_id, read_at, stat_fields},
        },
        linux_test_admission::{
            native::{
                LocalGuestJournal,
                tests::{
                    INSTALLATION, NOW_MS, WRITER_BINDING_1, make_authority, sample_reserve,
                    seed_origin, seed_writer, to_running,
                },
            },
            owner_custody::AttemptKey,
        },
        paths::FileIdentity,
    },
};
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use std::{
    fs,
    os::fd::OwnedFd,
    path::Path,
    process::{Child, Command},
    time::Duration,
};
use tokio::time::Instant as TokioInstant;

fn wire() -> WireQuery {
    let boot = BootIdentity {
        vm: OwnedTestVm {
            owner: [1; 16],
            vm_id: [2; 16],
            generation: [3; 16],
            claim: [4; 16],
        },
        boot_id: [5; 16],
    };
    let subject = ([6; 16], [7; 16], 3, [8; 16], [2; 16], [3; 16], [9; 16]);
    (
        [10; 16],
        "owner".to_owned(),
        (1_000, 1_000, [11; 16], [12; 16]),
        boot,
        subject,
    )
}

#[test]
fn queries_round_trip_and_revalidate_on_the_service() {
    let q = query(wire()).unwrap();
    assert_eq!(wire_query(&q).unwrap(), wire());
    let mut bad_action = wire();
    bad_action.4.2 = 2;
    assert!(query(bad_action).is_err(), "unknown action code");
    let mut other_vm = wire();
    other_vm.4.4 = [13; 16];
    assert!(query(other_vm).is_err(), "subject names another VM");
    let mut zero = wire();
    zero.0 = [0; 16];
    assert!(query(zero).is_err(), "zero installation");
    let mut root = wire();
    root.2 = (0, 0, [11; 16], [12; 16]);
    assert!(query(root).is_err(), "root owner");
}

#[test]
fn closure_reports_never_cross_as_proofs() {
    let tr = WireTransition::Closed(ReleaseRouteKind::Force, Box::new(wire()), vec![1, 2, 3]);
    let json = serde_json::to_string(&JournalCall::Transition {
        target: ([1; 16], [2; 16], 3),
        reconcile: false,
        tr,
    })
    .unwrap();
    assert!(!json.contains("observed") && !json.contains("Instant"));
    assert!(serde_json::from_str::<JournalCall>("{\"Transition\":{\"target\":[[1],[2],3],\"reconcile\":false,\"tr\":{\"MarkClosed\":null}}}").is_err());
}

#[test]
fn a_service_without_ledger_authority_refuses_every_call_and_confirms_nothing() {
    let fx = Fx::new(0x63);
    let id = fx.auth.scope.identity();
    let (server, ledger) = open_server(id.actor.id, id.boot, None, fx.server.leaves.clone());
    let refused = |call: JournalCall, fds| {
        let body = serde_json::to_vec(&call).unwrap();
        let reply: JournalReply =
            serde_json::from_slice(&server.serve(&Scope::default(), &body, fds)).unwrap();
        assert!(matches!(reply, JournalReply::Refused), "{call:?}");
    };

    let reserve = JournalCall::Reserve(Box::new(wire_reserve(&fx.req).unwrap()));
    refused(reserve, vec![fx.leaf()]);
    fx.assert_persisted(None);
    let rec = record(fx.reserve(vec![fx.leaf()]));
    let q = wire_query(&fx.req.query).unwrap();
    for call in [
        JournalCall::Replay(q.clone()),
        JournalCall::Read(q),
        JournalCall::Charge(INSTALLATION),
        JournalCall::Transition {
            target: (INSTALLATION, rec.operation_id(), rec.revision),
            reconcile: false,
            tr: WireTransition::LeafConfigured,
        },
    ] {
        refused(call, Vec::new());
        fx.assert_persisted(Some(&rec));
    }
    assert!(!ledger.closed(&rec.boot) && !ledger.running(&rec.boot));
    let next = record(fx.step(&rec, WireTransition::LeafConfigured, Vec::new()));
    assert_eq!(next.revision, rec.revision + 1);
    fx.assert_persisted(Some(&next));
    for code in 0..4 {
        assert_eq!(disposition_code(disposition(code).unwrap()), code);
    }
    assert!(disposition(4).is_err());
}

/// A live child of this process, killed and reaped on drop.
struct Sleeper(Child);

impl Drop for Sleeper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The stand-in leaf's cgroup files: no member, no descendant, not populated.
fn empty_leaf(dir: &Path) {
    fs::write(dir.join("cgroup.procs"), b"").unwrap();
    fs::write(dir.join("cgroup.stat"), "nr_descendants 0\n").unwrap();
    fs::write(dir.join("cgroup.events"), "populated 0\n").unwrap();
}

/// A seeded reservation for `salt` whose reserved leaf is the stand-in leaf directory.
fn origin(store: &VmStore, auth: &LedgerAuthority, leaf: &Path, salt: u8) -> ReserveAttempt {
    let st = rustix::fs::stat(leaf).unwrap();
    let mut req = sample_reserve(salt, auth);
    req.leaf = FileIdentity {
        volume: st.st_dev,
        file: u128::from(st.st_ino).to_le_bytes(),
    };
    seed_origin(store, &mut req, salt);
    req
}

/// The service journal server over a real guest ledger, with a stand-in leaf directory on the
/// test filesystem (the registry is told that filesystem instead of cgroup2). The server's
/// session is the records' original actor invocation on their host boot.
struct Fx {
    _state: tempfile::TempDir,
    leaf_dir: tempfile::TempDir,
    store: Arc<VmStore>,
    journal: Arc<LocalGuestJournal>,
    auth: LedgerAuthority,
    server: Arc<GuestJournalServer>,
    req: ReserveAttempt,
}

impl Fx {
    fn new(salt: u8) -> Self {
        let state = private_temp();
        let store = Arc::new(VmStore::open(state.path(), NOW_MS).unwrap());
        seed_writer(&store, 1, WRITER_BINDING_1);
        let auth = make_authority(1, WRITER_BINDING_1);
        let leaf_dir = private_temp();
        empty_leaf(leaf_dir.path());
        let req = origin(&store, &auth, leaf_dir.path(), salt);
        let filesystem = rustix::fs::statfs(leaf_dir.path()).unwrap().f_type;
        let leaves = Arc::new(LeafRegistry::with_filesystem(
            std::process::id(),
            filesystem,
        ));
        let journal = Arc::new(LocalGuestJournal::new(store.clone()).unwrap());
        let id = auth.scope.identity();
        let ledger = ServiceLedger::new(journal.clone(), Box::new(auth));
        let server = GuestJournalServer::new(ledger, leaves, id.actor.id, id.boot);
        Self {
            _state: state,
            leaf_dir,
            store,
            journal,
            auth,
            server: Arc::new(server),
            req,
        }
    }

    /// The next sequential boot's seeded reservation in the same store and session.
    fn next(&self, salt: u8) -> ReserveAttempt {
        origin(&self.store, &self.auth, self.leaf_dir.path(), salt)
    }

    fn leaf(&self) -> OwnedFd {
        OwnedFd::from(fs::File::open(self.leaf_dir.path()).unwrap())
    }

    fn serve(&self, call: &JournalCall, fds: Vec<OwnedFd>) -> JournalReply {
        let body = serde_json::to_vec(call).unwrap();
        serde_json::from_slice(&self.server.serve(&Scope::default(), &body, fds)).unwrap()
    }

    fn reserve(&self, fds: Vec<OwnedFd>) -> JournalReply {
        self.reserve_for(&self.req, fds)
    }

    fn reserve_for(&self, req: &ReserveAttempt, fds: Vec<OwnedFd>) -> JournalReply {
        let call = JournalCall::Reserve(Box::new(wire_reserve(req).unwrap()));
        self.serve(&call, fds)
    }

    fn step(&self, rec: &AttemptRecord, tr: WireTransition, fds: Vec<OwnedFd>) -> JournalReply {
        let target = (INSTALLATION, rec.operation_id(), rec.revision);
        let call = JournalCall::Transition {
            target,
            reconcile: false,
            tr,
        };
        self.serve(&call, fds)
    }

    /// Read the original attempt and its active slot directly from the shared store,
    /// independent of the service's remembered queries and wire replies.
    fn assert_persisted(&self, expected: Option<&AttemptRecord>) {
        let row = self
            .journal
            .read_attempt(&self.req.query, &self.auth)
            .unwrap();
        assert_eq!(row.as_ref(), expected);
        let charge = self
            .journal
            .active_charge(INSTALLATION, &self.auth)
            .unwrap();
        assert_eq!(
            charge,
            expected.map(|rec| ActiveCapacityCharge {
                charge: self.req.charge,
                phase: rec.phase,
                sticky_charge: rec.sticky_charge,
            })
        );
    }

    fn charged(&self) -> bool {
        matches!(
            self.serve(&JournalCall::Charge(INSTALLATION), Vec::new()),
            JournalReply::Charge(Some(_))
        )
    }
}

fn record(reply: JournalReply) -> AttemptRecord {
    match reply {
        JournalReply::Record(Some(rec)) => *rec,
        other => panic!("expected a record, got {other:?}"),
    }
}

fn wire_tr(tr: AttemptTransition) -> WireTransition {
    match tr {
        AttemptTransition::LeafConfigured => WireTransition::LeafConfigured,
        AttemptTransition::SpawnIntent => WireTransition::SpawnIntent,
        AttemptTransition::BirthRecorded(id) => WireTransition::BirthRecorded(id),
        AttemptTransition::Ready => WireTransition::Ready,
        AttemptTransition::ExecIntent => WireTransition::ExecIntent,
        AttemptTransition::GoConfirmed => WireTransition::GoConfirmed,
        AttemptTransition::PausedObserved => WireTransition::PausedObserved,
        AttemptTransition::ResumeIntent => WireTransition::ResumeIntent,
        AttemptTransition::RunningConfirmed => WireTransition::RunningConfirmed,
        other => panic!("unexpected step {other:?}"),
    }
}

fn pidfd(child: &Child) -> OwnedFd {
    let pid = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
    pidfd_open(pid, PidfdFlags::empty()).unwrap()
}

#[test]
fn descriptor_roles_and_the_service_ledger_decide_birth_running_and_closure() {
    let fx = Fx::new(0x61);
    let boot = fx.req.query.boot;
    let child = Sleeper(Command::new("sleep").arg("30").spawn().unwrap());
    // Reserve requires exactly the reserved leaf, even with a genuine child pidfd.
    let other = private_temp();
    let foreign = OwnedFd::from(fs::File::open(other.path()).unwrap());
    for (case, fds) in [
        ("missing", Vec::new()),
        ("duplicate", vec![fx.leaf(), fx.leaf()]),
        ("foreign directory", vec![foreign]),
        ("pidfd", vec![pidfd(&child.0)]),
    ] {
        assert!(matches!(fx.reserve(fds), JournalReply::Refused), "{case}");
        fx.assert_persisted(None);
    }
    let reserved = record(fx.reserve(vec![fx.leaf()]));
    assert!(!fx.server.running(&boot) && !fx.server.closed(&boot));

    // A descriptor on any other call refuses; BirthRecorded needs the child's own pidfd.
    let refused = fx.step(&reserved, WireTransition::LeafConfigured, vec![fx.leaf()]);
    assert!(matches!(refused, JournalReply::Refused));
    fx.assert_persisted(Some(&reserved));
    let pid = child.0.id();
    let birth = birth_of(pid);
    let mut rec = reserved.clone();
    let mut steps = to_running(birth).into_iter();
    for tr in steps.by_ref().take(2) {
        rec = record(fx.step(&rec, wire_tr(tr), Vec::new()));
    }
    let recorded = WireTransition::BirthRecorded;
    assert!(matches!(
        fx.step(&rec, recorded(birth), Vec::new()),
        JournalReply::Refused
    ));
    fx.assert_persisted(Some(&rec));
    // The child is not yet a member of the registered leaf.
    let early = fx.step(&rec, recorded(birth), vec![pidfd(&child.0)]);
    assert!(matches!(early, JournalReply::Refused));
    fx.assert_persisted(Some(&rec));
    fs::write(fx.leaf_dir.path().join("cgroup.procs"), format!("{pid}\n")).unwrap();
    // With a live member and the correct birth, the leaf cannot stand in for its pidfd.
    let swapped = fx.step(&rec, recorded(birth), vec![fx.leaf()]);
    assert!(matches!(swapped, JournalReply::Refused));
    fx.assert_persisted(Some(&rec));
    let mut wrong = birth;
    wrong[4] ^= 1;
    let mismatched = fx.step(&rec, recorded(wrong), vec![pidfd(&child.0)]);
    assert!(
        matches!(mismatched, JournalReply::Refused),
        "another birth id"
    );
    fx.assert_persisted(Some(&rec));
    assert!(matches!(fx.server.leaves.witness(&rec), Some((_, None))));
    // A correct pidfd passes the role check but must not be registered on a stale write.
    let stale = fx.step(&reserved, recorded(birth), vec![pidfd(&child.0)]);
    assert!(matches!(stale, JournalReply::Refused));
    fx.assert_persisted(Some(&rec));
    assert!(matches!(fx.server.leaves.witness(&rec), Some((_, None))));
    let Some(AttemptTransition::BirthRecorded(expected)) = steps.next() else {
        panic!("expected birth after spawn intent");
    };
    assert_eq!(expected, birth);
    rec = record(fx.step(&rec, recorded(birth), vec![pidfd(&child.0)]));
    assert!(matches!(fx.server.leaves.witness(&rec), Some((_, Some(_)))));
    fx.assert_persisted(Some(&rec));
    for tr in steps {
        rec = record(fx.step(&rec, wire_tr(tr), Vec::new()));
    }
    assert!(fx.server.running(&boot), "the service's own running record");
    let mut other_boot = boot;
    other_boot.boot_id[0] ^= 1;
    assert!(!fx.server.running(&other_boot), "only this boot");
    rec = record(fx.step(
        &rec,
        WireTransition::StopIntent(ReleaseRouteKind::Force),
        Vec::new(),
    ));
    assert!(!fx.server.running(&boot));

    // A forged closure report never seals: the record stays open and the charge stays held.
    let q = Box::new(wire_query(&fx.req.query).unwrap());
    for report in [Vec::new(), vec![0xa5; 64]] {
        let forged = WireTransition::Closed(ReleaseRouteKind::Force, q.clone(), report);
        assert!(matches!(
            fx.step(&rec, forged, Vec::new()),
            JournalReply::Refused
        ));
        fx.assert_persisted(Some(&rec));
    }
    assert!(
        !fx.server.closed(&boot),
        "no forged report closes the record"
    );
    assert!(fx.charged(), "the charge is still held");
    drop(child);
}

#[test]
fn stale_and_invalid_transitions_preserve_the_uncertain_birth_charge() {
    let fx = Fx::new(0x64);
    let reserved = record(fx.reserve(vec![fx.leaf()]));
    let configured = record(fx.step(&reserved, WireTransition::LeafConfigured, Vec::new()));
    let spawn = record(fx.step(&configured, WireTransition::SpawnIntent, Vec::new()));
    let uncertain = record(fx.step(&spawn, WireTransition::BirthUncertain(None), Vec::new()));
    assert_eq!(uncertain.revision, spawn.revision + 1);
    assert_eq!(uncertain.phase, AttemptPhase::BirthUncertain);
    assert!(uncertain.sticky_charge);
    fx.assert_persisted(Some(&uncertain));

    // Retry the stale force stop below at the current revision.
    let stop = WireTransition::StopIntent;
    for (target, tr) in [
        (&spawn, stop(ReleaseRouteKind::Force)),
        (&uncertain, stop(ReleaseRouteKind::Graceful)),
        (
            &uncertain,
            WireTransition::SettleRuntime(disposition_code(Disposition::Dirty)),
        ),
    ] {
        let reply = fx.step(target, tr, Vec::new());
        assert!(
            matches!(reply, JournalReply::Refused),
            "unexpected {reply:?}"
        );
        fx.assert_persisted(Some(&uncertain));
    }
    let stopped = record(fx.step(&uncertain, stop(ReleaseRouteKind::Force), Vec::new()));
    assert_eq!(stopped.revision, uncertain.revision + 1);
    assert_eq!(stopped.phase, AttemptPhase::StopIntent);
    assert!(stopped.sticky_charge);
    fx.assert_persisted(Some(&stopped));
}

/// The actor's `Released` disposition for every guest call: never evidence on its own.
struct ReleasedRpc;

impl ActorRpc for ReleasedRpc {
    fn call(
        &self,
        _: Verb,
        _: Scope,
        _: Vec<u8>,
        _: Duration,
        _: Option<&dyn JournalServer>,
    ) -> anyhow::Result<(Verb, Vec<u8>)> {
        Ok((Verb::Status, b"\"Released\"".to_vec()))
    }
    fn control(
        &self,
        _: Verb,
        _: Scope,
        _: Vec<u8>,
        _: Duration,
    ) -> anyhow::Result<(Verb, Vec<u8>)> {
        anyhow::bail!("no control lane in this fixture")
    }
    fn alive(&self) -> bool {
        true
    }
}

/// The service-side backend over this fixture's journal server as its own ledger view.
fn proxy(fx: &Fx) -> ActorBackendProxy {
    let clock = Arc::new(PairedClock::open(Box::new(KernelClock)).unwrap());
    let server = Arc::clone(&fx.server);
    ActorBackendProxy::new(
        Arc::new(ReleasedRpc),
        Arc::new(UnissuedGrants),
        (server.clone(), server),
        Arc::new(UnsettledStorage),
        clock,
    )
}

fn force_reap(
    rt: &tokio::runtime::Runtime,
    p: &ActorBackendProxy,
    boot: BootIdentity,
) -> Option<ReleaseEvidence> {
    rt.block_on(p.force_reap(boot, TokioInstant::now() + Duration::from_secs(5)))
}

fn birth_of(pid: u32) -> Id {
    let proc_dir = fs::File::open(format!("/proc/{pid}")).unwrap();
    let (_, start) = stat_fields(&read_at(&proc_dir, "stat").unwrap()).unwrap();
    birth_id(pid, start)
}

/// Reserves `reservation` and drives its record to a force stop intent, with a live child of this
/// process born into the stand-in leaf and the service confirming it running on the way.
fn run_to_stop(fx: &Fx, reservation: &ReserveAttempt) -> (AttemptRecord, Sleeper, Id) {
    let mut rec = record(fx.reserve_for(reservation, vec![fx.leaf()]));
    let child = Sleeper(Command::new("sleep").arg("30").spawn().unwrap());
    let pid = child.0.id();
    let birth = birth_of(pid);
    fs::write(fx.leaf_dir.path().join("cgroup.procs"), format!("{pid}\n")).unwrap();
    for tr in to_running(birth) {
        let born = matches!(tr, AttemptTransition::BirthRecorded(_));
        let fds = if born {
            vec![pidfd(&child.0)]
        } else {
            Vec::new()
        };
        rec = record(fx.step(&rec, wire_tr(tr), fds));
    }
    assert!(
        fx.server.running(&reservation.query.boot),
        "running in the service ledger"
    );
    let stop = WireTransition::StopIntent(ReleaseRouteKind::Force);
    (record(fx.step(&rec, stop, Vec::new())), child, birth)
}

/// The actor's report for the record `at`, exactly as `closure_report` encodes a same-boot reap.
fn report(
    fx: &Fx,
    reservation: &ReserveAttempt,
    at: &AttemptRecord,
    child: Id,
    sequence: u64,
) -> Vec<u8> {
    let (_, actor, volume, file) = at.host_actor_leaf;
    serde_json::to_vec(&serde_json::json!({
        "route": ReleaseRouteKind::Force,
        "attempt": AttemptKey::from_subject(reservation.query.subject).spawn_attempt_id(),
        "child": Some(child),
        "origin": Some(at.host_actor_leaf),
        "leaf": (volume, file),
        "endpoints": Some(at.endpoints),
        "drains": 2,
        "writer_epoch": fx.auth.storage_writer.epoch,
        "issuer_epoch": fx.auth.scope.identity().issuer_epoch,
        "invocation": actor,
        "sequence": sequence,
        "revision": at.revision,
    }))
    .unwrap()
}

/// Kills and reaps the child (its registered pidfd turns readable), empties the leaf and sends
/// the closure report at `sequence`.
fn close(
    fx: &Fx,
    reservation: &ReserveAttempt,
    stop: &AttemptRecord,
    run: (Sleeper, Id),
    sequence: u64,
) -> JournalReply {
    let (child, birth) = run;
    drop(child);
    empty_leaf(fx.leaf_dir.path());
    let q = Box::new(wire_query(&reservation.query).unwrap());
    let bytes = report(fx, reservation, stop, birth, sequence);
    fx.step(
        stop,
        WireTransition::Closed(ReleaseRouteKind::Force, q, bytes),
        Vec::new(),
    )
}

#[test]
fn a_valid_closure_report_is_sealed_by_the_service_and_mints_release_evidence() {
    let (fx, rt) = (Fx::new(0x62), runtime());
    let (p, boot) = (proxy(&fx), fx.req.query.boot);
    let (stop, child, birth) = run_to_stop(&fx, &fx.req);
    assert!(
        force_reap(&rt, &p, boot).is_none(),
        "an open record mints no release"
    );
    let rec = record(close(&fx, &fx.req, &stop, (child, birth), 0));
    assert_eq!(
        (rec.phase, rec.sticky_charge),
        (AttemptPhase::Closed, false)
    );
    assert_eq!(rec.revision, stop.revision + 1);
    assert!(fx.server.closed(&boot) && !fx.server.running(&boot));
    assert!(
        fx.server.leaves.witness(&rec).is_none(),
        "leaf and pidfd forgotten"
    );
    // The same report replayed (or re-sequenced) finds no held leaf and seals nothing.
    let q = Box::new(wire_query(&fx.req.query).unwrap());
    for (target, seq) in [(&stop, 0), (&rec, 1)] {
        let replay = report(&fx, &fx.req, target, birth, seq);
        let tr = WireTransition::Closed(ReleaseRouteKind::Force, q.clone(), replay);
        assert!(matches!(
            fx.step(target, tr, Vec::new()),
            JournalReply::Refused
        ));
        fx.assert_persisted(Some(&rec));
    }
    let ev = force_reap(&rt, &p, boot).expect("release evidence from the sealed record");
    assert_eq!(ev.boot(), boot);
    assert!(fx.charged(), "a closed record holds its slot until settled");
    let dirty = WireTransition::SettleRuntime(disposition_code(Disposition::Dirty));
    record(fx.step(&rec, dirty, Vec::new()));
    assert!(!fx.charged(), "settled: the charge is cleared");
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn one_actor_session_serves_more_sequential_boots_than_it_remembers() {
    let fx = Fx::new(1);
    let (p, rt) = (proxy(&fx), runtime());
    let total = u8::try_from(REMEMBERED_MAX + 6).unwrap();
    for salt in 1..=total {
        let reservation = if salt == 1 {
            fx.req.clone()
        } else {
            fx.next(salt)
        };
        let boot = reservation.query.boot;
        let (stop, child, birth) = run_to_stop(&fx, &reservation);
        let sequence = u64::from(salt - 1);
        let rec = record(close(&fx, &reservation, &stop, (child, birth), sequence));
        assert!(
            fx.server.closed(&boot),
            "boot {salt} closed in the service ledger"
        );
        let ev = force_reap(&rt, &p, boot);
        assert_eq!(
            ev.map(ReleaseEvidence::boot),
            Some(boot),
            "boot {salt} released"
        );
        let dirty = WireTransition::SettleRuntime(disposition_code(Disposition::Dirty));
        record(fx.step(&rec, dirty, Vec::new()));
    }
    assert!(!fx.charged());
}
