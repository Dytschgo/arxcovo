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
                VmStoreHandle,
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

/// A nested request's cutoff comfortably ahead.
fn later() -> std::time::Instant {
    std::time::Instant::now() + std::time::Duration::from_secs(30)
}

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
    let leaves = Arc::new(LeafRegistry::new(std::process::id()));
    let (server, ledger) = open_server([1; 16], [2; 16], None, leaves);
    let body = serde_json::to_vec(&JournalCall::Charge([1; 16])).unwrap();
    let reply: JournalReply =
        serde_json::from_slice(&server.serve(&Scope::default(), later(), &body, Vec::new()))
            .unwrap();
    assert!(matches!(reply, JournalReply::Refused));
    let boot = wire().3;
    assert!(!ledger.closed(&boot) && !ledger.running(&boot));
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

/// Stall the next real journal access after dispatch, counting every handle lookup so a
/// second access (opening a mutation after a stalled read) cannot go unnoticed.
struct StoreProbe {
    store: Arc<VmStore>,
    stall: Mutex<Option<Instant>>,
    accesses: std::sync::atomic::AtomicUsize,
}

impl VmStoreHandle for StoreProbe {
    fn vm_store(&self) -> &VmStore {
        self.accesses
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Some(cutoff) = self.stall.lock().unwrap().take() {
            let left = cutoff.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "lookup started before cutoff");
            std::thread::sleep(left);
            assert!(Instant::now() >= cutoff);
        }
        &self.store
    }
}

/// The service journal server over a real guest ledger, with a stand-in leaf directory on the
/// test filesystem (the registry is told that filesystem instead of cgroup2). The server's
/// session is the records' original actor invocation on their host boot.
struct Fx {
    _state: tempfile::TempDir,
    leaf_dir: tempfile::TempDir,
    store: Arc<VmStore>,
    auth: LedgerAuthority,
    probe: Arc<StoreProbe>,
    server: Arc<GuestJournalServer>,
    req: ReserveAttempt,
}

impl Fx {
    fn new(salt: u8) -> Self {
        Self::with_live(salt, None)
    }

    /// As [`Self::new`], with every journal effect serialized with `live` when given.
    fn with_live(
        salt: u8,
        live: Option<Arc<dyn super::super::journal::LiveAuthorization>>,
    ) -> Self {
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
        let probe = Arc::new(StoreProbe {
            store: store.clone(),
            stall: Mutex::default(),
            accesses: std::sync::atomic::AtomicUsize::new(0),
        });
        let journal = Arc::new(LocalGuestJournal::new(probe.clone()).unwrap());
        let id = auth.scope.identity();
        let ledger = match live {
            Some(live) => ServiceLedger::authorized(journal, Box::new(auth), live),
            None => ServiceLedger::new(journal, Box::new(auth)),
        };
        let server = GuestJournalServer::new(ledger, leaves, id.actor.id, id.boot);
        Self {
            _state: state,
            leaf_dir,
            store,
            auth,
            probe,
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

    /// Served like the actor's channel sends it inside the service's request for `served`:
    /// the frame repeats that request's scope, and a transition's frame names its revision.
    fn serve_in(
        &self,
        served: &BootIdentity,
        call: &JournalCall,
        cutoff: std::time::Instant,
        fds: Vec<OwnedFd>,
    ) -> JournalReply {
        let body = serde_json::to_vec(call).unwrap();
        let scope = Scope {
            expected_revision: match call {
                JournalCall::Transition { target, .. } => u64::try_from(target.2).unwrap(),
                _ => 1,
            },
            ..served_scope(served)
        };
        serde_json::from_slice(&self.server.serve(&scope, cutoff, &body, fds)).unwrap()
    }

    fn serve(&self, call: &JournalCall, fds: Vec<OwnedFd>) -> JournalReply {
        self.serve_in(&self.req.query.boot, call, later(), fds)
    }

    fn reserve(&self, fds: Vec<OwnedFd>) -> JournalReply {
        self.reserve_for(&self.req, fds)
    }

    fn reserve_for(&self, req: &ReserveAttempt, fds: Vec<OwnedFd>) -> JournalReply {
        let call = JournalCall::Reserve(Box::new(wire_reserve(req).unwrap()));
        self.serve_in(&req.query.boot, &call, later(), fds)
    }

    fn step(&self, rec: &AttemptRecord, tr: WireTransition, fds: Vec<OwnedFd>) -> JournalReply {
        self.serve_in(&rec.boot, &transition(rec, tr), later(), fds)
    }

    fn stall_first_access(&self, call: &JournalCall, fds: Vec<OwnedFd>) {
        use std::sync::atomic::Ordering;
        let before = self.probe.accesses.load(Ordering::SeqCst);
        let cutoff = Instant::now() + Duration::from_millis(250);
        *self.probe.stall.lock().unwrap() = Some(cutoff);
        let refused = self.serve_in(&self.req.query.boot, call, cutoff, fds);
        assert!(matches!(refused, JournalReply::Refused), "{refused:?}");
        assert!(self.probe.stall.lock().unwrap().is_none(), "reached lookup");
        assert_eq!(self.probe.accesses.load(Ordering::SeqCst), before + 1);
    }

    fn charged(&self) -> bool {
        matches!(
            self.serve(&JournalCall::Charge(INSTALLATION), Vec::new()),
            JournalReply::Charge(Some(_))
        )
    }
}

/// The scope the service sets on its own guest request for `boot` (`scope_for`).
fn served_scope(boot: &BootIdentity) -> Scope {
    Scope {
        transaction: boot.boot_id,
        operation: boot.vm.vm_id,
        attempt: 1,
        writer_generation: 1,
        expected_revision: 1,
    }
}

/// The transition `tr` of `rec` at its current revision.
fn transition(rec: &AttemptRecord, tr: WireTransition) -> JournalCall {
    JournalCall::Transition {
        target: (INSTALLATION, rec.operation_id(), rec.revision),
        reconcile: false,
        tr,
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
    // Reserve carries exactly the reserved leaf: none, two, or another directory refuses.
    assert!(matches!(fx.reserve(Vec::new()), JournalReply::Refused));
    assert!(matches!(
        fx.reserve(vec![fx.leaf(), fx.leaf()]),
        JournalReply::Refused
    ));
    let other = private_temp();
    let foreign = OwnedFd::from(fs::File::open(other.path()).unwrap());
    assert!(matches!(fx.reserve(vec![foreign]), JournalReply::Refused));
    let mut rec = record(fx.reserve(vec![fx.leaf()]));
    assert!(!fx.server.running(&boot) && !fx.server.closed(&boot));

    // A descriptor on any other call refuses; BirthRecorded needs the child's own pidfd.
    let refused = fx.step(&rec, WireTransition::LeafConfigured, vec![fx.leaf()]);
    assert!(matches!(refused, JournalReply::Refused));
    let child = Sleeper(Command::new("sleep").arg("30").spawn().unwrap());
    let pid = child.0.id();
    let proc_dir = fs::File::open(format!("/proc/{pid}")).unwrap();
    let (_, start) = stat_fields(&read_at(&proc_dir, "stat").unwrap()).unwrap();
    let birth = birth_id(pid, start);
    let mut steps = to_running(birth).into_iter();
    for tr in steps.by_ref().take(2) {
        rec = record(fx.step(&rec, wire_tr(tr), Vec::new()));
    }
    let recorded = WireTransition::BirthRecorded;
    assert!(matches!(
        fx.step(&rec, recorded(birth), Vec::new()),
        JournalReply::Refused
    ));
    // The child is not yet a member of the registered leaf.
    let early = fx.step(&rec, recorded(birth), vec![pidfd(&child.0)]);
    assert!(matches!(early, JournalReply::Refused));
    fs::write(fx.leaf_dir.path().join("cgroup.procs"), format!("{pid}\n")).unwrap();
    let mut wrong = birth;
    wrong[4] ^= 1;
    let mismatched = fx.step(&rec, recorded(wrong), vec![pidfd(&child.0)]);
    assert!(
        matches!(mismatched, JournalReply::Refused),
        "another birth id"
    );
    let _ = steps.next();
    rec = record(fx.step(&rec, recorded(birth), vec![pidfd(&child.0)]));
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
    }
    assert!(
        !fx.server.closed(&boot),
        "no forged report closes the record"
    );
    assert!(fx.charged(), "the charge is still held");
    drop(child);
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

#[test]
fn two_attempts_never_cross_authorize_a_revision_their_frames_share() {
    let fx = Fx::new(0x7c);
    // Attempt B runs and settles first (one active charge per installation); its query stays
    // remembered, so B's served request reads B's real record.
    let other = fx.req.clone();
    let (stop, child, birth) = run_to_stop(&fx, &other);
    let closed = record(close(&fx, &other, &stop, (child, birth), 0));
    let dirty = WireTransition::SettleRuntime(disposition_code(Disposition::Dirty));
    let settled = record(fx.step(&closed, dirty, Vec::new()));
    assert_ne!(settled.operation_id(), [0; 16]);
    // Attempt A is seeded after B settles (the singleton allocation row holds one origin at a
    // time) and reserved; its own transition names A's revision as its frame revision.
    let req_a = fx.next(0x7d);
    // A is now a valid, uncharged reservation. Serving it in B must refuse on scope alone.
    let reserve_a = JournalCall::Reserve(Box::new(wire_reserve(&req_a).unwrap()));
    let misplaced = fx.serve_in(&other.query.boot, &reserve_a, later(), vec![fx.leaf()]);
    assert!(matches!(misplaced, JournalReply::Refused));
    assert!(!fx.charged());
    let a = record(fx.reserve_for(&req_a, vec![fx.leaf()]));
    assert_ne!(
        a.operation_id(),
        settled.operation_id(),
        "two distinct attempts"
    );
    let call = transition(&a, WireTransition::LeafConfigured);
    // Served inside B's request, the same frame (same revision) never authorizes A.
    let foreign = fx.serve_in(&other.query.boot, &call, later(), Vec::new());
    assert!(matches!(foreign, JournalReply::Refused), "{foreign:?}");
    // Nor inside a request for a boot the service never remembered.
    let mut unknown = a.boot;
    unknown.boot_id[1] ^= 1;
    let unremembered = fx.serve_in(&unknown, &call, later(), Vec::new());
    assert!(matches!(unremembered, JournalReply::Refused));
    // Nothing was consumed: inside A's own request the transition applies exactly once.
    let applied = record(fx.serve_in(&a.boot, &call, later(), Vec::new()));
    assert_eq!(applied.revision, a.revision + 1);
    assert!(matches!(
        fx.serve_in(&a.boot, &call, later(), Vec::new()),
        JournalReply::Refused
    ));
}

#[test]
fn a_reservation_waiting_on_the_database_cannot_commit_after_cutoff() {
    let fx = Fx::new(0x73);
    let cutoff = Instant::now() + Duration::from_millis(500);
    let ledger = fx.server.ledger.journal.ledger_before(cutoff).unwrap();
    let (started, waiting) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let holder = scope.spawn(|| {
            fx.store
                .read_only(|_| {
                    started.send(()).unwrap();
                    let remaining = cutoff.saturating_duration_since(Instant::now());
                    assert!(!remaining.is_zero());
                    std::thread::sleep(remaining);
                    Ok(())
                })
                .unwrap();
        });
        waiting.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(Instant::now() < cutoff);
        assert!(ledger.reserve(&fx.req, &fx.auth).is_err());
        assert!(Instant::now() >= cutoff);
        holder.join().unwrap();
    });
    assert!(!fx.charged());
    let reserved = record(fx.reserve(vec![fx.leaf()]));
    assert_eq!(reserved.phase, AttemptPhase::Reserved);
}

#[test]
fn a_stalled_reservation_or_attempt_lookup_cannot_start_a_late_mutation() {
    let fx = Fx::new(0x71);
    let reserve = JournalCall::Reserve(Box::new(wire_reserve(&fx.req).unwrap()));
    fx.stall_first_access(&reserve, vec![fx.leaf()]);
    assert!(!fx.charged());
    let original = record(fx.serve(&reserve, vec![fx.leaf()]));
    let call = transition(&original, WireTransition::LeafConfigured);
    fx.stall_first_access(&call, Vec::new());
    let read = JournalCall::Read(wire_query(&fx.req.query).unwrap());
    assert_eq!(record(fx.serve(&read, Vec::new())), original);
    let applied = record(fx.serve(&call, Vec::new()));
    assert_eq!(applied.revision, original.revision + 1);
}

#[test]
fn a_stalled_lookup_cannot_reconcile_a_closed_attempt_after_cutoff() {
    let fx = Fx::new(0x72);
    let (stop, child, birth) = run_to_stop(&fx, &fx.req);
    let closed = record(close(&fx, &fx.req, &stop, (child, birth), 0));
    let reconcile = JournalCall::Transition {
        target: (INSTALLATION, closed.operation_id(), closed.revision),
        reconcile: true,
        tr: WireTransition::SettleRuntime(disposition_code(Disposition::Dirty)),
    };
    fx.stall_first_access(&reconcile, Vec::new());
    let read = JournalCall::Read(wire_query(&fx.req.query).unwrap());
    assert_eq!(record(fx.serve(&read, Vec::new())), closed);
    assert!(fx.charged());
    let applied = record(fx.serve(&reconcile, Vec::new()));
    assert_eq!(applied.revision, closed.revision + 1);
    assert_eq!(applied.phase, AttemptPhase::SettledDirty);
    assert!(!fx.charged());
}

#[test]
fn a_nested_transition_runs_only_at_its_frame_revision_before_a_cutoff_that_survives_queueing() {
    use crate::service::linux_test_installed::peer::generation::{GenerationWriter, Revoked};
    let (writer, _reader) = GenerationWriter::create(0x0c4c_0c4c_0c4c_0001).unwrap();
    let writer = Arc::new(writer);
    let live: Arc<dyn super::super::journal::LiveAuthorization> = writer.clone();
    let fx = Fx::with_live(0x7f, Some(live));
    let rec = record(fx.reserve(vec![fx.leaf()]));
    let boot = rec.boot;
    let at = |revision: u64, cutoff| -> JournalReply {
        let body = serde_json::to_vec(&transition(&rec, WireTransition::LeafConfigured)).unwrap();
        let scope = Scope {
            expected_revision: revision,
            ..served_scope(&boot)
        };
        serde_json::from_slice(&fx.server.serve(&scope, cutoff, &body, Vec::new())).unwrap()
    };
    let current = u64::try_from(rec.revision).unwrap();
    // The frame's own revision differs from the transition's: refused before anything runs.
    assert!(matches!(at(current + 1, later()), JournalReply::Refused));
    // A valid call queued behind another live authorization: its cutoff passes in the queue.
    let (held, release) = (
        Arc::new(std::sync::Barrier::new(2)),
        Arc::new(std::sync::Barrier::new(2)),
    );
    let holder = {
        let (writer, held, release) = (writer.clone(), held.clone(), release.clone());
        std::thread::spawn(move || {
            writer
                .authorize(later(), || {
                    held.wait();
                    release.wait();
                })
                .unwrap();
        })
    };
    held.wait();
    let queued = std::time::Instant::now() + Duration::from_millis(150);
    let reply = at(current, queued);
    assert!(
        std::time::Instant::now() >= queued,
        "it waited in the queue until its cutoff"
    );
    assert!(matches!(reply, JournalReply::Refused), "{reply:?}");
    release.wait();
    holder.join().unwrap();
    // The queued call consumed nothing: the bound call still applies exactly once.
    let next = record(at(current, later()));
    assert_eq!(next.revision, rec.revision + 1);
    // Once the supervisor revoked the generation, no journal effect applies.
    let revoked = writer.revoke(Duration::from_secs(1), &mut || {});
    assert_eq!(revoked, Revoked::Acknowledged);
    let step = fx.step(&next, WireTransition::SpawnIntent, Vec::new());
    assert!(matches!(step, JournalReply::Refused));
    assert!(matches!(fx.reserve(vec![fx.leaf()]), JournalReply::Refused));
}

/// A writer grant cell the test turns over: `None` is a withdrawn writer.
struct TurnedOver(std::sync::Mutex<Option<StorageWriterGrant>>);

impl WriterGrants for TurnedOver {
    fn current(&self) -> AdmitResult<StorageWriterGrant> {
        self.0.lock().unwrap().ok_or(Refusal::Binding)
    }
}

#[test]
fn the_ledger_reads_the_current_writer_grant_at_every_use() {
    let state = private_temp();
    let store = Arc::new(VmStore::open(state.path(), NOW_MS).unwrap());
    seed_writer(&store, 1, WRITER_BINDING_1);
    let auth = make_authority(1, WRITER_BINDING_1);
    let grants = Arc::new(TurnedOver(std::sync::Mutex::new(Some(auth.storage_writer))));
    let journal = Arc::new(LocalGuestJournal::new(store.clone()).unwrap());
    let ledger =
        ServiceLedger::with_grants(journal, &auth.scope, grants.clone(), Arc::new(AlwaysLive));
    let id = auth.scope.identity();
    let leaves = Arc::new(LeafRegistry::new(std::process::id()));
    let server = GuestJournalServer::new(ledger, leaves, id.actor.id, id.boot);
    let charge = || -> JournalReply {
        let body = serde_json::to_vec(&JournalCall::Charge(INSTALLATION)).unwrap();
        serde_json::from_slice(&server.serve(&Scope::default(), later(), &body, Vec::new()))
            .unwrap()
    };
    assert!(matches!(charge(), JournalReply::Charge(None)));
    // P1 writer turnover: the store names writer 2 while the cell still holds writer 1.
    seed_writer(&store, 2, [0xbb; 32]);
    assert!(matches!(charge(), JournalReply::Refused), "stale grant");
    *grants.0.lock().unwrap() = Some(StorageWriterGrant {
        binding: [0xbb; 32],
        epoch: 2,
    });
    assert!(
        matches!(charge(), JournalReply::Charge(None)),
        "the next use reads the new writer"
    );
    *grants.0.lock().unwrap() = None;
    assert!(
        matches!(charge(), JournalReply::Refused),
        "withdrawn writer"
    );
}

#[path = "recovery.rs"]
mod recovery;
