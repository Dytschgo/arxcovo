//! Service-side remote seal: authenticated session, fresh service leaf read and pidfd death.
#![forbid(unsafe_code)]

use std::{
    fs::{self, File},
    os::fd::{AsFd, OwnedFd},
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

use rustix::process::{Pid, PidfdFlags, getpid, pidfd_open};

use super::{
    ActorSession, REPORT_MAX, RemoteClosureReport, ServiceWitness, closure_report,
    seal_closure_report, seal_remote_same_boot,
};
use crate::{
    service::application::tests::private_temp,
    store::vm::VmStore,
    vm::{
        Id,
        linux_test_admission::{
            Refusal, Result,
            native::{
                ledger::{
                    AttemptPhase, AttemptRecord, AttemptTransition as T, GuestLedger,
                    LedgerAuthority, ReleaseRouteKind as Route,
                },
                tests::{
                    INSTALLATION, NOW_MS, WRITER_BINDING_1, drive, make_authority, sample_reserve,
                    seed_origin, seed_writer, to_running,
                },
            },
        },
        paths::FileIdentity,
    },
};

const CHILD: Id = [0xd9; 16];
const BAD: Id = [0xee; 16];
const DENY: Refusal = Refusal::CleanupUnconfirmed;

fn write_leaf(dir: &Path, procs: &[u8], events: &str) -> File {
    fs::write(dir.join("cgroup.stat"), "nr_descendants 0\n").unwrap();
    fs::write(dir.join("cgroup.procs"), procs).unwrap();
    fs::write(dir.join("cgroup.events"), events).unwrap();
    File::open(dir).unwrap()
}

struct Fx {
    _state: tempfile::TempDir,
    leaf_tmp: tempfile::TempDir,
    leaf: File,
    store: &'static VmStore,
    auth: LedgerAuthority,
    rec: AttemptRecord,
}

fn fixture(salt: u8) -> Fx {
    let state = private_temp();
    // One VmStore per state directory per process; leak for 'static ledgers.
    let store: &'static VmStore = Box::leak(Box::new(VmStore::open(state.path(), NOW_MS).unwrap()));
    seed_writer(store, 1, WRITER_BINDING_1);
    let auth = make_authority(1, WRITER_BINDING_1);
    let leaf_tmp = private_temp();
    let leaf = write_leaf(leaf_tmp.path(), b"", "populated 0\n");
    let st = rustix::fs::fstat(&leaf).unwrap();
    let ledger = GuestLedger::open_private(store).unwrap();
    let mut req = sample_reserve(salt, &auth);
    req.leaf = FileIdentity {
        volume: st.st_dev,
        file: u128::from(st.st_ino).to_le_bytes(),
    };
    seed_origin(store, &mut req, salt);
    let reserved = ledger.reserve(&req, &auth).unwrap();
    let mut steps = to_running(CHILD);
    steps.push(T::StopIntent(Route::Force));
    let rec = drive(&ledger, &auth, reserved, steps);
    Fx {
        _state: state,
        leaf_tmp,
        leaf,
        store,
        auth,
        rec,
    }
}

impl Fx {
    fn report(&self, session: &ActorSession) -> RemoteClosureReport {
        let (_, actor, volume, file) = self.rec.host_actor_leaf;
        RemoteClosureReport {
            route: Route::Force,
            attempt: self.rec.attempt_id(),
            child: Some(CHILD),
            origin: Some(self.rec.host_actor_leaf),
            leaf: (volume, file),
            endpoints: Some(self.rec.endpoints),
            drains: 2,
            writer_epoch: self.auth.storage_writer.epoch,
            issuer_epoch: self.auth.scope.identity().issuer_epoch,
            invocation: actor,
            sequence: session.next_sequence,
            revision: self.rec.revision,
        }
    }

    fn session(&self) -> ActorSession {
        let (boot, actor, ..) = self.rec.host_actor_leaf;
        ActorSession::authenticated(actor, boot, 7)
    }

    fn seal(
        &self,
        session: &mut ActorSession,
        report: &RemoteClosureReport,
        received: Instant,
        pidfd: Option<&OwnedFd>,
    ) -> Result<super::ClosedAttemptEvidence> {
        let witness = ServiceWitness {
            leaf_dir: self.leaf.as_fd(),
            received,
            pidfd: pidfd.map(AsFd::as_fd),
        };
        seal_remote_same_boot(
            session,
            report,
            &self.rec,
            &self.auth.scope.identity(),
            &witness,
        )
    }
}

fn dead_pidfd() -> OwnedFd {
    let mut child = Command::new("/bin/true").spawn().unwrap();
    let fd = pidfd_open(Pid::from_child(&child), PidfdFlags::empty()).unwrap();
    child.wait().unwrap();
    fd
}

#[test]
fn service_seal_rejects_report_without_fresh_service_leaf_and_pidfd_death() {
    let fx = fixture(0x41);
    let mut session = fx.session();
    let dead = dead_pidfd();
    let live = pidfd_open(getpid(), PidfdFlags::empty()).unwrap();

    // Stale: the arrival is older than CLOSURE_FRESHNESS on the service clock, or is not yet.
    if let Some(stale) = Instant::now().checked_sub(Duration::from_secs(3)) {
        let r = fx.report(&session);
        assert_eq!(fx.seal(&mut session, &r, stale, Some(&dead)), Err(DENY));
    }
    let future = Instant::now() + Duration::from_secs(1);
    let r = fx.report(&session);
    assert_eq!(fx.seal(&mut session, &r, future, Some(&dead)), Err(DENY));

    // Other observer: the report or the session names another actor invocation.
    let other = RemoteClosureReport {
        invocation: BAD,
        ..fx.report(&session)
    };
    let before = session;
    assert_eq!(
        fx.seal(&mut session, &other, Instant::now(), Some(&dead)),
        Err(DENY)
    );
    let mut forged = ActorSession::authenticated(BAD, fx.rec.host_actor_leaf.0, 7);
    let r = fx.report(&forged);
    assert_eq!(
        fx.seal(&mut forged, &r, Instant::now(), Some(&dead)),
        Err(DENY)
    );
    assert_eq!(
        session, before,
        "an unauthenticated report consumes no sequence"
    );

    // Other leaf: in the report, or the service-held directory is another inode.
    let moved = RemoteClosureReport {
        leaf: (fx.rec.host_actor_leaf.2, BAD),
        ..fx.report(&session)
    };
    assert_eq!(
        fx.seal(&mut session, &moved, Instant::now(), Some(&dead)),
        Err(DENY)
    );
    let elsewhere = private_temp();
    let foreign_dir = write_leaf(elsewhere.path(), b"", "populated 0\n");
    let witness = ServiceWitness {
        leaf_dir: foreign_dir.as_fd(),
        received: Instant::now(),
        pidfd: Some(dead.as_fd()),
    };
    let r = fx.report(&session);
    let identity = fx.auth.scope.identity();
    assert_eq!(
        seal_remote_same_boot(&mut session, &r, &fx.rec, &identity, &witness),
        Err(DENY)
    );

    // A leaf populated after the report arrived refuses even with a valid report.
    let received = Instant::now();
    write_leaf(fx.leaf_tmp.path(), b"4242\n", "populated 1\n");
    let r = fx.report(&session);
    assert_eq!(fx.seal(&mut session, &r, received, Some(&dead)), Err(DENY));
    write_leaf(fx.leaf_tmp.path(), b"", "populated 0\n");

    // A report bound to another journal revision is stale.
    let moved_on = RemoteClosureReport {
        revision: fx.rec.revision + 1,
        ..fx.report(&session)
    };
    assert_eq!(
        fx.seal(&mut session, &moved_on, Instant::now(), Some(&dead)),
        Err(DENY)
    );

    // No pidfd death: a live process, or no pidfd at all for a reaped child.
    let r = fx.report(&session);
    assert_eq!(
        fx.seal(&mut session, &r, Instant::now(), Some(&live)),
        Err(DENY)
    );
    let r = fx.report(&session);
    assert_eq!(fx.seal(&mut session, &r, Instant::now(), None), Err(DENY));

    // Fresh service leaf plus pidfd death seals, and the ledger accepts it exactly once.
    let r = fx.report(&session);
    let sealed = fx
        .seal(&mut session, &r, Instant::now(), Some(&dead))
        .unwrap();
    assert_eq!(
        fx.seal(&mut session, &r, Instant::now(), Some(&dead)),
        Err(DENY),
        "a replayed sequence refuses"
    );
    let ledger = GuestLedger::open_private(fx.store).unwrap();
    let closed = ledger
        .transition(
            INSTALLATION,
            fx.rec.operation_id(),
            fx.rec.revision,
            &fx.auth,
            T::MarkClosed(Route::Force, Box::new(sealed)),
        )
        .unwrap();
    assert_eq!(closed.phase, AttemptPhase::Closed);
}

#[test]
fn remote_report_is_bounded_strict_data() {
    let fx = fixture(0x42);
    let report = fx.report(&fx.session());
    let bytes = report.encode().unwrap();
    assert!(bytes.len() <= REPORT_MAX);
    assert_eq!(RemoteClosureReport::decode(&bytes).unwrap(), report);
    assert!(RemoteClosureReport::decode(&vec![b' '; REPORT_MAX + 1]).is_err());
    let mut extra: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    extra["observed"] = serde_json::json!(1);
    let extra = serde_json::to_vec(&extra).unwrap();
    assert_eq!(RemoteClosureReport::decode(&extra), Err(DENY));
    let mut trailing = bytes.clone();
    trailing.extend_from_slice(b"{}");
    assert_eq!(RemoteClosureReport::decode(&trailing), Err(DENY));
}

fn held<'a>(leaf: &'a File, received: Instant, pidfd: Option<&'a OwnedFd>) -> ServiceWitness<'a> {
    ServiceWitness {
        leaf_dir: leaf.as_fd(),
        received,
        pidfd: pidfd.map(AsFd::as_fd),
    }
}

/// The journaled F-3d entry: the transition's route binds the report, the service's own leaf
/// must be fresh and a reaped child needs a readable pidfd; a sealed proof re-reports as the
/// same bounded data, never as itself.
#[test]
fn journaled_seal_requires_route_fresh_service_leaf_and_pidfd_death() {
    let fx = fixture(0x52);
    let mut session = fx.session();
    let dead = dead_pidfd();
    let identity = fx.auth.scope.identity();
    let witness = |received, pidfd| held(&fx.leaf, received, pidfd);
    // Every case encodes a fresh report for the session's current sequence, so each refusal
    // below is for its own reason and never for a replayed sequence.
    let seal = |s: &mut ActorSession, route, w: &ServiceWitness<'_>| {
        let bytes = fx.report(s).encode().unwrap();
        seal_closure_report(s, route, &bytes, &fx.rec, &identity, w)
    };
    let now = Instant::now;
    // A route mismatch refuses before the session check and consumes no sequence.
    assert_eq!(
        seal(&mut session, Route::Graceful, &witness(now(), Some(&dead))),
        Err(DENY)
    );
    assert_eq!(session.next_sequence, 7);
    // A reaped child without a pidfd passes the session check (consuming 7), then refuses.
    assert_eq!(
        seal(&mut session, Route::Force, &witness(now(), None)),
        Err(DENY)
    );
    assert_eq!(session.next_sequence, 8);
    if let Some(stale) = Instant::now().checked_sub(Duration::from_secs(3)) {
        // Fresh sequence 8: authenticates, then refuses on the stale service observation.
        assert_eq!(
            seal(&mut session, Route::Force, &witness(stale, Some(&dead))),
            Err(DENY)
        );
        assert_eq!(
            session.next_sequence, 9,
            "refused for staleness, not replay"
        );
    }
    let oversized = vec![b' '; REPORT_MAX + 1];
    let w = witness(now(), Some(&dead));
    let before = session.next_sequence;
    assert_eq!(
        seal_closure_report(
            &mut session,
            Route::Force,
            &oversized,
            &fx.rec,
            &identity,
            &w
        ),
        Err(DENY)
    );
    assert_eq!(session.next_sequence, before);
    let sealed = seal(&mut session, Route::Force, &witness(now(), Some(&dead))).unwrap();
    assert_eq!(session.next_sequence, before + 1);
    let (_, actor, ..) = fx.rec.host_actor_leaf;
    let again = closure_report(&sealed, actor, 8, fx.rec.revision).unwrap();
    let expect = RemoteClosureReport {
        sequence: 8,
        ..fx.report(&fx.session())
    };
    assert_eq!(RemoteClosureReport::decode(&again).unwrap(), expect);
    assert_eq!(
        closure_report(&sealed, BAD, 8, fx.rec.revision),
        Err(DENY),
        "another observer"
    );
}
