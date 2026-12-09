//! Guest journal wire: every query the actor sends is rebuilt and re-validated by the service,
//! descriptor roles are decided by the service, and the service's own ledger (never the
//! actor's wire) decides whether an attempt is running or closed. A forged closure report
//! settles no release and clears no charge.
#![forbid(unsafe_code)]

use super::*;
use crate::{
    mcp::vm::linux_test_run::OwnedTestVm,
    service::application::tests::private_temp,
    store::vm::VmStore,
    vm::{
        linux_installed::kernel::{birth_id, read_at, stat_fields},
        linux_test_admission::native::{
            LocalGuestJournal,
            tests::{
                INSTALLATION, NOW_MS, WRITER_BINDING_1, make_authority, sample_reserve,
                seed_origin, seed_writer, to_running,
            },
        },
        paths::FileIdentity,
    },
};
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use std::{
    fs,
    os::fd::OwnedFd,
    process::{Child, Command},
};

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
        serde_json::from_slice(&server.serve(&Scope::default(), &body, Vec::new())).unwrap();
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

/// The service journal server over a real guest ledger, with a stand-in leaf directory on the
/// test filesystem (the registry is told that filesystem instead of cgroup2).
struct Fx {
    _state: tempfile::TempDir,
    leaf_dir: tempfile::TempDir,
    server: GuestJournalServer,
    req: ReserveAttempt,
}

impl Fx {
    fn new(salt: u8) -> Self {
        let state = private_temp();
        let store = Arc::new(VmStore::open(state.path(), NOW_MS).unwrap());
        seed_writer(&store, 1, WRITER_BINDING_1);
        let auth = make_authority(1, WRITER_BINDING_1);
        let leaf_dir = private_temp();
        fs::write(leaf_dir.path().join("cgroup.procs"), b"").unwrap();
        let st = rustix::fs::stat(leaf_dir.path()).unwrap();
        let mut req = sample_reserve(salt, &auth);
        req.leaf = FileIdentity {
            volume: st.st_dev,
            file: u128::from(st.st_ino).to_le_bytes(),
        };
        seed_origin(&store, &mut req, salt);
        let filesystem = rustix::fs::statfs(leaf_dir.path()).unwrap().f_type;
        let leaves = Arc::new(LeafRegistry::with_filesystem(
            std::process::id(),
            filesystem,
        ));
        let journal = Arc::new(LocalGuestJournal::new(store).unwrap());
        let ledger = ServiceLedger::new(journal, Box::new(auth));
        let server = GuestJournalServer::new(ledger, leaves, [0x21; 16], [0x22; 16]);
        Self {
            _state: state,
            leaf_dir,
            server,
            req,
        }
    }

    fn leaf(&self) -> OwnedFd {
        OwnedFd::from(fs::File::open(self.leaf_dir.path()).unwrap())
    }

    fn serve(&self, call: &JournalCall, fds: Vec<OwnedFd>) -> JournalReply {
        let body = serde_json::to_vec(call).unwrap();
        serde_json::from_slice(&self.server.serve(&Scope::default(), &body, fds)).unwrap()
    }

    fn reserve(&self, fds: Vec<OwnedFd>) -> JournalReply {
        let call = JournalCall::Reserve(Box::new(wire_reserve(&self.req).unwrap()));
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
