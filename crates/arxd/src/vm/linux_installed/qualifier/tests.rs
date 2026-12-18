//! The installed qualifier route (ADR 0100 X06 addendum): every step names its attempt
//! (contract 2), `Go` and `Qmp` meet exactly the cutoff `Clone` fixed, the run's writer binding
//! is recorded once and checked around every step and journal permit (contract 3), nested
//! requests are answered only for the step's attempt and peer (contracts 0 and 4), the actor
//! drives its runtime around observer cleanup (contract 5), actor loss starts the teardown
//! (contract 6), and P3 recovery refuses while an `issued` anchor remains. Real kernel paths are
//! **unverified on real hardware**.
#![forbid(unsafe_code)]

use super::*;
use crate::{
    service::linux_test_installed::protocol::Binding,
    vm::linux_kvm_worker::{Asset, DirectoryKey, FileKey, Owner},
};
use std::{
    fs::File,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

const A: AttemptId = AttemptId([1; 16]);
const B: AttemptId = AttemptId([2; 16]);

fn asset(inode: u64) -> Asset {
    Asset {
        file: FileKey { device: 1, inode },
        size: 4096,
        sha256: [3; 32],
        verity_sha256: [4; 32],
    }
}

fn plan(attempt: AttemptId) -> Plan {
    Plan {
        attempt,
        claim: [5; 16],
        charge: 1 << 20,
        limits: Limits {
            pids: 8,
            memory: 1 << 20,
            swap: 0,
        },
        qemu: asset(10),
        bios: asset(11),
        runtime_generation: 7,
        firmware_generation: 7,
        policy_sha256: crate::vm::linux_kvm_seccomp::QUALIFIER_POLICY_SHA256,
        worker_generation: 7,
        challenge: [8; 16],
    }
}

fn scope() -> Scope {
    Scope {
        host: [2; 16],
        boot: [3; 16],
        policy_generation: 1,
        unit: "arxcovo.service".into(),
        invocation: [4; 16],
        delegation: "system.slice/arxcovo.service".into(),
        parent: DirectoryKey {
            mount: 5,
            device: 6,
            inode: 7,
        },
        cgroup_namespace: 31,
        pid_namespace: 50,
        owner_provenance: Some([0x44; 32]),
        owner: Owner {
            uid: 1000,
            gid: 1000,
        },
    }
}

fn worker(attempt: AttemptId) -> WorkerBinding {
    WorkerBinding {
        attempt,
        generation: 1,
        challenge: [9; 16],
    }
}

/// Producer custody whose writer binding a test can turn over; every effect is counted.
#[derive(Default)]
struct Fake {
    /// The published writer's seed; changing it is a turnover.
    epoch: Mutex<u8>,
    guards: AtomicUsize,
    permits: AtomicUsize,
    writer_checks: AtomicUsize,
    plans: AtomicUsize,
    assets: AtomicUsize,
    /// `(release, attempt, route)` of every anchor decision.
    anchors: Mutex<Vec<(bool, AttemptId, AnchorRoute)>>,
}

impl Fake {
    fn binding(&self) -> RunBinding {
        RunBinding::new([*lock(&self.epoch); 32], scope().boot)
    }

    fn turn_over(&self) {
        *lock(&self.epoch) += 1;
    }

    fn anchor(&self, release: bool, plan: &Plan, route: AnchorRoute) {
        lock(&self.anchors).push((release, plan.attempt, route));
    }
}

impl QualifierCustody for Fake {
    fn journal_permit(&self, _: &Path) -> anyhow::Result<()> {
        self.permits.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn plan(&self) -> anyhow::Result<ActivePlan> {
        self.plans.fetch_add(1, Ordering::SeqCst);
        Ok(ActivePlan {
            json: b"{\"not\":\"a plan\"}".to_vec(),
            _active: Arc::new(()),
        })
    }
    fn writer_permit(&self, guard: &QualifierTurnoverGuard) -> anyhow::Result<()> {
        self.writer_checks.fetch_add(1, Ordering::SeqCst);
        ensure!(guard.binding() == self.binding(), "turned over");
        Ok(())
    }
    fn turnover_guard(
        &self,
        expected: Option<RunBinding>,
    ) -> anyhow::Result<QualifierTurnoverGuard> {
        self.guards.fetch_add(1, Ordering::SeqCst);
        let binding = self.binding();
        ensure!(
            expected.is_none_or(|run| run == binding),
            crate::vm::linux_storage::native::installed::GateClosed
        );
        Ok(QualifierTurnoverGuard::new((), binding))
    }
    fn qualifier_assets(
        &self,
        attempt: AttemptId,
        _: &Scope,
        _: Peer,
        _: std::time::Instant,
    ) -> anyhow::Result<(Vec<u8>, Vec<OwnedFd>)> {
        self.assets.fetch_add(1, Ordering::SeqCst);
        Ok((attempt.0.to_vec(), Vec::new()))
    }
    fn reconcile_anchors(
        &self,
        _: &Scope,
        _: &Scope,
        plan: &Plan,
        route: AnchorRoute,
    ) -> anyhow::Result<()> {
        self.anchor(false, plan, route);
        Ok(())
    }
    fn release_anchors(
        &self,
        _: &Scope,
        _: &Scope,
        plan: &Plan,
        route: AnchorRoute,
        _: std::time::Instant,
    ) -> anyhow::Result<()> {
        self.anchor(true, plan, route);
        Ok(())
    }
}

/// A scripted actor session: it counts calls and containments, can be lost, can fail its
/// transport, and can turn the writer over while a step is in flight.
#[derive(Default)]
struct Rpc {
    calls: AtomicUsize,
    contained: AtomicUsize,
    lost: AtomicBool,
    fail: AtomicBool,
    turn: Option<Arc<Fake>>,
}

impl ActorRpc for Rpc {
    fn call(
        &self,
        verb: Verb,
        scope: WireScope,
        _: Vec<u8>,
        timeout: Duration,
        journal: Option<&dyn JournalServer>,
    ) -> anyhow::Result<(Verb, Vec<u8>)> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(verb, Verb::QualifierStep);
        assert_eq!(scope, step_scope(), "the installed producer header");
        assert!(!timeout.is_zero() && timeout <= NESTED);
        assert!(journal.is_some(), "nested requests are answered");
        if let Some(fake) = &self.turn {
            fake.turn_over();
        }
        ensure!(!self.fail.load(Ordering::SeqCst), "transport");
        Ok((
            Verb::Status,
            serde_json::to_vec(&QReply::Scope(scope_reply()))?,
        ))
    }
    fn control(
        &self,
        _: Verb,
        _: WireScope,
        _: Vec<u8>,
        _: Duration,
    ) -> anyhow::Result<(Verb, Vec<u8>)> {
        anyhow::bail!("no control lane")
    }
    fn alive(&self) -> bool {
        !self.lost.load(Ordering::SeqCst)
    }
    fn peer(&self) -> Option<([u8; 16], u64)> {
        Some(([0x61; 16], 1 << 63))
    }
    fn contain_loss(&self) -> anyhow::Result<()> {
        self.contained.fetch_add(1, Ordering::SeqCst);
        anyhow::bail!("containment unproven")
    }
}

fn scope_reply() -> Scope {
    scope()
}

fn frame(verb: Verb, body: Vec<u8>) -> Frame {
    Frame {
        verb,
        sequence: 1,
        binding: Binding {
            challenge: [1; 16],
            installation: [2; 16],
            boot: [3; 16],
            invocation: [4; 16],
        },
        scope: step_scope(),
        deadline_mono_ms: 0,
        body,
    }
}

fn later() -> std::time::Instant {
    std::time::Instant::now() + Duration::from_secs(5)
}

#[test]
fn every_attempt_a_step_names_must_equal_the_step_attempt() {
    assert!(
        names_only(&QCall::Attest, A),
        "a call that names no attempt"
    );
    assert!(names_only(&QCall::Pin(plan(A)), A));
    assert!(names_only(&QCall::WorkerAlive(worker(A)), A));
    for call in [
        QCall::Pin(plan(B)),
        QCall::Report(worker(B)),
        QCall::Close(worker(B), None),
        QCall::Retire(B),
        QCall::NoSpawn(B),
        QCall::Qualified(B, Disposition::Qualified),
        QCall::Reconcile(scope(), scope(), plan(B)),
    ] {
        assert!(!names_only(&call, A), "{call:?}");
    }
}

#[test]
fn a_step_body_is_strict_and_names_its_attempt() {
    let body = serde_json::to_value(QStepRef {
        attempt: A,
        call: &QCall::Attest,
    })
    .unwrap();
    let QStep { attempt, call } = serde_json::from_value(body.clone()).unwrap();
    assert_eq!(attempt, A);
    assert!(matches!(call, QCall::Attest));
    let mut extra = body;
    extra["scope"] = serde_json::json!(1);
    assert!(
        serde_json::from_value::<QStep>(extra).is_err(),
        "deny_unknown_fields"
    );
}

#[test]
fn step_frames_carry_the_installed_producer_header() {
    let scope = step_scope();
    assert_eq!((scope.writer_generation, scope.expected_revision), (1, 1));
}

/// `Clone` fixes one `Instant` per attempt and token; `Go` and `Qmp` meet exactly it, not a
/// fresh `after(ms)`, and another token or attempt finds nothing.
#[test]
fn go_and_qmp_meet_exactly_the_instant_clone_fixed() {
    let mut deadlines = HashMap::new();
    let first = Deadline {
        token: 77,
        ms: 5_000,
    };
    let at = cache_deadline(&mut deadlines, worker(A), first);
    std::thread::sleep(Duration::from_millis(5));
    let resent = Deadline {
        token: 77,
        ms: 4_000,
    };
    assert_eq!(
        same(&deadlines, worker(A), resent),
        Some(at),
        "exact equality"
    );
    assert_eq!(
        same(&deadlines, worker(A), Deadline { token: 78, ..first }),
        None
    );
    assert_eq!(same(&deadlines, worker(B), first), None);
    for seed in 10..30 {
        cache_deadline(&mut deadlines, worker(AttemptId([seed; 16])), first);
        assert!(deadlines.len() <= DEADLINES_MAX, "bounded");
    }
}

/// The service maps one `Instant` to one token, so every resend of the attempt's deadline
/// carries the token `Clone` cached.
#[test]
fn the_service_sends_one_token_per_deadline_instant() {
    let fake = Arc::new(Fake::default());
    let run = Run::open(fake, later().into()).unwrap();
    let rpc = Rpc::default();
    let host = RemoteQualifierHost::new(&rpc, step_scope(), run);
    let at = Instant::now() + Duration::from_secs(3);
    assert_eq!(host.deadline(at).token, host.deadline(at).token);
    assert_ne!(
        host.deadline(at).token,
        host.deadline(at + Duration::from_nanos(1)).token
    );
}

/// The run records its binding once; a turnover refuses every later guard and journal permit,
/// so a reply staged under one writer is never flushed under another (contract 3).
#[test]
fn a_writer_turnover_refuses_the_run_guard_and_its_journal_permit() {
    let fake = Arc::new(Fake::default());
    let run = Run::open(fake.clone(), later().into()).unwrap();
    assert_eq!(fake.guards.load(Ordering::SeqCst), 1, "recorded once");
    let permit = CustodyPermit(Arc::clone(&run));
    let held = permit.journal_permit(Path::new("/qualifier")).unwrap();
    assert_eq!(held.binding(), fake.binding());
    fake.turn_over();
    assert!(run.guard().is_err(), "GateClosed");
    assert_eq!(
        permit.journal_permit(Path::new("/qualifier")).err(),
        Some(Error::GateClosed),
        "the flush after a turnover refuses"
    );
}

/// `q`: no bound attempt sends nothing; a lost actor or a transport failure starts the
/// teardown; a reply that arrives after a turnover is discarded; an attestation is recorded.
#[test]
fn a_step_is_guarded_bound_and_contains_actor_loss() {
    let fake = Arc::new(Fake::default());
    let run = Run::open(fake.clone(), later().into()).unwrap();
    let rpc = Rpc::default();
    let host = RemoteQualifierHost::new(&rpc, step_scope(), Arc::clone(&run));
    assert!(host.q(&QCall::Attest).is_none(), "no bound attempt");
    assert_eq!(rpc.calls.load(Ordering::SeqCst), 0);

    let bound = run.bind(A);
    rpc.lost.store(true, Ordering::SeqCst);
    assert!(host.q(&QCall::Attest).is_none());
    assert_eq!(
        (
            rpc.calls.load(Ordering::SeqCst),
            rpc.contained.load(Ordering::SeqCst)
        ),
        (0, 1),
        "a lost actor gets no step, only the teardown"
    );
    drop(bound);
    assert_eq!(run.remaining(), Err(Error::Storage));
    let run = Run::open(fake.clone(), later().into()).unwrap();
    let host = RemoteQualifierHost::new(&rpc, step_scope(), Arc::clone(&run));
    let bound = run.bind(A);
    rpc.lost.store(false, Ordering::SeqCst);
    rpc.fail.store(true, Ordering::SeqCst);
    assert!(host.q(&QCall::Attest).is_none());
    assert_eq!(rpc.contained.load(Ordering::SeqCst), 2, "transport failure");
    drop(bound);
    assert_eq!(run.remaining(), Err(Error::Storage));
    let run = Run::open(fake.clone(), later().into()).unwrap();
    let host = RemoteQualifierHost::new(&rpc, step_scope(), Arc::clone(&run));
    let bound = run.bind(A);
    rpc.fail.store(false, Ordering::SeqCst);
    assert!(matches!(host.attest(), Ok(s) if s == scope()));
    assert_eq!(lock(&run.attested).clone(), Some(scope()));
    drop(bound);
    assert!(host.q(&QCall::Attest).is_none(), "unbound again");

    let turning = Rpc {
        turn: Some(Arc::clone(&fake)),
        ..Rpc::default()
    };
    let host = RemoteQualifierHost::new(&turning, step_scope(), Arc::clone(&run));
    let _bound = run.bind(A);
    *lock(&run.attested) = None;
    assert!(host.q(&QCall::Attest).is_none(), "reply after a turnover");
    assert_eq!(turning.calls.load(Ordering::SeqCst), 1);
    assert_eq!(lock(&run.attested).clone(), None, "discarded");
}

/// Nested `Media`: only for a `QualifierStep`, before the cutoff, for the step's own attempt,
/// from a known peer and after an attestation; then the custody answers once.
#[test]
fn the_asset_request_is_answered_only_for_the_steps_attempt_and_peer() {
    let fake = Arc::new(Fake::default());
    let run = Run::open(fake.clone(), later().into()).unwrap();
    let guard = run.guard().unwrap();
    let peer = Peer {
        registration: [0x61; 16],
        generation: 1 << 63,
    };
    let ask = |server: &StepServer<'_>, outer: Verb, request: Frame, cutoff| {
        let mut answers = Vec::new();
        server.evidence(
            &frame(outer, Vec::new()),
            &request,
            cutoff,
            &mut |body, fds| {
                answers.push((body, fds.len()));
            },
        );
        answers
    };
    let media = |attempt: AttemptId| {
        frame(
            Verb::Media,
            serde_json::to_vec(&AssetRequest { attempt }).unwrap(),
        )
    };
    let server = StepServer {
        run: &run,
        guard: &guard,
        attempt: A,
        peer: Some(peer),
        call: &QCall::Pin(plan(A)),
    };
    assert!(
        ask(&server, Verb::QualifierStep, media(A), later()).is_empty(),
        "no attestation"
    );
    *lock(&run.attested) = Some(scope());
    assert!(
        ask(&server, Verb::GuestStart, media(A), later()).is_empty(),
        "another outer verb"
    );
    assert!(
        ask(
            &server,
            Verb::QualifierStep,
            frame(Verb::Journal, Vec::new()),
            later()
        )
        .is_empty(),
        "not Media"
    );
    assert!(
        ask(
            &server,
            Verb::QualifierStep,
            media(A),
            std::time::Instant::now()
        )
        .is_empty(),
        "past the cutoff"
    );
    assert!(
        ask(&server, Verb::QualifierStep, media(B), later()).is_empty(),
        "another attempt"
    );
    let anonymous = StepServer {
        peer: None,
        ..server
    };
    assert!(
        ask(&anonymous, Verb::QualifierStep, media(A), later()).is_empty(),
        "no peer"
    );
    assert_eq!(
        fake.assets.load(Ordering::SeqCst),
        0,
        "no refusal reached custody"
    );
    assert_eq!(
        ask(&server, Verb::QualifierStep, media(A), later()),
        [(A.0.to_vec(), 0)]
    );
    assert_eq!(fake.assets.load(Ordering::SeqCst), 1);
}

/// Nested `Journal`: no descriptor, before the cutoff, a known request, and an anchor step for
/// the step's own attempt. `open_replay` is set only while P3 step 2 replays its attempt, and
/// the writer permit refuses once the writer turned over.
#[test]
fn nested_requests_are_answered_under_the_steps_guard_and_attempt() {
    let fake = Arc::new(Fake::default());
    let run = Run::open(fake.clone(), later().into()).unwrap();
    let guard = run.guard().unwrap();
    let server = StepServer {
        run: &run,
        guard: &guard,
        attempt: A,
        call: &QCall::Reconcile(scope(), scope(), plan(A)),
        peer: None,
    };
    let answer = |request: &StepRequest, fds: Vec<OwnedFd>, cutoff| {
        let body = serde_json::to_vec(request).unwrap();
        serde_json::from_slice::<StepAnswer>(&server.serve(&step_scope(), cutoff, &body, fds))
            .unwrap()
    };
    let anchor = |attempt| AnchorStep {
        original: scope(),
        current: scope(),
        plan: plan(attempt),
        holds_none: true,
    };
    assert_eq!(
        answer(&StepRequest::Permit, Vec::new(), later()),
        StepAnswer::Granted
    );
    let fd: OwnedFd = File::open("/").unwrap().into();
    assert_eq!(
        answer(&StepRequest::Permit, vec![fd], later()),
        StepAnswer::Refused
    );
    assert_eq!(
        answer(&StepRequest::Permit, Vec::new(), std::time::Instant::now()),
        StepAnswer::Refused
    );
    let garbage = server.serve(&step_scope(), later(), b"{\"Grant\":1}", Vec::new());
    assert_eq!(
        serde_json::from_slice::<StepAnswer>(&garbage).unwrap(),
        StepAnswer::Refused
    );
    assert_eq!(
        answer(&StepRequest::Reconcile(anchor(B)), Vec::new(), later()),
        StepAnswer::Refused
    );
    assert!(
        lock(&fake.anchors).is_empty(),
        "another attempt never reaches custody"
    );

    assert_eq!(
        answer(&StepRequest::Reconcile(anchor(A)), Vec::new(), later()),
        StepAnswer::Granted
    );
    {
        let _replay = run.bind_open(A);
        assert_eq!(
            answer(&StepRequest::Release(anchor(A)), Vec::new(), later()),
            StepAnswer::Refused
        );
    }
    let decisions: Vec<_> = lock(&fake.anchors)
        .iter()
        .map(|(release, attempt, route)| match route {
            AnchorRoute::Step {
                holds_none,
                open_replay,
                ..
            } => (*release, *attempt, *holds_none, *open_replay),
            AnchorRoute::Terminal | AnchorRoute::Match => panic!("a step never settles terminally"),
        })
        .collect();
    assert_eq!(decisions, [(false, A, true, false)]);

    fake.turn_over();
    assert_eq!(
        answer(&StepRequest::Permit, Vec::new(), later()),
        StepAnswer::Refused
    );
}

/// P3 readiness (contract 4): an `issued` row whose attempt has no terminal journal record
/// refuses, a row that stays `issued` refuses, and no row passes.
#[test]
fn p3_recovery_refuses_while_an_issued_anchor_remains() {
    let directory = tempfile::tempdir().unwrap();
    let custody = QualifierHandle(Arc::new(Fake::default()));
    let rpc = Rpc::default();
    let cutoff = Instant::now() + Duration::from_secs(5);
    let recover = |issued: &dyn Fn() -> anyhow::Result<Option<[u8; 16]>>| {
        recover_installed(&rpc, directory.path(), cutoff, &custody, issued).map(drop)
    };
    let error = recover(&|| Ok(Some(A.0))).unwrap_err();
    assert!(
        format!("{error:#}").contains("without a terminal record"),
        "{error:#}"
    );
    let calls = std::cell::Cell::new(0);
    let error = recover(&|| {
        calls.set(calls.get() + 1);
        Ok((calls.get() > 1).then_some(A.0))
    })
    .unwrap_err();
    assert!(format!("{error:#}").contains("remains"), "{error:#}");
    recover(&|| Ok(None)).unwrap();
    assert!(recover(&|| anyhow::bail!("store unavailable")).is_err());
    assert_eq!(
        rpc.calls.load(Ordering::SeqCst),
        0,
        "nothing to replay or attest"
    );
}

/// A malformed plan refuses after one journal permit, and each retry starts a fresh run.
#[test]
fn every_qualification_opens_a_fresh_run_and_a_bad_plan_refuses() {
    let fake = Arc::new(Fake::default());
    let inputs = QualifierInputs::from_custody(QualifierHandle(fake.clone()));
    let rpc = Rpc::default();
    let directory = tempfile::tempdir().unwrap();
    let cutoff = Instant::now() + Duration::from_secs(1);
    for attempt in 1..=2 {
        let error = qualify_installed(
            &rpc,
            step_scope(),
            directory.path(),
            cutoff,
            Some(inputs.clone()),
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "installed qualification refused: Invalid"
        );
        assert_eq!(fake.plans.load(Ordering::SeqCst), attempt);
        assert!(fake.permits.load(Ordering::SeqCst) >= attempt);
    }
    assert_eq!(rpc.calls.load(Ordering::SeqCst), 0);
    assert!(qualify_installed(&rpc, step_scope(), directory.path(), cutoff, None).is_err());
}

/// Contract 5: the actor's current-thread runtime progresses only inside `block_on`, so the
/// bridge's sleep runs there, and an aborted observer finishes only once it is driven.
#[test]
fn the_actor_drives_a_pending_observer_through_cleanup_inside_block_on() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let woke = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&woke);
    runtime.spawn(async move {
        tokio::task::yield_now().await;
        flag.store(true, Ordering::SeqCst);
    });
    std::thread::sleep(Duration::from_millis(5));
    assert!(
        !woke.load(Ordering::SeqCst),
        "nothing runs outside block_on"
    );
    drive(&runtime, SLICE);
    assert!(woke.load(Ordering::SeqCst), "the sleep ran inside block_on");

    let observer = runtime.spawn(std::future::pending::<()>());
    observer.abort();
    assert!(drive_until(&runtime, later(), || observer.is_finished()));

    let stuck = runtime.spawn(std::future::pending::<()>());
    let cutoff = std::time::Instant::now() + Duration::from_millis(20);
    assert!(
        !drive_until(&runtime, cutoff, || stuck.is_finished()),
        "bounded by the cutoff"
    );
    assert!(std::time::Instant::now() >= cutoff);
}

#[path = "recovery_tests.rs"]
mod recovery_tests;
pub(crate) use recovery_tests::with_peer_charge;

fn request(attempt: AttemptId, call: QCall) -> Frame {
    frame(
        Verb::QualifierStep,
        serde_json::to_vec(&QStep { attempt, call }).unwrap(),
    )
}

#[test]
fn registered_steps_enter_fresh_local_operations_and_restore_on_every_exit() {
    use crate::service::linux_test_installed::peer::{
        Purpose,
        registered::{LinkAuthority, install_test_link},
        use_time::tests::{Channel, TestLink, VIEW},
    };
    let link = TestLink::new();
    let _installed = install_test_link(link.clone());
    let channel = Channel::opened(&link);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let mut prior = None;
    for call in [
        QCall::Attest,
        QCall::WorkerAlive(worker(A)),
        QCall::Qualified(A, Disposition::Qualified),
    ] {
        let cutoff = later();
        let reply = dispatch(&request(A, call), Some(cutoff), &runtime, |call, _| {
            let context = OperationContext::current().unwrap();
            let binding = context.binding();
            assert_eq!(binding.registration, link.facts().launch_id);
            assert_eq!(binding.generation, link.facts().generation);
            assert_eq!(binding.issuer, Some(VIEW));
            assert_eq!(binding.purpose, Purpose::Operation);
            assert_eq!((binding.request, binding.attempt), (A.0, A.0));
            assert_eq!(context.cutoff(), cutoff);
            if let Some(short) = prior {
                assert!(context.cutoff() > short);
            }
            channel.read_grant();
            prior = Some(context.cutoff());
            if matches!(call, QCall::WorkerAlive(_)) {
                return QReply::Fail(1);
            }
            QReply::Unit
        });
        assert!(matches!(reply, QReply::Unit | QReply::Fail(1)));
        assert!(OperationContext::current().is_none());
    }
    let before = link.census_trace();
    let refuse = |frame| {
        assert!(matches!(
            dispatch(&frame, Some(later()), &runtime, |_, _| panic!(
                "unexpected effect"
            )),
            QReply::Fail(_)
        ))
    };
    refuse(request(AttemptId([0; 16]), QCall::Attest));
    refuse(request(A, QCall::Retire(B)));
    {
        let prior = link.operation(B.0, later());
        let _entered = prior.enter().unwrap();
        refuse(request(A, QCall::Attest));
        prior.expect_current().unwrap();
    }
    assert_eq!(before, link.census_trace());
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        dispatch(
            &request(A, QCall::Attest),
            Some(later()),
            &runtime,
            |_, _| {
                channel.read_grant();
                panic!("issuer unwind")
            },
        );
    }));
    assert!(panic.is_err() && OperationContext::current().is_none());
    dispatch(
        &request(A, QCall::Attest),
        Some(later()),
        &runtime,
        |_, _| {
            channel.read_grant();
            QReply::Unit
        },
    );
}

#[test]
fn sender_sample_gap_cannot_extend_the_actor_past_the_socket_or_run_cap() {
    use crate::service::linux_test_installed::clock::{
        ClockDomain, ClockSource, KernelClock, RawSample,
    };

    struct Delayed;
    impl ClockSource for Delayed {
        fn domain(&self) -> std::io::Result<ClockDomain> {
            KernelClock.domain()
        }

        fn read(&self) -> std::io::Result<RawSample> {
            let instant = std::time::Instant::now();
            std::thread::sleep(Duration::from_millis(8));
            Ok(RawSample {
                instant,
                ..KernelClock.read()?
            })
        }
    }

    let sender = PairedClock::open(Box::new(Delayed)).unwrap().last_good();
    let actor = PairedClock::open(Box::new(KernelClock)).unwrap();
    let start = sender.vm().monotonic;
    let wait = Duration::from_secs(2);
    for cap in [None, Some(start + Duration::from_secs(1))] {
        let (until, deadline) = sender.request_window(wait, cap).unwrap();
        assert_eq!(until, cap.unwrap_or(start + wait));
        let mut frame = request(A, QCall::Report(worker(A)));
        frame.deadline_mono_ms = deadline;
        let receipt = std::time::Instant::now();
        let mapped = ActorQualifierBridge::map_cutoff(&frame, receipt, actor.sample().unwrap())
            .expect("live actor deadline");
        assert!(mapped <= until);
    }
}

#[test]
fn paired_mapping_charges_delay_and_the_fractional_millisecond_before_dispatch() {
    use crate::service::linux_test_installed::clock::KernelClock;
    let clock = PairedClock::open(Box::new(KernelClock)).unwrap();
    let sample = clock.sample().unwrap();
    let receipt = sample.vm().monotonic;
    let mut frame = request(A, QCall::Report(worker(A)));
    frame.deadline_mono_ms = sample.release().monotonic_ms + 101;
    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(
        ActorQualifierBridge::map_cutoff(&frame, receipt, sample),
        Some(receipt + Duration::from_millis(100))
    );
    frame.deadline_mono_ms -= 100;
    assert!(ActorQualifierBridge::map_cutoff(&frame, receipt, sample).is_none());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let cutoff = std::time::Instant::now() + Duration::from_millis(5);
    assert!(matches!(
        dispatch(&frame, Some(cutoff), &runtime, |_, _| panic!("late poll")),
        QReply::Fail(_)
    ));
}

pub(in crate::vm) fn drive_native_observer<P: InstalledQualifier>(
    actor: &mut OpaqueHost<NativeQualifierHost<P>>,
    binding: WorkerBinding,
    runtime: &tokio::runtime::Runtime,
    report: bool,
    stuck: bool,
) {
    use crate::service::linux_test_installed::peer::{
        registered::install_test_link, use_time::tests::TestLink,
    };
    let _registered = install_test_link(TestLink::new());
    let mut deadlines = HashMap::new();
    let mut run = |call, timeout| {
        let frame = request(binding.attempt, call);
        let cutoff = std::time::Instant::now() + timeout;
        let reply = step(actor, &mut deadlines, &frame, Some(cutoff), runtime);
        assert!(OperationContext::current().is_none());
        reply
    };
    assert!(matches!(
        run(QCall::WorkerAlive(binding), NESTED),
        QReply::Flag(true)
    ));
    let answer = run(QCall::Report(binding), NESTED);
    if report {
        assert!(matches!(answer,QReply::Report(2,Some((actual,Ok(())))) if actual==binding));
    } else {
        assert!(matches!(answer, QReply::Report(0, None)));
    }
    let timeout = if stuck {
        Duration::from_millis(40)
    } else {
        NESTED
    };
    assert!(matches!(
        run(QCall::Close(binding, None), timeout),
        QReply::Unit
    ));
    assert_eq!(actor.inner().observers_finished(binding), !stuck);
}

pub(in crate::vm) fn late_terminal(receipt: Receipt) {
    let cutoff = Instant::now() + Duration::from_millis(50);
    let run = Run::open(Arc::new(Fake::default()), cutoff).unwrap();
    let mut polls = 0;
    let result = run.poll_live(|| {
        polls += 1;
        std::thread::sleep(cutoff.saturating_duration_since(Instant::now()));
        Ok(Some(receipt))
    });
    assert_eq!(result, Err(Error::Stale));
    assert_eq!(polls, 1);
}
