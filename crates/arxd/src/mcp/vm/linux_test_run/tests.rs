use super::*;
use arx_guest::protocol::write_frame;
use std::future::pending;
use tokio::{
    runtime::Builder,
    sync::Notify,
    time::{advance, timeout},
};

const VM: OwnedTestVm = OwnedTestVm {
    owner: [1; 16],
    vm_id: [2; 16],
    generation: [3; 16],
    claim: [4; 16],
};
const NOW: i64 = 100;
const EXPIRES: i64 = 200;

#[derive(Clone, Copy, Default)]
enum Reply {
    #[default]
    Fresh,
    PreviousFrame,
    PreviousWitness,
    Wait,
}

#[derive(Clone, Copy, Default)]
enum Release {
    #[default]
    Both,
    TreeOnly,
    TransportOnly,
    ForeignProof,
    Wait,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Dispose {
    #[default]
    Complete,
    Refuse,
    WaitAfter,
}

#[derive(Default)]
struct Host {
    boots: Vec<(BootIdentity, Guest)>,
    frames: Vec<Vec<u8>>,
    witnesses: Vec<ReadinessWitness>,
    stop_calls: Vec<BootIdentity>,
    force_calls: Vec<BootIdentity>,
    graceful_cutoff: Option<Instant>,
    force_window: Option<(Instant, Instant)>,
    recover_calls: Vec<BootIdentity>,
    dispose_calls: Vec<OfflineTestVm>,
    reply: Reply,
    pending_ack: Option<ReadinessWitness>,
    graceful: Release,
    force: Release,
    recover: Release,
    dispose: Dispose,
    hold_recovery: bool,
    storage_released: bool,
}

struct Guest {
    tree_present: bool,
    connection: Option<watch::Sender<()>>,
}

/// Models a guest connection and independent host custody, like a
/// Virtualization.framework adapter. No process, QMP or OS handle is used.
#[derive(Clone, Default)]
struct FrameworkFixture {
    host: Arc<Mutex<Host>>,
    progress: Arc<Notify>,
    allow_ack: Arc<Notify>,
    allow_recovery: Arc<Notify>,
}

impl FrameworkFixture {
    fn host(&self) -> MutexGuard<'_, Host> {
        self.host.lock().unwrap()
    }
}

impl Host {
    fn guest(&mut self, boot: BootIdentity) -> Option<&mut Guest> {
        assert_eq!(
            boot.vm, VM,
            "foreign or static identity reached the backend"
        );
        self.boots
            .iter_mut()
            .find_map(|(identity, guest)| (*identity == boot).then_some(guest))
    }

    async fn release(
        fixture: &FrameworkFixture,
        boot: BootIdentity,
        release: Release,
    ) -> Option<ReleaseEvidence> {
        if matches!(release, Release::Wait) {
            return pending().await;
        }
        if matches!(release, Release::ForeignProof) {
            return ReleaseEvidence::verified(
                BootIdentity {
                    boot_id: [91; 16],
                    ..boot
                },
                true,
                true,
            );
        }
        let mut host = fixture.host();
        let (tree_empty, disconnected) = host.guest(boot).map_or((true, true), |guest| {
            if matches!(release, Release::Both | Release::TreeOnly) {
                guest.tree_present = false;
            }
            if matches!(release, Release::Both | Release::TransportOnly) {
                guest.connection.take();
            }
            (!guest.tree_present, guest.connection.is_none())
        });
        ReleaseEvidence::verified(boot, tree_empty, disconnected)
    }
}

impl TestVmLiveBackend for FrameworkFixture {
    async fn start(&self, boot: BootIdentity, _: Instant) -> Option<LiveBoot> {
        assert_eq!(boot.vm, VM);
        let mut host = self.host();
        assert!(!host.storage_released);
        assert!(
            host.boots
                .iter()
                .all(|(_, guest)| !guest.tree_present && guest.connection.is_none())
        );
        let (sender, guest_connected) = watch::channel(());
        host.boots.push((
            boot,
            Guest {
                tree_present: true,
                connection: Some(sender),
            },
        ));
        self.progress.notify_one();
        Some(LiveBoot {
            identity: boot,
            guest_connected,
        })
    }

    async fn readiness(
        &self,
        challenge: &ReadinessChallenge,
        _: Instant,
    ) -> Option<ReadinessWitness> {
        let (witness, wait) = {
            let mut host = self.host();
            assert!(host.guest(challenge.boot())?.connection.is_some());
            match host.reply {
                Reply::PreviousFrame => return challenge.verify(host.frames.last()?),
                Reply::PreviousWitness => return host.witnesses.last().copied(),
                Reply::Fresh | Reply::Wait => {}
            }
            let frame = ack_frame(challenge);
            let witness = challenge.verify(&frame)?;
            host.frames.push(frame);
            let wait = matches!(host.reply, Reply::Wait);
            if wait {
                host.pending_ack = Some(witness);
                self.progress.notify_one();
            }
            (witness, wait)
        };
        if wait {
            self.allow_ack.notified().await;
        }
        self.host().witnesses.push(witness);
        Some(witness)
    }

    async fn graceful_stop(&self, boot: BootIdentity, by: Instant) -> GracefulStop {
        let release = {
            let mut host = self.host();
            host.stop_calls.push(boot);
            host.graceful_cutoff = Some(by);
            host.graceful
        };
        self.progress.notify_one();
        Host::release(self, boot, release)
            .await
            .map_or(GracefulStop::NeedsReap, GracefulStop::Released)
    }

    async fn force_reap(&self, boot: BootIdentity, by: Instant) -> Option<ReleaseEvidence> {
        let release = {
            let mut host = self.host();
            host.force_calls.push(boot);
            host.force_window = Some((Instant::now(), by));
            host.force
        };
        self.progress.notify_one();
        Host::release(self, boot, release).await
    }

    async fn recover(&self, boot: BootIdentity, _: Instant) -> Option<ReleaseEvidence> {
        let (release, hold) = {
            let mut host = self.host();
            host.recover_calls.push(boot);
            (host.recover, host.hold_recovery)
        };
        self.progress.notify_one();
        if hold {
            self.allow_recovery.notified().await;
        }
        Host::release(self, boot, release).await
    }

    async fn dispose(&self, offline: OfflineTestVm, _: Instant) -> Option<StorageRelease> {
        let wait = {
            let mut host = self.host();
            assert_eq!(offline.vm(), VM);
            assert!(
                !host
                    .boots
                    .iter()
                    .any(|(_, guest)| guest.tree_present || guest.connection.is_some())
            );
            host.dispose_calls.push(offline);
            if host.dispose == Dispose::Refuse {
                return StorageRelease::verified(offline.vm(), true, false);
            }
            host.storage_released = true;
            host.dispose == Dispose::WaitAfter
        };
        self.progress.notify_one();
        if wait {
            return pending().await;
        }
        StorageRelease::verified(offline.vm(), true, true)
    }
}

fn ack_frame(challenge: &ReadinessChallenge) -> Vec<u8> {
    let mut hello = Vec::new();
    write_frame(&mut hello, &challenge.request()).unwrap();
    let Request::Hello {
        challenge: token,
        version,
    } = read_frame(&mut Cursor::new(hello)).unwrap().unwrap()
    else {
        panic!("expected a framed guest challenge");
    };
    let mut frame = Vec::new();
    write_frame(
        &mut frame,
        &Response::HelloAck {
            challenge: token,
            version,
            script_execution: ScriptExecution::Available,
        },
    )
    .unwrap();
    frame
}

type Controller = SessionController<FrameworkFixture>;

fn session(fixture: &FrameworkFixture, db: Connection) -> Arc<Controller> {
    Controller::open(fixture.clone(), Handle::current(), db).unwrap()
}

fn setup() -> (FrameworkFixture, Arc<Controller>) {
    let fixture = FrameworkFixture::default();
    let controller = session(&fixture, Connection::open_in_memory().unwrap());
    controller.enroll(VM, EXPIRES).unwrap();
    (fixture, controller)
}

fn request(nonce: u8) -> RequestId {
    RequestId::parse(&format!("{NOW:016x}{nonce:016x}")).unwrap()
}

fn submit(controller: &Arc<Controller>, nonce: u8, action: Action) -> Receipt {
    controller.submit(VM, request(nonce), action, NOW).unwrap()
}

async fn wait_for(change: &Notify, mut predicate: impl FnMut() -> bool) {
    timeout(Duration::from_secs(10), async {
        while !predicate() {
            change.notified().await;
        }
    })
    .await
    .expect("fixture job did not reach its expected transition");
}

async fn idle(controller: &Controller) {
    timeout(Duration::from_secs(10), async {
        loop {
            let settled = controller.job_settled.notified();
            tokio::pin!(settled);
            settled.as_mut().enable();
            if !controller.lock().unwrap().jobs.contains_key(&VM.vm_id) {
                return;
            }
            settled.await;
        }
    })
    .await
    .expect("fixture job did not settle");
}

fn observation(controller: &Controller) -> Observation {
    controller.observe(VM).unwrap()
}

fn completion(controller: &Controller, receipt: Receipt) -> Option<Completion> {
    let (stored, outcome) = controller
        .operation(VM, receipt.operation)
        .unwrap()
        .unwrap();
    assert_eq!(stored, receipt);
    outcome
}

async fn ready(controller: &Arc<Controller>, nonce: u8) -> (Receipt, ReadinessWitness) {
    let started = submit(controller, nonce, Action::Start);
    idle(controller).await;
    let Observation::Running(boot, Some(witness)) = observation(controller) else {
        panic!("guest never acknowledged the current boot");
    };
    assert_eq!(boot, started.boot);
    assert_eq!(witness.boot(), boot);
    assert_eq!(
        completion(controller, started),
        Some(Completion::GuestReady(witness))
    );
    (started, witness)
}

async fn stopped(controller: &Arc<Controller>, nonce: u8) -> ReleaseReceipt {
    let stop = submit(controller, nonce, Action::Stop);
    assert_eq!(observation(controller), Observation::Stopping(stop.boot));
    idle(controller).await;
    let Observation::Stopped(Some(release)) = observation(controller) else {
        panic!("release was not confirmed");
    };
    assert_eq!(release.evidence.boot(), stop.boot);
    assert_eq!(
        completion(controller, stop),
        Some(Completion::Stopped(release))
    );
    release
}

#[tokio::test]
async fn framework_seam_boots_same_clone_twice_and_reaps_it_after_ttl() {
    let (fixture, controller) = setup();
    assert_eq!(observation(&controller), Observation::Stopped(None));
    let (first, first_witness) = ready(&controller, 1).await;
    assert_eq!(
        stopped(&controller, 2).await.disposition,
        ReleaseDisposition::Graceful
    );
    assert!(!fixture.host().storage_released);
    let (second, second_witness) = ready(&controller, 3).await;
    assert_eq!(first.boot.vm, second.boot.vm);
    assert_ne!(first.boot.boot_id, second.boot.boot_id);
    assert_ne!(
        first_witness.challenge_digest(),
        second_witness.challenge_digest()
    );
    {
        let host = fixture.host();
        assert_ne!(host.frames[0], host.frames[1]);
    }

    fixture.host().guest(second.boot).unwrap().connection.take();
    assert_eq!(
        observation(&controller),
        Observation::Running(second.boot, None)
    );
    assert_eq!(
        completion(&controller, second),
        Some(Completion::GuestReady(second_witness))
    );

    let last_stop = stopped(&controller, 4).await;
    assert!(!controller.reap(VM, EXPIRES - 1).unwrap());
    assert!(controller.reap(VM, EXPIRES).unwrap());
    idle(&controller).await;
    let Observation::Cleaned(cleanup) = observation(&controller) else {
        panic!("TTL teardown did not settle");
    };
    assert_eq!(cleanup.released.release(), Some(last_stop));
    assert_eq!(cleanup.storage.vm, VM);
    assert!(fixture.host().storage_released);
    assert!(!controller.reap(VM, EXPIRES).unwrap());
    assert_eq!(fixture.host().dispose_calls.as_slice(), &[cleanup.released]);
    controller.enroll(VM, EXPIRES).unwrap();
    assert_eq!(observation(&controller), Observation::Cleaned(cleanup));
}

#[tokio::test]
async fn prior_boot_frame_and_cached_witness_cannot_make_restart_ready() {
    for stale_reply in [Reply::PreviousFrame, Reply::PreviousWitness] {
        let (fixture, controller) = setup();
        let (first, _) = ready(&controller, 1).await;
        stopped(&controller, 2).await;
        fixture.host().reply = stale_reply;

        let second = submit(&controller, 3, Action::Start);
        idle(&controller).await;
        assert_ne!(first.boot.boot_id, second.boot.boot_id);
        let Some(Completion::StartFailed(Some(release))) = completion(&controller, second) else {
            panic!("prior boot's evidence was accepted or its failed restart was not reaped");
        };
        assert_eq!(
            observation(&controller),
            Observation::Stopped(Some(release))
        );
        assert_eq!(release.evidence.boot(), second.boot);
        assert_eq!(fixture.host().frames.len(), 1);
        assert!(!fixture.host().storage_released);
    }
}

#[test]
fn hello_ack_requires_one_complete_frame_and_script_readiness() {
    let challenge = ReadinessChallenge {
        boot: BootIdentity {
            vm: VM,
            boot_id: [8; 16],
        },
        token: [9; 16],
    };
    let Request::Hello {
        version,
        challenge: token,
    } = challenge.request()
    else {
        unreachable!()
    };
    let mut frame = Vec::new();
    for availability in [ScriptExecution::Unavailable, ScriptExecution::Available] {
        frame.clear();
        write_frame(
            &mut frame,
            &Response::HelloAck {
                version,
                challenge: token.clone(),
                script_execution: availability,
            },
        )
        .unwrap();
        assert_eq!(
            challenge.verify(&frame).is_some(),
            availability == ScriptExecution::Available
        );
    }
    assert!(challenge.verify(&frame[..frame.len() - 1]).is_none());
    frame.push(0);
    assert!(challenge.verify(&frame).is_none());
}

#[tokio::test]
async fn committed_start_survives_client_cancellation_and_replays_while_pending() {
    let (fixture, controller) = setup();
    fixture.host().reply = Reply::Wait;
    let client = {
        let controller = controller.clone();
        tokio::spawn(async move {
            submit(&controller, 1, Action::Start);
            pending::<()>().await;
        })
    };
    wait_for(&fixture.progress, || fixture.host().pending_ack.is_some()).await;
    let receipt = submit(&controller, 1, Action::Start);
    assert_eq!(
        observation(&controller),
        Observation::Starting(receipt.boot)
    );
    assert_eq!(completion(&controller, receipt), None);
    let collision = controller
        .submit(VM, request(1), Action::Stop, NOW)
        .unwrap_err();
    assert_eq!(collision.downcast_ref(), Some(&SessionRefusal::Collision));
    client.abort();
    assert!(client.await.unwrap_err().is_cancelled());

    fixture.allow_ack.notify_one();
    idle(&controller).await;
    assert!(matches!(
        observation(&controller),
        Observation::Running(_, Some(_))
    ));
    assert_eq!(submit(&controller, 1, Action::Start), receipt);
    assert_eq!(fixture.host().boots.len(), 1);
    assert!(controller.reap(VM, EXPIRES).unwrap());
    idle(&controller).await;
    assert!(matches!(observation(&controller), Observation::Cleaned(_)));
}

#[tokio::test]
async fn foreign_owner_generation_and_claim_never_reach_backend() {
    let (fixture, controller) = setup();
    let (start, _) = ready(&controller, 1).await;
    for foreign in [
        OwnedTestVm {
            owner: [21; 16],
            ..VM
        },
        OwnedTestVm {
            generation: [22; 16],
            ..VM
        },
        OwnedTestVm {
            claim: [23; 16],
            ..VM
        },
        OwnedTestVm {
            vm_id: [24; 16],
            ..VM
        },
    ] {
        let refused = controller
            .submit(foreign, request(2), Action::Stop, NOW)
            .unwrap_err();
        assert_eq!(refused.downcast_ref(), Some(&SessionRefusal::NotFound));
        assert!(controller.operation(foreign, start.operation).is_err());
        assert!(controller.reap(foreign, EXPIRES).is_err());
    }
    let other = OwnedTestVm {
        vm_id: [25; 16],
        claim: [26; 16],
        ..VM
    };
    controller.enroll(other, EXPIRES).unwrap();
    let collision = controller
        .submit(other, request(1), Action::Start, NOW)
        .unwrap_err();
    assert_eq!(collision.downcast_ref(), Some(&SessionRefusal::Collision));
    assert!(fixture.host().stop_calls.is_empty());
    assert!(fixture.host().dispose_calls.is_empty());
    stopped(&controller, 2).await;
}

#[tokio::test(start_paused = true)]
async fn graceful_timeout_forces_reap_before_observed_stop() {
    let (fixture, controller) = setup();
    let (start, _) = ready(&controller, 1).await;
    fixture.host().graceful = Release::Wait;

    let stop = submit(&controller, 2, Action::Stop);
    wait_for(&fixture.progress, || !fixture.host().stop_calls.is_empty()).await;
    assert_eq!(observation(&controller), Observation::Stopping(start.boot));
    assert!(fixture.host().force_calls.is_empty());
    advance(GRACEFUL_BUDGET).await;
    idle(&controller).await;
    let Some(Completion::Stopped(release)) = completion(&controller, stop) else {
        panic!("forced reap did not confirm release");
    };
    assert_eq!(release.disposition, ReleaseDisposition::Forced);
    assert_eq!(fixture.host().force_calls.as_slice(), &[stop.boot]);
    assert_eq!(
        observation(&controller),
        Observation::Stopped(Some(release))
    );
}

#[tokio::test(start_paused = true)]
async fn expired_live_boot_remains_charged_after_graceful_and_forced_timeouts() {
    let (fixture, controller) = setup();
    let (start, _) = ready(&controller, 1).await;
    fixture.host().graceful = Release::Wait;
    fixture.host().force = Release::Wait;
    assert!(controller.reap(VM, EXPIRES).unwrap());
    wait_for(&fixture.progress, || !fixture.host().stop_calls.is_empty()).await;
    advance(GRACEFUL_BUDGET).await;
    wait_for(&fixture.progress, || !fixture.host().force_calls.is_empty()).await;
    advance(REAP_BUDGET).await;
    idle(&controller).await;

    assert_eq!(
        observation(&controller),
        Observation::Quarantined(Some(start.boot))
    );
    assert!(fixture.host().dispose_calls.is_empty());
    assert!(!fixture.host().storage_released);

    // Once the reaper has claimed expiry, a wall-clock rollback cannot reopen it.
    assert!(controller.reap(VM, NOW).unwrap());
    idle(&controller).await;
    assert!(matches!(observation(&controller), Observation::Cleaned(_)));
}

#[tokio::test]
async fn one_sided_or_wrong_boot_release_cannot_settle_stop_or_ttl() {
    for partial in [
        Release::TreeOnly,
        Release::TransportOnly,
        Release::ForeignProof,
    ] {
        let (fixture, controller) = setup();
        let (start, _) = ready(&controller, 1).await;
        fixture.host().graceful = partial;
        fixture.host().force = partial;
        fixture.host().recover = partial;
        let stop = submit(&controller, 2, Action::Stop);
        idle(&controller).await;
        assert_eq!(
            completion(&controller, stop),
            Some(Completion::UncertainCustody)
        );

        assert!(controller.reap(VM, EXPIRES).unwrap());
        idle(&controller).await;
        assert_eq!(
            observation(&controller),
            Observation::Quarantined(Some(start.boot))
        );
        assert!(fixture.host().dispose_calls.is_empty());
        assert!(!fixture.host().storage_released);
        let restart = controller
            .submit(VM, request(3), Action::Start, NOW)
            .unwrap_err();
        assert_eq!(
            restart.downcast_ref(),
            Some(&SessionRefusal::UncertainCustody)
        );
        assert_eq!(submit(&controller, 2, Action::Stop), stop);

        fixture.host().recover = Release::Both;
        assert!(controller.reap(VM, EXPIRES).unwrap());
        idle(&controller).await;
        assert!(matches!(observation(&controller), Observation::Cleaned(_)));
    }
}

#[tokio::test]
async fn unconfirmed_storage_settlement_keeps_cleanup_incomplete() {
    let (fixture, controller) = setup();
    ready(&controller, 1).await;
    let release = stopped(&controller, 2).await;
    fixture.host().dispose = Dispose::Refuse;
    assert!(controller.reap(VM, EXPIRES).unwrap());
    idle(&controller).await;
    assert_eq!(observation(&controller), Observation::Quarantined(None));
    assert!(!fixture.host().storage_released);

    fixture.host().dispose = Dispose::Complete;
    assert!(controller.reap(VM, EXPIRES).unwrap());
    idle(&controller).await;
    let Observation::Cleaned(cleanup) = observation(&controller) else {
        panic!("storage settlement retry did not complete");
    };
    assert_eq!(cleanup.released.release(), Some(release));
    assert_eq!(
        fixture.host().dispose_calls.as_slice(),
        &[cleanup.released, cleanup.released]
    );
}

fn runtime() -> tokio::runtime::Runtime {
    Builder::new_current_thread().enable_time().build().unwrap()
}

#[test]
fn file_backed_journal_uses_delete_with_extra_sync() {
    let directory = tempfile::tempdir().unwrap();
    let db = Connection::open(directory.path().join("sessions.db")).unwrap();
    db.execute_batch("PRAGMA journal_mode=TRUNCATE; PRAGMA synchronous=OFF;")
        .unwrap();
    let runtime = runtime();
    let _runtime_context = runtime.enter();
    let controller = session(&FrameworkFixture::default(), db);
    let state = controller.lock().unwrap();
    let mode: String = state
        .db
        .pragma_query_value(None, "journal_mode", |row| row.get(0))
        .unwrap();
    let synchronous: u32 = state
        .db
        .pragma_query_value(None, "synchronous", |row| row.get(0))
        .unwrap();
    assert_eq!(mode, "delete");
    assert_eq!(synchronous, 3);
}

#[tokio::test]
async fn expiry_fences_a_pending_ack_and_survives_clock_regression() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("sessions.db");
    let fixture = FrameworkFixture::default();
    let controller = session(&fixture, Connection::open(&file).unwrap());
    controller.enroll(VM, EXPIRES).unwrap();
    fixture.host().reply = Reply::Wait;
    let start = controller
        .submit(VM, request(1), Action::Start, EXPIRES - 1)
        .unwrap();
    wait_for(&fixture.progress, || fixture.host().pending_ack.is_some()).await;
    assert_eq!(observation(&controller), Observation::Starting(start.boot));

    assert!(!controller.reap(VM, EXPIRES).unwrap());
    assert!(!controller.reap(VM, NOW).unwrap());
    assert_eq!(observation(&controller), Observation::Stopping(start.boot));
    let reader = Connection::open(&file).unwrap();
    assert!(load_record(&reader, VM).unwrap().expiry_committed);
    drop(reader);

    // Exercise the durable fence even if a validated ACK was already in hand
    // when expiry committed, before the worker could look at its signal.
    let live = {
        let mut host = fixture.host();
        let witness = host.pending_ack.unwrap();
        let connection = host.guest(start.boot).unwrap().connection.as_ref().unwrap();
        let link = LiveBoot {
            identity: start.boot,
            guest_connected: connection.subscribe(),
        };
        Live { link, witness }
    };
    let refused = controller.commit_ready(start, live, None).unwrap_err();
    assert_eq!(refused.downcast_ref(), Some(&SessionRefusal::Expired));
    assert_eq!(completion(&controller, start), None);
    assert!(!fixture.host().storage_released);

    fixture.allow_ack.notify_one();
    idle(&controller).await;
    let Some(Completion::StartFailed(Some(release))) = completion(&controller, start) else {
        panic!("expired startup did not settle its boot release");
    };
    let Observation::Cleaned(cleanup) = observation(&controller) else {
        panic!("expired startup did not hand off to cleanup");
    };
    assert_eq!(cleanup.released.release(), Some(release));
    assert_eq!(release.evidence.boot(), start.boot);
    assert!(fixture.host().witnesses.is_empty());
    assert!(fixture.host().storage_released);
}

#[test]
fn daemon_loss_during_stop_recovers_from_journal_and_replays_receipt() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("sessions.db");
    let fixture = FrameworkFixture::default();
    let first_runtime = runtime();
    let (start, stop) = first_runtime.block_on(async {
        let controller = session(&fixture, Connection::open(&file).unwrap());
        controller.enroll(VM, EXPIRES).unwrap();
        let (start, _) = ready(&controller, 1).await;
        fixture.host().graceful = Release::Wait;
        let stop = submit(&controller, 2, Action::Stop);
        wait_for(&fixture.progress, || !fixture.host().stop_calls.is_empty()).await;
        assert_eq!(completion(&controller, stop), None);
        (start, stop)
    });
    drop(first_runtime);

    runtime().block_on(async {
        let controller = session(&fixture, Connection::open(&file).unwrap());
        assert_eq!(
            observation(&controller),
            Observation::Quarantined(Some(start.boot))
        );
        assert_eq!(submit(&controller, 2, Action::Stop), stop);
        assert_eq!(completion(&controller, stop), None);

        {
            let mut host = fixture.host();
            host.recover = Release::TreeOnly;
            host.hold_recovery = true;
        }
        assert!(controller.reap(VM, NOW).unwrap());
        wait_for(&fixture.progress, || {
            !fixture.host().recover_calls.is_empty()
        })
        .await;
        assert_eq!(
            observation(&controller),
            Observation::Quarantined(Some(start.boot))
        );
        assert_eq!(completion(&controller, stop), None);
        assert!(!fixture.host().storage_released);
        fixture.allow_recovery.notify_one();
        idle(&controller).await;
        assert_eq!(
            completion(&controller, stop),
            Some(Completion::Interrupted(None))
        );
        assert!(
            fixture
                .host()
                .guest(start.boot)
                .unwrap()
                .connection
                .is_some()
        );
        assert!(fixture.host().dispose_calls.is_empty());
        assert!(!fixture.host().storage_released);

        {
            let mut host = fixture.host();
            host.recover = Release::Both;
            host.hold_recovery = false;
        }
        assert!(controller.reap(VM, NOW).unwrap());
        idle(&controller).await;
        let Observation::Stopped(Some(release)) = observation(&controller) else {
            panic!("recoverable stop intent did not reach stopped");
        };
        assert_eq!(release.disposition, ReleaseDisposition::Recovered);
        assert_eq!(submit(&controller, 2, Action::Stop), stop);
        let (restart, _) = ready(&controller, 3).await;
        assert_ne!(restart.boot, start.boot);
        fixture.host().graceful = Release::Both;
        stopped(&controller, 4).await;
    });
}

#[test]
fn daemon_loss_after_storage_settlement_replays_cleanup_without_boot() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("sessions.db");
    let fixture = FrameworkFixture::default();
    let first_runtime = runtime();
    first_runtime.block_on(async {
        let controller = session(&fixture, Connection::open(&file).unwrap());
        controller.enroll(VM, EXPIRES).unwrap();
        fixture.host().dispose = Dispose::WaitAfter;
        assert!(controller.reap(VM, EXPIRES).unwrap());
        wait_for(&fixture.progress, || fixture.host().storage_released).await;
        assert_eq!(observation(&controller), Observation::Cleaning);
    });
    drop(first_runtime);

    runtime().block_on(async {
        let controller = session(&fixture, Connection::open(&file).unwrap());
        assert_eq!(observation(&controller), Observation::Quarantined(None));
        fixture.host().dispose = Dispose::Complete;
        assert!(controller.reap(VM, NOW).unwrap());
        idle(&controller).await;
        let Observation::Cleaned(cleanup) = observation(&controller) else {
            panic!("durable settlement was not recovered");
        };
        assert_eq!(cleanup.released.release(), None);
        assert_eq!(
            fixture.host().dispose_calls.as_slice(),
            &[cleanup.released, cleanup.released]
        );
        assert!(fixture.host().boots.is_empty());
    });
}

#[tokio::test(start_paused = true)]
async fn readiness_deadline_tears_down_the_accounted_boot_without_ack() {
    let (fixture, controller) = setup();
    fixture.host().reply = Reply::Wait;
    let start = submit(&controller, 1, Action::Start);
    wait_for(&fixture.progress, || fixture.host().pending_ack.is_some()).await;
    assert_eq!(observation(&controller), Observation::Starting(start.boot));

    advance(GUEST_READY_BUDGET).await;
    idle(&controller).await;
    let Some(Completion::StartFailed(Some(release))) = completion(&controller, start) else {
        panic!("readiness timeout did not settle the boot's release");
    };
    assert_eq!(
        observation(&controller),
        Observation::Stopped(Some(release))
    );
    assert!(fixture.host().witnesses.is_empty());
    assert!(!fixture.host().storage_released);
}

#[tokio::test(start_paused = true)]
async fn close_fences_submissions_and_stops_an_unexpired_boot_without_disposal() {
    let (fixture, controller) = setup();
    let (start, witness) = ready(&controller, 1).await;

    let deadline = Instant::now() + Duration::from_secs(1);
    let drain = controller.close_within(deadline);
    assert_eq!(
        observation(&controller),
        Observation::Running(start.boot, None)
    );
    for error in [
        controller.enroll(VM, EXPIRES).unwrap_err(),
        controller
            .submit(VM, request(1), Action::Start, NOW)
            .unwrap_err(),
        controller
            .submit(VM, request(2), Action::Stop, NOW)
            .unwrap_err(),
    ] {
        assert_eq!(
            error.downcast_ref::<SessionRefusal>(),
            Some(&SessionRefusal::Closed)
        );
    }
    assert!(!controller.reap(VM, EXPIRES).unwrap());
    drain.await.unwrap();
    controller.close_within(deadline).await.unwrap();
    assert_eq!(
        completion(&controller, start),
        Some(Completion::GuestReady(witness))
    );
    let Observation::Stopped(Some(release)) = observation(&controller) else {
        panic!("expected a release receipt");
    };
    assert_eq!(release.disposition, ReleaseDisposition::Graceful);
    assert_eq!(release.evidence.boot(), start.boot);
    let record = load_record(&controller.lock().unwrap().db, VM).unwrap();
    assert_eq!(record.expires_ms, EXPIRES);
    assert!(!record.expiry_committed);
    let state = fixture.host();
    assert_eq!(state.stop_calls, [start.boot]);
    assert!(state.force_calls.is_empty());
    assert!(state.dispose_calls.is_empty());
    assert!(!state.storage_released);
}

#[tokio::test(start_paused = true)]
async fn close_reserves_time_for_force_reap_and_preserves_unconfirmed_custody() {
    for (force, confirmed) in [(Release::Both, true), (Release::TreeOnly, false)] {
        let (fixture, controller) = setup();
        let (start, _) = ready(&controller, 1).await;
        {
            let mut state = fixture.host();
            state.graceful = Release::Wait;
            state.force = force;
        }

        let deadline = Instant::now() + Duration::from_millis(100);
        let result = controller.close_within(deadline).await;
        assert!(Instant::now() < deadline);
        if confirmed {
            result.unwrap();
            let Observation::Stopped(Some(release)) = observation(&controller) else {
                panic!("expected force-reap evidence");
            };
            assert_eq!(release.disposition, ReleaseDisposition::Forced);
        } else {
            let error = result.unwrap_err();
            assert_eq!(
                error.downcast_ref::<SessionRefusal>(),
                Some(&SessionRefusal::UncertainCustody)
            );
            assert_eq!(
                observation(&controller),
                Observation::Quarantined(Some(start.boot))
            );
        }
        let state = fixture.host();
        assert_eq!(state.force_calls, [start.boot]);
        assert!(state.recover_calls.is_empty());
        assert!(state.dispose_calls.is_empty());
        assert!(!state.storage_released);
    }
}

#[tokio::test(start_paused = true)]
async fn close_timeout_waits_for_the_owned_job_and_does_not_run_recovery() {
    let (fixture, controller) = setup();
    fixture.host().reply = Reply::Wait;
    let start = submit(&controller, 1, Action::Start);
    wait_for(&fixture.progress, || fixture.host().pending_ack.is_some()).await;
    {
        let mut state = fixture.host();
        state.graceful = Release::Wait;
        state.force = Release::Wait;
    }
    let deadline = Instant::now() + Duration::from_millis(100);
    let error = controller.close_within(deadline).await.unwrap_err();
    assert_eq!(
        error.downcast_ref::<SessionRefusal>(),
        Some(&SessionRefusal::UncertainCustody)
    );
    idle(&controller).await;
    assert_eq!(
        completion(&controller, start),
        Some(Completion::StartFailed(None))
    );
    assert_eq!(
        observation(&controller),
        Observation::Quarantined(Some(start.boot))
    );
    assert!(fixture.host().dispose_calls.is_empty());
    assert!(fixture.host().recover_calls.is_empty());
}

#[tokio::test]
async fn close_within_stays_bounded_by_its_deadline_with_the_journal_mutex_held() {
    let (_fixture, controller) = setup();
    let (entered, waiting) = tokio::sync::oneshot::channel();
    let (release, held) = std::sync::mpsc::channel::<()>();
    let locked = Arc::clone(&controller);
    let holder = std::thread::spawn(move || {
        let _journal = locked.lock().unwrap();
        entered.send(()).unwrap();
        let _result = held.recv_timeout(Duration::from_secs(3));
    });
    waiting.await.unwrap();

    let deadline = Instant::now() + Duration::from_millis(50);
    let drain = controller.close_within(deadline);
    let refused = controller
        .submit(VM, request(1), Action::Start, NOW)
        .unwrap_err();
    let result = drain.await;
    let returned = Instant::now();
    let remained_locked = matches!(
        controller.state.try_lock(),
        Err(std::sync::TryLockError::WouldBlock)
    );
    drop(release);
    holder.join().unwrap();

    assert_eq!(refused.downcast_ref(), Some(&SessionRefusal::Closed));
    let error = result.unwrap_err();
    assert_eq!(
        error.downcast_ref(),
        Some(&SessionRefusal::UncertainCustody)
    );
    assert!(remained_locked);
    assert!(returned >= deadline && returned < deadline + Duration::from_millis(250));
}

#[tokio::test]
async fn close_deadline_bounds_sqlite_busy_wait_during_quiescence_check() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("busy.sqlite3");
    let controller = session(
        &FrameworkFixture::default(),
        Connection::open(&path).unwrap(),
    );
    controller.enroll(VM, EXPIRES).unwrap();
    let writer = Connection::open(path).unwrap();
    writer.execute_batch("BEGIN EXCLUSIVE;").unwrap();

    let deadline = Instant::now() + Duration::from_millis(30);
    let result = controller.close_within(deadline).await;
    let returned = Instant::now();
    writer.execute_batch("ROLLBACK;").unwrap();

    assert_eq!(
        result.unwrap_err().downcast_ref(),
        Some(&SessionRefusal::UncertainCustody)
    );
    assert!(returned >= deadline && returned < deadline + Duration::from_millis(150));
    controller
        .close_within(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn close_cancels_start_and_leaves_time_to_force_reap() {
    let (fixture, controller) = setup();
    fixture.host().reply = Reply::Wait;
    fixture.host().graceful = Release::Wait;
    let start = submit(&controller, 1, Action::Start);
    wait_for(&fixture.progress, || fixture.host().pending_ack.is_some()).await;

    let deadline = Instant::now() + Duration::from_millis(100);
    controller.close_within(deadline).await.unwrap();
    let Some(Completion::StartFailed(Some(receipt))) = completion(&controller, start) else {
        panic!("shutdown did not confirm release of the pending start");
    };
    assert_eq!(receipt.disposition, ReleaseDisposition::Forced);
    assert_eq!(receipt.evidence.boot(), start.boot);
    assert_eq!(
        observation(&controller),
        Observation::Stopped(Some(receipt))
    );
    let host = fixture.host();
    let (force_start, force_cutoff) = host.force_window.unwrap();
    assert!(host.graceful_cutoff.unwrap() <= force_start);
    assert!(force_start < force_cutoff);
    assert_eq!(force_cutoff, deadline);
    assert!(host.recover_calls.is_empty());
    assert!(host.dispose_calls.is_empty());
}

#[tokio::test(start_paused = true)]
async fn close_shortens_grace_already_in_progress_without_reissuing_stop() {
    let (fixture, controller) = setup();
    let (start, _) = ready(&controller, 1).await;
    fixture.host().graceful = Release::Wait;
    let stop = submit(&controller, 2, Action::Stop);
    wait_for(&fixture.progress, || !fixture.host().stop_calls.is_empty()).await;
    let deadline = Instant::now() + Duration::from_millis(100);
    assert!(fixture.host().graceful_cutoff.unwrap() > deadline);

    controller.close_within(deadline).await.unwrap();
    let Some(Completion::Stopped(receipt)) = completion(&controller, stop) else {
        panic!("in-flight stop did not confirm release before close");
    };
    assert_eq!(receipt.disposition, ReleaseDisposition::Forced);
    let host = fixture.host();
    assert_eq!(host.stop_calls, [start.boot]);
    let (force_start, force_cutoff) = host.force_window.unwrap();
    assert!(force_start < deadline);
    assert_eq!(force_cutoff, deadline);
}

#[tokio::test]
async fn close_reaps_start_while_another_writer_blocks_readiness() {
    close_during_blocked_readiness("BEGIN IMMEDIATE;").await;
}

#[tokio::test]
async fn close_reaps_start_while_a_reader_blocks_readiness_commit() {
    close_during_blocked_readiness("BEGIN DEFERRED;").await;
}

async fn close_during_blocked_readiness(begin: &str) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("blocked-ready.sqlite3");
    let fixture = FrameworkFixture::default();
    fixture.host().reply = Reply::Wait;
    fixture.host().graceful = Release::Wait;
    let controller = session(&fixture, Connection::open(&path).unwrap());
    controller.enroll(VM, EXPIRES).unwrap();
    let start = submit(&controller, 1, Action::Start);
    wait_for(&fixture.progress, || fixture.host().pending_ack.is_some()).await;

    let blocker = Connection::open(path).unwrap();
    blocker.execute_batch(begin).unwrap();
    assert_eq!(
        lookup(&blocker, VM, start.operation).unwrap(),
        Some((start, None))
    );
    fixture.allow_ack.notify_one();
    // The ready writer is the only controller job that can take this mutex.
    // Close after it enters the journal and blocks on the other connection.
    timeout(Duration::from_secs(1), async {
        while !matches!(
            controller.state.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        ) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(fixture.host().witnesses.len(), 1);

    let deadline = Instant::now() + Duration::from_millis(100);
    let error = controller.close_within(deadline).await.unwrap_err();
    assert_eq!(
        error.downcast_ref(),
        Some(&SessionRefusal::UncertainCustody)
    );
    {
        let host = fixture.host();
        assert_eq!(host.stop_calls, [start.boot]);
        assert_eq!(host.force_calls, [start.boot]);
        let (force_start, force_cutoff) = host.force_window.unwrap();
        assert!(force_start < deadline);
        assert_eq!(force_cutoff, deadline);
    }
    assert_eq!(
        lookup(&blocker, VM, start.operation).unwrap(),
        Some((start, None))
    );

    blocker.execute_batch("ROLLBACK;").unwrap();
    idle(&controller).await;
    let Some(Completion::StartFailed(Some(release))) = completion(&controller, start) else {
        panic!("cancelled Start must settle as failed even after the blocker releases SQLite");
    };
    assert_eq!(release.disposition, ReleaseDisposition::Forced);
    assert_eq!(release.evidence.boot(), start.boot);
    assert_eq!(
        observation(&controller),
        Observation::Stopped(Some(release))
    );
    assert!(fixture.host().dispose_calls.is_empty());
}
