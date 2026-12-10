mod launch_purposes;
mod lifecycle;
mod live_deadlines;
mod qmp_protocol;
mod ram_waiver;
mod reserves;

use super::*;

use std::{
    cell::{Cell, RefCell},
    io::Cursor,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
};

use tokio::io::AsyncWriteExt;

const BUDGET: Duration = Duration::from_secs(1);
const OBSERVATION_REMAINING: Duration = Duration::from_millis(10);

const JOB: NativeRefusal = NativeRefusal::JobUnverified;

const DISK: NativeRefusal = NativeRefusal::DiskCeilingUnverified;

const OPENS: NativeRefusal = NativeRefusal::PathCustodyUnverified;

const DISTRIBUTION: NativeRefusal = NativeRefusal::DistributionUnverified;

const GREETING: &str = r#"{"QMP":{"version":{"qemu":{"major":11,"minor":1,"micro":3},"package":""},"capabilities":[]}}"#;

const CAPABILITIES: &str = r#"{"return":{},"id":1}"#;

const PRELAUNCH: &str = r#"{"return":{"running":false,"status":"prelaunch"},"id":2}"#;

fn live() -> Live {
    Live {
        captured: Tick::now(),
        idle: true,
        active_cpus: 8,
        effective_cpus: 8,
        available_ram_bytes: 32 * GIB,
        ram_policy: ram_policy::RamPolicy::default(),
        whpx: true,
        limits: Limits {
            inner_caller_free_bytes: 70 * GIB,
            inner_total_free_bytes: 71 * GIB,
            inner_total_bytes: 99 * GIB,
            inner_extent_bytes: 99 * GIB,
            vhd_virtual_bytes: 100 * GIB,
            outer_caller_free_bytes: 60 * GIB,
            outer_total_free_bytes: 61 * GIB,
            backing_allocated_bytes: 100 * GIB + 8192,
            backing_length_bytes: 100 * GIB + 8192,
            disk_ceiling_bytes: DISK_CEILING,
            outer_floor_bytes: OUTER_FLOOR,
            disk_budget_bytes: 99 * GIB,
            empty_job_memory_limit_bytes: JOB_MEMORY_BYTES as u64,
            empty_job_cpu_rate: JOB_CPU_RATE,
        },
        outstanding_inner_bytes: 2 * GIB,
        outstanding_outer_bytes: 2 * GIB,
    }
}

const PEAK: JobEnvelope = JobEnvelope {
    job_memory_bytes: JOB_MEMORY_BYTES,
    job_cpu_rate: JOB_CPU_RATE,
    outside_ram_bytes: GIB,
    outside_cpu_rate: 250,
    inner_bytes: 1024 * 1024,
    outer_bytes: 1024 * 1024,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step {
    ProveContract,
    Claim,
    Create,
    InspectChild,
    Resume,
    VerifyOpens,
    VerifyWhpx,
    Stop,
    Reopen,
    Settle,
}

#[derive(Clone, Copy, Default)]
enum Stop {
    #[default]
    Confirmed,
    ChildAlive,
    SupervisorLost,
    WorkerAlive,
    Late,
}

struct DelayedGreeting {
    delay: Pin<Box<tokio::time::Sleep>>,
    replies: Cursor<Vec<u8>>,
}

impl AsyncRead for DelayedGreeting {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.delay.as_mut().poll(cx).is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut self.replies).poll_read(cx, buf)
    }
}

/// Deliver bytes in the same poll that crosses the sample deadline.
struct AdvancingGreeting {
    elapsed: Option<Duration>,
    replies: Cursor<Vec<u8>>,
}

impl AsyncRead for AdvancingGreeting {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(elapsed) = self.elapsed.take() {
            // Tokio 1.48 advances its paused clock before the first yield.
            let _ = std::pin::pin!(tokio::time::advance(elapsed)).poll(cx);
        }
        Pin::new(&mut self.replies).poll_read(cx, buffer)
    }
}

struct FakeWriter {
    written: Rc<RefCell<Vec<u8>>>,
    dispatch: Arc<DispatchGate>,
    late_at: Option<usize>,
    writes: usize,
    queued_lag: Option<Duration>,
}

impl AsyncWrite for FakeWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(lag) = self.queued_lag.take() {
            // The worker can be scheduled after the supervisor submits.
            let _ = std::pin::pin!(tokio::time::advance(lag)).poll(cx);
        }
        // The fixture's async deadlines and pipe-worker dispatch share the
        // same clock, including when Tokio advances it in a paused test.
        let now = Tick::now().into_std();
        *self.dispatch.test.clock.lock().unwrap() = Some(now);
        if !self.dispatch.begin_write() {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        let written =
            self.dispatch
                .write_pipe(&mut *self.written.borrow_mut(), bytes, &Shutdown::default());
        self.writes += 1;
        if self.late_at == Some(self.writes) {
            // The peer may already have replied. Set the worker clock past
            // the tracked window before recording the completion.
            *self.dispatch.test.clock.lock().unwrap() = Some(now + FRESHNESS);
        }
        self.dispatch.end_write(matches!(written, Ok(true)));
        Poll::Ready(written.and_then(|sent| {
            if sent {
                Ok(bytes.len())
            } else {
                Err(io::ErrorKind::TimedOut.into())
            }
        }))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

type LiveOverride = (usize, fn(&mut Live));

type FakeReader = Box<dyn AsyncRead + Unpin>;

struct ProofNotification {
    step: Step,
    receiver: RefCell<Option<tokio::sync::oneshot::Receiver<()>>>,
}

struct FakeSlot;

struct FakeOpens;

struct FakeRelease {
    stop: Stop,
    reopen: bool,
    late_reopen: bool,
    charge_retained: bool,
}

impl Default for FakeRelease {
    fn default() -> Self {
        Self {
            stop: Stop::Confirmed,
            reopen: true,
            late_reopen: false,
            charge_retained: false,
        }
    }
}

#[derive(Default)]
struct FakeQmp {
    query_accelerator: bool,
    cancel_on_resume: bool,
    capture_refusal: bool,
}

#[derive(Default)]
struct FakeNetwork {
    report: Cell<Option<WitnessReport>>,
    post_controls_ok: bool,
}

struct Fake {
    network: FakeNetwork,
    qmp: FakeQmp,
    release: FakeRelease,
    cancel: Shutdown,
    steps: RefCell<Vec<Step>>,
    written: Rc<RefCell<Vec<u8>>>,
    replies: Option<String>,
    reader_override: RefCell<Option<FakeReader>>,
    greeting_delay: Option<Duration>,
    peer_hold: RefCell<Option<tokio::io::DuplexStream>>,
    dispatch: RefCell<Option<Arc<DispatchGate>>>,
    fail: Option<(Step, NativeRefusal)>,
    live_override: Option<LiveOverride>,
    expiring_sample: Option<usize>,
    qualifier_in_job: bool,
    child_live: Cell<bool>,
    live_calls: Cell<usize>,
    late_write_at: Option<usize>,
    pre_stop_exit: Option<u32>,
    child_exit_at: Option<PausedLivenessGate>,
    queued_write_lag: Option<Duration>,
    pre_resume_lag: Option<Duration>,
    stall_at: Option<Step>,
    slow_at: Option<Step>,
    proof_workspace_at: Option<Step>,
    proof_notification: Option<ProofNotification>,
    proof_workspace_held: Cell<bool>,
    owner_active_at: Option<Step>,
    owner_active: Cell<bool>,
    channel_override: RefCell<Option<FakeReader>>,
    channel_fail: Option<NativeRefusal>,
    opened_channels: RefCell<Vec<String>>,
    armed_fault: Cell<Option<ControlledFault>>,
    suppress_fault_denial: bool,
    fault_refusal_override: Option<NativeRefusal>,
    stop_done: Cell<Option<StopProtocol>>,
    clean_exit: bool,
    completed_phases: Cell<PausedCompleted>,
}

impl Default for Fake {
    fn default() -> Self {
        Self {
            network: FakeNetwork::default(),
            qmp: FakeQmp::default(),
            release: FakeRelease::default(),
            cancel: Shutdown::default(),
            steps: RefCell::default(),
            written: Rc::default(),
            replies: Some(format!("{GREETING}\n{CAPABILITIES}\n{PRELAUNCH}\n")),
            reader_override: RefCell::default(),
            greeting_delay: None,
            peer_hold: RefCell::default(),
            dispatch: RefCell::default(),
            fail: None,
            live_override: None,
            expiring_sample: None,
            qualifier_in_job: false,
            child_live: Cell::default(),
            live_calls: Cell::default(),
            late_write_at: None,
            pre_stop_exit: None,
            child_exit_at: None,
            queued_write_lag: None,
            pre_resume_lag: None,
            stall_at: None,
            slow_at: None,
            proof_workspace_at: None,
            proof_notification: None,
            proof_workspace_held: Cell::default(),
            owner_active_at: None,
            owner_active: Cell::default(),
            channel_override: RefCell::default(),
            channel_fail: None,
            opened_channels: RefCell::default(),
            armed_fault: Cell::default(),
            suppress_fault_denial: false,
            fault_refusal_override: None,
            stop_done: Cell::default(),
            clean_exit: false,
            completed_phases: Cell::default(),
        }
    }
}

impl Fake {
    fn step(&self, step: Step) -> Result<(), NativeRefusal> {
        self.steps.borrow_mut().push(step);
        if self.owner_active_at == Some(step) {
            self.owner_active.set(true);
        }
        if let Some((when, failure)) = self.fail
            && when == step
        {
            return Err(failure);
        }
        Ok(())
    }

    fn steps(&self) -> Vec<Step> {
        self.steps.borrow().clone()
    }

    async fn checkpoint(&self, step: Step) {
        if self.stall_at == Some(step) {
            std::future::pending::<()>().await;
        }
        if self.slow_at == Some(step) {
            tokio::time::sleep(BUDGET * 2).await;
        }
        if self.proof_workspace_at == Some(step) {
            self.proof_workspace_held.set(true);
            tokio::time::sleep(PRESSURE_INTERVAL).await;
            self.proof_workspace_held.set(false);
        }
        if let Some(notification) = &self.proof_notification
            && notification.step == step
        {
            self.proof_workspace_held.set(true);
            let receiver = notification.receiver.borrow_mut().take().unwrap();
            receiver.await.unwrap();
            self.proof_workspace_held.set(false);
        }
    }

    async fn run(&mut self) -> TrialResult {
        Box::pin(self.run_for(BUDGET)).await
    }

    async fn run_for(&mut self, budget: Duration) -> TrialResult {
        Box::pin(self.run_purpose(LaunchPurpose::Paused, budget)).await
    }

    async fn run_purpose(&mut self, purpose: LaunchPurpose<'_>, budget: Duration) -> TrialResult {
        let paths = fixture_paths();
        let plan = fixture_plan(&paths, purpose);
        let cancel = self.cancel.clone();
        Box::pin(run(self, &plan, &cancel, Tick::now() + budget, BUDGET)).await
    }
}

fn fixture_paths() -> [LocalPath; 3] {
    [
        r"X:\fixture\qemu-system-x86_64.exe",
        r"X:\fixture\share",
        r"X:\fixture\share\bios-256k.bin",
    ]
    .map(|path| LocalPath::parse(path).unwrap())
}

fn fixture_plan<'a>(paths: &'a [LocalPath; 3], purpose: LaunchPurpose<'a>) -> PausedPlan<'a> {
    let [image, data, bios] = paths;
    PausedPlan {
        image,
        data,
        bios,
        purpose,
    }
}

impl Host for Fake {
    type Opens = FakeOpens;
    type Slot = FakeSlot;
    type Reader = FakeReader;
    type Writer = FakeWriter;
    type Channel = FakeReader;

    fn open_contract(
        &mut self,
        _: &PausedPlan<'_>,
    ) -> Result<(FakeOpens, JobEnvelope), NativeRefusal> {
        self.step(Step::ProveContract)?;
        Ok((FakeOpens, PEAK))
    }

    fn live(&self, _: JobEnvelope, step: ReserveStep) -> Result<Live, Failure> {
        let mut observation = live();
        if self.qualifier_in_job {
            observation.effective_cpus =
                native::check_cpu_scope(|| Some(true), || 1, || Some(0xff))
                    .map_err(|failure| Failure::reserve(step, failure))?;
        }
        if self.expiring_sample == Some(self.live_calls.get()) {
            observation.captured -= FRESHNESS.checked_sub(OBSERVATION_REMAINING).unwrap();
        }
        if let Some(dispatch) = &*self.dispatch.borrow() {
            *dispatch.test.clock.lock().unwrap() = Some(observation.captured.into_std());
        }
        if let Some((at, mutate)) = self.live_override
            && self.live_calls.get() == at
        {
            mutate(&mut observation);
        }
        self.live_calls.set(self.live_calls.get() + 1);
        if self.owner_active.get() {
            observation.idle = false;
        }
        if self.proof_workspace_held.get() {
            observation.available_ram_bytes = RAM_RESERVE;
        }
        if let Some(fault) = self.armed_fault.take()
            && !self.suppress_fault_denial
        {
            if let Some(reason) = self.fault_refusal_override {
                return Err(reason.into());
            }
            match fault {
                ControlledFault::WtsAmbiguity => {
                    return Err(NativeRefusal::OwnerActivityUnverified.into());
                }
                ControlledFault::CpuReserve => observation.effective_cpus = 1,
                ControlledFault::RamReserve => observation.available_ram_bytes = RAM_RESERVE,
                ControlledFault::DiskReserve => observation.limits.inner_caller_free_bytes = 0,
            }
        }
        Ok(observation)
    }

    fn claim(&mut self, _: &Live, _: JobEnvelope) -> Result<FakeSlot, NativeRefusal> {
        self.step(Step::Claim)?;
        assert!(!self.release.charge_retained);
        self.release.charge_retained = true;
        Ok(FakeSlot)
    }

    async fn confirm_claim(&self, _: &FakeSlot) -> Result<(), NativeRefusal> {
        self.checkpoint(Step::Claim).await;
        Ok(())
    }

    async fn create_suspended(
        &self,
        _: &FakeSlot,
        plan: &PausedPlan<'_>,
        _: &FakeOpens,
    ) -> Result<(), Failure> {
        assert!(self.release.charge_retained);
        assert_eq!(plan.image.as_str(), r"X:\fixture\qemu-system-x86_64.exe");
        if matches!(plan.purpose, LaunchPurpose::Paused) {
            assert_eq!(
                plan.args(),
                [
                    "-no-user-config",
                    "-nodefaults",
                    "-display",
                    "none",
                    "-serial",
                    "none",
                    "-monitor",
                    "none",
                    "-nic",
                    "none",
                    "-accel",
                    "whpx",
                    "-machine",
                    "pc-q35-11.1",
                    "-smp",
                    "1",
                    "-m",
                    "256M",
                    "-L",
                    r"X:\fixture\share",
                    "-bios",
                    r"X:\fixture\share\bios-256k.bin",
                    "-S",
                    "-chardev",
                    "stdio,id=arxqmp,signal=off",
                    "-mon",
                    "chardev=arxqmp,mode=control",
                ]
            );
        }
        self.step(Step::Create)?;
        self.child_live.set(true);
        self.checkpoint(Step::Create).await;
        Ok(())
    }

    async fn verify_child(
        &self,
        _: &FakeSlot,
        _: JobEnvelope,
    ) -> Result<Pipes<Self::Reader, Self::Writer>, Failure> {
        self.step(Step::InspectChild)?;
        self.checkpoint(Step::InspectChild).await;
        let stdout: Self::Reader = if let Some(reader) = self.reader_override.borrow_mut().take() {
            reader
        } else if let Some(replies) = &self.replies {
            let replies = Cursor::new(replies.as_bytes().to_vec());
            if let Some(delay) = self.greeting_delay {
                Box::new(DelayedGreeting {
                    delay: Box::pin(tokio::time::sleep(delay)),
                    replies,
                })
            } else {
                Box::new(replies)
            }
        } else {
            let (read, write) = tokio::io::duplex(64);
            *self.peer_hold.borrow_mut() = Some(write);
            Box::new(read)
        };
        let dispatch = Arc::new(DispatchGate::default());
        *self.dispatch.borrow_mut() = Some(dispatch.clone());
        let stdin = FakeWriter {
            written: self.written.clone(),
            dispatch: dispatch.clone(),
            late_at: self.late_write_at,
            writes: 0,
            queued_lag: self.queued_write_lag,
        };
        Ok(Pipes {
            stdout,
            stdin,
            dispatch,
        })
    }

    fn resume(&self, _: &FakeSlot) -> impl Future<Output = Result<(), NativeRefusal>> {
        if let Some(lag) = self.pre_resume_lag {
            // Simulate preemption after sampling and before the first resume
            // poll. The resume effect itself remains inside that future.
            let mut cx = Context::from_waker(std::task::Waker::noop());
            let _ = std::pin::pin!(tokio::time::advance(lag)).poll(&mut cx);
            self.owner_active.set(true);
        }
        async move {
            self.step(Step::Resume)?;
            self.checkpoint(Step::Resume).await;
            if self.qmp.cancel_on_resume {
                self.cancel.cancel();
            }
            Ok(())
        }
    }

    async fn verify_opens(&self, _: &FakeSlot, _: &FakeOpens) -> Result<(), NativeRefusal> {
        self.step(Step::VerifyOpens)?;
        self.checkpoint(Step::VerifyOpens).await;
        Ok(())
    }

    async fn verify_whpx(
        &self,
        _: &FakeSlot,
        query: impl Future<Output = Result<(), Failure>>,
    ) -> Result<(), Failure> {
        self.step(Step::VerifyWhpx)?;
        self.checkpoint(Step::VerifyWhpx).await;
        if !self.qmp.query_accelerator {
            return Ok(());
        }
        // The held child exits after its prelaunch status, or after the
        // accelerator reply and dispatch confirmation. The production gates
        // observe that through the same helper the native adapter uses.
        let exited =
            Cell::new(self.child_exit_at == Some(PausedLivenessGate::BeforeAcceleratorQuery));
        between_liveness_gates(|| if exited.get() { Err(JOB) } else { Ok(()) }, async {
            query.await?;
            if self.child_exit_at == Some(PausedLivenessGate::AfterAcceleratorConfirmation) {
                exited.set(true);
            }
            Ok(())
        })
        .await
    }

    async fn open_channel(
        &self,
        _: &FakeSlot,
        name: &SerialName,
        _: &Shutdown,
        _: Tick,
    ) -> Result<Self::Channel, NativeRefusal> {
        self.opened_channels
            .borrow_mut()
            .push(name.basename().to_owned());
        if let Some(reason) = self.channel_fail {
            return Err(reason);
        }
        Ok(self
            .channel_override
            .borrow_mut()
            .take()
            .unwrap_or_else(|| Box::new(tokio::io::empty())))
    }

    fn mark_phase_complete(&self, _: &FakeSlot, phase: PausedPhase) {
        let mut done = self.completed_phases.get();
        match phase {
            PausedPhase::SuspendedChild => done.suspended_child = true,
            PausedPhase::Prelaunch => done.prelaunch = true,
            PausedPhase::BundleInventory => done.bundle_inventory = true,
        }
        self.completed_phases.set(done);
    }

    fn mark_stop_protocol_done(&self, _: &FakeSlot, protocol: StopProtocol) {
        self.stop_done.set(Some(protocol));
    }

    fn record_network_report(&self, _: &FakeSlot, report: WitnessReport) {
        self.network.report.set(Some(report));
    }

    async fn network_post_controls(&self, _: &NetworkBoot<'_>) -> bool {
        assert!(self.network.report.get().is_some());
        self.network.post_controls_ok
    }

    fn completed_stop_protocol(&self, _: &FakeSlot) -> Option<StopProtocol> {
        self.stop_done.get()
    }

    fn arm_fault(&self, _: &FakeSlot, fault: ControlledFault) -> Result<(), NativeRefusal> {
        self.armed_fault.set(Some(fault));
        Ok(())
    }

    fn lose_supervisor(&self, _: &FakeSlot) -> Result<(), NativeRefusal> {
        Ok(())
    }

    fn refusal_snapshot(&self, _: &FakeSlot) -> Option<PausedSnapshot> {
        assert!(!self.steps().contains(&Step::Stop));
        self.qmp.capture_refusal.then(|| PausedSnapshot {
            child: self.pre_stop_exit.map_or(PausedChildState::Live, |status| {
                PausedChildState::Exited {
                    status: Some(status),
                }
            }),
            dispatch: self
                .dispatch
                .borrow()
                .as_ref()
                .map(|gate| dispatch_state(gate.current())),
        })
    }

    fn request_stop(&mut self, _: &FakeSlot) {
        self.steps.borrow_mut().push(Step::Stop);
        self.proof_workspace_held.set(false);
    }

    async fn observe_stop(&mut self, _: &FakeSlot, deadline: Tick) -> StopEvidence {
        assert!(self.steps().ends_with(&[Step::Stop]));
        self.checkpoint(Step::Stop).await;
        if matches!(self.release.stop, Stop::Late) {
            tokio::time::sleep_until(deadline).await;
        }
        if !matches!(self.release.stop, Stop::ChildAlive | Stop::Late) {
            self.child_live.set(false);
        }
        StopEvidence {
            guest_shutdown: self.stop_done.get() == Some(StopProtocol::QmpPowerdown),
            clean_process_exit: self.clean_exit,
            process_exited: !matches!(self.release.stop, Stop::ChildAlive),
            // Supervisor loss can provide a signaled wait-only process
            // handle. It cannot alone establish the whole Job was empty.
            job_empty: !matches!(self.release.stop, Stop::SupervisorLost),
            workers_joined: !matches!(self.release.stop, Stop::WorkerAlive),
            ..StopEvidence::default()
        }
    }

    async fn reopen(&mut self, _: &FakeSlot, deadline: Tick) -> bool {
        self.steps.borrow_mut().push(Step::Reopen);
        self.checkpoint(Step::Reopen).await;
        if self.release.late_reopen {
            tokio::time::sleep_until(deadline).await;
        }
        self.release.reopen
    }

    fn settle(&mut self, _: FakeSlot, disposition: StopDisposition) -> StopDisposition {
        self.steps.borrow_mut().push(Step::Settle);
        self.release.charge_retained = disposition == StopDisposition::ChargedQuarantine;
        disposition
    }
}

#[tokio::test]
async fn peer_remote_error_text_never_reaches_the_serialized_record() {
    use super::super::{DiagnosticFile, sink::tests::publish_blocked_row};
    use crate::vm::qualification_record::{self as records, PausedFailure, Stage, StageResult};

    const CLASS: &str = "ArxCanaryClass7f3e";
    const DESC: &str = "arx-canary-desc X:/private-qmp-peer S-1-5-21-424242";
    let (client, mut peer) = tokio::io::duplex(4096);
    peer.write_all(
        format!(
            "{GREETING}\n{{\"error\":{{\"class\":\"{CLASS}\",\"desc\":\"{DESC}\"}},\"id\":1}}\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    drop(peer);
    let mut host = Fake {
        reader_override: RefCell::new(Some(Box::new(client))),
        qmp: FakeQmp {
            capture_refusal: true,
            ..FakeQmp::default()
        },
        ..Fake::default()
    };
    let result = Box::pin(host.run()).await;
    let detail = PausedCheck::QmpChannel {
        step: PausedQmpStep::Capabilities,
        error: ChannelError::Remote,
    };
    assert_eq!(result.paused, Err(Failure::Paused(detail)));
    // The qualifier binary projects a paused verdict onto this row shape.
    let PausedVerdict::PausedRefused(failure) = native::paused_verdict(result.paused) else {
        panic!("paused refusal expected");
    };
    let row = StageResult::PausedRefusalV1(PausedFailure {
        failure,
        snapshot: result.snapshot,
    });
    let wire = serde_json::to_string(&row).unwrap();
    let root = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
    // The held writer also refuses any row carrying a claimed canary.
    let bytes = publish_blocked_row(
        root.path(),
        DiagnosticFile::WhpxQmpEndpoint,
        "qemu_prelaunch_pause",
        &wire,
        &[CLASS, DESC],
    )
    .unwrap();
    let text = String::from_utf8(bytes.clone()).unwrap();
    for canary in [CLASS, DESC, "arx-canary", "private-qmp-peer", "S-1-5-21"] {
        assert!(!text.contains(canary), "peer text reached the record");
    }
    let rows: Vec<records::Record> = records::decode(&bytes).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].stage, Stage::QemuPrelaunchPause);
    assert_eq!(rows[0].result, row);
}

const REQUIRED_RAM: u64 = 19 * GIB;

fn ram_refusal(step: ReserveStep, available_bytes: u64) -> Failure {
    Failure::reserve(
        step,
        ReserveCheck::AvailableRam {
            available_bytes,
            required_bytes: REQUIRED_RAM,
        },
    )
}

#[tokio::test(start_paused = true)]
async fn supervisor_loss_collector_requires_the_independent_observations() {
    use super::native::{LossSignals, collect_supervisor_loss};

    let paths = fixture_paths();
    let plan = fixture_plan(&paths, LaunchPurpose::SupervisorLoss);
    for (exited, empty, reopen) in [
        (true, true, true),
        (true, false, true),
        (false, true, true),
        (false, false, true),
        (true, true, false),
    ] {
        let mut host = Fake {
            replies: Some(format!(
                "{GREETING}\n{CAPABILITIES}\n{PRELAUNCH}\n\
                 {{\"return\":{{\"running\":false,\"status\":\"prelaunch\"}},\"id\":3}}\n\
                 {{\"return\":{{}},\"id\":4}}\n\
                 {{\"return\":{{\"running\":true,\"status\":\"running\"}},\"id\":5}}\n"
            )),
            release: FakeRelease {
                reopen,
                ..FakeRelease::default()
            },
            ..Fake::default()
        };
        let result = Box::pin(collect_supervisor_loss(
            &mut host,
            &plan,
            &Shutdown::default(),
            Tick::now() + BUDGET,
            BUDGET,
            // Intentionally independent from the stop receipt. A regression
            // in either producer cannot turn a lone signal into a pass.
            |_| {
                Some(LossSignals {
                    child_exited: exited,
                    job_empty_notified: empty,
                })
            },
        ))
        .await;
        let complete = exited && empty && reopen;
        assert_eq!(result.accepted, complete);
        assert_eq!(result.inconclusive, !complete);
        assert_eq!(result.refusal, None);
        assert_eq!(result.child_exited, exited);
        assert_eq!(result.job_empty_notified, empty);
        assert_eq!(host.release.charge_retained, !reopen);
    }
}

#[tokio::test(start_paused = true)]
async fn controlled_fault_collector_requires_its_exact_refusal_and_verified_reopen() {
    use super::native::collect_controlled_fault;
    use crate::vm::qualification_record::FaultRecord;

    let paths = fixture_paths();
    let fault = ControlledFault::CpuReserve;
    let plan = fixture_plan(&paths, LaunchPurpose::ControlledFault(fault));
    let sample = FaultRecord {
        fault,
        sampled_ms: 10,
        settled_ms: 0,
        console_idle: true,
        effective_cpus: 8,
        available_ram_bytes: 32 * GIB,
        inner_free_bytes: 20 * GIB,
        outer_free_bytes: 30 * GIB,
    };
    for (wrong_refusal, reopen, suppress_denial) in [
        (None, true, false),
        (Some(NativeRefusal::JobUnverified), true, false),
        (None, false, false),
        (None, true, true),
    ] {
        let mut host = Fake {
            fault_refusal_override: wrong_refusal,
            suppress_fault_denial: suppress_denial,
            release: FakeRelease {
                reopen,
                ..FakeRelease::default()
            },
            ..Fake::default()
        };
        let sampled = Cell::new(false);
        let (result, observation) = Box::pin(collect_controlled_fault(
            &mut host,
            &plan,
            &Shutdown::default(),
            Tick::now() + BUDGET,
            BUDGET,
            |_| {
                sampled.set(true);
                Some(sample)
            },
        ))
        .await;
        let accepted = wrong_refusal.is_none() && reopen && !suppress_denial;
        assert_eq!(observation, accepted.then_some(sample));
        assert_eq!(sampled.get(), accepted);
        assert_eq!(host.release.charge_retained, !reopen);
        if let Some(reason) = wrong_refusal {
            assert_eq!(result.paused, Err(Failure::Refused(reason)));
            assert_eq!(result.release, StopDisposition::DirtyRelease);
        }
    }
}

async fn assert_network_nonce_report_and_powerdown(
    source: &super::super::test::NetworkInputs,
    seed: &PathPin,
    code: &LocalPath,
    vars: &LocalPath,
    console: &SerialName,
    nonce: [u8; 16],
) {
    use tokio::io::AsyncWriteExt;
    for post_ok in [true, false] {
        let (ch_read, mut ch_write) = tokio::io::duplex(64);
        let mut host = Fake {
            replies: Some(format!(
                "{GREETING}\n{CAPABILITIES}\n{PRELAUNCH}\n\
                 {{\"return\":{{\"running\":false,\"status\":\"prelaunch\"}},\"id\":3}}\n\
                 {{\"return\":{{}},\"id\":4}}\n\
                 {{\"return\":{{\"running\":true,\"status\":\"running\"}},\"id\":5}}\n\
                 {{\"return\":{{}},\"id\":6}}\n\
                 {{\"event\":\"SHUTDOWN\",\"data\":{{\"guest\":true,\"reason\":\"guest-shutdown\"}}}}\n"
            )),
            channel_override: RefCell::new(Some(Box::new(ch_read))),
            network: FakeNetwork {
                post_controls_ok: post_ok,
                ..FakeNetwork::default()
            },
            clean_exit: true,
            ..Fake::default()
        };
        let (result, ()) = tokio::join!(
            host.run_purpose(
                LaunchPurpose::Network(NetworkBoot {
                    source,
                    seed,
                    code,
                    vars,
                    console,
                    nonce,
                }),
                BUDGET,
            ),
            async {
                tokio::time::sleep(PRELAUNCH_QUIET_WINDOW + Duration::from_millis(10)).await;
                let frame = format!("ARXNET3 {} 1111 1 TLTSLSSS\n", hex::encode(nonce));
                ch_write.write_all(frame.as_bytes()).await.unwrap();
            }
        );
        let report = host.network.report.get().unwrap();
        assert_eq!(report.validated_attempts, 8);
        assert!(report.gateway_reachable);
        let written = host.written.borrow();
        assert_eq!(
            String::from_utf8_lossy(&written).contains("\"execute\":\"system_powerdown\""),
            post_ok,
        );
        if post_ok {
            assert_eq!(result.paused, Ok(()));
            assert_eq!(result.release, StopDisposition::CleanRelease);
        } else {
            assert_eq!(
                result.paused,
                Err(Failure::Refused(NativeRefusal::NetworkFenceUnverified))
            );
            assert_eq!(result.release, StopDisposition::DirtyRelease);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn network_purpose_verifies_zero_hostfwd_channel_and_clean_powerdown_path() {
    use tokio::io::AsyncWriteExt;

    let temp = tempfile::tempdir().unwrap();
    let make_pin = |name: &str, bytes: &[u8]| {
        let p = temp.path().join(name);
        std::fs::write(&p, bytes).unwrap();
        let lp = LocalPath::parse(p.to_str().unwrap()).unwrap();
        let mut pin = PathPin::open(&lp, false, false).unwrap();
        pin.verify_content(
            ArtifactPin {
                size: bytes.len() as u64,
                sha256: crate::vm::qualification_record::digest(bytes),
            },
            1024,
        )
        .unwrap();
        pin
    };
    let source = super::super::test::NetworkInputs {
        media: [
            make_pin("iso.iso", b"iso"),
            make_pin("vmlinuz", b"kernel"),
            make_pin("initrd", b"initrd"),
        ],
        witnesses: serde_json::from_str(
            r#"{"ipv4":"192.0.2.10","ipv6":"2001:db8::1","dns":"192.0.2.10"}"#,
        )
        .unwrap(),
        projection: [7; 32],
    };
    let seed = make_pin("cidata.iso", b"cidata");
    let lat = |text| LocalPath::parse(text).unwrap();
    let code = lat(r"X:\fixture\share\edk2-x86_64-code.fd");
    let vars = lat(r"X:\fixture\share\edk2-i386-vars.fd");
    let console = SerialName::generate().unwrap();
    let nonce = [0x42; 16];

    let plan = PausedPlan {
        image: &lat(r"X:\fixture\qemu-system-x86_64.exe"),
        data: &lat(r"X:\fixture\share"),
        bios: &lat(r"X:\fixture\share\bios-256k.bin"),
        purpose: LaunchPurpose::Network(NetworkBoot {
            source: &source,
            seed: &seed,
            code: &code,
            vars: &vars,
            console: &console,
            nonce,
        }),
    };
    assert_eq!(plan.verify_network_isolation(), Ok(()));
    assert_eq!(plan.purpose.envelope(), JobEnvelope::NETWORK_LIVE);
    assert_eq!(plan.purpose.stop_protocol(), StopProtocol::QmpPowerdown);
    assert_eq!(
        plan.purpose.channel().map(SerialName::basename),
        Some(console.basename())
    );
    let args = plan.args();
    assert!(args.iter().any(|a| a == crate::vm::qemu_args::NETWORK));
    assert!(args.iter().all(|a| !a.contains("hostfwd=")));
    assert!(args.iter().any(|a| a.contains(console.basename())));

    let (ch_read, mut ch_write) = tokio::io::duplex(64);
    let mut host = Fake {
        replies: Some(format!("{GREETING}\n{CAPABILITIES}\n{PRELAUNCH}\n")),
        channel_override: RefCell::new(Some(Box::new(ch_read))),
        ..Fake::default()
    };
    let (res, ()) = tokio::join!(
        host.run_purpose(
            LaunchPurpose::Network(NetworkBoot {
                source: &source,
                seed: &seed,
                code: &code,
                vars: &vars,
                console: &console,
                nonce,
            }),
            BUDGET,
        ),
        async {
            let _ = ch_write.write_all(b"X").await;
        }
    );
    assert_eq!(
        res.paused,
        Err(Failure::Refused(NativeRefusal::GuestEndpointUnverified))
    );
    assert_eq!(
        host.opened_channels.borrow().as_slice(),
        [console.basename()]
    );
    assert_eq!(host.network.report.get(), None);

    assert_network_nonce_report_and_powerdown(&source, &seed, &code, &vars, &console, nonce).await;
}
