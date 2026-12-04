struct JobWatch(OwnedHandle);

const JOB_KEY: usize = 1;

impl JobWatch {
    fn attach(job: &Job) -> io::Result<Self> {
        use windows_sys::Win32::System::IO::CreateIoCompletionPort;
        let port = unsafe {
            owned(CreateIoCompletionPort(
                INVALID_HANDLE_VALUE,
                null_mut(),
                0,
                1,
            ))
        }?;
        let association = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
            CompletionKey: JOB_KEY as *mut _,
            CompletionPort: port.as_raw_handle(),
        };
        succeeded(unsafe {
            SetInformationJobObject(
                job.0.as_raw_handle(),
                JobObjectAssociateCompletionPortInformation,
                std::ptr::from_ref(&association).cast(),
                u32::try_from(size_of_val(&association)).expect("size fits in u32"),
            )
        })?;
        Ok(Self(port))
    }

    fn next(&self) -> io::Result<Option<(u32, usize)>> {
        use windows_sys::Win32::System::IO::GetQueuedCompletionStatus;
        let (mut message, mut key, mut pid) = (0, 0, null_mut());
        let ok = unsafe {
            GetQueuedCompletionStatus(
                self.0.as_raw_handle(),
                &raw mut message,
                &raw mut key,
                &raw mut pid,
                0,
            )
        };
        if ok == 0 {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(WAIT_TIMEOUT.cast_signed()) && pid.is_null() {
                Ok(None)
            } else {
                Err(error)
            };
        }
        if key != JOB_KEY {
            return Err(io::Error::other("unexpected Job completion source"));
        }
        Ok(Some((message, pid as usize)))
    }

    /// Wait for BOTH the held child process handle to be signaled AND an
    /// attributable `JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO` on our private IOCP.
    /// Returns `(child_exited, job_empty_notified)`.
    async fn empty_after_loss(
        &self,
        process: &OwnedHandle,
        pid: u32,
        deadline: Tick,
    ) -> io::Result<(bool, bool)> {
        use windows_sys::Win32::System::SystemServices::{
            JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS, JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO,
            JOB_OBJECT_MSG_EXIT_PROCESS,
        };
        let mut empty = false;
        let mut exited = false;
        for _ in 0..512 {
            if Tick::now() >= deadline {
                break;
            }
            match self.next()? {
                Some((JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO, 0)) if !empty => empty = true,
                Some((
                    JOB_OBJECT_MSG_EXIT_PROCESS | JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS,
                    observed,
                )) if observed == pid as usize => {}
                Some(_) => return Err(io::Error::other("unexpected Job loss notice")),
                None => {
                    tokio::time::sleep_until(deadline.min(Tick::now() + Duration::from_millis(10)))
                        .await;
                }
            }
            exited |= wait(process, 0)?;
            if empty && exited {
                return Ok((true, true));
            }
        }
        Ok((exited, empty))
    }
}

struct Prepared<'a> {
    host: Windows<'a>,
    image: LocalPath,
    data: LocalPath,
    bios: LocalPath,
}

impl<'a> Prepared<'a> {
    fn new(baseline: &'a Baseline) -> Result<Self, NativeRefusal> {
        let held = &baseline.held;
        let reason = NativeRefusal::DistributionUnverified;
        require_paused(held.paused || held.full_test)?;
        let bundle = held.bundle.as_ref().ok_or(reason)?;
        let limits = match &baseline.observations.limits {
            Taken::Observed(limits) => &limits.result,
            Taken::Refused { reason, .. } => return Err(*reason),
        };
        if let Taken::Refused { reason, .. } = &baseline.observations.host {
            return Err(*reason);
        }
        let reason = NativeRefusal::PathCustodyUnverified;
        let cwd = held.trial.path.join(CWD).map_err(|_| reason)?;
        let cwd = super::super::capacity::walk(
            &super::super::capacity::MountManager,
            &held.volumes[0],
            &cwd,
            true,
            false,
        )?;
        let bundle_root = &bundle.root.path;
        let image = bundle_root.join(IMAGE).map_err(|_| reason)?;
        let data = bundle_root.join("share").map_err(|_| reason)?;
        let bios = data.join(FIRMWARE).map_err(|_| reason)?;
        Ok(Self {
            host: Windows {
                baseline,
                bundle,
                limits,
                cwd,
                completed: Cell::new(PausedCompleted::default()),
                armed_fault: Cell::new(None),
                fault_sample: Cell::new(None),
                prelaunch_quiet: Cell::new(false),
                sec_marker_verified: Cell::new(false),
                network_report: Cell::new(None),
                post_controls: Cell::new(false),
                stop_done: Cell::new(None),
                loss_signals: Cell::new(None),
            },
            image,
            data,
            bios,
        })
    }
}

struct Windows<'a> {
    baseline: &'a Baseline,
    bundle: &'a inventory::Bundle,
    limits: &'a Limits,
    cwd: PathPin,
    completed: Cell<PausedCompleted>,
    armed_fault: Cell<Option<ControlledFault>>,
    fault_sample: Cell<Option<FaultRecord>>,
    prelaunch_quiet: Cell<bool>,
    sec_marker_verified: Cell<bool>,
    network_report: Cell<Option<WitnessReport>>,
    post_controls: Cell<bool>,
    stop_done: Cell<Option<StopProtocol>>,
    loss_signals: Cell<Option<LossSignals>>,
}

struct Opens<'a> {
    bundle: &'a inventory::Bundle,
    image: FileIdentity,
    envelope: JobEnvelope,
    /// Media pins (ISO, kernel, initrd, seed) rechecked at create and after prelaunch.
    media: Vec<(LocalPath, FileIdentity, u64)>,
}

struct Slot {
    charge: File,
    state: RefCell<ChildState>,
}

#[derive(Default)]
struct ChildState {
    child: Option<Rc<Child>>,
    stop_done: Option<StopProtocol>,
    watch: Option<JobWatch>,
    lost: Option<(OwnedHandle, u32, Option<desktop::LaunchDesktop>)>,
    unconfirmed: Option<(Job, PartialChild)>,
    parent: Option<Stdio>,
    workers: Option<WorkerSet>,
    dispatch: Option<Arc<DispatchGate>>,
    uncertain: bool,
}

struct LaunchGate<'a> {
    cwd: &'a PathPin,
    owner: PSID,
}

impl LaunchGate<'_> {
    fn validate_search_and_bundle(
        &self,
        bundle: &inventory::Bundle,
        safe_search: bool,
    ) -> Result<(), NativeRefusal> {
        inventory::validate_launch_namespace(bundle, self.cwd, self.owner, safe_search)
    }

    fn verify_opens(
        &self,
        bundle: &inventory::Bundle,
        safe_search: bool,
        verify_live: impl FnOnce() -> Result<(), NativeRefusal>,
    ) -> Result<(), NativeRefusal> {
        verify_live()?;
        self.validate_search_and_bundle(bundle, safe_search)
    }
}

impl Windows<'_> {
    fn confirm_claim_for_seed(
        &self,
        slot: &Slot,
        envelope: JobEnvelope,
    ) -> Result<(), NativeRefusal> {
        if slot.state.borrow().uncertain {
            return Err(NativeRefusal::DiskCeilingUnverified);
        }
        let step = ReserveStep::Monitoring;
        let live = self.live(envelope, step).map_err(|error| {
            error
                .native_refusal()
                .unwrap_or(NativeRefusal::ReservesUnverified)
        })?;
        live.check(envelope, Tick::now(), step)
            .map_err(|_| NativeRefusal::ReservesUnverified)
    }

    fn launch_gate(&self) -> LaunchGate<'_> {
        LaunchGate {
            cwd: &self.cwd,
            owner: self.baseline.held.token.account.0,
        }
    }

    fn verify_media_bindings(&self, plan: &PausedPlan<'_>) -> Result<(), NativeRefusal> {
        if let LaunchPurpose::Network(network) = &plan.purpose {
            let reason = NativeRefusal::DistributionUnverified;
            for pin in network.source.media.iter().chain([network.seed]) {
                if pin.mutable || pin.verified_content.is_none() {
                    return Err(reason);
                }
                inventory::binding(pin)?;
                let (id, _) = file_identity(&pin.leaf, false).map_err(|_| reason)?;
                let len = pin.leaf.metadata().map_err(|_| reason)?.len();
                if id != pin.identity
                    || pin
                        .verified_content
                        .is_none_or(|expected| expected.size != len)
                {
                    return Err(reason);
                }
            }
        }
        Ok(())
    }

    fn verify_opens_media(&self, opens: &Opens<'_>) -> Result<(), NativeRefusal> {
        if opens.media.is_empty() {
            return Ok(());
        }
        let reason = NativeRefusal::DistributionUnverified;
        let network = self.baseline.held.network.as_ref().ok_or(reason)?;
        for (pin, (expected_path, expected_id, expected_size)) in
            network.media.iter().zip(opens.media.iter())
        {
            inventory::binding(pin)?;
            let (id, _) = file_identity(&pin.leaf, false).map_err(|_| reason)?;
            let len = pin.leaf.metadata().map_err(|_| reason)?.len();
            if pin.path != *expected_path || id != *expected_id || len != *expected_size {
                return Err(reason);
            }
        }
        // Recheck the held seed drive binding and identity on the trial volume.
        if let Some((seed_path, seed_id, seed_size)) = opens.media.get(3) {
            let seed_pin = super::super::capacity::walk(
                &super::super::capacity::MountManager,
                &self.baseline.held.volumes[0],
                seed_path,
                false,
                false,
            )?;
            let len = seed_pin.leaf.metadata().map_err(|_| reason)?.len();
            if seed_pin.identity != *seed_id || len != *seed_size {
                return Err(reason);
            }
        }
        Ok(())
    }

    fn live_limits(&self) -> Result<Limits, NativeRefusal> {
        use super::super::capacity::{MountManager, held_free, still_bound};

        let held = &self.baseline.held;
        if let Some(scope) = &held.scope {
            scope.verify_backings(&held.backing)?;
        }
        let inner = held_free(&held.trial.leaf)?;
        let outer = held_free(&held.volumes[1].root)?;
        if inner.total != self.limits.inner_total_bytes
            || !held
                .volumes
                .iter()
                .all(|volume| still_bound(&MountManager, volume))
        {
            return Err(NativeRefusal::DiskCeilingUnverified);
        }
        Ok(Limits {
            inner_caller_free_bytes: inner.caller,
            inner_total_free_bytes: inner.total_free,
            outer_caller_free_bytes: outer.caller,
            outer_total_free_bytes: outer.total_free,
            ..*self.limits
        })
    }
}

impl<'a> Host for Windows<'a> {
    type Opens = Opens<'a>;
    type Slot = Slot;
    type Reader = PipeOutput;
    type Writer = PipeInput;
    type Channel = tokio::net::windows::named_pipe::NamedPipeClient;

    fn open_contract(
        &mut self,
        plan: &PausedPlan<'_>,
    ) -> Result<(Opens<'a>, JobEnvelope), NativeRefusal> {
        let reason = NativeRefusal::DistributionUnverified;
        let root = &self.bundle.root.path;
        let expected_image = root.join(IMAGE).map_err(|_| reason)?;
        let expected_data = root.join("share").map_err(|_| reason)?;
        if *plan.image != expected_image
            || *plan.data != expected_data
            || *plan.bios != expected_data.join(FIRMWARE).map_err(|_| reason)?
        {
            return Err(reason);
        }
        let image = self.bundle.identity(IMAGE)?;
        self.bundle.identity("share/bios-256k.bin")?;
        let mut media = Vec::new();
        match &plan.purpose {
            LaunchPurpose::Firmware(firmware) => {
                if !self.baseline.held.full_test
                    || *firmware.code != expected_data.join(CODE).map_err(|_| reason)?
                    || *firmware.vars != expected_data.join(VARS).map_err(|_| reason)?
                {
                    return Err(reason);
                }
                self.bundle.identity("share/edk2-x86_64-code.fd")?;
                self.bundle.identity("share/edk2-i386-vars.fd")?;
            }
            LaunchPurpose::Network(network) => {
                if !self.baseline.held.full_test
                    || *network.code != expected_data.join(CODE).map_err(|_| reason)?
                    || *network.vars != expected_data.join(VARS).map_err(|_| reason)?
                {
                    return Err(reason);
                }
                self.verify_media_bindings(plan)?;
                for pin in network.source.media.iter().chain([network.seed]) {
                    let expected = pin.verified_content.ok_or(reason)?;
                    media.push((pin.path.clone(), pin.identity, expected.size));
                }
                self.bundle.identity("share/edk2-x86_64-code.fd")?;
                self.bundle.identity("share/edk2-i386-vars.fd")?;
            }
            LaunchPurpose::SupervisorLoss | LaunchPurpose::ControlledFault(_) => {
                if !self.baseline.held.full_test {
                    return Err(NativeRefusal::QualificationMissing);
                }
            }
            LaunchPurpose::Paused => {}
        }
        self.launch_gate()
            .validate_search_and_bundle(self.bundle, safe_dll_search())?;
        let envelope = plan.purpose.envelope();
        Ok((
            Opens {
                bundle: self.bundle,
                image,
                envelope,
                media,
            },
            envelope,
        ))
    }

    fn live(&self, envelope: JobEnvelope, step: ReserveStep) -> Result<Live, Failure> {
        let captured = Tick::now();
        // Capture the checked two-sample WTS/LSA observation once so any armed
        // WtsAmbiguity fault records original facts from this exact observation.
        let held = &self.baseline.held;
        let (mut console, input) = held
            .activity
            .capture(&held.token, activity::View::Admission)?;
        let reserve = |failure| Failure::reserve(step, failure);
        let (active_cpus, available_ram_bytes) = measured_host_resources().map_err(reserve)?;
        let ram_policy = held.test_ram_policy;
        ram_policy.validate_current(boot::now().utc)?;
        let effective_cpus = cpu_scope().map_err(reserve)?;
        let whpx = hypervisor_present()?;
        let limits = self.live_limits()?;
        let mut live = Live {
            captured,
            idle: input.idle,
            active_cpus,
            effective_cpus,
            available_ram_bytes,
            ram_policy,
            whpx,
            limits,
            // A single exclusive filesystem claim serializes all runs on
            // this held trial root, including an unsettled previous run.
            outstanding_inner_bytes: 0,
            outstanding_outer_bytes: 0,
        };
        if let Some(fault) = self.armed_fault.take() {
            // Confirm the unmodified fresh sample passes admission before mutating.
            live.check(envelope, Tick::now(), step)
                .map_err(|error| match error {
                    Failure::Reserve(_) => error,
                    _ => NativeRefusal::ReservesUnverified.into(),
                })?;
            let original = FaultRecord {
                fault,
                sampled_ms: u64::try_from(
                    live.captured
                        .into_std()
                        .duration_since(self.baseline.origin)
                        .as_millis(),
                )
                .map_err(|_| NativeRefusal::ReservesUnverified)?,
                settled_ms: 0,
                console_idle: live.idle,
                effective_cpus: live.effective_cpus,
                available_ram_bytes: live.available_ram_bytes,
                inner_free_bytes: live.limits.inner_caller_free_bytes,
                outer_free_bytes: live.limits.outer_caller_free_bytes,
            };
            self.fault_sample.set(Some(original));
            match fault {
                ControlledFault::WtsAmbiguity => {
                    // Mutate the exact checked two-sample WTS/LSA observation.
                    console.accounts[1] = None;
                    let _ = console_source(&console, activity::View::Admission)?;
                }
                ControlledFault::CpuReserve => {
                    live.effective_cpus = 1;
                }
                ControlledFault::RamReserve => {
                    live.available_ram_bytes = RAM_RESERVE - u64::from(ram_policy.is_waived());
                }
                ControlledFault::DiskReserve => {
                    live.limits.inner_caller_free_bytes = 0;
                }
            }
        }
        Ok(live)
    }

    fn claim(&mut self, _: &Live, _: JobEnvelope) -> Result<Slot, NativeRefusal> {
        Slot::claim(&self.baseline.held.trial.leaf, self.baseline.run())
    }

    async fn confirm_claim(&self, slot: &Slot) -> Result<(), NativeRefusal> {
        if slot.state.borrow().uncertain {
            return Err(NativeRefusal::DiskCeilingUnverified);
        }
        Ok(())
    }

    async fn create_suspended(
        &self,
        slot: &Slot,
        plan: &PausedPlan<'_>,
        opens: &Opens<'a>,
    ) -> Result<(), Failure> {
        let token = &self.baseline.held.token;
        let (stdio, parent) = token
            .stdio()
            .map_err(|_| Failure::Paused(PausedCheck::PrepareStdio))?;
        let job = Job::with_process_limit(
            opens.envelope.job_memory_bytes,
            Some(opens.envelope.job_cpu_rate),
            Some(1),
        )
        .map_err(|_| NativeRefusal::JobUnverified)?;
        let watch = if plan.purpose.needs_job_watch() {
            Some(JobWatch::attach(&job).map_err(|_| NativeRefusal::JobUnverified)?)
        } else {
            None
        };
        let env = environment(&self.cwd.path)?;
        let args = plan.args();
        let launch = Launch::Paused {
            token,
            image: plan.image,
            args: &args,
        };
        // No child creation precedes the final held inventory, media-binding
        // and namespace check. Custody stays in the borrowed Baseline through settlement.
        self.launch_gate()
            .validate_search_and_bundle(opens.bundle, safe_dll_search())?;
        self.verify_media_bindings(plan)?;
        let step = ReserveStep::PreCreate;
        let live = self.live(opens.envelope, step)?;
        live.check(opens.envelope, Tick::now(), step)
            .map_err(|error| match error {
                Failure::Refused(_) | Failure::Reserve(_) => error,
                _ => NativeRefusal::OwnerActivityUnverified.into(),
            })?;
        let mut state = slot.state.borrow_mut();
        let (process, thread, desktop) = match create_suspended(
            &launch,
            Path::new(self.cwd.path.as_str()),
            &env,
            &Assignment::Job(&job),
            &stdio,
        ) {
            Ok(created) => created,
            Err(error) => {
                state.uncertain =
                    error.stage == SpawnStage::Verify || !matches!(job.active(), Ok(0));
                if let Some(partial) = error.partial {
                    let _ = job.terminate();
                    state.unconfirmed = Some((job, partial));
                }
                return Err(NativeRefusal::JobUnverified.into());
            }
        };
        state.child = Some(Rc::new(Child {
            job,
            process,
            suspended: Some(thread),
            _desktop: desktop,
        }));
        state.parent = Some(parent);
        state.watch = watch;
        let child = state.child.as_ref().expect("child just stored");
        verify_image(child, plan.image, opens.image)?;
        Ok(())
    }

    async fn verify_child(
        &self,
        slot: &Slot,
        envelope: JobEnvelope,
    ) -> Result<Pipes<Self::Reader, Self::Writer>, Failure> {
        let mut state = slot.state.borrow_mut();
        let child = state.child.as_ref().ok_or(NativeRefusal::JobUnverified)?;
        verify_child_policy(child, &self.baseline.held.token)?;
        // Independently observe effective Job limits after process assignment.
        child
            .job
            .verify_limits(
                envelope.job_memory_bytes,
                Some(envelope.job_cpu_rate),
                Some(1),
            )
            .map_err(|_| NativeRefusal::JobUnverified)?;
        let parent = state
            .parent
            .take()
            .ok_or(Failure::Paused(PausedCheck::StdioMissing))?;
        let dispatch = Arc::new(DispatchGate::default());
        let (stdout, stdin, workers) = start_stdio(parent, dispatch.clone()).map_err(|_| {
            state.uncertain = true;
            Failure::Paused(PausedCheck::StartStdioWorkers)
        })?;
        state.dispatch = Some(dispatch.clone());
        state.workers = Some(workers);
        Ok(Pipes {
            stdout,
            stdin,
            dispatch,
        })
    }

    async fn resume(&self, slot: &Slot) -> Result<(), NativeRefusal> {
        slot.state
            .borrow_mut()
            .child
            .as_mut()
            .and_then(Rc::get_mut)
            .ok_or(NativeRefusal::JobUnverified)?
            .resume()
            .map_err(|_| NativeRefusal::JobUnverified)?;
        Ok(())
    }

    async fn verify_opens(&self, slot: &Slot, opens: &Opens<'a>) -> Result<(), NativeRefusal> {
        self.launch_gate()
            .verify_opens(opens.bundle, safe_dll_search(), || require_live(slot))?;
        self.verify_opens_media(opens)
    }

    async fn verify_whpx(
        &self,
        slot: &Slot,
        query: impl Future<Output = Result<(), Failure>>,
    ) -> Result<(), Failure> {
        between_liveness_gates(|| require_live(slot), query).await
    }

    async fn open_channel(
        &self,
        slot: &Slot,
        name: &SerialName,
        cancel: &Shutdown,
        cutoff: Tick,
    ) -> Result<Self::Channel, NativeRefusal> {
        let child = slot
            .state
            .borrow()
            .child
            .clone()
            .ok_or(NativeRefusal::GuestEndpointUnverified)?;
        let token = &self.baseline.held.token;
        connect_serial(
            name,
            &child,
            token.account.0,
            &token.entries(),
            cancel,
            cutoff,
        )
        .await
    }

    fn mark_phase_complete(&self, _: &Slot, phase: PausedPhase) {
        let mut done = self.completed.get();
        match phase {
            PausedPhase::SuspendedChild => done.suspended_child = true,
            PausedPhase::Prelaunch => done.prelaunch = true,
            PausedPhase::BundleInventory => done.bundle_inventory = true,
        }
        self.completed.set(done);
    }

    fn mark_prelaunch_quiet(&self, _: &Slot) {
        self.prelaunch_quiet.set(true);
    }

    fn mark_sec_marker(&self, _: &Slot) {
        self.sec_marker_verified.set(true);
    }

    fn record_network_report(&self, _: &Slot, report: WitnessReport) {
        self.network_report.set(Some(report));
    }

    async fn network_post_controls(&self, network: &NetworkBoot<'_>) -> bool {
        host_dns_servers().is_ok_and(|resolvers| network.source.witnesses.valid(&resolvers))
    }

    fn mark_post_controls(&self, _: &Slot) {
        self.post_controls.set(true);
    }

    fn mark_stop_protocol_done(&self, slot: &Slot, protocol: StopProtocol) {
        slot.state.borrow_mut().stop_done = Some(protocol);
        self.stop_done.set(Some(protocol));
    }

    fn arm_fault(&self, slot: &Slot, fault: ControlledFault) -> Result<(), NativeRefusal> {
        require_live(slot)?;
        self.armed_fault.set(Some(fault));
        Ok(())
    }

    fn lose_supervisor(&self, slot: &Slot) -> Result<(), NativeRefusal> {
        use windows_sys::Win32::System::SystemServices::JOB_OBJECT_MSG_NEW_PROCESS;
        let reason = NativeRefusal::JobUnverified;
        let mut state = slot.state.borrow_mut();
        let child = state.child.as_ref().ok_or(reason)?;
        let pid = child.verify_live().map_err(|_| reason)?;
        let mut flags = 0;
        if unsafe { GetHandleInformation(child.job.0.as_raw_handle(), &raw mut flags) } == 0
            || flags & HANDLE_FLAG_INHERIT != 0
            || !matches!(child.job.active(), Ok(1))
        {
            return Err(reason);
        }
        let watch = state.watch.as_ref().ok_or(reason)?;
        let mut saw_new = false;
        let deadline = Instant::now() + Duration::from_millis(250);
        while Instant::now() < deadline {
            match watch.next().map_err(|_| reason)? {
                Some((JOB_OBJECT_MSG_NEW_PROCESS, observed)) if observed == pid as usize => {
                    saw_new = true;
                    break;
                }
                Some(_) => return Err(reason),
                None => std::thread::sleep(Duration::from_millis(5)),
            }
        }
        if !saw_new {
            return Err(reason);
        }
        // `Rc::try_unwrap` proves no other Rust handle retains the Job;
        // dropping `job` closes the actual last Job handle.
        let child = state.child.take().ok_or(reason)?;
        match Rc::try_unwrap(child) {
            Ok(Child {
                job,
                process,
                _desktop: desktop,
                ..
            }) => {
                state.lost = Some((process, pid, desktop));
                drop(job);
                Ok(())
            }
            Err(child) => {
                state.child = Some(child);
                Err(reason)
            }
        }
    }

    fn completed_stop_protocol(&self, slot: &Slot) -> Option<StopProtocol> {
        slot.state.borrow().stop_done
    }

    fn refusal_snapshot(&self, slot: &Slot) -> Option<PausedSnapshot> {
        let state = slot.state.borrow();
        let child = match &state.child {
            None => PausedChildState::Absent,
            Some(child) => match wait(&child.process, 0) {
                Ok(false) => PausedChildState::Live,
                Ok(true) => {
                    let mut status = 0;
                    let observed = unsafe {
                        GetExitCodeProcess(child.process.as_raw_handle(), &raw mut status)
                    };
                    PausedChildState::Exited {
                        status: (observed != 0).then_some(status),
                    }
                }
                Err(_) => PausedChildState::Unavailable,
            },
        };
        Some(PausedSnapshot {
            child,
            dispatch: state
                .dispatch
                .as_ref()
                .map(|gate| dispatch_state(gate.current())),
        })
    }

    fn request_stop(&mut self, slot: &Slot) {
        let mut state = slot.state.borrow_mut();
        if !matches!(
            state.stop_done,
            Some(StopProtocol::QmpQuit | StopProtocol::QmpPowerdown)
        ) && let Some(child) = &state.child
        {
            let _ = child.job.terminate();
        }
        if let Some(workers) = &state.workers {
            workers.stop();
        }
        state.parent = None;
    }

    async fn observe_stop(&mut self, slot: &Slot, deadline: Tick) -> StopEvidence {
        observe_slot_stop(slot, deadline, &self.loss_signals).await
    }

    async fn reopen(&mut self, _: &Slot, deadline: Tick) -> bool {
        // Diskless: the charge is the only writable file and its original
        // exclusive create handle never leaves the slot.
        self.bundle.check(deadline.into_std()).is_ok()
            && inventory::binding(&self.baseline.held.trial).is_ok()
    }

    fn settle(&mut self, slot: Slot, disposition: StopDisposition) -> StopDisposition {
        slot.settle(disposition)
    }
}

/// Settle the slot's actual Win32 handles. An exited held process and the
/// matching completion-port notice remain separate checks even after the
/// supervisor has closed its last Job handle.
async fn observe_slot_stop(
    slot: &Slot,
    deadline: Tick,
    loss_signals: &Cell<Option<LossSignals>>,
) -> StopEvidence {
    let (child, workers, uncertain, lost, watch, stop_done) = {
        let mut state = slot.state.borrow_mut();
        (
            state.child.take(),
            state.workers.take(),
            state.uncertain,
            state.lost.take(),
            state.watch.take(),
            state.stop_done,
        )
    };
    let loss = match (&lost, &watch) {
        (Some((process, pid, _desktop)), Some(watch)) => {
            let (child_exited, job_empty_notified) = watch
                .empty_after_loss(process, *pid, deadline)
                .await
                .unwrap_or_default();
            Some(LossSignals {
                child_exited,
                job_empty_notified,
            })
        }
        (Some(_), None) => Some(LossSignals::default()),
        (None, _) => None,
    };
    loss_signals.set(loss);
    let loss_released = loss.is_none_or(LossSignals::released);
    let reaped = match &child {
        Some(child) => child.reap(deadline).await.is_ok(),
        None => true,
    };
    let workers_joined = match workers {
        Some(workers) => workers.join(deadline).await.is_ok(),
        None => true,
    };
    let process_exited = child
        .as_ref()
        .is_none_or(|child| matches!(child.exited(), Ok(true)));
    let job_empty = child
        .as_ref()
        .is_none_or(|child| matches!(child.job.active(), Ok(0)));
    let clean_process_exit = child
        .as_ref()
        .is_some_and(|child| child.exit_code() == Ok(0));
    slot.state.borrow_mut().child = child;
    StopEvidence {
        guest_shutdown: stop_done == Some(StopProtocol::QmpPowerdown),
        process_exited: reaped && process_exited && loss_released && !uncertain,
        job_empty: reaped && job_empty && loss_released && !uncertain,
        clean_process_exit,
        workers_joined: workers_joined && !uncertain,
        ..StopEvidence::default()
    }
}

impl Slot {
    fn claim(root: &File, run: [u8; 16]) -> Result<Self, NativeRefusal> {
        Self::claim_named(root, run, SLOT)
    }

    fn claim_named(root: &File, run: [u8; 16], name: &str) -> Result<Self, NativeRefusal> {
        let reason = NativeRefusal::DiskCeilingUnverified;
        // FILE_CREATE with no sharing is the cross-process arbitration.
        // Any existing generation, even an empty crash remnant, refuses.
        let mut charge = sink::create_hidden(root, name).map_err(|_| reason)?;
        let state = RefCell::new(ChildState {
            uncertain: charge
                .write_all(&run)
                .and_then(|()| charge.sync_all())
                .is_err(),
            ..ChildState::default()
        });
        // The caller settles even if flush failed. No child can start
        // until confirm_claim accepts the persisted charge.
        Ok(Self { charge, state })
    }

    fn settle(self, disposition: StopDisposition) -> StopDisposition {
        if disposition == StopDisposition::ChargedQuarantine || sink::discard(&self.charge).is_err()
        {
            StopDisposition::ChargedQuarantine
        } else {
            disposition
        }
    }
}

fn require_live(slot: &Slot) -> Result<(), NativeRefusal> {
    slot.state
        .borrow()
        .child
        .as_ref()
        .ok_or(NativeRefusal::JobUnverified)?
        .verify_live()
        .map(|_| ())
        .map_err(|_| NativeRefusal::JobUnverified)
}
