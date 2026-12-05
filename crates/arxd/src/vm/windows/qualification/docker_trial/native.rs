//! Windows x64 execution for the disposable, journaled Docker trial.
#[cfg(test)]
use super::io;
use super::{
    Artifact, ArtifactRole, BootIo, BootRecipe, CaptureRequest, CheckedBoot, CheckedLaunchCore,
    CommandPlan, DockerDependencies, Duration, File, FileIdentity, GIB, Guest, Hash, Host, Id,
    InstallerFailureReason, InstallerStage, Instant, Instant2, JOB_CPU_RATE, LaunchInputs,
    Listener, LocalPath, MAX_TRIAL_MS, NativeRefusal, OUTER_FLOOR, Observation, PEAK_BYTES, PSID,
    PathPin, PeerId, Phase, PipeQmp, PlanKind, Prepared, Qmp, REFUSED, ReceiverEnrollment, Release,
    Reply, RouteSample, Scope, SerialName, Shutdown, Stage, StopDisposition, Target, Ticket,
    WorkspaceCustody, WorkspaceRelease, Write, allocated_under, boot, capacity, connect_serial,
    digest, fixture_backend, fixture_live, fixture_route, fixture_sequence, fixture_shutdown,
    foreground, hypervisor_present, inventory, launch, monitor_running, platform,
    prove_serial_peer, ram_policy, recipe, sink, static_compose, windows_revision, witness,
};
use crate::vm::{
    paths::ArtifactPin,
    qemu_args::{BootPurpose, StaticNetwork, qualifier_create},
    qemu_img::inspect_header,
    qmp::{
        ChannelError,
        guarded_stdin::{ClockSource, GuardedStdin, GuardedStdinQueue, TrialCutoff},
        refusal_trace::RefusalTrace,
    },
    qualification_record::BootAnchor,
    runtime::{InstallerBudget, InstallerPhase, InstallerRecipe},
    static_web::OriginPortLease,
    windows::guarded_stdin::{GuardedContHandoff, SystemClocks},
};
use std::io::{Read, Seek, SeekFrom};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::windows::named_pipe::NamedPipeClient,
    time::Instant as Deadline,
};

const DISK_BYTES: u64 = 32 << 30;
const DISK_FILE_MAX: u64 = DISK_BYTES + GIB;
const FIRMWARE_MAX: u64 = 16 << 20;
const NETWORK: NativeRefusal = NativeRefusal::NetworkFenceUnverified;
const ENDPOINT: NativeRefusal = NativeRefusal::GuestEndpointUnverified;
const JOB: NativeRefusal = NativeRefusal::JobUnverified;
const QMP: NativeRefusal = NativeRefusal::QmpUnverified;

pub(super) fn hold_workspace(
    m4: &foreground::QualifierTestInputs,
    enrollment: &static_compose::enrollment::TrialWorkspace,
) -> Result<(PathPin, PathPin), NativeRefusal> {
    let storage = &m4.held.scope.as_ref().ok_or(REFUSED)?.recipe;
    if enrollment.path == storage.root.path || !storage.root.path.contains(&enrollment.path) {
        return Err(REFUSED);
    }
    let hold = || {
        let root = capacity::walk(
            &capacity::MountManager,
            &storage.volume,
            &enrollment.path,
            true,
            true,
        )?;
        if !enrollment.identity.matches(root.identity)
            || !sink::held_private(&root.leaf, m4.held.token.account.0)
            || !sink::empty(&root.leaf)?
        {
            return Err(REFUSED);
        }
        Ok(root)
    };
    Ok((hold()?, hold()?))
}

pub(super) fn preclaim(
    m4: &foreground::QualifierTestInputs,
    root: &PathPin,
    cwd: &LocalPath,
    inputs: &static_compose::HeldDockerInputs<'_>,
    owner: PSID,
    ram_policy: ram_policy::RamPolicy,
) -> Result<(), NativeRefusal> {
    let cwd = PathPin::open(cwd, true, false)?;
    for bundle in [&inputs.stock, &inputs.patched.bundle] {
        if bundle.root.path.overlaps(&root.path) {
            return Err(REFUSED);
        }
        inventory::validate_launch_namespace(bundle, &cwd, owner, inventory::safe_dll_search())?;
    }
    reserves(m4, root, 0, ram_policy)?;
    Ok(())
}

fn reserves(
    m4: &foreground::QualifierTestInputs,
    root: &PathPin,
    allocated: u64,
    ram_policy: ram_policy::RamPolicy,
) -> Result<Instant, NativeRefusal> {
    let captured = Instant::now();
    let held = &m4.held;
    let scope = held.scope.as_ref().ok_or(REFUSED)?;
    scope.validate_live()?;
    scope.verify_backings(&held.backing)?;
    inventory::binding(root)?;
    if !sink::held_private(&root.leaf, held.token.account.0) {
        return Err(REFUSED);
    }
    let free = capacity::held_free(&root.leaf)?;
    let outer = capacity::held_free(&held.volumes[1].root)?;
    if free.total != scope.recipe.limits.inner_total_bytes
        || PEAK_BYTES > scope.recipe.limits.disk_budget_bytes
        || allocated > PEAK_BYTES
        || free.caller.min(free.total_available) < PEAK_BYTES - allocated
        || outer.caller.min(outer.total_available) < OUTER_FLOOR
        || !capacity::still_bound(&capacity::MountManager, &held.volumes[1])
        || !scope.aggregate_reservation_within_cap(&m4.limits, 0)
    {
        return Err(NativeRefusal::DiskCeilingUnverified);
    }
    let (cores, _) = ram_policy.check_preflight_host()?;
    let effective_cores = super::super::paused::qualifier_cpu_scope()
        .map_err(|_| NativeRefusal::ReservesUnverified)?;
    if cores != effective_cores || !hypervisor_present()? {
        return Err(NativeRefusal::ReservesUnverified);
    }
    if !held.current_console_idle()? {
        return Err(NativeRefusal::OwnerActivityUnverified);
    }
    Ok(captured)
}

pub(super) struct Assets<'a> {
    stock: [(ArtifactRole, &'a PathPin); 3],
    patched: [PathPin; 3],
    patched_vars: PathPin,
    helper: PathPin,
}

impl<'a> Assets<'a> {
    pub(super) fn hold(
        inputs: &static_compose::HeldDockerInputs<'_>,
        stock: &'a static_compose::StockBootInputs<'_>,
    ) -> Result<Self, NativeRefusal> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let patched = &inputs.patched;
        let image = |leaf, expected: ArtifactPin| {
            let held = launch::stock_asset(&patched.bundle, leaf, expected.size, deadline)?;
            (held.verified_content == Some(expected))
                .then_some(held)
                .ok_or(NativeRefusal::DistributionUnverified)
        };
        let data = patched
            .bundle
            .root
            .path
            .join("share")
            .map_err(|_| REFUSED)?;
        let data = PathPin::open(&data, true, false)?;
        let code = image("share/edk2-x86_64-code.fd", patched.review.firmware_code)?;
        let vars = image("share/edk2-i386-vars.fd", patched.review.firmware_vars)?;
        // Endpoint boots retain the installer's VARS. Their paired firmware
        // must be byte-identical in both reviewed bundles.
        let [stock_code, stock_vars] = &inputs.recipe.firmware;
        if code.verified_content != stock_code.verified_content
            || vars.verified_content != stock_vars.verified_content
        {
            return Err(NativeRefusal::DistributionUnverified);
        }
        let helper = launch::stock_asset(&inputs.stock, "qemu-img.exe", 32 << 20, deadline)?;
        Ok(Self {
            stock: stock.roles(),
            patched: [
                image("qemu-system-x86_64.exe", patched.review.qemu)?,
                data,
                code,
            ],
            patched_vars: vars,
            helper,
        })
    }

    fn loader(&self, phase: Phase) -> [(ArtifactRole, &PathPin); 3] {
        use ArtifactRole::{Data, FirmwareCode, PublicEgressQemu};
        if matches!(phase, Phase::PublicFixture | Phase::Endpoint) {
            let [image, data, firmware] = &self.patched;
            [
                (PublicEgressQemu, image),
                (Data, data),
                (FirmwareCode, firmware),
            ]
        } else {
            self.stock
        }
    }
}

pub(super) struct HostInputs<'a> {
    pub m4: &'a foreground::QualifierTestInputs,
    pub source: &'a PathPin,
    pub inputs: &'a static_compose::HeldDockerInputs<'a>,
    pub assets: &'a Assets<'a>,
    pub root: &'a PathPin,
    pub ram_policy: ram_policy::RamPolicy,
    pub journal: &'a File,
    pub scope: Scope,
    pub cwd: LocalPath,
    pub targets: [std::net::Ipv4Addr; 2],
    pub receivers: &'a ReceiverEnrollment,
    pub fixture_plan: Option<(Hash, arx_guest::fixture_probe::Plan)>,
    pub host_port: Option<super::host_port::Receiver>,
    pub watch: static_compose::route_watch::RouteWatch,
    pub topology: Hash,
    pub anchor: BootAnchor,
    pub runtime: &'a tokio::runtime::Runtime,
    pub cancel: &'a Shutdown,
}

impl<'a> HostInputs<'a> {
    fn by(&self, cutoff: u64) -> Deadline {
        self.cutoff(cutoff).deadline()
    }

    fn cutoff(&self, cutoff: u64) -> TrialCutoff {
        let _guard = self.runtime.enter();
        TrialCutoff::project(
            Deadline::now,
            boot::uptime,
            self.anchor.origin_mono_ms.saturating_add(cutoff),
        )
    }

    fn sample_route(
        &self,
    ) -> Result<(crate::vm::public_egress::RouteObservation, Hash), NativeRefusal> {
        let sample = self
            .watch
            .observe(&self.inputs.parsed_policy, &self.targets)?;
        if sample.1 != self.topology {
            self.watch.retire();
            return Err(NETWORK);
        }
        Ok(sample)
    }

    fn live(&self, cutoff: u64, require_route: bool) -> Result<Instant, NativeRefusal> {
        if self.cancel.is_cancelled()
            || boot::uptime() >= self.anchor.origin_mono_ms.saturating_add(cutoff)
        {
            return Err(NativeRefusal::QualificationMissing);
        }
        inventory::binding(self.source)?;
        let allocated = allocated_under(&self.root.path, self.root.identity.volume, 10)?;
        let captured = reserves(self.m4, self.root, allocated, self.ram_policy)?;
        if require_route {
            self.sample_route()?;
        }
        Ok(captured)
    }

    fn launch(
        &self,
        ticket: Ticket,
        plan: CommandPlan<'_>,
        pins: Vec<PathPin>,
        installer: Option<InstallerStage>,
        cutoff: u64,
    ) -> Result<(CheckedLaunchCore<'a>, BootIo, Option<GuardedStdin>), NativeRefusal> {
        if ticket.scope != self.scope {
            return Err(REFUSED);
        }
        let trace = plan.has_refusal_trace();
        if trace != (ticket.phase == Phase::PublicFixture && self.fixture_plan.is_some()) {
            return Err(NETWORK);
        }
        let bundle = if plan.kind() == PlanKind::PublicEgressBoot {
            &self.inputs.patched.bundle
        } else {
            &self.inputs.stock
        };
        let workspace = WorkspaceCustody::new(
            ticket.scope.run,
            ticket.challenge.generation,
            self.root,
            self.journal,
        )?;
        let launch = LaunchInputs {
            plan,
            cwd: &self.cwd,
            workspace,
            bundle,
            memory: recipe::TEST_JOB_MEMORY,
            cpu_rate: JOB_CPU_RATE,
            installer,
            finalization_slots: None,
            pins,
        };
        let (guarded_stdin, guarded_queue) = if trace {
            let clocks: std::sync::Arc<dyn ClockSource> =
                std::sync::Arc::new(SystemClocks::new(self.runtime.handle().clone()));
            let (stdin, queue) = GuardedStdinQueue::pair(clocks);
            (Some(stdin), Some(queue))
        } else {
            (None, None)
        };
        let _guard = self.runtime.enter();
        let (core, io, ()) = CheckedLaunchCore::hold_checked_with_guarded_stdin(
            &self.m4.held.token,
            launch,
            |_| Ok((self.live(cutoff, true)?, ())),
            || {
                (!self.cancel.is_cancelled()
                    && boot::uptime() < self.anchor.origin_mono_ms.saturating_add(cutoff))
                .then_some(())
                .ok_or(JOB)
            },
            true,
            guarded_queue,
        )
        .map_err(|failure| failure.reason)?;
        Ok((core, io, guarded_stdin))
    }
}

pub(super) struct PhaseHost<'a> {
    env: HostInputs<'a>,
    active: Option<Active<'a>>,
    leaves: Vec<(&'static str, FileIdentity)>,
    staged: Option<Staged>,
    installed: Option<[PathPin; 2]>,
}

struct Staged {
    ticket: Ticket,
    serial: SerialName,
    guards: Vec<File>,
    seed: Option<PathPin>,
}

struct Active<'a> {
    ticket: Ticket,
    peer: PeerId,
    core: CheckedLaunchCore<'a>,
    io: Option<BootIo>,
    qmp: Option<PipeQmp>,
    guarded_stdin: Option<GuardedStdin>,
    pipe: Option<NamedPipeClient>,
    serial: SerialName,
    origin_port: Option<u16>,
    installer: Option<InstallerStage>,
    guards: Vec<File>,
    continued: bool,
    installed: bool,
    refusal_trace: bool,
    fixture_shutdown: Option<fixture_shutdown::ShutdownResume>,
    fixture_route: Option<witness::ObservedRoute>,
}

pub(super) struct Media {
    scope: Scope,
    loader: [Artifact; 3],
    vars: Artifact,
    disk: Artifact,
    header: Vec<u8>,
    serial: SerialName,
    origin: Option<(OriginPortLease, Artifact)>,
    install: Option<[Artifact; 5]>,
}

impl Prepared for Media {
    fn scope(&self) -> Scope {
        self.scope
    }

    fn recipe(&self) -> BootRecipe<'_> {
        let [image, data, firmware] = &self.loader;
        let boot = match (&self.install, &self.origin) {
            (Some([iso, cidata, kernel, initrd, _]), _) => BootPurpose::UbuntuInstall {
                iso,
                cidata,
                kernel,
                initrd,
            },
            (_, Some((lease, policy))) => {
                BootPurpose::InstalledStaticWeb(lease, StaticNetwork::PublicEgress(policy))
            }
            _ => BootPurpose::DetachedStaticCompose,
        };
        BootRecipe {
            image,
            data,
            firmware,
            vars: &self.vars,
            disk: &self.disk,
            disk_header: &self.header,
            backing: None,
            backing_header: None,
            serial: &self.serial,
            boot,
            ram_mib: 4096,
            vcpus: 2,
        }
    }

    fn dependency_medium(&self) -> Option<&Artifact> {
        self.install.as_ref().map(|media| &media[4])
    }
}

impl<'a> PhaseHost<'a> {
    pub(super) fn new(env: HostInputs<'a>) -> Self {
        Self {
            env,
            active: None,
            leaves: Vec::new(),
            staged: None,
            installed: None,
        }
    }

    fn create_leaf(&mut self, name: &'static str) -> Result<PathPin, NativeRefusal> {
        let path = self.env.root.path.join(name).map_err(|_| REFUSED)?;
        let pin = PathPin::create(&path)?;
        self.leaves.push((name, pin.identity));
        if pin.identity.volume != self.env.root.identity.volume {
            return Err(REFUSED);
        }
        Ok(pin)
    }

    fn copy(
        &mut self,
        name: &'static str,
        source: &PathPin,
        limit: u64,
        cutoff: u64,
    ) -> Result<(PathPin, File), NativeRefusal> {
        inventory::binding(source)?;
        let expected = source.verified_content.ok_or(REFUSED)?;
        if !(1..=limit).contains(&expected.size) {
            return Err(REFUSED);
        }
        let staged = self.create_leaf(name)?;
        let mut input = &source.leaf;
        input.seek(SeekFrom::Start(0)).map_err(|_| REFUSED)?;
        let deadline = self.env.by(cutoff).into_std();
        let cancel = || self.env.cancel.is_cancelled();
        copy_exact(input, &staged.leaf, expected.size, deadline, &cancel)?;
        staged.leaf.sync_all().map_err(|_| REFUSED)?;
        let (pin, guard) = guarded(reopen(staged, true)?)?;
        if launch::hash_held(&guard, limit, deadline, &cancel)? != expected {
            return Err(REFUSED);
        }
        Ok((pin, guard))
    }

    fn blank_disk(
        &mut self,
        ticket: Ticket,
        cutoff: u64,
    ) -> Result<(PathPin, File), NativeRefusal> {
        let staged = reopen(self.create_leaf(ticket.phase.leaves()[0])?, true)?;
        let image = launch::artifact(ArtifactRole::QemuImg, &self.env.assets.helper)?;
        let disk = launch::artifact(ArtifactRole::Staging, &staged)?;
        let plan =
            qualifier_create(&image, &disk, None, DISK_BYTES, PEAK_BYTES).map_err(|_| REFUSED)?;
        let pins = vec![duplicate(&self.env.assets.helper)?, duplicate(&staged)?];
        let env = &self.env;
        let (mut launch, io, _) = env.launch(ticket, plan, pins, None, cutoff)?;
        let (result, (release, exclusion)) = env.runtime.block_on(
            launch.helper_held(
                io,
                env.cancel,
                env.by(cutoff)
                    .min(Deadline::now() + Duration::from_secs(30)),
                || env.live(cutoff, true),
                || true,
            ),
        );
        if release != StopDisposition::CleanRelease {
            return Err(JOB);
        }
        result?;
        // The helper returns the held disk read guard acquired after its Job
        // and workers settled. Keep it through the installer resume edge.
        let (_, mut guards) = exclusion.ok_or(REFUSED)?;
        let guard = guards.pop().filter(|_| guards.is_empty()).ok_or(REFUSED)?;
        Ok((staged, guard))
    }

    fn installed_pair(&self) -> Result<[PathPin; 2], NativeRefusal> {
        let [disk, vars] = Phase::Install.leaves().map(|name| {
            let (_, id) = self
                .leaves
                .iter()
                .find(|(leaf, _)| *leaf == name)
                .ok_or(REFUSED)?;
            let path = self.env.root.path.join(name).map_err(|_| REFUSED)?;
            let pin = PathPin::open(&path, false, false)?;
            (pin.identity == *id).then_some(pin).ok_or(REFUSED)
        });
        let pair = [disk?, vars?];
        if inspect_header(&launch::header(&pair[0])?, None) != Ok(DISK_BYTES) {
            return Err(REFUSED);
        }
        Ok(pair)
    }
}

fn copy_exact(
    mut input: impl Read,
    mut output: impl Write,
    size: u64,
    deadline: Instant,
    cancelled: &dyn Fn() -> bool,
) -> Result<(), NativeRefusal> {
    let mut work = vec![0; 256 << 10];
    let mut remaining = size;
    while remaining != 0 {
        launch::check_preparation(deadline, cancelled)?;
        let length = usize::try_from(remaining)
            .unwrap_or(work.len())
            .min(work.len());
        input.read_exact(&mut work[..length]).map_err(|_| REFUSED)?;
        output.write_all(&work[..length]).map_err(|_| REFUSED)?;
        remaining -= length as u64;
    }
    launch::check_preparation(deadline, cancelled)?;
    if input.read(&mut [0]).map_err(|_| REFUSED)? != 0 {
        return Err(REFUSED);
    }
    Ok(())
}

fn guarded(pin: PathPin) -> Result<(PathPin, File), NativeRefusal> {
    let guard = pin.reopen_without_writer().map_err(|_| REFUSED)?;
    Ok((pin, guard))
}

fn reopen(created: PathPin, mutable: bool) -> Result<PathPin, NativeRefusal> {
    let id = created.identity;
    let path = created.path.clone();
    drop(created);
    let held = PathPin::open(&path, false, mutable)?;
    (held.identity == id).then_some(held).ok_or(REFUSED)
}

pub(in crate::vm::windows::qualification) fn duplicate(
    pin: &PathPin,
) -> Result<PathPin, NativeRefusal> {
    let duplicate = |file: &File| file.try_clone().map_err(|_| REFUSED);
    Ok(PathPin {
        ancestors: pin
            .ancestors
            .iter()
            .map(duplicate)
            .collect::<Result<_, _>>()?,
        leaf: duplicate(&pin.leaf)?,
        identity: pin.identity,
        allocated: pin.allocated,
        path: pin.path.clone(),
        mutable: pin.mutable,
        verified_content: pin.verified_content,
    })
}

fn prove_before_guest(
    active: &Active<'_>,
    env: &HostInputs<'_>,
    cutoff: u64,
) -> Result<(), NativeRefusal> {
    active
        .core
        .check_running(|| env.live(cutoff, true), false)?;
    if let Some(port) = active.origin_port {
        witness::listener(&active.core.child, port)?.check(port, active.peer.pid)?;
    }
    Ok(())
}

fn stage_install_media(
    host: &mut PhaseHost<'_>,
) -> Result<(PathPin, [Artifact; 5]), NativeRefusal> {
    use ArtifactRole::{UbuntuCidata, UbuntuInitrd, UbuntuInstallIso, UbuntuKernel};
    let recipe = host.env.inputs.recipe;
    let staged = host.create_leaf("install-seed.iso")?;
    (&staged.leaf)
        .write_all(&recipe.seed)
        .map_err(|_| REFUSED)?;
    staged.leaf.sync_all().map_err(|_| REFUSED)?;
    let mut held = reopen(staged, false)?;
    held.verify_content(
        ArtifactPin {
            size: recipe.seed.len() as u64,
            sha256: digest(&recipe.seed),
        },
        40 << 20,
    )?;
    let media = [
        launch::artifact(UbuntuInstallIso, &recipe.installer)?,
        launch::artifact(UbuntuCidata, &held)?,
        launch::artifact(UbuntuKernel, &recipe.kernel)?,
        launch::artifact(UbuntuInitrd, &recipe.initrd)?,
        recipe.dependency_artifact()?,
    ];
    Ok((held, media))
}

impl Host for PhaseHost<'_> {
    type Prepared = Media;

    fn clock(&self) -> Instant2 {
        let now = boot::now();
        Instant2 {
            mono_ms: now.mono_ms.saturating_sub(self.env.anchor.origin_mono_ms),
            ..now
        }
    }

    fn on_boot(&self) -> Result<(Instant2, Hash), NativeRefusal> {
        self.env.watch.require_current()?;
        Ok((boot::now(), boot::marker()?))
    }

    fn measure(&mut self) -> Result<DockerDependencies, NativeRefusal> {
        self.env.m4.require_current()?;
        inventory::binding(self.env.source)?;
        let (route, topology) = self.env.sample_route()?;
        let measured = self.env.inputs.measure(&route, topology)?;
        self.env.watch.require_current()?;
        Ok(measured)
    }

    fn baseline(&mut self, stage: Stage) -> Result<Observation, NativeRefusal> {
        self.env.live(MAX_TRIAL_MS, true)?;
        match stage {
            Stage::Inputs => Ok(Observation::InputPins {
                held_roots: crate::vm::qualification_record::HELD_ROOTS,
                enrollment_private: true,
                evidence_private: true,
                trial_root_private: true,
                evidence_claimed: true,
            }),
            Stage::HostBaseline => Ok(Observation::Host {
                windows_build: platform()?,
                windows_revision: windows_revision()?,
            }),
            stage if stage.docker_inherits_test() => Ok(Observation::DockerTestBaseline {
                test_seal: self.env.inputs.m4_seal(),
            }),
            _ => Err(NativeRefusal::QualificationMissing),
        }
    }

    fn headroom(&mut self) -> Result<u64, NativeRefusal> {
        self.env.live(MAX_TRIAL_MS, true)?;
        Ok(PEAK_BYTES)
    }

    fn stage(&mut self, ticket: Ticket, cutoff: u64) -> Result<Media, NativeRefusal> {
        use ArtifactRole::{PublicEgressPolicy, StaticDisk, StaticVars};
        if self.active.is_some() || self.staged.is_some() || self.env.scope != ticket.scope {
            return Err(REFUSED);
        }
        self.env.live(cutoff, true)?;
        self.env.m4.require_current()?;
        let phase = ticket.phase;
        let [disk_name, vars_name] = phase.leaves();
        let ((disk, disk_guard), (vars, vars_guard)) = match phase {
            Phase::PublicFixture => (
                self.copy(
                    disk_name,
                    &duplicate(&self.env.inputs.fixture[0])?,
                    DISK_FILE_MAX,
                    cutoff,
                )?,
                self.copy(
                    vars_name,
                    &duplicate(&self.env.assets.patched_vars)?,
                    FIRMWARE_MAX,
                    cutoff,
                )?,
            ),
            Phase::Install => (
                self.blank_disk(ticket, cutoff)?,
                self.copy(
                    vars_name,
                    &duplicate(&self.env.inputs.recipe.firmware[1])?,
                    FIRMWARE_MAX,
                    cutoff,
                )?,
            ),
            Phase::Detached | Phase::Endpoint => {
                let pair = self.installed.as_mut().ok_or(REFUSED)?;
                if phase == Phase::Detached {
                    let deadline = self.env.by(cutoff).into_std();
                    for (pin, max) in pair.iter_mut().zip([DISK_FILE_MAX, FIRMWARE_MAX]) {
                        launch::hash_at_rest_until(pin, max, deadline, &|| {
                            self.env.cancel.is_cancelled()
                        })?;
                    }
                }
                let (disk, vars) = (duplicate(&pair[0])?, duplicate(&pair[1])?);
                (
                    self.copy(disk_name, &disk, DISK_FILE_MAX, cutoff)?,
                    self.copy(vars_name, &vars, FIRMWARE_MAX, cutoff)?,
                )
            }
        };
        let guards = vec![disk_guard, vars_guard];
        let header = launch::header(&disk)?;
        if inspect_header(&header, None) != Ok(DISK_BYTES) {
            return Err(REFUSED);
        }
        let (seed, install) = if phase == Phase::Install {
            let (held, media) = stage_install_media(self)?;
            (Some(held), Some(media))
        } else {
            (None, None)
        };
        let origin = if matches!(phase, Phase::PublicFixture | Phase::Endpoint) {
            Some((
                OriginPortLease::acquire().map_err(|_| ENDPOINT)?,
                launch::artifact(PublicEgressPolicy, &self.env.inputs.policy)?,
            ))
        } else {
            None
        };
        let [image, data, firmware] = self
            .env
            .assets
            .loader(phase)
            .map(|(role, pin)| launch::artifact(role, pin));
        let serial = SerialName::generate().map_err(|_| ENDPOINT)?;
        self.staged = Some(Staged {
            ticket,
            serial: serial.clone(),
            guards,
            seed,
        });
        Ok(Media {
            scope: ticket.scope,
            loader: [image?, data?, firmware?],
            vars: launch::artifact(StaticVars, &vars)?,
            disk: launch::artifact(StaticDisk, &disk)?,
            header,
            serial,
            install,
            origin,
        })
    }

    fn route(
        &mut self,
        boot: &CheckedBoot<'_>,
        peer: Option<PeerId>,
        cutoff: u64,
    ) -> Result<RouteSample, NativeRefusal> {
        self.env.live(cutoff, true)?;
        if let Some(peer) = peer {
            let active = self
                .active
                .as_ref()
                .filter(|active| active.peer == peer)
                .ok_or(ENDPOINT)?;
            if active.ticket != boot.ticket() {
                return Err(ENDPOINT);
            }
            prove_before_guest(active, &self.env, cutoff)?;
        }
        let (route, topology) = self.env.sample_route()?;
        let policy = &self.env.inputs.policy;
        Ok(RouteSample {
            ticket: boot.ticket(),
            peer,
            topology,
            route,
            policy_identity: policy.identity,
            policy_bytes: static_compose::held_bytes(
                policy,
                crate::vm::public_egress::MAX_POLICY_BYTES,
            )?,
        })
    }

    fn receiver_targets(&mut self, ticket: Ticket) -> Result<Vec<Target>, NativeRefusal> {
        if ticket.scope != self.env.scope || ticket.phase != Phase::PublicFixture {
            return Err(NETWORK);
        }
        Ok(self.env.receivers.targets().to_vec())
    }

    fn create_suspended(
        &mut self,
        boot: &CheckedBoot<'_>,
        cutoff: u64,
        cancel: &Shutdown,
    ) -> Result<PeerId, NativeRefusal> {
        let ticket = boot.ticket();
        if self.active.is_some() || cancel.is_cancelled() {
            return Err(JOB);
        }
        let staged = self
            .staged
            .take()
            .filter(|staged| staged.ticket == ticket)
            .ok_or(REFUSED)?;
        let env = &self.env;
        let plan = boot.argv();
        let recipe = env.inputs.recipe;
        let mut assets: Vec<_> = env.assets.loader(ticket.phase).map(|(_, pin)| pin).into();
        assets.extend([
            &env.inputs.policy,
            &recipe.installer,
            &recipe.kernel,
            &recipe.initrd,
            &recipe.medium,
        ]);
        assets.extend(staged.seed.as_ref());
        let mut pins = Vec::new();
        for (role, artifact) in plan.inputs() {
            let path = artifact.path_for(*role).map_err(|_| REFUSED)?;
            let pin = if role.writable() {
                PathPin::open(path, false, true)?
            } else {
                duplicate(assets.iter().find(|pin| pin.path == *path).ok_or(REFUSED)?)?
            };
            if artifact.identity() != Some(pin.identity) || artifact.pin() != pin.verified_content {
                return Err(REFUSED);
            }
            pins.push(pin);
        }
        let installer = if ticket.phase == Phase::Install {
            let remaining = env.by(cutoff).saturating_duration_since(Deadline::now());
            Some(
                InstallerBudget::start(InstallerRecipe::Ubuntu)
                    .stage(InstallerPhase::UbuntuInstall, remaining)
                    .ok_or(REFUSED)?,
            )
        } else {
            None
        };
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|_| ENDPOINT)?;
        let origin_port = plan.static_origin_lease().map(OriginPortLease::port);
        let refusal_trace = plan.has_refusal_trace();
        let (core, io, guarded_stdin) =
            env.launch(ticket, plan.clone(), pins, installer, cutoff)?;
        let peer = PeerId {
            pid: core.child.verify_live().map_err(|_| JOB)?,
            boot: id,
        };
        self.active = Some(Active {
            ticket,
            peer,
            core,
            io: Some(io),
            qmp: None,
            guarded_stdin,
            pipe: None,
            serial: staged.serial,
            origin_port,
            installer,
            guards: staged.guards,
            continued: false,
            installed: false,
            refusal_trace,
            fixture_shutdown: refusal_trace
                .then(|| fixture_shutdown::ShutdownResume::new(ticket, peer, true))
                .transpose()?,
            fixture_route: None,
        });
        Ok(peer)
    }

    fn prelaunch(
        &mut self,
        peer: PeerId,
        origin: Option<std::net::TcpListener>,
        cutoff: u64,
        cancel: &Shutdown,
    ) -> Result<(), NativeRefusal> {
        let env = &self.env;
        let active = self
            .active
            .as_mut()
            .filter(|active| active.peer == peer)
            .ok_or(JOB)?;
        let actual = origin
            .as_ref()
            .map(|socket| socket.local_addr().map_err(|_| ENDPOINT))
            .transpose()?;
        if actual
            != active
                .origin_port
                .map(|port| (std::net::Ipv4Addr::LOCALHOST, port).into())
        {
            return Err(ENDPOINT);
        }
        let (read, write) = active.io.take().ok_or(QMP)?;
        let setup = env.by(cutoff).min(Deadline::now() + Duration::from_mins(1));
        active
            .core
            .check_running(|| env.live(cutoff, true), false)?;
        active.core.child.resume_checked_with_handoff(
            cancel,
            Some(setup),
            &mut || env.live(cutoff, true),
            || {
                active.guards.clear();
                drop(origin);
            },
        )?;
        let token = &env.m4.held.token;
        let (qmp, pipe) = env.runtime.block_on(monitor_running(
            async {
                let pipe = connect_serial(
                    &active.serial,
                    &active.core.child,
                    token.account.0,
                    &token.entries(),
                    cancel,
                    setup.min(Deadline::now() + Duration::from_secs(10)),
                )
                .await?;
                let mut qmp = match active.installer {
                    Some(stage) => Qmp::installer_handshake(read, write, cancel, stage).await,
                    None => Qmp::handshake(read, write, cancel).await,
                }
                .map_err(|_| QMP)?;
                qmp.verify_whpx(cancel)
                    .await
                    .map_err(|_| NativeRefusal::WhpxUnverified)?;
                if qmp.status(cancel).await != Ok(crate::vm::qmp::RunStatus::Prelaunch) {
                    return Err(QMP);
                }
                if active.refusal_trace {
                    // A fresh fixture backend has no refusals and no armed
                    // drift checkpoint.
                    let trace_cutoff = env.cutoff(cutoff).restrict_deadline(setup);
                    let trace = qmp
                        .refusal_trace(cancel, trace_cutoff)
                        .await
                        .map_err(|_| NETWORK)?;
                    if !trace.is_empty() || trace.schedule().is_some() {
                        return Err(NETWORK);
                    }
                }
                Ok((qmp, pipe))
            },
            || active.core.check_running(|| env.live(cutoff, true), false),
            cancel,
            setup,
            |_| QMP,
        ))?;
        prove_before_guest(active, env, cutoff)?;
        active.qmp = Some(qmp);
        active.pipe = Some(pipe);
        Ok(())
    }

    fn cont(&mut self, peer: PeerId, cutoff: u64, cancel: &Shutdown) -> Result<(), NativeRefusal> {
        let env = &self.env;
        let active = self
            .active
            .as_mut()
            .filter(|active| active.peer == peer && !active.continued)
            .ok_or(QMP)?;
        prove_before_guest(active, env, cutoff)?;
        let core = &active.core;
        let port = active.origin_port;
        let trial_cutoff = env.cutoff(cutoff);
        let deadline = trial_cutoff.deadline();
        let dispatch_by = deadline.min(Deadline::now() + Duration::from_mins(1));
        if active.refusal_trace {
            let qmp = active.qmp.take().ok_or(QMP)?;
            let guarded = active.guarded_stdin.take().ok_or(NETWORK)?;
            let enter_cutoff = trial_cutoff.restrict_deadline(dispatch_by);
            let handoff = GuardedContHandoff::new(qmp, guarded);
            let qmp = env.runtime.block_on(core.monitor_cont_guarded(
                handoff,
                cancel,
                &mut || {
                    if let Some(port) = port {
                        witness::listener(&core.child, port)?.check(port, peer.pid)?;
                    }
                    env.live(cutoff, true)
                },
                || core.check_running(|| env.live(cutoff, true), active.installer.is_some()),
                enter_cutoff,
            ))?;
            active.qmp = Some(qmp);
        } else {
            let qmp = active.qmp.as_mut().ok_or(QMP)?;
            env.runtime.block_on(monitor_running(
                async {
                    core.dispatch_cont(
                        qmp,
                        cancel,
                        &mut || {
                            if let Some(port) = port {
                                witness::listener(&core.child, port)?.check(port, peer.pid)?;
                            }
                            env.live(cutoff, true)
                        },
                        Some(dispatch_by),
                    )
                    .await
                    .map_err(|error| match error {
                        InstallerFailureReason::Native(reason) => reason,
                        _ => QMP,
                    })
                },
                || core.check_running(|| env.live(cutoff, true), active.installer.is_some()),
                cancel,
                dispatch_by,
                |_| QMP,
            ))?;
        }
        let qmp = active.qmp.as_mut().ok_or(QMP)?;
        active.continued = true;
        if let Some(installer) = active.installer {
            env.runtime.block_on(monitor_running(
                async {
                    qmp.observe_installer_shutdown(cancel)
                        .await
                        .map_err(|_| QMP)?;
                    core.child
                        .reap(installer.deadline())
                        .await
                        .map_err(|_| JOB)?;
                    if core.child.exit_code() != Ok(0) {
                        return Err(JOB);
                    }
                    Ok(())
                },
                || core.check_running(|| env.live(cutoff, true), true),
                cancel,
                installer.deadline(),
                |_| QMP,
            ))?;
            active.installed = true;
        } else if active.ticket.phase != Phase::PublicFixture {
            use crate::vm::qmp::PortWatch;
            env.runtime.block_on(monitor_running(
                async {
                    let mut watch = PortWatch::default();
                    while !qmp
                        .port_change(crate::vm::qemu_args::GUEST_PORT_ID, &mut watch)
                        .await
                        .map_err(|_| ENDPOINT)?
                    {}
                    Ok(())
                },
                || core.check_running(|| env.live(cutoff, true), false),
                cancel,
                deadline.min(Deadline::now() + crate::vm::guest::GUEST_READY_BUDGET),
                |_| ENDPOINT,
            ))?;
        }
        Ok(())
    }

    fn listener(
        &mut self,
        peer: PeerId,
        port: u16,
        cutoff: u64,
    ) -> Result<Listener, NativeRefusal> {
        let active = self
            .active
            .as_ref()
            .filter(|active| active.peer == peer && active.origin_port == Some(port))
            .ok_or(ENDPOINT)?;
        self.env.live(cutoff, true)?;
        witness::listener(&active.core.child, port)
    }

    fn fixture_current(&mut self, peer: PeerId, cutoff: u64) -> Result<(), NativeRefusal> {
        let active = self
            .active
            .as_ref()
            .filter(|active| {
                active.peer == peer
                    && active.ticket.phase == Phase::PublicFixture
                    && active.continued
            })
            .ok_or(NETWORK)?;
        active
            .core
            .check_running(|| self.env.live(cutoff, false), false)
    }

    fn fixture_plan(&self) -> Option<(Hash, &arx_guest::fixture_probe::Plan)> {
        self.env
            .fixture_plan
            .as_ref()
            .map(|(hash, plan)| (*hash, plan))
    }

    fn fixture_before_lease(&mut self, peer: PeerId, cutoff: u64) -> Result<(), NativeRefusal> {
        self.fixture_current(peer, cutoff)?;
        self.env.sample_route()?;
        let plan = &self.env.fixture_plan.as_ref().ok_or(NETWORK)?.1;
        let baseline = fixture_route::selected(fixture_route::receiver(plan)?)?;
        self.env.watch.require_current()?;
        let active = self.active.as_mut().ok_or(NETWORK)?;
        if *active.fixture_route.get_or_insert(baseline) != baseline {
            return Err(NETWORK);
        }
        Ok(())
    }

    fn fixture_record_refusals(
        &mut self,
        ticket: Ticket,
        peer: PeerId,
    ) -> Result<(), NativeRefusal> {
        self.fixture_shutdown(ticket, peer)?.recorded_refusals()
    }

    fn fixture_route_restored(
        &mut self,
        peer: PeerId,
        _: &fixture_live::Refusals,
        ready: Hash,
        plan: &arx_guest::fixture_probe::Plan,
        cutoff: u64,
    ) -> Result<(), NativeRefusal> {
        self.fixture_current(peer, cutoff)?;
        let active = self.active.as_ref().ok_or(NETWORK)?;
        fixture_route::restored(plan, ready, self.env.anchor, cutoff, || {
            active
                .core
                .check_running(|| self.env.live(cutoff, false), false)
        })?;
        verify_restored_route(fixture_route::receiver(plan)?, active.fixture_route)?;
        self.fixture_current(peer, cutoff)
    }

    fn fixture_record_restore(
        &mut self,
        ticket: Ticket,
        peer: PeerId,
    ) -> Result<(), NativeRefusal> {
        self.fixture_shutdown(ticket, peer)?.restored_route()
    }

    fn fixture_record_report(&mut self, ticket: Ticket, peer: PeerId) -> Result<(), NativeRefusal> {
        self.fixture_shutdown(ticket, peer)?.verified_report()
    }

    fn fixture_resume_for_shutdown(
        &mut self,
        ticket: Ticket,
        peer: PeerId,
        cutoff: u64,
    ) -> Result<(), NativeRefusal> {
        self.fixture_current(peer, cutoff)?;
        // Capture the trial cutoff once (sampling Tokio time before boot
        // uptime); the drain carries it intact to QMP, the guarded stdin
        // worker, and native custody checks.
        let trial = self.env.cutoff(cutoff);
        let env = &self.env;
        let _guard = env.runtime.enter();
        let plan = &env.fixture_plan.as_ref().ok_or(NETWORK)?.1;
        let active = self.active.as_mut().ok_or(NETWORK)?;
        let baseline = active.fixture_route;
        active
            .fixture_shutdown
            .as_mut()
            .ok_or(NETWORK)?
            .consume(ticket, peer, trial, || {
                verify_restored_route(fixture_route::receiver(plan)?, baseline)?;
                let uptime = boot::uptime();
                if env.cancel.is_cancelled() || !trial.open(Deadline::now(), uptime) {
                    return Err(NETWORK);
                }
                Ok(())
            })
    }

    fn verify_host_port(&self, port: u16, nonce: Id) -> Result<(), NativeRefusal> {
        self.env
            .host_port
            .as_ref()
            .ok_or(NETWORK)?
            .verify(port, nonce)
    }

    fn fixture_arm_drift(
        &mut self,
        peer: PeerId,
        schedule: Hash,
        retries: &[(
            arx_guest::fixture_probe::Probe,
            arx_guest::fixture_probe::Attempt,
        )],
        cutoff: u64,
    ) -> Result<(), NativeRefusal> {
        self.fixture_before_lease(peer, cutoff)?;
        let remaining = cutoff.saturating_sub(self.clock().mono_ms);
        let arm = fixture_backend::arm(schedule, retries, remaining)?;
        self.fixture_qmp(peer, cutoff, async |qmp, cancel, bound| {
            qmp.drift_arm(cancel, bound, &arm).await
        })
    }

    fn fixture_held_retry(
        &mut self,
        peer: PeerId,
        record: &fixture_sequence::Attestation,
        schedule: Hash,
        cutoff: u64,
    ) -> Result<fixture_sequence::HeldRetry, NativeRefusal> {
        let trace = self.fixture_trace(peer, schedule, cutoff)?;
        fixture_backend::held(&trace, record, self.env.anchor.origin_mono_ms)
    }

    fn fixture_refusals(
        &mut self,
        peer: PeerId,
        evidence: &fixture_sequence::ScheduledEvidence,
        request: &CaptureRequest<'_>,
        window: std::ops::Range<u64>,
    ) -> Result<fixture_live::Refusals, NativeRefusal> {
        self.fixture_current(peer, window.end)?;
        let plan = &self.env.fixture_plan.as_ref().ok_or(NETWORK)?.1;
        let receiver = fixture_route::receiver(plan)?;
        let active = self.active.as_ref().ok_or(NETWORK)?;
        let baseline = active.fixture_route.ok_or(NETWORK)?;
        let poisoned = active.core.guarded_poisoned.clone().ok_or(NETWORK)?;
        let mut abort = crate::vm::windows::PoisonOnDroppedRelease {
            guarded_poisoned: Some(&poisoned),
            completed: false,
        };
        let anchor = self.env.anchor;
        let lease =
            fixture_route::wait_applied(plan, evidence.lease_ready, anchor, window.end, || {
                active
                    .core
                    .check_running(|| self.env.live(window.end, false), false)
            })?;
        let relative = |tick: u64| tick.checked_sub(anchor.origin_mono_ms).ok_or(NETWORK);
        let route_at = relative(lease.created_ms)?;
        fixture_backend::verify_transition(evidence, route_at)?;
        let gate_cutoff = window.end.min(relative(lease.expires_ms)?);
        let current_route = || lease.selected(receiver, baseline);
        let route = current_route()?;
        let paused_ms = loop {
            if current_route()? != route {
                return Err(NETWORK);
            }
            let paused = self.fixture_qmp(peer, gate_cutoff, async |qmp, cancel, bound| {
                qmp.fixture_paused(cancel, bound).await
            })?;
            let now = self.clock().mono_ms;
            if paused && now > route_at {
                break now;
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        let before_gate_route = current_route()?;
        if route != before_gate_route {
            return Err(NETWORK);
        }
        let before_gate_ms = self.clock().mono_ms;
        self.fixture_qmp(peer, gate_cutoff, async |qmp, cancel, bound| {
            qmp.drift_release(cancel, bound).await
        })?;
        let trace = self.fixture_trace(peer, evidence.schedule, gate_cutoff)?;
        let (drift, regular_trace) = fixture_backend::refusals(
            &trace,
            evidence,
            request.targets,
            window,
            anchor.origin_mono_ms,
        )?;
        let last_refusal = drift.last().ok_or(NETWORK)?.refused_ms;
        // The backend and qualifier use the same boot tick, which can be
        // identical across several round trips. Sample the first later tick.
        let sample_until = std::time::Instant::now() + Duration::from_millis(250);
        while self.clock().mono_ms <= last_refusal {
            self.fixture_current(peer, gate_cutoff)?;
            if std::time::Instant::now() >= sample_until {
                return Err(NETWORK);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let after_gate_route = current_route()?;
        if route != after_gate_route {
            return Err(NETWORK);
        }
        let after_gate_ms = self.clock().mono_ms;
        self.fixture_current(peer, gate_cutoff)?;
        abort.completed = true;
        Ok(fixture_live::Refusals {
            route: witness::RouteChange {
                at_ms: route_at,
                before: baseline,
                after: route,
            },
            paused_ms,
            before_gate_ms,
            after_gate_ms,
            before_gate_route,
            after_gate_route,
            drift,
            regular_trace,
        })
    }

    fn after_fixture(&mut self, cutoff: u64) -> Result<(), NativeRefusal> {
        if self.active.is_some() || self.env.watch.require_current().is_ok() {
            return Err(NETWORK);
        }
        self.env.live(cutoff, false)?;
        // The sole handoff follows verified signed drift and fixture release.
        self.env.watch = self.env.inputs.arm_route_watch()?;
        self.env.sample_route()?;
        Ok(())
    }

    fn drain(&mut self, ticket: Ticket, cutoff: u64) -> Result<Release, NativeRefusal> {
        if self
            .active
            .as_ref()
            .is_none_or(|active| active.ticket != ticket)
        {
            return Err(JOB);
        }
        let mut active = self.active.take().ok_or(JOB)?;
        let release_cutoff = self.env.cutoff(cutoff);
        let env = &self.env;
        let clocks =
            crate::vm::windows::guarded_stdin::SystemClocks::new(env.runtime.handle().clone());
        let restored_receiver = env
            .fixture_plan
            .as_ref()
            .and_then(|(_, plan)| fixture_route::receiver(plan).ok());
        let (release, within_trial) = env.runtime.block_on(drain_active(
            &mut active,
            env.cancel,
            release_cutoff,
            &clocks,
            restored_receiver,
        ));
        let peer = active.peer;
        drop(active);
        drain_release_outcome(release, within_trial)?;
        if ticket.phase == Phase::Install {
            self.installed = Some(self.installed_pair()?);
        }
        Ok(Release {
            peer,
            process_exited: true,
            empty_job: true,
            workers_joined: true,
            shutdown: super::ShutdownRelease {
                writers_excluded: true,
                clean_guest_shutdown: true,
            },
        })
    }

    fn dispose(&mut self, scope: Scope, cutoff: u64) -> Result<WorkspaceRelease, NativeRefusal> {
        if self.active.is_some() || self.staged.is_some() || scope != self.env.scope {
            return Err(REFUSED);
        }
        inventory::binding(self.env.root)?;
        self.installed = None;
        for &(name, id) in &self.leaves {
            if Deadline::now() >= self.env.by(cutoff) {
                return Err(REFUSED);
            }
            sink::discard_owned(&self.env.root.leaf, name, id).map_err(|_| REFUSED)?;
        }
        Ok(WorkspaceRelease {
            scope,
            owned_leaves_absent: true,
            helpers_joined: true,
        })
    }

    fn copies_independent_and_original_unchanged(&mut self) -> bool {
        let Some(pair) = self.installed.as_ref() else {
            return false;
        };
        pair.iter()
            .zip([DISK_FILE_MAX, FIRMWARE_MAX])
            .all(|(pin, max)| {
                inventory::binding(pin).is_ok()
                    && pin.verified_content.is_some_and(|expected| {
                        launch::hash_held(
                            &pin.leaf,
                            max,
                            self.env.by(MAX_TRIAL_MS).into_std(),
                            &|| self.env.cancel.is_cancelled(),
                        )
                        .ok()
                            == Some(expected)
                    })
            })
    }
}

fn verify_restored_route(
    receiver: std::net::Ipv4Addr,
    baseline: Option<witness::ObservedRoute>,
) -> Result<(), NativeRefusal> {
    verify_restored_route_with(receiver, baseline, fixture_route::selected)
}

pub(super) fn verify_restored_route_with(
    receiver: std::net::Ipv4Addr,
    baseline: Option<witness::ObservedRoute>,
    select: impl FnOnce(std::net::Ipv4Addr) -> Result<witness::ObservedRoute, NativeRefusal>,
) -> Result<(), NativeRefusal> {
    let route = select(receiver)?;
    (baseline == Some(route)).then_some(()).ok_or(NETWORK)
}

pub(super) struct Serial;

async fn drain_active(
    active: &mut Active<'_>,
    cancel: &Shutdown,
    release_cutoff: fixture_shutdown::TrialCutoff,
    clocks: &dyn crate::vm::qmp::guarded_stdin::ClockSource,
    restored_receiver: Option<std::net::Ipv4Addr>,
) -> (StopDisposition, bool) {
    use fixture_shutdown::DrainPath;
    let deadline = release_cutoff.deadline();
    let open = |trial: fixture_shutdown::TrialCutoff| trial.is_open(clocks);
    let trial = active
        .fixture_shutdown
        .as_ref()
        .and_then(fixture_shutdown::ShutdownResume::trial);
    let path = fixture_shutdown::drain_path(
        active.installer.is_some(),
        active.continued,
        active.fixture_shutdown.as_ref(),
        open,
    );
    let bounds = match (path, trial) {
        (DrainPath::FixtureResume, Some(trial)) => Some(fixture_shutdown::drain_bounds(
            trial,
            release_cutoff,
            clocks.tokio_now(),
        )),
        _ => None,
    };
    let qmp_release_deadline = deadline
        .checked_sub(Duration::from_secs(3))
        .unwrap_or_else(|| clocks.tokio_now());
    let shutdown = match (path, active.qmp.take()) {
        (DrainPath::Installer, _) => active.installed,
        (DrainPath::Powerdown, Some(qmp)) => {
            tokio::time::timeout_at(qmp_release_deadline, qmp.powerdown(cancel))
                .await
                .is_ok_and(|result| result.is_ok())
        }
        // Carry both clocks intact to QMP and the guarded stdin worker,
        // restricted only by a shorter release budget and never extended by a
        // fresh 30 s release budget. If an OS deschedule occurs between the
        // worker's final monotonic check and `WriteFile`, at most that single
        // frame can reach the pipe and the post-write poison forces checked
        // release (`release_checked_child`): a live owning Job is terminated
        // (`DirtyRelease`), an already-empty Job still refuses `CleanRelease`
        // (`DirtyRelease`), and any failure to terminate or verify exit, empty
        // Job, joined workers, or writer exclusion yields `ChargedQuarantine`.
        // In every poisoned case the drain refuses clean release
        // (`TeardownUncertain`) and retains the charge.
        (DrainPath::FixtureResume, Some(qmp)) => match (trial, bounds, restored_receiver) {
            (Some(trial), Some(bounds), Some(receiver)) => {
                let baseline = active.fixture_route;
                fixture_shutdown::execute_fixture_resume(
                    qmp,
                    cancel,
                    trial,
                    bounds,
                    clocks,
                    move || verify_restored_route(receiver, baseline).is_ok(),
                )
                .await
            }
            _ => false,
        },
        (DrainPath::Powerdown | DrainPath::FixtureResume | DrainPath::Uncertain, _) => false,
    };
    // A failure before startup handoff can leave the sender in Active.
    drop(active.guarded_stdin.take());
    drop(active.pipe.take());
    finalize_drain(active, shutdown, trial, bounds, release_cutoff, clocks).await
}

pub(super) fn drain_release_outcome(
    release: StopDisposition,
    within_trial: bool,
) -> Result<(), NativeRefusal> {
    if release != StopDisposition::CleanRelease || !within_trial {
        return Err(JOB);
    }
    Ok(())
}

fn combine_unclean_disposition(
    initial: StopDisposition,
    follow_up: Option<StopDisposition>,
) -> StopDisposition {
    if initial == StopDisposition::ChargedQuarantine
        || follow_up == Some(StopDisposition::ChargedQuarantine)
    {
        StopDisposition::ChargedQuarantine
    } else {
        StopDisposition::DirtyRelease
    }
}

pub(super) struct DrainFinalizeTarget<'a> {
    pub(super) child: &'a mut crate::vm::windows::Child,
    pub(super) workers: &'a mut crate::vm::windows::WorkerSet,
    pub(super) workers_ended: &'a mut Option<crate::vm::windows::WorkersEnded>,
    pub(super) guarded_poisoned: Option<&'a std::sync::atomic::AtomicBool>,
    pub(super) fixture_shutdown: Option<&'a fixture_shutdown::ShutdownResume>,
}

pub(super) struct DrainFinalizeSpec<'a> {
    pub(super) shutdown: bool,
    pub(super) trial: Option<fixture_shutdown::TrialCutoff>,
    pub(super) bounds: Option<fixture_shutdown::DrainBounds>,
    pub(super) release_cutoff: fixture_shutdown::TrialCutoff,
    pub(super) clocks: &'a dyn crate::vm::qmp::guarded_stdin::ClockSource,
}

pub(super) async fn finalize_drain_child(
    target: DrainFinalizeTarget<'_>,
    spec: DrainFinalizeSpec<'_>,
    reopen_writers: impl Fn() -> std::io::Result<crate::vm::windows::HeldWriters>
    + Clone
    + Send
    + 'static,
    verify_release: impl Fn() -> bool + Clone + Send + 'static,
) -> (StopDisposition, bool) {
    let deadline = spec.release_cutoff.deadline();
    let open = |cutoff: fixture_shutdown::TrialCutoff| cutoff.is_open(spec.clocks);
    let clean_bound = spec.bounds.map_or(deadline, |b| b.clean_bound);
    let reap_release_deadline = deadline
        .checked_sub(Duration::from_secs(2))
        .unwrap_or_else(|| spec.clocks.tokio_now());
    let reap_by = spec.bounds.map_or(reap_release_deadline, |b| b.reap_by);
    let failure_bound = spec.bounds.map_or(deadline, |b| b.failure_bound);
    let poisoned = target
        .guarded_poisoned
        .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire));
    let exited = !poisoned
        && spec.shutdown
        && target.child.reap(reap_by).await.is_ok()
        && spec.trial.is_none_or(open);
    let (clean, release_bound) = if exited {
        (target.child.exit_code() == Ok(0), clean_bound)
    } else if poisoned {
        // Guarded-stdin poison delegates checked worker stop and live
        // owning-Job termination directly to `release_checked_child` (#532)
        // under the bounded failure teardown window.
        (false, failure_bound)
    } else {
        // Keep the existing bounded failure teardown available after trial
        // expiry or a failed graceful shutdown.
        target.workers.stop();
        if !matches!(target.child.job.active(), Ok(0)) && target.child.job.terminate().is_err() {
            return (StopDisposition::ChargedQuarantine, false);
        }
        (false, failure_bound)
    };
    let mut release = crate::vm::windows::release_checked_child(
        crate::vm::windows::ReleaseChild {
            child: target.child,
            workers: target.workers,
            workers_ended: target.workers_ended,
            guarded_poisoned: target.guarded_poisoned,
        },
        !poisoned && spec.shutdown && exited,
        clean,
        release_bound,
        reopen_writers.clone(),
        verify_release.clone(),
    )
    .await
    .0;
    let within_trial = fixture_shutdown::release_within_trial(target.fixture_shutdown, open);
    if (release != StopDisposition::CleanRelease || !within_trial) && exited {
        target.workers.stop();
        let job_empty = matches!(target.child.job.active(), Ok(0));
        if !job_empty && target.child.job.terminate().is_err() {
            return (StopDisposition::ChargedQuarantine, false);
        }
        let follow_up = if target.workers_ended.is_none() || !job_empty {
            Some(
                crate::vm::windows::release_checked_child(
                    crate::vm::windows::ReleaseChild {
                        child: target.child,
                        workers: target.workers,
                        workers_ended: target.workers_ended,
                        guarded_poisoned: target.guarded_poisoned,
                    },
                    false,
                    false,
                    failure_bound,
                    reopen_writers,
                    verify_release,
                )
                .await
                .0,
            )
        } else {
            None
        };
        release = combine_unclean_disposition(release, follow_up);
    }
    (release, within_trial)
}

async fn finalize_drain(
    active: &mut Active<'_>,
    shutdown: bool,
    trial: Option<fixture_shutdown::TrialCutoff>,
    bounds: Option<fixture_shutdown::DrainBounds>,
    release_cutoff: fixture_shutdown::TrialCutoff,
    clocks: &dyn crate::vm::qmp::guarded_stdin::ClockSource,
) -> (StopDisposition, bool) {
    let reopen = active.core.writer_reopener();
    finalize_drain_child(
        DrainFinalizeTarget {
            child: &mut active.core.child,
            workers: &mut active.core.workers,
            workers_ended: &mut active.core.workers_ended,
            guarded_poisoned: active.core.guarded_poisoned.as_deref(),
            fixture_shutdown: active.fixture_shutdown.as_ref(),
        },
        DrainFinalizeSpec {
            shutdown,
            trial,
            bounds,
            release_cutoff,
            clocks,
        },
        reopen,
        || true,
    )
    .await
}

impl PhaseHost<'_> {
    fn fixture_qmp<T>(
        &mut self,
        peer: PeerId,
        cutoff: u64,
        dispatch: impl AsyncFnOnce(&mut PipeQmp, &Shutdown, TrialCutoff) -> Result<T, ChannelError>,
    ) -> Result<T, NativeRefusal> {
        let env = &self.env;
        let active = self
            .active
            .as_mut()
            .filter(|active| active.peer == peer && active.continued && active.refusal_trace)
            .ok_or(NETWORK)?;
        let core = &active.core;
        let poisoned = core.guarded_poisoned.as_deref().ok_or(NETWORK)?;
        let mut abort = crate::vm::windows::PoisonOnDroppedRelease {
            guarded_poisoned: Some(poisoned),
            completed: false,
        };
        let qmp = active.qmp.as_mut().ok_or(NETWORK)?;
        let bound = env
            .cutoff(cutoff)
            .restrict_deadline(Deadline::now() + Duration::from_secs(10));
        let result = env.runtime.block_on(monitor_running(
            async { dispatch(qmp, env.cancel, bound).await.map_err(|_| NETWORK) },
            || core.check_running(|| env.live(cutoff, false), false),
            env.cancel,
            bound.deadline(),
            |_| NETWORK,
        ));
        if result.is_ok()
            && boot::uptime() < env.anchor.origin_mono_ms.saturating_add(cutoff)
            && !poisoned.load(std::sync::atomic::Ordering::Acquire)
            && !env.cancel.is_cancelled()
            && Deadline::now() < bound.deadline()
        {
            abort.completed = true;
            result
        } else {
            drop(abort);
            qmp.close_stream();
            Err(result.err().unwrap_or(NETWORK))
        }
    }

    fn fixture_trace(
        &mut self,
        peer: PeerId,
        schedule: Hash,
        cutoff: u64,
    ) -> Result<RefusalTrace, NativeRefusal> {
        self.fixture_qmp(peer, cutoff, async |qmp, cancel, bound| {
            let trace = qmp.refusal_trace(cancel, bound).await?;
            if trace.schedule() != Some(&schedule) || trace.is_empty() {
                return Err(ChannelError::Unexpected);
            }
            Ok(trace)
        })
    }

    fn fixture_shutdown(
        &mut self,
        ticket: Ticket,
        peer: PeerId,
    ) -> Result<&mut fixture_shutdown::ShutdownResume, NativeRefusal> {
        self.active
            .as_mut()
            .filter(|active| active.ticket == ticket && active.peer == peer && active.continued)
            .and_then(|active| active.fixture_shutdown.as_mut())
            .ok_or(NETWORK)
    }
}

impl Guest<PhaseHost<'_>> for Serial {
    fn exchange(
        &mut self,
        peer: PeerId,
        frame: Vec<u8>,
        cutoff: u64,
        host: &mut PhaseHost<'_>,
    ) -> Result<Reply, NativeRefusal> {
        serial_exchange(host, peer, &frame, cutoff, None)
    }

    fn fixture_exchange(
        &mut self,
        ticket: Ticket,
        peer: PeerId,
        request: arx_guest::fixture_probe::Request,
        host: &mut PhaseHost<'_>,
    ) -> Result<arx_guest::fixture_probe::Reply, NativeRefusal> {
        use arx_guest::fixture_probe as wire;
        let wire::Request::FixtureProbe {
            attempt, budget_ms, ..
        } = request;
        host.fixture_shutdown(ticket, peer)?
            .allow_probe(ticket, peer)?;
        if ticket.scope.run != attempt.binding.run
            || peer.boot != attempt.binding.boot
            || ticket.challenge.generation != attempt.binding.generation
            || ticket.challenge.nonce != attempt.binding.nonce
        {
            return Err(ENDPOINT);
        }
        let mut encoded = Vec::new();
        wire::write_frame(&mut encoded, &request).map_err(|_| ENDPOINT)?;
        let reply = serial_exchange(
            host,
            peer,
            &encoded,
            attempt.binding.window[1],
            Some((ticket, budget_ms)),
        )?;
        let mut bytes = reply.frame.as_slice();
        let result = wire::read_frame(&mut bytes)
            .map_err(|_| ENDPOINT)?
            .ok_or(ENDPOINT)?;
        bytes.is_empty().then_some(result).ok_or(ENDPOINT)
    }
}

/// One bounded frame round trip on the held serial pipe. The caller proves
/// the peer before and after and bounds the whole exchange by its deadline.
async fn exchange_frame<P>(
    pipe: &mut P,
    frame: &[u8],
    max_frame: usize,
) -> Result<Vec<u8>, NativeRefusal>
where
    P: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    pipe.write_all(frame).await.map_err(|_| ENDPOINT)?;
    pipe.flush().await.map_err(|_| ENDPOINT)?;
    let len = pipe.read_u32().await.map_err(|_| ENDPOINT)? as usize;
    if !(1..=max_frame).contains(&len) {
        return Err(ENDPOINT);
    }
    let mut received = vec![0; len + 4];
    received[..4].copy_from_slice(&u32::try_from(len).map_err(|_| ENDPOINT)?.to_be_bytes());
    tokio::time::timeout(
        crate::vm::guest::FRAME_BOUND,
        pipe.read_exact(&mut received[4..]),
    )
    .await
    .map_err(|_| ENDPOINT)?
    .map_err(|_| ENDPOINT)?;
    Ok(received)
}

fn serial_exchange(
    host: &mut PhaseHost<'_>,
    peer: PeerId,
    frame: &[u8],
    cutoff: u64,
    fixture: Option<(Ticket, u16)>,
) -> Result<Reply, NativeRefusal> {
    let env = &host.env;
    let active = host
        .active
        .as_mut()
        .filter(|a| a.peer == peer && a.continued)
        .ok_or(ENDPOINT)?;
    let (max_frame, budget) = if let Some((ticket, budget_ms)) = fixture {
        active
            .fixture_shutdown
            .as_ref()
            .ok_or(ENDPOINT)?
            .allow_probe(ticket, peer)?;
        (
            arx_guest::fixture_probe::MAX_FRAME - 4,
            Duration::from_millis(u64::from(budget_ms)),
        )
    } else {
        if !matches!(active.ticket.phase, Phase::Detached | Phase::Endpoint) {
            return Err(ENDPOINT);
        }
        (arx_guest::MAX_FRAME, Duration::from_secs(90))
    };
    let pipe = active.pipe.as_mut().ok_or(ENDPOINT)?;
    let token = &env.m4.held.token;
    let core = &active.core;
    let deadline = env.by(cutoff).min(Deadline::now() + budget);
    let frame = env.runtime.block_on(monitor_running(
        async {
            prove_serial_peer(pipe, &core.child, token.account.0, &token.entries())?;
            let received = exchange_frame(pipe, frame, max_frame).await?;
            prove_serial_peer(pipe, &core.child, token.account.0, &token.entries())?;
            Ok(received)
        },
        || core.check_running(|| env.live(cutoff, true), false),
        env.cancel,
        deadline,
        |_| ENDPOINT,
    ))?;
    Ok(Reply { peer, frame })
}

#[cfg(test)]
mod tests {
    use super::*;

    // A fixture image without a responder: the endpoint reads the probe and
    // never answers, or starts a frame and stalls. The real frame exchange,
    // under the same monitor and deadline as `serial_exchange`, refuses with
    // `GuestEndpointUnverified`. Peer identity proof needs a real QEMU child.
    #[tokio::test(start_paused = true)]
    async fn silent_fixture_responder_times_out_as_an_unverified_endpoint() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let max = arx_guest::fixture_probe::MAX_FRAME - 4;
        let cancel = Shutdown::default();
        for partial in [false, true] {
            let (mut host, mut guest) = tokio::io::duplex(8192);
            let frame = b"\x00\x00\x00\x02{}".to_vec();
            let silent = async {
                let mut request = vec![0; frame.len()];
                guest.read_exact(&mut request).await.unwrap();
                if partial {
                    guest.write_all(&16u32.to_be_bytes()).await.unwrap();
                    guest.write_all(b"{").await.unwrap();
                }
                tokio::time::sleep(Duration::from_mins(2)).await;
                request
            };
            let budget =
                Duration::from_millis(u64::from(arx_guest::fixture_probe::MAX_OPERATION_MS));
            let started = Deadline::now();
            let exchange = async {
                let result = monitor_running(
                    exchange_frame(&mut host, &frame, max),
                    || Ok(()),
                    &cancel,
                    started + budget,
                    |_| ENDPOINT,
                )
                .await;
                (result, Deadline::now())
            };
            let ((result, finished), request) = tokio::join!(exchange, silent);
            assert_eq!(
                result,
                Err(NativeRefusal::GuestEndpointUnverified),
                "partial={partial}"
            );
            assert_eq!(request, frame);
            assert!(finished - started <= budget, "partial={partial}");
        }
    }

    #[test]
    fn independent_copy_requires_exact_source_length_and_respects_cancellation() {
        let bytes = vec![0xAB; (256 << 10) + 11];
        let by = Instant::now() + Duration::from_secs(5);
        let size = bytes.len() as u64;
        let mut destination = Vec::new();
        assert_eq!(
            copy_exact(&bytes[..], &mut destination, size, by, &|| false),
            Ok(())
        );
        assert_eq!(destination, bytes);
        for incorrect in [size - 1, size + 1] {
            assert_eq!(
                copy_exact(&bytes[..], io::sink(), incorrect, by, &|| false),
                Err(REFUSED)
            );
        }
        destination.clear();
        let cancelled = std::cell::Cell::new(false);
        assert_eq!(
            copy_exact(&bytes[..], &mut destination, size, by, &|| cancelled
                .replace(true)),
            Err(REFUSED)
        );
        assert_eq!(destination.len(), 256 << 10);
    }

    #[test]
    fn combine_unclean_disposition_never_downgrades_charged_quarantine() {
        assert_eq!(
            combine_unclean_disposition(StopDisposition::ChargedQuarantine, None),
            StopDisposition::ChargedQuarantine
        );
        assert_eq!(
            combine_unclean_disposition(
                StopDisposition::ChargedQuarantine,
                Some(StopDisposition::DirtyRelease),
            ),
            StopDisposition::ChargedQuarantine
        );
        assert_eq!(
            combine_unclean_disposition(
                StopDisposition::DirtyRelease,
                Some(StopDisposition::ChargedQuarantine),
            ),
            StopDisposition::ChargedQuarantine
        );
        assert_eq!(
            combine_unclean_disposition(StopDisposition::CleanRelease, None),
            StopDisposition::DirtyRelease
        );
        assert_eq!(
            combine_unclean_disposition(
                StopDisposition::DirtyRelease,
                Some(StopDisposition::DirtyRelease),
            ),
            StopDisposition::DirtyRelease
        );
    }
}
