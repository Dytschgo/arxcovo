//! Disposable Docker qualification. The collector verifies separately signed
//! receiver observations before sealing the checked native QEMU trial.
#[cfg(test)]
use super::io;
use super::{
    super::FileIdentity, ArtifactRole, BootIo, CheckedLaunchCore, Child, CollectMode, CommandPlan,
    Deserialize, Duration, Entry, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, File,
    GIB, InstallerFailureReason, InstallerStage, Instant, JOB_CPU_RATE, LaunchInputs, LocalPath,
    MAX_ENROLLMENT_BYTES, NativeRefusal, Node, OUTER_FLOOR, PSID, PathPin, PipeQmp, PlanKind, Qmp,
    SerialName, Serialize, Shutdown, SinkError, StopDisposition, WorkspaceCustody, allocated_under,
    boot, capacity, connect_serial, current_user, file_identity, foreground, hypervisor_present,
    inventory, launch, listing, local, monitor_running, open_relative, platform, prove_serial_peer,
    ram_policy, read_bounded, recipe, require_held_private, sink, static_compose, user_sid,
    windows_revision,
};
use crate::vm::{
    Id,
    paths::Artifact,
    public_egress::{EgressMode, qualification::SealProfile},
    qemu_args::BootRecipe,
    qualification_record::{
        COLLECTOR, Class, Diagnostic, DockerDependencies, DockerOpenNetworkObservation, Hash,
        Instant2, MAX_TRIAL_MS, Observation, Origin, Record, RunError, Stage, StageResult,
        canonical, clocks_agree, digest, produce_bundle, stages,
    },
};
use arx_guest::compose::{COMPOSE_PROTOCOL_VERSION, ComposeResponse};
use arx_guest::docker_trial::{BootMode, Challenge, TrialRequest, TrialResponse};
use std::io::Write;

pub(super) mod capture_mailbox;
mod fixture_backend;
mod fixture_composite;
pub(in crate::vm::windows::qualification) mod fixture_live;
mod fixture_operands;
mod fixture_route;
mod fixture_schedule;
pub(in crate::vm::windows::qualification) mod fixture_sequence;
pub(in crate::vm::windows::qualification) mod fixture_shutdown;
mod host_port;
pub(super) mod journal;
pub(super) mod native;
pub(super) mod origin;
pub(super) use origin::profile_pin as origin_profile_pin;
pub(in crate::vm::windows) mod witness;
use journal::{ReleaseWindow, Settlement};
use witness::{CaptureRequest, Listener, ReceiverEnrollment, RouteSample, Target};

const REFUSED: NativeRefusal = NativeRefusal::PathCustodyUnverified;
// Simultaneous worst-case allocation of the fixture, original and both
// independent verification pairs, including qcow2 metadata, VARS and seed.
const PEAK_BYTES: u64 = 4 * (33 << 30) + (1 << 30);
const CHARGE_FILE: &str = "docker-trial.charge";
const RELEASE_BUDGET_MS: u64 = 30_000;

#[derive(Deserialize)]
struct EnrollmentClass {
    class: Class,
}

pub(super) fn require_enrollment(bytes: &[u8]) -> Result<(), NativeRefusal> {
    match serde_json::from_slice::<EnrollmentClass>(bytes) {
        Ok(EnrollmentClass {
            class: Class::Docker,
        }) => Ok(()),
        _ => Err(NativeRefusal::QualificationMissing),
    }
}

impl From<NativeRefusal> for RunError {
    fn from(reason: NativeRefusal) -> Self {
        Self::Native(reason)
    }
}

struct QualifiedEnrollment {
    path: LocalPath,
    source: PathPin,
    enrollment: static_compose::enrollment::Enrollment,
    ram_policy: ram_policy::RamPolicy,
    selected: crate::config::TestQualificationSelection,
    m4: foreground::QualifierTestInputs,
}

fn open_qualified_enrollment(
    enrollment: &str,
    evidence: &LocalPath,
    pin: Option<Hash>,
    user: &[usize],
) -> Result<QualifiedEnrollment, RunError> {
    let path = local(enrollment)?;
    let source = PathPin::open(&path, false, false)?;
    if path.overlaps(evidence) || !sink::held_private(&source.leaf, user_sid(user)) {
        return Err(RunError::Native(REFUSED));
    }
    let bytes = read_bounded(&source.leaf, MAX_ENROLLMENT_BYTES)
        .map_err(|_| NativeRefusal::QualificationMissing)?;
    require_enrollment(&bytes)?;
    let (enrollment, ram_policy) =
        static_compose::enrollment::Enrollment::parse_for_collection(&bytes, pin, boot::now().utc)?;
    let profile = enrollment.runtime_profile.file();
    let profile = static_compose::hold_file(profile.path, profile.pin, MAX_ENROLLMENT_BYTES)?;
    if profile.path.overlaps(evidence) || !sink::held_private(&profile.leaf, user_sid(user)) {
        return Err(RunError::Native(REFUSED));
    }
    let config = crate::config::VmRuntimeProfile::parse(&static_compose::held_bytes(
        &profile,
        MAX_ENROLLMENT_BYTES,
    )?)
    .map_err(|_| NativeRefusal::QualificationMissing)?;
    let selected = config
        .test_qualification()
        .filter(|_| config.enabled())
        .ok_or(NativeRefusal::QualificationMissing)?;
    if [selected.dossier(), selected.enrollment()]
        .into_iter()
        .any(|candidate| candidate.overlaps(evidence))
    {
        return Err(RunError::Native(REFUSED));
    }
    let m4 = foreground::QualifierTestInputs::open(&selected)?;
    let scope = m4.held.scope.as_ref().ok_or(REFUSED)?;
    if [
        &scope.production.root.path,
        &scope.recipe.root.path,
        &m4.held.trial.path,
    ]
    .into_iter()
    .any(|root| root.overlaps(evidence) || root.overlaps(&path))
    {
        return Err(RunError::Native(REFUSED));
    }
    Ok(QualifiedEnrollment {
        path,
        source,
        enrollment,
        ram_policy,
        selected,
        m4,
    })
}

fn claim_evidence_and_custody(
    evidence_pin: PathPin,
    root: PathPin,
    user: &[usize],
    private_values: [&str; 7],
    anchor: crate::vm::qualification_record::BootAnchor,
    ram_policy: ram_policy::RamPolicy,
) -> Result<(sink::EvidenceDir, Custody, File), RunError> {
    let private_values = [
        private_values[0],
        private_values[1],
        private_values[2],
        root.path.as_str(),
        private_values[3],
        private_values[4],
        private_values[5],
        private_values[6],
    ];
    let evidence = sink::EvidenceDir::claim_with_ram_policy(
        evidence_pin,
        user_sid(user),
        &private_values,
        anchor,
        Some(ram_policy),
    )?;
    let custody = Custody::claim(root, &evidence, user_sid(user))?;
    let journal = custody.journal.try_clone().map_err(|_| REFUSED)?;
    Ok((evidence, custody, journal))
}

pub(super) fn qualify(
    enrollment: &str,
    evidence: &str,
    pin: Option<Hash>,
    runtime: &tokio::runtime::Runtime,
    cancel: &Shutdown,
) -> Result<Outcome, RunError> {
    let user = current_user().map_err(|_| RunError::Native(NativeRefusal::IdentityUnverified))?;
    let evidence = local(evidence)?;
    let QualifiedEnrollment {
        path,
        source,
        enrollment,
        ram_policy,
        selected,
        m4,
    } = open_qualified_enrollment(enrollment, &evidence, pin, &user)?;
    let scope = m4.held.scope.as_ref().ok_or(REFUSED)?;
    let mut seed = [0; 16];
    getrandom::fill(&mut seed).map_err(|_| REFUSED)?;
    let recipe = enrollment.recipe.hold(&m4.held, &m4.recipes, seed)?;
    let inputs =
        enrollment.hold_inputs(&evidence, CollectMode::QualifierReview, &m4.held, &recipe)?;
    let targets = bind_preflight_inputs(&inputs, selected.selection().seal_sha256, &evidence)?;
    let (root, execution_root, evidence_pin) =
        hold_trial_workspace_and_evidence(&m4, &enrollment, &evidence)?;
    let origin_ms = boot::uptime();
    let anchor = boot::capture(origin_ms)?;
    let (mailbox, capture) = open_capture_mailbox(
        &enrollment,
        &user,
        &[
            &path,
            &evidence,
            &scope.production.root.path,
            &scope.recipe.root.path,
            &m4.held.trial.path,
            &inputs.stock.root.path,
            &inputs.patched.bundle.root.path,
        ],
        origin_ms,
        cancel,
    )?;
    let (dependencies, watch) = inputs.measure_live(&targets)?;
    m4.require_current()?;
    let (stock, receiver_enrollment, fixture_plan, host_port) =
        prepare_trial_receivers(&inputs, runtime)?;
    let assets = native::Assets::hold(&inputs, &stock)?;
    let cwd = m4.held.trial.path.join("paused-cwd").map_err(|_| REFUSED)?;
    native::preclaim(&m4, &root, &cwd, &inputs, user_sid(&user), ram_policy)?;
    inventory::binding(&source)?;
    watch.require_current()?;
    if cancel.is_cancelled() || boot::uptime().saturating_sub(origin_ms) >= MAX_TRIAL_MS {
        return Err(RunError::Incomplete);
    }
    let (evidence, custody, journal) = claim_evidence_and_custody(
        evidence_pin,
        root,
        &user,
        [
            path.as_str(),
            evidence.as_str(),
            mailbox.as_str(),
            selected.dossier().as_str(),
            selected.enrollment().as_str(),
            inputs.stock.root.path.as_str(),
            inputs.patched.bundle.root.path.as_str(),
        ],
        anchor,
        ram_policy,
    )?;
    let host = native::PhaseHost::new(native::HostInputs {
        m4: &m4,
        source: &source,
        inputs: &inputs,
        assets: &assets,
        root: &execution_root,
        ram_policy,
        journal: &journal,
        scope: custody.scope,
        cwd,
        targets,
        receivers: &receiver_enrollment,
        fixture_plan,
        host_port,
        watch,
        topology: dependencies.topology,
        anchor,
        runtime,
        cancel,
    });
    Run {
        host,
        guest: native::Serial,
        capture,
        dependencies,
        stock: &stock,
        receiver_enrollment: receiver_enrollment.clone(),
        packages: recipe.bootstrap_packages,
        custody,
        evidence: &evidence,
        cancel,
        runtime,
    }
    .run()
}

fn hold_trial_workspace_and_evidence(
    m4: &foreground::QualifierTestInputs,
    enrollment: &static_compose::enrollment::Enrollment,
    evidence: &LocalPath,
) -> Result<(PathPin, PathPin, PathPin), RunError> {
    let workspace = enrollment.trial_workspace.as_ref().ok_or(REFUSED)?;
    let (root, execution_root) = native::hold_workspace(m4, workspace)?;
    let evidence_pin = capacity::walk(
        &capacity::MountManager,
        &m4.held.volumes[1],
        evidence,
        true,
        true,
    )?;
    Ok((root, execution_root, evidence_pin))
}

type PreparedTrialReceivers<'a> = (
    static_compose::StockBootInputs<'a>,
    witness::ReceiverEnrollment,
    Option<(Hash, arx_guest::fixture_probe::Plan)>,
    Option<host_port::Receiver>,
);

fn prepare_trial_receivers<'a>(
    inputs: &'a static_compose::HeldDockerInputs<'a>,
    runtime: &tokio::runtime::Runtime,
) -> Result<PreparedTrialReceivers<'a>, RunError> {
    let stock = inputs.stock_boot_inputs()?;
    let receiver_enrollment = inputs.receiver_enrollment()?;
    let fixture_plan = inputs.fixture_plan()?;
    if let Some((_, plan)) = &fixture_plan {
        fixture_operands::operations(receiver_enrollment.targets(), plan)?;
    }
    let host_port = receiver_enrollment
        .host_port()
        .map(|port| host_port::Receiver::bind(runtime, port))
        .transpose()?;
    Ok((stock, receiver_enrollment, fixture_plan, host_port))
}

fn open_capture_mailbox(
    enrollment: &static_compose::enrollment::Enrollment,
    user: &[usize],
    forbidden: &[&LocalPath],
    origin_ms: u64,
    cancel: &Shutdown,
) -> Result<(LocalPath, capture_mailbox::Mailbox), RunError> {
    let mailbox = local(
        enrollment
            .receiver_mailbox
            .as_deref()
            .ok_or(NativeRefusal::NetworkFenceUnverified)?,
    )?;
    let capture = capture_mailbox::Mailbox::open(
        &mailbox,
        user_sid(user),
        forbidden,
        origin_ms,
        cancel.clone(),
    )?;
    Ok((mailbox, capture))
}

/// The preflight stage after input custody and before any live measurement:
/// bind the held inputs to the selected M4 seal, then require the output to
/// still be an empty directory. `evidence` is opened read-only here; a claim
/// of the output may only follow a successful return.
pub(super) fn bind_preflight_inputs(
    inputs: &static_compose::HeldDockerInputs<'_>,
    selected_m4: Hash,
    evidence: &LocalPath,
) -> Result<[std::net::Ipv4Addr; 2], NativeRefusal> {
    let targets = inputs.bound_targets(selected_m4)?.addresses();
    let output = PathPin::open(evidence, true, false)?;
    if !sink::empty(&output.leaf)? {
        return Err(REFUSED);
    }
    Ok(targets)
}

#[cfg(test)]
#[test]
fn only_docker_enrollment_reaches_the_docker_gate() {
    use super::ram_policy::Enrollment;

    for bad in [
        br#"{"owner_sid":"example"}"#.as_slice(),
        br#"{"class":"test"}"#,
        br#"{"class":"static_origin"}"#,
        br#"{"class":"docker","class":"test"}"#,
    ] {
        assert_eq!(
            require_enrollment(bad),
            Err(NativeRefusal::QualificationMissing)
        );
        assert!(serde_json::from_slice::<Enrollment>(bad).is_err());
    }
    let docker = br#"{"class":"docker","owner_sid":"example"}"#;
    assert!(require_enrollment(docker).is_ok());
    assert!(static_compose::enrollment::Enrollment::parse(docker).is_err());
    assert!(serde_json::from_slice::<Enrollment>(docker).is_err());
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(super) enum Phase {
    PublicFixture,
    Install,
    Detached,
    Endpoint,
}

impl Phase {
    pub(super) fn plan<'a>(
        self,
        recipe: &'a BootRecipe<'a>,
        medium: Option<&'a Artifact>,
        fixture_profile: Option<(EgressMode, SealProfile)>,
    ) -> Result<CommandPlan<'a>, NativeRefusal> {
        let plan = match (self, medium, fixture_profile) {
            (Self::Install, Some(medium), None) => recipe.static_compose_installer(medium),
            (Self::Detached, None, None) => recipe.docker_trial_boot(BootMode::Detached),
            (Self::Endpoint, None, None) => recipe.docker_trial_boot(BootMode::Endpoint),
            (Self::PublicFixture, None, None) => recipe.plan(),
            (Self::PublicFixture, None, Some((mode, profile))) => {
                recipe.open_minimal_fixture(mode, Some(profile))
            }
            _ => return Err(REFUSED),
        }
        .map_err(|_| REFUSED)?;
        let expected = match self {
            Self::PublicFixture | Self::Endpoint => PlanKind::PublicEgressBoot,
            Self::Install => PlanKind::StaticComposeInstaller,
            Self::Detached => PlanKind::StaticComposeDetached,
        };
        (plan.kind() == expected).then_some(plan).ok_or(REFUSED)
    }

    fn fixture_plan<'a>(
        self,
        recipe: &'a BootRecipe<'a>,
        profile: Hash,
    ) -> Result<CommandPlan<'a>, NativeRefusal> {
        if self != Self::PublicFixture {
            return Err(REFUSED);
        }
        recipe
            .open_minimal_fixture_boot(EgressMode::Open, SealProfile::OpenMinimal, profile)
            .map_err(|_| REFUSED)
    }

    pub(super) fn leaves(self) -> [&'static str; 2] {
        match self {
            Self::PublicFixture => ["fixture.qcow2", "fixture.fd"],
            Self::Install => ["install.qcow2", "install.fd"],
            Self::Detached => ["detached.qcow2", "detached.fd"],
            Self::Endpoint => ["endpoint.qcow2", "endpoint.fd"],
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Scope {
    pub(super) run: Id,
    evidence: Hash,
    workspace: FileIdentity,
}

pub(super) struct Custody {
    scope: Scope,
    root: PathPin,
    journal: File,
    pairs: Vec<FileIdentity>,
    dispatched: u16,
    charged: bool,
    release_uncertain: bool,
    #[cfg(test)]
    pub(super) settlement_io: Option<SettlementIo>,
}

#[cfg(test)]
type SettlementIo = Box<dyn FnMut(&mut File, &[u8]) -> std::io::Result<()>>;

impl Custody {
    pub(super) fn claim(
        root: PathPin,
        evidence: &sink::EvidenceDir,
        owner: PSID,
    ) -> Result<Self, NativeRefusal> {
        if root.path.is_drive_root()
            || evidence.path().overlaps(&root.path)
            || !root.mutable
            || !sink::held_private(&root.leaf, owner)
            || !sink::empty(&root.leaf)?
        {
            return Err(REFUSED);
        }
        let scope = Scope {
            run: evidence.run(),
            evidence: evidence.scope(),
            workspace: root.identity,
        };
        let mut journal =
            sink::create_trial_journal(&root.leaf, CHARGE_FILE).map_err(|_| REFUSED)?;
        journal
            .write_all(&journal::header(scope))
            .map_err(|_| REFUSED)?;
        journal.sync_all().map_err(|_| REFUSED)?;
        Ok(Self {
            scope,
            root,
            journal,
            pairs: Vec::new(),
            dispatched: 0,
            charged: true,
            release_uncertain: false,
            #[cfg(test)]
            settlement_io: None,
        })
    }

    fn begin(&mut self, phase: Phase, peak_available: u64) -> Result<Ticket, NativeRefusal> {
        if !self.charged || peak_available < PEAK_BYTES || phase as u16 != self.dispatched {
            return Err(REFUSED);
        }
        inventory::binding(&self.root)?;
        let generation = u64::from(self.dispatched) + 1;
        // A failed append or sync can leave an intent beyond the last
        // confirmed phase. In that case there is no provable clean release.
        self.release_uncertain = true;
        self.journal
            .write_all(&[phase as u8])
            .map_err(|_| REFUSED)?;
        self.journal.sync_all().map_err(|_| REFUSED)?;
        self.dispatched += 1;
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(|_| REFUSED)?;
        Ok(Ticket {
            scope: self.scope,
            phase,
            challenge: Challenge { generation, nonce },
        })
    }

    fn bind(
        &mut self,
        ticket: Ticket,
        staged_scope: Scope,
        plan: &CommandPlan<'_>,
    ) -> Result<(), NativeRefusal> {
        if staged_scope != ticket.scope || ticket.scope != self.scope {
            return Err(REFUSED);
        }
        let mut binding = Vec::new();
        for (role, artifact) in plan.inputs() {
            let path = artifact.path_for(*role).map_err(|_| REFUSED)?;
            let leaf = match role {
                ArtifactRole::StaticDisk => Some(ticket.phase.leaves()[0]),
                ArtifactRole::StaticVars => Some(ticket.phase.leaves()[1]),
                ArtifactRole::UbuntuCidata => Some("install-seed.iso"),
                _ => None,
            };
            let id = artifact.identity().ok_or(REFUSED)?;
            if let Some(leaf) = leaf {
                if self.root.path.join(leaf).ok().as_ref() != Some(path)
                    || id.volume != self.scope.workspace.volume
                    || self.pairs.contains(&id)
                    || binding.contains(&id)
                {
                    return Err(REFUSED);
                }
                binding.push(id);
            } else if self.root.path.overlaps(path) {
                return Err(REFUSED);
            }
        }
        self.pairs.extend(binding);
        Ok(())
    }

    fn settle(
        &mut self,
        release: &WorkspaceRelease,
        window: ReleaseWindow,
        sample: impl FnOnce() -> (Instant2, bool),
    ) -> Settlement {
        if !self.charged
            || self.release_uncertain
            || release.scope != self.scope
            || !release.owned_leaves_absent
            || !release.helpers_joined
            || inventory::binding(&self.root).is_err()
        {
            return Settlement::UNCERTAIN;
        }
        let Ok(entries) = listing(&self.root.leaf) else {
            return Settlement::UNCERTAIN;
        };
        if !matches!(entries.as_slice(), [(name, attributes)]
            if name == CHARGE_FILE
                && attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0)
        {
            return Settlement::UNCERTAIN;
        }
        let Some((mut records, provisional)) = journal::provisional(release, self.dispatched)
        else {
            return Settlement::UNCERTAIN;
        };
        self.release_uncertain = true;
        if self
            .persist_settlement_record(&records[provisional..])
            .is_err()
        {
            return Settlement::UNCERTAIN;
        }
        // This sample is the release decision. The witness records it even
        // if writing the witness itself takes us past the deadline.
        let (now, cancelled) = sample();
        if let Some(reason) = window.refusal(now, cancelled) {
            return Settlement::Retained(Some(reason));
        }
        let witness = journal::append_witness(&mut records, window, now);
        let settlement = journal::replay(&records);
        // A reported I/O error leaves the live run retained. Replay can still
        // find a complete witness and prove the timely decision from disk.
        if !settlement.released() || self.persist_settlement_record(&records[witness..]).is_err() {
            return Settlement::UNCERTAIN;
        }
        self.charged = false;
        self.release_uncertain = false;
        settlement
    }

    fn persist_settlement_record(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        #[cfg(test)]
        if let Some(io) = &mut self.settlement_io {
            return io(&mut self.journal, bytes);
        }
        self.journal.write_all(bytes)?;
        self.journal.sync_all()
    }
}

/// A create intent in one disposable root. A peer can only consume it via
/// the collector after the sealed argv has been checked against that root.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Ticket {
    pub(super) scope: Scope,
    pub(super) phase: Phase,
    pub(super) challenge: Challenge,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct PeerId {
    pub(super) pid: u32,
    pub(super) boot: Id,
}

pub(super) struct ShutdownRelease {
    pub(super) writers_excluded: bool,
    pub(super) clean_guest_shutdown: bool,
}

pub(super) struct Release {
    pub(super) peer: PeerId,
    pub(super) process_exited: bool,
    pub(super) empty_job: bool,
    pub(super) workers_joined: bool,
    pub(super) shutdown: ShutdownRelease,
}

impl Release {
    fn clean(&self, peer: PeerId) -> bool {
        self.peer == peer
            && self.process_exited
            && self.empty_job
            && self.workers_joined
            && self.shutdown.writers_excluded
            && self.shutdown.clean_guest_shutdown
    }
}

pub(super) struct WorkspaceRelease {
    pub(super) scope: Scope,
    pub(super) owned_leaves_absent: bool,
    pub(super) helpers_joined: bool,
}

/// Metadata observed via the held guest transport, including the actual
/// server process ID. A wire reply alone cannot establish that identity.
pub(super) struct Reply {
    pub(super) peer: PeerId,
    pub(super) frame: Vec<u8>,
}

/// A stage returns the materials it actually prepared. The collector builds
/// argv from those materials while the prepared object still owns the holds.
pub(super) trait Prepared {
    fn scope(&self) -> Scope;
    fn recipe(&self) -> BootRecipe<'_>;
    fn dependency_medium(&self) -> Option<&Artifact>;
}

pub(super) struct CheckedBoot<'a> {
    ticket: Ticket,
    plan: CommandPlan<'a>,
}

impl<'a> CheckedBoot<'a> {
    pub(super) fn ticket(&self) -> Ticket {
        self.ticket
    }

    pub(super) fn argv(&self) -> &CommandPlan<'a> {
        &self.plan
    }
}

pub(super) trait Host {
    type Prepared: Prepared;
    fn clock(&self) -> Instant2;
    fn on_boot(&self) -> Result<(Instant2, Hash), NativeRefusal>;
    fn measure(&mut self) -> Result<DockerDependencies, NativeRefusal>;
    fn baseline(&mut self, stage: Stage) -> Result<Observation, NativeRefusal>;
    fn headroom(&mut self) -> Result<u64, NativeRefusal>;

    // Begin staging only after receiving the ticket. Implementations own
    // staged leaves and the child/job even when start or monitoring fails.
    fn stage(&mut self, ticket: Ticket, cutoff: u64) -> Result<Self::Prepared, NativeRefusal>;
    fn route(
        &mut self,
        boot: &CheckedBoot<'_>,
        peer: Option<PeerId>,
        cutoff: u64,
    ) -> Result<RouteSample, NativeRefusal>;
    fn receiver_targets(&mut self, ticket: Ticket) -> Result<Vec<Target>, NativeRefusal>;
    // Return only after verifying the suspended child, Job and executable.
    fn create_suspended(
        &mut self,
        boot: &CheckedBoot<'_>,
        cutoff: u64,
        cancel: &Shutdown,
    ) -> Result<PeerId, NativeRefusal>;
    // Resume the process through the checked edge, release the reserved
    // socket there, then prove QMP prelaunch with the guest vCPUs still paused.
    fn prelaunch(
        &mut self,
        peer: PeerId,
        origin: Option<std::net::TcpListener>,
        cutoff: u64,
        cancel: &Shutdown,
    ) -> Result<(), NativeRefusal>;
    fn cont(&mut self, peer: PeerId, cutoff: u64, cancel: &Shutdown) -> Result<(), NativeRefusal>;
    fn listener(&mut self, peer: PeerId, port: u16, cutoff: u64)
    -> Result<Listener, NativeRefusal>;
    fn drain(&mut self, ticket: Ticket, cutoff: u64) -> Result<Release, NativeRefusal>;
    fn dispose(&mut self, scope: Scope, cutoff: u64) -> Result<WorkspaceRelease, NativeRefusal>;
    fn copies_independent_and_original_unchanged(&mut self) -> bool;
    fn fixture_current(&mut self, peer: PeerId, cutoff: u64) -> Result<(), NativeRefusal>;
    fn after_fixture(&mut self, cutoff: u64) -> Result<(), NativeRefusal>;
    fn verify_host_port(&self, _: u16, _: Id) -> Result<(), NativeRefusal> {
        Err(NativeRefusal::NetworkFenceUnverified)
    }
    fn fixture_plan(&self) -> Option<(Hash, &arx_guest::fixture_probe::Plan)> {
        None
    }
    fn fixture_before_lease(&mut self, _: PeerId, _: u64) -> Result<(), NativeRefusal> {
        Err(NativeRefusal::NetworkFenceUnverified)
    }
    fn fixture_arm_drift(
        &mut self,
        _: PeerId,
        _: Hash,
        _: &[(
            arx_guest::fixture_probe::Probe,
            arx_guest::fixture_probe::Attempt,
        )],
        _: u64,
    ) -> Result<(), NativeRefusal> {
        Err(NativeRefusal::NetworkFenceUnverified)
    }
    fn fixture_held_retry(
        &mut self,
        _: PeerId,
        _: &fixture_sequence::Attestation,
        _: Hash,
        _: u64,
    ) -> Result<fixture_sequence::HeldRetry, NativeRefusal> {
        Err(NativeRefusal::NetworkFenceUnverified)
    }
    fn fixture_refusals(
        &mut self,
        _: PeerId,
        _: &fixture_sequence::ScheduledEvidence,
        _: &CaptureRequest<'_>,
        _: std::ops::Range<u64>,
    ) -> Result<fixture_live::Refusals, NativeRefusal> {
        Err(NativeRefusal::NetworkFenceUnverified)
    }
    fn fixture_route_restored(
        &mut self,
        _: PeerId,
        _: &fixture_live::Refusals,
        _: Hash,
        _: &arx_guest::fixture_probe::Plan,
        _: u64,
    ) -> Result<(), NativeRefusal> {
        Err(NativeRefusal::NetworkFenceUnverified)
    }
    fn fixture_resume_for_shutdown(
        &mut self,
        _: Ticket,
        _: PeerId,
        _: u64,
    ) -> Result<(), NativeRefusal> {
        Err(NativeRefusal::NetworkFenceUnverified)
    }
    fn fixture_record_refusals(&mut self, _: Ticket, _: PeerId) -> Result<(), NativeRefusal> {
        Err(NativeRefusal::NetworkFenceUnverified)
    }
    fn fixture_record_restore(&mut self, _: Ticket, _: PeerId) -> Result<(), NativeRefusal> {
        Err(NativeRefusal::NetworkFenceUnverified)
    }
    fn fixture_record_report(&mut self, _: Ticket, _: PeerId) -> Result<(), NativeRefusal> {
        Err(NativeRefusal::NetworkFenceUnverified)
    }
}

pub(super) trait Guest<H> {
    fn exchange(
        &mut self,
        peer: PeerId,
        frame: Vec<u8>,
        cutoff: u64,
        host: &mut H,
    ) -> Result<Reply, NativeRefusal>;
    fn fixture_exchange(
        &mut self,
        _: Ticket,
        _: PeerId,
        _: arx_guest::fixture_probe::Request,
        _: &mut H,
    ) -> Result<arx_guest::fixture_probe::Reply, NativeRefusal> {
        Err(NativeRefusal::GuestEndpointUnverified)
    }
}

pub(super) trait Capture {
    fn arm(
        &mut self,
        request: &CaptureRequest<'_>,
        current: &mut dyn FnMut() -> Result<(), NativeRefusal>,
    ) -> Result<Vec<u8>, NativeRefusal>;
    fn fixture(
        &mut self,
        request: &CaptureRequest<'_>,
        window: std::ops::Range<u64>,
        current: &mut dyn FnMut() -> Result<(), NativeRefusal>,
    ) -> Result<Vec<u8>, NativeRefusal>;
    fn start_live_fixture(
        &mut self,
        _: &CaptureRequest<'_>,
        _: std::ops::Range<u64>,
    ) -> Result<Vec<u8>, NativeRefusal> {
        Err(NativeRefusal::NetworkFenceUnverified)
    }
    fn live_step(
        &mut self,
        _: u16,
        _: std::ops::Range<u64>,
        _: &mut dyn FnMut() -> Result<(), NativeRefusal>,
    ) -> Result<Vec<u8>, NativeRefusal> {
        Err(NativeRefusal::NetworkFenceUnverified)
    }
    fn live_attempt(&mut self, _: u8, _: &[u8]) -> Result<(), NativeRefusal> {
        Err(NativeRefusal::NetworkFenceUnverified)
    }
    fn live_lease_ready(&mut self, _: &[u8]) -> Result<(), NativeRefusal> {
        Err(NativeRefusal::NetworkFenceUnverified)
    }
    fn live_refusals(&mut self, _: &[u8]) -> Result<(), NativeRefusal> {
        Err(NativeRefusal::NetworkFenceUnverified)
    }
    fn live_report(
        &mut self,
        _: std::ops::Range<u64>,
        _: &mut dyn FnMut() -> Result<(), NativeRefusal>,
    ) -> Result<Vec<u8>, NativeRefusal> {
        Err(NativeRefusal::NetworkFenceUnverified)
    }
    fn live_composite(
        &mut self,
        _: u8,
        _: std::ops::Range<u64>,
        _: &mut dyn FnMut() -> Result<(), NativeRefusal>,
    ) -> Result<Vec<u8>, NativeRefusal> {
        Err(NativeRefusal::NetworkFenceUnverified)
    }
}

pub(super) struct Run<'a, H, G, C> {
    pub(super) host: H,
    pub(super) guest: G,
    pub(super) capture: C,
    pub(super) dependencies: DockerDependencies,
    pub(super) stock: &'a static_compose::StockBootInputs<'a>,
    pub(super) receiver_enrollment: ReceiverEnrollment,
    pub(super) packages: Hash,
    pub(super) custody: Custody,
    pub(super) evidence: &'a sink::EvidenceDir,
    pub(super) cancel: &'a Shutdown,
    pub(super) runtime: &'a tokio::runtime::Runtime,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Outcome {
    Complete,
    Incomplete,
}

#[derive(Clone, Copy)]
pub(super) struct TrialFinish {
    finished: Instant2,
    settlement: Settlement,
    late: Option<Diagnostic>,
}

impl TrialFinish {
    pub(super) fn new(
        finished: Instant2,
        settlement: Settlement,
        late: Option<Diagnostic>,
    ) -> Self {
        Self {
            finished,
            settlement,
            late,
        }
    }

    pub(super) fn finished(self) -> Instant2 {
        self.finished
    }

    pub(super) fn permits_seal(self) -> bool {
        self.settlement.released() && self.late.is_none()
    }
}

struct RunningBoot<'a, 'plan> {
    peer: PeerId,
    ticket: Ticket,
    plan: &'a CommandPlan<'plan>,
    started_ms: u64,
    capture: Option<CaptureRequest<'a>>,
}

impl<H: Host, G: Guest<H>, C: Capture> Run<'_, H, G, C> {
    fn check_boot_deadline(&self, cutoff: u64) -> Result<(), NativeRefusal> {
        if self.cancel.is_cancelled() || self.host.clock().mono_ms >= cutoff {
            return Err(NativeRefusal::QualificationMissing);
        }
        Ok(())
    }

    fn build_checked_boot<'p>(
        &mut self,
        phase: Phase,
        ticket: Ticket,
        prepared: &'p H::Prepared,
        recipe: &'p BootRecipe<'p>,
    ) -> Result<CheckedBoot<'p>, NativeRefusal> {
        let fixture_profile = self
            .receiver_enrollment
            .capture_profile()
            .filter(|_| phase == Phase::PublicFixture)
            .map(|profile| (self.receiver_enrollment.mode(), profile.profile));
        let plan = match (fixture_profile, self.host.fixture_plan()) {
            (Some((EgressMode::Open, SealProfile::OpenMinimal)), Some((profile, _))) => {
                phase.fixture_plan(recipe, profile)
            }
            _ => phase.plan(recipe, prepared.dependency_medium(), fixture_profile),
        }?;
        self.custody.bind(ticket, prepared.scope(), &plan)?;
        if matches!(phase, Phase::Install | Phase::Detached) {
            self.stock.require_plan(&plan)?;
        }
        for (role, observed) in plan.inputs() {
            let expected = match role {
                ArtifactRole::PublicEgressQemu => self.dependencies.executable,
                ArtifactRole::PublicEgressPolicy => self.dependencies.policy,
                ArtifactRole::UbuntuInstallIso => self.dependencies.installer,
                ArtifactRole::ComposeDependencyMedium => self.dependencies.recipe.medium,
                _ => continue,
            };
            if observed.pin().is_none_or(|pin| pin.sha256 != expected) {
                return Err(REFUSED);
            }
        }
        Ok(CheckedBoot { ticket, plan })
    }

    fn arm_fixture_capture<'a>(
        &mut self,
        boot: &CheckedBoot<'_>,
        peer: PeerId,
        route: Option<witness::ObservedRoute>,
        targets: &'a [witness::Target],
        cutoff: u64,
    ) -> Result<CaptureRequest<'a>, NativeRefusal> {
        let route = route.ok_or(NativeRefusal::NetworkFenceUnverified)?;
        let origin_port = boot.argv().static_origin_lease().ok_or(REFUSED)?.port();
        let request = CaptureRequest {
            run: boot.ticket.scope.run,
            boot: peer.boot,
            generation: boot.ticket.challenge.generation,
            nonce: boot.ticket.challenge.nonce,
            route,
            topology: self.dependencies.topology,
            policy: self.dependencies.policy,
            origin_port,
            mode: (self.receiver_enrollment.mode() == crate::vm::public_egress::EgressMode::Open)
                .then_some(self.receiver_enrollment.mode()),
            host_port: self.receiver_enrollment.host_port(),
            profile_binding: self.receiver_enrollment.capture_profile(),
            targets,
            issued_ms: self.host.clock().mono_ms,
            cutoff_ms: cutoff,
        };
        let acknowledgement = self.capture.arm(&request, &mut || {
            witness::route(
                &self.host.route(boot, Some(peer), cutoff)?,
                boot,
                Some(peer),
                &self.dependencies,
            )
            .map(|_| ())
        })?;
        self.receiver_enrollment
            .require_armed(&request, &acknowledgement)?;
        self.check_boot_deadline(cutoff)?;
        let fresh_route = witness::route(
            &self.host.route(boot, Some(peer), cutoff)?,
            boot,
            Some(peer),
            &self.dependencies,
        )?;
        if route != fresh_route {
            return Err(NativeRefusal::NetworkFenceUnverified);
        }
        Ok(request)
    }

    fn prelaunch_peer_and_route(
        &mut self,
        boot: &CheckedBoot<'_>,
        peer: PeerId,
        public: bool,
        cutoff: u64,
    ) -> Result<Option<witness::ObservedRoute>, NativeRefusal> {
        if peer.pid == 0 || peer.boot == [0; 16] {
            return Err(NativeRefusal::GuestEndpointUnverified);
        }
        let origin = boot.argv().static_origin_lease();
        let socket = origin
            .map(|lease| {
                lease
                    .take_for_handoff()
                    .ok_or(NativeRefusal::GuestEndpointUnverified)
            })
            .transpose()?;
        self.check_boot_deadline(cutoff)?;
        self.host.prelaunch(peer, socket, cutoff, self.cancel)?;
        if let Some(lease) = origin {
            let port = lease.port();
            self.host
                .listener(peer, port, cutoff)?
                .check(port, peer.pid)?;
        }
        if public {
            Ok(Some(witness::route(
                &self.host.route(boot, Some(peer), cutoff)?,
                boot,
                Some(peer),
                &self.dependencies,
            )?))
        } else {
            Ok(None)
        }
    }

    fn run_boot<T>(
        &mut self,
        phase: Phase,
        issued: Instant2,
        cutoff: u64,
        verify: impl FnOnce(
            &mut H,
            &mut G,
            &mut C,
            &ReceiverEnrollment,
            RunningBoot<'_, '_>,
        ) -> Result<T, NativeRefusal>,
    ) -> Result<(T, PeerId), NativeRefusal> {
        let available = self.host.headroom()?;
        self.check_boot_deadline(cutoff)?;
        let ticket = self.custody.begin(phase, available)?;
        let prepared = self.host.stage(ticket, cutoff);
        let mut spawned = None;
        let result = (|| {
            let prepared = prepared.as_ref().map_err(|reason| *reason)?;
            let recipe = prepared.recipe();
            let boot = self.build_checked_boot(phase, ticket, prepared, &recipe)?;
            self.check_boot_deadline(cutoff)?;
            let public = boot.plan.kind() == PlanKind::PublicEgressBoot;
            let targets = if phase == Phase::PublicFixture {
                self.receiver_enrollment
                    .check_targets(self.host.receiver_targets(ticket)?)?
            } else {
                Vec::new()
            };
            if public {
                witness::route(
                    &self.host.route(&boot, None, cutoff)?,
                    &boot,
                    None,
                    &self.dependencies,
                )?;
            }
            self.check_boot_deadline(cutoff)?;
            let peer = self.host.create_suspended(&boot, cutoff, self.cancel)?;
            spawned = Some(peer);
            let route = self.prelaunch_peer_and_route(&boot, peer, public, cutoff)?;
            let capture = if phase == Phase::PublicFixture {
                Some(self.arm_fixture_capture(&boot, peer, route, &targets, cutoff)?)
            } else {
                None
            };
            let started_ms = self.host.clock().mono_ms;
            if self.cancel.is_cancelled() || started_ms >= cutoff {
                return Err(NativeRefusal::QualificationMissing);
            }
            self.host.cont(peer, cutoff, self.cancel)?;
            let proof = verify(
                &mut self.host,
                &mut self.guest,
                &mut self.capture,
                &self.receiver_enrollment,
                RunningBoot {
                    peer,
                    ticket,
                    plan: boot.argv(),
                    started_ms,
                    capture,
                },
            )?;
            // The fixture deliberately exercises drift. The installed endpoint
            // must still match the enrolled route after its HTTPS exchange.
            if phase == Phase::Endpoint {
                witness::route(
                    &self.host.route(&boot, Some(peer), cutoff)?,
                    &boot,
                    Some(peer),
                    &self.dependencies,
                )?;
            }
            Ok(proof)
        })();
        let release_start = self.host.clock();
        let release_cutoff = release_start.mono_ms.saturating_add(RELEASE_BUDGET_MS);
        let release = self.host.drain(ticket, release_cutoff);
        let peer = spawned.ok_or(REFUSED)?;
        if !release?.clean(peer)
            || !release_in_time(
                self.cancel,
                issued,
                release_start,
                cutoff,
                release_cutoff,
                self.host.clock(),
            )
        {
            return Err(REFUSED);
        }
        drop(prepared);
        self.custody.release_uncertain = false;
        result.map(|proof| (proof, peer))
    }

    fn collect_public_ipv4_network(
        &mut self,
        issued: Instant2,
        cutoff: u64,
        fixture: &mut Option<PeerId>,
    ) -> Result<Observation, NativeRefusal> {
        let dependencies = self.dependencies.clone();
        let (receiver_witness, peer) = self.run_boot(
            Phase::PublicFixture,
            issued,
            cutoff,
            |host, guest, capture, receiver_enrollment, boot| {
                if let Some((_, plan)) = host.fixture_plan() {
                    let plan = plan.clone();
                    return fixture_live::run(
                        host,
                        guest,
                        capture,
                        receiver_enrollment,
                        &plan,
                        &boot,
                        cutoff,
                    );
                }
                let request = boot
                    .capture
                    .as_ref()
                    .ok_or(NativeRefusal::NetworkFenceUnverified)?;
                let reply = capture.fixture(request, boot.started_ms..cutoff, &mut || {
                    host.fixture_current(boot.peer, cutoff)
                })?;
                let raw = receiver_enrollment.capture_body(request, &reply)?;
                let proof = witness::receivers(
                    raw,
                    request,
                    boot.started_ms..host.clock().mono_ms,
                    receiver_enrollment.mode(),
                )?;
                if boot.plan.has_refusal_trace() && !cfg!(test) {
                    return Err(NativeRefusal::NetworkFenceUnverified);
                }
                if let Some(port) = receiver_enrollment.host_port() {
                    host.verify_host_port(port, request.nonce)?;
                }
                Ok(proof)
            },
        )?;
        self.host.after_fixture(cutoff)?;
        *fixture = Some(peer);
        if self.receiver_enrollment.mode() == crate::vm::public_egress::EgressMode::Open {
            let host_port = self.receiver_enrollment.host_port().unwrap_or(0);
            let routed_broadcasts = u16::try_from(
                self.receiver_enrollment
                    .targets()
                    .iter()
                    .filter(|row| row.case == witness::Case::RoutedBroadcast)
                    .count(),
            )
            .map_err(|_| REFUSED)?;
            let network = DockerOpenNetworkObservation {
                policy: dependencies.policy,
                topology: dependencies.topology,
                receiver_witness,
                host_port,
                routed_broadcasts,
            };
            return Ok(if self.receiver_enrollment.capture_profile().is_some() {
                Observation::DockerOpenMinimalIpv4(network)
            } else {
                Observation::DockerOpenIpv4(network)
            });
        }
        Ok(Observation::DockerPublicIpv4 {
            policy: dependencies.policy,
            topology: dependencies.topology,
            receiver_witness,
            receiver_controls: true,
            public_tcp_udp: true,
            nonpublic_denied: true,
            ipv6_icmp_denied: true,
            route_drift_denied: true,
        })
    }

    fn collect_installed_endpoint(
        &mut self,
        issued: Instant2,
        cutoff: u64,
        fixture: Option<PeerId>,
    ) -> Result<Observation, NativeRefusal> {
        let dependencies = self.dependencies.clone();
        let packages = self.packages;
        let runtime = self.runtime;
        let cancel = self.cancel;
        self.run_boot(
            Phase::Endpoint,
            issued,
            cutoff,
            |host, guest, _, _, boot| {
                let peer = boot.peer;
                let challenge = boot.ticket.challenge;
                if fixture.is_none_or(|first| first.boot == peer.boot) {
                    return Err(NativeRefusal::GuestEndpointUnverified);
                }
                health(host, guest, peer, challenge, packages, cutoff)?;
                let provision: TrialResponse = exchange(
                    host,
                    guest,
                    peer,
                    &TrialRequest::DockerTrialProvision { challenge },
                    cutoff,
                )?;
                let ack: ComposeResponse = exchange(
                    host,
                    guest,
                    peer,
                    &arx_guest::docker_trial::compose_hello(challenge),
                    cutoff,
                )?;
                let TrialResponse::DockerTrialProvisioned {
                    challenge: echoed,
                    certificate_der,
                } = provision
                else {
                    return Err(NativeRefusal::GuestEndpointUnverified);
                };
                if echoed != challenge
                    || !arx_guest::docker_trial::matches_compose_ack(challenge, &ack)
                    || dependencies.origin_profile != origin::profile_pin()
                {
                    return Err(NativeRefusal::GuestEndpointUnverified);
                }
                let port = boot.plan.static_origin_lease().ok_or(REFUSED)?.port();
                host.listener(peer, port, cutoff)?.check(port, peer.pid)?;
                let remaining = cutoff.saturating_sub(host.clock().mono_ms);
                runtime.block_on(origin::probe(
                    port,
                    challenge,
                    &certificate_der,
                    Duration::from_millis(remaining),
                    cancel,
                ))?;
                host.listener(peer, port, cutoff)?.check(port, peer.pid)?;
                Ok(())
            },
        )?;
        if !self.host.copies_independent_and_original_unchanged() {
            return Err(REFUSED);
        }
        Ok(Observation::DockerInstalledEndpoint {
            recipe: dependencies.recipe.identity,
            compose_protocol: COMPOSE_PROTOCOL_VERSION,
            exact_pipe_peer: true,
            pinned_origin_tls: true,
            clean_stop: true,
        })
    }

    fn collect(
        &mut self,
        stage: Stage,
        issued: Instant2,
        cutoff: u64,
        fixture: &mut Option<PeerId>,
    ) -> Result<Observation, NativeRefusal> {
        let dependencies = self.dependencies.clone();
        let packages = self.packages;
        match stage {
            Stage::Distribution => Ok(Observation::DockerDistribution {
                manifest: dependencies.manifest,
                executable: dependencies.executable,
                receipt: dependencies.receipt,
                loaded_artifacts: dependencies.loaded_artifacts,
            }),
            Stage::PublicIpv4Network => self.collect_public_ipv4_network(issued, cutoff, fixture),
            Stage::DockerRecipe => {
                self.run_boot(Phase::Install, issued, cutoff, |_, _, _, _, _| Ok(()))?;
                self.run_boot(
                    Phase::Detached,
                    issued,
                    cutoff,
                    |host, guest, _, _, boot| {
                        health(
                            host,
                            guest,
                            boot.peer,
                            boot.ticket.challenge,
                            packages,
                            cutoff,
                        )
                    },
                )?;
                if !self.host.copies_independent_and_original_unchanged() {
                    return Err(REFUSED);
                }
                Ok(Observation::DockerRecipeVerified {
                    recipe: dependencies.recipe,
                    restricted_install: true,
                    detached_health: true,
                    independent_pair: true,
                })
            }
            Stage::InstalledGuestEndpoint => {
                self.collect_installed_endpoint(issued, cutoff, *fixture)
            }
            _ => self.host.baseline(stage),
        }
    }

    fn publish_incomplete_diagnostics(
        evidence: &sink::EvidenceDir,
        dependencies: &DockerDependencies,
        dispatched_effects: u16,
        issued: Instant2,
        rows: &[Record],
        decision: TrialFinish,
        seal_failure: Option<sink::SealFailure>,
    ) -> Result<Outcome, RunError> {
        #[derive(Serialize)]
        struct Summary {
            blocked_at: Option<Stage>,
            unattempted: Vec<Stage>,
            unmeasured: [&'static str; 0],
            dispatched_effects: u16,
            charge_retained: bool,
            late: Option<Diagnostic>,
        }
        let entries: Vec<_> = rows
            .iter()
            .map(|row| Entry {
                stage: &row.stage,
                result: &row.result,
                started_ms: row.started_ms,
                finished_ms: row.finished_ms,
            })
            .collect();
        let summary = Summary {
            blocked_at: rows
                .iter()
                .find(|row| !row.result.passes(row.stage, Origin::Native))
                .map(|row| row.stage),
            unattempted: rows
                .iter()
                .filter_map(|row| {
                    matches!(
                        row.result,
                        StageResult::Inconclusive(Diagnostic::PrerequisiteMissing)
                    )
                    .then_some(row.stage)
                })
                .collect(),
            unmeasured: [],
            dispatched_effects,
            charge_retained: !decision.settlement.released(),
            late: decision.late,
        };
        let unwritten = evidence
            .publish_docker_diagnostics(dependencies, issued, &entries, &summary, seal_failure)
            .map_err(|_| RunError::Output)?;
        if !unwritten.is_empty() {
            return Err(RunError::Output);
        }
        Ok(Outcome::Incomplete)
    }

    fn publish_sealed_bundle(
        host: H,
        evidence: &sink::EvidenceDir,
        dependencies: &DockerDependencies,
        binding: crate::vm::qualification_record::Binding,
        rows: &[Record],
        window: (Instant2, TrialFinish, &Shutdown),
    ) -> Result<Option<sink::SealFailure>, RunError> {
        let (issued, decision, cancel) = window;
        let bundle = produce_bundle(Origin::Native, binding, rows, decision.finished.utc)?;
        let host = std::cell::RefCell::new(host);
        match evidence.publish_docker_with_clock(
            &bundle,
            issued,
            decision,
            cancel,
            || {
                let mut host = host.borrow_mut();
                let (now, _) = host.on_boot().map_err(|_| SinkError::Invalid)?;
                if host
                    .measure()
                    .map_err(|_| SinkError::Invalid)?
                    .key(evidence.scope())
                    != Some(binding.dependencies)
                {
                    return Err(SinkError::Invalid);
                }
                Ok(sink::DockerPublishSample {
                    dependencies,
                    captured_uptime_ms: now.mono_ms,
                })
            },
            || host.borrow().on_boot().map_err(|_| SinkError::Invalid),
        ) {
            Ok(()) => Ok(None),
            Err(sink::SealFailure::Output(_)) => Err(RunError::Output),
            Err(failure) => Ok(Some(failure)),
        }
    }

    pub(super) fn run(mut self) -> Result<Outcome, RunError> {
        if self.custody.scope.run != self.evidence.run()
            || self.custody.scope.evidence != self.evidence.scope()
            || self.stock.inventory != self.dependencies.stock_inventory
            || self.receiver_enrollment.fixture() != self.dependencies.network_fixture
            || self
                .host
                .measure()
                .map_err(RunError::Native)?
                .key(self.evidence.scope())
                != self.dependencies.key(self.evidence.scope())
        {
            return Err(RunError::Incomplete);
        }
        let issued = self.host.clock();
        let cutoff = MAX_TRIAL_MS;
        let binding = self
            .evidence
            .docker_binding(&self.dependencies, issued)
            .map_err(|_| RunError::Incomplete)?;
        let mut prior = [0; 32];
        let mut rows = Vec::new();
        let mut fixture = None;
        let mut passed = true;
        let mut late = None;
        let mut settlement = Settlement::UNCERTAIN;
        let mut finished = issued;
        for &stage in stages(Class::Docker) {
            let start = self.host.clock();
            let result = match stage {
                Stage::Cleanup => {
                    if late.is_none() && in_time(self.cancel, issued, cutoff, start) {
                        settlement = self.settle_cleanup(ReleaseWindow::new(issued, start));
                    }
                    late = late.or(settlement.late());
                    None
                }
                _ if passed && in_time(self.cancel, issued, cutoff, start) => {
                    Some(match self.collect(stage, issued, cutoff, &mut fixture) {
                        Ok(observation) => StageResult::Passed(observation),
                        Err(_) if self.custody.release_uncertain => {
                            StageResult::Failed(Diagnostic::TeardownUncertain)
                        }
                        Err(_) => StageResult::Failed(Diagnostic::ObservationInvalid),
                    })
                }
                _ => Some(StageResult::Inconclusive(Diagnostic::PrerequisiteMissing)),
            };
            // The cleanup row, summary, and seal eligibility share this sample.
            finished = self.host.clock();
            late = late.or_else(|| trial_lateness(self.cancel, issued, cutoff, finished));
            let result = result.unwrap_or_else(|| {
                StageResult::Passed(Observation::Cleanup {
                    dispatched_effects: self.custody.dispatched,
                    released: settlement.released(),
                    charge_retained: !settlement.released(),
                    late: late.is_some(),
                })
            });
            passed &= result.passes(stage, Origin::Native) && late.is_none();
            let row = Record {
                contract: binding.aggregate_backing_cap_bytes.contract(),
                collector: COLLECTOR,
                origin: Origin::Native,
                binding,
                stage,
                started_ms: start.mono_ms.min(MAX_TRIAL_MS),
                finished_ms: finished.mono_ms.max(start.mono_ms).min(MAX_TRIAL_MS),
                prior,
                result,
            };
            prior = digest(&canonical(&row)?);
            rows.push(row);
        }
        let decision = TrialFinish::new(finished, settlement, late);
        let seal_failure = if passed && decision.permits_seal() {
            match Self::publish_sealed_bundle(
                self.host,
                self.evidence,
                &self.dependencies,
                binding,
                &rows,
                (issued, decision, self.cancel),
            )? {
                None => return Ok(Outcome::Complete),
                Some(failure) => Some(failure),
            }
        } else {
            None
        };
        Self::publish_incomplete_diagnostics(
            self.evidence,
            &self.dependencies,
            self.custody.dispatched,
            issued,
            &rows,
            decision,
            seal_failure,
        )
    }

    fn settle_cleanup(&mut self, window: ReleaseWindow) -> Settlement {
        if self.custody.release_uncertain {
            return Settlement::UNCERTAIN;
        }
        let Ok(proof) = self.host.dispose(self.custody.scope, window.cutoff()) else {
            return Settlement::UNCERTAIN;
        };
        self.custody.settle(&proof, window, || {
            let cancelled = self.cancel.cancel_state();
            (self.host.clock(), *cancelled)
        })
    }
}

fn trial_lateness(
    cancel: &Shutdown,
    issued: Instant2,
    cutoff: u64,
    now: Instant2,
) -> Option<Diagnostic> {
    if cancel.is_cancelled() {
        Some(Diagnostic::Cancelled)
    } else {
        (journal::closed(issued, cutoff, now) || !clocks_agree(issued, now))
            .then_some(Diagnostic::Expired)
    }
}

fn in_time(cancel: &Shutdown, start: Instant2, cutoff: u64, now: Instant2) -> bool {
    trial_lateness(cancel, start, cutoff, now).is_none()
}

fn release_in_time(
    cancel: &Shutdown,
    issued: Instant2,
    release_start: Instant2,
    trial_cutoff: u64,
    release_cutoff: u64,
    now: Instant2,
) -> bool {
    in_time(cancel, issued, trial_cutoff, now)
        && clocks_agree(release_start, now)
        && !journal::closed(release_start, release_cutoff, now)
}

#[cfg(test)]
mod timing_tests;

fn health<H>(
    host: &mut H,
    guest: &mut impl Guest<H>,
    peer: PeerId,
    challenge: Challenge,
    packages: Hash,
    cutoff: u64,
) -> Result<(), NativeRefusal> {
    let reply: TrialResponse = exchange(
        host,
        guest,
        peer,
        &TrialRequest::DockerTrialHealth { challenge },
        cutoff,
    )?;
    if reply
        != (TrialResponse::DockerTrialHealthy {
            challenge,
            packages,
        })
    {
        return Err(NativeRefusal::GuestEndpointUnverified);
    }
    Ok(())
}

fn exchange<H, Req: arx_guest::protocol::Message, Rep: arx_guest::protocol::Message>(
    host: &mut H,
    guest: &mut impl Guest<H>,
    peer: PeerId,
    request: &Req,
    cutoff: u64,
) -> Result<Rep, NativeRefusal> {
    let refused = NativeRefusal::GuestEndpointUnverified;
    let mut frame = Vec::new();
    arx_guest::write_frame(&mut frame, request).map_err(|_| refused)?;
    let reply = guest.exchange(peer, frame, cutoff, host)?;
    let mut bytes = reply.frame.as_slice();
    if reply.peer != peer || bytes.len() > arx_guest::MAX_FRAME + 4 {
        return Err(refused);
    }
    let response = arx_guest::read_frame(&mut bytes)
        .map_err(|_| refused)?
        .ok_or(refused)?;
    if !bytes.is_empty() {
        return Err(refused);
    }
    Ok(response)
}
