//! Production composition of the native installed TEST effects (F-3f; spec §2).
//!
//! The only production source is the authenticated private stage for this manager invocation
//! and host boot. Its presence starts no work: [`stage_peer`] reads it read-only after the
//! kernel peer credentials and pins its digest at `ACK`, and only an explicit qualify calls
//! [`open_staged_effects`], which refuses a stage exchanged after `ACK`. Composition then holds
//! the enrolled workspace and binds the installed writer lease *before* any socket, record or
//! grant exists, after its held storage role directories match the staged storage profile.
//! arxd ships no enrolled allocator-snapshot / read-only quota-observer producer
//! (an external, reviewed package artifact enrolled by the private installer), so today the
//! storage lease refuses with `AllocatorUnavailable` and TEST stays closed, with no fallback.
//!
//! Past storage, the actor route binds under `/run/arxcovo/installed`, the session's own grant
//! registry backs the release (its epoch is the one the actor's fence accepts) and guest Start
//! and Stop grants are minted only by [`ArmedIssuer`] inside a guarded delivery. Every
//! Linux/KVM/cgroup2/pidfd/`SO_PEERCRED` path here is **unverified on real hardware**.
#![forbid(unsafe_code)]

use super::{
    super::{
        authority::{ActorRoute, KernelProbe, RouteConfig},
        clock::{KernelClock, PairedClock},
        grants::{self, GrantKind, GrantRegistry},
        release_store,
        runtime::InstalledTestEffects,
        witness::{self, DeploymentFacts, Phase, WitnessSources},
    },
    NativeInstalledEffects, ServiceComposition,
    deployment::{InstalledStorage, StagedDeployment, profile_pins},
};
use crate::{
    mcp::vm::linux_test_run::BootIdentity,
    service::{
        layout::Layout,
        linux_test_vm_enrollment::ValidatedLinuxTestVmEnrollment,
        native::{PrivateStage, read_private_stage},
    },
    vm::linux_installed::{
        ActorBackendProxy, ActorRpc, GrantIssuer, LeafRegistry, guest_journal_server,
    },
};
use anyhow::{Context, Result, anyhow};
use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::Path,
    sync::{Arc, Mutex, atomic::AtomicBool},
};

const RUN_BASE: &str = "/run/arxcovo";

/// Guest Start/Stop wire grants, minted only from the armed release guards of the delivery
/// in progress on this thread; outside a guarded transfer it refuses.
struct ArmedIssuer;

impl GrantIssuer for ArmedIssuer {
    fn issue(&self, boot: &BootIdentity, kind: u8, by_mono_ms: u64) -> Option<[u8; 101]> {
        let kind = GrantKind::guest(kind)?;
        grants::issue_armed(boot.boot_id, kind, by_mono_ms).map(|grant| grant.wire())
    }
}

/// The authenticated stage of this invocation and boot; `None` when absent or unreadable.
fn current_stage(layout: &Layout) -> Option<PrivateStage> {
    let invocation = witness::service_invocation().ok()?;
    let boot = witness::host_boot_id().ok()?;
    let release = layout.state().join("linux-test");
    let spent = |nonce: &[u8; 32]| release_store::preparation_spent(&release, nonce);
    read_private_stage(layout, invocation, boot, &spent)
        .ok()
        .flatten()
}

fn same_peer(e: &ValidatedLinuxTestVmEnrollment, uid: u32, gid: u32, principal: &str) -> bool {
    e.uid() == uid && e.primary_gid() == gid && e.principal() == principal
}

/// Staged peer check after kernel credentials: the stage digest pinned at `ACK`, or `None`
/// (refused before `ACK`). Read-only; it opens no TEST directory, store or socket.
pub(crate) fn stage_peer(layout: &Layout, uid: u32, gid: u32, principal: &str) -> Option<[u8; 32]> {
    let stage = current_stage(layout)?;
    same_peer(stage.candidate(), uid, gid, principal).then(|| stage.digest())
}

/// Explicit staged qualify: composes only from the stage whose digest was pinned at `ACK`.
pub(crate) fn open_staged_effects(
    layout: &Layout,
    pinned: [u8; 32],
) -> Option<Arc<dyn InstalledTestEffects>> {
    let stage = current_stage(layout)?;
    if stage.digest() != pinned {
        return None;
    }
    compose(layout, stage).ok()
}

/// Startup with an enabled public selection: composes only when this invocation's stage
/// names exactly that enrollment; otherwise TEST starts closed.
pub(crate) fn open_native_effects(
    layout: &Layout,
    enrollment: Option<Arc<ValidatedLinuxTestVmEnrollment>>,
) -> Option<Arc<dyn InstalledTestEffects>> {
    let enrollment = enrollment?;
    let stage = current_stage(layout)?;
    let c = stage.candidate();
    let same = same_peer(
        c,
        enrollment.uid(),
        enrollment.primary_gid(),
        enrollment.principal(),
    ) && c.paths() == enrollment.paths();
    if !same {
        return None;
    }
    compose(layout, stage).ok()
}

fn compose(layout: &Layout, stage: PrivateStage) -> Result<Arc<dyn InstalledTestEffects>> {
    let enrollment = Arc::clone(stage.candidate());
    let (test_root, _) = enrollment.paths();
    let pins = profile_pins(&stage)?;
    let (outer, anchor, runtime) = stage.storage_roles();
    // The staged roles are verified first; no enrolled storage producer set ships with arxd,
    // so the lease then refuses here.
    let roles = (Path::new(outer), anchor, runtime);
    let storage = InstalledStorage::open(Path::new(test_root), (&pins, roles), None)
        .map_err(|closed| anyhow!("installed storage custody closed: {closed:?}"))?;
    let composition = storage.compose()?;
    let deployment = Arc::new(StagedDeployment::new(layout, stage, storage)?);
    let effects = NativeInstalledEffects::open(layout, enrollment, deployment, composition)?;
    Ok(Arc::new(effects))
}

fn ns_identity(name: &str) -> Result<[u8; 16]> {
    let meta = fs::metadata(format!("/proc/self/ns/{name}"))?;
    Ok(u128::from(meta.ino()).to_le_bytes())
}

/// The service's own invocation record for `owner-enrollment.v1`.
fn service_record(invocation: [u8; 16]) -> Result<super::super::actor::RecordInvocation> {
    let pid = std::process::id();
    let stat = String::from_utf8(fs::read(format!("/proc/{pid}/stat"))?)?;
    let exe = fs::metadata("/proc/self/exe")?;
    Ok(super::super::actor::RecordInvocation {
        id: invocation,
        pid,
        start_ticks: super::super::authority::start_ticks(&stat)?,
        image: (exe.dev(), u128::from(exe.ino()).to_le_bytes()),
    })
}

impl NativeInstalledEffects {
    /// Acquires the route over the composed storage custody, in an order whose first
    /// unavailable dependency refuses before the next exists.
    fn open(
        layout: &Layout,
        enrollment: Arc<ValidatedLinuxTestVmEnrollment>,
        deployment: Arc<StagedDeployment>,
        composition: ServiceComposition,
    ) -> Result<Self> {
        let clock = Arc::new(PairedClock::open(Box::new(KernelClock))?);
        let d = deployment.current()?;
        let (installation, _) = deployment.stage().host();
        let golden_generation = deployment.golden()?.1;
        let boot = witness::host_boot_id()?;
        let cfg = RouteConfig {
            owner: (enrollment.uid(), enrollment.primary_gid()),
            unit_cgroup: d.actor_unit.clone(),
            installation,
            boot,
            principal: enrollment.principal().to_owned(),
            service: service_record(witness::service_invocation()?)?,
            namespaces: [
                ns_identity("pid")?,
                ns_identity("user")?,
                ns_identity("cgroup")?,
                ns_identity("mnt")?,
            ],
            writer_epoch: d.writer_epoch,
            policy_generation: d.policy_generation,
            workload_policy: d.workload_policy,
            service_ids: (
                rustix::process::getuid().as_raw(),
                rustix::process::getgid().as_raw(),
            ),
        };
        let route = ActorRoute::bind(
            Path::new(RUN_BASE),
            cfg,
            Arc::new(KernelProbe),
            Arc::clone(&clock),
        )?;
        let session = Arc::new(route.accept()?);
        let grants = Arc::new(GrantRegistry::new(session.epoch()).context("grant epoch")?);
        let rpc: Arc<dyn ActorRpc> = session.clone();
        let leaves = Arc::new(LeafRegistry::new(session.actor_pid()));
        let journal = guest_journal_server(session.invocation(), boot, composition.ledger, leaves);
        let live = Arc::new(ActorBackendProxy::new(
            Arc::clone(&rpc),
            Arc::new(ArmedIssuer),
            journal,
            composition.storage,
            Arc::clone(&clock),
        ));
        let first = witness::acquire(
            Phase::Admission,
            &WitnessSources {
                clock: &clock,
                actor: &*rpc,
                enrollment: &enrollment,
                golden_generation,
                deployment: &*deployment,
            },
        )?;
        let deployment: Arc<dyn DeploymentFacts> = deployment;
        let mut effects =
            Self::with_parts((enrollment, clock, rpc), None, deployment, live, first)?;
        let stop = Arc::new(AtomicBool::new(false));
        session.spawn_heartbeat(Arc::clone(&grants), Arc::clone(&stop))?;
        effects.session = Some((session, grants, stop));
        effects.qualifier_dir = layout.state().join("linux-test-qualifier");
        effects.qualifier = Mutex::new(composition.qualifier);
        Ok(effects)
    }
}
