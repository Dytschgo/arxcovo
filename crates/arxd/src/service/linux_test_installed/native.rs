//! Native installed TEST effects (F-3d): the service-side composition over one authenticated
//! actor session. `open` acquires everything fallibly, in an order whose first unavailable
//! dependency refuses before any socket, record or grant exists; in F-3d the deployment and
//! storage writer custody are not composed, so the hook returns `None` and TEST stays closed in
//! production (F-3f opens it). The service ledger, storage settlement and qualifier inputs are
//! constructor parameters ([`ServiceComposition`]); the leaf registry is per session, keyed to
//! the kernel-observed actor pid; grants are renewed by a heartbeat on the control lane. `live_backend` returns the one cached `Arc` of the actor proxy;
//! witnesses are re-acquired per call and fall back only to the last good acquired set with
//! `custody_intact` cleared, never to a sentinel. Every Linux/KVM/cgroup2/pidfd/`SO_PEERCRED`/QMP
//! path behind it is **unverified on real hardware**.
#![forbid(unsafe_code)]

use super::{
    authority::{ActorRoute, KernelProbe, RouteConfig},
    clock::{KernelClock, PairedClock},
    grants::GrantRegistry,
    protocol::Scope,
    release::LiveWitnesses,
    runtime::{
        BoxFuture, CloneEffectFailure, InstalledTestEffects, LiveBackendPort, QualificationResult,
    },
    session::ActorSession,
    witness::{self, DeploymentFacts, Phase, Unwired, WitnessSources},
};
use crate::{
    service::{
        layout::Layout, linux_test_vm_enrollment::ValidatedLinuxTestVmEnrollment,
        owner_cli::linux_test::ClockReading as ReleaseClockReading,
    },
    store::vm::{installed_linux::PreparedCloneCustody, linux_committed::proof::CommittedClone},
    vm::{
        DiskClaim, FailureReason, HostObservation, Id, InstalledCreatePlan, Resources,
        linux_installed::{
            ActorBackendProxy, ActorRpc, CatalogBinding, LeafRegistry, QualifierInputs,
            ServiceLedger, StorageSettlement, UnissuedGrants, UnsettledStorage,
            guest_journal_server, qualify_installed,
        },
    },
};
use anyhow::{Context, Result};
use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

const RUN_BASE: &str = "/run/arxcovo";
const QUALIFY_BUDGET: Duration = Duration::from_mins(2);

/// The service-owned custody the route is composed with: its guest ledger and ledger authority,
/// its storage settlement and its qualifier journal permit and plan.
pub(crate) struct ServiceComposition {
    pub(crate) ledger: Option<ServiceLedger>,
    pub(crate) storage: Arc<dyn StorageSettlement>,
    pub(crate) qualifier: Option<QualifierInputs>,
}

impl ServiceComposition {
    /// F-3d production: no ledger, no storage settlement, no qualifier inputs (F-3e).
    pub(crate) fn uncomposed() -> Self {
        Self {
            ledger: None,
            storage: Arc::new(UnsettledStorage),
            qualifier: Some(QualifierInputs::uncomposed()),
        }
    }
}

/// The production hook: `None` (TEST closed) unless every native dependency is available.
pub(crate) fn open_native_effects(
    layout: &Layout,
    enrollment: Option<Arc<ValidatedLinuxTestVmEnrollment>>,
) -> Option<Arc<dyn InstalledTestEffects>> {
    let effects = NativeInstalledEffects::open(
        layout,
        enrollment?,
        Arc::new(Unwired),
        ServiceComposition::uncomposed(),
    )
    .ok()?;
    Some(Arc::new(effects))
}

/// The enrolled session, its grant registry and the heartbeat's stop flag.
type SessionParts = (Arc<ActorSession>, Arc<GrantRegistry>, Arc<AtomicBool>);

fn ns_identity(name: &str) -> Result<[u8; 16]> {
    let meta = fs::metadata(format!("/proc/self/ns/{name}"))?;
    Ok(u128::from(meta.ino()).to_le_bytes())
}

/// The service's own invocation record for `owner-enrollment.v1`.
fn service_record(invocation: [u8; 16]) -> Result<super::actor::RecordInvocation> {
    let pid = std::process::id();
    let stat = String::from_utf8(fs::read(format!("/proc/{pid}/stat"))?)?;
    let exe = fs::metadata("/proc/self/exe")?;
    Ok(super::actor::RecordInvocation {
        id: invocation,
        pid,
        start_ticks: super::authority::start_ticks(&stat)?,
        image: (exe.dev(), u128::from(exe.ino()).to_le_bytes()),
    })
}

pub(crate) struct NativeInstalledEffects {
    enrollment: Arc<ValidatedLinuxTestVmEnrollment>,
    clock: Arc<PairedClock>,
    rpc: Arc<dyn ActorRpc>,
    session: Option<SessionParts>,
    catalog: CatalogBinding,
    deployment: Arc<dyn DeploymentFacts>,
    last_good: Mutex<LiveWitnesses>,
    live: Arc<ActorBackendProxy>,
    qualifier_dir: PathBuf,
    qualifier: Mutex<Option<QualifierInputs>>,
}

impl NativeInstalledEffects {
    fn open(
        layout: &Layout,
        enrollment: Arc<ValidatedLinuxTestVmEnrollment>,
        deployment: Arc<dyn DeploymentFacts>,
        composition: ServiceComposition,
    ) -> Result<Self> {
        let clock = Arc::new(PairedClock::open(Box::new(KernelClock))?);
        let d = deployment.current()?;
        let (catalog, scope, recipe) = deployment.catalog()?;
        let catalog = match deployment.publication()? {
            Some((publisher, golden)) => {
                CatalogBinding::publish(&*publisher, &scope, &recipe, &golden)?
            }
            None => CatalogBinding::read_back(&*catalog, &scope, &recipe)?,
        };
        let boot = witness::host_boot_id()?;
        let cfg = RouteConfig {
            owner: (enrollment.uid(), enrollment.primary_gid()),
            unit_cgroup: d.actor_unit.clone(),
            installation: scope.enrollment_id,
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
        let probe = Arc::new(KernelProbe);
        let route = ActorRoute::bind(Path::new(RUN_BASE), cfg, probe, Arc::clone(&clock))?;
        let session = Arc::new(route.accept()?);
        let grants = Arc::new(GrantRegistry::new(session.epoch()).context("grant epoch")?);
        let rpc: Arc<dyn ActorRpc> = session.clone();
        let leaves = Arc::new(LeafRegistry::new(session.actor_pid()));
        let journal = guest_journal_server(session.invocation(), boot, composition.ledger, leaves);
        let live = Arc::new(ActorBackendProxy::new(
            Arc::clone(&rpc),
            Arc::new(UnissuedGrants),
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
                catalog: &catalog,
                deployment: &*deployment,
            },
        )?;
        let stop = Arc::new(AtomicBool::new(false));
        session.spawn_heartbeat(Arc::clone(&grants), Arc::clone(&stop))?;
        let mut effects =
            Self::with_parts(enrollment, clock, rpc, catalog, deployment, live, first);
        effects.session = Some((session, grants, stop));
        effects.qualifier_dir = layout.state().join("linux-test-qualifier");
        effects.qualifier = Mutex::new(composition.qualifier);
        Ok(effects)
    }

    /// Composes the effects from acquired parts and the first acquired witness set.
    fn with_parts(
        enrollment: Arc<ValidatedLinuxTestVmEnrollment>,
        clock: Arc<PairedClock>,
        rpc: Arc<dyn ActorRpc>,
        catalog: CatalogBinding,
        deployment: Arc<dyn DeploymentFacts>,
        live: Arc<ActorBackendProxy>,
        first: LiveWitnesses,
    ) -> Self {
        Self {
            enrollment,
            clock,
            rpc,
            session: None,
            catalog,
            deployment,
            last_good: Mutex::new(first),
            live,
            qualifier_dir: PathBuf::new(),
            qualifier: Mutex::new(None),
        }
    }

    fn acquire(&self, phase: Phase) -> Result<LiveWitnesses> {
        witness::acquire(
            phase,
            &WitnessSources {
                clock: &self.clock,
                actor: &*self.rpc,
                enrollment: &self.enrollment,
                catalog: &self.catalog,
                deployment: &*self.deployment,
            },
        )
    }
}

impl Drop for NativeInstalledEffects {
    /// Retirement: stop the heartbeat, close the registry, revoke the actor epoch and account
    /// its ACK.
    fn drop(&mut self) {
        if let Some((session, grants, stop)) = &self.session {
            stop.store(true, Ordering::SeqCst);
            let _ = session.revoke(grants);
        }
    }
}

impl InstalledTestEffects for NativeInstalledEffects {
    fn now(&self) -> (ReleaseClockReading, Instant) {
        // A failure latches and fences admission; the last good sample stands in.
        let sample = self
            .clock
            .sample()
            .unwrap_or_else(|_| self.clock.last_good());
        (sample.release(), sample.vm().monotonic)
    }

    fn paired_clock(&self) -> Option<&PairedClock> {
        Some(&self.clock)
    }

    fn witnesses(&self) -> LiveWitnesses {
        let mut cached = self
            .last_good
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match self.acquire(Phase::Release) {
            Ok(fresh) => {
                *cached = fresh.clone();
                fresh
            }
            Err(_) => LiveWitnesses {
                custody_intact: false,
                ..cached.clone()
            },
        }
    }

    fn enrollment_binding(&self) -> (Id, Id, [u8; 32], u64) {
        let pins = self.catalog.pins();
        let generation = self
            .last_good
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .enrollment_generation;
        (
            pins.template_id,
            pins.golden_generation,
            self.catalog.digest(),
            generation,
        )
    }

    fn host_observation(&self) -> (HostObservation, Resources) {
        // Owner idleness and capacity are observed by the host slice; unknown refuses.
        (
            HostObservation {
                owner_idle: Some(false),
                logical_cpus: None,
                available_ram: None,
                capacity: None,
            },
            Resources {
                vcpus: 2,
                guest_ram: 2 * 1024 * 1024 * 1024,
                overhead_ram: 256 * 1024 * 1024,
            },
        )
    }

    fn clone_disk_claim(&self) -> DiskClaim {
        DiskClaim {
            images: 128,
            metadata: 0,
            staging: 0,
        }
    }

    fn live_backend(&self) -> Arc<dyn LiveBackendPort> {
        self.live.clone()
    }

    fn prepare_clone(
        &self,
        _: &InstalledCreatePlan,
        _: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> BoxFuture<'_, std::result::Result<PreparedCloneCustody, CloneEffectFailure>> {
        Box::pin(async {
            Err(CloneEffectFailure {
                cleanup_confirmed: true,
                cause: Some(FailureReason::CloneFailed),
            })
        })
    }

    fn qualify(
        &self,
        _: &LiveWitnesses,
        _: ReleaseClockReading,
    ) -> BoxFuture<'_, Result<QualificationResult>> {
        let (rpc, dir) = (Arc::clone(&self.rpc), self.qualifier_dir.clone());
        let checked = self.acquire(Phase::Qualification);
        let inputs = self
            .qualifier
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        Box::pin(async move {
            checked?;
            let cutoff = tokio::time::Instant::now() + QUALIFY_BUDGET;
            let scope = Scope::default();
            tokio::task::spawn_blocking(move || {
                qualify_installed(&rpc, scope, &dir, cutoff, inputs)
            })
            .await??;
            anyhow::bail!("installed qualification receipts are recorded by the release slice")
        })
    }

    fn restore_preimage(&self) -> Result<()> {
        anyhow::bail!("native Linux TEST preimage restoration unavailable")
    }

    fn open_restart_media(&self, _: &CommittedClone) -> Result<(fs::File, fs::File)> {
        anyhow::bail!("native Linux TEST restart media custody unavailable")
    }

    fn matches_candidate_paths(&self, test_root: &str, golden_path: &str) -> bool {
        self.enrollment.paths() == (test_root, golden_path)
    }
}

#[cfg(test)]
#[path = "tests/native.rs"]
pub(crate) mod tests;
