//! Service-side effects for the staged TEST composition. P0 acquires the
//! admission witness, P1 binds the catalog and writer, and P2 accepts the actor.
//! Linux runtime paths are **unverified on real hardware**.
#![forbid(unsafe_code)]

mod actor_slot;
mod compose;
use compose::StagedRoute;
mod deployment;

type ProvisioningStage = (
    crate::vm::linux_storage::native::installed::ProfilePins,
    crate::vm::linux_storage::native::installed::StageCustodyPins,
    String,
    Option<String>,
    crate::vm::linux_installed::GuestProfile,
);

/// The root manager reads the locked generation independently, only after
/// authenticating the supervisor. Its own systemd invocation is different.
pub(crate) fn provisioning_stage(invocation: Id) -> anyhow::Result<ProvisioningStage> {
    use crate::service::{
        layout::Layout,
        native::{NativeResolver, read_private_stage},
    };
    let layout = Layout::system()?;
    let release = layout.state().join("linux-test");
    let stage = read_private_stage(
        &layout,
        &NativeResolver,
        invocation,
        witness::host_boot_id()?,
        &|nonce| super::release_store::preparation_spent(&release, nonce),
    )?
    .ok_or_else(|| anyhow::anyhow!("no private stage"))?;
    let mut profile = deployment::profile_pins(&stage)?;
    profile.invocation = invocation;
    let (_, anchor, runtime) = stage.storage_roles();
    Ok((
        profile,
        stage.custody_pins(),
        anchor.into(),
        runtime.map(str::to_owned),
        stage.guest_profile(),
    ))
}

pub(crate) use compose::{open_native_effects, open_staged_effects, stage_peer};

use super::{
    authority::ActorRoute,
    clock::PairedClock,
    grants::GrantRegistry,
    qualification,
    release::{LiveWitnesses, QualificationRun, ReceiptKey},
    release_store::{Preparation, PublicPreimage},
    runtime::{
        BoxFuture, CloneEffectFailure, CloneGrants, InstalledClock, InstalledTestEffects,
        LiveBackendPort, QualificationResult,
    },
    session::ActorSession,
    witness::{self, DeploymentFacts, Phase, WitnessSources},
};
#[cfg(test)]
use super::{clock::KernelClock, witness::Unwired};
#[cfg(test)]
use crate::vm::linux_installed::{UnissuedGrants, UnsettledStorage};
use crate::{
    service::{
        linux_test_vm_enrollment::ValidatedLinuxTestVmEnrollment,
        owner_cli::linux_test::ClockReading as ReleaseClockReading,
    },
    store::vm::{
        installed_linux::{InstalledScope, PreparedCloneCustody},
        linux_committed::proof::CommittedClone,
    },
    vm::{
        DiskClaim, FailureReason, HostObservation, Id, InstalledCreatePlan, Resources,
        VmController,
        linux_installed::{
            ActorBackendProxy, ActorRpc, CatalogBinding, QualifierHandle, QualifierInputs,
            qualify_installed, step_scope,
        },
    },
};
use anyhow::{Result, ensure};
use std::{
    fs,
    path::PathBuf,
    sync::{
        Arc, Mutex, OnceLock, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

const QUALIFY_BUDGET: Duration = Duration::from_mins(2);

/// The enrolled session, its grant registry and the heartbeat's stop flag.
type SessionParts = (
    Arc<ActorSession<'static>>,
    Arc<GrantRegistry>,
    Arc<AtomicBool>,
);

/// The sealed golden the enrollment binds: `(template id, generation, recipe id, digest)`.
type GoldenPins = (Id, Id, String, [u8; 32]);

pub(crate) struct NativeInstalledEffects {
    enrollment: Arc<ValidatedLinuxTestVmEnrollment>,
    clock: Arc<PairedClock>,
    rpc: Arc<dyn ActorRpc>,
    session: Arc<Mutex<Option<SessionParts>>>,
    listener: Mutex<Option<ActorRoute>>,
    route: Option<StagedRoute>,
    golden: GoldenPins,
    catalog: OnceLock<CatalogBinding>,
    deployment: Arc<dyn DeploymentFacts>,
    workload: (Resources, DiskClaim),
    last_good: Mutex<LiveWitnesses>,
    live: Arc<ActorBackendProxy>,
    qualifier_dir: PathBuf,
    qualifier: Mutex<Option<QualifierHandle>>,
}

impl NativeInstalledEffects {
    fn qualify_cutoff(&self) -> tokio::time::Instant {
        let budget = self
            .deployment
            .qualify_budget()
            .map_or(QUALIFY_BUDGET, |b| b.min(QUALIFY_BUDGET));
        tokio::time::Instant::now() + budget
    }

    /// Composes the effects from acquired parts and the first acquired witness set. A bound
    /// `catalog` fixes the golden pins; otherwise the deployment's staged pins stand until
    /// `bind_store` reads the sealed row back against them.
    fn with_parts(
        (enrollment, clock, rpc): (
            Arc<ValidatedLinuxTestVmEnrollment>,
            Arc<PairedClock>,
            Arc<dyn ActorRpc>,
        ),
        catalog: Option<CatalogBinding>,
        deployment: Arc<dyn DeploymentFacts>,
        live: Arc<ActorBackendProxy>,
        first: LiveWitnesses,
    ) -> Result<Self> {
        let golden = match &catalog {
            Some(c) => {
                let pins = c.pins();
                let recipe = pins.recipe_id.clone();
                (pins.template_id, pins.golden_generation, recipe, c.digest())
            }
            None => deployment.golden()?,
        };
        let workload = deployment.workload()?;
        let bound = OnceLock::new();
        if let Some(c) = catalog {
            let _ = bound.set(c);
        }
        Ok(Self {
            enrollment,
            clock,
            rpc,
            session: Arc::default(),
            listener: Mutex::new(None),
            route: None,
            golden,
            catalog: bound,
            deployment,
            workload,
            last_good: Mutex::new(first),
            live,
            qualifier_dir: PathBuf::new(),
            qualifier: Mutex::new(None),
        })
    }

    fn acquire(&self, phase: Phase, db: Option<&rusqlite::Connection>) -> Result<LiveWitnesses> {
        witness::acquire(
            phase,
            &WitnessSources {
                clock: &self.clock,
                actor: &*self.rpc,
                enrollment: &self.enrollment,
                golden_generation: self.golden.1,
                deployment: &*self.deployment,
            },
            db,
        )
    }

    /// Release and qualification witnesses also require the sealed golden read back.
    fn acquire_bound(
        &self,
        phase: Phase,
        db: Option<&rusqlite::Connection>,
    ) -> Result<LiveWitnesses> {
        ensure!(self.catalog.get().is_some(), "sealed golden not bound");
        ensure!(
            self.custody_ready(),
            "guest ledger or storage settlement unavailable"
        );
        self.acquire(phase, db)
    }
}

impl Drop for NativeInstalledEffects {
    /// Retirement: stop the heartbeat, close the registry, revoke the actor epoch and account
    /// its ACK.
    fn drop(&mut self) {
        let _ = self.retire_route();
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
        self.witnesses_in(None)
    }

    fn uses_writer_snapshot(&self) -> bool {
        self.route.is_some()
    }

    fn witnesses_in(&self, db: Option<&rusqlite::Connection>) -> LiveWitnesses {
        let observed = self.acquire_bound(Phase::Release, db);
        let mut cached = self
            .last_good
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match observed {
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

    fn revocation_witnesses(&self) -> LiveWitnesses {
        // Revocation authenticates the pinned invocation to remove authority
        // even while a VM transaction holds the writer store. It checks no
        // writer liveness and announces priority before taking the release lock.
        LiveWitnesses {
            custody_intact: false,
            ..self
                .last_good
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }

    fn enrollment_binding(&self) -> (Id, Id, [u8; 32], u64) {
        let generation = self
            .last_good
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .enrollment_generation;
        (self.golden.0, self.golden.1, self.golden.3, generation)
    }

    fn host_observation(&self) -> (HostObservation, Resources) {
        (self.deployment.host_observation(), self.workload.0)
    }

    fn clone_disk_claim(&self) -> DiskClaim {
        self.workload.1
    }

    fn live_backend(&self) -> Arc<dyn LiveBackendPort> {
        self.live.clone()
    }

    fn grant_registry(&self) -> Option<Arc<GrantRegistry>> {
        self.session
            .lock()
            .ok()?
            .as_ref()
            .map(|(_, grants, _)| grants.clone())
    }

    /// Reads the sealed golden back from the private VM ledger against the staged pins, through
    /// storage-only publication when the deployment supplies a verified golden.
    fn bind_store(
        &self,
        controller: &VmController<InstalledClock>,
        scope: &InstalledScope,
    ) -> Result<()> {
        let (template, generation, recipe, _) = &self.golden;
        ensure!(
            (scope.template_id, scope.golden_generation) == (*template, *generation),
            "enrolled scope differs from the staged golden"
        );
        let binding = match self.deployment.publication()? {
            Some(golden) => CatalogBinding::publish(controller, scope, recipe, &golden)?,
            None => CatalogBinding::read_back(controller, scope, recipe)?,
        };
        let pins = binding.pins();
        ensure!(
            (pins.template_id, pins.golden_generation) == (*template, *generation),
            "sealed golden differs from the staged pins"
        );
        if let Some(bound) = self.catalog.get() {
            ensure!(bound == &binding, "sealed golden changed");
        } else {
            let _ = self.catalog.set(binding);
        }
        if let Some(route) = &self.route {
            let custody = route.deployment.custody();
            custody.bind_store(
                controller.share_native_store(),
                scope.clone(),
                self.clock.clone(),
            )?;
            self.live.bind_storage(custody.settlement())?;
        }
        Ok(())
    }

    fn custody_ready(&self) -> bool {
        self.live.custody_bound()
            && self.session.lock().is_ok_and(|parts| {
                parts
                    .as_ref()
                    .is_none_or(|(actor, _, stop)| !stop.load(Ordering::SeqCst) && !actor.lost())
            })
    }

    fn bind_route(
        &self,
        controller: &VmController<InstalledClock>,
        scope: &InstalledScope,
        stop: &Arc<AtomicBool>,
    ) -> Result<()> {
        if let Some(route) = &self.route {
            route.accept(self, controller, scope, stop)?;
        }
        Ok(())
    }

    fn retire_route(&self) -> Result<()> {
        if let Some(route) = &self.route {
            route.deployment.export.close();
        }
        let mut listener = self
            .listener
            .lock()
            .map_err(|_| anyhow::anyhow!("actor listener lock"))?;
        if let Some(listener) = listener.as_mut() {
            let cleanup = if let Some((session, grants, stop)) = self
                .session
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
            {
                stop.store(true, Ordering::SeqCst);
                let _ = session.revoke(&grants);
                session.close_checked()
            } else {
                Ok(())
            };
            super::authority::both(cleanup, listener.retire())?;
        }
        listener.take();
        Ok(())
    }

    fn create_session(
        self: Arc<Self>,
        request: &crate::vm::InstalledCreateRequest,
        authority: super::runtime::CreateAuthority,
    ) -> Result<Arc<dyn crate::store::vm::installed_linux::CreateSession>> {
        let route = self
            .route
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("storage custody unavailable"))?;
        route
            .deployment
            .custody()
            .create_session(request, authority)
    }

    /// Native clone effects require the store-backed storage grant and attested guest ledger.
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

    fn prepare_clone_granted(
        &self,
        plan: &InstalledCreatePlan,
        grants: Arc<CloneGrants>,
    ) -> BoxFuture<'_, std::result::Result<PreparedCloneCustody, CloneEffectFailure>> {
        let plan = plan.clone();
        Box::pin(async move {
            let route = self.route.as_ref().ok_or(CloneEffectFailure {
                cleanup_confirmed: true,
                cause: Some(FailureReason::CloneFailed),
            })?;
            route
                .deployment
                .custody()
                .prepare_clone(plan, Arc::new(move || grants.acquire()))
                .await
                .map_err(|_| CloneEffectFailure {
                    cleanup_confirmed: false,
                    cause: Some(FailureReason::CloneFailed),
                })
        })
    }

    fn preparation(&self) -> Result<Option<Preparation>> {
        self.deployment.preparation().map(Some)
    }

    fn qualification_stage(&self) -> Option<[u8; 32]> {
        Some(self.route.as_ref()?.deployment.stage().digest())
    }

    fn public_preimage(&self) -> Result<Option<PublicPreimage>> {
        self.deployment.public_preimage().map(Some)
    }

    /// `lh02` through the actor, then the `lh03` storage probe, each receipt timed once its own
    /// event returned; the witnesses are re-observed before the pair and its provenance (the
    /// preparation runtime reserved before this call) are returned together.
    fn qualify(
        &self,
        _: &LiveWitnesses,
        _: ReleaseClockReading,
    ) -> BoxFuture<'_, Result<QualificationResult>> {
        Box::pin(async { Err(anyhow::anyhow!("qualification requires a live preparation")) })
    }

    fn qualify_with_run(
        &self,
        _: &LiveWitnesses,
        _: ReleaseClockReading,
        run: Option<QualificationRun>,
    ) -> BoxFuture<'_, Result<QualificationResult>> {
        let (rpc, dir) = (Arc::clone(&self.rpc), self.qualifier_dir.clone());
        let checked = self.acquire_bound(Phase::Qualification, None);
        let inputs = self
            .qualifier
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .map(QualifierInputs::from_custody);
        Box::pin(async move {
            let before = checked?;
            let preparation = self.deployment.preparation()?;
            let run =
                run.ok_or_else(|| anyhow::anyhow!("qualification preparation unavailable"))?;
            let route = self
                .route
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("qualification route unavailable"))?;
            let digest = route.deployment.stage().digest();
            run.check(preparation, digest, self.clock.sample()?.release())?;
            let expires = (
                u64::try_from(preparation.deadline_utc_ms)?,
                u64::try_from(preparation.deadline_monotonic_ms)?,
            );
            let cutoff = self.qualify_cutoff();
            let scope = step_scope();
            let lh02_event = async move {
                tokio::task::spawn_blocking(move || {
                    qualify_installed(&*rpc, scope, &dir, cutoff, inputs)
                })
                .await?
            };
            let ((), lh02_at) = qualification::at_event(&self.clock, lh02_event).await?;
            let storage = route.deployment.custody().clone();
            let (resources, _) = route.deployment.workload();
            let host = route.deployment.host_observation();
            let golden = self
                .catalog
                .get()
                .ok_or_else(|| anyhow::anyhow!("qualification catalog unavailable"))?
                .clone();
            let (recipe, _, _, _) = route.deployment.stage().golden();
            run.check(
                self.deployment.preparation()?,
                digest,
                self.clock.sample()?.release(),
            )?;
            let lh03_event = async move {
                tokio::task::spawn_blocking(move || {
                    storage.qualify_probe(run, host, resources, golden, recipe)
                })
                .await?
            };
            let ((), lh03_at) = qualification::at_event(&self.clock, lh03_event).await?;
            let after = self.acquire_bound(Phase::Qualification, None)?;
            ensure!(
                qualification::unchanged(&before, &after),
                "qualification witnesses moved"
            );
            let lh02 = qualification::record(
                ReceiptKey::Lh02,
                &after,
                lh02_at,
                expires,
                qualification::receipt_id()?,
            )?;
            let lh03 = qualification::record(
                ReceiptKey::Lh03,
                &after,
                lh03_at,
                expires,
                qualification::receipt_id()?,
            )?;
            let provenance = qualification::provenance(preparation, &lh02, &lh03, &after)?;
            Ok(QualificationResult {
                candidate: Some(Arc::clone(&self.enrollment)),
                lh02,
                lh03,
                provenance: Some(provenance),
            })
        })
    }

    fn restore_preimage(&self) -> Result<()> {
        self.deployment.verify_preimage()
    }

    fn open_restart_media(&self, committed: &CommittedClone) -> Result<(fs::File, fs::File)> {
        let route = self
            .route
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("storage custody unavailable"))?;
        route.deployment.custody().open_restart_media(committed)
    }

    fn matches_candidate_paths(&self, test_root: &str, golden_path: &str) -> bool {
        self.enrollment.paths() == (test_root, golden_path)
    }
}

#[cfg(test)]
#[path = "tests/native.rs"]
pub(crate) mod tests;
