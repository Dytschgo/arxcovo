//! Native installed TEST effects: the service-side composition over one authenticated actor
//! session. `open` acquires everything fallibly, in an order whose first unavailable
//! dependency refuses before any socket, record or grant exists. Production composes only from
//! the authenticated private stage ([`compose`]): its deployment facts, workload pins and the
//! installed storage lease, whose absent external producers close TEST. The service ledger,
//! storage settlement and qualifier inputs come from that storage custody
//! ([`ServiceComposition`]); the leaf registry is per session, keyed to the kernel-observed
//! actor pid; guest grants are minted only from the held release guards (`grants::armed`) and
//! renewed by a heartbeat on the control lane. `live_backend` returns the one cached `Arc` of the
//! actor proxy; the sealed golden binds once the private VM ledger opens (`bind_store`);
//! witnesses are re-acquired per call and fall back only to the last good acquired set with
//! `custody_intact` cleared, never to a sentinel. Every Linux/KVM/cgroup2/pidfd/`SO_PEERCRED`/QMP
//! path behind it is **unverified on real hardware**.
#![forbid(unsafe_code)]

mod compose;
mod deployment;

pub(crate) use compose::{open_native_effects, open_staged_effects, stage_peer};

#[cfg(test)]
use super::{clock::KernelClock, witness::Unwired};
use super::{
    clock::PairedClock,
    grants::GrantRegistry,
    qualification,
    release::{LiveWitnesses, ReceiptKey},
    release_store::{Preparation, PublicPreimage},
    runtime::{
        BoxFuture, CloneEffectFailure, InstalledClock, InstalledTestEffects, LiveBackendPort,
        QualificationResult,
    },
    session::ActorSession,
    witness::{self, DeploymentFacts, Phase, WitnessSources},
};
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
            ActorBackendProxy, ActorRpc, CatalogBinding, QualifierInputs, ServiceLedger,
            StorageSettlement, qualify_installed,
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

/// The service-owned custody the route is composed with: its guest ledger and ledger authority,
/// its storage settlement and its qualifier journal permit and plan.
pub(crate) struct ServiceComposition {
    pub(crate) ledger: Option<ServiceLedger>,
    pub(crate) storage: Arc<dyn StorageSettlement>,
    pub(crate) qualifier: Option<QualifierInputs>,
}

/// The enrolled session, its grant registry and the heartbeat's stop flag.
type SessionParts = (Arc<ActorSession>, Arc<GrantRegistry>, Arc<AtomicBool>);

/// The sealed golden the enrollment binds: `(template id, generation, recipe id, digest)`.
type GoldenPins = (Id, Id, String, [u8; 32]);

pub(crate) struct NativeInstalledEffects {
    enrollment: Arc<ValidatedLinuxTestVmEnrollment>,
    clock: Arc<PairedClock>,
    rpc: Arc<dyn ActorRpc>,
    session: Option<SessionParts>,
    golden: GoldenPins,
    catalog: OnceLock<CatalogBinding>,
    deployment: Arc<dyn DeploymentFacts>,
    workload: (Resources, DiskClaim),
    last_good: Mutex<LiveWitnesses>,
    live: Arc<ActorBackendProxy>,
    qualifier_dir: PathBuf,
    qualifier: Mutex<Option<QualifierInputs>>,
}

impl NativeInstalledEffects {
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
            session: None,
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

    fn acquire(&self, phase: Phase) -> Result<LiveWitnesses> {
        witness::acquire(
            phase,
            &WitnessSources {
                clock: &self.clock,
                actor: &*self.rpc,
                enrollment: &self.enrollment,
                golden_generation: self.golden.1,
                deployment: &*self.deployment,
            },
        )
    }

    /// Release and qualification witnesses also require the sealed golden read back.
    fn acquire_bound(&self, phase: Phase) -> Result<LiveWitnesses> {
        ensure!(self.catalog.get().is_some(), "sealed golden not bound");
        self.acquire(phase)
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
        match self.acquire_bound(Phase::Release) {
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
        self.session.as_ref().map(|(_, grants, _)| grants.clone())
    }

    /// Reads the sealed golden back from the private VM ledger against the staged pins, through
    /// `seal_template` publication when the deployment supplies a verified golden.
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
            return Ok(());
        }
        let _ = self.catalog.set(binding);
        Ok(())
    }

    /// Physical clone preparation runs only through granted F-3e storage custody, which the
    /// private stage does not yet pin (no storage profile or role descriptors): until it does,
    /// every native clone refuses with nothing allocated.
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

    fn preparation(&self) -> Result<Option<Preparation>> {
        self.deployment.preparation().map(Some)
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
        let (rpc, dir) = (Arc::clone(&self.rpc), self.qualifier_dir.clone());
        let checked = self.acquire_bound(Phase::Qualification);
        let inputs = self
            .qualifier
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        Box::pin(async move {
            let before = checked?;
            let preparation = self.deployment.preparation()?;
            let expires = (
                u64::try_from(preparation.deadline_utc_ms)?,
                u64::try_from(preparation.deadline_monotonic_ms)?,
            );
            let budget = self
                .deployment
                .qualify_budget()
                .map_or(QUALIFY_BUDGET, |b| b.min(QUALIFY_BUDGET));
            let cutoff = tokio::time::Instant::now() + budget;
            let scope = super::protocol::Scope::default();
            let lh02_event = async move {
                tokio::task::spawn_blocking(move || {
                    qualify_installed(&rpc, scope, &dir, cutoff, inputs)
                })
                .await?
            };
            let ((), lh02_at) = qualification::at_event(&self.clock, lh02_event).await?;
            let lh03_event = async { self.deployment.probe() };
            let ((), lh03_at) = qualification::at_event(&self.clock, lh03_event).await?;
            let after = self.acquire_bound(Phase::Qualification)?;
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

    fn open_restart_media(&self, _: &CommittedClone) -> Result<(fs::File, fs::File)> {
        anyhow::bail!("restart media reopen runs only through granted storage custody")
    }

    fn matches_candidate_paths(&self, test_root: &str, golden_path: &str) -> bool {
        self.enrollment.paths() == (test_root, golden_path)
    }
}

#[cfg(test)]
#[path = "tests/native.rs"]
pub(crate) mod tests;
