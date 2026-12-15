//! Dormant effects test double: every hardware and Sentinel path refuses while the paired
//! kernel clock is real. Production composes `native::NativeInstalledEffects` instead.
#![forbid(unsafe_code)]

use super::{
    clock::{KernelClock, PairedClock},
    grants::GrantRegistry,
    release::LiveWitnesses,
    runtime::{
        BoxFuture, CloneEffectFailure, InstalledClock, InstalledTestEffects, LiveBackendPort,
        QualificationResult,
    },
};
use crate::{
    mcp::vm::linux_test_run::{
        BootIdentity, GracefulStop, LiveBoot, OfflineTestVm, ReadinessChallenge, ReadinessWitness,
        ReleaseEvidence, StorageRelease,
    },
    service::{
        linux_test_vm_enrollment::ValidatedLinuxTestVmEnrollment,
        owner_cli::linux_test::ClockReading as ReleaseClockReading,
    },
    store::vm::{
        installed_linux::{InstalledScope, PreparedCloneCustody},
        linux_committed::proof::CommittedClone,
    },
    vm::{
        DiskClaim, FailureReason, HostObservation, Id, InstalledCreatePlan, Resources, VmController,
    },
};
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::{
    fs,
    sync::{Arc, Mutex},
    time::Instant,
};
use tokio::time::Instant as TokioInstant;

/// Dormant native effects port for tests: all hardware/Sentinel paths closed.
pub(crate) struct NativeDormantEffects {
    enrollment: Arc<ValidatedLinuxTestVmEnrollment>,
    clock: PairedClock,
    startup: Option<StartupTrace>,
}

struct StartupTrace {
    phases: Arc<Mutex<Vec<&'static str>>>,
    fail: Option<&'static str>,
}

impl NativeDormantEffects {
    /// Fails without a paired kernel clock.
    fn open(enrollment: Arc<ValidatedLinuxTestVmEnrollment>) -> Result<Self> {
        let clock = PairedClock::open(Box::new(KernelClock))?;
        Ok(Self {
            enrollment,
            clock,
            startup: None,
        })
    }

    pub(crate) fn new(enrollment: Arc<ValidatedLinuxTestVmEnrollment>) -> Self {
        Self::open(enrollment).expect("paired test clock")
    }

    pub(crate) fn with_clock(
        enrollment: Arc<ValidatedLinuxTestVmEnrollment>,
        clock: PairedClock,
    ) -> Self {
        Self {
            enrollment,
            clock,
            startup: None,
        }
    }
}

struct DormantLiveBackend;

impl LiveBackendPort for DormantLiveBackend {
    fn start(&self, _: BootIdentity, _: TokioInstant) -> BoxFuture<'_, Option<LiveBoot>> {
        Box::pin(async { None })
    }
    fn readiness<'a>(
        &'a self,
        _: &'a ReadinessChallenge,
        _: TokioInstant,
    ) -> BoxFuture<'a, Option<ReadinessWitness>> {
        Box::pin(async { None })
    }
    fn graceful_stop(&self, _: BootIdentity, _: TokioInstant) -> BoxFuture<'_, GracefulStop> {
        Box::pin(async { GracefulStop::NeedsReap })
    }
    fn force_reap(
        &self,
        _: BootIdentity,
        _: TokioInstant,
    ) -> BoxFuture<'_, Option<ReleaseEvidence>> {
        Box::pin(async { None })
    }
    fn recover(&self, _: BootIdentity, _: TokioInstant) -> BoxFuture<'_, Option<ReleaseEvidence>> {
        Box::pin(async { None })
    }
    fn dispose(&self, _: OfflineTestVm, _: TokioInstant) -> BoxFuture<'_, Option<StorageRelease>> {
        Box::pin(async { None })
    }
}

impl InstalledTestEffects for NativeDormantEffects {
    fn bind_store(&self, _: &VmController<InstalledClock>, _: &InstalledScope) -> Result<()> {
        self.record_phase("store")
    }

    fn bind_route(
        &self,
        _: &VmController<InstalledClock>,
        _: &InstalledScope,
        _: &Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<()> {
        self.record_phase("route")
    }

    fn grant_registry(&self) -> Option<Arc<GrantRegistry>> {
        self.record_phase("grants").unwrap();
        None
    }

    fn now(&self) -> (ReleaseClockReading, Instant) {
        // A failure latches, fences admission and closes the release; the last good sample
        // stands in (never a sentinel) and the TTL sweep skips while latched.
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
        let zero16 = "00000000000000000000000000000001".parse().expect("hex16");
        let zero32 = "0000000000000000000000000000000000000000000000000000000000000001"
            .parse()
            .expect("hex32");
        LiveWitnesses {
            transaction_id: zero16,
            deployment_id: zero16,
            candidate_digest: zero32,
            policy_clearance_digest: zero32,
            running_elf_digest: zero32,
            source_revision: [0; 32],
            host_boot_id: zero16,
            service_invocation_id: zero16,
            principal: self.enrollment.principal().to_owned(),
            uid: self.enrollment.uid(),
            gid: self.enrollment.primary_gid(),
            enrollment_generation: 1,
            golden_generation: [1; 16],
            asset_generation: [0; 32],
            cgroup_identity: [0; 32],
            storage_mount_identity: [0; 32],
            writer_identity: [0; 32],
            endpoint_identity: [0; 32],
            public_preimage_digest: [0; 32],
            recovery_public_key: [0; 32],
            custody_intact: false,
        }
    }

    fn enrollment_binding(&self) -> (Id, Id, [u8; 32], u64) {
        let (test_root, golden_path) = self.enrollment.paths();
        let digest: [u8; 32] = Sha256::new()
            .chain_update(b"arxcovo.linux.test.native.enrollment.v1\0")
            .chain_update(self.enrollment.principal().as_bytes())
            .chain_update(self.enrollment.uid().to_le_bytes())
            .chain_update(self.enrollment.primary_gid().to_le_bytes())
            .chain_update(test_root.as_bytes())
            .chain_update(golden_path.as_bytes())
            .finalize()
            .into();
        let template_id: Id = digest[..16].try_into().expect("16 bytes");
        let golden_gen: Id = digest[16..].try_into().expect("16 bytes");
        (template_id, golden_gen, digest, 1)
    }

    fn host_observation(&self) -> (HostObservation, Resources) {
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
        Arc::new(DormantLiveBackend)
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
        Box::pin(async { anyhow::bail!("native Linux TEST qualification unavailable") })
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

impl NativeDormantEffects {
    fn record_phase(&self, phase: &'static str) -> Result<()> {
        if let Some(trace) = &self.startup {
            trace.phases.lock().unwrap().push(phase);
            anyhow::ensure!(trace.fail != Some(phase), "injected {phase} refusal");
        }
        Ok(())
    }
}

#[tokio::test]
async fn store_and_route_failures_stop_before_grants_and_registration() {
    use super::{InstalledLinuxSelection, control::InstalledControlEntry};
    use crate::service::{
        application::tests::private_temp, linux_test_vm_enrollment::tests::active_for_peer,
    };

    for (fail, expected) in [
        (Some("store"), &["store"][..]),
        (Some("route"), &["store", "route"][..]),
        (None, &["store", "route", "grants"][..]),
    ] {
        let dir = private_temp();
        let enrollment = Arc::new(active_for_peer(1000, 1000));
        let selection = Arc::new(InstalledLinuxSelection::default());
        selection.replace(Some(enrollment.clone())).unwrap();
        let entry = InstalledControlEntry::new(
            selection,
            dir.path().to_owned(),
            Arc::new(|_, _, _| None),
            Arc::new(|_| None),
        );
        let phases = Arc::new(Mutex::new(Vec::new()));
        let trace = StartupTrace {
            phases: phases.clone(),
            fail,
        };
        let result = entry
            .open_runtime(move || {
                let mut effects = NativeDormantEffects::new(enrollment);
                effects.startup = Some(trace);
                Some(Arc::new(effects))
            })
            .await;
        assert_eq!(*phases.lock().unwrap(), expected);
        assert_eq!(result.is_err(), fail.is_some());
        assert_eq!(entry.current_runtime().is_some(), fail.is_none());
        entry
            .drain_within(TokioInstant::now() + std::time::Duration::from_secs(2))
            .await
            .unwrap();
    }
}
