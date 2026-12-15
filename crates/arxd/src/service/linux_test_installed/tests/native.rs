//! Native effects composition: one cached live backend, last-good witnesses, never sentinels.
#![forbid(unsafe_code)]

use super::*;
use crate::{
    service::linux_test_installed::witness::tests::Actor,
    service::linux_test_vm_enrollment::tests::active_for_peer,
    store::vm::installed_linux::InstalledScope,
    vm::{
        ArtifactEvidence, ArtifactSlot, PairSlots,
        linux_installed::{GoldenCatalog, LeafRegistry, guest_journal_server},
        paths::{ArtifactPin, FileIdentity},
    },
};

struct Rows;

impl GoldenCatalog for Rows {
    fn template(&self, _: &InstalledScope) -> Result<Option<String>> {
        Ok(Some("ubuntu-web".to_owned()))
    }
    fn sealed(&self, _: &InstalledScope) -> Result<Option<(PairSlots, [ArtifactEvidence; 2])>> {
        let slot = |role| ArtifactSlot {
            generation: [4; 16],
            role,
            key: [6; 16],
        };
        let artifact = |file| ArtifactEvidence {
            identity: FileIdentity {
                volume: 9,
                file: [file; 16],
            },
            directory: [5; 16],
            pin: ArtifactPin {
                size: 4_096,
                sha256: [file; 32],
            },
        };
        Ok(Some((
            PairSlots {
                disk: slot("disk"),
                vars: slot("vars"),
            },
            [artifact(7), artifact(8)],
        )))
    }
}

pub(crate) fn binding() -> CatalogBinding {
    let scope = InstalledScope {
        enrollment_id: [1; 16],
        owner_id: [2; 16],
        credential_incarnation: 1,
        principal: "owner".to_owned(),
        uid: 1_000,
        gid: 1_000,
        template_id: [3; 16],
        golden_generation: [4; 16],
    };
    CatalogBinding::read_back(&Rows, &scope, "ubuntu-web").unwrap()
}

pub(super) fn first() -> LiveWitnesses {
    let h16 = "00000000000000000000000000000007".parse().unwrap();
    let h32 = "0000000000000000000000000000000000000000000000000000000000000007"
        .parse()
        .unwrap();
    LiveWitnesses {
        transaction_id: h16,
        deployment_id: h16,
        candidate_digest: h32,
        policy_clearance_digest: h32,
        running_elf_digest: h32,
        source_revision: [7; 32],
        host_boot_id: h16,
        service_invocation_id: h16,
        principal: "owner".to_owned(),
        uid: 1_000,
        gid: 1_000,
        enrollment_generation: 3,
        golden_generation: [4; 16],
        asset_generation: [7; 32],
        cgroup_identity: [7; 32],
        storage_mount_identity: [7; 32],
        writer_identity: [7; 32],
        endpoint_identity: [7; 32],
        public_preimage_digest: [7; 32],
        recovery_public_key: [7; 32],
        custody_intact: true,
    }
}

/// Staged workload and golden pins with unwired deployment custody.
pub(super) struct Pinned;

impl DeploymentFacts for Pinned {
    fn current(&self, _: Option<&rusqlite::Connection>) -> Result<witness::DeploymentRecord> {
        anyhow::bail!("deployment custody is not composed in this test")
    }
    fn workload(&self) -> Result<(Resources, DiskClaim)> {
        let resources = Resources {
            vcpus: 3,
            guest_ram: 3 << 30,
            overhead_ram: 300 << 20,
        };
        let claim = DiskClaim {
            images: 1 << 28,
            metadata: 1 << 20,
            staging: 0,
        };
        Ok((resources, claim))
    }
    fn golden(&self) -> Result<GoldenPins> {
        Ok(([3; 16], [4; 16], "ubuntu-web".to_owned(), [9; 32]))
    }
}

fn effects(
    catalog: Option<CatalogBinding>,
    deployment: Arc<dyn DeploymentFacts>,
) -> Result<NativeInstalledEffects> {
    let clock = Arc::new(PairedClock::open(Box::new(KernelClock)).unwrap());
    let rpc: Arc<dyn ActorRpc> = Arc::new(Actor(true));
    let leaves = Arc::new(LeafRegistry::new(4_242));
    let live = Arc::new(ActorBackendProxy::new(
        Arc::clone(&rpc),
        Arc::new(UnissuedGrants),
        guest_journal_server([1; 16], [2; 16], None, leaves),
        Arc::new(UnsettledStorage),
        Arc::clone(&clock),
    ));
    let enrollment = Arc::new(active_for_peer(1_000, 1_000));
    NativeInstalledEffects::with_parts((enrollment, clock, rpc), catalog, deployment, live, first())
}

#[test]
fn workload_and_golden_come_from_the_stage_pins_never_constants() {
    // Without workload pins nothing composes.
    assert!(effects(Some(binding()), Arc::new(Unwired)).is_err());
    let staged = effects(None, Arc::new(Pinned)).unwrap();
    let (host, resources) = staged.host_observation();
    assert_eq!((resources.vcpus, resources.guest_ram), (3, 3 << 30));
    assert!(host.owner_idle.is_none() && host.capacity.is_none());
    assert_eq!(staged.clone_disk_claim().images, 1 << 28);
    // Before the sealed golden binds, the staged pins stand and release witnesses refuse.
    let (template, golden, digest, _) = staged.enrollment_binding();
    assert_eq!((template, golden, digest), ([3; 16], [4; 16], [9; 32]));
    let Err(refused) = staged.acquire_bound(Phase::Release, None) else {
        panic!("release witnesses before the golden binds");
    };
    assert!(refused.to_string().contains("sealed golden not bound"));
    assert!(!staged.witnesses().custody_intact);
    assert!(staged.grant_registry().is_none(), "no session, no registry");
    assert!(staged.restore_preimage().is_err());
}

#[test]
fn native_effects_live_backend_is_singleton() {
    let effects = effects(Some(binding()), Arc::new(Pinned)).unwrap();
    let (a, b) = (effects.live_backend(), effects.live_backend());
    assert!(
        std::ptr::addr_eq(Arc::as_ptr(&a), Arc::as_ptr(&b)),
        "one cached proxy"
    );
    // Deployment custody is unwired, so acquisition fails: the last good set stands in with
    // custody cleared, never a sentinel.
    let w = effects.witnesses();
    assert!(!w.custody_intact);
    assert!(
        w == LiveWitnesses {
            custody_intact: false,
            ..first()
        }
    );
    let (template, golden, digest, generation) = effects.enrollment_binding();
    assert_eq!((template, golden, generation), ([3; 16], [4; 16], 3));
    assert_eq!(digest, binding().digest());
}
