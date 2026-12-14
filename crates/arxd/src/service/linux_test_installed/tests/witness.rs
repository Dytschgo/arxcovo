//! Live witness acquisition refuses unavailable facts; there are no sentinel fallbacks.
#![forbid(unsafe_code)]

use super::*;
use crate::{
    service::launch::{ActorLeaf, ImagePin, LaunchPins, closure},
    service::linux_test_installed::{
        clock::KernelClock,
        protocol::{Scope, Verb},
    },
    service::linux_test_vm_enrollment::tests::active_for_peer,
    vm::linux_installed::JournalServer,
};
use std::time::Duration;

pub(crate) struct Actor(pub(crate) bool);

impl ActorRpc for Actor {
    fn call(
        &self,
        _: Verb,
        _: Scope,
        _: Vec<u8>,
        _: Duration,
        _: Option<&dyn JournalServer>,
    ) -> Result<(Verb, Vec<u8>)> {
        bail!("no actor in this test")
    }
    fn control(&self, _: Verb, _: Scope, _: Vec<u8>, _: Duration) -> Result<(Verb, Vec<u8>)> {
        bail!("no actor in this test")
    }
    fn alive(&self) -> bool {
        self.0
    }
}

pub(crate) struct Facts(pub(crate) [u8; 32]);

/// A coherent stage v3 launch tuple.
pub(crate) fn launch_pins() -> LaunchPins {
    let (b1, arxd) = ([0xb1; 32], [0xa7; 32]);
    LaunchPins {
        actor_leaf: ActorLeaf::FIXED,
        b1_attestor: ImagePin {
            length: 4096,
            sha256: b1,
            verity_sha256: [0xb2; 32],
        },
        arxd,
        launch_closure: closure::launch_closure(&b1, &arxd),
    }
}

impl DeploymentFacts for Facts {
    fn current(&self, _: Option<&rusqlite::Connection>) -> Result<DeploymentRecord> {
        Ok(DeploymentRecord {
            transaction_id: [1; 16],
            deployment_id: [2; 16],
            candidate_digest: [3; 32],
            policy_clearance_digest: [4; 32],
            source_revision: [5; 32],
            enrollment_generation: 1,
            asset_generation: [6; 32],
            storage_mount_identity: [7; 32],
            writer_identity: self.0,
            endpoint_identity: [8; 32],
            public_preimage_digest: [9; 32],
            recovery_public_key: [10; 32],
            launch: launch_pins(),
            writer_epoch: [11; 16],
            policy_generation: 1,
            workload_policy: [12; 32],
        })
    }
}

#[test]
fn phase_checks_refuse_dead_actor_missing_writer_and_unwired_custody() {
    let clock = PairedClock::open(Box::new(KernelClock)).unwrap();
    let enrollment = active_for_peer(1_000, 1_000);
    let catalog = crate::service::linux_test_installed::native::tests::binding();
    let run = |phase, alive, deployment: &dyn DeploymentFacts| {
        let actor = Actor(alive);
        let sources = WitnessSources {
            clock: &clock,
            actor: &actor,
            enrollment: &enrollment,
            golden_generation: catalog.pins().golden_generation,
            deployment,
        };
        acquire(phase, &sources, None)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default()
    };
    assert!(run(Phase::Admission, true, &Unwired).contains("not composed"));
    assert!(run(Phase::Release, false, &Facts([13; 32])).contains("actor session is not alive"));
    assert!(run(Phase::Qualification, true, &Facts([0; 32])).contains("writer custody"));
}

#[test]
fn live_identities_come_from_the_kernel_and_are_nonzero() {
    assert_ne!(host_boot_id().unwrap(), [0; 16]);
    assert_ne!(running_elf_digest().unwrap(), [0; 32]);
    assert_ne!(cgroup_identity().unwrap(), [0; 32]);
    assert!(
        nz([0u8; 16], "zero").is_err(),
        "a zero identity is unavailable, not a value"
    );
}
