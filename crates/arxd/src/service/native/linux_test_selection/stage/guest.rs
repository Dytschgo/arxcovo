//! Required v2 guest asset, launcher and network pins, and the paused qualifier's staged
//! charge and limits (ADR 0100 X05 addendum).
#![forbid(unsafe_code)]

use super::{custody::PinnedDirectory, profile::component};
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Guest {
    pub(super) publisher: super::PublisherPin,
    asset_anchor: PinnedDirectory,
    leaves: Leaves,
    launcher_argv: Vec<String>,
    network_namespace: NetworkNamespace,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Leaves {
    qemu: String,
    seabios: String,
    ovmf_code: String,
    bootstrap: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct NetworkNamespace {
    path: String,
    inode: u64,
    device_major: u32,
    device_minor: u32,
}

impl Guest {
    pub(super) fn coherent(&self) -> bool {
        self.publisher.valid()
            && self.asset_anchor.coherent()
            && [
                &self.leaves.qemu,
                &self.leaves.seabios,
                &self.leaves.ovmf_code,
                &self.leaves.bootstrap,
            ]
            .into_iter()
            .all(|name| component(name))
            && self.launcher_argv.len() <= 16
            && self.launcher_argv.iter().all(|arg| {
                (1..=256).contains(&arg.len()) && arg.bytes().all(|b| (b' '..=b'~').contains(&b))
            })
            && self.network_namespace.inode != 0
            && self
                .network_namespace
                .path
                .strip_prefix("/run/netns/")
                .is_some_and(component)
    }
}

/// The staged paused-qualifier charge and cgroup limits. Storage custody also requires them
/// to equal the budget derived from the reviewed argv.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Qualifier {
    charge_bytes: u64,
    limits: QualifierLimits,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct QualifierLimits {
    pids: u64,
    memory: u64,
    swap: u64,
}

impl Qualifier {
    /// Nonzero tasks and memory, no swap, and a charge that is exactly memory plus swap and
    /// fits the journal's signed charge.
    pub(super) fn coherent(&self) -> bool {
        let l = self.limits;
        l.pids != 0
            && l.memory != 0
            && l.swap == 0
            && l.memory.checked_add(l.swap) == Some(self.charge_bytes)
            && i64::try_from(self.charge_bytes).is_ok()
    }
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
impl super::super::PrivateStage {
    pub(in crate::service) fn guest_profile(&self) -> crate::vm::linux_installed::GuestProfile {
        use crate::vm::{
            linux_installed::GuestProfile, linux_storage::native::installed::DirectoryPins,
            paths::ArtifactPin,
        };
        let guest = &self.0.host_pins.guest;
        let a = &self.0.host_pins.assets;
        let pins = self.custody_pins();
        let (anchor, runtime) = (self.storage_roles().1, self.storage_roles().2);
        let (vcpus, ram, overhead, ..) = self.workload();
        let profile = self.storage_profile();
        let asset = |leaf: &str, pin: super::AssetPin| {
            (
                leaf.to_owned(),
                ArtifactPin {
                    size: pin.length,
                    sha256: pin.sha256.0,
                },
                pin.verity_sha256.0,
            )
        };
        GuestProfile {
            #[cfg(test)]
            test_measure: None,
            stage: self.digest(),
            state: pins.state_dir,
            asset_root: DirectoryPins {
                path: guest.asset_anchor.path.clone().into(),
                identity: guest.asset_anchor.directory.identity(),
            },
            assets: [
                asset(&guest.leaves.qemu, a.qemu),
                asset(&guest.leaves.ovmf_code, a.ovmf_code),
                asset(&guest.leaves.bootstrap, a.bootstrap),
            ],
            argv: guest.launcher_argv.clone(),
            golden: pins.golden_dir,
            golden_pins: pins.golden_media,
            workspace: pins.workspace_path.join(anchor),
            runtime: runtime.map(|name| pins.workspace_path.join(name)),
            mounts: (profile.workspace.0, profile.outer.0),
            distribution: self.0.distribution,
            recipe: self.golden().0,
            network: self.policy().1,
            closure: a.guest_closure.0,
            workload: (vcpus, ram, overhead),
        }
    }

    /// The custody qualifier's stage inputs: the held asset anchor, the QEMU, SeaBIOS and
    /// bootstrap leaves with their pins, the QEMU closure, the authenticated distribution, the
    /// enrollment generation and the staged `qualifier` budget (ADR 0100 X05 and X06).
    pub(in crate::service) fn qualifier_pins(
        &self,
    ) -> crate::vm::linux_storage::native::installed::QualifierPins {
        use crate::vm::{
            linux_storage::native::installed::{DirectoryPins, QualifierBudget, QualifierPins},
            paths::ArtifactPin,
        };
        let guest = &self.0.host_pins.guest;
        let a = &self.0.host_pins.assets;
        let q = self.0.host_pins.qualifier;
        let asset = |leaf: &str, pin: super::AssetPin| {
            (
                leaf.to_owned(),
                ArtifactPin {
                    size: pin.length,
                    sha256: pin.sha256.0,
                },
                pin.verity_sha256.0,
            )
        };
        QualifierPins {
            #[cfg(test)]
            test_measure: None,
            asset_root: DirectoryPins {
                path: guest.asset_anchor.path.clone().into(),
                identity: guest.asset_anchor.directory.identity(),
            },
            qemu: asset(&guest.leaves.qemu, a.qemu),
            seabios: asset(&guest.leaves.seabios, a.seabios),
            bootstrap: asset(&guest.leaves.bootstrap, a.bootstrap),
            qualifier_closure: a.qualifier_closure.0,
            distribution: self.0.distribution,
            enrollment_generation: self.0.host.1,
            budget: QualifierBudget {
                charge_bytes: q.charge_bytes,
                pids: q.limits.pids,
                memory: q.limits.memory,
                swap: q.limits.swap,
            },
        }
    }
}
