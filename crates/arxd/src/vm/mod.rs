//! VM admission and confined runtime components. Native issuance is closed.
pub(crate) mod compose;
pub(crate) mod compose_backup;
pub(crate) mod compose_registry;
#[doc(hidden)]
pub use compose_backup::backup_retire_cli;
#[cfg(any(unix, all(windows, target_arch = "x86_64")))]
#[doc(hidden)]
pub use compose_backup::backup_verify_restore_cli;
pub(crate) mod compose_secrets;
#[cfg_attr(
    not(all(windows, target_arch = "x86_64")),
    allow(
        dead_code,
        reason = "the production host port opens only on the Windows VM host"
    )
)]
pub(crate) mod host_registry;
#[doc(hidden)]
pub use host_registry::{calm_life_image_cli, registry_import_cli};
pub mod console;
mod controller;
pub mod guest;
mod linux_bootstrap;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) use linux_bootstrap::{
    handoff::{MAX_LEN as BOOTSTRAP_HANDOFF_MAX, file_name as bootstrap_handoff_name},
    native::run_handoff as run_bootstrap_handoff,
};
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
mod linux_cgroup_controls;
pub(crate) mod linux_cgroup_spawn;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) mod linux_installed;

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[doc(hidden)]
#[must_use]
pub fn guest_publisher_main(resolver: &std::net::UdpSocket) -> std::process::ExitCode {
    match linux_installed::run_publisher(resolver) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(_) => std::process::ExitCode::FAILURE,
    }
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[allow(dead_code, reason = "the Linux VM worker is not wired yet")]
pub(crate) mod linux_kvm;
#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
#[allow(
    dead_code,
    reason = "the installed Linux TEST adapter is not wired yet"
)]
#[path = "linux_kvm/launch.rs"]
mod linux_kvm_launch;
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
#[allow(dead_code, reason = "the Linux VM worker is not wired yet")]
mod linux_kvm_paused;
/// The fs-verity measurement the D2-2 launch controller checks B1's asset pin against.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) use linux_kvm_paused::assets::measure_verity;
pub(crate) mod linux_kvm_seccomp;
pub(crate) mod linux_kvm_worker;
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
#[allow(dead_code, reason = "the Linux TEST preparation dispatcher is dormant")]
mod linux_preparation;
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
#[allow(
    dead_code,
    reason = "the Linux TEST storage admission caller is not wired yet"
)]
pub(crate) mod linux_storage;
pub(crate) mod linux_test_admission;
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
mod linux_test_live;
mod model;
pub mod paths;
mod policy;
pub mod public_egress;
pub(crate) mod publish;
pub mod qemu_args;
pub mod qemu_distribution;
pub mod qemu_img;
pub mod qmp;
#[doc(hidden)]
pub mod qualification_record;
pub(crate) mod reaper;
pub mod runtime;
pub(crate) mod selection_epoch;
#[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
pub mod simple;
pub mod snapshot;
pub mod static_web;
mod template;
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) mod test_issuer;
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) mod windows;

#[cfg(all(windows, target_arch = "x86_64"))]
#[doc(hidden)]
pub use windows::qualification;

pub(crate) use crate::store::vm::{DashboardCatalog, DashboardVm};
pub use controller::VmController;
#[cfg(test)]
pub(crate) use controller::installed_linux_tests;
pub(crate) use controller::{
    ActivityReceipt, CatalogEntry, ForegroundSubject, Precheck, VaultSweepPriority,
    VaultTestCleanup,
};
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) use controller::{AdmittedEffect, OwnedStop};
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) use controller::{ClonePublication, SealedGolden};
#[cfg(any(test, target_os = "linux"))]
pub(crate) use controller::{
    InstalledCreateAdmission, InstalledCreatePlan, InstalledCreateRequest, InstalledRunAdmission,
    InstalledRunPlan, InstalledRunRequest, RunSettlement, pre_recover_run_in_tx,
};
pub use model::*;
pub use policy::{Capacity, HostObservation, Resources, VmPolicy};
pub use reaper::{MonotonicReaperTicks, ReaperTick};
pub(crate) use template::WEB_RECIPE_ID;
pub use template::{AssetPin, RecipeError, UbuntuAssets, UbuntuRecipe};
pub use template::{ubuntu_compose, ubuntu_web};
