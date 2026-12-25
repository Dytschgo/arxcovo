#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
#[allow(dead_code, reason = "native Linux TEST preparation is not wired yet")]
pub(in crate::vm) mod linux_prepare;
mod media;
mod ubuntu;
pub mod ubuntu_compose;
pub mod ubuntu_web;
pub(in crate::vm) mod windows;

#[cfg(all(windows, target_arch = "x86_64"))]
pub(in crate::vm) use ubuntu::network_witness_seed;
pub use ubuntu::{AssetPin, RecipeError, UbuntuAssets, UbuntuRecipe};
#[cfg(all(windows, target_arch = "x86_64"))]
pub(in crate::vm) use ubuntu::{
    DETACHED_HEALTH as UBUNTU_DETACHED_HEALTH, installed_witness_script,
};

#[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
/// The simple mode seed: agent, meta-data, network-config and user-data.
pub(super) fn simple_seed(files: [&[u8]; 4]) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    media::Image::simple(files)?.write(&mut bytes).ok()?;
    Some(bytes)
}

pub(super) fn windows_recipe_id() -> super::Id {
    windows::catalog_id()
}

/// The built-in Ubuntu web catalog entry, never a TEST recipe.
pub(crate) const WEB_RECIPE_ID: super::Id = [0xff; 16];

pub(super) const WINDOWS_BUILD_LIMIT: std::time::Duration = windows::BUILD_LIMIT;

#[allow(
    dead_code,
    reason = "foreground lifecycle composition is deferred; native admission is closed"
)]
mod lifecycle;
pub(crate) mod linux_ubuntu;
