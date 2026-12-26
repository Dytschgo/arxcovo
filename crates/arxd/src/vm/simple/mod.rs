//! Simple VM mode (ADR 0105): one throwaway Ubuntu VM at a time and, if the
//! owner has configured it, one static VM beside it, run by a foreground `arxd`
//! as the owner's ordinary login.
//!
//! Off unless arxd is started with [`FLAG`] and a configuration whose
//! `simple_vm_mode.enabled` is true. It is separate from the strict VM path:
//! its own state directory, tools and lifecycle, and no way into the other.
//! A hostile program under the same login is out of scope.
mod actions;
mod activity;
#[cfg(test)]
mod activity_tests;
mod command;
mod config;
#[cfg(test)]
mod console_tests;
mod dir;
mod egress;
#[cfg(test)]
mod egress_tests;
mod guest;
mod health;
mod home;
mod host;
mod image;
#[cfg(test)]
mod image_tests;
mod ingress;
mod launcher;
mod scratch;
mod seed;
#[cfg(test)]
mod static_tests;
#[cfg(test)]
mod status_tests;
#[cfg(test)]
mod tests;
mod tools;
mod transfer;

pub use actions::actions_vm;
pub(crate) use tools::Tools;

use crate::local::vm_status;
use anyhow::{Context, Result};
use arx_guest::simple::{STDERR_PORT, STDOUT_PORT};
use std::{path::Path, sync::Arc};

/// The command-line half of the switch.
pub const FLAG: &str = "--simple-vm-mode";

/// Ubuntu 24.04 LTS server cloud image, release 20261213:
/// <https://cloud-images.ubuntu.com/releases/noble/release-20261213/ubuntu-24.04-server-cloudimg-amd64.img>
/// Digest from that directory's `SHA256SUMS`, signed by Ubuntu's image key
/// D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81.
const IMAGE_SHA256: &str = "ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2";
const IMAGE_LENGTH: u64 = 607_870_464;

/// What a caller may choose, within fixed limits no configuration can raise.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Caps {
    vcpus: u32,
    memory_mib: u32,
    lifetime_seconds: u32,
    /// Outbound internet through a proxy.
    internet: bool,
    /// Inbound connections. Only the static VM's configuration can ask for it.
    ingress: bool,
    /// The static VM, whose disk outlives its machine. So it is asked to shut
    /// down before it is switched off.
    kept: bool,
}

impl Caps {
    const MIN: Self = Self {
        vcpus: 2,
        memory_mib: 1024,
        lifetime_seconds: 60,
        internet: false,
        ingress: false,
        kept: false,
    };
    const DEFAULT: Self = Self {
        vcpus: 2,
        memory_mib: 2048,
        lifetime_seconds: 60 * 60,
        internet: false,
        ingress: false,
        kept: false,
    };
    const MAX: Self = Self {
        vcpus: 4,
        memory_mib: 4096,
        lifetime_seconds: 4 * 60 * 60,
        internet: false,
        ingress: false,
        kept: false,
    };

    fn valid(self) -> bool {
        (Self::MIN.vcpus..=Self::MAX.vcpus).contains(&self.vcpus)
            && (Self::MIN.memory_mib..=Self::MAX.memory_mib).contains(&self.memory_mib)
            && Self::valid_lifetime(self.lifetime_seconds)
    }

    fn valid_lifetime(seconds: u32) -> bool {
        (Self::MIN.lifetime_seconds..=Self::MAX.lifetime_seconds).contains(&seconds)
    }
}

#[cfg(windows)]
async fn stop_signal() -> Result<()> {
    use tokio::signal::windows::{ctrl_break, ctrl_close, ctrl_shutdown};
    let (mut interrupt, mut close, mut shutdown) = (ctrl_break()?, ctrl_close()?, ctrl_shutdown()?);
    tokio::select! {
        result = tokio::signal::ctrl_c() => result?,
        _ = interrupt.recv() => {}
        // Windows ends the process a few seconds later. If that is too soon
        // for the removal, the next start completes it.
        _ = close.recv() => {}
        _ = shutdown.recv() => {}
    }
    Ok(())
}

#[cfg(unix)]
async fn stop_signal() -> Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate())?;
    let mut hangup = signal(SignalKind::hangup())?;
    tokio::select! {
        result = tokio::signal::ctrl_c() => result?,
        _ = terminate.recv() => {}
        _ = hangup.recv() => {}
    }
    Ok(())
}

/// The error names the socket for this terminal; no tool reply carries it.
fn bind(endpoint: &crate::local::Endpoint) -> Result<crate::local::Listener> {
    crate::local::Listener::bind(endpoint).with_context(|| {
        let hint = if cfg!(windows) {
            "another program may be using that name"
        } else {
            "a leftover one must be removed by hand"
        };
        format!("cannot bind the local socket {} ({hint})", endpoint.address)
    })
}

/// Tell the owner's dashboard which VMs there are. If this fails, the tools and
/// the VMs go on without it.
async fn publish(
    listener: crate::local::Listener,
    host: Arc<host::Host>,
    stop: crate::service::Shutdown,
) {
    let served = vm_status::serve(listener, move || host.overview(), stop).await;
    if served.is_err() {
        eprintln!("arxd: the dashboard's VM status has ended");
    }
}

/// Serve simple mode until a stop signal, then remove the throwaway VM and shut
/// the static one down.
///
/// # Errors
///
/// The configuration, state directory, image or endpoint is refused, the
/// listener fails, or a VM could not be removed or stopped at the end.
pub async fn run(path: &Path) -> Result<()> {
    let loaded = config::load(path)?;
    let config = loaded.config;
    let settings = loaded.settings;
    let state_dir = config.state_dir.clone();
    let endpoint = config.local.clone().context("local endpoint missing")?;
    let status = settings
        .dashboard_status
        .as_deref()
        .map(vm_status::endpoint)
        .transpose()?;
    let host =
        tokio::task::spawn_blocking(move || host::Host::open(&state_dir, settings)).await??;
    loaded.state.verify(&config.state_dir)?;
    // The host holds the directory itself by now. This stricter hold would
    // keep other Windows programs from saving files in the folders above it.
    drop(loaded.state);
    let listener = bind(&endpoint)?;
    let status = status
        .as_ref()
        .map(crate::local::Listener::bind)
        .transpose()
        .map_err(|_| anyhow::anyhow!("cannot bind the dashboard status endpoint"))?;
    // Not before: a daemon that cannot serve must not cut a boot short.
    let starting = host.clone();
    tokio::task::spawn_blocking(move || starting.auto_start()).await?;
    eprintln!(
        "arxd: SIMPLE VM MODE. VMs run as this login, without the strict path's protections (ADR 0105)."
    );
    let stop = crate::service::Shutdown::default();
    let status = status.map(|listener| tokio::spawn(publish(listener, host.clone(), stop.clone())));
    let served = tokio::select! {
        result = crate::local::run_simple_vm_listener(
            listener,
            config.into(),
            Tools::new(host.clone()),
            stop.clone(),
        ) => result,
        result = stop_signal() => result,
    };
    stop.cancel();
    if let Some(status) = status {
        // It ends at once, and drops its listener.
        let _ = status.await;
    }
    tokio::task::spawn_blocking(move || host.shutdown()).await??;
    served
}
