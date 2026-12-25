//! Simple mode's own configuration file. Its one extra key, `simple_vm_mode`,
//! is unknown to every other loader, so no other start path accepts this file,
//! and this loader accepts no file without it.
use crate::{
    config::{Agent, Config, RootPin, config_bytes, vm_path},
    service::layout::Layout,
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    state_dir: PathBuf,
    agents: Vec<Agent>,
    local: crate::local::Endpoint,
    simple_vm_mode: Settings,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Settings {
    pub enabled: bool,
    pub qemu: PathBuf,
    pub firmware_code: PathBuf,
    pub firmware_vars: PathBuf,
    pub image: PathBuf,
    pub guest_agent: PathBuf,
    /// The only host directory files may be copied from or to. Without it
    /// there is no file transfer.
    #[serde(default)]
    pub transfer_dir: Option<PathBuf>,
    /// The one VM that is kept. Without it there is none.
    #[serde(default)]
    pub static_vm: Option<StaticVmConfig>,
}

/// The owner's static VM. No tool can change any of this.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StaticVmConfig {
    pub name: String,
    #[serde(default = "default_vcpus")]
    pub vcpus: u32,
    #[serde(default = "default_memory")]
    pub memory_mib: u32,
    /// Counts when the disk is made, on the first start.
    #[serde(default = "default_disk")]
    pub disk_gib: u32,
    #[serde(default)]
    pub internet: bool,
    #[serde(default = "default_auto_start")]
    pub auto_start: bool,
    #[serde(default)]
    pub forwards: Vec<Forward>,
}

/// Connections to `listen` on this host go to `guest_port` on the VM's own
/// loopback.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Forward {
    pub listen: SocketAddr,
    pub guest_port: u16,
}

fn default_vcpus() -> u32 {
    4
}
fn default_memory() -> u32 {
    4096
}
fn default_disk() -> u32 {
    40
}
fn default_auto_start() -> bool {
    true
}

const MAX_FORWARDS: usize = 16;

/// Addresses that only this host, its home network or its VPN can reach. What
/// is not listed is refused, above all the addresses that mean "every one".
fn is_private(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            let [first, second, ..] = address.octets();
            address.is_loopback()
                || address.is_private()
                || (first == 100 && (64..128).contains(&second))
        }
        IpAddr::V6(address) => address.is_loopback() || address.is_unique_local(),
    }
}

impl StaticVmConfig {
    fn check(&self) -> Result<()> {
        let plain = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
        let name = self.name.as_bytes();
        ensure!(
            (1..=32).contains(&name.len())
                && name.iter().all(|byte| plain(*byte) || *byte == b'-')
                && [name.first(), name.last()]
                    .into_iter()
                    .flatten()
                    .all(|byte| plain(*byte)),
            "static_vm.name must be 1 to 32 of a-z, 0-9 and -, without - at either end"
        );
        for (key, value, allowed) in [
            ("vcpus", self.vcpus, 2..=8),
            ("memory_mib", self.memory_mib, 1024..=8192),
            ("disk_gib", self.disk_gib, 20..=100),
        ] {
            ensure!(
                allowed.contains(&value),
                "static_vm.{key} must be {} to {}",
                allowed.start(),
                allowed.end()
            );
        }
        ensure!(
            self.forwards.len() <= MAX_FORWARDS,
            "static_vm.forwards has more than {MAX_FORWARDS} entries"
        );
        let mut seen = HashSet::new();
        for Forward { listen, guest_port } in &self.forwards {
            ensure!(
                is_private(listen.ip()),
                "static_vm.forwards: {listen} is not a loopback, private or VPN address"
            );
            ensure!(
                listen.port() != 0 && *guest_port != 0,
                "static_vm.forwards: {listen} to {guest_port}: a port must not be 0"
            );
            // By address and port, so a scope or flow label hides no repetition.
            ensure!(
                seen.insert((listen.ip(), listen.port())),
                "static_vm.forwards: {listen} is listed twice"
            );
        }
        Ok(())
    }
}

/// Only Linux can run one so far.
pub(super) fn check_static_vm(config: Option<&StaticVmConfig>, windows: bool) -> Result<()> {
    let Some(config) = config else { return Ok(()) };
    ensure!(!windows, "static_vm is not available on Windows yet");
    config.check()
}

pub(super) struct Loaded {
    pub config: Config,
    pub settings: Settings,
    pub state: RootPin,
}

/// Root, or on Windows an elevated or service token (ADR 0029).
#[cfg_attr(
    unix,
    allow(clippy::unnecessary_wraps, reason = "it can fail on Windows")
)]
pub(super) fn privileged() -> Result<bool> {
    #[cfg(unix)]
    return Ok(crate::unix_ffi::effective_uid() == 0);
    #[cfg(windows)]
    crate::client_config::elevated().map_err(|_| anyhow::anyhow!("cannot inspect this login"))
}

/// Such rights would turn every mistake here into a host-wide one.
pub(super) fn require_ordinary_login(privileged: bool) -> Result<()> {
    ensure!(
        !privileged,
        "simple VM mode refuses to run as root or as an elevated administrator"
    );
    Ok(())
}

/// Whether `path`, which exists, is `dir` or below it.
#[cfg_attr(
    unix,
    allow(clippy::unnecessary_wraps, reason = "it can fail on Windows")
)]
fn within(path: &Path, dir: &Path) -> Result<bool> {
    #[cfg(unix)]
    return Ok(path.starts_with(dir));
    // Windows compares names without case.
    #[cfg(windows)]
    Ok(crate::config::windows_path_contains(dir, &vm_path(path)?))
}

/// Windows pipe names, too, ignore case.
pub(super) fn same_endpoint(installed: &Path, address: &str) -> bool {
    if cfg!(windows) {
        installed
            .to_str()
            .is_none_or(|installed| installed.eq_ignore_ascii_case(address))
    } else {
        installed == Path::new(address)
    }
}

/// As private as `state_dir`, and apart from it and the installed service.
fn transfer_dir(dir: &Path, state_dir: &Path, layout: &Layout) -> Result<()> {
    let real = vm_path(dir).context("transfer_dir refused")?;
    ensure!(
        !within(&real, state_dir)? && !within(state_dir, &real)?,
        "transfer_dir overlaps state_dir"
    );
    ensure!(
        real.to_str()
            .is_some_and(|dir| layout.workspace_disjoint(dir)),
        "transfer_dir overlaps the installed service"
    );
    RootPin::acquire(&real).context("transfer_dir refused")?;
    crate::security::private(&real).context("transfer_dir refused")
}

pub(super) fn load(path: &Path) -> Result<Loaded> {
    require_ordinary_login(privileged()?)?;
    let bytes = config_bytes(path).context("configuration file refused")?;
    let value = crate::local::check_json(&bytes).context("configuration is not strict JSON")?;
    let file: File = serde_json::from_value(value)
        .context("not a simple VM mode configuration (simple_vm_mode is required)")?;
    let settings = file.simple_vm_mode;
    ensure!(settings.enabled, "simple_vm_mode.enabled is not true");
    check_static_vm(settings.static_vm.as_ref(), cfg!(windows))?;
    ensure!(file.agents.len() == 1, "exactly one agent is required");
    ensure!(
        file.local.client_identity == crate::local::vm_supervisor_identity()?,
        "local.client_identity must be the login that runs arxd"
    );

    // Never the installed service's state or endpoint, whoever owns them.
    let layout = Layout::system()?;
    ensure!(
        !same_endpoint(layout.endpoint(), &file.local.address),
        "the installed service's endpoint is reserved"
    );
    let state_dir = vm_path(&file.state_dir).context("state_dir refused")?;
    ensure!(
        state_dir
            .to_str()
            .is_some_and(|dir| layout.workspace_disjoint(dir)),
        "state_dir overlaps the installed service"
    );
    let state = RootPin::acquire(&state_dir).context("state_dir refused")?;
    for asset in [
        &settings.qemu,
        &settings.firmware_code,
        &settings.firmware_vars,
        &settings.image,
        &settings.guest_agent,
    ] {
        let real = vm_path(asset).with_context(|| format!("{} refused", asset.display()))?;
        ensure!(real.is_file(), "{} is not a file", asset.display());
    }
    if let Some(dir) = &settings.transfer_dir {
        transfer_dir(dir, &state_dir, &layout)?;
        // An agent must not be able to replace what arxd itself relies on.
        for own in [
            path,
            // A Windows pipe is in no directory.
            #[cfg(unix)]
            Path::new(&file.local.address),
            &settings.qemu,
            &settings.firmware_code,
            &settings.firmware_vars,
            &settings.image,
            &settings.guest_agent,
        ] {
            ensure!(
                !within(own, dir)?,
                "transfer_dir contains {}, which arxd uses",
                own.display()
            );
        }
    }
    let config = Config {
        state_dir,
        agents: file.agents,
        local: Some(file.local),
        ..Config::default()
    };
    // Token hash, principal, socket path and private state directory.
    config.validate()?;
    Ok(Loaded {
        config,
        settings,
        state,
    })
}
