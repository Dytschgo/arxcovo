//! Simple mode's own configuration file. Its one extra key, `simple_vm_mode`,
//! is unknown to every other loader, so no other start path accepts this file,
//! and this loader accepts no file without it.
use crate::{
    config::{Agent, Config, RootPin, config_bytes, vm_path},
    service::layout::Layout,
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::path::{Path, PathBuf};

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
}

pub(super) struct Loaded {
    pub config: Config,
    pub settings: Settings,
    pub state: RootPin,
}

/// Root would turn every mistake here into a host-wide one.
pub(super) fn require_ordinary_login(euid: u32) -> Result<()> {
    ensure!(euid != 0, "simple VM mode refuses to run as root");
    Ok(())
}

/// As private as `state_dir`, and apart from it and the installed service.
fn transfer_dir(dir: &Path, state_dir: &Path, layout: &Layout) -> Result<()> {
    let real = vm_path(dir).context("transfer_dir refused")?;
    ensure!(
        !real.starts_with(state_dir) && !state_dir.starts_with(&real),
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
    require_ordinary_login(crate::unix_ffi::effective_uid())?;
    let bytes = config_bytes(path).context("configuration file refused")?;
    let value = crate::local::check_json(&bytes).context("configuration is not strict JSON")?;
    let file: File = serde_json::from_value(value)
        .context("not a simple VM mode configuration (simple_vm_mode is required)")?;
    let settings = file.simple_vm_mode;
    ensure!(settings.enabled, "simple_vm_mode.enabled is not true");
    ensure!(file.agents.len() == 1, "exactly one agent is required");
    ensure!(
        file.local.client_identity == crate::local::vm_supervisor_identity()?,
        "local.client_identity must be the login that runs arxd"
    );

    // Never the installed service's state or endpoint, whoever owns them.
    let layout = Layout::system()?;
    ensure!(
        layout.endpoint() != Path::new(&file.local.address),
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
            Path::new(&file.local.address),
            &settings.qemu,
            &settings.firmware_code,
            &settings.firmware_vars,
            &settings.image,
            &settings.guest_agent,
        ] {
            ensure!(
                !own.starts_with(dir),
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
