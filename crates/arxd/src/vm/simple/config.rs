//! Simple mode's own configuration file. Its one extra key, `simple_vm_mode`,
//! is unknown to every other loader, so no other start path accepts this file,
//! and this loader accepts no file without it.
use super::transfer::windows_name;
pub(super) use crate::local::vm_status::same_endpoint;
use crate::{
    config::{Agent, Config, RootPin, config_bytes, vm_path},
    local::vm_status,
    service::layout::Layout,
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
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
    /// More images to start a VM from, by the name that selects them.
    #[serde(default)]
    pub images: BTreeMap<String, PinnedImage>,
    pub guest_agent: PathBuf,
    /// The only host directory files may be copied from or to. Without it
    /// there is no file transfer.
    #[serde(default)]
    pub transfer_dir: Option<PathBuf>,
    /// The one VM that is kept. Without it there is none.
    #[serde(default)]
    pub static_vm: Option<StaticVmConfig>,
    /// A second socket or pipe, where the owner's dashboard can read which VMs
    /// there are. Without it there is none.
    #[serde(default)]
    pub dashboard_status: Option<String>,
}

/// An image that the owner has chosen and vouches for.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PinnedImage {
    pub path: PathBuf,
    pub sha256: String,
    /// What the owner says is installed in it. `None` if nothing was said;
    /// `arxd` never looks.
    #[serde(default)]
    pub tools: Option<Vec<String>>,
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
    /// One of `images`, instead of the default one.
    #[serde(default)]
    pub image: Option<String>,
    /// What tells whether its service is well. Without it no tool can ask.
    #[serde(default)]
    pub health_check: Option<HealthCheck>,
}

/// An HTTP GET of `path` from `guest_port`, which one of `forwards` offers.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HealthCheck {
    pub guest_port: u16,
    pub path: String,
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
const MAX_IMAGES: usize = 8;
const MAX_HEALTH_PATH: usize = 256;
/// No image can have this name, so that it never means two things.
const RESERVED_IMAGE: &str = "default";
/// For each image. All of them together have to fit one tool reply.
pub(super) const MAX_TOOLS: usize = 32;

/// Safe as a directory name and in a tool reply.
fn is_plain_name(name: &str) -> bool {
    let plain = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    let name = name.as_bytes();
    (1..=32).contains(&name.len())
        && name.iter().all(|byte| plain(byte) || *byte == b'-')
        && [name.first(), name.last()].into_iter().flatten().all(plain)
}

/// The name of a program or package, such as `g++` or `python3.12`. It cannot
/// be a path, an IP address or a sentence.
fn is_tool_name(name: &str) -> bool {
    name.len() <= 32
        && name.starts_with(|first: char| first.is_ascii_lowercase())
        && name
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'+' | b'-' | b'.' | b'_'))
}

/// An empty list would say nothing, but read as "it has no tools".
fn check_tools(image: &str, tools: &[String]) -> Result<()> {
    ensure!(
        (1..=MAX_TOOLS).contains(&tools.len()),
        "simple_vm_mode.images: the tools of {image} must be 1 to {MAX_TOOLS} names, or left out"
    );
    ensure!(
        tools.iter().all(|tool| is_tool_name(tool)),
        "simple_vm_mode.images: a tool of {image} must be 1 to 32 of a-z, 0-9, +, -, . and _, and start with a letter"
    );
    let mut seen = HashSet::new();
    ensure!(
        tools.iter().all(|tool| seen.insert(tool)),
        "simple_vm_mode.images: a tool of {image} is listed twice"
    );
    Ok(())
}

/// Safe in a request line, and the same path to every server: no other host, no
/// query, no escapes and nothing for a server to resolve or merge.
fn is_plain_path(path: &str) -> bool {
    let part = |part: &str| {
        !matches!(part, "" | "." | "..")
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte))
    };
    path.len() <= MAX_HEALTH_PATH
        && path.strip_prefix('/').is_some_and(|rest| {
            rest.is_empty() || rest.strip_suffix('/').unwrap_or(rest).split('/').all(part)
        })
}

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

/// All that Windows listens on: this host's own programs, and no port that is
/// usually a system service's.
pub(super) fn is_loopback_only(listen: SocketAddr) -> bool {
    listen.ip() == Ipv4Addr::LOCALHOST && listen.port() >= 1024
}

impl StaticVmConfig {
    fn check(&self, windows: bool) -> Result<()> {
        ensure!(
            is_plain_name(&self.name),
            "static_vm.name must be 1 to 32 of a-z, 0-9 and -, without - at either end"
        );
        ensure!(
            !windows || windows_name(&self.name),
            "static_vm.name is the name of a Windows device"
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
            ensure!(
                !windows || is_loopback_only(*listen),
                "static_vm.forwards: {listen}: on Windows it must be 127.0.0.1 and a port from 1024"
            );
            // By address and port, so a scope or flow label hides no repetition.
            ensure!(
                seen.insert((listen.ip(), listen.port())),
                "static_vm.forwards: {listen} is listed twice"
            );
        }
        if let Some(HealthCheck { guest_port, path }) = &self.health_check {
            ensure!(
                self.forwards
                    .iter()
                    .any(|forward| forward.guest_port == *guest_port),
                "static_vm.health_check.guest_port is not a guest_port of static_vm.forwards"
            );
            ensure!(
                is_plain_path(path),
                "static_vm.health_check.path must be an absolute path of at most {MAX_HEALTH_PATH} letters, digits, -, ., _, ~ and single /, without . and .. as names"
            );
        }
        Ok(())
    }
}

/// `windows` is a parameter so that both sets of rules are tested everywhere.
pub(super) fn check_static_vm(config: Option<&StaticVmConfig>, windows: bool) -> Result<()> {
    config.map_or(Ok(()), |config| config.check(windows))
}

/// The names, digests and declared tools. The files are checked when the host
/// takes them.
pub(super) fn check_images(settings: &Settings) -> Result<()> {
    let images = &settings.images;
    ensure!(
        images.len() <= MAX_IMAGES,
        "simple_vm_mode.images has more than {MAX_IMAGES} entries"
    );
    for (name, image) in images {
        ensure!(
            is_plain_name(name),
            "simple_vm_mode.images: a name must be 1 to 32 of a-z, 0-9 and -, without - at either end"
        );
        ensure!(
            name != RESERVED_IMAGE,
            "simple_vm_mode.images: the name {RESERVED_IMAGE} is reserved"
        );
        ensure!(
            image.sha256.len() == 64
                && image
                    .sha256
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')),
            "simple_vm_mode.images: the sha256 of {name} must be 64 lowercase hex digits"
        );
        if let Some(tools) = &image.tools {
            check_tools(name, tools)?;
        }
    }
    let chosen = settings.static_vm.as_ref().and_then(|vm| vm.image.as_ref());
    ensure!(
        chosen.is_none_or(|name| images.contains_key(name)),
        "static_vm.image is not one of simple_vm_mode.images"
    );
    Ok(())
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

/// Never the endpoint of the MCP tools or of the installed service.
fn check_dashboard_status(address: &str, local: &crate::local::Endpoint) -> Result<()> {
    vm_status::check_address(address)?;
    ensure!(
        !same_endpoint(Path::new(&local.address), address),
        "it must not be local.address"
    );
    vm_status::endpoint(address)?.validate()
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
    check_images(&settings)?;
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
    if let Some(address) = &settings.dashboard_status {
        check_dashboard_status(address, &file.local)
            .context("simple_vm_mode.dashboard_status refused")?;
    }
    let state_dir = vm_path(&file.state_dir).context("state_dir refused")?;
    ensure!(
        state_dir
            .to_str()
            .is_some_and(|dir| layout.workspace_disjoint(dir)),
        "state_dir overlaps the installed service"
    );
    let state = RootPin::acquire(&state_dir).context("state_dir refused")?;
    let assets: Vec<&Path> = [
        &settings.qemu,
        &settings.firmware_code,
        &settings.firmware_vars,
        &settings.image,
        &settings.guest_agent,
    ]
    .into_iter()
    .chain(settings.images.values().map(|image| &image.path))
    .map(PathBuf::as_path)
    .collect();
    for asset in &assets {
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
        ]
        .into_iter()
        .chain(
            settings
                .dashboard_status
                .as_deref()
                .filter(|_| cfg!(unix))
                .map(Path::new),
        )
        .chain(assets)
        {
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
