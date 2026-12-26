//! The QEMU command line, and one file per platform that starts, attaches and
//! kills the process.
use super::{
    Caps, STDERR_PORT, STDOUT_PORT,
    config::Settings,
    guest::Tail,
    scratch::{DISK, SEED, VARS},
};
use anyhow::{Context, Result};
use arx_guest::simple::{egress::EGRESS_PORT, ingress::INGRESS_PORT};
use serde_json::json;
use std::{ffi::OsString, path::Path, time::Duration};

#[cfg(target_os = "linux")]
#[path = "launcher/linux.rs"]
mod platform;
#[cfg(windows)]
#[path = "launcher/windows.rs"]
mod platform;

pub(super) use platform::{Machine, launch};
#[cfg(all(test, windows))]
pub(super) use platform::{has_egress, pair, serve_ports};

const ATTACH: Duration = Duration::from_secs(15);
/// The chardevs of the agent, stdout and stderr ports, in that order.
const IDS: [&str; 3] = ["agent", "stdout", "stderr"];
/// One more, last, for a VM with internet access.
const EGRESS: &str = "egress";
/// And after that, for the static VM with inbound connections.
const INGRESS: &str = "ingress";
/// Their backends, without the ID.
type Ports = [String; 3];

/// Every host path travels inside JSON, so none can add a QEMU option. The
/// writable files are named relative to the VM's own directory. `id` is the
/// VM's random ID in hex.
pub(super) fn arguments(
    settings: &Settings,
    image: &Path,
    caps: Caps,
    id: &str,
) -> Result<Vec<OsString>> {
    let text = |path: &Path| {
        path.to_str()
            .map(str::to_owned)
            .context("asset path is not UTF-8")
    };
    let file = |name: String, read_only: bool| json!({"driver":"file","filename":name,"read-only":read_only});
    let node = |name: &str, driver: &str, read_only: bool, file: serde_json::Value| json!({"node-name":name,"driver":driver,"read-only":read_only,"file":file});
    let mut disk = node("disk", "qcow2", false, file(DISK.into(), false));
    disk["backing"] = "base".into();
    disk["discard"] = "unmap".into();
    disk["file"]["discard"] = "unmap".into();

    let mut args: Vec<String> = [
        "-name",
        "arxcovo-simple-vm",
        "-nodefaults",
        "-no-user-config",
        "-display",
        "none",
        "-no-reboot",
        // No network card at all, so no inbound, outbound or host access. A
        // VM with internet access or inbound connections has none either, only
        // one more port below for each.
        "-nic",
        "none",
    ]
    .map(str::to_owned)
    .into();
    args.extend(platform::ACCELERATION.map(str::to_owned));
    args.extend([
        "-smp".into(),
        caps.vcpus.to_string(),
        "-m".into(),
        format!("{}M", caps.memory_mib),
    ]);
    for blockdev in [
        node(
            "code",
            "raw",
            true,
            file(text(&settings.firmware_code)?, true),
        ),
        node("vars", "raw", false, file(VARS.into(), false)),
        node("base", "qcow2", true, file(text(image)?, true)),
        disk,
        node("seed", "raw", true, file(SEED.into(), true)),
    ] {
        args.extend(["-blockdev".into(), blockdev.to_string()]);
    }
    for device in [
        "virtio-blk-pci,drive=disk,bootindex=0",
        "virtio-blk-pci,drive=seed",
        "virtio-rng-pci",
        "virtio-serial-pci,id=ports",
    ] {
        args.extend(["-device".into(), device.into()]);
    }
    let mut ports: Vec<_> = IDS
        .into_iter()
        .zip(platform::ports(id))
        .zip([crate::vm::qemu_args::GUEST_PORT, STDOUT_PORT, STDERR_PORT])
        .collect();
    if caps.internet {
        ports.push(((EGRESS, platform::egress(id)), EGRESS_PORT));
    }
    if caps.ingress {
        ports.push(((INGRESS, platform::ingress(id)), INGRESS_PORT));
    }
    for ((id, backend), port) in ports {
        args.extend([
            "-chardev".into(),
            format!("{backend},id={id}"),
            "-device".into(),
            format!("virtserialport,bus=ports.0,chardev={id},name={port}"),
        ]);
    }
    let input = if caps.internet || caps.kept {
        platform::INPUT_CONSOLE
    } else {
        ""
    };
    args.extend([
        "-chardev".into(),
        format!("stdio,id=console,signal=off{input}"),
        "-serial".into(),
        "chardev:console".into(),
    ]);
    if caps.kept {
        args.extend(platform::POWER_BUTTON.iter().map(|&arg| arg.into()));
    }
    Ok(args.into_iter().map(Into::into).collect())
}
