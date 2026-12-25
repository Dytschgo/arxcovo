//! The `NoCloud` seed: installs the agent on the guest's first and only boot.
use super::{STDERR_PORT, STDOUT_PORT};
use crate::vm::qemu_args::GUEST_PORT;
use crate::vm::{Id, template::simple_seed};
use anyhow::{Context, Result};
use arx_guest::simple::egress::{EGRESS_PORT, PROXY_ADDRESS, PROXY_ENVIRONMENT};

/// Simple mode's own supervisor unit. When the supervisor ends for any reason,
/// even by a root script's hand, the VM powers off, so the host notices at
/// once and never waits out a long command's limit.
fn unit(internet: bool) -> String {
    let egress = if internet {
        format!(" /dev/virtio-ports/{EGRESS_PORT}")
    } else {
        String::new()
    };
    format!(
        "[Unit]
Description=Arxcovo simple-mode guest supervisor
After=systemd-udevd.service
SuccessAction=poweroff-force
FailureAction=poweroff-force

[Service]
Type=simple
User=root
ExecStartPre=/usr/bin/udevadm wait --timeout=10 /dev/virtio-ports/{GUEST_PORT} /dev/virtio-ports/{STDOUT_PORT} /dev/virtio-ports/{STDERR_PORT}{egress}
ExecStart=/usr/local/bin/arx-guest serve-simple-virtio
Delegate=pids
DelegateSubgroup=arx-supervisor
TasksMax=infinity
"
    )
}

/// Point apt, login shells and PAM sessions to the proxy. Scripts get the same
/// variables from the agent. Ubuntu's own `/etc/environment` stays, and its
/// timed upgrades do not compete with a script for apt's locks.
fn proxy_files() -> String {
    let lines = |prefix: &str| {
        PROXY_ENVIRONMENT
            .map(|(name, value)| format!("      {prefix}{name}={value}\n"))
            .concat()
    };
    format!(
        "  - path: /etc/apt/apt.conf.d/99arxcovo-proxy
    content: |
      Acquire::http::Proxy \"http://{PROXY_ADDRESS}\";
      Acquire::https::Proxy \"http://{PROXY_ADDRESS}\";
      APT::Periodic::Enable \"0\";
  - path: /etc/profile.d/arxcovo-proxy.sh
    content: |
{}  - path: /etc/environment
    append: true
    content: |
{}",
        lines("export "),
        lines("")
    )
}

/// No account can log in: no user, no key, no password. The agent's port is
/// the only way in.
fn user_data(internet: bool) -> String {
    let proxy = if internet {
        proxy_files()
    } else {
        String::new()
    };
    let unit = unit(internet)
        .lines()
        .map(|line| ["      ", line, "\n"].concat())
        .collect::<String>();
    format!(
        "#cloud-config
users: []
disable_root: true
ssh_pwauth: false
package_update: false
package_upgrade: false
write_files:
  - path: /etc/systemd/system/arx-guest-simple.service
    content: |
{unit}{proxy}runcmd:
  - - sh
    - -ec
    - |
      mkdir -p /run/arx-seed
      mount -o ro -t iso9660 /dev/disk/by-label/CIDATA /run/arx-seed
      install -m 0755 /run/arx-seed/arx-guest /usr/local/bin/arx-guest
      umount /run/arx-seed
      systemctl daemon-reload
      systemctl start --no-block arx-guest-simple.service
"
    )
}

/// The VM has no network card. An empty, optional bridge gives the guest's
/// "network is online" wait something to finish on.
const NETWORK: &str = "version: 2
bridges:
  arx0:
    dhcp4: false
    dhcp6: false
    optional: true
";

pub(super) fn render(id: Id, agent: &[u8], internet: bool) -> Result<Vec<u8>> {
    let meta = format!(
        "instance-id: {}\nlocal-hostname: arxcovo-simple\n",
        hex::encode(id)
    );
    simple_seed([
        agent,
        meta.as_bytes(),
        NETWORK.as_bytes(),
        user_data(internet).as_bytes(),
    ])
    .context("the guest agent does not fit the seed image")
}
