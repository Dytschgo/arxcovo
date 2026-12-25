//! The `NoCloud` seed: installs the agent on the guest's first and only boot.
use super::{STDERR_PORT, STDOUT_PORT};
use crate::vm::qemu_args::GUEST_PORT;
use crate::vm::{Id, template::simple_seed};
use anyhow::{Context, Result};

/// Simple mode's own supervisor unit. When the supervisor ends for any reason,
/// even by a root script's hand, the VM powers off, so the host notices at
/// once and never waits out a long command's limit.
fn unit() -> String {
    format!(
        "[Unit]
Description=Arxcovo simple-mode guest supervisor
After=systemd-udevd.service
SuccessAction=poweroff-force
FailureAction=poweroff-force

[Service]
Type=simple
User=root
ExecStartPre=/usr/bin/udevadm wait --timeout=10 /dev/virtio-ports/{GUEST_PORT} /dev/virtio-ports/{STDOUT_PORT} /dev/virtio-ports/{STDERR_PORT}
ExecStart=/usr/local/bin/arx-guest serve-simple-virtio
Delegate=pids
DelegateSubgroup=arx-supervisor
TasksMax=infinity
"
    )
}

/// No account can log in: no user, no key, no password. The agent's port is
/// the only way in.
fn user_data() -> String {
    let unit = unit()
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
{unit}runcmd:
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

pub(super) fn render(id: Id, agent: &[u8]) -> Result<Vec<u8>> {
    let meta = format!(
        "instance-id: {}\nlocal-hostname: arxcovo-simple\n",
        hex::encode(id)
    );
    simple_seed([
        agent,
        meta.as_bytes(),
        NETWORK.as_bytes(),
        user_data().as_bytes(),
    ])
    .context("the guest agent does not fit the seed image")
}
