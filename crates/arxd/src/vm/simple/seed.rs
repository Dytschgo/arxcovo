//! The `NoCloud` seed: installs the agent on the guest's first and only boot.
use super::{STDERR_PORT, STDOUT_PORT};
use crate::vm::{Id, UbuntuRecipe, template::simple_seed};
use anyhow::{Context, Result};

/// No account can log in: no user, no key, no password. The agent's port is
/// the only way in.
fn user_data() -> String {
    let unit = String::from_utf8_lossy(UbuntuRecipe::SERVICE)
        .lines()
        .map(|line| format!("      {line}\n"))
        .collect::<String>();
    format!(
        "#cloud-config
users: []
disable_root: true
ssh_pwauth: false
package_update: false
package_upgrade: false
write_files:
  - path: /etc/systemd/system/arx-guest.service
    content: |
{unit}runcmd:
  - - sh
    - -ec
    - |
      mkdir -p /run/arx-seed
      mount -o ro -t iso9660 /dev/disk/by-label/CIDATA /run/arx-seed
      install -m 0755 /run/arx-seed/arx-guest /usr/local/bin/arx-guest
      umount /run/arx-seed
      chmod 0666 /dev/virtio-ports/{STDOUT_PORT} /dev/virtio-ports/{STDERR_PORT}
      systemctl daemon-reload
      systemctl start --no-block arx-guest.service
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
