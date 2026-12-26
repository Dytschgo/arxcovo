//! The `NoCloud` seed: installs the agent on a throwaway VM's first and only
//! boot, and on every boot of the static VM.
use super::{STDERR_PORT, STDOUT_PORT};
use crate::vm::qemu_args::GUEST_PORT;
use crate::vm::{Id, template::simple_seed};
use anyhow::{Context, Result};
use arx_guest::simple::{
    egress::{EGRESS_PORT, PROXY_ADDRESS, PROXY_ENVIRONMENT},
    ingress::INGRESS_PORT,
};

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

/// The static VM's supervisor unit. It starts on every boot, and when it ends
/// the VM shuts down in good order, because its disk is kept. That is also how
/// the host stops the VM: it hangs up, and the agent ends.
///
/// In the pinned image `cloud-init.service` runs `bootcmd`, so the agent starts
/// only after that has renewed it. Later releases of cloud-init, which another
/// image can have, call it `cloud-init-network.service`. It is an order and no
/// requirement: if cloud-init fails, the agent of the last boot starts.
fn static_unit(internet: bool, ingress: bool) -> String {
    let ports = [
        Some(GUEST_PORT),
        Some(STDOUT_PORT),
        Some(STDERR_PORT),
        internet.then_some(EGRESS_PORT),
        ingress.then_some(INGRESS_PORT),
    ]
    .into_iter()
    .flatten()
    .map(|port| [" /dev/virtio-ports/", port].concat())
    .collect::<String>();
    format!(
        "[Unit]
Description=Arxcovo simple-mode guest supervisor
After=systemd-udevd.service cloud-init.service cloud-init-network.service
SuccessAction=poweroff
FailureAction=poweroff

[Service]
Type=simple
User=root
ExecStartPre=/usr/bin/udevadm wait --timeout=10{ports}
ExecStart=/usr/local/bin/arx-guest serve-simple-virtio
Delegate=pids
DelegateSubgroup=arx-supervisor
TasksMax=infinity
TimeoutStopSec=5

[Install]
WantedBy=multi-user.target
"
    )
}

/// `put FILE` writes its input to a file of the static VM, whole or not at all,
/// because `arxd` can be killed at any time and the disk is kept. A file that
/// is already as it should be is left alone, and so is one whose new content
/// cannot be written: with a full disk the VM must still start as it did last.
const PUT: &str = r#"put() {
  if ! cat > "$1.new"; then
    rm -f "$1.new"
    return 1
  fi
  if cmp -s "$1.new" "$1"; then
    rm "$1.new"
  else
    sync "$1.new" && mv -f "$1.new" "$1" || { rm -f "$1.new"; return 1; }
  fi
}
"#;

/// The proxy for everything in the static VM that has a setting for it, or the
/// removal of these settings after the owner has switched internet off.
fn static_proxy(internet: bool) -> String {
    const APT: &str = "/etc/apt/apt.conf.d/99arxcovo-proxy";
    const PROFILE: &str = "/etc/profile.d/arxcovo-proxy.sh";
    const DOCKER: &str = "/etc/systemd/system/docker.service.d/arxcovo-proxy.conf";
    const TEXT: &str = "/run/arx-environment";
    let lines = |prefix: &str| {
        PROXY_ENVIRONMENT
            .map(|(name, value)| format!("{prefix}{name}={value}\n"))
            .concat()
    };
    // The file is Ubuntu's own, and this runs on every boot. Below, `$a\` ends
    // its last line if that has no end. A pipe would hide that `sed` failed, so
    // the new text goes through a file, in memory and not on the VM's disk.
    let others = PROXY_ENVIRONMENT
        .map(|(name, value)| format!(" -e '\\|^{name}={}$|d'", value.replace('.', "\\.")))
        .concat();
    if !internet {
        return format!(
            "rm -f {APT} {PROFILE} {DOCKER}
[ -e /etc/environment ] || touch /etc/environment
sed{others} /etc/environment > {TEXT} && put /etc/environment < {TEXT}
"
        );
    }
    format!(
        "put {APT} <<'EOF'
Acquire::http::Proxy \"http://{PROXY_ADDRESS}\";
Acquire::https::Proxy \"http://{PROXY_ADDRESS}\";
APT::Periodic::Enable \"0\";
EOF
put {PROFILE} <<'EOF'
{}EOF
[ -e /etc/environment ] || touch /etc/environment
{{
sed{others} -e '$a\\' /etc/environment && cat <<'EOF'
{}EOF
}} > {TEXT} && put /etc/environment < {TEXT}
mkdir -p /etc/systemd/system/docker.service.d
put {DOCKER} <<'EOF'
[Service]
Environment=\"HTTP_PROXY=http://{PROXY_ADDRESS}\"
Environment=\"HTTPS_PROXY=http://{PROXY_ADDRESS}\"
Environment=\"NO_PROXY=localhost,127.0.0.1\"
EOF
",
        lines("export "),
        lines("")
    )
}

/// cloud-init runs `bootcmd` on every boot, before ordinary services start, and
/// everything else only once per instance. So a new agent and a changed
/// configuration arrive with the next start, and the VM's own data stays. If
/// the seed cannot be read, the agent of the last boot starts.
///
/// systemd gives a service 90 seconds to stop, but the host switches the VM off
/// after 20. Ubuntu's snapd does take that long when it has only just started.
/// So one that hangs is killed in time for the disk to be unmounted.
fn static_user_data(internet: bool, ingress: bool) -> String {
    let script = format!(
        "mkdir -p /run/arx-seed
if mount -o ro -t iso9660 /dev/disk/by-label/CIDATA /run/arx-seed; then
  if ! cmp -s /run/arx-seed/arx-guest /usr/local/bin/arx-guest; then
    install -m 0755 /run/arx-seed/arx-guest /usr/local/bin/arx-guest.new &&
      sync /usr/local/bin/arx-guest.new &&
      mv -f /usr/local/bin/arx-guest.new /usr/local/bin/arx-guest
  fi
  umount /run/arx-seed
fi
{PUT}put /etc/systemd/system/arx-guest-simple.service <<'EOF'
{}EOF
mkdir -p /etc/systemd/system.conf.d
put /etc/systemd/system.conf.d/arxcovo.conf <<'EOF'
[Manager]
DefaultTimeoutStopSec=15
EOF
{}systemctl daemon-reload
systemctl enable arx-guest-simple.service
systemctl start --no-block arx-guest-simple.service
",
        static_unit(internet, ingress),
        static_proxy(internet)
    )
    .lines()
    .map(|line| match line {
        "" => "\n".to_owned(),
        line => format!("      {line}\n"),
    })
    .collect::<String>();
    format!(
        "#cloud-config
users: []
disable_root: true
ssh_pwauth: false
package_update: false
package_upgrade: false
bootcmd:
  - - sh
    - -c
    - |
{script}"
    )
}

/// The seed of a throwaway VM.
pub(super) fn render(id: Id, agent: &[u8], internet: bool) -> Result<Vec<u8>> {
    image(id, agent, &user_data(internet))
}

/// The seed of the static VM. Its `id` never changes, so for cloud-init every
/// boot is one of the same instance.
pub(super) fn render_static(
    id: Id,
    agent: &[u8],
    internet: bool,
    ingress: bool,
) -> Result<Vec<u8>> {
    image(id, agent, &static_user_data(internet, ingress))
}

fn image(id: Id, agent: &[u8], user_data: &str) -> Result<Vec<u8>> {
    let meta = format!(
        "instance-id: {}\nlocal-hostname: arxcovo-simple\n",
        hex::encode(id)
    );
    simple_seed([
        agent,
        meta.as_bytes(),
        NETWORK.as_bytes(),
        user_data.as_bytes(),
    ])
    .context("the guest agent does not fit the seed image")
}
