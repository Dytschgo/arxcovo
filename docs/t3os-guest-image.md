# A t3os image for simple VM mode

`scripts/bake-t3os-image.sh` turns an upstream [t3os](https://github.com/pingdotgg/t3os)
release into one sealed `t3os.qcow2`, for the static VM of
[simple VM mode](adr/0105-simple-vm-mode.md). Arxcovo contains no t3os code: the script
runs the release's own `stick/build.sh`, installs that ISO in a temporary VM and seals the
result.

**Status: unverified on real hardware.** The script's logic is tested offline with fake
host tools. No image has been baked with KVM or started by `arxd` yet. The seal follows the
source of t3os 0.0.6, cloud-init and Ubuntu's installer.

**Needs `simple_vm_mode.images`.** An `arxd` without that setting refuses the
configuration below and starts only its pinned Ubuntu image.

## What you need

- Linux on x86-64, and a login that may use `/dev/kvm`. Not root, and no `sudo`.
- QEMU (`qemu-system-x86_64`, `qemu-img`), OVMF, `xorriso`, OpenSSH, `curl`, `python3`.
  - Debian, Ubuntu: `qemu-system-x86 qemu-utils ovmf xorriso openssh-client curl python3`
  - Arch: `qemu-base edk2-ovmf libisoburn openssh curl python`
- 6 GiB of free RAM and 35 GiB of free disk for the work directory. About 5 GB more in the
  t3os directory, where `build.sh` keeps its downloads for the next time.
- Internet. The temporary VM is on QEMU's user network, and first boot downloads tools from
  their makers. So two images of one release are never identical.

## Bake

```bash
v=v0.0.6
mkdir -p ~/t3os-bake/work ~/images && cd ~/t3os-bake
curl -fLO "https://github.com/pingdotgg/t3os/releases/download/$v/t3os.tar.gz"
curl -fLO "https://github.com/pingdotgg/t3os/releases/download/$v/t3os.tar.gz.sha256"
sha256sum -c t3os.tar.gz.sha256 && tar xzf t3os.tar.gz

# In a checkout of Arxcovo:
scripts/bake-t3os-image.sh --t3os-dir ~/t3os-bake/t3os \
  --work-dir ~/t3os-bake/work --output ~/images/t3os.qcow2
```

The checksum comes from the same place as the file, so it finds a damaged download, not a
replaced release.

`--disk-gib` is 40 by default and can be 28 to 100. t3os's installer refuses a disk of less
than 30 GB, so 20 to 27 cannot work. `--help` lists the other options. After a failure only
the logs stay, and an existing image is not touched.

## Pin it

The script prints the SHA-256 and the lines for `server.json`. Check the file again where
`arxd` will read it, above all after copying it:

```bash
sha256sum ~/images/t3os.qcow2
```

```json
"simple_vm_mode": {
  "images": {
    "t3os": {"path": "/home/me/images/t3os.qcow2", "sha256": "<what the script printed>"}
  },
  "static_vm": {"name": "t3os", "image": "t3os", "disk_gib": 40, "internet": true}
}
```

These lines go beside the settings that are already there. `disk_gib` must be at least the
size of the image. A throwaway VM has only 20 GiB, so it cannot use this image.

Use `"tools": ["git", "node"]` to declare up to 32 tools installed in a named image.
`simple_vm_images` shows agents your list and whether the image fits a throwaway VM.
Review the list when you replace the image. `arxd` does not inspect installed software.

Keep the file as long as a static VM uses it: the VM's disk holds only the differences. For
a newer t3os, bake to a new name. An existing static VM stays with its image.

## What the seal does

`scripts/bake-t3os-image.sh --print-seal-script` shows it in full. It runs once, after
`t3os-firstboot` has ended with "ready":

- **Turns off** what needs real hardware or a network card: `net-watchdog` (timer and
  service), `hw-watchdog-load`, `t3os-wifi`, `t3os-tailscale`, `tailscaled`, `avahi-daemon`
  (service and socket) and `ssh` (service and socket). Also `chrony-wait`: without a time
  server it would delay the end of every boot by 3 minutes.
- **Removes** the throwaway SSH key, also from the copy of `/home` that t3os keeps on the
  root volume, the SSH host key, the identities of Tailscale and T3 Code, shell history,
  logs, the package cache and the machine ID. A VM makes new identities by itself, but no SSH
  host key: whoever turns `ssh` on again must first run `ssh-keygen -A`.
- **Gives cloud-init back.** Ubuntu's installer switches it off after the first boot. The
  seal undoes that and lets it read only Arxcovo's `CIDATA` seed.
- **Keeps** everything else, such as the agent screens (`t3os-spaced`) and T3 Code. t3os
  does not install Docker.

The image has no Wi-Fi, Tailscale or account credentials, and t3os's install ping is off.
The login `t3os` has no password and may use `sudo` without one, as upstream has it.

## Still to check with KVM

1. Bake once, and compare the printed SHA-256 with `sha256sum`.
2. Start it as the static VM. The agent must answer within 4 minutes.
3. In the VM: `systemctl --failed` is empty, `cloud-init status` is `done`, no
   `authorized_keys` is left, and the units above are off.
4. Stop and start the VM, and check that it still answers.
