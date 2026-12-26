#!/usr/bin/env bash
# Bakes an upstream t3os release (https://github.com/pingdotgg/t3os) into one sealed
# qcow2 image for Arxcovo's simple VM mode. See docs/t3os-guest-image.md.
#
# t3os itself is not part of Arxcovo. This runs the release's own stick/build.sh as it
# is, installs that ISO in a temporary VM, waits for t3os's first boot, turns off what
# only a real PC needs and writes the disk to one file. It needs KVM, but no root.
set -euo pipefail
umask 077

usage() {
  cat <<'EOF'
Usage: bake-t3os-image.sh --t3os-dir DIR --output FILE [options]
       bake-t3os-image.sh --print-seal-script

  --t3os-dir DIR        an unpacked t3os release (its t3os.tar.gz) or a Git clone
  --output FILE         the image to write, for example /srv/images/t3os.qcow2
  --work-dir DIR        for temporary files, with 35 GiB free (default: $TMPDIR)
  --disk-gib N          size of the disk, 28 to 100 (default 40)
  --vcpus N             for the temporary VM, 2 to 16 (default 4)
  --memory-mib N        for the temporary VM, 4096 to 32768 (default 6144)
  --ssh-port N          temporary port on 127.0.0.1 (default 52222)
  --firmware-code FILE  OVMF code and variables (default: looked up where Debian,
  --firmware-vars FILE  Ubuntu, Fedora and Arch have them)
  --force               replace FILE if it exists
  --print-seal-script   print what runs as root inside the VM at the end, and exit
EOF
}

fail() { echo "bake-t3os: $*" >&2; exit 1; }
misuse() { echo "bake-t3os: $*" >&2; exit 2; }

# Runs as root inside the temporary VM, after t3os's first boot. It is a constant: no
# value of the host gets into it.
seal_script() {
  cat <<'SEAL'
set -euo pipefail
fail() { echo "seal: $*" >&2; exit 1; }

# A function, so that bash has read all of it before a command can take its input.
seal() {
  local unit base user home

  # First what can refuse, then what cannot be undone.
  timeout 300 systemctl is-system-running --wait || true
  [[ -e /var/lib/t3os/done ]] || fail "t3os-firstboot has not finished"
  grep -q 't3os: ready: ' /etc/issue || fail "t3os-firstboot did not end with ready"
  # Arxcovo starts every VM with new firmware variables, so nothing names Ubuntu's loader.
  [[ -s /boot/efi/EFI/BOOT/BOOTX64.EFI ]] || fail "there is no UEFI fallback boot loader"
  for unit in cloud-init-local.service cloud-config.service cloud-final.service; do
    systemctl is-enabled --quiet "$unit" || fail "$unit is not enabled"
  done
  # The network stage has another name since cloud-init 24.3.
  systemctl is-enabled --quiet cloud-init-network.service 2>/dev/null ||
    systemctl is-enabled --quiet cloud-init.service || fail "cloud-init's network stage is not enabled"
  . /etc/t3os/settings
  user=${T3OS_USER:?} home=/home/${T3OS_USER:?}
  [[ -d $home ]] || fail "there is no $home"

  # Never switch off in the middle of an update.
  systemctl stop apt-daily.timer apt-daily-upgrade.timer apt-daily.service \
    apt-daily-upgrade.service unattended-upgrades.service || true
  apt-get -o DPkg::Lock::Timeout=600 check -qq
  [[ -z $(dpkg --audit) ]] || fail "packages are not fully installed"

  # What only a real PC on a network needs. Without a time server, chrony-wait would hold
  # up cloud-init's last stage, and so Arxcovo's agent, for 3 minutes on every boot.
  for unit in net-watchdog.timer net-watchdog.service hw-watchdog-load.service \
    t3os-wifi.service t3os-tailscale.service tailscaled.service \
    avahi-daemon.service avahi-daemon.socket chrony-wait.service ssh.service ssh.socket; do
    if ! systemctl cat "$unit" >/dev/null 2>&1; then
      echo "seal: this release has no $unit"
      continue
    fi
    systemctl disable "$unit"
    [[ $(systemctl is-enabled "$unit" 2>/dev/null) != enabled* ]] || fail "$unit is still enabled"
  done

  # Identities that every VM would share. Their programs make new ones.
  systemctl stop "user@$(id -u "$user").service"
  systemctl stop tailscaled.service 2>/dev/null || true
  rm -rf /var/lib/tailscale "$home/.t3/userdata/secrets"
  rm -f "$home"/.t3/userdata/{environment-id,environment-id.recovery,anonymous-id,server-runtime.json}
  rm -f /etc/ssh/ssh_host_* /var/lib/systemd/credential.secret

  # The throwaway key and shell history. t3os mounts a volume over /home and leaves a copy
  # of the old /home, with the key, on the root volume below it.
  mkdir -p /run/arx-root
  mount --bind / /run/arx-root
  for base in "" /run/arx-root; do
    rm -f "$base$home/.ssh/authorized_keys" "$base/root/.ssh/authorized_keys" \
      "$base$home/.bash_history" "$base/root/.bash_history"
    [[ ! -e $base$home/.ssh/authorized_keys ]] || fail "the throwaway key is still there"
  done
  umount /run/arx-root

  # Ubuntu's installer switches cloud-init off after the first boot and ties it to the
  # installer's own data. Its clean hook undoes that. Make sure of it, because otherwise no
  # VM would ever read Arxcovo's seed.
  cloud-init clean --logs --seed
  rm -f /etc/cloud/cloud-init.disabled /etc/cloud/ds-identify.cfg \
    /etc/cloud/cloud.cfg.d/99-installer.cfg /etc/cloud/cloud.cfg.d/90-installer-network.cfg \
    /etc/cloud/cloud.cfg.d/*subiquity-disable-cloudinit-networking.cfg \
    /etc/netplan/00-installer-config.yaml /etc/netplan/50-cloud-init.yaml
  ! grep -rqE '^[[:space:]]*network:.*disabled' /etc/cloud/cloud.cfg /etc/cloud/cloud.cfg.d ||
    fail "cloud-init is still told to ignore the seed's network"
  echo 'datasource_list: [NoCloud, None]' >/etc/cloud/cloud.cfg.d/99-zz-arxcovo.cfg

  # Empty, not "uninitialized": that would count as a first boot, and systemd would then
  # enable units again.
  : >/etc/machine-id
  ln -sf /etc/machine-id /var/lib/dbus/machine-id

  apt-get clean
  rm -rf /var/log/installer /var/log/journal/*
  find /var/log -ignore_readdir_race -type f -delete
  sync
  fstrim -av || true
  sync
  echo "seal: done"
  systemctl poweroff --no-block
}
seal </dev/null
SEAL
}

# Prints the direct path. Only plain characters: QEMU, ssh and t3os's build script each
# read some others in their own way.
plain_path() { # <option> <path>
  [[ $2 =~ ^/[A-Za-z0-9._/+@-]*$ && ! $2 =~ (^|/)\.\.(/|$) ]] ||
    misuse "$1 must be an absolute path of letters, digits and . _ - + @ without .."
}
direct_dir() { # <option> <directory>
  plain_path "$1" "$2"
  local real
  real=$(cd "$2" 2>/dev/null && pwd -P) || misuse "$1: there is no directory $2"
  plain_path "$1" "$real"
  printf '%s\n' "$real"
}
number() { # <option> <value> <min> <max>
  [[ $2 =~ ^[1-9][0-9]{0,5}$ ]] && (($2 >= $3 && $2 <= $4)) || misuse "$1 must be $3 to $4"
}

t3os_dir='' output='' work_dir=${TMPDIR:-} disk_gib=40 vcpus=4 memory_mib=6144 ssh_port=52222
firmware_code='' firmware_vars='' force=0
while (($#)); do
  case $1 in
    --help | -h) usage; exit 0 ;;
    --print-seal-script) seal_script; exit 0 ;;
    --force) force=1; shift; continue ;;
    --t3os-dir | --output | --work-dir | --disk-gib | --vcpus | --memory-mib | --ssh-port | \
      --firmware-code | --firmware-vars) ;;
    *) misuse "unknown option $1. See --help" ;;
  esac
  [[ -n ${2:-} ]] || misuse "$1 needs a value"
  case $1 in
    --t3os-dir) t3os_dir=$2 ;;
    --output) output=$2 ;;
    --work-dir) work_dir=$2 ;;
    --disk-gib) disk_gib=$2 ;;
    --vcpus) vcpus=$2 ;;
    --memory-mib) memory_mib=$2 ;;
    --ssh-port) ssh_port=$2 ;;
    --firmware-code) firmware_code=$2 ;;
    --firmware-vars) firmware_vars=$2 ;;
  esac
  shift 2
done

[[ $(id -u) != 0 ]] || fail "do not run this as root. It needs only access to /dev/kvm"
[[ -n $t3os_dir ]] || misuse "--t3os-dir is required. See --help"
[[ -n $output ]] || misuse "--output is required. See --help"
[[ -n $work_dir ]] || misuse "--work-dir is required, because TMPDIR is not set"
# t3os's installer refuses a disk of less than 30 GB. Arxcovo's static VM has at most 100 GiB.
number --disk-gib "$disk_gib" 28 100
number --vcpus "$vcpus" 2 16
number --memory-mib "$memory_mib" 4096 32768
number --ssh-port "$ssh_port" 1024 65535

t3os_dir=$(direct_dir --t3os-dir "$t3os_dir")
[[ -f $t3os_dir/VERSION && -f $t3os_dir/stick/build.sh ]] || misuse "--t3os-dir: $t3os_dir is not t3os"
work_dir=$(direct_dir --work-dir "$work_dir")
plain_path --output "$output"
name=${output##*/}
[[ -n $name && $name != . ]] || misuse "--output must name a file"
parent=${output%/*}
output=$(direct_dir --output "${parent:-/}")/$name
check_output() {
  [[ ! -L $output && (! -e $output || -f $output) ]] || misuse "--output: $output is not a regular file"
  [[ ! -e $output || $force == 1 ]] || misuse "--output: $output exists. Use --force to replace it"
}
check_output

[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || fail "this needs Linux on x86-64"
missing=
for tool in qemu-system-x86_64 qemu-img ssh ssh-keygen xorriso curl python3 sha256sum; do
  command -v "$tool" >/dev/null || missing+=" $tool"
done
[[ -z $missing ]] || fail "install these first:$missing"
if [[ -z $firmware_code && -z $firmware_vars ]]; then
  for pair in /usr/share/OVMF/OVMF_{CODE,VARS}_4M.fd /usr/share/edk2/x64/OVMF_{CODE,VARS}.4m.fd \
    /usr/share/edk2/ovmf/OVMF_{CODE,VARS}.fd; do
    case $pair in *CODE*) firmware_code=$pair ;; *) firmware_vars=$pair ;; esac
    [[ $pair == *VARS* && -f $firmware_code && -f $firmware_vars ]] && break
  done
fi
[[ -f $firmware_code && -f $firmware_vars ]] ||
  fail "no OVMF firmware. Install it (ovmf or edk2-ovmf), or name both --firmware-code and --firmware-vars"
plain_path --firmware-code "$firmware_code"
plain_path --firmware-vars "$firmware_vars"
# Now, not after a 4 GB download.
echo quit | qemu-system-x86_64 -no-user-config -nodefaults -display none -machine none,accel=kvm \
  -monitor stdio >/dev/null || fail "QEMU cannot use KVM. May this login use /dev/kvm?"
free_kib=$(df -Pk "$work_dir" | awk 'NR == 2 { print $4 }')
((free_kib >= 35 * 1024 * 1024)) || fail "$work_dir has less than 35 GiB free"

run='' vm='' part=''
cleanup() {
  local status=$?
  trap - EXIT
  if [[ -n $vm ]]; then
    kill "$vm" 2>/dev/null || true
    wait "$vm" 2>/dev/null || true
  fi
  [[ -z $part ]] || rm -f -- "$part"
  if [[ -n $run && $status == 0 ]]; then
    rm -rf -- "$run"
  elif [[ -n $run ]]; then
    find "$run" -mindepth 1 -maxdepth 1 ! -name logs -exec rm -rf -- {} +
    echo "bake-t3os: the logs are in $run/logs" >&2
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
run=$(mktemp -d "$work_dir/bake-t3os.XXXXXXXX")
mkdir "$run/logs" "$run/home"

echo "bake-t3os: building the installer of $(sed -n 's/^version=//p' "$t3os_dir/VERSION")"
ssh-keygen -q -t ed25519 -N "" -C arxcovo-bake -f "$run/id"
# Nothing of this login gets into the image: no environment, home directory, name, time
# zone, Wi-Fi, Tailscale or account.
env -i PATH="$PATH" HOME="$run/home" T3OS_HOME="$run/keys" SSH_KEYS_FILE="$run/id.pub" \
  T3OS_USER=t3os T3OS_HOSTNAME=t3os T3OS_TIMEZONE=UTC T3CODE_CHANNEL=stable \
  T3OS_INSTALL_PING=0 DO_NOT_TRACK=1 OUT_ISO="$run/t3os.iso" \
  EXTRA_CMDLINE="console=tty0 console=ttyS0" bash "$t3os_dir/stick/build.sh"

echo "t3os $(cut -d' ' -f1,2 "$run/keys/ssh_host_ed25519_key.pub")" >"$run/known_hosts"
cat >"$run/ssh_config" <<EOF
Host t3os
  HostName 127.0.0.1
  Port $ssh_port
  User t3os
  HostKeyAlias t3os
  IdentityFile $run/id
  IdentitiesOnly yes
  IdentityAgent none
  UserKnownHostsFile $run/known_hosts
  StrictHostKeyChecking yes
  BatchMode yes
  ConnectTimeout 10
  ServerAliveInterval 10
  LogLevel ERROR
EOF
box() { ssh -F "$run/ssh_config" t3os "$@"; }

# The same kind of disk that Arxcovo gives a VM. The network card is only for this install.
qemu-img create -q -f qcow2 "$run/disk.qcow2" "${disk_gib}G"
cp "$firmware_vars" "$run/vars.fd"
qemu-system-x86_64 -no-user-config -display none -monitor none \
  -sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny \
  -machine q35,accel=kvm -cpu host -smp "$vcpus" -m "${memory_mib}M" \
  -drive "if=pflash,format=raw,readonly=on,file=$firmware_code" \
  -drive "if=pflash,format=raw,file=$run/vars.fd" \
  -drive "if=none,id=disk,format=qcow2,discard=unmap,detect-zeroes=unmap,file=$run/disk.qcow2" \
  -device virtio-blk-pci,drive=disk,bootindex=1 \
  -drive "if=none,id=usb,format=raw,readonly=on,file=$run/t3os.iso" \
  -device qemu-xhci -device usb-storage,drive=usb,removable=on,bootindex=2 \
  -netdev "user,id=lan,hostfwd=tcp:127.0.0.1:$ssh_port-:22" -device virtio-net-pci,netdev=lan \
  -device virtio-rng-pci -serial "file:$run/logs/serial.log" >"$run/logs/qemu.log" 2>&1 &
vm=$!

echo "bake-t3os: installing. This takes 15 to 60 minutes"
# First boot restarts the VM at its end. Its unit is then skipped (ConditionResult=no).
finished=$'no\ndone'
deadline=$((SECONDS + 90 * 60)) last=
until [[ $(box 'systemctl show -p ConditionResult --value t3os-firstboot; test -e /var/lib/t3os/done && echo done' 2>/dev/null) == "$finished" ]]; do
  kill -0 "$vm" 2>/dev/null || fail "the VM stopped: $(tail -n 1 "$run/logs/qemu.log")"
  ((SECONDS < deadline)) || fail "not ready after 90 minutes. Last status: ${last:-none}"
  now=$(box "sed -n 's/^  t3os: //p' /etc/issue" 2>/dev/null) || true
  if [[ -n $now && $now != "$last" ]]; then
    echo "bake-t3os: $((SECONDS / 60)) min: $now"
    last=$now
  fi
  sleep 15
done

echo "bake-t3os: sealing"
# The VM can switch off before ssh has its exit status, so the last line counts.
seal_script | box 'sudo -n bash -s' >"$run/logs/seal.log" 2>&1 || true
[[ $(tr -d '\r' <"$run/logs/seal.log" | grep -c '^seal: done$') == 1 ]] ||
  fail "sealing failed: $(tail -n 1 "$run/logs/seal.log")"
deadline=$((SECONDS + 300))
while kill -0 "$vm" 2>/dev/null; do
  ((SECONDS < deadline)) || fail "the VM did not switch off"
  sleep 1
done
status=0
wait "$vm" || status=$?
vm=
[[ $status == 0 ]] || fail "QEMU ended with status $status: $(tail -n 1 "$run/logs/qemu.log")"

echo "bake-t3os: writing $output"
part=$(mktemp "$output.XXXXXXXX")
qemu-img convert -f qcow2 -O qcow2 -c -o compat=1.1 "$run/disk.qcow2" "$part"
qemu-img check -q -f qcow2 "$part"
# The same things that arxd wants of an image: qcow2 version 3, no backing file, the right
# size, no encryption and no incompatible feature.
header=$(od -An -v -tx1 -N80 "$part" | tr -d ' \n')
bytes=$((disk_gib * 1024 * 1024 * 1024))
[[ ${header:0:32} == 514649fb000000030000000000000000 && ${header:48:16} == "$(printf %016x "$bytes")" &&
  ${header:64:8} == 00000000 && ${header:144:16} == 0000000000000000 ]] ||
  fail "qemu-img did not write a plain qcow2 image"
sha256=$(sha256sum <"$part" | cut -d' ' -f1)
[[ $sha256 =~ ^[0-9a-f]{64}$ ]] || fail "there is no SHA-256 of the image"
check_output
mv -f -- "$part" "$output"
part=

cat <<EOF

image:        $output
sha256:       $sha256
virtual size: $bytes bytes ($disk_gib GiB)
file size:    $(($(wc -c <"$output"))) bytes

For "simple_vm_mode" in server.json:

  "images": {
    "t3os": {
      "path": "$output",
      "sha256": "$sha256"
    }
  }

And in its "static_vm": "image": "t3os", "disk_gib": $disk_gib (or more, up to 100).
EOF
