#!/bin/sh
# First-time installation on the independent Linux observer.
# Run from the observer admin account with sudo and the reviewed checkout.
set -eu
umask 077
[ "$#" -eq 3 ] && [ "$(id -u)" -eq 0 ] || {
  echo "usage: sudo sh observer-setup.sh REVIEWED_REPO RELAY_PUBLIC_KEY OPERATOR_PUBLIC_KEY" >&2
  exit 2
}
repo=$1
relay=$2
operator=$3
source="$repo/tools/acceptance/g3_observer"
home=/home/arxobs
base="$home/observer"

python3 -I -B -c 'import sys; assert sys.version_info >= (3, 12)'
case "$(openssl version)" in "OpenSSL 3."*) ;; *) echo "OpenSSL 3 required" >&2; exit 1 ;; esac
for key in "$relay" "$operator"; do
  [ "$(awk 'END { print NR }' "$key")" -eq 1 ] &&
    grep -Eq '^ssh-ed25519 [A-Za-z0-9+/=]+( [A-Za-z0-9@._-]+)?$' "$key" &&
    ssh-keygen -lf "$key" >/dev/null || { echo "invalid Ed25519 public key file" >&2; exit 1; }
done
[ "$(awk '{ print $2 }' "$relay")" != "$(awk '{ print $2 }' "$operator")" ] || {
  echo "relay and operator must use distinct SSH keys" >&2
  exit 1
}
for file in observer_files.py observer_gate.py observer_sign.py observer_receive.py open_minimal.py observer-keygen.sh; do
  [ -f "$source/$file" ] || { echo "reviewed observer files missing" >&2; exit 1; }
done
[ -f "$repo/tools/acceptance/static_network_witness.py" ]
if id arxobs >/dev/null 2>&1 || [ -e "$home" ] || [ -L "$home" ]; then
  echo "arxobs already exists. Preserve its authorization and install as that account." >&2
  exit 1
fi

useradd --create-home --home-dir "$home" --shell /bin/bash --user-group arxobs
install -d -o arxobs -g arxobs -m 0700 "$home/.ssh" "$base" "$base/bin"
for file in observer_files.py observer_gate.py observer_sign.py observer_receive.py open_minimal.py observer-keygen.sh; do
  install -o arxobs -g arxobs -m 0500 "$source/$file" "$base/bin/$file"
done
install -o arxobs -g arxobs -m 0400 "$repo/tools/acceptance/static_network_witness.py" "$base/static_network_witness.py"
(
  set -C
  printf 'restrict,command="/usr/bin/python3 -I -B %s/bin/observer_gate.py" %s\n' "$base" "$(cat "$relay")"
  printf 'restrict,pty %s\n' "$(cat "$operator")"
) > "$home/.ssh/authorized_keys"
chown arxobs:arxobs "$home/.ssh/authorized_keys"
chmod 600 "$home/.ssh/authorized_keys"
