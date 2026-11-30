#!/bin/sh
# Run as the independent observer. Transfer only observer-public.json.
set -eu
umask 077
base="${1:-$HOME/observer}"
keydir="$base/key"
key="$keydir/observer-ed25519.pem"
pub="$base/observer-public.json"

[ "$(id -u)" -ne 0 ] || { echo "observer-keygen: run as the observer, not root" >&2; exit 1; }
case "$(openssl version)" in
  "OpenSSL 3."*) ;;
  *) echo "observer-keygen: OpenSSL 3 required" >&2; exit 1 ;;
esac
[ -d "$base" ] && [ ! -L "$base" ] || exit 1
mkdir -p "$keydir"
[ -d "$keydir" ] && [ ! -L "$keydir" ] || exit 1
chmod 700 "$base" "$keydir"
[ ! -e "$key" ] && [ ! -L "$key" ] && [ ! -e "$pub" ] && [ ! -L "$pub" ] || {
  echo "observer-keygen: key or public enrollment already exists" >&2
  exit 1
}

stage=$(mktemp -d "$keydir/.keygen.XXXXXXXX")
trap 'rm -f "$stage/key.pem"; rmdir "$stage"' EXIT
openssl genpkey -algorithm ED25519 -out "$stage/key.pem"
chmod 400 "$stage/key.pem"
# link(2) with a file destination fails on collisions, including symlinks.
python3 -I -B -c 'import os, sys; os.link(*sys.argv[1:])' "$stage/key.pem" "$key"
python3 -I -B "$base/bin/observer_sign.py" pubkey "$key" "$pub"
