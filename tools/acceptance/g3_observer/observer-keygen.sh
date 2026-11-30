#!/bin/sh
# Run as the independent observer. Transfer only observer-public.json.
set -eu
umask 077
base="${1:-$HOME/observer}"
keydir="$base/key"
key=observer-ed25519.pem
pub=observer-public.json

[ "$(id -u)" -ne 0 ] || { echo "observer-keygen: run as the observer, not root" >&2; exit 1; }
case "$(openssl version)" in
  "OpenSSL 3."*) ;;
  *) echo "observer-keygen: OpenSSL 3 required" >&2; exit 1 ;;
esac
[ -d "$base" ] && [ ! -L "$base" ] || exit 1
chmod 700 "$base"
[ ! -e "$keydir" ] && [ ! -L "$keydir" ] &&
  [ ! -e "$base/$pub" ] && [ ! -L "$base/$pub" ] || {
  echo "observer-keygen: key or public enrollment already exists" >&2
  exit 1
}

stage=$(mktemp -d "$base/.keygen.XXXXXXXX")
cleanup() {
  if [ -d "$stage" ]; then
    rm -f -- "$stage/$key" "$stage/$pub"
    rmdir -- "$stage"
  fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
openssl genpkey -algorithm ED25519 -out "$stage/$key"
chmod 400 "$stage/$key"
fingerprint=$(python3 -I -B "$base/bin/observer_sign.py" pubkey "$stage/$key" "$stage/$pub")

# The staging directory is a sibling of the final path. Publish both files in
# one rename without clobbering another invocation's completed key directory.
mv -nT -- "$stage" "$keydir"
if [ -d "$stage" ]; then
  echo "observer-keygen: key directory already exists" >&2
  exit 1
fi
printf '%s\n' "$fingerprint"
