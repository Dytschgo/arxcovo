#!/bin/sh
# Build a separate E1 bundle from the reviewed Linux source tree and a
# minimal read-only sysroot containing busybox, iproute2 and Python 3.
set -eu
umask 077
test -d "$KERNEL_SRC" && test -d "$PROBE_SYSROOT" && test -d "$ARX_SCRATCH_ROOT" || exit 1
here=$(CDPATH='' cd -- "$(dirname "$0")" && pwd)
cd "$here/../../.."
out=$(mktemp -d "$ARX_SCRATCH_ROOT/guest-publisher.XXXXXXXX")
mkdir "$out/kernel" "$out/root" "$out/artifacts"
export CARGO_TARGET_DIR="$out/target" TMPDIR="$out"
cargo build --locked --release --target x86_64-unknown-linux-musl -p arxcovo-guest-publisher
if test -n "${KCONFIG_ALLCONFIG:-}"; then
    # CI supplies the diskless probe's built-ins instead of the full PC driver set.
    make -C "$KERNEL_SRC" O="$out/kernel" alldefconfig
else
    make -C "$KERNEL_SRC" O="$out/kernel" x86_64_defconfig
fi
(cd "$out/kernel" && "$KERNEL_SRC/scripts/kconfig/merge_config.sh" -m .config "$here/probe/kernel.config")
make -C "$KERNEL_SRC" O="$out/kernel" olddefconfig bzImage
while read -r setting; do grep -Fxq "$setting" "$out/kernel/.config"; done < "$here/probe/kernel.config"
for tool in bin/busybox bin/ip usr/bin/python3; do test -x "$PROBE_SYSROOT/$tool"; done
cp -a "$PROBE_SYSROOT/." "$out/root/"
mkdir -p "$out/root/dev" "$out/root/proc" "$out/root/sys"
install -m755 "$here/probe/init" "$out/root/init"
install -m444 "$here/probe/probe.py" "$out/root/probe.py"
(cd "$out/root" && find . -print0 | LC_ALL=C sort -z | cpio --null -o --format=newc --owner=0:0 > "$out/root.cpio")
gzip -n -c "$out/root.cpio" > "$out/artifacts/probe.initramfs"
chmod 0444 "$out/artifacts/probe.initramfs"
install -m444 "$out/kernel/arch/x86/boot/bzImage" "$out/artifacts/probe.kernel"
install -m755 "$out/target/x86_64-unknown-linux-musl/release/arxcovo-guest-publisher" "$out/artifacts/"
install -m444 "$here"/*.service "$here"/*.socket "$here/guest-resolv.conf" "$out/artifacts/"
(cd "$out/artifacts" && sha256sum arxcovo-guest-publisher* probe.* guest-resolv.conf > publisher.sha256)
printf '%s\n' "$out/artifacts"
