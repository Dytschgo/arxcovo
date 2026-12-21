"""Reproducible, non-root build of the TCG plugin, and the pin manifest it is approved by.

    python3 -I -B tools/shipping_trace/build_plugin.py --out-dir /private/new-dir

Uses only what the trace host already has. It refuses unless the compiler driver, linker and
headers are the reviewed ones, builds twice in different directories, requires identical bytes
and writes `shipping_trace_plugin.so` and `plugin-pins.v1.json` once, owner-private.
"""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import plugin_stream
import record
from rsp import Refused, require

NAME = "shipping_trace_plugin.so"
PINS_NAME = "plugin-pins.v1.json"
GCC = "/usr/bin/gcc"
INPUTS = {
    "qemu_plugin_h": "/usr/include/qemu-plugin.h",
    "glib_h": "/usr/include/glib-2.0/glib.h",
    "glibconfig_h": "/usr/lib/glib-2.0/include/glibconfig.h",
    "gcc": GCC,
    "ld": "/usr/bin/ld",
}
# Sentinel, read 2026-12-21: gcc 16.2.1+r23+gd564253eb6c8-1, binutils 2.47-4,
# qemu-common 11.1.2-1, glib2 2.90.1-1. A host update needs a reviewed change here.
SENTINEL = {
    "qemu_plugin_h": "335d4e472067e914add598b60d1f7cf0dc029cd48f62f66656d6a88c54d8d9f9",
    "glib_h": "39e27b80c444380f44063a3b24822c70416325c951b33b52a80e8d57d6fe6ca1",
    "glibconfig_h": "d429121996bceac5c91cce9e3648cb89f384ac31a6600ae5f1acfd4dd7ca74d3",
    "gcc": "8aac907d6fbf40394b424b5fa4a2ad1aa291dac7d3a0315c5b415c1f5ace1287",
    "ld": "4d83828f709f0eade25bcae2f4a2508c47db2f01b58daaca5c1c4cefce897847",
}
WARNINGS = ["-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror"]


def flags(source_dir):
    """No `-z defs`: QEMU itself supplies the `qemu_plugin_*` and GLib symbols at dlopen."""
    return [*WARNINGS, "-shared", "-fPIC", "-fvisibility=hidden", "-fno-ident",
            "-frandom-seed=arxcovo-trace-plugin", f"-ffile-prefix-map={source_dir}=.",
            "-isystem", "/usr/include/glib-2.0", "-isystem", "/usr/lib/glib-2.0/include",
            "-Wl,--build-id=none", "-Wl,-z,relro,-z,now", "-Wl,-z,noexecstack", "-Wl,--as-needed"]


def compile_once(source):
    with tempfile.TemporaryDirectory(prefix="arx-plugin-") as tmp:
        work = Path(tmp).resolve()
        (work / plugin_stream.SOURCE.name).write_bytes(source)
        result = subprocess.run([GCC, *flags(work), plugin_stream.SOURCE.name, "-o", NAME], cwd=work,
                                env={"LC_ALL": "C", "SOURCE_DATE_EPOCH": "0", "PATH": "/usr/bin",
                                     "TMPDIR": str(work)},
                                stdin=subprocess.DEVNULL, timeout=300, check=False)
        require(result.returncode == 0, "plugin compilation")
        return (work / NAME).read_bytes()


def digests():
    return {key: record.digest(Path(path).read_bytes()) for key, path in INPUTS.items()}


def build(qemu):
    """The plugin bytes and their pin manifest."""
    source = plugin_stream.SOURCE.read_bytes()
    inputs = digests()
    require(inputs == SENTINEL, "unreviewed compiler, linker or header")
    plugin = compile_once(source)
    require(compile_once(source) == plugin, "plugin build is not reproducible")
    require(digests() == inputs and plugin_stream.SOURCE.read_bytes() == source, "changed build input")
    pins = dict(version=1, kind=plugin_stream.PINS_KIND, abi=plugin_stream.ABI,
                sha256=dict(inputs, source=record.digest(source), plugin=record.digest(plugin),
                            qemu=record.digest(qemu.read_bytes())))
    plugin_stream.check_pins(pins)
    return plugin, json.dumps(pins, indent=2, sort_keys=True).encode("ascii") + b"\n"


def compile_mock(output, compiler="gcc", extra=()):
    """The same source and warnings against `plugin/mock`, for the C tests. No QEMU needed."""
    plugin = plugin_stream.SOURCE.parent
    return subprocess.run([compiler, *WARNINGS, *extra, "-I", str(plugin / "mock"),
                           str(plugin / "mock_qemu.c"), "-o", str(output), "-lpthread"],
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300,
                          check=False)


def mock_compiler():
    """gcc on Linux, where CI runs the C tests; elsewhere they are skipped."""
    return shutil.which("gcc") if sys.platform == "linux" else None


def main(argv=None):
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--qemu", type=Path, default=Path("/usr/bin/qemu-system-x86_64"))
    parser.add_argument("--expect-pins-sha256", help="refuse unless the pin manifest is this one")
    args = parser.parse_args(argv)
    try:
        require(sys.platform == "linux" and os.geteuid() != 0, "non-root Linux build required")
        plugin, pins = build(args.qemu)
        require(args.expect_pins_sha256 in (None, record.digest(pins)), "pin manifest digest")
        record.write_once(args.out_dir, NAME, plugin, 0o600)
        record.write_once(args.out_dir, PINS_NAME, pins, 0o600)
    except (OSError, subprocess.SubprocessError, Refused) as exc:
        label = str(exc) if isinstance(exc, Refused) else "input or compiler error"
        print(json.dumps({"status": "refused", "reason": label}), file=sys.stderr)
        return 1
    print(json.dumps(dict(status="built", plugin_sha256=record.digest(plugin),
                          pins_sha256=record.digest(pins)), separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
