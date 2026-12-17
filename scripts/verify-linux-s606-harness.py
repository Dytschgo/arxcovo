#!/usr/bin/env python3
"""Build and pin the standalone S6-06 libtest. List the ignored case without running it."""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tomllib


def sibling(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


release = sibling("verify-linux-release-package")
static = sibling("run-static-sqlite")
require = release.require
BINARY = "arxd-s606-tests"
TEST = ("vm::linux_storage::native::stock::allocator::tests::"
        "bind_mounted_idle_leaf_is_unknown_through_the_stock_kernel_status")
LIMIT = 512 << 20


def build(work):
    # Reuse the static preflight, locked Cargo JSON selection, SQLite inventory,
    # optimization, symbol and static PIE checks. No production daemon is built.
    env = {**os.environ, "CARGO_TARGET_DIR": str(work / "target"), "LC_ALL": "C",
           "CARGO_TERM_COLOR": "never", "RUSTUP_AUTO_INSTALL": "0",
           "TMPDIR": str(work), "TMP": str(work), "TEMP": str(work)}
    env.setdefault("CARGO_HOME", str(Path.home() / ".cargo"))
    compiler = "/usr/bin/musl-gcc"
    pinned = tomllib.loads((release.ROOT / "rust-toolchain.toml").read_text("utf-8"))["toolchain"]["channel"]
    cargo = static.cargo("Cargo version", ["--version"], env, compiler)
    rustc = static.run("Rust version", ["rustc", "--version"], release.ROOT, env)
    require(cargo.split()[:2] == [b"cargo", pinned.encode()] and
            rustc.split()[:2] == [b"rustc", pinned.encode()], "unexpected Rust toolchain")
    metadata = work / "metadata.json"
    metadata.write_bytes(static.cargo("locked musl metadata",
                                     ["metadata", "--locked", "--offline", "--format-version", "1",
                                      "--filter-platform", static.TARGET], env, compiler))
    return static.build_candidate("S6-06 arxd library tests", static.HARNESS,
                                  metadata, work, env, compiler, test=True)


def verify(candidate, directory, commit):
    require(re.fullmatch("[0-9a-f]{40}", commit) and int(commit, 16), "invalid commit SHA")
    source = candidate.executable
    info = source.lstat()
    require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= LIMIT and os.access(source, os.X_OK),
            "invalid Cargo test executable")
    directory.mkdir(mode=0o700)
    binary = directory / BINARY
    shutil.copyfile(source, binary, follow_symlinks=False)
    release.regular_file(binary, LIMIT)
    binary.chmod(0o755)

    def check_copy():
        staged = release.regular_file(binary, LIMIT)
        require(staged.st_size == info.st_size and stat.S_IMODE(staged.st_mode) == 0o755
                and static.sha256(binary) == candidate.image_hash, "staged harness differs from build")

    check_copy()
    release.check_elf(release.report("/usr/bin/readelf", "-W", "-h", "-l", "-d", binary), BINARY)
    listing = release.report(binary, "--list", "--ignored", "--exact", TEST)
    require([line for line in listing.splitlines() if ": " in line] == [TEST + ": test"],
            "expected exactly one ignored S6-06 test")
    check_copy()
    manifest = dict(binary=BINARY, bytes=info.st_size, commit=commit, sha256=candidate.image_hash, test=TEST)
    data = json.dumps(manifest, sort_keys=True, separators=(",", ":"))
    with (directory / "manifest.json").open("xb") as stream:
        stream.write((data + "\n").encode("ascii"))
    print(data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scratch", type=Path)
    parser.add_argument("commit")
    args = parser.parse_args()
    try:
        release.check_environment(os.environ)
        static.check_host(args.scratch)
        verify(build(args.scratch), args.scratch / "artifacts", args.commit)
    except (release.Refusal, static.RunError) as error:
        sys.exit(f"FAIL: {error}")
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"FAIL: S6-06 inspection failed ({type(error).__name__})")
