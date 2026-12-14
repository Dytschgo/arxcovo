#!/usr/bin/env python3
"""Build the matched ADR 0101 Linux release set and its release.sha256.

Stage 1 builds `arxcovo-b1` (static musl) and `arx-lookup` (system glibc)
with ARXCOVO_RELEASE, ARXCOVO_B1_SHA256 and ARXCOVO_LOOKUP_SHA256 removed
from the child environment; `arx-lookup` links the `arxd` library, so a
caller's stale value must never reach it. Stage 2 builds the static musl
`arxd` with ARXCOVO_RELEASE=1 and both stage-1 digests, which `arxd`'s
build script compiles in. Both entry images are then audited with
tools/ci/entry_verify/verify_entry.py, and release.sha256 (mode 0644) is
written last, so a failed build or audit leaves no manifest.

Run on prepared x86-64 Linux from any directory:

    python3 -I -B scripts/build-linux-release.py --out-dir DIR [--target-dir DIR]

The output directory must be absent or empty. It receives the three
binaries (mode 0755) and release.sha256, ready for root to install into
/usr/local/libexec/arxcovo/.
"""
import argparse
import hashlib
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
MUSL = "x86_64-unknown-linux-musl"
GNU = "x86_64-unknown-linux-gnu"
MUSL_CC = "CC_" + MUSL.replace("-", "_")
RELEASE = "ARXCOVO_RELEASE"
B1_DIGEST = "ARXCOVO_B1_SHA256"
LOOKUP_DIGEST = "ARXCOVO_LOOKUP_SHA256"
RELEASE_VARS = (RELEASE, B1_DIGEST, LOOKUP_DIGEST)
TEMP_VARS = ("TMPDIR", "TMP", "TEMP")
MANIFEST = "release.sha256"
MANIFEST_MAX = 512
# Manifest order; must match `Binary::ALL` in
# crates/arxd/src/service/release_manifest.rs.
ORDER = ("arxcovo-b1", "arx-lookup", "arxd")
DIGEST = re.compile(r"[0-9a-f]{64}")

STAGE1 = (
    ("arxcovo-b1", MUSL, "arxcovo-b1"),
    ("arx-lookup", GNU, "arx-lookup"),
)
STAGE2 = ("arxd", MUSL, "arxd")

SQLITE_PREFLIGHT = (sys.executable, "-I", "-B", str(ROOT / "scripts/check-bound-sqlite.py"),
                    "--check-loader-env", "--static-run")
ENTRY_VERIFIER = (sys.executable, "-I", "-B", str(ROOT / "tools/ci/entry_verify/verify_entry.py"))
ENTRY_GATE = "ARX_ENTRY_ROLE_GATE"
# The same role gates CI and scripts/run-static-sqlite.py audit.
ENTRY_ROLE_GATES = {
    "arxcovo-b1": (("arx_b1_role3_entry", "arx_role_gate_b1_main", 3),),
    "arxd": (
        ("arx_gated_service_run", "arx_role_gate_service_run", 1),
        ("arx_gated_stop_cleanup", "arx_role_gate_stop_cleanup", 2),
        ("arx_gated_b1_actor", "arx_role_gate_b1_actor", 4),
    ),
}


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        self.exit(2, "FAIL: invalid arguments. See --help.\n")


class RunError(Exception):
    """A fixed message that names no caller path or tool output."""


def require(condition, message):
    if not condition:
        raise RunError(message)


def run(stage, command, env):
    """Run one step from the checkout root; any non-zero exit refuses."""
    print(f"Running {stage}", flush=True)
    try:
        result = subprocess.run([str(part) for part in command], cwd=ROOT, env=env,
                                stdin=subprocess.DEVNULL, check=False)
    except OSError:
        raise RunError(f"{stage} could not start") from None
    require(result.returncode == 0, f"{stage} exited with status {result.returncode}")


def absolute_directory(raw, label):
    require(raw, f"{label} is required")
    path = Path(raw)
    require(path.is_absolute(), f"{label} must be absolute")
    return path


def absolute_program(raw, label):
    """An explicit absolute compiler path; the build never searches PATH for it."""
    require(isinstance(raw, (str, os.PathLike)) and str(raw), f"{label} is required")
    text = str(raw)
    # A POSIX absolute path is accepted on any host, so offline tests run anywhere.
    require(PurePosixPath(text).is_absolute() or Path(text).is_absolute(),
            f"{label} must be an absolute path")
    return text


def base_env(environ, target_dir):
    """The caller's environment without any release variable or musl CC.

    The SQLite static preflight refuses CC_* overrides, so the musl compiler
    is added only to the Cargo command, as scripts/run-static-sqlite.py does.
    """
    for name in TEMP_VARS:
        if name in environ:
            value = Path(environ[name])
            require(value.is_absolute() and value.is_dir(),
                    f"{name} must name an existing absolute directory")
    env = {key: value for key, value in environ.items()
           if key not in RELEASE_VARS and key != MUSL_CC}
    env.update(CARGO_TARGET_DIR=str(target_dir), LC_ALL="C", CARGO_TERM_COLOR="never",
               RUSTUP_AUTO_INSTALL="0")
    env.setdefault("CARGO_HOME", str(Path.home() / ".cargo"))
    return env


def stage1_env(base):
    env = dict(base)
    for name in RELEASE_VARS:
        env.pop(name, None)
    return env


def stage2_env(base, b1, lookup):
    require(isinstance(b1, str) and isinstance(lookup, str)
            and DIGEST.fullmatch(b1) and DIGEST.fullmatch(lookup),
            "stage 1 digest is not 64 lowercase hex digits")
    return {**stage1_env(base), RELEASE: "1", B1_DIGEST: b1, LOOKUP_DIGEST: lookup}


def cargo_build(package, triple, binary, offline):
    return ["cargo", "build", "--locked", *(["--offline"] if offline else []), "--release",
            "--package", package, "--bin", binary, "--target", triple]


def build(label, package, triple, binary, env, musl_cc, target_dir, out_dir, offline):
    run(f"{label} SQLite override preflight", SQLITE_PREFLIGHT, env)
    run(label, cargo_build(package, triple, binary, offline), {**env, MUSL_CC: musl_cc})
    source = target_dir / triple / "release" / binary
    require(source.is_file() and not source.is_symlink(),
            f"{binary} build produced no ordinary file")
    staged = out_dir / binary
    shutil.copyfile(source, staged, follow_symlinks=False)
    os.chmod(staged, 0o755)
    return sha256(staged)


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        for block in iter(lambda: file.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def manifest_text(digests):
    """The canonical three-line sha256sum list the Rust parser accepts."""
    require(tuple(digests) == ORDER, "release digests are not in manifest order")
    lines = []
    for name in ORDER:
        value = digests[name]
        require(isinstance(value, str) and DIGEST.fullmatch(value),
                f"{name} digest is not 64 lowercase hex digits")
        lines.append(f"{value}  {name}\n")
    text = "".join(lines)
    require(len(text.encode("ascii")) <= MANIFEST_MAX, "release manifest is oversized")
    return text


def write_manifest(out_dir, digests):
    text = manifest_text(digests)
    temporary = out_dir / f".{MANIFEST}.tmp"
    with open(temporary, "x", encoding="ascii", newline="\n") as file:
        file.write(text)
        file.flush()
        os.fsync(file.fileno())
    os.chmod(temporary, 0o644)
    os.replace(temporary, out_dir / MANIFEST)


def entry_audit_command(image, gates, objdump):
    command = [*ENTRY_VERIFIER, image, "--allow-gate-write-symbol", ENTRY_GATE]
    for target, caller, token in gates:
        command += ["--gated-symbol", target, "--role-gate", f"{target}={caller}:{token}"]
    if objdump is not None:
        command += ["--objdump", objdump]
    return command


def prepare_out_dir(out_dir):
    if out_dir.exists() or out_dir.is_symlink():
        require(out_dir.is_dir() and not out_dir.is_symlink() and not any(out_dir.iterdir()),
                "output directory must be absent or an empty directory")
    else:
        out_dir.mkdir(mode=0o755, parents=True)
    os.chmod(out_dir, 0o755)


def build_release(*, out_dir, target_dir, environ, musl_cc=None, objdump=None, offline=False):
    """Run both stages, both audits, then write the manifest. Returns the digests."""
    out_dir = absolute_directory(out_dir, "--out-dir")
    target_dir = absolute_directory(target_dir, "--target-dir or CARGO_TARGET_DIR")
    musl_cc = absolute_program(musl_cc or environ.get(MUSL_CC),
                               f"a musl C compiler (--musl-cc or {MUSL_CC})")
    base = base_env(environ, target_dir)
    prepare_out_dir(out_dir)

    first = stage1_env(base)
    digests = {}
    for package, triple, binary in STAGE1:
        digests[binary] = build(f"stage 1 {binary}", package, triple, binary, first, musl_cc,
                                target_dir, out_dir, offline)
        print(f"PASS stage 1 {binary} SHA-256 {digests[binary]}", flush=True)

    second = stage2_env(base, digests["arxcovo-b1"], digests["arx-lookup"])
    package, triple, binary = STAGE2
    digests[binary] = build(f"stage 2 {binary}", package, triple, binary, second, musl_cc,
                            target_dir, out_dir, offline)
    print(f"PASS stage 2 {binary} SHA-256 {digests[binary]}", flush=True)

    for binary, gates in ENTRY_ROLE_GATES.items():
        run(f"{binary} pre-relocation entry audit",
            entry_audit_command(out_dir / binary, gates, objdump), first)
        print(f"PASS {binary} entry audit: {len(gates)} role gate(s)", flush=True)
    # The audited copies must still be the hashed ones.
    for binary in ORDER:
        require(sha256(out_dir / binary) == digests[binary], f"{binary} changed after hashing")
    write_manifest(out_dir, {name: digests[name] for name in ORDER})
    print(f"PASS wrote {MANIFEST}", flush=True)
    return digests


def main(argv=None):
    parser = Parser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out-dir", required=True, help="absent or empty output directory")
    parser.add_argument("--target-dir", default=os.environ.get("CARGO_TARGET_DIR"),
                        help="Cargo target directory (default: CARGO_TARGET_DIR)")
    parser.add_argument("--musl-cc", default=None,
                        help=f"musl C compiler (default: {MUSL_CC}, else musl-gcc on PATH)")
    parser.add_argument("--objdump", default=None, help="GNU objdump for the entry audit")
    parser.add_argument("--offline", action="store_true", help="pass --offline to Cargo")
    args = parser.parse_args(argv)
    require(platform.system() == "Linux" and platform.machine() == "x86_64",
            "prepared Linux x86-64 host required")
    musl_cc = args.musl_cc
    if musl_cc is None and not os.environ.get(MUSL_CC):
        musl_cc = shutil.which("musl-gcc")
        require(musl_cc is not None and Path(musl_cc).is_absolute(),
                "musl-gcc not found; pass --musl-cc")
    build_release(out_dir=args.out_dir, target_dir=args.target_dir, environ=os.environ,
                  musl_cc=musl_cc, objdump=args.objdump, offline=args.offline)
    print("PASS ADR 0101 Linux release set built. Installed and Sentinel paths remain "
          "unverified on real hardware.", flush=True)


if __name__ == "__main__":
    try:
        main()
    except RunError as error:
        print(f"FAIL: {error}", flush=True)
        sys.exit(1)
    except (OSError, ValueError) as error:
        sys.exit(f"FAIL: could not prepare the release set ({type(error).__name__})")
    except KeyboardInterrupt:
        sys.exit("FAIL: interrupted")
