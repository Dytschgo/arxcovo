"""Build and audit the three static guest binaries. Never run them on the host.

`arxd` and `arxcovo-b1` are the release `x86_64-unknown-linux-musl` images
of the triggering commit, built under the same pinned toolchain, staged musl
headers, bundled-SQLite inventory check and clean environment as the frozen
proof 2 role build (`paired_nss/role_build.py`, which shares
`tools/ci/linux-static-sqlite.py`). Before either image is sealed into the
guest, `tools/ci/entry_verify/verify_entry.py` audits those exact bytes with
GNU objdump: `arxd` with the three role gates and `arxcovo-b1` with Role 3.
The guest driver is compiled from `driver/entry_driver.rs` by the same
pinned `rustc`, std only.
"""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat

if __package__:
    from . import pinned
else:
    import pinned

ROOT = Path(__file__).resolve().parents[3]
VERIFIER = ROOT / "tools/ci/entry_verify/verify_entry.py"
DRIVER_SOURCE = Path(__file__).resolve().parent / "driver/entry_driver.rs"
GATE = "ARX_ENTRY_ROLE_GATE"

_spec = importlib.util.spec_from_file_location("run_static_sqlite", ROOT / "scripts/run-static-sqlite.py")
static_sqlite = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(static_sqlite)

# The release daemon's three sized role gates (one source of truth with the
# static SQLite verifier) and the attestor's single Role 3 gate.
ARXD_GATES = static_sqlite.ENTRY_ROLE_GATES
B1_GATES = (("arx_b1_role3_entry", "arx_role_gate_b1_main", 3),)
TARGET = pinned.role_build.stock.TARGET
MAX_IMAGE = 128 * 1024**2
DRIVER_FLAGS = ("--edition", "2021", "--crate-name", "entry_driver", "--crate-type", "bin",
                "--target", TARGET, "-C", "opt-level=2", "-C", "panic=abort",
                "-C", "codegen-units=1", "-C", "strip=symbols")


def _require(ok):
    if not ok:
        raise ValueError("entry proof build refused")


def gate_arguments(gates):
    _require(gates and len({token for _, _, token in gates}) == len(gates))
    argv = ["--allow-gate-write-symbol", GATE]
    for target, caller, token in gates:
        argv += ["--gated-symbol", target, "--role-gate", f"{target}={caller}:{token}"]
    return argv


def verify_command(python, image, objdump, gates):
    """The exact `verify_entry` invocation for one sealed image."""
    return [python, "-I", "-B", str(VERIFIER), str(image), "--entry-symbol", "_arx_entry",
            "--handoff-symbol", "_start", "--entry-section", ".text.arx_entry",
            *gate_arguments(gates), "--objdump", str(objdump)]


def build_command(cargo):
    return [cargo, "build", "--locked", "--offline", "--release", "--target", TARGET,
            "--package", "arxd", "--bin", "arxd", "--package", "arxcovo-b1", "--bin", "arxcovo-b1",
            "--message-format=json"]


def driver_command(rustc, output):
    return [rustc, *DRIVER_FLAGS, "-o", str(output), str(DRIVER_SOURCE)]


def artifacts(metadata, messages, release_dir):
    """Select the two release executables from Cargo's own JSON messages."""
    _require(messages and messages[-1] == {"reason": "build-finished", "success": True})
    found = {}
    for package_name, binary in (("arxd", "arxd"), ("arxcovo-b1", "arxcovo-b1")):
        package, = [p for p in metadata["packages"] if p["name"] == package_name]
        manifest = ROOT / "crates" / package_name / "Cargo.toml"
        _require(package["source"] is None and package["id"] in metadata["workspace_members"]
                 and Path(package["manifest_path"]) == manifest)
        artifact, = [m for m in messages if m["reason"] == "compiler-artifact"
                     and m["package_id"] == package["id"] and m["target"]["name"] == binary
                     and m["target"]["kind"] == ["bin"]]
        executable = Path(artifact["executable"])
        _require(artifact["profile"]["test"] is False and artifact["profile"].get("opt_level") == "3"
                 and artifact["filenames"] == [artifact["executable"]]
                 and executable == release_dir / binary)
        found[binary] = executable
    return found


def _deps_name(name):
    """The exact `deps/` file name pattern of one binary target.

    Cargo 1.95 names it `<crate>-<hash>`, the crate name with `-` as `_` and
    the metadata hash as exactly 16 lowercase hex digits
    (`compilation_files.rs`), with no extension.
    """
    return re.compile(rf"{re.escape(name.replace('-', '_'))}-[0-9a-f]{{16}}")


def link_check(info, deps, deps_entries, name, uid):
    """Admit one top-level release executable by its `lstat` and its links.

    `info` is the executable's `lstat`. A single link passes. Cargo 1.95
    normally hard-links `release/<name>` from `release/deps/<crate>-<hash>` on
    the same filesystem, so exactly two links also pass when the only other
    link is one private regular file in the same target's `deps/` directory
    with exactly that name (`deps` is its `lstat`, `deps_entries` the
    `(name, lstat)` pairs of that directory). With two links accounted for
    there is no alias anywhere else. Any third link, a symlink, a writable or
    foreign file, or a second link outside `deps/` or under any other name
    refuses.
    """
    _require(stat.S_ISREG(info.st_mode) and info.st_uid == uid and info.st_mode & stat.S_IXUSR
             and not info.st_mode & 0o6022 and info.st_nlink in (1, 2))
    if info.st_nlink == 1:
        return
    _require(deps is not None and stat.S_ISDIR(deps.st_mode) and deps.st_uid == uid
             and not deps.st_mode & 0o022 and deps.st_dev == info.st_dev)
    aliases = [(entry, other) for entry, other in deps_entries
               if (other.st_dev, other.st_ino) == (info.st_dev, info.st_ino)]
    _require(len(aliases) == 1)
    (entry, other), = aliases
    _require(type(entry) is str and _deps_name(name).fullmatch(entry) is not None
             and stat.S_ISREG(other.st_mode) and other.st_nlink == 2
             and (other.st_mode, other.st_uid, other.st_size) == (info.st_mode, info.st_uid, info.st_size))


def _links(path):
    """The executable's `lstat`, plus its `deps/` directory when it has two links."""
    info = path.lstat()
    deps, entries = None, ()
    if info.st_nlink == 2:
        directory = path.parent / "deps"
        deps = directory.lstat()
        _require(stat.S_ISDIR(deps.st_mode))
        with os.scandir(directory) as listing:
            entries = [(entry.name, entry.stat(follow_symlinks=False)) for entry in listing]
    return info, deps, entries


def _admit(path, uid):
    info, deps, entries = _links(path)
    link_check(info, deps, entries, path.name, uid)
    return info


_IDENTITY = ("st_dev", "st_ino", "st_nlink", "st_mode", "st_uid", "st_size", "st_mtime_ns", "st_ctime_ns")


def _same(a, b):
    """The same inode with the same links, mode, owner, size and change times."""
    return all(getattr(a, key, None) == getattr(b, key, None) for key in _IDENTITY)


def _read_bytes(stream, size):
    return stream.read(size)


def read_release(path, limit, uid=None):
    """Read exactly the bytes of one release executable, refusing aliases.

    The path and its links are admitted before the open and again after the
    read, and the open file is `fstat`ed before and after the read: a link
    added or removed, or the file changed or replaced, while the bytes were
    read refuses and returns nothing.
    """
    uid = os.getuid() if uid is None else uid
    before = _admit(path, uid)
    _require(0 < before.st_size <= limit)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        _require(_same(before, opened))
        data = _read_bytes(stream, before.st_size + 1)
        read = os.fstat(stream.fileno())
    after = _admit(path, uid)
    _require(_same(before, read) and _same(before, after)
             and len(data) == before.st_size == read.st_size == after.st_size
             and data.startswith(b"\x7fELF\x02\x01"))
    return data


def _image(work, env, deadline, name, path, limit=MAX_IMAGE, release=False):
    # Inspect a private copy of exactly the bytes returned.
    data = read_release(path, limit) if release else pinned.role_build._read(path, limit)
    copy = work / f"{name}.image"
    with pinned.account_images._private(copy) as stream:
        stream.write(data)
    report = pinned.role_build.stock.run(["/usr/bin/readelf", "-W", "-h", "-l", "-d", copy],
                                         env, work, deadline, capture=True)
    pinned.role_build._elf(report, TARGET)  # Static PIE: no PT_INTERP, no DT_NEEDED.
    print(f"built {name} bytes={len(data)} sha256={hashlib.sha256(data).hexdigest()}", flush=True)
    return data, copy


def build(job, deadline_ns):
    """Return {guest path: bytes} for the audited arxd, arxcovo-b1 and driver."""
    stock = pinned.role_build.stock
    phase = "admission"
    try:
        pinned.qemu_runtime._host(job)
        pinned.qemu_runtime._private(job)
        _require(not job.is_relative_to(ROOT))
        work = stock.private(job / "entry-build")
        env = stock.clean_environment(work)
        phase = "source"
        pinned.role_build._source(env, deadline_ns)
        phase = "headers"
        include = stock.gcc_include(work, env, deadline_ns)
        compiler_dir = stock.stage_headers(work, env, deadline_ns, include)
        phase = "rust"
        cargo = pinned.role_build._rust(work, env, compiler_dir, deadline_ns)
        rustc = cargo.parent / "rustc"
        phase = "locked-fetch"
        pinned.role_build._preflight(env, deadline_ns)
        stock.run([cargo, "fetch", "--locked", "--target", TARGET], env, ROOT, deadline_ns)
        phase = "metadata"
        metadata_path = work / "metadata.json"
        metadata = pinned.role_build._cargo_json(
            [cargo, "metadata", "--locked", "--offline", "--format-version", "1",
             "--filter-platform", TARGET], metadata_path, env, deadline_ns)
        phase = "release"
        pinned.role_build._preflight(env, deadline_ns)
        build_env = env | {"CC_" + TARGET.replace("-", "_"): str(work / "bin/musl-gcc")}
        messages_path = work / "release.jsonl"
        output = pinned.role_build._cargo_json(build_command(cargo), messages_path, build_env, deadline_ns)
        stock.run([*pinned.role_build.CHECK, "--metadata", metadata_path, "--build-messages", messages_path],
                  env, ROOT, deadline_ns)
        found = artifacts(json.loads(metadata), [json.loads(row) for row in output.splitlines()],
                          Path(env["CARGO_TARGET_DIR"]) / TARGET / "release")
        phase = "driver"
        driver = work / "entry-driver"
        stock.run(driver_command(rustc, driver), env, work, deadline_ns)
        phase = "audit"
        objdump = pinned.stage._stock(work, deadline_ns, "/usr/bin/objdump")
        images = {}
        for name, gates in (("arxd", ARXD_GATES), ("arxcovo-b1", B1_GATES)):
            data, copy = _image(work, env, deadline_ns, name, found[name], release=True)
            stock.run(verify_command(stock.PYTHON, copy, objdump, gates), env, work, deadline_ns)
            print(f"PASS {name} pre-relocation entry audit, {len(gates)} role gate(s)", flush=True)
            images[name] = data
        images["entry-driver"], _ = _image(work, env, deadline_ns, "entry-driver", driver, 16 * 1024**2)
        pinned.role_build._source(env, deadline_ns)
        _require(len(set(images.values())) == 3)
        return {
            "usr/local/libexec/arxcovo/arxd": images["arxd"],
            "usr/local/libexec/arxcovo/arxcovo-b1": images["arxcovo-b1"],
            "usr/libexec/arxcovo-proof/entry-driver": images["entry-driver"],
        }
    except TimeoutError:
        raise TimeoutError(f"entry build deadline phase={phase}") from None
    except Exception:
        raise ValueError(f"entry build refused phase={phase}") from None


if __name__ == "__main__":
    raise SystemExit("binaries.py has no standalone entry; run live.py")
