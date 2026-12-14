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
from pathlib import Path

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


def _image(work, env, deadline, name, path, limit=MAX_IMAGE):
    # Inspect a private copy of exactly the bytes returned.
    data = pinned.role_build._read(path, limit)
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
            data, copy = _image(work, env, deadline_ns, name, found[name])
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
