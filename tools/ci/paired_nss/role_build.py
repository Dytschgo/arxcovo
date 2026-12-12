"""Build only the two test-linked ADR 0101 guest executables. Never run them.

The admitted job owns the checkout and private job tree through cleanup.
The coordinator reviews the triggering commit and qualifies the returned bytes
and units for staging separately. Build output is not an authorization or pin.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time
import tomllib

if __package__:
    from . import stage
else:
    import stage


ROOT = Path(__file__).resolve().parents[3]
# Share the hosted job's compiler, header pins, clean environment and command
# timeout policy without invoking its standalone job or starting a new clock.
_spec = importlib.util.spec_from_file_location("static_sqlite", ROOT / "tools/ci/linux-static-sqlite.py")
stock = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(stock)
GNU = "x86_64-unknown-linux-gnu"
ROLES = (("candidate", stock.TARGET), ("gnu", GNU))
CHECK = [stock.PYTHON, "-I", "-B", "scripts/check-bound-sqlite.py"]
MUSL_LIBC = "e699c64b0c6b427d89ad5bf767bf78beb30c19930c5dedff635951636e8f9f70"
MAX_PAIR = stage.base_stage.MAX_PAIR
LOADER = "/lib64/ld-linux-x86-64.so.2"


def _source(env, deadline):
    sha = os.environ["GITHUB_SHA"]
    stock.require(Path.cwd() == ROOT and re.fullmatch("[0-9a-f]{40}", sha))
    stock.require(stock.run(["/usr/bin/git", "rev-parse", "--verify", "HEAD"],
                            env, ROOT, deadline, capture=True) == sha)
    stock.require(not stock.run(["/usr/bin/git", "status", "--porcelain", "--ignored"],
                                env, ROOT, deadline, capture=True))


def _preflight(env, deadline):
    stock.run([*CHECK, "--check-loader-env", "--static-run"], env, ROOT, deadline)


def _rust(work, env, compiler_dir, deadline):
    pinned = tomllib.loads((ROOT / "rust-toolchain.toml").read_text("utf-8"))["toolchain"]["channel"]
    stock.require(stock.TOOLCHAIN == f"{pinned}-{GNU}")
    # Only the private RUSTUP_HOME is populated, never the host toolchain.
    stock.run([stock.RUSTUP, "toolchain", "install", stock.TOOLCHAIN, "--profile", "minimal",
               "--target", stock.TARGET, "--no-self-update"], env, work, deadline)
    tools = Path(env["RUSTUP_HOME"]) / "toolchains" / stock.TOOLCHAIN / "bin"
    env.update(PATH=f"{compiler_dir}:{tools}:{stock.SYSTEM_PATH}", RUSTUP_AUTO_INSTALL="0")
    _preflight(env, deadline)
    for tool in ("rustc", "cargo"):
        version = stock.run([tools / tool, "--version"], env, ROOT, deadline, capture=True)
        stock.require(version.split()[:2] == [tool, pinned])
    directory = stock.run([tools / "rustc", "--target", stock.TARGET, "--print", "target-libdir"],
                          env, ROOT, deadline, capture=True)
    archive = Path(directory) / "self-contained/libc.a"
    stock.require(archive.is_relative_to(tools.parent) and archive.resolve(strict=True) == archive
                  and archive.is_file() and 0 < archive.stat().st_size <= 32 * 1024**2)
    with archive.open("rb") as stream:
        stock.require(hashlib.file_digest(stream, "sha256").hexdigest() == MUSL_LIBC)
    return tools / "cargo"


def _cargo_json(argv, path, env, deadline):
    # Cargo JSON can contain non-ASCII diagnostics. Never publish them or
    # capture unbounded output in memory. GNU timeout covers build children.
    with stage.account_images._private(path) as out:
        result = subprocess.run(
            ["/usr/bin/timeout", "--signal=KILL", f"{stock.remaining(deadline):.9f}s", *argv],
            cwd=ROOT, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.DEVNULL,
        )
        stock.remaining(deadline)
        if result.returncode != 0:
            print(f"cargo {argv[1]} failed status={result.returncode}", flush=True)
            if argv[1] == "test" and 0 < out.tell() <= 20_000_000:
                out.seek(0)
                for line in out:
                    report = json.loads(line)
                    if report.get("reason") != "compiler-message":
                        continue
                    message = report["message"]
                    code = (message.get("code") or {}).get("code", "")
                    if message["level"] == "error" and re.fullmatch("E[0-9]{4}", code):
                        print(f"compiler diagnostic={code}", flush=True)
                        break
        stock.require(result.returncode == 0 and 0 < out.tell() <= 20_000_000)
        out.seek(0)
        return out.read(20_000_000)


def _artifact(metadata, messages, target_dir):
    manifest = ROOT / "crates/arxd/Cargo.toml"
    package, = [p for p in metadata["packages"] if p["name"] == "arxd"]
    stock.require(package["source"] is None and package["id"] in metadata["workspace_members"]
                  and package["manifest_path"] == str(manifest))
    stock.require(messages[-1] == {"reason": "build-finished", "success": True})
    artifact, = [m for m in messages if m["reason"] == "compiler-artifact" and m["executable"]]
    target = artifact["target"]
    executable = artifact["executable"]
    stock.require(artifact["package_id"] == package["id"] and artifact["manifest_path"] == str(manifest)
                  and target["name"] == "arxd" and target["kind"] == ["lib"]
                  and target["src_path"] == str(manifest.parent / "src/lib.rs")
                  and artifact["profile"]["test"] is True and artifact["profile"].get("opt_level") == "0"
                  and artifact["fresh"] is False
                  and artifact["filenames"] == [executable])
    path = Path(executable)
    stock.require(path.parent == target_dir / "debug/deps"
                  and re.fullmatch("arxd-[0-9a-f]{16}", path.name)
                  and path.resolve(strict=True) == path)
    return path


def _elf(report, target):
    for pattern in (r"Class:\s+ELF64", r"Machine:\s+Advanced Micro Devices X86-64",
                    r"Type:\s+DYN\b.*", r"LOAD\s+.*", r".*\(FLAGS_1\).*\bPIE\b.*"):
        stock.require(re.search(rf"^\s*{pattern}$", report, re.MULTILINE))
    stock.require(not re.search(r"\((RPATH|RUNPATH|FILTER|AUXILIARY|AUDIT|DEPAUDIT)\)", report))
    interp = re.findall(r"^\s*INTERP\s+", report, re.MULTILINE)
    loaders = re.findall(r"\[Requesting program interpreter: (.*?)\]", report)
    needed = re.findall(r"\(NEEDED\)\s+Shared library: \[(.*?)\]", report)
    stock.require(len(needed) == report.count("(NEEDED)") == len(set(needed)))
    if target == stock.TARGET:
        stock.require(not interp and not loaders and not needed)
        return
    stock.require(target == GNU and len(interp) == 1 and loaders == [LOADER])
    stock.require("libc.so.6" in needed and set(needed) <= {
        "libc.so.6", "libgcc_s.so.1", "libm.so.6", Path(LOADER).name,
    })
    # Require the actual loader and each direct dependency in the pinned base.
    files = {name: pin for _, _, group in stage.base_stage.PACKAGES.values()
             for name, pin in group.items()}
    for name in sorted(set(needed) | {Path(LOADER).name}):
        path = LOADER[1:] if name == Path(LOADER).name else "usr/lib/x86_64-linux-gnu/" + name
        _, _, digest = files[path]
        print(f"role gnu guest dependency={name} sha256={digest}", flush=True)


def _read(path, limit):
    info = path.lstat()
    stock.require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
                  and info.st_mode & stat.S_IXUSR and not info.st_mode & 0o6022
                  and 0 < info.st_size <= limit)
    with path.open("rb") as stream:
        stock.require(os.path.samestat(info, os.fstat(stream.fileno())))
        data = stream.read(info.st_size + 1)
    stock.require(len(data) == info.st_size and data.startswith(b"\x7fELF\x02\x01"))
    return data


def _build(work, cargo, env, name, target, limit, deadline):
    metadata = work / f"{name}.json"
    messages = work / f"{name}.jsonl"
    _preflight(env, deadline)
    packages = _cargo_json([cargo, "metadata", "--locked", "--offline", "--format-version", "1",
                            "--filter-platform", target], metadata, env, deadline)
    _preflight(env, deadline)
    build_env = env.copy()
    if target == stock.TARGET:
        build_env["CC_" + target.replace("-", "_")] = str(work / "bin/musl-gcc")
    # Reuse host proc macros. Size-optimizing the entire arxd test suite
    # twice exhausted the shared budget. Keep fast test codegen for arxd
    # and optimize the hash implementation used for guest image enrollment.
    output = _cargo_json([
        cargo, "test", "--locked", "--offline", "--no-run", "--lib", "--package", "arxd",
        "--target", target, "--message-format=json", "--config", "profile.test.debug=0",
        "--config", "profile.test.incremental=false", "--config", 'profile.test.strip="symbols"',
        "--config", "profile.test.package.arxd.opt-level=0",
        "--config", 'profile.test.package."sha2@0.10.9".opt-level=3',
    ], messages, build_env, deadline)
    stock.run([*CHECK, "--metadata", metadata, "--build-messages", messages], env, ROOT, deadline)
    path = _artifact(json.loads(packages), [json.loads(row) for row in output.splitlines()],
                     Path(env["CARGO_TARGET_DIR"]) / target)
    print(f"role {name} linked bytes={path.lstat().st_size} remaining={limit}", flush=True)
    data = _read(path, limit)
    # Inspect a private copy of exactly the bytes returned, not a second
    # lookup of the Cargo path. Never execute guest code on the runner.
    image = work / name
    with stage.account_images._private(image) as stream:
        stream.write(data)
    report = stock.run(["/usr/bin/readelf", "-W", "-h", "-l", "-d", image],
                       env, work, deadline, capture=True)
    _elf(report, target)
    print(f"role {name} target={target} test-linked size={len(data)} "
          f"sha256={hashlib.sha256(data).hexdigest()}", flush=True)
    return data


def build_roles(job: Path, deadline_ns: int, *, live: bool = False) -> dict[str, bytes]:
    """Use the original hosted cutoff. Caller reclaims the private job tree."""
    phase = "admission"
    try:
        start = int(os.environ["ARX_HOSTED_START_NS"])
        if live:
            stage._admit_live(start, deadline_ns)
        else:
            stage._admit(start, deadline_ns)
        stage.qemu_runtime._host(job)
        stage.qemu_runtime._private(job)
        stock.require(not job.is_relative_to(ROOT))
        work = stock.private(job / "role-build")
        env = stock.clean_environment(work)

        def announce(label):
            nonlocal phase
            phase = label
            stock.remaining(deadline_ns)
            elapsed = (time.monotonic_ns() - start) // 1_000_000
            print(f"role build phase={phase} elapsed_ms={elapsed}", flush=True)

        announce("source")
        _source(env, deadline_ns)
        announce("headers")
        include = stock.gcc_include(work, env, deadline_ns)
        compiler_dir = stock.stage_headers(work, env, deadline_ns, include)
        announce("rust")
        cargo = _rust(work, env, compiler_dir, deadline_ns)
        announce("locked-fetch")
        _preflight(env, deadline_ns)
        stock.run([cargo, "fetch", "--locked", "--target", stock.TARGET, "--target", GNU],
                  env, ROOT, deadline_ns)
        roles = {}
        limit = MAX_PAIR
        for name, target in ROLES:
            announce(name)
            data = _build(work, cargo, env, name, target, min(limit, stage.base_stage.MAX_ROLE), deadline_ns)
            roles["usr/libexec/arxcovo/" + name] = data
            limit -= len(data)
        stock.require(len(set(roles.values())) == 2)
        _source(env, deadline_ns)
        announce("complete")
        return roles
    except TimeoutError:
        raise TimeoutError(f"role build deadline phase={phase}") from None
    except Exception:
        raise ValueError(f"role build refused phase={phase}") from None
