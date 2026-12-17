"""Stage disposable job inputs for the Linux static SQLite verifier."""
import hashlib
import os
from pathlib import Path
import platform
import re
import shlex
import subprocess
import sys
import tempfile
import time

BUDGET_NS = 780_000_000_000
SYSTEM_PATH = "/usr/bin:/bin"
GCC = "/usr/bin/gcc"
RUSTUP = "/home/runner/.cargo/bin/rustup"
TOOLCHAIN = "1.95.0-x86_64-unknown-linux-gnu"
TARGET = "x86_64-unknown-linux-musl"
UBUNTU = ("https://snapshot.ubuntu.com/ubuntu/20261129T000000Z",
          "https://archive.ubuntu.com/ubuntu")
HEADERS = (
    ("musl", "pool/universe/m/musl/musl-dev_1.2.5-3build1_amd64.deb", 626486,
     "6a254be70caa3515b04e5b1abd048bc158ad6cd58a5c61a907d3deb744104dc1"),
    ("uapi", "pool/main/l/linux/linux-libc-dev_7.0.0-14.14_amd64.deb", 1548426,
     "14bf36d574df2cacf2e50fa8c1f28b4b6b574b63e9561924cc942e4c9186e57e"),
)
PYTHON = "/usr/bin/python3"


def require(condition):
    if not condition:
        raise ValueError


def private(path):
    path.mkdir(mode=0o700)
    return path


def clean_environment(work):
    tmp = str(private(work / "tmp"))
    return {
        "PATH": SYSTEM_PATH,
        "HOME": str(private(work / "home")),
        "CARGO_HOME": str(private(work / "cargo")),
        "CARGO_TARGET_DIR": str(private(work / "target")),
        "RUSTUP_HOME": str(private(work / "rustup")),
        "XDG_CACHE_HOME": str(private(work / "cache")),
        "TMPDIR": tmp,
        "TMP": tmp,
        "TEMP": tmp,
        "LC_ALL": "C",
        "CARGO_TERM_COLOR": "never",
        "GIT_CONFIG_NOSYSTEM": "1",
    }


def remaining(deadline):
    left = deadline - time.monotonic_ns()
    if not 0 < left <= BUDGET_NS:
        raise TimeoutError
    return left / 1_000_000_000


def run(argv, env, cwd, deadline, *, capture=False, publish=False, check=True):
    output = subprocess.PIPE if capture else (None if publish else subprocess.DEVNULL)
    # GNU timeout bounds the command and its process group, including Cargo's children.
    result = subprocess.run(
        ["/usr/bin/timeout", "--signal=KILL", f"{remaining(deadline):.9f}s", *argv],
        env=env, cwd=cwd, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
    )
    remaining(deadline)
    if check and result.returncode != 0:
        raise ValueError
    return result.stdout.decode("ascii").strip() if capture else result.returncode


def check_host(caller):
    require(sys.platform == "linux" and platform.machine() == "x86_64")
    require(caller["RUNNER_OS"] == "Linux" and caller["RUNNER_ARCH"] == "X64")
    require(os.getuid() == os.geteuid() != 0 and os.getgid() == os.getegid() != 0)
    info = platform.freedesktop_os_release()
    release, image = info["VERSION_ID"], caller["ImageVersion"]
    require(info["ID"] == "ubuntu" and re.fullmatch(r"[0-9]{2}\.[0-9]{2}", release))
    require(caller["ImageOS"] == "ubuntu" + release[:2]
            and re.fullmatch(r"[0-9]{8}\.[0-9]{1,4}\.[0-9]{1,4}", image))
    print(f"Stock Ubuntu {release} x64 image {image}", flush=True)


def gcc_include(work, env, deadline):
    require(Path("/usr/bin/cc").resolve(strict=True) == Path(GCC).resolve(strict=True))
    require(run([GCC, "-dumpmachine"], env, work, deadline, capture=True) == "x86_64-linux-gnu")
    include = Path(run([GCC, "-print-file-name=include"], env, work, deadline, capture=True))
    require(include.is_absolute() and include.resolve(strict=True) == include and
            include.is_relative_to("/usr/lib/gcc/x86_64-linux-gnu") and (include / "stddef.h").is_file())
    for command, identity in (("ar", "GNU ar "), ("ld", "GNU ld ")):
        require(run([f"/usr/bin/{command}", "--version"], env, work, deadline, capture=True)
                .startswith(identity))
    return include


def download_header(relative, destination, size, pin, env, deadline):
    # Alternate mirrors on transport failures only. run() also wraps each
    # transfer in GNU timeout with the job's remaining wall-clock budget.
    for attempt in range(3):
        if attempt:
            time.sleep(min(attempt, remaining(deadline)))
        origin = UBUNTU[attempt % len(UBUNTU)]
        rc = run(
            ["/usr/bin/curl", "--disable", "--noproxy", "*", "--proto", "=https",
             "--fail", "--silent", "--connect-timeout", "5", "--max-time", "20",
             "--max-filesize", str(size), "--output", destination, f"{origin}/{relative}"],
            env, destination.parent, deadline, check=False,
        )
        if rc == 0:
            try:
                require(destination.stat().st_size == size)
                with destination.open("rb") as data:
                    require(hashlib.file_digest(data, "sha256").hexdigest() == pin)
            except (OSError, ValueError):
                destination.unlink(missing_ok=True)
                raise
            return
        destination.unlink(missing_ok=True)
    raise ValueError


def stage_headers(work, env, deadline, include):
    for name, relative, size, pin in HEADERS:
        deb = work / Path(relative).name
        download_header(relative, deb, size, pin, env, deadline)
        run(["/usr/bin/dpkg-deb", "--extract", deb, private(work / name)], env, work, deadline)

    musl = work / "musl/usr/include/x86_64-linux-musl"
    uapi = work / "uapi/usr/include"
    argv = [GCC, "-mmusl", "-nostdinc"]
    for directory in (musl, include, uapi / "x86_64-linux-gnu", uapi):
        require(directory.is_dir() and directory.resolve(strict=True) == directory)
        argv.extend(("-isystem", str(directory)))

    bin_dir = private(work / "bin")
    compiler = bin_dir / "musl-gcc"
    compiler.write_text('#!/bin/sh\nexec ' + shlex.join(argv) + ' "$@"\n', encoding="ascii")
    compiler.chmod(0o700)
    source = work / "headers.c"
    source.write_text("#include <stdio.h>\n#include <asm/unistd.h>\n#include <linux/version.h>\n",
                      encoding="ascii")
    run([compiler, "-fsyntax-only", "-x", "c", source], env, work, deadline)
    return bin_dir


def run_job(start, caller):
    deadline = start + BUDGET_NS
    phase = "runner"
    status = "failed"

    def say(result):
        elapsed = (time.monotonic_ns() - start) // 1_000_000
        print(f"phase {phase} elapsed_ms {elapsed} status {result}", flush=True)

    try:
        os.umask(0o077)
        say("start")
        remaining(deadline)
        check_host(caller)
        temp = Path(caller["RUNNER_TEMP"])
        info = temp.stat()
        require(temp.is_absolute() and temp.resolve(strict=True) == temp and temp.is_dir()
                and info.st_uid == os.getuid() and not info.st_mode & 0o022)
        # The disposable hosted runner reclaims the job tree.
        work = Path(tempfile.mkdtemp(prefix="arx-static-sqlite-", dir=temp))
        env = clean_environment(work)
        checkout = Path.cwd()

        phase = "source"
        say("start")
        sha = caller["GITHUB_SHA"]
        require(re.fullmatch(r"[a-f0-9]{40}", sha))
        require(run(["/usr/bin/git", "rev-parse", "--verify", "HEAD"], env, checkout, deadline,
                    capture=True) == sha)

        phase = "headers"
        say("start")
        include = gcc_include(work, env, deadline)
        bin_dir = stage_headers(work, env, deadline, include)

        phase = "rust"
        say("start")
        # Use the runner's rustup, with all toolchain state in the job tree.
        run([RUSTUP, "toolchain", "install", TOOLCHAIN, "--profile", "minimal", "--target", TARGET,
             "--no-self-update"], env, work, deadline)
        tools = Path(env["RUSTUP_HOME"]) / "toolchains" / TOOLCHAIN / "bin"
        env["PATH"] = f"{bin_dir}:{tools}:{SYSTEM_PATH}"

        phase = "preflight"
        say("start")
        run([PYTHON, "-I", "-B", "scripts/check-bound-sqlite.py", "--check-loader-env",
             "--static-run"], env, checkout, deadline)

        phase = "locked-fetch"
        say("start")
        run([tools / "cargo", "fetch", "--locked", "--target", TARGET], env, checkout, deadline)

        phase = "static-verifier"
        say("start")
        scratch = private(work / "verify")
        # Only the verifier's own bounded status and result lines reach the public log.
        run([PYTHON, "-I", "-B", "scripts/run-static-sqlite.py", "--scratch", scratch],
            env, checkout, deadline, publish=True)
        status = "ok"
    except TimeoutError:
        status = "deadline"
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        pass
    say(status)
    return 0 if status == "ok" else 1


if __name__ == "__main__":
    raw_start = os.environ.get("ARX_HOSTED_START_NS", "")
    if not re.fullmatch(r"[1-9][0-9]{0,19}", raw_start):
        sys.exit("phase runner elapsed_ms unavailable status clock-refused")
    sys.exit(run_job(int(raw_start), os.environ))
