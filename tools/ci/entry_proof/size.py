"""ADR 0101 D2-3 Proof 3 cold sizing mode. Non-launching; consumes no live run.

A same-repository pull request runs the whole live preparation path cold:
admission, the matched `d2-2` release build and audits, root staging and the
sealed read-back (`harness.sized`: ext4 fit, dependency closure, manifest,
Rust/independent launch closure, seal reverification), under its own
600 s budget from the pre-checkout clock, and prints every phase's
`elapsed_ms` and each staged size. It never stages QEMU, binds launchable
`protocol.Inputs`, reads a token, contacts the dispatch API or boots a guest,
so it is no Proof 3 run and earns no Proof 3 credit. The live workflow keeps
its single 780 s deadline and its strict dispatch gate unchanged.
"""

import os
from pathlib import Path
import sys
import time

if __package__:
    from . import binaries, elfdeps, harness, pinned, rootfs
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    try:
        import binaries
        import elfdeps
        import harness
        import pinned
        import rootfs
    except Exception:
        raise SystemExit("FAIL entry proof sizing phase=imports") from None

SIZE_BUDGET_NS = 600_000_000_000
_PR = {
    "GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "pull_request", "GITHUB_BASE_REF": "main",
    "GITHUB_REPOSITORY": "Dytschgo/arxcovo", "ARX_FORK": "false",
    "ARX_PRIVATE": "false", "ARX_VISIBILITY": "public",
    "ARX_HEAD_REPO": "Dytschgo/arxcovo", "ARX_BASE_REPO": "Dytschgo/arxcovo",
}


def _require(ok):
    if not ok:
        raise ValueError("entry proof sizing refused")


def admit(start, deadline):
    """A same-repository pull request on the stock runner, and no credential."""
    env = os.environ
    _require(all(env.get(key) == value for key, value in _PR.items()))
    _require(not {"GITHUB_TOKEN", "GH_TOKEN", "ARX_GITHUB_TOKEN"} & env.keys() and "GLIBC_TUNABLES" not in env)
    _require(deadline == start + SIZE_BUDGET_NS)
    pinned.stage._admit_host(start, deadline)
    pinned.qemu_runtime._host(Path(env["RUNNER_TEMP"]))


def failure(error):
    """A fixed label. Never exception text from tools, paths or the guest."""
    if isinstance(error, (TimeoutError, ValueError)) and error.args and type(error.args[0]) is str \
            and error.args[0] in {f"entry build {kind} phase={phase}"
                                  for kind in ("deadline", "refused") for phase in binaries.PHASES} | {
                                      "entry proof executables over bound"}:
        return error.args[0]
    if isinstance(error, TimeoutError):
        return "deadline"
    modules = (binaries, elfdeps, harness, rootfs, *pinned.MODULES)
    labels = {module.__file__: module.__name__ for module in modules}
    frames = []
    tb = error.__traceback__
    while tb:
        if label := labels.get(tb.tb_frame.f_code.co_filename):
            frames.append(f"{label}:{tb.tb_lineno}")
        tb = tb.tb_next
    return ",".join(frames[-3:]) or "sizing"


def main():
    phase = "admission"
    start = None

    def elapsed():
        return (time.monotonic_ns() - start) // 1_000_000 if start is not None else 0

    try:
        start = int(os.environ["ARX_HOSTED_START_NS"])
        deadline = start + SIZE_BUDGET_NS
        admit(start, deadline)
        print(f"entry proof sizing sha={os.environ['GITHUB_SHA']} image={os.environ['ImageVersion']} "
              f"budget_ms={SIZE_BUDGET_NS // 1_000_000} elapsed_ms={elapsed()}", flush=True)
        phase = "build"
        with harness.private_build() as job:
            build = binaries.build(job, deadline, sizing=True)
        print(f"built and audited elapsed_ms={elapsed()}", flush=True)
        total = 0
        for path in rootfs.BINARIES:
            size = len(build.files[path])
            total += size
            print(f"staged executable {path} bytes={size}", flush=True)
        print(f"staged executables bytes={total} bound={rootfs.MAX_EXECUTABLES}", flush=True)
        phase = "stage"
        fit, sizes = harness.sized(deadline, build)
        for name, size in sizes.items():
            print(f"sealed {name} bytes={size}", flush=True)
        print(f"root used_bytes={fit['used_bytes']} of image_bytes={rootfs.IMAGE_SIZE}", flush=True)
        pinned.boots._left(deadline)
    except Exception as error:
        print(f"FAIL entry proof sizing phase={phase} at={failure(error)} elapsed_ms={elapsed()}",
              file=sys.stderr)
        return 1
    print(f"PASS Proof 3 cold sizing elapsed_ms={elapsed()} (non-launching: no guest boot, "
          "no QEMU, no dispatch, no live run consumed)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
