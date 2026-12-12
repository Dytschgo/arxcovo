"""Measure the locked test-linked bundle. No launch authorization or guest I/O."""

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import shutil
import sys
import time

if __package__:
    from . import boots, guest_units, role_build, stage
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import boots
    import guest_units
    import role_build
    import stage
    sys.path.pop(0)


@contextmanager
def private_build():
    # Stable Cargo paths across disposable runners. Never reuse prior state.
    parent = Path(os.environ["RUNNER_TEMP"])
    stage._require(parent.is_absolute() and parent.resolve(strict=True) == parent
                   and not parent.is_relative_to(role_build.ROOT))
    work = parent / "arxcovo-paired-build"
    work.mkdir(mode=0o700)
    original = work.lstat()
    try:
        yield work
    finally:
        stage._require(os.path.samestat(original, work.lstat()))
        shutil.rmtree(work)


def measure(start, deadline):
    stage._admit(start, deadline)
    stage._require(os.environ["GITHUB_EVENT_NAME"] == "pull_request"
                   and os.environ["GITHUB_RUN_ATTEMPT"] == "1")
    with private_build() as job:
        bundle = role_build.build_roles(job, deadline)
        units = guest_units.units()
        stage._require(set(bundle) == {"usr/libexec/arxcovo/" + name for name, _ in role_build.ROLES})
        bundle.update(units)
        stage.base_stage._roles(bundle)
        for name, data in sorted(bundle.items()):
            print(f"measured {name} bytes={len(data)} sha256={hashlib.sha256(data).hexdigest()}",
                  flush=True)
    boots._left(deadline)


def main():
    try:
        start = int(os.environ["ARX_HOSTED_START_NS"])
        measure(start, start + boots.BUDGET_NS)
    except Exception as error:
        modules = (boots, stage, role_build, role_build.stock, stage.base_stage, stage.qemu_runtime)
        labels = {module.__file__: module.__name__ for module in modules}
        frames = []
        tb = error.__traceback__
        while tb:
            label = labels.get(tb.tb_frame.f_code.co_filename)
            if label:
                frames.append(f"{label}:{tb.tb_lineno}")
            tb = tb.tb_next
        print(f"FAIL paired role measurement class={type(error).__name__} "
              f"at={','.join(frames[-4:]) or 'entry'}", file=sys.stderr)
        return 1
    print(f"PASS role measurement only, no guest launch elapsed_ms={(time.monotonic_ns()-start)//1_000_000}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
