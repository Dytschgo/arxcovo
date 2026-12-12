"""One reviewed, test-linked ADR 0101 pair. No installed or hardware credit."""

import json
import os
from pathlib import Path
import sys
import time

if __package__:
    from . import boots, guest_units, live_dispatch, measure_roles, role_build, stage
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    try:
        import boots
        import guest_units
        import live_dispatch
        import measure_roles
        import role_build
        import stage
    except Exception:
        raise SystemExit("FAIL paired NSS phase=imports") from None
    finally:
        sys.path.pop(0)


def _failure(error):
    # Do not relay exception messages, subprocess output, paths or guest data.
    if isinstance(error, live_dispatch.ReadError):
        return error.label
    if isinstance(error, boots.BootError):
        for phase in ("admission", "A inputs", "A transport", "B inputs", "B transport"):
            for reason in ("deadline", "unavailable", "runtime", "ready", "truncated", "challenge",
                           "decision", "prior", "binding size", "binding", "receipt", "trailing data",
                           "exit", "descriptor", "backing", "seals", "size", "ext4", "digest",
                           "short input", "duplicate input", "unstaged inputs", "budget", "platform",
                           "identity", "capabilities"):
                if error.args == (f"{phase} {reason}",):
                    details = error.diagnostics() if phase.endswith(" transport") else ""
                    return f"{phase} {reason}" + details
    modules = (boots, live_dispatch, measure_roles, role_build, stage, stage.base_stage,
               stage.kernel_stage, stage.account_images, stage.qemu_runtime, stage.readback)
    labels = {module.__file__: module.__name__ for module in modules}
    frames = []
    tb = error.__traceback__
    while tb:
        if label := labels.get(tb.tb_frame.f_code.co_filename):
            frames.append(f"{label}:{tb.tb_lineno}")
        tb = tb.tb_next
    return "deadline" if isinstance(error, TimeoutError) else ",".join(frames[-3:]) or "entry"


def _evidence(inputs, result, elapsed):
    # Publish only the two fixed protocol decisions and independently matched
    # digests, never arbitrary fields returned from a transport.
    stage._require(type(result) is dict and result.keys() == {"A", "B"})
    evidence = {}
    previous = 0
    for name, source, record in (("A", inputs.control, boots.CONTROL), ("B", inputs.changed, boots.CHANGED)):
        ms = result[name]["elapsed_ms"]
        stage._require(type(ms) is int and previous <= ms <= elapsed)
        previous = ms
        evidence[name] = {
            "elapsed_ms": ms, "record": record.decode("ascii").strip(),
            "verified_sha256": [b.sha256.hex() for b in (inputs.kernel, inputs.initrd, inputs.base, source)],
        }
        stage._require(result[name] == evidence[name])
    return evidence


def main():
    phase = "admission"
    start = None

    def elapsed():
        return (time.monotonic_ns() - start) // 1_000_000 if start is not None else 0

    try:
        token = live_dispatch.take_token()
        start = int(os.environ["ARX_HOSTED_START_NS"])
        deadline = start + boots.BUDGET_NS
        stage._admit_live(start, deadline)
        live_dispatch.confirm(deadline, token=token)
        boots._left(deadline)
        print(f"test-linked pair sha={os.environ['GITHUB_SHA']} image={os.environ['ImageVersion']} "
              f"elapsed_ms={elapsed()}", flush=True)

        phase = "build"
        with measure_roles.private_build() as job:
            roles = role_build.build_roles(job, deadline, live=True)
            stage._require(roles.keys() == {"usr/libexec/arxcovo/" + name for name, _ in role_build.ROLES})
            roles.update(guest_units.units())
        boots._left(deadline)

        phase = "verify and stage"
        with stage.verified_inputs(start, deadline, roles=roles, api_token=token) as inputs:
            for name, (size, digest) in sorted(stage._ROLE_PINS.items()):
                print(f"verified test-linked {name} bytes={size} sha256={digest}", flush=True)
            for name in ("kernel", "initrd", "base", "control", "changed"):
                blob = getattr(inputs, name)
                print(f"sealed {name} bytes={blob.size} sha256={blob.sha256.hex()}", flush=True)
            print(f"base lock={stage.base_stage.LOCK_SHA256} QEMU lock={stage.qemu_runtime.LOCK_SHA256} "
                  f"elapsed_ms={elapsed()}", flush=True)
            phase = "boots"
            # Metadata only. The sole explicit accelerator is TCG regardless
            # of the access check. Never open the device or change its mode.
            access = "yes" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "no"
            print(f"paired NSS accel={boots.ACCEL} kvm_rw_access={access}", flush=True)
            result = boots.run_pair(inputs, started_ns=start, deadline_ns=deadline)
            evidence = _evidence(inputs, result, elapsed())
            phase = "cleanup"
        boots._left(deadline)
    except Exception as error:
        print(f"FAIL paired NSS phase={phase} at={_failure(error)} elapsed_ms={elapsed()}",
              file=sys.stderr)
        return 1
    print(f"PASS test-linked paired NSS elapsed_ms={elapsed()} {json.dumps(evidence, separators=(',', ':'))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
