"""ADR 0101 Proof 3: the pinned systemd 259.5 lifecycle run of one main SHA.

Builds the release static `arxd` and `arxcovo-b1`, audits both entries with
`verify_entry`, seals them with the unmodified `arxd.service` into the pinned
guest, boots it once under TCG and decides every case from outside
observations. No installed-host or hardware credit: LH-07 and LH-08 stay
**unverified on real hardware**.
"""

import json
import os
from pathlib import Path
import sys
import time

if __package__:
    from . import binaries, dispatch, evidence, harness, pinned, protocol, rootfs
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    try:
        import binaries
        import dispatch
        import evidence
        import harness
        import pinned
        import protocol
        import rootfs
    except Exception:
        raise SystemExit("FAIL entry proof phase=imports") from None

boots = pinned.boots


def failure(error):
    """A fixed label. Never exception text from tools, paths or the guest."""
    if isinstance(error, protocol.ProofError):
        return error.label
    if isinstance(error, dispatch.ReadError):
        return error.label
    if isinstance(error, (TimeoutError, ValueError)) and error.args and error.args[0] in _BUILD_LABELS:
        return error.args[0]
    if isinstance(error, TimeoutError):
        return "deadline"
    modules = (binaries, dispatch, evidence, harness, protocol, rootfs, *pinned.MODULES)
    labels = {module.__file__: module.__name__ for module in modules}
    frames = []
    tb = error.__traceback__
    while tb:
        if label := labels.get(tb.tb_frame.f_code.co_filename):
            frames.append(f"{label}:{tb.tb_lineno}")
        tb = tb.tb_next
    return ",".join(frames[-3:]) or "entry"


_BUILD_LABELS = frozenset(f"entry build {kind} phase={phase}" for kind in ("refused", "deadline")
                          for phase in ("admission", "source", "headers", "rust", "locked-fetch",
                                        "metadata", "release", "driver", "audit"))


def main():
    phase = "admission"
    start = None

    def elapsed():
        return (time.monotonic_ns() - start) // 1_000_000 if start is not None else 0

    try:
        token = dispatch.take_token()
        start = int(os.environ["ARX_HOSTED_START_NS"])
        deadline = start + protocol.BUDGET_NS
        harness.admit(start, deadline)
        dispatch.confirm(deadline, token=token)
        boots._left(deadline)
        print(f"entry proof sha={os.environ['GITHUB_SHA']} image={os.environ['ImageVersion']} "
              f"elapsed_ms={elapsed()}", flush=True)

        phase = "build"
        with harness.private_build() as job:
            images = binaries.build(job, deadline)
        print(f"built and audited elapsed_ms={elapsed()}", flush=True)

        phase = "stage"
        with harness.staged(start, deadline, images, api_token=token) as inputs:
            for name in ("kernel", "initrd", "root", "accounts"):
                blob = getattr(inputs, name)
                print(f"sealed {name} bytes={blob.size} sha256={blob.sha256.hex()}", flush=True)
            print(f"base lock={pinned.base_stage.LOCK_SHA256} QEMU lock={pinned.qemu_runtime.LOCK_SHA256} "
                  f"elapsed_ms={elapsed()}", flush=True)
            phase = "boot"
            # Metadata only. The sole explicit accelerator is TCG.
            access = "yes" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "no"
            print(f"entry proof accel={protocol.ACCEL} kvm_rw_access={access}", flush=True)
            nonce, raw = protocol.run(inputs, started_ns=start, deadline_ns=deadline)
            phase = "evidence"
            verdict = evidence.evaluate(evidence.parse(raw, nonce))
            phase = "cleanup"
        boots._left(deadline)
    except Exception as error:
        print(f"FAIL entry proof phase={phase} at={failure(error)} elapsed_ms={elapsed()}", file=sys.stderr)
        return 1
    print(f"PASS Proof 3 entry lifecycle elapsed_ms={elapsed()} {json.dumps(verdict, separators=(',', ':'))}")
    print("Installed Linux host paths, LH-07 and LH-08 remain unverified on real hardware.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
