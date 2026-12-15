"""ADR 0101 Proof 3: the pinned systemd 259.5 lifecycle run of one main SHA.

Builds the matched `d2-2` release set (`arxcovo-b1`, `arx-lookup`, `arxd`
and `release.sha256`) exactly as the release script does, audits both entries
with `verify_entry`, seals them with the shipping `arxd.service`, its
standard-rights drop-in and `arx-lookup.service` into the pinned guest, boots
it twice under TCG and one deadline (boot A agreement, boot B disagreement;
only the account image differs) and decides every case from outside
observations after both boots. No partial credit. No installed-host or
hardware credit: LH-07 and LH-08 stay **unverified on real hardware**.
"""

import json
import os
from pathlib import Path
import sys
import time

if __package__:
    from . import binaries, dispatch, elfdeps, evidence, harness, pinned, protocol, rootfs
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    try:
        import binaries
        import dispatch
        import elfdeps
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
    modules = (binaries, dispatch, elfdeps, evidence, harness, protocol, rootfs, *pinned.MODULES)
    labels = {module.__file__: module.__name__ for module in modules}
    frames = []
    tb = error.__traceback__
    while tb:
        if label := labels.get(tb.tb_frame.f_code.co_filename):
            frames.append(f"{label}:{tb.tb_lineno}")
        tb = tb.tb_next
    return ",".join(frames[-3:]) or "entry"


_BUILD_LABELS = frozenset(f"entry build {kind} phase={phase}" for kind in ("refused", "deadline")
                          for phase in binaries.PHASES) | {"entry proof executables over bound"}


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
            build = binaries.build(job, deadline)
        print(f"built and audited elapsed_ms={elapsed()}", flush=True)

        phase = "stage"
        with harness.staged(start, deadline, build, api_token=token) as inputs:
            for name in ("kernel", "initrd", "root", "control", "changed"):
                blob = getattr(inputs, name)
                print(f"sealed {name} bytes={blob.size} sha256={blob.sha256.hex()}", flush=True)
            print(f"base lock={pinned.base_stage.LOCK_SHA256} QEMU lock={pinned.qemu_runtime.LOCK_SHA256} "
                  f"elapsed_ms={elapsed()}", flush=True)
            phase = "boot"
            # Metadata only. The sole explicit accelerator is TCG.
            access = "yes" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "no"
            print(f"entry proof accel={protocol.ACCEL} kvm_rw_access={access}", flush=True)
            boots_seen = protocol.run(inputs, started_ns=start, deadline_ns=deadline)
            print(f"both boots complete elapsed_ms={elapsed()}", flush=True)
            phase = "evidence"
            summaries = {p: evidence.parse(raw, nonce, p) for p, (nonce, raw) in boots_seen.items()}
            verdict = evidence.evaluate(summaries["A"], summaries["B"], build.digests["arxd"])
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
