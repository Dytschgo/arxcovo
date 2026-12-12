"""Non-root, disposable input-only assembly. No guest, mounts or NSS proof."""
import os
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import boots
import stage
sys.path.pop(0)


def _location(error):
    # Keep only fixed module labels and line numbers, never paths or tool output.
    modules = (stage, stage.kernel_stage, stage.base_stage, stage.account_images,
               stage.qemu_runtime, stage.readback, boots)
    labels = {module.__file__: module.__name__ for module in modules}
    frames = []
    tb = error.__traceback__
    while tb:
        label = labels.get(tb.tb_frame.f_code.co_filename)
        if label:
            frames.append(f"{label}:{tb.tb_lineno}")
        tb = tb.tb_next
    return ",".join(frames[-3:]) or "entry"


def main():
    try:
        start = int(os.environ["ARX_HOSTED_START_NS"])
        stage.check_assembly(start, start + boots.BUDGET_NS)
    except Exception as error:
        print(f"FAIL paired input-only assembly class={type(error).__name__} "
              f"at={_location(error)}", file=sys.stderr)
        return 1
    print("PASS paired inputs (inert root, no roles, no boot or NSS proof) "
          f"elapsed_ms={(time.monotonic_ns() - start) // 1_000_000}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
