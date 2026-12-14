"""Import the frozen proof 2 guest modules by reference. Never modify them.

`tools/ci/paired_nss` holds the reviewed pins this harness reuses unchanged:
the `systemd=259.5-0ubuntu3` package lock (`base_stage.lock`), the signed
kernel and initramfs (`kernel_stage`), the QEMU runtime lock
(`qemu_runtime.lock`), the fixed account overlay (`account_images`), the
hosted budget and accelerator (`boots.BUDGET_NS`, `boots.ACCEL`), memfd
sealing and stock-tool checks (`stage`), the musl toolchain setup
(`role_build`) and the read-only Actions client (`live_dispatch`).

The frozen modules import each other by bare name, so their directory joins
`sys.path` behind this one. This harness names none of its own modules after
them.
"""

from pathlib import Path
import sys

PAIRED = Path(__file__).resolve().parent.parent / "paired_nss"
_HERE = str(Path(__file__).resolve().parent)

if str(PAIRED) not in sys.path:
    # After this directory, so a frozen module never shadows one of ours.
    index = sys.path.index(_HERE) + 1 if _HERE in sys.path else len(sys.path)
    sys.path.insert(index, str(PAIRED))

import account_images  # noqa: E402
import base_stage  # noqa: E402
import boots  # noqa: E402
import kernel_stage  # noqa: E402
import live_dispatch  # noqa: E402
import qemu_runtime  # noqa: E402
import readback  # noqa: E402
import role_build  # noqa: E402
import stage  # noqa: E402

for _module in (account_images, base_stage, boots, kernel_stage, live_dispatch, qemu_runtime,
                readback, role_build, stage):
    if Path(_module.__file__).resolve().parent != PAIRED:
        raise ImportError("frozen paired_nss module shadowed")

MODULES = (account_images, base_stage, boots, kernel_stage, live_dispatch, qemu_runtime,
           readback, role_build, stage, role_build.stock)
