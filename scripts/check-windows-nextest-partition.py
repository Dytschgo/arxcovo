"""Verify the two Windows nextest selections against the full runnable inventory."""

import json
import os
import subprocess


def runnable_tests(*args):
    output = subprocess.check_output(
        ["cargo", "nextest", "list", "--workspace", "--locked", "--message-format", "json", *args]
    )
    inventory = json.loads(output)
    return {
        (binary, name)
        for binary, suite in inventory["rust-suites"].items()
        for name, case in suite["testcases"].items()
        if not case["ignored"] and case["filter-match"]["status"] == "matches"
    }


def main():
    vm_filter = os.environ["ARX_WINDOWS_VM_TESTS"]
    full = runnable_tests()
    vm = runnable_tests("-E", vm_filter)
    remaining = runnable_tests("-E", f"!({vm_filter})")
    overlap = vm & remaining
    missing = full - (vm | remaining)
    extra = (vm | remaining) - full
    print(
        f"Windows nextest runnable tests: full={len(full)}, VM={len(vm)}, "
        f"remaining={len(remaining)}, overlap={len(overlap)}, "
        f"missing={len(missing)}, extra={len(extra)}",
        flush=True,
    )
    if not vm or not remaining or overlap or missing or extra:
        raise SystemExit("Windows nextest partition must cover the full suite exactly once")


if __name__ == "__main__":
    main()
