"""Read-only GNU host comparison. No guest, unit launch or proof credit."""

import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from paired_nss import role_build
sys.path.pop(0)


TEST = "service::owner_agreement::account_exchange::guest_manager::tests::native_host_bus_discovery"
STAGES = (b"BUS_SOCKET", b"BUS_AUTH_HELLO", b"BUS_IDENTITY", b"BUS_COMPLETE")


def harness(job):
    # Reuse the exact package, manifest, target, and fresh-output checks.
    metadata = json.loads((job / "meta").read_bytes())
    messages = [json.loads(line) for line in (job / "messages").read_bytes().splitlines()]
    return role_build._artifact(metadata, messages, job / "target" / role_build.GNU)


def outcome(result):
    # No child-supplied text ever leaves this process. In particular, libtest
    # exits successfully when an exact filter no longer matches any test.
    stages = tuple(line for line in result.stderr.splitlines() if line in STAGES)
    if result.returncode:
        if stages and stages == STAGES[:len(stages)] and len(stages) < len(STAGES):
            return STAGES[len(stages) - 1].decode() + "_FAILED"
        return "BUS_HARNESS_FAILED"
    if stages != STAGES or result.stdout.splitlines().count(f"test {TEST} ... ok".encode()) != 1:
        return "BUS_RESULT_INCOMPLETE"
    return "BUS_DISCOVERY_PASS"


def account():
    import grp
    import pwd

    login = pwd.getpwuid(os.getuid())
    by_name = pwd.getpwnam(login.pw_name)
    primary = login.pw_gid
    if not (by_name.pw_uid == login.pw_uid == os.getuid() and by_name.pw_gid == primary
            and grp.getgrgid(primary).gr_gid == primary):
        return False
    # getgrouplist always returns its second argument, so finding the primary
    # group proves enumeration only. The kernel's supplementary set for this
    # process is independent of the lookup made now; every extra group that the
    # group database also names this login in must come back from enumeration.
    known = set()
    for gid in set(os.getgroups()) - {primary}:
        try:
            group = grp.getgrgid(gid)
        except KeyError:
            continue  # A kernel-only group with no entry proves nothing.
        if group.gr_gid != gid:
            return False
        if login.pw_name in group.gr_mem:
            known.add(gid)
    listed = os.getgrouplist(login.pw_name, primary)
    return bool(known) and primary in listed and known <= set(listed)


def main():
    if sys.platform != "linux" or os.getuid() == 0 or os.getuid() != os.geteuid():
        raise SystemExit("HOST_LOGIN_REFUSED")
    try:
        exe = harness(Path(sys.argv[1]))
        result = subprocess.run([exe, TEST, "--exact", "--nocapture", "--test-threads=1"],
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
        label = outcome(result)
    except subprocess.TimeoutExpired:
        label = "BUS_TIMEOUT"
    except (OSError, LookupError, ValueError, RuntimeError, TypeError):
        label = "BUS_HARNESS_FAILED"
    print(label, flush=True)
    try:
        ok = account()
    except (OSError, KeyError, ValueError, OverflowError):
        ok = False
    print("HOST_NSS_PASS" if ok else "HOST_NSS_FAILED", flush=True)
    return 0 if ok and label == "BUS_DISCOVERY_PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
