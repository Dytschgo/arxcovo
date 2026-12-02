"""Verify the Windows nextest manifests and completed test receipts."""
import hashlib
from pathlib import Path
import stat
import sys
import xml.etree.ElementTree as ET


MAX_BYTES = 4 * 1024 * 1024
VOLUMES = ("scratch", "ntfs")


def read_evidence(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 1024:
        raise ValueError(f"Invalid Windows nextest evidence file: {path.name}")
    with path.open("rb") as file:
        data = file.read(MAX_BYTES + 1)
    if not data or len(data) > MAX_BYTES:
        raise ValueError(f"Invalid Windows nextest evidence size: {path.name}")
    return data


def read_manifest(directory):
    if not stat.S_ISDIR(directory.lstat().st_mode):
        raise ValueError("Invalid Windows nextest evidence directory")
    manifest = read_evidence(directory / "inventory.tsv")
    if read_evidence(directory / "inventory.sha256") != hashlib.sha256(manifest).hexdigest().encode("ascii"):
        raise ValueError("Windows nextest inventory digest mismatch")
    return manifest


def read_assignments(manifest):
    assignments = {}
    text = manifest.decode("utf-8")
    if not text.endswith("\n"):
        raise ValueError("Unterminated Windows nextest inventory")
    for line in text[:-1].split("\n"):
        binary, name, shard, volume = line.split("\t")
        identity = binary, name
        if (not binary or not name or any(ord(char) < 32 for char in binary + name)
                or shard not in ("1", "2") or volume not in VOLUMES or identity in assignments):
            raise ValueError("Invalid or duplicate Windows nextest inventory identity")
        assignments[identity] = shard, volume
    return assignments


def read_executed(path):
    data = read_evidence(path)
    if b"\x00" in data or b"<!" in data:
        raise ValueError("Unsupported declaration in Windows nextest report")
    report = ET.fromstring(data)
    if report.tag != "testsuites":
        raise ValueError("Invalid Windows nextest JUnit report")
    tests = set()
    for suite in report:
        binary = suite.get("name")
        if suite.tag != "testsuite" or not binary or suite.get("tests") != str(len(suite)):
            raise ValueError("Invalid Windows nextest test suite")
        for case in suite:
            identity = binary, case.get("name")
            if (case.tag != "testcase" or case.get("classname") != binary or not identity[1]
                    or identity in tests or any(child.tag in ("skipped", "failure", "error") for child in case)):
                raise ValueError("Invalid, unsuccessful or duplicate Windows nextest test receipt")
            tests.add(identity)
    if not tests or report.get("tests") != str(len(tests)) or any(
        report.get(key) != "0" for key in ("skipped", "failures", "errors")
    ):
        raise ValueError("Incomplete Windows nextest JUnit report")
    return tests


def verify(root):
    directories = {shard: root / f"windows-nextest-{shard}" for shard in ("1", "2")}
    first, second = (read_manifest(directory) for directory in directories.values())
    if first != second:
        raise ValueError("Windows nextest inventories differ between workers")
    assignments = read_assignments(first)
    executed = set()
    for shard, directory in directories.items():
        for volume in VOLUMES:
            expected = {test for test, assigned in assignments.items() if assigned == (shard, volume)}
            actual = read_executed(directory / f"{volume}.xml")
            if expected != actual or executed & actual:
                raise ValueError(f"Windows nextest execution differs from shard {shard}/2 {volume} inventory")
            executed.update(actual)
    if executed != set(assignments):
        raise ValueError("Windows nextest execution does not cover the full inventory")
    return len(executed)


if __name__ == "__main__":
    try:
        print(f"Verified both Windows nextest inventories and execution of {verify(Path(sys.argv[1]))} tests")
    except (IndexError, OSError, ValueError, ET.ParseError) as error:
        sys.exit(f"Windows nextest coverage verification failed: {error}")
