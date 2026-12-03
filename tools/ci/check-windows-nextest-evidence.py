"""Verify the Windows nextest manifests and completed test receipts."""
import hashlib
import json
from pathlib import Path
import re
import stat
import sys
import tempfile
import xml.etree.ElementTree as ET
from zipfile import BadZipFile, ZIP_DEFLATED, ZIP_STORED, ZipFile


MAX_BYTES = 4 * 1024 * 1024
MAX_ARCHIVE_BYTES = 5 * MAX_BYTES
VOLUMES = ("scratch", "ntfs")
EVIDENCE_FILES = {"inventory.tsv", "scratch.xml", "ntfs.xml"}
POSITIVE_INTEGER = re.compile(r"[1-9][0-9]{0,19}")


def read_evidence(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 1024:
        raise ValueError(f"Invalid Windows nextest evidence file: {path.name}")
    with path.open("rb") as file:
        data = file.read(MAX_BYTES + 1)
    if not data or len(data) > MAX_BYTES:
        raise ValueError(f"Invalid Windows nextest evidence size: {path.name}")
    return data


def read_bundle(directory, run_id, sha, attempt, shard):
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 1024:
        raise ValueError("Invalid Windows nextest evidence directory")
    binding = json.loads(read_evidence(directory / "evidence.json"))
    if not isinstance(binding, dict) or binding.keys() != {"run_id", "sha", "attempt", "shard", "build_digest", "sha256"}:
        raise ValueError("Invalid Windows nextest evidence binding")
    if binding["run_id"] != run_id or binding["sha"] != sha:
        raise ValueError("Windows nextest evidence belongs to a different run or SHA")
    if binding["shard"] != shard:
        raise ValueError("Wrong or duplicate Windows nextest evidence shard")
    produced = binding["attempt"]
    if not isinstance(produced, str) or not POSITIVE_INTEGER.fullmatch(produced) or int(produced) > int(attempt):
        raise ValueError("Invalid Windows nextest evidence attempt")
    build_digest = binding["build_digest"]
    if not isinstance(build_digest, str) or not re.fullmatch(r"[a-f0-9]{64}", build_digest):
        raise ValueError("Invalid Windows nextest build proof digest")
    hashes = binding["sha256"]
    if not isinstance(hashes, dict) or hashes.keys() != EVIDENCE_FILES:
        raise ValueError("Invalid Windows nextest evidence digests")
    files = {}
    for name in sorted(EVIDENCE_FILES):
        data = read_evidence(directory / name)
        if hashlib.sha256(data).hexdigest() != hashes[name]:
            raise ValueError(f"Windows nextest evidence digest mismatch: {name}")
        files[name] = data
    return build_digest, files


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


def read_executed(data):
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


def verify(root, run_id, sha, attempt):
    if (not POSITIVE_INTEGER.fullmatch(run_id) or not re.fullmatch(r"[a-f0-9]{40}", sha)
            or not POSITIVE_INTEGER.fullmatch(attempt)):
        raise ValueError("Invalid current run identity")
    names = {shard: f"windows-nextest-{shard}" for shard in ("1", "2")}
    if {entry.name for entry in root.iterdir()} != set(names.values()):
        raise ValueError("Expected exactly one Windows nextest evidence artifact per shard")
    builds, bundles = set(), {}
    for shard, name in names.items():
        build, bundles[shard] = read_bundle(root / name, run_id, sha, attempt, shard)
        builds.add(build)
    if len(builds) != 1:
        raise ValueError("Windows nextest evidence belongs to different builds")
    first, second = (bundle["inventory.tsv"] for bundle in bundles.values())
    if first != second:
        raise ValueError("Windows nextest inventories differ between workers")
    assignments = read_assignments(first)
    executed = set()
    for shard, bundle in bundles.items():
        for volume in VOLUMES:
            expected = {test for test, assigned in assignments.items() if assigned == (shard, volume)}
            actual = read_executed(bundle[f"{volume}.xml"])
            if expected != actual or executed & actual:
                raise ValueError(f"Windows nextest execution differs from shard {shard}/2 {volume} inventory")
            executed.update(actual)
    if executed != set(assignments):
        raise ValueError("Windows nextest execution does not cover the full inventory")
    return len(executed)


def verify_archives(root, run_id, sha, attempt):
    names = ("windows-nextest-1", "windows-nextest-2")
    expected = EVIDENCE_FILES | {"evidence.json"}
    if {entry.name for entry in root.iterdir()} != {f"{name}.zip" for name in names}:
        raise ValueError("Expected exactly one Windows nextest ZIP per shard")
    with tempfile.TemporaryDirectory(dir=root) as temp:
        extracted = Path(temp)
        for name in names:
            archive_path = root / f"{name}.zip"
            info = archive_path.lstat()
            if (not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 1024
                    or not 0 < info.st_size <= MAX_ARCHIVE_BYTES):
                raise ValueError("Invalid Windows nextest ZIP size or file type")
            with ZipFile(archive_path) as archive:
                members = archive.infolist()
                # orig_filename retains the full name even when zipfile normalizes filename.
                if len(members) != len(expected) or {entry.orig_filename for entry in members} != expected:
                    raise ValueError("Unexpected or duplicate Windows nextest ZIP member")
                for entry in members:
                    if (entry.filename != entry.orig_filename or entry.is_dir()
                            or stat.S_ISDIR(entry.external_attr >> 16) or entry.external_attr & 0x10):
                        raise ValueError("Unexpected Windows nextest ZIP member name or directory")
                    if entry.compress_type not in (ZIP_STORED, ZIP_DEFLATED):
                        raise ValueError("Unsupported Windows nextest ZIP compression")
                    if not 0 < entry.file_size <= MAX_BYTES:
                        raise ValueError("Invalid Windows nextest ZIP member size")
                directory = extracted / name
                directory.mkdir()
                for entry in members:
                    with archive.open(entry) as member:
                        data = member.read(MAX_BYTES + 1)
                    if len(data) != entry.file_size:
                        raise ValueError("Invalid Windows nextest ZIP member length")
                    (directory / entry.orig_filename).write_bytes(data)
        return verify(extracted, run_id, sha, attempt)


if __name__ == "__main__":
    try:
        root, run_id, sha, attempt = sys.argv[1:]
        count = verify_archives(Path(root), run_id, sha, attempt)
        print(f"Verified both Windows nextest inventories and execution of {count} tests")
    except (OSError, RuntimeError, ValueError, BadZipFile, ET.ParseError) as error:
        sys.exit(f"Windows nextest coverage verification failed: {error}")
