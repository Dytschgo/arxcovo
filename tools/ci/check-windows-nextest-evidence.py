"""Verify the Windows nextest manifests and completed test receipts."""
import hashlib
import json
from pathlib import Path
import re
import stat
import struct
import sys
import tempfile
import unicodedata
import xml.etree.ElementTree as ET
import zlib
from zipfile import BadZipFile, ZIP_DEFLATED, ZIP_STORED, ZipFile


MAX_BYTES = 4 * 1024 * 1024
MAX_ARCHIVE_BYTES = 5 * MAX_BYTES
MAX_NAME_BYTES = 1024
MAX_EXTRA_BYTES = 4096
VOLUMES = ("scratch", "ntfs")
EVIDENCE_FILES = {"inventory.tsv", "scratch.xml", "ntfs.xml"}
POSITIVE_INTEGER = re.compile(r"[1-9][0-9]{0,19}")
LFH_SIG = b"PK\x03\x04"
CD_SIG = b"PK\x01\x02"
EOCD_SIG = b"PK\x05\x06"
DD_SIG = b"PK\x07\x08"
ZIP64_LOC_SIG = b"PK\x06\x07"
ZIP64_EOCD_SIG = b"PK\x06\x06"
ZIP64_EXTRA_ID = 0x0001
ZIP64_SENTINEL = 0xFFFFFFFF
ZIP64_COUNT = 0xFFFF
FLAG_ENCRYPTED = 1 << 0
FLAG_DEFLATE_OPTION = (1 << 1) | (1 << 2)
FLAG_DATA_DESCRIPTOR = 1 << 3
FLAG_STRONG_ENCRYPTION = 1 << 6
FLAG_UTF8 = 1 << 11
ENCRYPTION_FLAGS = FLAG_ENCRYPTED | FLAG_STRONG_ENCRYPTION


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


def need(data, offset, size, label):
    if size < 0 or offset < 0 or offset > len(data) or size > len(data) - offset:
        raise ValueError(f"truncated Windows nextest ZIP {label}")
    return offset + size


def locate_eocd(data):
    if len(data) < 22:
        raise BadZipFile("truncated Windows nextest ZIP end of central directory")
    limit = min(len(data) - 22, 65535)
    for comment_len in range(limit + 1):
        start = len(data) - 22 - comment_len
        if data[start:start + 4] != EOCD_SIG:
            continue
        declared, = struct.unpack_from("<H", data, start + 20)
        if declared == comment_len:
            return start
    search_from = max(0, len(data) - 22 - 65535)
    for start in range(len(data) - 22, search_from - 1, -1):
        if data[start:start + 4] != EOCD_SIG or start + 22 > len(data):
            continue
        declared, = struct.unpack_from("<H", data, start + 20)
        if start + 22 + declared < len(data):
            raise ValueError("trailing Windows nextest ZIP bytes")
    raise BadZipFile("truncated Windows nextest ZIP end of central directory")


def parse_extra(extra):
    offset = 0
    while offset < len(extra):
        if len(extra) - offset < 4:
            raise ValueError("truncated Windows nextest ZIP extra field")
        field_id, size = struct.unpack_from("<HH", extra, offset)
        if field_id == ZIP64_EXTRA_ID:
            raise ValueError("Unsupported ZIP64 Windows nextest ZIP")
        offset += 4
        if size > len(extra) - offset:
            raise ValueError("truncated Windows nextest ZIP extra field")
        offset += size


def decode_member_name(name_bytes, flags):
    if len(name_bytes) > MAX_NAME_BYTES or b"\x00" in name_bytes:
        raise ValueError("Invalid Windows nextest ZIP member path")
    if flags & FLAG_UTF8:
        try:
            name = name_bytes.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("Invalid Windows nextest ZIP member encoding") from None
    elif any(byte >= 0x80 for byte in name_bytes):
        raise ValueError("Invalid Windows nextest ZIP member encoding")
    else:
        name = name_bytes.decode("ascii")
    if (not name or any(ord(char) < 32 or ord(char) == 127 for char in name)
            or "\\" in name or "/" in name or ":" in name or name in (".", "..")):
        raise ValueError("Invalid Windows nextest ZIP member path")
    return name


def alias_key(name):
    return unicodedata.normalize("NFC", name.casefold())


def descriptor_length(data, offset, crc, comp_size, uncomp_size, limit):
    if offset + 16 <= limit and data[offset:offset + 4] == DD_SIG:
        got = struct.unpack_from("<III", data, offset + 4)
        if got == (crc, comp_size, uncomp_size):
            return 16
    if offset + 12 <= limit and struct.unpack_from("<III", data, offset) == (crc, comp_size, uncomp_size):
        return 12
    raise ValueError("Windows nextest ZIP metadata mismatch")


def inflate_member(payload, size):
    decompressor = zlib.decompressobj(wbits=-15)
    try:
        output = decompressor.decompress(payload, MAX_BYTES + 1)
        output += decompressor.flush()
    except zlib.error:
        raise ValueError("Windows nextest ZIP DEFLATE stream did not terminate") from None
    if not decompressor.eof or decompressor.unused_data or decompressor.unconsumed_tail:
        raise ValueError("Windows nextest ZIP DEFLATE stream did not terminate")
    if len(output) != size or len(output) > MAX_BYTES:
        raise ValueError("Invalid Windows nextest ZIP member length")
    return output


def read_archive_bytes(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 1024
            or not 0 < info.st_size <= MAX_ARCHIVE_BYTES):
        raise ValueError("Invalid Windows nextest ZIP size or file type")
    with path.open("rb") as handle:
        data = handle.read(MAX_ARCHIVE_BYTES + 1)
    if len(data) != info.st_size:
        raise ValueError("Invalid Windows nextest ZIP size or file type")
    return data


def validate_zip(data):
    """Reject malformed, aliased, encrypted, or non-terminating evidence ZIPs."""
    eocd_start = locate_eocd(data)
    (
        _signature, disk, cd_disk, disk_entries, total_entries, cd_size, cd_offset, _comment_len,
    ) = struct.unpack_from("<4sHHHHIIH", data, eocd_start)
    if (disk == ZIP64_COUNT or cd_disk == ZIP64_COUNT or disk_entries == ZIP64_COUNT
            or total_entries == ZIP64_COUNT or cd_size == ZIP64_SENTINEL or cd_offset == ZIP64_SENTINEL):
        raise ValueError("Unsupported ZIP64 Windows nextest ZIP")
    if disk != 0 or cd_disk != 0 or disk_entries != total_entries or total_entries == 0:
        raise ValueError("Windows nextest ZIP metadata mismatch")
    cd_end = cd_offset + cd_size
    if cd_end != eocd_start:
        gap_start = cd_end if 0 <= cd_end < eocd_start else eocd_start
        gap = data[gap_start:eocd_start]
        if gap.startswith(ZIP64_LOC_SIG) or gap.startswith(ZIP64_EOCD_SIG):
            raise ValueError("Unsupported ZIP64 Windows nextest ZIP")
        raise ValueError("truncated Windows nextest ZIP central directory")
    need(data, cd_offset, cd_size, "central directory")
    offset = cd_offset
    members = []
    spans = []
    for _entry in range(total_entries):
        if offset + 46 > cd_end or data[offset:offset + 4] != CD_SIG:
            raise ValueError("truncated Windows nextest ZIP central directory")
        (
            _cd_sig, _made, _need, cd_flags, cd_method, _time, _date, cd_crc, cd_comp, cd_uncomp,
            name_len, extra_len, comment_len, disk_start, _internal, external_attr, local_offset,
        ) = struct.unpack_from("<4sHHHHHHIIIHHHHHII", data, offset)
        offset += 46
        name_end = need(data, offset, name_len, "central directory name")
        extra_end = need(data, name_end, extra_len, "central directory extra field")
        comment_end = need(data, extra_end, comment_len, "central directory comment")
        if comment_end > cd_end or name_len > MAX_NAME_BYTES or extra_len > MAX_EXTRA_BYTES:
            raise ValueError("truncated Windows nextest ZIP central directory")
        cd_name = data[offset:name_end]
        cd_extra = data[name_end:extra_end]
        offset = comment_end
        if disk_start == ZIP64_COUNT or local_offset == ZIP64_SENTINEL or cd_comp == ZIP64_SENTINEL or cd_uncomp == ZIP64_SENTINEL:
            raise ValueError("Unsupported ZIP64 Windows nextest ZIP")
        if disk_start != 0:
            raise ValueError("Windows nextest ZIP metadata mismatch")
        if local_offset > cd_offset or local_offset + 30 > cd_offset:
            raise ValueError("truncated Windows nextest ZIP local header")
        if data[local_offset:local_offset + 4] != LFH_SIG:
            raise ValueError("Windows nextest ZIP metadata mismatch")
        (
            _lfh_sig, _lfh_need, lfh_flags, lfh_method, _lfh_time, _lfh_date, lfh_crc, lfh_comp, lfh_uncomp,
            lfh_name_len, lfh_extra_len,
        ) = struct.unpack_from("<4sHHHHHIIIHH", data, local_offset)
        lfh_name_end = need(data, local_offset + 30, lfh_name_len, "local header name")
        data_start = need(data, lfh_name_end, lfh_extra_len, "local header extra field")
        if lfh_name_len > MAX_NAME_BYTES or lfh_extra_len > MAX_EXTRA_BYTES or data_start > cd_offset:
            raise ValueError("truncated Windows nextest ZIP local header")
        lfh_name = data[local_offset + 30:lfh_name_end]
        lfh_extra = data[lfh_name_end:data_start]
        if (lfh_flags | cd_flags) & ENCRYPTION_FLAGS:
            raise ValueError("Encrypted Windows nextest ZIP member")
        if lfh_method != cd_method:
            raise ValueError("Windows nextest ZIP metadata mismatch")
        if cd_method not in (ZIP_STORED, ZIP_DEFLATED):
            raise ValueError("Unsupported Windows nextest ZIP compression")
        if lfh_flags != cd_flags:
            raise ValueError("Windows nextest ZIP metadata mismatch")
        allowed_flags = FLAG_DATA_DESCRIPTOR | FLAG_UTF8
        if cd_method == ZIP_DEFLATED:
            allowed_flags |= FLAG_DEFLATE_OPTION
        if cd_flags & ~allowed_flags:
            raise ValueError("Unsupported Windows nextest ZIP flag")
        if lfh_name != cd_name:
            raise ValueError("Windows nextest ZIP metadata mismatch")
        parse_extra(cd_extra)
        parse_extra(lfh_extra)
        name = decode_member_name(cd_name, cd_flags)
        if stat.S_ISDIR(external_attr >> 16) or external_attr & 0x10:
            raise ValueError("Unexpected Windows nextest ZIP member name or directory")
        if lfh_crc == ZIP64_SENTINEL or lfh_comp == ZIP64_SENTINEL or lfh_uncomp == ZIP64_SENTINEL:
            raise ValueError("Unsupported ZIP64 Windows nextest ZIP")
        if not 0 < cd_uncomp <= MAX_BYTES or not 0 < cd_comp <= MAX_ARCHIVE_BYTES:
            raise ValueError("Invalid Windows nextest ZIP member size")
        if cd_flags & FLAG_DATA_DESCRIPTOR:
            if any(value not in (0, real) for value, real in (
                (lfh_crc, cd_crc), (lfh_comp, cd_comp), (lfh_uncomp, cd_uncomp),
            )):
                raise ValueError("Windows nextest ZIP metadata mismatch")
            payload_end = need(data, data_start, cd_comp, "compressed data")
            if payload_end > cd_offset:
                raise ValueError("truncated Windows nextest ZIP compressed data")
            if payload_end + 12 > cd_offset:
                raise ValueError("truncated Windows nextest ZIP data descriptor")
            desc_len = descriptor_length(data, payload_end, cd_crc, cd_comp, cd_uncomp, cd_offset)
        else:
            if (lfh_crc, lfh_comp, lfh_uncomp) != (cd_crc, cd_comp, cd_uncomp):
                raise ValueError("Windows nextest ZIP metadata mismatch")
            payload_end = need(data, data_start, cd_comp, "compressed data")
            if payload_end > cd_offset:
                raise ValueError("truncated Windows nextest ZIP compressed data")
            desc_len = 0
        if payload_end + desc_len > cd_offset:
            raise ValueError("truncated Windows nextest ZIP data descriptor")
        payload = data[data_start:payload_end]
        if cd_method == ZIP_STORED:
            if cd_comp != cd_uncomp:
                raise ValueError("Windows nextest ZIP metadata mismatch")
            output = payload
        else:
            output = inflate_member(payload, cd_uncomp)
        if zlib.crc32(output) & 0xFFFFFFFF != cd_crc:
            raise ValueError("Windows nextest ZIP metadata mismatch")
        members.append((cd_name, name))
        spans.append((local_offset, payload_end + desc_len))
    if offset != cd_end:
        raise ValueError("truncated Windows nextest ZIP central directory")
    cursor = 0
    for start, finish in sorted(spans):
        if start < cursor:
            raise ValueError("Windows nextest ZIP offsets overlap")
        if start != cursor:
            raise ValueError("Windows nextest ZIP metadata mismatch")
        cursor = finish
    if cursor != cd_offset:
        raise ValueError("Windows nextest ZIP metadata mismatch")
    seen_exact = set()
    seen_alias = set()
    for name_bytes, name in members:
        if name_bytes in seen_exact:
            raise ValueError("Unexpected or duplicate Windows nextest ZIP member")
        key = alias_key(name)
        if key in seen_alias:
            raise ValueError("Windows nextest ZIP member name alias")
        seen_exact.add(name_bytes)
        seen_alias.add(key)


def verify_archives(root, run_id, sha, attempt):
    names = ("windows-nextest-1", "windows-nextest-2")
    expected = EVIDENCE_FILES | {"evidence.json"}
    if {entry.name for entry in root.iterdir()} != {f"{name}.zip" for name in names}:
        raise ValueError("Expected exactly one Windows nextest ZIP per shard")
    with tempfile.TemporaryDirectory(dir=root) as temp:
        extracted = Path(temp)
        for name in names:
            archive_path = root / f"{name}.zip"
            validate_zip(read_archive_bytes(archive_path))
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
