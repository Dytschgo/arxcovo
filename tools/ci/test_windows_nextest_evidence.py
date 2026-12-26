import hashlib
import json
from pathlib import Path
import runpy
import struct
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET
import zlib
from zipfile import BadZipFile, ZIP_BZIP2, ZIP_DEFLATED, ZIP_LZMA, ZIP_STORED, ZipFile


verifier = runpy.run_path(str(Path(__file__).with_name("check-windows-nextest-evidence.py")))
verify = verifier["verify"]
verify_archives = verifier["verify_archives"]
SHARDS = tuple(str(shard) for shard in range(1, 9))
RUN_ID = "46863904730"
SHA = "a" * 40
BUILD_DIGEST = "b" * 64
INVENTORY = [
    row for shard in SHARDS for row in (
        ("arxd", f"portable_{shard}", shard, "scratch"),
        ("arxd", f"config::ntfs_{shard}", shard, "ntfs"),
    )
]


def seal(directory, **changes):
    path = directory / "evidence.json"
    binding = json.loads(path.read_bytes()) if path.exists() else {}
    binding.update(changes)
    binding["sha256"] = {
        name: hashlib.sha256((directory / name).read_bytes()).hexdigest()
        for name in ("inventory.tsv", "scratch.xml", "ntfs.xml")
    }
    path.write_text(json.dumps(binding), encoding="utf-8")


def artifact(root, shard, inventory):
    directory = root / f"windows-nextest-{shard}"
    directory.mkdir(exist_ok=True)
    manifest = "".join("\t".join(row) + "\n" for row in sorted(inventory)).encode()
    (directory / "inventory.tsv").write_bytes(manifest)
    for volume in ("scratch", "ntfs"):
        name, = [name for _, name, worker, kind in inventory if (worker, kind) == (shard, volume)]
        report = ET.Element("testsuites", tests="1", skipped="0", failures="0", errors="0")
        suite = ET.SubElement(report, "testsuite", name="arxd", tests="1")
        ET.SubElement(suite, "testcase", classname="arxd", name=name)
        ET.ElementTree(report).write(directory / f"{volume}.xml", encoding="utf-8", xml_declaration=True)
    seal(directory, run_id=RUN_ID, sha=SHA, attempt="1", shard=shard, build_digest=BUILD_DIGEST)
    return directory


class WindowsNextestEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.shards = [artifact(self.root, shard, INVENTORY) for shard in SHARDS]
        self.first, self.second, *_, self.last = self.shards

    def verify(self, attempt="1"):
        return verify(self.root, RUN_ID, SHA, attempt)

    def test_all_eight_workers_prove_exact_execution(self):
        self.assertEqual(self.verify(), 16)

    def test_mixed_attempts_from_the_same_run_and_sha_pass(self):
        seal(self.second, attempt="2")
        self.assertEqual(self.verify(attempt="2"), 16)
        with self.assertRaisesRegex(ValueError, "Invalid Windows nextest evidence attempt"):
            self.verify(attempt="1")

    def test_foreign_run_id_fails_closed(self):
        seal(self.second, run_id="99")
        with self.assertRaisesRegex(ValueError, "different run or SHA"):
            self.verify()

    def test_foreign_sha_fails_closed(self):
        seal(self.second, sha="b" * 40)
        with self.assertRaisesRegex(ValueError, "different run or SHA"):
            self.verify()

    def test_foreign_build_fails_closed(self):
        for directory in self.shards:
            with self.subTest(shard=directory.name):
                seal(directory, build_digest="c" * 64)
                with self.assertRaisesRegex(ValueError, "different build"):
                    self.verify()
                seal(directory, build_digest=BUILD_DIGEST)

    def test_duplicated_shard_fails_closed(self):
        seal(self.second, shard="1")
        with self.assertRaisesRegex(ValueError, "Wrong or duplicate"):
            self.verify()

    def test_missing_shard_fails_closed(self):
        with tempfile.TemporaryDirectory() as dest:
            for directory in self.shards:
                with self.subTest(shard=directory.name):
                    moved = directory.rename(Path(dest) / "moved-shard")
                    with self.assertRaisesRegex(ValueError, "exactly one"):
                        self.verify()
                    moved.rename(directory)

    def test_evidence_from_a_smaller_layout_cannot_pass_as_complete(self):
        # Workers that agree on a complete two- or four-shard inventory still lack artifacts.
        for count in (2, 4):
            with self.subTest(count=count), tempfile.TemporaryDirectory() as scratch:
                inventory = [row for row in INVENTORY if row[2] in SHARDS[:count]]
                for shard in SHARDS[:count]:
                    artifact(Path(scratch), shard, inventory)
                with self.assertRaisesRegex(ValueError, "exactly one"):
                    verify(Path(scratch), RUN_ID, SHA, "1")

    def test_unknown_shard_in_the_inventory_fails_closed(self):
        for directory in self.shards:
            path = directory / "inventory.tsv"
            path.write_bytes(path.read_bytes() + b"arxd\tstray\t9\tscratch\n")
            seal(directory)
        with self.assertRaisesRegex(ValueError, "Invalid or duplicate"):
            self.verify()

    def test_an_assigned_test_no_worker_ran_fails_closed(self):
        for shard in SHARDS:
            with self.subTest(shard=shard):
                for directory in self.shards:
                    artifact(self.root, directory.name.rpartition("-")[2], INVENTORY)
                    path = directory / "inventory.tsv"
                    path.write_bytes(path.read_bytes() + f"arxd\tunrun\t{shard}\tntfs\n".encode())
                    seal(directory)
                with self.assertRaisesRegex(ValueError, f"execution differs from shard {shard}/8 ntfs"):
                    self.verify()

    def test_a_test_run_by_two_workers_fails_closed(self):
        (self.last / "scratch.xml").write_bytes((self.first / "scratch.xml").read_bytes())
        seal(self.last)
        with self.assertRaisesRegex(ValueError, "execution differs from shard 8/8 scratch"):
            self.verify()

    def test_extra_artifact_fails_closed(self):
        (self.root / "windows-nextest-1-copy").mkdir()
        with self.assertRaisesRegex(ValueError, "exactly one"):
            self.verify()

    def test_equal_slice_counts_cannot_hide_cross_worker_inventory_divergence(self):
        for shard in SHARDS:
            with self.subTest(shard=shard):
                changed = [
                    ("arxd", "config::ntfs_other", shard, "ntfs") if row[2:] == (shard, "ntfs") else row
                    for row in INVENTORY
                ]
                artifact(self.root, shard, changed)
                with self.assertRaisesRegex(ValueError, "inventories differ between workers"):
                    self.verify()
                artifact(self.root, shard, INVENTORY)

    def test_missing_manifest_fails_closed(self):
        (self.second / "inventory.tsv").unlink()
        with self.assertRaises(FileNotFoundError):
            self.verify()

    def test_digest_mismatch_fails_closed(self):
        (self.second / "inventory.tsv").write_bytes(b"corrupt")
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            self.verify()

    def test_matching_manifests_cannot_cover_up_a_missing_execution_report(self):
        (self.second / "ntfs.xml").unlink()
        with self.assertRaises(FileNotFoundError):
            self.verify()

    def test_an_unsealed_receipt_from_another_run_fails(self):
        path = self.second / "ntfs.xml"
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "digest mismatch: ntfs.xml"):
            self.verify()

    def test_executing_the_full_union_under_wrong_partitions_fails(self):
        first = self.first / "ntfs.xml"
        second = self.second / "ntfs.xml"
        left, right = first.read_bytes(), second.read_bytes()
        first.write_bytes(right)
        second.write_bytes(left)
        seal(self.first)
        seal(self.second)
        with self.assertRaisesRegex(ValueError, "execution differs from shard 1/8 ntfs"):
            self.verify()

    def test_a_report_with_a_skipped_case_cannot_supply_execution_evidence(self):
        path = self.second / "ntfs.xml"
        report = ET.parse(path)
        ET.SubElement(report.find(".//testcase"), "skipped")
        report.write(path)
        seal(self.second)
        with self.assertRaisesRegex(ValueError, "unsuccessful"):
            self.verify()


class WindowsNextestZipTests(unittest.TestCase):
    def setUp(self):
        scratch = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.archives = scratch / "downloads"
        self.archives.mkdir()
        for shard in SHARDS:
            source = artifact(scratch, shard, INVENTORY)
            self.write_archive(source, ZIP_STORED)
        self.first_zip = self.archives / "windows-nextest-1.zip"

    def write_archive(self, source, compression):
        with ZipFile(self.archives / f"{source.name}.zip", "w", compression=compression) as archive:
            for file in source.iterdir():
                archive.write(file, file.name)

    def verify(self):
        return verify_archives(self.archives, RUN_ID, SHA, "1")

    def test_stored_archives_pass(self):
        self.assertEqual(self.verify(), 16)

    def test_deflated_archives_pass(self):
        for shard in SHARDS:
            self.write_archive(self.archives.parent / f"windows-nextest-{shard}", ZIP_DEFLATED)
        self.assertEqual(self.verify(), 16)

    def assert_rejected_before_open(self, reason):
        with patch.object(ZipFile, "open", side_effect=AssertionError("opened rejected archive member")):
            with self.assertRaisesRegex(ValueError, reason):
                self.verify()

    def test_nul_suffixed_original_name_fails_closed(self):
        self.first_zip.write_bytes(pack_zip([{"name": b"inventory.tsv\x00", "data": b"one"}]))
        with self.assertRaisesRegex(ValueError, "member path"):
            self.verify()

    def test_extra_member_fails_closed(self):
        with ZipFile(self.first_zip, "a") as archive:
            archive.writestr("extra.txt", b"x")
        self.assert_rejected_before_open("Unexpected or duplicate")

    def test_duplicate_member_fails_closed(self):
        with ZipFile(self.first_zip, "a") as archive, self.assertWarnsRegex(UserWarning, "Duplicate name"):
            archive.writestr("scratch.xml", b"x")
        self.assert_rejected_before_open("Unexpected or duplicate")

    def test_directory_attributes_fail_closed(self):
        for attributes in (0x10, 0o040755 << 16):
            with self.subTest(attributes=attributes):
                self.first_zip.write_bytes(pack_zip([{
                    "name": b"evidence.json", "data": b"one", "external_attr": attributes,
                }]))
                with self.assertRaisesRegex(ValueError, "directory"):
                    self.verify()

    def test_unsupported_compression_fails_closed(self):
        for method in (ZIP_BZIP2, ZIP_LZMA):
            with self.subTest(method=method):
                self.write_archive(self.archives.parent / "windows-nextest-1", method)
                self.assert_rejected_before_open("Unsupported Windows nextest ZIP compression")

    def test_missing_download_fails_closed(self):
        (self.archives / "windows-nextest-8.zip").unlink()
        with self.assertRaisesRegex(ValueError, "exactly one"):
            self.verify()

    def test_invalid_zip_fails_closed(self):
        (self.archives / "windows-nextest-2.zip").write_bytes(b"truncated ZIP")
        with self.assertRaises(BadZipFile):
            self.verify()

    def test_zip_member_with_a_path_fails_closed(self):
        with ZipFile(self.archives / "windows-nextest-2.zip", "a") as archive:
            archive.writestr("../inventory.tsv", b"unexpected")
        with self.assertRaisesRegex(ValueError, "member path"):
            self.verify()

    def test_oversized_member_fails_closed(self):
        with ZipFile(self.first_zip, "w") as archive:
            for name in ("evidence.json", "inventory.tsv", "scratch.xml", "ntfs.xml"):
                archive.writestr(name, b"x" * (verifier["MAX_BYTES"] + 1) if name == "inventory.tsv" else b"x")
        self.assert_rejected_before_open("member size")


def raw_deflate(data):
    compressor = zlib.compressobj(level=6, wbits=-15)
    return compressor.compress(data) + compressor.flush()


def pack_zip(members, trailing=b""):
    """Build a deterministic ZIP. Header fields default to a consistent stored or raw-deflate entry."""
    local = bytearray()
    central = bytearray()
    for member in members:
        name = member["name"]
        data = member["data"]
        method = member.get("method", ZIP_STORED)
        flags = member.get("flags", 0)
        extra = member.get("extra", b"")
        payload = member.get("payload")
        if payload is None:
            payload = data if method == ZIP_STORED else raw_deflate(data)
        crc = member.get("crc", zlib.crc32(data) & 0xFFFFFFFF)
        comp_size = member.get("comp_size", len(payload))
        uncomp_size = member.get("uncomp_size", len(data))
        lfh_name = member.get("lfh_name", name)
        cd_name = member.get("cd_name", name)
        lfh_flags = member.get("lfh_flags", flags)
        cd_flags = member.get("cd_flags", flags)
        lfh_method = member.get("lfh_method", method)
        cd_method = member.get("cd_method", method)
        lfh_extra = member.get("lfh_extra", extra)
        cd_extra = member.get("cd_extra", extra)
        comment = member.get("comment", b"")
        external_attr = member.get("external_attr", 0)
        use_descriptor = member.get("descriptor", bool(flags & 0x8 or lfh_flags & 0x8 or cd_flags & 0x8))
        lfh_crc = member.get("lfh_crc", 0 if use_descriptor else crc)
        lfh_comp = member.get("lfh_comp_size", 0 if use_descriptor else comp_size)
        lfh_uncomp = member.get("lfh_uncomp_size", 0 if use_descriptor else uncomp_size)
        cd_crc = member.get("cd_crc", crc)
        cd_comp = member.get("cd_comp_size", comp_size)
        cd_uncomp = member.get("cd_uncomp_size", uncomp_size)
        offset = member.get("local_offset", len(local))
        local += struct.pack(
            "<4sHHHHHIIIHH",
            b"PK\x03\x04", 20, lfh_flags, lfh_method, 0, 0,
            lfh_crc, lfh_comp, lfh_uncomp, len(lfh_name), len(lfh_extra),
        )
        local += lfh_name + lfh_extra + payload
        if use_descriptor and not member.get("omit_descriptor"):
            desc_crc = member.get("desc_crc", cd_crc)
            desc_comp = member.get("desc_comp_size", cd_comp)
            desc_uncomp = member.get("desc_uncomp_size", cd_uncomp)
            if member.get("descriptor_signed", True):
                local += struct.pack("<4sIII", b"PK\x07\x08", desc_crc, desc_comp, desc_uncomp)
            else:
                local += struct.pack("<III", desc_crc, desc_comp, desc_uncomp)
        central += struct.pack(
            "<4sHHHHHHIIIHHHHHII",
            b"PK\x01\x02", 20, 20, cd_flags, cd_method, 0, 0,
            cd_crc, cd_comp, cd_uncomp, len(cd_name), len(cd_extra), len(comment),
            0, 0, external_attr, offset,
        )
        central += cd_name + cd_extra + comment
    eocd = struct.pack(
        "<4sHHHHIIH", b"PK\x05\x06", 0, 0, len(members), len(members), len(central), len(local), 0,
    )
    return bytes(local + central + eocd) + trailing


class WindowsNextestZipHardeningTests(unittest.TestCase):
    setUp = WindowsNextestZipTests.setUp
    write_archive = WindowsNextestZipTests.write_archive
    verify = WindowsNextestZipTests.verify
    assert_rejected_before_open = WindowsNextestZipTests.assert_rejected_before_open

    # upload-artifact's archiver records a Unix file mode and the DOS archive bit.
    UNIX_FILE = (0o100644 << 16) | 0x20

    def install(self, blob, shard="1"):
        (self.archives / f"windows-nextest-{shard}.zip").write_bytes(blob)

    def evidence_members(self, shard, **options):
        source = self.archives.parent / f"windows-nextest-{shard}"
        return [
            {"name": path.name.encode("ascii"), "data": path.read_bytes(), **options}
            for path in sorted(source.iterdir(), key=lambda item: item.name)
        ]

    def install_evidence(self, **options):
        for shard in SHARDS:
            self.install(pack_zip(self.evidence_members(shard, **options)), shard)

    def test_actions_data_descriptor_deflate_passes(self):
        # actions/upload-artifact streams DEFLATE entries: bit 3 set, sizes live in a signed descriptor.
        for flags, signed, attr in (
            (0x0008, True, self.UNIX_FILE),
            (0x0008, False, 0),
            (0x0808, True, self.UNIX_FILE),
            (0x000A, True, 0),
        ):
            with self.subTest(flags=flags, signed=signed):
                self.install_evidence(
                    method=ZIP_DEFLATED, flags=flags, descriptor_signed=signed, external_attr=attr,
                )
                self.assertEqual(self.verify(), 16)

    def test_deflate_level_flag_without_descriptor_passes(self):
        self.install_evidence(method=ZIP_DEFLATED, flags=0x0002)
        self.assertEqual(self.verify(), 16)

    def test_unterminated_deflate_stream_fails_closed(self):
        data = b"windows-nextest-evidence"
        payload = raw_deflate(data)[:-1]
        self.install(pack_zip([{
            "name": b"evidence.json", "data": data, "method": ZIP_DEFLATED, "payload": payload,
        }]))
        with self.assertRaisesRegex(ValueError, "DEFLATE"):
            self.verify()

    def test_deflate_bytes_after_eof_fail_closed(self):
        data = b"windows-nextest-evidence"
        payload = raw_deflate(data) + b"\x00\x00"
        self.install(pack_zip([{
            "name": b"evidence.json", "data": data, "method": ZIP_DEFLATED, "payload": payload,
        }]))
        with self.assertRaisesRegex(ValueError, "DEFLATE"):
            self.verify()

    def test_central_and_local_metadata_mismatches_fail_closed(self):
        data = b"evidence-bytes"
        cases = (
            {"lfh_name": b"evidencf.json"},
            {"lfh_method": ZIP_STORED, "cd_method": ZIP_DEFLATED, "method": ZIP_STORED},
            {"lfh_flags": 0, "cd_flags": 0x0800, "flags": 0},
            {"cd_crc": (zlib.crc32(data) ^ 1) & 0xFFFFFFFF},
            {"crc": (zlib.crc32(data) ^ 1) & 0xFFFFFFFF},
            {"cd_uncomp_size": len(data) + 1},
            {"flags": 0x0008, "method": ZIP_DEFLATED, "desc_crc": 1},
            {"flags": 0x0008, "method": ZIP_STORED, "lfh_crc": 1, "lfh_comp_size": 1, "lfh_uncomp_size": 1},
        )
        for overrides in cases:
            with self.subTest(overrides=sorted(overrides)):
                member = {"name": b"evidence.json", "data": data, "method": ZIP_STORED}
                member.update(overrides)
                self.install(pack_zip([member]))
                with self.assertRaisesRegex(ValueError, "metadata mismatch"):
                    self.verify()

    def test_case_alias_fails_closed(self):
        self.install(pack_zip([
            {"name": b"evidence.json", "data": b"one"},
            {"name": b"EVIDENCE.JSON", "data": b"two"},
        ]))
        with self.assertRaisesRegex(ValueError, "name alias"):
            self.verify()

    def test_unicode_normalization_alias_fails_closed(self):
        nfc = "caf\u00e9.json".encode("utf-8")
        nfd = "cafe\u0301.json".encode("utf-8")
        self.install(pack_zip([
            {"name": nfc, "data": b"one", "flags": 0x0800},
            {"name": nfd, "data": b"two", "flags": 0x0800},
        ]))
        with self.assertRaisesRegex(ValueError, "name alias"):
            self.verify()

    def test_invalid_filename_encodings_fail_closed(self):
        for flags, name in ((0x0800, b"\xff.json"), (0, b"\xff.json"), (0x0800, b"\xc0\x80.json")):
            with self.subTest(flags=flags, name=name):
                self.install(pack_zip([{"name": name, "data": b"one", "flags": flags}]))
                with self.assertRaisesRegex(ValueError, "member encoding"):
                    self.verify()

    def test_encryption_flags_fail_closed(self):
        cases = (
            {"flags": 0x0001},
            {"flags": 0x0040},
            {"lfh_flags": 0x0001, "cd_flags": 0},
            {"lfh_flags": 0, "cd_flags": 0x0040},
            {"lfh_flags": 0x0040, "cd_flags": 0x0008, "flags": 0},
            {"flags": 0x0009, "method": ZIP_DEFLATED},
            {"flags": 1 << 13},
            {"lfh_flags": 0, "cd_flags": 1 << 13, "flags": 0},
        )
        for overrides in cases:
            with self.subTest(overrides=sorted(overrides)):
                member = {"name": b"evidence.json", "data": b"secret", "method": ZIP_STORED}
                member.update(overrides)
                self.install(pack_zip([member]))
                with self.assertRaisesRegex(ValueError, "Encrypted"):
                    self.verify()

    def test_zip64_records_fail_closed(self):
        member = {"name": b"evidence.json", "data": b"tiny"}
        short_extra = struct.pack("<HH", 0x0001, 4) + b"\x00\x04"
        sentinel = dict(member)
        sentinel["cd_uncomp_size"] = 0xFFFFFFFF
        locator = struct.pack("<4sIQI", b"PK\x06\x07", 0, 0xFFFFFFFFFFFFFFFF, 99)
        cases = (
            ("extra", pack_zip([dict(member, extra=short_extra)])),
            ("sentinel", pack_zip([sentinel])),
            ("locator", pack_zip([member])[:-22] + locator + pack_zip([member])[-22:]),
        )
        for label, blob in cases:
            with self.subTest(label=label):
                self.install(blob)
                with self.assertRaisesRegex(ValueError, "ZIP64"):
                    self.verify()

    def test_truncated_trailers_and_payloads_fail_closed(self):
        member = {"name": b"evidence.json", "data": b"hello-evidence"}
        intact = pack_zip([member])
        truncated_extra = struct.pack("<HH", 0x5455, 20) + b"\x00\x00"
        cases = {
            "eocd": b"PK\x05\x06" + b"\x00" * 10,
            "chopped": intact[:-1],
            "trailing": intact + b"TRAIL",
            "central": intact[:-22] + struct.pack(
                "<4sHHHHIIH", b"PK\x05\x06", 0, 0, 1, 1, 5, intact.index(b"PK\x01\x02"), 0,
            ),
            "local": pack_zip([dict(member, local_offset=5000)]),
            "payload": pack_zip([dict(member, comp_size=len(member["data"]) + 30)]),
            "extra": pack_zip([dict(member, extra=truncated_extra)]),
        }
        expectations = {
            "eocd": (BadZipFile, "truncated"),
            "chopped": (BadZipFile, "truncated"),
            "trailing": (ValueError, "trailing"),
            "central": (ValueError, "truncated"),
            "local": (ValueError, "truncated"),
            "payload": (ValueError, "truncated"),
            "extra": (ValueError, "truncated"),
        }
        for label, blob in cases.items():
            error, text = expectations[label]
            with self.subTest(label=label):
                self.install(blob)
                with self.assertRaisesRegex(error, text):
                    self.verify()

    def test_unsafe_member_names_fail_closed(self):
        for name in (b"evidence.json\x00", b"nested\\evidence.json", b"C:evidence.json", b"/evidence.json", b"../evidence.json"):
            with self.subTest(name=name):
                self.install(pack_zip([{"name": name, "data": b"one"}]))
                with self.assertRaisesRegex(ValueError, "member path"):
                    self.verify()

    def test_overlapping_local_offsets_fail_closed(self):
        payload = b"abcdef"
        self.install(pack_zip([
            {"name": b"evidence.json", "data": payload},
            {"name": b"evidence.json", "data": payload, "local_offset": 0},
        ]))
        with self.assertRaisesRegex(ValueError, "offsets overlap"):
            self.verify()

    def test_directory_attributes_in_the_central_directory_fail_closed(self):
        for attributes in (0x10, 0o040755 << 16):
            with self.subTest(attributes=attributes):
                self.install(pack_zip([{
                    "name": b"evidence.json", "data": b"one", "external_attr": attributes,
                }]))
                self.assert_rejected_before_open("directory")

    def test_reserved_general_purpose_bit_fails_closed(self):
        self.install(pack_zip([{"name": b"evidence.json", "data": b"one", "flags": 0x0010}]))
        with self.assertRaisesRegex(ValueError, "Unsupported Windows nextest ZIP flag"):
            self.verify()

    def test_eocd_comment_smuggling_fails_closed(self):
        inner_members = []
        for spec in self.evidence_members("1"):
            raw = spec["data"]
            inner_members.append({
                "name": spec["name"],
                "data": raw,
                "method": ZIP_DEFLATED,
                "payload": raw_deflate(raw) + b"SMUGGLED_GARBAGE_AFTER_DEFLATE_EOF",
                "lfh_flags": 0x0010,
                "cd_flags": 0,
                "flags": 0,
            })
        comment = pack_zip(inner_members) + b"X"
        decoy = pack_zip([{"name": b"decoy.txt", "data": b"clean"}])
        eocd = bytearray(decoy[-22:])
        eocd[20:22] = struct.pack("<H", len(comment))
        self.install(decoy[:-22] + bytes(eocd) + comment)
        with self.assertRaisesRegex(ValueError, "comment"):
            self.verify()

    def test_deflate_zip_bomb_fails_closed_without_expanding(self):
        declared = b"\x00" * 1024
        payload = raw_deflate(b"\x00" * (16 * 1024 * 1024 + 1))
        self.install(pack_zip([{
            "name": b"evidence.json",
            "data": declared,
            "method": ZIP_DEFLATED,
            "payload": payload,
            "uncomp_size": len(declared),
            "crc": zlib.crc32(declared) & 0xFFFFFFFF,
        }]))
        with self.assertRaisesRegex(ValueError, "DEFLATE"):
            self.verify()

    def test_crc_ffffffff_is_not_zip64(self):
        payload = b"\xff\xff\xff\xff"
        self.assertEqual(zlib.crc32(payload) & 0xFFFFFFFF, 0xFFFFFFFF)
        for method in (ZIP_STORED, ZIP_DEFLATED):
            with self.subTest(method=method):
                files = verifier["validate_zip"](pack_zip([{
                    "name": b"evidence.json", "data": payload, "method": method,
                }]))
                self.assertEqual(files, {"evidence.json": payload})

    def test_entry_count_and_decompressed_total_are_bounded(self):
        tiny = [{"name": f"file-{index}.txt".encode("ascii"), "data": b"x"} for index in range(verifier["MAX_ENTRIES"] + 1)]
        self.install(pack_zip(tiny))
        with self.assertRaisesRegex(ValueError, "Unexpected or duplicate"):
            self.verify()
        chunk = b"\x00" * verifier["MAX_BYTES"]
        compressed = raw_deflate(chunk)
        full = [{
            "name": f"part-{index}.bin".encode("ascii"),
            "data": chunk,
            "method": ZIP_DEFLATED,
            "payload": compressed,
        } for index in range(verifier["MAX_ARCHIVE_BYTES"] // verifier["MAX_BYTES"])]
        full.append({"name": b"tail.txt", "data": b"x"})
        self.install(pack_zip(full))
        with self.assertRaisesRegex(ValueError, "member size"):
            self.verify()
