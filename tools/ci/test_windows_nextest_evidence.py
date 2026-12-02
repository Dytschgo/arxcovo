import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET
from zipfile import BadZipFile, ZIP_BZIP2, ZIP_DEFLATED, ZIP_LZMA, ZIP_STORED, ZipFile, ZipInfo


verifier = runpy.run_path(str(Path(__file__).with_name("check-windows-nextest-evidence.py")))
verify = verifier["verify"]
verify_archives = verifier["verify_archives"]
RUN_ID = "46863904730"
SHA = "a" * 40
INVENTORY = [
    ("arxd", "portable_1", "1", "scratch"),
    ("arxd", "portable_2", "2", "scratch"),
    ("arxd", "config::ntfs_1", "1", "ntfs"),
    ("arxd", "config::ntfs_2", "2", "ntfs"),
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
    seal(directory, run_id=RUN_ID, sha=SHA, attempt="1", shard=shard)
    return directory


class WindowsNextestEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.first = artifact(self.root, "1", INVENTORY)
        self.second = artifact(self.root, "2", INVENTORY)

    def verify(self, attempt="1"):
        return verify(self.root, RUN_ID, SHA, attempt)

    def test_both_workers_prove_exact_execution(self):
        self.assertEqual(self.verify(), 4)

    def test_mixed_attempts_from_the_same_run_and_sha_pass(self):
        seal(self.second, attempt="2")
        self.assertEqual(self.verify(attempt="2"), 4)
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

    def test_duplicated_shard_fails_closed(self):
        seal(self.second, shard="1")
        with self.assertRaisesRegex(ValueError, "Wrong or duplicate"):
            self.verify()

    def test_missing_shard_fails_closed(self):
        with tempfile.TemporaryDirectory() as dest:
            self.second.rename(Path(dest) / "moved-shard")
            with self.assertRaisesRegex(ValueError, "exactly one"):
                self.verify()

    def test_extra_artifact_fails_closed(self):
        (self.root / "windows-nextest-1-copy").mkdir()
        with self.assertRaisesRegex(ValueError, "exactly one"):
            self.verify()

    def test_equal_slice_counts_cannot_hide_cross_worker_inventory_divergence(self):
        changed = INVENTORY[:-1] + [("arxd", "config::ntfs_3", "2", "ntfs")]
        artifact(self.root, "2", changed)
        with self.assertRaisesRegex(ValueError, "inventories differ between workers"):
            self.verify()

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
        with self.assertRaisesRegex(ValueError, "execution differs from shard 1/2 ntfs"):
            self.verify()

    def test_rebalanced_inventory_requires_new_receipts_on_both_workers(self):
        rebalanced = [
            (binary, name, "2" if shard == "1" else "1", volume)
            for binary, name, shard, volume in INVENTORY
        ]
        previous = (self.second / "ntfs.xml").read_bytes()
        artifact(self.root, "1", rebalanced)
        artifact(self.root, "2", rebalanced)
        self.assertEqual(self.verify(), 4)

        (self.second / "ntfs.xml").write_bytes(previous)
        seal(self.second)
        with self.assertRaisesRegex(ValueError, "execution differs from shard 2/2 ntfs"):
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
        for shard in ("1", "2"):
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
        self.assertEqual(self.verify(), 4)

    def test_deflated_archives_pass(self):
        for shard in ("1", "2"):
            self.write_archive(self.archives.parent / f"windows-nextest-{shard}", ZIP_DEFLATED)
        self.assertEqual(self.verify(), 4)

    def assert_rejected_before_open(self, reason):
        with patch.object(ZipFile, "open", side_effect=AssertionError("opened rejected archive member")):
            with self.assertRaisesRegex(ValueError, reason):
                self.verify()

    def test_nul_suffixed_original_name_fails_closed(self):
        with ZipFile(self.first_zip) as archive:
            members = archive.infolist()
        # Model the central directory as decoded by zipfile, before any member is opened.
        members = [ZipInfo("inventory.tsv\0") if entry.filename == "inventory.tsv" else entry for entry in members]
        with patch.object(ZipFile, "infolist", return_value=members):
            self.assert_rejected_before_open("Unexpected or duplicate")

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
            with self.subTest(attributes=attributes), ZipFile(self.first_zip) as archive:
                members = archive.infolist()
                members[-1].external_attr = attributes
                with patch.object(ZipFile, "infolist", return_value=members):
                    self.assert_rejected_before_open("directory")

    def test_unsupported_compression_fails_closed(self):
        for method in (ZIP_BZIP2, ZIP_LZMA):
            with self.subTest(method=method):
                self.write_archive(self.archives.parent / "windows-nextest-1", method)
                self.assert_rejected_before_open("Unsupported Windows nextest ZIP compression")

    def test_missing_download_fails_closed(self):
        (self.archives / "windows-nextest-2.zip").unlink()
        with self.assertRaisesRegex(ValueError, "exactly one"):
            self.verify()

    def test_invalid_zip_fails_closed(self):
        (self.archives / "windows-nextest-2.zip").write_bytes(b"truncated ZIP")
        with self.assertRaises(BadZipFile):
            self.verify()

    def test_zip_member_with_a_path_fails_closed(self):
        with ZipFile(self.archives / "windows-nextest-2.zip", "a") as archive:
            archive.writestr("../inventory.tsv", b"unexpected")
        with self.assertRaisesRegex(ValueError, "Unexpected or duplicate"):
            self.verify()

    def test_oversized_member_fails_closed(self):
        with ZipFile(self.first_zip, "w") as archive:
            for name in ("evidence.json", "inventory.tsv", "scratch.xml", "ntfs.xml"):
                archive.writestr(name, b"x" * (verifier["MAX_BYTES"] + 1) if name == "inventory.tsv" else b"x")
        self.assert_rejected_before_open("member size")
