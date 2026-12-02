import hashlib
from pathlib import Path
import runpy
import tempfile
import unittest
import xml.etree.ElementTree as ET


verify = runpy.run_path(str(Path(__file__).with_name("check-windows-nextest-evidence.py")))["verify"]
INVENTORY = [
    ("arxd", "portable_1", "1", "scratch"),
    ("arxd", "portable_2", "2", "scratch"),
    ("arxd", "config::ntfs_1", "1", "ntfs"),
    ("arxd", "config::ntfs_2", "2", "ntfs"),
]


def artifact(root, shard, inventory):
    directory = root / f"windows-nextest-{shard}"
    directory.mkdir(exist_ok=True)
    manifest = "".join("\t".join(row) + "\n" for row in sorted(inventory)).encode()
    (directory / "inventory.tsv").write_bytes(manifest)
    (directory / "inventory.sha256").write_text(hashlib.sha256(manifest).hexdigest(), encoding="ascii")
    for volume in ("scratch", "ntfs"):
        name, = [name for _, name, worker, kind in inventory if (worker, kind) == (shard, volume)]
        report = ET.Element("testsuites", tests="1", skipped="0", failures="0", errors="0")
        suite = ET.SubElement(report, "testsuite", name="arxd", tests="1")
        ET.SubElement(suite, "testcase", classname="arxd", name=name)
        ET.ElementTree(report).write(directory / f"{volume}.xml", encoding="utf-8", xml_declaration=True)
    return directory


class WindowsNextestEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.first = artifact(self.root, "1", INVENTORY)
        self.second = artifact(self.root, "2", INVENTORY)

    def test_both_workers_prove_exact_execution(self):
        self.assertEqual(verify(self.root), 4)

    def test_equal_slice_counts_cannot_hide_cross_worker_inventory_divergence(self):
        changed = INVENTORY[:-1] + [("arxd", "config::ntfs_3", "2", "ntfs")]
        artifact(self.root, "2", changed)
        with self.assertRaisesRegex(ValueError, "inventories differ between workers"):
            verify(self.root)

    def test_missing_manifest_fails_closed(self):
        (self.second / "inventory.tsv").unlink()
        with self.assertRaises(FileNotFoundError):
            verify(self.root)

    def test_digest_mismatch_fails_closed(self):
        (self.second / "inventory.tsv").write_bytes(b"corrupt")
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            verify(self.root)

    def test_matching_manifests_cannot_cover_up_a_missing_execution_report(self):
        (self.second / "ntfs.xml").unlink()
        with self.assertRaises(FileNotFoundError):
            verify(self.root)

    def test_executing_the_full_union_under_wrong_partitions_fails(self):
        first = self.first / "ntfs.xml"
        second = self.second / "ntfs.xml"
        left, right = first.read_bytes(), second.read_bytes()
        first.write_bytes(right)
        second.write_bytes(left)
        with self.assertRaisesRegex(ValueError, "execution differs from shard 1/2 ntfs"):
            verify(self.root)

    def test_a_report_with_a_skipped_case_cannot_supply_execution_evidence(self):
        path = self.second / "ntfs.xml"
        report = ET.parse(path)
        ET.SubElement(report.find(".//testcase"), "skipped")
        report.write(path)
        with self.assertRaisesRegex(ValueError, "unsuccessful"):
            verify(self.root)
