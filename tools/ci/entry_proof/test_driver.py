"""The guest driver source agrees with the host decisions, offline.

The driver is compiled only on the live runner (`binaries.driver_command`);
this checks the shared constants so a drift fails here, not in the guest.
"""

from pathlib import Path
import re
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import binaries  # noqa: E402
import evidence  # noqa: E402
import protocol  # noqa: E402
import rootfs  # noqa: E402

SOURCE = binaries.DRIVER_SOURCE.read_text("utf-8")


def const(name):
    match = re.search(rf'^const {name}: &(?:str|\[u8\]) = b?"((?:[^"\\]|\\.)*)";$', SOURCE, re.M)
    assert match, name
    return match[1].encode("ascii").decode("unicode_escape")


def table(name):
    body = SOURCE.split(f"const {name}:")[1].split("\n];\n")[0]
    return re.findall(r'^    \("([a-z0-9_]+)", (.*)\),$', body, re.M)


class Driver(unittest.TestCase):
    def test_protocol_frames_and_schema(self):
        self.assertEqual(const("READY").encode("ascii"), protocol.READY)
        self.assertEqual(const("DONE").encode("ascii"), protocol.DONE)
        self.assertEqual(const("ACK").encode("ascii"), protocol.ACK)
        self.assertEqual(const("SCHEMA"), evidence.SCHEMA)

    def test_guest_paths_and_vectors(self):
        self.assertEqual(const("ARXD"), "/" + rootfs.ARXD)
        self.assertEqual(const("B1"), "/" + rootfs.B1)
        self.assertEqual(const("TAG"), evidence.TAG)
        self.assertEqual(const("UNIT"), "arxd.service")
        self.assertEqual(const("UNIT_OBJECT"), evidence.UNIT_OBJECT)
        self.assertIn(f"ExecStart=/{rootfs.DRIVER}\n".encode("ascii"), rootfs.DRIVER_SERVICE)

    def test_environment_vectors_match(self):
        rows = table("ENVIRONMENT")
        self.assertEqual([label for label, _ in rows], list(evidence.ENVIRONMENT))
        for label, rest in rows:
            entry, key = re.fullmatch(r'"([^"]+)", "([^"]+)"', rest).groups()
            self.assertEqual(entry, evidence.ENVIRONMENT[label])
            self.assertEqual(entry.split("=", 1)[0], key)
            self.assertNotIn(entry, evidence.BASELINE)

    def test_direct_vectors_match_and_cover_every_role(self):
        rows = table("DIRECT")
        self.assertEqual([label for label, _ in rows], list(evidence.DIRECT))
        vectors = dict(rows)
        self.assertEqual(vectors["role3_exact"], 'B1, "arxcovo-b1", &[TAG], Envp::Empty')
        self.assertEqual(vectors["role4_exact"], 'ARXD, "arxd", &["b1-actor", TAG], Envp::Empty')
        self.assertEqual(vectors["role1_outside_unit"], 'ARXD, ARXD, &["service", "run", TAG], Envp::Inherit')
        self.assertTrue(vectors["role2_outside_post_stop"].startswith('ARXD, ARXD, &["service", "stop-cleanup", TAG]'))
        self.assertEqual([k for k, v in evidence.DIRECT.items() if v == evidence.ACCEPT], ["role4_exact", "role3_exact"])
        self.assertEqual([k for k, v in evidence.DIRECT.items() if v == evidence.ORDINARY], ["ordinary_dispatch"])

    def test_lifecycle_order_and_cases(self):
        order = re.findall(r'lifecycle\.push\(\("([a-z_]+)"', SOURCE)
        self.assertEqual(order, list(evidence.LIFECYCLE))
        self.assertIn('"KillUnit", |w| { w.string("main"); w.i32(9) }', SOURCE)
        self.assertIn('"UnsetEnvironment"', SOURCE)
        self.assertIn('"SetEnvironment"', SOURCE)
        self.assertIn('"Reload"', SOURCE)

    def test_std_only_and_bounded(self):
        self.assertNotIn("extern crate", SOURCE)
        uses = re.findall(r"^use ([a-z_]+)::", SOURCE, re.M)
        self.assertTrue(uses and set(uses) <= {"std", "core"}, uses)
        self.assertIn("/run/systemd/private", SOURCE)
        self.assertIn("const WAIT: Duration", SOURCE)
        self.assertLess(len(SOURCE), 64 * 1024)


if __name__ == "__main__":
    unittest.main()
