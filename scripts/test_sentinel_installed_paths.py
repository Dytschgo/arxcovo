"""Offline fixtures for sentinel-installed-paths.py. Never inspect a host."""
from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    "installed_paths", Path(__file__).with_name("sentinel-installed-paths.py"))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)

UID = 27183
ROOT = b"1 99 0:23 /@ / rw,relatime shared:1 - btrfs private-device rw,subvol=/@\n"
RUN = b"2 1 0:34 / /run rw,nosuid - tmpfs private-source rw,size=1024k\n"
SAMPLE = ROOT + RUN
SOCKET = "/run/arxcovo/arxd.sock"
INSTALLED = "/run/arxcovo/installed"
MANIFEST = "/run/arxcovo/writer-manager.v1.json"
DAEMON = "/usr/local/libexec/arxcovo/arxd"
UNIT = "/etc/systemd/system/arxd.service"
DROPIN = UNIT + ".d/50-arxcovo-standard-rights.conf"


def metadata(kind=stat.S_IFDIR, mode=0o755, uid=0, gid=0, links=1):
    return SimpleNamespace(st_mode=kind | mode, st_uid=uid, st_gid=gid, st_nlink=links)


class Fixture:
    """Only the narrow metadata interface is available to the collector."""
    O_PATH, O_NOFOLLOW, O_CLOEXEC, X_OK = 1, 2, 4, 8

    def __init__(self):
        self.ids = (UID,) * 3
        self.nodes = {
            path: metadata() for path in (
                "/", "/run", "/run/arxcovo", INSTALLED, "/etc", "/etc/systemd",
                "/etc/systemd/system", UNIT + ".d", "/var", "/var/lib", "/usr",
                "/usr/local", "/usr/local/libexec", "/usr/local/libexec/arxcovo")
        }
        self.nodes.update({
            SOCKET: metadata(stat.S_IFSOCK, 0o600, UID, links=2),
            MANIFEST: metadata(stat.S_IFREG, 0o400),
            "/etc/arxcovo": metadata(mode=0o700),
            "/var/lib/arxcovo": metadata(mode=0o700),
            DAEMON: metadata(stat.S_IFREG),
            UNIT: metadata(stat.S_IFREG, 0o644),
            DROPIN: metadata(stat.S_IFREG, 0o644),
        })
        self.nodes[INSTALLED].st_nlink = 2
        self.denied = {"/etc/arxcovo", "/var/lib/arxcovo"}
        self.requests = []
        self.held = {}
        self.stat_errors = set()

    def getresuid(self):
        return self.ids

    def lookup(self, name, parent):
        if parent is None:
            assert name == "/"
            path = "/"
        else:
            assert name not in ("", ".", "..") and "/" not in name
            path = self.held[parent].rstrip("/") + "/" + name
        self.requests.append(path)
        node = self.nodes[path]
        if isinstance(node, Exception):
            raise node
        return path, node

    def open(self, name, flags, *, dir_fd):
        assert flags == self.O_PATH | self.O_NOFOLLOW | self.O_CLOEXEC
        path, _ = self.lookup(name, dir_fd)
        assert path not in (SOCKET, MANIFEST, DAEMON, UNIT, DROPIN)
        fd = len(self.requests)
        self.held[fd] = path
        return fd

    def close(self, fd):
        del self.held[fd]

    def fstat(self, fd):
        path = self.held[fd]
        if path in self.stat_errors:
            raise FileNotFoundError("private-error")
        return self.nodes[path]

    def stat(self, name, *, dir_fd, follow_symlinks):
        assert follow_symlinks is False
        return self.lookup(name, dir_fd)[1]

    def access(self, name, mode, *, dir_fd):
        assert name == "." and mode == self.X_OK
        return self.held[dir_fd] not in self.denied


class OwnerObservations(unittest.TestCase):
    def setUp(self):
        self.fs = Fixture()

    def invoke(self, sample=SAMPLE, *, second=None, platform="linux", args=()):
        snapshots = iter([sample, sample if second is None else second])

        def mountinfo(path, mode):
            self.assertEqual((path, mode), ("/proc/self/mountinfo", "rb"))
            data = next(snapshots)
            if isinstance(data, Exception):
                raise data

            class Bounded(io.BytesIO):
                def read(self, size=-1):
                    if size != probe.MAX_BYTES + 1:
                        raise AssertionError("unbounded mount read")
                    return super().read(size)

            return Bounded(data)

        output = io.StringIO()
        errors = io.StringIO()
        with (patch.object(probe, "os", self.fs),
              patch.object(probe, "open", mountinfo, create=True),
              patch.object(probe, "sys", SimpleNamespace(platform=platform, argv=["probe", *args])),
              redirect_stdout(output), redirect_stderr(errors)):
            code = probe.main()
        self.assertEqual(errors.getvalue(), "")
        self.assertFalse(self.fs.held)
        text = output.getvalue().strip()
        for private in ("/", str(UID), "private-", "0:23", "0:34", "size=", "arxd.sock"):
            self.assertNotIn(private, text)
        return code, text

    def rows(self, sample=SAMPLE, code=1):
        status, text = self.invoke(sample)
        self.assertEqual(status, code)
        report = json.loads(text)
        for label in ("approved_mount_match", "protected_stage_and_storage_checks",
                      "installed_candidate_receipt", "preflight_disposition"):
            self.assertEqual(report[label], "unknown")
        return report["paths"]

    def test_complete_sample_is_metadata_only_and_stops_at_private_directories(self):
        rows = self.rows(code=0)
        self.assertCountEqual(self.fs.requests, self.fs.nodes)
        self.assertEqual(len(rows), len(self.fs.nodes))
        for label in ("configuration_directory", "state_directory"):
            self.assertEqual(rows[label]["metadata"], "pass")
            self.assertEqual(rows[label]["search"], "inaccessible")
            self.assertEqual(rows[label]["filesystem"], "btrfs")
            self.assertEqual(rows[label]["links"], "one")
        self.assertEqual(rows["installed_directory"]["links"], "multiple")
        for label in ("runtime", "client_socket", "writer_manifest", "installed_directory"):
            self.assertEqual(rows[label]["mount"], "run")
            self.assertEqual(rows[label]["filesystem"], "tmpfs")
            self.assertEqual(rows[label]["access"], "rw")

    def test_socket_does_not_supply_missing_installed_or_manifest(self):
        self.fs.nodes[INSTALLED] = self.fs.nodes[MANIFEST] = FileNotFoundError()
        rows = self.rows()
        self.assertEqual(rows["client_socket"]["metadata"], "pass")
        for label in ("installed_directory", "writer_manifest"):
            self.assertEqual(rows[label], {"observation": "missing", "metadata": "refuse"})

    def test_missing_denied_and_io_error_are_distinct_at_the_first_failure(self):
        for error, reason, verdict in (
                (PermissionError, "inaccessible", "unknown"),
                (FileNotFoundError, "missing", "refuse"),
                (OSError, "lookup_error", "unknown")):
            with self.subTest(error=error):
                self.fs.nodes["/run/arxcovo"] = error("private-error")
                rows = self.rows()
                self.assertEqual(rows["runtime"], {"observation": reason, "metadata": verdict})
                for label in ("installed_directory", "client_socket", "writer_manifest"):
                    self.assertEqual(rows[label], {"observation": "unobserved", "metadata": "unknown"})
                self.assertNotIn(SOCKET, self.fs.requests)
                self.assertEqual(rows["unit"]["metadata"], "pass")

    def test_search_denial_stops_only_that_subtree(self):
        self.fs.denied.add("/etc/systemd")
        rows = self.rows()
        self.assertEqual(rows["systemd"]["search"], "inaccessible")
        self.assertEqual(rows["unit"]["observation"], "unobserved")
        self.assertNotIn("/etc/systemd/system", self.fs.requests)
        self.assertEqual(rows["configuration_directory"]["metadata"], "pass")

    def test_descriptor_error_after_lookup_is_not_verified_absence(self):
        self.fs.stat_errors.add("/usr")
        rows = self.rows()
        self.assertEqual(rows["usr"], {"observation": "stat_error", "metadata": "unknown"})
        self.assertNotIn("/usr/local", self.fs.requests)

    def test_reject_untrusted_ancestors_without_descending(self):
        for node in (metadata(stat.S_IFLNK), metadata(stat.S_IFREG), metadata(uid=UID),
                     metadata(gid=11), metadata(mode=0o775), metadata(mode=0o1755),
                     metadata(mode=0o757), metadata(links=0)):
            with self.subTest(node=node):
                self.fs.nodes["/var"] = node
                rows = self.rows()
                self.assertEqual(rows["var"]["metadata"], "refuse")
                self.assertEqual(rows["state_directory"]["metadata"], "unknown")
                self.assertNotIn("/var/lib", self.fs.requests)

    def test_independent_leaf_denial_and_wrong_owners_modes_types_and_links(self):
        for path, label, bad in (
                (SOCKET, "client_socket", metadata(stat.S_IFSOCK, 0o600, links=2)),
                (SOCKET, "client_socket", metadata(stat.S_IFREG, 0o600, UID)),
                (MANIFEST, "writer_manifest", metadata(stat.S_IFREG, 0o600)),
                (MANIFEST, "writer_manifest", metadata(stat.S_IFREG, 0o400, links=2)),
                (INSTALLED, "installed_directory", metadata(mode=0o700)),
                ("/etc/arxcovo", "configuration_directory", metadata(mode=0o755)),
                ("/var/lib/arxcovo", "state_directory", metadata(mode=0o710)),
                (DAEMON, "daemon", metadata(stat.S_IFREG, 0o4755)),
                (UNIT, "unit", metadata(stat.S_IFLNK, 0o644)),
                (DROPIN, "dropin", metadata(stat.S_IFREG, 0o644, gid=42))):
            with self.subTest(path=path, bad=bad):
                self.fs = Fixture()
                self.fs.nodes[path] = bad
                rows = self.rows()
                self.assertEqual(rows[label]["metadata"], "refuse")
        self.fs = Fixture()
        self.fs.nodes[MANIFEST] = PermissionError("private-error")
        rows = self.rows()
        self.assertEqual(rows["writer_manifest"]["observation"], "inaccessible")
        self.assertEqual(rows["writer_manifest"]["metadata"], "unknown")
        self.assertEqual(rows["installed_directory"]["metadata"], "pass")

    def test_published_socket_requires_exactly_one_additional_link(self):
        for links in (1, 3):
            with self.subTest(links=links):
                self.fs = Fixture()
                self.fs.nodes[SOCKET].st_nlink = links
                rows = self.rows()
                self.assertEqual(rows["client_socket"]["observation"], "wrong_links")
                self.assertEqual(rows["client_socket"]["metadata"], "refuse")
                self.assertEqual(rows["installed_directory"]["metadata"], "pass")

    def test_nested_directory_and_file_mounts_override_in_any_order(self):
        sample = (b"4 3 8:2 /file /run/arxcovo/writer-manager.v1.json rw - xfs dev ro\n"
                  b"3 2 8:1 / /run/arxcovo ro,nodev - ext4 dev rw\n" + SAMPLE)
        rows = self.rows(sample, code=0)
        for label, boundary, fs in (("installed_directory", "runtime", "ext4"),
                                    ("writer_manifest", "writer_manifest", "xfs")):
            self.assertEqual(rows[label]["mount"], boundary)
            self.assertEqual(rows[label]["filesystem"], fs)
            self.assertEqual(rows[label]["access"], "ro")
        self.assertEqual(rows["run"]["access"], "rw")

    def test_similar_prefix_and_escaped_mount_names_are_not_ancestors(self):
        rows = self.rows(SAMPLE + (
            b"3 2 8:1 / /run/arx ro - ext4 dev ro\n"
            b"4 2 8:2 / /run/arxcovo\\040private-name ro - ext4 dev ro\n"
            b"5 1 8:3 / /var/li ro - ext4 dev ro\n"), code=0)
        self.assertEqual(rows["installed_directory"]["mount"], "run")
        self.assertEqual(rows["state_directory"]["mount"], "root")

    def test_ambiguous_or_disconnected_mount_does_not_inherit_or_probe(self):
        for line in (b"3 2 8:1 / /run rw - xfs dev rw\n",
                     b"3 1 8:1 / /run/arxcovo rw - xfs dev rw\n"):
            with self.subTest(line=line):
                rows = self.rows(SAMPLE + line)
                self.assertEqual(rows["installed_directory"]["observation"], "unobserved")
                self.assertNotIn("/run/arxcovo", self.fs.requests)
                self.assertEqual(rows["state_directory"]["metadata"], "pass")

    def test_no_covering_root_or_unsupported_mount_never_probes_that_tree(self):
        rows = self.rows(RUN)
        self.assertEqual(rows["root"]["observation"], "unknown_mount")
        self.assertFalse(self.fs.requests)
        rows = self.rows(SAMPLE.replace(b"tmpfs", b"private-network"))
        self.assertEqual(rows["run"]["observation"], "unsupported_mount")
        self.assertNotIn("/run", self.fs.requests)

    def test_unreadable_malformed_oversize_or_partial_table_never_yields_matches(self):
        for sample in (PermissionError("private-error"), b"", SAMPLE[:-1],
                       SAMPLE + b"malformed\n", SAMPLE + ROOT, SAMPLE + b"\0\n",
                       SAMPLE.replace(b"rw,nosuid", b"ro,rw"), SAMPLE.replace(b"/run", b"/run/"),
                       SAMPLE.replace(b"rw,nosuid", b"nosuid"),
                       SAMPLE.replace(b"/run", b"/run/../run"),
                       SAMPLE.replace(b"/run", b"/r\\165n"),
                       SAMPLE.replace(b" - tmpfs", b" - hidden dev rw - tmpfs"),
                       b"x" * probe.MAX_BYTES + b"\n", b"\n" * (probe.MAX_ROWS + 1)):
            with self.subTest(size=len(sample) if isinstance(sample, bytes) else None):
                self.assertEqual(self.invoke(sample), (1, "collector=unknown"))
                self.assertFalse(self.fs.requests)

    def test_mount_change_discards_entire_sample(self):
        self.assertEqual(self.invoke(second=ROOT), (1, "collector=unknown"))
        self.assertTrue(self.fs.requests)

    def test_root_mixed_identity_platform_and_cli_override_refuse_before_collection(self):
        for ids in ((0, 0, 0), (UID, 0, UID), (0, UID, UID), (UID, UID, 0), (UID, 42, UID)):
            self.fs.ids = ids
            self.assertEqual(self.invoke(), (2, "collector=refuse"))
        self.fs.ids = (UID,) * 3
        self.assertEqual(self.invoke(platform="win32"), (2, "collector=refuse"))
        self.assertEqual(self.invoke(args=("--root", "/private-path")), (2, "collector=refuse"))
        self.assertFalse(self.fs.requests)


if __name__ == "__main__":
    unittest.main()
