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
LOOKUP_UNIT = "/etc/systemd/system/arx-lookup.service"
SYSUSERS = "/etc/sysusers.d/arx-lookup.conf"
B1 = "/usr/local/libexec/arxcovo/arxcovo-b1"
LOOKUP = "/usr/local/libexec/arxcovo/arx-lookup"
RELEASE = "/usr/local/libexec/arxcovo/release.sha256"
FILES = (SOCKET, MANIFEST, DAEMON, UNIT, DROPIN, LOOKUP_UNIT, SYSUSERS, B1, LOOKUP, RELEASE)


def metadata(kind=stat.S_IFDIR, mode=0o755, uid=0, gid=0, links=1):
    return SimpleNamespace(st_mode=kind | mode, st_uid=uid, st_gid=gid, st_nlink=links)


def makedev(major, minor):
    """glibc's 64-bit dev_t encoding, so tests run without os.makedev."""
    return (((major & 0xFFFFF000) << 32) | ((major & 0xFFF) << 8)
            | ((minor & 0xFFFFFF00) << 12) | (minor & 0xFF))


class Fixture:
    """Only the narrow metadata interface is available to the collector."""
    O_PATH, O_NOFOLLOW, O_CLOEXEC, X_OK = 1, 2, 4, 8

    def __init__(self):
        self.ids = (UID,) * 3
        self.nodes = {
            path: metadata() for path in (
                "/", "/run", "/run/arxcovo", INSTALLED, "/etc", "/etc/systemd",
                "/etc/systemd/system", UNIT + ".d", "/etc/sysusers.d", "/var", "/var/lib", "/usr",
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
            LOOKUP_UNIT: metadata(stat.S_IFREG, 0o644),
            SYSUSERS: metadata(stat.S_IFREG, 0o644),
            B1: metadata(stat.S_IFREG),
            LOOKUP: metadata(stat.S_IFREG),
            RELEASE: metadata(stat.S_IFREG, 0o644),
        })
        self.nodes[INSTALLED].st_nlink = 2
        self.denied = {"/etc/arxcovo", "/var/lib/arxcovo"}
        self.requests = []
        self.held = {}
        self.stat_errors = set()
        # Btrfs stat reports an anonymous subvolume device, not mountinfo's 0:23.
        self.devices = {"/": (0, 41), "/run": (0, 34)}

    @staticmethod
    def major(dev):
        return ((dev >> 32) & 0xFFFFF000) | ((dev >> 8) & 0xFFF)

    @staticmethod
    def minor(dev):
        return ((dev >> 12) & 0xFFFFFF00) | (dev & 0xFF)

    def device(self, path):
        while path not in self.devices:
            path = path.rpartition("/")[0] or "/"
        return makedev(*self.devices[path])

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
        return path, SimpleNamespace(**vars(node), st_dev=self.device(path))

    def open(self, name, flags, *, dir_fd):
        assert flags == self.O_PATH | self.O_NOFOLLOW | self.O_CLOEXEC
        path, _ = self.lookup(name, dir_fd)
        assert path not in FILES
        fd = len(self.requests)
        self.held[fd] = path
        return fd

    def close(self, fd):
        del self.held[fd]

    def fstat(self, fd):
        path = self.held[fd]
        if path in self.stat_errors:
            raise FileNotFoundError("private-error")
        return SimpleNamespace(**vars(self.nodes[path]), st_dev=self.device(path))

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
                (DROPIN, "dropin", metadata(stat.S_IFREG, 0o644, gid=42)),
                (LOOKUP_UNIT, "lookup_unit", metadata(stat.S_IFREG, 0o664)),
                ("/etc/sysusers.d", "sysusers_directory", metadata(mode=0o777)),
                (SYSUSERS, "lookup_sysusers", metadata(stat.S_IFREG, 0o644, uid=UID)),
                (B1, "launcher", metadata(stat.S_IFREG, 0o4755)),
                (LOOKUP, "lookup", metadata(stat.S_IFREG, 0o755, links=2)),
                (RELEASE, "release_manifest", metadata(stat.S_IFREG, 0o600))):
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
        self.fs.devices.update({"/run/arxcovo": (8, 1), MANIFEST: (8, 2)})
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

    def assertNoDeviceNumbers(self, text):
        # Only enum and boolean values leave the collector; ext4 is a type name.
        self.assertFalse(any(char.isdigit() for char in text.replace("ext4", "")))

    def test_mount_root_and_device_identity_are_enums_without_private_values(self):
        status, text = self.invoke()
        self.assertEqual(status, 0)
        for private in ("@", "subvol=", "private-", "41"):
            self.assertNotIn(private, text)
        self.assertNoDeviceNumbers(text)
        rows = json.loads(text)["paths"]
        for label in ("root", "etc", "unit", "configuration_directory", "daemon"):
            self.assertIs(rows[label]["mount_root_is_slash"], False)
            self.assertEqual(rows[label]["device_match"], "btrfs_subvolume_uncompared")
            self.assertEqual(rows[label]["metadata"], "pass")
        for label in ("run", "runtime", "client_socket", "installed_directory",
                      "writer_manifest"):
            self.assertIs(rows[label]["mount_root_is_slash"], True)
            self.assertEqual(rows[label]["device_match"], "matched")

    def test_matching_devices_on_compared_filesystems_pass_and_bind_roots_report(self):
        for fs in (b"ext4", b"xfs", b"tmpfs"):
            with self.subTest(fs=fs):
                self.fs = Fixture()
                self.fs.devices.update({"/run/arxcovo": (259, 1048575), MANIFEST: (4095, 7)})
                rows = self.rows(SAMPLE + (
                    b"3 2 259:1048575 / /run/arxcovo rw - " + fs + b" dev rw\n"
                    b"4 3 4095:7 /private-subtree/file /run/arxcovo/writer-manager.v1.json"
                    b" ro - " + fs + b" dev ro\n"), code=0)
                for label, slash in (("runtime", True), ("installed_directory", True),
                                     ("client_socket", True), ("writer_manifest", False)):
                    self.assertEqual(rows[label]["filesystem"], fs.decode())
                    self.assertEqual(rows[label]["device_match"], "matched")
                    self.assertIs(rows[label]["mount_root_is_slash"], slash)
                    self.assertEqual(rows[label]["metadata"], "pass")
                self.assertEqual(rows["writer_manifest"]["mount"], "writer_manifest")

    def test_device_mismatch_on_compared_filesystems_fails_closed_without_descent(self):
        for fs in (b"ext4", b"xfs", b"tmpfs"):
            for observed in ((8, 9), (9, 1), (0, 1), (1, 1 << 8)):
                with self.subTest(fs=fs, observed=observed):
                    self.fs = Fixture()
                    self.fs.devices["/run/arxcovo"] = observed
                    status, text = self.invoke(SAMPLE + b"3 2 8:1 / /run/arxcovo rw - "
                                               + fs + b" dev rw\n")
                    self.assertEqual(status, 1)
                    self.assertNoDeviceNumbers(text)
                    rows = json.loads(text)["paths"]
                    self.assertEqual(rows["runtime"]["observation"], "device_mismatch")
                    self.assertEqual(rows["runtime"]["device_match"], "mismatch")
                    self.assertEqual(rows["runtime"]["metadata"], "unknown")
                    self.assertNotIn("search", rows["runtime"])
                    for label in ("installed_directory", "client_socket", "writer_manifest"):
                        self.assertEqual(rows[label],
                                         {"observation": "unobserved", "metadata": "unknown"})
                    self.assertNotIn(SOCKET, self.fs.requests)
                    self.assertEqual(rows["run"]["device_match"], "matched")
                    self.assertEqual(rows["unit"]["metadata"], "pass")

    def test_leaf_and_inherited_device_mismatches_are_independent(self):
        self.fs.devices[MANIFEST] = (0, 35)
        rows = self.rows()
        self.assertEqual(rows["writer_manifest"]["observation"], "device_mismatch")
        self.assertEqual(rows["writer_manifest"]["metadata"], "unknown")
        self.assertEqual(rows["client_socket"]["metadata"], "pass")
        self.fs = Fixture()
        self.fs.devices["/run"] = (0, 35)
        rows = self.rows()
        self.assertEqual(rows["run"]["observation"], "device_mismatch")
        self.assertNotIn("/run/arxcovo", self.fs.requests)
        # A wrong device is reported before type or mode checks run.
        self.fs = Fixture()
        self.fs.devices[SOCKET] = (0, 35)
        self.fs.nodes[SOCKET] = metadata(stat.S_IFSOCK, 0o666, UID, links=2)
        rows = self.rows()
        self.assertEqual(rows["client_socket"]["observation"], "device_mismatch")

    def test_btrfs_subvolume_devices_are_never_failed_or_claimed_verified(self):
        for observed in ((0, 77), (0, 50), (8, 3)):
            with self.subTest(observed=observed):
                self.fs = Fixture()
                self.fs.devices["/var"] = observed
                rows = self.rows(SAMPLE + b"3 1 0:50 /@var /var rw - btrfs dev rw,subvol=/@var\n",
                                 code=0)
                for label in ("var", "var_lib", "state_directory"):
                    self.assertEqual(rows[label]["mount"], "var")
                    self.assertEqual(rows[label]["device_match"],
                                     "btrfs_subvolume_uncompared")
                    self.assertIs(rows[label]["mount_root_is_slash"], False)
                    self.assertEqual(rows[label]["metadata"], "pass")

    def test_malformed_or_out_of_range_mount_devices_reject_the_table(self):
        for device in (b"x:23", b"0:", b":23", b"0:2x", b"023:1", b"0:023", b"0x1:2",
                       b"4096:0", b"0:1048576", b"99999999999999999999:1", b"0:23:1",
                       b"0\0402"):
            with self.subTest(device=device):
                self.fs = Fixture()
                self.assertEqual(self.invoke(SAMPLE.replace(b"0:23", device)),
                                 (1, "collector=unknown"))
                self.assertFalse(self.fs.requests)
        # Bounds apply to every row, not only to approved targets.
        self.assertEqual(self.invoke(SAMPLE + b"3 1 4096:1 / /srv rw - ext4 dev rw\n"),
                         (1, "collector=unknown"))
        self.assertEqual(self.rows(SAMPLE + b"3 1 4095:1048575 / /srv rw - ext4 dev rw\n",
                                   code=0)["root"]["metadata"], "pass")


if __name__ == "__main__":
    unittest.main()
