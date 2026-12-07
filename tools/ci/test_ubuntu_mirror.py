import contextlib
import io
import stat
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import ubuntu_mirror as mirror

MIRRORS = (b"http://azure.archive.ubuntu.com/ubuntu/\tpriority:1\n"
           b"https://archive.ubuntu.com/ubuntu/\tpriority:2\n"
           b"https://security.ubuntu.com/ubuntu/\tpriority:3\n")
INDIRECT_SOURCE = (b"Types: deb\nURIs: mirror+file:/etc/apt/apt-mirrors.txt\n"
                   b"Suites: resolute resolute-updates resolute-backports resolute-security\n"
                   b"Components: main restricted universe multiverse\n"
                   b"Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n")
FALLBACK_MIRRORS = (b"https://mirrors.edge.kernel.org/ubuntu/\tpriority:1\n"
                    b"http://azure.archive.ubuntu.com/ubuntu/\tpriority:2\n"
                    b"https://archive.ubuntu.com/ubuntu/\tpriority:3\n"
                    b"https://security.ubuntu.com/ubuntu/\tpriority:4\n")


def apt_mirror_order(data):
    # Documented apt-transport-mirror order only: lowest priority first and
    # untagged entries last. Equal priorities are random in APT, so a tie is
    # rejected instead of being resolved by file order.
    entries = []
    for line in data.decode().splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            tokens = line.split()
            tag = [int(t.split(":", 1)[1]) for t in tokens[1:] if t.startswith("priority:")]
            entries.append((tag[0] if tag else float("inf"), tokens[0]))
    priorities = [priority for priority, _ in entries]
    if len(set(priorities)) != len(priorities):
        raise AssertionError("APT would choose randomly between equal priorities")
    return [uri for _, uri in sorted(entries)]


def fixture_reader(path):
    info = path.stat()
    # Model root policy facts on owned temporary files; no root file is opened.
    facts = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0, st_nlink=1,
                            st_dev=info.st_dev, st_ino=info.st_ino)
    return path.read_bytes(), facts


def fixture_directory(_):
    return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)


def make_tree(directory):
    root = Path(directory) / "apt"
    sources = root / "sources.list.d"
    sources.mkdir(parents=True)
    source = sources / "ubuntu.sources"
    source.write_bytes(INDIRECT_SOURCE)
    (root / "apt-mirrors.txt").write_bytes(MIRRORS)
    return root, source


class UbuntuMirrorTests(unittest.TestCase):
    def setUp(self):
        # Windows lacks fchmod. Record the publication request on owned temp
        # files without claiming a real Unix permission change was exercised.
        chmod = patch.object(mirror.os, "fchmod", create=True)
        self.addCleanup(chmod.stop)
        chmod.start()

    def assert_cli_refusal(self, action, phase, reason, detail="Refusal"):
        with patch.object(mirror.sys, "argv", ["ubuntu_mirror.py"]), \
             patch.object(mirror, "apply", side_effect=action), \
             contextlib.redirect_stdout(io.StringIO()) as out, \
             contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(mirror.main(), 1)
        self.assertEqual(out.getvalue(), "")
        diagnostic = err.getvalue()
        self.assertEqual(diagnostic, f"ubuntu-mirror-refused phase={phase} reason={reason} detail={detail}\n")
        self.assertLessEqual(len(diagnostic.encode("ascii")), 128)

    def test_complete_indirect_runner_plan_rechecks_and_publishes(self):
        self.assertEqual(len(MIRRORS), 144)
        with tempfile.TemporaryDirectory() as directory:
            root, source = make_tree(directory)
            legacy = root / "sources.list"
            legacy.write_bytes(b"deb https://security.ubuntu.com/ubuntu resolute-security main\n")
            unrelated = root / "sources.list.d" / "vendor.list"
            unrelated.write_bytes(b"deb https://packages.microsoft.com/repos/code stable main\n")
            reads = []

            def read(path):
                reads.append(path.name)
                return fixture_reader(path)

            with patch.object(mirror.os, "fchmod", create=True) as mode:
                self.assertEqual(mirror._apply(root, read, fixture_directory), (2, 0))
            # The indirect source keeps its mirror-list URI; only the list gains
            # the preferred Kernel entry while every Ubuntu entry stays a fallback.
            self.assertEqual(source.read_bytes(), INDIRECT_SOURCE)
            self.assertEqual((root / "apt-mirrors.txt").read_bytes(), FALLBACK_MIRRORS)
            self.assertEqual(legacy.read_bytes(),
                             b"deb https://mirrors.edge.kernel.org/ubuntu resolute-security main\n")
            self.assertEqual(unrelated.read_bytes(), b"deb https://packages.microsoft.com/repos/code stable main\n")
            self.assertEqual(reads.count("ubuntu.sources"), 1)
            self.assertEqual(reads.count("sources.list"), 2)
            self.assertEqual(reads.count("apt-mirrors.txt"), 2)
            self.assertEqual([call.args[1] for call in mode.call_args_list], [0o644, 0o644])
            self.assertFalse(any(root.rglob(".arxcovo-mirror-*")))

    def test_observed_failure_modes_each_keep_a_reachable_first_choice(self):
        ordered = apt_mirror_order(mirror.rewrite_mirror_list(MIRRORS))
        self.assertEqual(ordered, ["https://mirrors.edge.kernel.org/ubuntu/",
                                   "http://azure.archive.ubuntu.com/ubuntu/",
                                   "https://archive.ubuntu.com/ubuntu/",
                                   "https://security.ubuntu.com/ubuntu/"])
        # PR32 job 130635247058: every Ubuntu name timed out at about 20 s per
        # file and entry, so the mirror reachable there must be tried first.
        ubuntu_dns_down = [uri for uri in ordered if "ubuntu.com" not in uri]
        self.assertEqual(ordered[0], ubuntu_dns_down[0])
        # Fresh main job 130963746682 and four siblings: the Kernel mirror's IPv6
        # and IPv4 connects failed while Ubuntu names resolved; Ubuntu remains.
        kernel_down = [uri for uri in ordered if "kernel.org" not in uri]
        self.assertEqual(kernel_down[0], "http://azure.archive.ubuntu.com/ubuntu/")

    def test_mirror_list_rewrite_preserves_comments_and_untagged_entries(self):
        before = (b"# fixed comment\n\nhttps://archive.ubuntu.com/ubuntu/\tpriority:7\n"
                  b"http://security.ubuntu.com/ubuntu\n")
        after = mirror.rewrite_mirror_list(before)
        self.assertEqual(after, b"https://mirrors.edge.kernel.org/ubuntu/\tpriority:1\n# fixed comment\n\n"
                                b"https://archive.ubuntu.com/ubuntu/\tpriority:8\n"
                                b"http://security.ubuntu.com/ubuntu\n")
        self.assertEqual(apt_mirror_order(after)[0], "https://mirrors.edge.kernel.org/ubuntu/")
        # A second run sees a non-Ubuntu entry and refuses instead of stacking.
        with self.assertRaises(mirror.Refusal):
            mirror.rewrite_mirror_list(mirror.rewrite_mirror_list(MIRRORS))
        line = b"https://archive.ubuntu.com/ubuntu/\tpriority:999999\n"
        self.assertLessEqual(len(line * 16), 4096)
        self.assertIn(b"\tpriority:1000000\n", mirror.rewrite_mirror_list(line * 16))
        with self.assertRaises(mirror.Refusal):
            mirror.rewrite_mirror_list(b"# " + b"x" * 4040 + b"\n" + line)

    def test_insecure_options_on_indirect_sources_still_refuse(self):
        for data, suffix in [(b"deb [trusted=yes] mirror+file:/etc/apt/apt-mirrors.txt resolute main\n", ".list"),
                             (INDIRECT_SOURCE.replace(b"Signed-By:", b"Allow-Insecure: yes\nSigned-By:"),
                              ".sources"),
                             (INDIRECT_SOURCE.replace(b"/usr/share/keyrings/ubuntu-archive-keyring.gpg",
                                                      b"/private-keyring"), ".sources")]:
            with self.subTest(suffix=suffix), tempfile.TemporaryDirectory() as directory:
                root, _ = make_tree(directory)
                (root / "sources.list.d" / f"z{suffix}").write_bytes(data)
                with patch.object(mirror.os, "replace") as publish:
                    with self.assertRaises(mirror.Refusal):
                        mirror._apply(root, fixture_reader, fixture_directory)
                publish.assert_not_called()
                self.assertEqual((root / "apt-mirrors.txt").read_bytes(), MIRRORS)

    def test_entire_plan_validation_precedes_any_publication(self):
        with tempfile.TemporaryDirectory() as directory:
            root, source = make_tree(directory)
            bad = root / "sources.list.d" / "z.sources"
            bad.write_bytes(INDIRECT_SOURCE.replace(b"Signed-By:", b"Trusted: yes\nSigned-By:"))
            with patch.object(mirror.os, "replace") as publish:
                with self.assertRaises(mirror.Refusal):
                    mirror._apply(root, fixture_reader, fixture_directory)
            publish.assert_not_called()
            self.assertEqual(source.read_bytes(), INDIRECT_SOURCE)

    def test_invalid_indirect_mirror_list_never_changes_sources(self):
        for data in (b"", b"https://foreign.invalid/ubuntu priority:1\n",
                     b"http://archive.ubuntu.com/ubuntu priority:1 extra\n",
                     b"mirror+file:/private priority:1\n", b"https://[bad/\n",
                     b"http://archive.ubuntu.com/ubuntu priority:-1\n", b"x" * 4097):
            with self.subTest(data_size=len(data)), tempfile.TemporaryDirectory() as directory:
                root, source = make_tree(directory)
                (root / "apt-mirrors.txt").write_bytes(data)
                with self.assertRaises(mirror.Refusal):
                    mirror._apply(root, fixture_reader, fixture_directory)
                self.assertEqual(source.read_bytes(), INDIRECT_SOURCE)

    def test_fresh_bytes_and_identity_each_refuse_stale_publication(self):
        for change in ("bytes", "identity"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                root, source = make_tree(directory)
                listing = root / "apt-mirrors.txt"
                calls = 0

                def read(path):
                    nonlocal calls
                    data, facts = fixture_reader(path)
                    if path == listing:
                        calls += 1
                        if calls == 2:
                            if change == "bytes":
                                data += b"# changed\n"
                            else:
                                facts.st_ino += 1
                    return data, facts

                reason = {"bytes": "filesystem.source_changed",
                          "identity": "filesystem.source_identity_changed"}[change]
                with patch.object(mirror.os, "replace") as publish:
                    self.assert_cli_refusal(lambda: mirror._apply(root, read, fixture_directory),
                                            "recheck", reason)
                publish.assert_not_called()
                self.assertEqual(source.read_bytes(), INDIRECT_SOURCE)
                self.assertEqual(listing.read_bytes(), MIRRORS)

    def test_publication_errors_identify_the_operation_and_preserve_targets(self):
        cases = (
            (mirror.tempfile, "mkstemp", "publish.stage_create", PermissionError),
            (mirror.os, "fsync", "publish.stage_write", OSError),
            (mirror.os, "replace", "publish.replace", PermissionError),
        )
        for module, operation, reason, error_type in cases:
            with self.subTest(operation=operation), tempfile.TemporaryDirectory() as directory:
                root, source = make_tree(directory)
                with patch.object(module, operation, side_effect=error_type("private-stage-input")):
                    self.assert_cli_refusal(
                        lambda: mirror._apply(root, fixture_reader, fixture_directory),
                        "publish", reason, error_type.__name__)
                self.assertEqual(source.read_bytes(), INDIRECT_SOURCE)
                self.assertEqual((root / "apt-mirrors.txt").read_bytes(), MIRRORS)
                self.assertFalse(any(root.rglob(".arxcovo-mirror-*")))

    def test_stage_cleanup_error_has_its_own_attribution(self):
        with tempfile.TemporaryDirectory() as directory:
            root, source = make_tree(directory)
            with patch.object(mirror.os, "replace", side_effect=OSError("private-replace")), \
                 patch.object(mirror.os, "unlink", side_effect=PermissionError("private-unlink")):
                self.assert_cli_refusal(
                    lambda: mirror._apply(root, fixture_reader, fixture_directory),
                    "publish", "publish.stage_cleanup", "PermissionError")
            self.assertEqual(source.read_bytes(), INDIRECT_SOURCE)
            self.assertEqual((root / "apt-mirrors.txt").read_bytes(), MIRRORS)
            self.assertEqual(len(list(root.rglob(".arxcovo-mirror-*"))), 1)

    def test_later_publication_failure_preserves_prior_success(self):
        with tempfile.TemporaryDirectory() as directory:
            root, source = make_tree(directory)
            direct = root / "sources.list"
            direct.write_bytes(b"deb http://archive.ubuntu.com/ubuntu resolute main\n")
            listing = root / "apt-mirrors.txt"
            real_replace = mirror.os.replace

            def replace(staged, target):
                if target == listing:
                    raise OSError("private-path")
                real_replace(staged, target)

            with patch.object(mirror.os, "replace", side_effect=replace):
                self.assert_cli_refusal(lambda: mirror._apply(root, fixture_reader, fixture_directory),
                                        "publish", "publish.replace", "OSError")
            self.assertEqual(direct.read_bytes(),
                             b"deb https://mirrors.edge.kernel.org/ubuntu resolute main\n")
            self.assertEqual(source.read_bytes(), INDIRECT_SOURCE)
            self.assertEqual(listing.read_bytes(), MIRRORS)
            self.assertFalse(any(root.rglob(".arxcovo-mirror-*")))

    def test_directory_checks_identify_which_directory_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _ = make_tree(directory)
            for target, phase in ((root, "apt_root"), (root / "sources.list.d", "source_directory")):
                for mode, uid in ((stat.S_IFDIR | 0o777, 0), (stat.S_IFDIR | 0o755, 1),
                                  (stat.S_IFLNK | 0o755, 0)):
                    def inspect(path):
                        if path == target:
                            return SimpleNamespace(st_mode=mode, st_uid=uid)
                        return fixture_directory(path)

                    with self.subTest(phase=phase, mode=mode, uid=uid), \
                         patch.object(mirror.os, "replace") as publish:
                        self.assert_cli_refusal(lambda: mirror._apply(root, fixture_reader, inspect),
                                                phase, "filesystem.unsafe_apt_directory")
                    publish.assert_not_called()

                def fail_stat(path):
                    if path == target:
                        raise PermissionError("private-directory")
                    return fixture_directory(path)

                with self.subTest(phase=phase), patch.object(mirror.os, "replace") as publish:
                    self.assert_cli_refusal(lambda: mirror._apply(root, fixture_reader, fail_stat),
                                            phase, "filesystem.directory_stat", "PermissionError")
                publish.assert_not_called()

    def test_discovery_io_errors_identify_the_operation(self):
        cases = (("iterdir", "source_directory", "filesystem.source_directory_list"),
                 ("exists", "filesystem", "filesystem.legacy_source_probe"),
                 ("is_symlink", "filesystem", "filesystem.legacy_source_probe"))
        for operation, phase, reason in cases:
            with self.subTest(operation=operation), tempfile.TemporaryDirectory() as directory:
                root, source = make_tree(directory)
                with patch.object(mirror.Path, operation, side_effect=OSError("private-path")), \
                     patch.object(mirror.os, "replace") as publish:
                    self.assert_cli_refusal(
                        lambda: mirror._apply(root, fixture_reader, fixture_directory),
                        phase, reason, "OSError")
                publish.assert_not_called()
                self.assertEqual(source.read_bytes(), INDIRECT_SOURCE)

    def test_empty_discovery_source_limit_and_empty_plan_refuse_before_writes(self):
        cases = (("filesystem", "filesystem.no_sources"),
                 ("filesystem", "filesystem.too_many_sources"), ("plan", "plan.no_changes"))
        for phase, reason in cases:
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as directory:
                root, source = make_tree(directory)
                if reason == "filesystem.no_sources":
                    source.unlink()
                elif reason == "filesystem.too_many_sources":
                    for i in range(32):
                        (root / "sources.list.d" / f"vendor-{i}.list").write_bytes(b"# empty\n")
                else:
                    source.write_bytes(b"# no active Ubuntu source\n")
                with patch.object(mirror.os, "replace") as publish:
                    self.assert_cli_refusal(
                        lambda: mirror._apply(root, fixture_reader, fixture_directory), phase, reason)
                publish.assert_not_called()

    def test_lowercase_deb822_uri_is_recognized(self):
        before = INDIRECT_SOURCE.replace(b"URIs:", b"uris:")
        self.assertEqual(mirror.rewrite(before, ".sources", indirect=True), before)
        with self.assertRaises(mirror.Refusal):
            mirror.rewrite(before.replace(b"Signed-By:", b"Trusted: yes\nSigned-By:"), ".sources",
                           indirect=True)

    def test_uri_expansion_cannot_exceed_output_bound(self):
        prefix = b"deb http://archive.ubuntu.com/ubuntu resolute main\n#"
        before = prefix + b"x" * (mirror.MAX_BYTES - len(prefix))
        self.assertEqual(len(before), mirror.MAX_BYTES)
        with self.assertRaises(mirror.Refusal):
            mirror.rewrite(before, ".list")

    def test_observed_runner_mirror_file_requires_validation(self):
        before = (b"Types: deb\nURIs: mirror+file:/etc/apt/apt-mirrors.txt\n"
                  b"Suites: resolute resolute-updates resolute-backports resolute-security\n"
                  b"Components: main restricted universe multiverse\n"
                  b"Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n")
        with self.assertRaises(mirror.Refusal):
            mirror.rewrite(before, ".sources")

    def test_source_reads_are_bounded_and_check_native_facts(self):
        good = b"fixed"
        cases = (
            ({}, good, None, True),
            ({"st_uid": 1}, good, "file.unsafe_metadata", False),
            ({"st_nlink": 2}, good, "file.unsafe_metadata", False),
            ({"st_mode": stat.S_IFREG | 0o666}, good, "file.unsafe_metadata", False),
            ({"st_mode": stat.S_IFDIR | 0o755}, good, "file.unsafe_metadata", False),
            ({"st_size": mirror.MAX_BYTES + 1}, good, "file.too_large", False),
            ({}, b"x" * (mirror.MAX_BYTES + 1), "file.read_limit_exceeded", True),
        )
        facts = dict(st_mode=stat.S_IFREG | 0o644, st_uid=0, st_nlink=1, st_size=len(good))
        for changes, data, reason, reads in cases:
            info = SimpleNamespace(**(facts | changes))
            with self.subTest(changes=changes, reason=reason), \
                 patch.object(mirror.os, "O_NOFOLLOW", 0x20000, create=True), \
                 patch.object(mirror.os, "O_CLOEXEC", 0x80000, create=True), \
                 patch.object(mirror.os, "O_NONBLOCK", 0x800, create=True), \
                 patch.object(mirror.os, "open", return_value=123) as opened, \
                 patch.object(mirror.os, "fstat", return_value=info), \
                 patch.object(mirror.os, "fdopen") as file:
                stream = file.return_value.__enter__.return_value
                stream.read.return_value = data
                if reason is None:
                    self.assertEqual(mirror.read_source("fixture"), (data, info))
                else:
                    self.assert_cli_refusal(lambda: mirror.read_source("fixture"), "file", reason)
                if reads:
                    stream.read.assert_called_once_with(mirror.MAX_BYTES + 1)
                else:
                    stream.read.assert_not_called()
                self.assertEqual(opened.call_args.args[1],
                                 mirror.os.O_RDONLY | 0x20000 | 0x80000 | 0x800)

    def test_native_read_faults_identify_the_operation_and_phase(self):
        cases = (("open", "file.open_error"), ("fdopen", "file.stream_error"),
                 ("fstat", "file.stat_error"), ("read", "file.read_error"),
                 ("close", "file.stream_error"), ("unsafe", "file.unsafe_metadata"),
                 ("oversized_metadata", "file.too_large"), ("oversized_read", "file.read_limit_exceeded"))
        for phase in ("source_read", "mirror_list_read", "recheck"):
            for operation, reason in cases:
                with self.subTest(phase=phase, operation=operation), tempfile.TemporaryDirectory() as directory:
                    root, source = make_tree(directory)
                    listing = root / "apt-mirrors.txt"
                    listing_reads = 0
                    error_type = PermissionError
                    if (phase, operation) == ("mirror_list_read", "open"):
                        error_type = FileNotFoundError
                    detail = ("Refusal" if operation in ("unsafe", "oversized_metadata", "oversized_read")
                              else error_type.__name__)

                    def read(path):
                        nonlocal listing_reads
                        if path == listing:
                            listing_reads += 1
                        fails = ((phase == "source_read" and path == source)
                                 or (phase == "mirror_list_read" and listing_reads == 1)
                                 or (phase == "recheck" and listing_reads == 2))
                        if not fails:
                            return fixture_reader(path)
                        error = error_type("private-message\nprivate-tail", str(path))
                        info = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0, st_nlink=1, st_size=0)
                        with patch.object(mirror.os, "O_NOFOLLOW", 0x20000, create=True), \
                             patch.object(mirror.os, "O_CLOEXEC", 0x80000, create=True), \
                             patch.object(mirror.os, "O_NONBLOCK", 0x800, create=True), \
                             patch.object(mirror.os, "open", return_value=123) as opened, \
                             patch.object(mirror.os, "fstat", return_value=info) as metadata, \
                             patch.object(mirror.os, "fdopen") as file:
                            stream = file.return_value.__enter__.return_value
                            stream.read.return_value = b""
                            failing_call = {"open": opened, "fdopen": file, "fstat": metadata,
                                            "read": stream.read, "close": file.return_value.__exit__}.get(operation)
                            if failing_call is not None:
                                failing_call.side_effect = error
                            elif operation == "unsafe":
                                info.st_nlink = 2
                            elif operation == "oversized_metadata":
                                info.st_size = mirror.MAX_BYTES + 1
                            else:
                                stream.read.return_value = b"x" * (mirror.MAX_BYTES + 1)
                            return mirror.read_source(path)

                    with patch.object(mirror.os, "replace") as publish:
                        self.assert_cli_refusal(
                            lambda: mirror._apply(root, read, fixture_directory),
                            phase, reason, detail)
                    publish.assert_not_called()
                    self.assertEqual(source.read_bytes(), INDIRECT_SOURCE)
                    self.assertEqual(listing.read_bytes(), MIRRORS)

    def test_unclassified_read_errors_still_identify_the_phase(self):
        for phase, fail_at in (("source_read", 1), ("mirror_list_read", 2), ("recheck", 3)):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as directory:
                root, source = make_tree(directory)
                reads = 0

                def read(path):
                    nonlocal reads
                    reads += 1
                    if reads == fail_at:
                        raise FileNotFoundError(2, "private-message", str(path))
                    return fixture_reader(path)

                with patch.object(mirror.os, "replace") as publish:
                    self.assert_cli_refusal(
                        lambda: mirror._apply(root, read, fixture_directory),
                        phase, "filesystem.io_error", "FileNotFoundError")
                publish.assert_not_called()
                self.assertEqual(source.read_bytes(), INDIRECT_SOURCE)
                self.assertEqual((root / "apt-mirrors.txt").read_bytes(), MIRRORS)

    def test_deb822_preserves_every_byte_except_uri_values(self):
        before = (b"# fixed comment\nTypes: deb deb-src\nURIs: http://azure.archive.ubuntu.com/ubuntu/\n"
                  b"Suites: resolute resolute-updates resolute-backports resolute-security\n"
                  b"Components: main restricted universe multiverse\nArchitectures: amd64\n"
                  b"Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n")
        after = mirror.rewrite(before, ".sources")
        self.assertEqual(after, before.replace(b"http://azure.archive.ubuntu.com/ubuntu/",
                                               mirror.MIRROR.encode()))
        self.assertEqual(mirror.rewrite(after, ".sources"), after)

    def test_legacy_options_suites_components_and_comments_are_preserved(self):
        before = (b"# archive.ubuntu.com comment\n"
                  b"deb [arch=amd64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] "
                  b"https://archive.ubuntu.com/ubuntu resolute main universe # fixed\n"
                  b"deb-src http://security.ubuntu.com/ubuntu/ resolute-security main\n")
        after = mirror.rewrite(before, ".list")
        self.assertEqual(after, before.replace(b"https://archive.ubuntu.com/ubuntu", mirror.MIRROR.encode())
                         .replace(b"http://security.ubuntu.com/ubuntu/", mirror.MIRROR.encode()))
        self.assertEqual(mirror.rewrite(after, ".list"), after)

    def test_third_party_repositories_are_unchanged(self):
        for data, suffix in [(b"deb https://packages.microsoft.com/repos/code stable main\n", ".list"),
                             (b"Types: deb\nURIs: https://packages.microsoft.com/repos/code\n"
                              b"Suites: stable\nComponents: main\n", ".sources")]:
            self.assertEqual(mirror.rewrite(data, suffix), data)

    def test_fixed_mirror_and_exact_original_uri_allowlist(self):
        self.assertEqual(mirror.MIRROR, "https://mirrors.edge.kernel.org/ubuntu")
        for host in ("azure.archive.ubuntu.com", "archive.ubuntu.com", "security.ubuntu.com"):
            for scheme in ("http", "https"):
                self.assertEqual(mirror.replacement(f"{scheme}://{host}/ubuntu"), mirror.MIRROR)
        for uri in ("https://user@archive.ubuntu.com/ubuntu", "http://archive.ubuntu.com:80/ubuntu",
                    "http://archive.ubuntu.com/other", "http://archive.ubuntu.com/ubuntu?x=1",
                    "http://archive.ubuntu.com/ubuntu#fragment", "ftp://archive.ubuntu.com/ubuntu",
                    "https://unrecognized.ubuntu.com/ubuntu"):
            with self.subTest(uri=uri), self.assertRaises(mirror.Refusal):
                mirror.replacement(uri)

    def test_insecure_or_foreign_key_settings_refuse(self):
        for options in ("trusted=yes", "ALLOW-INSECURE=YES", "allow-weak=yes",
                        "allow-downgrade-to-insecure=yes", "check-valid-until=no",
                        "signed-by=/private-keyring", "trusted=true", "trusted=1",
                        "allow-insecure=true", "check-valid-until=false"):
            with self.subTest(options=options), self.assertRaises(mirror.Refusal):
                mirror.rewrite(f"deb [{options}] http://archive.ubuntu.com/ubuntu resolute main\n".encode(), ".list")
        for field in ("Trusted: yes", "Allow-Insecure: yes", "Check-Valid-Until: no",
                      "Signed-By: /private-keyring", "Allow-Weak: yes",
                      "Allow-Downgrade-To-Insecure: yes"):
            with self.subTest(field=field), self.assertRaises(mirror.Refusal):
                mirror.rewrite(("Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\n"
                                "Suites: resolute\nComponents: main\n" + field + "\n").encode(), ".sources")

    def test_mixed_or_duplicate_fields_refuse(self):
        for extra in ("URIs: http://security.ubuntu.com/ubuntu\n", "Suites: other\n",
                      " continuation\n"):
            with self.subTest(extra=extra), self.assertRaises(mirror.Refusal):
                mirror.rewrite(("Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\n"
                                "Suites: resolute\nComponents: main\n" + extra).encode(), ".sources")
        with self.assertRaises(mirror.Refusal):
            mirror.rewrite(b"Types: deb\nURIs: http://archive.ubuntu.com/ubuntu https://foreign.invalid/repo\n"
                           b"Suites: resolute\nComponents: main\n", ".sources")

    def test_missing_required_fields_and_malformed_input_refuse(self):
        for data, suffix in [(b"x" * 65537, ".list"), (b"\xff", ".sources"),
                             (b"\x00", ".list"), (b"not a source", ".list"),
                             (b"deb http://archive.ubuntu.com/ubuntu resolute\n", ".list"),
                             (b"URIs: http://archive.ubuntu.com/ubuntu\n", ".sources"),
                             (b"", ".unknown")]:
            with self.subTest(suffix=suffix), self.assertRaises(mirror.Refusal):
                mirror.rewrite(data, suffix)

    def test_context_refusal_precedes_any_filesystem_access(self):
        with patch.object(mirror, "runner_context", return_value=False), \
             patch.object(mirror, "_apply") as filesystem:
            self.assert_cli_refusal(mirror.apply, "runner", "runner.context_mismatch")
        filesystem.assert_not_called()

    def test_invalid_arguments_never_apply_or_echo(self):
        with patch.object(mirror.sys, "argv", ["ubuntu_mirror.py", "private-input"]), \
             patch.object(mirror, "apply") as apply, \
             contextlib.redirect_stdout(io.StringIO()) as out, \
             contextlib.redirect_stderr(io.StringIO()) as error:
            self.assertEqual(mirror.main(), 2)
        apply.assert_not_called()
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(error.getvalue(), "ubuntu-mirror-arguments\n")

    def test_fallback_diagnostics_use_only_fixed_tokens(self):
        private_error_type = type("PrivateAccountError", (OSError,), {})
        cases = (
            (OSError("private-message", "/private-path"), "filesystem.io_error", "OSError"),
            (private_error_type("private-message"), "filesystem.io_error", "Error"),
            (mirror.Refusal("private_token"), "invalid_input", "Refusal"),
            (mirror.Refusal("x" * 300), "invalid_input", "Refusal"),
            (mirror.Refusal("private\nsecond line"), "invalid_input", "Refusal"),
        )
        for failure, reason, detail in cases:
            with self.subTest(detail=detail):
                def fail():
                    raise failure
                self.assert_cli_refusal(fail, "internal", reason, detail)

    def test_source_validation_reasons_reach_cli_before_any_publication(self):
        uri = b"http://archive.ubuntu.com/ubuntu"
        prefix = b"deb " + uri + b" resolute main\n#"
        deb822 = INDIRECT_SOURCE.replace(mirror.MIRROR_LIST.encode(), uri)
        cases = (
            ("input.nul_byte", ".list", b"\x00"),
            ("input.invalid_utf8", ".sources", b"\xff"),
            ("input.invalid_value", ".list", b"deb https://[bad/ resolute main\n"),
            ("output.too_large", ".list", prefix.ljust(mirror.MAX_BYTES, b"x")),
            ("uri.unrecognized_ubuntu_host", ".list",
             b"deb https://private.ubuntu.com/ubuntu resolute main\n"),
            ("uri.not_allowlisted", ".list", b"deb " + uri + b"?private-data resolute main\n"),
            ("source.list_malformed", ".list", b"private-source"),
            ("source.list_missing_components", ".list", b"deb " + uri + b" resolute\n"),
            ("trust.insecure_option", ".list", b"deb [trusted=yes] " + uri + b" resolute main\n"),
            ("trust.valid_until_disabled", ".list",
             b"deb [check-valid-until=no] " + uri + b" resolute main\n"),
            ("trust.foreign_keyring", ".list",
             b"deb [signed-by=/private] " + uri + b" resolute main\n"),
            ("source.deb822_mixed_or_duplicate_uri", ".sources",
             deb822.replace(uri, uri + b" https://foreign.invalid/repo")),
            ("source.deb822_mixed_or_duplicate_uri", ".sources", deb822 + b"URIs: " + uri + b"\n"),
            ("source.deb822_malformed_field", ".sources", deb822 + b"not a field\n"),
            ("source.deb822_required_field_missing", ".sources",
             b"Types: deb\nURIs: " + uri + b"\nSuites: resolute\n"),
            ("trust.foreign_deb822_keyring", ".sources",
             deb822.replace(mirror.KEYRING.encode(), b"/private-keyring")),
            ("trust.insecure_deb822_option", ".sources", deb822 + b"Trusted: yes\n"),
            ("trust.deb822_valid_until_disabled", ".sources", deb822 + b"Check-Valid-Until: no\n"),
        )
        for reason, suffix, data in cases:
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as directory:
                root, source = make_tree(directory)
                bad = source.with_name("z-private" + suffix)
                bad.write_bytes(data)
                direct = source.with_name("a.list")
                good = b"deb " + uri + b" resolute main\n"
                direct.write_bytes(good)
                listing = root / "apt-mirrors.txt"
                with patch.object(mirror.os, "replace") as publish:
                    self.assert_cli_refusal(
                        lambda: mirror._apply(root, fixture_reader, fixture_directory),
                        reason.split(".")[0], reason)
                publish.assert_not_called()
                self.assertEqual(source.read_bytes(), INDIRECT_SOURCE)
                self.assertEqual(bad.read_bytes(), data)
                self.assertEqual(direct.read_bytes(), good)
                self.assertEqual(listing.read_bytes(), MIRRORS)

    def test_rewrite_preconditions_emit_fixed_reasons(self):
        # Native reads, source discovery and indirect detection enforce these
        # prerequisites before this helper runs in the real apply path.
        cases = (
            ("input", "input.too_large", b"x" * (mirror.MAX_BYTES + 1), ".list"),
            ("input", "input.unsupported_source_format", b"", ".unknown"),
            ("uri", "uri.indirect_not_allowed", INDIRECT_SOURCE, ".sources"),
        )
        for phase, reason, data, suffix in cases:
            with self.subTest(reason=reason):
                self.assert_cli_refusal(lambda: mirror.rewrite(data, suffix), phase, reason)

    def test_mirror_list_validation_reasons_reach_cli_before_any_publication(self):
        retained = b"http://archive.ubuntu.com/ubuntu\n"
        omitted = b"http://fixture-unlisted.ubuntu.com/ubuntu\n"
        cases = (
            ("mirror_list.too_large", retained.ljust(mirror.MAX_MIRROR_LIST + 1, b"x")),
            ("mirror_list.nul_byte", retained + b"\x00"),
            ("mirror_list.invalid_utf8", retained + b"\xff"),
            ("mirror_list.invalid_separator", retained + b"# invalid\x0bseparator\n"),
            ("mirror_list.invalid_entry_syntax", b"https://archive.ubuntu.com/ubuntu priority:x\n"),
            ("mirror_list.entry_not_allowlisted", retained + b"http://foreign.invalid/ubuntu\n"),
            ("uri.not_allowlisted", retained + b"http://archive.ubuntu.com/ubuntu?private-data\n"),
            ("mirror_list.invalid_uri", retained + b"https://[bad/\n"),
            ("mirror_list.no_entries", b"# empty\n"),
            ("mirror_list.too_many_entries", retained + omitted * 16),
            ("mirror_list.no_supported_entries", omitted),
            ("mirror_list.output_too_large",
             retained + b"#".ljust(mirror.MAX_MIRROR_LIST - len(retained), b"x")),
        )
        for reason, data in cases:
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as directory:
                root, source = make_tree(directory)
                listing = root / "apt-mirrors.txt"
                listing.write_bytes(data)
                direct = source.with_name("direct.list")
                before = b"deb " + retained.rstrip() + b" resolute main\n"
                direct.write_bytes(before)
                with patch.object(mirror.os, "replace") as publish:
                    self.assert_cli_refusal(
                        lambda: mirror._apply(root, fixture_reader, fixture_directory),
                        "mirror_list", reason)
                publish.assert_not_called()
                self.assertEqual(source.read_bytes(), INDIRECT_SOURCE)
                self.assertEqual(listing.read_bytes(), data)
                self.assertEqual(direct.read_bytes(), before)

    def counted(self, data):
        try:
            return mirror._rewrite_mirror_list_counted(data)
        except mirror.Refusal:
            self.fail("valid representative mirror list unexpectedly refused")

    def apply_owned(self, root):
        try:
            return mirror._apply(root, fixture_reader, fixture_directory)
        except mirror.Refusal:
            self.fail("valid owned-temp plan unexpectedly refused")

    # Synthetic class representatives, never the unknown historical host/bytes.
    def omission_cases(self):
        unknown = b"http://fixture-unlisted.ubuntu.com/ubuntu/\tpriority:1\n"
        lines = MIRRORS.splitlines(keepends=True)
        kernel = FALLBACK_MIRRORS.splitlines(keepends=True)[0]
        return [
            (unknown + b"".join(lines[1:]), kernel + b"".join(
                FALLBACK_MIRRORS.splitlines(keepends=True)[2:])),
            (lines[0] + b"https://fixture-unlisted.ubuntu.com/ubuntu\tpriority:2\n" + lines[2],
             kernel + FALLBACK_MIRRORS.splitlines(keepends=True)[1]
             + FALLBACK_MIRRORS.splitlines(keepends=True)[3]),
            (MIRRORS + b"https://fixture-unlisted.ubuntu.com/ubuntu\n", FALLBACK_MIRRORS),
        ]

    def test_representative_omissions_exact_bytes_counts_absence_order(self):
        for before, expected in self.omission_cases():
            with self.subTest(size=len(before)):
                self.assertEqual(self.counted(before), (expected, 1))
                self.assertEqual(mirror.rewrite_mirror_list(before), expected)
                self.assertNotIn(b"fixture-unlisted", expected)
                ordered = apt_mirror_order(expected)
                self.assertEqual(ordered, [line.split()[0].decode() for line in expected.splitlines()])
        self.assertEqual(len(MIRRORS), 144)
        self.assertEqual(len(FALLBACK_MIRRORS), 195)
        self.assertEqual(self.counted(MIRRORS), (FALLBACK_MIRRORS, 0))

    def test_allowlisted_line_separators_refuse_and_crlf_stays_valid(self):
        for separator in (b"\r", b"\x0b", b"\x0c", b"\x1c", b"\x1d", b"\x1e",
                          "\x85".encode(), "\u2028".encode(), "\u2029".encode()):
            for tag in (b"", b"\tpriority:1"):
                for uri in (b"https://archiv" + separator + b"e.ubuntu.com/ubuntu",
                            separator + b"https://archive.ubuntu.com/ubuntu"):
                    with self.subTest(separator=separator, tagged=bool(tag)):
                        with self.assertRaises(mirror.Refusal):
                            mirror.rewrite_mirror_list(uri + tag + b"\n")
        self.assertEqual(self.counted(MIRRORS.replace(b"\n", b"\r\n")),
                         (FALLBACK_MIRRORS, 0))

    def test_omission_shape_fences(self):
        host = "fixture-unlisted.ubuntu.com"
        tokens = [f"ftp://{host}/ubuntu", f"https://user@{host}/ubuntu",
                  f"http://{host}:80/ubuntu", f"https://{host.upper()}/ubuntu",
                  f"https://{host}/other", f"https://{host}/ubuntu-ports",
                  f"https://{host}/ubuntu?q=1", f"https://{host}/ubuntu#f",
                  "http://ubuntu.com/ubuntu", "http://x.ubuntu.com./ubuntu",
                  "http://ubuntu.com.evil.invalid/ubuntu", "http://a_b.ubuntu.com/ubuntu",
                  "http://" + "a" * 64 + ".ubuntu.com/ubuntu",
                  "http://" + ("a" * 60 + ".") * 4 + "ubuntu.com/ubuntu",
                  "http://foreign.invalid/ubuntu", f"\x01http://{host}/ubuntu",
                  f"\x7fhttp://{host}/ubuntu", f"HTTP://{host}/ubuntu",
                  f"http://{host}/ubuntu?", f"http://{host}/ubuntu#",
                  "http://fixture%2dunlisted.ubuntu.com/ubuntu",
                  f"http://{host}\\/ubuntu", "http://xn--fixture.ubuntu.com/ubuntu",
                  "http://\u00e9.ubuntu.com/ubuntu"]
        tokens += [chr(c) + f"http://{host}/ubuntu" for c in range(1, 32) if c not in (9, 10, 13)]
        tokens += [f"\u0085http://{host}/ubuntu", f"\u00a0http://{host}/ubuntu"]
        for token in tokens:
            with self.subTest(token=token), self.assertRaises(mirror.Refusal):
                mirror.rewrite_mirror_list(MIRRORS + (token + "\n").encode("utf-8"))

    def test_omission_active_bounds_and_fallback_required(self):
        retained = b"http://archive.ubuntu.com/ubuntu\tpriority:2\n"
        dropped = b"http://fixture-unlisted.ubuntu.com/ubuntu\n"
        expected = b"https://mirrors.edge.kernel.org/ubuntu/\tpriority:1\n" + retained.replace(b":2", b":3")
        self.assertEqual(self.counted(retained + dropped * 15), (expected, 15))
        self.assertEqual(self.counted(retained + dropped * 2), (expected, 2))
        for data in (dropped, dropped * 16, retained + dropped * 16, retained * 16 + dropped,
                     b"#" + b"x" * 4096 + b"\n" + retained):
            with self.subTest(size=len(data)), self.assertRaises(mirror.Refusal):
                mirror.rewrite_mirror_list(data)
        # Input fits; Kernel + preserved comment make output exceed 4 KiB.
        data = retained + b"#" + b"x" * (4095 - len(retained))
        self.assertEqual(len(data), 4096)
        with self.assertRaises(mirror.Refusal):
            mirror.rewrite_mirror_list(data)

    def test_omission_keeps_comments_ties_untagged_and_priority_shift(self):
        before = (b"# fixed\n\nhttp://archive.ubuntu.com/ubuntu priority:2\n"
                  b"http://fixture-unlisted.ubuntu.com/ubuntu priority:2\n"
                  b"http://security.ubuntu.com/ubuntu priority:2\n"
                  b"  http://archive.ubuntu.com/ubuntu  \n")
        expected = (b"https://mirrors.edge.kernel.org/ubuntu/\tpriority:1\n# fixed\n\n"
                    b"http://archive.ubuntu.com/ubuntu\tpriority:3\n"
                    b"http://security.ubuntu.com/ubuntu\tpriority:3\n"
                    b"  http://archive.ubuntu.com/ubuntu  \n")
        self.assertEqual(self.counted(before), (expected, 1))

    def test_omission_publication_exact_plan_and_second_run_refusal(self):
        for before, expected in self.omission_cases():
            with tempfile.TemporaryDirectory() as directory:
                root, source = make_tree(directory)
                listing = root / "apt-mirrors.txt"
                listing.write_bytes(before)
                direct = root / "sources.list"
                original = b"deb http://archive.ubuntu.com/ubuntu resolute main\n"
                direct.write_bytes(original)
                vendor = root / "sources.list.d" / "vendor.list"
                vendor.write_bytes(b"deb https://foreign.invalid/repo stable main\n")
                self.assertEqual(self.apply_owned(root), (2, 1))
                self.assertEqual(listing.read_bytes(), expected)
                self.assertNotIn(b"fixture-unlisted", listing.read_bytes())
                self.assertEqual(source.read_bytes(), INDIRECT_SOURCE)
                self.assertEqual(direct.read_bytes(), b"deb https://mirrors.edge.kernel.org/ubuntu resolute main\n")
                self.assertEqual(vendor.read_bytes(), b"deb https://foreign.invalid/repo stable main\n")
                snapshot = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
                with patch.object(mirror.os, "replace") as publish:
                    with self.assertRaises(mirror.Refusal):
                        mirror._apply(root, fixture_reader, fixture_directory)
                publish.assert_not_called()
                self.assertEqual({p: p.read_bytes() for p in snapshot}, snapshot)

    def test_omission_unknown_tail_and_kernel_anywhere_never_publish(self):
        dropped = b"http://fixture-unlisted.ubuntu.com/ubuntu\n"
        kernel = b"https://mirrors.edge.kernel.org/ubuntu/ priority:1\n"
        invalid = [b"http://foreign.invalid/ubuntu\n", b"bad\n", kernel, kernel * 2,
                   dropped.rstrip() + b" priority:-1\n", dropped.rstrip() + b" priority:1 extra\n",
                   dropped.rstrip() + b" priority:1 priority:2\n",
                   b"mirror+file:/etc/apt/apt-mirrors.txt\n"]
        cases = [MIRRORS + dropped + tail for tail in invalid]
        cases += [kernel + MIRRORS + dropped, MIRRORS + kernel + dropped]
        for before in cases:
            with self.subTest(size=len(before)), tempfile.TemporaryDirectory() as directory:
                root, _ = make_tree(directory)
                (root / "apt-mirrors.txt").write_bytes(before)
                (root / "sources.list").write_bytes(b"deb http://archive.ubuntu.com/ubuntu resolute main\n")
                snapshot = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
                with patch.object(mirror.os, "replace") as publish:
                    with self.assertRaises(mirror.Refusal):
                        mirror._apply(root, fixture_reader, fixture_directory)
                publish.assert_not_called()
                self.assertEqual({p: p.read_bytes() for p in snapshot}, snapshot)
                self.assertFalse(any(root.rglob(".arxcovo-mirror-*")))

    def test_omission_does_not_extend_direct_source_trust(self):
        uri = b"http://fixture-unlisted.ubuntu.com/ubuntu"
        for data, suffix in [(b"deb " + uri + b" resolute main\n", ".list"),
                             (INDIRECT_SOURCE.replace(mirror.MIRROR_LIST.encode(), uri), ".sources")]:
            with self.subTest(suffix=suffix), self.assertRaises(mirror.Refusal):
                mirror.rewrite(data, suffix, indirect=True)
        with tempfile.TemporaryDirectory() as directory:
            root, source = make_tree(directory)
            source.write_bytes(INDIRECT_SOURCE.replace(mirror.MIRROR_LIST.encode(), b"http://archive.ubuntu.com/ubuntu"))
            self.assertEqual(self.apply_owned(root), (1, 0))
            self.assertEqual((root / "apt-mirrors.txt").read_bytes(), MIRRORS)

    def test_main_success_has_only_fixed_count_tokens(self):
        for result in ((1, 0), (2, 1), (1, 15)):
            with patch.object(mirror.sys, "argv", ["ubuntu_mirror.py"]), \
                 patch.object(mirror, "apply", return_value=result), \
                 contextlib.redirect_stdout(io.StringIO()) as out, \
                 contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(mirror.main(), 0)
            self.assertEqual(out.getvalue(), f"ubuntu-mirror-updated:{result[0]}\nubuntu-mirror-omitted:{result[1]}\n")
            self.assertEqual(err.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
