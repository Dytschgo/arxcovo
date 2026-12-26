"""Pure controls for the R2 launcher and stage receipts."""

from contextlib import contextmanager, nullcontext
import errno
import ast
import hashlib
import inspect
import io
import json
import math
import os
from pathlib import Path, PurePosixPath
import stat
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import get_ident
from types import SimpleNamespace
import time
import unittest
from unittest.mock import ANY, Mock, call, patch

import fixture
import isolation
import run


def elf():
    loader = b"/lib64/ld-linux-x86-64.so.2\0"
    header = bytearray(64)
    header[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", header, 16, 3, 62, 1)
    struct.pack_into("<Q", header, 32, 64)
    struct.pack_into("<HHH", header, 52, 64, 56, 2)
    return (bytes(header)
            + struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, 64, 64, 4096)
            + struct.pack("<IIQQQQQQ", 3, 4, 176, 0, 0, len(loader), len(loader), 1)
            + loader)


class FixtureTests(unittest.TestCase):
    def test_closed_pins(self):
        pins = fixture.load_pins()
        for key, value in (("data_bytes", 268435455), ("block_size", 512), ("dev_bytes", True),
                           ("extra", 0), ("userland", "latest")):
            with self.subTest(key=key):
                modified = {**pins, "rootfs": {**pins["rootfs"], key: value}}
                with self.assertRaisesRegex(fixture.Refusal, "pins-schema"):
                    fixture.check_pins(modified)
        profiles = pins["host"]["profiles"]
        for replacement in (
            profiles[:1],
            [profiles[0], profiles[0]],
            [{**profiles[0], "variants": profiles[1]["variants"]}, *profiles[1:]],
            [{**profiles[0], "variants": []}, *profiles[1:]],
            [*profiles[:2], {**profiles[2], "variants": [profiles[2]["variants"][0], profiles[2]["variants"][0]]}],
            [{**profiles[0], "variants": [{**profiles[0]["variants"][0], "extra": "x"}]}, *profiles[1:]],
        ):
            modified = {**pins, "host": {**pins["host"], "profiles": replacement}}
            with self.assertRaisesRegex(fixture.Refusal, "pins-schema"):
                fixture.check_pins(modified)
        for bad_profiles in (
            [],
            [profiles[0], {**profiles[0], "variants": profiles[1]["variants"]}],
            [{**profiles[0], "variants": []}],
            [{**profiles[0], "variants": [profiles[0]["variants"][0], profiles[0]["variants"][0]]}],
            [{**profiles[0], "variants": [profiles[0]["variants"][0],
                                          {**profiles[0]["variants"][0], "systemd_package": "255.4-1ubuntu8.99"}]}],
            [{**profiles[0], "variants": [{"kernel": "", "systemd_package": "255.4-1ubuntu8.18"}]}],
            [{**profiles[0], "variants": [{"kernel": "7.0.0-1014-aws", "systemd_package": 123}]}],
        ):
            with self.assertRaisesRegex(fixture.Refusal, "pins-schema"):
                fixture.check_host_profiles(bad_profiles)
        with self.assertRaisesRegex(fixture.Refusal, "duplicate-json-key"):
            json.loads('{"host": 1, "host": 2}', object_pairs_hook=fixture.unique_pairs)

    def test_elf_checks_machine_interpreter_bounds_and_executable_segment(self):
        data = elf()
        fixture.inspect_elf(io.BytesIO(data), len(data))
        for offset, byte in ((0, 0), (18, 183), (32, 255), (56, 65), (68, 4), (176, 0)):
            with self.subTest(offset=offset):
                changed = bytearray(data)
                changed[offset] = byte
                with self.assertRaisesRegex(fixture.Refusal, "elf-"):
                    fixture.inspect_elf(io.BytesIO(changed), len(changed))

    def test_live_client_credentials_have_agent_private_parent(self):
        for node, options in (("a", {}), ("b", {"founder_key": [1] * 32})):
            with self.subTest(node=node):
                root = Path("/data")
                with patch.object(fixture, "private_directory") as directory, patch.object(
                    fixture, "record_json"
                ) as record, patch.object(type(root), "symlink_to"):
                    fixture.install_live(root, node, **options)

                clients = root / "clients"
                self.assertEqual([entry for entry in directory.call_args_list if entry.args[0] == clients],
                                 [call(clients, 0o700, 21073, 21073)])
                self.assertEqual(
                    [(entry.args[0], entry.args[2], entry.args[3]) for entry in record.call_args_list
                     if entry.args[0].parent == clients],
                    [(clients / name, 21073, 0o400) for name in ("fixture.json", "foreign.json")],
                )

    def test_anchor_artifact_is_bound_to_the_exact_rust_library_test_and_receipt(self):
        target = PurePosixPath("/work/target")
        work = target.parent
        proofs = PurePosixPath("/proof")
        executable = target / "debug/deps/arxd-0123456789abcdef"
        raw_elf = elf()
        identity = {"head": "a"*40, "run": "1", "attempt": "2"}
        link = {
            "reason": "compiler-artifact", "manifest_path": str(work / "crates/arxd/Cargo.toml"),
            "target": {"name": "arxd", "kind": ["lib"]}, "profile": {"test": True},
            "executable": str(executable),
        }
        finish = {"reason": "build-finished", "success": True}

        def select(messages, **changes):
            raw = "\n".join(map(json.dumps, messages)).encode("ascii")
            receipt = {
                **identity, "schema": "arxcovo/c16-anchor/1", "target_dir": str(target),
                "executable": str(executable), "sha256": hashlib.sha256(raw_elf).hexdigest(),
                "bytes": len(raw_elf), "messages_sha256": hashlib.sha256(raw).hexdigest(),
                "selector": fixture.ANCHOR_TEST, **changes,
            }
            files = {
                "c16-anchor-build.jsonl": (raw, 100),
                "c16-anchor-receipt.json": (json.dumps(receipt).encode("ascii"), 200),
                executable.name: (raw_elf, 60),
            }

            @contextmanager
            def opened(path, _owners, limit, **options):
                limits[path.name] = (limit, options.get("executable", False))
                data, stamp = files[path.name]
                yield io.BytesIO(data), SimpleNamespace(st_size=len(data), st_mtime_ns=stamp)

            with patch.object(fixture, "Path", PurePosixPath), patch.object(fixture, "open_artifact", opened), \
                 patch.object(fixture, "remaining", return_value=10):
                return fixture.select_anchor_probe(str(target), work, 1001, proofs, identity, 100)

        limits = {}
        self.assertEqual(select([link, finish]), (executable, hashlib.sha256(raw_elf).hexdigest()))
        # ADR 0037 A5: the unoptimized arxd library test binary is 269,116,488 bytes.
        self.assertEqual(limits[executable.name], (512*fixture.MIB, True))
        for rows, changes, category in (
            ([link, link, finish], {}, "anchor-build-messages"),
            ([{**link, "target": {"name": "arxd", "kind": ["bin"]}}, finish], {}, "anchor-build-messages"),
            ([link, finish], {"attempt": "1"}, "anchor-receipt"),
            ([link, finish], {"selector": "another-item"}, "anchor-receipt"),
            ([link, finish], {"executable": "/wrong/arxd-0123456789abcdef"}, "anchor-path"),
            ([link, finish], {"sha256": "b"*64}, "anchor-digest"),
        ):
            with self.subTest(category=category), self.assertRaisesRegex(fixture.Refusal, category):
                select(rows, **changes)

    def test_binary_artifacts_open_up_to_512_mib(self):
        self.assertEqual(fixture.BINARY_BYTES, 512*fixture.MIB)

        class Admitted(Exception):
            pass

        def opened(size, mode=stat.S_IFREG | 0o755):
            metadata = SimpleNamespace(st_mode=mode, st_uid=0, st_nlink=1, st_size=size)
            path = SimpleNamespace(lstat=lambda: metadata)
            # The POSIX-only open flags are absent on Windows unit-test hosts.
            with patch.object(fixture, "plain_path", return_value=path), \
                 patch.object(fixture.os, "O_NOFOLLOW", 0, create=True), \
                 patch.object(fixture.os, "O_NONBLOCK", 0, create=True), \
                 patch.object(fixture.os, "O_CLOEXEC", 0, create=True), \
                 patch.object(fixture.os, "open", side_effect=Admitted) as open_:
                with fixture.open_artifact(path, (0, 1001), fixture.BINARY_BYTES, executable=True):
                    pass
            return open_

        for size in (256*fixture.MIB + 1, 269_116_488, 512*fixture.MIB):
            with self.subTest(admitted=size), self.assertRaises(Admitted):
                opened(size)
        for size in (0, 512*fixture.MIB + 1):
            with self.subTest(refused=size), self.assertRaisesRegex(fixture.Refusal, "^artifact-type-size$"):
                opened(size)

    def test_rootfs_stages_daemon_and_anchor_under_binary_bound(self):
        # Staging must not re-impose a lower cap than selection on the same binaries.
        tree = ast.parse(inspect.getsource(fixture.stage_rootfs))
        limits = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "stage_copy":
                destination = ast.unparse(node.args[1])
                limit = next((ast.unparse(keyword.value) for keyword in node.keywords if keyword.arg == "limit"), None)
                limits[destination] = limit
        self.assertEqual(limits["tree / 'fixture/arxd'"], "BINARY_BYTES")
        self.assertEqual(limits["tree / 'fixture/c16-anchor'"], "BINARY_BYTES")
        pins = fixture.load_pins()["rootfs"]
        self.assertEqual((pins["bytes"], pins["data_bytes"]), (1536*fixture.MIB, 256*fixture.MIB))

    def test_stream_copy_and_short_or_surplus_input(self):
        end = fixture.time.monotonic() + 1
        result = io.BytesIO()
        data = elf()
        actual = fixture.stream_hash(io.BytesIO(data), len(data), end, result)
        self.assertEqual(actual, hashlib.sha256(data).hexdigest())
        self.assertEqual(result.getvalue(), data)
        for size, reason in ((len(data)+1, "truncated"), (len(data)-1, "surplus")):
            with self.subTest(size=size):
                with self.assertRaisesRegex(fixture.Refusal, reason):
                    fixture.stream_hash(io.BytesIO(data), size, end)

    def test_no_follow_ancestors_and_file_modes(self):
        writable = SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o777)
        link = SimpleNamespace(st_uid=0, st_mode=stat.S_IFLNK | 0o755)
        with self.assertRaisesRegex(fixture.Refusal, "absolute-path"):
            fixture.plain_path(Path("stage/../artifact"), (0,), directory=False)
        # Substitute each ancestor's observed kernel metadata on any unit-test host.
        for observed in (writable, link):
            parent = SimpleNamespace(lstat=lambda: observed)
            path = SimpleNamespace(is_absolute=lambda: True, parts=("/", "stage", "artifact"),
                                   anchor="/", parents=(parent,))
            with self.assertRaisesRegex(fixture.Refusal, "unsafe-ancestor"):
                fixture.plain_path(path, (0,), directory=False)
        for altered in (stat.S_IFLNK | 0o755, stat.S_IFREG | 0o775, stat.S_IFREG | 0o4755):
            self.assertFalse(fixture.protected_mode(SimpleNamespace(st_uid=0, st_mode=altered, st_nlink=1), (0,)))

    def test_artifact_selection_rejects_wrong_path_before_open(self):
        root = Path("checkout")
        identity = {"head": "a"*40, "run": "1", "attempt": "1"}
        with self.assertRaisesRegex(fixture.Refusal, "absolute-path"):
            fixture.select_daemon("relative/target", root, 123, root / "proof", identity, 0)
        with self.assertRaisesRegex(fixture.Refusal, "absolute-path"):
            fixture.select_daemon("/tmp/../target", root, 123, root / "proof", identity, 0)

    def test_artifact_selection_binds_elf_to_checked_build_receipt(self):
        workspace = Path("/work/arxcovo")
        proof_root = Path("/work/_temp/arx-bound-sqlite")
        identity = {"head": "a"*40, "run": "661", "attempt": "1"}
        good_elf = elf()
        good_sha = hashlib.sha256(good_elf).hexdigest()
        other_elf = good_elf + b"\x90" * 16
        self.assertNotEqual(hashlib.sha256(other_elf).hexdigest(), good_sha)

        def build_messages(target):
            return ("\n".join((
                json.dumps({
                    "reason": "build-script-executed",
                    "package_id": "path+file:///work/arxcovo/vendor/libsqlite3-sys-0.35.0#0.35.0",
                    "linked_libs": ["static=sqlite3"],
                    "cfgs": [], "env": [],
                    "out_dir": f"{target.as_posix()}/debug/build/libsqlite3-sys-1234/out",
                }),
                json.dumps({
                    "reason": "compiler-artifact",
                    "manifest_path": "/work/arxcovo/crates/arxd/Cargo.toml",
                    "target": {"name": "arxd", "kind": ["bin"]},
                }),
            )) + "\n").encode("ascii")

        def link_messages(target, *, executable=True, test_profile=False, finished=True):
            artifact = {
                "reason": "compiler-artifact",
                "manifest_path": "/work/arxcovo/crates/arxd/Cargo.toml",
                "target": {"name": "arxd", "kind": ["bin"]},
                "profile": {"test": test_profile},
            }
            if executable is True:
                artifact["executable"] = f"{target.as_posix()}/debug/arxd"
            elif executable is not None:
                artifact["executable"] = executable
            rows = [json.dumps(artifact)]
            if finished:
                rows.append(json.dumps({"reason": "build-finished", "success": True}))
            return ("\n".join(rows) + "\n").encode("ascii")

        def make_receipt(target, messages_bytes, link_bytes, *, sha=good_sha, size=len(good_elf), **overrides):
            body = {
                "schema": "arxcovo/r2-artifact/1",
                "head": identity["head"], "run": identity["run"], "attempt": identity["attempt"],
                "target_dir": target.as_posix(),
                "executable": (target / "debug/arxd").as_posix(),
                "sha256": sha, "bytes": size,
                "build_messages_sha256": hashlib.sha256(messages_bytes).hexdigest(),
                "link_messages_sha256": hashlib.sha256(link_bytes).hexdigest(),
                **overrides,
            }
            return json.dumps(body).encode("ascii")

        def run_select(target_raw, files, candidates=None):
            target = Path(target_raw) if target_raw else workspace / "target"
            profile = target / "debug"
            entries = [profile / "arxd", profile / "arxd.d"] if candidates is None else candidates

            @contextmanager
            def fake_open(path, owners, size, *, executable=False):
                opened[path.as_posix()] = (size, executable)
                data, mtime = files[path.as_posix()]
                yield io.BytesIO(data), SimpleNamespace(st_size=len(data), st_mtime_ns=mtime)

            with patch.object(fixture, "plain_path", side_effect=lambda p, *a, **kw: p), \
                 patch.object(fixture, "open_artifact", side_effect=fake_open), \
                 patch.object(Path, "iterdir", return_value=iter(entries)):
                return fixture.select_daemon(target_raw, workspace, 1001, proof_root, identity,
                                             fixture.time.monotonic() + 5)

        opened = {}

        # Positive: default workspace/target and explicit validated CARGO_TARGET_DIR override.
        for target_raw, effective in (("", workspace / "target"), ("/mnt/custom-target", Path("/mnt/custom-target"))):
            with self.subTest(target=target_raw or "default"):
                msgs = build_messages(effective)
                links = link_messages(effective)
                rcpt = make_receipt(effective, msgs, links)
                files = {
                    (proof_root / "build-messages.jsonl").as_posix(): (msgs, 100),
                    (proof_root / "arxd-build-messages.jsonl").as_posix(): (links, 150),
                    (proof_root / "arxd-receipt.json").as_posix(): (rcpt, 200),
                    (effective / "debug/arxd").as_posix(): (good_elf, 200),
                }
                path, digest = run_select(target_raw, files)
                self.assertEqual(path, effective / "debug/arxd")
                self.assertEqual(digest, good_sha)
                self.assertEqual(opened[(effective / "debug/arxd").as_posix()], (512*fixture.MIB, True))

        # ADR 0037 A5: receipts admit unoptimized debug daemons up to 512 MiB. An admitted
        # oversize receipt then fails only the size binding against the small fixture ELF.
        default_target = workspace / "target"
        msgs = build_messages(default_target)
        links = link_messages(default_target)
        for size, category in ((256*fixture.MIB + 1, "artifact-digest-mismatch"),
                               (512*fixture.MIB, "artifact-digest-mismatch"),
                               (512*fixture.MIB + 1, "artifact-receipt")):
            with self.subTest(receipt_bytes=size), self.assertRaisesRegex(fixture.Refusal, f"^{category}$"):
                run_select("", {
                    (proof_root / "build-messages.jsonl").as_posix(): (msgs, 100),
                    (proof_root / "arxd-build-messages.jsonl").as_posix(): (links, 150),
                    (proof_root / "arxd-receipt.json").as_posix(): (make_receipt(default_target, msgs, links,
                                                                                size=size), 200),
                    (default_target / "debug/arxd").as_posix(): (good_elf, 200),
                })

        # Negative: newer substituted unrelated ELF alongside a plausible receipt must be refused.
        default_target = workspace / "target"
        msgs = build_messages(default_target)
        links = link_messages(default_target)
        rcpt = make_receipt(default_target, msgs, links)
        base_files = {
            (proof_root / "build-messages.jsonl").as_posix(): (msgs, 100),
            (proof_root / "arxd-build-messages.jsonl").as_posix(): (links, 150),
            (proof_root / "arxd-receipt.json").as_posix(): (rcpt, 200),
            (default_target / "debug/arxd").as_posix(): (other_elf, 999),
        }
        with self.assertRaisesRegex(fixture.Refusal, "artifact-digest-mismatch"):
            run_select("", base_files)

        # Same-size substituted valid ELF with different bytes (e_entry) must also be refused.
        same_size_other = bytearray(good_elf)
        same_size_other[24] ^= 0x01
        with self.assertRaisesRegex(fixture.Refusal, "artifact-digest-mismatch"):
            run_select("", {**base_files, (default_target / "debug/arxd").as_posix(): (bytes(same_size_other), 999)})

        # Negative: cargo-check-style link messages without executable field must be refused.
        check_only_links = link_messages(default_target, executable=None)
        with self.assertRaisesRegex(fixture.Refusal, "artifact-link-messages"):
            run_select("", {
                **base_files,
                (proof_root / "arxd-build-messages.jsonl").as_posix(): (check_only_links, 150),
                (proof_root / "arxd-receipt.json").as_posix(): (make_receipt(default_target, msgs, check_only_links), 200),
                (default_target / "debug/arxd").as_posix(): (good_elf, 200),
            })

        # Negative: substituted ELF carrying its own digest in receipt without matching Cargo executable evidence is refused.
        other_sha = hashlib.sha256(other_elf).hexdigest()
        for bad_link_case, bad_links in (
            ("no-executable", check_only_links),
            ("wrong-executable", link_messages(default_target, executable="/tmp/other/arxd")),
            ("test-profile", link_messages(default_target, test_profile=True)),
            ("unfinished", link_messages(default_target, finished=False)),
        ):
            with self.subTest(substituted_with_self_receipt=bad_link_case):
                self_rcpt = make_receipt(default_target, msgs, bad_links, sha=other_sha, size=len(other_elf))
                with self.assertRaisesRegex(fixture.Refusal, "artifact-link-messages"):
                    run_select("", {
                        (proof_root / "build-messages.jsonl").as_posix(): (msgs, 100),
                        (proof_root / "arxd-build-messages.jsonl").as_posix(): (bad_links, 150),
                        (proof_root / "arxd-receipt.json").as_posix(): (self_rcpt, 200),
                        (default_target / "debug/arxd").as_posix(): (other_elf, 999),
                    })

        # Unrelated nonempty build-messages.jsonl is refused.
        unrelated = b'{"reason":"note","message":"unrelated"}\n'
        with self.assertRaisesRegex(fixture.Refusal, "artifact-build-messages"):
            run_select("", {
                (proof_root / "build-messages.jsonl").as_posix(): (unrelated, 100),
                (proof_root / "arxd-build-messages.jsonl").as_posix(): (links, 150),
                (proof_root / "arxd-receipt.json").as_posix(): (make_receipt(default_target, unrelated, links), 200),
                (default_target / "debug/arxd").as_posix(): (good_elf, 200),
            })

        # Mismatched digests, mismatched HEAD, stale binary, and multiple candidates are refused.
        for label, override_files, candidates, pattern in (
            ("binding-build", {(proof_root / "arxd-receipt.json").as_posix(): (make_receipt(default_target, b"wrong", links), 200),
                               (default_target / "debug/arxd").as_posix(): (good_elf, 200)}, None, "artifact-receipt-binding"),
            ("binding-link", {(proof_root / "arxd-receipt.json").as_posix(): (make_receipt(default_target, msgs, b"wrong"), 200),
                              (default_target / "debug/arxd").as_posix(): (good_elf, 200)}, None, "artifact-receipt-binding"),
            ("head", {(proof_root / "arxd-receipt.json").as_posix(): (make_receipt(default_target, msgs, links, head="b"*40), 200),
                      (default_target / "debug/arxd").as_posix(): (good_elf, 200)}, None, "artifact-receipt-identity"),
            ("stale", {(default_target / "debug/arxd").as_posix(): (good_elf, 50)}, None, "stale-artifact"),
            ("multiple", {(default_target / "debug/arxd").as_posix(): (good_elf, 200)},
             [default_target / "debug/arxd", default_target / "debug/arxd-alt"], "artifact-candidates"),
        ):
            with self.subTest(case=label):
                with self.assertRaisesRegex(fixture.Refusal, pattern):
                    run_select("", {**base_files, **override_files}, candidates=candidates)

    def test_loader_scan_checks_dynamic_elf_and_skips_relocatable_inputs(self):
        @contextmanager
        def opened(raw):
            yield io.BytesIO(raw), SimpleNamespace(st_size=len(raw))

        shared = bytearray(elf())
        struct.pack_into("<I", shared, 120, 2)  # PT_DYNAMIC without PT_INTERP
        relocatable = bytearray(shared)
        struct.pack_into("<H", relocatable, 16, 1)  # ET_REL
        wrong_loader = elf().replace(b"/lib64/", b"/lib32/")
        for raw, expected in ((shared, True), (relocatable, False), (b"!<arch>\n", False), (elf(), False)):
            with self.subTest(expected=expected), patch.object(
                fixture, "open_artifact", return_value=opened(raw),
            ):
                self.assertEqual(fixture.dynamic_elf(Path("input"), (0,)), expected)
        with patch.object(fixture, "open_artifact", return_value=opened(wrong_loader)), self.assertRaisesRegex(fixture.Refusal, "elf-interpreter"):
            fixture.dynamic_elf(Path("input"), (0,))

    def test_live_loader_closure_includes_the_rust_and_gcc_linker_inputs(self):
        root = PurePosixPath("/toolchain")
        rust_bin = root / "lib/rustlib/x86_64-unknown-linux-gnu/bin"
        rust_tools = [rust_bin / "rust-lld", rust_bin / "gcc-ld/ld.lld"]
        system_tools = [PurePosixPath(name) for name in (
            "/usr/bin/x86_64-linux-gnu-as", "/usr/bin/x86_64-linux-gnu-ld",
            "/usr/lib/gcc/x86_64-linux-gnu/13/liblto_plugin.so",
        )]
        archive = root / "lib/stdlib.rlib"
        dependencies = ("libz.so.1", "libstdc++.so.6", "libbfd.so", "libctf.so.0", "libsframe.so.1")

        def ldd(_tool, _end, path, **_options):
            name = dict(zip(rust_tools + system_tools, dependencies))[path]
            return f"\t{name} => /lib/x86_64-linux-gnu/{name} (0x1234)\n"

        files, links = {}, {}
        with patch.object(fixture, "Path", PurePosixPath), patch.object(
            fixture, "dynamic_elf", side_effect=lambda path, _owners: path != archive
        ), patch.object(fixture, "host_file", side_effect=lambda path, *_: path), patch.object(
            fixture, "host_command", side_effect=ldd
        ) as cmds:
            fixture.add_loader_closure(files, [*rust_tools, *system_tools, archive, rust_tools[0]],
                                       root, (0, 1001), 10, {}, links)
            self.assertEqual([item.args[2] for item in cmds.call_args_list], rust_tools + system_tools)
            self.assertEqual(cmds.call_args_list[0].kwargs["env"]["LD_LIBRARY_PATH"], "/toolchain/lib")
            self.assertNotIn("LD_LIBRARY_PATH", cmds.call_args_list[-1].kwargs["env"])
            self.assertEqual(set(files), {f"usr/lib/x86_64-linux-gnu/{name}" for name in dependencies})
            cmds.side_effect = None
            cmds.return_value = "libmissing.so => not found\n"
            with self.assertRaisesRegex(fixture.Refusal, "loader-closure"):
                fixture.add_loader_closure({}, [rust_tools[0]], root, (0, 1001), 10, {}, {})

    def test_rust_linker_alias_keeps_its_canonical_origin(self):
        root = PurePosixPath("/toolchain")
        alias = root / "lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld/ld.lld"
        target = alias.parent.parent / "rust-lld"
        files, links = {}, {}
        with patch.object(fixture, "host_file", return_value=target):
            fixture.rust_image_input(alias, root, (0, 1001), files, links)
        self.assertEqual(files, {"opt/rust/" + target.relative_to(root).as_posix(): target})
        self.assertEqual(links, {"opt/rust/" + alias.relative_to(root).as_posix(): "../rust-lld"})

    def test_pinned_gnu_scripts_enumerate_absolute_and_gcc_search_inputs(self):
        inputs = [
            (b"/* glibc */ OUTPUT_FORMAT(elf64-x86-64)\n"
             b"GROUP ( /lib/x86_64-linux-gnu/libc.so.6 /usr/lib/x86_64-linux-gnu/libc_nonshared.a "
             b"AS_NEEDED ( /lib64/ld-linux-x86-64.so.2 ) )\n",
             ["/lib/x86_64-linux-gnu/libc.so.6", "/usr/lib/x86_64-linux-gnu/libc_nonshared.a",
              "/lib64/ld-linux-x86-64.so.2"]),
            (b"GROUP ( libgcc_s.so.1 -lgcc )\n", ["libgcc_s.so.1", "-lgcc"]),
            (elf(), []),
        ]

        @contextmanager
        def opened(raw):
            yield io.BytesIO(raw), SimpleNamespace(st_size=len(raw))

        for script, expected in inputs:
            with patch.object(fixture, "open_artifact", return_value=opened(script)):
                self.assertEqual(fixture.gnu_linker_inputs(Path("ld-script"), (0,)), expected)
        for script in (b"INCLUDE /etc/private", b"GROUP ( /etc/private.so )", b"GROUP ( ../libc.so )"):
            with patch.object(fixture, "open_artifact", return_value=opened(script)), self.assertRaisesRegex(
                fixture.Refusal, "linker-script-"
            ):
                fixture.gnu_linker_inputs(Path("ld-script"), (0,))

    def test_gcc_multiarch_search_paths_canonicalize_for_manifest(self):
        ubuntu_lookups = {
            "/usr/libexec/gcc/x86_64-linux-gnu/13/cc1": "usr/libexec/gcc/x86_64-linux-gnu/13/cc1",
            "/usr/lib/gcc/x86_64-linux-gnu/13/libgcc.a": "usr/lib/gcc/x86_64-linux-gnu/13/libgcc.a",
            "/usr/lib/gcc/x86_64-linux-gnu/13/../../../x86_64-linux-gnu/crt1.o": "usr/lib/x86_64-linux-gnu/crt1.o",
            "/usr/lib/gcc/x86_64-linux-gnu/13/../../../x86_64-linux-gnu/Scrt1.o": "usr/lib/x86_64-linux-gnu/Scrt1.o",
            "/usr/lib/gcc/x86_64-linux-gnu/13/../../../x86_64-linux-gnu/crti.o": "usr/lib/x86_64-linux-gnu/crti.o",
            "/usr/lib/gcc/x86_64-linux-gnu/13/../../../x86_64-linux-gnu/crtn.o": "usr/lib/x86_64-linux-gnu/crtn.o",
            "/usr/lib/gcc/x86_64-linux-gnu/13/../../../x86_64-linux-gnu/libc.so": "usr/lib/x86_64-linux-gnu/libc.so",
            "/usr/lib/gcc/x86_64-linux-gnu/13/../../../../lib/x86_64-linux-gnu/libc_nonshared.a":
                "usr/lib/x86_64-linux-gnu/libc_nonshared.a",
        }
        canonical_map = {
            **{raw: "/" + key for raw, key in ubuntu_lookups.items()},
            **{"/" + key: "/" + key for key in ubuntu_lookups.values()},
        }
        for raw, expected in ubuntu_lookups.items():
            with self.subTest(raw=raw):
                relative, traversed = fixture.stage_compiler_path(raw, resolve=canonical_map.__getitem__)
                self.assertEqual(relative, expected)
                self.assertNotIn("..", PurePosixPath(relative).parts)
                if ".." in raw:
                    self.assertIn("usr/lib/gcc/x86_64-linux-gnu/13", traversed)

        # Escapes, bare unfound names, trailing slashes/dots, and symlink-before-parent divergence must fail.
        for bad in (
            "crt1.o",
            "/tmp/crt1.o",
            "/usr/lib/gcc/x86_64-linux-gnu/13/../../../../../etc/passwd",
            "/usr/../../etc/shadow",
            "/usr/lib/x86_64-linux-gnu/crt1.o/",
            "/usr/lib/x86_64-linux-gnu/crt1.o/.",
            "/usr/lib/./x86_64-linux-gnu/crt1.o",
        ):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(fixture.Refusal, "compiler-input-path"):
                    fixture.stage_compiler_path(bad)
        with self.assertRaisesRegex(fixture.Refusal, "compiler-input-path"):
            fixture.stage_compiler_path(
                "/usr/lib/symlinked/../x86_64-linux-gnu/crt1.o",
                resolve=lambda item: "/usr/other/crt1.o" if "symlinked" in item else "/usr/lib/x86_64-linux-gnu/crt1.o",
            )

    def test_tool_vetting_accepts_valid_aliases_and_rejects_broken_suffixes(self):
        dir_ok = SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755)
        reg_ok = SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o755)
        suid_ok = SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o4755)
        lnk_ok = SimpleNamespace(st_uid=0, st_mode=stat.S_IFLNK | 0o777)

        def make_fs(extra_stats=None, extra_links=None):
            stats = {
                "/": dir_ok, "/usr": dir_ok, "/usr/bin": dir_ok, "/usr/sbin": dir_ok,
                "/bin": lnk_ok, "/sbin": lnk_ok,
                "/usr/bin/git": reg_ok,
                "/usr/bin/mount": suid_ok,
                "/usr/bin/gcc": lnk_ok,
                "/usr/bin/gcc-13": lnk_ok,
                "/usr/bin/x86_64-linux-gnu-gcc-13": reg_ok,
                "/usr/sbin/ip": lnk_ok,
                "/usr/bin/ip": reg_ok,
                **(extra_stats or {}),
            }
            links = {
                "/bin": "usr/bin", "/sbin": "usr/sbin",
                "/usr/bin/gcc": "gcc-13",
                "/usr/bin/gcc-13": "x86_64-linux-gnu-gcc-13",
                "/usr/sbin/ip": "/bin/ip",
                **(extra_links or {}),
            }
            return stats.__getitem__, links.__getitem__

        lstat_fn, readlink_fn = make_fs()
        self.assertEqual(fixture.vet_tool("/usr/bin/git", lstat=lstat_fn, readlink=readlink_fn), "/usr/bin/git")
        self.assertEqual(fixture.vet_tool("/usr/bin/mount", lstat=lstat_fn, readlink=readlink_fn), "/usr/bin/mount")
        self.assertEqual(fixture.vet_tool("/usr/bin/gcc", lstat=lstat_fn, readlink=readlink_fn),
                         "/usr/bin/x86_64-linux-gnu-gcc-13")
        self.assertEqual(fixture.vet_tool("/usr/sbin/ip", lstat=lstat_fn, readlink=readlink_fn), "/usr/bin/ip")

        # Sibling-relative ../bin/ip alias is also accepted cleanly.
        lstat_fn, readlink_fn = make_fs(extra_links={"/usr/sbin/ip": "../bin/ip"})
        self.assertEqual(fixture.vet_tool("/usr/sbin/ip", lstat=lstat_fn, readlink=readlink_fn), "/usr/bin/ip")

        # Broken trailing-slash, terminal-dot, out-of-policy, unsafe ownership/mode, bad /bin alias, and cycles fail.
        for label, extra_stats, extra_links in (
            ("trailing-slash-merged", None, {"/usr/sbin/ip": "/bin/ip/"}),
            ("trailing-slash-abs", None, {"/usr/sbin/ip": "/usr/bin/ip/"}),
            ("trailing-slash-rel", None, {"/usr/bin/gcc": "gcc-13/"}),
            ("terminal-dot-merged", None, {"/usr/sbin/ip": "/bin/ip/."}),
            ("terminal-dot-abs", None, {"/usr/sbin/ip": "/usr/bin/ip/."}),
            ("terminal-dot-rel", None, {"/usr/bin/gcc": "gcc-13/."}),
            ("bare-dot", None, {"/usr/bin/gcc": "."}),
            ("out-of-policy", None, {"/usr/sbin/ip": "/tmp/ip"}),
            ("bad-merged-bin", None, {"/bin": "/tmp/bin"}),
            ("non-root-link", {"/usr/sbin/ip": SimpleNamespace(st_uid=1000, st_mode=stat.S_IFLNK | 0o777)}, None),
            ("writable-dir", {"/usr/sbin": SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o775)}, None),
            ("writable-leaf", {"/usr/bin/ip": SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o775)}, None),
            ("cycle", None, {"/usr/bin/gcc": "gcc-13", "/usr/bin/gcc-13": "gcc"}),
        ):
            with self.subTest(case=label):
                ls, rl = make_fs(extra_stats, extra_links)
                target_path = "/usr/bin/gcc" if "rel" in label or label in ("bare-dot", "cycle") else "/usr/sbin/ip"
                with self.assertRaisesRegex(fixture.Refusal, "runner-tool"):
                    fixture.vet_tool(target_path, lstat=ls, readlink=rl)

        # Unvetted host_command refuses before spawning capture.
        with patch.object(fixture, "capture") as mocked_capture:
            with self.assertRaisesRegex(fixture.Refusal, "tool-unvetted"):
                fixture.host_command("git", 1, "--version")
            mocked_capture.assert_not_called()

    def test_capture_timeout_kills_reaps_and_raises_refusal(self):
        fake_stdout = SimpleNamespace(fileno=lambda: 3, close=lambda: None)
        killed = []
        waits = []

        class FakePopen:
            def __init__(self, *args, **kwargs):
                self.pid = 4242
                self.stdout = fake_stdout
                self.alive = True

            def poll(self):
                return None if self.alive else -9

            def wait(self, timeout=None):
                waits.append(timeout)
                if len(waits) == 1:
                    raise subprocess.TimeoutExpired(["fake"], timeout)
                self.alive = False
                return -9

            def kill(self):
                killed.append("kill")
                self.alive = False

        class FakeSelector:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def register(self, fileobj, events):
                pass

            def select(self, timeout):
                return [(None, None)]

        with patch.object(fixture.subprocess, "Popen", FakePopen), \
             patch.object(fixture.selectors, "DefaultSelector", FakeSelector), \
             patch.object(fixture.os, "read", return_value=b""), \
             patch.object(fixture.os, "killpg", side_effect=lambda pid, sig: killed.append((pid, sig)), create=True):
            with self.assertRaisesRegex(fixture.Refusal, "command-deadline"):
                fixture.capture(["/usr/bin/true"], fixture.time.monotonic() + 5)
        self.assertTrue(killed)
        self.assertEqual(len(waits), 2)

    def test_unallocated_short_or_aliased_images_fail(self):
        size = 256*fixture.MIB
        metadata = dict(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_nlink=1, st_size=size, st_blocks=size//512)
        fixture.image_stat(SimpleNamespace(**metadata), size)
        for key, value in (("st_uid", 1), ("st_nlink", 2), ("st_size", size-1), ("st_blocks", 10)):
            with self.subTest(key=key):
                with self.assertRaisesRegex(fixture.Refusal, "image-allocation"):
                    fixture.image_stat(SimpleNamespace(**{**metadata, key: value}), size)

    def test_bounds_fail_before_expanding_output(self):
        output = bytearray(b"ab")
        fixture.checked_output(output, b"c", 3)
        with self.assertRaisesRegex(fixture.Refusal, "command-output-bound"):
            fixture.checked_output(output, b"d", 3)
        self.assertEqual(output, b"abc")
        with self.assertRaisesRegex(fixture.Refusal, "receipt-output-bound"):
            run.encode_receipt({"samples": ["x"*31]}, limit=32)

    def test_manifest_integrity_checked_before_parsing_paths(self):
        with patch.object(fixture, "bounded_read", return_value=b'{"files":{}}'):
            with self.assertRaisesRegex(fixture.Refusal, "manifest-digest"):
                fixture.verify_manifest(Path("root"), {"files": {}}, "0"*64, 0)


class RunnerTests(unittest.TestCase):
    @staticmethod
    def hosted_env(profile):
        head = "a"*40
        return {**run.FIXED, "GITHUB_RUN_ID": "661", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": head,
                "GITHUB_JOB": "linux_build", "GITHUB_WORKFLOW": "CI",
                "GITHUB_WORKFLOW_REF": run.REPO + "/.github/workflows/ci.yml@refs/pull/7/merge",
                "GITHUB_WORKFLOW_SHA": head, "ImageOS": profile["image_os"],
                "ImageVersion": profile["image_version"]}

    def test_userland_mismatch_refuses_before_privileged_resources(self):
        pins = fixture.load_pins()
        mismatch = {**pins, "rootfs": {**pins["rootfs"], "userland": "26.04"}}
        with self.assertRaisesRegex(fixture.Refusal, "offline-userland-input"):
            run.require_userland(mismatch)
        run.require_userland(pins)

    def test_provenance_refuses_mismatched_source_run_attempt_os_and_job(self):
        host = fixture.load_pins()["host"]
        values = self.hosted_env(host["profiles"][0])
        head = values["GITHUB_SHA"]
        receipt, selected = run.provenance(values, host, head)
        self.assertEqual(receipt["head"], head)
        self.assertEqual(receipt["job"], "rust (ubuntu-latest, build)")
        self.assertEqual(selected, host["profiles"][0])
        for key, invalid in (("GITHUB_SHA", "b"*40), ("GITHUB_WORKFLOW_SHA", "b"*40), ("GITHUB_RUN_ID", "../../"),
                             ("GITHUB_RUN_ATTEMPT", "01"), ("GITHUB_WORKFLOW_REF", "another-workflow"),
                             ("ImageOS", "ubuntu26"), ("ImageVersion", "new"), ("GITHUB_REPOSITORY", "outsider/fork"),
                             ("RUNNER_ENVIRONMENT", "self-hosted"), ("GITHUB_JOB", "verify"),
                             ("GITHUB_JOB", "rust"), ("GITHUB_JOB", "linux_test")):
            with self.subTest(key=key):
                with self.assertRaises(fixture.Refusal):
                    run.provenance({**values, key: invalid}, host, head)

    def test_live_sweep_provenance_keeps_workflow_checkout_and_host_pins(self):
        host = fixture.load_pins()["host"]
        profile = host["profiles"][0]
        values = {**self.hosted_env(profile), "GITHUB_JOB": "sweep", "GITHUB_WORKFLOW": "flake-sweep",
                  "GITHUB_WORKFLOW_REF": "Dytschgo/arxcovo/.github/workflows/flake-sweep.yml@refs/heads/main",
                  "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "schedule"}
        head = values["GITHUB_SHA"]
        for event in ("schedule", "workflow_dispatch"):
            with self.subTest(event=event):
                receipt, selected = run.provenance({**values, "GITHUB_EVENT_NAME": event}, host, head, live=True)
                self.assertEqual(receipt["job"], "flake-sweep")
                self.assertEqual(selected, profile)
        for key, invalid in (
            ("GITHUB_JOB", "linux_build"),
            ("GITHUB_WORKFLOW", "CI"),
            ("GITHUB_WORKFLOW_REF", values["GITHUB_WORKFLOW_REF"].replace("flake-sweep.yml", "ci.yml")),
            ("GITHUB_WORKFLOW_REF", values["GITHUB_WORKFLOW_REF"].replace("heads/main", "pull/7/merge")),
            ("GITHUB_WORKFLOW_REF", values["GITHUB_WORKFLOW_REF"].replace("/main", "/topic")),
            ("GITHUB_REF", "refs/heads/topic"),
            ("GITHUB_EVENT_NAME", "pull_request"),
            ("GITHUB_EVENT_NAME", "push"),
            ("GITHUB_EVENT_NAME", ""),
            ("GITHUB_WORKFLOW_SHA", "b" * 40),
            ("ImageVersion", "unknown"),
            ("RUNNER_ENVIRONMENT", "self-hosted"),
            ("GITHUB_REPOSITORY", "other/arxcovo"),
        ):
            with self.subTest(key=key, invalid=invalid), self.assertRaises(fixture.Refusal):
                run.provenance({**values, key: invalid}, host, head, live=True)
        with self.assertRaisesRegex(fixture.Refusal, "^source-workflow-head$"):
            run.provenance(values, host, "b" * 40, live=True)
        with self.assertRaisesRegex(fixture.Refusal, "^hosted-profile$"):
            run.provenance(values, host, head)

    def test_each_runner_profile_requires_its_own_kernel_and_package(self):
        host = fixture.load_pins()["host"]
        vetted = {**fixture.TOOLS, "ip": "/usr/bin/ip"}
        profiles = host["profiles"]
        identities = [(item["image_os"], item["image_version"]) for item in profiles]
        self.assertEqual(len(identities), len(set(identities)))
        self.assertIn(("ubuntu24", "20261122.23.1"), identities)
        for profile in profiles:
            own_kernels = {variant["kernel"] for variant in profile["variants"]}
            other_kernel = next(
                variant["kernel"]
                for item in profiles
                for variant in item["variants"]
                if variant["kernel"] not in own_kernels
            )
            env = self.hosted_env(profile)
            head = env["GITHUB_SHA"]
            end = 1
            for variant in profile["variants"]:
                with self.subTest(image=profile["image_version"], kernel=variant["kernel"]), patch.object(
                    run, "os_version", return_value="24.04"
                ), patch.object(run.os, "uname", create=True) as uname, patch.object(
                    run, "host_command", return_value=variant["systemd_package"]
                ) as package:
                    uname.return_value = SimpleNamespace(release=other_kernel, machine="x86_64")
                    with self.assertRaisesRegex(fixture.Refusal, "^runner-kernel-os$"):
                        run.checked_runner_platform(env, host, head, end, vetted)
                    package.assert_not_called()

                    uname.return_value = SimpleNamespace(release=variant["kernel"], machine="x86_64")
                    receipt = run.checked_runner_platform(env, host, head, end, vetted)
                    package.assert_called_once_with("dpkg", end, "-W", "-f=${Version}", "systemd", tools=vetted)
                    self.assertEqual(receipt["image_version"], profile["image_version"])
                    self.assertEqual(receipt["kernel"], variant["kernel"])
                    self.assertEqual(receipt["systemd"], variant["systemd_package"])

                    package.return_value = variant["systemd_package"] + "-refused"
                    with self.assertRaisesRegex(fixture.Refusal, "^runner-systemd$"):
                        run.checked_runner_platform(env, host, head, end, vetted)

    def test_dual_variant_images_accept_only_the_pinned_aws_and_azure_kernels(self):
        host = fixture.load_pins()["host"]
        vetted = {**fixture.TOOLS, "ip": "/usr/bin/ip"}
        profiles = {(item["image_os"], item["image_version"]): item for item in host["profiles"]}
        end = 1
        accepted = ("7.0.0-1018-aws", "7.0.0-1020-azure")
        refused = ("7.0.0-1021-azure", "7.0.0-1014-aws", "7.0.0-1020", "7.0.0-1020-azure-extra")

        for version in ("20261122.23.1", "20261129.29.1"):
            with self.subTest(image=version):
                self.assertIn(("ubuntu24", version), profiles)
                env = self.hosted_env(profiles[("ubuntu24", version)])
                head = env["GITHUB_SHA"]

                with patch.object(run, "os_version", return_value="24.04"), patch.object(
                    run.os, "uname", create=True
                ) as uname:
                    for kernel in accepted:
                        with self.subTest(accepted_kernel=kernel), patch.object(
                            run, "host_command", return_value="255.4-1ubuntu8.19\n"
                        ) as package:
                            uname.return_value = SimpleNamespace(release=kernel, machine="x86_64")
                            receipt = run.checked_runner_platform(env, host, head, end, vetted)
                            package.assert_called_once_with("dpkg", end, "-W", "-f=${Version}", "systemd", tools=vetted)
                            self.assertEqual(receipt["image_os"], "ubuntu24")
                            self.assertEqual(receipt["image_version"], version)
                            self.assertEqual(receipt["kernel"], kernel)
                            self.assertEqual(receipt["systemd"], "255.4-1ubuntu8.19")

                    for kernel in refused:
                        with self.subTest(refused_kernel=kernel), patch.object(run, "host_command") as package:
                            uname.return_value = SimpleNamespace(release=kernel, machine="x86_64")
                            with self.assertRaisesRegex(fixture.Refusal, "^runner-kernel-os$"):
                                run.checked_runner_platform(env, host, head, end, vetted)
                            package.assert_not_called()

    def test_variant_systemd_check_binds_to_the_matched_variant_only(self):
        host = {
            "os": "24.04",
            "profiles": [
                {
                    "image_os": "ubuntu24",
                    "image_version": "20261122.23.1",
                    "variants": [
                        {"kernel": "7.0.0-1018-aws", "systemd_package": "255.4-1ubuntu8.19"},
                        {"kernel": "7.0.0-1020-azure", "systemd_package": "255.4-1ubuntu8.20"},
                    ],
                },
            ],
        }
        vetted = {**fixture.TOOLS, "ip": "/usr/bin/ip"}
        env = self.hosted_env(host["profiles"][0])
        head = env["GITHUB_SHA"]
        with patch.object(run, "os_version", return_value="24.04"), patch.object(
            run.os, "uname", return_value=SimpleNamespace(release="7.0.0-1020-azure", machine="x86_64"), create=True
        ), patch.object(run, "host_command", return_value="255.4-1ubuntu8.19"):
            with self.assertRaisesRegex(fixture.Refusal, "^runner-systemd$"):
                run.checked_runner_platform(env, host, head, 1, vetted)
        with patch.object(run, "os_version", return_value="24.04"), patch.object(
            run.os, "uname", return_value=SimpleNamespace(release="7.0.0-1020-azure", machine="x86_64"), create=True
        ), patch.object(run, "host_command", return_value="255.4-1ubuntu8.20"):
            receipt = run.checked_runner_platform(env, host, head, 1, vetted)
        self.assertEqual(receipt["kernel"], "7.0.0-1020-azure")
        self.assertEqual(receipt["systemd"], "255.4-1ubuntu8.20")

    def test_duplicate_image_profiles_and_duplicate_variants_are_refused(self):
        base_host = fixture.load_pins()["host"]
        profiles = base_host["profiles"]
        target = profiles[2]
        env = self.hosted_env(target)
        head = env["GITHUB_SHA"]
        vetted = {**fixture.TOOLS, "ip": "/usr/bin/ip"}

        cases = (
            ("duplicate-target-image", [*profiles, {
                "image_os": target["image_os"], "image_version": target["image_version"],
                "variants": [{"kernel": "7.0.0-1099-gcp", "systemd_package": "255.4-1ubuntu8.19"}],
            }], "^runner-image$"),
            ("duplicate-other-image", [profiles[0], profiles[0], target], "^runner-image$"),
            ("duplicate-exact-variant", [*profiles[:2], {
                **target, "variants": [target["variants"][0], target["variants"][0]],
            }], "^runner-kernel-os$"),
            ("duplicate-kernel-different-systemd", [*profiles[:2], {
                **target, "variants": [
                    target["variants"][0],
                    {"kernel": target["variants"][0]["kernel"], "systemd_package": "255.4-1ubuntu8.20"},
                ],
            }], "^runner-kernel-os$"),
            ("duplicate-variant-in-other-profile", [{
                **profiles[0], "variants": [profiles[0]["variants"][0], profiles[0]["variants"][0]],
            }, profiles[1], target], "^runner-kernel-os$"),
            ("empty-variants", [*profiles[:2], {**target, "variants": []}], "^runner-kernel-os$"),
        )
        for label, bad_profiles, pattern in cases:
            bad_host = {**base_host, "profiles": bad_profiles}
            with self.subTest(case=label), patch.object(run, "os_version", return_value="24.04"), patch.object(
                run.os, "uname", return_value=SimpleNamespace(release="7.0.0-1020-azure", machine="x86_64"),
                create=True,
            ), patch.object(run, "host_command") as package:
                with self.assertRaisesRegex(fixture.Refusal, pattern):
                    run.provenance(env, bad_host, head)
                with self.assertRaisesRegex(fixture.Refusal, pattern):
                    run.checked_runner_platform(env, bad_host, head, 1, vetted)
                package.assert_not_called()

        with patch.object(run, "os_version", return_value="24.04"), patch.object(
            run.os, "uname", return_value=SimpleNamespace(release="7.0.0-1020-azure", machine="x86_64"), create=True
        ), patch.object(run, "host_command") as package:
            with self.assertRaisesRegex(fixture.Refusal, "^runner-image$"):
                run.checked_runner_platform({**env, "ImageVersion": "20261199.1.1"}, base_host, head, 1, vetted)
            package.assert_not_called()

    def test_preflight_vets_tools_before_any_host_command(self):
        pins = fixture.load_pins()
        profile = pins["host"]["profiles"][0]
        workspace = run.ROOT
        scratch = workspace.parent.parent / "_temp"
        env = {
            **self.hosted_env(profile),
            "GITHUB_WORKSPACE": str(workspace),
            "RUNNER_TEMP": str(scratch),
            "CARGO_TARGET_DIR": str(workspace / "target"),
        }
        # Refusal during tool vetting must stop before git, dpkg-query or any other command runs.
        with patch.object(run.sys, "platform", "linux"), \
             patch.object(run, "plain_path", side_effect=lambda p, *a, **kw: p), \
             patch.object(run, "vet_tools", side_effect=fixture.Refusal("runner-tool")), \
             patch.object(run, "host_command") as mocked_cmd:
            with self.assertRaisesRegex(fixture.Refusal, "runner-tool"):
                run.checked_metadata(env, pins, 1001, 10)
            mocked_cmd.assert_not_called()

        # When vetting succeeds, vet_tools runs first and callers receive the vetted canonical paths.
        order = []
        vetted = {**fixture.TOOLS, "ip": "/usr/bin/ip", "cc": "/usr/bin/x86_64-linux-gnu-gcc-13"}

        def fake_vet(_tools):
            order.append("vet_tools")
            return vetted

        def fake_cmd(tool, _end, *args, tools=None, **kwargs):
            order.append((tool, tools[tool]))
            if tool == "git":
                return env["GITHUB_SHA"] + "\n"
            raise fixture.Refusal("stop-after-platform")

        with patch.object(run.sys, "platform", "linux"), \
             patch.object(run, "plain_path", side_effect=lambda p, *a, **kw: p), \
             patch.object(run, "vet_tools", side_effect=fake_vet), \
             patch.object(run, "host_command", side_effect=fake_cmd), \
             patch.object(run, "os_version", return_value="24.04"), \
             patch.object(run.os, "uname", return_value=SimpleNamespace(release=profile["variants"][0]["kernel"], machine="x86_64"),
                          create=True):
            with self.assertRaisesRegex(fixture.Refusal, "stop-after-platform"):
                run.checked_metadata(env, pins, 1001, 10)
        self.assertEqual(order[0], "vet_tools")
        self.assertEqual(order[1], ("git", "/usr/bin/git"))
        self.assertEqual(order[2], ("dpkg", "/usr/bin/dpkg-query"))

    def test_closed_dispatch_keeps_dry_inert_and_live_separate(self):
        env = {"SUDO_UID": "1001"}
        with patch.object(run.sys, "platform", "linux"), patch.object(run.os, "geteuid", return_value=0, create=True):
            result = {"first": None, "cleanup": "confirmed"}
            with patch.object(run, "dry_run", return_value=result) as dry, \
                 patch.object(run, "live_run", return_value=result) as live, patch("builtins.print") as output:
                with patch("sys.stderr", new_callable=io.StringIO):
                    for args in ([], ["--mode", "daemon"], ["--mode", "dry", "arxd"],
                                 ["--mod", "dry"], ["--mode", "dry", "--mode", "live"]):
                        with self.subTest(args=args):
                            with self.assertRaises(SystemExit):
                                run.entry(args, env)
                live.assert_not_called()
                self.assertEqual(run.entry(["--mode", "dry"], env), 0)
                dry.assert_called_once_with(env, 1001)
                self.assertTrue(output.call_args.args[0].startswith("R2 receipt "))
                live.assert_not_called()
                self.assertEqual(run.entry(["--mode", "live"], env), 0)
                live.assert_called_once_with(env, 1001)
                dry.assert_called_once_with(env, 1001)
                self.assertTrue(output.call_args.args[0].startswith("C16 receipt "))
        helper = (fixture.HERE / "bootstrap.c").read_text(encoding="ascii")
        inert = helper.split('    dir("/run/r2", 0700);')[1].split('static bool run_id')[0]
        self.assertIn("launch_broker(false);", inert)
        self.assertNotIn("ARXD", inert)
        self.assertIn("live ? ARXD : PROBE", helper)
        self.assertIn('execve(live ? ARXD : PROBE, live ? live_args : dry_args', helper)
        for path in ("run.py", "fixture.py", "isolation.py"):
            text = (fixture.HERE / path).read_text(encoding="ascii")
            for command in ("executor-probe.py", "delegated-build-probe.py", "m3-c13",
                            "cluster join", "cluster mint"):
                self.assertNotIn(command, text)

    def test_first_failure_latched_and_cleanup_runs(self):
        steps = []
        def contain(_end):
            steps.append("contain")
            raise fixture.Refusal("mount-instance")

        resource = SimpleNamespace(contain=contain, cleanup=lambda _end: steps.append("cleanup") or ["unit"])
        receipt = run.Qualification().run(lambda _end: ({}, {}, resource), lambda *_: {})
        self.assertEqual(steps, ["contain", "cleanup"])
        self.assertEqual(receipt["first"], {"phase": "contain", "category": "mount-instance"})
        self.assertEqual(receipt["cleanup_errors"], ["unit"])
        self.assertEqual(receipt["cleanup"], "incomplete")

    def test_probe_exit_diagnostic_is_included_in_the_encoded_failure_receipt(self):
        identity = {"repo": "org/repo", "head": "a"*40, "run": "1", "attempt": "1"}
        resources = isolation.Resources(identity, fixture.load_pins())
        unit = f"arx-r2-{resources.id}-b0.service"

        def contain(end):
            resources.event("b", "boot0", b"r2-init-v1\n", end, process=(unit, "a" * 32, 123))

        with patch.object(resources, "contain", side_effect=contain), patch.object(Path, "exists", return_value=False), \
             patch.object(isolation, "vet_tool", return_value="/usr/bin/journalctl"), \
             patch.object(isolation, "capture", return_value=b'{"MESSAGE":"R2 bootstrap await-broker errno=2"}\n'):
            receipt = run.Qualification().run(lambda _end: (identity, {}, resources), lambda *_: {})
        encoded = run.encode_receipt(receipt)
        self.assertTrue(encoded.isascii())
        self.assertEqual(json.loads(encoded)["diagnostic"], {
            "instance": "b0", "gate": "boot0", "bootstrap": [{"category": "await-broker", "errno": 2}],
        })
        self.assertEqual(receipt["first"], {"phase": "contain", "category": "probe-process-exited"})
        self.assertEqual(receipt["cleanup"], "confirmed")

    def test_success_requires_every_phase_and_complete_cleanup(self):
        steps = []
        resource = SimpleNamespace(facts={}, failure_diagnostic=None, contain=lambda _: steps.append("contain"),
                                   network=lambda _: steps.append("network"), cleanup=lambda _: [])
        result = run.Qualification().run(lambda _end: ({}, {}, resource), lambda *_: {})
        self.assertEqual(steps, ["contain", "network"])
        self.assertEqual(set(result["durations_seconds"]), set(fixture.TIME))
        self.assertEqual(sum(fixture.TIME.values()), 85)
        self.assertEqual(result["cleanup"], "confirmed")
        self.assertIsNone(result["first"])
        self.assertNotIn("diagnostic", result)


class LiveCampaign(unittest.TestCase):
    @staticmethod
    def receipt(term, leader, index, tag):
        return struct.pack(">QQQ", term, leader, index) + bytes([tag])*32

    @staticmethod
    def ledger_reply(node, *, status=None, epoch=(5, 1), membership=(5, 1, 10), applied=(5, 1, 16)):
        leader = node == epoch[1]
        if status is None:
            status = 5 if leader else 3
        raw = bytes((1, status, 1 if leader else 2, int(node != 1)))
        raw += struct.pack(">QQQ", node, *epoch) + b"install-secret!" + bytes([node])
        raw += bytes([16])*16 + b"key-digest-secret!".ljust(32, b"k")
        return raw + struct.pack(">QQQQQQQQQ", *membership, *applied, 1, 2, 3)

    def ledger_campaign(self):
        resources = Mock(root=Path("/fixture"), facts={}, failure_diagnostic=None)
        resources.cleanup.return_value = []
        campaign = run.Campaign(resources)
        campaign.receipts = [self.receipt(5, 1, 15, 13), self.receipt(5, 1, 16, 14)]
        campaign.membership = [((5, 1, 10), b"members")]
        return campaign

    @contextmanager
    def ledger_observation(self, campaign, replies):
        clock = SimpleNamespace(now=0.0)

        def sleep(delay):
            clock.now += delay

        prefix = b"ARXSM1\0\0\0\x03\x01" + campaign.receipts[-1][:24]
        with patch.object(campaign, "owner", side_effect=replies) as owner, \
             patch.object(run, "sql_rows", return_value=[(prefix,)]), \
             patch.object(run.time, "monotonic", side_effect=lambda: clock.now), \
             patch.object(run.time, "sleep", side_effect=sleep) as pause:
            yield owner, pause, clock

    def test_consumed_reconnect_accepts_both_libtest_stdout_layouts(self):
        before = bytes((1, 1, 1, 1, 1)) + struct.pack(">QQ", 120, 121) + b"h"*32
        after = bytes((1, 2, 2, 1, 1)) + struct.pack(">QQ", 130, 131) + b"h"*32
        prefix = b"test " + fixture.ANCHOR_TEST.encode("ascii") + b" ... "
        summary = b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
        for stdout in (b"C16_ANCHOR anchor-refused\n" + prefix + b"ok\n" + summary,
                       prefix + b"C16_ANCHOR anchor-refused\nok\n" + summary):
            with self.subTest(serial=stdout.startswith(prefix)):
                resources = SimpleNamespace(root=Path("/fixture"))
                campaign = run.Campaign(resources)
                with patch.object(campaign, "owner", side_effect=[before, after]) as owner, patch.object(
                    campaign, "ready", return_value=b"\x04\x01\x01"
                ), patch.object(campaign, "evidence", return_value=b"\x04\x02\x01"), patch.object(
                    run, "log_audit", return_value=({1: 1, 3: 2, 4: 1, 6: 1}, [], [], (5, 1))
                ), patch.object(run, "child_reply", return_value=stdout) as child:
                    campaign.retry_consumed(bytearray(b"test-only"), 100, 1000)
                child.assert_called_once_with(resources, "b", "anchor", 1000, bytearray(b"test-only"), limit=1024)
                self.assertEqual(owner.call_args_list, [call("a", "owner-time", 16, 53, 1000)] * 2)

    def test_anchor_stdout_classifies_only_closed_tokens_and_one_summary(self):
        summary = b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
        for outcome in ("input-refused", "anchor-received", "anchor-refused", "anchor-unconfirmed", "deadline"):
            with self.subTest(outcome=outcome):
                self.assertEqual(run.anchor_client_status(b"C16_ANCHOR " + outcome.encode() + b"\n" + summary),
                                 (outcome, "1"))
        for line in (b"C16_ANCHOR injected\n", b"test wrong::name ... C16_ANCHOR anchor-refused\n",
                     b"C16_ANCHOR anchor-refused\nC16_ANCHOR deadline\n"):
            self.assertEqual(run.anchor_client_status(line + summary), ("missing", "1"))
        self.assertEqual(run.anchor_client_status(summary.replace(b"1 passed", b"0 passed")), ("missing", "0"))
        self.assertEqual(run.anchor_client_status(summary.replace(b"1 passed", b"42 passed")), ("missing", "other"))
        self.assertEqual(run.anchor_client_status(summary + summary), ("missing", "other"))
        self.assertEqual(run.anchor_client_status(summary.replace(b"ok.", b"FAILED.")), ("missing", "other"))

    def test_anchor_refusal_diagnostics_keep_only_tokens_and_owner_delta(self):
        before = bytes((1, 1, 1, 1, 1)) + struct.pack(">QQ", 120, 121) + b"h"*32
        after = bytes((1, 2, 2, 1, 1)) + struct.pack(">QQ", 130, 131) + b"h"*32
        stdout = (b"raw-output-sentinel\nC16_ANCHOR anchor-unconfirmed\n"
                  b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n")
        for reply, expected_after, delta in ((after, "refused", "1"),
                                             (fixture.Refusal("owner-reply"), "missing", "missing")):
            with self.subTest(delta=delta):
                campaign = run.Campaign(SimpleNamespace(root=Path("/fixture")))
                with patch.object(campaign, "owner", side_effect=[before, reply]) as owner, patch.object(
                    campaign, "ready", return_value=b"\x04\x01\x01"
                ), patch.object(campaign, "evidence") as evidence, patch.object(
                    run, "log_audit", return_value=({1: 1, 3: 2, 4: 1, 6: 1}, [], [], (5, 1))
                ), patch.object(run, "child_reply", return_value=stdout):
                    with self.assertRaisesRegex(fixture.Refusal, "^anchor-client-refusal$"):
                        campaign.retry_consumed(bytearray(b"paste-sentinel"), 100, 1000)
                self.assertEqual(owner.call_count, 2)
                evidence.assert_not_called()
                self.assertEqual(campaign.anchor_diagnostic, {
                    "token": "anchor-unconfirmed", "passed": "1",
                    "owner_time": {"ordinal_delta": delta, "before": "accepted", "after": expected_after},
                })
                encoded = run.encode_receipt(campaign.anchor_diagnostic)
                for secret in ("raw-output-sentinel", "paste-sentinel", "hhhh", "130"):
                    self.assertNotIn(secret, encoded)

    def test_reconnect_requires_same_query_valid_sample_epoch_and_counts(self):
        good = bytes((1, 1, 1, 1, 1)) + struct.pack(">QQ", 120, 121) + b"d"*32
        rejected = bytes((1, 2, 2, 1, 1)) + struct.pack(">QQ", 130, 131) + b"d"*32
        before, after = run.time_evidence(good), run.time_evidence(rejected)
        base = (before, after, 100, (1, 1), (1, 1), (2, 1))
        run.check_reconnect(*base)
        for offset, wrong in ((1, (2, 3, 130, 131, b"d"*32)),
                              (1, (2, 2, 130, 131, b"x"*32)),
                              (1, (2, 2, 130, 780_100, b"d"*32)),
                              (2, 125), (4, (2, 1)), (5, (2, 2))):
            args = list(base)
            args[offset] = wrong
            with self.subTest(offset=offset, wrong=wrong), self.assertRaisesRegex(fixture.Refusal, "consumed-anchor"):
                run.check_reconnect(*args)
        for invalid in (rejected[:3] + b"\0" + rejected[4:], rejected[:4] + b"\0" + rejected[5:], rejected[:-1]):
            with self.assertRaisesRegex(fixture.Refusal, "owner-"):
                run.time_evidence(invalid)

    def test_ledger_slots_and_distinct_observers_are_closed(self):
        receipts = [self.receipt(5, 1, 15, 13), self.receipt(5, 1, 16, 14)]
        encoded = run.ledger_slots(receipts)
        self.assertEqual(encoded[:2], b"\x01\x02")
        self.assertEqual(encoded[2:114], b"".join(receipts))
        self.assertEqual(encoded[114:], bytes(112))
        for invalid in ([receipts[0]], list(reversed(receipts)), [receipts[0]]*2,
                        [receipts[0], self.receipt(5, 1, 17, 13)]):
            with self.assertRaisesRegex(fixture.Refusal, "ledger-"):
                run.ledger_slots(invalid)

        nodes = {name: run.decode_ledger_checkpoint(self.ledger_reply(i), {}) for i, name in enumerate("abc", 1)}
        identities = {name: value["identity"] for name, value in nodes.items()}
        self.assertEqual(run.check_checkpoint_set(nodes, "abc", receipts, identities), ((5, 1), (5, 1, 10)))
        for invalid in ({key: nodes[key] for key in "bc"}, {**nodes, "b": nodes["c"]},
                        {**nodes, "b": {**nodes["b"], "applied": (5, 1, 15)}},
                        {**nodes, "b": {**nodes["b"], "member_pos": (5, 1, 11)}},
                        {**nodes, "c": {**nodes["c"], "identity": b"	"*16 + nodes["c"]["identity"][16:]}}):
            with self.assertRaisesRegex(fixture.Refusal, "ledger-"):
                run.check_checkpoint_set(invalid, "abc", receipts, identities)

    def test_transient_ledger_peer_retries_same_proof_then_accepts_voter(self):
        campaign = self.ledger_campaign()
        status, receipts = campaign.status.copy(), campaign.receipts.copy()
        end = 2 * run.LEDGER_BACKOFF
        replies = [self.ledger_reply(1), self.ledger_reply(2, status=2), self.ledger_reply(3),
                   self.ledger_reply(2, applied=(5, 1, 17))]
        with self.ledger_observation(campaign, replies) as (owner, pause, clock):
            self.assertEqual(campaign.observe("before_loss", "abc", end), (5, 1))
        self.assertLess(clock.now, end)
        pause.assert_called_once_with(run.LEDGER_BACKOFF)
        payload = run.ledger_slots(receipts)
        self.assertEqual(owner.call_args_list, [call(node, "owner-ledger", 18, 164, end, payload) for node in "abcb"])
        self.assertEqual(campaign.receipts, receipts)
        self.assertEqual(campaign.status, status)
        diagnostic = campaign.ledger_diagnostic["before_loss"]["b"]
        self.assertEqual(diagnostic["retries"], 1)
        self.assertEqual(diagnostic["first"]["predicate"], "peer-status")
        self.assertEqual(campaign.checkpoints["before_loss"]["applied"]["b"], (5, 1, 17))

    def test_ledger_retries_every_peer_and_skips_a_node_once_it_recovers(self):
        campaign = self.ledger_campaign()
        peer_c = self.ledger_reply(3, status=2)
        replies = [self.ledger_reply(1), self.ledger_reply(2, status=2), peer_c,
                   self.ledger_reply(2), peer_c, self.ledger_reply(3)]
        with self.ledger_observation(campaign, replies) as (owner, pause, _):
            self.assertEqual(campaign.observe("before_loss", "abc", 1), (5, 1))
        self.assertEqual([entry.args[0] for entry in owner.call_args_list], list("abcbcc"))
        self.assertEqual(pause.call_args_list, [call(run.LEDGER_BACKOFF)] * 2)
        diagnostic = campaign.ledger_diagnostic["before_loss"]
        self.assertEqual({node: row["retries"] for node, row in diagnostic.items()}, {"b": 1, "c": 2})

    def test_persistent_ledger_peer_stops_at_deadline_or_retry_limit(self):
        for end, retries in ((1.5 * run.LEDGER_BACKOFF, 1), (60, run.LEDGER_RETRIES)):
            with self.subTest(end=end):
                campaign = self.ledger_campaign()
                peer = self.ledger_reply(2, status=2)
                replies = [self.ledger_reply(1), peer, self.ledger_reply(3)] + [peer] * retries
                with self.ledger_observation(campaign, replies) as (
                    owner, pause, clock
                ), self.assertRaisesRegex(fixture.Refusal, "^ledger-checkpoint$"):
                    campaign.observe("before_loss", "abc", end)
                self.assertLess(clock.now, end)
                self.assertEqual(pause.call_count, retries)
                self.assertEqual(owner.call_count, retries + 3)
                diagnostic = campaign.ledger_diagnostic["before_loss"]["b"]
                self.assertEqual(diagnostic["retries"], retries)
                self.assertEqual(diagnostic["first"]["predicate"], "peer-status")

        campaign = self.ledger_campaign()
        end = 2 * run.LEDGER_BACKOFF
        peer = self.ledger_reply(2, status=2)
        with self.ledger_observation(campaign, [self.ledger_reply(1), peer, self.ledger_reply(3)]) as (owner, pause, clock):
            def oversleep(delay):
                clock.now = end + delay

            pause.side_effect = oversleep
            with self.assertRaisesRegex(fixture.Refusal, "^ledger-checkpoint$"):
                campaign.observe("before_loss", "abc", end)
        self.assertGreater(clock.now, end)
        self.assertEqual(owner.call_count, 3)
        self.assertEqual(campaign.ledger_diagnostic["before_loss"]["b"]["first"]["predicate"], "peer-status")

    def test_ledger_other_predicates_fail_before_any_peer_retry(self):
        peer = self.ledger_reply(2, status=2)
        for reply, predicate in (
            (peer[:-1], "width"), (b"\x02" + peer[1:], "version"),
            (self.ledger_reply(2, status=1), "status"), (peer[:2] + b"\x00" + peer[3:], "role"),
            (peer[:2] + b"\x01" + peer[3:], "leader-role"), (peer[:-1] + b"\x04", "voters"),
            (peer[:28] + bytes(16) + peer[44:], "installation-id"),
            (peer[:28] + self.ledger_reply(1)[28:44] + peer[44:], "unique-installation"),
            (self.ledger_reply(2, status=2, applied=(5, 1, 9)), "applied-membership"),
            (self.ledger_reply(2, status=2, applied=(5, 1, 15)), "applied-mints"),
            (self.ledger_reply(2, status=2, membership=(5, 1, 11)), "shared-membership"),
        ):
            with self.subTest(predicate=predicate):
                campaign = self.ledger_campaign()
                with self.ledger_observation(campaign, [self.ledger_reply(1), reply]) as (owner, pause, _), \
                     self.assertRaisesRegex(fixture.Refusal, "^ledger-"):
                    campaign.observe("before_loss", "abc", 1)
                pause.assert_not_called()
                self.assertEqual(owner.call_count, 2)
                diagnostic = campaign.ledger_diagnostic["before_loss"]["b"]
                self.assertEqual(diagnostic["retries"], 0)
                self.assertEqual(diagnostic["first"]["predicate"], predicate)

    def test_ledger_peer_with_installation_drift_or_recovery_epoch_never_retries(self):
        peer = self.ledger_reply(2, status=2)
        for identity, expected_epoch, category, predicate in (
            (peer[28:60] + b"d"*32, (5, 1), "ledger-installation-drift", "expected-installation"),
            (peer[28:92], (6, 3), "recovery-epoch", "recovery-epoch"),
        ):
            with self.subTest(predicate=predicate):
                campaign = self.ledger_campaign()
                campaign.identities = {"b": identity}
                with self.ledger_observation(campaign, [peer]) as (owner, pause, _), \
                     self.assertRaisesRegex(fixture.Refusal, f"^{category}$"):
                    campaign.observe("after_recovery", "b", 1, expected_epoch=expected_epoch)
                owner.assert_called_once()
                pause.assert_not_called()
                diagnostic = campaign.ledger_diagnostic["after_recovery"]["b"]
                self.assertEqual(diagnostic["retries"], 0)
                self.assertEqual(diagnostic["first"]["predicate"], predicate)

    def test_ledger_peer_duplicate_with_later_node_fails_before_replacing_reply(self):
        campaign = self.ledger_campaign()
        peer, voter = self.ledger_reply(2, status=2), self.ledger_reply(3)
        duplicate = peer[:28] + voter[28:44] + peer[44:]
        replies = {"a": iter([self.ledger_reply(1)]), "b": iter([duplicate, self.ledger_reply(2)]),
                   "c": iter([voter])}
        with self.ledger_observation(campaign, lambda node, *_: next(replies[node])) as (owner, pause, _), \
             self.assertRaisesRegex(fixture.Refusal, "^ledger-consistency$"):
            campaign.observe("before_loss", "abc", 1)
        self.assertEqual([entry.args[0] for entry in owner.call_args_list], list("abc"))
        pause.assert_not_called()
        diagnostic = campaign.ledger_diagnostic["before_loss"]["c"]
        self.assertEqual(diagnostic["retries"], 0)
        self.assertEqual(diagnostic["first"]["predicate"], "unique-installation")

    def test_ledger_peer_epoch_mismatch_fails_before_replacing_first_reply(self):
        campaign = self.ledger_campaign()
        campaign.receipts.extend([self.receipt(6, 3, 17, 15), self.receipt(6, 3, 18, 16)])
        peer = self.ledger_reply(2, status=2, epoch=(6, 3), applied=(6, 3, 18))
        later_b = self.ledger_reply(2, epoch=(7, 3), applied=(7, 3, 19))
        later_c = self.ledger_reply(3, epoch=(7, 3), applied=(7, 3, 19))
        campaign.identities = {"b": peer[28:92], "c": later_c[28:92]}
        replies = {"b": iter([peer, later_b]), "c": iter([later_c])}
        with self.ledger_observation(campaign, lambda node, *_: next(replies[node])) as (owner, pause, _), \
             self.assertRaisesRegex(fixture.Refusal, "^ledger-consistency$"):
            campaign.observe("during_loss", "bc", 1, after_term=5)
        self.assertEqual([entry.args[0] for entry in owner.call_args_list], list("bc"))
        pause.assert_not_called()
        diagnostic = campaign.ledger_diagnostic["during_loss"]["c"]
        self.assertEqual(diagnostic["retries"], 0)
        self.assertEqual(diagnostic["first"]["predicate"], "shared-epoch")

    def test_ledger_peer_reread_revalidates_against_complete_original_set(self):
        campaign = self.ledger_campaign()
        peer, voter = self.ledger_reply(2, status=2), self.ledger_reply(3)
        recovered = self.ledger_reply(2)
        duplicate = recovered[:28] + voter[28:44] + recovered[44:]
        replies = [self.ledger_reply(1), peer, voter, duplicate]
        with self.ledger_observation(campaign, replies) as (owner, pause, _), \
             self.assertRaisesRegex(fixture.Refusal, "^ledger-consistency$"):
            campaign.observe("before_loss", "abc", 1)
        self.assertEqual([entry.args[0] for entry in owner.call_args_list], list("abcb"))
        pause.assert_called_once_with(run.LEDGER_BACKOFF)
        diagnostic = campaign.ledger_diagnostic["before_loss"]["b"]
        self.assertEqual(diagnostic["retries"], 1)
        self.assertEqual(diagnostic["first"]["predicate"], "peer-status")
        self.assertEqual(diagnostic["last"]["predicate"], "unique-installation")

    def test_ledger_owner_refusal_after_peer_stops_without_another_retry(self):
        campaign = self.ledger_campaign()
        # The owner helper rejects a non-tag-18 reply before its body can be decoded.
        replies = [self.ledger_reply(1), self.ledger_reply(2, status=2), self.ledger_reply(3), fixture.Refusal("owner-reply")]
        with self.ledger_observation(campaign, replies) as (owner, pause, _), \
             self.assertRaisesRegex(fixture.Refusal, "^owner-reply$"):
            campaign.observe("before_loss", "abc", 1)
        self.assertEqual(owner.call_count, 4)
        pause.assert_called_once_with(run.LEDGER_BACKOFF)
        self.assertEqual(campaign.ledger_diagnostic["before_loss"]["b"]["retries"], 1)

    def test_ledger_evidence_survives_cleanup_and_omits_identity_and_payload(self):
        campaign = self.ledger_campaign()
        campaign.resources.cleanup.return_value = ["unit-a2"]
        peer = self.ledger_reply(2, status=2)
        invalid = self.ledger_reply(2, applied=(2**64 - 1,) * 3)[:-1] + b"\x04"
        replies = [self.ledger_reply(1), peer, self.ledger_reply(3), invalid]
        with self.ledger_observation(campaign, replies) as (owner, pause, _), \
             patch.object(run, "checked_metadata", return_value=({"modules": {}}, None, None, None, None)), \
             patch.object(run, "Resources", return_value=campaign.resources), \
             patch.object(run, "stage", return_value={}), patch.object(run, "Campaign", return_value=campaign), \
             patch.object(campaign, "activate"), patch.object(
                 campaign, "build_and_mint", side_effect=lambda end: campaign.observe("before_loss", "abc", end)
             ):
            result = run.live_run({}, 1001)
        pause.assert_called_once_with(run.LEDGER_BACKOFF)
        self.assertEqual(owner.call_count, 4)
        self.assertEqual(result["first"], {"phase": "build", "category": "ledger-checkpoint"})
        self.assertEqual(result["cleanup_errors"], ["unit-a2"])
        diagnostic = result["ledger_diagnostic"]["before_loss"]["b"]
        self.assertEqual(diagnostic, {
            "retries": 1,
            "first": {"width": 164, "status": 2, "role": 2, "member": 2, "epoch": (5, 1), "voters": (1, 2, 3),
                      "membership": (5, 1, 10), "applied": (5, 1, 16), "predicate": "peer-status"},
            "last": {"width": 164, "status": 3, "role": 2, "member": 2, "epoch": (5, 1), "voters": (1, 2, 4),
                     "membership": (5, 1, 10), "applied": (2**64 - 1,) * 3, "predicate": "voters"},
        })
        encoded = run.encode_receipt(result, limit=1024)
        for secret in ("install-secret!", "key-digest-secret!", "identity", "payload"):
            self.assertNotIn(secret, encoded)

    def test_build_dispatches_once_only_after_the_three_denials(self):
        resources = Mock()
        resources.root = Path("/fixture")
        driver = run.Campaign(resources)
        foreign = Mock()
        foreign.call.return_value = {"outcome": "refused"}
        agent = Mock()
        agent.call.side_effect = [{"targets": [2]}, {"outcome": "refused"}, {"outcome": "refused"}]
        operation = "a" * 64
        agent.tool_result.return_value = {
            "outcome": "succeeded", "operation_id": operation, "target_activity": {
                "uid": 21072, "gid": 21072, "exit_code": 0, "cleanup_confirmed": True, "activity_id": 1,
            },
        }
        events = Mock()
        events.attach_mock(foreign.call, "foreign")
        events.attach_mock(agent.call, "probe")
        events.attach_mock(agent.send, "dispatch")
        events.attach_mock(agent.tool_result, "terminal")

        @contextmanager
        def connect(role, _end):
            yield {"foreign": foreign, "agent": agent}[role]

        @contextmanager
        def artifact(*_args, **_kwargs):
            yield None, SimpleNamespace(st_uid=21072, st_gid=21072)

        expected = (operation.upper(), 1, "succeeded")
        with patch.object(driver, "mcp", side_effect=connect), patch.object(
            run, "activity", side_effect=[[], [], [], [expected], [expected], []]
        ), patch.object(driver, "build_witness", return_value=(Path("/fixture/runs"), "arx-2-0")), \
             patch.object(run, "open_artifact", side_effect=artifact):
            driver.delegated_build(100)
        args = {"target": 2, **fixture.build_descriptor()}
        self.assertEqual(events.mock_calls, [
            call.foreign("run_command", args), call.probe("discover_build_targets", {}),
            call.probe("run_command", {**args, "workspace": "link"}),
            call.probe("run_command", {**args, "workspace": "writable"}),
            call.dispatch("run_command", args), call.terminal(),
        ])
        self.assertEqual(driver.status["builds"], 1)

    def test_target_build_failure_diagnostic_uses_only_bounded_wire_fields(self):
        failure = {
            "outcome": "failed",
            "operation_id": "operation-sentinel",
            "target_activity": {"activity_id": 42, "exit_code": 101, "outcome": "failed",
                                "uid": 21072, "gid": 21072, "cleanup_confirmed": True},
            "output": {"stderr": {"head": "Compiling c14-fixture",
                                  "tail": "cc: fatal error: missing liblto_plugin.so\n"
                                          "error while loading shared libraries: \x1b[1m" + "a"*64 + ": caf\xe9"},
                       "stdout": {"tail": "x"*300}},
        }
        diagnostic = run.build_result_diagnostic(failure, failure["target_activity"])
        self.assertEqual({name: diagnostic[name] for name in ("outcome", "activity_id", "exit_code", "uid", "gid",
                                                              "cleanup_confirmed")},
                         {"outcome": "failed", "activity_id": 42, "exit_code": 101,
                          "uid": 21072, "gid": 21072, "cleanup_confirmed": True})
        self.assertEqual(diagnostic["keys"], sorted(failure["target_activity"]))
        self.assertIn("liblto_plugin.so", diagnostic["output"])
        self.assertRegex(diagnostic["output"], r"^[A-Za-z0-9 _.:/()=-]{1,256}$")
        self.assertNotIn("operation-sentinel", run.encode_receipt(diagnostic))
        self.assertNotIn("a"*32, diagnostic["output"])
        self.assertEqual(len(run.build_output_excerpt({"stdout": {"tail": "x"*300}})), 256)

        bad = {"uid": "21072", "gid": True, "exit_code": 2**33, "activity_id": -1,
               "cleanup_confirmed": 1, "unexpected-key": "private"}
        diagnostic = run.build_result_diagnostic({"outcome": "other", "output": ["private"]}, bad)
        self.assertEqual(diagnostic, {
            "outcome": "unknown", "activity_id": None, "exit_code": None, "uid": None, "gid": None,
            "cleanup_confirmed": None, "keys": ["activity_id", "cleanup_confirmed", "exit_code", "gid", "uid"],
            "output": "",
        })

    def test_live_receipt_keeps_build_failure_diagnostic_through_cleanup(self):
        resources = Mock()
        resources.facts = {}
        resources.cleanup.return_value = ["unit-a2"]
        resources.failure_diagnostic = {"setup": "discarded"}
        campaign = Mock()
        campaign.ledger_diagnostic = {}
        campaign.reconnect_settle = None
        campaign.build_and_mint.side_effect = fixture.Refusal("target-build-result")
        campaign.build_diagnostic = run.build_result_diagnostic({"outcome": "failed"}, {"exit_code": 101})
        with patch.object(run, "checked_metadata", return_value=({"modules": {}}, None, None, None, None)), \
             patch.object(run, "Resources", return_value=resources), patch.object(run, "stage", return_value={}), \
             patch.object(run, "Campaign", return_value=campaign):
            result = json.loads(run.encode_receipt(run.live_run({}, 1001)))
        self.assertEqual(result["diagnostic"], campaign.build_diagnostic)
        self.assertEqual(result["first"], {"phase": "build", "category": "target-build-result"})
        self.assertEqual(result["cleanup"], "incomplete")
        campaign.recover.assert_not_called()

    def test_fault_removes_founder_before_mints_and_recreates_endpoint_once(self):
        res = Mock()
        res.root = Path("/fixture")
        res.nodes = dict.fromkeys("abc")
        res.stop_live.side_effect = lambda node, *args, **kwargs: res.nodes.pop(node)
        driver = run.Campaign(res)
        driver.pre_epoch = (5, 1)
        driver.receipts = [self.receipt(5, 1, 15, 13), self.receipt(5, 1, 16, 14)]
        member_pos = (5, 1, 13)
        held = self.ledger_reply(1, membership=member_pos)
        driver.identities = {"a": held[28:92]}
        driver.membership = [(member_pos, b"members")]
        events = Mock()
        events.attach_mock(res.stop_live, "stop")
        events.attach_mock(res.drop_founder_endpoint, "drop")
        events.attach_mock(res.restore_founder_endpoint, "restore")
        events.attach_mock(Mock(side_effect=lambda node, _: b"\x05" if node == "c" else b"\x03"), "evidence")
        events.attach_mock(Mock(), "mint")
        events.attach_mock(Mock(return_value=(6, 3)), "observe")
        events.attach_mock(Mock(), "start")
        with patch.object(driver, "owner", return_value=held), patch.object(run.time, "monotonic", return_value=0), \
             patch.object(run, "image_id", return_value=(3, 7)), patch.multiple(
                 driver, evidence=events.evidence, mint_ledger=events.mint, observe=events.observe, start=events.start
             ):
            driver.recover(100)
        self.assertEqual(events.mock_calls, [
            call.stop("a", 100, crash=True), call.drop(100), call.evidence("b", 100), call.evidence("c", 100),
            call.mint("c", 100), call.observe("during_loss", "bc", 100, after_term=5), call.restore(100),
            call.start("a3", (3, 4, 5), 100), call.observe("after_recovery", "abc", 100, expected_epoch=(6, 3)),
        ])
        self.assertEqual(driver.status["leader_kill"], 1)

    def test_live_setup_oserror_keeps_errno_and_source_without_exception_text(self):
        resources = Mock()
        resources.cleanup.return_value = []
        resources.failure_diagnostic = None

        def stage(*_args, **_kwargs):
            with patch.object(Path, "open", side_effect=OSError(errno.EIO, "private", "/private/source")):
                fixture.bounded_read(Path("/private/source"), 32)

        with patch.object(run, "checked_metadata", return_value=({"modules": {}}, None, None, None, None)), \
             patch.object(run, "Resources", return_value=resources), patch.object(run, "stage", side_effect=stage):
            encoded = run.encode_receipt(run.live_run({}, 1001))
        result = json.loads(encoded)
        self.assertEqual(result["first"], {"phase": "setup", "category": "OSError"})
        diagnostic = result["setup_os_error"]
        self.assertEqual(diagnostic["errno"], errno.EIO)
        self.assertEqual(diagnostic["source"], "fixture.py")
        self.assertGreater(diagnostic["line"], 0)
        self.assertNotIn("private", encoded)
        self.assertEqual(result["cleanup"], "confirmed")
        resources.cleanup.assert_called_once()

    def test_live_setup_probe_exit_fails_before_the_deadline(self):
        identity = {"repo": run.REPO, "run": "1", "attempt": "1", "head": "0" * 40, "modules": {}}
        resources = isolation.Resources(identity, fixture.load_pins(), live=True)
        process = (f"arx-r2-{resources.id}-a0.service", "0" * 32, 1)
        resources.probe_units = {"a0": process}
        clock = Mock(return_value=100.0)

        def sleep(seconds):
            clock.return_value += seconds

        with TemporaryDirectory() as folder:
            resources.root = Path(folder)
            trigger = resources.root / "a/probe/daemon/build-go"
            trigger.parent.mkdir(parents=True)
            with patch.object(Path, "exists", autospec=True, return_value=False), \
                 patch.object(run.time, "monotonic", clock), patch.object(run.time, "sleep", side_effect=sleep), \
                 patch.object(run, "checked_metadata", return_value=(identity, None, None, None, None)), \
                 patch.object(run, "Resources", return_value=resources), \
                 patch.object(run, "stage", return_value={"staged": True}), \
                 patch.object(resources, "contain"), patch.object(resources, "counters", return_value={}), \
                 patch.object(resources, "rule_receipt", {}, create=True), patch.object(resources, "diagnose_exit"), \
                 patch.object(resources, "cleanup", return_value=[]) as cleanup, \
                 patch.object(run.Campaign, "activate") as activate:
                result = json.loads(run.encode_receipt(run.live_run({}, 1001)))
                self.assertEqual(result["first"], {"phase": "setup", "category": "probe-exited-without-result"})
                resources.diagnose_exit.assert_called_once_with("a", "daemon/build-result", *process[:2], 160.0)
                cleanup.assert_called_once()
                activate.assert_not_called()
            self.assertEqual(trigger.read_bytes(), b"r2-network-v1\n")

        self.assertEqual(result["cleanup"], "confirmed")
        self.assertEqual(result["durations_seconds"]["setup"], 0.0)
        self.assertEqual(result["setup_steps_seconds"]["network-build-route"],
                         {"start": 0.0, "end": 0.0, "completed": False})
        self.assertNotIn("retirement", result["setup_steps_seconds"])

    def test_live_setup_marks_retirement_when_it_reaches_the_deadline(self):
        identity = {"repo": run.REPO, "run": "1", "attempt": "1", "head": "0" * 40, "modules": {}}
        resources = isolation.Resources(identity, fixture.load_pins(), live=True)
        process = (f"arx-r2-{resources.id}-a0.service", "0" * 32, 1)
        resources.probe_units = {"a0": process}
        clock = Mock(return_value=100.0)

        def stage(*_args, **_kwargs):
            clock.return_value += 11.0
            return {"staged": True}

        def late_stop(_unit, _invocation, end):
            clock.return_value = end + 0.003
            fixture.remaining(end)

        with patch.object(run.time, "monotonic", clock), \
             patch.object(run, "checked_metadata", return_value=(identity, None, None, None, None)), \
             patch.object(run, "Resources", return_value=resources), patch.object(run, "stage", side_effect=stage), \
             patch.object(resources, "contain"), patch.object(resources, "network"), \
             patch.object(resources, "stop_unit", side_effect=late_stop) as stop, \
             patch.object(resources, "cleanup", return_value=[]) as cleanup, \
             patch.object(run.Campaign, "activate") as activate:
            result = json.loads(run.encode_receipt(run.live_run({}, 1001)))
            stop.assert_called_once_with(*process[:2], 160.0)
            cleanup.assert_called_once()
            activate.assert_not_called()

        self.assertEqual(result["first"], {"phase": "setup", "category": "phase-deadline"})
        self.assertEqual(result["durations_seconds"]["setup"], 60.003)
        self.assertEqual(result["cleanup"], "confirmed")
        steps = result["setup_steps_seconds"]
        self.assertEqual(steps["stage"], {"start": 0.0, "end": 11.0, "completed": True})
        self.assertEqual(steps["retirement"], {"start": 11.0, "end": 60.003, "completed": False})

    def test_live_setup_and_campaign_order_including_cleanup_failure(self):
        events = Mock()
        res = Mock()
        res.facts = {"probe": "qualified"}
        res.failure_diagnostic = None
        for name in ("contain", "network", "retire_probes", "cleanup", "stop_live"):
            events.attach_mock(getattr(res, name), name)
        res.cleanup.return_value = ["mount-b"]
        operations = Mock()
        operations.ledger_diagnostic = {}
        operations.reconnect_settle = None
        operations.checkpoints = {"activation": {"consumed_refusals": 1}}
        operations.status = {**run.ACCOUNT, "normal_closes": 0}
        for name in ("activate", "build_and_mint", "recover", "seal"):
            events.attach_mock(getattr(operations, name), name)
        with patch.object(run, "checked_metadata", return_value=({"modules": {}}, None, None, None, None)), \
             patch.object(run, "Resources", return_value=res), patch.object(run, "stage", return_value={}), \
             patch.object(run, "Campaign", return_value=operations):
            result = run.live_run({}, 1001)
        self.assertEqual([entry[0] for entry in events.mock_calls],
                         ["contain", "network", "retire_probes", "activate", "build_and_mint", "recover",
                          "seal", "stop_live", "stop_live", "stop_live", "cleanup"])
        self.assertEqual(result["accounting"], run.ACCOUNT)
        self.assertEqual(result["first"], {"phase": "cleanup", "category": "partial-cleanup"})
        self.assertEqual(result["cleanup"], "incomplete")
        self.assertEqual(sum(fixture.LIVE_TIME.values()), 240)
        self.assertEqual(set(result["durations_seconds"]), set(fixture.LIVE_TIME))
        self.assertTrue(run.encode_receipt(result).isascii())

    def test_live_receipt_preserves_anchor_diagnostic_and_first_failure(self):
        resources = Mock()
        resources.facts = {}
        resources.cleanup.return_value = ["unit-a2"]
        resources.failure_diagnostic = None
        campaign = Mock()
        campaign.ledger_diagnostic = {}
        campaign.reconnect_settle = None
        campaign.activate.side_effect = fixture.Refusal("anchor-client-refusal")
        campaign.anchor_diagnostic = {
            "token": "input-refused", "passed": "1",
            "owner_time": {"ordinal_delta": "0", "before": "accepted", "after": "accepted"},
        }
        with patch.object(run, "checked_metadata", return_value=({"modules": {}}, None, None, None, None)), \
             patch.object(run, "Resources", return_value=resources), patch.object(run, "stage", return_value={}), \
             patch.object(run, "Campaign", return_value=campaign):
            result = json.loads(run.encode_receipt(run.live_run({}, 1001)))
        self.assertEqual(result["anchor_diagnostic"], campaign.anchor_diagnostic)
        self.assertEqual(result["first"], {"phase": "activation", "category": "anchor-client-refusal"})
        self.assertEqual(result["cleanup"], "incomplete")
        campaign.build_and_mint.assert_not_called()

    def test_live_activation_refusal_prevents_build_loss_and_restart(self):
        res = Mock()
        res.facts = {}
        res.cleanup.return_value = ["unit-a2"]
        res.failure_diagnostic = None
        operations = Mock()
        operations.ledger_diagnostic = {}
        operations.reconnect_settle = None
        operations.activate.side_effect = fixture.Refusal("consumed-anchor-evidence")
        with patch.object(run, "checked_metadata", return_value=({"modules": {}}, None, None, None, None)), \
             patch.object(run, "Resources", return_value=res), patch.object(run, "stage", return_value={}), \
             patch.object(run, "Campaign", return_value=operations):
            result = run.live_run({}, 1001)
        self.assertEqual(result["first"], {"phase": "activation", "category": "consumed-anchor-evidence"})
        self.assertEqual(result["cleanup_errors"], ["unit-a2"])
        self.assertNotIn("accounting", result)
        operations.build_and_mint.assert_not_called()
        operations.recover.assert_not_called()
        res.stop_live.assert_not_called()
        res.cleanup.assert_called_once()


class ReconnectDiagnostics(unittest.TestCase):
    baseline = ({1: 1, 3: 2, 4: 1, 6: 1},
                [((5, 1, 9), b"membership-before-sentinel"), ((5, 1, 10), b"membership-second-sentinel")],
                [(5, 1, 8)], (5, 1))

    def observe(self, phase, followups=(), *, latest=None, settled=None, cleanup=(), budget=60.0, resources=None,
                read_followup=None):
        if resources is None:
            resources = Mock(root=Path("/fixture"), facts={}, failure_diagnostic=None)
            resources.cleanup.return_value = list(cleanup)
        campaign = run.Campaign(resources)
        campaign.status = {**run.ACCOUNT, "normal_closes": 0}
        clock = SimpleNamespace(now=0.0)
        samples = []
        observations = Mock(side_effect=[phase, *(followups or ())])
        read_evidence, read_owner = read_followup or campaign.evidence, campaign.owner
        handle = b"query-handle-sentinel".ljust(32, b"h")
        before = bytes((1, 1, 1, 1, 1)) + struct.pack(">QQ", 120, 121) + handle
        after = bytes((1, 2, 2, 1, 1)) + struct.pack(">QQ", 130, 131) + handle
        owner_times = iter((before, after))
        stdout = (b"raw-output-sentinel\nC16_ANCHOR anchor-refused\n"
                  b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n")

        def sleep(delay):
            clock.now += delay

        def owner(node, action, tag, width, end, **options):
            if action == "owner-time":
                return next(owner_times)
            return read_owner(node, action, tag, width, end, **options)

        def evidence(node, end, **options):
            samples.append((node, round(clock.now, 3), round(end, 3)))
            if followups is None and len(samples) > 1:
                return read_evidence(node, end, **options)
            observed = observations()
            prefix = observed if isinstance(observed, bytes) else bytes([observed, 2, 1])
            fixture.require(prefix[0] < 6, "daemon-refused")
            return prefix + b"status-payload-sentinel".ljust(26, b"s")

        def child_reply(resources, node, action, end, data=b"", limit=256, **options):
            if action == "anchor":
                return stdout
            return read_child(resources, node, action, end, data, limit, **options)

        read_child = run.child_reply

        def activate(end):
            clock.now = end - budget
            campaign.retry_consumed(bytearray(b"paste-sentinel"), 100, end)

        with patch.object(run, "checked_metadata", return_value=({"modules": {}}, None, None, None, None)), \
             patch.object(run, "Resources", return_value=resources), patch.object(run, "stage", return_value={}), \
             patch.object(run, "Campaign", return_value=campaign), \
             patch.object(campaign, "activate", side_effect=activate), \
             patch.object(campaign, "build_and_mint") as build, patch.object(campaign, "recover"), \
             patch.object(campaign, "seal"), patch.object(campaign, "ready", return_value=b"\x04\x01\x01"), \
             patch.object(campaign, "owner", side_effect=owner), \
             patch.object(campaign, "evidence", side_effect=evidence), \
             patch.object(run, "log_audit", side_effect=[self.baseline, self.baseline if latest is None else latest,
                                                         self.baseline if settled is None else settled]) as audit, \
             patch.object(run, "child_reply", side_effect=child_reply) as child, \
             patch.object(run.time, "monotonic", side_effect=lambda: clock.now), \
             patch.object(run.time, "sleep", side_effect=sleep):
            encoded = run.encode_receipt(run.live_run({}, 1001))
        receipt = json.loads(encoded)
        self.assertEqual([args for args in child.call_args_list if args.args[2] == "anchor"],
                         [call(resources, "b", "anchor", 60.0, bytearray(b"paste-sentinel"), limit=1024)])
        self.audits = audit.call_count
        self.assertIn(self.audits, (2, 3))
        self.assertEqual(audit.call_args_list, [call(resources.root / "a")] * self.audits)
        self.assertEqual(build.call_count, int(receipt["first"] is None))
        for sentinel in ("query-handle", "membership-before", "membership-second", "membership-after",
                         "raw-output", "paste", "status-payload", "read-error"):
            self.assertNotIn(sentinel + "-sentinel", encoded)
        return receipt, samples

    def assert_reconnect_failure(self, receipt, phase, *, recovery=None, deltas=None, membership=False, mints=False,
                                 settled_ms=None):
        self.assertEqual(receipt["first"], {"phase": "activation", "category": "reconnect-no-binding"})
        founder_phase = {"initial": phase}
        if recovery is not None:
            founder_phase["recovery"] = recovery
        if settled_ms is not None:
            self.assert_settled_ms(receipt["founder_phase"], settled_ms)
            founder_phase["settled_ms"] = receipt["founder_phase"]["settled_ms"]
        self.assertEqual(receipt["founder_phase"], founder_phase)
        self.assertEqual(receipt["audit_drift"], {
            "count_deltas": {"1": 0, "3": 0, "4": 0, "6": 0, **(deltas or {})},
            "membership_changed": membership,
            "mint_positions_changed": mints,
        })
        for field in ("membership_changed", "mint_positions_changed"):
            self.assertIs(type(receipt["audit_drift"][field]), bool)

    def test_passing_reconnect_emits_no_diagnostics_or_followup(self):
        receipt, samples = self.observe(4)
        self.assertIsNone(receipt["first"])
        self.assertEqual(receipt["cleanup"], "confirmed")
        self.assertNotIn("founder_phase", receipt)
        self.assertNotIn("audit_drift", receipt)
        self.assertEqual(samples, [("a", 0.0, 60.0)])

    # Phase 3 with log drift fails at once; the #790 follow-up only describes it.
    drift = ({1: 1, 3: 2, 4: 1, 6: 2}, baseline[1], baseline[2], baseline[3])
    drift_deltas = {"6": 1}

    def test_transient_phase_preserves_failed_assertion_and_incomplete_cleanup(self):
        receipt, samples = self.observe(3, [4], latest=self.drift, cleanup=["unit-a2"])
        self.assert_reconnect_failure(receipt, 3, recovery="returned-to-4", deltas=self.drift_deltas)
        self.assertEqual(receipt["cleanup"], "incomplete")
        self.assertEqual(receipt["cleanup_errors"], ["unit-a2"])
        self.assertEqual(samples, [("a", 0.0, 60.0), ("a", 0.04, 0.18)])

    def test_persistent_phase_uses_at_most_three_followups(self):
        receipt, samples = self.observe(3, [3, 3, 3, 4], latest=self.drift)
        self.assert_reconnect_failure(receipt, 3, recovery="still-3", deltas=self.drift_deltas)
        self.assertEqual(samples, [("a", 0.0, 60.0), ("a", 0.04, 0.18), ("a", 0.08, 0.18), ("a", 0.12, 0.18)])

    def test_unavailable_and_other_phase_preserve_failed_assertion(self):
        for followup, recovery in ((fixture.Refusal("read-error-sentinel"), "unavailable"), (5, "other-phase")):
            with self.subTest(recovery=recovery):
                receipt, samples = self.observe(3, [followup], latest=self.drift)
                self.assert_reconnect_failure(receipt, 3, recovery=recovery, deltas=self.drift_deltas)
                self.assertEqual(samples, [("a", 0.0, 60.0), ("a", 0.04, 0.18)])
        receipt, samples = self.observe(5)
        self.assert_reconnect_failure(receipt, 5)
        self.assertEqual(samples, [("a", 0.0, 60.0)])

    def test_followup_deadline_is_capped_by_activation(self):
        receipt, samples = self.observe(3, [3, 3, 4], latest=self.drift, budget=0.11)
        self.assert_reconnect_failure(receipt, 3, recovery="unavailable", deltas=self.drift_deltas)
        self.assertEqual(samples, [("a", 59.89, 60.0), ("a", 59.93, 59.98), ("a", 59.97, 59.98)])
        receipt, samples = self.observe(3, latest=self.drift, budget=0.03)
        self.assert_reconnect_failure(receipt, 3, recovery="unavailable", deltas=self.drift_deltas)
        self.assertEqual(samples, [("a", 59.97, 60.0)])

    def test_followup_cannot_observe_recovery_after_deadline(self):
        campaign = run.Campaign(None)
        for overrun in ("sleep", "read"):
            with self.subTest(overrun=overrun):
                clock = SimpleNamespace(now=0.0)

                def sleep(delay):
                    clock.now += 0.201 if overrun == "sleep" else delay

                def late_evidence(_node, _end, **_options):
                    clock.now = 0.201
                    return b"\x04"

                with patch.object(run.time, "monotonic", side_effect=lambda: clock.now), \
                     patch.object(run.time, "sleep", side_effect=sleep), \
                     patch.object(campaign, "evidence", side_effect=late_evidence) as sample:
                    self.assertEqual(campaign.reconnect_phase_recovery(60.0), "unavailable")
                self.assertEqual(sample.call_args_list,
                                 [call("a", 0.2 - 0.02, reap=ANY, launch=ANY)] if overrun == "read" else [])

    def test_stalled_followup_kills_and_reaps_within_both_deadlines(self):
        for settle in (False, True):
            for budget in (60.0, 0.1):
                for stalled_at in ("identity", "entry-attribution", "status"):
                    with self.subTest(settle=settle, budget=budget, stalled_at=stalled_at):
                        self.check_stalled_followup(budget, stalled_at, reap_delay=0.01, settle=settle)

    def test_followup_defers_reaping_when_sigkill_exit_outlasts_budget(self):
        for settle in (False, True):
            with self.subTest(settle=settle):
                self.check_stalled_followup(0.1, "status", reap_delay=0.03, settle=settle)

    def test_followup_times_out_stalled_popen_and_reaps_late_child(self):
        for settle in (False, True):
            for budget in (60.0, 0.1):
                # The stalled constructor outlasts the whole read window.
                launch_delay = 1.05 if settle and budget > 1 else 0.25
                for stalled_at in ("identity", "entry-attribution", "status"):
                    with self.subTest(settle=settle, budget=budget, stalled_at=stalled_at):
                        self.check_stalled_followup(budget, stalled_at, reap_delay=0.01,
                                                    launch_delay=launch_delay, settle=settle)

    def check_unsettled_launch_cli(self, slack, expected_deferred_wait, settle=False):
        child = """
import sys
from threading import Event
from unittest.mock import Mock, patch

sys.path.insert(0, sys.argv[1])
from test_run import ReconnectDiagnostics, fixture, isolation, run

slack = float(sys.argv[2])
latest = None if sys.argv[3] == "settle" else ReconnectDiagnostics.drift
identity = {"repo": run.REPO, "head": "0" * 40, "run": "1", "attempt": "1"}
resources = isolation.Resources(identity, fixture.load_pins(), fixture.TOOLS, live=True)
entered, blocked = Event(), Event()
waits = []
real_live_run = run.live_run
real_result = run.Future.result

def stall(*_args, **_options):
    entered.set()
    blocked.wait()

def timeout_pending(_future, *, timeout):
    assert entered.wait(timeout=5)
    waits.append(timeout)
    try:
        return real_result(_future, timeout=timeout)
    except TimeoutError:
        run.time.sleep(timeout)
        raise

def followup(_node, _end, *, launch, **_options):
    launch(["fixture-helper"], start_new_session=True)

def teardown(end):
    resources.facts["fixture_budget"] = fixture.remaining(end)
    run.time.sleep(fixture.LIVE_TIME["cleanup"] - slack)
    resources.facts["fixture_removed"] = True

resources.remember("fixture-teardown", teardown)

def live_fixture(_env, _uid):
    with patch.object(run, "live_run", real_live_run):
        receipt, _samples = ReconnectDiagnostics().observe(
            3, None, latest=latest, resources=resources, budget=0.1, read_followup=followup)
    assert len(waits) == 2
    assert 0 <= waits[1] <= 0.020001, waits
    assert not blocked.is_set()
    receipt["containment"]["deferred_wait"] = waits[1]
    return receipt

with patch.multiple(resources, contain=Mock(), network=Mock(), retire_probes=Mock()), \\
     patch.object(run.subprocess, "Popen", side_effect=stall), \\
     patch.object(run.Future, "result", timeout_pending), \\
     patch.object(run, "live_run", side_effect=live_fixture), \\
     patch.object(run.sys, "platform", "linux"), patch.object(run.os, "geteuid", return_value=0, create=True):
    sys.exit(run.entry(["--mode", "live"], {"SUDO_UID": "1001"}))
"""
        result = subprocess.run([sys.executable, "-I", "-B", "-c", child, str(fixture.HERE), str(slack),
                                 "settle" if settle else "drift"],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stderr, "")
        lines = result.stdout.splitlines()
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("C16 receipt "))
        receipt = json.loads(lines[0].removeprefix("C16 receipt "))
        self.assert_reconnect_failure(receipt, 3, recovery="unavailable",
                                      **({"settled_ms": True} if settle else {"deltas": self.drift_deltas}))
        self.assertAlmostEqual(receipt["containment"]["fixture_budget"], fixture.LIVE_TIME["cleanup"])
        self.assertIs(receipt["containment"]["fixture_removed"], True)
        self.assertAlmostEqual(receipt["containment"]["deferred_wait"], expected_deferred_wait, places=6)
        self.assertEqual(receipt["cleanup"], "incomplete")
        self.assertEqual(receipt["cleanup_errors"], ["status-launch"])
        if slack <= 0.02:
            self.assertGreaterEqual(receipt["durations_seconds"]["cleanup"], fixture.LIVE_TIME["cleanup"])

    def test_unsettled_launch_leaves_teardown_budget_and_cli_exits_with_receipt(self):
        self.check_unsettled_launch_cli(0.05, 0.02)

    def test_unsettled_settle_launch_leaves_teardown_budget_and_cli_exits_with_receipt(self):
        self.check_unsettled_launch_cli(0.05, 0.02, settle=True)

    def test_unsettled_launch_preserves_cleanup_errors_at_phase_deadline(self):
        for slack in (0.01, 0.0):
            with self.subTest(slack=slack):
                self.check_unsettled_launch_cli(slack, slack)

    def test_cleanup_phase_deadline_preserves_collected_errors_and_deadline_classification(self):
        for collected in (["status-launch"], []):
            with self.subTest(collected=collected):
                clock = SimpleNamespace(now=0.0)

                def cleanup(end):
                    clock.now = end
                    return list(collected)

                resource = SimpleNamespace(contain=lambda _end: None, network=lambda _end: None,
                                           facts={}, cleanup=cleanup)
                with patch.object(run.time, "monotonic", side_effect=lambda: clock.now):
                    receipt = run.Qualification().run(lambda _end: ({}, {}, resource), lambda *_: {})
                self.assertEqual(receipt["first"], {"phase": "cleanup", "category": "phase-deadline"})
                self.assertEqual(receipt["cleanup"], "incomplete")
                if collected:
                    self.assertEqual(receipt["cleanup_errors"], collected)
                else:
                    self.assertNotIn("cleanup_errors", receipt)

    def check_stalled_followup(self, budget, stalled_at, *, reap_delay, launch_delay=0, settle=False):
        identity = {"repo": run.REPO, "head": "0" * 40, "run": "1", "attempt": "1"}
        resources = isolation.Resources(identity, fixture.load_pins(), fixture.TOOLS, live=True)
        unit, invocation, main = "fixture-a2.service", "invocation", 2468
        resources.nodes["a"] = ("a2", (unit, invocation, main), Path("/proc/2468"), None)
        resources.daemons["a"] = Mock(pid=3000)
        resources.daemons["a"].poll.return_value = None
        facts = (f"Id={unit}\nLoadState=loaded\nActiveState=active\nControlGroup=/system.slice/{unit}\n"
                 f"MainPID={main}\nInvocationID={invocation}\n").encode("ascii")
        proc_files = {"children": b"3001\n", "cgroup": f"0::/system.slice/{unit}/init\n".encode("ascii"),
                      "status": b"NSpid:\t3001\t99\n"}
        stalled = Mock(pid=9000)
        stalled.stdin = Mock()
        stalled.poll.return_value = None
        completed = Mock()
        completed.wait.return_value = 0
        commands, sessions, waits, kills = [], [], [], []
        stop_index = {"identity": 0, "entry-attribution": 1, "status": 2}[stalled_at]
        activated_on = get_ident()
        constructor_entered, release_constructor = run.Event(), run.Event()
        workers, future_waits = [], []
        real_thread, real_result = run.Thread, run.Future.result
        started_launch = None

        def thread(**options):
            worker = real_thread(**options)
            workers.append(worker)
            return worker

        def future_result(future, *, timeout):
            index = len(future_waits)
            future_waits.append(timeout)
            if launch_delay and index == stop_index:
                self.assertTrue(constructor_entered.wait(timeout=5))
                run.time.sleep(timeout)
                raise TimeoutError
            if launch_delay and index == stop_index + 1:
                self.assertTrue(release_constructor.is_set())
                self.assertLessEqual(timeout, 0.020001)
            return real_result(future, timeout=5)

        def fixture_teardown(end):
            until_launch = started_launch + launch_delay - run.time.monotonic()
            self.assertGreater(fixture.remaining(end), until_launch)
            run.time.sleep(until_launch)
            release_constructor.set()

        if launch_delay:
            resources.remember("fixture-teardown", fixture_teardown)

        def popen(argv, *, start_new_session=False, **_options):
            nonlocal started_launch
            commands.append(Path(argv[0]).name)
            sessions.append(start_new_session)
            if len(commands) != stop_index + 1:
                return completed
            if launch_delay:
                started_launch = run.time.monotonic()
                constructor_entered.set()
                if get_ident() == activated_on:
                    run.time.sleep(launch_delay)
                else:
                    self.assertTrue(release_constructor.wait(timeout=5))
            return stalled

        def select_capture(timeout):
            if len(commands) == stop_index + 1:
                run.time.sleep(timeout)
                return []
            return [object()]

        def select_status(_read, _write, _error, timeout):
            run.time.sleep(timeout)
            return [], [], []

        def kill(pid, signum):
            kills.append((pid, signum, run.time.monotonic()))

        def wait(timeout=None):
            started = run.time.monotonic()
            until_exit = max(0, kills[0][2] + reap_delay - started) if kills else float("inf")
            if timeout is None:
                self.assertTrue(kills)
                run.time.sleep(until_exit)
                waits.append((started, None, run.time.monotonic()))
                stalled.poll.return_value = -9
                return -9
            run.time.sleep(min(timeout, until_exit))
            waits.append((started, timeout, run.time.monotonic()))
            if until_exit > timeout:
                raise subprocess.TimeoutExpired(["status-helper"], timeout)
            stalled.poll.return_value = -9
            return -9

        stalled.wait.side_effect = wait
        stalled.kill.side_effect = lambda: kill(stalled.pid, 9)
        selector = Mock()
        selector.select.side_effect = select_capture
        stat_facts = os.stat_result((stat.S_IFDIR, 1, 1, 1, 0, 21071, 0, 0, 0, 0))
        with patch.multiple(resources, contain=Mock(), network=Mock(), retire_probes=Mock()), \
             patch.object(isolation, "bounded_read", side_effect=lambda path, _limit: proc_files[path.name]), \
             patch.object(isolation, "check_security_status"), patch.object(type(resources.root), "stat", return_value=stat_facts), \
             patch.object(run.subprocess, "Popen", side_effect=popen), \
             patch.object(run, "Thread", side_effect=thread), patch.object(run.Future, "result", future_result), \
             patch.object(fixture.selectors, "DefaultSelector", return_value=nullcontext(selector)), \
             patch.object(run.os, "read", side_effect=[facts, b"", facts, b""]), \
             patch.object(run.os, "set_blocking"), patch.object(run.os, "killpg", side_effect=kill, create=True), \
             patch.object(fixture.signal, "SIGKILL", 9, create=True), \
             patch.object(run.select, "select", side_effect=select_status):
            try:
                receipt, _samples = self.observe(3, None, latest=None if settle else self.drift,
                                                 budget=budget, resources=resources)
            finally:
                release_constructor.set()
                for worker in workers:
                    worker.join(timeout=5)
                    self.assertFalse(worker.is_alive())

        self.assert_reconnect_failure(receipt, 3, recovery="unavailable",
                                      **({"settled_ms": True} if settle else {"deltas": self.drift_deltas}))
        self.assertEqual(receipt["cleanup"], "confirmed")
        self.assertEqual(commands, ["systemctl", "systemctl", "bootstrap"][:stop_index + 1])
        start = 60.0 - budget
        cutoff = start + min(budget, run.SETTLE_WINDOW if settle else 0.2)
        self.assertLessEqual(receipt["durations_seconds"]["activation"], cutoff)
        self.assertTrue(all(sessions))
        if launch_delay:
            self.assertAlmostEqual(started_launch, start + 0.04)
            self.assertAlmostEqual(started_launch + future_waits[stop_index], cutoff - 0.02)
            self.assertAlmostEqual(kills[0][2], started_launch + launch_delay)
            self.assertEqual(kills[0][:2], (stalled.pid, 9))
            self.assertEqual(stalled.poll(), -9)
            self.assertEqual(len(waits), 1)
            self.assertIsNone(waits[0][1])
            self.assertEqual([label for label, _action in resources.status_cleanup_stack], ["status-launch"])
            stalled.stdin.close.assert_called_once()
            stalled.stdout.close.assert_called_once()
            return
        self.assertAlmostEqual(kills[0][2], cutoff - 0.02)
        self.assertEqual(kills[0][:2], (stalled.pid, 9))
        self.assertAlmostEqual(waits[0][0] + waits[0][1], cutoff)
        self.assertLessEqual(waits[0][2], cutoff)
        stalled.stdout.close.assert_called_once()
        if stalled_at == "status":
            self.assertTrue(stalled.stdin.close.called)
        if reap_delay > 0.02:
            self.assertEqual(len(waits), 2)
            self.assertAlmostEqual(waits[1][0], cutoff)
        else:
            self.assertEqual(len(waits), 1)
        self.assertEqual(stalled.poll(), -9)

    def test_issuer_with_audit_drift_reports_each_changed_field(self):
        counts, members, mints, vote = self.baseline
        for latest, flags in (
            (({**counts, 6: 2}, members, mints, vote), {"deltas": {"6": 1}}),
            ((counts, list(reversed(members)), mints, vote), {"membership": True}),
            ((counts, [members[0], (members[1][0], b"membership-after-sentinel")], mints, vote), {"membership": True}),
            ((counts, members, [(5, 1, 7)], vote), {"mints": True}),
        ):
            with self.subTest(flags=flags):
                receipt, samples = self.observe(4, latest=latest)
                self.assert_reconnect_failure(receipt, 4, **flags)
                self.assertEqual(samples, [("a", 0.0, 60.0)])

    def test_combined_drift_records_original_audit_and_recovered_phase(self):
        latest = ({3: 1, 6: 63}, self.baseline[1][:1], [], self.baseline[3])
        receipt, samples = self.observe(3, [3, 4], latest=latest)
        self.assert_reconnect_failure(receipt, 3, recovery="returned-to-4",
                                      deltas={"1": -1, "3": -1, "4": -1, "6": 62}, membership=True, mints=True)
        self.assertEqual(samples, [("a", 0.0, 60.0), ("a", 0.04, 0.18), ("a", 0.08, 0.18)])

    def test_vote_only_drift_keeps_consumed_anchor_category(self):
        receipt, samples = self.observe(4, latest=(*self.baseline[:3], (6, 1)))
        self.assertEqual(receipt["first"], {"phase": "activation", "category": "consumed-anchor-evidence"})
        self.assertNotIn("founder_phase", receipt)
        self.assertNotIn("audit_drift", receipt)
        self.assertEqual(samples, [("a", 0.0, 60.0)])

    def assert_settled_ms(self, founder_phase, expected):
        value = founder_phase["settled_ms"]
        self.assertIs(type(value), int)
        self.assertGreaterEqual(value, 0)
        self.assertLessEqual(value, 1000)
        if expected is not True:
            self.assertEqual(value, expected)

    def settle_reads(self, samples, start, budget):
        read_end = round(min(60.0, start + run.SETTLE_WINDOW) - 0.02, 3)
        followups = samples[1:]
        self.assertEqual(samples[0], ("a", round(start, 3), 60.0))
        self.assertTrue(all(end == read_end for _node, _now, end in followups))
        self.assertTrue(all(now <= read_end for _node, now, _end in followups))
        self.assertLessEqual(len(followups), math.ceil(min(budget, run.SETTLE_WINDOW) / run.SETTLE_INTERVAL) + 1)
        return read_end, followups

    def test_strict_dip_that_returns_to_issuer_settles_and_passes(self):
        # Main run 47815142427: Strict (3) right after the refusal, with equal
        # audits, then Issuer (4) again on a later supervisor tick.
        receipt, samples = self.observe(3, [3, 4])
        self.assertIsNone(receipt["first"])
        self.assertEqual(receipt["cleanup"], "confirmed")
        self.assertEqual(receipt["founder_phase"], {"initial": 3, "settled_ms": 80})
        self.assertNotIn("audit_drift", receipt)
        self.assertEqual(self.audits, 3)
        self.assertEqual(samples, [("a", 0.0, 60.0), ("a", 0.04, 0.98), ("a", 0.08, 0.98)])

    def test_strict_that_never_returns_fails_at_the_one_second_bound(self):
        receipt, samples = self.observe(3, [3] * 40)
        self.assert_reconnect_failure(receipt, 3, recovery="still-3", settled_ms=True)
        read_end, followups = self.settle_reads(samples, 0.0, 60.0)
        self.assertEqual(read_end, 0.98)
        # Polling continues up to the bound and stops before it.
        self.assertGreater(followups[-1][1], read_end - 2 * run.SETTLE_INTERVAL)
        self.assertGreaterEqual(receipt["founder_phase"]["settled_ms"], 900)
        self.assertEqual(self.audits, 2)

    def test_other_phase_during_settle_fails_on_first_sample(self):
        for followup, recovery in ((5, "other-phase"), (2, "other-phase"), (0, "other-phase"),
                                   (6, "other-phase"), (fixture.Refusal("read-error-sentinel"), "unavailable")):
            with self.subTest(followup=followup):
                receipt, samples = self.observe(3, [followup, 4])
                self.assert_reconnect_failure(receipt, 3, recovery=recovery, settled_ms=40)
                self.assertEqual(samples, [("a", 0.0, 60.0), ("a", 0.04, 0.98)])
                self.assertEqual(self.audits, 2)
        for phase in (0, 2, 5):
            with self.subTest(initial=phase):
                receipt, samples = self.observe(phase, [4])
                self.assert_reconnect_failure(receipt, phase)
                self.assertEqual(samples, [("a", 0.0, 60.0)])

    def test_initial_log_drift_fails_without_settling(self):
        counts, members, mints, vote = self.baseline
        for latest, flags in ((self.drift, {"deltas": self.drift_deltas}),
                              ((counts, members[:1], mints, vote), {"membership": True}),
                              ((counts, members, [], vote), {"mints": True})):
            with self.subTest(flags=flags):
                receipt, samples = self.observe(4, [4], latest=latest)
                self.assert_reconnect_failure(receipt, 4, **flags)
                self.assertEqual(samples, [("a", 0.0, 60.0)])
                # Drift wins over phase: only the bounded #790 description runs.
                receipt, samples = self.observe(3, [4], latest=latest)
                self.assert_reconnect_failure(receipt, 3, recovery="returned-to-4", **flags)
                self.assertEqual(samples, [("a", 0.0, 60.0), ("a", 0.04, 0.18)])
                self.assertEqual(self.audits, 2)

    def test_log_drift_during_settle_fails(self):
        counts, members, mints, vote = self.baseline
        for settled, flags in ((self.drift, {"deltas": self.drift_deltas}),
                               (({**counts, 4: 2}, members, mints, vote), {"deltas": {"4": 1}}),
                               ((counts, list(reversed(members)), mints, vote), {"membership": True}),
                               ((counts, members, [(5, 1, 7)], vote), {"mints": True})):
            with self.subTest(flags=flags):
                receipt, samples = self.observe(3, [4], settled=settled)
                self.assert_reconnect_failure(receipt, 3, recovery="returned-to-4", settled_ms=40, **flags)
                self.assertEqual(samples, [("a", 0.0, 60.0), ("a", 0.04, 0.98)])
                self.assertEqual(self.audits, 3)

    def test_counter_movement_during_settle_fails(self):
        # Movement on the converged sample or on any Strict sample fails at
        # that sample, before the re-audit and without waiting further.
        for counters in (b"\x04\x03\x01", b"\x04\x02\x02", b"\x04\x01\x01", b"\x03\x03\x01", b"\x03\x02\x02"):
            with self.subTest(counters=counters):
                receipt, samples = self.observe(3, [3, counters, 4])
                self.assertEqual(receipt["first"], {"phase": "activation", "category": "consumed-anchor-evidence"})
                self.assertEqual(receipt["founder_phase"], {"initial": 3, "settled_ms": 80})
                self.assertNotIn("audit_drift", receipt)
                self.assertEqual(samples, [("a", 0.0, 60.0), ("a", 0.04, 0.98), ("a", 0.08, 0.98)])
                self.assertEqual(self.audits, 2)

    def test_vote_change_during_settle_fails(self):
        moved = (*self.baseline[:3], (6, 1))
        for latest, settled in ((None, moved), (moved, moved), (moved, None)):
            with self.subTest(latest=latest is None, settled=settled is None):
                receipt, samples = self.observe(3, [4], latest=latest, settled=settled)
                self.assertEqual(receipt["first"], {"phase": "activation", "category": "consumed-anchor-evidence"})
                self.assertEqual(receipt["founder_phase"], {"initial": 3, "settled_ms": 40})
                self.assertNotIn("audit_drift", receipt)
                self.assertEqual(self.audits, 3)

    def test_settle_window_clamps_to_phase_deadline_and_one_second_cap(self):
        for budget in (60.0, 2.0, 1.0, 0.5, 0.05):
            with self.subTest(budget=budget):
                start = 60.0 - budget
                receipt, samples = self.observe(3, [3] * 40, budget=budget)
                self.assert_reconnect_failure(receipt, 3, recovery="still-3", settled_ms=True)
                read_end, followups = self.settle_reads(samples, start, budget)
                self.assertLessEqual(read_end, round(start + run.SETTLE_WINDOW, 3))
                self.assertLess(read_end, 60.0)
                self.assertLessEqual(receipt["founder_phase"]["settled_ms"],
                                     round(min(budget, run.SETTLE_WINDOW) * 1000))
                if budget < 2 * run.SETTLE_INTERVAL:
                    self.assertEqual(followups, [])
                    self.assertEqual(receipt["founder_phase"]["settled_ms"], 0)

    def test_settled_receipt_adds_only_bounded_settled_ms(self):
        direct, _samples = self.observe(4)
        settled, _samples = self.observe(3, [3, 3, 4])
        self.assertIsNone(settled["first"])
        self.assertEqual(set(settled) - set(direct), {"founder_phase"})
        self.assertEqual(set(direct) - set(settled), set())
        self.assertEqual(settled["founder_phase"], {"initial": 3, "settled_ms": 120})
        self.assert_settled_ms(settled["founder_phase"], 120)
        # A late Issuer sample never counts and settled_ms stays capped.
        campaign = run.Campaign(None)
        clock = SimpleNamespace(now=0.0)

        def late(_node, _end, **_options):
            clock.now = 5.0
            return b"\x04\x02\x01"

        with patch.object(run.time, "monotonic", side_effect=lambda: clock.now), \
             patch.object(run.time, "sleep", side_effect=lambda delay: setattr(clock, "now", clock.now + delay)), \
             patch.object(campaign, "evidence", side_effect=late) as sample:
            self.assertEqual(campaign.settle_issuer(60.0, b"\x02\x01"), ("unavailable", b"\x04\x02\x01", 1000))
        sample.assert_called_once_with("a", 0.98, reap=ANY, launch=ANY)

    def test_settle_failure_keeps_first_category_through_incomplete_cleanup(self):
        receipt, _samples = self.observe(3, [3] * 40, cleanup=["unit-a2"])
        self.assert_reconnect_failure(receipt, 3, recovery="still-3", settled_ms=True)
        self.assertEqual(receipt["cleanup"], "incomplete")
        self.assertEqual(receipt["cleanup_errors"], ["unit-a2"])
        receipt, _samples = self.observe(3, [b"\x04\x03\x01"], cleanup=["unit-a2"])
        self.assertEqual(receipt["first"], {"phase": "activation", "category": "consumed-anchor-evidence"})
        self.assertEqual(receipt["founder_phase"], {"initial": 3, "settled_ms": 40})
        self.assertEqual(receipt["cleanup"], "incomplete")
        self.assertEqual(receipt["cleanup_errors"], ["unit-a2"])


class MarkerPublication(unittest.TestCase):
    def assert_exclusive_publication(self, payload, relative=None):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            final = root / "marker" if relative is None else root / "a" / "probe" / relative
            final.parent.mkdir(parents=True, exist_ok=True)
            staging = final.with_name(final.name + ".staging")
            seen = False

            def seam():
                nonlocal seen
                seen = True
                self.assertFalse(final.exists())
                self.assertTrue(stat.S_ISREG(staging.lstat().st_mode))
                self.assertEqual(staging.read_bytes(), payload)

            fixture.publish_exclusive(final, payload, before_publish=seam)
            self.assertTrue(seen)
            self.assertEqual(final.read_bytes(), payload)
            self.assertFalse(staging.exists())
            self.assertTrue(stat.S_ISREG(final.lstat().st_mode))
            if hasattr(os, "fchmod"):
                self.assertEqual(stat.S_IMODE(final.lstat().st_mode), 0o644)
            if relative is not None:
                resource = isolation.Resources.__new__(isolation.Resources)
                resource.root = root
                resource.event("a", relative, payload, time.monotonic() + 5)

            kept = b"kept-marker\n"
            final.write_bytes(kept)
            with self.assertRaises(FileExistsError):
                fixture.publish_exclusive(final, payload)
            self.assertEqual(final.read_bytes(), kept)
            self.assertFalse(staging.exists())
            self.assertEqual(list(final.parent.iterdir()), [final])

    def test_probe_receipt_is_absent_until_create_only_publication(self):
        self.assert_exclusive_publication(b"r2-init-v1\n", "boot0")

    def test_live_build_ack_is_absent_until_create_only_publication(self):
        self.assert_exclusive_publication(b"412\n")
