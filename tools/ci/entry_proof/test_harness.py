"""Admission and sealed readback tests. No build, network or guest."""
from contextlib import ExitStack, nullcontext
import hashlib
import os
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import binaries
import elfdeps
import harness
import pinned
import protocol
import rootfs
import size


class Staging(unittest.TestCase):
    def test_build_inputs_are_complete_and_ordered(self):
        rows = [f"{i:040x}".encode() for i in range(len(harness.BUILD_INPUTS))]
        fingerprint = harness.input_fingerprint(b"\n".join(rows))
        self.assertNotEqual(fingerprint, harness.input_fingerprint(b"\n".join(reversed(rows))))
        for invalid in (rows[1:], rows + rows[:1], rows[:-1] + [b"x"*40]):
            with self.assertRaises(ValueError):
                harness.input_fingerprint(b"\n".join(invalid))

    def test_only_the_owner_records_change(self):
        a, b = (harness.accounts_expected(changed) for changed in (False, True))
        self.assertEqual(a.keys(), b.keys())
        self.assertEqual({k for k in a if a[k] != b[k]}, {"1061.user", "fixture.user"})

    def test_config_needs_the_pin_and_both_features(self):
        config = b"CONFIG_SECCOMP_FILTER=y\nCONFIG_CHECKPOINT_RESTORE=y\n"
        with self.assertRaises(ValueError):
            harness.verify_config(config)
        for data in (config, config.replace(b"=y", b"=m", 1), config.splitlines(True)[0], config*2):
            with patch.object(harness, "CONFIG_SHA", hashlib.sha256(data).hexdigest()):
                if data == config:
                    harness.verify_config(data)
                else:
                    with self.assertRaises(ValueError):
                        harness.verify_config(data)

    def test_probe_and_held_must_both_match_readback(self):
        a, b = b"B1", b"daemon"
        closure = binaries.launch_closure(hashlib.sha256(a).digest(), hashlib.sha256(b).digest())
        self.assertEqual(harness.compare_closure(closure, a, b, closure), closure)
        for args in (("0"*64, a, b, closure), (closure, b, a, closure), (closure, a, b, "0"*64)):
            with self.assertRaises(ValueError):
                harness.compare_closure(*args)

    def test_sizing_admission_is_credential_free_and_pr_only(self):
        env = dict(size._PR, RUNNER_TEMP="/job")
        with patch.object(pinned.stage, "_admit_host"), patch.object(pinned.qemu_runtime, "_host"):
            with patch.dict(os.environ, env, clear=True):
                size.admit(1, 600_000_000_001)
                with self.assertRaises(ValueError):
                    size.admit(1, 600_000_000_002)
            for key in (*size._PR, "GH_TOKEN", "GITHUB_TOKEN", "GLIBC_TUNABLES"):
                with patch.dict(os.environ, env | {key: "wrong"}, clear=True), self.assertRaises(ValueError):
                    size.admit(1, 600_000_000_001)

    def test_sized_never_issues_launchable_inputs(self):
        blobs = tuple(pinned.boots.Blob(i, i*32, bytes([i])*32) for i in range(1, 6))
        sample = harness.Sealed(blobs, Path("/job"), {"used_bytes": 31})
        with ExitStack() as stack:
            for module, name in ((protocol, "Inputs"), (protocol, "run"), (harness.dispatch, "confirm"),
                                 (pinned.qemu_runtime, "stage_runtime")):
                stack.enter_context(patch.object(module, name, side_effect=AssertionError("launch")))
            stack.enter_context(patch.object(harness, "_prepare", return_value=nullcontext(sample)))
            self.assertEqual(harness.sized(9, object()), (sample.fit, dict(kernel=32, initrd=64, root=96,
                                                                          control=128, changed=160)))
            self.assertIsNone(protocol._active.get())


def elf(*needed, loader=None, path=None):
    data = bytearray(2048)
    data[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<HH", data, 16, 3, 62)
    struct.pack_into("<Q", data, 32, 64)
    struct.pack_into("<HH", data, 54, 56, 2 + bool(loader))
    def segment(index, kind, pos, n):
        struct.pack_into("<IIQQQQQQ", data, 64+56*index, kind, 4, pos, pos, 0, n, n, 8)
    segment(0, 1, 0, len(data))
    strings = bytearray(b"\0")
    def add(value):
        offset = len(strings)
        strings.extend(value.encode()+b"\0")
        return offset
    entries = [(1, add(n)) for n in needed]
    if path:
        entries.append((29, add(path)))
    entries.extend([(5, 1024), (10, len(strings)), (0, 0)])
    for i, entry in enumerate(entries):
        struct.pack_into("<qQ", data, 512+16*i, *entry)
    segment(1, 2, 512, 16*len(entries))
    data[1024:1024+len(strings)] = strings
    if loader:
        segment(2, 3, 256, len(loader)+1)
        data[256:256+len(loader)] = loader.encode()
    return bytes(data)


class Dynamic(unittest.TestCase):
    def test_sealed_loader_transitive_and_late_dependencies(self):
        tree = {name: elf("libc.so.6", loader=elfdeps.LOADER) for name in harness.GNU_PROGRAMS}
        tree.update({elfdeps.LOADER[1:]: elf(), elfdeps.LATE[0]: elf("liblate.so"), elfdeps.LATE[1]: elf(),
                     "usr/lib/x86_64-linux-gnu/libc.so.6": elf("ld-linux-x86-64.so.2"),
                     "usr/lib/x86_64-linux-gnu/liblate.so": elf()})
        def sealed():
            return harness.SealedTree(lambda cmd: tree[cmd[5:]], {
                n: (0, len(b), hashlib.sha256(b).hexdigest()) for n, b in tree.items()})
        self.assertEqual(elfdeps.closure(sealed(), harness.GNU_PROGRAMS).keys(), tree.keys())
        for name in list(tree):
            data = tree.pop(name)
            with self.assertRaises(ValueError):
                elfdeps.closure(sealed(), harness.GNU_PROGRAMS)
            tree[name] = data
        held = sealed()
        for bad in (b"bad", elf("libc.so.6", loader="/wrong"),
                    elf("libc.so.6", loader=elfdeps.LOADER, path="/tmp")):
            tree[rootfs.LOOKUP] = bad
            with self.assertRaises(ValueError):
                elfdeps.closure(sealed(), harness.GNU_PROGRAMS)
        with self.assertRaises(ValueError):
            held[rootfs.LOOKUP]


if __name__ == "__main__":
    unittest.main()
