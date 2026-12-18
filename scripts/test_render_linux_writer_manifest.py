"""Offline writer enrollment tests. No live descriptors, installation or Rust build."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    "renderer", Path(__file__).with_name("render-linux-writer-manifest.py"))
renderer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(renderer)


def directory(mount, major, minor, inode):
    return dict(mount=mount, device_major=major, device_minor=minor, inode=inode)


def fixture():
    # responder.rs tests only socket admission. Use the actual reader fixtures from
    # stage/tests.rs, stage/profile/tests.rs and stage/tests/v2.rs for its inputs.
    candidate = dict(enabled=True, owner_uid=1000, owner_primary_gid=1002,
                     client_uid=1000, client_primary_gid=1002, principal="test",
                     test_root="/srv/test", golden_path="/srv/golden/ubuntu.qcow2",
                     allow_publishing=False)
    profile = dict(
        binding="71"*32, journal="72"*32, issuer="73"*16,
        workspace=directory(41, 7, 3, 4242), outer=directory(40, 0, 51, 256),
        outer_fsid="74"*16, metadata_profile=2, ext4_uuid="75"*16,
        workspace_incarnation="76"*16,
        scope=dict(id="77"*16, gid=1102, anchor="78"*16, baseline_objects=3, baseline_bytes=12288),
        obligated_bytes=1 << 30, metadata_floor=1 << 28,
        roles=dict(outer="/srv/outer", anchor="claims", runtime="runtime"),
    )
    probe = dict(id="87"*16, gid=1103, anchor="88"*16, baseline_objects=1, baseline_bytes=4096)
    custody = dict(
        authority_revision="81"*16, hard_bound=dict(revision="82"*16, filesystem="ext4", bytes=96 << 30),
        filesystem_scope=dict(filesystem_bytes=90 << 30, workspace_inode_floor=24),
        outer=dict(tree=256, uuid="83"*16, incarnation="84"*16, mount_root="/", mountpoint="/srv/outer",
                   mount_flags="rw,nodev", super_flags="rw", pending_metadata=4096),
        golden_dir=dict(path="/srv/golden", directory=directory(42, 7, 4, 2)),
        backing=dict(workspace=dict(leaf="workspace.ext4", inode=1000, generation="85"*4,
                                    incarnation="85"*16),
                     golden=dict(leaf="golden.ext4", inode=1001, generation="86"*4,
                                 incarnation="86"*16)),
        loop_device=dict(path="/dev/loop3", rdev_major=7, rdev_minor=3),
        state_dir=dict(path="/var/lib/arxcovo", directory=directory(38, 8, 1, 123)),
        quota_view=dict(path="/srv/quota-view", directory=directory(43, 7, 3, 4242)),
        designated_probe=dict(scope=probe, claim_bytes=2 << 20, charge_bytes=1 << 20,
                              over_budget_bytes=1 << 30),
        metadata_margin_bytes=64 << 20, trim=dict(mount_unit="srv-test.mount", unit_sha256="89"*32),
    )
    publisher = dict(binary="01"*32, service="02"*32, socket="03"*32, kernel="04"*32,
                     initramfs="05"*32, resolver="06"*32, agents=["owner-agent.service"],
                     cpus="0-1", tasks=64, inodes=10, external_overhead=134217728,
                     management="192.168.20.2", lan="192.168.30.2", lan6="fd00::2")
    guest = dict(publisher=deepcopy(publisher),
                 asset_anchor=dict(path="/usr/lib/arxcovo/test-assets", directory=directory(30, 8, 1, 125)),
                 leaves=dict(qemu="qemu-system-x86_64", seabios="bios.bin",
                             ovmf_code="OVMF_CODE.fd", bootstrap="arxd"),
                 launcher_argv=["--linux-test-bootstrap"],
                 network_namespace=dict(path="/run/netns/arxcovo", inode=123, device_major=0, device_minor=4))

    def asset(n):
        return dict(length=4096, sha256=f"{n:02x}"*32, verity_sha256=f"{n+1:02x}"*32)

    # Use the independent golden launch vector from service/launch/closure.rs.
    elf = bytes(range(32, 64)).hex()
    qemu = asset(0xa1)
    assets = dict(qemu=qemu, seabios=asset(0xa3), ovmf_code=asset(0xa5), bootstrap=asset(0xa7),
                  b1_attestor=dict(asset(0xab), sha256=bytes(range(32)).hex()),
                  qualifier_closure=qemu["sha256"], guest_closure="aa"*32,
                  launch_closure="5f40233a51788cda09da5cf8acc47d5bf50644dfa32825a7eb915340533373e5",
                  publisher=publisher, p0_manager=dict(sha256=elf, capability_bounding_set=0x80005),
                  writer_manager=dict(sha256=elf, capability_bounding_set=0x80004))
    host = dict(
        version=4, deployment="d0"*16, host="d1"*16, enrollment_generation=7,
        distribution=dict(length=256, sha256="12"*32),
        identities=dict(owner_uid=1000, owner_gid=1002, service_unit="arxd.service",
                        actor_leaf="actor/process", roles=["qualifier", "guest", "storage", "observer", "watchdog"]),
        assets=assets, storage_profile=profile, custody=custody, guest=guest,
        golden=dict(recipe="b1"*32, template="b2"*16, generation="b3"*16, media_generation=3,
                    disk_length=8192, vars_length=4096, disk_sha256="b4"*32, vars_sha256="b5"*32),
        storage=dict(quota_bytes=1 << 30, quota_objects=4096, probe_bytes=1 << 20, probe_objects=8),
        workload=dict(vcpus=2, guest_ram_mib=2048, overhead_ram_mib=256,
                      image_bytes=1 << 28, metadata_bytes=1 << 20, staging_bytes=0),
        policy=dict(workload="c1"*32, network="c2"*32, hierarchy="c3"*32),
        # stage/tests/v2.rs qualifier(): the budget derived from the reviewed paused argv.
        qualifier=dict(charge_bytes=512 << 20, limits=dict(pids=64, memory=512 << 20, swap=0)),
    )
    # The S6-05 measurements are independent of the pins under test.
    objects = dict(
        version=1, workspace=dict(path="/srv/test", directory=directory(41, 7, 3, 4242)),
        vm=dict(claim=deepcopy(profile["scope"]), anchor="claims",
                runtime=dict(name="runtime", directory=directory(41, 7, 3, 4243), incarnation="fe"*16)),
        probe=dict(claim=deepcopy(probe), anchor="probe", runtime=None),
    )
    return host, candidate, objects


EXPECTED = dict(
    version=1, owner=[1000, 1002], workspace="/srv/test", workspace_pin=[41, [7, 3], 4242],
    scopes=[
        dict(claim=dict(id=[119]*16, gid=1102, anchor=[120]*16, baseline_objects=3, baseline_bytes=12288),
             unit="arxcovo-linux-test-writer-77777777777777777777777777777777.service",
             anchor="claims", runtime=dict(name="runtime", identity=[41, [7, 3], 4243], incarnation=[254]*16)),
        dict(claim=dict(id=[135]*16, gid=1103, anchor=[136]*16, baseline_objects=1, baseline_bytes=4096),
             unit="arxcovo-linux-test-writer-87878787878787878787878787878787.service",
             anchor="probe", runtime=None),
    ],
)
CANONICAL = json.dumps(EXPECTED, separators=(",", ":"), sort_keys=True).encode()


class Rendering(unittest.TestCase):
    def test_rust_stage_to_responder(self):
        inputs = fixture()
        data = renderer.render(*inputs)
        self.assertEqual(data, CANONICAL)
        self.assertEqual(json.loads(data), EXPECTED)
        self.assertEqual(renderer.render(*(dict(reversed(list(d.items()))) for d in inputs)), data)

    def test_optional_runtime_and_probe_runtime(self):
        host, candidate, objects = fixture()
        del candidate["allow_publishing"]
        del host["storage_profile"]["roles"]["runtime"]
        objects["probe"]["runtime"] = objects["vm"]["runtime"]
        objects["vm"]["runtime"] = None
        scopes = json.loads(renderer.render(host, candidate, objects))["scopes"]
        self.assertIsNone(scopes[0]["runtime"])
        self.assertEqual(scopes[1]["runtime"], EXPECTED["scopes"][0]["runtime"])

    def test_missing_and_extra_fields_at_every_level(self):
        def records(value):
            if isinstance(value, dict):
                yield value
                for child in value.values():
                    yield from records(child)
        inputs = fixture()
        for root in inputs:
            for record in records(root):
                record["unexpected"] = 1
                with self.assertRaises(renderer.Refusal):
                    renderer.render(*inputs)
                del record["unexpected"]
                for field in list(record):
                    if field == "allow_publishing":
                        continue
                    old = record.pop(field)
                    with self.subTest(field=field), self.assertRaises(renderer.Refusal):
                        renderer.render(*inputs)
                    record[field] = old

    def test_refuse_bad_pins_measurements_and_types(self):
        for key, values in {
            "host.version": (1, 3, 4.0, True),
            "objects.version": (2, True, "1"),
            "host.identities.owner_uid": (0, -1, 1 << 32, True),
            "host.identities.roles": (["guest"]*5, None),
            "host.storage_profile.binding": ("01"*31, "AB"*32, "zz"*32, "00"*32, 12),
            "host.assets.writer_manager.sha256": ("aa"*32, "01"*33),
            "host.assets.launch_closure": ("aa"*32,),
            "host.custody.trim.unit_sha256": ("ff"*31,),
            "host.custody.designated_probe.charge_bytes": (1024,),
            "host.custody.loop_device.path": ("/dev/loop03",),
            "host.storage.quota_objects": (3,),
            "host.qualifier.charge_bytes": (0, (512 << 20) - 1, (512 << 20) + 1, True, 1 << 64),
            "host.qualifier.limits.pids": (0, True, 64.0),
            "host.qualifier.limits.memory": (0, (512 << 20) + 1, -1),
            "host.qualifier.limits.swap": (4096, 1, False, 0.0, None),
            "host.storage_profile.roles.outer": ("relative", "/srv/../test"),
            "host.storage_profile.roles.runtime": ("claims", None, "elsewhere"),
            "candidate.test_root": ("relative", "/srv/../test", "/srv//test", "/srv/other"),
            "candidate.client_primary_gid": (1, True),
            "candidate.allow_publishing": (True, 0),
            "objects.workspace.directory.inode": (0, 4243, 1 << 64),
            "objects.workspace.path": ("/srv/other",),
            "objects.vm.claim.gid": (1103, "1102", 1102.0),
            "objects.vm.claim.anchor": ("79"*16,),
            "objects.vm.claim.id": ("79"*16,),
            "objects.probe.claim.baseline_objects": (True, 2),
            "objects.probe.claim.baseline_bytes": (4097, -1, 1 << 64),
            "objects.probe.anchor": ("claims", "runtime", "..", "a/b", "a\\b", "\0", "é"*128),
            "objects.vm.anchor": ("other",),
            "objects.vm.runtime": (None, [], True),
            "objects.vm.runtime.directory.inode": (4242, 0),
            "objects.vm.runtime.directory.mount": (42,),
            "objects.vm.runtime.directory.device_minor": (4, 1 << 32),
            "objects.vm.runtime.incarnation": ("00"*16, "78"*16, "ab"*15),
            "objects.vm.runtime.name": ("claims", "other", "../runtime"),
        }.items():
            for value in values:
                with self.subTest(key=key, value=value):
                    host, candidate, objects = fixture()
                    record = dict(host=host, candidate=candidate, objects=objects)
                    *path, name = key.split(".")
                    for part in path:
                        record = record[part]
                    record[name] = value
                    with self.assertRaises(renderer.Refusal):
                        renderer.render(host, candidate, objects)

    def test_matching_but_incoherent_claims(self):
        for name, value in (("id", "77"*16), ("gid", 1102), ("anchor", "78"*16),
                            ("gid", 1002), ("gid", 0xffffffff), ("id", "00"*16)):
            host, candidate, objects = fixture()
            host["custody"]["designated_probe"]["scope"][name] = value
            objects["probe"]["claim"][name] = value
            with self.subTest(name=name), self.assertRaises(renderer.Refusal):
                renderer.render(host, candidate, objects)

    def test_conflicting_measurements(self):
        for key, value in (("name", "other"), ("incarnation", "ab"*16),
                           ("directory", directory(41, 7, 3, 4244))):
            host, candidate, objects = fixture()
            objects["probe"]["runtime"] = dict(objects["vm"]["runtime"], **{key: value})
            with self.subTest(key=key), self.assertRaises(renderer.Refusal):
                renderer.render(host, candidate, objects)

    def test_qualifier_closure_must_match_qemu_sha256(self):
        host, candidate, objects = fixture()
        host["assets"]["qualifier_closure"] = "a9"*32
        with self.assertRaisesRegex(renderer.Refusal, r"\Aqualifier_closure mismatch\Z"):
            renderer.render(host, candidate, objects)

    def test_qualifier_budget_must_fit_i64(self):
        host, candidate, objects = fixture()
        host["qualifier"] = dict(charge_bytes=1 << 63, limits=dict(pids=64, memory=1 << 63, swap=0))
        with self.assertRaises(renderer.Refusal):
            renderer.render(host, candidate, objects)
        host["qualifier"]["limits"]["unexpected"] = 1
        host["qualifier"]["charge_bytes"] = host["qualifier"]["limits"]["memory"] = 512 << 20
        with self.assertRaises(renderer.Refusal):
            renderer.render(host, candidate, objects)

    def test_assignment_refuses_empty_vm_baseline(self):
        host, candidate, objects = fixture()
        host["storage_profile"]["scope"]["baseline_objects"] = 0
        objects["vm"]["claim"]["baseline_objects"] = 0
        with self.assertRaises(renderer.Refusal):
            renderer.render(host, candidate, objects)


class Files(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.args = []
        for name, value in zip(("stage-pins", "candidate", "objects"), fixture()):
            path = self.root / name
            path.write_bytes(json.dumps(value).encode())
            self.args.extend(["--" + name, str(path)])
        self.output = self.root / "writer-manager.v1.json"

    def cli(self, *args, success=True):
        stdout = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", newline="\n")
        with redirect_stdout(stdout), redirect_stderr(io.StringIO()) as errors:
            status = renderer.main(self.args + list(args))
            stdout.flush()
            data = stdout.buffer.getvalue()
        stdout.close()
        self.assertEqual(status, 0 if success else 1, errors.getvalue())
        if not success:
            self.assertEqual(data, b"")
            self.assertNotIn("sensitive", errors.getvalue())
        return data

    def test_stdout_and_digest(self):
        self.assertEqual(self.cli(), CANONICAL)
        self.assertEqual(self.cli("--output", "-"), CANONICAL)
        digest = hashlib.sha256(CANONICAL).hexdigest().encode() + b"\n"
        self.assertEqual(self.cli("--print-sha256"), digest)
        self.assertEqual(self.cli("--output", str(self.output), "--print-sha256"), digest)
        self.assertEqual(self.output.read_bytes(), CANONICAL)

    def test_replace_and_cleanup_after_failure(self):
        self.output.write_bytes(b"old")
        files = set(self.root.iterdir())

        def fail(source, target, **kwargs):
            self.assertEqual(self.output.read_bytes(), b"old")
            staged, = set(self.root.iterdir()) - files
            self.assertEqual(staged.read_bytes(), CANONICAL)
            self.assertEqual(Path(source).name, staged.name)
            self.assertEqual(Path(target).name, self.output.name)
            raise OSError("sensitive")

        with patch.object(os, "replace", side_effect=fail) as replace:
            self.cli("--output", str(self.output), success=False)
            replace.assert_called_once()
        self.assertEqual(set(self.root.iterdir()), files)
        self.assertEqual(self.output.read_bytes(), b"old")
        self.assertEqual(self.cli("--output", str(self.output)), b"")
        self.assertEqual(set(self.root.iterdir()), files)
        self.assertEqual(self.output.read_bytes(), CANONICAL)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o600)

    def test_invalid_files_never_replace(self):
        self.output.write_bytes(b"old")
        path = self.root / "objects"
        original = path.read_bytes()
        for invalid in (b"", b"\xff", b"[", b"null", b" "*renderer.LIMIT + original,
                        original.replace(b'"gid": 1102', b'"gid": 1102, "gid": 1102'),
                        original.replace(b"4242", b"NaN"), original + b"sensitive"):
            path.write_bytes(invalid)
            self.cli("--output", str(self.output), success=False)
            self.assertEqual(self.output.read_bytes(), b"old")

    def test_unsafe_targets(self):
        for path in ("relative", self.root / "child" / ".." / "target", self.root,
                     self.root / "objects", self.root / "missing" / "sensitive"):
            with self.subTest(path=path):
                self.cli("--output", str(path), success=False)
        self.assertEqual(self.cli(), CANONICAL)

    def test_symlink_and_reparse_refusal_even_without_link_privilege(self):
        for mode, attrs in ((stat.S_IFLNK, 0), (stat.S_IFREG, stat.FILE_ATTRIBUTE_REPARSE_POINT)):
            fake = SimpleNamespace(st_mode=mode, st_file_attributes=attrs, st_nlink=1)
            with patch.object(os, "lstat", return_value=fake), self.assertRaises(renderer.Refusal):
                renderer.write(self.output, CANONICAL, ())

    def test_actual_link_leaf_and_parent(self):
        target = self.root / "target"
        target.write_bytes(b"old")
        alias = self.root / "alias"
        real = self.root / "real"
        real.mkdir()
        try:
            self.output.symlink_to(target)
        except OSError as error:
            if getattr(error, "winerror", None) != 1314:
                raise
            # Standard Windows logins can create a junction without symlink rights.
            import _winapi
            _winapi.CreateJunction(str(real), str(alias))
            self.cli("--output", str(alias), success=False)
        else:
            self.cli("--output", str(self.output), success=False)
            self.assertTrue(self.output.is_symlink())
            self.assertEqual(target.read_bytes(), b"old")
            alias.symlink_to(real, target_is_directory=True)
        self.cli("--output", str(alias / "out"), success=False)
        self.assertFalse((real / "out").exists())


if __name__ == "__main__":
    unittest.main()
