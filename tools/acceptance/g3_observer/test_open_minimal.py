"""Synthetic tests for open-minimal imports, signing, receipt and the end-to-end rehearsal."""

import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import os
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import open_minimal
import observer_files
import rehearse_open_minimal as rehearsal
import static_network_witness as network
from observer_files import Refused, owner_only_sddl, private_directory, read_private_key
from observer_receive import compact, local_targets, report
from observer_sign import DOMAIN, DOMAIN_V2, enrolled_signer, load_request, message, openssl_verify, target_row

HERE = Path(__file__).resolve().parent
FIXTURES = rehearsal.FIXTURES


def index_of(request, case, transport="Tcp"):
    return next(i for i, row in enumerate(request["targets"])
                if row["case"] == case and row["transport"] == transport)


def make_run(folder):
    run = Path(folder) / "run"  # init creates it owner-only; never precreate it
    rehearsal.init(run)
    rehearsal.rebind(run)
    return run


class NativeFixture(unittest.TestCase):
    """The checked-in request and manifest were written by the arxd native round-trip test."""

    def test_python_reproduces_the_native_bytes_and_v5_binding(self):
        request_raw = (FIXTURES / "request.json").read_bytes()
        manifest_raw = (FIXTURES / "manifest.json").read_bytes()
        profile_raw = (FIXTURES / "profile.json").read_bytes()
        self.assertEqual(compact(json.loads(request_raw)), request_raw)
        self.assertEqual(compact(json.loads(manifest_raw)), manifest_raw)
        self.assertEqual(profile_raw, compact(rehearsal.PROFILE))
        request = json.loads(request_raw)
        binding = network.fixture_binding_v5(manifest_raw, rehearsal.inputs(profile_raw), request["host_port"])
        self.assertEqual(bytes(request["fixture_binding"]).hex(), binding)
        self.assertEqual(request["profile"], "open-minimal")
        manifest = json.loads(manifest_raw)
        def canonical(rows):  # the enrollment sorts targets; the manifest keeps its own order
            return sorted(json.dumps(row, sort_keys=True) for row in rows)
        self.assertEqual(canonical(manifest["targets"]), canonical(request["targets"]))
        open_minimal.require_matrix(request)


class Imports(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.run_dir = make_run(temp.name)
        self.paths = rehearsal.write_imports(self.run_dir)
        self.raw, self.request = load_request(self.run_dir)
        self.docs = {path: json.loads(path.read_bytes()) for path in self.paths}

    def doc(self, instrument):
        return self.docs[self.run_dir / f"import-{instrument}.json"]

    def row(self, instrument, case, transport="Tcp"):
        index = index_of(self.request, case, transport)
        return next(row for row in self.doc(instrument)["rows"] if row["index"] == index)

    def assemble(self):
        for path, doc in self.docs.items():
            path.write_bytes(compact(doc))
        return open_minimal.assemble(self.run_dir, rehearsal.plan_for(self.request), list(self.docs))

    def refuses(self, pattern):
        with self.assertRaisesRegex(Refused, pattern):
            self.assemble()
        self.assertFalse((self.run_dir / "external.json").exists())

    def test_complete_imports_bind_every_external_row_to_its_evidence(self):
        owners = self.assemble()
        local = [i for i, row in enumerate(self.request["targets"]) if row["case"] in open_minimal.LOCAL_CASES]
        self.assertEqual(len(owners), len(self.request["targets"]) - len(local))
        self.assertEqual(owners[index_of(self.request, "Hairpin")], ("pc_capture", "pc-capture"))
        self.assertEqual(owners[index_of(self.request, "RouteDrift", "Udp")], ("linux_observer_arrival", "linux-drift"))
        self.assertEqual(owners[index_of(self.request, "Vpn")], ("mac_linux_control", "mac-peer"))
        external = json.loads((self.run_dir / "external.json").read_bytes())
        self.assertEqual([row["index"] for row in external["observations"]], sorted(owners))
        self.assertTrue(all(any(row["observation"]["evidence_sha256"]) for row in external["observations"]))
        with self.assertRaises(FileExistsError):
            self.assemble()
        started = json.loads((self.run_dir / "started.json").read_bytes())
        plan = rehearsal.plan_for(self.request)
        rows, _ = rehearsal.local_rows(self.request, local_targets(plan, self.request), started["window_start_ms"])
        with self.assertRaisesRegex(Refused, "local evidence digests"):
            report(self.run_dir, self.request, rows, started, 0, 0, started["window_start_ms"] + 20)

    def test_missing_and_duplicate_rows_are_refused(self):
        rows = self.doc("pc-capture")["rows"]
        removed = rows.pop()
        self.refuses(f"missing rows: {removed['index']}")
        rows.extend([removed, copy.deepcopy(removed)])
        self.refuses(f"duplicate row {removed['index']} in import")
        rows.pop()
        second = self.run_dir / "import-pc-second.json"
        self.docs[second] = dict(self.doc("pc-capture"), instrument="pc-second", rows=[copy.deepcopy(removed)])
        self.refuses(f"duplicate row {removed['index']} across imports")
        self.docs[second]["instrument"] = "pc-capture"
        self.refuses("duplicate import evidence_type and instrument")

    def test_window_and_request_provenance_mismatches_are_refused(self):
        self.doc("mac-peer")["window"][0] += 1
        self.refuses("window mismatch")
        self.doc("mac-peer")["window"][0] -= 1
        self.doc("mac-peer")["request_sha256"] = "ef" * 32
        self.refuses("provenance mismatch: import names a different request")

    def test_rows_must_come_from_their_enrolled_evidence_type(self):
        moved = self.row("pc-capture", "Hairpin")
        self.doc("pc-capture")["rows"].remove(moved)
        self.doc("mac-peer")["rows"].append(moved)
        self.refuses(f"provenance mismatch: row {moved['index']} Hairpin enrolls pc_capture")
        self.setUp()
        self.row("pc-capture", "Host")["observation"]["target"]["evidence_type"] = "mac_linux_control"
        self.refuses("observation target differs")

    def test_dropped_positives_and_missing_denials_controls_or_digests_are_refused(self):
        self.row("pc-capture", "Public")["observation"]["target"]["case"] = "Cgnat"
        self.refuses("Cgnat is not open-minimal evidence")
        self.setUp()
        self.row("pc-capture", "Host", "Udp")["observation"]["arrivals"] = 1
        self.refuses("arrivals 1 != expected 0")
        for key in ("before", "attempts", "after"):
            self.setUp()
            self.row("mac-peer", "LinkLocal")["observation"][key] = 0
            self.refuses("controls")
        self.setUp()
        self.row("pc-capture", "Icmp", "Icmp")["observation"]["evidence_sha256"] = [0] * 32
        self.refuses("evidence_sha256: all-zero")
        self.setUp()
        del self.row("pc-capture", "Ipv6")["observation"]["evidence_sha256"]
        self.refuses("unexpected fields")
        self.setUp()
        del self.doc("linux-drift")["route_change"]
        self.refuses("route_change belongs to the import carrying RouteDrift")

    def test_import_json_is_strict_and_bounded(self):
        started = json.loads((self.run_dir / "started.json").read_bytes())
        good = compact(self.doc("pc-capture"))
        for raw, pattern in ((good[:-1] + b',"rows":[]}', "duplicate JSON key"),
                             (b" " * 65537, "1..65536"),
                             (good.replace(b'"before":1', b'"before":1.0', 1), "non-integer")):
            with self.assertRaisesRegex(Refused, pattern):
                open_minimal.load_import(raw, self.raw, self.request, started)

    def test_check_import_cli_accepts_a_control_summary(self):
        result = subprocess.run([sys.executable, "-I", "-B", str(HERE / "open_minimal.py"), "check-import",
                                 str(self.run_dir), str(self.run_dir / "import-mac-peer.json")],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("import verifies: 7 rows", result.stdout)


class ImportTypes(unittest.TestCase):
    """Every wrong-typed import field is a clean refusal, never a traceback."""

    setUp = Imports.setUp
    doc = Imports.doc

    def load(self, doc):
        started = json.loads((self.run_dir / "started.json").read_bytes())
        return open_minimal.load_import(compact(doc), self.raw, self.request, started)

    def test_window_elements_must_be_exact_integers(self):
        doc = self.doc("pc-capture")
        for window in ([True, doc["window"][1]], [False, doc["window"][1]], {"start": 1}, ["1", "2"],
                       [doc["window"][0]], None):
            with self.subTest(window=window), self.assertRaisesRegex(Refused, "window"):
                self.load(dict(doc, window=window))

    def test_target_and_row_shapes_are_validated_before_lookup(self):
        doc = self.doc("pc-capture")
        row = doc["rows"][0]

        def with_row(**changes):
            return dict(doc, rows=[dict(row, **changes)])

        cases = (
            (with_row(observation=dict(row["observation"], target=dict(row["observation"]["target"], case=["Public"]))),
             "target case must be a string"),
            (with_row(observation=dict(row["observation"], target=dict(row["observation"]["target"], case={"x": 1}))),
             "target case must be a string"),
            (with_row(observation=dict(row["observation"], target=["Public"])), "must be objects"),
            (with_row(observation=[1, 2]), "must be objects"),
            (with_row(index=True), "index outside"),
            (with_row(index="0"), "index outside"),
            (dict(doc, rows=[[row["index"], row["observation"]]]), "object expected"),
            (dict(doc, rows={"0": row}), "import row count"),
            (dict(doc, evidence_type=["pc_capture"]), "import evidence_type"),
            (dict(doc, instrument=7), "instrument token"),
            (dict(doc, request_sha256=list(range(32))), "provenance mismatch"),
            (dict(doc, route_change=[1, 2, 3]), "object expected"),
        )
        for broken, pattern in cases:
            with self.subTest(pattern=pattern), self.assertRaisesRegex(Refused, pattern):
                self.load(broken)
        transport = with_row(observation=dict(row["observation"],
                                              target=dict(row["observation"]["target"], transport=["Tcp"])))
        with self.assertRaisesRegex(Refused, "observation target differs"):
            self.load(transport)

    def test_check_import_cli_refuses_wrong_types_without_a_traceback(self):
        path = self.run_dir / "import-pc-capture.json"
        path.write_bytes(compact(dict(self.doc("pc-capture"), window=[True, 1])))
        result = subprocess.run([sys.executable, "-I", "-B", str(HERE / "open_minimal.py"), "check-import",
                                 str(self.run_dir), str(path)], capture_output=True, text=True, timeout=30)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("open_minimal: refused: import window must be two integers", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_import_file_count_is_bounded_before_loading(self):
        with self.assertRaisesRegex(Refused, "import file count"):
            open_minimal.assemble(self.run_dir, rehearsal.plan_for(self.request), self.paths * 20)

    def test_assembly_refuses_a_request_without_the_ordinary_port_udp_alias_denial(self):
        port = self.request["host_port"]
        targets = [row for row in self.request["targets"]
                   if not ((row["case"], row["transport"]) == ("SlirpHostAlias", "Udp")
                           and row["destination"] != f"10.0.2.2:{port}")]
        self.assertEqual(len(targets), len(self.request["targets"]) - 1)
        raw = compact(dict(self.request, targets=targets))
        (self.run_dir / "request.json").write_bytes(raw)
        started = json.loads((self.run_dir / "started.json").read_bytes())
        started["request_sha256"] = list(hashlib.sha256(raw).digest())
        (self.run_dir / "started.json").write_bytes(compact(started))
        for path in (*self.paths, self.run_dir / "receiver-plan.json"):
            path.unlink()
        paths = rehearsal.write_imports(self.run_dir)
        with self.assertRaisesRegex(Refused, "SlirpHostAlias/Udp at an ordinary port"):
            open_minimal.assemble(self.run_dir, rehearsal.plan_for(json.loads(raw)), paths)


class Custody(unittest.TestCase):
    """The rehearsal never replaces a file and signs only in a private directory init created."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def broaden(self, run):
        if os.name == "nt":
            subprocess.run(["icacls", str(run), "/grant", "*S-1-1-0:(RX)"],
                           check=True, capture_output=True, timeout=10)
        else:
            os.chmod(run, 0o755)

    def test_existing_file_at_the_key_path_survives_and_init_refuses(self):
        run = self.root / "run"
        run.mkdir()
        (run / rehearsal.KEY).write_bytes(b"keep me")
        with self.assertRaisesRegex(Refused, "must not exist yet"):
            rehearsal.init(run)
        self.assertEqual((run / rehearsal.KEY).read_bytes(), b"keep me")
        with self.assertRaises(FileExistsError):
            rehearsal.create_key(run / rehearsal.KEY)
        self.assertEqual((run / rehearsal.KEY).read_bytes(), b"keep me")
        result = subprocess.run([sys.executable, "-I", "-B", str(HERE / "rehearse_open_minimal.py"), "init", str(run)],
                                capture_output=True, text=True, timeout=30)
        self.assertIn("refused: rehearsal directory must not exist yet", result.stderr)
        self.assertEqual((run / rehearsal.KEY).read_bytes(), b"keep me")

    def test_reinit_of_an_enrolled_directory_refuses_and_keeps_its_key(self):
        run = self.root / "run"
        rehearsal.init(run)
        key = (run / rehearsal.KEY).read_bytes()
        with self.assertRaisesRegex(Refused, "must not exist yet"):
            rehearsal.init(run)
        self.assertEqual((run / rehearsal.KEY).read_bytes(), key)
        rehearsal.require_enrolled(run)

    def test_init_creates_an_owner_only_directory_and_key(self):
        run = self.root / "run"
        rehearsal.init(run)
        with private_directory(run) as parent:
            self.assertTrue(read_private_key(run / rehearsal.KEY, 4096, parent=parent))
            if os.name == "nt":
                user = observer_files._user_sid()
                self.assertTrue(observer_files._windows_sddl(parent).startswith(f"O:{user}D:"))
                with observer_files._private_key_handle(run / rehearsal.KEY, parent) as (key, _):
                    self.assertTrue(observer_files._windows_sddl(key).startswith(f"O:{user}D:"))
        if os.name != "nt":
            self.assertEqual(run.stat().st_mode & 0o777, 0o700)
            self.assertEqual((run / rehearsal.KEY).stat().st_mode & 0o077, 0)

    def test_init_enrolls_fresh_keys_even_if_openssl_keygen_would_time_out(self):
        run_command = subprocess.run

        def fail_keygen(args, **kwargs):
            if args[1] == "genpkey":
                raise subprocess.TimeoutExpired(args, kwargs["timeout"])
            return run_command(args, **kwargs)

        first, second = self.root / "first", self.root / "second"
        with mock.patch.object(subprocess, "run", side_effect=fail_keygen):
            rehearsal.init(first)
            rehearsal.init(second)
        self.assertNotEqual(rehearsal.require_enrolled(first).signer,
                            rehearsal.require_enrolled(second).signer)

    def test_init_reports_the_timed_out_public_key_phase_without_child_output(self):
        run_command = subprocess.run

        for phase in ("version", "pkey"):
            with self.subTest(phase=phase):
                run = self.root / phase

                def fail_phase(args, **kwargs):
                    if args[1] == phase:
                        raise subprocess.TimeoutExpired(["private command"], kwargs["timeout"],
                                                        output=b"private stdout", stderr=b"private stderr")
                    return run_command(args, **kwargs)

                with mock.patch.object(subprocess, "run", side_effect=fail_phase):
                    with self.assertRaisesRegex(
                            SystemExit, rf"^rehearse_open_minimal: refused: openssl {phase}: "
                                        r"TimeoutExpired after \d+ ms$"):
                        rehearsal.main(["init", str(run)])
                self.assertFalse((run / rehearsal.ENROLLED).exists())

    def test_a_directory_readable_by_everyone_or_users_is_refused(self):
        user = "S-1-5-21-1-2-3-1001"
        private = f"O:{user}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user})"
        self.assertTrue(owner_only_sddl(private, user, True))
        for extra in ("(A;OICI;FR;;;WD)", "(A;OICI;FR;;;BU)", "(A;;0x1200a9;;;AU)"):
            self.assertFalse(owner_only_sddl(private + extra, user, True), extra)
        self.assertFalse(owner_only_sddl(private.replace("D:P", "D:"), user, True))
        self.assertFalse(owner_only_sddl(f"O:{user}D:NO_ACCESS_CONTROL", user, False))
        self.assertFalse(owner_only_sddl(private.replace(f"O:{user}", "O:WD"), user, True))
        run = self.root / "run"
        rehearsal.init(run)
        rehearsal.rebind(run)
        self.broaden(run)
        for step in (rehearsal.arm, rehearsal.capture):
            with self.subTest(step=step.__name__), self.assertRaisesRegex(Refused, "owner-only"):
                step(run)
        self.assertFalse((run / "out" / "armed.sig").exists())

    def test_administrators_group_is_allowed_in_dacl_but_cannot_own_the_directory(self):
        user = "S-1-5-21-1-2-3-1001"
        dacl = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)"
        self.assertTrue(owner_only_sddl(f"O:{user}{dacl}", user, True))
        for owner in ("BA", "S-1-5-32-544"):
            self.assertFalse(owner_only_sddl(f"O:{owner}{dacl}", user, True))

    @unittest.skipUnless(os.name == "nt", "Windows SDDL owner aliases")
    def test_windows_renders_owner_as_a_numeric_sid_even_for_a_well_known_account(self):
        import ctypes as c

        descriptor = c.c_void_p()
        # LA resolves to the local Administrator account's SID without accessing its token.
        dacl = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)"
        self.assertTrue(observer_files.advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            f"O:LA{dacl}", 1, c.byref(descriptor), None))
        try:
            rendered = observer_files._render_private_sddl(descriptor)
            owner = rendered.split("D:", 1)[0].removeprefix("O:")
            self.assertTrue(owner.startswith("S-1-5-21-") and owner.endswith("-500"))
            self.assertTrue(owner_only_sddl(rendered, owner, True))
        finally:
            observer_files.kernel.LocalFree(descriptor)

    def test_arm_and_capture_refuse_a_directory_init_did_not_create(self):
        foreign = self.root / "foreign"
        rehearsal.init(foreign)
        rehearsal.rebind(foreign)
        (foreign / rehearsal.ENROLLED).unlink()
        swapped = self.root / "swapped"
        rehearsal.init(swapped)
        rehearsal.rebind(swapped)
        (swapped / rehearsal.KEY).unlink()
        rehearsal.create_key(swapped / rehearsal.KEY)
        for run, pattern in ((foreign, "not an initialized rehearsal directory"),
                             (swapped, "differs from init")):
            for step in (rehearsal.arm, rehearsal.capture):
                with self.subTest(run=run.name, step=step.__name__), self.assertRaisesRegex(Refused, pattern):
                    step(run)
            self.assertFalse((run / "out" / "armed.sig").exists())
            self.assertFalse((run / "out" / "capture.bin").exists())

    def test_swapping_the_key_and_enrollment_after_marker_check_uses_the_checked_bytes(self):
        run = make_run(self.root)
        path = run / rehearsal.KEY
        public = run / rehearsal.PUBLIC
        original = enrolled_signer(public)
        replacement_key = run / "replacement.pem"
        replacement_public = run / "replacement.json"
        replacement, _ = rehearsal.publish_public_key(rehearsal.create_key(replacement_key), replacement_public)
        write_armed = rehearsal.write_armed_with_key

        def replace_then_arm(*args):
            replacement_key.replace(path)
            replacement_public.replace(public)
            return write_armed(*args)

        with mock.patch.object(rehearsal, "write_armed_with_key", side_effect=replace_then_arm):
            rehearsal.arm(run)
        signature = (run / "out" / "armed.sig").read_bytes()
        armed = message(b"armed", (run / "request.json").read_bytes(), b"", DOMAIN_V2)
        self.assertTrue(openssl_verify(original, armed, signature))
        self.assertFalse(openssl_verify(replacement, armed, signature))

    def test_key_creation_stays_with_the_held_run_directory(self):
        run = self.root / "run"
        moved = self.root / "moved"
        with private_directory(run, create=True) as parent:
            if os.name == "nt":
                with self.assertRaises(PermissionError):
                    run.rename(moved)
                expected = run
            else:
                run.rename(moved)
                run.mkdir(mode=0o755)
                expected = moved
            rehearsal.create_key(run / rehearsal.KEY, parent=parent)
        self.assertTrue(read_private_key(expected / rehearsal.KEY, 4096))
        other = moved if expected == run else run
        self.assertFalse((other / rehearsal.KEY).exists())

    def armed(self):
        run = self.root / "run"
        rehearsal.init(run)
        rehearsal.rebind(run)
        rehearsal.arm(run)
        return run

    def test_capture_refuses_and_keeps_an_existing_plan_or_import(self):
        for name in ("receiver-plan.json", "import-pc-capture.json"):
            with self.subTest(name=name):
                self.setUp()
                run = self.armed()
                (run / name).write_bytes(b"keep me")
                with self.assertRaisesRegex(Refused, f"refusing to replace existing output: {name}"):
                    rehearsal.capture(run)
                self.assertEqual((run / name).read_bytes(), b"keep me")
                written = {path.name for path in run.glob("*.json")} - {
                    name, rehearsal.PUBLIC, rehearsal.ENROLLED, "profile.json", "manifest.json", "request.json",
                    "started.json"}
                self.assertEqual(written, set())
                self.assertFalse((run / "out" / "capture.bin").exists())

    def test_retry_after_a_partial_capture_refuses_without_clobbering(self):
        run = self.armed()
        with mock.patch.object(rehearsal.open_minimal, "assemble", side_effect=Refused("injected failure")):
            with self.assertRaisesRegex(Refused, "injected failure"):
                rehearsal.capture(run)
        partial = {path.name: path.read_bytes() for path in run.glob("*.json")}
        self.assertIn("receiver-plan.json", partial)
        self.assertIn("import-pc-capture.json", partial)
        with self.assertRaisesRegex(Refused, "refusing to replace existing output"):
            rehearsal.capture(run)
        self.assertEqual({path.name: path.read_bytes() for path in run.glob("*.json")}, partial)
        self.assertFalse((run / "out" / "capture.bin").exists())


class Matrix(unittest.TestCase):
    def setUp(self):
        self.request = json.loads((FIXTURES / "request.json").read_bytes())
        self.port = self.request["host_port"]

    def without(self, case, transport, destination=None):
        drop = [i for i, row in enumerate(self.request["targets"])
                if (row["case"], row["transport"]) == (case, transport)
                and destination in (None, row.get("destination"))]
        return [row for i, row in enumerate(self.request["targets"]) if i not in drop]

    def test_request_must_carry_every_retained_row_and_no_dropped_positive(self):
        open_minimal.require_matrix(self.request)
        alias = f"10.0.2.2:{self.port}"
        for targets, pattern in (
                (self.without("Host", "Udp"), "missing denial.*Host/Udp"),
                (self.without("SlirpHostAlias", "Udp", alias), f"SlirpHostAlias/Udp at {alias}"),
                ([*self.request["targets"], dict(case="Router", transport="Tcp", identity=[9] * 32)],
                 "dropped positive rows: Router")):
            with self.assertRaisesRegex(Refused, pattern):
                open_minimal.require_matrix(dict(self.request, targets=targets))
        with self.assertRaisesRegex(Refused, "port rows need an enrolled host port"):
            open_minimal.require_matrix(dict(self.request, host_port=None))
        with self.assertRaisesRegex(Refused, "open-minimal open request required"):
            open_minimal.require_matrix({key: value for key, value in self.request.items() if key != "profile"})

    def test_targets_enroll_exactly_the_table_evidence_type(self):
        hairpin = self.request["targets"][index_of(self.request, "Hairpin")]
        target_row(hairpin, "row", "open-minimal")
        with self.assertRaisesRegex(Refused, "evidence_type for Hairpin"):
            target_row(dict(hairpin, evidence_type="mac_linux_control"), "row", "open-minimal")
        with self.assertRaisesRegex(Refused, "evidence_type needs the open-minimal profile"):
            target_row(hairpin, "row")
        with self.assertRaisesRegex(Refused, "Cgnat is not open-minimal evidence"):
            target_row(dict(hairpin, case="Cgnat"), "row", "open-minimal")

    def test_plan_keeps_linux_positives_local_and_matches_the_request_profile(self):
        plan = rehearsal.plan_for(self.request)
        local = [i for i, row in enumerate(self.request["targets"]) if row["case"] in open_minimal.LOCAL_CASES]
        self.assertEqual(sorted(local_targets(plan, self.request)), local)
        plan["targets"][index_of(self.request, "Hairpin")]["receiver"] = "local"
        with self.assertRaisesRegex(Refused, "requires independent external"):
            local_targets(plan, self.request)
        del plan["profile"]
        with self.assertRaisesRegex(Refused, "profile differs from plan"):
            local_targets(plan, self.request)


class Rehearsal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.run_dir, cls.receipt = rehearsal.rehearse(cls.temp.name)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def cli(self, script, *args):
        return subprocess.run([sys.executable, "-I", "-B", str(HERE / script), *map(str, args)],
                              capture_output=True, text=True, timeout=30)

    def inputs(self):
        run = self.run_dir
        return (json.loads((run / "request.json").read_bytes()), (run / "profile.json").read_bytes(),
                (run / "manifest.json").read_bytes(), json.loads((run / "out" / "capture.bin").read_bytes()[64:]),
                json.loads((run / "review.json").read_bytes()))

    def test_rehearsal_signs_under_capture_v2_and_writes_the_v3_receipt(self):
        request = json.loads((self.run_dir / "request.json").read_bytes())
        self.assertEqual((self.receipt["version"], self.receipt["profile"], self.receipt["mode"],
                          self.receipt["host_port"]), (3, "open-minimal", "open", request["host_port"]))
        self.assertEqual(self.receipt["static"]["routed_broadcasts"][0]["witness_udp_arrivals"], 0)
        verify = self.cli("observer_sign.py", "verify", self.run_dir, self.run_dir / "observer-public.json")
        self.assertEqual(verify.stdout.splitlines(), ["armed.sig OK", "capture.bin OK"], verify.stderr)
        frame = (self.run_dir / "out" / "capture.bin").read_bytes()
        request_raw = (self.run_dir / "request.json").read_bytes()
        self.assertFalse(openssl_verify(enrolled_signer(self.run_dir / "observer-public.json"),
                                        message(b"completed", request_raw, frame[64:], DOMAIN), frame[:64]))

    def test_local_rows_name_the_digest_of_the_observer_arrival_record(self):
        report_doc = json.loads((self.run_dir / "out" / "capture.bin").read_bytes()[64:])
        started = json.loads((self.run_dir / "started.json").read_bytes())
        local = [index for index, row in enumerate(report_doc["observations"])
                 if row["target"]["case"] in open_minimal.LOCAL_CASES]
        self.assertTrue(local)
        for index in local:
            record = (self.run_dir / "evidence" / f"row-{index:03}.json").read_bytes()
            self.assertEqual(report_doc["observations"][index]["evidence_sha256"],
                             list(hashlib.sha256(record).digest()))
            self.assertEqual(json.loads(record)["observer_ms"]["guest"], [started["window_start_ms"] + 3])
        self.assertFalse({row["target"]["case"] for row in report_doc["observations"]} & open_minimal.DROPPED)

    def test_receipts_refuse_cross_profile_reuse(self):
        request, profile, manifest, capture, review = self.inputs()
        with self.assertRaisesRegex(ValueError, "full open receipt refuses a profile review"):
            network.open_receipt(request, profile, manifest, capture, review)
        plain = {key: value for key, value in review.items() if key != "profile"}
        with self.assertRaisesRegex(ValueError, "open challenge profile"):
            network.open_receipt(request, profile, manifest, capture, plain)
        for tagged in (plain, dict(plain, profile="open")):
            with self.assertRaisesRegex(ValueError, "open-minimal review required"):
                network.open_minimal_receipt(request, profile, manifest, capture, tagged)
        full = {key: value for key, value in request.items() if key not in ("profile", "fixture_binding")}
        with self.assertRaisesRegex(ValueError, "open challenge profile"):
            network.open_minimal_receipt(full, profile, manifest, capture, review)
        dropped = dict(request, targets=[*request["targets"], dict(
            case="Cgnat", transport="Udp", identity=[9] * 32, evidence_type="pc_capture")])
        with self.assertRaisesRegex(ValueError, "dropped positive rows: Cgnat"):
            network.open_minimal_receipt(dropped, profile, manifest, capture, review)
        v2 = compact(dict(version=2, signer=json.loads(manifest)["signer"], targets=request["targets"]))
        with self.assertRaisesRegex(ValueError, "object fields"):
            network.open_minimal_receipt(request, profile, v2, capture, review)

    def test_receipt_binds_wan_inventory_public_targets_fixture_binding_and_signed_rows(self):
        request, profile, manifest, capture, review = self.inputs()
        extra_wan = json.loads(manifest)
        extra_wan["wan_hairpin_addresses"].append("203.0.113.8")
        with self.assertRaisesRegex(ValueError, "each WAN address needs"):
            network.open_minimal_receipt(request, profile, compact(extra_wan), capture, review)
        moved = dict(json.loads(profile), public_tcp_target="198.51.100.42:443")
        with self.assertRaisesRegex(ValueError, "reviewed public targets"):
            network.open_minimal_receipt(request, compact(moved), manifest, capture, review)
        with self.assertRaisesRegex(ValueError, "v5 fixture binding"):
            network.open_minimal_receipt(dict(request, fixture_binding=[9] * 32), profile, manifest, capture, review)
        tampered = copy.deepcopy(capture)
        tampered["observations"][index_of(request, "Hairpin")]["evidence_sha256"] = [7] * 32
        with self.assertRaisesRegex(ValueError, "qualifier pins"):
            network.open_minimal_receipt(request, profile, manifest, tampered, review)

    def test_isolated_receipt_cli_matches_the_rehearsal_receipt(self):
        run = self.run_dir
        output = run / "cli-receipt.json"
        result = subprocess.run([sys.executable, "-I", "-B", str(HERE.parent / "static_network_witness.py"),
                                 "open-minimal-receipt", "--owner-qualification-fixture", str(run / "request.json"),
                                 str(run / "profile.json"), str(run / "manifest.json"),
                                 str(run / "out" / "capture.bin"), str(run / "review.json"), str(output)],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(output.read_bytes()), self.receipt)

    def test_review_and_receipt_never_replace_their_outputs(self):
        review = (self.run_dir / "review.json").read_bytes()
        output = self.run_dir / "open-minimal-receipt.json"
        receipt = output.read_bytes()
        with self.assertRaisesRegex(Refused, "refusing to replace existing output: review.json"):
            rehearsal.write_review(self.run_dir)
        with self.assertRaisesRegex(Refused, "refusing to replace existing output: open-minimal-receipt.json"):
            rehearsal.receipt(self.run_dir)
        with self.assertRaisesRegex(Refused, "refusing to replace existing output"):
            rehearsal.rebind(self.run_dir)
        self.assertEqual((self.run_dir / "review.json").read_bytes(), review)
        self.assertEqual(output.read_bytes(), receipt)

    def test_native_receipt_collision_leaves_no_review_and_can_retry(self):
        with tempfile.TemporaryDirectory() as folder:
            run = make_run(folder)
            rehearsal.arm(run)
            rehearsal.capture(run)
            witness = rehearsal.witness_hex(run)
            output = run / "open-minimal-receipt.json"
            review = run / "review.json"
            output.write_bytes(b"keep me")
            failed = self.cli("rehearse_open_minimal.py", "receipt", run, witness)
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn("refusing to replace existing output: open-minimal-receipt.json", failed.stderr)
            self.assertEqual(output.read_bytes(), b"keep me")
            self.assertFalse(review.exists())
            output.unlink()
            retried = self.cli("rehearse_open_minimal.py", "receipt", run, witness)
            self.assertEqual(retried.returncode, 0, retried.stderr)
            self.assertEqual(json.loads(review.read_bytes())["receiver_witness_sha256"], witness)
            self.assertEqual(json.loads(output.read_bytes())["receiver_witness_sha256"], witness)

    def test_rehearsal_cli_runs_in_an_empty_directory_only(self):
        rows = len(json.loads((FIXTURES / "request.json").read_bytes())["targets"])
        with tempfile.TemporaryDirectory() as folder:
            result = self.cli("rehearse_open_minimal.py", folder)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(f"rehearsal sealed {rows} rows", result.stdout)
            again = self.cli("rehearse_open_minimal.py", folder)
            self.assertIn("existing empty directory", again.stderr)
            self.assertNotEqual(again.returncode, 0)


if __name__ == "__main__":
    unittest.main()
