import re
import unittest

from collect_mutants import (
    SCOPES, WINDOWS, canonical_command, in_scope, judge, list_argv, matrix, mutants_argv, pin_report,
)

PATH = "crates/arx-guest/src/static_origin.rs"


class GuestStaticOriginScopeTests(unittest.TestCase):
    def test_guest_static_origin_uses_only_static_origin_labels_and_tests(self):
        scope = "guest-static-origin"
        spec = SCOPES[scope]
        test_filter = "static_origin::tests::"
        self.assertEqual(spec["package"], "arx-guest")
        self.assertEqual(spec["files"], [PATH])
        self.assertEqual(judge(spec), ([], test_filter))
        self.assertEqual(pin_report(spec), [])
        self.assertNotIn("exclude_re", spec)
        self.assertEqual(matrix(scope), {
            "scopes": {"include": [{"scope": scope, "shards": 4, "platform": WINDOWS}]},
            "shards": {"include": [
                {"scope": scope, "shard": shard, "shards": 4, "runner": "windows-latest"}
                for shard in range(4)
            ]},
        })
        self.assertTrue(canonical_command(scope).endswith(
            f"--cargo-arg=--lib --cargo-test-arg={test_filter}",
        ))
        for argv in [list_argv(scope), mutants_argv(scope, "out")]:
            self.assertEqual(argv[argv.index("--file") + 1], PATH)
            self.assertEqual(argv[argv.index("--re") + 1], spec["include_re"])
            self.assertNotIn("--exclude-re", argv)

        for label, allowed in {
            "replace <impl Message for Request>::validate -> Result<(), ProtocolError> with Ok(())": True,
            "replace || with && in <impl Message for Request>::validate": True,
            "replace == with != in <impl Message for Request>::validate": True,
            "replace <impl Message for Response>::validate -> Result<(), ProtocolError> with Ok(())": True,
            "delete ! in <impl Message for Response>::validate": True,
            "replace serve -> io::Result<()> with Ok(())": True,
            "replace == with != in serve": True,
            "replace match guard *generation == expected with true in serve": True,
            "replace server_name -> String with String::new()": True,
            "replace server_name -> String with \"xyzzy\".into()": True,
            "replace health_body -> String with String::new()": True,
            "replace health_body -> String with \"xyzzy\".into()": True,
            "replace validate -> Result<(), ProtocolError> with Ok(())": False,
            "replace <impl Message for Hello>::validate -> Result<(), ProtocolError> with Ok(())": False,
            "replace serve_with_compose -> Result<(), ProtocolError> with Ok(())": False,
            "replace server_name_prefix -> String with String::new()": False,
            "replace tests::serve -> io::Result<()> with Ok(())": False,
            "replace == with != in tests::health_body": False,
            "replace <impl Write for TrackingWriter>::flush -> io::Result<()> with Ok(())": False,
        }.items():
            with self.subTest(label=label):
                mutant = {"package": "arx-guest", "file": PATH, "name": f"{PATH}:123:4: {label}"}
                self.assertEqual(in_scope(spec, mutant), allowed)

        for package, source in [
            ("arxd", PATH),
            ("arx-guest", "crates/arx-guest/src/static_origin/tests.rs"),
            ("arx-guest", "crates/arx-guest/src/platform/linux/static_origin.rs"),
        ]:
            with self.subTest(package=package, source=source):
                name = f"{source}:123:4: replace serve -> io::Result<()> with Ok(())"
                self.assertFalse(in_scope(spec, {"package": package, "file": source, "name": name}))

    def test_guest_static_origin_selects_the_exact_reviewed_mutant_inventory(self):
        spec = SCOPES["guest-static-origin"]
        # The complete cargo-mutants 27.1.0 `--list --file` inventory of static_origin.rs:
        # the scope keeps every mutant, and the generation guard inside `matches!` has none.
        listed = [
            "22:9: replace <impl Message for Request>::validate -> Result<(), ProtocolError> with Ok(())",
            "23:35: replace || with && in <impl Message for Request>::validate",
            "23:24: replace == with != in <impl Message for Request>::validate",
            "23:45: replace == with != in <impl Message for Request>::validate",
            "44:9: replace <impl Message for Response>::validate -> Result<(), ProtocolError> with Ok(())",
            "48:25: delete ! in <impl Message for Response>::validate",
            "66:5: replace serve -> io::Result<()> with Ok(())",
            "81:5: replace server_name -> String with String::new()",
            "81:5: replace server_name -> String with \"xyzzy\".into()",
            "92:5: replace health_body -> String with String::new()",
            "92:5: replace health_body -> String with \"xyzzy\".into()",
        ]
        self.assertEqual(len(listed), 11)
        for label in listed:
            with self.subTest(label=label):
                name = f"{PATH}:{label}"
                self.assertTrue(in_scope(spec, {"package": "arx-guest", "file": PATH, "name": name}))

    def test_guest_static_origin_shares_no_mutant_with_another_guest_scope(self):
        spec = SCOPES["guest-static-origin"]
        others = {
            name: other for name, other in SCOPES.items()
            if other["package"] == "arx-guest" and name != "guest-static-origin"
        }
        self.assertTrue({"guest-protocol", "guest-session"} <= set(others))
        for name, other in others.items():
            with self.subTest(scope=name):
                self.assertNotIn(PATH, other["files"])
                self.assertFalse(set(spec["files"]) & set(other["files"]))
                self.assertFalse(other.get("lib_tests", "").startswith("static_origin::"))
        for label in [
            "replace <impl Message for Request>::validate -> Result<(), ProtocolError> with Ok(())",
            "replace <impl Message for Response>::validate -> Result<(), ProtocolError> with Ok(())",
            "replace serve -> io::Result<()> with Ok(())",
            "replace server_name -> String with String::new()",
            "replace health_body -> String with String::new()",
        ]:
            mutant = {"package": "arx-guest", "file": PATH, "name": f"{PATH}:1:1: {label}"}
            with self.subTest(label=label):
                self.assertTrue(in_scope(spec, mutant))
                self.assertEqual([name for name, other in others.items() if in_scope(other, mutant)], [])
        self.assertIsNone(re.search(
            spec["include_re"], "crates/arx-guest/src/protocol.rs:1:1: replace serve -> io::Result<()> with Ok(())",
        ))
