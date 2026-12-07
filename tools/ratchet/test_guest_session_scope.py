import re
import unittest

from collect_mutants import (
    SCOPES, WINDOWS, canonical_command, in_scope, judge, list_argv, matrix, mutants_argv, pin_report,
)


class GuestSessionScopeTests(unittest.TestCase):
    def test_guest_session_uses_only_session_labels_and_tests(self):
        scope = "guest-session"
        spec = SCOPES[scope]
        path = "crates/arx-guest/src/session.rs"
        test_filter = "session::tests::"
        self.assertEqual(spec["package"], "arx-guest")
        self.assertEqual(spec["files"], [path])
        self.assertEqual(judge(spec), ([], test_filter))
        self.assertEqual(pin_report(spec), [])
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

        for label, allowed in {
            "replace serve -> Result<(), ProtocolError> with Ok(())": True,
            "replace serve_with_compose -> Result<(), ProtocolError> with Ok(())": True,
            "delete ! in serve": True,
            "replace && with || in serve_with_compose": True,
            "replace match guard mode == Mode::Compose with false in serve_with_compose": True,
            "replace tests::serve with ()": False,
            "replace serve_other with ()": False,
        }.items():
            with self.subTest(label=label):
                mutant = {"package": "arx-guest", "file": path, "name": f"{path}:123:4: {label}"}
                self.assertEqual(in_scope(spec, mutant), allowed)

        for package, source in [
            ("arxd", path),
            ("arx-guest", "crates/arx-guest/src/session/tests.rs"),
        ]:
            with self.subTest(package=package, source=source):
                mutant = {"package": package, "file": source, "name": f"{source}:123:4: delete ! in serve"}
                self.assertFalse(in_scope(spec, mutant))

    def test_guest_session_excludes_only_the_unviable_run_script_replacement(self):
        scope = "guest-session"
        spec = SCOPES[scope]
        path = "crates/arx-guest/src/session.rs"
        for label, excluded in {
            "93:5: replace run_script -> Response with Default::default()": True,
            "93:5: replace run_script -> Response with other_response()": False,
            "93:5: delete ! in run_script": False,
            "94:5: replace run_script -> Response with Default::default()": False,
        }.items():
            with self.subTest(label=label):
                name = f"{path}:{label}"
                self.assertEqual(
                    in_scope(spec, {"package": "arx-guest", "file": path, "name": name}),
                    not excluded,
                )
                for argv in [list_argv(scope), mutants_argv(scope, "out")]:
                    self.assertIn("--exclude-re", argv)
                    pattern = argv[argv.index("--exclude-re") + 1]
                    self.assertEqual(re.search(pattern, name) is not None, excluded)
