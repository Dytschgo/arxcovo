import unittest

from collect_mutants import SCOPES, WINDOWS, canonical_command, in_scope, judge, matrix, pin_report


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
            "replace run_script -> Response with Default::default()": False,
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
