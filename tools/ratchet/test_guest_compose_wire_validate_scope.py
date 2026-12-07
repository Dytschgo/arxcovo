import re
import unittest

from collect_mutants import SCOPES, WINDOWS, canonical_command, in_scope, judge, matrix, pin_report

PATH = "crates/arx-guest/src/compose/wire.rs"


class GuestComposeWireValidateScopeTests(unittest.TestCase):
    def test_guest_compose_wire_validate_uses_only_validation_labels_and_tests(self):
        scope = "guest-compose-wire-validate"
        spec = SCOPES[scope]
        test_filter = "compose::wire::tests::"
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

        for label, allowed in {
            "replace ComposeRequest::validate_hello -> Result<(), ProtocolError> with Ok(())": True,
            "replace || with && in ComposeRequest::validate_hello": True,
            "replace && with || in ComposeRequest::validate_routes": True,
            "delete match arm Self::ComposeBackupChunk{id, operation_id, index,} in "
            "ComposeRequest::validate_secret_or_backup": True,
            "replace < with <= in ComposeRequest::validate_secret_or_backup": True,
            "replace validate_hello -> Result<(), ProtocolError> with Ok(())": True,
            "delete ! in validate_hello": True,
            "replace == with != in validate_id": True,
            "replace field -> Result<(), ProtocolError> with Ok(())": True,
            "replace is_compose_tag -> bool with true": True,
            "replace set_once -> Result<(), A::Error> with Ok(())": False,
            "replace RequestFields::has_remaining -> bool with false": False,
            "replace take_field with Ok(())": False,
            "replace && with || in <impl Message for ComposeRequest>::validate": False,
            "replace != with == in <impl Message for ComposeResponse>::validate": False,
            "replace <impl de::Visitor<'de> for RequestVisitor>::visit_map -> Result<Self::Value, A::Error> "
            "with Ok(Default::default())": False,
            "replace * with + ": False,
            "replace field_count -> usize with 0": False,
            "replace == with != in tests::validate_id": False,
        }.items():
            with self.subTest(label=label):
                mutant = {"package": "arx-guest", "file": PATH, "name": f"{PATH}:123:4: {label}"}
                self.assertEqual(in_scope(spec, mutant), allowed)

        for package, source in [
            ("arxd", PATH),
            ("arx-guest", "crates/arx-guest/src/compose/wire/tests.rs"),
            ("arx-guest", "crates/arx-guest/src/protocol.rs"),
        ]:
            with self.subTest(package=package, source=source):
                name = f"{source}:123:4: replace validate_id -> Result<(), ProtocolError> with Ok(())"
                self.assertFalse(in_scope(spec, {"package": package, "file": source, "name": name}))

    def test_guest_compose_wire_validate_shares_no_label_with_the_request_field_scope(self):
        validate = SCOPES["guest-compose-wire-validate"]
        fields = SCOPES["guest-compose-wire"]
        self.assertEqual(validate["files"], fields["files"])
        self.assertEqual(validate["lib_tests"], fields["lib_tests"])
        for label in [
            # Every label kind each scope produces on main.
            "replace set_once -> Result<(), A::Error> with Ok(())",
            "replace RequestFields::has_remaining -> bool with false",
            "replace RequestFields::has_remaining -> bool with true",
            "replace || with && in RequestFields::has_remaining",
            "replace ComposeRequest::validate_hello -> Result<(), ProtocolError> with Ok(())",
            "replace != with == in ComposeRequest::validate_hello",
            "replace ComposeRequest::validate_routes -> Result<(), ProtocolError> with Ok(())",
            "replace && with || in ComposeRequest::validate_secret_or_backup",
            "replace validate_hello -> Result<(), ProtocolError> with Ok(())",
            "replace validate_id -> Result<(), ProtocolError> with Ok(())",
            "replace field -> Result<(), ProtocolError> with Ok(())",
            "replace is_compose_tag -> bool with false",
        ]:
            with self.subTest(label=label):
                mutant = {"package": "arx-guest", "file": PATH, "name": f"{PATH}:1:1: {label}"}
                self.assertFalse(in_scope(validate, mutant) and in_scope(fields, mutant))
                self.assertTrue(in_scope(validate, mutant) or in_scope(fields, mutant))
        for label in [
            "replace set_once -> Result<(), A::Error> with Ok(())",
            "replace || with && in RequestFields::has_remaining",
        ]:
            with self.subTest(label=label):
                self.assertIsNone(re.search(validate["include_re"], f"{PATH}:1:1: {label}"))
