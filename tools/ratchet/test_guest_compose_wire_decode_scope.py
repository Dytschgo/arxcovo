import re
import unittest

from collect_mutants import (
    COMPOSE_WIRE, SCOPES, WINDOWS, canonical_command, in_scope, judge, matrix, mutation_labels, pin_report,
)

PATH = "crates/arx-guest/src/compose/wire.rs"
# The 23 labels cargo-mutants 27.1.0 lists for the decode functions at f6aeed69.
DECODE_LABELS = [
    "237:5: replace take_field -> Result<T, E> with Ok(Default::default())",
    "246:9: replace RequestFields::read_field -> Result<(), A::Error> with Ok(())",
    "279:9: replace RequestFields::build_core_request -> Result<Option<ComposeRequest>, E> with Ok(None)",
    "279:9: replace RequestFields::build_core_request -> Result<Option<ComposeRequest>, E> "
    "with Ok(Some(Default::default()))",
    *(f"{line}:13: delete match arm \"{tag}\" in RequestFields::build_core_request" for line, tag in [
        (280, "ComposeInstallRoutes"), (288, "ComposeHello"), (294, "ComposeStageBegin"),
        (300, "ComposeStageChunk"), (306, "ComposeStageCommit"), (310, "ComposeDeploy"),
        (317, "ComposeStart"), (322, "ComposeStop"), (327, "ComposeDown"),
    ]),
    "338:9: replace RequestFields::build_ops_request -> Result<ComposeRequest, E> with Ok(Default::default())",
    *(f"{line}:13: delete match arm \"{tag}\" in RequestFields::build_ops_request" for line, tag in [
        (339, "ComposeOperation"), (343, "ComposeReconcile"), (347, "ComposeStatus"),
        (351, "ComposeLogs"), (357, "ComposeSecretPut"), (367, "ComposeBackupBegin"),
        (377, "ComposeBackupMeta"), (381, "ComposeBackupChunk"), (386, "ComposeBackupRelease"),
    ]),
]
# guest-compose-wire (E46).
WIRE_LABELS = [
    "229:12: replace set_once -> Result<(), A::Error> with Ok(())",
    "396:9: replace RequestFields::has_remaining -> bool with false",
    "396:34: replace || with && in RequestFields::has_remaining",
]
# guest-compose-wire-validate (E50), queued separately on compose/wire/tests.rs.
VALIDATE_FUNCTIONS = (
    "ComposeRequest::validate_hello|ComposeRequest::validate_routes|"
    "ComposeRequest::validate_secret_or_backup|validate_hello|validate_id|field|is_compose_tag"
)
VALIDATE_LABELS = [
    "759:9: replace ComposeRequest::validate_hello -> Result<(), ProtocolError> with Ok(())",
    "780:26: replace && with || in ComposeRequest::validate_routes",
    "843:18: delete match arm Self::ComposeBackupChunk in ComposeRequest::validate_secret_or_backup",
    "1002:16: replace != with == in validate_hello",
    "1012:11: replace == with != in validate_id",
    "1020:5: replace field -> Result<(), ProtocolError> with Ok(())",
    "1029:5: replace is_compose_tag -> bool with true",
]
OTHER_LABELS = [
    "36:35: replace * with + ",
    "430:9: replace <impl de::Visitor<'de> for RequestVisitor>::expecting -> fmt::Result with Ok(Default::default())",
    "434:9: replace <impl de::Visitor<'de> for RequestVisitor>::visit_map -> Result<Self::Value, A::Error> "
    "with Ok(Default::default())",
    "455:9: replace <impl Deserialize<'de> for ComposeRequest>::deserialize -> Result<Self, D::Error> "
    "with Ok(Default::default())",
    "850:9: replace <impl Message for ComposeRequest>::validate -> Result<(), ProtocolError> with Ok(())",
    "123:4: replace RequestFields::build_core_request_extra -> bool with true",
    "123:4: replace build_core_request -> Result<Option<ComposeRequest>, E> with Ok(None)",
    "123:4: delete match arm \"ComposeStatus\" in tests::RequestFields::build_ops_request",
]


def mutant(label, package="arx-guest", source=PATH):
    return {"package": package, "file": source, "name": f"{source}:{label}"}


class GuestComposeWireDecodeScopeTests(unittest.TestCase):
    def test_guest_compose_wire_decode_uses_only_request_construction_labels_and_tests(self):
        scope = "guest-compose-wire-decode"
        spec = SCOPES[scope]
        test_filter = "compose::wire::decode_tests::"
        self.assertEqual(COMPOSE_WIRE, PATH)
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
        self.assertEqual(len(DECODE_LABELS), 23)

        for label in DECODE_LABELS:
            with self.subTest(label=label):
                self.assertTrue(in_scope(spec, mutant(label)))
        for label in WIRE_LABELS + VALIDATE_LABELS + OTHER_LABELS:
            with self.subTest(label=label):
                self.assertFalse(in_scope(spec, mutant(label)))

        for package, source in [
            ("arxd", PATH),
            ("arx-guest", "crates/arx-guest/src/compose/wire/decode_tests.rs"),
            ("arx-guest", "crates/arx-guest/src/compose/wire/tests.rs"),
        ]:
            with self.subTest(package=package, source=source):
                self.assertFalse(in_scope(spec, mutant(DECODE_LABELS[1], package, source)))

    def test_guest_compose_wire_decode_shares_no_label_with_the_wire_or_validate_scopes(self):
        decode = SCOPES["guest-compose-wire-decode"]
        wire = SCOPES["guest-compose-wire"]
        validate = {**wire, "lib_tests": "compose::wire::tests::",
                    "include_re": mutation_labels(COMPOSE_WIRE, VALIDATE_FUNCTIONS)}
        if "guest-compose-wire-validate" in SCOPES:
            self.assertEqual(SCOPES["guest-compose-wire-validate"]["include_re"], validate["include_re"])
        for spec in (wire, validate):
            self.assertEqual(spec["files"], decode["files"])
            self.assertNotEqual(spec["lib_tests"], decode["lib_tests"])

        owners = {
            **{label: "decode" for label in DECODE_LABELS},
            **{label: "wire" for label in WIRE_LABELS},
            **{label: "validate" for label in VALIDATE_LABELS},
        }
        for label, owner in owners.items():
            with self.subTest(label=label):
                claims = {name for name, spec in [("decode", decode), ("wire", wire), ("validate", validate)]
                          if in_scope(spec, mutant(label))}
                self.assertEqual(claims, {owner})

        # `field` (E50) must not reach `take_field` or `RequestFields::read_field`, and back.
        for label in DECODE_LABELS[:2]:
            self.assertIsNone(re.search(validate["include_re"], f"{PATH}:{label}"))
        self.assertIsNone(re.search(decode["include_re"], f"{PATH}:{VALIDATE_LABELS[5]}"))


if __name__ == "__main__":
    unittest.main()
