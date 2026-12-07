import re
import unittest

from collect_mutants import SCOPES, WINDOWS, canonical_command, in_scope, judge, matrix, pin_report


class GuestComposeCodecDecodeScopeTests(unittest.TestCase):
    def test_guest_compose_codec_decode_uses_only_decoding_and_validation_labels_and_tests(self):
        scope = "guest-compose-codec-decode"
        spec = SCOPES[scope]
        path = "crates/arx-guest/src/compose/codec.rs"
        test_filter = "compose::codec::tests::"
        self.assertEqual(spec["package"], "arx-guest")
        self.assertEqual(spec["files"], [path])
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
            "replace decode_base64 -> Option<Vec<u8>> with None": True,
            "replace + with - in decode_base64": True,
            "replace decode_secret -> Option<SecretBytes> with None": True,
            "delete match arm b'+' in sextet": True,
            "replace * with + in base64_len": True,
            "replace is_lower_hex -> bool with true": True,
            "replace <= with > in is_base64_text": True,
            "replace sha256_hex -> String with String::new()": True,
            "replace encode_base64 -> String with String::new()": False,
            "replace <= with > in encode_base64": False,
            "replace wipe_bytes with ()": False,
            "replace wipe_string with ()": False,
            "replace SecretText::as_str -> &str with \"\"": False,
            "replace == with != in tests::decode_base64": False,
        }.items():
            with self.subTest(label=label):
                mutant = {"package": "arx-guest", "file": path, "name": f"{path}:123:4: {label}"}
                self.assertEqual(in_scope(spec, mutant), allowed)

        for package, source in [
            ("arxd", path),
            ("arx-guest", "crates/arx-guest/src/compose/codec/tests.rs"),
        ]:
            with self.subTest(package=package, source=source):
                name = f"{source}:123:4: replace decode_base64 -> Option<Vec<u8>> with None"
                self.assertFalse(in_scope(spec, {"package": package, "file": source, "name": name}))

    def test_guest_compose_codec_decode_shares_no_label_with_the_encoder_scope(self):
        decode = SCOPES["guest-compose-codec-decode"]
        encode = SCOPES["compose-base64-encoder"]
        path = "crates/arx-guest/src/compose/codec.rs"
        self.assertEqual(decode["files"], encode["files"])
        for label in [
            "replace encode_base64 -> String with String::new()",
            "replace encode_base64 -> String with \"xyzzy\".into()",
            "replace <= with > in encode_base64",
            "replace - with + in encode_base64",
            "replace decode_base64 -> Option<Vec<u8>> with None",
            "replace base64_len -> usize with 0",
            "replace sextet -> u8 with 0",
        ]:
            with self.subTest(label=label):
                mutant = {"package": "arx-guest", "file": path, "name": f"{path}:1:1: {label}"}
                self.assertFalse(in_scope(decode, mutant) and in_scope(encode, mutant))
                self.assertTrue(in_scope(decode, mutant) or in_scope(encode, mutant))
        self.assertIsNone(re.search(decode["include_re"], f"{path}:1:1: replace encode_base64 -> String with String::new()"))
