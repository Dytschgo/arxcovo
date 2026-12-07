import unittest

from collect_mutants import SCOPES, WINDOWS, canonical_command, in_scope, judge, matrix, pin_report

PATH = "crates/arx-guest/src/docker_trial.rs"
# The full `cargo mutants --list --file crates/arx-guest/src/docker_trial.rs`
# inventory at the reviewed source: every production mutant in the file.
INVENTORY = [
    "32:5: replace package_digest -> [u8; 32] with [0; 32]",
    "32:5: replace package_digest -> [u8; 32] with [1; 32]",
    "52:9: replace BootMode::value -> &'static str with \"\"",
    "52:9: replace BootMode::value -> &'static str with \"xyzzy\"",
    "68:9: replace Challenge::validate -> Result<(), ProtocolError> with Ok(())",
    "68:33: replace || with && in Challenge::validate",
    "68:28: replace == with != in Challenge::validate",
    "68:47: replace == with != in Challenge::validate",
    "76:9: replace Challenge::origin_name -> String with String::new()",
    "76:9: replace Challenge::origin_name -> String with \"xyzzy\".into()",
    "81:9: replace Challenge::origin_health -> String with String::new()",
    "81:9: replace Challenge::origin_health -> String with \"xyzzy\".into()",
    "86:9: replace Challenge::compose_nonce -> String with String::new()",
    "86:9: replace Challenge::compose_nonce -> String with \"xyzzy\".into()",
    "119:9: replace <impl Message for TrialRequest>::validate -> Result<(), ProtocolError> with Ok(())",
    "127:9: replace <impl Message for TrialResponse>::validate -> Result<(), ProtocolError> with Ok(())",
    "131:18: replace match guard *packages != [0; 32] with true in <impl Message for TrialResponse>::validate",
    "131:18: replace match guard *packages != [0; 32] with false in <impl Message for TrialResponse>::validate",
    "135:18: replace match guard (1..=MAX_ORIGIN_CERT).contains(&certificate_der.len()) with true in <impl Message for TrialResponse>::validate",
    "135:18: replace match guard (1..=MAX_ORIGIN_CERT).contains(&certificate_der.len()) with false in <impl Message for TrialResponse>::validate",
    "131:28: replace != with == in <impl Message for TrialResponse>::validate",
    "158:9: replace Health::ready -> bool with true",
    "158:9: replace Health::ready -> bool with false",
    "163:13: replace && with || in Health::ready",
    "162:13: replace && with || in Health::ready",
    "161:13: replace && with || in Health::ready",
    "160:13: replace && with || in Health::ready",
    "159:13: replace && with || in Health::ready",
    "171:5: replace secret_mount_matches -> bool with true",
    "171:5: replace secret_mount_matches -> bool with false",
    "178:26: replace != with == in secret_mount_matches",
    "187:13: replace || with && in secret_mount_matches",
    "186:13: replace || with && in secret_mount_matches",
    "185:13: replace || with && in secret_mount_matches",
    "185:21: replace != with == in secret_mount_matches",
    "186:53: replace != with == in secret_mount_matches",
    "187:16: delete ! in secret_mount_matches",
    "189:72: replace == with != in secret_mount_matches",
    "218:5: replace serve -> Result<(), ProtocolError> with Ok(())",
    "229:13: replace == with != in serve",
    "232:33: replace != with == in serve",
    "245:33: replace != with == in serve",
    "259:5: replace compose_hello -> ComposeRequest with Default::default()",
    "269:5: replace matches_compose_ack -> bool with true",
    "269:5: replace matches_compose_ack -> bool with false",
    "269:15: replace == with != in matches_compose_ack",
    "273:5: replace compose_ack -> ComposeResponse with Default::default()",
    "284:5: replace capability_names -> Vec<String> with vec![]",
    "284:5: replace capability_names -> Vec<String> with vec![String::new()]",
    "284:5: replace capability_names -> Vec<String> with vec![\"xyzzy\".into()]",
]


class GuestDockerTrialScopeTests(unittest.TestCase):
    def test_guest_docker_trial_uses_only_production_labels_and_tests(self):
        scope = "guest-docker-trial"
        spec = SCOPES[scope]
        test_filter = "docker_trial::tests::"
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

    def test_guest_docker_trial_selects_the_exact_file_inventory(self):
        spec = SCOPES["guest-docker-trial"]
        self.assertEqual(len(INVENTORY), 50)
        self.assertEqual(len(set(INVENTORY)), len(INVENTORY))
        for label in INVENTORY:
            with self.subTest(label=label):
                mutant = {"package": "arx-guest", "file": PATH, "name": f"{PATH}:{label}"}
                self.assertTrue(in_scope(spec, mutant))
        for label in [
            "1:1: replace tests::run -> (Result<(), ProtocolError>, Vec<u8>, usize) with Default::default()",
            "1:1: replace == with != in tests::hex",
            "1:1: replace validate_hello -> Result<(), ProtocolError> with Ok(())",
            "1:1: replace read_frame -> Result<Option<M>, ProtocolError> with Ok(None)",
            "1:1: replace serve_with_compose -> Result<(), ProtocolError> with Ok(())",
            "1:1: replace origin_name -> String with String::new()",
            "1:1: replace <impl Message for ComposeRequest>::validate -> Result<(), ProtocolError> with Ok(())",
        ]:
            with self.subTest(label=label):
                mutant = {"package": "arx-guest", "file": PATH, "name": f"{PATH}:{label}"}
                self.assertFalse(in_scope(spec, mutant))
        for package, source in [
            ("arxd", PATH),
            ("arx-guest", "crates/arx-guest/src/docker_trial/tests.rs"),
            ("arx-guest", "crates/arx-guest/src/platform/linux/docker_trial.rs"),
            ("arx-guest", "crates/arx-guest/src/session.rs"),
        ]:
            with self.subTest(package=package, source=source):
                name = f"{source}:218:5: replace serve -> Result<(), ProtocolError> with Ok(())"
                self.assertFalse(in_scope(spec, {"package": package, "file": source, "name": name}))

    def test_guest_docker_trial_shares_no_mutant_with_another_guest_scope(self):
        others = {name: spec for name, spec in SCOPES.items()
                  if spec["package"] == "arx-guest" and name != "guest-docker-trial"}
        self.assertGreaterEqual(len(others), 11)
        for name, spec in others.items():
            with self.subTest(scope=name):
                self.assertNotIn(PATH, spec["files"])
                for label in INVENTORY:
                    mutant = {"package": "arx-guest", "file": PATH, "name": f"{PATH}:{label}"}
                    self.assertFalse(in_scope(spec, mutant))
