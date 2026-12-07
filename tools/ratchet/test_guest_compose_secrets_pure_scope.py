import unittest

from collect_mutants import SCOPES, WINDOWS, canonical_command, in_scope, judge, matrix, pin_report


class GuestComposeSecretsPureScopeTests(unittest.TestCase):
    def test_guest_compose_secrets_pure_uses_only_pure_helper_labels_and_tests(self):
        scope = "guest-compose-secrets-pure"
        spec = SCOPES[scope]
        path = "crates/arx-guest/src/compose/service/secrets.rs"
        test_filter = "compose::service::secrets::tests::"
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
            "replace build_binding_from_op -> Option<SecretBinding> with None": True,
            "replace != with == in updated_committed_bindings_if_matching": True,
            "replace && with || in resolve_release_manifest": True,
            "delete ! in reserve_secret_epoch": True,
            "replace >= with < in reserve_secret_epoch": True,
            "replace < with <= in ensure_secret_binding_capacity": True,
            "replace ensure_secret_binding_capacity -> Result<(), RejectCode> with Ok(())": True,
            "replace ComposeService::secret_put -> ComposeResponse with Default::default()": False,
            "replace == with != in ComposeService::check_reserved_secret_epoch": False,
            "replace < with <= in ComposeService::check_existing_secret_binding": False,
            "replace ComposeService::collect_ready_secrets -> Result<BTreeMap<String, SecretBinding>, "
            "RejectCode> with Ok(BTreeMap::new())": False,
            "replace SecretPublication::publish -> Result<SecretFileWitness, StoreError> "
            "with Ok(Default::default())": False,
            "replace == with != in tests::reserve_secret_epoch": False,
        }.items():
            with self.subTest(label=label):
                mutant = {"package": "arx-guest", "file": path, "name": f"{path}:123:4: {label}"}
                self.assertEqual(in_scope(spec, mutant), allowed)

        for package, source in [
            ("arxd", path),
            ("arx-guest", "crates/arx-guest/src/compose/service/secrets/tests.rs"),
            ("arx-guest", "crates/arx-guest/src/compose/service.rs"),
        ]:
            with self.subTest(package=package, source=source):
                name = f"{source}:123:4: replace reserve_secret_epoch -> Result<(), RejectCode> with Ok(())"
                self.assertFalse(in_scope(spec, {"package": package, "file": source, "name": name}))
