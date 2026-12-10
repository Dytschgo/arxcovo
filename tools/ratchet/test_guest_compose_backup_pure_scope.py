import unittest

from collect_mutants import SCOPES, WINDOWS, canonical_command, in_scope, judge, matrix, pin_report

PATH = "crates/arx-guest/src/compose_backup.rs"
# Local `cargo mutants --list -p arx-guest --file crates/arx-guest/src/compose_backup.rs`
# labels for the seven pure helpers (61 of the file's 255 mutants).
INVENTORY = [
    '91:5: replace is_db_basename -> bool with false',
    '91:5: replace is_db_basename -> bool with true',
    '92:25: replace || with && in is_db_basename',
    '92:40: replace > with < in is_db_basename',
    '92:40: replace > with == in is_db_basename',
    '92:40: replace > with >= in is_db_basename',
    '95:8: delete ! in is_db_basename',
    '95:39: replace && with || in is_db_basename',
    '95:42: delete ! in is_db_basename',
    '98:28: replace || with && in is_db_basename',
    '98:50: replace || with && in is_db_basename',
    '101:8: delete ! in is_db_basename',
    '103:41: replace || with && in is_db_basename',
    '103:63: replace || with && in is_db_basename',
    '107:29: replace || with && in is_db_basename',
    '107:60: replace || with && in is_db_basename',
    '113:5: replace is_volume_slot -> bool with false',
    '113:5: replace is_volume_slot -> bool with true',
    '114:5: delete ! in is_volume_slot',
    '115:9: replace && with || in is_volume_slot',
    '115:24: replace <= with > in is_volume_slot',
    '116:9: replace && with || in is_volume_slot',
    '117:9: replace && with || in is_volume_slot',
    '117:30: replace - with + in is_volume_slot',
    '117:30: replace - with / in is_volume_slot',
    '117:35: replace != with == in is_volume_slot',
    '118:9: replace && with || in is_volume_slot',
    '120:45: replace || with && in is_volume_slot',
    '120:67: replace || with && in is_volume_slot',
    '120:73: replace == with != in is_volume_slot',
    '145:5: replace chunk_count -> Option<u32> with None',
    '145:5: replace chunk_count -> Option<u32> with Some(0)',
    '145:5: replace chunk_count -> Option<u32> with Some(1)',
    '145:20: replace == with != in chunk_count',
    '145:25: replace || with && in chunk_count',
    '145:40: replace > with < in chunk_count',
    '145:40: replace > with == in chunk_count',
    '145:40: replace > with >= in chunk_count',
    '156:5: replace expected_chunk_len -> Option<usize> with None',
    '156:5: replace expected_chunk_len -> Option<usize> with Some(0)',
    '156:5: replace expected_chunk_len -> Option<usize> with Some(1)',
    '157:14: replace >= with < in expected_chunk_len',
    '182:5: replace verify_real_dir -> Result<(), BackupHelperError> with Ok(())',
    '183:21: replace == with != in verify_real_dir',
    '189:37: replace || with && in verify_real_dir',
    '189:40: delete ! in verify_real_dir',
    '225:5: replace verify_regular_no_follow -> Result<Option<u64>, BackupHelperError> with Ok(None)',
    '225:5: replace verify_regular_no_follow -> Result<Option<u64>, BackupHelperError> with Ok(Some(0))',
    '225:5: replace verify_regular_no_follow -> Result<Option<u64>, BackupHelperError> with Ok(Some(1))',
    '227:45: replace || with && in verify_regular_no_follow',
    '227:48: delete ! in verify_regular_no_follow',
    '232:19: replace match guard e.kind() == io::ErrorKind::NotFound && !required with false in verify_regular_no_follow',
    '232:19: replace match guard e.kind() == io::ErrorKind::NotFound && !required with true in verify_regular_no_follow',
    '232:28: replace == with != in verify_regular_no_follow',
    '232:55: replace && with || in verify_regular_no_follow',
    '232:58: delete ! in verify_regular_no_follow',
    '233:19: replace match guard e.kind() == io::ErrorKind::NotFound with false in verify_regular_no_follow',
    '233:19: replace match guard e.kind() == io::ErrorKind::NotFound with true in verify_regular_no_follow',
    '233:28: replace == with != in verify_regular_no_follow',
    '240:5: replace verify_disjoint_dirs -> Result<(), BackupHelperError> with Ok(())',
    '242:28: replace || with && in verify_disjoint_dirs',
]
# Equivalent mutants: no input distinguishes them from the original (see SCOPES).
EQUIVALENT = [
    "98:50: replace || with && in is_db_basename",
    "145:25: replace || with && in chunk_count",
]
# One listed label per other function in the file, a file-level constant
# expression, and a test-module label.
OUTSIDE = [
    "23:42: replace * with +",
    "130:5: replace verify_pinned_sqlite -> Result<(), BackupHelperError> with Ok(())",
    "166:5: replace is_symlink_or_reparse -> bool with true",
    "207:5: replace sqlite_nofollow_path -> Result<PathBuf, BackupHelperError> with Ok(Default::default())",
    "249:5: replace create_exclusive_private -> Result<File, BackupHelperError> with Ok(Default::default())",
    "266:5: replace remove_sqlite_artifacts with ()",
    "282:5: replace verify_sqlite_quick_check -> Result<(), BackupHelperError> with Ok(())",
    "309:5: replace verify_portable_sqlite_file -> Result<StagedBackupMeta, BackupHelperError> with "
    "Ok(Default::default())",
    "385:5: replace open_readonly_no_follow -> Result<File, BackupHelperError> with Ok(Default::default())",
    "421:5: replace run_sqlite_backup_loop -> Result<(), BackupHelperError> with Ok(())",
    "468:5: replace copy_and_verify_sqlite_online -> Result<StagedBackupMeta, BackupHelperError> with "
    "Ok(Default::default())",
    "538:5: replace backup_sqlite_online -> Result<StagedBackupMeta, BackupHelperError> with "
    "Ok(Default::default())",
    "593:5: replace restore_sqlite_offline -> Result<BackupRestoreReport, BackupHelperError> with "
    "Ok(Default::default())",
    "618:5: replace restore_sqlite_offline_with -> Result<BackupRestoreReport, BackupHelperError> with "
    "Ok(Default::default())",
    "745:9: replace BackupHelperError::wire_code -> &'static str with \"\"",
    "759:9: replace BackupHelperError::from_wire_code -> Self with Default::default()",
    "787:5: replace verify_dir_file_no_follow_fstatat -> Result<(), BackupHelperError> with Ok(())",
    "815:5: replace stat_at_no_follow -> io::Result<libc::stat> with Ok(Default::default())",
    "838:5: replace staging_file_exceeds_limit -> bool with true",
    "863:5: replace fd_is_open -> bool with true",
    "868:5: replace run_linux_backup_helper_main -> std::process::ExitCode with Default::default()",
    "899:5: replace run_linux_backup_helper_inner -> Result<(), BackupHelperError> with Ok(())",
    "1204:9: replace == with != in tests::is_db_basename",
]


class GuestComposeBackupPureScopeTests(unittest.TestCase):
    def test_guest_compose_backup_pure_uses_only_pure_helper_labels_and_tests(self):
        scope = "guest-compose-backup-pure"
        spec = SCOPES[scope]
        test_filter = "compose_backup::pure_tests::"
        self.assertEqual(spec["package"], "arx-guest")
        self.assertEqual(spec["files"], [PATH])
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

    def test_guest_compose_backup_pure_selects_the_exact_helper_inventory(self):
        spec = SCOPES["guest-compose-backup-pure"]
        self.assertEqual(len(INVENTORY), 61)
        self.assertEqual(len(set(INVENTORY)), 61)
        self.assertTrue(set(EQUIVALENT) <= set(INVENTORY))
        selected = []
        for label in INVENTORY + OUTSIDE:
            with self.subTest(label=label):
                mutant = {"package": "arx-guest", "file": PATH, "name": f"{PATH}:{label}"}
                if in_scope(spec, mutant):
                    selected.append(label)
        self.assertEqual(selected, [label for label in INVENTORY if label not in EQUIVALENT])
        self.assertEqual(len(selected), 59)

    def test_guest_compose_backup_pure_excludes_only_the_equivalent_guards(self):
        spec = SCOPES["guest-compose-backup-pure"]
        for function, positions in {
            "chunk_count": ("145:25", "145:26", "146:25", "145:40"),
            "is_db_basename": ("98:50", "98:28", "98:51", "99:50", "103:63", "107:60"),
        }.items():
            for position in positions:
                with self.subTest(function=function, position=position):
                    label = f"{position}: replace || with && in {function}"
                    mutant = {"package": "arx-guest", "file": PATH, "name": f"{PATH}:{label}"}
                    self.assertEqual(in_scope(spec, mutant), label not in EQUIVALENT)
        swapped = f"{PATH}:98:50: replace || with && in chunk_count"
        self.assertTrue(in_scope(spec, {"package": "arx-guest", "file": PATH, "name": swapped}))

    def test_guest_compose_backup_pure_rejects_other_packages_and_files(self):
        spec = SCOPES["guest-compose-backup-pure"]
        for package, source in [
            ("arxd", PATH),
            ("arxd", "crates/arxd/src/vm/compose_backup.rs"),
            ("arx-guest", "crates/arx-guest/src/compose_backup/pure_tests.rs"),
            ("arx-guest", "crates/arx-guest/src/compose/manifest.rs"),
        ]:
            with self.subTest(package=package, source=source):
                name = f"{source}:145:5: replace chunk_count -> Option<u32> with None"
                self.assertFalse(in_scope(spec, {"package": package, "file": source, "name": name}))

    def test_guest_compose_backup_pure_shares_no_label_with_any_other_scope(self):
        others = {name: spec for name, spec in SCOPES.items() if name != "guest-compose-backup-pure"}
        self.assertTrue(any(spec["package"] == "arx-guest" for spec in others.values()))
        for name, spec in others.items():
            with self.subTest(scope=name):
                self.assertNotIn(PATH, spec["files"])
                for label in INVENTORY:
                    mutant = {"package": "arx-guest", "file": PATH, "name": f"{PATH}:{label}"}
                    self.assertFalse(in_scope(spec, mutant), label)
