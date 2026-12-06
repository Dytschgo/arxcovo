import unittest

from collect_mutants import LINUX, SCOPES, WINDOWS, canonical_command, check_inactive, in_scope, judge, matrix, pin_report


class MutantsScopeTests(unittest.TestCase):
    def test_cluster_peer_wire_is_file_scoped_and_uses_only_peer_wire_unit_tests(self):
        scope = "cluster-peer-wire"
        spec = SCOPES[scope]
        path = "crates/arxd/src/cluster/consensus/peer_wire.rs"
        self.assertEqual(spec["files"], [path])
        self.assertEqual(judge(spec), ([], "cluster::consensus::peer_wire::tests::"))
        self.assertEqual(pin_report(spec), [])
        self.assertEqual(matrix(scope), {
            "scopes": {"include": [{"scope": scope, "shards": 4, "platform": WINDOWS}]},
            "shards": {"include": [
                {"scope": scope, "shard": shard, "shards": 4, "runner": "windows-latest"}
                for shard in range(4)
            ]},
        })
        self.assertEqual(
            canonical_command(scope),
            "cargo mutants --no-shuffle --test-package arxd "
            f"--file {path} -o OUT --cargo-arg=--locked --cargo-arg=--lib "
            "--cargo-test-arg=cluster::consensus::peer_wire::tests::",
        )
        label = "replace > with >= in inspect_header"
        self.assertTrue(in_scope(spec, {"package": "arxd", "file": path, "name": f"{path}:84:20: {label}"}))
        sibling = "crates/arxd/src/cluster/consensus/peer_rpc_wire.rs"
        self.assertFalse(in_scope(spec, {
            "package": "arxd", "file": sibling, "name": f"{sibling}:84:20: {label}",
        }))

    def test_cluster_peer_rpc_framing_uses_only_framing_labels_and_tests(self):
        scope = "cluster-peer-rpc-framing"
        spec = SCOPES[scope]
        path = "crates/arxd/src/cluster/consensus/peer_rpc_wire.rs"
        test_filter = "cluster::consensus::peer_rpc_wire::tests::"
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

        labels = {
            "replace Kind::limit -> usize with 0": True,
            "delete match arm Self::VoteRequest in Kind::reply": True,
            "replace > with >= in inspect_header": True,
            "replace || with && in frame": True,
            "replace + with - in body": True,
            "replace end -> Result<(), WireError> with Ok(())": False,
            "replace > with >= in inspect_snapshot": False,
            "replace || with && in decode_vote": False,
            "replace + with - in tests::body": False,
        }
        for label, allowed in labels.items():
            with self.subTest(label=label):
                mutant = {"package": "arxd", "file": path, "name": f"{path}:123:4: {label}"}
                self.assertEqual(in_scope(spec, mutant), allowed)

    def test_cluster_membership_fence_is_cross_platform_and_membership_judged(self):
        scope = "cluster-membership-fence"
        spec = SCOPES[scope]
        self.assertEqual(spec["files"], ["crates/arxd/src/cluster/membership.rs"])
        self.assertEqual(judge(spec), ([], "cluster::membership::"))
        self.assertEqual(spec["shards"], 4)
        self.assertNotIn("inactive_items", spec)
        self.assertNotIn("source_pins", spec)
        self.assertNotIn("include_re", spec)
        check_inactive(spec)
        self.assertEqual(pin_report(spec), [])
        self.assertEqual(
            canonical_command(scope),
            "cargo mutants --no-shuffle --test-package arxd "
            "--file crates/arxd/src/cluster/membership.rs -o OUT "
            "--cargo-arg=--locked --cargo-arg=--lib "
            "--cargo-test-arg=cluster::membership::",
        )

    def test_cluster_pki_csr_fence_is_cross_platform_and_pki_judged(self):
        scope = "cluster-pki-csr-fence"
        spec = SCOPES[scope]
        self.assertEqual(spec["files"], ["crates/arxd/src/cluster/pki/csr.rs"])
        self.assertEqual(judge(spec), ([], "cluster::pki::"))
        self.assertEqual(spec["shards"], 2)
        self.assertNotIn("inactive_items", spec)
        self.assertNotIn("source_pins", spec)
        self.assertNotIn("include_re", spec)
        check_inactive(spec)
        self.assertEqual(pin_report(spec), [])
        self.assertEqual(
            canonical_command(scope),
            "cargo mutants --no-shuffle --test-package arxd "
            "--file crates/arxd/src/cluster/pki/csr.rs -o OUT "
            "--cargo-arg=--locked --cargo-arg=--lib "
            "--cargo-test-arg=cluster::pki::",
        )

    def test_cluster_startup_plan_uses_only_input_validation_labels(self):
        scope = "cluster-startup-plan"
        spec = SCOPES[scope]
        path = "crates/arxd/src/cluster/startup_plan.rs"
        self.assertEqual(spec["files"], [path])
        self.assertEqual(judge(spec), ([], "cluster::startup_plan::tests::"))
        self.assertEqual(pin_report(spec), [])
        self.assertEqual(matrix(scope), {
            "scopes": {"include": [{"scope": scope, "shards": 4, "platform": WINDOWS}]},
            "shards": {"include": [
                {"scope": scope, "shard": shard, "shards": 4, "runner": "windows-latest"}
                for shard in range(4)
            ]},
        })
        self.assertTrue(canonical_command(scope).endswith(
            "--cargo-arg=--lib --cargo-test-arg=cluster::startup_plan::tests::",
        ))

        labels = {
            "replace > with >= in endpoint": True,
            "replace > with >= in Plan::parse": True,
            "replace Plan::validate -> Result<()> with Ok(())": True,
            "replace + with * in Plan::validate": True,
            "replace Mode::founder -> bool with false": False,
            "replace Mode::recovery -> bool with true": False,
            "replace Plan::recover_joiner -> Self with Default::default()": False,
            "replace Owner::acquire -> Result<Self> with Ok(Default::default())": False,
            "replace > with >= in tests::endpoint": False,
        }
        for label, allowed in labels.items():
            with self.subTest(label=label):
                mutant = {"package": "arxd", "file": path, "name": f"{path}:123:4: {label}"}
                self.assertEqual(in_scope(spec, mutant), allowed)

    def test_dashboard_cpu_history_uses_only_aggregation_labels_and_tests(self):
        scope = "dashboard-cpu-history"
        spec = SCOPES[scope]
        path = "crates/arxd/src/dashboard/cpu_history.rs"
        self.assertEqual(spec["files"], [path])
        self.assertEqual(judge(spec), ([], "dashboard::cpu_history::tests::"))
        self.assertEqual(pin_report(spec), [])
        plan = matrix(scope)
        self.assertEqual(plan["scopes"]["include"], [
            {"scope": scope, "shards": 4, "platform": WINDOWS},
        ])
        self.assertEqual(plan["shards"]["include"], [
            {"scope": scope, "shard": shard, "shards": 4, "runner": "windows-latest"}
            for shard in range(4)
        ])
        self.assertTrue(canonical_command(scope).endswith(
            "--cargo-arg=--lib --cargo-test-arg=dashboard::cpu_history::tests::",
        ))

        labels = {
            "replace Range::dimensions -> (i64, usize) with (0, 0)": True,
            "replace * with / in Range::series": True,
            "replace >= with > in Minute::mean": True,
            "replace <impl Default for MinuteHistory>::default -> Self with Default::default()": True,
            "replace slot -> usize with 0": True,
            "replace += with -= in MinuteHistory::record": True,
            "replace MinuteHistory::minute_mean -> Option<f64> with None": True,
            "replace >= with > in MinuteHistory::bucket_mean": True,
            "replace route -> Result<Response, ApiError> with Ok(Default::default())": False,
            "delete ! in respond": False,
            "replace MinuteHistory::pending_minute -> Option<i64> with None": False,
        }
        for label, allowed in labels.items():
            with self.subTest(label=label):
                mutant = {"package": "arxd", "file": path, "name": f"{path}:123:4: {label}"}
                self.assertEqual(in_scope(spec, mutant), allowed)

    def test_dashboard_terminal_output_selects_only_frame_projection(self):
        scope = "dashboard-terminal-output"
        spec = SCOPES[scope]
        path = "crates/arxd/src/dashboard/streams/terminal.rs"
        self.assertEqual(spec["files"], [path])
        self.assertEqual(judge(spec), ([], "dashboard::streams::"))
        self.assertEqual(pin_report(spec), [])
        self.assertEqual(matrix(scope), {
            "scopes": {"include": [{"scope": scope, "shards": 2, "platform": WINDOWS}]},
            "shards": {"include": [
                {"scope": scope, "shard": shard, "shards": 2, "runner": "windows-latest"}
                for shard in range(2)
            ]},
        })
        self.assertTrue(canonical_command(scope).endswith(
            "--cargo-arg=--lib --cargo-test-arg=dashboard::streams::",
        ))

        labels = {
            "replace output_frames -> Vec<Message> with vec![]": True,
            "replace && with || in output_frames": True,
            "delete ! in output_frames": True,
            "replace error -> Message with Default::default()": False,
            "replace output_frames_for_test -> Vec<Message> with vec![]": False,
            "replace Command::run_tracked -> Result<Vec<Message>, Reason> with Ok(vec![])": False,
        }
        for label, allowed in labels.items():
            with self.subTest(label=label):
                mutant = {"package": "arxd", "file": path, "name": f"{path}:214:57: {label}"}
                self.assertEqual(in_scope(spec, mutant), allowed)

    def test_dashboard_cpu_display_uses_only_projection_labels_and_tests(self):
        scope = "dashboard-cpu-display"
        spec = SCOPES[scope]
        path = "crates/arxd/src/dashboard/read.rs"
        self.assertEqual(spec["files"], [path])
        self.assertEqual(judge(spec), ([], "dashboard::tests::cpu_display::"))
        self.assertEqual(pin_report(spec), [])
        self.assertEqual(matrix(scope), {
            "scopes": {"include": [{"scope": scope, "shards": 2, "platform": LINUX}]},
            "shards": {"include": [
                {"scope": scope, "shard": shard, "shards": 2, "runner": "ubuntu-24.04"}
                for shard in range(2)
            ]},
        })
        self.assertTrue(canonical_command(scope).endswith(
            "--cargo-arg=--lib --cargo-test-arg=dashboard::tests::cpu_display::",
        ))

        labels = {
            "replace cpu_object -> Value with Default::default()": True,
            "replace used_percent_value -> Value with Default::default()": True,
            "replace > with >= in text": True,
            "replace text -> String with String::new()": True,
            "replace cpu_object_for_test -> Value with Default::default()": False,
            "replace cpu_used_percent -> Option<f64> with None": False,
            "replace accepted_cpu_sample -> Option<f32> with None": False,
            "replace cpu_sample_due -> bool with false": False,
            "replace sample_period -> Duration with Default::default()": False,
            "replace <impl HostSource for SysinfoSource>::refresh -> HostReading with Default::default()": False,
            "replace host -> Result<Value, ApiError> with Ok(Default::default())": False,
            "replace route -> Result<Response, ApiError> with Ok(Default::default())": False,
        }
        for label, allowed in labels.items():
            with self.subTest(label=label):
                mutant = {"package": "arxd", "file": path, "name": f"{path}:123:4: {label}"}
                self.assertEqual(in_scope(spec, mutant), allowed)

    def test_dashboard_disk_display_uses_only_disk_projection_labels(self):
        scope = "dashboard-disk-display"
        spec = SCOPES[scope]
        path = "crates/arxd/src/dashboard/read.rs"
        self.assertEqual(spec["files"], [path])
        self.assertEqual(judge(spec), ([], "dashboard::tests::"))
        self.assertEqual(pin_report(spec), [])
        self.assertEqual(matrix(scope), {
            "scopes": {"include": [{"scope": scope, "shards": 1, "platform": LINUX}]},
            "shards": {"include": [
                {"scope": scope, "shard": 0, "shards": 1, "runner": "ubuntu-24.04"},
            ]},
        })
        self.assertTrue(canonical_command(scope).endswith(
            "--cargo-arg=--lib --cargo-test-arg=dashboard::tests::",
        ))

        labels = {
            "replace disk_object -> Value with Default::default()": True,
            "replace host -> Result<Value, ApiError> with Ok(Default::default())": False,
            "delete ! in platform": False,
            "replace cpu_object -> Value with Default::default()": False,
            "replace vm -> Result<Value, ApiError> with Ok(Default::default())": False,
        }
        for label, allowed in labels.items():
            with self.subTest(label=label):
                mutant = {"package": "arxd", "file": path, "name": f"{path}:123:4: {label}"}
                self.assertEqual(in_scope(spec, mutant), allowed)

    def test_dashboard_asset_mime_uses_only_filename_conversion_labels_and_tests(self):
        scope = "dashboard-asset-mime"
        spec = SCOPES[scope]
        path = "crates/arxd/src/dashboard/assets.rs"
        self.assertEqual(spec["files"], [path])
        self.assertEqual(judge(spec), ([], "dashboard::assets::tests::"))
        self.assertEqual(pin_report(spec), [])
        self.assertEqual(matrix(scope), {
            "scopes": {"include": [{"scope": scope, "shards": 1, "platform": WINDOWS}]},
            "shards": {"include": [
                {"scope": scope, "shard": 0, "shards": 1, "runner": "windows-latest"},
            ]},
        })
        self.assertTrue(canonical_command(scope).endswith(
            "--cargo-arg=--lib --cargo-test-arg=dashboard::assets::tests::",
        ))

        labels = {
            "replace mime -> Option<&'static str> with None": True,
            "delete match arm \"webp\" in mime": True,
            "replace segment -> bool with true": False,
            "replace Assets::load -> Result<Self> with Ok(Default::default())": False,
            "replace Assets::get -> Option<&Asset> with None": False,
            "replace same_path -> Result<()> with Ok(())": False,
        }
        for label, allowed in labels.items():
            with self.subTest(label=label):
                mutant = {"package": "arxd", "file": path, "name": f"{path}:201:1: {label}"}
                self.assertEqual(in_scope(spec, mutant), allowed)

    def test_cluster_checked_clock_uses_only_sampling_labels_and_tests(self):
        scope = "cluster-checked-clock"
        spec = SCOPES[scope]
        path = "crates/arxd/src/cluster/consensus/checked_clock.rs"
        test_filter = "cluster::consensus::checked_clock::tests::"
        self.assertEqual(spec["files"], [path])
        self.assertEqual(judge(spec), ([], test_filter))
        self.assertEqual(pin_report(spec), [])
        self.assertEqual(matrix(scope), {
            "scopes": {"include": [{"scope": scope, "shards": 3, "platform": WINDOWS}]},
            "shards": {"include": [
                {"scope": scope, "shard": shard, "shards": 3, "runner": "windows-latest"}
                for shard in range(3)
            ]},
        })
        self.assertTrue(canonical_command(scope).endswith(
            f"--cargo-arg=--lib --cargo-test-arg={test_filter}",
        ))

        labels = {
            "replace millis -> Result<u64, ClockError> with Ok(0)": True,
            "delete ! in observation": True,
            "replace > with >= in validate": True,
            "replace <impl CheckedClock for HostClock>::sample_ms -> Result<u64, ClockError> with Ok(1)": True,
            "replace < with <= in HostClock::validate_sample": False,
            "replace HostClock::checkpoint_with -> Result<u64, ClockError> with Ok(0)": False,
            "replace HostClock::observe_with -> Result<u64, ClockError> with Ok(0)": False,
            ("replace HostClock::raw_pair -> Result<(SystemTime, Duration, Duration), ClockError> "
             "with Ok((Default::default(), Default::default(), Default::default()))"): False,
        }
        for label, allowed in labels.items():
            with self.subTest(label=label):
                mutant = {"package": "arxd", "file": path, "name": f"{path}:123:4: {label}"}
                self.assertEqual(in_scope(spec, mutant), allowed)

    def test_compose_layout_uses_only_name_and_port_labels_and_tests(self):
        scope = "compose-layout"
        spec = SCOPES[scope]
        path = "crates/arx-guest/src/compose/layout.rs"
        self.assertEqual(spec["files"], [path])
        self.assertEqual(judge(spec), ([], "compose::layout::tests::"))
        self.assertEqual(pin_report(spec), [])
        self.assertEqual(matrix(scope), {
            "scopes": {"include": [{"scope": scope, "shards": 2, "platform": LINUX}]},
            "shards": {"include": [
                {"scope": scope, "shard": shard, "shards": 2, "runner": "ubuntu-24.04"}
                for shard in range(2)
            ]},
        })
        self.assertTrue(canonical_command(scope).endswith(
            "--cargo-arg=--lib --cargo-test-arg=compose::layout::tests::",
        ))

        labels = {
            "replace compose_project -> String with String::new()": True,
            "replace network_name -> String with String::new()": True,
            "replace volume_name -> String with String::new()": True,
            "replace loopback_port -> u16 with 0": True,
            "replace * with / in loopback_port": True,
            "replace volume_token -> String with String::new()": False,
            "replace volume_mountpoint -> String with String::new()": False,
            "replace secret_file -> String with String::new()": False,
            "replace secret_instance -> String with String::new()": False,
            "replace rotation_compose_file -> String with String::new()": False,
            "replace revision_dir -> String with String::new()": False,
            "replace revision_dir_relative -> String with String::new()": False,
            "replace state_file -> String with String::new()": False,
            "replace compose_file -> String with String::new()": False,
        }
        for label, allowed in labels.items():
            with self.subTest(label=label):
                mutant = {"package": "arx-guest", "file": path, "name": f"{path}:98:1: {label}"}
                self.assertEqual(in_scope(spec, mutant), allowed)
                self.assertFalse(in_scope(spec, {**mutant, "package": "arxd"}))

    def test_compose_base64_encoder_uses_only_encoder_labels_and_tests(self):
        scope = "compose-base64-encoder"
        spec = SCOPES[scope]
        path = "crates/arx-guest/src/compose/codec.rs"
        self.assertEqual(spec["files"], [path])
        self.assertEqual(judge(spec), ([], "compose::codec::tests::"))
        self.assertEqual(pin_report(spec), [])
        self.assertEqual(matrix(scope), {
            "scopes": {"include": [{"scope": scope, "shards": 2, "platform": LINUX}]},
            "shards": {"include": [
                {"scope": scope, "shard": shard, "shards": 2, "runner": "ubuntu-24.04"}
                for shard in range(2)
            ]},
        })
        self.assertTrue(canonical_command(scope).endswith(
            "--cargo-arg=--lib --cargo-test-arg=compose::codec::tests::",
        ))

        labels = {
            "replace encode_base64 -> String with String::new()": True,
            "replace <= with < in encode_base64": True,
            "replace base64_len -> usize with 0": False,
            "replace decode_base64 -> Option<Vec<u8>> with None": False,
            "replace is_base64_text -> bool with true": False,
            "replace encode_base64_extra -> String with String::new()": False,
        }
        for label, allowed in labels.items():
            with self.subTest(label=label):
                mutant = {"package": "arx-guest", "file": path, "name": f"{path}:184:22: {label}"}
                self.assertEqual(in_scope(spec, mutant), allowed)
                self.assertFalse(in_scope(spec, {**mutant, "package": "arxd"}))


if __name__ == "__main__":
    unittest.main()
