"""Pure A10 orchestration tests. No subprocess or provisioning."""
import errno
import importlib.util
import io
import stat
from types import SimpleNamespace
from pathlib import Path
import tempfile
import unittest
from contextlib import ExitStack, redirect_stdout
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("executor_probe", Path(__file__).with_name("executor-probe.py"))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)

RECEIPT = dict(zip(probe.PROVENANCE_FIELDS, ("42", "1", "a" * 40, "ubuntu26", "20261121", "rust")))


class ExecutorProbeTests(unittest.TestCase):
    def test_hosted_sweep_has_one_main_only_identity(self):
        env = {
            "CI": "true", "GITHUB_ACTIONS": "true", "RUNNER_OS": "Linux",
            "RUNNER_ENVIRONMENT": "github-hosted", "GITHUB_REPOSITORY": "Dytschgo/arxcovo",
            "GITHUB_WORKFLOW": "flake-sweep", "GITHUB_REF": "refs/heads/main",
            "GITHUB_WORKFLOW_REF": "Dytschgo/arxcovo/.github/workflows/flake-sweep.yml@refs/heads/main",
            "GITHUB_WORKFLOW_SHA": RECEIPT["head"], "GITHUB_EVENT_NAME": "schedule",
        }
        rust = tuple(RECEIPT.values())
        sweep = (*rust[:-1], "sweep")
        with patch.object(probe.sys, "platform", "linux"):
            for event in ("schedule", "workflow_dispatch"):
                with self.subTest(event=event), patch.dict(probe.os.environ, {**env, "GITHUB_EVENT_NAME": event}, clear=True):
                    self.assertEqual(probe.hosted(sweep), {**RECEIPT, "job": "sweep"})
                    with self.assertRaisesRegex(probe.Refusal, "^sweep-workflow$"):
                        probe.hosted(rust)
            for name, invalid in (
                ("GITHUB_WORKFLOW", "CI"),
                ("GITHUB_WORKFLOW_REF", "Dytschgo/arxcovo/.github/workflows/ci.yml@refs/heads/main"),
                ("GITHUB_WORKFLOW_REF", env["GITHUB_WORKFLOW_REF"].replace("/main", "/topic")),
                ("GITHUB_REF", "refs/heads/topic"),
                ("GITHUB_EVENT_NAME", "pull_request"),
                ("GITHUB_EVENT_NAME", "push"),
                ("GITHUB_EVENT_NAME", ""),
                ("GITHUB_WORKFLOW_SHA", "b" * 40),
                ("RUNNER_ENVIRONMENT", "self-hosted"),
                ("GITHUB_REPOSITORY", "other/arxcovo"),
            ):
                with self.subTest(name=name, invalid=invalid), patch.dict(probe.os.environ, {**env, name: invalid}, clear=True):
                    with self.assertRaises(probe.Refusal):
                        probe.hosted(sweep)
            with patch.dict(probe.os.environ, {**env, "GITHUB_WORKFLOW": "CI", "GITHUB_WORKFLOW_REF":
                            "Dytschgo/arxcovo/.github/workflows/ci.yml@refs/pull/7/merge",
                            "GITHUB_EVENT_NAME": "pull_request", "GITHUB_REF": "refs/pull/7/merge"}, clear=True):
                self.assertEqual(probe.hosted(rust), RECEIPT)
                with self.assertRaises(probe.Refusal):
                    probe.hosted(sweep)

    def test_unit_has_narrow_rights_and_delegation(self):
        argv = [str(arg) for arg in probe.start_argv(Path("/var/lib/arx-a10-1-1"))]
        for option in (
            "--unit=arxd.service", "--property=Delegate=memory pids",
            "--property=DelegateSubgroup=supervisor", "--property=NoNewPrivileges=yes",
            "--property=CapabilityBoundingSet=CAP_CHOWN CAP_SETGID CAP_SETUID",
            "--property=ReadOnlyPaths=/sys/fs/cgroup",
            "--property=ReadWritePaths=/sys/fs/cgroup/system.slice/arxd.service",
        ):
            self.assertIn(option, argv)
        self.assertNotIn("--property=ProtectControlGroups=yes", argv)

    def test_fixture_roles_provision_and_verify_locked_resolver_compatible_accounts(self):
        for name, uid in probe.ROLES:
            with self.subTest(uid=uid):
                self.assertEqual(probe.useradd_argv(name, uid), [
                    "/usr/sbin/useradd", "--uid", str(uid), "--gid", name, "--no-create-home",
                    "--no-log-init", "--home-dir", "/nonexistent", "--shell", "/bin/sh",
                    "--password", "!", "--expiredate", "1970-01-02", name,
                ])
                user = SimpleNamespace(pw_uid=uid, pw_gid=uid, pw_shell="/bin/sh",
                                       pw_dir="/nonexistent")
                record = f"{name}:!:1:::::1:"
                with ExitStack() as stack:
                    stack.enter_context(patch.object(probe, "pwd", SimpleNamespace(getpwnam=lambda _: user), create=True))
                    stack.enter_context(patch.object(probe, "grp", SimpleNamespace(
                        getgrnam=lambda _: SimpleNamespace(gr_gid=uid),
                    ), create=True))
                    groups = stack.enter_context(patch.object(probe.os, "getgrouplist", return_value=[uid], create=True))
                    shadow = stack.enter_context(patch.object(probe, "read", return_value=record))
                    stack.enter_context(patch.object(probe.os.path, "lexists", return_value=False))
                    emit = stack.enter_context(patch.object(probe, "emit"))
                    probe.role(name, uid, report=True)
                    emit.assert_called_once_with(
                        "fixture-account", role="daemon" if uid == probe.DAEMON else "build",
                        uid=uid, gid=uid, identity_matches=True, shell_matches=True,
                        password_locked=True, login_disabled=True, home_absent=True,
                        groups_match=True,
                    )
                    for mismatch in (record.replace(":!:", ":!redacted-fixture:"),
                                     record.replace("::1:", "::2:")):
                        shadow.return_value = mismatch
                        with self.assertRaisesRegex(probe.Refusal, "role-changed"):
                            probe.role(name, uid)
                    shadow.return_value = record
                    groups.return_value = [uid, uid + 1]
                    with self.assertRaisesRegex(probe.Refusal, "role-changed"):
                        probe.role(name, uid)
                    groups.return_value = [uid]
                    user.pw_shell = "/usr/sbin/nologin"
                    with self.assertRaisesRegex(probe.Refusal, "role-changed"):
                        probe.role(name, uid)

    def test_only_allowlisted_broker_records_reach_the_log(self):
        allowed = [f"ARX_EXEC_REFUSED {code}" for code in (
            "arguments", "identity", "binary", "settings-read", "settings-decode", "layout",
            "policy-account", "owner-policy", "runner-construction", "startup-recheck",
            "build-account", "runtime", "signals", "membership", "hierarchy-writable-view",
            "pre-existing-runs", "hierarchy-setup", "hierarchy-pin", "bind", "drain",
        )] + ["ARX_EXEC_SETUP ready", "ARX_EXEC_DRAIN confirmed"]
        unexpected = [
            "ARX_EXEC_REFUSED free-form-error", "ARX_EXEC_REFUSED settings-read /private/path",
            "ARX_EXEC_REFUSED configuration",
        ]
        with patch.object(probe, "command", return_value="\n".join(allowed)) as command:
            self.assertEqual(probe.journal("arx-a10-fixture", 0), allowed)
            self.assertIn("--lines=24", command.call_args.args[0])
            command.return_value = "\n".join([allowed[-1], *unexpected])
            self.assertEqual(probe.journal("arx-a10-fixture", 0), [allowed[-1]])

    def test_fixture_metadata_emits_only_fixed_roles_and_numeric_facts(self):
        root = Path("/fixture")
        settings = root / "broker/settings.json"
        with patch.object(Path, "lstat", lambda path: SimpleNamespace(
            st_mode=stat.S_IFREG | 0o600 if path == settings else stat.S_IFDIR | 0o710,
            st_uid=0, st_gid=0, st_size=127,
        )), patch.object(probe, "emit") as emit:
            probe.fixture_metadata(root)
        self.assertEqual([call.kwargs["role"] for call in emit.call_args_list],
                         ["run-root", "broker-dir", "settings", "binary", "control-dir", "daemon-root"])
        self.assertEqual(emit.call_args_list[2].kwargs, {
            "role": "settings", "type": "file", "uid": 0, "gid": 0, "mode": "0600",
            "size_bytes": 127, "startup_path_matches": True,
        })

    def test_observer_ack_is_synced_before_atomic_publication(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            target = root / "confirmed"
            durable = False
            real_fsync = probe.os.fsync
            real_replace = probe.os.replace

            def sync(fd):
                nonlocal durable
                self.assertFalse(target.exists())
                real_fsync(fd)
                durable = True

            def publish(source, destination):
                self.assertTrue(durable)
                self.assertFalse(target.exists())
                self.assertEqual(source.parent, root)
                self.assertEqual(destination, target)
                self.assertEqual(source.read_text(encoding="ascii"), "412")
                real_replace(source, destination)

            with patch.object(probe.os, "fsync", side_effect=sync), patch.object(
                probe.os, "replace", side_effect=publish,
            ):
                probe.publish_observer_ack(root, "412")
            self.assertEqual(target.read_text(encoding="ascii"), "412")
            self.assertEqual(list(root.iterdir()), [target])

            with patch.object(probe.os, "fsync", side_effect=OSError), self.assertRaises(OSError):
                probe.publish_observer_ack(root, "413")
            self.assertEqual(target.read_text(encoding="ascii"), "412")
            self.assertEqual(list(root.iterdir()), [target])

    def test_each_required_provenance_field_refuses_before_staging(self):
        for field in probe.PROVENANCE_FIELDS:
            with self.subTest(field=field), patch.object(probe, "stage_tree") as stage:
                receipt = {key: value for key, value in RECEIPT.items() if key != field}
                with self.assertRaisesRegex(probe.Refusal, "provenance"):
                    probe.qualify(Path("unused"), Path("unused"), None, 0, receipt, mode="preflight-only")
                stage.assert_not_called()

    def test_cgroup_setup_requires_each_control_and_group_observation(self):
        values = {}
        for group in (probe.UNIT, probe.RUNS):
            values.update({
                group / "cgroup.type": "domain\n", group / "cgroup.procs": "",
                group / "cgroup.controllers": "memory pids\n",
                group / "cgroup.subtree_control": "memory pids\n",
                **{group / item: "max\n" for item in probe.CONTROL_LIMITS},
            })
        values[probe.RUNS / "cgroup.events"] = "populated 0\n"
        controls = {group / item for group in (probe.UNIT, probe.RUNS) for item in probe.CONTROL_LIMITS}
        controls.add(probe.RUNS / "cgroup.kill")

        def read(path, *_args):
            if path not in values:
                raise FileNotFoundError
            return values[path]

        def show_facts(missing_control=None):
            def control_mode(path, *_args):
                self.assertIn(path, controls)
                if path == missing_control:
                    raise FileNotFoundError
                return {"uid": 0, "mode": "0644"}

            with patch.object(probe, "read", side_effect=read), patch.object(probe, "control_mode", side_effect=control_mode):
                return probe.cgroup_facts()

        facts = show_facts()
        self.assertEqual(facts["unit"]["procs"], [])
        self.assertEqual(facts["runs"]["populated"], 0)
        self.assertIn("cgroup.kill", facts["runs"]["controls"])
        for path in list(values):
            with self.subTest(missing=str(path)):
                original = values.pop(path)
                with self.assertRaises(FileNotFoundError):
                    show_facts()
                values[path] = original
        for path in controls:
            with self.subTest(missing_control=str(path)), self.assertRaises(FileNotFoundError):
                show_facts(path)
        for file, value in (("cgroup.type", "threaded"), ("cgroup.procs", "123\n")):
            with self.subTest(invalid=file), patch.dict(values, {probe.UNIT / file: value}):
                with self.assertRaisesRegex(probe.Refusal, "cgroup-domain-state"):
                    show_facts()

    def test_missing_daemon_objects_and_wrap_descriptor_refuse(self):
        root = Path("/fixture")
        file = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=probe.DAEMON,
                               st_gid=probe.DAEMON, st_dev=2, st_ino=3)
        objects = {root / name: SimpleNamespace(
            st_uid=probe.DAEMON, st_gid=probe.DAEMON, st_dev=file.st_dev, st_ino=file.st_ino,
            st_mode=mode | 0o600,
        ) for (name, _), mode in zip(probe.DAEMON_OBJECTS, (
            stat.S_IFREG, stat.S_IFREG, stat.S_IFDIR, stat.S_IFSOCK,
        ))}
        def lstat(path):
            if path not in objects:
                raise FileNotFoundError
            return objects[path]

        with patch.object(Path, "lstat", lstat), patch.object(Path, "stat", autospec=True, return_value=file) as follow:
            with patch.object(probe, "read", return_value="200"):
                self.assertEqual(probe.daemon_evidence(root, 42), "200")
                follow.assert_called_once_with(Path("/proc") / "42/fd/200")
                for path in list(objects):
                    with self.subTest(missing=str(path)):
                        original = objects.pop(path)
                        with self.assertRaises(FileNotFoundError):
                            probe.daemon_evidence(root, 42)
                        objects[path] = original
                follow.return_value = SimpleNamespace(st_mode=stat.S_IFREG, st_dev=2, st_ino=99)
                with self.assertRaisesRegex(probe.Refusal, "wrap-fd-target"):
                    probe.daemon_evidence(root, 42)
                follow.side_effect = FileNotFoundError
                with self.assertRaises(FileNotFoundError):
                    probe.daemon_evidence(root, 42)
            with patch.object(probe, "read", side_effect=FileNotFoundError), self.assertRaises(FileNotFoundError):
                probe.daemon_evidence(root, 42)

    def test_whole_fd_inventory_requires_standard_streams_and_checks_high_fds(self):
        from contextlib import nullcontext
        for names, failure in (("0 1", "fd-inventory"), ("0 1 2 200", "inherited-descriptor")):
            with self.subTest(names=names):
                scan = nullcontext(iter(SimpleNamespace(name=name) for name in names.split()))
                fcntl = SimpleNamespace(F_GETFD=1, fcntl=lambda *_: 0)
                with patch.object(probe.os, "scandir", return_value=scan), patch.object(probe, "fcntl", fcntl, create=True):
                    with self.assertRaisesRegex(probe.Refusal, failure):
                        probe.verify_child_fds()

    def test_cargo_witness_does_not_require_python_on_runner_path(self):
        with Path(probe.__file__).open(encoding="utf-8") as source:
            self.assertEqual(source.readline().strip(), "#!/usr/bin/python3 -I")

    def test_denial_requires_access_error(self):
        def raises(code):
            raise OSError(code, "fixture")

        for code in (errno.EPERM, errno.EACCES, errno.EROFS):
            probe.denied(lambda: raises(code))
        with self.assertRaisesRegex(probe.Refusal, "unexpected-denial"):
            probe.denied(lambda: raises(errno.ENOENT))
        with self.assertRaisesRegex(probe.Refusal, "access-permitted"):
            probe.denied(lambda: None)

    def exercise(self, failing=None, cleanup_error=False, *, mode="build", missing_drain=False,
                 preexisting=False, journal_history=None):
        log = []
        out = io.StringIO()
        accounts = set()
        active_identifier = None

        def record(label, value=None):
            def observed(*_args, **_kwargs):
                log.append(label)
                if failing == label:
                    raise probe.Refusal(label)
                return value
            return observed

        def stop(*_args, **_kwargs):
            occurrence = log.count("stop") + 1
            log.append("stop")
            if failing == "stop" and occurrence == 1:
                raise probe.Refusal("preflight-stop")
            if cleanup_error and occurrence > 1:
                raise probe.Refusal("cleanup-fixture")

        def command(args, *_rest, **_kwargs):
            nonlocal active_identifier
            if args[0] == "/usr/bin/systemd-run":
                active_identifier = next(arg.split("=", 2)[2] for arg in args
                                         if arg.startswith("--property=SyslogIdentifier="))
                journal_history.setdefault(active_identifier, []).append("ARX_EXEC_SETUP ready")
            if args[:2] == ["/usr/bin/systemctl", "stop"]:
                if not missing_drain:
                    journal_history[active_identifier].append("ARX_EXEC_DRAIN confirmed")
                active_identifier = None
            if args[0] == "/usr/bin/journalctl":
                self.assertIn("_SYSTEMD_UNIT=arxd.service", args)
                identifier = next(arg.split("=", 1)[1] for arg in args
                                  if arg.startswith("SYSLOG_IDENTIFIER="))
                return "\n".join(journal_history.get(identifier, []))
            if args[0] == "/usr/sbin/useradd":
                accounts.add(args[-1])
            if args[0] == "/usr/sbin/userdel":
                accounts.remove(args[-1])
            if "--property=Version" in args:
                return "255.4\n"
            if "--identity" in args:
                return record("identity", 'A10 {"probes":1,"uid":21072,"gid":21072,"groups":[],"visible":true,"denied_controls":4,"inaccessible_directories":1}\n')()
            return ""

        replacements = {
            "ancestry": lambda _path: [],
            "role_unused": lambda name, _uid: name not in accounts,
            "properties": lambda _d: {"LoadState": "not-found"},
            "read": lambda *_a, **_k: "systemd",
            "command": command,
            "role": lambda *_a, **_k: None,
            "fixture_metadata": lambda _root: None,
            "stage_tree": record("stage"),
            "start": record("start"),
            "wait_ready": record("ready", 20),
            "peer_controls": record("peer"),
            "stop": probe.stop if missing_drain else stop,
            "journal": lambda *_: [] if missing_drain else ["ARX_EXEC_DRAIN confirmed"] * log.count("stop"),
            "prove_build": record("build"),
            "UNIT": Path("/nonexistent-a10-unit"),
        }
        if journal_history is not None:
            def properties(_deadline):
                if active_identifier is None:
                    return {"LoadState": "not-found"}
                return {"LoadState": "loaded", "Description": "owned"}

            replacements.update(properties=properties, start=probe.start, stop=probe.stop,
                                journal=probe.journal)
        with tempfile.TemporaryDirectory() as scratch, ExitStack() as stack:
            for name, value in replacements.items():
                stack.enter_context(patch.object(probe, name, value))
            stack.enter_context(patch.object(probe.os, "uname", return_value=type("Uname", (), {"release": "6.17.0"})(), create=True))
            stack.enter_context(redirect_stdout(out))
            root = Path(scratch) / "owned"
            if preexisting:
                root.mkdir()
                (root / "sentinel").touch()
            result = probe.qualify(root, Path(scratch), None, 0, RECEIPT, mode=mode)
            if missing_drain:
                self.assertEqual(accounts, set())
                self.assertFalse(root.exists())
            if preexisting:
                self.assertEqual(accounts, set())
                self.assertTrue((root / "sentinel").is_file())
        records = [probe.json.loads(line.removeprefix("A10 ")) for line in out.getvalue().splitlines()]
        return result, log, records

    def test_owned_stop_is_not_reissued_after_uncertain_result(self):
        with ExitStack() as stack:
            stack.enter_context(patch.object(probe, "properties", return_value={
                "LoadState": "loaded", "Description": "fixture", "ActiveState": "active",
            }))
            command = stack.enter_context(patch.object(probe, "command", side_effect=probe.Refusal("unit-stop")))
            requested = []
            with self.assertRaisesRegex(probe.Refusal, "unit-stop"):
                probe.stop(Path("fixture"), 0, requested)
            with self.assertRaisesRegex(probe.Refusal, "unit-close-unconfirmed"):
                probe.stop(Path("fixture"), 0, requested)
        command.assert_called_once()

    def test_failed_control_restoration_retains_primary_error(self):
        out = io.StringIO()

        def restore():
            raise probe.Refusal("restore-failed")

        with redirect_stdout(out), self.assertRaisesRegex(probe.Refusal, "primary"):
            with probe.restore_after(restore):
                raise probe.Refusal("primary")
        self.assertIn('"category": "restore-failed"', out.getvalue())

    def test_build_follows_zero_dispatch_preflight_and_drain(self):
        code, calls, records = self.exercise()
        self.assertEqual(code, 0)
        self.assertEqual(calls, ["stage", "start", "ready", "identity", "peer", "stop", "start", "ready", "build", "stop"])
        preflight = next(record for record in records if record["event"] == "preflight")
        self.assertEqual(preflight["runner_dispatches"], 0)
        self.assertEqual(preflight["identity_probes"], 1)
        self.assertEqual(records[-1]["dispatch_attempts"], 1)
        for field, value in RECEIPT.items():
            self.assertEqual(records[-1][field], value)

    def test_green_preflight_only_confirms_drain_and_submits_zero_builds(self):
        code, calls, records = self.exercise(mode="preflight-only")
        self.assertEqual(code, 0)
        self.assertEqual(calls, ["stage", "start", "ready", "identity", "peer", "stop"])
        preflight = next(record for record in records if record["event"] == "preflight")
        self.assertEqual(preflight["drain"], "confirmed")
        self.assertEqual(preflight["runner_dispatches"], 0)
        self.assertEqual(records[-1]["dispatch_attempts"], 0)
        self.assertEqual(records[-1]["consensus_invocations"], 0)
        self.assertEqual(records[-1]["cleanup"], "confirmed")

    def test_unknown_mode_refuses_before_staging(self):
        with patch.object(probe, "stage_tree") as stage:
            with self.assertRaisesRegex(probe.Refusal, "qualification-mode"):
                probe.qualify(Path("unused"), Path("unused"), None, 0, RECEIPT, mode="")
            stage.assert_not_called()

    def test_preflight_failures_submit_no_build(self):
        for stage in ("stage", "start", "ready", "identity", "peer", "stop"):
            with self.subTest(stage=stage):
                code, calls, records = self.exercise(stage)
                self.assertEqual(code, 1)
                self.assertNotIn("build", calls)
                self.assertEqual(records[-1]["dispatch_attempts"], 0)

    def test_missing_drain_fails_but_reclaims_stopped_fixture(self):
        code, calls, records = self.exercise(missing_drain=True)
        self.assertEqual(code, 1)
        self.assertNotIn("build", calls)
        self.assertIn({"event": "first", "phase": "preflight-drain", "category": "broker-drain"}, records)
        self.assertEqual(records[-1]["cleanup"], "confirmed")

    def test_repeated_qualification_ignores_previous_journal_records(self):
        journal_history = {}
        for _ in range(2):
            code, _, records = self.exercise(journal_history=journal_history)
            self.assertEqual(code, 0, records)
            self.assertEqual(records[-1]["dispatch_attempts"], 1)
            self.assertEqual(records[-1]["cleanup"], "confirmed")

        code, _, records = self.exercise(journal_history=journal_history, missing_drain=True)
        self.assertEqual(code, 1, records)
        self.assertEqual(records[-1]["first"], "broker-drain")
        self.assertEqual(records[-1]["dispatch_attempts"], 0)
        self.assertEqual(records[-1]["cleanup"], "confirmed")

    def test_preexisting_fixture_refuses_without_reclaiming_it(self):
        code, calls, records = self.exercise(preexisting=True)
        self.assertEqual(code, 1)
        self.assertEqual(calls, [])
        self.assertIn({"event": "first", "phase": "stage", "category": "fixture-collision"}, records)

    def test_cleanup_preserves_original_refusal(self):
        code, calls, records = self.exercise("build", cleanup_error=True)
        self.assertEqual(code, 1)
        self.assertEqual(calls.count("build"), 1)
        self.assertEqual(records[-1]["first"], "build")
        self.assertEqual(records[-1]["cleanup"], "cleanup-fixture")
