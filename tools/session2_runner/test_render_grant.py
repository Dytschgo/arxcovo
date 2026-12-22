"""Grant rendering and card-scanner tests. Bash syntax and --check modes run
where a working bash exists; the --check runs need Linux."""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import plan_schema as schema
import render_grant as render
import session2_runner as runner
from test_plan_schema import CARD_IDS, encode, make_plan, review_bytes

RUNNER_SHA = "c1" * 32
PY_SHA = "d2" * 32


def pins_for(plan_bytes, **overrides):
    plan = schema.load_plan(plan_bytes)
    pins = {"schema": render.PINS_SCHEMA, "boot_id": plan.boot_id,
            "expires_utc_epoch": plan.expires_utc_epoch,
            "plan_sha256": hashlib.sha256(plan_bytes).hexdigest(), "python_sha256": PY_SHA,
            "runner_sha256": RUNNER_SHA, "python_exe": schema.PYTHON_EXE,
            "paths": dict(schema.PRODUCTION_PATHS), "cflags": [], "cc_version": "test"}
    pins.update(overrides)
    return pins


def working_bash():
    candidates = ["/usr/bin/bash", shutil.which("bash")]
    if os.name == "nt":
        candidates.insert(0, r"C:\Program Files\Git\bin\bash.exe")
    for path in candidates:
        if not path or not os.path.exists(path):
            continue
        try:
            proc = subprocess.run([path, "-c", "echo ok"], capture_output=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if proc.stdout.strip() == b"ok":
            return path
    return None


BASH = working_bash()
LINUX = sys.platform.startswith("linux") and BASH is not None


class SudoersTests(unittest.TestCase):
    def setUp(self):
        self.plan_bytes = encode(make_plan())
        self.plan = schema.load_plan(self.plan_bytes)

    def test_exact_two_rule_drop_in(self):
        text = render.render_sudoers(self.plan, RUNNER_SHA).decode()
        runner_path = schema.PRODUCTION_PATHS["runner_path"]
        rules = [line for line in text.splitlines() if line and not line.startswith("#")]
        self.assertEqual(rules, [
            f'Defaults!{runner_path} env_reset, !setenv, secure_path="/usr/bin", fdexec=always',
            f"owner example-host = (root:root) CWD=/ NOPASSWD: NOSETENV: sha256:{RUNNER_SHA} {runner_path} next",
            f"owner example-host = (root:root) CWD=/ NOPASSWD: NOSETENV: sha256:{RUNNER_SHA} {runner_path} revoke",
        ])
        for forbidden in ("ALL", "*", "?", "\\", "SETENV:", "%", "/usr/bin/bash", "python"):
            for rule in rules:
                self.assertNotIn(forbidden, rule.replace("NOSETENV:", "").replace("!setenv", ""))

    def test_bad_digest_or_literals_refuse(self):
        for digest in ("", "C1" * 32, "c1" * 31, "c1" * 32 + "\n"):
            with self.assertRaises(render.RenderError):
                render.render_sudoers(self.plan, digest)
        self.plan.owner_login = "ALL"
        with self.assertRaises(schema.PlanError):
            render.render_sudoers(self.plan, RUNNER_SHA)


class RenderTests(unittest.TestCase):
    def setUp(self):
        self.plan_bytes = encode(make_plan())
        self.files = render.render_all(self.plan_bytes, pins_for(self.plan_bytes))
        self.install = self.files["S6-session2-grant-install.sh"].decode()
        self.revoke = self.files["S6-session2-grant-revoke.sh"].decode()

    def test_render_is_deterministic_and_manifested(self):
        again = render.render_all(self.plan_bytes, pins_for(self.plan_bytes))
        self.assertEqual(again, self.files)
        manifest = json.loads(self.files["render-manifest.v1.json"])
        for name, digest in manifest["files"].items():
            self.assertEqual(hashlib.sha256(self.files[name]).hexdigest(), digest)

    def test_pins_must_match_the_plan(self):
        for overrides in ({"plan_sha256": "0" * 64}, {"boot_id": "x"}, {"expires_utc_epoch": 1},
                          {"runner_sha256": "zz"}, {"python_sha256": None}, {"schema": "v0"},
                          {"paths": {}}, {"python_exe": "/usr/bin/python"}):
            with self.assertRaises(render.RenderError, msg=overrides):
                render.render_all(self.plan_bytes, pins_for(self.plan_bytes, **overrides))

    def test_install_card_is_fully_filled_and_embeds_the_reviewed_texts(self):
        self.assertNotRegex(self.install, r"@@[A-Z0-9_]+@@")
        sudoers = self.files["arxcovo-session2.sudoers"].decode()
        self.assertIn("<<'SUDOERS_EOF'\n" + sudoers + "SUDOERS_EOF\n", self.install)
        sha = hashlib.sha256(self.files["arxcovo-session2.sudoers"]).hexdigest()
        self.assertIn(f"readonly SUDOERS_SHA256='{sha}'", self.install)
        self.assertIn(f"readonly SUDOERS_SIZE='{len(sudoers)}'", self.install)
        for card_id in CARD_IDS:
            digest = hashlib.sha256(review_bytes(card_id)).hexdigest()
            self.assertIn(f"  '{card_id} {digest}'", self.install)
        state = runner.encode_state(runner.initial_state(hashlib.sha256(self.plan_bytes).hexdigest(), sha))
        self.assertIn(state.decode().rstrip("\n"), self.install)
        self.assertIn(f"readonly STATE_INIT_SHA256='{hashlib.sha256(state).hexdigest()}'", self.install)

    def test_install_card_follows_the_adr_0093_publication_order(self):
        order = ['echo "step baseline"', 'echo "step custody"', 'echo "step units"',
                 'echo "step stage"', 'echo "step mirror"', 'echo "step publish"',
                 'echo "step effective"', 'echo "step sudoers_d"']
        positions = [self.install.index(marker) for marker in order]
        self.assertEqual(positions, sorted(positions))
        for required in ('visudo -c -q -f "$STAGE"', 'visudo -c -q -f "$mirror/sudoers"',
                         'ln -T -- "$STAGE" "$SUDOERS"', 'visudo -c -q -f "$SUDOERS"',
                         "trap finish EXIT", "( set -C; cat > \"$STAGE\" )",
                         'must_deny -- /usr/bin/true', 'must_allow -l -- "$RUNNER" next',
                         'must_deny -l -- "$RUNNER" next extra', 'must_deny -l -u nobody -- "$RUNNER" next',
                         "systemctl enable -- step6-session2-boot-cleanup.service",
                         "systemctl start -- step6-session2-revoke.timer",
                         "OnActiveSec=${remaining}s", 'if [ "${1-}" = --check ]; then'):
            self.assertIn(required, self.install)
        # the expiry timer and boot cleanup exist before the grant is published
        self.assertLess(self.install.index("systemctl start -- step6-session2-revoke.timer"),
                        self.install.index('ln -T -- "$STAGE" "$SUDOERS"'))

    def test_units(self):
        plan_sha = hashlib.sha256(self.plan_bytes).hexdigest()
        paths = schema.PRODUCTION_PATHS
        libexec = paths["runner_path"].rsplit("/", 1)[0]
        for trigger in ("/etc/sudoers.d/arxcovo-session2", libexec,
                        paths["review_dir"], paths["state_dir"] + "/exec"):
            self.assertIn(f"ConditionPathExists=|{trigger}\n", self.install)
        self.assertIn(f"ExecStart=-/usr/bin/rm -rf -- {libexec} {paths['review_dir']} "
                      f"{paths['state_dir']}/exec\n", self.install)
        self.assertIn("WantedBy=local-fs.target", self.install)
        self.assertIn("ExecStartPre=-/usr/bin/rm -f -- /etc/sudoers.d/arxcovo-session2", self.install)
        self.assertIn(f"--timer-expire --plan {schema.PRODUCTION_PATHS['plan_path']} --plan-sha256 {plan_sha}",
                      self.install)
        self.assertIn(f"--boot-cleanup --plan {schema.PRODUCTION_PATHS['plan_path']} --plan-sha256 {plan_sha}",
                      self.install)
        self.assertIn(f"TimeoutStartSec={600 + render.TIMER_EXTRA_SECONDS}", self.install)
        self.assertIn("/run/systemd/system/@@".replace("@@", runner.TIMER_UNIT), self.install)
        for name in render.UNIT_NAMES:
            self.assertFalse(name.startswith(("arxcovo-", "arxd")))
        self.assertFalse(re.search(r"\barxcovo-[a-z-]+\.(service|timer|socket)\b", self.install))

    def test_both_units_write_the_marker_before_they_remove_the_drop_in(self):
        plan = schema.load_plan(self.plan_bytes)
        mark = f'ExecStartPre=-/usr/bin/python3 -I -B -c "{render.marker_command(plan.state_dir)}"'
        rm = f"ExecStartPre=-/usr/bin/rm -f -- {plan.sudoers_path}"
        service, boot = render._unit_texts(plan, hashlib.sha256(self.plan_bytes).hexdigest(), 1200)
        for unit in (service, boot):
            lines = unit.splitlines()
            pre = [line for line in lines if line.startswith("ExecStartPre=")]
            self.assertEqual(pre, [mark, rm])
            first_start = next(i for i, line in enumerate(lines) if line.startswith("ExecStart="))
            self.assertLess(lines.index(mark), lines.index(rm))
            self.assertLess(lines.index(rm), first_start)
            self.assertEqual(sum(plan.sudoers_path in line for line in lines
                                 if line.startswith(("ExecStart", "ExecStop"))), 1)

    def test_install_card_embeds_both_marker_steps(self):
        plan = schema.load_plan(self.plan_bytes)
        mark = f'ExecStartPre=-/usr/bin/python3 -I -B -c "{render.marker_command(plan.state_dir)}"\n'
        rm = f"ExecStartPre=-/usr/bin/rm -f -- {plan.sudoers_path}\n"
        self.assertEqual(self.install.count(mark + rm), 2)
        self.assertNotIn(f"ExecStartPre=/usr/bin/rm", self.install)

    def test_cards_write_the_marker_before_removing_the_drop_in(self):
        marker = '( : > "$STATE/expired" )'
        rollback = self.install[self.install.index("finish() {"):self.install.index("trap finish EXIT")]
        self.assertLess(rollback.index(marker), rollback.index('rm -f -- "$SUDOERS"'))
        self.assertLess(self.revoke.index(marker), self.revoke.index('rm -f -- "$SUDOERS" "$STAGE"'))

    def test_marker_command_is_systemd_safe(self):
        text = render.marker_command("/var/lib/arxcovo-session2")
        for forbidden in ("$", "%", "\\", '"', "\n"):
            self.assertNotIn(forbidden, text)
        self.assertIn("os.O_NOFOLLOW", text)
        self.assertIn("(0,0,448)", text)
        for bad in ("relative", "/a b", "/x'y"):
            with self.assertRaises((render.RenderError, schema.PlanError)):
                render.marker_command(bad)
        with self.assertRaises(render.RenderError):
            render.marker_command("/var/lib/x", uid=-1)

    def test_revoke_card(self):
        self.assertNotRegex(self.revoke, r"@@[A-Z0-9_]+@@")
        for required in ('rm -f -- "$SUDOERS" "$STAGE"', "visudo -c -q", "systemctl daemon-reload",
                         'sudo -n -k -l -- "$RUNNER" next', "sudo -n -k -- /usr/bin/true",
                         'if [ "${1-}" = --check ]; then'):
            self.assertIn(required, self.revoke)

    def test_no_owner_data_leaks_into_templates(self):
        for template in (render.INSTALL_TEMPLATE, render.REVOKE_TEMPLATE, render.SUDOERS_TEMPLATE):
            self.assertNotIn("example-host", template)
            self.assertNotIn("owner", template.replace("OWNER", "").replace("owner_", "")
                             .replace("as_owner", "").replace("-owner", ""))

    @unittest.skipIf(BASH is None, "no working bash")
    def test_rendered_cards_parse(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("S6-session2-grant-install.sh", "S6-session2-grant-revoke.sh"):
                path = Path(tmp) / name
                path.write_bytes(self.files[name])
                proc = subprocess.run([BASH, "-n", path.as_posix()], capture_output=True, timeout=60)
                self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_cli_render_and_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            plan = Path(tmp) / "plan.json"
            pins = Path(tmp) / "pins.json"
            plan.write_bytes(self.plan_bytes)
            pins.write_text(json.dumps(pins_for(self.plan_bytes)))
            self.assertEqual(render.main(["render", "--plan", str(plan), "--pins", str(pins),
                                          "--out", str(Path(tmp) / "out")]), 0)
            self.assertEqual((Path(tmp) / "out" / "S6-session2-grant-install.sh").read_bytes(),
                             self.files["S6-session2-grant-install.sh"])
            self.assertEqual(render.main(["render", "--plan", str(plan), "--pins", str(pins),
                                          "--out", str(Path(tmp) / "out")]), 1)


@unittest.skipUnless(LINUX, "--check modes need Linux")
class CheckModeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="s2render"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        bundle = self.tmp / "bundle"
        (bundle / "review").mkdir(parents=True)
        (bundle / "session2-runner").write_bytes(b"elf")
        (bundle / "session2_runner.py").write_bytes(b"py")
        for card in CARD_IDS:
            (bundle / "review" / f"{card}.sh").write_bytes(review_bytes(card))
        machine = hashlib.sha256(Path("/etc/machine-id").read_bytes()).hexdigest() \
            if os.path.exists("/etc/machine-id") else "0" * 64
        now = int(time.time())
        self.plan_bytes = encode(make_plan(
            bundle_dir=str(bundle), issued_dir=str(self.tmp / "issued"), owner_uid=os.getuid(),
            owner_gid=os.getgid(), machine_id_sha256=machine, issued_utc_epoch=now - 60,
            expires_utc_epoch=now + 3600,
            boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip()))
        (bundle / "session2-plan.v1.json").write_bytes(self.plan_bytes)
        pins = pins_for(self.plan_bytes, runner_sha256=hashlib.sha256(b"elf").hexdigest(),
                        python_sha256=hashlib.sha256(b"py").hexdigest())
        self.files = render.render_all(self.plan_bytes, pins)
        self.bundle = bundle

    def run_check(self, name):
        path = self.tmp / name
        path.write_bytes(self.files[name])
        return subprocess.run([BASH, str(path), "--check"], capture_output=True, text=True, timeout=60,
                              env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})

    def test_install_check_reports_each_precondition(self):
        proc = self.run_check("S6-session2-grant-install.sh")
        lines = set(proc.stdout.splitlines())
        for expected in ("pass boot_id", "pass grant_ttl", "pass owner_uid", "pass bundle:session2-runner",
                         "pass bundle:session2_runner.py", "pass bundle:session2-plan.v1.json",
                         *(f"pass review:{card}" for card in CARD_IDS)):
            self.assertIn(expected, lines, proc.stdout)
        for line in proc.stdout.splitlines():
            self.assertRegex(line, r"^(pass|refuse|unknown) ")
        self.assertEqual(proc.returncode, 1 if any(l.startswith("refuse") for l in lines) else 0)

    def test_install_check_refuses_a_changed_review_card(self):
        (self.bundle / "review" / "S6-07.sh").write_bytes(b"tampered\n")
        proc = self.run_check("S6-session2-grant-install.sh")
        self.assertIn("refuse review:S6-07", proc.stdout.splitlines())
        self.assertEqual(proc.returncode, 1)

    def test_install_refuses_extra_arguments_and_non_root(self):
        path = self.tmp / "install.sh"
        path.write_bytes(self.files["S6-session2-grant-install.sh"])
        proc = subprocess.run([BASH, str(path), "--check", "x"], capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 64)
        if os.geteuid() != 0:
            proc = subprocess.run([BASH, str(path)], capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 70)
            self.assertIn("refuse not_root", proc.stdout)

    def test_revoke_check_changes_nothing(self):
        proc = self.run_check("S6-session2-grant-revoke.sh")
        for line in proc.stdout.splitlines():
            self.assertRegex(line, r"^(pass|refuse|unknown) ")
        self.assertNotIn("refuse", proc.stdout.replace("refuse tool:", ""))


ENVELOPE = """#!/usr/bin/bash
# Envelope: compares /etc/sudoers.d before and after.
set -euo pipefail; umask 077; export LC_ALL=C PATH=/usr/bin
snap() {
  find /etc/sudoers.d -mindepth 1 -printf '%f %y %U:%G %m %s\\n' | sort
  find /etc/sudoers.d -type f -exec sha256sum {} + | sort
}
before=$(snap)
trap 'rc=$?; if [ "$before" = "$(snap)" ]; then echo sudoers_d=unchanged; else echo sudoers_d=CHANGED; rc=72; fi; exit $rc' EXIT
"""

SESSION2_ENVELOPE = ENVELOPE.replace(render.STANDARD_TRAP, render.SESSION2_TRAP)
GRANT_SHA = "a7" * 32
GRANT_ENTRY = "arxcovo-session2 f 0:0 440 321\n" + GRANT_SHA + "  /etc/sudoers.d/arxcovo-session2"
OTHER_ENTRY = "10-owner f 0:0 440 40\n" + "b8" * 32 + "  /etc/sudoers.d/10-owner"
IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
SUPPLEMENTARY_GID = next((g for g in (os.getgroups() if hasattr(os, "getgroups") else [])
                          if hasattr(os, "getgid") and g != os.getgid()), None)


@unittest.skipUnless(LINUX, "needs GNU coreutils stat on Linux")
class Session2TrapTests(unittest.TestCase):
    """Runs the static trap with `snap` reading a fixture instead of /etc and the
    state directory moved to a temporary one owned by this user."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.gd = self.root / "state"
        self.gd.mkdir(mode=0o700)
        os.chmod(self.gd, 0o700)
        self.gf = self.gd / "grant.sha256"
        self.write_digest(GRANT_SHA + "\n")
        self.owner = f"{os.getuid()}:{os.getgid()}"

    def tearDown(self):
        self.tmp.cleanup()

    def write_digest(self, text, mode=0o400):
        if self.gf.exists() or self.gf.is_symlink():
            self.gf.unlink()
        self.gf.write_text(text, newline="\n")
        os.chmod(self.gf, mode)

    def trap(self, owner=None):
        owner = owner or self.owner
        state_dir = render.schema.PRODUCTION_PATHS["state_dir"]
        line = render.SESSION2_TRAP.replace("gd=" + state_dir + ";", f"gd={self.gd.as_posix()};")
        return (line.replace('"0:0 700"', f'"{owner} 700"')
                .replace('"0:0 400 1 65"', f'"{owner} 400 1 65"'))

    def run_card(self, before, after, rc=0, owner=None):
        snapfile = self.root / "snap"
        snapfile.write_text(before, newline="\n")
        after_file = self.root / "after"
        after_file.write_text(after, newline="\n")
        card = self.root / "card.sh"
        card.write_text(
            "set -euo pipefail\n"
            f"snap() {{ sort < '{snapfile.as_posix()}'; }}\n"
            "before=$(snap)\n"
            + self.trap(owner) + "\n"
            + f"cat '{after_file.as_posix()}' > '{snapfile.as_posix()}'\n"
            + f"exit {rc}\n", newline="\n")
        proc = subprocess.run([BASH, card.as_posix()], capture_output=True, text=True, timeout=60)
        return proc.returncode, proc.stdout.strip()

    def test_trap_outcomes(self):
        both = OTHER_ENTRY + "\n" + GRANT_ENTRY + "\n"
        self.assertEqual(self.run_card(both, both), (0, "sudoers_d=unchanged"))
        self.assertEqual(self.run_card(both, OTHER_ENTRY + "\n"), (0, "sudoers_d=session2_grant_revoked"))
        self.assertEqual(self.run_card(both, both, rc=3), (3, "sudoers_d=unchanged"))
        self.assertEqual(self.run_card(GRANT_ENTRY + "\n", ""), (0, "sudoers_d=session2_grant_revoked"))
        changed = OTHER_ENTRY.replace("40", "41") + "\n" + GRANT_ENTRY + "\n"
        self.assertEqual(self.run_card(both, changed), (72, "sudoers_d=CHANGED"))
        self.assertEqual(self.run_card(both, changed.split(GRANT_ENTRY)[0]), (72, "sudoers_d=CHANGED"))
        self.assertEqual(self.run_card(both, both + "99-new f 0:0 440 1\n"), (72, "sudoers_d=CHANGED"))
        self.assertEqual(self.run_card(OTHER_ENTRY + "\n", OTHER_ENTRY + "\n"),
                         (72, "sudoers_d=GRANT_MISSING"))
        wrong = both.replace(GRANT_SHA, "d0" * 32)
        self.assertEqual(self.run_card(wrong, OTHER_ENTRY + "\n"), (72, "sudoers_d=GRANT_MISSING"))
        loose = both.replace("arxcovo-session2 f 0:0 440", "arxcovo-session2 f 0:0 640")
        self.assertEqual(self.run_card(loose, OTHER_ENTRY + "\n"), (72, "sudoers_d=GRANT_MISSING"))

    def test_trap_refuses_a_missing_or_loose_digest_file(self):
        both = OTHER_ENTRY + "\n" + GRANT_ENTRY + "\n"
        missing = (72, "sudoers_d=GRANT_MISSING")
        cases = {
            "missing": lambda: self.gf.unlink(),
            "mode_0600": lambda: os.chmod(self.gf, 0o600),
            "mode_0440": lambda: os.chmod(self.gf, 0o440),
            "wrong_digest": lambda: self.write_digest("d0" * 32 + "\n"),
            "upper_case": lambda: self.write_digest(GRANT_SHA.upper() + "\n"),
            "no_newline": lambda: self.write_digest(GRANT_SHA + "0"),
            "nul_byte": lambda: self.write_digest(GRANT_SHA + "\x00"),
            "carriage_return": lambda: self.write_digest(GRANT_SHA + "\r"),
            "space": lambda: self.write_digest(GRANT_SHA + " "),
            "two_links": lambda: os.link(self.gf, self.gd / "second"),
            "symlink": lambda: (os.rename(self.gf, self.root / "real"),
                                os.symlink(self.root / "real", self.gf)),
            "directory": lambda: (self.gf.unlink(), self.gf.mkdir()),
            "state_dir_0755": lambda: os.chmod(self.gd, 0o755),
            "state_dir_symlink": lambda: (os.rename(self.gd, self.root / "real-state"),
                                          os.symlink(self.root / "real-state", self.gd)),
        }
        for name, mutate in cases.items():
            with self.subTest(case=name):
                self.tearDown()
                self.setUp()
                self.assertEqual(self.run_card(both, OTHER_ENTRY + "\n"),
                                 (0, "sudoers_d=session2_grant_revoked"))
                mutate()
                self.assertEqual(self.run_card(both, both), missing)
                self.assertEqual(self.run_card(both, OTHER_ENTRY + "\n"), missing)

    @unittest.skipIf(IS_ROOT, "a root test run owns the files as 0:0")
    def test_trap_refuses_a_digest_file_not_owned_by_root(self):
        both = OTHER_ENTRY + "\n" + GRANT_ENTRY + "\n"
        self.assertEqual(self.run_card(both, both, owner="0:0"), (72, "sudoers_d=GRANT_MISSING"))


@unittest.skipUnless(LINUX, "needs Linux O_DIRECTORY and ownership semantics")
class MarkerCommandTests(unittest.TestCase):
    """Runs the exact python3 -c program from the units against a temporary state dir."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.state = self.root / "state"
        self.marker = self.state / "expired"

    def tearDown(self):
        self.tmp.cleanup()

    def run_marker(self, uid=None, gid=None):
        uid = os.getuid() if uid is None else uid
        gid = os.getgid() if gid is None else gid
        program = render.marker_command(str(self.state), uid, gid)
        return subprocess.run([sys.executable, "-I", "-B", "-c", program], capture_output=True,
                              text=True, timeout=60).returncode

    def test_writes_a_private_marker(self):
        self.state.mkdir(mode=0o700)
        os.chmod(self.state, 0o700)
        self.assertEqual(self.run_marker(), 0)
        self.assertTrue(self.marker.is_file())
        self.assertEqual(self.marker.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.run_marker(), 0)  # idempotent

    def test_missing_state_dir_is_the_only_accepted_absence(self):
        self.assertEqual(self.run_marker(), 0)
        self.assertFalse(self.state.exists())
        self.state = self.root / "missing-parent" / "state"  # ENOENT on a parent too
        self.assertEqual(self.run_marker(), 0)

    def test_a_file_in_place_of_the_state_dir_or_a_parent_is_enotdir_not_absent(self):
        self.state.write_bytes(b"")
        self.assertEqual(self.run_marker(), 71)
        parent_file = self.root / "parent-file"
        parent_file.write_bytes(b"")
        self.state = parent_file / "state"
        self.assertEqual(self.run_marker(), 71)

    def test_refuses_without_following_links_or_on_loose_custody(self):
        target = self.root / "elsewhere"
        target.mkdir(mode=0o700)
        os.chmod(target, 0o700)
        os.symlink(target, self.state)
        self.assertEqual(self.run_marker(), 71)  # ELOOP, never treated as absent
        self.assertFalse((target / "expired").exists())
        os.unlink(self.state)
        self.state.mkdir(mode=0o700)
        os.chmod(self.state, 0o755)
        self.assertEqual(self.run_marker(), 70)
        os.chmod(self.state, 0o700)
        self.assertEqual(self.run_marker(uid=os.getuid() + 1), 70)
        self.assertEqual(self.run_marker(gid=os.getgid() + 1), 70)
        self.assertFalse(self.marker.exists())
        os.symlink(target / "planted", self.marker)
        self.assertEqual(self.run_marker(), 71)
        self.assertFalse((target / "planted").exists())


# Runs the exact marker program with os.open/fstat/fsync/close replaced by
# in-memory fakes that raise one injected OSError at a named step, so every
# errno path is exercised on any OS. Output lines name each successful fsync.
FAULT_PRELUDE = """\
import errno, json, os, sys, types
program, cfg = sys.argv[1], json.loads(sys.argv[2])
for name in ("O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC"):
    if not hasattr(os, name):
        setattr(os, name, 0)
def fault(step):
    if cfg.get("fail") == step:
        raise OSError(getattr(errno, cfg["errno"]), "injected " + step)
def fake_open(path, flags, mode=0o777, *, dir_fd=None):
    if dir_fd is None:
        fault("dir_open")
        return 10
    fault("marker_open")
    return 11
def fake_fstat(fd):
    fault("fstat")
    return types.SimpleNamespace(st_uid=cfg.get("uid", 0), st_gid=cfg.get("gid", 0),
                                 st_mode=0o40000 | cfg.get("mode", 0o700))
def fake_fsync(fd):
    fault("marker_fsync" if fd == 11 else "dir_fsync")
    print("synced", "marker" if fd == 11 else "dir", flush=True)
os.open, os.fstat, os.fsync, os.close = fake_open, fake_fstat, fake_fsync, lambda fd: None
exec(program)
"""


class MarkerCommandFaultTests(unittest.TestCase):
    """ADR 0093: only ENOENT on the state directory open is a tolerated absence."""

    def run_fault(self, **cfg):
        program = render.marker_command("/var/lib/arxcovo-session2")
        proc = subprocess.run([sys.executable, "-I", "-B", "-c", FAULT_PRELUDE, program,
                               json.dumps(cfg)], capture_output=True, text=True, timeout=60)
        return proc.returncode, proc.stdout.split("\n")

    def test_the_absence_check_is_the_directory_open_itself(self):
        text = render.marker_command("/var/lib/arxcovo-session2")
        self.assertNotIn("lexists", text)
        self.assertIn("v.errno==errno.ENOENT", text)
        self.assertLess(text.index("errno.ENOENT"), text.index("f=os.open(d,"))
        self.assertLess(text.index("f=os.open(d,"), text.index("os._exit(71); s=os.fstat(f)"))

    def test_writes_and_syncs_the_marker_and_directory(self):
        rc, out = self.run_fault()
        self.assertEqual(rc, 0)
        self.assertEqual(out[:2], ["synced marker", "synced dir"])

    def test_only_enoent_on_the_directory_open_exits_zero(self):
        rc, out = self.run_fault(fail="dir_open", errno="ENOENT")
        self.assertEqual(rc, 0)
        self.assertNotIn("synced marker", out)

    def test_every_other_directory_open_error_exits_nonzero(self):
        for name in ("ENOTDIR", "ELOOP", "EIO", "EACCES", "EPERM", "ENOMEM"):
            with self.subTest(errno=name):
                rc, out = self.run_fault(fail="dir_open", errno=name)
                self.assertEqual(rc, 71)
                self.assertNotIn("synced marker", out)

    def test_errors_after_the_directory_open_exit_nonzero_even_enoent(self):
        for step in ("fstat", "marker_open", "marker_fsync", "dir_fsync"):
            for name in ("EIO", "ENOENT", "ENOSPC"):
                with self.subTest(step=step, errno=name):
                    rc, _ = self.run_fault(fail=step, errno=name)
                    self.assertEqual(rc, 71)

    def test_wrong_mode_or_owner_exits_70_before_the_marker(self):
        for cfg in ({"mode": 0o755}, {"mode": 0o750}, {"uid": 1000}, {"gid": 1000}):
            with self.subTest(**cfg):
                rc, out = self.run_fault(**cfg)
                self.assertEqual(rc, 70)
                self.assertNotIn("synced marker", out)


@unittest.skipUnless(LINUX and shutil.which("gcc"), "the end-to-end pin chain needs Linux and gcc")
class AcyclicPinChainTests(unittest.TestCase):
    """Standard-trap review cards -> static trap -> plan -> runner ELF -> drop-in
    -> install card, built once in that order with every pin checked together."""

    def test_build_order_has_no_cycle(self):
        import build_runner
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            trap_line = subprocess.run(
                [sys.executable, "-I", "-B", str(Path(render.__file__)), "review-trap"],
                capture_output=True, text=True, timeout=60, check=True,
                cwd=str(Path(render.__file__).parent)).stdout
            self.assertEqual(trap_line, render.SESSION2_TRAP + "\n")
            now = int(time.time())
            plan_dict = make_plan(issued_utc_epoch=now - 60, expires_utc_epoch=now + 3600)
            cards = {}
            for card in plan_dict["cards"]:
                original = ENVELOPE + f"echo {card['id']}\n"
                adjusted = original.replace(render.STANDARD_TRAP + "\n", trap_line).encode()
                self.assertNotIn(render.STANDARD_TRAP.encode(), adjusted)
                cards[card["id"]] = adjusted
                card["review_sha256"] = hashlib.sha256(adjusted).hexdigest()
                path = tmp / f"{card['id']}.sh"
                path.write_bytes(adjusted)
                self.assertEqual(render.audit_cards_sudoers_checks([path])["flagged_total"], 0)
            plan_bytes = encode(plan_dict)
            plan_path = tmp / "session2-plan.v1.json"
            plan_path.write_bytes(plan_bytes)
            out = tmp / "build"
            record = build_runner.build(str(plan_path), str(out), cc=shutil.which("gcc"))
            pins = json.loads((out / "runner-pins.v1.json").read_text())
            files = render.render_all(plan_bytes, pins)
            sha = lambda data: hashlib.sha256(data).hexdigest()  # noqa: E731
            elf, py = (out / "session2-runner").read_bytes(), (out / "session2_runner.py").read_bytes()
            sudoers = files["arxcovo-session2.sudoers"]
            install = files["S6-session2-grant-install.sh"].decode()
            self.assertEqual(record["plan_sha256"], sha(plan_bytes))
            self.assertEqual(record["runner_sha256"], sha(elf))
            self.assertEqual(record["python_sha256"], sha(py))
            self.assertIn(f"sha256:{sha(elf)} ", sudoers.decode())
            for line in (f"readonly PLAN_SHA256='{sha(plan_bytes)}'", f"readonly RUNNER_SHA256='{sha(elf)}'",
                         f"readonly PY_SHA256='{sha(py)}'", f"readonly SUDOERS_SHA256='{sha(sudoers)}'",
                         "( set -C; printf '%s\\n' \"$SUDOERS_SHA256\" > \"$STATE/grant.sha256\" )"):
                self.assertIn(line, install)
            for card_id, data in cards.items():
                self.assertIn(f"  '{card_id} {sha(data)}'", install)
            # The trap the cards carry is the one rendered after the build: nothing
            # downstream fed back into it, so every pin above holds at once.
            self.assertEqual(files["session2-review-trap.txt"].decode(), trap_line)
            self.assertNotIn(sha(sudoers), trap_line)
            self.assertNotIn(sha(elf), trap_line)


@unittest.skipUnless(LINUX, "needs GNU coreutils on Linux")
class ArchivePriorEvidenceTests(unittest.TestCase):
    """Extracts `archive_prior_evidence` from the rendered install card."""

    def setUp(self):
        plan_bytes = encode(make_plan())
        install = render.render_all(plan_bytes, pins_for(plan_bytes))["S6-session2-grant-install.sh"].decode()
        body = install.split("# BEGIN archive_prior_evidence\n", 1)[1].split("# END archive_prior_evidence", 1)[0]
        self.function = "absent() { [ ! -e \"$1\" ] && [ ! -L \"$1\" ]; }\n" + body
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.state, self.log = self.root / "state", self.root / "log"
        self.archive, self.grant = self.root / "archive", self.root / "grant"
        self.ids = (os.getuid(), os.getgid(), os.getgid())

    def tearDown(self):
        self.tmp.cleanup()

    def archive_once(self, prelude="", ids=None):
        uid, gid, loggid = ids or self.ids
        script = (f"set -euo pipefail\n{self.function}\n{prelude}\n"
                  f"archive_prior_evidence '{self.state}' '{self.log}' '{self.archive}' '{self.grant}' "
                  f"{uid} {gid} {loggid}\n"
                  "echo \"archived_to=$archived_to\"\n")
        proc = subprocess.run([BASH, "-c", script], capture_output=True, text=True, timeout=60)
        return proc.returncode, proc.stdout

    def retained(self, in_flight="null"):
        self.state.mkdir()
        (self.state / "state.json").write_text(f'{{"in_flight":{in_flight},"status":"revoked"}}\n')
        (self.state / "audit.jsonl").write_text('{"event":"revoked_by_owner"}\n')
        (self.state / "output").mkdir()
        (self.state / "output" / "S6-05.log").write_text("card output\n")
        self.log.mkdir()
        (self.log / "cards.log").write_text("S6-05 completed\n")
        return {p.relative_to(self.root).as_posix(): p.read_bytes()
                for p in (self.state / "state.json", self.state / "audit.jsonl",
                          self.state / "output" / "S6-05.log", self.log / "cards.log")}

    def published(self):
        if not self.archive.exists():
            return []
        return sorted(p for p in self.archive.iterdir() if not p.name.startswith("."))

    def assert_untouched(self, originals):
        for rel, data in originals.items():
            self.assertEqual((self.root / rel).read_bytes(), data)
        self.assertEqual(self.published(), [])

    def test_nothing_to_archive(self):
        self.assertEqual(self.archive_once(), (0, "pass prior_evidence=none\narchived_to=\n"))
        self.assertFalse(self.archive.exists())

    def test_install_revoke_reinstall_preserves_every_byte(self):
        originals = self.retained()
        rc, out = self.archive_once()
        self.assertEqual(rc, 0, out)
        self.assertFalse(self.state.exists() or self.log.exists())
        (dest,) = self.published()
        self.assertEqual(list(self.archive.iterdir()), [dest])  # no staging left behind
        self.assertEqual(self.archive.stat().st_mode & 0o777, 0o700)
        self.assertIn(f"archived_to={dest}", out)
        for rel, data in originals.items():
            self.assertEqual((dest / rel).read_bytes(), data)
        manifest = (dest / ".ARCHIVE.sha256").read_text()
        self.assertEqual(sorted(manifest.splitlines()), sorted(
            f"{hashlib.sha256(data).hexdigest()}  ./{rel}" for rel, data in originals.items()))
        self.assertEqual((dest / ".ARCHIVE.sha256").stat().st_mode & 0o777, 0o400)
        self.assertIn(f"manifest_sha256={hashlib.sha256(manifest.encode()).hexdigest()}", out)
        # A second revoked run archives beside the first and never overwrites it.
        self.retained()
        rc, _ = self.archive_once()
        self.assertEqual(rc, 0)
        self.assertEqual(len(self.published()), 2)
        self.assertEqual((dest / "state/state.json").read_bytes(), originals["state/state.json"])

    def test_refuses_while_a_grant_or_card_is_live(self):
        self.retained()
        self.grant.write_text("grant\n")
        self.assertEqual(self.archive_once()[0], 70)
        self.grant.unlink()
        (self.state / "state.json").write_text('{"in_flight":{"card_id":"S6-07"}}\n')
        rc, out = self.archive_once()
        self.assertEqual(rc, 70)
        self.assertIn("refuse prior_card_in_flight", out)
        self.assertTrue((self.state / "state.json").exists())
        self.assertFalse(self.archive.exists())

    def test_refuses_nested_symlinks_and_special_files(self):
        for name, plant in (("nested_link", lambda: os.symlink("/etc/passwd", self.state / "output" / "x")),
                            ("log_link", lambda: os.symlink(self.root, self.log / "deep")),
                            ("fifo", lambda: os.mkfifo(self.log / "pipe")),
                            ("top_link", lambda: (os.rename(self.log, self.root / "real-log"),
                                                  os.symlink(self.root / "real-log", self.log)))):
            with self.subTest(case=name):
                self.tearDown()
                self.setUp()
                originals = self.retained()
                plant()
                rc, out = self.archive_once()
                self.assertEqual(rc, 70, out)
                self.assertRegex(out, r"refuse prior_evidence_(custody|symlink)")
                self.assertTrue((self.state / "state.json").exists())
                self.assertFalse(self.archive.exists())
                for rel, data in originals.items():
                    if not rel.startswith("log/") or name != "top_link":
                        self.assertEqual((self.root / rel).read_bytes(), data)

    def test_refuses_foreign_ownership_of_trees_or_archive_root(self):
        uid, gid, _ = self.ids
        originals = self.retained()
        rc, out = self.archive_once(ids=(uid + 1, gid, gid))  # every entry is "foreign"
        self.assertEqual((rc, "refuse prior_evidence_custody" in out), (70, True))
        rc, out = self.archive_once(ids=(uid, gid + 1, gid + 2))
        self.assertEqual((rc, "refuse prior_evidence_custody" in out), (70, True))
        self.assertFalse(self.archive.exists())
        self.archive.mkdir(mode=0o700)
        if SUPPLEMENTARY_GID is not None:  # trees pass, but the archive root must be uid:gid
            os.chown(self.archive, -1, SUPPLEMENTARY_GID)
            rc, out = self.archive_once()
            self.assertEqual((rc, "refuse archive_root_custody" in out), (70, True))
            os.chown(self.archive, -1, gid)
        os.chmod(self.archive, 0o755)
        rc, out = self.archive_once()
        self.assertEqual((rc, "refuse archive_root_custody" in out), (70, True))
        self.assert_untouched(originals)

    def test_the_log_group_is_refused_anywhere_in_state(self):
        uid, gid, _ = self.ids
        originals = self.retained()
        # Every STATE entry carries only the "log group" here: refused for STATE.
        rc, out = self.archive_once(ids=(uid, gid + 1, gid))
        self.assertEqual(rc, 70, out)
        self.assertIn("refuse prior_evidence_custody:state", out)
        self.assert_untouched(originals)
        if SUPPLEMENTARY_GID is None:
            self.skipTest("no supplementary group to chgrp a single nested entry")
        os.chown(self.state / "output" / "S6-05.log", -1, SUPPLEMENTARY_GID)
        rc, out = self.archive_once(ids=(uid, gid, SUPPLEMENTARY_GID))
        self.assertEqual(rc, 70, out)
        self.assertIn("refuse prior_evidence_custody:state", out)
        self.assert_untouched(originals)

    @unittest.skipIf(SUPPLEMENTARY_GID is None, "no supplementary group for the log entries")
    def test_the_log_group_is_accepted_in_the_log_directory_only(self):
        uid, gid, _ = self.ids
        originals = self.retained()
        for path in (self.log, self.log / "cards.log"):
            os.chown(path, -1, SUPPLEMENTARY_GID)
        rc, out = self.archive_once(ids=(uid, gid, SUPPLEMENTARY_GID))
        self.assertEqual(rc, 0, out)
        (dest,) = self.published()
        for rel, data in originals.items():
            self.assertEqual((dest / rel).read_bytes(), data)

    def test_nested_manifest_names_are_hashed_too(self):
        originals = self.retained()
        (self.state / ".ARCHIVE.sha256").write_text("planted in state\n")
        (self.log / "sub").mkdir()
        (self.log / "sub" / ".ARCHIVE.sha256").write_text("planted in log\n")
        originals["state/.ARCHIVE.sha256"] = b"planted in state\n"
        originals["log/sub/.ARCHIVE.sha256"] = b"planted in log\n"
        rc, out = self.archive_once()
        self.assertEqual(rc, 0, out)
        (dest,) = self.published()
        manifest = (dest / ".ARCHIVE.sha256").read_text().splitlines()
        self.assertEqual(sorted(manifest), sorted(
            f"{hashlib.sha256(data).hexdigest()}  ./{rel}" for rel, data in originals.items()))
        self.assertFalse(any(line.endswith("  ./.ARCHIVE.sha256") for line in manifest))

    def assert_interrupted_then_recovered(self, prelude, reason):
        originals = self.retained()
        rc, out = self.archive_once(prelude)
        self.assertEqual(rc, 70, out)
        self.assertIn(f"refuse {reason}", out)
        self.assert_untouched(originals)
        self.assertTrue(self.state.exists() and self.log.exists())
        rc, out = self.archive_once()  # a clean rerun publishes exactly one archive
        self.assertEqual(rc, 0, out)
        (dest,) = self.published()
        for rel, data in originals.items():
            self.assertEqual((dest / rel).read_bytes(), data)
        self.assertFalse(self.state.exists() or self.log.exists())

    def test_failure_between_the_two_copies_leaves_the_originals(self):
        flag = self.root / "copied-once"
        self.assert_interrupted_then_recovered(
            f"cp() {{ if [ -e '{flag}' ]; then return 1; fi; : > '{flag}'; command cp \"$@\"; }}",
            "archive_copy_failed:log")

    def test_failure_before_the_manifest_completes_leaves_the_originals(self):
        self.assert_interrupted_then_recovered("sort() { return 1; }", "archive_manifest_failed")

    def test_failure_at_publication_leaves_the_originals(self):
        self.assert_interrupted_then_recovered("mv() { return 1; }", "archive_publish_failed")


class CardAuditTests(unittest.TestCase):
    def scan(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "S6-07.sh"
            path.write_text(text, newline="\n")
            return render.audit_cards_sudoers_checks([path])["cards"][str(path)]

    def test_standard_trap_needs_the_session2_adjustment(self):
        entry = self.scan(ENVELOPE + "echo work\n")
        (trap,) = entry["flagged"]
        self.assertEqual(trap["adjustment"], "session2_trap")
        self.assertEqual(trap["text"], render.STANDARD_TRAP)
        self.assertEqual(len(entry["compatible"]), 3)
        self.assertEqual(len(entry["comments"]), 1)

    def test_adjusted_envelope_is_compatible(self):
        entry = self.scan(SESSION2_ENVELOPE + "echo work\n")
        self.assertEqual(entry["flagged"], [])
        self.assertEqual(len(entry["compatible"]), 4)
        for bad in (SESSION2_ENVELOPE.replace("0:0 400 1 65", "0:0 400 1 66"),
                    SESSION2_ENVELOPE.replace("echo sudoers_d=session2_grant_revoked;", "true;")):
            self.assertEqual(len(self.scan(bad)["flagged"]), 1)

    def test_clis_import_their_siblings_under_isolated_mode(self):
        here = Path(render.__file__).resolve().parent
        with tempfile.TemporaryDirectory() as elsewhere:
            proc = subprocess.run([sys.executable, "-I", "-B", str(here / "render_grant.py"), "review-trap"],
                                  capture_output=True, text=True, timeout=60, cwd=elsewhere)
            self.assertEqual((proc.returncode, proc.stdout), (0, render.SESSION2_TRAP + "\n"), proc.stderr)
            proc = subprocess.run([sys.executable, "-I", "-B", str(here / "build_runner.py"), "--help"],
                                  capture_output=True, text=True, timeout=60, cwd=elsewhere)
            self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_review_trap_is_static_and_independent_of_every_pin(self):
        plan_bytes = encode(make_plan())
        files = render.render_all(plan_bytes, pins_for(plan_bytes))
        other = render.render_all(plan_bytes, pins_for(plan_bytes, runner_sha256="e3" * 32,
                                                       python_sha256="f4" * 32))
        line = files["session2-review-trap.txt"].decode()
        self.assertEqual(line, render.SESSION2_TRAP + "\n")
        self.assertEqual(other["session2-review-trap.txt"], files["session2-review-trap.txt"])
        self.assertNotEqual(other["arxcovo-session2.sudoers"], files["arxcovo-session2.sudoers"])
        self.assertNotRegex(line, r"[0-9a-f]{64}")
        self.assertIn(render.GRANT_DIGEST_PATH.rsplit("/", 1)[0], line)
        entry = self.scan(ENVELOPE.replace(render.STANDARD_TRAP, line.rstrip("\n")))
        self.assertEqual(entry["flagged"], [])

    def test_install_card_writes_the_digest_file_the_trap_reads(self):
        plan_bytes = encode(make_plan())
        install = render.render_all(plan_bytes, pins_for(plan_bytes))["S6-session2-grant-install.sh"].decode()
        self.assertEqual(render.GRANT_DIGEST_PATH, schema.PRODUCTION_PATHS["state_dir"] + "/grant.sha256")
        for line in ("( set -C; printf '%s\\n' \"$SUDOERS_SHA256\" > \"$STATE/grant.sha256\" )",
                     "chmod 0400 -- \"$STATE/grant.sha256\"",
                     "[ \"$(stat -c '%u:%g %a %h %s' -- \"$STATE/grant.sha256\")\" = \"0:0 400 1 65\" ]"):
            self.assertIn(line, install)
        self.assertLess(install.index('"$STATE/state.json" )'), install.index('"$STATE/grant.sha256" )'))
        self.assertLess(install.index('"$STATE/grant.sha256" )'), install.index('echo "step stage"'))

    def test_other_sudoers_checks_are_flagged(self):
        checks = ['[ -z "$(ls -A /etc/sudoers.d)" ]',
                  "sudo -l -U owner | grep -q NOPASSWD && exit 1",
                  "sudo -n -l /usr/bin/true",
                  "[ ! -e /etc/sudoers.d/arxcovo-sentinel ]",
                  "test ! -e /etc/arxcovo-sentinel.conf",
                  "grep -r NOPASSWD /etc/sudoers",
                  "visudo -c",
                  "sudo --list"]
        entry = self.scan(SESSION2_ENVELOPE + "\n".join(checks) + "\n")
        self.assertEqual([item["text"] for item in entry["flagged"]], checks)
        self.assertEqual(len(entry["compatible"]), 4)

    def test_cli_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            clean = Path(tmp) / "clean.sh"
            dirty = Path(tmp) / "dirty.sh"
            standard = Path(tmp) / "standard.sh"
            clean.write_text(SESSION2_ENVELOPE, newline="\n")
            dirty.write_text(SESSION2_ENVELOPE + "sudo -l\n", newline="\n")
            standard.write_text(ENVELOPE, newline="\n")
            with open(os.devnull, "w") as sink:
                saved, sys.stdout = sys.stdout, sink
                try:
                    self.assertEqual(render.main(["audit-cards", str(clean)]), 0)
                    self.assertEqual(render.main(["audit-cards", str(clean), str(dirty)]), 1)
                    self.assertEqual(render.main(["audit-cards", str(standard)]), 1)
                finally:
                    sys.stdout = saved


if __name__ == "__main__":
    unittest.main()
