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
        state = runner.encode_state(runner.initial_state(hashlib.sha256(self.plan_bytes).hexdigest()))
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
        self.assertIn("ConditionPathExists=/etc/sudoers.d/arxcovo-session2", self.install)
        self.assertIn("WantedBy=local-fs.target", self.install)
        self.assertIn("ExecStartPre=/usr/bin/rm -f -- /etc/sudoers.d/arxcovo-session2", self.install)
        self.assertIn(f"--timer-expire --plan {schema.PRODUCTION_PATHS['plan_path']} --plan-sha256 {plan_sha}",
                      self.install)
        self.assertIn(f"--boot-cleanup --plan {schema.PRODUCTION_PATHS['plan_path']} --plan-sha256 {plan_sha}",
                      self.install)
        self.assertIn(f"TimeoutStartSec={600 + render.TIMER_EXTRA_SECONDS}", self.install)
        self.assertIn("/run/systemd/system/@@".replace("@@", runner.TIMER_UNIT), self.install)
        for name in render.UNIT_NAMES:
            self.assertFalse(name.startswith(("arxcovo-", "arxd")))
        self.assertFalse(re.search(r"\barxcovo-[a-z-]+\.(service|timer|socket)\b", self.install))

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


class CardAuditTests(unittest.TestCase):
    def scan(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "S6-07.sh"
            path.write_text(text, newline="\n")
            return render.audit_cards_sudoers_checks([path])["cards"][str(path)]

    def test_standard_envelope_is_compatible(self):
        entry = self.scan(ENVELOPE + "echo work\n")
        self.assertEqual(entry["flagged"], [])
        self.assertEqual(len(entry["compatible"]), 4)
        self.assertEqual(len(entry["comments"]), 1)

    def test_other_sudoers_checks_are_flagged(self):
        checks = ['[ -z "$(ls -A /etc/sudoers.d)" ]',
                  "sudo -l -U owner | grep -q NOPASSWD && exit 1",
                  "sudo -n -l /usr/bin/true",
                  "[ ! -e /etc/sudoers.d/arxcovo-sentinel ]",
                  "test ! -e /etc/arxcovo-sentinel.conf",
                  "grep -r NOPASSWD /etc/sudoers",
                  "visudo -c",
                  "sudo --list"]
        entry = self.scan(ENVELOPE + "\n".join(checks) + "\n")
        self.assertEqual([item["text"] for item in entry["flagged"]], checks)
        self.assertEqual(len(entry["compatible"]), 4)

    def test_cli_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            clean = Path(tmp) / "clean.sh"
            dirty = Path(tmp) / "dirty.sh"
            clean.write_text(ENVELOPE, newline="\n")
            dirty.write_text(ENVELOPE + "sudo -l\n", newline="\n")
            with open(os.devnull, "w") as sink:
                saved, sys.stdout = sys.stdout, sink
                try:
                    self.assertEqual(render.main(["audit-cards", str(clean)]), 0)
                    self.assertEqual(render.main(["audit-cards", str(clean), str(dirty)]), 1)
                finally:
                    sys.stdout = saved


if __name__ == "__main__":
    unittest.main()
