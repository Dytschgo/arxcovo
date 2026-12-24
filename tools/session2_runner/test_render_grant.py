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
import shared_blocks as shared
from test_plan_schema import CARD_IDS, encode, known_rules, make_plan, plan_input, review_bytes

RUNNER_SHA = "c1" * 32
PY_SHA = "d2" * 32


def pins_for(plan_bytes, **overrides):
    plan = schema.load_plan(plan_bytes)
    pins = {"schema": render.PINS_SCHEMA, "boot_id": plan.boot_id,
            "expires_utc_epoch": plan.expires_utc_epoch,
            "expires_boottime_s": plan.expires_boottime_s,
            "plan_sha256": hashlib.sha256(plan_bytes).hexdigest(), "python_sha256": PY_SHA,
            "runner_sha256": RUNNER_SHA, "python_exe": schema.PYTHON_EXE,
            "paths": dict(schema.PRODUCTION_PATHS), "cflags": [], "cc_version": "test"}
    pins.update(overrides)
    return pins


def cards_for(plan_bytes):
    return {card["id"]: review_bytes(card["id"]) for card in json.loads(plan_bytes)["cards"]}


def render_plan(plan_bytes, cards=None, **overrides):
    return render.render_all(plan_bytes, pins_for(plan_bytes, **overrides),
                             cards_for(plan_bytes) if cards is None else cards)


INPUT_CARD = review_bytes("S6-05") + (
    b"sha256sum /var/lib/arxcovo-session2-inputs/example-input.json "
    b"/var/lib/arxcovo-session2-large/example-image\n")


def plan_with_inputs(**overrides):
    """A G1 plan with one small and one large input, and its review cards."""
    plan = make_plan(inputs=[
        dict(plan_input(), sha256=hashlib.sha256(b"small!\n").hexdigest()),
        dict(plan_input("example-image", 6, True), sha256=hashlib.sha256(b"large\n").hexdigest()),
    ], **overrides)
    plan["cards"][0]["review_sha256"] = hashlib.sha256(INPUT_CARD).hexdigest()
    plan_bytes = encode(plan)
    return plan_bytes, dict(cards_for(plan_bytes), **{"S6-05": INPUT_CARD})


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
        self.files = render_plan(self.plan_bytes)
        self.install = self.files["S6-session2-grant-install.sh"].decode()
        self.revoke = self.files["S6-session2-grant-revoke.sh"].decode()

    def test_render_is_deterministic_and_manifested(self):
        again = render_plan(self.plan_bytes)
        self.assertEqual(again, self.files)
        manifest = json.loads(self.files["render-manifest.v1.json"])
        for name, digest in manifest["files"].items():
            self.assertEqual(hashlib.sha256(self.files[name]).hexdigest(), digest)

    def test_pins_must_match_the_plan(self):
        for overrides in ({"plan_sha256": "0" * 64}, {"boot_id": "x"}, {"expires_utc_epoch": 1},
                          {"expires_boottime_s": 1},
                          {"runner_sha256": "zz"}, {"python_sha256": None}, {"schema": "v0"},
                          {"paths": {}}, {"python_exe": "/usr/bin/python"}):
            with self.assertRaises(render.RenderError, msg=overrides):
                render_plan(self.plan_bytes, **overrides)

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
                         '/usr/bin/sudo -n -k -- /usr/bin/true', 'only_session2_added "$base_routes" ||',
                         "systemctl enable -- step6-session2-boot-cleanup.service",
                         "systemctl start -- step6-session2-revoke.timer",
                         "OnActiveSec=${remaining}s", 'if [ "${1-}" = --check ]; then'):
            self.assertIn(required, self.install)
        # the expiry timer and boot cleanup exist before the grant is published
        self.assertLess(self.install.index("systemctl start -- step6-session2-revoke.timer"),
                        self.install.index('ln -T -- "$STAGE" "$SUDOERS"'))
        # a failure from the link on is one after publication
        self.assertLess(self.install.index("\npublished=1"), self.install.index("\nln -T"))
        self.assertEqual(self.install.count("published="), 2)

    def test_units(self):
        plan_sha = hashlib.sha256(self.plan_bytes).hexdigest()
        paths = schema.PRODUCTION_PATHS
        libexec = paths["runner_path"].rsplit("/", 1)[0]
        for trigger in ("/etc/sudoers.d/arxcovo-session2", libexec,
                        paths["review_dir"], paths["state_dir"] + "/exec", paths["inputs_dir"],
                        paths["large_dir"]):
            self.assertIn(f"ConditionPathExists=|{trigger}\n", self.install)
        self.assertIn(f"ExecStart=-/usr/bin/rm -rf -- {libexec} {paths['review_dir']} "
                      f"{paths['state_dir']}/exec {paths['inputs_dir']} {paths['large_dir']}\n",
                      self.install)
        self.assertIn("WantedBy=local-fs.target", self.install)
        self.assertIn("ExecStartPre=-/usr/bin/rm -f -- /etc/sudoers.d/arxcovo-session2", self.install)
        self.assertIn(f"--timer-expire --plan {schema.PRODUCTION_PATHS['plan_path']} --plan-sha256 {plan_sha}",
                      self.install)
        self.assertIn(f"--boot-cleanup --plan {schema.PRODUCTION_PATHS['plan_path']} --plan-sha256 {plan_sha}",
                      self.install)
        self.assertIn(f"TimeoutStartSec={600 + render.TIMER_EXTRA_SECONDS}\n", self.install)
        # the card's limit, a stuck holder, then the kill grace and five tools of a minute each
        self.assertGreaterEqual(render.TIMER_EXTRA_SECONDS, runner.LOCK_WAIT_SECONDS
                                + 2 * runner.KILL_GRACE_SECONDS + 5 * 60)
        # a card that is not settled yet is tried again, without end
        self.assertIn("StartLimitIntervalSec=0\n", self.install)
        self.assertIn("Restart=on-failure\nRestartSec=60\n", self.install)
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
        marker = '( : >> "$STATE/expired" )'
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
                         'sudo -l -U "$OWNER_LOGIN"', "sudo -n -k -- /usr/bin/true",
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
            cards = Path(tmp) / "cards"
            cards.mkdir()
            for card_id, data in cards_for(self.plan_bytes).items():
                (cards / f"{card_id}.sh").write_bytes(data)
            plan.write_bytes(self.plan_bytes)
            pins.write_text(json.dumps(pins_for(self.plan_bytes)))
            command = ["render", "--plan", str(plan), "--pins", str(pins), "--cards", str(cards)]
            self.assertEqual(render.main([*command, "--out", str(Path(tmp) / "out")]), 0)
            self.assertEqual((Path(tmp) / "out" / "S6-session2-grant-install.sh").read_bytes(),
                             self.files["S6-session2-grant-install.sh"])
            self.assertEqual(render.main([*command, "--out", str(Path(tmp) / "out")]), 1)
            (cards / "S6-05.sh").write_bytes(b"changed\n")
            self.assertEqual(render.main([*command, "--out", str(Path(tmp) / "other")]), 1)
            (cards / "S6-05.sh").write_bytes(cards_for(self.plan_bytes)["S6-05"])
            (cards / "S6-05.sh.orig").write_bytes(b"left over\n")
            self.assertEqual(render.main([*command, "--out", str(Path(tmp) / "other")]), 1)
            self.assertFalse((Path(tmp) / "other").exists())

    def test_review_cards_must_be_the_plans_and_pass_the_text_check(self):
        good = cards_for(self.plan_bytes)
        short = dict(good)
        del short["S6-05"]
        for cards in ({}, short, dict(good, extra=b"x\n"), dict(good, **{"S6-05": b"changed\n"})):
            with self.assertRaises(render.RenderError):
                render_plan(self.plan_bytes, cards)
        text = review_bytes("S6-05") + b"cat /home/owner/step6/bundle/x\n"
        plan = make_plan()
        plan["cards"][0]["review_sha256"] = hashlib.sha256(text).hexdigest()
        with self.assertRaisesRegex(schema.PlanError, "writable by the owner login"):
            render_plan(encode(plan), dict(good, **{"S6-05": text}))

    def test_cards_that_cannot_all_meet_their_deadline_are_not_rendered(self):
        for seconds, fits in ((3 * 3600, True), (4 * 3600 - 1200 - 600 + 1, False)):
            plan = make_plan(shape="G2")
            text = review_bytes("S6-10") + b"PREPARATION_LIFETIME_SECONDS=%d\n" % seconds
            plan["cards"][2]["review_sha256"] = hashlib.sha256(text).hexdigest()
            cards = dict(cards_for(encode(plan)), **{"S6-10": text})
            if fits:
                render_plan(encode(plan), cards)
            else:
                with self.assertRaisesRegex(render.RenderError, "more than the grant"):
                    render_plan(encode(plan), cards)

    def test_a_g2_plan_whose_s6_10_names_no_deadline_is_not_rendered(self):
        plan = make_plan(shape="G2")
        text = review_bytes("S6-10").replace(b"PREPARATION_LIFETIME_SECONDS=60\n", b"")
        plan["cards"][2]["review_sha256"] = hashlib.sha256(text).hexdigest()
        with self.assertRaisesRegex(schema.PlanError, "needs a line PREPARATION_LIFETIME_SECONDS"):
            render_plan(encode(plan), dict(cards_for(encode(plan)), **{"S6-10": text}))

    def test_every_input_is_taken_into_root_custody_and_read_by_a_card(self):
        plan_bytes, cards = plan_with_inputs()
        install = render_plan(plan_bytes, cards)["S6-session2-grant-install.sh"].decode()
        for name, size, data, folder in (("example-input.json", 7, b"small!\n", "inputs"),
                                         ("example-image", 6, b"large\n", "large")):
            self.assertIn(f"  '{name} {hashlib.sha256(data).hexdigest()} {size} "
                          f"/var/lib/arxcovo-session2-{folder}/{name}'\n", install)
        plan = json.loads(plan_bytes)
        plan["inputs"].append(plan_input("unused.json"))
        with self.assertRaisesRegex(render.RenderError, "unused.json is read by no card"):
            render_plan(encode(plan), cards)
        plan = json.loads(plan_bytes)
        plan["inputs"].pop()
        with self.assertRaisesRegex(schema.PlanError, "is not a plan input"):
            render_plan(encode(plan), cards)

    def test_as_root_the_install_card_opens_owner_files_only_through_the_helper(self):
        """Rules 3 and 4: `$BUNDLE` appears in the `--check` part and in `take`."""
        self.assertEqual(self.install.count(shared.framed("take_owner_file")), 1)
        rest = self.install.replace(shared.framed("take_owner_file"), "")
        check = rest[rest.index("bundle_checks() {"):rest.index("preconditions() {")]
        rest = rest.replace(check, "")
        self.assertEqual([line.strip() for line in rest.splitlines() if "$BUNDLE" in line],
                         ['take_owner_file "$BUNDLE/$1" "$2" "$5" "$4" "$3"'])
        self.assertEqual(rest.count("  bundle_checks\n"), 1)
        root = rest[rest.index("trap finish EXIT"):]
        self.assertNotIn("bundle_checks", root)
        self.assertLess(root.index('echo "step baseline"'), root.index("take session2-runner"))
        self.assertNotIn("$(cat -- \"$BUNDLE", self.install)

    def test_install_checks_both_clocks_after_the_boot_and_again_after_the_copies(self):
        body = self.install[self.install.index("ttl_ok() {"):self.install.index("machine_ok() {")]
        self.assertLess(body.index("boot_ok || return 1"), body.index("date +%s"))
        for needed in ("$EXPIRES_BOOTTIME", "$ISSUED_BOOTTIME", "$EXPIRES\"", "$ISSUED\"", "$MAX_TTL"):
            self.assertIn(needed, body)
        plan = schema.load_plan(self.plan_bytes)
        self.assertIn(f"readonly EXPIRES_BOOTTIME='{plan.expires_boottime_s}'", self.install)
        self.assertIn(f"readonly MAX_TTL='{4 * 3600}'", self.install)
        units = self.install[self.install.index('echo "step units"'):]
        self.assertTrue(units.split("\n")[1].startswith("ttl_ok "))

    def test_revoke_removes_the_grant_before_anything_that_can_fail(self):
        root = self.revoke[self.revoke.index("incomplete=0\n"):]
        remove = root.index('step rm -f -- "$SUDOERS" "$STAGE"')
        for later in ("log_capacity\n", "systemctl", "visudo", "runuser", "rm -rf"):
            self.assertLess(remove, root.index(later), later)
        self.assertEqual(self.revoke.count(shared.framed("log_capacity")), 1)

    def test_an_earlier_timer_and_service_are_stopped_before_the_new_ones_are_written(self):
        """root_test.py leaves both of them to a real systemd."""
        stop = self.install.index("\nfor unit in step6-session2-revoke.timer step6-session2-revoke.service; do\n"
                                  '  systemctl stop -- "$unit" ')
        self.assertLess(stop, self.install.index('\narchive_prior_evidence "$STATE"'))
        self.assertLess(stop, self.install.index('write_new "$TIMER_SERVICE"'))

    def test_known_sudo_rules_stand_in_the_card_and_the_approval_text_word_for_word(self):
        known = known_rules()
        files = render_plan(encode(make_plan(known_sudo_rules=known)))
        card, text = (files[name].decode() for name in ("S6-session2-grant-install.sh", "approval.txt"))
        block = "\n".join(known["lines"]) + "\n"
        self.assertIn("<<'KNOWN_RULES'\n" + block + "KNOWN_RULES\n", card)
        self.assertIn("different:\n" + block + "Files behind", text)
        self.assertIn("  /usr/bin/example-display: SHA-256 " + "d1" * 32 + "\n", text)
        self.assertIn("  /usr/bin/example-dns -> /usr/share/example/bin/dns: SHA-256 " + "d2" * 32 + "\n", text)
        for entry in known["files"]:
            self.assertIn(f"  '{entry['name']} {entry['path']} {entry['sha256']}'\n", card)
        # the default: nothing is known and the text says nothing about it
        self.assertIn("<<'KNOWN_RULES'\nKNOWN_RULES\n", self.install)
        self.assertIn("KNOWN_FILES=(\n\n)\n", self.install)
        self.assertNotIn("already has", self.files["approval.txt"].decode())

    def test_nothing_is_archived_while_the_runner_of_an_earlier_grant_is_there(self):
        text = self.install
        self.assertIn('for path in "$LIBEXEC" ', text)
        self.assertLess(text.index('echo "refuse preconditions=$refusals"; exit 70'),
                        text.index('\narchive_prior_evidence "$STATE"'))

    def test_approval_text_is_generated_from_the_plan(self):
        for shape in schema.SHAPES:
            plan_bytes = encode(make_plan(shape=shape))
            text = render_plan(plan_bytes)["approval.txt"].decode()
            cards = schema.SHAPES[shape].cards
            self.assertTrue(text.startswith("PROPOSED, needs the owner's decision.\n"))
            self.assertIn(f"Grant {shape}: ", text)
            self.assertIn(f"1 approval, {len(cards)} root cards", text)
            positions = [text.index(f"  {n}. {card.id}: {card.does} ") for n, card in enumerate(cards, 1)]
            self.assertEqual(positions, sorted(positions))
            for needed in (hashlib.sha256(plan_bytes).hexdigest(), "f4" * 32, render.HOSTILE_NOTICE,
                           *schema.SHAPES[shape].notices):
                self.assertIn(needed, text)
        plan_bytes, cards = plan_with_inputs()
        text = render_plan(plan_bytes, cards)["approval.txt"].decode()
        self.assertIn("Inputs copied into root custody and checked: 2\n", text)
        self.assertIn(f"  example-image: 6 bytes, SHA-256 {hashlib.sha256(b'large' + bytes([10])).hexdigest()}", text)

    def test_approval_overview_counts_come_from_the_tables(self):
        text = render.approval_overview()
        self.assertIn("2 approvals for 10 root cards, one approval per grant:\n", text)
        self.assertIn("  G1, install and measure: 4 cards\n", text)
        self.assertIn("  G2, closed-state test: 6 cards\n", text)
        self.assertIn("6 prepared recovery cards, each with its own approval", text)
        for card in (*schema.RECOVERY_CARDS, schema.REVOKE_CARD):
            self.assertIn(f"  {card}: ", text)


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
        (bundle / "review" / "S6-05.sh").write_bytes(INPUT_CARD)
        (bundle / "inputs").mkdir()
        (bundle / "inputs" / "example-input.json").write_bytes(b"small!\n")
        (bundle / "inputs" / "example-image").write_bytes(b"large\n")
        self.bundle, self.machine = bundle, machine
        self.render()

    def render(self, **overrides):
        now = int(time.time())
        values = dict(
            bundle_dir=str(self.bundle), issued_dir=str(self.tmp / "issued"), owner_uid=os.getuid(),
            owner_gid=os.getgid(), machine_id_sha256=self.machine, issued_utc_epoch=now - 60,
            expires_utc_epoch=now + 3600, issued_boottime_s=max(1, runner.PosixOps().boottime() - 60),
            boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip())
        self.plan_bytes, cards = plan_with_inputs(**dict(values, **overrides))
        (self.bundle / "session2-plan.v2.json").write_bytes(self.plan_bytes)
        self.files = render_plan(self.plan_bytes, cards, runner_sha256=hashlib.sha256(b"elf").hexdigest(),
                                 python_sha256=hashlib.sha256(b"py").hexdigest())

    def run_check(self, name):
        path = self.tmp / name
        path.write_bytes(self.files[name])
        return subprocess.run([BASH, str(path), "--check"], capture_output=True, text=True, timeout=60,
                              env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})

    def test_install_check_reports_each_precondition(self):
        proc = self.run_check("S6-session2-grant-install.sh")
        lines = set(proc.stdout.splitlines())
        for expected in ("pass boot_id", "pass grant_ttl", "pass owner_uid", "pass bundle:session2-runner",
                         "pass bundle:session2_runner.py", "pass bundle:session2-plan.v2.json",
                         "pass input:example-input.json", "pass input:example-image",
                         *(f"pass review:{card}" for card in CARD_IDS)):
            self.assertIn(expected, lines, proc.stdout)
        for line in proc.stdout.splitlines():
            self.assertRegex(line, r"^(pass|refuse|unknown) ")
        self.assertEqual(proc.returncode, 1 if any(l.startswith("refuse") for l in lines) else 0)

    def run_as_root(self, name, *args, stop="\nsnap() {"):
        """The card up to its first change, told that it is root: what root cannot read here is
        what it could not read there. sudo gives no answer."""
        text = self.files[name].decode().split(stop, 1)[0].replace("$(id -u)", "0")
        text = text.replace("set -euo pipefail\n", "set -euo pipefail\nsudo() { return 1; }\n", 1)
        return subprocess.run([BASH, "-c", text, "card", *args], capture_output=True, text=True, timeout=60,
                              env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})

    @unittest.skipIf(LINUX and os.getuid() == 0, "root can read everything")
    def test_only_a_check_without_root_leaves_something_open(self):
        closed, below = "/etc/shadow", "/root/example"
        self.assertFalse(os.access(closed, os.R_OK) or os.access("/root", os.X_OK) or
                         os.access("/etc/sudoers.d", os.X_OK), "this test needs them closed")
        known = known_rules()
        for name in (closed, below, "/etc/example-none"):
            known["files"].append({"name": name, "path": name, "sha256": "d5" * 32})
        self.render(known_sudo_rules=known)
        install, revoke = "S6-session2-grant-install.sh", "S6-session2-grant-revoke.sh"
        drop_in = f"absent:{schema.PRODUCTION_PATHS['sudoers_path']}"
        out = self.run_check(install).stdout.splitlines()
        with self.subTest("the login"):
            for item in (f"known_file:{closed}", f"known_file:{below}", drop_in):
                self.assertIn(f"unknown {item} (root only)", out)
            self.assertIn("refuse known_file:/etc/example-none", out)
            self.assertIn("unknown grant (root only)", self.run_check(revoke).stdout.splitlines())
        for card, args, code, items in (
                (install, (), 70, (f"known_file:{closed}", f"known_file:{below}", drop_in)),
                (install, ("--check",), 1, (f"known_file:{closed}", drop_in, "sudo_rules")),
                (revoke, ("--check",), 1, ("grant",))):
            proc = self.run_as_root(card, *args)
            for item in items:
                with self.subTest("root", card=card, args=args, item=item):
                    self.assertIn(f"refuse {item}", proc.stdout.splitlines(), proc.stdout + proc.stderr)
            with self.subTest("root", card=card, args=args):
                self.assertNotIn("(root only)", proc.stdout)
                self.assertEqual(proc.returncode, code, proc.stdout + proc.stderr)

    def test_a_known_file_is_the_one_the_kernel_opens(self):
        """`..` after a linked directory leads out of the directory behind the link."""
        text = self.files["S6-session2-grant-install.sh"].decode()
        block = "root_only() {" + text.split("\nroot_only() {", 1)[1].split("\npreconditions() {", 1)[0]
        here, other = self.tmp / "here", self.tmp / "other"
        (other / "sub").mkdir(parents=True), here.mkdir()
        (here / "dir").symlink_to(other / "sub")
        for place in (here, other):
            (place / "script").write_text("same\n")
        digest = hashlib.sha256(b"same\n").hexdigest()
        for link, code in (("here/script", 0), ("here/dir/../script", 1)):
            name = self.tmp / f"name{code}"
            name.symlink_to(link)
            script = (f"set -euo pipefail\n{block}\nroot_only() {{ :; }}\n"
                      'sha_is() { [ "$(sha256sum -- "$2" | cut -c1-64)" = "$1" ]; }\n'
                      f"if known_file {name} {here}/script {digest}; then exit 0; fi\nexit 1\n")
            self.assertEqual(subprocess.run([BASH, "-c", script], timeout=60).returncode, code, link)

    def test_install_check_refuses_a_changed_review_card(self):
        (self.bundle / "review" / "S6-07.sh").write_bytes(b"tampered\n")
        proc = self.run_check("S6-session2-grant-install.sh")
        self.assertIn("refuse review:S6-07", proc.stdout.splitlines())
        self.assertEqual(proc.returncode, 1)

    def test_install_check_refuses_a_changed_input(self):
        (self.bundle / "inputs" / "example-image").write_bytes(b"other\n")
        proc = self.run_check("S6-session2-grant-install.sh")
        self.assertIn("refuse input:example-image", proc.stdout.splitlines())
        self.assertEqual(proc.returncode, 1)

    def test_install_check_refuses_each_clock_alone(self):
        now, up = int(time.time()), runner.PosixOps().boottime()
        for name, overrides in (
                ("wall_expired", dict(issued_utc_epoch=now - 7200, expires_utc_epoch=now - 3600)),
                ("wall_early", dict(issued_utc_epoch=now + 600, expires_utc_epoch=now + 3600)),
                # the wall clock looks fine, but this boot is past or before the grant
                ("boot_early", dict(issued_boottime_s=up + 600)),
                ("boot_expired", dict(issued_utc_epoch=now - 5, expires_utc_epoch=now + 5,
                                      issued_boottime_s=max(1, up - 20))),
                ("wrong_boot", dict(boot_id="0a0b0c0d-0000-4000-8000-0000000000ff"))):
            with self.subTest(case=name):
                self.render(**overrides)
                lines = self.run_check("S6-session2-grant-install.sh").stdout.splitlines()
                self.assertIn("refuse grant_ttl", lines)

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


@unittest.skipUnless(LINUX, "runs the revoke card on a temporary tree")
class RevokeCardRunTests(unittest.TestCase):
    """The rendered revoke card with every path moved under a temporary root and
    the root-only tools replaced, so no real grant or service is touched."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="s2revoke"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.text = render_plan(encode(make_plan()))["S6-session2-grant-revoke.sh"].decode()
        self.paths = schema.PRODUCTION_PATHS
        for folder in ("etc/sudoers.d", "var/lib/arxcovo-session2/review", "var/lib/arxcovo-session2-inputs",
                       "var/lib/arxcovo-session2-large", "usr/local/libexec/arxcovo-session2"):
            (self.root / folder).mkdir(parents=True)
        self.sudoers = self.root / "etc/sudoers.d/arxcovo-session2"
        self.other = self.root / "etc/sudoers.d/10-owner"
        self.sudoers.write_text("grant\n")
        self.other.write_text("other\n")
        self.marker = self.root / "var/lib/arxcovo-session2/expired"
        self.record = self.marker.with_name("state.json")
        self.record.write_bytes(runner.encode_state(runner.initial_state("1" * 64, "2" * 64)))

    def run_card(self, stubs=""):
        moved = re.sub(r"(?<![A-Za-z0-9_.])/(etc|var|run|usr/local)/", rf"{self.root}/\1/", self.text)
        stubs = ("id() { echo 0; }\nvisudo() { :; }\nrunuser() { return 1; }\n"
                 f'systemctl() {{ echo "$*" >> {self.root}/systemctl; }}\n'
                 "sudo() { echo '    (ALL : ALL) ALL'; }\n"
                 + stubs + "\n")
        card = self.root / "card.sh"
        card.write_text(moved.replace("umask 077\n", "umask 077\n" + stubs, 1))
        return subprocess.run([BASH, str(card)], capture_output=True, text=True, timeout=60,
                              env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})

    def link_state_elsewhere(self):
        state = self.marker.parent
        state.rename(self.root / "elsewhere")
        state.symlink_to(self.root / "elsewhere")

    def assert_gone(self):
        self.assertFalse(self.sudoers.exists())
        self.assertEqual(self.other.read_text(), "other\n")

    def test_a_clean_revocation(self):
        proc = self.run_card()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("session2_grant=revoked\n", proc.stdout)
        self.assertIn("sudoers_d=only_session2_removed\n", proc.stdout)
        self.assertTrue(self.marker.is_file())
        self.assert_gone()
        for gone in ("var/lib/arxcovo-session2-inputs", "var/lib/arxcovo-session2-large",
                     "var/lib/arxcovo-session2/review", "usr/local/libexec/arxcovo-session2"):
            self.assertFalse((self.root / gone).exists(), gone)

    def test_every_failing_step_still_removes_the_grant_and_reports_it(self):
        cases = {
            "marker (as on a full disk)": ("", lambda: self.marker.mkdir()),
            "marker is a pipe nobody reads": ("", lambda: os.mkfifo(self.marker)),
            "state directory is a symlink": ("", self.link_state_elsewhere),
            "no process for systemctl": ("systemctl() { return 126; }", None),
            "no process for visudo": ("visudo() { return 126; }", None),
            "capacity cannot be read": ("grep() { return 2; }\ndf() { return 1; }", None),
        }
        for name, (stubs, plant) in cases.items():
            with self.subTest(case=name):
                self.setUp()
                if plant:
                    plant()
                proc = self.run_card(stubs)
                self.assert_gone()
                complete = name.startswith("capacity")
                self.assertEqual(proc.returncode, 0 if complete else 71, proc.stdout + proc.stderr)
                self.assertIn(f"session2_grant={'revoked' if complete else 'revoke_incomplete'}\n",
                              proc.stdout)

    def test_it_refuses_when_the_owner_may_still_run_the_runner(self):
        for stub, why in (("sudo() { echo \"    (root) $RUNNER next\"; }", "runner_still_allowed"),
                          ("runuser() { return 0; }", "true_allowed")):
            self.setUp()
            proc = self.run_card(stub)
            self.assertEqual(proc.returncode, 71)
            self.assertIn(f"refuse {why}\n", proc.stdout)
            self.assert_gone()

    def test_without_a_state_directory_no_card_was_started(self):
        shutil.rmtree(self.marker.parent)
        proc = self.run_card()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("session2_grant=revoked\n", proc.stdout)
        self.assertFalse((self.root / "usr/local/libexec/arxcovo-session2").exists())

    def test_a_card_in_flight_keeps_what_settles_it(self):
        state = runner.initial_state("1" * 64, "2" * 64)
        busy = runner.encode_state(dict(state, in_flight={"card_id": "S6-05"}))
        for name, record in (("in flight", busy), ("cut", b'{"in_fl'), ("missing", None)):
            with self.subTest(record=name):
                self.setUp()
                self.record.unlink()
                if record:
                    self.record.write_bytes(record)
                proc = self.run_card()
                self.assertEqual(proc.returncode, 71, proc.stdout + proc.stderr)
                self.assertIn("incomplete card_in_flight", proc.stdout)
                self.assertIn("session2_grant=revoke_incomplete\n", proc.stdout)
                self.assertNotIn("refuse leftover", proc.stdout)
                self.assert_gone()
                self.assertTrue(self.marker.is_file())
                for kept in ("usr/local/libexec/arxcovo-session2", "var/lib/arxcovo-session2/review",
                             "var/lib/arxcovo-session2-inputs"):
                    self.assertTrue((self.root / kept).exists(), kept)
                self.assertEqual((self.root / "systemctl").read_text(),
                                 "start --no-block -- step6-session2-revoke.service\n")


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


@unittest.skipUnless(LINUX, "needs a Linux bash")
class InstallRollbackTests(unittest.TestCase):
    """`finish` of the rendered install card, run as the card's EXIT trap."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="s2finish"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        install = render_plan(encode(make_plan()))["S6-session2-grant-install.sh"].decode()
        self.finish = install.split("# BEGIN finish\n", 1)[1].split("# END finish\n", 1)[0]
        self.kept = [self.root / name for name in ("state", "log", "libexec", "inputs", "timer")]

    def fail(self, published, extra="", drop_in="linked", end="exit 70", code=70):
        """The card ends with `end` at the given point of publication."""
        for path in self.kept:
            path.mkdir()
        (self.root / "state/output").mkdir()
        (self.root / "state/output/S6-05.log").write_text("evidence\n")
        stage, sudoers = self.root / "stage", self.root / "arxcovo-session2"
        stage.write_text("grant\n")
        if drop_in == "linked":
            os.link(stage, sudoers)
        elif drop_in == "foreign":
            sudoers.write_text("someone else's\n")
        script = (f"set -euo pipefail\nSTATE={self.root}/state\nSUDOERS={sudoers}\nSTAGE={stage}\n"
                  f"created=({' '.join(map(str, self.kept))})\nstaged=1\npublished={published}\n"
                  "installed=0\n"
                  "mirror=''\nbefore=''\nvisudo() { :; }\n"
                  f'systemctl() {{ echo "$*" >> {self.root}/systemctl; }}\n{extra}\n'
                  f"{self.finish}\ntrap finish EXIT\n{end}\n")
        proc = subprocess.run([BASH, "-c", script], capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, code, proc.stderr)
        self.assertFalse(stage.exists())
        return proc.stdout, (self.root / "systemctl").read_text()

    def test_before_publication_everything_is_rolled_back(self):
        out, calls = self.fail(0, drop_in="none")
        self.assertEqual([p for p in self.kept if p.exists()], [])
        self.assertIn("stop -- step6-session2-revoke.timer", calls)
        self.assertNotIn("after_publish", out)

    def test_from_publication_on_the_evidence_and_the_cleanup_stay(self):
        """Also when the owner has run `next` and then `revoke` meanwhile, so the
        drop-in is already gone (the race of security finding B-1)."""
        for drop_in in ("linked", "none"):
            with self.subTest(drop_in=drop_in):
                self.setUp()
                out, calls = self.fail(1, drop_in=drop_in)
                self.assertEqual([p for p in self.kept if not p.exists()], [])
                self.assertEqual((self.root / "state/output/S6-05.log").read_text(), "evidence\n")
                self.assertTrue((self.root / "state/expired").is_file())
                self.assertFalse((self.root / "arxcovo-session2").exists())
                self.assertIn("session2_grant=install_interrupted_after_publish\n", out)
                self.assertEqual(calls, "start --no-block -- step6-session2-revoke.service\n")

    def test_a_signal_is_a_failure_too(self):
        """bash enters the EXIT trap with `$?` 0 when a signal ends the card."""
        out, _ = self.fail(1, end="true; kill -TERM $$; sleep 5", code=-15)
        self.assertIn("session2_grant=install_interrupted_after_publish\n", out)
        self.assertFalse((self.root / "arxcovo-session2").exists())
        self.assertTrue((self.root / "state/expired").is_file())

    def test_the_marker_is_there_before_the_drop_in_goes(self):
        spy = ('rm() { [ -f "$STATE/expired" ] || echo "UNMARKED $*"; command rm "$@"; }')
        out, _ = self.fail(1, extra=spy)
        self.assertNotIn("UNMARKED", out)


@unittest.skipIf(BASH is None, "no working bash")
class RoutesTests(unittest.TestCase):
    """The install card's comparison of what the owner login may do without a password,
    with a `sudo` that prints what sudo 1.9.15 and 1.9.17 print. root_test.py asks a real one."""

    HEAD = ("Matching Defaults entries for owner on example-host:\n    env_reset, mail_badpass\n\n"
            "User owner may run the following commands on example-host:\n")
    GENERAL = "    (ALL : ALL) ALL\n"
    RULE = "    (root : root) CWD=/ NOSETENV: NOPASSWD: sha256:{} {}\n"
    RUNNER = schema.PRODUCTION_PATHS["runner_path"]
    STATUS = RULE.format("d4" * 32, render.ARXD_STATUS_COMMAND)
    NEXT, REVOKE = RULE.format(RUNNER_SHA, RUNNER + " next"), RULE.format(RUNNER_SHA, RUNNER + " revoke")

    def setUp(self, **plan):
        install = render_plan(encode(make_plan(**plan)))["S6-session2-grant-install.sh"].decode()
        self.block = install.split("# BEGIN routes\n", 1)[1].split("# END routes\n", 1)[0]

    def card(self, before, after, late="", long="", bound="", convert="return 0"):
        """The baseline check, then the check after publication, as the card calls them. For the
        verb `late` sudo names the rule `long`; cvtsudoers prints `bound`."""
        ours = f"Sudoers entry: {schema.PRODUCTION_PATHS['sudoers_path']}"
        script = (
            "set -euo pipefail\nexport LC_ALL=C\nOWNER_LOGIN=owner\n"
            f"RUNNER={self.RUNNER}\nRUNNER_SHA256={RUNNER_SHA}\n"
            f"SUDOERS={schema.PRODUCTION_PATHS['sudoers_path']}\n"
            f"sudo() {{ if [ \"$1\" != -ll ]; then printf '%s' \"$list\"; "
            f"elif [ \"$6\" = '{late}' ]; then printf '%s\\n' '{long}' '    Commands:'; "
            f"else printf '%s\\n' '{ours}' '    Commands:'; fi; }}\n"
            f"cvtsudoers() {{ printf '%s' '{bound}'; {convert}; }}\n"
            f"{self.block}\nlist='{self.HEAD}{before}'\nbase=$(routes)\n"
            "baseline_routes_ok \"$base\" || { echo baseline; exit 0; }\n"
            f"list='{self.HEAD}{after}'\n"
            "only_session2_added \"$base\" || { echo effective; exit 0; }\n"
            "both_apply >&2 || { echo overridden; exit 0; }\necho installed\n")
        proc = subprocess.run([BASH, "-c", script], capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        if proc.stdout.strip() == "overridden":
            self.assertIn(f"refuse overridden:{late} ", proc.stderr)
        return proc.stdout.strip()

    def test_exactly_the_two_rules_and_the_status_rule_pass(self):
        both = self.NEXT + self.REVOKE
        for before in ("", self.GENERAL, self.STATUS, self.GENERAL + self.STATUS):
            self.assertEqual(self.card(before, before + both), "installed")
            self.assertEqual(self.card(before, both + before), "installed")

    def test_any_other_passwordless_rule_before_the_install_refuses(self):
        status = render.ARXD_STATUS_COMMAND
        for line in ("    (ALL : ALL) NOPASSWD: ALL\n", f"    (root) NOPASSWD: {status}\n",
                     self.STATUS.replace("sha256:", "/usr/bin/id, sha256:"),
                     self.STATUS.replace("\n", " --all\n"), self.STATUS.replace("d4d4", "D4d4", 1),
                     self.STATUS.replace("NOSETENV", "SETENV"), self.STATUS + self.STATUS, self.NEXT,
                     "    env_reset, !authenticate\n", self.STATUS.replace("(root : root)", "(ALL)")):
            self.assertEqual(self.card(line, line + self.NEXT + self.REVOKE), "baseline", line)

    def test_any_difference_after_the_install_refuses(self):
        both = self.NEXT + self.REVOKE
        cases = {
            "one missing": self.NEXT, "none": self.GENERAL, "twice": both + self.NEXT,
            "a rule more": both + "    (ALL) NOPASSWD: ALL\n",
            "a status rule more": both + self.STATUS,
            "more behind the runner": both + self.RULE.format(RUNNER_SHA, self.RUNNER + " next extra"),
            "any argument": both.replace(" revoke", ""),
            "a second command in the line": both.replace("next", "next, /usr/bin/bash"),
            "another digest": both.replace(RUNNER_SHA, "0" * 64),
            "no digest": both.replace(f"sha256:{RUNNER_SHA} ", ""),
            "any target user": both.replace("(root : root)", "(ALL : ALL)"),
            "the environment kept": both.replace("NOSETENV", "SETENV"),
            "a default": both + "    !authenticate\n",
        }
        for name, after in cases.items():
            self.assertEqual(self.card(self.GENERAL, self.GENERAL + after), "effective", name)
        self.assertEqual(self.card(self.STATUS, both), "effective", "the status rule is gone")

    def test_known_rules_must_all_be_there_in_their_order_and_nothing_else(self):
        self.setUp(known_sudo_rules=known_rules())
        both = self.NEXT + self.REVOKE
        lines = [line + "\n" for line in known_rules()["lines"]]
        known = "".join(lines)
        for before in (known, self.GENERAL + known, known + self.STATUS, self.STATUS + known,
                       lines[0] + self.GENERAL + "".join(lines[1:])):
            self.assertEqual(self.card(before, before + both), "installed")
            self.assertEqual(self.card(before, both + before), "installed")
        others = {
            "none": "", "one missing": "".join(lines[:-1]), "the deny line missing": lines[0] + "".join(lines[2:]),
            "the deny line first": lines[1] + lines[0] + "".join(lines[2:]), "one twice": known + lines[3],
            "one more": known + "    (root) NOPASSWD: /usr/bin/id\n", "a deny line more": known + "    (root) !/usr/bin/id\n",
            "a character more": known.replace("hiddev*", "hiddev**"), "two status rules": known + self.STATUS * 2,
            "another target user": known.replace("(ALL)", "(root)"),
        }
        for name, before in others.items():
            self.assertEqual(self.card(before, before + both), "baseline", name)
            self.assertEqual(self.card(known, before + both), "effective", name)
        # a pattern of a known rule is text here: what it would match is another line
        self.assertEqual(self.card(known.replace("[0-9]+$", "7$"), known + both), "baseline")

    def test_a_later_rule_that_asks_for_a_password_refuses(self):
        for verb in ("next", "revoke"):
            for long in ("Sudoers entry: /etc/sudoers.d/zz-admin", "Sudoers entry: /etc/sudoers", ""):
                self.assertEqual(self.card("", self.NEXT + self.REVOKE, verb, long), "overridden")

    def test_a_default_for_a_command_or_target_user_that_changes_the_login_check_refuses(self):
        both = self.NEXT + self.REVOKE
        for bound in ("Defaults!/usr/bin/id !authenticate\n", "Defaults>root exempt_group=staff\n",
                      f"Defaults!{self.RUNNER} env_reset, \\\n    pam_service=other\n"):
            self.assertEqual(self.card("", both, bound=bound), "baseline", bound)
        self.assertEqual(self.card("", both, convert="return 1"), "baseline", "cannot be read")
        self.assertEqual(self.card("", both, bound="Defaults!/usr/bin/visudo env_keep+=EDITOR\n"),
                         "installed")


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
for name in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC"):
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
            open_lines = "".join(f"{name}=\n" for name in schema.OPEN_VALUES)
            for card in plan_dict["cards"]:
                original = ENVELOPE + open_lines + f"echo {card['id']}\n"
                adjusted = original.replace(render.STANDARD_TRAP + "\n", trap_line).encode()
                self.assertNotIn(render.STANDARD_TRAP.encode(), adjusted)
                cards[card["id"]] = adjusted
                card["review_sha256"] = hashlib.sha256(adjusted).hexdigest()
                path = tmp / f"{card['id']}.sh"
                path.write_bytes(adjusted)
                self.assertEqual(render.audit_cards_sudoers_checks([path])["flagged_total"], 0)
            plan_bytes = encode(plan_dict)
            plan_path = tmp / "session2-plan.v2.json"
            plan_path.write_bytes(plan_bytes)
            out = tmp / "build"
            record = build_runner.build(str(plan_path), str(out), cc=shutil.which("gcc"))
            pins = json.loads((out / "runner-pins.v1.json").read_text())
            files = render.render_all(plan_bytes, pins, cards)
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
        install = render_plan(plan_bytes)["S6-session2-grant-install.sh"].decode()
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

    def test_refuses_while_a_grant_is_there(self):
        originals = self.retained()
        self.grant.write_text("grant\n")
        self.assertEqual(self.archive_once()[0], 70)
        self.assert_untouched(originals)

    def test_a_damaged_or_stale_record_is_archived_as_it_is(self):
        """That no card can run is known from absent:$LIBEXEC, see the runner's
        test_the_runner_stays_until_no_card_can_run."""
        for record in (b"", b"{", b'{"in_flight":{"card_id":"S6-07"}}\n'):
            with self.subTest(record=record):
                self.tearDown()
                self.setUp()
                self.retained()
                (self.state / "state.json").write_bytes(record)
                rc, out = self.archive_once()
                self.assertEqual(rc, 0, out)
                (dest,) = self.published()
                self.assertEqual((dest / "state/state.json").read_bytes(), record)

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
        files = render_plan(plan_bytes)
        other = render_plan(plan_bytes, runner_sha256="e3" * 32, python_sha256="f4" * 32)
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
        install = render_plan(plan_bytes)["S6-session2-grant-install.sh"].decode()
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
