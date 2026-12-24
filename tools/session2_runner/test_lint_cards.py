"""Card-set lint and shared card block tests.

A small made-up card set passes the lint; each rule then gets failing examples
made by changing one thing in it. The shared blocks run for real with forged,
empty, cut-off, framed and reordered input (most of them on Linux only). No
real card, host name, login or path is in here.
"""

import contextlib
import errno
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

import lint_cards as lint
import plan_schema as schema
import render_grant as render
import session2_runner as runner
import shared_blocks as shared
from test_plan_schema import NOW, encode, make_plan, plan_input
from test_render_grant import BASH, LINUX, SESSION2_ENVELOPE

FIELDS = [{"name": group, "group": group} for group in lint.FIELD_GROUPS]
MEASURED = [f["name"] for f in FIELDS if lint.FIELD_GROUPS[f["group"]] == "measured"]
POLICY = [f["name"] for f in FIELDS if lint.FIELD_GROUPS[f["group"]] == "policy"]
CHECK_MODE = ("# BEGIN check-mode\n"
              "if [[ $# == 1 && $1 == --check ]]; then\n"
              "  [[ $EUID != 0 ]] || exit 75\n"
              '  test -f "$HOME/step6/example.json" && echo "pass example"\n'
              "  exit 0\n"
              "fi\n"
              "# END check-mode\n")
TAKE = "take_owner_file /home/owner/step6/example.json /run/example/example.json 4096 '@@EXAMPLE_SHA@@' 0400\n"
WORKLOAD = "require_no_workload() {\n  systemctl list-units --state=running example.slice\n}\n"
STOPS = ("systemctl stop arxcovo-writer-provision.socket arxcovo.slice\n"
         "grep -Fxq 'populated 0' /sys/fs/cgroup/arxcovo.slice/cgroup.events\n")
DETACH = {card: f"detach_test_volume '{mode}' '/dev/loop41' '7:41' "
                "'0a0b0c0d-0000-4000-8000-0000000000aa' '501' '500' "
                "'claims=12:0:2001:2770' 'lost+found=11:0:0:700'\n"
          for card, mode in lint.TAKE_BACK_MODES.items()}


def measure_functions():
    return "".join(f"measure_{name}() {{\n  stat -c %i /srv/{name}\n}}\n" for name in MEASURED)


def toy_card(card):
    """The least a card needs to pass: what its rules ask for and one command."""
    recovery = card in schema.RECOVERY_CARDS
    parts = ["#!/usr/bin/bash\nset -euo pipefail; umask 077; export LC_ALL=C PATH=/usr/bin\n"]
    if recovery:
        parts.append(CHECK_MODE)
    parts += [f"{name}=\n" for name in schema.OPEN_VALUES]
    parts.append(f"card_id='{card}'\n")
    if recovery:
        parts += ["begin() {\n  before=$(sha256sum /etc/hostname)\n}\n", shared.framed("take_owner_file"),
                  "begin\n", TAKE]
    if card in lint.NEVER_REFUSE_ON_CAPACITY:
        parts += [shared.framed("log_capacity"), "log_capacity\n"]
    if card in lint.WORKLOAD_CARDS:
        parts += [STOPS if card in schema.TAKE_BACK_CARDS else "", WORKLOAD, "require_no_workload\n"]
    if card in schema.TAKE_BACK_CARDS:
        parts += [shared.framed("detach_test_volume"), DETACH[card]]
    if card in lint.SERVICE_CARDS:
        parts += [shared.framed("require_not_enabled"), "systemctl stop arxd.service\n",
                  "require_not_enabled arxd.service\n"]
    if card in lint.MEASURING_CARDS + lint.COMPARING_CARDS:
        parts += ["MEASURED_FIELDS=(\n" + "".join(f"  {name}\n" for name in MEASURED) + ")\n",
                  measure_functions(), shared.framed("measured_fields")]
    if card in lint.COMPARING_CARDS:
        expected = "\n".join(f"{name}=@@MEASURED_{name.upper()}@@" for name in MEASURED)
        parts += [f"EXPECTED_FIELDS='{expected}'\n", "compare_all\n"]
    elif card in lint.MEASURING_CARDS:
        parts.append("measure_all\n")
    if card == "S6-05":
        parts += [shared.framed("require_free_gib"), "require_free_gib 250\n", "POOL_UUID='@@POOL_UUID@@'\n"]
    if card == "S6-06":
        parts += [shared.framed("require_free_gib"), "require_free_gib 100\n", "POOL_UUID='@@POOL_UUID@@'\n",
                  "OTHER_UUID='@@OTHER_UUID@@'\n", shared.framed("card_temp"), "card_temp S6-06\n",
                  "card_temp_clean\n",
                  "/usr/bin/python3 -I -B - <<'PY'\n" + shared.framed("require_all")
                  + "require_all(open('/run/example').read(), ['one', 'two'])\nPY\n"]
    if card == "S6-07":
        parts += [shared.framed("check_clock"), "PREPARATION_LIFETIME_SECONDS=7200\n",
                  'check_clock "$CURRENT_BOOT_UUID" "$ISSUED_UTC_SECONDS" 5000 7200\n']
    if card in ("S6-08", "S6-10"):
        parts += [f"POLICY_{name.upper()}='@@{name.upper()}@@'\n" for name in POLICY]
    parts.append('echo "done $card_id"\n')
    return "".join(parts)


def toy_manifest():
    placeholders = {"POOL_UUID": {"field": None, "cards": ["S6-05", "S6-06"]},
                    "OTHER_UUID": {"field": None, "cards": ["S6-06"]},
                    "EXAMPLE_SHA": {"field": None, "cards": list(schema.RECOVERY_CARDS)}}
    placeholders.update({f"MEASURED_{name.upper()}": {"field": name, "cards": ["S6-08-handover"]}
                         for name in MEASURED})
    placeholders.update({name.upper(): {"field": name, "cards": ["S6-08", "S6-10"]} for name in POLICY})
    return {"schema": lint.CARDSET_SCHEMA, "fields": FIELDS, "placeholders": placeholders,
            "relations": [
                {"must": "match", "a": ["S6-05", "POOL_UUID"], "b": ["S6-06", "POOL_UUID"]},
                {"must": "differ", "a": ["S6-06", "POOL_UUID"], "b": ["S6-06", "OTHER_UUID"]}]}


def lint_set(change=None, manifest=None, approvals=None, rendered=False, plans=()):
    """Lint the toy set after `change(cards)`; returns [(rule, message)]."""
    cards = {card: toy_card(card) for card in lint.ALL_CARDS}
    if change:
        change(cards)
    approvals = render.approval_overview() if approvals is None else approvals
    return lint.CardSet(manifest or toy_manifest(),
                        {card: text.encode("ascii") for card, text in cards.items()},
                        approvals.encode("ascii"), rendered).lint(plans)


class LintCase(unittest.TestCase):
    def assert_clean(self, change=None, **kwargs):
        self.assertEqual(lint_set(change, **kwargs), [])

    def assert_fails(self, rule, text, change=None, **kwargs):
        report = lint_set(change, **kwargs)
        self.assertTrue([m for r, m in report if r == rule and text in m],
                        f"no rule {rule} report with {text!r} in {report}")

    @staticmethod
    def add(card, line, before=None):
        def change(cards):
            if before is None:
                cards[card] += line
            else:
                assert cards[card].count(before) == 1, before
                cards[card] = cards[card].replace(before, line + before)
        return change

    @staticmethod
    def swap(card, old, new, count=1):
        def change(cards):
            assert cards[card].count(old) == count, (card, old, cards[card].count(old))
            cards[card] = cards[card].replace(old, new)
        return change


class CardSetTests(LintCase):
    def test_the_toy_card_set_passes(self):
        self.assert_clean()

    def test_the_standard_envelope_with_the_session2_trap_passes(self):
        envelope = "".join(SESSION2_ENVELOPE.splitlines(True)[3:])

        def change(cards):
            for card in cards:
                cards[card] = cards[card].replace(f"card_id='{card}'\n", f"card_id='{card}'\n" + envelope)
        self.assert_clean(change)

    def test_the_card_list_is_the_schemas(self):
        self.assertEqual(len(lint.PLAN_CARDS), 10)
        self.assertEqual(lint.ALL_CARDS, lint.PLAN_CARDS + tuple(schema.RECOVERY_CARDS))
        for name in (*lint.WORKLOAD_CARDS, *lint.SERVICE_CARDS, *lint.MEASURING_CARDS,
                     *lint.COMPARING_CARDS, *lint.NEVER_REFUSE_ON_CAPACITY, lint.FIRST_STORAGE_CARD):
            self.assertIn(name, lint.ALL_CARDS)
        for name in schema.RECOVERY_CARDS:  # rule 15 covers each recovery card
            self.assertIn(name, lint.NEVER_REFUSE_ON_CAPACITY)

    def test_a_missing_or_unknown_card_or_bad_bytes_refuse(self):
        for change in (lambda c: c.pop("S6-10"), lambda c: c.update({"S6-11": "x\n"}),
                       lambda c: c.update({"S6-05": "no newline"}), lambda c: c.update({"S6-05": "a\rb\n"})):
            with self.assertRaises(lint.CardSetError):
                lint_set(change)

    def test_the_manifest_is_exact(self):
        def broken(change):
            manifest = json.loads(json.dumps(toy_manifest()))
            change(manifest)
            return manifest
        for change in (lambda m: m.update(extra=1), lambda m: m.pop("fields"), lambda m: m.update(schema="x"),
                       lambda m: m["fields"].append(dict(m["fields"][0])),
                       lambda m: m["fields"].append({"name": "x", "group": "unknown"}),
                       lambda m: m["fields"][0].update(kind="policy"),  # nobody labels a field by hand
                       lambda m: m["placeholders"].update(X={"field": "nope", "cards": ["S6-05"]}),
                       lambda m: m["relations"].append({"must": "maybe", "a": ["S6-05", "A"],
                                                        "b": ["S6-05", "B"]})):
            with self.assertRaises(lint.CardSetError):
                lint_set(manifest=broken(change))

    def test_shared_blocks_must_be_identical_and_come_from_the_block(self):
        self.assert_fails("shared", "differs from shared_blocks.py",
                          self.swap("S6-05-rollback", "os.O_NONBLOCK | ", ""))
        self.assert_fails("shared", "must be the shared block's",
                          self.add("S6-05", "check_clock() {\n  true\n}\ncheck_clock\n"))
        self.assert_fails("shared", "calls check_clock without its shared block",
                          self.add("S6-05", "check_clock a b c d\n"))
        self.assert_fails("shared", "has no end", self.swap("S6-07", "# END shared:check_clock\n", ""))
        self.assert_fails("shared", "do not pair up", self.add("S6-05", "# END shared:check_clock\n"))
        self.assert_fails("shared", "is repeated",
                          self.add("S6-07", shared.framed("check_clock")))
        self.assert_fails("shared", "set -euo pipefail", self.swap("S6-05", "set -euo pipefail; ", ""))

    def test_loop_devices_are_named(self):
        for command in ("losetup -f /srv/x.img", "losetup --find --show /srv/x.img", "losetup -Pf /srv/x.img"):
            self.assert_fails("loop", "never the first free one", self.add("S6-05", command + "\n"))


class RuleTests(LintCase):
    """One test for each rule of section 10 of the options memo."""

    def test_rule_1_only_three_open_values(self):
        for name in ("AUDIT_NOTE", "MEASURED_UUID", "readonly EXTRA"):
            self.assert_fails("1/2/12", "open value", self.add("S6-05", f"{name}=\n"))
        self.assert_fails("1", "exactly one line CARD_NONCE_HEX=", self.swap("S6-05", "CARD_NONCE_HEX=\n", ""))
        self.assert_fails("1", "exactly one line CARD_NONCE_HEX=", self.add("S6-05", "CARD_NONCE_HEX=\n"))

    def test_rule_2_no_owner_writable_path_in_a_plan_card(self):
        for line in ("cat /home/owner/step6/note.txt", "cat /tmp/x", "cat /var/tmp/x", "cat /dev/shm/x",
                     "cat /run/user/1000/x", 'cat "$HOME/x"', "cat ~/x", "mktemp -d",
                     "cat /proc/self/cwd/x", "python3 -c 'import tempfile'"):
            with self.subTest(line=line):
                self.assert_fails("1/2/12", "S6-07: line", self.add("S6-07", line + "\n"))
        # the owner login can write the test directory from the handover on
        self.assert_fails("1/2/12", "writable by the owner login", self.add("S6-09", "ls /srv/test/x\n"))
        self.assert_clean(self.add("S6-07", "ls /srv/test/x\n"))

    def test_rule_2_paths_built_at_run_time(self):
        for line, why in (
                ("d=/srv\ncat $d/test/x", "names /srv/test/x, which is writable"),
                ('d=/srv\ncat "$d"/quota-view/x', "names /srv/quota-view/x, which is writable"),
                ('cat "${1}/x"', "starts with $1"), ('cat "$unset/x"', "starts with $unset"),
                ("d=/usr\nd=/srv\ncat $d/x", "starts with $d"), ('d=/usr\nd+=x\ncat "$d/x"', "starts with $d"),
                ("d=/usr\nfor d in a b; do cat $d/x; done", "starts with $d"),
                ("d=/usr\nread -r d\ncat $d/x", "starts with $d"),
                ('cat "${x%/*}/y"', "starts with $x%/*"),
                ("d=/ho\ncat $d/../home/x", "is not normalized"),
                ("cat '/srv/'test/x", "names /srv/test/x in pieces"),
                ('cat /s"rv"/test/x', "names /srv/test/x in pieces"),
                ("cat /srv/te\\st/x", "names /srv/test/x in pieces"),
                ("cat $'\\x2fhome/x'", "an escape inside"), ("cat $'\\057home/x'", "an escape inside"),
                ("cat $(echo /srv)/test/x", "command output"), ("cat `echo /srv`/test/x", "command output"),
                ("cd /srv && cat test/x", "cd only to / or a fixed path"), ("cd /\nls srv/test/x", "names /srv/test without"), ("cd /; ls run/user/1", "names /run/user without"),
                ("cd /\ncat home/owner/x", "names /home without"),
                ("(cd /srv; ls)", "cd only to / or a fixed path"), ("cd srv", "cd only to / or a fixed path"),
                ('cd "$1"', "cd only to / or a fixed path"), ("cd", "cd only to / or a fixed path"),
                ("if true; then pushd /srv; fi", "cd only to / or a fixed path"),
                ("eval ls", "uses eval"), ("true && eval ls", "uses eval"), ("source x", "uses source"),
                (". x", "uses source"), ("cat < /dev/tcp/192.0.2.1/80", "network or descriptor"),
                ("bash /dev/fd/3", "network or descriptor"), ('ls "${!name}"', "named by another"),
                ("printf -v name x", "uses printf -v")):
            with self.subTest(line=line):
                self.assert_fails("2", why, self.add("S6-10", line + "\n"))

    def test_rule_2_ordinary_card_lines_stay_allowed(self):
        self.assert_clean(self.add("S6-10", "units='/etc/systemd/system'\nreadonly root=/usr/lib/arxcovo\n"
                                   'install -m0644 "$root/x.unit" "$units/$name"\n'
                                   '(cd "$root"; sha256sum -c --strict release.sha256)\n'
                                   "cd /\nfor p in $root; do ls $p; done\nfree=$((bytes/1024))\ncat /proc/$pid/mountinfo\n"
                                   'for i in "${!names[@]}"; do echo "$i"; done\n'
                                   "acl=$'user::rwx\\ngroup::---'\nls ./x\necho \"a. b\"\n"))
        self.assert_clean(self.add("S6-06", 'ls "$card_temp_dir/x"\n', before="card_temp_clean\n"))

    def test_rule_2_what_is_left_to_the_review_is_said(self):
        """These pass the lint. The note a pass prints and the ADR text say so."""
        for line in ("a=/srv\nb=$(printf '%s%s' / test)\ncat \"$a$b\"", "python3 -c 'open(\"-srv-test\".replace(\"-\", chr(47)))'",
                     "p=$(cat /usr/lib/arxcovo/where)\ncat \"$p\""):
            self.assert_clean(self.add("S6-10", line + "\n"))
        self.assertIn("left to the card review", lint.REVIEW_NOTE)

    def test_rule_2_only_the_block_takes_the_test_directory_back(self):
        for card in schema.TAKE_BACK_CARDS:
            with self.subTest(card=card):
                call = DETACH[card]
                for new in ("", call + call, call.replace("\n", " || true\n"), "if true; then\n  "
                            + call + "fi\n", "x=1; " + call, "take() {\n  " + call + "}\ntake\n",
                            "detach_test_volume\n", call.replace("\n", " &\n")):
                    self.assert_fails("2", "must call detach_test_volume once", self.swap(card, call, new))
                mode = f" '{lint.TAKE_BACK_MODES[card]}'"
                other = " 'report'" if mode == " 'strict'" else " 'strict'"
                for wrong in (other, "", ' "$mode"', " '-'"):
                    self.assert_fails("2", f"must call detach_test_volume with{mode}",
                                      self.swap(card, call, call.replace(mode, wrong)))
                self.assert_fails("8", "before require_no_workload", self.swap(
                    card, "\nrequire_no_workload\n", "\nrequire_no_workload_later\n"))
                for stop in lint.TAKE_BACK_STOPS:
                    self.assert_fails("8", "does not mention", lambda cards: cards.update(
                        {card: cards[card].replace(stop, "other")}))
        for card in ("S6-10", "S6-05-rollback"):
            self.assert_fails("2", "may carry detach_test_volume",
                              self.add(card, shared.framed("detach_test_volume") + DETACH["S6-10-close"]))
        for card in lint.OPEN_RECOVERY_CARDS:
            for line in ("umount /srv/test", "ls /srv/quota-view", 'x="/srv/test"'):
                self.assert_fails("2", "may name the test directory", self.add(card, line + "\n"))
        self.assert_fails("1/2/12", "writable by the owner login",
                          self.add("S6-10-close", "umount /srv/test\n"))
        self.assert_fails("shared", "differs from shared_blocks.py", self.swap(
            "S6-10-stop-recovery", "NOFOLLOW, WAIT_SECONDS, ROOT_INODE = 8", "NOFOLLOW, WAIT_SECONDS, ROOT_INODE = 0"))

    def test_rule_3_owner_files_only_through_the_shared_helper(self):
        for line in ("cat /home/owner/step6/x", "sha256sum /tmp/x", 'cp "$HOME/x" /run/x', "cat ~owner/x"):
            self.assert_fails("3", "outside take_owner_file", self.add("S6-05-rollback", line + "\n"))
        self.assert_fails("3", "at the top level", self.swap(
            "S6-05-rollback", TAKE, "wrapped() {\n  " + TAKE + "}\nwrapped\n"))
        # the check-mode section may read them, but only in its fixed non-root form
        for old, new in (("  [[ $EUID != 0 ]] || exit 75\n", ""), ("  exit 0\nfi\n", "fi\n"),
                         ("  exit 0\nfi\n", "  exit 0\nfi\ncat /home/owner/x\nif true; then\n  exit 0\nfi\n")):
            self.assert_fails("3", "fixed form", self.swap("S6-05-rollback", old, new))

    def test_rule_4_no_owner_file_before_begin(self):
        self.assert_fails("4", "before begin", self.swap("S6-05-rollback", "begin\n" + TAKE, TAKE + "begin\n"))
        self.assert_fails("4", "before begin", self.swap("S6-05-rollback", "\nbegin\n", "\n"))

    def test_rule_5_one_placeholder_one_value(self):
        self.assert_fails("5", "placeholder POOL_UUID", self.add("S6-07", "X='@@POOL_UUID@@'\n"))
        self.assert_fails("5", "placeholder NEW", self.add("S6-07", "X='@@NEW@@'\n"))
        self.assert_fails("5", "placeholder OTHER_UUID", self.swap("S6-06", "@@OTHER_UUID@@", "fixed"))
        self.assert_fails("5", "malformed", self.add("S6-07", "X='@@lower@@'\n"))
        # the same name used for two values: a relation over the dummies shows it
        self.assert_fails("5", "must match", self.swap("S6-06", "@@POOL_UUID@@", "@@OTHER_UUID@@"))
        self.assert_fails("5", "must differ", self.swap("S6-06", "@@OTHER_UUID@@", "@@POOL_UUID@@"))
        self.assert_fails("5", "missing or repeated", self.swap("S6-06", "OTHER_UUID='", "RENAMED='"))
        self.assert_fails("5", "is not filled", rendered=True)

    def test_rule_6_list_checks_use_require_all(self):
        for line in ("while read -r line; do test \"$line\" = ok; done < /run/x",
                     "mapfile -t lines < /run/x", "for x in $(cat /run/x); do test \"$x\" = ok; done",
                     "python3 -c 'assert all(l.startswith(\"pass\") for l in t)'",
                     "for line in text.splitlines():"):
            with self.subTest(line=line):
                self.assert_fails("6", "require_all", self.add("S6-07", line + "\n"))

    def test_rule_7_no_card_places_the_shipping_record(self):
        for line in ("cp /run/x /etc/arxcovo/shipping-credential-history.v1",
                     "rm -f /etc/arxcovo/shipping-credential-history.v1",
                     'mv /run/x "$etc/shipping-credential-history.v1"'):
            self.assert_fails("7", "shipping record", self.add("S6-10", line + "\n"))
            self.assert_fails("7", "shipping record", self.add("S6-10-stop-recovery", line + "\n"))
        self.assert_clean(self.add("S6-10", "absent() {\n  test ! -e \"$1\"\n}\n"
                                   "absent /etc/arxcovo/shipping-credential-history.v1\n"))

    def test_rule_8_a_check_that_is_never_called_fails(self):
        self.assert_fails("8", "verify_pool is defined but never called",
                          self.add("S6-05", "verify_pool() {\n  true\n}\n"))
        # two unused checks that call each other, and a name that is only printed
        self.assert_fails("8", "first is defined but never called", self.add(
            "S6-05", "first() {\n  second\n}\nsecond() {\n  first\n}\n"))
        self.assert_fails("8", "verify_pool is defined but never called", self.add(
            "S6-05", "verify_pool() {\n  true\n}\necho 'pass verify_pool'\n# verify_pool\n"))
        self.assert_fails("8", "check is defined but never called",
                          self.add("S6-05", "python3 - <<'PY'\ndef check(x):\n    return x\nPY\n"))
        self.assert_fails("8", "write functions as NAME()", self.add("S6-05", "function f {\n  true\n}\nf\n"))
        self.assert_fails("8", "defined twice", self.add("S6-09", WORKLOAD))

    def test_rule_8_custody_and_timer_cards_check_for_live_workloads(self):
        for card in lint.WORKLOAD_CARDS:
            with self.subTest(card=card):
                self.assert_fails("8", card, self.swap(card, "\nrequire_no_workload\n", "\n"))
        self.assert_fails("8", "without calling", self.swap(
            "S6-09", "\nrequire_no_workload\n", "\nrequire_no_workload || true\n"))
        # a card not on the list is found by what it does
        self.assert_fails("8", "without calling", self.add("S6-07", "chown root:root /srv/test\n"))
        self.assert_fails("8", "without calling",
                          self.add("S6-07", "systemctl stop snapper-cleanup.timer\n"))
        # and the check must come first
        self.assert_fails("8", "before require_no_workload", self.add(
            "S6-09", "\nsystemctl stop snapper-cleanup.timer", before="\nrequire_no_workload\n"))

    def test_rule_9_measured_and_compared_fields_are_the_same(self):
        for card in ("S6-08", "S6-08-handover", "S6-05-reattach"):
            with self.subTest(card=card):
                self.assert_fails("9", card, self.swap(card, f"  {MEASURED[0]}\n", ""))
                self.assert_fails("9", card, self.swap(
                    card, f"  {MEASURED[0]}\n  {MEASURED[1]}\n", f"  {MEASURED[1]}\n  {MEASURED[0]}\n"))
        self.assert_fails("9", "EXPECTED_FIELDS", self.swap(
            "S6-08-handover", f"\n{MEASURED[1]}=@@", "\nother=@@"))
        self.assert_fails("9", "the measure_ functions differ", self.swap(
            "S6-08-handover", "stat -c %i /srv/mounts", "stat -c %u /srv/mounts"))
        self.assert_fails("9", "must call compare_all", self.swap(
            "S6-08-handover", "\ncompare_all\n", "\nmeasure_all\n"))
        self.assert_fails("9", "is no declared field", self.add(
            "S6-08", "measure_extra() {\n  true\n}\nmeasure_extra\n"))
        self.assert_fails("9", "is no measuring card", self.add(
            "S6-05", "measure_mounts() {\n  true\n}\nmeasure_mounts\n"))

    def test_rule_9_a_failing_command_inside_a_measure_function_counts(self):
        name, old = MEASURED[0], f"  stat -c %i /srv/{MEASURED[0]}\n"

        def cards(body):
            def change(cards):
                for card in ("S6-08", "S6-08-handover", "S6-05-reattach"):
                    self.swap(card, old, body)(cards)
            return change
        for body in ("  cat /srv/x\n  echo y\n", "  local v=$(cat /srv/x)\n  echo $v\n",
                     "  printf 'disk:%s' \"$(cat /srv/x)\"\n", "  v=$(cat /srv/x)\n  echo $v\n",
                     "  echo `cat /srv/x`\n"):
            self.assert_fails("9", f"measure_{name}: a failure of", cards(body))
        self.assert_clean(cards("  local v\n  v=$(cat /srv/x) || return\n  echo \"$v\"\n"))

    def test_rule_10_a_policy_field_never_comes_from_the_host(self):
        self.assert_fails("10", "policy field quotas is measured on the host", self.add(
            "S6-08", "measure_quotas() {\n  true\n}\nmeasure_quotas\n"))
        for value in ("$(cat /srv/quota)", '"$1"', "", "5"):
            self.assert_fails("10", "must be fixed text", self.swap(
                "S6-08", "POLICY_QUOTAS='@@QUOTAS@@'", f"POLICY_QUOTAS={value}"))
        # a placeholder that holds a measured value
        manifest = toy_manifest()
        manifest["placeholders"]["MEASURED_MOUNTS"]["cards"].append("S6-08")
        self.assert_fails("10", "is filled from MEASURED_MOUNTS", self.swap(
            "S6-08", "'@@QUOTAS@@'", "'@@MEASURED_MOUNTS@@'"), manifest=manifest)
        self.assert_fails("10", "the same in every card", self.swap("S6-10", "'@@QUOTAS@@'", "'other'"))
        self.assert_fails("10", "is no declared policy field", self.add("S6-08", "POLICY_NEW='x'\n"))
        manifest = toy_manifest()
        manifest["fields"] = [dict(f, group="acls") if f["group"] == "network_namespace" else f
                              for f in FIELDS]
        self.assert_fails("10", "no field is declared for the group network_namespace", manifest=manifest)

    def test_rule_11_deadlines_are_fixed_capped_and_checked_on_both_clocks(self):
        old = "PREPARATION_LIFETIME_SECONDS=7200"
        for value in ("14401", "28800", "$1", "$((2 * 3600))", "0"):  # the longest grant is 4 h
            self.assert_fails("11", "plain number of at most 14400", self.swap(
                "S6-07", old, f"PREPARATION_LIFETIME_SECONDS={value}"))
        short = schema.load_plan(encode(make_plan(expires_utc_epoch=NOW - 60 + 7199)))
        self.assert_fails("11", "plain number of at most 7199", plans=[short])
        # 8 h is only the cap for cards outside a grant and for later shapes
        clock = shared.framed("check_clock") + "check_clock a 1 1 1\nPREPARATION_LIFETIME_SECONDS="
        self.assert_clean(self.add("S6-05-reattach", clock + "28800\n"))
        self.assert_fails("11", "at most 28800", self.add("S6-05-reattach", clock + "28801\n"))
        self.assert_fails("11", "no fixed upper limit", self.add("S6-07", "MY_DEADLINE=5\n"))
        self.assert_fails("11", "without calling check_clock",
                          self.add("S6-05", "PREPARATION_LIFETIME_SECONDS=60\n"))

    def test_rule_12_no_card_signs_an_activation(self):
        for card in ("S6-05", "S6-10", "S6-10-close"):
            self.assert_fails("1/2/12", "may sign an activation", self.add(card, "arxd sign-activation\n"))
        self.assert_fails("12", "must not sign", self.add("S6-10-stop-recovery", "arxd sign-activation\n"))

    def test_rule_13_nothing_of_ours_starts_at_boot(self):
        for command in ("systemctl enable arxd.service", "systemctl enable --now srv-test.mount",
                        'systemctl enable "$unit"', "systemctl preset-all",
                        "ln -s /usr/lib/systemd/system/arxd.service "
                        "/etc/systemd/system/multi-user.target.wants/arxd.service"):
            self.assert_fails("13", "may be enabled", self.add("S6-10", command + "\n"))
        self.assert_clean(self.add("S6-05", "systemctl enable -- srv-test.mount "
                                   "'srv-arxcovo\\x2dguest\\x2dobserve-outer.mount'\n"))
        for card in lint.SERVICE_CARDS:
            self.assert_fails("13", "require_not_enabled", self.swap(
                card, "\nrequire_not_enabled arxd.service\n", "\nrequire_not_enabled other.service\n"))
        self.assert_fails("13", "require_not_enabled", self.add("S6-07", "systemctl start arxd.service\n"))

    def test_rule_14_the_disk_floor_drops_after_the_volumes_exist(self):
        self.assert_fails("14", "require_free_gib 100", self.swap(
            "S6-06", "\nrequire_free_gib 100\n", "\nrequire_free_gib 250\n"))
        self.assert_fails("14", "require_free_gib 250", self.swap(
            "S6-05", "\nrequire_free_gib 250\n", "\nrequire_free_gib 100\n"))
        self.assert_fails("14", "with the require_free_gib block", self.add(
            "S6-06", "[ \"$(df --output=avail /srv | tail -n 1)\" -gt 5 ]\n"))

    def test_rule_15_stop_and_recovery_cards_never_refuse_on_capacity(self):
        checks = ("grep MemAvailable /proc/meminfo || exit 1", "free -m", "ping -c 1 example.org",
                  "ip route get 192.0.2.1", "cat /sys/class/net/x/operstate",
                  "systemctl is-active network-online.target", "df /srv", "getent hosts example.org")
        for check in checks:
            with self.subTest(check=check):
                self.assert_fails("15", "only logged here", self.add("S6-10-close", check + "\n"))
        for card in lint.NEVER_REFUSE_ON_CAPACITY:
            self.assert_fails("15", card, self.add(card, "free -m\n"))
            self.assert_fails("15", card, self.swap(card, "\nlog_capacity\n", "\n"))

    def test_rule_16_the_cleanup_pattern_matches_every_card_name(self):
        saved = shared.CARD_TEMP
        self.addCleanup(setattr, shared, "CARD_TEMP", saved)
        # the old kind of pattern: digits and lower-case letters without a hyphen
        shared.CARD_TEMP = saved.replace("^arx-S6-[A-Za-z0-9-]{1,63}", "^arx-S6-[0-9]{2}")
        self.assertNotEqual(shared.CARD_TEMP, saved)
        for card in ("S6-08-handover", "S6-10-n1", "S6-14-restore-timer-prestage"):
            self.assert_fails("16", f"does not match {card}")
        shared.CARD_TEMP = saved
        self.assert_fails("16", "use card_temp", self.add("S6-07", "d=$(mktemp -d /run/arx-x.XXXXXX)\n"))
        self.assert_fails("16", "must call card_temp S6-06", self.swap(
            "S6-06", "\ncard_temp S6-06\n", "\ncard_temp S6-07\n"))
        self.assert_fails("8", "card_temp_clean is defined but never called", self.swap(
            "S6-06", "\ncard_temp_clean\n", "\n"))

    def test_rule_17_the_approval_text_is_the_generated_one(self):
        text = render.approval_overview()
        for changed in ("", text[:-1], text.replace("10 root cards", "9 root cards"),
                        text + "One more promise.\n"):
            self.assert_fails("17", "approvals.txt", approvals=changed)
        for shape in schema.SHAPES.values():
            self.assertIn(f"{shape.title}: {len(shape.cards)} cards", text)


class OwnTextCheckTests(LintCase):
    def test_a_real_plan_brings_its_own_directories_and_inputs(self):
        plan = schema.load_plan(encode(make_plan(inputs=[plan_input()])))
        named = self.add("S6-05", "cat /var/lib/arxcovo-session2-inputs/example-input.json\n")
        self.assert_clean(named, plans=[plan])
        self.assert_clean(self.add("S6-05", "cat /var/lib/arxcovo-session2-inputs/other.json\n"))
        self.assert_fails("1/2/12", "is not a plan input",
                          self.add("S6-05", "cat /var/lib/arxcovo-session2-inputs/other.json\n"),
                          plans=[plan])


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "cards").mkdir()
        for card in lint.ALL_CARDS:
            (self.root / "cards" / f"{card}.sh").write_bytes(toy_card(card).encode("ascii"))
        (self.root / "cardset.v1.json").write_text(json.dumps(toy_manifest()))
        (self.root / "approvals.txt").write_bytes(render.approval_overview().encode("ascii"))

    def main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = lint.main([str(arg) for arg in argv])
        return code, out.getvalue() + err.getvalue()

    def test_pass_and_refusals(self):
        self.assertEqual(self.main(self.root), (0, f"pass cards={len(lint.ALL_CARDS)}\n{lint.REVIEW_NOTE}\n"))
        with open(self.root / "cards" / "S6-07.sh", "ab") as handle:
            handle.write(b"cat /home/owner/x\n")
        code, text = self.main(self.root)
        self.assertEqual(code, 1)
        self.assertRegex(text, r"^refuse rule 1/2/12: S6-07: line \d+ names /home/owner/x")
        (self.root / "cards" / "notes.txt").write_text("x")
        self.assertEqual(self.main(self.root)[0], 1)
        self.assertEqual(self.main(self.root / "missing")[0], 1)

    def test_duplicate_manifest_keys_refuse(self):
        text = (self.root / "cardset.v1.json").read_text()
        (self.root / "cardset.v1.json").write_text(text[:-1] + ', "relations": []}')
        code, text = self.main(self.root)
        self.assertEqual((code, "duplicate key" in text), (1, True))

    def test_printed_texts_are_the_checked_ones(self):
        self.assertEqual(self.main("--print-approvals"), (0, render.approval_overview()))
        for name in shared.SHARED_BLOCKS:
            self.assertEqual(self.main("--print-block", name), (0, shared.framed(name)))

    def test_it_runs_isolated(self):
        with tempfile.TemporaryDirectory() as elsewhere:
            proc = subprocess.run([sys.executable, "-I", "-B", lint.__file__, str(self.root)],
                                  capture_output=True, text=True, timeout=60, cwd=elsewhere)
        self.assertEqual((proc.returncode, proc.stdout), (0, f"pass cards={len(lint.ALL_CARDS)}\n{lint.REVIEW_NOTE}\n"),
                         proc.stderr)


# ---- the shared blocks, run for real ----

FRAME = runner.output_frame("S6-05", "S6-05.0123456789abcdef.log", 0, "complete", 9,
                            b"pass one\n").decode("ascii")


class RequireAllTests(unittest.TestCase):
    """Rule 6: forged, empty, cut-off, framed and reordered input all refuse."""

    @classmethod
    def setUpClass(cls):
        space = {}
        exec(compile(shared.REQUIRE_ALL, "require_all", "exec"), space)
        cls.require_all = staticmethod(space["require_all"])

    def test_only_the_exact_text_passes(self):
        good = "pass one\npass two\npass three\n"
        names = ["one", "two", "three"]
        self.assertIsNone(self.require_all(good, names))
        cases = {
            "empty": "", "blank": "\n", "cut in the last line": good[:-1], "cut to one line": "pass one\n",
            "cut inside a name": good[:-4], "reordered": "pass two\npass one\npass three\n",
            "repeated": good + "pass three\n", "repeated instead of missing": "pass one\npass one\npass three\n",
            "a refusal": good.replace("pass two", "refuse two"), "a refusal after": good + "refuse four\n",
            "an unknown line": good + "all good\n", "a leading line": "note\n" + good,
            "an unknown verdict": good.replace("pass two", "unknown two"),
            "framed": FRAME, "framed after": good + FRAME, "framed before": FRAME + good,
            "stuffed": "\\" + good, "indented": good.replace("pass two", " pass two"),
            "carriage returns": good.replace("\n", "\r\n"), "a name with more": good.replace("two", "two x"),
            "a null byte": good + "\0", "forged summary": "pass one two three\n",
        }
        for name, text in cases.items():
            with self.subTest(case=name):
                with self.assertRaisesRegex(SystemExit, "refuse require_all:text"):
                    self.require_all(text, names)
        for cut in range(len(good)):
            with self.assertRaises(SystemExit):
                self.require_all(good[:cut], names)

    def test_an_empty_or_repeated_name_list_never_passes(self):
        for text, names in (("", []), ("", iter(())), ("pass a\npass a\n", ["a", "a"])):
            with self.assertRaisesRegex(SystemExit, "refuse require_all:list"):
                self.require_all(text, names)


def bash(script, *args, timeout=60):
    return subprocess.run([BASH, "-c", script, "bash", *args], capture_output=True, text=True,
                          timeout=timeout)


@unittest.skipIf(BASH is None, "no working bash")
class MeasuredFieldTests(unittest.TestCase):
    """Rule 9: compare_all refuses anything but the text measure_all printed."""

    def compare(self, expected, fields=("alpha", "beta"), beta="echo 2"):
        script = ("set -euo pipefail\nMEASURED_FIELDS=(" + " ".join(fields) + ")\n"
                  "measure_alpha() { echo 1; }\nmeasure_beta() { " + beta + "; }\n"
                  + shared.MEASURED_FIELDS + f"EXPECTED_FIELDS='{expected}'\ncompare_all\necho reached\n")
        proc = bash(script)
        return proc.returncode, proc.stdout

    def test_the_same_values_pass(self):
        self.assertEqual(self.compare("alpha=1\nbeta=2"), (0, "pass compare_all fields=2\nreached\n"))

    def test_forged_empty_cut_framed_or_reordered_values_refuse(self):
        for expected in ("", "alpha=1", "alpha=1\nbeta=", "beta=2\nalpha=1", "alpha=1\nbeta=3",
                         "alpha=1\nbeta=2\ngamma=3", "alpha=1\nbeta=2\nbeta=2", " alpha=1\nbeta=2",
                         "alpha=?\nbeta=*", FRAME, "alpha=1\nbeta=2\n" + FRAME):
            with self.subTest(expected=expected):
                rc, out = self.compare(expected)
                self.assertEqual(rc, 70)
                self.assertNotIn("reached", out)

    def test_only_the_form_the_lint_asks_for_notices_a_failure(self):
        for beta, noticed in (("cat /nonexistent; echo 2", False), ("set -e; false; echo 2", False),
                              ("local v; v=$(cat /nonexistent) || return; echo 2", True)):
            rc, _ = self.compare("alpha=1\nbeta=2", beta=beta)
            self.assertEqual(rc, 70 if noticed else 0, beta)

    def test_an_empty_list_a_failed_or_an_odd_measurement_refuses(self):
        for kwargs in ({"fields": ()}, {"beta": "return 1"}, {"beta": "true"}, {"beta": "echo 'a b'"},
                       {"beta": "printf '2\\nalpha=1'"}):
            rc, out = self.compare("alpha=1\nbeta=2", **kwargs)
            self.assertEqual(rc, 70, out)
            self.assertNotIn("reached", out)


@unittest.skipUnless(LINUX and os.path.exists("/usr/bin/python3"), "needs Linux and /usr/bin/python3")
class TakeOwnerFileTests(unittest.TestCase):
    """Rule 3. The test user stands in for root and for the owner login."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="s2take"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.owner, self.custody = self.root / "owner", self.root / "custody"
        for folder in (self.owner, self.custody):
            folder.mkdir()
            os.chmod(folder, 0o700)
        self.src, self.dest = self.owner / "value.json", self.custody / "value.json"
        self.data = b"pass one\npass two\n"
        self.src.write_bytes(self.data)

    def take(self, src=None, dest=None, limit="4096", want=None, mode="0400"):
        script = "set -euo pipefail\n" + shared.TAKE_OWNER_FILE + 'take_owner_file "$@"\necho reached\n'
        started = time.monotonic()
        proc = bash(script, str(src or self.src), str(dest or self.dest), limit,
                    want or hashlib.sha256(self.data).hexdigest(), mode)
        self.assertLess(time.monotonic() - started, 20)
        return proc

    def assert_refused(self, why, **kwargs):
        proc = self.take(**kwargs)
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn("reached", proc.stdout)
        self.assertIn(f"refuse take_owner_file:{why}", proc.stderr)
        self.assertEqual(list(self.custody.iterdir()), [], "a refused copy was left behind")

    def test_a_good_file_becomes_a_private_checked_copy(self):
        proc = self.take()
        self.assertEqual((proc.returncode, proc.stdout), (0, "reached\n"), proc.stderr)
        self.assertEqual(self.dest.read_bytes(), self.data)
        self.assertEqual((self.dest.stat().st_mode & 0o7777, self.dest.stat().st_nlink), (0o400, 1))
        self.src.write_bytes(b"changed afterwards\n")
        self.assertEqual(self.dest.read_bytes(), self.data)

    def test_forged_empty_cut_framed_or_reordered_content_refuses(self):
        want = hashlib.sha256(self.data).hexdigest()
        for data in (b"forged\n", self.data[:-1], b"pass two\npass one\n", FRAME.encode(),
                     self.data + FRAME.encode()):
            self.src.write_bytes(data)
            self.assert_refused("digest", want=want)
        self.src.write_bytes(b"")
        self.assert_refused("custody", want=hashlib.sha256(b"").hexdigest())

    def test_links_pipes_directories_and_large_files_refuse(self):
        real = self.owner / "real"
        self.src.rename(real)
        self.src.symlink_to(real)
        self.assert_refused("OSError")
        self.src.unlink()
        os.link(real, self.src)
        self.assert_refused("custody")
        self.src.unlink()
        os.mkfifo(self.src)  # a blocking open would hang here
        self.assert_refused("custody")
        self.src.unlink()
        self.src.mkdir()
        self.assert_refused("custody")
        (self.root / "linked").symlink_to(self.owner)
        self.assert_refused("", src=self.root / "linked" / "real")
        (self.owner / "single").write_bytes(self.data)
        self.assert_refused("custody", src=self.owner / "single", limit=str(len(self.data) - 1))
        self.assertEqual(self.take(src=self.owner / "single", limit=str(len(self.data))).returncode, 0)

    def test_bad_arguments_and_destinations_refuse(self):
        self.assert_refused("path", src=f"{self.owner}/../owner/value.json")
        self.assert_refused("path", src="relative")
        self.assert_refused("ValueError", limit="many")
        self.assert_refused("FileNotFoundError", src=self.owner / "missing")
        os.chmod(self.custody, 0o770)
        self.assert_refused("destination")
        os.chmod(self.custody, 0o700)
        self.dest.write_bytes(b"already here\n")
        proc = self.take()
        self.assertIn("refuse take_owner_file:FileExistsError", proc.stderr)
        self.assertEqual(self.dest.read_bytes(), b"already here\n")


class DetachTestVolumeTests(unittest.TestCase):
    """The block that takes the test directory back, with a made-up mount table and
    fake system calls. No test mounts anything: the kernel's own part, above all that
    the exclusive open sees a hidden copy, is unverified on real hardware."""

    ARGS = ("/dev/loop41", "7:41", "0a0b0c0d-0000-4000-8000-0000000000aa", "501", "500",
            "claims=12:0:2001:2770", "lost+found=11:0:0:700")
    HOST = ("22 1 0:21 / / rw,relatime shared:1 - btrfs /dev/example rw",
            "23 22 0:5 / /proc rw - proc proc rw")
    VOLUME = "500 22 7:41 / /srv/test rw,nosuid shared:9 - ext4 /dev/loop41 rw,grpquota"
    VIEW = "501 22 7:41 / /srv/quota-view ro,nosuid shared:9 - ext4 /dev/loop41 rw,grpquota"

    def setUp(self):
        source = shared.DETACH_TEST_VOLUME.split("-B -c '\n", 1)[1].rsplit("' \"$@\"", 1)[0]
        self.assertNotIn("'", source)
        self.block = {"__name__": "block"}
        with mock.patch.dict(sys.modules, {"fcntl": sys.modules.get("fcntl") or types.ModuleType("fcntl")}):
            exec(compile(source, "detach_test_volume", "exec"), self.block)
        self.rows = [*self.HOST, self.VOLUME, self.VIEW]
        self.steps, self.codes, self.copies = [], {}, []
        self.attached, self.wrong, self.after_umount = True, [], lambda path: None
        self.links = {"/proc/self/ns/mnt": "mnt:[1]", "/proc/1/ns/mnt": "mnt:[1]"}
        self.block.update(
            open=lambda path, mode: io.BytesIO("".join(row + "\n" for row in self.rows).encode()),
            call=self.call, root_only=lambda path, forbidden: path not in self.codes,
            check_device=lambda *args: self.steps.append("device"),
            released=lambda loop: self.steps.append("released") or not self.copies,
            holders=lambda device: self.steps.append("holders"),
            audit=lambda top, expected: self.steps.append("audit") or self.wrong)

    def call(self, name, *args):
        path = next((a.decode() for a in args if isinstance(a, bytes)), "")
        self.steps.append(f"{name} {path}".strip())
        code = self.codes.get(f"{name} {path}".strip(), 0)
        if name == "umount2":
            self.assertEqual(args[1:], (8,), "only UMOUNT_NOFOLLOW: never force, never detach")
            tops = [row for row in self.rows if row.split()[4] == path]
            if not code and tops:
                self.rows.remove(tops[-1])
                self.after_umount(path)
        return code

    def run_block(self, *args):
        out = io.StringIO()
        real = self.block["os"]
        with mock.patch.object(real, "readlink", self.links.__getitem__), \
                mock.patch.object(real.path, "exists", lambda path: self.attached), \
                mock.patch.object(real, "mkdir"), mock.patch.object(real, "rmdir"), \
                contextlib.redirect_stdout(out):
            try:
                self.block["main"](list(args or self.ARGS))
            except SystemExit as exc:
                return out.getvalue() + str(exc)
        return out.getvalue().strip()

    def assert_refuses(self, why, *args):
        text = self.run_block(*args)
        self.assertIn(f"refuse detach_test_volume:{why}", text)
        self.assertNotIn("pass", text)

    UMOUNTS = ["umount2 /srv/quota-view", "umount2 /srv/test"]
    AUDITED = ["unshare", "mount /", "mount /dev/loop41", "audit",
               "umount2 /run/arxcovo-take-back/volume", "released"]

    def test_the_view_goes_first_and_the_audit_is_private(self):
        self.assertEqual(self.run_block(), "pass detach_test_volume volume=detached audit=clean")
        self.assertEqual(self.steps, ["device", *self.UMOUNTS, "released", *self.AUDITED])
        self.assertEqual(self.rows, list(self.HOST))

    def test_it_runs_again_from_each_state_it_leaves(self):
        for rows, umounts in (([self.VOLUME], self.UMOUNTS[1:]), ([self.VIEW], self.UMOUNTS[:1]), ([], [])):
            self.rows, self.steps = [*self.HOST, *rows], []
            self.assertIn("audit=clean", self.run_block())
            self.assertEqual(self.steps, ["device", *umounts, "released", *self.AUDITED])
        self.attached, self.steps = False, []  # after a reboot
        self.assertEqual(self.run_block(), "pass detach_test_volume volume=not_attached audit=none")
        self.assertEqual(self.steps, [])

    def test_a_busy_volume_is_a_hold_and_nothing_is_forced(self):
        for index, path in enumerate(("/srv/quota-view", "/srv/test")):
            self.setUp()
            self.codes["umount2 " + path] = errno.EBUSY
            self.assert_refuses(f"busy:{path} is still in use; nothing was forced")
            self.assertEqual(self.steps, ["device", *self.UMOUNTS[:index + 1], "holders"])
        self.setUp()
        self.codes["umount2 /srv/test"] = errno.EPERM
        self.assert_refuses("umount:/srv/test:EPERM")

    def test_a_hidden_copy_in_another_namespace_is_a_hold(self):
        self.copies.append("a private copy")  # both unmounts worked, the device stays claimed
        self.assert_refuses("still_in_use")
        self.assertEqual(self.steps[-2:], ["released", "holders"])
        self.assertNotIn("unshare", self.steps)

    def test_stacked_nested_and_foreign_mounts_refuse_before_anything_changes(self):
        fuse = "- fuse.example example rw,user_id=1234"
        for row in (f"600 500 0:77 / /srv/test rw {fuse}", f"600 500 0:77 / /srv/test/claims rw {fuse}",
                    f"600 501 0:77 / /srv/quota-view/x rw {fuse}",
                    f"600 500 0:77 / /srv/test/a\rb\x0b7:41 rw {fuse}",
                    f"600 500 0:77 / /srv/test/a\\040b rw {fuse}",
                    "600 22 7:41 / /mnt rw - ext4 /dev/loop41 rw", self.VOLUME):
            with self.subTest(row=row):
                self.setUp()
                self.rows.append(row)
                self.assert_refuses("mounts:unexpected mount")
                self.assertEqual(self.steps, [])
        self.setUp()
        self.rows.append(f"600 22 0:77 / /srv/test-assets rw {fuse}")
        self.assertIn("audit=clean", self.run_block())

    def test_a_wrong_mount_id_device_type_or_root_refuses(self):
        for old, new in (("500 22", "499 22"), ("7:41", "7:42"), ("- ext4", "- btrfs"), ("7:41 / ", "7:41 /x ")):
            self.setUp()
            self.rows[2] = self.VOLUME.replace(old, new)
            self.assert_refuses("mounts:unexpected mount")
            self.assertEqual(self.steps, [])

    def test_a_mount_slipped_in_between_is_found_afterwards(self):
        def slip(path):
            if path == "/srv/quota-view":  # now the next unmount takes this one off instead
                self.rows.append("600 500 0:77 / /srv/test rw - fuse.example example rw")
        self.after_umount = slip
        self.assert_refuses("mounted_again")
        self.assertIn(self.VOLUME, self.rows)
        self.assertNotIn("unshare", self.steps)

    def test_other_refusals(self):
        self.links["/proc/self/ns/mnt"] = "mnt:[2]"
        self.assert_refuses("not_the_host_namespace")
        for path, why in (("/srv", "parent"), ("/srv/test", "mount_point"),
                          ("/run/arxcovo-take-back", "audit_directory"), ("unshare", "namespace"),
                          ("mount /", "namespace"), ("mount /dev/loop41", "audit_mount"),
                          ("umount2 /run/arxcovo-take-back/volume", "audit_umount")):
            self.setUp()
            self.codes[path] = errno.EINVAL
            self.assert_refuses(why)
        self.setUp()
        for args in ((), self.ARGS[:5], ("/dev/sda", *self.ARGS[1:]), ("/dev/loop41/../x", *self.ARGS[1:]),
                     (*self.ARGS, "claims=1:0:0:700"), (*self.ARGS[:5], "../x=1:0:0:700"),
                     (*self.ARGS[:5], "claims=1:0:0")):
            self.assert_refuses("usage", *(args or ("",)))
        self.assertEqual(self.steps, [])

    def test_findings_are_reported_after_the_volume_is_detached(self):
        self.wrong = ["planted 'x\\npass y'", "claims: not empty"]
        text = self.run_block()
        self.assertEqual(text.splitlines()[:2], ["log detach_test_volume:found " + w for w in self.wrong])
        self.assertIn("refuse detach_test_volume:audit:2 findings; the volume is detached", text)
        self.assertEqual(self.steps[-2:], self.AUDITED[-2:])
        self.assertEqual(self.rows, list(self.HOST))

    def test_the_exclusive_open_is_retried_and_other_errors_are_not_a_pass(self):
        fresh = {"__name__": "block", "fcntl": None}
        source = shared.DETACH_TEST_VOLUME.split("-B -c '\n", 1)[1].rsplit("' \"$@\"", 1)[0]
        with mock.patch.dict(sys.modules, {"fcntl": types.ModuleType("fcntl")}):
            exec(compile(source, "detach_test_volume", "exec"), fresh)
        flags = types.SimpleNamespace(O_RDONLY=0, O_EXCL=1, O_NOFOLLOW=2, O_CLOEXEC=4)
        opened = []

        def fake(results, clock):
            def open_(path, how):
                opened.append(how)
                result = results.pop(0) if len(results) > 1 else results[0]
                if result:
                    raise OSError(result, "x")
                return 9
            flags.open, flags.close = open_, lambda fd: None
            fresh.update(os=flags, time=types.SimpleNamespace(monotonic=lambda: clock.pop(0), sleep=lambda s: None))
            return fresh["released"]("/dev/loop41")
        self.assertTrue(fake([0], [0]))
        self.assertTrue(fake([errno.EBUSY, errno.EBUSY, 0], [0, 1, 2]))
        self.assertFalse(fake([errno.EBUSY], [0, 1, 10]))
        with self.assertRaises(OSError):
            fake([errno.ENXIO], [0])
        self.assertEqual(set(opened), {7}, "each open is exclusive")

    @unittest.skipUnless(LINUX, "needs directory descriptors")
    def test_the_audit_on_real_directories(self):
        source = shared.DETACH_TEST_VOLUME.split("-B -c '\n", 1)[1].rsplit("' \"$@\"", 1)[0]
        space = {"__name__": "block"}
        exec(compile(source, "detach_test_volume", "exec"), space)
        extras = {}
        space["extras"] = lambda fd: extras.get(os.path.basename(os.readlink(f"/proc/self/fd/{fd}")), [])

        def audit(change=None):
            with tempfile.TemporaryDirectory() as root:
                top = Path(root) / "top"
                top.mkdir()
                expected = {}
                for name in ("claims", "probe"):
                    (top / name).mkdir()
                    os.chmod(top / name, 0o2770)
                    st = os.lstat(top / name)
                    expected[name] = f"{st.st_ino}:{st.st_uid}:{st.st_gid}:2770"
                space["ROOT_INODE"] = os.lstat(top).st_ino
                if change:
                    change(top)
                with mock.patch.object(os, "fchown") as chown:
                    wrong = space["audit"](str(top), expected)
                self.assertEqual(chown.call_args.args[1:], (0, 0))
                self.assertEqual(top.stat().st_mode & 0o7777, 0o700)
                return sorted(wrong)

        self.assertEqual(audit(), [])
        self.assertEqual(audit(lambda top: (top / "claims" / "x").write_text("")), ["claims: not empty"])
        self.assertEqual(audit(lambda top: (top / "claims").rmdir()), ["claims: missing"])

        def replaced(make):
            def change(top):
                (top / "claims").rename(top / "moved")
                make(top / "claims")
            return change
        for make in (lambda p: p.symlink_to("/etc"), os.mkfifo, lambda p: p.write_text("x")):
            self.assertEqual(audit(replaced(make)), ["claims: not a directory", "planted 'moved'"])
        self.assertRegex(audit(replaced(Path.mkdir))[0], r"^claims: is \d+:\d+:\d+:\d+, not \d+:")
        self.assertRegex(audit(lambda top: os.chmod(top / "probe", 0o777))[0], "^probe: is .*:777, not .*:2770$")
        # a planted name cannot forge a line or flood the log
        self.assertEqual(audit(lambda top: (top / "a\npass b\x1b[2K").symlink_to("/dev/zero")),
                         ["planted 'a\\npass b\\x1b[2K'"])
        many = audit(lambda top: [(top / f"n{i}").touch() for i in range(1200)])
        self.assertEqual((len(many), many[-1]), (21, "planted 1000 names or more"))
        extras.update(top=["attribute 'system.posix_acl_default'"], probe=["flags 0x10"])
        self.assertEqual(audit(), ["probe: flags 0x10", "top: attribute 'system.posix_acl_default'"])

    @unittest.skipUnless(LINUX, "needs extended attributes")
    def test_attributes_and_flags_that_chmod_leaves_are_found(self):
        source = shared.DETACH_TEST_VOLUME.split("-B -c '\n", 1)[1].rsplit("' \"$@\"", 1)[0]
        space = {"__name__": "block"}
        exec(compile(source, "detach_test_volume", "exec"), space)

        def ioctl(flags):
            def fill(fd, request, buffer):
                self.assertEqual(request, 0x80086601)
                buffer[:4] = flags.to_bytes(4, "little")
            return types.SimpleNamespace(ioctl=fill)
        with mock.patch.object(os, "listxattr", return_value=["user.x\n"]):
            space["fcntl"] = ioctl(0x81010)
            self.assertEqual(space["extras"](0), ["attribute 'user.x\\n'", "flags 0x10"])
        with mock.patch.object(os, "listxattr", return_value=[]):
            space["fcntl"] = ioctl(0x80000)
            self.assertEqual(space["extras"](0), [])

    @unittest.skipUnless(LINUX and os.path.exists("/usr/bin/python3"), "needs Linux and /usr/bin/python3")
    def test_the_block_runs_from_bash_and_stops_the_card(self):
        def run(*args):
            script = "set -euo pipefail\n" + shared.DETACH_TEST_VOLUME + 'detach_test_volume "$@"\necho reached\n'
            return bash(script, *args)
        for args, why in (((), "usage"), (self.ARGS, "")):  # without root the second one stops as well
            proc = run(*args)
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, "")
            self.assertRegex(proc.stderr, rf"^refuse detach_test_volume:{why}[^\n]*\n$")


@unittest.skipUnless(LINUX, "needs Linux /proc and GNU coreutils")
class HostBlockTests(unittest.TestCase):
    def call(self, block, command, stubs=""):
        proc = bash("set -euo pipefail\n" + stubs + shared.SHARED_BLOCKS[block] + command + "\necho reached\n")
        return proc.returncode, proc.stdout

    def test_check_clock(self):
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        now, up = int(time.time()), runner.PosixOps().boottime()
        good = f"check_clock {boot} {now - 30} {max(1, up - 30)} 3600"
        self.assertEqual(self.call("check_clock", good), (0, "pass check_clock\nreached\n"))
        for why, command in (
                ("boot", good.replace(boot, "0a0b0c0d-0000-4000-8000-0000000000ff")),
                ("boot", good.replace(boot, "''")),
                ("before_issue", f"check_clock {boot} {now + 600} {max(1, up - 30)} 3600"),
                ("before_issue", f"check_clock {boot} {now - 30} {up + 600} 3600"),
                ("deadline", f"check_clock {boot} {now - 7200} {max(1, up - 30)} 3600"),
                # the wall clock looks fresh, the time since boot does not
                ("deadline", f"check_clock {boot} {now} {max(1, up - 20)} 5"),
                ("usage", f"check_clock {boot} {now - 30} {max(1, up - 30)} ''"),
                ("usage", f"check_clock {boot} 'now[$(echo x)]' {max(1, up - 30)} 3600")):
            with self.subTest(command=command):
                self.assertEqual(self.call("check_clock", command), (70, f"refuse check_clock:{why}\n"))

    def test_require_not_enabled(self):
        for state, passes in (("disabled", True), ("static", True), ("enabled", False),
                              ("enabled-runtime", False), ("masked", False), ("", False)):
            stubs = f"systemctl() {{ echo '{state}'; }}\n"
            rc, out = self.call("require_not_enabled", "require_not_enabled arxd.service", stubs)
            self.assertEqual((rc == 0, "reached" in out), (passes, passes), state)
        self.assertEqual(self.call("require_not_enabled", "require_not_enabled")[0], 70)
        self.assertEqual(self.call("require_not_enabled", "require_not_enabled arxd.service",
                                   "systemctl() { return 1; }\n")[0], 70)

    def test_require_free_gib(self):
        for free, passes in ((str(100 << 30), True), (str((100 << 30) - 1), False), ("", False), ("x", False)):
            stubs = f"df() {{ printf 'Avail\\n{free}\\n'; }}\n"
            rc, _ = self.call("require_free_gib", "require_free_gib 100", stubs)
            self.assertEqual(rc, 0 if passes else 70, free)

    def test_log_capacity_never_refuses(self):
        for stubs in ("", "grep() { return 2; }\ndf() { return 1; }\ncat() { return 1; }\n"
                      "sed() { return 1; }\n", "PATH=/nonexistent\n"):
            rc, out = self.call("log_capacity", "log_capacity", stubs)
            self.assertEqual((rc, out.endswith("reached\n")), (0, True), out)

    def test_card_temp_makes_and_removes_only_its_own_directory(self):
        with tempfile.TemporaryDirectory() as root:
            block = shared.CARD_TEMP.replace("/run/", f"{root}/")
            for card in lint.ALL_CARDS:
                proc = bash("set -euo pipefail\n" + block + f"card_temp {card}\ntouch \"$card_temp_dir/x\"\n"
                            "card_temp_clean\necho reached\n")
                self.assertEqual((proc.returncode, proc.stdout), (0, "reached\n"), proc.stderr)
                self.assertEqual(os.listdir(root), [])
            proc = bash("set -euo pipefail\n" + block + "card_temp S6-05\nmv \"$card_temp_dir\" "
                        f"{root}/moved\nmkdir \"$card_temp_dir\"\ncard_temp_clean\n")
            self.assertEqual(proc.returncode, 74, "a replaced directory was removed")
            self.assertNotEqual(bash("set -euo pipefail\n" + block + "card_temp ../x\n").returncode, 0)


if __name__ == "__main__":
    unittest.main()
