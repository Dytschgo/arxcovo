"""Plan schema, plan shapes, sudoers literal and card check tests (offline, any OS)."""

import copy
import hashlib
import json
import unittest

import plan_schema as schema
import shared_blocks as shared

NOW = 1_800_000_000
BOOT_ID = "0a0b0c0d-0000-4000-8000-00000000000e"
G1 = tuple(card.id for card in schema.SHAPES["G1"].cards)
G2 = tuple(card.id for card in schema.SHAPES["G2"].cards)
CARD_IDS = G1
BOOTTIME = 5_000  # the monotonic clock at NOW

REVIEW_TEMPLATE = (
    "#!/usr/bin/bash\n"
    "set -euo pipefail; umask 077; export LC_ALL=C PATH=/usr/bin\n"
    "CARD_NONCE_HEX=\n"
    "CURRENT_BOOT_UUID=\n"
    "ISSUED_UTC_SECONDS=\n"
    'if [ "${{1-}}" = --check ]; then echo "pass {card}"; exit 0; fi\n'
    'echo "run {card}"\n'
)


def review_bytes(card_id):
    deadline = "PREPARATION_LIFETIME_SECONDS=60\n" if card_id == "S6-10" else ""
    return (REVIEW_TEMPLATE.format(card=card_id) + deadline).encode("ascii")


def issue(review, nonce, issued_at=NOW, boot_id=BOOT_ID):
    for name, value in (("CARD_NONCE_HEX", nonce), ("CURRENT_BOOT_UUID", boot_id),
                        ("ISSUED_UTC_SECONDS", issued_at)):
        review = review.replace(f"\n{name}=\n".encode(), f"\n{name}={value}\n".encode(), 1)
    return review


def nonce(n):
    return f"{n:064x}"


def continuation(completed, prior=G1):
    return {"prior_plan_sha256": "e1" * 32, "prior_audit_sha256": "e2" * 32,
            "prior_plan_cards": list(prior), "completed_cards": list(completed)}


def plan_input(name="example-input.json", size=7, large=False):
    return {"name": name, "sha256": "c3" * 32, "bytes": size, "large": large}


def make_plan(card_ids=None, paths=None, shape="G1", **overrides):
    if card_ids is None:
        card_ids = [card.id for card in schema.SHAPES[shape].cards]
    plan = {
        "schema": schema.PLAN_SCHEMA,
        "shape": shape,
        "boot_id": BOOT_ID,
        "issued_utc_epoch": NOW - 60,
        "expires_utc_epoch": NOW - 60 + 4 * 3600,
        "issued_boottime_s": BOOTTIME - 60,
        "owner_login": "owner",
        "owner_uid": 1234,
        "owner_gid": 1234,
        "sudo_host": "example-host",
        "machine_id_sha256": "ab" * 32,
        "bundle_dir": "/home/owner/step6/bundle",
        "issued_dir": "/home/owner/step6/issued",
        "reviewed_evidence_sha256": "f4" * 32,
        "inputs": [],
        "paths": dict(paths or schema.PRODUCTION_PATHS),
        "cards": [{
            "id": card_id,
            "review_sha256": hashlib.sha256(review_bytes(card_id)).hexdigest(),
            "max_runtime_seconds": 600,
        } for card_id in card_ids],
    }
    plan.update(overrides)
    return plan


def encode(plan):
    return json.dumps(plan, sort_keys=True).encode("ascii")


def known_rules():
    """Rules a desktop package may bring, as `sudo -l -U` prints them, and what is behind them."""
    display, dns = "/usr/bin/example-display", "/usr/bin/example-dns"
    return {"lines": [
        f"    (root) NOPASSWD: {display} ^/dev/usb/hiddev[0-9]+$, {display} "
        f"^/dev/usb/hiddev[0-9]+ [+-]?[0-9]{{1,5}}$, {display} --detect /dev/usb/hiddev*",
        f"    (root) !{display} *..*",
        f"    (ALL) NOPASSWD: {dns} ^(DHCP|Custom [0-9., ]+)$",
        "    (root : root) NOPASSWD: /usr/bin/timedatectl set-timezone *",
    ], "files": [
        {"name": display, "path": display, "sha256": "d1" * 32},
        {"name": dns, "path": "/usr/share/example/bin/dns", "sha256": "d2" * 32},
        {"name": "/usr/share/example/lib/net.sh", "path": "/usr/share/example/lib/net.sh",
         "sha256": "d3" * 32},
        {"name": "/usr/bin/timedatectl", "path": "/usr/bin/timedatectl", "sha256": "d4" * 32},
    ]}


class KnownRulesTests(unittest.TestCase):
    def load(self, known):
        return schema.load_plan(encode(make_plan(known_sudo_rules=known)))

    def allow(self, command, name="/usr/bin/x", path=None):
        known = known_rules()
        known["lines"].append(f"    (root) {command}")
        known["files"].append({"name": name, "path": path or name, "sha256": "d5" * 32})
        return known

    def test_the_lines_and_files_are_kept_word_for_word_and_in_order(self):
        known = known_rules()
        plan = self.load(known)
        self.assertEqual(plan.known_rules, tuple(known["lines"]))
        self.assertEqual(plan.known_files, tuple(tuple(f.values()) for f in known["files"]))
        plan = schema.load_plan(encode(make_plan()))
        self.assertEqual((plan.known_rules, plan.known_files), ((), ()))
        for fine in ("NOPASSWD: /usr/bin/x", 'NOPASSWD: /usr/bin/x ""', "NOPASSWD: /usr/bin/x a\\, /bin/sh",
                     "NOSETENV: NOPASSWD: /usr/bin/x ^a, /usr/bin/bash$", "NOPASSWD: /usr/bin/x, !/usr/bin/bash"):
            self.load(self.allow(fine))

    def test_what_a_known_rule_may_never_allow(self):
        for never in ("NOPASSWD: ALL", "NOPASSWD: /usr/bin/x, ALL", "NOPASSWD: /usr/bin/*", "NOPASSWD: /usr/bin/",
                      "NOPASSWD: ^/usr/bin/.*$", "NOPASSWD: sudoedit /etc/hosts", "NOPASSWD: /usr/bin/bash",
                      "NOPASSWD: /usr/bin/x ^a$, /usr/bin/bash", "NOPASSWD: /usr/bin/x a, /usr/bin/bash",
                      "SETENV: NOPASSWD: /usr/bin/x", "NOPASSWD: /usr/bin/x, SETENV: /usr/bin/x b",
                      "CWD=* NOPASSWD: /usr/bin/x", "NOPASSWD: /usr/bin/x ^a", "NOPASSWD: /usr/bin/x, ",
                      "/usr/bin/x", "NOPASSWD: /usr/bin/x @@STATE_DIR@@", "NOPASSWD: /usr/bin/x\nKNOWN_RULES",
                      "NOPASSWD: /usr/bin/x \u00e9"):
            with self.subTest(rule=never), self.assertRaises(schema.PlanError):
                self.load(self.allow(never))
        names = ("sh", "bash", "rbash", "dash", "zsh", "fish", "busybox", "env", "sudo", "su", "python3",
                 "python3.13", "perl", "ruby", "lua5.4", "node", "php", "awk", "gawk", "doas", "pkexec",
                 "runuser", "nsenter", "chroot", "systemd-run", "find", "xargs", "ash", "mksh", "toybox",
                 "pypy3", "luajit", "deno", "bun")
        for name in ("example-dns", "example-set-browser-policy", "findmnt", "locale-find"):
            self.load(self.allow(f"NOPASSWD: /usr/bin/{name}", f"/usr/bin/{name}"))
        for path in (*(f"/usr/bin/{name}" for name in names), schema.PRODUCTION_PATHS["runner_path"],
                     "/usr/local/libexec/arxcovo/arxd"):
            for name, target in ((path, path), ("/usr/bin/x", path), (path, "/usr/bin/x")):
                with self.subTest(name=name, path=target), self.assertRaises(schema.PlanError):
                    self.load(self.allow(f"NOPASSWD: {name}", name, target))
        for line in ("    Defaults!/usr/bin/x !authenticate", "    !authenticate", "(root) NOPASSWD: /usr/bin/x"):
            with self.subTest(line=line), self.assertRaises(schema.PlanError):
                self.load(dict(known_rules(), lines=[line]))

    def test_a_malformed_table_refuses(self):
        good = known_rules()
        first = good["files"][0]
        for bad in (None, [], {}, dict(good, lines=[]), dict(good, lines="x"), dict(good, lines=[1]),
                    dict(good, files=[]), dict(good, files=good["files"][1:]), dict(good, more=1),
                    dict(good, files=good["files"] + [first]), dict(good, lines=good["lines"] * 9),
                    dict(good, files=[dict(first, sha256="x"), *good["files"][1:]]),
                    dict(good, files=[dict(first, path="/usr/bin/../x"), *good["files"][1:]]),
                    dict(good, files=[dict(first, note="x"), *good["files"][1:]])):
            with self.subTest(bad=bad), self.assertRaises(schema.PlanError):
                self.load(bad)


class PlanTests(unittest.TestCase):
    def assert_refused(self, plan, production=True):
        with self.assertRaises(schema.PlanError):
            schema.load_plan(encode(plan), production=production)

    def test_valid_plans_load_for_every_shape(self):
        for shape in schema.SHAPES:
            plan = schema.load_plan(encode(make_plan(shape=shape)))
            self.assertEqual([c.id for c in plan.cards], [c.id for c in schema.SHAPES[shape].cards])
            self.assertEqual([c.recovery_card for c in plan.cards],
                             [c.recovery_card for c in schema.SHAPES[shape].cards])
            self.assertEqual(plan.state_dir, "/var/lib/arxcovo-session2")

    def test_the_shape_table(self):
        """G1 and G2 only; a new grant needs a reviewed change here and there."""
        self.assertEqual(list(schema.SHAPES), ["G1", "G2"])
        self.assertEqual(G1, ("S6-05", "S6-06", "S6-07", "S6-08"))
        self.assertEqual(G2, ("S6-08-handover", "S6-09", "S6-10", "S6-10-n1", "S6-10-close",
                              "S6-14-restore-timer"))
        for shape in schema.SHAPES.values():
            for card in shape.cards:
                self.assertEqual(schema.validate_card_id(card.id), card.id)
                self.assertIn(card.recovery_card, schema.RECOVERY_CARDS)
                self.assertNotIn("sign", card.id)  # rule 12
        # the card that measures again comes first, and the owner login gets the
        # test directory only after it
        self.assertFalse(schema.SHAPES["G2"].cards[0].test_dir_open)
        self.assertFalse(any(card.test_dir_open for card in schema.SHAPES["G1"].cards))
        # the cards of the end-state table in ADR 0093
        self.assertEqual(schema.TAKE_BACK_CARDS, ("S6-10-close", "S6-10-stop-recovery", "S6-05-reattach"))
        self.assertEqual([c.id for c in schema.SHAPES["G2"].cards if c.test_dir_open],
                         ["S6-09", "S6-10", "S6-10-n1", "S6-10-close"])

    def test_any_other_card_list_refuses(self):
        self.assert_refused(make_plan(shape="G3", card_ids=G1))
        self.assert_refused(make_plan(shape=["G1"], card_ids=G1))
        for shape, cards in (("G1", G2), ("G2", G1), ("G1", G1[:-1]), ("G1", G1[1:]), ("G1", ()),
                             ("G1", G1 + ("S6-09",)), ("G1", G1[::-1]), ("G1", G1[:3] + G1[:1]),
                             ("G2", G2[:-1]), ("G2", G2[1:]), ("G1", G1 + G2),
                             ("G1", ("S6-05", "S6-07", "S6-14-restore-timer"))):
            self.assert_refused(make_plan(shape=shape, card_ids=cards))

    def test_structure_is_exact(self):
        for mutate in (lambda p: p.update(extra=1), lambda p: p.pop("sudo_host"),
                       lambda p: p.update(schema="other"), lambda p: p["paths"].update(x="/x"),
                       lambda p: p["cards"][0].update(extra=1), lambda p: p.update(owner_uid=True),
                       lambda p: p.update(owner_uid=0), lambda p: p.update(owner_gid="1"),
                       lambda p: p.pop("shape"), lambda p: p.pop("reviewed_evidence_sha256"),
                       lambda p: p.update(reviewed_evidence_sha256="x"), lambda p: p.pop("inputs"),
                       lambda p: p.pop("issued_boottime_s"), lambda p: p.update(cards="S6-05")):
            plan = make_plan()
            mutate(plan)
            self.assert_refused(plan)

    def test_duplicate_json_keys_and_bad_encoding_refuse(self):
        data = encode(make_plan())
        with self.assertRaises(schema.PlanError):
            schema.load_plan(data[:-1] + b', "owner_login": "other"}')
        with self.assertRaises(schema.PlanError):
            schema.load_plan(b"\xff" + data)
        with self.assertRaises(schema.PlanError):
            schema.load_plan(b"")
        with self.assertRaises(schema.PlanError):
            schema.load_plan(b" " * (schema.MAX_PLAN_BYTES + 1))

    def test_ttl_is_at_most_four_hours(self):
        self.assert_refused(make_plan(expires_utc_epoch=NOW - 60 + 4 * 3600 + 1))
        self.assert_refused(make_plan(expires_utc_epoch=NOW - 60))
        self.assert_refused(make_plan(boot_id=BOOT_ID.upper()))
        for value in (0, -1, "1", 10**9 + 1, None):
            self.assert_refused(make_plan(issued_boottime_s=value))

    def test_both_clocks_bound_every_start(self):
        plan = schema.load_plan(encode(make_plan()))
        self.assertEqual(plan.expires_boottime_s, BOOTTIME - 60 + 4 * 3600)
        wall, up = plan.issued_utc_epoch, plan.issued_boottime_s
        ttl = 4 * 3600
        for passed in (0, ttl):
            self.assertIsNone(schema.clock_refusal(plan, wall + passed, up + passed))
        for name, case, why in (
                ("wall late", (wall + ttl + 1, up + ttl), "deadline_passed"),
                ("monotonic late", (wall + ttl, up + ttl + 1), "deadline_passed"),
                ("wall set back after the deadline", (wall + 5, up + ttl + 1), "deadline_passed"),
                ("wall before issue", (wall - 1, up + 5), "clock_before_issue"),
                ("monotonic before issue", (wall + 5, up - 1), "clock_before_issue")):
            self.assertEqual(schema.clock_refusal(plan, *case), why, name)

    def test_login_literals(self):
        good = ("owner", "_svc", "a-b_c9")
        bad = ("ALL", "all", "root", "Owner", "OWNER_ALIAS", "%wheel", "#1000", "+netgroup",
               "!owner", "own er", "owner\n", "own*", "own?", "own\\x", "own$", "own;x",
               "own`x`", "own'x", 'own"x', "", "a" * 33, "-owner", "own,er", "own:er", "own=x")
        for value in good:
            self.assertEqual(schema.validate_owner_login(value), value)
        for value in bad:
            with self.assertRaises(schema.PlanError, msg=repr(value)):
                schema.validate_owner_login(value)
        with self.assertRaises(schema.PlanError):
            schema.validate_owner_login(1000)

    def test_host_literals(self):
        good = ("example-host", "host1.lan", "a")
        bad = ("ALL", "all", "Example", "host name", "*.lan", "host*", "host,other", "10.0.0.1",
               "1234", "host\t", "host\n", "a..b", "-host", "host-", ".host", "host.",
               "localhost", "host!", "h\\x", "h$x", "%h", "+h", "a" * 254, "")
        for value in good:
            self.assertEqual(schema.validate_sudo_host(value), value)
        for value in bad:
            with self.assertRaises(schema.PlanError, msg=repr(value)):
                schema.validate_sudo_host(value)

    def test_recovery_and_reserved_cards_never_enter_a_plan(self):
        for card in sorted(schema.RECOVERY_CARD_IDS | schema.RESERVED_CARD_IDS):
            self.assert_refused(make_plan(card_ids=(card,) + G1[1:]))
            with self.assertRaises(schema.PlanError):
                schema.validate_card_id(card)
        for card in ("S6-01", "S6-02", "S6-03a", "S6-03c-verify", "S6-04"):
            with self.assertRaises(schema.PlanError, msg=card):
                schema.validate_card_id(card)
        for card in ("s6-07", "S6-07/x", "S6-07 x", "S6-", "S6-07.sh", "S6-" + "a" * 64):
            with self.assertRaises(schema.PlanError, msg=card):
                schema.validate_card_id(card)

    def test_card_fields(self):
        mutations = (
            lambda c: c.update(review_sha256="AB" * 32),
            lambda c: c.update(max_runtime_seconds=0),
            lambda c: c.update(max_runtime_seconds=schema.MAX_CARD_RUNTIME_SECONDS + 1),
            lambda c: c.update(max_runtime_seconds=600.0),
            # neither a recovery card nor an open value can be chosen in a plan
            lambda c: c.update(recovery_card="S6-10-stop-recovery"),
            lambda c: c.update(allowed_substitutions=[{"name": "REVIEWED_EVIDENCE_SHA256",
                                                       "kind": "hex64"}]),
        )
        for mutate in mutations:
            plan = make_plan()
            mutate(plan["cards"][1])
            self.assert_refused(plan)

    def test_inputs_are_named_sized_and_pinned(self):
        plan = schema.load_plan(encode(make_plan(inputs=[
            plan_input(), plan_input("example.disk", schema.MAX_LARGE_INPUT_BYTES, True)])))
        self.assertEqual([entry.path for entry in plan.inputs],
                         ["/var/lib/arxcovo-session2-inputs/example-input.json",
                          "/var/lib/arxcovo-session2-large/example.disk"])
        big = schema.MAX_INPUT_BYTES
        for bad in ([plan_input("../x")], [plan_input("a/b")], [plan_input(".hidden")],
                    [plan_input("")], [plan_input("a b")], [plan_input(size=0)],
                    [plan_input(size=big + 1)], [plan_input(large=1)],
                    [plan_input(size=schema.MAX_LARGE_INPUT_BYTES + 1, large=True)],
                    [plan_input(), plan_input()], [plan_input(), plan_input(large=True)],
                    [dict(plan_input(), sha256="C3" * 32)], [dict(plan_input(), path="/home/x")],
                    [plan_input(f"i{n}", big) for n in range(5)],
                    [plan_input(f"i{n}") for n in range(schema.MAX_INPUTS + 1)], {}, None):
            self.assert_refused(make_plan(inputs=bad))

    def test_paths(self):
        plan = make_plan()
        plan["paths"]["state_dir"] = "/tmp/elsewhere"
        self.assert_refused(plan)
        for bad in ("relative/path", "/a/../b", "/a//b", "/a/./b", "/a b", "/a/b/", "/a;b", "/"):
            with self.assertRaises(schema.PlanError, msg=bad):
                schema.validate_safe_path(bad, "x")
        self.assert_refused(make_plan(issued_dir="/var/lib/arxcovo-session2/issued"))
        self.assert_refused(make_plan(bundle_dir="/var/lib"))

    def test_continuation_runs_exactly_the_remaining_suffix(self):
        for done in range(1, len(G1)):
            plan = make_plan(card_ids=G1[done:], continuation=continuation(G1[:done]))
            loaded = schema.load_plan(encode(plan))
            self.assertEqual([c.id for c in loaded.cards], list(G1[done:]))
            self.assertEqual(loaded.continuation, (G1, G1[:done]))

    def test_continuation_refuses_gaps_replays_and_arbitrary_starts(self):
        bad = (
            (G1[3:], G1[:2]),                # gap: S6-07 skipped
            (G1[1:], G1[:2]),                # replays S6-06
            (G1[2:-1], G1[:2]),              # does not end at the last card
            (G1[2:], ("S6-05", "S6-07")),    # completed is not a prefix
            (G1[2:], ()),                    # empty completed
            (G1, ()),                        # full replay
            (G1[-1:], G1),                   # everything already done
            (G1[2:], G1[:2] + ("S6-07",)),
        )
        for cards, completed in bad:
            self.assert_refused(make_plan(card_ids=cards, continuation=continuation(completed)))
        for prior in (G1[1:], G1[:-1], G1 + ("S6-09",), G2, G1 + G2):
            self.assert_refused(make_plan(card_ids=prior[-1:],
                                          continuation=continuation(prior[:-1], prior)))
        for mutate in (lambda c: c.update(prior_audit_sha256="x"), lambda c: c.pop("prior_plan_sha256"),
                       lambda c: c.update(extra=1), lambda c: c.update(completed_cards="S6-05"),
                       lambda c: c.update(prior_plan_cards="S6-05")):
            block = continuation(G1[:2])
            mutate(block)
            self.assert_refused(make_plan(card_ids=G1[2:], continuation=block))
        self.assert_refused(make_plan(card_ids=G1[2:], continuation=None))
        self.assert_refused(make_plan(card_ids=G1[2:]))

    def test_the_closed_state_grant_cannot_skip_its_measuring_card(self):
        for done in range(1, len(G2)):
            self.assert_refused(make_plan(shape="G2", card_ids=G2[done:],
                                          continuation=continuation(G2[:done], G2)))

    def test_non_production_paths_for_tests_only(self):
        paths = {key: "/tmp/s2" + value for key, value in schema.PRODUCTION_PATHS.items()}
        plan = make_plan(paths=paths)
        self.assert_refused(plan, production=True)
        self.assertEqual(schema.load_plan(encode(plan), production=False).state_dir,
                         "/tmp/s2/var/lib/arxcovo-session2")
        paths["review_dir"] = "/tmp/review"
        self.assert_refused(make_plan(paths=paths), production=False)


class IssuedCardTests(unittest.TestCase):
    def setUp(self):
        self.plan = schema.load_plan(encode(make_plan()))
        self.card = self.plan.cards[0]
        self.review = review_bytes(self.card.id)

    def check(self, issued, used=(), now=NOW, review=None):
        return schema.check_issued_card(review or self.review, issued, self.card, now, set(used),
                                        BOOT_ID)

    def refused(self, issued, **kwargs):
        with self.assertRaises(schema.PlanError):
            self.check(issued, **kwargs)

    def test_exact_substitution_passes(self):
        values = self.check(issue(self.review, nonce(1)))
        self.assertEqual(values, {"CARD_NONCE_HEX": nonce(1), "CURRENT_BOOT_UUID": BOOT_ID,
                                  "ISSUED_UTC_SECONDS": str(NOW)})

    def test_any_other_line_change_refuses(self):
        good = issue(self.review, nonce(1))
        for bad in (good + b"echo extra\n", good.replace(b'echo "run', b'echo  "run'),
                    good.replace(b"\n", b"\r\n"), good.replace(b"pipefail;", b"pipefail; "),
                    good.replace(b"#!/usr/bin/bash\n", b""), good[:-1], good + b"\0\n",
                    good.replace(b"set -euo", b"#set -euo")):
            self.refused(bad)

    def test_values_are_anchored_and_metacharacter_free(self):
        for value in ("$(id)", "`id`", "a;b", "0" * 63, "0" * 65, "A" * 64, nonce(1) + " ",
                      nonce(1) + "#x", "'" + "0" * 62 + "'", nonce(1) + "\r", ""):
            self.refused(issue(self.review, value))
        injected = issue(self.review, nonce(1)).replace(
            b"CARD_NONCE_HEX=" + nonce(1).encode(),
            b"CARD_NONCE_HEX=" + nonce(1).encode() + b"\necho pwned")
        self.refused(injected)

    def test_epoch_window(self):
        self.check(issue(self.review, nonce(1), NOW - 900))
        self.check(issue(self.review, nonce(1), NOW + 60))
        self.refused(issue(self.review, nonce(1), NOW - 901))
        self.refused(issue(self.review, nonce(1), NOW + 61))

    def test_the_boot_must_be_the_plans(self):
        self.refused(issue(self.review, nonce(1), boot_id=BOOT_ID[:-1] + "f"))
        self.refused(issue(self.review, nonce(1), boot_id=BOOT_ID.upper()))
        self.refused(issue(self.review, nonce(1), boot_id=""))

    def test_a_filled_audit_note_is_a_changed_line(self):
        """No fourth value can differ, whatever the review copy says."""
        review = self.review + b"REVIEWED_EVIDENCE_SHA256=\n"
        good = issue(review, nonce(1))
        self.refused(good[:-1] + b"ab" * 32 + b"\n", review=review)

    def test_nonce_cannot_repeat(self):
        self.refused(issue(self.review, nonce(1)), used={nonce(1)})
        self.check(issue(self.review, nonce(2)), used={nonce(1)})

    def test_placeholders_must_exist_once_and_be_filled(self):
        self.refused(self.review)
        self.refused(issue(self.review, nonce(1)).replace(b"ISSUED_UTC_SECONDS=" + str(NOW).encode(),
                                                          b"OTHER=" + str(NOW).encode()))
        doubled = self.review + b"CARD_NONCE_HEX=\n"
        self.refused(issue(doubled, nonce(1)) + b"", review=doubled)
        for name in schema.OPEN_VALUES:
            missing = self.review.replace(name.encode() + b"=\n", b"")
            self.refused(issue(missing, nonce(1)), review=missing)

    def test_size_bound(self):
        big = self.review + b"#" * schema.MAX_CARD_BYTES + b"\n"
        self.refused(issue(big, nonce(1)), review=big)

    def test_plan_copy_is_not_mutated(self):
        plan = make_plan()
        before = copy.deepcopy(plan)
        schema.validate_plan(plan)
        self.assertEqual(plan, before)


class CardTextTests(unittest.TestCase):
    """What the text of a plan card may name (rules 1, 2 and 12)."""

    def setUp(self):
        self.plans = {shape: schema.load_plan(encode(make_plan(shape=shape, inputs=[
            plan_input(), plan_input("example.disk", large=True)]))) for shape in schema.SHAPES}

    def check(self, line, card="S6-05"):
        plan = self.plans["G1" if card in G1 else "G2"]
        entry = next(c for c in plan.cards if c.id == card)
        schema.check_card_text(review_bytes(card) + line.encode() + b"\n", entry, plan)

    def refused(self, line, card="S6-05", why=""):
        with self.assertRaises(schema.PlanError, msg=line) as caught:
            self.check(line, card)
        self.assertIn(why, str(caught.exception), line)

    def test_root_only_paths_pass(self):
        for line in ("cat /etc/machine-id", "stat -c %i /srv/test/claims", "x=/usr/lib/arxcovo/a",
                     "cat < /proc/$pid/mountinfo", "PATH=/usr/bin:/usr/sbin", "rm -f /run/arxcovo/x",
                     "digest /var/lib/arxcovo-session2-inputs/example-input.json",
                     "cp '/var/lib/arxcovo-session2-large/example.disk' /srv/golden/x",
                     "findmnt -rno TARGET / ", 'echo "a/b and $dir/home and ${dir}/tmp"',
                     "temp=", "local temp_id=", "[[ $x =~ ^[a-z]+$ ]]", "python: v&~0xc1",
                     "d=$(mktemp -d /run/arx-x.XXXXXXXXXX)", "echo ok 2>/dev/null", "/bin/bash -n x",
                     "mktemp -d -- '/run/x.XX'", "mount -o subvol=/@example,ro", "grep -v a/b",
                     "stat \\\n  /etc/machine-id", "find . -type f", "echo done. /etc/fstab ..."):
            self.check(line)

    def test_owner_writable_paths_refuse(self):
        for line in ("cat /home/owner/step6/issued/x", "cat /home/other/x", "ls /home", "cat '/tmp/x'",
                     'x="/var/tmp/y"', "tar -C/home/x", "a --file=/home/x", "P=/usr/bin:/home/x",
                     "cat </dev/shm/x", "ls /run/user/1234/bus", "cat //home//x",
                     "for f in {/usr/a,/tmp/b}; do :; done", "# reads /home/owner/x",
                     "cat /proc/self/cwd/x", "ls /proc/$pid/root/x", "cat /proc/1/task/1/cwd"):
            self.refused(line, why="writable by the owner login")
        for line in ("cat /usr/../home/x", "cat /usr/./x", "cat ./home/owner/x", "cat ../home/x",
                     "cat ./tmp/x", "stat ./srv/test/x", "cat $d/../x", "x=../y", "ls /srv/.."):
            self.refused(line, why="not absolute and normalized")
        for line in ("cat home/owner/x", "x='tmp/y'", "cat run/user/1234/x"):  # they run in /
            self.refused(line, why="without its first slash")
        for line in ("rm -rf/home/x", "tar -xf/tmp/x", "cat /ho\\\nme/owner/x", "cat \\\n/tmp/x",
                     "cat /proc/$pid/exe", "ls /proc/1/map_files/x", "cat /dev/fd/3", "cat /dev/stdin",
                     "echo x > /dev/pts/0", "cat /home:x", "cat /run/user:ro"):
            self.refused(line, why="writable by the owner login")
        self.refused("stat -IB/srv/test/x", "S6-10", "writable by the owner login")
        self.refused("stat srv/test/x", "S6-10", "without its first slash")
        self.refused("true\ntrue \\\n  a \\\n  b\ncat /tmp/x", why="line 12 names /tmp/x")
        for line in ("cat /h*/x", "cat /run/use?/1", "cat /dev/s[h]m/x", "cat /run/$d/x"):
            self.refused(line, why="does not say which location")
        for line in ("cat /opt/x", "cat /mnt/x", "ls /root", "cat /var/x"):
            self.refused(line, why="outside the root-only locations")
        for line in ("cat $HOME/x", 'cat "${HOME}/x"', "cat ~/x", "cat ~owner/x", "cd $OLDPWD",
                     "mktemp -d", 'x=$(mktemp "$d/x.XXXX")', "import tempfile", "P.home()",
                     "os.path.expanduser(x)", "echo $SUDO_USER", "mktemp -d # /run/x",
                     "mktemp -p /run -d"):
            self.refused(line, why="uses")

    def test_the_plans_own_owner_directories_refuse_wherever_they_are(self):
        plan = schema.load_plan(encode(make_plan(bundle_dir="/srv/drop", issued_dir="/srv/issued")))
        for line in (b"cat /srv/drop/x\n", b"cat /srv/issued/S6-05-issued.sh\n"):
            with self.assertRaises(schema.PlanError):
                schema.check_card_text(review_bytes("S6-05") + line, plan.cards[0], plan)
        schema.check_card_text(review_bytes("S6-05") + b"ls /srv/dropped\n", plan.cards[0], plan)

    def test_only_declared_root_copies_count_as_inputs(self):
        for line in ("cat /var/lib/arxcovo-session2-inputs/other.json",
                     "ls /var/lib/arxcovo-session2-inputs", "I=/var/lib/arxcovo-session2-large/",
                     "cat /var/lib/arxcovo-session2-inputs/example.disk",
                     "cat /var/lib/arxcovo-session2-inputs/example-input.json:other"):
            self.refused(line, why="is not a plan input")

    def test_the_test_directory_is_refused_while_the_owner_login_can_write_it(self):
        for card in G1 + ("S6-08-handover", "S6-14-restore-timer"):
            self.check("stat /srv/test", card)
        for card in ("S6-09", "S6-10", "S6-10-n1"):
            self.refused("stat /srv/test/claims", card, "writable by the owner login")
            self.check("ls /srv/test-assets", card)

    def test_the_quota_view_is_the_same_directory(self):
        self.refused("ls /srv/quota-view/x", "S6-10", "writable by the owner login")
        self.check("ls /srv/quota-view", "S6-08-handover")

    def test_only_the_exact_block_in_the_close_card_names_the_test_directory(self):
        block = shared.framed(schema.TAKE_BACK_BLOCK)
        self.assertEqual(hashlib.sha256(block.encode()).hexdigest(), schema.TAKE_BACK_BLOCK_SHA256)
        self.check(block, "S6-10-close")
        why = "writable by the owner login"
        for line in ("umount /srv/test", "chown root:root /srv/test", "ls /srv/quota-view"):
            self.refused(line, "S6-10-close", why)
            self.refused(block + line, "S6-10-close", why)
            self.refused(line + "\n" + block, "S6-10-close", why)
        for changed in (block.replace("NOFOLLOW, WAIT", "NOFOLLOW,  WAIT"), block + block,
                        block.replace("# END", "ls /srv/test\n# END"),
                        block.split("\n", 1)[1], block.rsplit("# END", 1)[0]):
            self.refused(changed, "S6-10-close", why)
        for card in ("S6-09", "S6-10", "S6-10-n1"):
            self.refused(block, card, why)

    def test_a_card_deadline_must_fit_into_the_grant(self):
        def reserve(value, card="S6-10", name="PREPARATION_LIFETIME_SECONDS", **times):
            plan = schema.load_plan(encode(make_plan(shape="G2", **times)))
            entry = next(c for c in plan.cards if c.id == card)
            return schema.deadline_reserve(review_bytes(card) + f"{name}={value}\n".encode(), entry, plan)
        self.assertEqual(reserve(3600), 3600 + 600)  # the card may set it as late as it ends
        self.assertEqual(reserve(14400), 14400 + 600)
        plan = self.plans["G2"]
        self.assertEqual(schema.deadline_reserve(review_bytes("S6-09"), plan.cards[1], plan), 0)
        for value in (14401, 28800, 0, "$1", "'60'", "$((60 * 60))", ""):
            with self.assertRaises(schema.PlanError, msg=value):
                reserve(value)
        with self.assertRaises(schema.PlanError):  # a shorter grant lowers the limit
            reserve(3601, expires_utc_epoch=NOW - 60 + 3600)
        for name in ("MY_TIMEOUT", "export X_TTL", "declare -r EXPIRES_UTC", "local DEADLINE"):
            with self.assertRaises(schema.PlanError, msg=name):
                reserve(60, name=name)
        for name in ("export", "readonly", "declare -ri", "  export"):
            self.assertEqual(reserve(60, name=f"{name} PREPARATION_LIFETIME_SECONDS"), 660)
        # not a deadline, or one that only the card review can see
        for name in ("SETTLE_SECONDS", "prep_seconds", "END=$((ISSUED_UTC_SECONDS + 28800)) #"):
            self.assertEqual(reserve(60, card="S6-09", name=name), 0)

    def test_s6_10_must_name_its_deadline(self):
        plan = self.plans["G2"]
        for line in ("", "# PREPARATION_LIFETIME_SECONDS=60\n", "echo PREPARATION_LIFETIME_SECONDS=60\n",
                     "PREPARATION_SECONDS=60\n"):
            text = review_bytes("S6-10").replace(b"PREPARATION_LIFETIME_SECONDS=60\n", line.encode())
            with self.assertRaisesRegex(schema.PlanError, "S6-10: needs a line PREPARATION_LIFETIME"):
                schema.deadline_reserve(text, plan.cards[2], plan)

    def test_the_first_card_needs_the_time_of_every_later_deadline(self):
        """S6-10 sets a deadline: S6-08-handover must not hand over the directory first
        and leave S6-10 to be refused for lack of time."""
        plan = self.plans["G2"]
        reviews = {card.id: review_bytes(card.id) for card in plan.cards}
        self.assertEqual(schema.time_needed(reviews, plan), 1200 + 660)
        reviews["S6-10"] += b"PREPARATION_LIFETIME_SECONDS=3600\n"
        self.assertEqual([schema.time_needed(reviews, plan, index) for index in range(6)],
                         [1200 + 4200, 600 + 4200, 4200, 0, 0, 0])

    def test_the_reserve_is_checked_on_both_clocks(self):
        plan = self.plans["G2"]
        left, late = plan.expires_utc_epoch - NOW, "card_deadline_after_grant"
        self.assertIsNone(schema.clock_refusal(plan, NOW, BOOTTIME, left))
        self.assertEqual(schema.clock_refusal(plan, NOW, BOOTTIME, left + 1), late)
        self.assertEqual(schema.clock_refusal(plan, NOW + 1, BOOTTIME, left), late)
        self.assertEqual(schema.clock_refusal(plan, NOW, BOOTTIME + 1, left), late)

    def test_no_other_open_value(self):
        for line in ("REVIEWED_EVIDENCE_SHA256=", "EVIL=  # later", "readonly HOST_SHA256=", "  export X=  ",
                     "declare -r PAYLOAD_SHA256="):
            self.refused(line, why="is not allowed")
        self.refused("x='@@HOST_SHA256@@'", why="placeholder")

    def test_no_signing_and_no_hidden_characters(self):
        for line in ("arxd service sign-activation", "arxd service sign-\\\nactivation"):
            self.refused(line, why="sign an activation")
        self.check("absent '/etc/arxcovo/shipping-credential-history.v1'")
        for card in ("S6-08", "S6-10-close"):
            for line in ("cp x /etc/arxcovo/shipping-credential-history.v1",
                         'mv x "$etc/shipping-credential-history.v1"',
                         "absent /etc/arxcovo/shipping-credential-history.v1; rm x"):
                self.refused(line, card, "may name the shipping record")
        for line in ("echo \u200b", "echo \x1b[2K", "echo \r"):
            self.refused(line)


if __name__ == "__main__":
    unittest.main()
