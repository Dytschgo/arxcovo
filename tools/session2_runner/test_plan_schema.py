"""Plan schema, sudoers literal and issued-card diff tests (offline, any OS)."""

import copy
import datetime
import hashlib
import json
import unittest

import plan_schema as schema

NOW = 1_800_000_000
BOOT_ID = "0a0b0c0d-0000-4000-8000-00000000000e"
CARD_IDS = ("S6-05", "S6-07", "S6-14-restore-timer")

REVIEW_TEMPLATE = (
    "#!/usr/bin/bash\n"
    "set -euo pipefail; umask 077; export LC_ALL=C PATH=/usr/bin\n"
    "CARD_NONCE_HEX=\n"
    "ISSUED_AT=\n"
    'if [ "${{1-}}" = --check ]; then echo "pass {card}"; exit 0; fi\n'
    'echo "run {card}"\n'
)


def review_bytes(card_id):
    return REVIEW_TEMPLATE.format(card=card_id).encode("ascii")


def issue(review, nonce, issued_at=NOW):
    out = review.replace(b"\nCARD_NONCE_HEX=\n", b"\nCARD_NONCE_HEX=" + nonce.encode() + b"\n", 1)
    return out.replace(b"\nISSUED_AT=\n", b"\nISSUED_AT=" + str(issued_at).encode() + b"\n", 1)


def nonce(n):
    return f"{n:064x}"


def ts(epoch):
    return datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


FULL_ORDER = ("S6-05", "S6-06", "S6-07", "S6-08", "S6-09", "S6-10", "S6-11", "S6-12",
              "S6-13", "S6-14", "S6-14-restore-timer")


def continuation(completed, prior=FULL_ORDER):
    return {"prior_plan_sha256": "e1" * 32, "prior_audit_sha256": "e2" * 32,
            "prior_plan_cards": list(prior), "completed_cards": list(completed)}


def make_plan(card_ids=CARD_IDS, paths=None, **overrides):
    plan = {
        "schema": schema.PLAN_SCHEMA,
        "boot_id": BOOT_ID,
        "issued_utc_epoch": NOW - 60,
        "expires_utc_epoch": NOW - 60 + 4 * 3600,
        "owner_login": "owner",
        "owner_uid": 1234,
        "owner_gid": 1234,
        "sudo_host": "example-host",
        "machine_id_sha256": "ab" * 32,
        "bundle_dir": "/home/owner/step6/bundle",
        "issued_dir": "/home/owner/step6/issued",
        "paths": dict(paths or schema.PRODUCTION_PATHS),
        "cards": [{
            "id": card_id,
            "review_sha256": hashlib.sha256(review_bytes(card_id)).hexdigest(),
            "max_runtime_seconds": 600,
            "recovery_card": "S6-10-stop-recovery",
            "allowed_substitutions": [{"name": "CARD_NONCE_HEX", "kind": "hex64"},
                                      {"name": "ISSUED_AT", "kind": "utc_epoch"}],
        } for card_id in card_ids],
    }
    plan.update(overrides)
    return plan


def encode(plan):
    return json.dumps(plan, sort_keys=True).encode("ascii")


class PlanTests(unittest.TestCase):
    def assert_refused(self, plan, production=True):
        with self.assertRaises(schema.PlanError):
            schema.load_plan(encode(plan), production=production)

    def test_valid_plan_loads(self):
        plan = schema.load_plan(encode(make_plan()))
        self.assertEqual([c.id for c in plan.cards], list(CARD_IDS))
        self.assertEqual(plan.state_dir, "/var/lib/arxcovo-session2")
        self.assertEqual(plan.cards[0].allowed_substitutions[0].name, "CARD_NONCE_HEX")

    def test_structure_is_exact(self):
        for mutate in (lambda p: p.update(extra=1), lambda p: p.pop("sudo_host"),
                       lambda p: p.update(schema="other"), lambda p: p["paths"].update(x="/x"),
                       lambda p: p["cards"][0].update(extra=1), lambda p: p.update(owner_uid=True),
                       lambda p: p.update(owner_uid=0), lambda p: p.update(owner_gid="1")):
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
            self.assert_refused(make_plan(card_ids=("S6-05", card, "S6-14-restore-timer")))
        for card in ("S6-01", "S6-02", "S6-03a", "S6-03c-verify", "S6-04"):
            self.assert_refused(make_plan(card_ids=("S6-05", card, "S6-14-restore-timer")))
        for card in ("s6-07", "S6-07/x", "S6-07 x", "S6-", "S6-07.sh", "S6-" + "a" * 64):
            self.assert_refused(make_plan(card_ids=("S6-05", card, "S6-14-restore-timer")))

    def test_order_uniqueness_and_bounds(self):
        self.assert_refused(make_plan(card_ids=("S6-07", "S6-14-restore-timer")))
        self.assert_refused(make_plan(card_ids=("S6-05", "S6-07")))
        self.assert_refused(make_plan(card_ids=("S6-05", "S6-07", "S6-07", "S6-14-restore-timer")))
        self.assert_refused(make_plan(card_ids=("S6-05",)))
        many = ("S6-05",) + tuple(f"S6-07-{i}" for i in range(63)) + ("S6-14-restore-timer",)
        self.assert_refused(make_plan(card_ids=many))
        self.assertEqual(len(schema.load_plan(encode(make_plan(card_ids=many[:2] + many[-1:]))).cards), 3)

    def test_card_fields(self):
        mutations = (
            lambda c: c.update(review_sha256="AB" * 32),
            lambda c: c.update(max_runtime_seconds=0),
            lambda c: c.update(max_runtime_seconds=4 * 3600 + 1),
            lambda c: c.update(recovery_card="S6-07"),
            lambda c: c.update(allowed_substitutions=[{"name": "ISSUED_AT", "kind": "utc_epoch"}]),
            lambda c: c.update(allowed_substitutions=[{"name": "CARD_NONCE_HEX", "kind": "uuid"}]),
            lambda c: c["allowed_substitutions"].append({"name": "X", "kind": "shell"}),
            lambda c: c["allowed_substitutions"].append({"name": "lower", "kind": "uint"}),
            lambda c: c["allowed_substitutions"].append({"name": "ISSUED_AT", "kind": "uint"}),
            lambda c: c["allowed_substitutions"].append({"name": "X", "kind": "uint", "y": 1}),
        )
        for mutate in mutations:
            plan = make_plan()
            mutate(plan["cards"][1])
            self.assert_refused(plan)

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
        for done in (1, 2, 6, len(FULL_ORDER) - 1):
            plan = make_plan(card_ids=FULL_ORDER[done:],
                             continuation=continuation(FULL_ORDER[:done]))
            loaded = schema.load_plan(encode(plan))
            self.assertEqual([c.id for c in loaded.cards], list(FULL_ORDER[done:]))
            self.assertEqual(loaded.continuation[1], FULL_ORDER[:done])
        lone = schema.load_plan(encode(make_plan(card_ids=("S6-14-restore-timer",),
                                                 continuation=continuation(FULL_ORDER[:-1]))))
        self.assertEqual([c.id for c in lone.cards], ["S6-14-restore-timer"])

    def test_continuation_refuses_gaps_replays_and_arbitrary_starts(self):
        bad = (
            (FULL_ORDER[3:], FULL_ORDER[:2]),             # gap: S6-07 skipped
            (FULL_ORDER[1:], FULL_ORDER[:2]),             # replays S6-06
            (FULL_ORDER[2:-1], FULL_ORDER[:2]),           # does not end at the last card
            (FULL_ORDER[2:], ("S6-05", "S6-07")),         # completed is not a prefix
            (FULL_ORDER[2:], ()),                         # empty completed
            (FULL_ORDER, ()),                             # full replay
            (("S6-14-restore-timer",), FULL_ORDER),       # everything already done
            (FULL_ORDER[2:], FULL_ORDER[:2] + ("S6-07",)),
        )
        for cards, completed in bad:
            self.assert_refused(make_plan(card_ids=cards, continuation=continuation(completed)))
        for prior in (FULL_ORDER[1:], FULL_ORDER[:-1], FULL_ORDER + ("S6-07",),
                      ("S6-05", "S6-10-stop-recovery", "S6-14-restore-timer"),
                      ("S6-05", "S6-04", "S6-14-restore-timer")):
            self.assert_refused(make_plan(card_ids=prior[-1:],
                                          continuation=continuation(prior[:-1], prior)))
        for mutate in (lambda c: c.update(prior_audit_sha256="x"), lambda c: c.pop("prior_plan_sha256"),
                       lambda c: c.update(extra=1), lambda c: c.update(completed_cards="S6-05")):
            block = continuation(FULL_ORDER[:2])
            mutate(block)
            self.assert_refused(make_plan(card_ids=FULL_ORDER[2:], continuation=block))
        self.assert_refused(make_plan(card_ids=FULL_ORDER[2:], continuation=None))
        # without a continuation a plan still starts at S6-05 with at least two cards
        self.assert_refused(make_plan(card_ids=FULL_ORDER[2:]))
        self.assert_refused(make_plan(card_ids=("S6-14-restore-timer",)))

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
        return schema.check_issued_card(review or self.review, issued, self.card, now, set(used))

    def refused(self, issued, **kwargs):
        with self.assertRaises(schema.PlanError):
            self.check(issued, **kwargs)

    def test_exact_substitution_passes(self):
        values = self.check(issue(self.review, nonce(1)))
        self.assertEqual(values, {"CARD_NONCE_HEX": nonce(1), "ISSUED_AT": str(NOW)})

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
            issued = self.review.replace(b"\nCARD_NONCE_HEX=\n",
                                         b"\nCARD_NONCE_HEX=" + value.encode() + b"\n")
            issued = issued.replace(b"\nISSUED_AT=\n", b"\nISSUED_AT=" + str(NOW).encode() + b"\n")
            self.refused(issued)
        injected = issue(self.review, nonce(1)).replace(
            b"CARD_NONCE_HEX=" + nonce(1).encode(),
            b"CARD_NONCE_HEX=" + nonce(1).encode() + b"\necho pwned")
        self.refused(injected)

    def test_epoch_window(self):
        self.check(issue(self.review, nonce(1), NOW - 900))
        self.check(issue(self.review, nonce(1), NOW + 60))
        self.refused(issue(self.review, nonce(1), NOW - 901))
        self.refused(issue(self.review, nonce(1), NOW + 61))

    def test_other_kinds(self):
        card = schema.Card("S6-07", "0" * 64, 60, "S6-rollback-legacy", (
            schema.Substitution("CARD_NONCE_HEX", "hex64"), schema.Substitution("TX", "uuid"),
            schema.Substitution("AT", "utc_ts"), schema.Substitution("N", "uint")))
        review = b"CARD_NONCE_HEX=\nTX=\nAT=\nN=\n"
        fresh = ts(NOW)

        def issued(tx, at, n):
            return f"CARD_NONCE_HEX={nonce(2)}\nTX={tx}\nAT={at}\nN={n}\n".encode()

        ok = issued("01234567-89ab-cdef-0123-456789abcdef", fresh, "0")
        self.assertEqual(schema.check_issued_card(review, ok, card, NOW, set())["N"], "0")
        for bad in (issued("01234567-89AB-cdef-0123-456789abcdef", fresh, "1"),
                    issued("01234567-89ab-cdef-0123-456789abcdef", "2026-02-30T10:00:00Z", "1"),
                    issued("01234567-89ab-cdef-0123-456789abcdef", fresh.replace("T", " "), "1"),
                    issued("01234567-89ab-cdef-0123-456789abcdef", fresh, "01"),
                    issued("01234567-89ab-cdef-0123-456789abcdef", fresh, "-1")):
            with self.assertRaises(schema.PlanError):
                schema.check_issued_card(review, bad, card, NOW, set())

    def test_utc_ts_has_the_same_issuance_window_as_utc_epoch(self):
        card = schema.Card("S6-07", "0" * 64, 60, "S6-rollback-legacy", (
            schema.Substitution("CARD_NONCE_HEX", "hex64"), schema.Substitution("AT", "utc_ts")))
        review = b"CARD_NONCE_HEX=\nAT=\n"

        def check(at):
            data = f"CARD_NONCE_HEX={nonce(2)}\nAT={at}\n".encode()
            return schema.check_issued_card(review, data, card, NOW, set())

        for offset in (-900, 0, 60):
            self.assertEqual(check(ts(NOW + offset))["AT"], ts(NOW + offset))
        for offset in (-901, 61, -86400, 86400):
            with self.assertRaises(schema.PlanError, msg=offset):
                check(ts(NOW + offset))

    def test_historical_utc_ts_is_calendar_checked_only(self):
        card = schema.Card("S6-07", "0" * 64, 60, "S6-rollback-legacy", (
            schema.Substitution("CARD_NONCE_HEX", "hex64"),
            schema.Substitution("BACKUP_AT", "historical_utc_ts")))
        review = b"CARD_NONCE_HEX=\nBACKUP_AT=\n"

        def check(at):
            data = f"CARD_NONCE_HEX={nonce(2)}\nBACKUP_AT={at}\n".encode()
            return schema.check_issued_card(review, data, card, NOW, set())

        for value in (ts(NOW - 30 * 86400), ts(NOW), "2026-12-19T08:15:00Z"):
            self.assertEqual(check(value)["BACKUP_AT"], value)
        for value in ("2026-02-30T10:00:00Z", "2026-12-19T24:00:00Z", "2026-12-19T08:15:00",
                      "2026-12-19T08:15:00+00:00", "x"):
            with self.assertRaises(schema.PlanError, msg=value):
                check(value)

    def test_nonce_cannot_repeat(self):
        self.refused(issue(self.review, nonce(1)), used={nonce(1)})
        self.check(issue(self.review, nonce(2)), used={nonce(1)})

    def test_placeholders_must_exist_once_and_be_filled(self):
        self.refused(self.review)
        self.refused(issue(self.review, nonce(1)).replace(b"ISSUED_AT=" + str(NOW).encode(),
                                                          b"OTHER=" + str(NOW).encode()))
        doubled = self.review + b"CARD_NONCE_HEX=\n"
        self.refused(issue(doubled, nonce(1)) + b"", review=doubled)
        missing = self.review.replace(b"ISSUED_AT=\n", b"")
        self.refused(missing.replace(b"CARD_NONCE_HEX=\n", b"CARD_NONCE_HEX=" + nonce(1).encode() + b"\n"),
                     review=missing)

    def test_size_bound(self):
        big = self.review + b"#" * schema.MAX_CARD_BYTES + b"\n"
        self.refused(issue(big, nonce(1)), review=big)

    def test_plan_copy_is_not_mutated(self):
        plan = make_plan()
        before = copy.deepcopy(plan)
        schema.validate_plan(plan)
        self.assertEqual(plan, before)


if __name__ == "__main__":
    unittest.main()
