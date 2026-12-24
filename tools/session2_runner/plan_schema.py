"""Session 2 plan schema, plan shapes, sudoers literals and the card checks.

This module is the single source for what a `session2-plan.v2.json` may say and
for which cards a grant may hold (`SHAPES`).
`build_runner.py` bundles it verbatim into the pinned root runner, so it must
stay standard-library only and must not import other project modules.
ADR 0093, amendment of 2026-12-24.
"""

import collections
import hashlib
import json
import re

PLAN_SCHEMA = "arxcovo.session2-plan.v2"
MAX_PLAN_BYTES = 256 * 1024
MAX_CARD_BYTES = 1024 * 1024

# Fixed upper limits. No plan or card value can raise one.
MAX_TTL_SECONDS = 4 * 3600
MAX_CARD_RUNTIME_SECONDS = 4 * 3600
EPOCH_PAST_SLACK = 900
EPOCH_FUTURE_SLACK = 60
# Deadlines a card may set, in seconds, with the cap no card of any later shape may
# exceed. A card of a grant must also end them within that grant (`clock_refusal`).
DEADLINE_LIMITS = {"PREPARATION_LIFETIME_SECONDS": 8 * 3600}
# The card that sets a deadline must say so in such a line, and must itself compare the
# preparation file, which only it reads, with that line.
DEADLINE_CARDS = {"S6-10": "PREPARATION_LIFETIME_SECONDS"}
MAX_INPUTS = 128
MAX_INPUT_BYTES = 256 * 1024 * 1024
MAX_INPUTS_TOTAL_BYTES = 1024 * 1024 * 1024
MAX_LARGE_INPUT_BYTES = 64 * 1024 * 1024 * 1024
MAX_LARGE_INPUTS_TOTAL_BYTES = 128 * 1024 * 1024 * 1024

# ---- The plan shapes: the one table of which cards a grant may hold ----
#
# A plan names one shape and lists exactly its cards, in order. A new grant is a
# new entry here, in its own reviewed change. The approval text and the approval
# counts are derived from this table.
#
# `test_dir_open`: the owner login can write TEST_DIRS when this card starts.
ShapeCard = collections.namedtuple("ShapeCard", "id recovery_card test_dir_open does")
Shape = collections.namedtuple("Shape", "title continuation cards notices")

# Both names of the test directory: the quota view is a second mount of it.
TEST_DIRS = ("/srv/test", "/srv/quota-view")
# While `test_dir_open` holds, only the reviewed `detach_test_volume` block may name
# TEST_DIRS, and only these cards may carry it; S6-05-reattach runs it before it
# mounts the volume. The digest is that of the block with its marker lines
# (`shared_blocks.framed`; a test compares them).
TAKE_BACK_BLOCK = "detach_test_volume"
TAKE_BACK_BLOCK_SHA256 = "7e0c43ca9b58447dfa20e9979e537fb0487d743734843226a73e1e97497b2898"
TAKE_BACK_CARDS = ("S6-10-close", "S6-10-stop-recovery", "S6-05-reattach")
SHAPES = {
    "G1": Shape("install and measure", True, (
        ShapeCard("S6-05", "S6-05-rollback", False,
                  "create the test storage; the test directory stays root-only"),
        ShapeCard("S6-06", "S6-06-rollback", False, "run the storage harness"),
        ShapeCard("S6-07", "S6-rollback-legacy", False, "install the storage producers on disk"),
        ShapeCard("S6-08", "S6-rollback-legacy", False,
                  "install the rest on disk, create the empty network namespace, print every "
                  "measured value"),
    ), (
        "No Arxcovo service is started or enabled.",
    )),
    # No continuation: a rest of G2 would skip the card that measures again.
    "G2": Shape("closed-state test", False, (
        ShapeCard("S6-08-handover", "S6-10-stop-recovery", False,
                  "measure again and compare, create the /run files, probe the publisher, then "
                  "hand the test directory to the owner login"),
        ShapeCard("S6-09", "S6-10-stop-recovery", True, "hold the disk cleanup timer"),
        ShapeCard("S6-10", "S6-10-stop-recovery", True,
                  "install the stage and start the service, not enabled at boot"),
        ShapeCard("S6-10-n1", "S6-10-stop-recovery", True, "print the mount evidence, read-only"),
        ShapeCard("S6-10-close", "S6-10-stop-recovery", True,
                  "stop everything, withdraw the stage and the /run files, take the test "
                  "directory back, check it and leave it detached"),
        ShapeCard("S6-14-restore-timer", "S6-14-restore-timer-prestage", False,
                  "restore the disk cleanup timer"),
    ), (
        "The first start of the new service converts its database. After card S6-10 the old "
        "release can no longer simply be switched back on.",
        "TEST is not opened: no card in this grant signs an activation or installs the "
        "shipping record.",
        "After this grant no Arxcovo service runs until a later step starts one. The test volume "
        "and its quota view are detached; S6-05-reattach has to check, attach and measure them "
        "again. The storage files and the recovery seed stay on disk.",
        "The first card starts only if the grant is long enough for the deadline that S6-10 names in "
        "its own text, even when every card before it takes its full time. The runner does not open "
        "the preparation file: that its deadline is no later is checked by S6-10 itself.",
        "If a card fails, S6-10-stop-recovery stops everything. It reports what it finds in the "
        "test directory and does not call that a pass; the disk cleanup timer stays held until "
        "its own recovery card runs.",
    )),
}

REVOKE_CARD = "S6-session2-grant-revoke"
INSTALL_CARD = "S6-session2-grant-install"
# Prepared Path A cards. Each needs its own approval and is never in a plan.
RECOVERY_CARDS = collections.OrderedDict((
    ("S6-05-rollback", "undo S6-05"),
    ("S6-06-rollback", "undo S6-06"),
    ("S6-rollback-legacy", "return to the old release, only before the first start of the new one"),
    ("S6-05-reattach", "after G2 or a reboot: check the test directory and take it back before "
                        "anything is mounted, attach what is missing of the storage and the network "
                        "namespace, and measure again"),
    ("S6-10-stop-recovery", "stop everything and take the test directory back, also with findings, "
                            "which it lists; TEST was never activated"),
    ("S6-14-restore-timer-prestage", "restore the disk cleanup timer after a stop"),
))
RECOVERY_CARD_IDS = frozenset(RECOVERY_CARDS)
RESERVED_CARD_IDS = frozenset({INSTALL_CARD, REVOKE_CARD})

# The only values that may differ between a review copy and its issued card.
NONCE_NAME = "CARD_NONCE_HEX"
BOOT_NAME = "CURRENT_BOOT_UUID"
ISSUED_NAME = "ISSUED_UTC_SECONDS"
OPEN_VALUES = {
    NONCE_NAME: re.compile(rb"[0-9a-f]{64}"),
    BOOT_NAME: re.compile(rb"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),
    ISSUED_NAME: re.compile(rb"[1-9][0-9]{9}"),
}

# Root-custody locations. A production plan must name exactly these.
PRODUCTION_PATHS = {
    "runner_path": "/usr/local/libexec/arxcovo-session2/session2-runner",
    "python_path": "/usr/local/libexec/arxcovo-session2/private/session2_runner.py",
    "plan_path": "/usr/local/libexec/arxcovo-session2/private/session2-plan.v2.json",
    "sudoers_path": "/etc/sudoers.d/arxcovo-session2",
    "state_dir": "/var/lib/arxcovo-session2",
    "review_dir": "/var/lib/arxcovo-session2/review",
    "cards_log_path": "/var/log/arxcovo-session2/cards.log",
    # the only copies of the plan inputs a card may read; the large images apart
    "inputs_dir": "/var/lib/arxcovo-session2-inputs",
    "large_dir": "/var/lib/arxcovo-session2-large",
}
PYTHON_EXE = "/usr/bin/python3"

_CARD_ID_RE = re.compile(r"S6-[A-Za-z0-9][A-Za-z0-9-]{0,62}", re.ASCII)
_SESSION1_RE = re.compile(r"S6-0[1-4](?![0-9]).*", re.ASCII)
_INPUT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", re.ASCII)
_HEX64_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)
_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.ASCII)
_PATH_RE = re.compile(r"(?:/[A-Za-z0-9_][A-Za-z0-9._-]{0,127})+", re.ASCII)
_LOGIN_RE = re.compile(r"[a-z_][a-z0-9_-]{0,31}", re.ASCII)
_HOST_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST_RE = re.compile(_HOST_LABEL + r"(?:\." + _HOST_LABEL + r")*", re.ASCII)
_RESERVED_LITERALS = frozenset({"all", "root", "localhost", "defaults"})

# What the install card compares of `sudo -l`, as grep -E and as Python read it: each line
# with a passwordless rule or default. With known rules also each line that denies a command,
# because a known rule may count on it.
SUDO_LINES = "NOPASSWD|!authenticate"
SUDO_LINES_KNOWN = SUDO_LINES + r"|^    \(.*[ ,]!"
MAX_KNOWN_RULES = 32
MAX_KNOWN_FILES = 64
_KNOWN_RULE_RE = re.compile(r"    \([^()]{1,200}\) ([ -~]{1,4000})", re.ASCII)
# One command of a line: tags, `!`, the command, then a regular expression up to its `$` or
# plain arguments, in which sudo escapes a comma.
_RULE_COMMAND_RE = re.compile(
    r"((?:[A-Z_]+: )*)(!?)((?:\\.|[^\\ ,])+)"
    r"(?: \^(?:\\.|[^\\$])*\$| (?!\^)(?:\\.|[^\\,])*)?(?:, (?=.)|$)", re.ASCII)
# A safety net: no known rule may start one of these, whatever a plan says.
_NEVER_KNOWN_RE = re.compile(
    r"/usr/local/libexec/arxcovo.*|.*/(?:(?:(?:r?ba|da|z|m?k|t?c|fi|a)?sh|busybox|toybox|env|sudo|su"
    r"|doas|pkexec|runuser|nsenter|chroot|systemd-run|find|xargs|python|pypy|perl|ruby|lua|luajit"
    r"|node|deno|bun|php|[gm]?awk)[0-9.]*)", re.ASCII)

class PlanError(ValueError):
    """The plan, a literal or an issued card failed validation."""


def _fail(message):
    raise PlanError(message)


def validate_owner_login(value):
    """Return a sudoers-safe literal login or raise.

    Mirrors ADR 0093: only a simple literal name. No `ALL`, aliases (upper
    case), `%group`, `#uid`, `+netgroup`, negation, escapes, wildcards,
    whitespace or shell metacharacters.
    """
    if not isinstance(value, str) or not _LOGIN_RE.fullmatch(value):
        _fail("owner_login must be a simple lower-case literal login")
    if value.lower() in _RESERVED_LITERALS:
        _fail("owner_login is a reserved token")
    return value


def validate_sudo_host(value):
    """Return a sudoers-safe literal DNS-style host token or raise."""
    if not isinstance(value, str) or len(value) > 253 or not _HOST_RE.fullmatch(value):
        _fail("sudo_host must be a simple lower-case DNS-style host token")
    if value.lower() in _RESERVED_LITERALS:
        _fail("sudo_host is a reserved token")
    if value.rsplit(".", 1)[-1].isdigit():
        _fail("sudo_host must not be an address or numeric token")
    return value


def validate_safe_path(value, field):
    if (not isinstance(value, str) or not _PATH_RE.fullmatch(value)
            or "/../" in value + "/" or "/./" in value + "/" or "//" in value):
        _fail(f"{field} must be a normalized absolute path of safe characters")
    return value


def validate_card_id(value):
    if not isinstance(value, str) or not _CARD_ID_RE.fullmatch(value):
        _fail("card id must match S6-<alnum/hyphen>")
    if value in RECOVERY_CARD_IDS:
        _fail(f"recovery card {value} must stay outside the Session 2 grant")
    if value in RESERVED_CARD_IDS:
        _fail(f"{value} is reserved for the grant itself")
    if _SESSION1_RE.fullmatch(value):
        _fail(f"{value} belongs to Session 1 and stays per-card Path A")
    return value


class Card:
    __slots__ = ("id", "review_sha256", "max_runtime_seconds", "recovery_card", "test_dir_open")

    def __init__(self, card_id, review_sha256, max_runtime_seconds, recovery_card,
                 test_dir_open=False):
        self.id = card_id
        self.review_sha256 = review_sha256
        self.max_runtime_seconds = max_runtime_seconds
        self.recovery_card = recovery_card
        self.test_dir_open = test_dir_open


class Input:
    """One plan input: the install card copies it into root custody and checks it."""
    __slots__ = ("name", "sha256", "size", "large", "path")

    def __init__(self, name, sha256, size, large, path):
        self.name = name
        self.sha256 = sha256
        self.size = size
        self.large = large
        self.path = path


class Plan:
    __slots__ = ("raw", "shape", "continuation", "boot_id", "issued_utc_epoch",
                 "expires_utc_epoch", "issued_boottime_s", "owner_login", "owner_uid", "owner_gid",
                 "sudo_host", "machine_id_sha256", "bundle_dir", "issued_dir",
                 "reviewed_evidence_sha256", "paths", "inputs", "cards", "known_rules",
                 "known_files")

    @property
    def expires_boottime_s(self):
        """The same deadline on the monotonic clock of the pinned boot."""
        return self.issued_boottime_s + self.expires_utc_epoch - self.issued_utc_epoch

    def __getattr__(self, name):  # paths.* convenience, e.g. plan.state_dir
        paths = object.__getattribute__(self, "paths")
        if name in paths:
            return paths[name]
        raise AttributeError(name)


def _int(obj, key, low, high):
    value = obj.get(key)
    if type(value) is not int or not low <= value <= high:
        _fail(f"{key} must be an integer in [{low}, {high}]")
    return value


def _exact_keys(obj, keys, where):
    if not isinstance(obj, dict):
        _fail(f"{where} must be an object")
    if set(obj) != set(keys):
        _fail(f"{where} keys must be exactly {sorted(keys)}")


def _no_duplicates(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            _fail(f"duplicate key {key!r}")
        out[key] = value
    return out


_PLAN_KEYS = ("schema", "shape", "boot_id", "issued_utc_epoch", "expires_utc_epoch",
              "issued_boottime_s", "owner_login", "owner_uid", "owner_gid", "sudo_host",
              "machine_id_sha256", "bundle_dir", "issued_dir", "reviewed_evidence_sha256", "paths",
              "inputs", "cards")
_CONTINUATION_KEYS = ("prior_plan_sha256", "prior_audit_sha256", "prior_plan_cards",
                      "completed_cards")
# No key for a recovery card or for open values: both are fixed above.
_CARD_KEYS = ("id", "review_sha256", "max_runtime_seconds")
_INPUT_KEYS = ("name", "sha256", "bytes", "large")


def _hex64(value, where):
    if not isinstance(value, str) or not _HEX64_RE.fullmatch(value):
        _fail(f"{where} must be 64 lower-case hex digits")
    return value


def _parse_card(obj, fixed):
    """`fixed` is the shape's entry at this position; the id must be that one."""
    _exact_keys(obj, _CARD_KEYS, f"card {fixed.id}")
    if validate_card_id(obj["id"]) != fixed.id:
        _fail(f"card {obj['id']} is not the shape's card {fixed.id}")
    sha = _hex64(obj["review_sha256"], f"{fixed.id}: review_sha256")
    runtime = _int(obj, "max_runtime_seconds", 1, MAX_CARD_RUNTIME_SECONDS)
    return Card(fixed.id, sha, runtime, fixed.recovery_card, fixed.test_dir_open)


def _parse_inputs(items, paths):
    if not isinstance(items, list) or len(items) > MAX_INPUTS:
        _fail(f"inputs must list at most {MAX_INPUTS} entries")
    parsed, total = [], {True: 0, False: 0}
    for item in items:
        _exact_keys(item, _INPUT_KEYS, "input")
        name, large = item["name"], item["large"]
        if not isinstance(name, str) or not _INPUT_RE.fullmatch(name):
            _fail("input name must be one plain file name")
        if type(large) is not bool:
            _fail(f"input {name}: large must be true or false")
        size = _int(item, "bytes", 1, MAX_LARGE_INPUT_BYTES if large else MAX_INPUT_BYTES)
        total[large] += size
        parsed.append(Input(name, _hex64(item["sha256"], f"input {name}: sha256"), size, large,
                            f"{paths['large_dir' if large else 'inputs_dir']}/{name}"))
    if len({entry.name for entry in parsed}) != len(parsed):
        _fail("input names must be unique")
    if total[False] > MAX_INPUTS_TOTAL_BYTES or total[True] > MAX_LARGE_INPUTS_TOTAL_BYTES:
        _fail("inputs exceed the fixed total size")
    return tuple(parsed)


def load_plan(data, production=True):
    """Parse and validate plan bytes. Raises PlanError on any deviation."""
    if not isinstance(data, (bytes, bytearray)) or not 0 < len(data) <= MAX_PLAN_BYTES:
        _fail("plan must be 1 byte to 256 KiB")
    try:
        obj = json.loads(bytes(data).decode("utf-8"), object_pairs_hook=_no_duplicates)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PlanError(f"plan is not UTF-8 JSON: {exc}") from None
    return validate_plan(obj, production=production)


def _parse_continuation(obj, shape):
    """Validate a continuation block and return (prior card ids, completed ids).

    The prior plan must have had this same shape; the completed ids must be a
    non-empty proper prefix of it, so the remaining cards are an exact
    contiguous suffix ending at the shape's last card.
    """
    if not shape.continuation:
        _fail("this shape cannot be continued: repeat it from its first card")
    _exact_keys(obj, _CONTINUATION_KEYS, "continuation")
    for key in ("prior_plan_sha256", "prior_audit_sha256"):
        _hex64(obj[key], f"continuation.{key}")
    prior, completed = obj["prior_plan_cards"], obj["completed_cards"]
    if not isinstance(prior, list) or not isinstance(completed, list):
        _fail("continuation card lists are malformed")
    if prior != [card.id for card in shape.cards]:
        _fail("continuation.prior_plan_cards must be exactly the shape's cards")
    if not 1 <= len(completed) < len(prior) or completed != prior[:len(completed)]:
        _fail("continuation.completed_cards must be a non-empty proper prefix of the prior order")
    return tuple(prior), tuple(completed)


def _parse_known_rules(obj):
    """The passwordless rules the login had before, as (lines, files).

    `lines` are fixed text, exactly as `sudo -l -U` prints them into a pipe and in that
    order. `files` names what is behind them: each command a line allows, and what such a
    script sources, with the resolved path and digest. So `ALL`, a pattern or a directory
    cannot be allowed: it cannot be named. A person reviews both; this is a safety net.
    """
    _exact_keys(obj, ("lines", "files"), "known_sudo_rules")
    lines, files = obj["lines"], obj["files"]
    if not isinstance(lines, list) or not 1 <= len(lines) <= MAX_KNOWN_RULES:
        _fail(f"known_sudo_rules.lines must list 1 to {MAX_KNOWN_RULES} lines")
    if not isinstance(files, list) or len(files) > MAX_KNOWN_FILES:
        _fail(f"known_sudo_rules.files must list at most {MAX_KNOWN_FILES} files")
    named = collections.OrderedDict()
    for entry in files:
        _exact_keys(entry, ("name", "path", "sha256"), "known file")
        name = validate_safe_path(entry["name"], "known file name")
        if name in named:
            _fail(f"known file {name} is listed twice")
        named[name] = (validate_safe_path(entry["path"], f"known file {name}: path"),
                       _hex64(entry["sha256"], f"known file {name}: sha256"))
    for line in lines:
        rule = _KNOWN_RULE_RE.fullmatch(line) if isinstance(line, str) else None
        if not rule or "@@" in line or not re.search(SUDO_LINES_KNOWN, line):
            _fail(f"not a line of `sudo -l` with a passwordless or denied command: {line!r}")
        text, end = rule.group(1), 0
        while end < len(text):
            command = _RULE_COMMAND_RE.match(text, end)
            if not command or "SETENV:" in command.group(1).split():
                _fail(f"known rule cannot be read or keeps the environment: {line!r}")
            end = command.end()
            if command.group(2):
                continue  # denied
            name = command.group(3)
            if name not in named:
                _fail(f"known rule allows {name!r}, which known_sudo_rules.files does not name")
            for path in (name, named[name][0]):
                if _NEVER_KNOWN_RE.fullmatch(path):
                    _fail(f"known rule allows {path}: never a shell, an interpreter or Arxcovo itself")
    return tuple(lines), tuple((name, *rest) for name, rest in named.items())


def validate_plan(obj, production=True):
    if not isinstance(obj, dict) or set(obj) - {"continuation", "known_sudo_rules"} != set(_PLAN_KEYS):
        _fail(f"plan keys must be exactly {sorted(_PLAN_KEYS)} (plus optional continuation and "
              "known_sudo_rules)")
    if obj["schema"] != PLAN_SCHEMA:
        _fail(f"schema must be {PLAN_SCHEMA}")
    plan = Plan()
    plan.raw = obj
    if not isinstance(obj["shape"], str) or obj["shape"] not in SHAPES:
        _fail(f"shape must be one of {sorted(SHAPES)}")
    plan.shape = obj["shape"]
    shape = SHAPES[plan.shape]
    boot_id = obj["boot_id"]
    if not isinstance(boot_id, str) or not _UUID_RE.fullmatch(boot_id):
        _fail("boot_id must be a lower-case UUID")
    plan.boot_id = boot_id
    plan.issued_utc_epoch = _int(obj, "issued_utc_epoch", 1_000_000_000, 9_999_999_999)
    plan.expires_utc_epoch = _int(obj, "expires_utc_epoch", 1_000_000_000, 9_999_999_999)
    ttl = plan.expires_utc_epoch - plan.issued_utc_epoch
    if not 0 < ttl <= MAX_TTL_SECONDS:
        _fail("expires_utc_epoch must be within 4 h after issued_utc_epoch")
    plan.issued_boottime_s = _int(obj, "issued_boottime_s", 1, 1_000_000_000)
    plan.owner_login = validate_owner_login(obj["owner_login"])
    plan.owner_uid = _int(obj, "owner_uid", 1, 2**31 - 2)
    plan.owner_gid = _int(obj, "owner_gid", 1, 2**31 - 2)
    plan.sudo_host = validate_sudo_host(obj["sudo_host"])
    plan.machine_id_sha256 = _hex64(obj["machine_id_sha256"], "machine_id_sha256")
    # Fixed text: shown in the approval text and written to the audit; no card opens it.
    plan.reviewed_evidence_sha256 = _hex64(obj["reviewed_evidence_sha256"],
                                           "reviewed_evidence_sha256")
    plan.bundle_dir = validate_safe_path(obj["bundle_dir"], "bundle_dir")
    plan.issued_dir = validate_safe_path(obj["issued_dir"], "issued_dir")
    paths = obj["paths"]
    _exact_keys(paths, tuple(PRODUCTION_PATHS), "paths")
    plan.paths = {key: validate_safe_path(paths[key], key) for key in PRODUCTION_PATHS}
    if production and plan.paths != PRODUCTION_PATHS:
        _fail("production plan paths must equal the fixed root-custody paths")
    if not plan.paths["review_dir"].startswith(plan.paths["state_dir"] + "/"):
        _fail("review_dir must be inside state_dir")
    for owner_path in (plan.bundle_dir, plan.issued_dir):
        for key, root_path in plan.paths.items():
            if (owner_path == root_path or owner_path.startswith(root_path + "/")
                    or root_path.startswith(owner_path + "/")):
                _fail(f"owner-writable {owner_path} overlaps root custody {key}")
    plan.inputs = _parse_inputs(obj["inputs"], plan.paths)
    plan.continuation = (_parse_continuation(obj["continuation"], shape)
                         if "continuation" in obj else None)
    plan.known_rules, plan.known_files = (
        _parse_known_rules(obj["known_sudo_rules"]) if "known_sudo_rules" in obj else ((), ()))
    done = len(plan.continuation[1]) if plan.continuation else 0
    expected, cards = shape.cards[done:], obj["cards"]
    if not isinstance(cards, list) or len(cards) != len(expected):
        _fail(f"cards must be exactly {[card.id for card in expected]}")
    plan.cards = tuple(_parse_card(card, fixed) for card, fixed in zip(cards, expected))
    return plan


def plan_sha256(data):
    return hashlib.sha256(bytes(data)).hexdigest()


def max_card_runtime(plan):
    return max(card.max_runtime_seconds for card in plan.cards)


def clock_refusal(plan, wall, boottime, reserve=0):
    """Why no card may start now, or None. `wall` is UTC seconds, `boottime` the
    monotonic seconds since boot (CLOCK_BOOTTIME). Both are checked, so setting
    the wall clock back gains no time. The caller confirms the boot ID first:
    a monotonic value means nothing on another boot. `reserve` is what the card
    needs before the grant ends (`deadline_reserve`)."""
    if wall < plan.issued_utc_epoch or boottime < plan.issued_boottime_s:
        return "clock_before_issue"
    if wall > plan.expires_utc_epoch or boottime > plan.expires_boottime_s:
        return "deadline_passed"
    if wall + reserve > plan.expires_utc_epoch or boottime + reserve > plan.expires_boottime_s:
        return "card_deadline_after_grant"
    return None


# ---- What the text of a plan card may name ----
#
# Cards run with the working directory `/` and name only absolute, normalized,
# literal paths under PATH_ROOTS, none of them writable by the owner login. This
# finds mistakes. It is not a security boundary: a path assembled at run time
# passes. The boundary is that each card is reviewed, pinned by digest and
# approved, and that its inputs are root-owned copies.
PATH_ROOTS = ("/dev", "/etc", "/proc", "/run", "/srv", "/sys", "/usr", "/var/lib", "/var/log",
              "/bin", "/sbin", "/lib", "/lib64")
OWNER_WRITABLE = ("/home", "/tmp", "/var/tmp", "/dev/shm", "/dev/mqueue", "/run/user", "/run/lock",
                  "/dev/fd", "/dev/stdin", "/dev/pts", "/dev/tty")
# a path starts after anything but a name character, `/`, or a closing bracket
PATH_TOKEN_RE = re.compile(r"(?=(?<![A-Za-z0-9_.\-/*})\]])(/[^\s'\"`;|&<>(),]*))", re.ASCII)
_OPTION_PATH_RE = re.compile(r"((?:^|\s)-[A-Za-z]+)(?=/)", re.ASCII)  # -C/path, -rf/path
_VAGUE_PATH_RE = re.compile(r"/[^/]*[*?\[{\\].*|/[^/]+/[^/]*[*?\[{\\].*|/(?:dev|run|srv)/\$.*", re.ASCII)
_PROC_OWNER_RE = re.compile(r"/proc/[^/]+/(?:task/[^/]+/)?(?:cwd|root|exe|fd|fdinfo|map_files)(?:/.*)?",
                            re.ASCII)
_HIDDEN_PATH_RES = (
    ("a path that is not absolute and normalized",
     re.compile(r"(?<![\w.])\.\.?/|/\.\.?(?![\w.])")),
    ("a home or temporary directory variable",
     re.compile(r"\$\{?!?(?:HOME|OLDPWD|PWD|TMPDIR|TEMP|TMP|XDG_[A-Z_]+|SUDO_[A-Z]+|USER|LOGNAME)\b")),
    ("a tilde path", re.compile(r"(?:^|[\s:'\"(])~(?=/|[a-z_])|=~(?=/)", re.MULTILINE)),
    ("a home or temporary directory helper",
     re.compile(r"\bexpanduser\b|\bgetpwuid\b|\bgetpwnam\b|\.home\(|\btempfile\b")),
    ("mktemp without a root-only directory",
     re.compile(r"\bmktemp\b(?!(?:\s+(?:-d|-q|--))*\s+['\"]?/(?:run|srv|var/lib)/)")),
)
_DECLARED = r"^\s*(?:(?:export|readonly|local|declare|typeset)\s+(?:-[A-Za-z]+\s+)*)?"
DEADLINE_RE = re.compile(
    _DECLARED + r"((?:[A-Z0-9]+_)*(?:DEADLINE|EXPIR[A-Z]*|LIFETIME|TTL|TIMEOUT|VALID_FOR)"
    r"(?:_[A-Z0-9_]*)?)=(.*)$", re.ASCII | re.MULTILINE)
_OPEN_LINE_RE = re.compile(_DECLARED + r"([A-Z][A-Z0-9_]*)=\s*(?:#.*)?$", re.ASCII | re.MULTILINE)
# What no card of G1 or G2 may name, except to say that it is absent.
_FORBIDDEN = (("sign-activation", "may sign an activation"),
              ("shipping-credential-history", "may name the shipping record"))
_RECORD_ABSENT_RE = re.compile(
    r"^absent ['\"]?/etc/arxcovo/shipping-credential-history\.v1['\"]?$", re.MULTILINE)


def under(path, root):
    return path == root or path.startswith(root + "/")


def _without_take_back(text, card):
    """`text` with the exact reviewed block blanked out, in a card that may carry it."""
    begin, end = (f"# {word} shared:{TAKE_BACK_BLOCK}" for word in ("BEGIN", "END"))
    lines = text.split("\n")
    if card.id not in TAKE_BACK_CARDS or lines.count(begin) != 1 or lines.count(end) != 1:
        return text
    first, last = lines.index(begin), lines.index(end)
    block = "\n".join(lines[first:last + 1]) + "\n"
    if hashlib.sha256(block.encode("ascii")).hexdigest() != TAKE_BACK_BLOCK_SHA256:
        return text
    return "\n".join(lines[:first] + [""] * (last + 1 - first) + lines[last + 1:])


def _writable(card, plan):
    return (OWNER_WRITABLE + (plan.bundle_dir, plan.issued_dir)
            + (TEST_DIRS if card.test_dir_open else ()))


def path_refusal(token, card, plan):
    """Why this card may not name this path, or None."""
    path = re.sub(r"/+", "/", token)
    if path == "/" or re.fullmatch(r"/@[A-Za-z0-9_-]*", path):  # the latter: a btrfs subvolume
        return None
    if _VAGUE_PATH_RE.fullmatch(path):
        return "does not say which location it means"
    path = path.rstrip("/:")
    head, _, rest = path.partition(":")  # `/a:/b` and `/a:ro`; `/b` is looked at on its own
    head = head.rstrip("/")
    for root in (plan.inputs_dir, plan.large_dir):
        if under(head, root):
            named = head in {entry.path for entry in plan.inputs} and (not rest or rest[0] == "/")
            return None if named else "is not a plan input"
    if any(under(path, root) or under(head, root) for root in _writable(card, plan)) \
            or _PROC_OWNER_RE.fullmatch(head):
        return "is writable by the owner login"
    path = head
    if not any(under(path, root) for root in PATH_ROOTS):
        return "is outside the root-only locations"
    return None


def check_card_text(review, card, plan):
    """Refuse a plan card's review copy that names an owner-writable path, reads
    an input other than the root-custody copies, leaves another value open, signs
    an activation or names the shipping record. The runner calls this on the
    root-owned review copy before every start; the renderer calls it before the
    approval. It reads the text as bash does: with continued lines joined."""
    try:
        text = bytes(review).decode("ascii")
    except UnicodeDecodeError:
        raise PlanError(f"{card.id}: review copy must be ASCII") from None
    if re.search(r"[^\n\t\x20-\x7e]", text):
        _fail(f"{card.id}: review copy contains a control character")
    if "@@" in text:
        _fail(f"{card.id}: review copy still has an unfilled @@ placeholder")
    text = _without_take_back(text, card).replace("\\\n", "\0")
    plain = text.replace("\0", "")
    for match in _OPEN_LINE_RE.finditer(plain):
        if match.group(1) not in OPEN_VALUES:
            _fail(f"{card.id}: open value {match.group(1)} is not allowed; only "
                  f"{sorted(OPEN_VALUES)} may vary")
    for word, what in _FORBIDDEN:
        if word in _RECORD_ABSENT_RE.sub("", plain):
            _fail(f"{card.id}: no card of shape {plan.shape} {what}")
    from_root = re.compile(r"(?<![\w./$}-])(?:" + "|".join(
        re.escape(root[1:]) for root in _writable(card, plan)) + r")(?=/)")
    number = 0
    for line in text.split("\n"):
        number, first = number + 1 + line.count("\0"), number + 1
        line = _OPTION_PATH_RE.sub(r"\1 ", line.replace("\0", ""))
        for what, pattern in (*_HIDDEN_PATH_RES, ("a path without its first slash", from_root)):
            if pattern.search(line):
                _fail(f"{card.id}: line {first} uses {what}")
        for match in PATH_TOKEN_RE.finditer(line):
            why = path_refusal(match.group(1), card, plan)
            if why:
                _fail(f"{card.id}: line {first} names {match.group(1)}, which {why}")


def deadline_reserve(review, card, plan):
    """Seconds that must be left in the grant when this card starts, or 0 if it
    sets no deadline: its longest deadline, which it may set as late as the end
    of its own runtime. Refuses one that is unknown, not a plain number, over its
    fixed cap or longer than the whole grant.

    It sees only a line `NAME=SECONDS` whose name says that it is a deadline, and
    refuses a card of DEADLINE_CARDS without its line. A deadline that is computed,
    named otherwise or read from an input is not seen: the card must compare it
    with its line, and the card review must check that it does."""
    longest, names = 0, set()
    for match in DEADLINE_RE.finditer(bytes(review).decode("ascii").replace("\\\n", "")):
        name, value = match.groups()
        if name not in DEADLINE_LIMITS:
            _fail(f"{card.id}: deadline {name} has no fixed upper limit")
        limit = min(DEADLINE_LIMITS[name], plan.expires_utc_epoch - plan.issued_utc_epoch)
        if not re.fullmatch(r"[1-9][0-9]{0,8}", value) or int(value) > limit:
            _fail(f"{card.id}: {name} must be a plain number of at most {limit}")
        longest = max(longest, int(value))
        names.add(name)
    if card.id in DEADLINE_CARDS and DEADLINE_CARDS[card.id] not in names:
        _fail(f"{card.id}: needs a line {DEADLINE_CARDS[card.id]}=SECONDS")
    return longest + card.max_runtime_seconds if longest else 0


def time_needed(reviews, plan, index=0):
    """Seconds that must be left when card `index` starts, so that this card and each
    later one that sets a deadline still can, even if every card before it takes its
    full time. `reviews`: {card id: review bytes} of the cards from `index` on. The
    first card of a grant so refuses before anything is changed or handed over."""
    needed = before = 0
    for card in plan.cards[index:]:
        reserve = deadline_reserve(reviews[card.id], card, plan)
        needed = max(needed, before + reserve if reserve else 0)
        before += card.max_runtime_seconds
    return needed


def _placeholder(name):
    return name.encode("ascii") + b"="


def check_issued_card(review, issued, card, now, used_nonces, boot_id):
    """Compare an issued card with its audited review copy, line by line.

    Every line must be byte-identical, except that each `NAME=` line of
    OPEN_VALUES in the review copy must become `NAME=<value>`: a fresh nonce,
    the plan's boot ID and a current issue time. Returns {name: value}.
    """
    for label, blob in (("review", review), ("issued", issued)):
        if not isinstance(blob, (bytes, bytearray)):
            _fail(f"{label} card must be bytes")
        if not 0 < len(blob) <= MAX_CARD_BYTES:
            _fail(f"{label} card must be 1 byte to 1 MiB")
        if b"\0" in blob:
            _fail(f"{label} card contains NUL")
        if not blob.endswith(b"\n"):
            _fail(f"{label} card must end with a newline")
    review_lines = bytes(review).split(b"\n")
    issued_lines = bytes(issued).split(b"\n")
    if len(review_lines) != len(issued_lines):
        _fail(f"{card.id}: issued card has {len(issued_lines) - 1} lines, "
              f"review copy {len(review_lines) - 1}")
    slots = {}
    for index, line in enumerate(review_lines):
        for name in OPEN_VALUES:
            if line == _placeholder(name):
                if name in slots:
                    _fail(f"{card.id}: review copy repeats the {name}= placeholder")
                slots[name] = index
    missing = sorted(set(OPEN_VALUES) - set(slots))
    if missing:
        _fail(f"{card.id}: review copy lacks placeholder lines for {missing}")
    by_index = {index: name for name, index in slots.items()}
    values = {}
    for index, (want, got) in enumerate(zip(review_lines, issued_lines)):
        name = by_index.get(index)
        if name is None:
            if want != got:
                _fail(f"{card.id}: line {index + 1} differs from the review copy")
            continue
        prefix = _placeholder(name)
        if not got.startswith(prefix):
            _fail(f"{card.id}: line {index + 1} must assign {name}")
        value = got[len(prefix):]
        if not OPEN_VALUES[name].fullmatch(value):
            _fail(f"{card.id}: line {index + 1} is not a valid {name}")
        values[name] = value.decode("ascii")
    if values[BOOT_NAME] != boot_id:
        _fail(f"{card.id}: {BOOT_NAME} is not the plan's boot")
    if not now - EPOCH_PAST_SLACK <= int(values[ISSUED_NAME]) <= now + EPOCH_FUTURE_SLACK:
        _fail(f"{card.id}: {ISSUED_NAME} is outside "
              f"[now-{EPOCH_PAST_SLACK}, now+{EPOCH_FUTURE_SLACK}]")
    if values[NONCE_NAME] in used_nonces:
        _fail(f"{card.id}: {NONCE_NAME} was already used")
    return values
