"""Session 2 plan schema, sudoers literal validators and the issued-card diff.

This module is the single source for what a `session2-plan.v1.json` may say.
`build_runner.py` bundles it verbatim into the pinned root runner, so it must
stay standard-library only and must not import other project modules.

Everything here is **unverified on real hardware**.
"""

import datetime
import hashlib
import json
import re

PLAN_SCHEMA = "arxcovo.session2-plan.v1"
MAX_PLAN_BYTES = 256 * 1024
MAX_CARD_BYTES = 1024 * 1024
MAX_CARDS = 64
MAX_TTL_SECONDS = 4 * 3600
MAX_CARD_RUNTIME_SECONDS = 4 * 3600
EPOCH_PAST_SLACK = 900
EPOCH_FUTURE_SLACK = 60

FIRST_CARD = "S6-05"
LAST_CARD = "S6-14-restore-timer"
REVOKE_CARD = "S6-session2-grant-revoke"
INSTALL_CARD = "S6-session2-grant-install"
RECOVERY_CARD_IDS = frozenset({
    "S6-10-stop-recovery",
    "S6-14-restore-timer-prestage",
    "S6-rollback-legacy",
})
RESERVED_CARD_IDS = frozenset({INSTALL_CARD, REVOKE_CARD})
NONCE_NAME = "CARD_NONCE_HEX"

# Root-custody locations. A production plan must name exactly these.
PRODUCTION_PATHS = {
    "runner_path": "/usr/local/libexec/arxcovo-session2/session2-runner",
    "python_path": "/usr/local/libexec/arxcovo-session2/private/session2_runner.py",
    "plan_path": "/usr/local/libexec/arxcovo-session2/private/session2-plan.v1.json",
    "sudoers_path": "/etc/sudoers.d/arxcovo-session2",
    "state_dir": "/var/lib/arxcovo-session2",
    "review_dir": "/var/lib/arxcovo-session2/review",
    "cards_log_path": "/var/log/arxcovo-session2/cards.log",
}
PYTHON_EXE = "/usr/bin/python3"

_CARD_ID_RE = re.compile(r"S6-[A-Za-z0-9][A-Za-z0-9-]{0,62}", re.ASCII)
_SESSION1_RE = re.compile(r"S6-0[1-4](?![0-9]).*", re.ASCII)
_VAR_RE = re.compile(r"[A-Z][A-Z0-9_]{0,63}", re.ASCII)
_HEX64_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)
_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.ASCII)
_PATH_RE = re.compile(r"(?:/[A-Za-z0-9_][A-Za-z0-9._-]{0,127})+", re.ASCII)
_LOGIN_RE = re.compile(r"[a-z_][a-z0-9_-]{0,31}", re.ASCII)
_HOST_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST_RE = re.compile(_HOST_LABEL + r"(?:\." + _HOST_LABEL + r")*", re.ASCII)
_RESERVED_LITERALS = frozenset({"all", "root", "localhost", "defaults"})

SUBSTITUTION_KINDS = {
    "hex64": re.compile(rb"[0-9a-f]{64}"),
    "utc_epoch": re.compile(rb"[1-9][0-9]{9}"),
    "uuid": re.compile(rb"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),
    # Issuance timestamps: both kinds must fall inside the freshness window.
    "utc_ts": re.compile(rb"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"),
    # A past, recorded timestamp (e.g. a Session 1 backup time): calendar check only.
    "historical_utc_ts": re.compile(rb"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"),
    "uint": re.compile(rb"0|[1-9][0-9]{0,18}"),
}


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


class Substitution:
    __slots__ = ("name", "kind")

    def __init__(self, name, kind):
        self.name = name
        self.kind = kind


class Card:
    __slots__ = ("id", "review_sha256", "max_runtime_seconds", "recovery_card",
                 "allowed_substitutions")

    def __init__(self, card_id, review_sha256, max_runtime_seconds, recovery_card,
                 allowed_substitutions):
        self.id = card_id
        self.review_sha256 = review_sha256
        self.max_runtime_seconds = max_runtime_seconds
        self.recovery_card = recovery_card
        self.allowed_substitutions = allowed_substitutions


class Plan:
    __slots__ = ("raw", "continuation", "boot_id", "issued_utc_epoch", "expires_utc_epoch", "owner_login",
                 "owner_uid", "owner_gid", "sudo_host", "machine_id_sha256", "bundle_dir",
                 "issued_dir", "paths", "cards")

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


_PLAN_KEYS = ("schema", "boot_id", "issued_utc_epoch", "expires_utc_epoch", "owner_login",
              "owner_uid", "owner_gid", "sudo_host", "machine_id_sha256", "bundle_dir",
              "issued_dir", "paths", "cards")
_CONTINUATION_KEYS = ("prior_plan_sha256", "prior_audit_sha256", "prior_plan_cards",
                      "completed_cards")
_CARD_KEYS = ("id", "review_sha256", "max_runtime_seconds", "recovery_card",
              "allowed_substitutions")


def _parse_card(obj, index):
    _exact_keys(obj, _CARD_KEYS, f"cards[{index}]")
    card_id = validate_card_id(obj["id"])
    sha = obj["review_sha256"]
    if not isinstance(sha, str) or not _HEX64_RE.fullmatch(sha):
        _fail(f"{card_id}: review_sha256 must be 64 lower-case hex digits")
    runtime = _int(obj, "max_runtime_seconds", 1, MAX_CARD_RUNTIME_SECONDS)
    recovery = obj["recovery_card"]
    if recovery not in RECOVERY_CARD_IDS:
        _fail(f"{card_id}: recovery_card must name one of {sorted(RECOVERY_CARD_IDS)}")
    subs = obj["allowed_substitutions"]
    if not isinstance(subs, list) or not 1 <= len(subs) <= 16:
        _fail(f"{card_id}: allowed_substitutions must list 1 to 16 entries")
    parsed, names = [], set()
    for sub in subs:
        _exact_keys(sub, ("name", "kind"), f"{card_id} substitution")
        name, kind = sub["name"], sub["kind"]
        if not isinstance(name, str) or not _VAR_RE.fullmatch(name):
            _fail(f"{card_id}: substitution name must be an upper-case shell variable")
        if kind not in SUBSTITUTION_KINDS:
            _fail(f"{card_id}: unknown substitution kind {kind!r}")
        if name in names:
            _fail(f"{card_id}: duplicate substitution {name}")
        names.add(name)
        parsed.append(Substitution(name, kind))
    if not any(s.name == NONCE_NAME and s.kind == "hex64" for s in parsed):
        _fail(f"{card_id}: {NONCE_NAME} (hex64) substitution is required")
    return Card(card_id, sha, runtime, recovery, tuple(parsed))


def load_plan(data, production=True):
    """Parse and validate plan bytes. Raises PlanError on any deviation."""
    if not isinstance(data, (bytes, bytearray)) or not 0 < len(data) <= MAX_PLAN_BYTES:
        _fail("plan must be 1 byte to 256 KiB")
    try:
        obj = json.loads(bytes(data).decode("utf-8"), object_pairs_hook=_no_duplicates)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PlanError(f"plan is not UTF-8 JSON: {exc}") from None
    return validate_plan(obj, production=production)


def _parse_continuation(obj):
    """Validate a continuation block and return (prior card ids, completed ids).

    The prior plan's ids must form a valid full Session 2 order; the completed
    ids must be a non-empty proper prefix of it, so the remaining cards are an
    exact contiguous suffix ending at the last card.
    """
    _exact_keys(obj, _CONTINUATION_KEYS, "continuation")
    for key in ("prior_plan_sha256", "prior_audit_sha256"):
        if not isinstance(obj[key], str) or not _HEX64_RE.fullmatch(obj[key]):
            _fail(f"continuation.{key} must be 64 lower-case hex digits")
    prior, completed = obj["prior_plan_cards"], obj["completed_cards"]
    if (not isinstance(prior, list) or not 2 <= len(prior) <= MAX_CARDS
            or not isinstance(completed, list)):
        _fail("continuation card lists are malformed")
    prior = [validate_card_id(card) for card in prior]
    if len(set(prior)) != len(prior) or prior[0] != FIRST_CARD or prior[-1] != LAST_CARD:
        _fail(f"continuation.prior_plan_cards must run {FIRST_CARD} to {LAST_CARD} once each")
    if not 1 <= len(completed) < len(prior) or completed != prior[:len(completed)]:
        _fail("continuation.completed_cards must be a non-empty proper prefix of the prior order")
    return tuple(prior), tuple(completed)


def validate_plan(obj, production=True):
    if not isinstance(obj, dict) or set(obj) not in (set(_PLAN_KEYS),
                                                     set(_PLAN_KEYS) | {"continuation"}):
        _fail(f"plan keys must be exactly {sorted(_PLAN_KEYS)} (plus optional continuation)")
    if obj["schema"] != PLAN_SCHEMA:
        _fail(f"schema must be {PLAN_SCHEMA}")
    plan = Plan()
    plan.raw = obj
    boot_id = obj["boot_id"]
    if not isinstance(boot_id, str) or not _UUID_RE.fullmatch(boot_id):
        _fail("boot_id must be a lower-case UUID")
    plan.boot_id = boot_id
    plan.issued_utc_epoch = _int(obj, "issued_utc_epoch", 1_000_000_000, 9_999_999_999)
    plan.expires_utc_epoch = _int(obj, "expires_utc_epoch", 1_000_000_000, 9_999_999_999)
    ttl = plan.expires_utc_epoch - plan.issued_utc_epoch
    if not 0 < ttl <= MAX_TTL_SECONDS:
        _fail("expires_utc_epoch must be within 4 h after issued_utc_epoch")
    plan.owner_login = validate_owner_login(obj["owner_login"])
    plan.owner_uid = _int(obj, "owner_uid", 1, 2**31 - 2)
    plan.owner_gid = _int(obj, "owner_gid", 1, 2**31 - 2)
    plan.sudo_host = validate_sudo_host(obj["sudo_host"])
    mid = obj["machine_id_sha256"]
    if not isinstance(mid, str) or not _HEX64_RE.fullmatch(mid):
        _fail("machine_id_sha256 must be 64 lower-case hex digits")
    plan.machine_id_sha256 = mid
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
    continuation = obj.get("continuation")
    plan.continuation = None if continuation is None else _parse_continuation(continuation)
    if "continuation" in obj and continuation is None:
        _fail("continuation must be an object when present")
    cards = obj["cards"]
    minimum = 1 if plan.continuation else 2
    if not isinstance(cards, list) or not minimum <= len(cards) <= MAX_CARDS:
        _fail(f"cards must list {minimum} to {MAX_CARDS} entries")
    plan.cards = tuple(_parse_card(card, i) for i, card in enumerate(cards))
    ids = [card.id for card in plan.cards]
    if len(set(ids)) != len(ids):
        _fail("card ids must be unique")
    if plan.continuation:
        prior, completed = plan.continuation
        if tuple(ids) != prior[len(completed):]:
            _fail("continuation cards must be exactly the remaining suffix of the prior order")
    elif ids[0] != FIRST_CARD or ids[-1] != LAST_CARD:
        _fail(f"Session 2 runs {FIRST_CARD} first and {LAST_CARD} last")
    return plan


def plan_sha256(data):
    return hashlib.sha256(bytes(data)).hexdigest()


def max_card_runtime(plan):
    return max(card.max_runtime_seconds for card in plan.cards)


def _placeholder(name):
    return name.encode("ascii") + b"="


def check_issued_card(review, issued, card, now, used_nonces):
    """Compare an issued card with its audited review copy, line by line.

    Every line must be byte-identical, except that each allowlisted
    `NAME=` placeholder line in the review copy must become `NAME=<value>`
    with a value that fully matches its kind. Returns {name: value}.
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
    kinds = {sub.name: sub.kind for sub in card.allowed_substitutions}
    slots = {}
    for index, line in enumerate(review_lines):
        for name in kinds:
            if line == _placeholder(name):
                if name in slots:
                    _fail(f"{card.id}: review copy repeats the {name}= placeholder")
                slots[name] = index
    missing = sorted(set(kinds) - set(slots))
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
        if not SUBSTITUTION_KINDS[kinds[name]].fullmatch(value):
            _fail(f"{card.id}: line {index + 1} {name} is not a valid {kinds[name]}")
        text = value.decode("ascii")
        moment = int(text) if kinds[name] == "utc_epoch" else None
        if kinds[name] in ("utc_ts", "historical_utc_ts"):
            try:
                parsed = datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
            except ValueError:
                raise PlanError(f"{card.id}: {name} is not a real UTC timestamp") from None
            if kinds[name] == "utc_ts":
                moment = int(parsed.replace(tzinfo=datetime.timezone.utc).timestamp())
        if moment is not None and not (
                now - EPOCH_PAST_SLACK <= moment <= now + EPOCH_FUTURE_SLACK):
            _fail(f"{card.id}: {name} is outside [now-{EPOCH_PAST_SLACK}, now+{EPOCH_FUTURE_SLACK}]")
        values[name] = text
    if values[NONCE_NAME] in used_nonces:
        _fail(f"{card.id}: {NONCE_NAME} was already used")
    return values
