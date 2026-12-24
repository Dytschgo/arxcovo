"""Lint the whole Session 2 card set before any review or approval. No root, no host.

    python3 -I -B lint_cards.py CARDSET_DIR [--rendered] [--plan PLAN ...]
    python3 -I -B lint_cards.py --print-block NAME
    python3 -I -B lint_cards.py --print-approvals

PROPOSED, NOT APPROVED (ADR 0093, amendment of 2026-12-24).

CARDSET_DIR holds:
  cards/<card-id>.sh   every plan card of every shape and every recovery card,
                       and nothing else (the list is `plan_schema.SHAPES` and
                       `plan_schema.RECOVERY_CARDS`, never a list of its own)
  cardset.v1.json      measured and policy fields, placeholders, relations
  approvals.txt        the text of --print-approvals

`cardset.v1.json`:
  fields        [{"name": .., "group": ..}]; the group decides whether a field is
                measured or policy (FIELD_GROUPS), so nobody labels it by hand
  placeholders  {NAME: {"field": field or null, "cards": [exactly the cards using it]}}
  relations     [{"must": "match" or "differ", "a": [card, CONSTANT], "b": [card, CONSTANT]}]

With --rendered the placeholders are filled in: none may remain, and the dummy
fill of rule 5 is skipped. --plan also runs the runner's own text check with the
plan's real directories and inputs.

WHAT THIS IS NOT: the lint reads text. It finds a forgotten or altered piece; it
does not prove that a card does what it should, and an author who hides a path
or a command from it can. Rule 2 follows only fixed `NAME='/path'` variables and
refuses the common shell ways to build a path at run time; Python code, values
joined without a slash and command output are left to the card review. A pass
prints that (`REVIEW_NOTE`). The rule numbers are those of
section 10 of the options memo; README.md has the table. Everything here is
**unverified on real hardware**.
"""

import argparse
import json
import re
import sys
from pathlib import Path

# `python3 -I` leaves the script's own directory off sys.path; add only that one.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import plan_schema as schema
import render_grant as render
import shared_blocks as shared

CARDSET_SCHEMA = "arxcovo.session2-cardset.v1"

PLAN_CARDS = tuple(card.id for shape in schema.SHAPES.values() for card in shape.cards)
ALL_CARDS = PLAN_CARDS + tuple(schema.RECOVERY_CARDS)

# Rules 9 and 10. Where each kind of host-record value comes from.
FIELD_GROUPS = {
    "mounts": "measured", "loops": "measured", "directories": "measured", "images": "measured",
    "acls": "measured", "state_directory": "measured", "asset_directory": "measured",
    "network_namespace": "measured",
    "launcher_arguments": "policy", "group_ids": "policy", "workload": "policy",
    "publisher_pins": "policy", "quotas": "policy",
}
MEASURING_CARDS = ("S6-08", "S6-05-reattach")  # print the values
COMPARING_CARDS = ("S6-08-handover",)  # measure again and compare

# Rule 8. Cards that move custody or touch the cleanup timer, whatever their text.
WORKLOAD_CARDS = ("S6-08-handover", "S6-09", "S6-10-close", "S6-14-restore-timer",
                  "S6-05-rollback", "S6-05-reattach", "S6-rollback-legacy",
                  "S6-14-restore-timer-prestage", "S6-10-stop-recovery")
# Rule 2. Recovery cards that can run while the owner login can write the test
# directory; those not in `schema.TAKE_BACK_CARDS` may not name it at all.
OPEN_RECOVERY_CARDS = ("S6-10-stop-recovery", "S6-14-restore-timer-prestage")
# What must be stopped and named by a card before it takes the directory back.
TAKE_BACK_STOPS = ("arxcovo-writer-provision.socket", "arxcovo.slice", "populated 0")
# How each card must call the block. With findings `strict` fails and `report` does not:
# with `report` in a plan card the grant would go on after a finding.
TAKE_BACK_MODES = {"S6-10-close": "strict", "S6-05-reattach": "strict", "S6-10-stop-recovery": "report"}
# Rule 13. Cards that start or stop the services.
SERVICE_CARDS = ("S6-10", "S6-10-close", "S6-10-stop-recovery")
# Rule 14. The only card that runs before the volumes exist, and the two floors.
FIRST_STORAGE_CARD, FREE_GIB_FIRST, FREE_GIB_LATER = "S6-05", 250, 100
# Rule 15. Stop, teardown and recovery cards.
NEVER_REFUSE_ON_CAPACITY = ("S6-10-close", "S6-14-restore-timer") + tuple(schema.RECOVERY_CARDS)
REVIEW_NOTE = ("note paths built at run time are not all found: Python code, values joined without "
               "a slash and command output are left to the card review")

# Rule 2, paths built at run time. `$NAME/` and `$(..)/`, also with a quote between.
_VARIABLE_PATH_RE = re.compile(
    r"""\$(?:\{([^}]*)\}|([A-Za-z_][A-Za-z0-9_]*|[0-9@*#?!-]))["']*(/+[^\s'"`;|&<>(),]*)""")
_FIXED_PATH_RE = re.compile(
    r"""^(?:readonly\s+)?([A-Za-z_][A-Za-z0-9_]*)=(['"]?)(/[A-Za-z0-9_.@:/+-]*)\2$""")
_CD_RE = re.compile(r"(?:^|[;&|({]|\b(?:then|do|else)\s)\s*(?:cd|pushd)(?:\s+--)?(?:\s+([^\s;&|)]+)|\s*$)")
_RUNTIME_PATH_RES = (
    ("eval", re.compile(r"(?:^|[;&|({]|\b(?:then|do|else)\s)\s*eval\b")),
    ("source", re.compile(r"(?:^|[;&|({]|\b(?:then|do|else)\s)\s*(?:source|\.)\s")),
    ("a network or descriptor path", re.compile(r"/dev/(?:tcp|udp|fd|stdin)\b")),
    ("an escape inside $'..'", re.compile(r"\$'[^']*\\(?:[xuUc]|[0-7])")),
    ("a variable named by another one", re.compile(r"\$\{![A-Za-z_][A-Za-z0-9_]*\}")),
    ("printf -v", re.compile(r"\bprintf\s+-v\b")),
    ("command output as the start of a path", re.compile(r"""(?:\$\([^()]*\)|`[^`]*`)["']*/[\w.]""")),
)
_PLACEHOLDER_RE = re.compile(r"@@([A-Z][A-Z0-9_]*)@@")
_ANY_MARK_RE = re.compile(r"@@")
_BLOCK_RE = re.compile(r"^# (BEGIN|END) shared:(.*)$")
_BASH_DEF_RE = re.compile(r"^(\s*)(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\)\s*[{(]")
_BASH_KEYWORD_DEF_RE = re.compile(r"^\s*function\s+[A-Za-z_][A-Za-z0-9_]*\s*[{(]")
_PY_DEF_RE = re.compile(r"^(\s*)def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_CONSTANT_RE = re.compile(r"^(?:readonly\s+)?([A-Z][A-Z0-9_]*)='([^']*)'$")
_ASSIGN_RE = re.compile(r"^\s*(?:readonly\s+)?([A-Z][A-Z0-9_]*)=(.*)$")
_VACUOUS_RES = (
    re.compile(r"\b(?:all|any)\("),
    re.compile(r"\bwhile\b.*\bread\b"),
    re.compile(r"\bfor\s+\w+(?:\s*,\s*\w+)*\s+in\b.*(?:splitlines|readlines|\.split\(|stdin|open\()"),
    re.compile(r"\bfor\s+\w+\s+in\s+\$\("),
    re.compile(r"\b(?:mapfile|readarray)\b"),
)
_CAPACITY_RE = re.compile(
    r"MemAvailable|MemFree|MemTotal|/proc/meminfo|/proc/net\b|/sys/class/net|network-online|nm-online"
    r"|\b(?:free|vmstat|nproc|df|ping|ss|curl|wget|nmcli|resolvectl|networkctl)\s"
    r"|\bip\s+(?:-\S+\s+)*(?:a|addr|address|l|link|r|route|neigh)\b|\bgetent\s+(?:ahosts|hosts)\b"
    r"|\brequire_free_gib\b")
_TIMER_CHANGE_RE = re.compile(
    r"\bsystemctl\b.*\b(?:start|stop|restart|enable|disable|reenable|mask|unmask|revert)\b.*"
    r"snapper-cleanup")
_CUSTODY_CHANGE_RE = re.compile(
    r"\b(?:chown|chgrp|chmod|setfacl|umount|mount|mv|rm|losetup)\b.*/(?:srv|var/lib/arxcovo)\b")
_ENABLE_RE = re.compile(r"\bsystemctl\b.*\b(?:enable|reenable|preset|preset-all|add-wants|add-requires)\b")
_ENABLE_OK_RE = re.compile(
    r"^systemctl enable(?: --)?(?: '?(?:(?:[A-Za-z0-9-]|\\x2d)+\.mount|snapper-cleanup\.timer)'?)+$")
# A failing command inside `value=$(measure_x) || ...` does not stop measure_x: bash
# ignores `set -e` there, and `inherit_errexit` or `set -e` inside changes nothing.
_MEASURE_LINE_RE = re.compile(r"^local(?: [a-z_]+)+$|^.* \|\| return(?: [0-9]+)?$")
_ASSIGNED_OUTPUT_RE = re.compile(r"^[a-z_]+=[\"']?\$\(")
_RECORD_RE = re.compile(r"shipping-credential-history")
_RECORD_OK_RE = re.compile(r"^absent ['\"]?/etc/arxcovo/shipping-credential-history\.v1['\"]?$")
_CHECK_MODE_BEGIN = ('# BEGIN check-mode', 'if [[ $# == 1 && $1 == --check ]]; then',
                     '  [[ $EUID != 0 ]] || exit 75')
_CHECK_MODE_END = ('fi', '# END check-mode')


class CardSetError(ValueError):
    """The card set cannot be read at all."""


def _no_duplicates(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise CardSetError(f"duplicate key {key!r}")
        out[key] = value
    return out


class Text:
    """One card, split once: lines, comments, shared blocks and functions."""

    def __init__(self, card_id, data, report):
        self.id = card_id
        self.report = report
        self.lines = data.decode("ascii").split("\n")
        self.block = [None] * len(self.lines)  # the shared block a line is in
        self.blocks = set()
        self._find_blocks()
        self.code = ["" if line.lstrip().startswith("#") else line for line in self.lines]
        self.owner = [None] * len(self.lines)  # the function a line is in
        self.functions = {}
        self.nested = []  # functions defined inside another one, e.g. in a heredoc
        self._find_functions()

    def fail(self, rule, index, message):
        where = self.id if index is None else f"{self.id}:{index + 1}"
        self.report.append((rule, f"{where}: {message}"))

    def _find_blocks(self):
        open_name, start = None, 0
        for index, line in enumerate(self.lines):
            match = _BLOCK_RE.match(line.strip())
            if not match:
                continue
            kind, name = match.groups()
            if kind == "BEGIN" and open_name is None:
                open_name, start = name, index
            elif kind == "END" and name == open_name:
                body = "\n".join(self.lines[start:index + 1]) + "\n"
                if name not in shared.SHARED_BLOCKS or body != shared.framed(name):
                    self.fail("shared", start, f"block shared:{name} differs from shared_blocks.py")
                elif name in self.blocks:
                    self.fail("shared", start, f"block shared:{name} is repeated")
                self.blocks.add(name)
                for inside in range(start, index + 1):
                    self.block[inside] = name
                open_name = None
            else:
                self.fail("shared", index, "shared block markers do not pair up")
                return
        if open_name is not None:
            self.fail("shared", start, f"block shared:{open_name} has no end")

    def _find_functions(self):
        index = 0
        while index < len(self.code):
            line = self.code[index]
            bash, python = _BASH_DEF_RE.match(line), _PY_DEF_RE.match(line)
            if not bash and not python:
                if _BASH_KEYWORD_DEF_RE.match(line):
                    self.fail("8", index, "write functions as NAME() { so the lint can read them")
                index += 1
                continue
            indent, name = (bash or python).groups()
            end = index
            if bash and not re.search(r"[;\s][})]$", line.rstrip()):
                while end + 1 < len(self.lines) and self.lines[end] not in (indent + "}", indent + ")"):
                    end += 1
            elif python:
                while (end + 1 < len(self.lines)
                       and (not self.lines[end + 1].strip()
                            or self.lines[end + 1].startswith(indent + " "))):
                    end += 1
            if name in self.functions:
                self.fail("8", index, f"function {name} is defined twice")
            self.functions[name] = index
            for inside in range(index, end + 1):
                self.owner[inside] = name
                nested = _PY_DEF_RE.match(self.code[inside]) or _BASH_DEF_RE.match(self.code[inside])
                if inside > index and nested:
                    self.nested.append((nested.group(2), inside))
            index = end + 1

    def _mentions(self, line, name):
        """`name` as a command or call, not as part of a quoted message."""
        if name not in line:  # the common case, and much cheaper than the patterns
            return False
        if "trap " not in line:
            line = re.sub(r"'[^']*'|\"(?:[^\"\\]|\\.)*\"",
                          lambda m: m.group(0) if "$(" in m.group(0) else " ", line)
        return re.search(r"(?<![\w.$/-])" + re.escape(name) + r"(?![\w=-])", line) is not None

    def reached(self, roots=None):
        """Functions reached from the top level (or from the line `roots`)."""
        todo = [i for i, owner in enumerate(self.owner) if owner is None] if roots is None else roots
        seen = set()
        while todo:
            index = todo.pop()
            for name in self.functions:
                if name in seen:
                    continue
                dynamic = name.startswith("measure_") and '"measure_$name"' in self.code[index]
                if index != self.functions[name] and (dynamic or self._mentions(self.code[index], name)):
                    seen.add(name)
                    todo += [i for i, owner in enumerate(self.owner) if owner == name]
        return seen

    def top_level_calls(self, name):
        return [i for i, line in enumerate(self.code)
                if self.owner[i] is None and re.match(re.escape(name) + r"(?![\w=(-])", line)]

    def first_top_level(self, pattern):
        """The first top-level line that matches or calls a function that does."""
        hits = {i for i, line in enumerate(self.code)
                if self.block[i] is None and pattern.search(line)}
        owners = {self.owner[i] for i in hits if self.owner[i] is not None}
        for index, owner in enumerate(self.owner):
            if owner is None and (index in hits or owners & self.reached([index])):
                return index
        return min(hits) if hits else None

    def array(self, name):
        """The names in a top-level `NAME=(` .. `)` list, one per line."""
        starts = [i for i, line in enumerate(self.code) if line == f"{name}=("]
        if len(starts) != 1:
            return None
        items = []
        for line in self.lines[starts[0] + 1:]:
            if line == ")":
                return items
            items.append(line.strip())
        return None

    def expected_fields(self):
        """The field names in the fixed `EXPECTED_FIELDS='..'` text."""
        text = "\n".join(self.code)
        found = re.findall(r"^EXPECTED_FIELDS='([^']*)'$", text, re.MULTILINE)
        return None if len(found) != 1 else [line.partition("=")[0] for line in found[0].split("\n")]


class CardSet:
    def __init__(self, manifest, cards, approvals, rendered=False):
        self.report = []
        self.rendered = rendered
        self.approvals = approvals
        self._load_manifest(manifest)
        missing, extra = set(ALL_CARDS) - set(cards), set(cards) - set(ALL_CARDS)
        if missing or extra:
            raise CardSetError(f"cards missing {sorted(missing)}, unknown {sorted(extra)}")
        self.raw = {card: cards[card] for card in ALL_CARDS}
        self.text = {}
        for card, data in self.raw.items():
            if not data.endswith(b"\n") or re.search(rb"[^\n\t\x20-\x7e]", data):
                raise CardSetError(f"{card}: a card is printable ASCII and ends with a newline")
            self.text[card] = Text(card, data, self.report)

    def _load_manifest(self, manifest):
        def need(ok, what):
            if not ok:
                raise CardSetError(f"cardset.v1.json: {what}")
        need(isinstance(manifest, dict) and set(manifest) == {"schema", "fields", "placeholders",
                                                              "relations"}, "keys")
        need(manifest["schema"] == CARDSET_SCHEMA, "schema")
        self.fields = {}
        need(isinstance(manifest["fields"], list), "fields")
        for field in manifest["fields"]:
            need(isinstance(field, dict) and set(field) == {"name", "group"}
                 and isinstance(field["name"], str)
                 and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", field["name"])
                 and field["group"] in FIELD_GROUPS and field["name"] not in self.fields,
                 f"field {field!r}")
            self.fields[field["name"]] = field["group"]
        self.placeholders = manifest["placeholders"]
        need(isinstance(self.placeholders, dict), "placeholders")
        for name, entry in self.placeholders.items():
            need(re.fullmatch(r"[A-Z][A-Z0-9_]*", name) and isinstance(entry, dict)
                 and set(entry) == {"field", "cards"} and isinstance(entry["cards"], list)
                 and entry["cards"] and (entry["field"] is None or entry["field"] in self.fields),
                 f"placeholder {name}")
        self.relations = manifest["relations"]
        need(isinstance(self.relations, list), "relations")
        for relation in self.relations:
            need(isinstance(relation, dict) and set(relation) == {"must", "a", "b"}
                 and relation["must"] in ("match", "differ")
                 and all(isinstance(side, list) and len(side) == 2 and side[0] in ALL_CARDS
                         for side in (relation["a"], relation["b"])), f"relation {relation!r}")

    def fail(self, rule, message):
        self.report.append((rule, message))

    def measured(self):
        return [name for name, group in self.fields.items() if FIELD_GROUPS[group] == "measured"]

    # ---- the rules ----

    def rule_1_2_12(self, plans=()):
        """Open values, owner-writable paths and signing cards, with the very
        check the runner makes. Without a plan a stand-in names the directories."""
        by_shape = {plan.shape: plan for plan in plans}
        for name, shape in schema.SHAPES.items():
            for card in shape.cards:
                if re.search("sign", card.id):
                    self.fail("12", f"{card.id}: a signing card is in shape {name}")
                plan = by_shape.get(name) or _stand_in_plan(name, self.raw[card.id])
                data = _PLACEHOLDER_RE.sub("0", self.raw[card.id].decode("ascii"))
                try:
                    schema.check_card_text(data.encode("ascii"),
                                           schema.Card(card.id, "", 1, card.recovery_card,
                                                       card.test_dir_open), plan)
                except schema.PlanError as exc:
                    self.fail("1/2/12", str(exc))
                lines = self.text[card.id].lines
                for value in schema.OPEN_VALUES:
                    if lines.count(value + "=") != 1:
                        self.fail("1", f"{card.id}: needs exactly one line {value}=")
        for card in schema.RECOVERY_CARDS:
            if b"sign-activation" in self.raw[card]:
                self.fail("12", f"{card}: must not sign an activation")

    def rule_2_runtime_paths(self, plans=()):
        """The common shell ways to name a path that is not written out."""
        by_shape = {plan.shape: plan for plan in plans}
        for name, shape in schema.SHAPES.items():
            for card in shape.cards:
                text = self.text[card.id]
                plan = by_shape.get(name) or _stand_in_plan(name, self.raw[card.id])
                entry = schema.Card(card.id, "", 1, card.recovery_card, card.test_dir_open)
                self._runtime_paths(text, entry, plan)

    @staticmethod
    def _runtime_paths(text, card, plan):
        fixed = {}
        whole = "\n".join(text.code)
        for index, line in enumerate(text.code):
            match = _FIXED_PATH_RE.match(line)
            if match and text.owner[index] is None:
                name = re.escape(match.group(1))
                writes = re.findall(rf"(?<![\w$-]){name}(?:\[[^\]]*\])?\+?=(?!=)"
                                    rf"|\bfor\s+{name}\b"
                                    rf"|\b(?:read|mapfile|readarray|local|declare|typeset|unset)\s"
                                    rf"(?:[^\n;]*\s)?{name}\b", whole)
                if len(writes) == 1:
                    fixed[match.group(1)] = match.group(3)
        writable = schema.OWNER_WRITABLE + (plan.bundle_dir, plan.issued_dir)
        writable += schema.TEST_DIRS if card.test_dir_open else ()
        for index, line in enumerate(text.code):
            if text.block[index] is not None or not line or line == render.SESSION2_TRAP:
                continue
            for what, pattern in _RUNTIME_PATH_RES:
                if pattern.search(line):
                    text.fail("2", index, f"uses {what}: write the path out")
            for match in _VARIABLE_PATH_RE.finditer(re.sub(r"\(\(.*?\)\)", " ", line)):
                name = match.group(1) or match.group(2) or ""
                if "/" in re.search(r"[^\s'\"`;|&<>(),=:]*$", match.string[:match.start()]).group():
                    continue  # inside a path that is already written out up to here
                if name == "card_temp_dir" and "card_temp" in text.blocks:
                    continue
                if name not in fixed:
                    text.fail("2", index, f"a path starts with ${name}, which is no variable set once "
                              "to a fixed path")
                    continue
                path = fixed[name] + match.group(3)
                why = schema.path_refusal(path, card, plan)
                if why:
                    text.fail("2", index, f"names {path}, which {why}")
            bare = re.sub(r"[\"'\\]", "", line)  # '/srv/'x and /s\rv/x are /srv/x
            for path in set(schema.PATH_TOKEN_RE.findall(bare)) - set(schema.PATH_TOKEN_RE.findall(line)):
                if any(schema.under(path, root) for root in writable):
                    text.fail("2", index, f"names {path} in pieces")
            for root in writable:  # after `cd /`, srv/test is /srv/test
                end = r"(?:/|\s|$)" if "/" in root[1:] else "/"  # `home` alone is a word
                if re.search(rf"(?<![\w/.$}}-]){re.escape(root[1:])}{end}", bare):
                    text.fail("2", index, f"names {root} without its first slash")
            for match in _CD_RE.finditer(bare):
                target = match.group(1) or ""
                target = fixed.get(target.strip("${}"), target).rstrip("/")
                if match.group(1) != "/" and (not target.startswith("/") or any(
                        schema.under(root, target) for root in writable)):
                    text.fail("2", index, "cd only to / or a fixed path with nothing owner-writable below")

    def rule_2_take_back(self):
        """The test directory is taken back by one shared block, and by nothing else."""
        block = schema.TAKE_BACK_BLOCK
        for card, text in self.text.items():
            if block in text.blocks and card not in schema.TAKE_BACK_CARDS:
                text.fail("2", None, f"only {' and '.join(schema.TAKE_BACK_CARDS)} may carry {block}")
        for card in OPEN_RECOVERY_CARDS:
            text = self.text[card]
            for index, line in enumerate(text.code):
                if text.block[index] is None and any(path in line for path in schema.TEST_DIRS):
                    text.fail("2", index, f"only the {block} block may name the test directory")
        for card in schema.TAKE_BACK_CARDS:
            text = self.text[card]
            calls = [i for i, line in enumerate(text.code)
                     if text.block[i] is None and block in line]
            checks = text.top_level_calls("require_no_workload")
            if (block not in text.blocks or len(calls) != 1 or calls != text.top_level_calls(block)
                    or not re.fullmatch(re.escape(block) + r"(?: '[^' ]+'| \"\$[A-Za-z_]\w*\")+",
                                        text.code[calls[0]])):
                text.fail("2", None, f"must call {block} once, at the top level, on a line of its own")
            else:
                if text.code[calls[0]].split(" ")[1] != f"'{TAKE_BACK_MODES[card]}'":
                    text.fail("2", calls[0], f"must call {block} with '{TAKE_BACK_MODES[card]}'")
                if not checks or checks[0] > calls[0]:
                    text.fail("8", calls[0], "takes the test directory back before require_no_workload")
            reached = text.reached()
            seen = "\n".join(line for i, line in enumerate(text.code) if text.block[i] is None
                             and (text.owner[i] is None or text.owner[i] in reached))
            for stop in TAKE_BACK_STOPS:
                if stop not in seen:
                    text.fail("8", None, f"does not mention {stop!r}, which must be stopped and checked")

    def rule_3_4(self):
        """Path A cards: owner files only through take_owner_file, after begin."""
        for card in schema.RECOVERY_CARDS:
            text = self.text[card]
            outside = self._outside_check_mode(text)
            begins = text.top_level_calls("begin")
            takes = [i for i, line in enumerate(text.code)
                     if text.block[i] is None and "take_owner_file" in line]
            for index in takes:
                if index not in text.top_level_calls("take_owner_file"):
                    text.fail("3", index, "call take_owner_file directly at the top level")
                if len(begins) != 1 or "begin" not in text.functions or index < begins[0]:
                    text.fail("4", index, "an owner file is read before begin")
            for index, line in enumerate(text.code):
                if text.block[index] is not None or index in takes or index not in outside:
                    continue
                for pattern in (re.compile(r"/home\b|/run/user\b|(?<![\w/])/tmp\b|/var/tmp\b|/dev/shm\b"),
                                *(p for _, p in schema._HIDDEN_PATH_RES)):
                    if pattern.search(line):
                        text.fail("3", index, "names an owner-writable path outside take_owner_file")
                        break

    @staticmethod
    def _outside_check_mode(text):
        """Every line but the one non-root section, which must refuse root first."""
        everything = set(range(len(text.lines)))
        begins = [i for i, line in enumerate(text.lines) if line == _CHECK_MODE_BEGIN[0]]
        ends = [i for i, line in enumerate(text.lines) if line == _CHECK_MODE_END[1]]
        if not begins and not ends:
            return everything
        if len(begins) == len(ends) == 1 and begins[0] < ends[0]:
            start, end = begins[0], ends[0]
            body = [line for line in text.lines[start + 3:end - 1] if line.strip()]
            if (tuple(text.lines[start:start + 3]) == _CHECK_MODE_BEGIN
                    and tuple(text.lines[end - 1:end + 1]) == _CHECK_MODE_END
                    and body and re.fullmatch(r"  exit [0-9]+", body[-1])
                    and not any(re.match(r"(?:fi|else|elif)\b", line) for line in body)):
                return everything - set(range(start, end + 1))
        text.fail("3", (begins or ends)[0], "the check-mode section has not the fixed form")
        return everything

    def rule_5(self):
        """One placeholder, one value: fill each with its own dummy, then run
        every match and differ relation over the filled cards."""
        used = {}
        for card, data in self.raw.items():
            text = data.decode("ascii")
            names = set(_PLACEHOLDER_RE.findall(text))
            if _ANY_MARK_RE.search(_PLACEHOLDER_RE.sub("", text)):
                self.fail("5", f"{card}: malformed @@ placeholder")
            for name in names:
                used.setdefault(name, set()).add(card)
        if self.rendered:
            for name, where in sorted(used.items()):
                self.fail("5", f"{name} is not filled in {sorted(where)}")
        else:
            for name in sorted(set(used) | set(self.placeholders)):
                declared = self.placeholders.get(name)
                if declared is None or set(declared["cards"]) != used.get(name, set()):
                    self.fail("5", f"placeholder {name}: declared for "
                              f"{sorted(declared['cards']) if declared else 'no card'}, "
                              f"used in {sorted(used.get(name, ()))}")
        dummy = {name: f"dummy{number}x" for number, name in enumerate(sorted(used))}
        constants = {}
        for card, data in self.raw.items():
            filled = _PLACEHOLDER_RE.sub(lambda m: dummy[m.group(1)], data.decode("ascii"))
            for line in filled.split("\n"):
                match = _CONSTANT_RE.match(line)
                if match:
                    constants.setdefault((card, match.group(1)), set()).add(match.group(2))
        for relation in self.relations:
            a, b = tuple(relation["a"]), tuple(relation["b"])
            values = constants.get(a, set()), constants.get(b, set())
            if a == b or len(values[0]) != 1 or len(values[1]) != 1:
                self.fail("5", f"relation {a} {relation['must']} {b}: a constant is missing or repeated")
            elif (values[0] == values[1]) != (relation["must"] == "match"):
                self.fail("5", f"relation: {a} and {b} must {relation['must']}")

    def rule_6(self):
        """List checks go through require_all: a loop over nothing passes."""
        for text in self.text.values():
            for index, line in enumerate(text.code):
                if text.block[index] is None and any(p.search(line) for p in _VACUOUS_RES):
                    text.fail("6", index, "a check over a list must use the require_all block")

    def rule_7(self):
        """No card of this build may move the shipping record at all."""
        for text in self.text.values():
            for index, line in enumerate(text.code):
                if not _RECORD_RE.search(line) or _RECORD_OK_RE.match(line.strip()):
                    continue
                if re.search(r"/etc\b|\$\{?etc\b|\$\{?shipping\b|^\s*shipping=", line):
                    text.fail("7", index, "no card of G1 or G2 may place or move the shipping record")

    def rule_8(self):
        """A defined check is called; custody and timer cards check workloads."""
        for card, text in self.text.items():
            unused = set(text.functions) - text.reached()
            if card in MEASURING_CARDS and text.block[text.functions.get("compare_all", 0)]:
                unused.discard("compare_all")  # the block carries both drivers, rule 9 says which
            for name in sorted(unused):
                text.fail("8", text.functions[name], f"{name} is defined but never called")
            for name, index in text.nested:
                if not any(text._mentions(line, name) for i, line in enumerate(text.code) if i != index):
                    text.fail("8", index, f"{name} is defined but never called")
            changes = [i for i in (text.first_top_level(_TIMER_CHANGE_RE),
                                   text.first_top_level(_CUSTODY_CHANGE_RE)) if i is not None]
            if card not in WORKLOAD_CARDS and not changes:
                continue
            calls = [i for i in text.top_level_calls("require_no_workload")
                     if text.code[i] == "require_no_workload"]
            if not calls or "require_no_workload" not in text.functions:
                text.fail("8", None, "moves custody or touches the timer without calling "
                          "require_no_workload at the top level")
            elif changes and calls[0] > min(changes):
                text.fail("8", min(changes), "changes custody or the timer before require_no_workload")

    def rule_9_10(self):
        """The same measured fields, in the same order, by the same functions."""
        measured = self.measured()
        for group in sorted(set(FIELD_GROUPS) - set(self.fields.values())):
            self.fail("10", f"no field is declared for the group {group}")
        bodies = {}
        for card, text in self.text.items():
            names = {name[len("measure_"):] for name in text.functions
                     if name.startswith("measure_") and name != "measure_all"}
            for name in sorted(names):
                if name not in self.fields:
                    self.fail("9", f"{card}: measure_{name} is no declared field")
                elif FIELD_GROUPS[self.fields[name]] == "policy":
                    self.fail("10", f"{card}: policy field {name} is measured on the host")
            if card not in MEASURING_CARDS + COMPARING_CARDS:
                if names:
                    self.fail("9", f"{card}: measures fields but is no measuring card")
                continue
            if text.array("MEASURED_FIELDS") != measured or names != set(measured):
                self.fail("9", f"{card}: MEASURED_FIELDS and the measure_ functions must be exactly "
                          f"{measured}")
            driver = "compare_all" if card in COMPARING_CARDS else "measure_all"
            if "measured_fields" not in text.blocks or not text.top_level_calls(driver):
                self.fail("9", f"{card}: must call {driver} of the measured_fields block")
            if card in COMPARING_CARDS and text.expected_fields() != measured:
                self.fail("9", f"{card}: EXPECTED_FIELDS must name exactly {measured}")
            bodies[card] = {name: [line for i, line in enumerate(text.lines)
                                   if text.owner[i] == "measure_" + name] for name in names}
        for card, functions in bodies.items():
            if functions != bodies[MEASURING_CARDS[0]]:
                self.fail("9", f"{card}: the measure_ functions differ from {MEASURING_CARDS[0]}")
        self._policy_values()
        for card, functions in bodies.items():
            for name, lines in functions.items():
                self._failing_commands_count(card, name, [
                    line.strip() for line in lines[1:]
                    if line.strip() not in ("", "}") and not line.strip().startswith("#")])

    def _failing_commands_count(self, card, name, body):
        for last, line in ((line is body[-1], line) for line in body):
            hidden = "$(" in line and not _ASSIGNED_OUTPUT_RE.match(line) or "`" in line
            if hidden or not last and not _MEASURE_LINE_RE.match(line):
                self.fail("9", f"{card}: measure_{name}: a failure of `{line}` would go unnoticed; end "
                          "each line but the last with `|| return` and assign command output first")

    def _policy_values(self):
        seen = {}
        policy = {name.upper(): name for name, group in self.fields.items()
                  if FIELD_GROUPS[group] == "policy"}
        for card, text in self.text.items():
            for index, line in enumerate(text.code):
                match = _ASSIGN_RE.match(line)
                if not match or not match.group(1).startswith("POLICY_"):
                    continue
                name = policy.get(match.group(1)[len("POLICY_"):])
                literal = re.fullmatch(r"'([^']*)'", match.group(2))
                if name is None:
                    text.fail("10", index, f"{match.group(1)} is no declared policy field")
                elif literal is None:
                    text.fail("10", index, f"policy field {name} must be fixed text")
                else:
                    for mark in _PLACEHOLDER_RE.findall(literal.group(1)):
                        if self.placeholders.get(mark, {}).get("field") != name:
                            text.fail("10", index, f"policy field {name} is filled from {mark}, "
                                      "which is not declared for it")
                    seen.setdefault(name, set()).add(literal.group(1))
        for name in policy.values():
            if len(seen.get(name, ())) != 1:
                self.fail("10", f"policy field {name} needs one fixed POLICY_{name.upper()} value, "
                          f"the same in every card; found {len(seen.get(name, ()))}")

    def rule_11(self, plans=()):
        """Deadlines are listed, literal, checked on both clocks and capped: by the
        whole grant for a plan card (the runner also refuses to start one whose
        deadline could end after the grant), by the fixed cap for a recovery card."""
        by_card = {card.id: plan for plan in plans for card in plan.cards}
        for card, text in self.text.items():
            plan = by_card.get(card) or _stand_in_plan("", b"")
            if card in schema.RECOVERY_CARDS:
                plan.expires_utc_epoch = max(schema.DEADLINE_LIMITS.values())
            try:
                schema.deadline_reserve(self.raw[card], schema.Card(card, "", 1, None), plan)
            except schema.PlanError as exc:
                self.fail("11", str(exc))
            for index, line in enumerate(text.code):
                if not schema.DEADLINE_RE.match(line) or text.block[index] is not None:
                    continue
                if "check_clock" not in text.blocks or not text.top_level_calls("check_clock"):
                    text.fail("11", index, "sets a deadline without calling check_clock")

    def rule_13(self):
        """Nothing of ours starts at boot."""
        for card, text in self.text.items():
            for index, line in enumerate(text.code):
                if (_ENABLE_RE.search(line) and not _ENABLE_OK_RE.match(line.strip())
                        or re.search(r"\bln\b.*\.(?:wants|requires)\b", line)):
                    text.fail("13", index, "only mount units and the cleanup timer may be enabled, "
                              "each named literally")
            if card in SERVICE_CARDS or any(re.search(r"\bsystemctl\b.*\b(?:re)?start\b.*\barxd", line)
                                            for line in text.code):
                if not any(re.search(r"\barxd\.service\b", text.code[i])
                           for i in text.top_level_calls("require_not_enabled")):
                    text.fail("13", None, "must call require_not_enabled arxd.service at the top level")

    def rule_14_15(self):
        """Disk floors, and cards that never refuse on capacity."""
        for card, text in self.text.items():
            never = card in NEVER_REFUSE_ON_CAPACITY
            floor = FREE_GIB_FIRST if card == FIRST_STORAGE_CARD else FREE_GIB_LATER
            for index, line in enumerate(text.code):
                if text.block[index] is not None or not _CAPACITY_RE.search(line):
                    continue
                if never:
                    text.fail("15", index, "memory, space and network are only logged here, "
                              "by log_capacity")
                elif "require_free_gib" in line:
                    if line.strip() != f"require_free_gib {floor}":
                        text.fail("14", index, f"the disk check of this card is require_free_gib {floor}")
                elif re.search(r"\bdf\s", line):
                    text.fail("14", index, "check the disk with the require_free_gib block")
            if never and not text.top_level_calls("log_capacity"):
                text.fail("15", None, "must call log_capacity")

    def rule_16(self):
        """One temporary-directory pattern, and it fits every card name."""
        found = re.search(r"=~ (\^arx-S6-\S+\$) \]\]", shared.CARD_TEMP)
        for card in ALL_CARDS:
            if not found or not re.fullmatch(found.group(1), f"arx-{card}.Ab3Ab3Ab3A"):
                self.fail("16", f"the cleanup pattern does not match {card}")
        for card, text in self.text.items():
            for index, line in enumerate(text.code):
                if text.block[index] is None and re.search(r"\bmktemp\b|/run/arx-", line):
                    text.fail("16", index, "use card_temp and card_temp_clean")
            if "card_temp" in text.blocks and not any(
                    re.match(rf"card_temp '?{re.escape(card)}'?$", text.code[i])
                    for i in text.top_level_calls("card_temp")):
                text.fail("16", None, f"must call card_temp {card} at the top level")

    def rule_17(self):
        if self.approvals != render.approval_overview().encode("ascii"):
            self.fail("17", "approvals.txt is not the text generated from the card list "
                      "(--print-approvals)")

    def rule_loops(self):
        """Loop devices have fixed numbers: a stored device number depends on them."""
        for text in self.text.values():
            for index, line in enumerate(text.code):
                if re.search(r"\blosetup\b.*(?:\s-[a-zA-Z]*f|\s--find)", line):
                    text.fail("loop", index, "name the fixed loop device, never the first free one")

    def rule_shared(self):
        """A shared function comes from its block, in every card."""
        names = {}
        for block, body in shared.SHARED_BLOCKS.items():
            # the functions a card calls, not the helpers inside take_owner_file
            pattern = r"^def ([a-z_]+)\(" if body.startswith("def ") else r"^([a-z_]+)\(\) \{$"
            names.update({name: block for name in re.findall(pattern, body, re.MULTILINE)})
        for text in self.text.values():
            for name, index in text.functions.items():
                if name in names and text.block[index] != names[name]:
                    text.fail("shared", index, f"{name} must be the shared block's")
            for name in names:
                if name not in text.functions and any(text._mentions(line, name) for line in text.code):
                    text.fail("shared", None, f"calls {name} without its shared block")
            if "set -euo pipefail" not in "\n".join(text.code[:5]):
                text.fail("shared", None, "must start with set -euo pipefail")

    def lint(self, plans=()):
        self.rule_shared()
        self.rule_1_2_12(plans)
        self.rule_2_runtime_paths(plans)
        self.rule_2_take_back()
        self.rule_3_4()
        self.rule_5()
        self.rule_6()
        self.rule_7()
        self.rule_8()
        self.rule_9_10()
        self.rule_11(plans)
        self.rule_13()
        self.rule_14_15()
        self.rule_16()
        self.rule_17()
        self.rule_loops()
        return self.report


def _stand_in_plan(shape, data):
    """What check_card_text needs of a plan, when none is given: no owner
    directories of its own, and every input the card names counts as declared."""
    plan = schema.Plan()
    plan.shape = shape
    plan.paths = dict(schema.PRODUCTION_PATHS)
    plan.bundle_dir = plan.issued_dir = "/home"
    plan.issued_utc_epoch, plan.expires_utc_epoch = 0, schema.MAX_TTL_SECONDS
    found = re.findall(r"(?:%s|%s)/([A-Za-z0-9][A-Za-z0-9._-]*)" % (
        re.escape(plan.inputs_dir), re.escape(plan.large_dir)), data.decode("ascii"))
    plan.inputs = tuple(schema.Input(name, "", 1, large, f"{root}/{name}") for name in found
                        for large, root in ((False, plan.inputs_dir), (True, plan.large_dir)))
    return plan


def load_card_set(directory, rendered=False):
    root = Path(directory)
    try:
        manifest = json.loads((root / "cardset.v1.json").read_text(encoding="ascii"),
                              object_pairs_hook=_no_duplicates)
        cards = {}
        for path in sorted((root / "cards").iterdir()):
            if path.suffix != ".sh" or path.is_symlink() or not path.is_file():
                raise CardSetError(f"cards/{path.name} is not a card file")
            cards[path.stem] = path.read_bytes()
        approvals = (root / "approvals.txt").read_bytes()
    except CardSetError:
        raise
    except (OSError, ValueError) as exc:
        raise CardSetError(str(exc)) from None
    return CardSet(manifest, cards, approvals, rendered)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("cardset", nargs="?")
    parser.add_argument("--rendered", action="store_true")
    parser.add_argument("--plan", action="append", default=[])
    parser.add_argument("--print-block", choices=sorted(shared.SHARED_BLOCKS))
    parser.add_argument("--print-approvals", action="store_true")
    args = parser.parse_args(argv)
    if args.print_block:
        sys.stdout.write(shared.framed(args.print_block))
        return 0
    if args.print_approvals:
        sys.stdout.write(render.approval_overview())
        return 0
    if not args.cardset:
        parser.error("name a card set directory")
    try:
        card_set = load_card_set(args.cardset, args.rendered)
        report = card_set.lint([schema.load_plan(Path(path).read_bytes()) for path in args.plan])
    except (CardSetError, schema.PlanError, OSError) as exc:
        print(f"refuse {exc}", file=sys.stderr)
        return 1
    for rule, message in report:
        print(f"refuse rule {rule}: {message}")
    if report:
        return 1
    print(f"pass cards={len(ALL_CARDS)}")
    print(REVIEW_NOTE)
    return 0


if __name__ == "__main__":
    sys.exit(main())
