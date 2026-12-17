"""Owner-private observation bundle and the separate, reviewer-approved publication step.

A passing live run writes only the bundle: the ordered, sanitized kernel observations of
every tracked service task plus the digest record it would publish. The record itself is
published later, by a separate step, only for the exact bundle bytes that an independent
reviewer approved. That step never replays or reinterprets events. It checks integrity,
completeness and provenance and publishes the record the observation already computed.
"""

import json
import os
import stat

import record
from rsp import Refused, private_directory, require
import symbols
import verifier

NAME = "shipping-trace-evidence.v1.jsonl"
KIND = "shipping-trace-evidence"
SCOPE = "service-exec-through-p3"
APPROVAL = "shipping-trace-approval"
HEADER_LIMIT = 4096
APPROVAL_LIMIT = 4096
HEADER_KEYS = ("version", "kind", "scope", "manifest_sha256", "pins", "event_limit", "events",
               "events_sha256", "complete", "record")
APPROVAL_KEYS = ("version", "kind", "decision", "bundle_sha256", "manifest_sha256", "events")
EVENT_BASE = {"seq", "tid", "role", "event"}
EVENT_FIELDS = EVENT_BASE | {"nr", "site", "args", "step", "values", "cred", "groups", "filter",
                             "child", "kind", "result", "phase", "label", "actor", "code"}
MARKERS = ["handoff", "closed", "registered", "p3"]


def limit():
    return HEADER_LIMIT + verifier.EVENT_LIMIT * (verifier.LINE_LIMIT + 1)


def canonical(obj):
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("ascii")


def parse(raw, label):
    try:
        return json.loads(raw.decode("ascii"), object_pairs_hook=symbols.unique)
    except (UnicodeDecodeError, ValueError):
        raise Refused(label) from None


def bundle(history, manifest_sha256):
    """Observation output. `record.encode` reruns the complete-trace check first."""
    data = record.encode(history)
    record.hex_pin(manifest_sha256)
    require(0 < len(history.events) <= verifier.EVENT_LIMIT, "event history bound")
    events = b"".join(line + b"\n" for line in history.events)
    head = canonical(dict(version=1, kind=KIND, scope=SCOPE, manifest_sha256=manifest_sha256,
                          pins=history.pins, event_limit=verifier.EVENT_LIMIT,
                          events=len(history.events), events_sha256=record.digest(events),
                          complete=True, record=data.decode("ascii")))
    require(len(head) <= HEADER_LIMIT, "bundle header bound")
    return head + b"\n" + events


def write(directory, data):
    """Owner-private (0600), exclusive and never replaced. No digest record is written."""
    record.write_once(directory, NAME, data, 0o600)


def check_events(lines):
    markers = []
    for index, line in enumerate(lines):
        e = parse(line, "event encoding")
        require(type(e) is dict and EVENT_BASE <= e.keys() <= EVENT_FIELDS and e["seq"] == index
                and len(line) <= verifier.LINE_LIMIT and canonical(e) == line, "event sequence")
        for key, value in e.items():
            items = value if type(value) is list else [value]
            require(all(type(v) is int or type(v) is str and verifier.LABEL.fullmatch(v)
                        for v in items) and (key in ("args", "values", "cred", "groups")
                                             or type(value) is not list), "unsanitized event field")
        if e["event"] == "marker":
            markers.append(e.get("label"))
    first, last = parse(lines[0], "event encoding"), parse(lines[-1], "event encoding")
    require(first["event"] == "service" and markers == MARKERS
            and last["event"] == "marker" and last.get("label") == "p3", "incomplete event history")


def verify(data, approval, manifest_sha256):
    """Return the digest record for an approved, complete bundle. Never replays events."""
    record.hex_pin(manifest_sha256)
    require(0 < len(data) <= limit(), "bundle size")
    a = parse(approval, "approval encoding")
    symbols.exact(a, APPROVAL_KEYS)
    require(a["version"] == 1 and a["kind"] == APPROVAL and a["decision"] == "approved",
            "reviewer approval")
    require(a["bundle_sha256"] == record.digest(data) and a["manifest_sha256"] == manifest_sha256,
            "approval does not name this bundle")
    head, separator, body = data.partition(b"\n")
    require(separator and 0 < len(head) <= HEADER_LIMIT, "bundle header")
    h = parse(head, "bundle header")
    symbols.exact(h, HEADER_KEYS)
    require(h["version"] == 1 and h["kind"] == KIND and h["scope"] == SCOPE and h["complete"] is True
            and h["event_limit"] == verifier.EVENT_LIMIT and canonical(h) == head, "bundle provenance")
    require(h["manifest_sha256"] == manifest_sha256, "bundle manifest")
    require(record.digest(body) == h["events_sha256"], "event history digest")
    require(body.endswith(b"\n"), "truncated event history")
    lines = body[:-1].split(b"\n")
    require(type(h["events"]) is int and 0 < h["events"] == len(lines) <= verifier.EVENT_LIMIT
            and a["events"] == h["events"], "event count")
    check_events(lines)
    result = record.encode_pins(h["pins"])
    require(h["record"] == result.decode("ascii"), "bundle record")
    return result


def read_private(parent, name, maximum):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_uid == os.getuid() and not before.st_mode & 0o077
                and 0 < before.st_size <= maximum, "bundle privacy or size")
        chunks, remaining = [], before.st_size
        while remaining:
            block = os.read(fd, min(remaining, 1 << 20))
            require(block, "short bundle")
            chunks.append(block)
            remaining -= len(block)
        require(os.read(fd, 1) == b"" and os.fstat(fd).st_ctime_ns == before.st_ctime_ns,
                "changed bundle")
        return b"".join(chunks)
    finally:
        os.close(fd)


def publish(directory, approval, manifest_sha256):
    """Publication step: the owner-private bundle in `directory`, a pinned approval of it."""
    parent = private_directory(directory)
    try:
        data = read_private(parent, NAME, limit())
    finally:
        os.close(parent)
    record.publish(directory, verify(data, approval, manifest_sha256))
