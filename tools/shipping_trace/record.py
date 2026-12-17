"""Deployment verifier's v1 byte contract. No CLI for converting imported events."""

import hashlib
import json
import os
import re
import secrets

from rsp import private_directory, require

NAME = "shipping-credential-history.v1"
FIELDS = ("arxd", "arxcovo_b1", "launch_closure", "environment",
          "workload_policy", "network_policy", "hierarchy_policy")
DOMAIN = b"arxcovo shipping credential history v1\0"
SERVICE = b"/usr/local/libexec/arxcovo/arxd"
MANAGERS = ((SERVICE, b"linux-test-p0-manager"), (SERVICE, b"linux-test-writer-manager"))
# Both template units use fixed argv. No instance name is passed to arxd.
HELPERS = ((SERVICE, b"linux-test-writer-provision"), (SERVICE, b"linux-test-writer-helper"),
           (SERVICE, b"linux-test-observer-activation"))
PRODUCERS = MANAGERS + HELPERS
# ADR 0100 storage units start under `ExecStart=!/usr/bin/setpriv ... --`; only
# the arxd exec after it matches SERVICE. The observer activation then re-execs
# exactly once, on the same task, into the quota observer. Never a unit entry.
OBSERVER = (SERVICE, b"linux-test-quota-observer")
REEXEC = {HELPERS[2]: OBSERVER}
FLAG = b"--unit-abi=d2-2"
ARGV = ((SERVICE, b"service", b"run", FLAG), (b"arxcovo-b1", FLAG),
        (b"arxd", b"b1-actor", FLAG))
PROFILES = (
    (b"259.5-0ubuntu3", b"LANG=C.UTF-8", b"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin"),
    (b"262.1-1-arch", b"LANG=en_US.UTF-8", b"PATH=/usr/local/sbin:/usr/local/bin:/usr/bin"),
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def hex_pin(value, length=64):
    require(type(value) is str and len(value) == length and re.fullmatch("[a-f0-9]+", value)
            and int(value, 16), "invalid digest")
    return bytes.fromhex(value)


def closure(b1, arxd):
    raw = bytearray(b"arxcovo/launch-closure/v3\0")
    for role, image, argv in ((3, b1, ARGV[1]), (4, arxd, ARGV[2])):
        raw.append(role)
        raw.extend(hex_pin(image))
        raw.append(len(argv))
        for arg in argv:
            raw.extend(len(arg).to_bytes(2, "big") + arg)
        raw.append(0)
    return digest(raw)


def profile(pins):
    for row in PROFILES:
        if digest(b"\0".join(row) + b"\0") == pins["environment"]:
            return row
    require(False, "unaudited environment")


def validate(pins):
    require(type(pins) is dict and set(pins) == {*FIELDS, "policy_generation"}, "pin fields")
    for key in FIELDS:
        hex_pin(pins[key])
    generation = pins["policy_generation"]
    require(type(generation) is int and 0 < generation < 1 << 64, "policy generation")
    require(pins["launch_closure"] == closure(pins["arxcovo_b1"], pins["arxd"]), "launch closure")
    profile(pins)


def encode(history):
    history.finish()
    return encode_pins(history.pins)


def encode_pins(pins):
    validate(pins)
    preimage = DOMAIN + b"".join(hex_pin(pins[key]) for key in FIELDS)
    checksum = digest(preimage + pins["policy_generation"].to_bytes(8, "big"))
    record = dict(version=1, provenance="shipping", pins={key: pins[key] for key in
                  (*FIELDS, "policy_generation")}, digest=checksum)
    return json.dumps(record, separators=(",", ":")).encode("ascii")


def publish(directory, data):
    """Exclusive publication of the digest record. Only the reviewed publication step calls it."""
    write_once(directory, NAME, data, 0o400)


def write_once(directory, name, data, mode):
    parent = private_directory(directory)
    temporary = ".partial-" + secrets.token_hex(16)
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     mode, dir_fd=parent)
        try:
            with os.fdopen(fd, "wb") as out:
                out.write(data)
                out.flush()
                os.fsync(out.fileno())
            # No replacement of a previous attestation, even under a concurrent run.
            os.link(temporary, name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
        finally:
            os.unlink(temporary, dir_fd=parent)
    finally:
        os.close(parent)
