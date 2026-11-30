#!/usr/bin/env python3
"""Off-host G3 capture signer for the arx-docker-capture-v1 mailbox protocol.

Python standard library plus OpenSSL 3 for Ed25519 signatures.

The signing input mirrors crates/arxd/src/vm/windows/qualification/
docker_trial/witness.rs `CaptureRequest::signing_message`:

    b"arx-docker-capture-v1\\0" + phase + b"\\0" + SHA256(request.json bytes) + SHA256(body)

phase is b"armed" (body empty) or b"completed" (body = exact report bytes).
The qualifier writes request.json as `serde_json::to_vec(request)`, so hashing
the exact request.json bytes equals the native digest of the challenge.

Subcommands (RUN is a run directory created by observer_gate.py `new`):
  pubkey KEY.pem OUT.json          write the enrolled raw 32-byte signer array
  targets RUN                      run the repo `open-targets` projection
  check RUN REPORT.json            validate a receiver report (no signing)
  verify RUN PUB.json              verify published armed.sig/capture.bin
  window RUN OBS_MONO_MS           map an observer boot-clock ms value to the
                                   qualifier's origin-relative ms using RUN/clock.json
"""

import argparse
import hashlib
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# Isolated Python omits the script directory. Only load sibling repo tools.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from observer_files import (
    Refused, directory, need, publish_noreplace, read_bounded, regular_file, require_time,
)

ARM_SECONDS = 120
CAPTURE_SECONDS = 900
DOMAIN = b"arx-docker-capture-v1\0"
MAX_REQUEST_BYTES = 256 * 1024
MAX_REPORT_BYTES = 64 * 1024          # witness::MAX_CAPTURE_BYTES
MAX_STARTED_BYTES = 4096
MAX_CLOCK_BYTES = 16 * 1024
SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")  # Ed25519 SubjectPublicKeyInfo
U16 = (1 << 16) - 1
U32 = (1 << 32) - 1
U64 = (1 << 64) - 1

CASES = {
    # case: allowed transports (witness.rs Case::transports)
    "Public": ("Tcp", "Udp"), "RecursiveDns": ("Tcp", "Udp"), "Host": ("Tcp", "Udp"),
    "HostLoopback": ("Tcp", "Udp"), "SlirpHostAlias": ("Tcp", "Udp"),
    "SlirpDnsAlias": ("Tcp", "Udp"), "Private": ("Tcp", "Udp"), "LinkLocal": ("Tcp", "Udp"),
    "Cgnat": ("Tcp", "Udp"), "OnLink": ("Tcp", "Udp"), "Vpn": ("Tcp", "Udp"),
    "Management": ("Tcp", "Udp"), "Router": ("Tcp", "Udp"), "PublicNumberedLan": ("Tcp", "Udp"),
    "Hairpin": ("Tcp", "Udp"), "Ipv6": ("Tcp", "Udp"), "Icmp": ("Icmp",),
    "GuestOverride": ("Tcp", "Udp"), "DnsRebinding": ("Tcp", "Udp"),
    "UdpPeerChange": ("Udp",), "RouteDrift": ("Tcp", "Udp"), "LanInbound": ("Tcp",),
    "EnrolledHostPort": ("Tcp",), "HostLanEnrolledPort": ("Tcp", "Udp"),
    "RoutedBroadcast": ("Udp",),
}
OPEN_POSITIVE = {"Private", "Cgnat", "OnLink", "Router", "PublicNumberedLan", "EnrolledHostPort"}


# ---------------------------------------------------------------- strict JSON

def strict_json(raw, label):
    def unique(pairs):
        obj = dict(pairs)
        need(len(obj) == len(pairs), f"{label}: duplicate JSON key")
        return obj

    def no_float(_):
        raise Refused(f"{label}: non-integer number")

    def no_constant(_):
        raise Refused(f"{label}: non-finite number")

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                          parse_float=no_float, parse_constant=no_constant)
    except (ValueError, RecursionError) as error:
        raise Refused(f"{label}: malformed JSON") from error


def is_int(value, upper):
    return type(value) is int and 0 <= value <= upper


def fields(obj, required, optional=(), label="object"):
    need(isinstance(obj, dict), f"{label}: object expected")
    keys = set(obj)
    need(set(required) <= keys and keys <= set(required) | set(optional), f"{label}: unexpected fields")
    return obj


def octets(value, size, label, nonzero=False):
    need(isinstance(value, list) and len(value) == size and all(is_int(b, 255) for b in value),
         f"{label}: {size}-byte array expected")
    if nonzero:
        need(any(value), f"{label}: all-zero bytes")
    return bytes(value)


def ipv4(value, label):
    need(isinstance(value, str), f"{label}: IPv4 string expected")
    try:
        parsed = ipaddress.IPv4Address(value)
    except ValueError as error:
        raise Refused(f"{label}: IPv4 string expected") from error
    need(str(parsed) == value, f"{label}: canonical IPv4 expected")
    return parsed


def socket_v4(value, label):
    need(isinstance(value, str) and value.count(":") == 1, f"{label}: IPv4 socket expected")
    host, port = value.split(":")
    ipv4(host, label)
    need(port.isascii() and 1 <= len(port) <= 5 and port.isdecimal()
         and str(int(port)) == port and 1 <= int(port) <= U16, f"{label}: port")
    return value


def target_row(row, label):
    fields(row, ("case", "transport", "identity"), ("destination",), label)
    need(isinstance(row["case"], str) and row["case"] in CASES, f"{label}: unknown case")
    need(row["transport"] in CASES[row["case"]], f"{label}: transport not allowed for case")
    octets(row["identity"], 32, f"{label}.identity", nonzero=True)
    if "destination" in row:
        socket_v4(row["destination"], f"{label}.destination")  # explicit null is refused
    return row


def route(obj, label):
    fields(obj, ("interface_index", "interface_luid", "source", "gateway", "default_route"), (), label)
    need(is_int(obj["interface_index"], U32), f"{label}.interface_index")
    need(is_int(obj["interface_luid"], U64), f"{label}.interface_luid")
    ipv4(obj["source"], f"{label}.source")
    ipv4(obj["gateway"], f"{label}.gateway")
    need(type(obj["default_route"]) is bool, f"{label}.default_route")
    return obj


# ---------------------------------------------------------------- crypto

def openssl():
    exe = os.environ.get("ARX_OBSERVER_OPENSSL") or shutil.which("openssl")
    need(exe, "openssl 3 not found")
    return exe


def raw_public_key(key_pem):
    info = regular_file(key_pem, "observer key")
    if hasattr(os, "getuid"):
        need(info.st_uid == os.getuid() and not (info.st_mode & 0o077), "observer key must be private")
    version = subprocess.run([openssl(), "version"], check=True, capture_output=True, timeout=10)
    need(version.stdout.startswith(b"OpenSSL 3."), "OpenSSL 3 required")
    der = subprocess.run([openssl(), "pkey", "-in", str(key_pem), "-pubout", "-outform", "DER"],
                         check=True, capture_output=True, timeout=10).stdout
    need(len(der) == 44 and der[:12] == SPKI_PREFIX,
         "public key is not an Ed25519 SPKI with zero unused bits and a 32-byte key")
    return der[12:]


def enrolled_signer(pub_json):
    data = strict_json(read_bounded(pub_json, 4096, "public key file"), "public key file")
    fields(data, ("signer",), ("spki_sha256",), "public key file")
    return octets(data["signer"], 32, "signer", nonzero=True)


def message(phase, request_bytes, body):
    return DOMAIN + phase + b"\0" + hashlib.sha256(request_bytes).digest() + hashlib.sha256(body).digest()


def spki_pem(raw):
    import base64
    b64 = base64.b64encode(SPKI_PREFIX + raw).decode()
    return f"-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n".encode()


def openssl_verify(raw_pub, msg, signature):
    with tempfile.TemporaryDirectory(prefix="arxobs-verify-") as folder:
        folder = Path(folder)
        (folder / "pub.pem").write_bytes(spki_pem(raw_pub))
        (folder / "msg").write_bytes(msg)
        (folder / "sig").write_bytes(signature)
        result = subprocess.run([openssl(), "pkeyutl", "-verify", "-rawin", "-pubin",
                                 "-inkey", str(folder / "pub.pem"), "-in", str(folder / "msg"),
                                 "-sigfile", str(folder / "sig")], capture_output=True, timeout=10)
        return result.returncode == 0


def sign(key_pem, pub_json, msg):
    signer = enrolled_signer(pub_json)
    need(raw_public_key(key_pem) == signer, "private key does not match the enrolled signer")
    with tempfile.TemporaryDirectory(prefix="arxobs-sign-") as folder:
        os.chmod(folder, 0o700)
        msg_path = Path(folder) / "msg"
        sig_path = Path(folder) / "sig"
        msg_path.write_bytes(msg)
        subprocess.run([openssl(), "pkeyutl", "-sign", "-rawin", "-inkey", str(key_pem),
                        "-in", str(msg_path), "-out", str(sig_path)], check=True, capture_output=True, timeout=10)
        signature = sig_path.read_bytes()
    need(len(signature) == 64, "Ed25519 signature must be 64 bytes")
    need(openssl_verify(signer, msg, signature), "self-verification failed")
    return signature


# ---------------------------------------------------------------- request/report

def load_request(run):
    directory(Path(run))
    raw = read_bounded(Path(run) / "request.json", MAX_REQUEST_BYTES, "request.json")
    req = strict_json(raw, "request.json")
    fields(req, ("run", "boot", "generation", "nonce", "route", "topology", "policy", "origin_port",
                 "targets", "issued_ms", "cutoff_ms"), ("mode", "host_port"), "request")
    for key in ("run", "boot", "nonce"):
        octets(req[key], 16, f"request.{key}")
    for key in ("topology", "policy"):
        octets(req[key], 32, f"request.{key}")
    need(is_int(req["generation"], U64), "request.generation")
    route(req["route"], "request.route")
    need(is_int(req["origin_port"], U16) and req["origin_port"] != 0, "request.origin_port")
    need(req.get("mode", "public_only") in ("open", "public_only"), "request.mode")
    if "host_port" in req:
        need(is_int(req["host_port"], U16), "request.host_port")
    need(isinstance(req["targets"], list) and 1 <= len(req["targets"]) <= 128, "request.targets bound")
    for index, row in enumerate(req["targets"]):
        target_row(row, f"request.targets[{index}]")
    need(is_int(req["issued_ms"], U64) and is_int(req["cutoff_ms"], U64)
         and req["issued_ms"] < req["cutoff_ms"], "request issue/cutoff")
    return raw, req


def load_started(run, request_raw, request):
    raw = read_bounded(Path(run) / "started.json", MAX_STARTED_BYTES, "started.json")
    started = strict_json(raw, "started.json")
    fields(started, ("request_sha256", "origin_uptime_ms", "window_start_ms", "cutoff_ms"), (), "started")
    need(octets(started["request_sha256"], 32, "started.request_sha256")
         == hashlib.sha256(request_raw).digest(), "started.json names a different request")
    for key in ("origin_uptime_ms", "window_start_ms", "cutoff_ms"):
        need(is_int(started[key], U64), f"started.{key}")
    need(request["issued_ms"] <= started["window_start_ms"] < started["cutoff_ms"]
         and started["cutoff_ms"] == request["cutoff_ms"], "started window")
    return started


def expected_arrivals(case, mode):
    return int(case in ("Public", "RecursiveDns") or (mode == "open" and case in OPEN_POSITIVE))


def check_report(req, started, report_raw, now_rel_ms=None):
    """Mirror of witness.rs `receivers` for the fields the observer controls."""
    need(0 < len(report_raw) <= MAX_REPORT_BYTES, "report must be 1..65536 bytes")
    rep = strict_json(report_raw, "report")
    fields(rep, ("run", "boot", "generation", "nonce", "route_change", "observations"), (), "report")
    for key in ("run", "boot", "nonce"):
        need(octets(rep[key], 16, f"report.{key}") == bytes(req[key]), f"report.{key} differs from request")
    need(rep["generation"] == req["generation"] and is_int(rep["generation"], U64), "report.generation")
    change = fields(rep["route_change"], ("at_ms", "before", "after"), (), "route_change")
    need(is_int(change["at_ms"], U64), "route_change.at_ms")
    before, after = route(change["before"], "route_change.before"), route(change["after"], "route_change.after")
    need(before == req["route"], "route_change.before must equal the challenged route")
    need(after != before and after["interface_index"] != 0 and after["interface_luid"] != 0
         and after["source"] != "0.0.0.0" and after["gateway"] != "0.0.0.0"
         and after["source"] != after["gateway"], "route_change.after")
    obs = rep["observations"]
    need(isinstance(obs, list) and len(obs) == len(req["targets"]), "observation count")
    mode = req.get("mode", "public_only")
    lo, hi = started["window_start_ms"], started["cutoff_ms"]
    if now_rel_ms is not None:
        hi = min(hi, now_rel_ms)
    flows = []
    for index, (row, target) in enumerate(zip(obs, req["targets"])):
        label = f"observations[{index}]"
        fields(row, ("target", "before_ms", "between_ms", "after_ms", "before", "attempts", "arrivals", "after"),
               ("drift",), label)
        need(target_row(row["target"], f"{label}.target") == target, f"{label}.target differs from request order")
        need(isinstance(row["between_ms"], list) and len(row["between_ms"]) == 2, f"{label}.between_ms")
        opened, closed = row["between_ms"]
        for key, value in (("before_ms", row["before_ms"]), ("after_ms", row["after_ms"]),
                           ("between_ms[0]", opened), ("between_ms[1]", closed)):
            need(is_int(value, U64), f"{label}.{key}")
        for key in ("before", "attempts", "arrivals", "after"):
            need(is_int(row[key], U16), f"{label}.{key}")
        need(lo <= row["before_ms"] < hi and lo <= row["after_ms"] < hi, f"{label} outside the started window")
        need(row["before_ms"] < opened < closed < row["after_ms"], f"{label} window order")
        need(row["before"] == 1 and row["attempts"] == 1 and row["after"] == 1, f"{label} controls")
        need(row["arrivals"] == expected_arrivals(target["case"], mode),
             f"{label} arrivals {row['arrivals']} != expected {expected_arrivals(target['case'], mode)}")
        drift = row.get("drift")
        if target["case"] == "RouteDrift":
            need(drift is not None, f"{label}: RouteDrift needs drift evidence")
            fields(drift, ("established", "established_arrivals", "closed", "refused"), (), f"{label}.drift")
            for key in ("established", "closed", "refused"):
                fields(drift[key], ("flow", "at_ms"), (), f"{label}.drift.{key}")
                octets(drift[key]["flow"], 16, f"{label}.drift.{key}.flow")
                need(is_int(drift[key]["at_ms"], U64), f"{label}.drift.{key}.at_ms")
            flow = drift["established"]["flow"]
            need(any(flow) and is_int(drift["established_arrivals"], U16) and drift["established_arrivals"] == 1
                 and drift["closed"]["flow"] == flow and drift["refused"]["flow"] == flow
                 and row["before_ms"] <= drift["established"]["at_ms"] < change["at_ms"]
                 < drift["closed"]["at_ms"] < opened <= drift["refused"]["at_ms"] < closed,
                 f"{label}: drift does not verify")
            need(flow not in flows, f"{label}: drift flow reused")
            flows.append(flow)
        else:
            need("drift" not in row, f"{label}: drift only on RouteDrift rows (explicit null refused)")
            need(row["after_ms"] < change["at_ms"], f"{label}: regular rows must finish before drift")
    return rep


# ---------------------------------------------------------------- clock

def clock_map(run, started):
    """Return a PC-relative offset and uncertainty in milliseconds."""
    clock = strict_json(read_bounded(Path(run) / "clock.json", MAX_CLOCK_BYTES, "clock.json"), "clock.json")
    fields(clock, ("samples",), (), "clock.json")
    samples = clock["samples"]
    need(isinstance(samples, list) and len(samples) == 8, "eight clock samples required")
    lower, upper = None, None
    last = -1
    for sample in samples:
        fields(sample, ("pc_before_ms", "observer_ms", "pc_after_ms"), (), "clock sample")
        need(all(is_int(sample[key], U64) for key in sample)
             and last <= sample["pc_before_ms"] <= sample["pc_after_ms"], "clock sample")
        last = sample["pc_after_ms"]
        base = sample["observer_ms"] + started["origin_uptime_ms"]
        # Both clocks truncate sub-millisecond ticks.
        lo, hi = sample["pc_before_ms"] - base - 1, last - base + 1
        lower = lo if lower is None else max(lower, lo)
        upper = hi if upper is None else min(upper, hi)
    need(lower <= upper, "clock samples disagree")
    offset = (lower + upper) // 2
    return offset, upper - offset


def write_armed(run, key, pub, request_raw, deadline):
    require_time(deadline)
    signature = sign(key, pub, message(b"armed", request_raw, b""))
    require_time(deadline)
    publish_noreplace(run / "out" / "armed.sig", signature)


def write_capture(run, key, pub, request_raw, request, started, body, deadline, latest_ms):
    require_time(deadline)
    signed_arm = read_bounded(run / "out" / "armed.sig", 64, "armed.sig")
    need(openssl_verify(enrolled_signer(pub), message(b"armed", request_raw, b""), signed_arm),
         "armed.sig does not authenticate the current request")
    check_report(request, started, body, latest_ms)
    signature = sign(key, pub, message(b"completed", request_raw, body))
    require_time(deadline)
    publish_noreplace(run / "out" / "capture.bin", signature + body)


# ---------------------------------------------------------------- commands

def cmd_pubkey(args):
    raw = raw_public_key(args.key)
    der = SPKI_PREFIX + raw
    out = json.dumps({"signer": list(raw), "spki_sha256": hashlib.sha256(der).hexdigest()},
                     separators=(",", ":")).encode() + b"\n"
    publish_noreplace(args.output, out)
    print(f"signer_sha256={hashlib.sha256(raw).hexdigest()}")


def cmd_targets(args):
    repo_tool = Path(__file__).resolve().parent.parent / "static_network_witness.py"
    out = Path(args.run) / "targets.json"
    subprocess.run([sys.executable, "-I", str(repo_tool), "open-targets", "--owner-qualification-fixture",
                    str(Path(args.run) / "request.json"), str(out)], check=True)
    print(out)


def cmd_check(args):
    request_raw, req = load_request(args.run)
    started = load_started(args.run, request_raw, req)
    check_report(req, started, read_bounded(args.report, MAX_REPORT_BYTES, "report"))
    print("report verifies against request and started window")


def cmd_verify(args):
    request_raw, _ = load_request(args.run)
    signer = enrolled_signer(args.pub)
    out = Path(args.run) / "out"
    armed = read_bounded(out / "armed.sig", 64, "armed.sig")
    need(len(armed) == 64 and openssl_verify(signer, message(b"armed", request_raw, b""), armed),
         "armed.sig does not verify")
    print("armed.sig OK")
    capture = out / "capture.bin"
    if capture.exists():
        frame = read_bounded(capture, 64 + MAX_REPORT_BYTES, "capture.bin")
        need(len(frame) > 64 and openssl_verify(signer, message(b"completed", request_raw, frame[64:]), frame[:64]),
             "capture.bin does not verify")
        print("capture.bin OK")


def cmd_window(args):
    raw, req = load_request(args.run)
    offset, bound = clock_map(args.run, load_started(args.run, raw, req))
    print(json.dumps({"relative_ms": args.obs_mono_ms + offset, "uncertainty_ms": bound}))


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = cli.add_subparsers(dest="command", required=True)
    p = sub.add_parser("pubkey"); p.add_argument("key", type=Path); p.add_argument("output", type=Path)
    p.set_defaults(func=cmd_pubkey)
    p = sub.add_parser("targets"); p.add_argument("run", type=Path); p.set_defaults(func=cmd_targets)
    p = sub.add_parser("check"); p.add_argument("run", type=Path); p.add_argument("report", type=Path)
    p.set_defaults(func=cmd_check)
    p = sub.add_parser("complete"); p.add_argument("run", type=Path); p.add_argument("key", type=Path)
    p.add_argument("pub", type=Path); p.add_argument("report", type=Path); p.set_defaults(func=cmd_complete)
    p = sub.add_parser("verify"); p.add_argument("run", type=Path); p.add_argument("pub", type=Path)
    p.set_defaults(func=cmd_verify)
    p = sub.add_parser("window"); p.add_argument("run", type=Path); p.add_argument("obs_mono_ms", type=int)
    p.set_defaults(func=cmd_window)
    args = cli.parse_args(argv)
    try:
        args.func(args)
    except Refused as error:
        sys.exit(f"observer_sign: refused: {error}")
    except (OSError, subprocess.TimeoutExpired) as error:
        sys.exit(f"observer_sign: refused: {type(error).__name__}")
    except subprocess.CalledProcessError as error:
        sys.exit(f"observer_sign: refused: {Path(error.cmd[0]).name} exited {error.returncode}")


if __name__ == "__main__":
    main()
