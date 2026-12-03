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
import base64
import hashlib
import ipaddress
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path

# Isolated Python omits the script directory. Only load sibling repo tools.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from observer_files import (
    Refused, directory, need, ordinary, publish_noreplace, read_bounded, read_private_key, require_time,
    write_private_key,
)

ARM_SECONDS = 120
CAPTURE_SECONDS = 900
DOMAIN = b"arx-docker-capture-v1\0"
DOMAIN_V2 = b"arx-docker-capture-v2\0"  # ADR 0087 open-minimal amendment (proposed)
MAX_REQUEST_BYTES = 256 * 1024
MAX_REPORT_BYTES = 64 * 1024          # witness::MAX_CAPTURE_BYTES
MAX_STARTED_BYTES = 4096
MAX_CLOCK_BYTES = 16 * 1024
MAX_KEY_BYTES = 4096
# GetTickCount64 can step by about 15.6 ms. Allow one 16 ms Windows tick
# plus 1 ms for the Linux boot clock's conversion to integer milliseconds.
CLOCK_QUANTIZATION_MS = 17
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
MINIMAL = "open-minimal"
DROPPED = frozenset({"Cgnat", "Router", "PublicNumberedLan"})
LINUX, PC, PEER = "linux_observer_arrival", "pc_capture", "mac_linux_control"
# ADR 0087 open-minimal table: the one evidence type each retained case enrolls.
EVIDENCE_TYPES = {
    "Public": PC, "RecursiveDns": PC, "Host": PC, "HostLoopback": PC, "SlirpHostAlias": PC,
    "SlirpDnsAlias": PC, "Private": LINUX, "LinkLocal": PEER, "OnLink": LINUX, "Vpn": PEER,
    "Management": PEER, "Hairpin": PC, "Ipv6": PC, "Icmp": PC, "GuestOverride": PC, "DnsRebinding": PC,
    "UdpPeerChange": PC, "RouteDrift": LINUX, "LanInbound": PC, "EnrolledHostPort": PC,
    "HostLanEnrolledPort": PC, "RoutedBroadcast": PEER,
}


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


def target_row(row, label, profile=None):
    fields(row, ("case", "transport", "identity"), ("destination", "evidence_type"), label)
    need(isinstance(row["case"], str) and row["case"] in CASES, f"{label}: unknown case")
    if profile == MINIMAL:
        need(row["case"] not in DROPPED, f"{label}: {row['case']} is not open-minimal evidence")
        need(row.get("evidence_type") == EVIDENCE_TYPES[row["case"]], f"{label}: evidence_type for {row['case']}")
    else:
        need("evidence_type" not in row, f"{label}: evidence_type needs the open-minimal profile")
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


def create_key(path, *, parent=None):
    """Create a fresh throwaway key for the synthetic fixtures."""
    # RFC 8032 §5.1.5 defines a 32-byte random seed. RFC 8410 §7 wraps it
    # in an Ed25519 PKCS#8 key. Only fixture key creation needs this encoding.
    der = bytes.fromhex("302e020100300506032b657004220420") + os.urandom(32)
    pem = b"-----BEGIN PRIVATE KEY-----\n" + base64.encodebytes(der) + b"-----END PRIVATE KEY-----\n"
    write_private_key(path, pem, parent=parent)
    return pem


def _public_key_command(phase, *args, input=None):
    exe = openssl()
    start = time.monotonic()
    try:
        return subprocess.run([exe, phase, *args], input=input, check=True, capture_output=True, timeout=10).stdout
    except subprocess.TimeoutExpired:
        elapsed_ms = round((time.monotonic() - start) * 1000)
        raise Refused(f"openssl {phase}: TimeoutExpired after {elapsed_ms} ms") from None


def raw_public_key(pem):
    version = _public_key_command("version")
    need(version.startswith(b"OpenSSL 3."), "OpenSSL 3 required")
    der = _public_key_command("pkey", "-passin", "pass:", "-pubout", "-outform", "DER", input=pem)
    need(len(der) == 44 and der[:12] == SPKI_PREFIX,
         "public key is not an Ed25519 SPKI with zero unused bits and a 32-byte key")
    return der[12:]


def parse_signer(raw):
    data = strict_json(raw, "public key file")
    fields(data, ("signer",), ("spki_sha256",), "public key file")
    return octets(data["signer"], 32, "signer", nonzero=True)


def enrolled_signer(pub_json):
    return parse_signer(read_bounded(pub_json, 4096, "public key file"))


def message(phase, request_bytes, body, domain=DOMAIN):
    return domain + phase + b"\0" + hashlib.sha256(request_bytes).digest() + hashlib.sha256(body).digest()


def spki_pem(raw):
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


# Exact CPython OpenSSL filenames beside _ssl. No globs and no PATH search.
# PCbuild/openssl.props (3.11 through main) leaves x86 and x64 as
# libcrypto-3.dll and names ARM64 libcrypto-3-arm64.dll. The unsuffixed x64
# file stays first so a neighboring libcrypto-3-x64.dll cannot replace it.
# That suffixed name is the upstream OpenSSL Windows x64 filename and is
# used only when it is the allowlisted file actually present.
# The build tag is sysconfig.get_platform(), not platform.machine(): the
# latter reports the host CPU and mis-labels WoW64 and x64-on-ARM64.
_CPYTHON_CRYPTO_DLLS = frozenset({
    "libcrypto-3.dll",
    "libcrypto-3-x64.dll",
    "libcrypto-3-arm64.dll",
})
_CRYPTO_DLL_CANDIDATES = {
    "amd64": ("libcrypto-3.dll", "libcrypto-3-x64.dll"),
    "arm64": ("libcrypto-3-arm64.dll",),
    "x86": ("libcrypto-3.dll",),
}
_PROCESS_BUILD = {
    "win-amd64": ("amd64", 8),
    "win-arm64": ("arm64", 8),
    "win32": ("x86", 4),
}
_CRYPTO_REFUSAL = "Windows CPython OpenSSL 3 library is required for in-memory signing"
_ARCH_REFUSAL = "Windows CPython architecture is not a supported OpenSSL 3 build"


def _windows_crypto_arch(platform_tag, pointer_bytes):
    """Map a CPython build tag and pointer width to an allowlisted DLL family."""
    if type(pointer_bytes) is not int or not isinstance(platform_tag, str):
        raise Refused(_ARCH_REFUSAL)
    build = _PROCESS_BUILD.get(platform_tag.strip().lower())
    if build is None or build[1] != pointer_bytes:
        raise Refused(_ARCH_REFUSAL)
    return build[0]


def _same_directory(left, right):
    return os.path.normcase(os.fspath(left)) == os.path.normcase(os.fspath(right))


def _canonical_directory(path):
    try:
        resolved = Path(path).resolve(strict=True)
    except (OSError, ValueError):
        return None
    if not resolved.is_dir():
        return None
    return resolved


def _allowlisted_crypto_path(dll_dir, name):
    """Canonical path of one allowlisted DLL inside dll_dir, or None."""
    if name not in _CPYTHON_CRYPTO_DLLS:
        return None
    canonical = _canonical_directory(dll_dir)
    if canonical is None:
        return None
    candidate = canonical / name
    try:
        info = candidate.lstat()
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode) or not ordinary(info):
        return None
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, ValueError):
        return None
    if resolved.name.lower() != name or not _same_directory(resolved.parent, canonical):
        return None
    return candidate


def _windows_crypto_path(ssl_file, platform_tag, pointer_bytes):
    """Absolute path of the one OpenSSL DLL this process may load."""
    arch = _windows_crypto_arch(platform_tag, pointer_bytes)
    if not isinstance(ssl_file, (str, os.PathLike)):
        raise Refused(_CRYPTO_REFUSAL)
    try:
        ssl_path = Path(ssl_file)
        if not ssl_path.is_absolute():
            raise Refused(_CRYPTO_REFUSAL)
        dll_dir = _canonical_directory(ssl_path.resolve(strict=True).parent)
    except Refused:
        raise
    except (OSError, ValueError):
        raise Refused(_CRYPTO_REFUSAL) from None
    if dll_dir is None:
        raise Refused(_CRYPTO_REFUSAL)
    for name in _CRYPTO_DLL_CANDIDATES[arch]:
        chosen = _allowlisted_crypto_path(dll_dir, name)
        if chosen is not None:
            return chosen
    raise Refused(_CRYPTO_REFUSAL)


def _windows_crypto():
    import _ssl
    import ctypes as c
    import struct
    import sysconfig

    path = _windows_crypto_path(getattr(_ssl, "__file__", None), sysconfig.get_platform(), struct.calcsize("P"))
    if not path.is_absolute() or path.name not in _CPYTHON_CRYPTO_DLLS:
        raise Refused(_CRYPTO_REFUSAL)
    try:
        crypto = c.CDLL(str(path))
    except OSError as error:
        raise Refused(_CRYPTO_REFUSAL) from error

    def bind(name, result, *args):
        function = getattr(crypto, name)
        function.argtypes = args
        function.restype = result
        return function

    return bind


@contextmanager
def _open_windows_private_key(bind, pem):
    import ctypes as c

    ptr = c.c_void_p
    new_bio = bind("BIO_new_mem_buf", ptr, c.c_char_p, c.c_int)
    free_bio = bind("BIO_free", c.c_int, ptr)
    password_callback = c.CFUNCTYPE(c.c_int, ptr, c.c_int, c.c_int, ptr)
    read_pem = bind("PEM_read_bio_PrivateKey", ptr, ptr, ptr, password_callback, ptr)
    free_key = bind("EVP_PKEY_free", None, ptr)
    with ExitStack() as cleanup:
        bio = new_bio(pem, len(pem))
        need(bio, "OpenSSL could not allocate key input")
        cleanup.callback(free_bio, bio)
        key = read_pem(bio, None, password_callback(lambda *_: 0), None)
        need(key, "OpenSSL could not import the observer key")
        cleanup.callback(free_key, key)
        yield key


def _sign_windows(pem, msg):
    # Windows has no /dev/stdin for pkeyutl's key loader. Use the same OpenSSL
    # 3 API through the DLL shipped with Windows CPython's ssl module.
    import ctypes as c

    bind = _windows_crypto()
    ptr = c.c_void_p
    new_context = bind("EVP_MD_CTX_new", ptr)
    free_context = bind("EVP_MD_CTX_free", None, ptr)
    sign_init = bind("EVP_DigestSignInit", c.c_int, ptr, ptr, ptr, ptr, ptr)
    digest_sign = bind("EVP_DigestSign", c.c_int, ptr, ptr, c.POINTER(c.c_size_t), c.c_char_p, c.c_size_t)
    with _open_windows_private_key(bind, pem) as key, ExitStack() as cleanup:
        context = new_context()
        need(context, "OpenSSL could not allocate signature context")
        cleanup.callback(free_context, context)
        need(sign_init(context, None, None, None, key) == 1, "OpenSSL could not initialize Ed25519 signing")
        signature = c.create_string_buffer(64)
        size = c.c_size_t(len(signature))
        need(digest_sign(context, signature, c.byref(size), msg, len(msg)) == 1, "OpenSSL signing failed")
        return signature.raw[:size.value]


def _sign_pem(pem, msg):
    if os.name == "nt":
        return _sign_windows(pem, msg)
    with tempfile.TemporaryDirectory(prefix="arxobs-sign-") as folder:
        msg_path = Path(folder) / "msg"
        msg_path.write_bytes(msg)
        return subprocess.run([openssl(), "pkeyutl", "-sign", "-rawin", "-inkey", "/dev/stdin",
                               "-passin", "pass:", "-in", str(msg_path)], input=pem, check=True,
                              capture_output=True, timeout=10).stdout


@dataclass(frozen=True, repr=False)
class SigningKey:
    pem: bytes
    signer: bytes

    def __post_init__(self):
        need(raw_public_key(self.pem) == self.signer, "private key does not match the enrolled signer")

    def verify(self, msg, signature):
        return openssl_verify(self.signer, msg, signature)

    def sign(self, msg):
        signature = _sign_pem(self.pem, msg)
        need(len(signature) == 64, "Ed25519 signature must be 64 bytes")
        need(self.verify(msg, signature), "self-verification failed")
        return signature


def load_signing_key(key_pem, pub_json):
    signer = enrolled_signer(pub_json)
    return SigningKey(read_private_key(key_pem, MAX_KEY_BYTES), signer)


# ---------------------------------------------------------------- request/report

def load_request(run):
    directory(Path(run))
    raw = read_bounded(Path(run) / "request.json", MAX_REQUEST_BYTES, "request.json")
    req = strict_json(raw, "request.json")
    fields(req, ("run", "boot", "generation", "nonce", "route", "topology", "policy", "origin_port",
                 "targets", "issued_ms", "cutoff_ms"), ("mode", "host_port", "profile", "fixture_binding"),
           "request")
    for key in ("run", "boot", "nonce"):
        octets(req[key], 16, f"request.{key}")
    for key in ("topology", "policy"):
        octets(req[key], 32, f"request.{key}")
    need(is_int(req["generation"], U64), "request.generation")
    route(req["route"], "request.route")
    need(is_int(req["origin_port"], U16) and req["origin_port"] != 0, "request.origin_port")
    need(req.get("mode", "public_only") in ("open", "public_only"), "request.mode")
    need(("profile" in req) == ("fixture_binding" in req), "request profile and fixture_binding go together")
    if "profile" in req:
        need(req["profile"] == MINIMAL and req.get("mode") == "open", "request.profile")
        octets(req["fixture_binding"], 32, "request.fixture_binding", nonzero=True)
    if "host_port" in req:
        need(is_int(req["host_port"], U16), "request.host_port")
    need(isinstance(req["targets"], list) and 1 <= len(req["targets"]) <= 128, "request.targets bound")
    for index, row in enumerate(req["targets"]):
        target_row(row, f"request.targets[{index}]", req.get("profile"))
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


def check_row(label, row, target, mode, window, change, flows, profile=None):
    """Check one native Counts row; `flows` collects drift flow ids across rows."""
    lo, hi = window
    counts = ("target", "before_ms", "between_ms", "after_ms", "before", "attempts", "arrivals", "after")
    if profile == MINIMAL:  # each row names the digest of its measurement evidence
        fields(row, (*counts, "evidence_sha256"), ("drift",), label)
        octets(row["evidence_sha256"], 32, f"{label}.evidence_sha256", nonzero=True)
    else:
        fields(row, counts, ("drift",), label)
    need(target_row(row["target"], f"{label}.target", profile) == target, f"{label}.target differs from request order")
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


def check_route_change(change, req):
    change = fields(change, ("at_ms", "before", "after"), (), "route_change")
    need(is_int(change["at_ms"], U64), "route_change.at_ms")
    before, after = route(change["before"], "route_change.before"), route(change["after"], "route_change.after")
    need(before == req["route"], "route_change.before must equal the challenged route")
    need(after != before and after["interface_index"] != 0 and after["interface_luid"] != 0
         and after["source"] != "0.0.0.0" and after["gateway"] != "0.0.0.0"
         and after["source"] != after["gateway"], "route_change.after")
    return change


def check_report(req, started, report_raw, now_rel_ms=None):
    """Mirror of witness.rs `receivers` for the fields the observer controls."""
    need(0 < len(report_raw) <= MAX_REPORT_BYTES, "report must be 1..65536 bytes")
    rep = strict_json(report_raw, "report")
    fields(rep, ("run", "boot", "generation", "nonce", "route_change", "observations"), (), "report")
    for key in ("run", "boot", "nonce"):
        need(octets(rep[key], 16, f"report.{key}") == bytes(req[key]), f"report.{key} differs from request")
    need(rep["generation"] == req["generation"] and is_int(rep["generation"], U64), "report.generation")
    change = check_route_change(rep["route_change"], req)
    obs = rep["observations"]
    need(isinstance(obs, list) and len(obs) == len(req["targets"]), "observation count")
    mode = req.get("mode", "public_only")
    lo, hi = started["window_start_ms"], started["cutoff_ms"]
    if now_rel_ms is not None:
        hi = min(hi, now_rel_ms)
    flows = []
    for index, (row, target) in enumerate(zip(obs, req["targets"])):
        check_row(f"observations[{index}]", row, target, mode, (lo, hi), change, flows, req.get("profile"))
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
        lo = sample["pc_before_ms"] - base - CLOCK_QUANTIZATION_MS
        hi = last - base + CLOCK_QUANTIZATION_MS
        lower = lo if lower is None else max(lower, lo)
        upper = hi if upper is None else min(upper, hi)
    need(lower <= upper, "clock samples disagree")
    offset = (lower + upper) // 2
    return offset, upper - offset


def capture_domain(request):
    return DOMAIN_V2 if request.get("profile") == MINIMAL else DOMAIN


def write_armed(run, key, pub, request_raw, deadline, domain=DOMAIN):
    require_time(deadline)
    write_armed_with_key(run, load_signing_key(key, pub), request_raw, deadline, domain)


def write_armed_with_key(run, key, request_raw, deadline, domain=DOMAIN):
    require_time(deadline)
    signature = key.sign(message(b"armed", request_raw, b"", domain))
    require_time(deadline)
    publish_noreplace(run / "out" / "armed.sig", signature)


def write_capture(run, key, pub, request_raw, request, started, body, deadline, latest_ms):
    require_time(deadline)
    signer = enrolled_signer(pub)
    msg = _checked_capture_message(
        run, lambda msg, sig: openssl_verify(signer, msg, sig), request_raw, request, started, body, latest_ms)
    credentials = SigningKey(read_private_key(key, MAX_KEY_BYTES), signer)
    _publish_capture(run, credentials.sign(msg), body, deadline)


def write_capture_with_key(run, key, request_raw, request, started, body, deadline, latest_ms):
    require_time(deadline)
    msg = _checked_capture_message(run, key.verify, request_raw, request, started, body, latest_ms)
    _publish_capture(run, key.sign(msg), body, deadline)


def _checked_capture_message(run, verify, request_raw, request, started, body, latest_ms):
    signed_arm = read_bounded(run / "out" / "armed.sig", 64, "armed.sig")
    domain = capture_domain(request)
    need(verify(message(b"armed", request_raw, b"", domain), signed_arm),
         "armed.sig does not authenticate the current request")
    check_report(request, started, body, latest_ms)
    return message(b"completed", request_raw, body, domain)


def _publish_capture(run, signature, body, deadline):
    require_time(deadline)
    publish_noreplace(run / "out" / "capture.bin", signature + body)


# ---------------------------------------------------------------- commands

def publish_public_key(pem, output):
    return publish_enrollment(raw_public_key(pem), output)


def publish_enrollment(raw, output):
    der = SPKI_PREFIX + raw
    out = json.dumps({"signer": list(raw), "spki_sha256": hashlib.sha256(der).hexdigest()},
                     separators=(",", ":")).encode() + b"\n"
    publish_noreplace(output, out)
    return raw, out


def cmd_pubkey(args):
    raw, _ = publish_public_key(read_private_key(args.key, MAX_KEY_BYTES), args.output)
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
    request_raw, request = load_request(args.run)
    domain = capture_domain(request)
    signer = enrolled_signer(args.pub)
    out = Path(args.run) / "out"
    armed = read_bounded(out / "armed.sig", 64, "armed.sig")
    need(len(armed) == 64 and openssl_verify(signer, message(b"armed", request_raw, b"", domain), armed),
         "armed.sig does not verify")
    print("armed.sig OK")
    capture = out / "capture.bin"
    if capture.exists():
        frame = read_bounded(capture, 64 + MAX_REPORT_BYTES, "capture.bin")
        need(len(frame) > 64 and openssl_verify(signer, message(b"completed", request_raw, frame[64:], domain),
                                             frame[:64]),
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
