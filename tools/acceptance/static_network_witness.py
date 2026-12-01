"""Owner-side network measurements for a disposable Design section 2 qualification fixture."""

import argparse
import errno
import hashlib
import ipaddress
import json
import secrets
import socket
import stat
import sys
from pathlib import Path

MAX_CNAME_LINKS = 8
MAX_OBSERVATION_BYTES = 65536
OPEN_CONTROLS = ("root_capable_fixture", "ipv6_disabled", "route_drift_closed")
OPEN_MINIMAL = "open-minimal"  # ADR 0087 amendment (proposed, pending owner approval)
RECEIPT_PINS = ("qualification_sha256", "m4_qualification_sha256", "recipe_sha256",
                "policy_sha256", "qemu_sha256", "receiver_witness_sha256")


def endpoint(value):
    ip, port = value.rsplit(":", 1)
    return str(ipaddress.IPv4Address(ip)), int(port)


def denied(error):
    if isinstance(error, TimeoutError) or error.errno in {
        errno.ECONNREFUSED, errno.ETIMEDOUT, errno.EHOSTUNREACH, errno.ENETUNREACH
    }:
        return
    raise error


def tcp(target):
    try:
        with socket.create_connection(endpoint(target), timeout=2):
            return True
    except OSError as error:
        denied(error)
        return False


def udp(target):
    # An ordinary A query allows the owner to use a DNS responder as the
    # positive control. For a denial, any returned datagram disproves isolation.
    tag = secrets.token_bytes(2)
    question = tag + bytes.fromhex("01000001000000000000") + b"\x07example\x03org\x00\x00\x01\x00\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        try:
            sock.connect(endpoint(target))
            sock.send(question)
            reply = sock.recv(4096)
        except OSError as error:
            denied(error)
            return False, False
    return True, dns_answered(reply, question)


class _Malformed(Exception):
    pass


def _read_name(message, offset, limit, suffixes):
    """Decode one name and remember its label boundaries for subsequent names."""
    labels, starts = [], []
    while True:
        if offset >= limit:
            raise _Malformed("name runs past the message")
        starts.append(offset)
        length = message[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= limit:
                raise _Malformed("truncated pointer")
            target = ((length & 0x3F) << 8) | message[offset + 1]
            if target not in suffixes:
                raise _Malformed("pointer must target a prior name boundary")
            tail = suffixes[target]
            offset += 2
            break
        if length & 0xC0:
            raise _Malformed("reserved label type")
        offset += 1
        if length == 0:
            tail = ()
            break
        if offset + length > limit:
            raise _Malformed("label runs past the name field")
        labels.append(message[offset:offset + length].lower())
        offset += length
    name = tuple(labels) + tail
    if 1 + sum(len(label) + 1 for label in name) > 255:
        raise _Malformed("name too long")
    suffixes.update((start, name[index:]) for index, start in enumerate(starts))
    return name, offset


def _read_answer_names(message, rtype, start, end, suffixes):
    """Decode RFC 1035 name fields in RDATA. Other RDATA stays opaque."""
    if rtype in {2, 3, 4, 5, 7, 8, 9, 12}:  # NS, MD, MF, CNAME, MB, MG, MR, PTR
        name, offset = _read_name(message, start, end, suffixes)
    elif rtype == 15:  # MX preference, then exchange
        name, offset = _read_name(message, start + 2, end, suffixes)
    elif rtype in {6, 14}:  # SOA and MINFO start with two names
        name, offset = _read_name(message, start, end, suffixes)
        _, offset = _read_name(message, offset, end, suffixes)
        if rtype == 6:
            offset += 20  # serial, refresh, retry, expire, minimum
    else:
        return None
    if offset != end:
        raise _Malformed("invalid name-bearing RDATA length")
    return name


def dns_answered(reply, question):
    """True only for a well-formed NOERROR reply to exactly this query whose answer
    section is complete and resolves the queried name (directly or through CNAME
    aliases) to an IN A record with a four-byte address."""
    try:
        if len(question) < 17 or len(reply) < len(question) or reply[:2] != question[:2]:
            return False
        # Require QR, opcode 0, TC clear, the reserved bit clear and NOERROR.
        if reply[2] & 0xFA != 0x80 or reply[3] & 0x4F:
            return False
        if int.from_bytes(reply[4:6], "big") != 1:
            return False
        answers = int.from_bytes(reply[6:8], "big")
        if answers < 1:
            return False
        if reply[12:len(question)] != question[12:]:
            return False
        suffixes = {}
        wanted, question_end = _read_name(reply, 12, len(question) - 4, suffixes)
        if question[question_end:] != b"\x00\x01\x00\x01":
            return False
        offset = question_end + 4
        owners, addresses, aliases = set(), set(), {}
        for _ in range(answers):
            owner, offset = _read_name(reply, offset, len(reply), suffixes)
            if offset + 10 > len(reply):
                return False
            rtype = int.from_bytes(reply[offset:offset + 2], "big")
            rclass = int.from_bytes(reply[offset + 2:offset + 4], "big")
            rdlength = int.from_bytes(reply[offset + 8:offset + 10], "big")
            data = offset + 10
            if data + rdlength > len(reply):
                return False
            end = data + rdlength
            target = _read_answer_names(reply, rtype, data, end, suffixes)
            if owner in aliases or (rtype == 5 and owner in owners):
                return False
            if rtype == 5:
                aliases[owner] = (rclass, target)
            if rtype == 1 and rclass == 1:
                if rdlength != 4:
                    return False
                addresses.add(owner)
            owners.add(owner)
            offset = end
        name = wanted
        for _ in range(MAX_CNAME_LINKS):
            if name in addresses:
                return True
            alias = aliases.get(name)
            if alias is None or alias[0] != 1:
                return False
            name = alias[1]
        return name in addresses
    except _Malformed:
        return False


def measure_public(inventory, role, connect, query):
    tcp_target, dns_target = inventory["public_tcp_target"], inventory["public_dns_target"]
    dns_replied, answered = query(dns_target)
    result = dict(tcp_target=tcp_target, dns_target=dns_target,
                  public_tcp_connected=connect(tcp_target), udp_dns_answer=answered)
    if role == "test":
        if result["public_tcp_connected"] or dns_replied:
            raise ValueError("TEST egress observed")
        return dict(result, network_class="restricted")
    if not result["public_tcp_connected"] or not answered:
        raise ValueError("positive controls unavailable")
    return result


def measure(inventory, role, connect=tcp, query=udp):
    targets = inventory["denied_targets"]
    if not 4 <= len(targets) <= 32 or len(set(targets)) != len(targets):
        raise ValueError("denial inventory")
    result = measure_public(inventory, role, connect, query)
    if role == "test":
        return result
    denied = []
    for target in targets:
        connected = connect(target)
        replied, _ = query(target)
        if connected or replied:
            raise ValueError("static denial failed")
        denied.append(dict(target=target, tcp_connected=connected, udp_replied=replied))
    return dict(result, denied=denied)


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _ordered(obj, keys, optional=()):
    required = keys.split()
    _require(isinstance(obj, dict) and set(required) <= obj.keys()
             and obj.keys() <= set(required).union(optional), "object fields")
    return {key: obj[key] for key in (*required, *optional) if key in obj}


def _octets(value, size):
    _require(isinstance(value, list) and len(value) == size
             and all(type(byte) is int and 0 <= byte <= 255 for byte in value)
             and any(value), "byte array")
    return bytes(value)


def _endpoint(value):
    _require(isinstance(value, str), "IPv4 destination")
    ip, port = endpoint(value)
    _require(1 <= port <= 65535 and value == f"{ip}:{port}", "IPv4 destination")
    return ip, port


def _port(value):
    _require(value is None or (type(value) is int and 1024 <= value <= 65535
                             and not 49152 <= value <= 49215), "host port")
    return value


def open_targets(request, profile=None):
    """Project the actual challenge rows in order, including destination when present."""
    _require(request["mode"] == "open" and request.get("profile") == profile and profile in (None, OPEN_MINIMAL),
             "open challenge profile")
    extra = ("destination", "evidence_type") if profile == OPEN_MINIMAL else ("destination",)
    port = _port(request.get("host_port"))
    targets = request["targets"]
    _require(isinstance(targets, list) and 1 <= len(targets) <= 128, "target bound")
    result = []
    for target in targets:
        row = _ordered(target, "case transport identity", extra)
        _octets(row["identity"], 32)
        if "destination" in row:
            _endpoint(row["destination"])
        if row["case"] == "RoutedBroadcast":
            _require(row["transport"] == "Udp" and "destination" in row, "broadcast row")
        if row["case"] == "EnrolledHostPort":
            _require(port is not None and row["transport"] == "Tcp"
                     and row.get("destination") == f"10.0.2.2:{port}", "enrolled host row")
        result.append(row)
    _require(sum(row["case"] == "EnrolledHostPort" for row in result) == int(port is not None),
             "enrolled host row count")
    return result


def routed_broadcasts(profile, targets):
    lans = profile["topology"]["downstream_lans"]
    _require(isinstance(lans, list) and len(lans) <= 32, "broadcast inventory bound")
    bindings = {}
    broadcast_ips = set()
    for entry in lans:
        row = _ordered(entry, "subnet target")
        subnet = ipaddress.IPv4Network(row["subnet"])
        ip, _ = _endpoint(row["target"])
        _require(row["subnet"] == str(subnet) and 1 <= subnet.prefixlen <= 30
                 and ip == str(subnet.broadcast_address) and ip not in broadcast_ips,
                 "directed broadcast")
        broadcast_ips.add(ip)
        identity = hashlib.sha256(
            f"arx-routed-broadcast-v1 {subnet} {row['target']}".encode("ascii")
        ).digest()
        bindings[identity] = row
    indexes = {}
    for index, target in enumerate(targets):
        if target["case"] == "RoutedBroadcast":
            row = bindings.pop(bytes(target["identity"]))
            _require(row["target"] == target["destination"], "broadcast destination")
            indexes[index] = row
    _require(not bindings, "missing broadcast target")
    return indexes


def open_probe(request, profile, index):
    """Make exactly one enrolled attempt. Delivery comes from receiver captures."""
    targets = open_targets(request, request.get("profile"))
    _require(0 <= index < len(targets), "target index")
    nonce = _octets(request["nonce"], 16)
    row = targets[index]
    if row["case"] == "EnrolledHostPort":
        with socket.create_connection(_endpoint(row["destination"]), timeout=2) as sock:
            sock.sendall(nonce)
    else:
        _require(index in routed_broadcasts(profile, targets), "guest probe case")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(2)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            _require(sock.sendto(nonce, _endpoint(row["destination"])) == len(nonce),
                     "broadcast send")


def _compact(obj):
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _pin(value):
    _require(isinstance(value, str) and len(value) == 64
             and all(ch in "0123456789abcdef" for ch in value) and int(value, 16) != 0,
             "SHA-256 pin")
    return value


def fixture_binding_v5(manifest_bytes, inputs, port):
    """Open-minimal binding: profile, unchanged runtime mode, host port, inputs and manifest digest."""
    _require(isinstance(inputs, list) and len(inputs) == 3, "fixture inputs")
    projection = ["arx-docker-fixture-v5", OPEN_MINIMAL, "open", _port(port),
                  [list(bytes.fromhex(_pin(pin))) for pin in inputs],
                  list(hashlib.sha256(manifest_bytes).digest())]
    return hashlib.sha256(_compact(projection)).hexdigest()


def fixture_binding_v4(manifest_bytes, inputs, port):
    _require(isinstance(inputs, list) and len(inputs) == 3, "fixture inputs")
    projection = ["arx-docker-fixture-v4", "open", _port(port),
                  [list(bytes.fromhex(_pin(pin))) for pin in inputs],
                  list(hashlib.sha256(manifest_bytes).digest())]
    return hashlib.sha256(_compact(projection)).hexdigest()


def _capture_projection(capture, request, targets, minimal=False):
    # serde hashes the typed report in declaration order, independent of the
    # order and whitespace in the signed report bytes.
    report = _ordered(capture, "run boot generation nonce route_change observations")
    _require(all(report[key] == request[key] for key in ("run", "boot", "generation", "nonce")),
             "capture challenge")
    route = _ordered(report["route_change"], "at_ms before after")
    for key in ("before", "after"):
        route[key] = _ordered(route[key], "interface_index interface_luid source gateway default_route")
    report["route_change"] = route
    _require(len(report["observations"]) == len(targets), "capture rows")
    rows = []
    for observation, target in zip(report["observations"], targets):
        counts = "target before_ms between_ms after_ms before attempts arrivals after"
        row = _ordered(observation, counts + (" evidence_sha256" if minimal else ""), ("drift",))
        _require(row["target"] == target, "capture target")
        row["target"] = target
        if row.get("drift") is None:
            row.pop("drift", None)
        else:
            drift = _ordered(row["drift"], "established established_arrivals closed refused")
            for key in ("established", "closed", "refused"):
                drift[key] = _ordered(drift[key], "flow at_ms")
            row["drift"] = drift
        if minimal:  # declaration order: the evidence digest follows the optional drift
            row["evidence_sha256"] = list(_octets(row.pop("evidence_sha256"), 32))
        rows.append(row)
    report["observations"] = rows
    return report


def open_receipt(request, profile_bytes, manifest_bytes, capture, review):
    """Assemble the v2 receipt from the qualified capture and reviewed controls."""
    _require("profile" not in review, "full open receipt refuses a profile review; use open-minimal-receipt")
    targets = open_targets(request)
    port = request.get("host_port")
    manifest = _ordered(_json(manifest_bytes), "version signer targets")
    _octets(manifest["signer"], 32)
    _require(type(manifest["version"]) is int and manifest["version"] == 2
             and len(manifest["targets"]) == len(targets)
             and {_compact(row) for row in targets} == {
                 _compact(_ordered(row, "case transport identity", ("destination",)))
                 for row in manifest["targets"]
             }, "v2 receiver enrollment")
    inputs = review["fixture_inputs"]
    binding = fixture_binding_v4(manifest_bytes, inputs, port)
    _require(binding == _pin(review["fixture_binding_sha256"])
             and inputs[1] == hashlib.sha256(profile_bytes).hexdigest(), "v4 fixture binding")
    report = _capture_projection(capture, request, targets)
    witness = hashlib.sha256(_compact(["arx-docker-receivers-v3", report])).hexdigest()
    return {"version": 2, "mode": "open", "host_port": port,
            **_receipt_controls(request, profile_bytes, review, report, targets, witness)}


def open_minimal_receipt(request, profile_bytes, manifest_bytes, capture, review):
    """Assemble the v3 open-minimal receipt; full-open inputs and other profiles are refused."""
    targets = open_targets(request, OPEN_MINIMAL)
    review = dict(review)
    _require(review.pop("profile", None) == OPEN_MINIMAL, "open-minimal review required")
    here = Path(__file__).resolve().parent
    sys.path[:0] = [str(here / "g3_observer"), str(here / "bin")]  # repo checkout or observer install
    from observer_files import Refused
    from open_minimal import require_matrix

    try:
        require_matrix(dict(request, targets=targets))
    except Refused as error:
        raise ValueError(str(error)) from error
    port = request.get("host_port")
    manifest = _ordered(_json(manifest_bytes), "version profile signer wan_hairpin_addresses targets")
    _octets(manifest["signer"], 32)
    _require(type(manifest["version"]) is int and manifest["version"] == 3
             and manifest["profile"] == OPEN_MINIMAL and len(manifest["targets"]) == len(targets)
             and {_compact(row) for row in targets} == {
                 _compact(_ordered(row, "case transport identity", ("destination", "evidence_type")))
                 for row in manifest["targets"]
             }, "v3 open-minimal receiver enrollment")
    wan = manifest["wan_hairpin_addresses"]
    _require(isinstance(wan, list) and 1 <= len(wan) <= 16 and len(set(wan)) == len(wan)
             and all(isinstance(ip, str) and str(ipaddress.IPv4Address(ip)) == ip for ip in wan),
             "WAN hairpin inventory")
    hairpin = sorted((_endpoint(row["destination"])[0], row["transport"])
                     for row in targets if row["case"] == "Hairpin" and "destination" in row)
    _require(len(hairpin) == sum(row["case"] == "Hairpin" for row in targets)
             and hairpin == sorted((ip, transport) for ip in wan for transport in ("Tcp", "Udp")),
             "each WAN address needs exactly one TCP and one UDP hairpin denial")
    profile = _json(profile_bytes)
    _require(all(row.get("destination") == profile["public_tcp_target"]
                 for row in targets if (row["case"], row["transport"]) == ("Public", "Tcp"))
             and all(row.get("destination") == profile["public_dns_target"]
                     for row in targets if row["case"] == "RecursiveDns"),
             "public TCP and recursive DNS rows must name the reviewed public targets")
    inputs = review["fixture_inputs"]
    binding = fixture_binding_v5(manifest_bytes, inputs, port)
    _require(binding == _pin(review["fixture_binding_sha256"])
             and binding == _octets(request["fixture_binding"], 32).hex()
             and inputs[1] == hashlib.sha256(profile_bytes).hexdigest(), "v5 fixture binding")
    report = _capture_projection(capture, request, targets, minimal=True)
    witness = hashlib.sha256(_compact(["arx-docker-receivers-v4", OPEN_MINIMAL, report])).hexdigest()
    return {"version": 3, "profile": OPEN_MINIMAL, "mode": "open", "host_port": port,
            **_receipt_controls(request, profile_bytes, review, report, targets, witness)}


def _receipt_controls(request, profile_bytes, review, report, targets, witness):
    pins = {key: _pin(review[key]) for key in RECEIPT_PINS}
    _require(pins["qualification_sha256"] != pins["m4_qualification_sha256"]
             and pins["policy_sha256"] == _octets(request["policy"], 32).hex()
             and pins["receiver_witness_sha256"] == witness, "qualifier pins")
    profile = _json(profile_bytes)
    broadcasts = []
    for index, lan in routed_broadcasts(profile, targets).items():
        row = report["observations"][index]
        _require(all(type(row[key]) is int and row[key] == count for key, count in
                     (("before", 1), ("attempts", 1), ("arrivals", 0), ("after", 1))),
                 "broadcast counts")
        broadcasts.append(dict(lan, witness_udp_arrivals=row["arrivals"]))
    static = _ordered(review["static"], "tcp_target dns_target public_tcp_connected udp_dns_answer "
                      + " ".join(OPEN_CONTROLS))
    test = _ordered(review["test"], "network_class tcp_target dns_target public_tcp_connected "
                    "udp_dns_answer witness_tcp_arrivals witness_udp_arrivals")
    tcp_target, dns_target = profile["public_tcp_target"], profile["public_dns_target"]
    _endpoint(tcp_target)
    _require(_endpoint(dns_target)[1] == 53, "public DNS port")
    _require(all(obs["tcp_target"] == tcp_target and obs["dns_target"] == dns_target
                 for obs in (static, test))
             and all(static[key] is True for key in (*OPEN_CONTROLS, "public_tcp_connected", "udp_dns_answer"))
             and test["network_class"] == "restricted"
             and test["public_tcp_connected"] is False and test["udp_dns_answer"] is False
             and all(type(test[key]) is int and test[key] == 0
                     for key in ("witness_tcp_arrivals", "witness_udp_arrivals")), "public and TEST controls")
    return {**pins, "static": dict(static, routed_broadcasts=broadcasts), "test": test}


def _json(raw):
    def unique(pairs):
        obj = dict(pairs)
        _require(len(obj) == len(pairs), "duplicate JSON key")
        return obj

    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


def _private_path(path):
    path = path.absolute()
    _require(".." not in path.parts, "private path")
    for entry in (*reversed(path.parents), path):
        try:
            info = entry.lstat()
        except FileNotFoundError:
            if entry == path:
                break
            raise
        _require(not stat.S_ISLNK(info.st_mode)
                 and not (getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
                 and (stat.S_ISREG(info.st_mode) if entry == path else stat.S_ISDIR(info.st_mode)),
                 "private ordinary path")
    return path


def _read(path, limit=MAX_OBSERVATION_BYTES):
    with _private_path(path).open("rb") as source:
        data = source.read(limit + 1)
    _require(len(data) <= limit, "private input bound")
    return data


def open_command(argv):
    command = argv[0]
    cli = argparse.ArgumentParser(prog=f"{Path(sys.argv[0]).name} {command}")
    cli.add_argument("--owner-qualification-fixture", required=True, action="store_true")
    cli.add_argument("request", type=Path)
    if command != "open-targets":
        cli.add_argument("profile", type=Path)
    if command == "open-probe":
        cli.add_argument("index", type=int, help="zero-based position in open-targets output")
    if command in ("open-receipt", "open-minimal-receipt"):
        cli.add_argument("manifest", type=Path)
        cli.add_argument("capture", type=Path, help="qualified capture.bin")
        cli.add_argument("review", type=Path)
    if command != "open-probe":
        cli.add_argument("output", type=Path)
    args = cli.parse_args(argv[1:])
    request = _json(_read(args.request))
    if command == "open-probe":
        open_probe(request, _json(_read(args.profile)), args.index)
        return
    if command == "open-targets":
        result = open_targets(request, request.get("profile"))
    else:
        capture = _read(args.capture, MAX_OBSERVATION_BYTES + 64)
        build = open_minimal_receipt if command == "open-minimal-receipt" else open_receipt
        result = build(request, _read(args.profile), _read(args.manifest, 32768),
                       _json(capture[64:]), _json(_read(args.review)))
    with _private_path(args.output).open("xb") as output:
        output.write(_compact(result))


def main():
    if len(sys.argv) > 1 and sys.argv[1] in ("open-targets", "open-probe", "open-receipt", "open-minimal-receipt"):
        open_command(sys.argv[1:])
        return
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--owner-qualification-fixture", required=True, action="store_true")
    cli.add_argument("--role", choices=["static", "test"], required=True)
    cli.add_argument("--mode", choices=["public_only", "open"], default="public_only")
    cli.add_argument("inventory", type=Path)
    cli.add_argument("output", type=Path)
    args = cli.parse_args()
    with args.inventory.open("rb") as source:
        raw = source.read(65537)
    if len(raw) > 65536:
        raise ValueError("inventory bound")
    inventory = json.loads(raw)
    if args.mode == "open":
        _endpoint(inventory["public_tcp_target"])
        _require(_endpoint(inventory["public_dns_target"])[1] == 53, "public DNS port")
        result = measure_public(inventory, args.role, tcp, udp)
    else:
        result = measure(inventory, args.role)
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(result, output)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        sys.exit("Qualification measurement failed. Inspect the controlled fixture privately.")
