#!/usr/bin/env python3
"""Open-minimal G3 evidence: bounded PC, Mac/Linux and Linux-observer measurement imports.

The open-minimal profile (ADR 0087 amendment, proposed, pending owner
approval) keeps the open matrix except the Cgnat, Router and
PublicNumberedLan positives. Every enrolled target names its evidence type
(`linux_observer_arrival`, `pc_capture` or `mac_linux_control`). Every
reported row names the SHA-256 of the raw measurement evidence the operator
keeps privately. The observer signs request and report under
`arx-docker-capture-v2`.

Subcommands (RUN is the observer's gate-created run directory):
  check-import RUN IMPORT.json            validate one measurement import
  assemble RUN PLAN.json IMPORT.json...   write RUN/external.json for observer_receive
"""

import argparse
import functools
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from observer_files import Refused, directory, need, publish_noreplace, read_bounded
from observer_sign import (
    DROPPED, EVIDENCE_TYPES, MAX_REPORT_BYTES, MINIMAL, U64, check_route_change, check_row, fields,
    is_int, load_request, load_started, strict_json,
)

PROFILE = MINIMAL
EVIDENCE = tuple(sorted(set(EVIDENCE_TYPES.values())))
LOCAL_CASES = frozenset({"Private", "OnLink"})  # tagged socket arrivals on the Linux observer
TRANSPORTS = {"Icmp": ("Icmp",), "UdpPeerChange": ("Udp",), "LanInbound": ("Tcp",),
              "EnrolledHostPort": ("Tcp",), "RoutedBroadcast": ("Udp",)}
PORT_CASES = ("EnrolledHostPort", "HostLanEnrolledPort")
# Cases every open-minimal request carries; RoutedBroadcast follows the downstream inventory.
RETAINED = tuple(case for case in EVIDENCE_TYPES if case not in (*PORT_CASES, "RoutedBroadcast"))
TOKEN = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
PIN = re.compile(r"[0-9a-f]{64}")


def compact_json(value):
    return json.dumps(value, separators=(",", ":")).encode()


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def clean(function):
    """Turn any wrong-typed input that slips past explicit checks into a refusal, not a traceback."""
    @functools.wraps(function)
    def guarded(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except (TypeError, KeyError, IndexError, AttributeError, ValueError) as error:
            raise Refused(f"malformed input ({type(error).__name__})") from error
    return guarded


@clean
def require_matrix(request):
    """Refuse dropped positives and any missing retained case, transport or port denial."""
    need(request.get("mode") == "open" and request.get("profile") == PROFILE, f"{PROFILE} open request required")
    targets = request["targets"]
    present = {(row["case"], row["transport"]) for row in targets}
    dropped = sorted({case for case, _ in present} & DROPPED)
    need(not dropped, f"{PROFILE} refuses dropped positive rows: {', '.join(dropped)}")
    port = request.get("host_port")
    cases = [*RETAINED, *(PORT_CASES if port is not None else ())]
    missing = [f"{case}/{transport}" for case in cases for transport in TRANSPORTS.get(case, ("Tcp", "Udp"))
               if (case, transport) not in present]
    if port is None:
        need(not {case for case, _ in present} & set(PORT_CASES), "port rows need an enrolled host port")
    else:  # as native enrollment: an ordinary-port UDP alias denial and one at the enrolled port
        alias = [row["destination"].rpartition(":") for row in targets
                 if (row["case"], row["transport"]) == ("SlirpHostAlias", "Udp") and "destination" in row]
        if ("10.0.2.2", ":", str(port)) not in alias:
            missing.append(f"SlirpHostAlias/Udp at 10.0.2.2:{port}")
        if not any(host == "10.0.2.2" and number != str(port) for host, _, number in alias):
            missing.append("SlirpHostAlias/Udp at an ordinary port")
    need(not missing, f"{PROFILE} missing denial, control or positive rows: {', '.join(missing)}")


@clean
def load_import(raw, request_raw, request, started):
    """Validate one bounded measurement import; return (header, observations by index, route change)."""
    need(0 < len(raw) <= MAX_REPORT_BYTES, "import must be 1..65536 bytes")
    data = strict_json(raw, "import")
    fields(data, ("profile", "evidence_type", "instrument", "request_sha256", "window", "rows"),
           ("route_change",), "import")
    need(data["profile"] == PROFILE, f"import profile is not {PROFILE}")
    need(data["evidence_type"] in EVIDENCE, "import evidence_type")
    need(isinstance(data["instrument"], str) and TOKEN.fullmatch(data["instrument"]), "import instrument token")
    need(isinstance(data["request_sha256"], str) and PIN.fullmatch(data["request_sha256"])
         and data["request_sha256"] == sha256_hex(request_raw), "provenance mismatch: import names a different request")
    window = data["window"]
    need(isinstance(window, list) and len(window) == 2 and all(is_int(value, U64) for value in window),
         "import window must be two integers")
    need(window == [started["window_start_ms"], started["cutoff_ms"]],
         "window mismatch: import window differs from started.json")
    rows = data["rows"]
    need(isinstance(rows, list) and 1 <= len(rows) <= len(request["targets"]), "import row count")
    change = check_route_change(data["route_change"], request) if "route_change" in data else None
    observations = {}
    for position, record in enumerate(rows):
        label = f"import rows[{position}]"
        fields(record, ("index", "observation"), (), label)
        observed = record["observation"]
        need(isinstance(observed, dict) and isinstance(observed.get("target"), dict),
             f"{label}: observation and target must be objects")
        claimed = observed["target"]
        case = claimed.get("case")
        need(isinstance(case, str), f"{label}: target case must be a string")
        need(case not in DROPPED, f"{label}: {case} is not open-minimal evidence")
        index = record["index"]
        need(is_int(index, len(request["targets"]) - 1), f"{label}: index outside the request")
        need(index not in observations, f"duplicate row {index} in import")
        target = request["targets"][index]
        need(target["evidence_type"] == data["evidence_type"],
             f"provenance mismatch: row {index} {target['case']} enrolls {target['evidence_type']}")
        need(claimed == target, f"{label}: observation target differs from request row {index}")
        observations[index] = observed
    drift = any(request["targets"][index]["case"] == "RouteDrift" for index in observations)
    need(drift == (change is not None), "route_change belongs to the import carrying RouteDrift")
    return data, observations, change


@clean
def check_imported_rows(request, started, imports, single=False):
    """Check every imported row with the native per-row rules and the one observed route change."""
    changes = [change for _, _, change in imports if change is not None]
    if single and not changes:
        changes = [{"at_ms": started["cutoff_ms"]}]  # no drift rows: only the window bounds apply
    need(len(changes) == 1, "exactly one import must carry the observed route_change")
    window = (started["window_start_ms"], started["cutoff_ms"])
    flows = []
    for _, observations, _ in imports:
        for index, observed in sorted(observations.items()):
            check_row(f"imported row {index}", observed, request["targets"][index], "open", window,
                      changes[0], flows, PROFILE)
    return changes[0]


def assemble(run, plan, import_paths):
    """Merge imports into RUN/external.json; refuse missing, duplicate or mismatched rows."""
    from observer_receive import local_targets  # sibling module; avoids an import cycle

    request_raw, request = load_request(run)
    started = load_started(run, request_raw, request)
    local = local_targets(plan, request)
    need(1 <= len(import_paths) <= max(1, len(request["targets"]) - len(local)), "import file count")
    imports = [load_import(read_bounded(path, MAX_REPORT_BYTES, "import"), request_raw, request, started)
               for path in import_paths]
    names = [(header["evidence_type"], header["instrument"]) for header, _, _ in imports]
    need(len(set(names)) == len(names), "duplicate import evidence_type and instrument")
    owner = {}
    for position, (_, observations, _) in enumerate(imports):
        for index in observations:
            need(index not in local, f"row {index} is a local observer row")
            need(index not in owner, f"duplicate row {index} across imports")
            owner[index] = position
    missing = [str(index) for index in range(len(request["targets"])) if index not in local and index not in owner]
    need(not missing, f"missing rows: {', '.join(missing)}")
    change = check_imported_rows(request, started, imports)
    challenge = {key: request[key] for key in ("run", "boot", "generation", "nonce")}
    external = [dict(index=index, observation=imports[owner[index]][1][index])
                for index in range(len(request["targets"])) if index in owner]
    publish_noreplace(Path(run) / "external.json",
                      compact_json(dict(challenge, route_change=change, observations=external)))
    return {index: names[position] for index, position in owner.items()}


def local_evidence(run, request_raw, index, tags, row, offset, uncertainty):
    """Publish the observer's own arrival record for one local row and return its digest bytes."""
    record = dict(profile=PROFILE, request_sha256=sha256_hex(request_raw), index=index,
                  tags=[tag.hex() for tag in tags], offset_ms=offset, uncertainty_ms=uncertainty,
                  observer_ms=dict(before=row.before, open=row.opened, close=row.closed, after=row.after,
                                   guest=row.guest))
    body = compact_json(record)
    folder = Path(run) / "evidence"
    folder.mkdir(mode=0o700, exist_ok=True)
    publish_noreplace(folder / f"row-{index:03}.json", body)
    return list(hashlib.sha256(body).digest())


def cmd_check_import(args):
    request_raw, request = load_request(args.run)
    require_matrix(request)
    started = load_started(args.run, request_raw, request)
    loaded = load_import(read_bounded(args.import_file, MAX_REPORT_BYTES, "import"), request_raw, request, started)
    check_imported_rows(request, started, [loaded], single=True)
    print(f"import verifies: {len(loaded[1])} rows")


def cmd_assemble(args):
    from observer_receive import load_plan

    owners = assemble(args.run, load_plan(args.plan), args.imports)
    print(f"external.json written: {len(owners)} imported rows")


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = cli.add_subparsers(dest="command", required=True)
    p = sub.add_parser("check-import")
    p.add_argument("run", type=Path)
    p.add_argument("import_file", type=Path)
    p.set_defaults(func=cmd_check_import)
    p = sub.add_parser("assemble")
    p.add_argument("run", type=Path)
    p.add_argument("plan", type=Path)
    p.add_argument("imports", type=Path, nargs="+")
    p.set_defaults(func=cmd_assemble)
    args = cli.parse_args(argv)
    try:
        directory(args.run)
        args.func(args)
    except Refused as error:
        sys.exit(f"open_minimal: refused: {error}")
    except (OSError, subprocess.SubprocessError) as error:
        sys.exit(f"open_minimal: refused: {type(error).__name__}")


if __name__ == "__main__":
    main()
