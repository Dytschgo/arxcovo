#!/usr/bin/env python3
"""Synthetic end-to-end open-minimal rehearsal with a throwaway signing key.

    python3 -I -B rehearse_open_minimal.py EMPTY_DIR

Starts from the native-generated request, v3 manifest and fixture profile in
tools/acceptance/fixtures/open-minimal/ (written by the arxd native round-trip
test; see that directory's README). It swaps in a throwaway Ed25519 signer,
recomputes the v5 fixture binding, drives the local Private/OnLink rows,
imports one PC capture, one Mac/Linux control and one Linux drift summary,
assembles external.json, signs armed.sig and capture.bin under
arx-docker-capture-v2 and writes the v3 open-minimal receipt. No socket, VM,
network change or real key is used.

The native test drives the same steps on a request the native mailbox wrote:
    init RUN | arm RUN | capture RUN | receipt RUN NATIVE_WITNESS_HEX

Custody: `init` creates RUN itself (never an existing directory) with an
owner-only mode or protected DACL, writes the key create-only and finally a
marker binding the key and enrollment digests. Every later hook re-verifies
the directory's privacy, the marker and the key, and publishes every output
create-only after checking that none of them exists yet.
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import open_minimal
import static_network_witness as network
from fixture_signing import fixture_signing_key, publish_fixture_public_key
from observer_files import Refused, monotonic_ms, need, private_directory, publish_noreplace, read_bounded, read_private_key
from observer_receive import Row, compact, local_targets, report
from observer_sign import (
    MAX_KEY_BYTES, capture_domain, create_key, expected_arrivals, load_request, load_started,
    parse_signer, strict_json, write_armed_with_key, write_capture_with_key,
)

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "open-minimal"
# Fixture network profile: the public targets and topology of the native open fixture.
PROFILE = {
    "public_tcp_target": "8.8.8.8:443",
    "public_dns_target": "9.9.9.9:53",
    "topology": {"vpn_target": "172.20.0.9", "management_target": "192.168.50.9",
                 "downstream_lans": [{"subnet": "172.19.0.0/24", "target": "172.19.0.255:40807"}]},
}
OUTER_INPUTS = ("33" * 32, "35" * 32)  # fixture input pins around the profile digest
MARKER = "arx-open-minimal-rehearsal-v1"
KEY, PUBLIC, ENROLLED = "throwaway.pem", "observer-public.json", "rehearsal.json"
INSTRUMENTS = {"pc_capture": "pc-capture", "mac_linux_control": "mac-peer",
               "linux_observer_arrival": "linux-drift"}


def inputs(profile_bytes):
    return [OUTER_INPUTS[0], hashlib.sha256(profile_bytes).hexdigest(), OUTER_INPUTS[1]]


# ---------------------------------------------------------------- custody

def init(run):
    """Throwaway key, public enrollment, fixture profile and (last) marker in a new private directory."""
    run = Path(run).absolute()
    with ExitStack() as cleanup:
        try:
            parent = cleanup.enter_context(private_directory(run, create=True))
        except FileExistsError as error:
            raise Refused("rehearsal directory must not exist yet; init creates it") from error
        pem = create_key(run / KEY, parent=parent)
        _, public = publish_fixture_public_key(pem, run / PUBLIC)
        publish_noreplace(run / "profile.json", compact(PROFILE))
        (run / "out").mkdir(mode=0o700)
        publish_noreplace(run / ENROLLED, compact(dict(
            marker=MARKER, key_sha256=open_minimal.sha256_hex(pem), public_sha256=open_minimal.sha256_hex(public))))


def require_enrolled(run):
    """Load the key and enrollment whose digests match the marker written by init."""
    run = Path(run).absolute()
    with private_directory(run) as parent:
        try:
            marker = strict_json(read_bounded(run / ENROLLED, 1024, "rehearsal marker"), "rehearsal marker")
            need(isinstance(marker, dict) and marker.get("marker") == MARKER, "not an initialized rehearsal directory")
            pem = read_private_key(run / KEY, MAX_KEY_BYTES, parent=parent)
            public = read_bounded(run / PUBLIC, 4096, "public enrollment")
        except FileNotFoundError as error:
            raise Refused("not an initialized rehearsal directory") from error
        need(marker == dict(marker=MARKER, key_sha256=open_minimal.sha256_hex(pem),
                            public_sha256=open_minimal.sha256_hex(public)),
             "rehearsal key or enrollment differs from init")
        return fixture_signing_key(pem, parse_signer(public))


def require_absent(run, names):
    """Check every output of a step before writing any of them."""
    existing = [name for name in names if os.path.lexists(Path(run) / name)]
    need(not existing, f"refusing to replace existing output: {', '.join(existing)}")


# ---------------------------------------------------------------- steps

def rebind(run):
    """Swap the throwaway signer into the native fixture and recompute its v5 binding."""
    run = Path(run)
    key = require_enrolled(run)
    require_absent(run, ("manifest.json", "request.json", "started.json"))
    for name in ("manifest.json", "request.json", "profile.json"):
        need((FIXTURES / name).is_file(), f"native fixture {name} missing")
    need((FIXTURES / "profile.json").read_bytes() == (run / "profile.json").read_bytes(), "fixture profile")
    manifest = json.loads((FIXTURES / "manifest.json").read_bytes())
    manifest["signer"] = list(key.signer)
    manifest_bytes = compact(manifest)
    request = json.loads((FIXTURES / "request.json").read_bytes())
    pins = inputs((run / "profile.json").read_bytes())
    request["fixture_binding"] = list(bytes.fromhex(
        network.fixture_binding_v5(manifest_bytes, pins, request["host_port"])))
    raw = compact(request)
    publish_noreplace(run / "manifest.json", manifest_bytes)
    publish_noreplace(run / "request.json", raw)
    publish_noreplace(run / "started.json", compact(dict(
        request_sha256=list(hashlib.sha256(raw).digest()), origin_uptime_ms=100,
        window_start_ms=request["issued_ms"] + 1, cutoff_ms=request["cutoff_ms"])))


def plan_for(request):
    plan = dict(profile=open_minimal.PROFILE, policy=request["policy"], topology=request["topology"],
                host_port=request.get("host_port"), targets=[
                    dict(target=row, receiver="local" if row["case"] in open_minimal.LOCAL_CASES else "external")
                    for row in request["targets"]])
    return json.loads(compact(plan))


def observation(index, row, start):
    measured = hashlib.sha256(f"synthetic measurement {index}".encode()).digest()
    result = dict(target=row, before_ms=start + 1, between_ms=[start + 2, start + 4], after_ms=start + 5,
                  before=1, attempts=1, arrivals=expected_arrivals(row["case"], "open"), after=1,
                  evidence_sha256=list(measured))
    if row["case"] == "RouteDrift":
        flow = [index + 1] * 16
        result.update(before_ms=start + 6, between_ms=[start + 10, start + 12], after_ms=start + 13,
                      drift=dict(established=dict(flow=flow, at_ms=start + 7), established_arrivals=1,
                                 closed=dict(flow=flow, at_ms=start + 9), refused=dict(flow=flow, at_ms=start + 11)))
    return result


def import_names(request):
    kinds = {row["evidence_type"] for row in request["targets"] if row["case"] not in open_minimal.LOCAL_CASES}
    return [f"import-{INSTRUMENTS[kind]}.json" for kind in sorted(kinds)]


def capture_outputs(request):
    return ("receiver-plan.json", *import_names(request), "external.json", "report.json", "evidence",
            "out/capture.bin")


def write_imports(run):
    """Synthetic PC, Mac/Linux control and Linux drift summaries; one create-only file per evidence type."""
    run = Path(run)
    raw, request = load_request(run)
    started = load_started(run, raw, request)
    start = started["window_start_ms"]
    require_absent(run, ("receiver-plan.json", *import_names(request)))
    docs = {}
    for index, row in enumerate(request["targets"]):
        if row["case"] in open_minimal.LOCAL_CASES:
            continue
        kind = row["evidence_type"]
        doc = docs.setdefault(kind, dict(
            profile=open_minimal.PROFILE, evidence_type=kind, instrument=INSTRUMENTS[kind],
            request_sha256=open_minimal.sha256_hex(raw), window=[start, started["cutoff_ms"]], rows=[]))
        doc["rows"].append(dict(index=index, observation=observation(index, row, start)))
    baseline = request["route"]
    docs["linux_observer_arrival"]["route_change"] = dict(
        at_ms=start + 8, before=baseline, after=dict(baseline, interface_luid=baseline["interface_luid"] + 1))
    publish_noreplace(run / "receiver-plan.json", compact(plan_for(request)))
    paths = []
    for kind in sorted(docs):
        path = run / f"import-{INSTRUMENTS[kind]}.json"
        publish_noreplace(path, compact(docs[kind]))
        paths.append(path)
    return paths


def local_rows(request, assignments, start):
    rows, tags = {}, {}
    for index in assignments:
        row = Row(request["targets"][index])
        row.receive("before", start + 1)
        row.step("open", start + 2)
        row.receive("guest", start + 3)
        row.step("attempt", start + 3)
        row.step("close", start + 4)
        row.receive("after", start + 5)
        rows[index] = row
        tags[index] = tuple(hashlib.sha256(f"tag {index} {phase}".encode()).digest()[:16] for phase in range(3))
    return rows, tags


def arm(run):
    run = Path(run)
    key = require_enrolled(run)
    require_absent(run, ("out/armed.sig",))
    raw, request = load_request(run)
    write_armed_with_key(run, key, raw, monotonic_ms() + 25_000, capture_domain(request))


def capture(run):
    """Mirror observer_receive.collect after its window: assemble, then sign the capture."""
    run = Path(run)
    key = require_enrolled(run)
    raw, request = load_request(run)
    require_absent(run, capture_outputs(request))
    started = load_started(run, raw, request)
    start = started["window_start_ms"]
    imports = write_imports(run)
    plan = plan_for(request)
    open_minimal.assemble(run, plan, imports)
    rows, tags = local_rows(request, local_targets(plan, request), start)
    latest = start + 20

    def evidence(index, row):
        return open_minimal.local_evidence(run, raw, index, tags[index], row, 0, 0)

    body = report(run, request, rows, started, 0, 0, latest, evidence)
    publish_noreplace(run / "report.json", body)
    write_capture_with_key(run, key, raw, request, started, body, monotonic_ms() + 25_000, latest)
    return body


def witness_hex(run):
    run = Path(run)
    _, request = load_request(run)
    report_raw = read_bounded(run / "out" / "capture.bin", 64 + 65536, "capture.bin")[64:]
    projection = network._capture_projection(json.loads(report_raw), request, request["targets"], minimal=True)
    return hashlib.sha256(network._compact(["arx-docker-receivers-v4", network.OPEN_MINIMAL, projection])).hexdigest()


def write_review(run, profile=network.OPEN_MINIMAL):
    """Write the reviewed pins over the signed capture create-only, tagged with `profile` (None omits it)."""
    run = Path(run)
    require_enrolled(run)
    require_absent(run, ("review.json",))
    return _write_review(run, witness_hex(run), profile)


def _write_review(run, witness, profile):
    _, request = load_request(run)
    manifest = read_bounded(run / "manifest.json", 32768, "manifest")
    pins = inputs(read_bounded(run / "profile.json", 4096, "profile"))
    endpoints = dict(tcp_target=PROFILE["public_tcp_target"], dns_target=PROFILE["public_dns_target"])
    review = dict(
        qualification_sha256="01" * 32, m4_qualification_sha256="02" * 32, recipe_sha256="03" * 32,
        policy_sha256=bytes(request["policy"]).hex(), qemu_sha256="05" * 32,
        receiver_witness_sha256=witness, fixture_inputs=pins,
        fixture_binding_sha256=network.fixture_binding_v5(manifest, pins, request.get("host_port")),
        static=dict(endpoints, public_tcp_connected=True, udp_dns_answer=True, root_capable_fixture=True,
                    ipv6_disabled=True, route_drift_closed=True),
        test=dict(endpoints, network_class="restricted", public_tcp_connected=False, udp_dns_answer=False,
                  witness_tcp_arrivals=0, witness_udp_arrivals=0))
    if profile is not None:
        review["profile"] = profile
    publish_noreplace(run / "review.json", compact(review))
    return review["receiver_witness_sha256"]


def receipt(run, command="open-minimal-receipt"):
    """Write the receipt; the receipt tool itself opens its output create-only."""
    run = Path(run)
    require_enrolled(run)
    output = run / f"{command}.json"
    require_absent(run, (output.name,))
    return _write_receipt(run, command, output)


def _write_receipt(run, command, output):
    args = [command, "--owner-qualification-fixture", run / "request.json", run / "profile.json",
            run / "manifest.json", run / "out" / "capture.bin", run / "review.json", output]
    network.open_command(list(map(str, args)))
    return json.loads(read_bounded(output, 65536, "receipt"))


def rehearse(root):
    """Standalone rehearsal from the checked-in native fixture. Returns (run, receipt)."""
    root = Path(root)
    need(root.is_dir() and not any(root.iterdir()), "rehearsal needs an existing empty directory")
    run = root / "run"
    init(run)
    rebind(run)
    arm(run)
    capture(run)
    witness = write_review(run)
    result = receipt(run)
    need(result["profile"] == open_minimal.PROFILE and result["receiver_witness_sha256"] == witness,
         "receipt does not bind the rehearsal capture")
    return run, result


def native_receipt(run, native_witness):
    """Native test hook: the Python witness must equal the native verifier's digest."""
    run = Path(run)
    require_enrolled(run)
    output = run / "open-minimal-receipt.json"
    require_absent(run, ("review.json", output.name))
    need(witness_hex(run) == native_witness, "Python and native receiver witness digests differ")
    _write_review(run, native_witness, network.OPEN_MINIMAL)
    result = _write_receipt(run, "open-minimal-receipt", output)
    need(result["receiver_witness_sha256"] == native_witness, "receipt witness")


def main(argv):
    try:
        if len(argv) == 1:
            run, result = rehearse(argv[0])
            rows = len(load_request(run)[1]["targets"])
            print(f"rehearsal sealed {rows} rows; receiver_witness_sha256={result['receiver_witness_sha256']}")
        elif len(argv) == 2 and argv[0] in ("init", "arm", "capture"):
            {"init": init, "arm": arm, "capture": capture}[argv[0]](argv[1])
        elif len(argv) == 3 and argv[0] == "receipt":
            native_receipt(argv[1], argv[2])
        elif len(argv) == 3 and argv[0] == "copy-fixture":
            # Generator hook for the native test: refresh the checked-in fixture from RUN.
            for name in ("request.json", "manifest.json", "profile.json"):
                shutil.copyfile(Path(argv[1]) / name, Path(argv[2]) / name)
        else:
            sys.exit(__doc__)
    except Refused as error:
        sys.exit(f"rehearse_open_minimal: refused: {error}")
    except (OSError, subprocess.SubprocessError) as error:
        sys.exit(f"rehearse_open_minimal: refused: {type(error).__name__}")


if __name__ == "__main__":
    main(sys.argv[1:])
