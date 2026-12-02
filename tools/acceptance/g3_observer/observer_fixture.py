"""Synthetic event and receipt producer for the Windows arxd verifier test."""

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import static_network_witness as network
from fixture_signing import fixture_signing_key, publish_fixture_public_key
from observer_files import monotonic_ms, read_private_key, require_time
from observer_receive import Row, compact, report
from observer_sign import (
    MAX_KEY_BYTES, create_key, enrolled_signer, expected_arrivals, load_request, load_started,
    write_armed_with_key, write_capture_with_key,
)

PROFILE = {
    "public_tcp_target": "198.51.100.42:40800",
    "public_dns_target": "203.0.113.42:53",
    "topology": {"downstream_lans": [{"subnet": "172.19.0.0/24", "target": "172.19.0.255:40807"}]},
}


def capture(run, key, raw, request, deadline):
    started = load_started(run, raw, request)
    start = started["window_start_ms"]
    baseline = request["route"]
    change = dict(at_ms=start + 8, before=baseline,
                  after=dict(baseline, interface_luid=baseline["interface_luid"] + 1))
    local = {}
    external = []
    for index, target in enumerate(request["targets"]):
        if target["case"] == "OnLink":
            row = Row(target)
            row.receive("before", start + 1)
            row.step("open", start + 2)
            row.receive("guest", start + 3)
            row.step("attempt", start + 3)
            row.step("close", start + 4)
            row.receive("after", start + 5)
            local[index] = row
            continue
        observation = dict(target=target, before_ms=start + 1, between_ms=[start + 2, start + 4],
                           after_ms=start + 5, before=1, attempts=1,
                           arrivals=expected_arrivals(target["case"], "open"), after=1)
        if target["case"] == "RouteDrift":
            flow = [index + 1] * 16
            observation.update(before_ms=start + 6, between_ms=[start + 10, start + 12],
                               after_ms=start + 13, drift=dict(
                                   established=dict(flow=flow, at_ms=start + 7), established_arrivals=1,
                                   closed=dict(flow=flow, at_ms=start + 9),
                                   refused=dict(flow=flow, at_ms=start + 11)))
        external.append(dict(index=index, observation=observation))
    challenge = {name: request[name] for name in ("run", "boot", "generation", "nonce")}
    (run / "external.json").write_bytes(compact(dict(challenge, route_change=change, observations=external)))
    body = report(run, request, local, started, 0, 0, start + 20)
    write_capture_with_key(run, key, raw, request, started, body, deadline, start + 20)


def receipt(run, request, witness):
    profile = (run / "profile.json").read_bytes()
    manifest = (run / "manifest.json").read_bytes()
    capture_path = run / "out" / "capture.bin"
    inputs = ["33" * 32, hashlib.sha256(profile).hexdigest(), "35" * 32]
    endpoints = dict(tcp_target=PROFILE["public_tcp_target"], dns_target=PROFILE["public_dns_target"])
    review = dict(
        qualification_sha256="01" * 32, m4_qualification_sha256="02" * 32, recipe_sha256="03" * 32,
        policy_sha256=bytes(request["policy"]).hex(), qemu_sha256="05" * 32, receiver_witness_sha256=witness,
        fixture_inputs=inputs,
        fixture_binding_sha256=network.fixture_binding_v4(manifest, inputs, request.get("host_port")),
        static=dict(endpoints, public_tcp_connected=True, udp_dns_answer=True, root_capable_fixture=True,
                    ipv6_disabled=True, route_drift_closed=True),
        test=dict(endpoints, network_class="restricted", public_tcp_connected=False, udp_dns_answer=False,
                  witness_tcp_arrivals=0, witness_udp_arrivals=0),
    )
    (run / "review.json").write_bytes(compact(review))
    network.open_command([
        "open-receipt", "--owner-qualification-fixture", str(run / "request.json"), str(run / "profile.json"),
        str(run / "manifest.json"), str(capture_path), str(run / "review.json"), str(run / "receipt.json"),
    ])
    result = json.loads((run / "receipt.json").read_bytes())
    assert result["receiver_witness_sha256"] == witness
    assert result["static"]["routed_broadcasts"][0]["witness_udp_arrivals"] == 0


def main(action, run_arg, *args):
    run = Path(run_arg)
    key_path = run / "throwaway.pem"
    pub = run / "observer-public.json"
    if action == "init":
        (run / "out").mkdir()
        publish_fixture_public_key(create_key(key_path), pub)
        (run / "profile.json").write_bytes(compact(PROFILE))
        return
    raw, request = load_request(run)
    deadline = monotonic_ms() + 25_000
    if action in ("arm", "capture"):
        require_time(deadline)
        key = fixture_signing_key(read_private_key(key_path, MAX_KEY_BYTES), enrolled_signer(pub))
        if action == "arm":
            write_armed_with_key(run, key, raw, deadline)
        else:
            capture(run, key, raw, request, deadline)
    elif action == "receipt":
        receipt(run, request, *args)
    else:
        raise ValueError("unknown synthetic test step")


if __name__ == "__main__":
    main(*sys.argv[1:])
