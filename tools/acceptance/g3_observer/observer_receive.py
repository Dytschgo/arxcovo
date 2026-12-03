#!/usr/bin/env python3
"""Collect one open-matrix run as the independent observer."""

import argparse
import hashlib
import ipaddress
import json
import re
import secrets
import selectors
import socket
import subprocess
import sys
import time
from contextlib import ExitStack
from itertools import islice
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from observer_files import (
    Refused, deadline_from_file, directory, monotonic_ms, need, publish_noreplace,
    read_bounded, require_time,
)
from observer_gate import MAX_RUNS, RUN_ID
from observer_sign import (
    ARM_SECONDS, CAPTURE_SECONDS, MAX_REQUEST_BYTES, MINIMAL, capture_domain, clock_map, fields,
    is_int, load_request, load_started, strict_json, target_row, write_armed, write_capture,
)
import open_minimal

LOCAL_CASES = {"Private", "OnLink", "Cgnat", "PublicNumberedLan"}
PHASES = ("before", "guest", "after")
STEPS = ("open", "attempt", "close", "finish")
PROGRESS_INTERVAL = 0.05
MAX_STREAMS = 128


def compact(value):
    return json.dumps(value, separators=(",", ":")).encode()


def load_plan(path):
    plan = strict_json(read_bounded(path, MAX_REQUEST_BYTES, "receiver plan"), "receiver plan")
    fields(plan, ("policy", "topology", "host_port", "targets"), ("profile",), label="receiver plan")
    need(plan.get("profile", MINIMAL) == MINIMAL, "receiver plan profile")
    need(isinstance(plan["targets"], list) and 1 <= len(plan["targets"]) <= 128, "receiver plan size")
    return plan


def local_targets(plan, request):
    need(request.get("mode") == "open", "open request required")
    need(all(plan.get(key) == request.get(key) for key in ("policy", "topology", "host_port", "profile")),
         "request policy, topology, host port or profile differs from plan")
    profile = request.get("profile")
    if profile == MINIMAL:
        open_minimal.require_matrix(request)
    allowed = open_minimal.LOCAL_CASES if profile == MINIMAL else LOCAL_CASES
    need(len(plan["targets"]) == len(request["targets"]), "receiver plan row count")
    def identity(target):
        return (target["case"], target["transport"], bytes(target["identity"]), target.get("destination"),
                target.get("evidence_type"))

    receivers = {}
    for row in plan["targets"]:
        fields(row, ("target", "receiver"), label="receiver plan row")
        name = identity(target_row(row["target"], "receiver plan target", profile))
        need(name not in receivers, "duplicate receiver plan target")
        receivers[name] = row["receiver"]
    local, unmet = {}, []
    for index, target in enumerate(request["targets"]):
        name = identity(target)
        need(name in receivers, f"receiver plan differs from request at row {index}")
        receiver = receivers.pop(name)
        if receiver == "local":
            need(target["case"] in allowed and "destination" in target,
                 f"row {index} requires independent external instrumentation")
            host, _, port = target["destination"].partition(":")
            address = ipaddress.IPv4Address(host)
            need(not (address.is_unspecified or address.is_loopback or address.is_multicast
                      or address.is_link_local or address.is_reserved),
                 f"row {index} requires a concrete LAN unicast address")
            need(int(port) >= 1024, f"row {index} requires an unprivileged port")
            local[index] = (target["transport"], host, int(port))
        elif receiver == "unmet":
            unmet.append(str(index))
        else:
            need(receiver == "external", f"row {index} has an invalid receiver assignment")
    need(not unmet, f"unmet receivers at rows {', '.join(unmet)}")
    return local


def guest_tag(request_raw, index):
    return hashlib.sha256(
        b"arx-g3-receiver-v1\0" + hashlib.sha256(request_raw).digest()
        + index.to_bytes(2, "big")
    ).digest()[:16]


def run_tags(request_raw, assignments):
    return {
        index: (secrets.token_bytes(16), guest_tag(request_raw, index), secrets.token_bytes(16))
        for index in assignments
    }


class Row:
    def __init__(self, target):
        self.target = target
        self.before = []
        self.guest = []
        self.after = []
        self.opened = None
        self.closed = None
        self.attempts = 0

    def receive(self, phase, now):
        valid = {
            "before": self.opened is None,
            "guest": self.opened is not None and self.closed is None,
            "after": self.closed is not None,
        }
        need(valid[phase], f"tagged {phase} arrival outside its phase")
        arrivals = getattr(self, phase)
        need(not arrivals, f"duplicate tagged {phase} arrival")
        arrivals.append(now)

    def step(self, action, now):
        if action == "open":
            need(self.opened is None and len(self.before) == 1 and self.before[0] < now,
                 "open requires a prior before control")
            self.opened = now
        elif action == "attempt":
            need(self.opened is not None and self.closed is None and not self.attempts,
                 "attempt must be recorded once in the open window")
            self.attempts = 1
        elif action == "close":
            need(self.opened is not None and self.closed is None and self.opened < now and self.attempts,
                 "close requires an open window and a confirmed attempt")
            self.closed = now

    def report(self, offset, uncertainty, started, latest):
        need(self.opened is not None and self.closed is not None and len(self.after) == 1,
             "local receiver window is incomplete")
        before, opened, closed, after = (
            tick + offset for tick in (self.before[0], self.opened, self.closed, self.after[0])
        )
        need(started + uncertainty <= before < opened < closed < after < latest,
             "local receiver timestamps are outside the correlated window")
        need(all(opened <= tick + offset < closed for tick in self.guest),
             "guest arrival outside the measurement window")
        return dict(target=self.target, before_ms=before, between_ms=[opened, closed], after_ms=after,
                    before=1, attempts=self.attempts, arrivals=len(self.guest), after=1)


class Listeners:
    def __init__(self, stack, assignments, tags, rows):
        self.selector = stack.enter_context(selectors.DefaultSelector())
        self.tags = {}
        self.connections = {}
        self.rows = rows
        self.active = False
        for index, endpoint in assignments.items():
            if endpoint not in self.tags:
                self.tags[endpoint] = {}
                transport, host, port = endpoint
                kind = socket.SOCK_STREAM if transport == "Tcp" else socket.SOCK_DGRAM
                listener = stack.enter_context(socket.socket(socket.AF_INET, kind))
                listener.setblocking(False)
                listener.bind((host, port))
                if kind == socket.SOCK_STREAM:
                    listener.listen(MAX_STREAMS)
                self.selector.register(listener, selectors.EVENT_READ, (transport, endpoint))
            for phase, payload in zip(PHASES, tags[index], strict=True):
                need(payload not in self.tags[endpoint], "duplicate receiver tag")
                self.tags[endpoint][payload] = (index, phase)
        stack.callback(self.close_streams)

    def close_stream(self, client):
        self.selector.unregister(client)
        del self.connections[client]
        client.close()

    def close_streams(self):
        for client in list(self.connections):
            self.close_stream(client)

    def arrival(self, endpoint, payload, now):
        match = self.tags[endpoint].get(payload)
        if match is not None:
            need(self.active, "tagged traffic arrived before the collection window")
            index, phase = match
            self.rows[index].receive(phase, now)
            print(f"row {index} {phase} observed", flush=True)

    def poll(self):
        for key, _ in self.selector.select(PROGRESS_INTERVAL):
            stream = key.fileobj
            kind, endpoint = key.data
            try:
                if kind == "Udp":
                    self.arrival(endpoint, stream.recv(17), monotonic_ms())
                elif kind == "Tcp":
                    client, _ = stream.accept()
                    if len(self.connections) >= MAX_STREAMS:
                        client.close()
                        raise Refused("too many TCP streams")
                    client.setblocking(False)
                    self.connections[client] = (b"", monotonic_ms() + 2_000)
                    self.selector.register(client, selectors.EVENT_READ, ("stream", endpoint))
                else:
                    prefix, deadline = self.connections[stream]
                    payload = stream.recv(16 - len(prefix))
                    if not payload:
                        self.close_stream(stream)
                    elif len(prefix + payload) == 16:
                        self.close_stream(stream)
                        self.arrival(endpoint, prefix + payload, monotonic_ms())
                    else:
                        self.connections[stream] = (prefix + payload, deadline)
            except BlockingIOError:
                continue
        now = monotonic_ms()
        for client, (_, deadline) in list(self.connections.items()):
            if now >= deadline:
                self.close_stream(client)


def wait_for_run(root, seconds):
    directory(root)
    runs = root / "runs"
    runs.mkdir(mode=0o700, exist_ok=True)
    directory(runs)
    start = time.time_ns()
    deadline = monotonic_ms() + seconds * 1_000
    print("waiting for a new observer run", flush=True)
    while True:
        require_time(deadline)
        candidates = []
        entries = list(islice(runs.iterdir(), MAX_RUNS + 1))
        need(len(entries) <= MAX_RUNS, "run retention limit reached")
        for run in entries:
            # Gate run names are random and contain no owner data.
            if not RUN_ID.fullmatch(run.name):
                continue
            directory(run)
            request = run / "request.json"
            if request.exists() and request.stat().st_mtime_ns >= start:
                candidates.append(run)
        need(len(candidates) <= 1, "multiple new requests; use a fresh mailbox for one trial")
        if candidates:
            return candidates[0]
        time.sleep(PROGRESS_INTERVAL)


def external_rows(run, request, rows):
    data = strict_json(read_bounded(run / "external.json", MAX_REQUEST_BYTES, "external evidence"),
                       "external evidence")
    fields(data, ("run", "boot", "generation", "nonce", "route_change", "observations"),
           label="external evidence")
    for key in ("run", "boot", "generation", "nonce"):
        need(data[key] == request[key], f"external evidence {key} differs from request")
    expected = [index for index in range(len(request["targets"])) if index not in rows]
    observations = data["observations"]
    need(isinstance(observations, list) and len(observations) == len(expected), "external row count")
    ordered = {}
    for index, record in zip(expected, observations, strict=True):
        fields(record, ("index", "observation"), label="external row")
        need(is_int(record["index"], 127) and record["index"] == index, "external row index or order")
        ordered[index] = record["observation"]
    return data["route_change"], ordered


def report(run, request, rows, started, offset, uncertainty, latest, evidence=None):
    """Merge local and external rows; `evidence(index, row)` adds open-minimal local digests."""
    change, external = external_rows(run, request, rows)
    need((evidence is not None) == (request.get("profile") == MINIMAL), "local evidence digests")
    observations = []
    for index in range(len(request["targets"])):
        if index in rows:
            row = rows[index].report(offset, uncertainty, started["window_start_ms"], latest)
            if evidence is not None:
                row["evidence_sha256"] = evidence(index, rows[index])
            observations.append(row)
        else:
            observations.append(external[index])
    return compact(dict(run=request["run"], boot=request["boot"], generation=request["generation"],
                        nonce=request["nonce"], route_change=change, observations=observations))


def read_step(run, sequence):
    path = run / "steps" / f"{sequence:04}.json"
    try:
        entry = strict_json(read_bounded(path, 128, "receiver step"), "receiver step")
    except FileNotFoundError:
        return None
    fields(entry, ("action", "row"), label="receiver step")
    need(entry["action"] in STEPS and is_int(entry["row"], 127), "invalid receiver step")
    return entry["action"], entry["row"]


def collect(run, key, pub, plan):
    arm_deadline = deadline_from_file(run / "request.json", ARM_SECONDS)
    request_raw, request = load_request(run)
    # A live open-minimal report may be signed only after the observer checks
    # the signed schedule transcript and authenticates every peer constituent.
    # Both arrive with the live-instruments PR; until then refuse before arming.
    need(request.get("profile") != MINIMAL,
         "open-minimal live signing needs the schedule transcript cross-check and peer authentication")
    assignments = local_targets(plan, request)
    rows = {index: Row(request["targets"][index]) for index in assignments}
    tags = run_tags(request_raw, assignments)
    (run / "steps").mkdir(mode=0o700)
    directory(run / "out")
    with ExitStack() as stack:
        listeners = Listeners(stack, assignments, tags, rows)
        publish_noreplace(run / "tags.json", compact([
            [index, *(payload.hex() for payload in values)] for index, values in tags.items()
        ]))
        write_armed(run, key, pub, request_raw, arm_deadline, capture_domain(request))
        print(f"armed {run.name}; {len(rows)} local rows", flush=True)
        started_path = run / "started.json"
        deadline = monotonic_ms() + CAPTURE_SECONDS * 1_000
        while not (started_path.exists() and (run / "clock.json").exists()):
            if started_path.exists():
                require_time(deadline_from_file(started_path, CAPTURE_SECONDS))
            require_time(deadline)
            listeners.poll()
        started = load_started(run, request_raw, request)
        offset, uncertainty = clock_map(run, started)
        deadline = min(deadline_from_file(started_path, CAPTURE_SECONDS),
                       started["cutoff_ms"] - offset - uncertainty)
        require_time(deadline)
        listeners.active = True
        print("collection window ready", flush=True)
        for sequence in range(1, 3 * len(rows) + 2):
            while True:
                require_time(deadline)
                listeners.poll()
                step = read_step(run, sequence)
                if step is not None:
                    break
            action, index = step
            if action == "finish":
                need(index == 0 and sequence == 3 * len(rows) + 1, "local steps are incomplete")
                break
            need(index in rows, "step must name a local receiver")
            rows[index].step(action, monotonic_ms())
            print(f"step {sequence} {action} row {index}", flush=True)
        else:
            raise Refused("finish step missing")

        latest = monotonic_ms() + offset - uncertainty
        evidence = None
        if request.get("profile") == MINIMAL:
            def evidence(index, row):
                return open_minimal.local_evidence(run, request_raw, index, tags[index], row, offset, uncertainty)
        body = report(run, request, rows, started, offset, uncertainty, latest, evidence)
        publish_noreplace(run / "report.json", body)
        write_capture(run, key, pub, request_raw, request, started, body, deadline, latest)
        print("capture.bin published", flush=True)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="command", required=True)
    listen = sub.add_parser("receive")
    listen.add_argument("plan", type=Path)
    listen.add_argument("key", type=Path)
    listen.add_argument("pub", type=Path)
    listen.add_argument("--root", type=Path, default=Path.home() / "observer")
    listen.add_argument("--wait", type=int, default=3600)
    tags = sub.add_parser("tags")
    tags.add_argument("run", type=Path)
    step = sub.add_parser("step")
    step.add_argument("run", type=Path)
    step.add_argument("sequence", type=int)
    step.add_argument("action", choices=STEPS)
    step.add_argument("row", type=int, nargs="?", default=0)
    args = cli.parse_args()
    try:
        if args.command == "receive":
            need(1 <= args.wait <= 3600, "initial wait must be 1..3600 seconds")
            plan = load_plan(args.plan)
            run = wait_for_run(args.root, args.wait)
            collect(run, args.key, args.pub, plan)
        elif args.command == "tags":
            entries = strict_json(read_bounded(args.run / "tags.json", 16 * 1024, "tags"), "tags")
            need(isinstance(entries, list) and all(
                isinstance(entry, list) and len(entry) >= 2 and is_int(entry[0], 127)
                and all(isinstance(tag, str) and re.fullmatch("(?:[0-9a-f]{2}){1,128}", tag) for tag in entry[1:])
                for entry in entries), "tags.json entries")
            for entry in entries:
                print(*entry)
        else:
            directory(args.run)
            need(1 <= args.sequence <= 385 and 0 <= args.row <= 127, "step or row outside bounds")
            publish_noreplace(args.run / "steps" / f"{args.sequence:04}.json",
                              compact(dict(action=args.action, row=args.row)))
    except Refused as error:
        sys.exit(f"observer_receive: refused: {error}")
    except (OSError, subprocess.SubprocessError) as error:
        sys.exit(f"observer_receive: refused: {type(error).__name__}")


if __name__ == "__main__":
    main()
