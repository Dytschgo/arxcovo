"""The independent observer's signed, single-use open-minimal schedule steps."""

import hashlib
import json
from pathlib import Path

from observer_files import need, publish_noreplace, read_bounded
from observer_sign import load_request, load_started, MAX_STARTED_BYTES


def canonical(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class FixtureSchedule:
    def __init__(self, mailbox):
        self.mailbox = Path(mailbox)
        raw, request = load_request(self.mailbox)
        need(request.get("profile") == "open-minimal", "live fixture profile required")
        started = load_started(self.mailbox, raw, request)
        started_raw = read_bounded(self.mailbox / "started.json", MAX_STARTED_BYTES, "started.json")
        need(json.loads(started_raw) == started, "started.json changed")
        self.request = digest(raw)
        self.started = digest(started_raw)
        self.window = [started["window_start_ms"], started["cutoff_ms"]]
        regular = [i for i, row in enumerate(request["targets"]) if row["case"] != "RouteDrift"]
        drift = [i for i, row in enumerate(request["targets"]) if row["case"] == "RouteDrift"]
        need(drift, "missing drift group")
        self.digest = digest(canonical([
            "arx-open-minimal-schedule-v1", self.request, self.started, regular, drift
        ]))
        self.rows = [(phase, row) for row in regular for phase in ("RegularReady", "RegularComplete")]
        self.rows.extend((phase, row) for row in drift for phase in ("DriftReady", "DriftStaged"))
        self.steps = []

    def step(self, key, phase, row, measured_ms):
        index = len(self.steps)
        need(index < len(self.rows) and self.rows[index] == (phase, row), "schedule step out of order")
        prior = self.steps[-1]["measured_ms"] if self.steps else self.window[0]
        need(type(measured_ms) is int and prior <= measured_ms < self.window[1], "schedule timestamp")
        step = {
            "schedule": list(bytes.fromhex(self.digest)),
            "request": list(bytes.fromhex(self.request)),
            "window": self.window,
            "next": index,
            "phase": phase,
            "index": row,
            "measured_ms": measured_ms,
        }
        raw = canonical(step)
        signed = key.sign(b"arx-open-minimal-step-v1\0" + raw) + raw
        need(len(signed) <= 4096, "signed schedule step bound")
        publish_noreplace(self.mailbox / "out" / f"step-{index:03}.bin", signed)
        self.steps.append(step)

    def transcript(self, report):
        need(len(self.steps) == len(self.rows), "schedule incomplete")
        for step in self.steps:
            if step["phase"] == "RegularComplete":
                need(report["observations"][step["index"]]["after_ms"] == step["measured_ms"],
                     "after-control differs from the transcript")
        return canonical([
            "arx-open-minimal-schedule-transcript-v1", self.digest, digest(canonical(self.steps))
        ])

