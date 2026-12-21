"""The TCG plugin, its stream and its launcher.

`Stream` and `Launch` need no compiler. `Plugin` compiles the real plugin source against
`plugin/mock` (Linux with gcc) and drives it with the same synthetic guest as the RSP tests.
"""

from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import re
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest.mock import patch

import build_plugin
import evidence
from fixture import (BASE, CHILD, Guest, K, MAIN, ORD, SETPRIV, Stop, WORKER, WORKER2, Stub, frame, task,
                     word)
import plugin_stream as ps
import record
from rsp import REGS, RSP, Refused
import symbols
from symbols import HOOKS, MARKERS
from test_trace import GOLDEN, elf, event, syscall
import trace_guest
import verifier

NONCE, SHA, QEMU = bytes(range(1, 17)), "ab" * 32, "cd" * 32
ALL_HOOKS = (1 << len(ps.KINDS)) - 1
LINUX = sys.platform == "linux"
SCENARIOS = (
    {}, dict(held=True), dict(worker=2, retire=(WORKER,), late=(WORKER2,)),
    dict(worker=True, xattr=((ORD, 188), (WORKER, 190)), prctls=((ORD, 15, 0x7000),)),
    dict(auxv=("main", "b1", "actor"), actor_calls=(39,)),
    dict(managers=record.MANAGERS, helpers=(record.HELPERS[0], (SETPRIV, record.HELPERS[1]),
                                            (SETPRIV, record.HELPERS[2], record.OBSERVER))),
    dict(managers=record.MANAGERS, helpers=record.HELPERS, held=True),
)


# ---- A model encoder for the stream format ------------------------------------------------


def header(nonce=NONCE, manifest=SHA, qemu=QEMU, magic=ps.MAGIC, version=1, abi=7):
    return struct.pack("<8sII16s32s32s", magic, version, abi, nonce, bytes.fromhex(manifest),
                       bytes.fromhex(qemu))


def framed(seq, kind, vaddr, payload):
    return struct.pack("<QIIQ", seq, kind, len(payload), vaddr) + payload


def fatal(seq, code, reserved=0):
    return framed(seq, 0x100, 0, struct.pack("<II", code, reserved))


def trailer(seq, events=None, hooks=ALL_HOOKS, clean=1, failures=0, vaddr=0):
    return framed(seq, 0x200, vaddr,
                  struct.pack("<QIIQ", seq if events is None else events, hooks, clean, failures))


def observation(seq, stop):
    names = [name for name in REGS if name != "ip"]
    memory = [(address, data) for address, data in stop.memory.items() if data]
    payload = struct.pack("<II16Q", 0xffff, len(memory), *(stop.regs[name] for name in names))
    payload += b"".join(struct.pack("<QI", address, len(data)) + data for address, data in memory)
    return framed(seq, ps.KINDS.index(stop.name) + 1, stop.regs["ip"], payload)


def records(guest):
    return [observation(seq, stop) for seq, stop in enumerate(guest.events)]


class Source:
    """A finished stream, as `Live` would deliver it. Exists only here."""
    def __init__(self, data):
        self.stream = BytesIO(data)

    def exact(self, size):
        data = self.stream.read(size)
        if len(data) != size:
            raise Refused("truncated stream or early QEMU exit")
        return data

    def finish(self):
        return self.stream.read()


def remote(data, m, nonce=NONCE):
    return ps.PluginRemote(Source(data), nonce, SHA, QEMU, m)


def judge(data, m):
    return trace_guest.Trace(remote(data, m), symbols.validate(m)).run()


def through_rsp(guest):
    """The byte-level gdbstub path."""
    stub = Stub(guest)
    stub.start()
    try:
        with stub.host:
            return trace_guest.Trace(RSP(stub.host), symbols.validate(guest.m)).run()
    finally:
        stub.join(5)
        if stub.error:
            raise stub.error


class Stream(unittest.TestCase):
    def refused(self, reason, data, m):
        with self.assertRaisesRegex(Refused, reason):
            judge(data, m)

    def setUp(self):
        self.guest = Guest().scenario()
        self.records = records(self.guest)
        self.whole = header() + b"".join(self.records) + trailer(len(self.records))

    def rebuilt(self, items, end=None):
        return header() + b"".join(items) + (trailer(len(items)) if end is None else end)

    def test_rsp_and_plugin_stream_give_identical_history(self):
        for kwargs in SCENARIOS:
            with self.subTest(**kwargs):
                g = Guest().scenario(**kwargs)
                rsp = through_rsp(g)
                items = records(g)
                plugin = judge(self.rebuilt(items), g.m)
                self.assertGreater(len(rsp.events), 100)
                self.assertEqual(b"\n".join(plugin.events), b"\n".join(rsp.events))
                self.assertEqual(evidence.bundle(plugin, SHA), evidence.bundle(rsp, SHA))
                self.assertEqual(record.encode(plugin), GOLDEN)

    def test_header_binds_this_launch(self):
        body = self.whole[ps.HEADER.size:]
        for label, head in (("nonce", header(nonce=bytes(range(2, 18)))), ("magic", header(magic=b"ARXTR02\0")),
                            ("version", header(version=2)), ("ABI", header(abi=6)),
                            ("manifest", header(manifest="ac" * 32)),
                            ("QEMU digest", header(qemu="ce" * 32))):
            with self.subTest(label=label):
                self.refused(label, head + body, self.guest.m)
        for nonce in (b"", bytes(16), bytes(15) + b"\1\1"):
            with self.assertRaisesRegex(Refused, "stream nonce"):
                remote(self.whole, self.guest.m, nonce)

    def test_sequence(self):
        lost = self.records[:7] + self.records[8:]
        swapped = [*self.records[:7], self.records[8], self.records[7], *self.records[9:]]
        repeated = [*self.records[:8], *self.records[7:]]
        for label, items in (("lost", lost), ("reordered", swapped), ("duplicate", repeated)):
            with self.subTest(label=label):
                self.refused("stream sequence", self.rebuilt(items, trailer(len(self.records))),
                             self.guest.m)
        # A record removed with every later number rewritten is still an incomplete history.
        renumbered = [struct.pack("<Q", i) + r[8:] for i, r in enumerate(lost)]
        with self.assertRaises(Refused):
            judge(self.rebuilt(renumbered), self.guest.m)

    def test_truncation(self):
        body = header() + b"".join(self.records)
        for size in (0, 7, ps.HEADER.size - 1, ps.HEADER.size, ps.HEADER.size + 5,
                     ps.HEADER.size + ps.FRAME.size + 3, len(body) - 1):
            with self.subTest(size=size):
                self.refused("truncated stream or early QEMU exit", body[:size], self.guest.m)
        for end in (b"", trailer(len(self.records))[:-1], trailer(len(self.records))[:20]):
            with self.subTest(end=len(end)):
                self.refused("missing trailer", body + end, self.guest.m)

    def test_unparsable_records(self):
        first = self.records[0]
        vaddr = self.guest.m["symbols"]["start_kernel"]
        for label, bad, reason in (
                ("kind zero", framed(0, 0, vaddr, first[24:]), "stream record"),
                ("kind unknown", framed(0, 20, vaddr, first[24:]), "stream record"),
                ("oversized", struct.pack("<QIIQ", 0, 1, ps.PAYLOAD_LIMIT + 1, vaddr), "record bound"),
                ("empty", framed(0, 1, vaddr, b""), "stream record"),
                ("rip register", framed(0, 1, vaddr, struct.pack("<IIQ", 1 << 16, 0, 1)), "stream record"),
                ("short registers", framed(0, 1, vaddr, struct.pack("<IIQ", 3, 0, 1)), "stream record"),
                ("short segment", framed(0, 1, vaddr, struct.pack("<IIQI", 0, 1, K, 4) + b"abc"), "stream record"),
                ("empty segment", framed(0, 1, vaddr, struct.pack("<IIQI", 0, 1, K, 0)), "stream record"),
                ("missing segment", framed(0, 1, vaddr, struct.pack("<II", 0, 1)), "stream record"),
                ("wrapping segment", framed(0, 1, vaddr, struct.pack("<IIQI", 0, 1, (1 << 64) - 1, 2) + b"ab"),
                 "stream record"),
                ("extra bytes", framed(0, 1, vaddr, first[24:] + b"\0"), "stream record"),
                ("hook address", framed(0, 1, vaddr + 1, first[24:]), "stream hook address"),
                ("fatal size", framed(0, 0x100, 0, b"\1\0\0\0"), "stream record"),
                ("fatal reserved", fatal(0, 1, 1), "stream record")):
            with self.subTest(label=label):
                self.refused(reason, header() + bad + b"".join(self.records[1:]), self.guest.m)

    def test_fatal_records(self):
        for code, label in ps.FATALS.items():
            for at in (0, 9, len(self.records)):
                with self.subTest(code=code, at=at):
                    self.refused("observer fatal: " + label,
                                 self.rebuilt([*self.records[:at], fatal(at, code)],
                                              trailer(at + 1, at, clean=0, failures=1)), self.guest.m)
        self.refused("observer fatal: unknown", header() + fatal(0, 99), self.guest.m)

    def test_trailer(self):
        n = len(self.records)
        for label, end, reason in (
                ("early", None, "observation ended early"),
                ("events", trailer(n, n - 1), "incomplete stream"),
                ("unclean", trailer(n, clean=0), "incomplete stream"),
                ("fatal", trailer(n, failures=1), "incomplete stream"),
                ("sequence", trailer(n + 1, n), "stream sequence"),
                ("address", trailer(n, vaddr=1), "missing trailer"),
                ("size", framed(n, 0x200, 0, bytes(16)), "missing trailer"),
                ("hook mask", trailer(n, hooks=1 << 19 | ALL_HOOKS), "untranslated kernel hook"),
                ("event after P3", self.renumber(n) + trailer(n + 1), "missing trailer"),
                ("trailing byte", trailer(n) + b"\0", "trailing stream bytes"),
                ("second trailer", trailer(n) + trailer(n + 1), "trailing stream bytes")):
            with self.subTest(label=label):
                data = (self.rebuilt(self.records[:5]) if end is None else self.rebuilt(self.records, end))
                self.refused(reason, data, self.guest.m)

    def renumber(self, seq):
        return struct.pack("<Q", seq) + self.records[-1][8:]

    def test_every_expected_hook_was_translated(self):
        n = len(self.records)
        for i, name in enumerate(HOOKS):
            with self.subTest(name=name):
                data = self.rebuilt(self.records, trailer(n, hooks=ALL_HOOKS & ~(1 << i)))
                if name in ps.UNREACHED:
                    self.assertEqual(record.encode(judge(data, self.guest.m)), GOLDEN)
                else:
                    self.refused("untranslated kernel hook", data, self.guest.m)

    def test_live_build_id(self):
        event(self.guest, "start_kernel").memory[self.guest.m["symbols"]["build_id"]] = bytes(20)
        self.refused("build ID", self.rebuilt(records(self.guest)), self.guest.m)

    def test_uncaptured_register_or_memory(self):
        e = syscall(self.guest, 126)
        at = self.guest.events.index(e)
        payload = struct.pack("<II", 1 << REGS.index("di"), 0) + word(e.regs["di"])
        items = [*self.records]
        items[at] = framed(at, 4, e.regs["ip"], payload)
        self.refused("uncaptured guest memory", self.rebuilt(items), self.guest.m)
        full = self.records[at][24 + 8 + 16 * 8:]
        count = struct.unpack_from("<I", self.records[at], 24 + 4)[0]
        payload = struct.pack("<II", 1 << REGS.index("di"), count) + word(e.regs["di"]) + full
        items[at] = framed(at, 4, e.regs["ip"], payload)
        self.refused("uncaptured register", self.rebuilt(items), self.guest.m)

    def test_marker_label_must_match_its_address(self):
        closed, registered = (self.guest.events.index(event(self.guest, name)) for name in MARKERS[1:3])
        items = [*self.records]
        items[closed] = items[closed][:8] + struct.pack("<I", 18) + items[closed][12:]
        self.refused("stream marker address", self.rebuilt(items), self.guest.m)
        items = [*self.records]
        items[registered] = items[registered][:16] + word(BASE + 8) + items[registered][24:]
        self.refused("stream marker address", self.rebuilt(items), self.guest.m)

    def test_event_and_stop_bounds_apply(self):
        total = len(judge(self.whole, self.guest.m).events)
        self.assertEqual(verifier.EVENT_LIMIT, 1_048_576)
        with patch.object(verifier, "EVENT_LIMIT", total - 1):
            self.refused("event history bound", self.whole, self.guest.m)
        with patch.object(trace_guest, "STOP_BUDGET", 3):
            self.refused("stop budget", self.whole, self.guest.m)


# ---- The C plugin against the mock QEMU -----------------------------------------------------

COMPILER = build_plugin.mock_compiler()
ENTRY = b"\xf3\x0f\x1e\xfa"  # endbr64, the hooked instruction
STRANGER = K + 0x900000


def code(index):
    """Marker bytes: mov $index,%eax; ret."""
    return (b"\xb8" + word(0x41 + index, 4) + b"\xc3").ljust(16, b"\x90")


def marker_specs(m):
    return {name: (offset & 0xfff, code(i)) for i, (name, offset) in enumerate(m["markers"].items())}


def stream_path(path):
    return str(path)


class Script:
    """Commands for `plugin/mock_qemu.c` that replay synthetic stops."""
    def __init__(self):
        self.lines = ["I 0"]
        self.pages = {}

    def memory(self, memory, unmapped=()):
        pages = {}
        for address, data in memory.items():
            for i, byte in enumerate(data):
                page, at = divmod(address + i, 4096)
                pages.setdefault(page, bytearray(4096))[at] = byte
        for page in unmapped:
            pages.pop(page, None)
        for page in self.pages.keys() - pages.keys():
            self.lines.append(f"U {page:x}")
        for page, data in pages.items():
            if self.pages.get(page) != data:
                self.lines.append(f"P {page:x} {data.hex()}")
        self.pages = pages

    def registers(self, regs):
        for i, name in enumerate(REGS):
            self.lines.append(f"R {i:x} {regs[name]:x}")

    def hit(self, stop, vaddr=None, unmapped=()):
        """Execute one hooked instruction in the middle of a block, with a stale rip."""
        at = stop.regs["ip"] if vaddr is None else vaddr
        self.memory(stop.memory, unmapped)
        # Markers are function entries, so they begin a block; kernel hooks may not.
        if stop.name in MARKERS:
            self.registers(stop.regs)
            self.lines += [f"T {at:x} {code(MARKERS.index(stop.name))[:5].hex()} c3", "E 0 0 1"]
        else:
            self.registers(dict(stop.regs, ip=0xdead))
            self.lines += [f"T {at - 1:x} 90 {ENTRY.hex()} c3", "E 0 0 1 2"]

    def replay(self, guest):
        for stop in guest.events:
            self.hit(stop)
        self.lines.append("Q")
        return self


def stranger(stop, tgid=77, parent=0, pid=77):
    """`stop` hit by a task that no birth introduced."""
    m, memory = Guest().m, dict(stop.memory)
    fields = dict(pid=pid, tgid=tgid, start_time=5, real_parent=parent)
    for key, value in fields.items():
        memory[STRANGER + m["offsets"]["task_struct"][key]] = word(value, symbols.LAYOUT["task_struct"][key])
    memory[m["symbols"]["current_task"]] = word(STRANGER)
    return Stop(stop.name, 0, dict(stop.regs), memory)


@unittest.skipUnless(COMPILER, "gcc on Linux")
class Plugin(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scratch = tempfile.TemporaryDirectory()
        cls.root = Path(cls.scratch.name).resolve()
        cls.binary = cls.compile("mock")
        cls.runs = 0

    @classmethod
    def tearDownClass(cls):
        cls.scratch.cleanup()

    @classmethod
    def compile(cls, name, *extra):
        output = cls.root / name
        result = build_plugin.compile_mock(output, COMPILER, extra)
        if result.returncode:
            raise AssertionError(result.stderr)
        return output

    def arguments(self, m, path, ring=1 << 24):
        return ps.plugin_arguments(m, marker_specs(m), stream_path(path), NONCE, SHA, QEMU, ring)

    def run_script(self, script, m=None, ring=1 << 24, binary=None, status=0):
        """The stream bytes, or None if the plugin removed the stream."""
        type(self).runs += 1
        path = self.root / f"stream-{self.runs}"
        lines = script.lines if isinstance(script, Script) else script
        result = subprocess.run([binary or self.binary, *self.arguments(m or Guest().m, path, ring)],
                                input="\n".join(lines) + "\n", capture_output=True, text=True, timeout=60,
                                cwd=self.root, check=False)
        self.assertEqual((result.returncode, result.stderr.strip()),
                         (status, "shipping trace: stream write failed" if status else ""))
        if status and not path.exists():
            return None
        if LINUX:
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.output = result.stdout
        data = path.read_bytes()
        path.unlink()
        return data

    def parse(self, data):
        """(sequence, kind, address) of every frame after the header."""
        at, frames = ps.HEADER.size, []
        while at < len(data):
            seq, kind, length, vaddr = ps.FRAME.unpack_from(data, at)
            at += ps.FRAME.size
            frames.append((seq, kind, vaddr, data[at:at + length]))
            at += length
        self.assertEqual(at, len(data))
        return frames

    def fatal(self, data, label, events=None):
        """Events, then exactly one FATAL record and a trailer that admits it."""
        frames = self.parse(data)
        self.assertEqual([f[0] for f in frames], list(range(len(frames))))
        self.assertEqual([f[1] for f in frames[-2:]], [ps.FATAL, ps.END])
        self.assertEqual(ps.FATALS[struct.unpack("<II", frames[-2][3])[0]], label)
        count, _, clean, failures = ps.TRAILER.unpack(frames[-1][3])
        self.assertEqual((count, clean, failures), (len(frames) - 2, 0, 1))
        if events is not None:
            self.assertEqual(count, events)
        with self.assertRaisesRegex(Refused, "observer fatal: " + label):
            judge(data, Guest().m)

    def test_capture_is_complete_and_equivalent_to_rsp(self):
        # The plugin alone decides what to capture. The verifier must find everything it
        # reads, and the history must be byte-identical to the gdbstub's.
        for kwargs in SCENARIOS:
            with self.subTest(**kwargs):
                g = Guest().scenario(**kwargs)
                data = self.run_script(Script().replay(g), g.m)
                h = judge(self.translate_all(data), g.m)
                self.assertEqual(b"\n".join(h.events), b"\n".join(through_rsp(g).events))
                self.assertEqual(record.encode(h), GOLDEN)
                self.assertEqual([f[2] for f in self.parse(data)[:-1]], [e.regs["ip"] for e in g.events])

    def translate_all(self, data):
        """A scenario without a worker exit never reaches do_exit, which every boot does."""
        mask = 1 << HOOKS.index("do_exit")
        end = bytearray(data[-24:])
        seen = struct.unpack_from("<I", end, 8)[0]
        struct.pack_into("<I", end, 8, seen | mask)
        return data[:-24] + bytes(end)

    def test_missing_hook_is_reported_in_the_trailer(self):
        g = Guest().scenario()
        data = self.run_script(Script().replay(g), g.m)
        self.assertFalse(ps.TRAILER.unpack(data[-24:])[1] & 1 << HOOKS.index("do_exit"))
        with self.assertRaisesRegex(Refused, "untranslated kernel hook"):
            judge(data, g.m)

    def test_live_policy_refusals_through_the_plugin(self):
        g = Guest().scenario()
        event(g, "start_kernel").memory[g.m["symbols"]["build_id"]] = bytes(20)
        with self.assertRaisesRegex(Refused, "build ID"):
            judge(self.run_script(Script().replay(g), g.m), g.m)
        g = Guest().scenario()
        event(g, "do_execveat_common", 1).memory[K + 0x3500] = b"/"
        with self.assertRaisesRegex(Refused, "exec filename"):
            judge(self.run_script(Script().replay(g), g.m), g.m)

    def test_unmapped_exec_path_at_entry(self):
        g = Guest().scenario()
        entry, script = syscall(g, 322), Script()
        self.assertEqual(entry.memory[0x2000], b"\0")
        for stop in g.events:
            script.hit(stop, unmapped=(2,) if stop is entry else ())
        script.lines.append("Q")
        h = judge(self.translate_all(self.run_script(script, g.m)), g.m)
        self.assertEqual(record.encode(h), GOLDEN)
        # The kernel's own copy must be readable.
        g, script = Guest().scenario(), Script()
        target = event(g, "do_execveat_common", 1)
        del g.events[g.events.index(target) + 1:]
        target.regs["si"] = K + 0x700000
        self.fatal(self.run_script(script.replay(g), g.m), "guest memory read", len(g.events) - 1)

    def test_null_rax_handle_is_a_register(self):
        # QEMU encodes rax as a NULL handle. The first spike build aborted on it.
        g = Guest().scenario()
        target = event(g, "capset_target")
        frames = self.parse(self.run_script(Script().replay(g), g.m))
        payload = frames[g.events.index(target)][3]
        self.assertEqual(struct.unpack_from("<I", payload)[0], 0xffff)
        self.assertEqual(struct.unpack_from("<Q", payload, 8)[0], target.regs["ax"])
        self.assertEqual(target.regs["ax"], 0)
        target.regs["ax"] = 0x1234567812345678
        payload = self.parse(self.run_script(Script().replay(g), g.m))[g.events.index(target)][3]
        self.assertEqual(struct.unpack_from("<Q", payload, 8)[0], 0x1234567812345678)

    def test_task_hash_stays_in_range(self):
        # An unmasked 64-bit product indexed far outside the table in the second spike build.
        addresses = [0, 64, 0xffff888000000000, 0xffff888100a3c040, 0xffff8881ffffffc0,
                     0xffffffff82c0a900, (1 << 64) - 1,
                     *(0xffff888000000000 + i * 0x2f40 for i in range(4096))]
        self.run_script(["V " + " ".join(f"{a:x}" for a in addresses), "Q"])
        seen = [int(x) for x in self.output.split()]
        self.assertEqual(seen, [((a >> 6) * 2654435761 & 0xffffffff) >> 16 for a in addresses])
        self.assertLessEqual(max(seen), 65535)
        self.assertGreater(len(set(seen)), 3000)
        self.assertGreater(max((a >> 6) * 2654435761 % (1 << 64) >> 16 for a in addresses), 65535)

    def with_extra(self, before, stops, vaddr=None, **kwargs):
        """The number of records `stops` add before the event named `before`, and the stream."""
        g = Guest().scenario(**kwargs)
        script, at = Script(), g.events.index(event(g, before))
        for stop in g.events[:at]:
            script.hit(stop)
        for stop in stops(g, g.events[at]):
            script.hit(stop, vaddr)
        for stop in g.events[at:]:
            script.hit(stop)
        script.lines.append("Q")
        data = self.run_script(script, g.m)
        return len(self.parse(data)) - 1 - len(g.events), self.translate_all(data), g.m

    def test_marker_bytes_elsewhere_are_not_markers(self):
        def other_mapping(g, stop):
            # The same page offset and bytes, by the tracked task, one page further on.
            return [Stop(stop.name, stop.tid, dict(stop.regs, ip=stop.regs["ip"] + 0x1000), stop.memory)]

        cases = {
            "another process, same address": lambda g, stop: [stranger(stop)],
            "another process, other mapping": lambda g, stop: [stranger(other_mapping(g, stop)[0])],
            "tracked task, other mapping": other_mapping,
        }
        for name in MARKERS:
            for case, stops in cases.items():
                with self.subTest(name=name, case=case):
                    extra, data, m = self.with_extra(name, stops)
                    self.assertEqual(extra, 0)
                    self.assertEqual(record.encode(judge(data, m)), GOLDEN)
        # The shared block may have been translated at another process's address.
        extra, data, m = self.with_extra("registered", lambda g, stop: [], vaddr=0x7f0000000020)
        self.assertEqual(record.encode(judge(data, m)), GOLDEN)

    def test_shared_block_keeps_the_running_address(self):
        # Translated at another base, executed at ours: the running page decides.
        g, script = Guest().scenario(), Script()
        for stop in g.events:
            script.hit(stop, vaddr=0x7f1234560000 + (stop.regs["ip"] & 0xfff) if stop.name in MARKERS else None)
        script.lines.append("Q")
        h = judge(self.translate_all(self.run_script(script, g.m)), g.m)
        self.assertEqual(record.encode(h), GOLDEN)

    def test_other_bytes_or_offset_are_not_hooked(self):
        g, script = Guest().scenario(), Script()
        at = g.events.index(event(g, "registered"))
        for stop in g.events[:at]:
            script.hit(stop)
        stop = g.events[at]
        script.memory(stop.memory)
        script.registers(stop.regs)
        for address, insn in ((stop.regs["ip"], "b899000000"), (stop.regs["ip"] + 1, code(2)[:5].hex())):
            script.lines += [f"T {address:x} {insn} c3", "E 0 0 1"]
        script.lines.append("Q")
        self.assertEqual(len(self.parse(self.run_script(script, g.m))) - 1, at)

    def test_relatives_of_service_tasks_are_never_skipped(self):
        relations = {"sibling thread": dict(tgid=MAIN), "actor sibling": dict(tgid=CHILD),
                     "unapproved child": dict(parent=task(MAIN)), "child of a worker": dict(parent=task(ORD))}
        for name in ("syscall_exit", "do_syscall_64", "commit_creds", "do_exit", "int80", "registered",
                     "do_execveat_common"):
            for relation, fields in relations.items():
                with self.subTest(name=name, relation=relation):
                    def stops(g, stop, name=name, fields=fields):
                        base = stop if name == "registered" else Stop(
                            name, 0, dict(stop.regs, ip=g.m["symbols"][name]), stop.memory)
                        return [stranger(base, **fields)]

                    extra, data, m = self.with_extra("registered", stops)
                    self.assertEqual(extra, 1)
                    with self.assertRaisesRegex(Refused, "unmapped service task"):
                        judge(data, m)

    def test_untracked_cache_is_flushed_by_births_and_exits(self):
        def hit(g, stop, name, **fields):
            regs = dict(stop.regs, ip=g.m["symbols"][name], di=fields.pop("di", stop.regs["di"]))
            return stranger(Stop(name, 0, regs, stop.memory), **fields)

        # Unrelated tasks add nothing, however often they are seen.
        extra, data, m = self.with_extra("registered", lambda g, stop: [
            hit(g, stop, "do_syscall_64"), hit(g, stop, "syscall_exit"), hit(g, stop, "do_exit")] * 3)
        self.assertEqual(extra, 0)
        self.assertEqual(record.encode(judge(data, m)), GOLDEN)
        # The same address becomes a relative after any birth or exit: seen at once.
        for flush in ("wake_up_new_task", "do_exit"):
            for fields in (dict(tgid=MAIN), dict(parent=task(ORD))):
                with self.subTest(flush=flush, fields=fields):
                    def stops(g, stop, flush=flush, fields=fields):
                        # The flushing event belongs to an unrelated task: PID 0.
                        idle = dict(stop.memory)
                        idle[g.m["symbols"]["current_task"]] = word(task(0))
                        return [hit(g, stop, "syscall_exit"),
                                Stop(flush, 0, dict(stop.regs, ip=g.m["symbols"][flush], di=task(0)), idle),
                                hit(g, stop, "syscall_exit", **fields)]

                    extra, data, m = self.with_extra("registered", stops)
                    self.assertEqual(extra, 1)
                    with self.assertRaisesRegex(Refused, "unmapped service task"):
                        judge(data, m)

    def test_cached_address_reused_by_a_tracked_birth(self):
        # An unrelated task lived at the worker's address and was cached as untracked.
        g, script = Guest().scenario(worker=True, prctls=((WORKER, 15, 0x7000),)), Script()
        birth = event(g, "wake_up_new_task", 3)
        self.assertEqual(birth.regs["di"], task(WORKER))
        for stop in g.events:
            if stop is birth:
                memory = dict(stop.memory)
                offsets = g.m["offsets"]["task_struct"]
                for key, value in dict(pid=900, tgid=900, start_time=1, real_parent=0).items():
                    memory[task(WORKER) + offsets[key]] = word(value, symbols.LAYOUT["task_struct"][key])
                memory[g.m["symbols"]["current_task"]] = word(task(WORKER))
                regs = dict(stop.regs, ip=g.m["symbols"]["syscall_exit"])
                script.hit(Stop("syscall_exit", 0, regs, memory))
            script.hit(stop)
        script.lines.append("Q")
        data = self.run_script(script, g.m)
        self.assertEqual(len(self.parse(data)) - 1, len(g.events))
        self.assertEqual(record.encode(judge(self.translate_all(data), g.m)), GOLDEN)

    def test_pid1_and_its_children_are_reported_after_the_service_starts(self):
        def stops(g, stop):
            memory = dict(stop.memory)
            memory[g.m["symbols"]["current_task"]] = word(task(1))
            return [Stop("syscall_exit", 1, dict(stop.regs, ip=g.m["symbols"]["syscall_exit"]), memory)]

        extra, data, m = self.with_extra("handoff", stops)
        self.assertEqual(extra, 1)
        self.assertEqual(record.encode(judge(data, m)), GOLDEN)

    def test_untracked_cache_is_flushed_when_the_service_is_selected(self):
        # A sibling of the still unknown service task was cached as unrelated before its exec.
        g, script = Guest().scenario(), Script()
        execs = [e for e in g.events if e.name == "do_execveat_common" and e.tid == MAIN]
        for stop in g.events:
            if stop is execs[0]:
                script.hit(stranger(stop, tgid=MAIN))
            script.hit(stop)
            if stop is execs[0]:
                regs = dict(stop.regs, ip=g.m["symbols"]["syscall_exit"])
                script.hit(stranger(Stop("syscall_exit", 0, regs, stop.memory), tgid=MAIN))
        script.lines.append("Q")
        data = self.run_script(script, g.m)
        self.assertEqual(len(self.parse(data)) - 1, len(g.events) + 1)
        with self.assertRaisesRegex(Refused, "unmapped service task"):
            judge(self.translate_all(data), g.m)

    def test_observation_ends_at_p3(self):
        # The gdbstub detaches at P3. Whatever runs until QEMU stops is not in the history.
        g, script = Guest().scenario(), Script()
        for stop in g.events:
            script.hit(stop)
        self.assertEqual(stop.name, "p3")
        script.hit(Stop("syscall_exit", MAIN, dict(stop.regs, ip=g.m["symbols"]["syscall_exit"]), stop.memory))
        script.hit(stop)
        script.lines.append("Q")
        data = self.run_script(script, g.m)
        self.assertEqual(len(self.parse(data)) - 1, len(g.events))
        self.assertEqual(record.encode(judge(self.translate_all(data), g.m)), GOLDEN)

    def test_table_overflow_is_fatal(self):
        for macro, kwargs in (("MAX_CHILDREN=2", dict(managers=record.MANAGERS)), ("MAX_THREADS=2", {}),
                              ("MAX_TGIDS=1", {})):
            with self.subTest(macro=macro):
                binary = self.compile(macro.split("=")[0].lower(), "-D" + macro)
                g = Guest().scenario(**kwargs)
                self.fatal(self.run_script(Script().replay(g), g.m, binary=binary), "tracking table bound")

    def test_ring_overflow_is_fatal_and_keeps_earlier_records(self):
        g = Guest().scenario()
        data = self.run_script(Script().replay(g), g.m, ring=80)
        self.fatal(data, "buffer overflow", 1)
        self.assertEqual(self.parse(data)[0][3][-20:], b"\1" * 20)
        # A small ring wraps without corruption. `W` waits until the writer has drained it.
        script = Script()
        for stop in g.events:
            script.hit(stop)
            script.lines.append("W")
            if script.lines.count("W") == 60:
                break
        script.lines.append("Q")
        wrapped, whole = self.run_script(script, g.m, ring=5000), self.run_script(script, g.m)
        self.assertEqual(wrapped, whole)
        self.assertGreater(len(whole), 2 * 5000)

    def test_failed_sync_never_leaves_a_clean_trailer(self):
        g = Guest().scenario()
        lines = Script().replay(g).lines
        # Before the trailer: the records stay for diagnosis and end in FATAL.
        data = self.run_script(["F 1 EIO", *lines], g.m, status=70)
        frames = self.parse(data)
        self.assertEqual(len(frames), len(g.events) + 1)
        self.assertEqual((frames[-1][0], frames[-1][1]), (len(g.events), ps.FATAL))
        self.assertEqual(ps.FATALS[struct.unpack("<II", frames[-1][3])[0]], "stream write")
        self.assertNotIn(ps.END, [f[1] for f in frames])
        with self.assertRaisesRegex(Refused, "observer fatal: stream write"):
            judge(data, g.m)
        # After the trailer: the file is gone and only the exit status is left.
        for failure in (["F 2 EIO"], ["C"], ["F 2 EIO", "C"]):
            with self.subTest(failure=failure):
                self.assertIsNone(self.run_script([*failure, *lines], g.m, status=70))
        # An earlier fatal record is not repeated, and still gets no trailer.
        data = self.run_script(["F 1 EIO", *lines], g.m, ring=80, status=70)
        self.assertEqual([f[1] for f in self.parse(data)], [1, ps.FATAL])
        # An interrupted sync is retried.
        whole = self.run_script(lines, g.m)
        for call in (1, 2):
            self.assertEqual(self.run_script([f"F {call} EINTR", *lines], g.m), whole)

    def test_unreadable_guest_state_is_fatal(self):
        g = Guest().scenario()
        enter = syscall(g, 126)
        at = g.events.index(enter)
        slot = g.m["symbols"]["current_task"]
        for label, page in (("current_task", slot >> 12), ("task_struct", task(MAIN) >> 12),
                            ("pt_regs", frame(MAIN) >> 12)):
            with self.subTest(label=label):
                script = Script()
                for stop in g.events[:at]:
                    script.hit(stop)
                script.hit(enter, unmapped=(page,))
                for stop in g.events[at + 1:at + 5]:
                    script.hit(stop)
                script.lines.append("Q")
                self.fatal(self.run_script(script, g.m), "guest memory read", at)
        # An untracked task that cannot be read cannot be proved unrelated.
        script = Script()
        for stop in g.events[:at]:
            script.hit(stop)
        script.hit(stranger(enter), unmapped=(STRANGER >> 12,))
        script.lines.append("Q")
        self.fatal(self.run_script(script, g.m), "guest memory read", at)

    def test_unreadable_register_is_fatal(self):
        g = Guest().scenario()
        lines = Script().replay(g).lines
        self.fatal(self.run_script([lines[0], "X 5", *lines[1:]], g.m), "register read", 1)

    def test_other_vcpu_is_fatal(self):
        g = Guest().scenario()
        self.fatal(self.run_script(["I 0", "I 1", "Q"], g.m), "unexpected vCPU", 0)
        script = Script()
        script.hit(g.events[0])
        script.lines[-1] = "E 1 1"
        script.lines.append("Q")
        self.fatal(self.run_script(script, g.m), "unexpected vCPU", 0)

    def test_hook_inside_an_instruction_is_fatal(self):
        m = Guest().m
        for name in HOOKS:
            at = m["symbols"][name]
            with self.subTest(name=name):
                for block in (f"T {at - 1:x} 6690 c3", f"T {at - 3:x} 90 0f1f00 c3"):
                    self.fatal(self.run_script(["I 0", block, "Q"], m), "hook inside an instruction", 0)
        # A block that ends exactly at the hook, or starts after it, does not contain it.
        at = m["symbols"]["do_exit"]
        data = self.run_script(["I 0", f"T {at - 2:x} 6690", f"T {at + 1:x} 90 c3", "Q"], m)
        self.assertEqual(ps.TRAILER.unpack(data[-24:]), (0, 0, 1, 0))

    def test_hook_before_start_kernel_is_fatal(self):
        g, script = Guest().scenario(), Script()
        script.hit(syscall(g, 126))
        script.lines.append("Q")
        self.fatal(self.run_script(script, g.m), "hook before start_kernel", 0)

    def test_invalid_kernel_pointer_is_fatal(self):
        g = Guest().scenario()
        target = event(g, "commit_creds", 1)
        target.regs["di"] = 0x1000
        self.fatal(self.run_script(Script().replay(g), g.m), "invalid guest pointer", g.events.index(target))

    def test_install_refuses_bad_configuration(self):
        m, path = Guest().m, self.root / "unused"
        good = self.arguments(m, path)

        def install(arguments, *first):
            return subprocess.run([self.binary, *first, *arguments], input="", capture_output=True, text=True,
                                  timeout=60, cwd=self.root, check=False).returncode

        for i, argument in enumerate(good):
            key = argument.split("=")[0]
            with self.subTest(key=key):
                missing = good[:i] + good[i + 1:]
                if key != "ring":
                    self.assertEqual(install(missing), 1)
                self.assertEqual(install([*good, argument]), 1)
                self.assertEqual(install([*missing, key + "=zz"]), 1)
                self.assertEqual(install([*missing, key]), 1)
        self.assertEqual(install([*good, "unknown=1"]), 1)
        self.assertEqual(install([*good, "hook.unknown=1"]), 1)
        self.assertEqual(install(good, "smp2"), 1)
        self.assertFalse(path.exists())
        path.write_bytes(b"existing")  # never reused or truncated
        self.assertEqual(install(good), 1)
        self.assertEqual(path.read_bytes(), b"existing")
        path.unlink()


# ---- Launch, pins and build -----------------------------------------------------------------


class Process:
    """A QEMU process that writes its next chunk each time it is polled."""
    def __init__(self, fd, chunks, code=0):
        self.fd, self.chunks, self.code = fd, list(chunks), code
        self.signals = []

    def poll(self):
        if not self.chunks:
            return self.code
        os.write(self.fd, self.chunks.pop(0))
        return None

    def send_signal(self, number):
        self.signals.append(number)

    def wait(self, timeout):
        while self.poll() is None:
            pass
        return self.code


class LiveStream(unittest.TestCase):
    def live(self, chunks, code=0):
        handle, name = tempfile.mkstemp()
        self.addCleanup(os.unlink, name)
        reader = os.open(name, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        writer = os.open(name, os.O_WRONLY | os.O_APPEND | getattr(os, "O_BINARY", 0))
        for fd in (handle, reader, writer):
            self.addCleanup(os.close, fd)
        return ps.Live(reader, Process(writer, chunks, code))

    def judge(self, live, m):
        return trace_guest.Trace(ps.PluginRemote(live, NONCE, SHA, QEMU, m), symbols.validate(m)).run()

    def test_stream_is_read_while_qemu_writes_it(self):
        g = Guest().scenario()
        body = header() + b"".join(records(g))
        chunks = [body[i:i + 70001] for i in range(0, len(body), 70001)]
        live = self.live([*chunks, trailer(len(g.events))])
        self.assertEqual(record.encode(self.judge(live, g.m)), GOLDEN)
        self.assertEqual(live.process.signals, [signal.SIGTERM])

    def test_failed_final_sync(self):
        # The plugin wrote a clean trailer, could not make it durable and exited with 70.
        g = Guest().scenario()
        body = header() + b"".join(records(g))
        with self.assertRaisesRegex(Refused, "QEMU exit status"):
            self.judge(self.live([body, trailer(len(g.events))], code=70), g.m)

    def test_exit_status_and_early_exit(self):
        g = Guest().scenario()
        body = header() + b"".join(records(g))
        with self.assertRaisesRegex(Refused, "QEMU exit status"):
            self.judge(self.live([body, trailer(len(g.events))], code=1), g.m)
        with self.assertRaisesRegex(Refused, "early QEMU exit"):
            self.judge(self.live([body[:len(body) // 2]]), g.m)
        with self.assertRaisesRegex(Refused, "early QEMU exit"):
            self.judge(self.live([]), g.m)
        with self.assertRaisesRegex(Refused, "missing trailer"):
            self.judge(self.live([body]), g.m)

    def test_session_deadline(self):
        live = self.live([b""] * 5)
        live.deadline = 0
        with self.assertRaisesRegex(Refused, "session deadline"):
            live.exact(1)


FAKE_QEMU = """\
#!{python} -IB
import os, signal, sys, time
mode, template, end = {mode!r}, {template!r}, {end!r}
argv = sys.argv
spec = argv[argv.index("-plugin") + 1].split(",")
options = dict(item.split("=", 1) for item in spec)
open(options["file"], "rb").read()
if mode == "load failure":
    sys.exit(1)
def write(data):
    fd = os.open(options["stream"], os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    os.write(fd, data)
    os.close(fd)
nonce = bytes(16) if mode == "wrong nonce" else bytes.fromhex(options["nonce"])
head = b"ARXTR01\\0" + bytes([1, 0, 0, 0, 7, 0, 0, 0]) + nonce
head += bytes.fromhex(options["manifest"]) + bytes.fromhex(options["qemu"])
def stop(*_):
    write(end)
    if mode == "failed sync":
        os.unlink(options["stream"])
        os._exit(70)
    os._exit(3 if mode == "exit status" else 0)
signal.signal(signal.SIGTERM, stop)
write(head + open(template, "rb").read())
if mode == "early exit":
    sys.exit(0)
time.sleep(60)
"""


@unittest.skipUnless(LINUX, "Linux launcher")
class Launch(unittest.TestCase):
    """The complete CLI path with a stand-in QEMU executable."""
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.out = self.root / "out"
        self.out.mkdir(0o700)
        g = Guest()
        arxd = bytes(elf(3, 0))
        g.m["pins"]["arxd"] = record.digest(arxd)
        g.m["pins"]["launch_closure"] = record.closure(g.m["pins"]["arxcovo_b1"], g.m["pins"]["arxd"])
        self.guest = g.scenario()
        (self.root / "arxd").write_bytes(arxd)
        self.items = records(self.guest)
        (self.root / "plugin").write_bytes(b"plugin bytes")

    def run_cli(self, mode="ok", items=None, end=None, plugin=b"plugin bytes", qemu=None, source=None,
                guest=("-kernel", "/k", "-append", "nokaslr quiet"), pins_sha256=None):
        items = self.items if items is None else items
        (self.root / "template").write_bytes(b"".join(items))
        (self.root / "qemu").write_text(FAKE_QEMU.format(
            python=sys.executable, mode=mode, template=str(self.root / "template"),
            end=trailer(len(items)) if end is None else end))
        (self.root / "qemu").chmod(0o700)
        sha = {key: "ab" * 32 for key in ps.PINS}
        sha.update(source=source or record.digest(ps.SOURCE.read_bytes()), plugin=record.digest(plugin),
                   qemu=qemu or record.digest((self.root / "qemu").read_bytes()))
        pins = json.dumps(dict(version=1, kind=ps.PINS_KIND, abi=7, sha256=sha)).encode()
        (self.root / "pins").write_bytes(pins)
        args = ["--output", str(self.out), "--manifest-sha256", SHA, "--arxd", str(self.root / "arxd"),
                "--manifest", "/m", "--vmlinux", "/v", "--arxcovo-b1", "/b", "--plugin", str(self.root / "plugin"),
                "--plugin-pins", str(self.root / "pins"), "--plugin-pins-sha256",
                pins_sha256 or record.digest(pins), "--qemu", str(self.root / "qemu"), "--", *guest]
        with patch.object(symbols, "load", side_effect=lambda _: symbols.validate(self.guest.m)), \
                redirect_stderr(StringIO()) as err, redirect_stdout(StringIO()) as out:
            code = trace_guest.main(args)
        return code, json.loads(out.getvalue() or err.getvalue())

    def refused(self, reason, started=True, **kwargs):
        code, report = self.run_cli(**kwargs)
        self.assertEqual(code, 1)
        self.assertEqual(report["status"], "refused")
        self.assertIn(reason, report["reason"])
        self.assertFalse((self.out / evidence.NAME).exists())
        kept = list(self.out.iterdir())
        self.assertEqual(len(kept), int(started))
        for directory in kept:  # kept privately for diagnosis; nothing can read it back
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
            for file in directory.iterdir():
                self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)

    def test_observed_bundle_only(self):
        code, report = self.run_cli()
        self.assertEqual((code, report["status"]), (0, "observed"), report)
        self.assertEqual([p.name for p in self.out.iterdir()], [evidence.NAME])
        data = (self.out / evidence.NAME).read_bytes()
        self.assertEqual(report["bundle_sha256"], record.digest(data))

    def test_plugin_load_failure(self):
        self.refused("plugin load failure", mode="load failure")

    def test_early_exit(self):
        self.refused("early QEMU exit", mode="early exit", items=self.items[:40])

    def test_wrong_nonce(self):
        self.refused("stream nonce", mode="wrong nonce")

    def test_exit_status(self):
        self.refused("QEMU exit status", mode="exit status")

    def test_failed_sync_after_a_clean_trailer(self):
        self.refused("QEMU exit status", mode="failed sync")

    def test_missing_trailer(self):
        self.refused("missing trailer", end=b"")

    def test_fatal_record(self):
        self.refused("observer fatal: buffer overflow", items=[*self.items[:30], fatal(30, 1)])

    def test_wrong_qemu_digest(self):
        self.refused("QEMU digest", started=False, qemu="ab" * 32)

    def test_wrong_plugin_digest(self):
        self.refused("plugin digest", started=False, plugin=b"other bytes")

    def test_wrong_pins(self):
        self.refused("input SHA-256", started=False, pins_sha256="ab" * 32)

    def test_wrong_plugin_source(self):
        self.refused("plugin source digest", started=False, source="ab" * 32)

    def test_guest_options(self):
        self.refused("guest option", started=False,
                     guest=("-kernel", "/k", "-append", "nokaslr", "-enable-kvm"))


class Pins(unittest.TestCase):
    def test_pin_manifest(self):
        sha = dict({key: "ab" * 32 for key in ps.PINS}, source=record.digest(ps.SOURCE.read_bytes()))
        good = dict(version=1, kind=ps.PINS_KIND, abi=7, sha256=sha)
        self.assertEqual(ps.check_pins(good), sha)
        for change in (dict(version=2), dict(kind="x"), dict(abi=6), dict(extra=1),
                       dict(sha256={**sha, "source": "ab" * 32}), dict(sha256={**sha, "qemu": "00" * 32}),
                       dict(sha256={**sha, "other": "ab" * 32}),
                       dict(sha256={k: v for k, v in sha.items() if k != "ld"})):
            with self.subTest(change=change), self.assertRaises(Refused):
                ps.check_pins({**good, **change})

    def test_marker_codes_follow_the_text_segment(self):
        m = Guest().m
        data = bytearray(8192)
        # A text segment whose address is not page aligned: start_code inherits its offset.
        struct.pack_into("<16sHHIQQQIHHHHHH", data, 0, b"\x7fELF\x02\x01\x01", 3, 62, 1, 0, 64, 0, 0, 64, 56,
                         2, 0, 0, 0)
        struct.pack_into("<II6Q", data, 64, 1, 4, 0, 0, 0, 0x5c0, 0x5c0, 4096)
        struct.pack_into("<II6Q", data, 120, 1, 5, 0x5c0, 0x15c0, 0, 0x1000, 0x1000, 4096)
        for i, offset in enumerate(m["markers"].values()):
            data[0x5c0 + offset:0x5c0 + offset + 16] = code(i)
        codes = ps.marker_codes(BytesIO(data), m)
        self.assertEqual(codes, {name: (0x5c0 + i * 16, code(i)) for i, name in enumerate(MARKERS)})
        m["markers"]["p3"] = 0x1000
        with self.assertRaisesRegex(Refused, "outside the text segment"):
            ps.marker_codes(BytesIO(data), m)

    def test_command_line(self):
        m = Guest().m
        guest = ["-kernel", "/k", "-initrd", "/i", "-append", "console=ttyS0 nokaslr", "-no-user-config",
                 "-drive", "file=/r,if=virtio,format=raw", "-machine", "q35", "-monitor", "none"]
        arguments = ps.plugin_arguments(m, marker_specs(m), "/run/a,b/stream", NONCE, SHA, QEMU)
        argv = ps.command(Path("/p.so"), arguments, guest)
        self.assertEqual(argv[1:12], ["-accel", "tcg,tb-size=512", "-cpu", "max,-la57", "-smp", "1", "-m", "4G",
                                      "-no-reboot", "-monitor", "none"])
        self.assertEqual(argv[-len(guest):], guest)
        spec = argv[argv.index("-plugin") + 1]
        self.assertIn("stream=/run/a,,b/stream", spec)
        self.assertIn(f"ring={256 << 20:x}", spec)
        self.assertIn("operand.capset_copy=sp:0", spec)
        for bad in (["-enable-kvm"], ["-accel", "kvm"], ["--accel", "kvm"], ["-icount", "shift=0"],
                    ["-smp", "2"], ["-m", "8G"], ["-cpu", "host"], ["-plugin", "/x.so"], ["-gdb", "tcp::1"],
                    ["-s"], ["-S"], ["-loadvm", "x"], ["-incoming", "x"], ["-daemonize"], ["-qmp", "stdio"],
                    ["-readconfig", "/x"], ["-machine", "q35,accel=kvm"], ["-machine", "q35,smp.cpus=2"],
                    ["-monitor", "stdio"], ["-kernel", "/second"], ["-no-shutdown"], ["-drive"], ["/image"]):
            with self.subTest(bad=bad), self.assertRaisesRegex(Refused, "guest"):
                ps.guest_arguments([*guest, *bad])
        for good in (["-serial", "stdio"], ["-serial", "none"], ["-serial", "null"],
                     ["-serial", "file:/tmp/out.log"], ["-device", "virtio-rng-pci"],
                     ["-device", "virtio-blk-pci,drive=root,serial=root"], ["-device", "isa-debug-exit"],
                     ["-object", "rng-random,id=rng0,filename=/dev/urandom"], ["-display", "none"]):
            with self.subTest(good=good):
                self.assertEqual(ps.guest_arguments([*guest, *good]), [*guest, *good])
        # Each of these opens a QEMU monitor, or changes guest memory or the CPU.
        for bad in (["-serial", "mon:stdio"], ["-serial", "mon:unix:/tmp/hmp,server=on,wait=off"],
                    ["-serial", "mon:tcp:127.0.0.1:4444,server=on,wait=off"], ["-serial", "stdio,mux=on"],
                    ["-serial", "chardev:x"], ["-serial", "unix:/tmp/s"], ["-serial", "tcp::1"],
                    ["-serial", "telnet::1"], ["-serial", "file:"], ["-serial", "file:/tmp/x,mux=on"],
                    ["-serial", "none\n"], ["-device", "loader,addr=0x1000,cpu-num=0"],
                    ["-device", "guest-loader,addr=0x1000"], ["-device", "driver=loader,addr=0x1000"],
                    ["-device", "virtio-rng-pci,driver=loader"], ["-device", "virtio-rng-pci2"],
                    ["-device", '{"driver":"loader"}'], ["-device", "vfio-pci"], ["-device", "virtio-rng"],
                    ["-object", "monitor-hmp,id=m,chardev=c"], ["-object", "monitor-qmp,id=m,chardev=c"],
                    ["-object", "rng-random,qom-type=monitor-hmp"], ["-object", '{"qom-type":"monitor-hmp"}'],
                    ["-display", "spice-app"], ["-display", "gtk"], ["-mon", "chardev=c"]):
            with self.subTest(bad=bad), self.assertRaisesRegex(Refused, "guest option"):
                ps.guest_arguments([*guest, *bad])
        for append in ("console=ttyS0", "nokaslr=0", ""):
            with self.subTest(append=append), self.assertRaisesRegex(Refused, "guest"):
                ps.guest_arguments(["-kernel", "/k", "-append", append])

    def test_operand_displacements_are_signed(self):
        m = Guest().m
        m["operands"]["capset_copy"] = ["bp", -64, 8]
        self.assertIn("operand.capset_copy=bp:-40:8",
                      ps.plugin_arguments(m, marker_specs(m), "/s", NONCE, SHA, QEMU))


class Build(unittest.TestCase):
    def build(self, compiled=(b"so", b"so"), **changes):
        with tempfile.TemporaryDirectory() as tmp:
            root, inputs = Path(tmp), {}
            for key in build_plugin.INPUTS:
                (root / key).write_bytes(key.encode())
                inputs[key] = str(root / key)
            (root / "qemu").write_bytes(b"qemu")
            pins = {key: record.digest(key.encode()) for key in inputs}
            with patch.object(build_plugin, "INPUTS", inputs), \
                    patch.object(build_plugin, "SENTINEL", {**pins, **changes}), \
                    patch.object(build_plugin, "compile_once", side_effect=compiled):
                return build_plugin.build(root / "qemu")

    def test_pin_manifest_of_a_reproducible_build(self):
        plugin, raw = self.build()
        pins = ps.check_pins(json.loads(raw))
        self.assertEqual(plugin, b"so")
        self.assertEqual((pins["plugin"], pins["qemu"], pins["gcc"]),
                         tuple(map(record.digest, (b"so", b"qemu", b"gcc"))))
        self.assertEqual(raw, self.build()[1])

    def test_refusals(self):
        with self.assertRaisesRegex(Refused, "not reproducible"):
            self.build((b"so", b"os"))
        for key in build_plugin.INPUTS:
            with self.subTest(key=key), self.assertRaisesRegex(Refused, "unreviewed compiler"):
                self.build(**{key: "ab" * 32})

    def test_flags(self):
        flags = build_plugin.flags("/src")
        self.assertEqual(flags, textwrap.dedent("""\
            -std=gnu11 -O2 -Wall -Wextra -Werror -shared -fPIC -fvisibility=hidden -fno-ident
            -frandom-seed=arxcovo-trace-plugin -ffile-prefix-map=/src=. -isystem /usr/include/glib-2.0
            -isystem /usr/lib/glib-2.0/include -Wl,--build-id=none -Wl,-z,relro,-z,now
            -Wl,-z,noexecstack -Wl,--as-needed""").split())

    def test_plugin_never_writes_guest_state_or_kills_qemu(self):
        source = ps.SOURCE.read_text()
        for pattern in ("write_register", "write_memory", "set_pc", "CB_RW", "g_assert", "uninstall",
                        r"\b(abort|assert|exit|kill|raise)\s*\("):
            self.assertNotRegex(source, pattern)
        # The one way to end QEMU: the exit callback could not store the stream.
        self.assertEqual(re.findall(r"\b_exit\s*\(.*", source), ["_exit(EXIT_STREAM);"])
        self.assertNotIn("ARX_PLUGIN_TEST", " ".join(build_plugin.flags("/src")))


if __name__ == "__main__":
    unittest.main()
