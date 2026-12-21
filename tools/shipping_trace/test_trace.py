"""Exercise the same stopped-CPU decoder in positives and in every policy mutation."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import os
import socket
import stat
import struct
import tempfile
import unittest
from unittest.mock import Mock, patch

import evidence
from fixture import (BASE, CHILD, Guest, K, MAIN, ORD, SETPRIV, WORKER, WORKER2, Stub, frame, manifest,
                     mm, task, word)
import record
from rsp import RSP, Refused, connect, stop
import symbols
import trace_guest
import verifier

# ADR 0100 credential stanza for the writer and quota-observer units, byte for byte.
LAUNCH = (b"!/usr/bin/setpriv --reuid=@OWNER_UID@ --regid=@OWNER_GID@ --groups=@CLAIM_GID@ "
          b"--inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs -- ")
WRITER, ACTIVATION = record.HELPERS[1:]
GOLDEN = b'{"version":1,"provenance":"shipping","pins":{"arxd":"' + bytes(range(32,64)).hex().encode() + (
    b'","arxcovo_b1":"' + bytes(range(32)).hex().encode() +
    b'","launch_closure":"5f40233a51788cda09da5cf8acc47d5bf50644dfa32825a7eb915340533373e5",'
    b'"environment":"e180bbbe1871b06db9ba5c3961937a504e6b8c9c127132a4567a956e4733b9cc",'
    b'"workload_policy":"' + b'c1'*32 + b'","network_policy":"' + b'c2'*32 +
    b'","hierarchy_policy":"' + b'c3'*32 + b'","policy_generation":7},'
    b'"digest":"9a1b1bc9c9c0db56c6a8e802571ae466d933f1da1d513514dbc8cde8acb94513"}')


class Replay:
    """Fast policy mutations using the identical guest memory and registers."""
    def __init__(self, guest):
        self.events = iter(guest.events)

    def start(self):
        pass

    def breakpoint(self, addr, insert):
        pass

    def resume(self):
        self.event = next(self.events, None)
        if not self.event:
            raise Refused("EOF")

    def registers(self):
        return self.event.regs

    def read(self, addr, size):
        if addr not in self.event.memory or len(self.event.memory[addr]) < size:
            raise Refused("unreadable memory")
        return self.event.memory[addr][:size]

    def step_over(self, pc):
        pass

    def request(self, command):
        assert command == "D"
        return b"OK"


def event(g, name, index=0):
    return [e for e in g.events if e.name == name][index]


def syscall(g, nr, index=0):
    return [e for e in g.events if e.name == "do_syscall_64" and e.regs["si"] == nr][index]


def change_call(g, e, nr, *args):
    e.regs["si"] = nr
    for name, value in zip(("orig_ax", "di", "si", "dx", "r10", "r8"), (nr, *args)):
        e.memory[frame(e.tid)+g.m["offsets"]["pt_regs"][name]] = word(value)


def filter_state(g, e, mode, address, tid=MAIN):
    offsets = g.m["offsets"]["task_struct"]
    e.memory[task(tid)+offsets["seccomp_mode"]] = word(mode, 4)
    e.memory[task(tid)+offsets["seccomp_filter"]] = word(address)


def service_cred(g, e):
    if e.name == "commit_creds":
        return e.regs["di"]  # proposed new credentials
    slot = task(MAIN) + g.m["offsets"]["task_struct"]["cred"]
    return int.from_bytes(e.memory[slot], "little")


class Transport(unittest.TestCase):
    @patch("rsp.time.monotonic", return_value=100)
    def test_continue_waits_for_idle_guest_within_session(self, clock):
        sock = Mock(spec=socket.socket)
        remote = RSP(sock)
        self.assertEqual(remote.deadline, 100 + 3600)
        clock.return_value += 120  # boot

        def reply():
            yield b"+"
            sock.settimeout.assert_called_with(3480)
            clock.return_value += 600  # quiet guest, then a fragmented stop
            yield b"$T05thread:01;"
            sock.settimeout.assert_called_with(2880)
            yield b"#07"

        sock.recv.side_effect = reply()
        remote.resume("c")
        sock.sendall.assert_called_with(b"+")

    @patch("rsp.time.monotonic", return_value=100)
    def test_continue_expires_at_session_deadline(self, clock):
        sock = Mock(spec=socket.socket)
        remote = RSP(sock, budget=700)
        clock.return_value += 100

        def late_stop(size):
            sock.settimeout.assert_called_with(600)
            clock.return_value += 600
            return b"+$T05thread:01;#07"

        sock.recv.side_effect = late_stop
        with self.assertRaisesRegex(Refused, "RSP timeout"):
            remote.resume("c")
        self.assertEqual(sock.sendall.call_count, 1)  # no ACK after expiry
        with self.assertRaisesRegex(Refused, "aborted session"):
            remote.resume("c")

    @patch("rsp.time.monotonic", return_value=100)
    def test_control_requests_keep_packet_cap_and_session_deadline(self, clock):
        for command in ("g", "s", "?"):
            for budget in (3600, 10):
                with self.subTest(command=command, budget=budget):
                    sock = Mock(spec=socket.socket)
                    remote = RSP(sock, budget=budget)
                    if command == "g":
                        sock.recv.return_value = b"+$00#60"
                        remote.request(command)
                    else:
                        sock.recv.return_value = b"+$T05thread:01;#07"
                        remote.resume(command)
                    sock.settimeout.assert_called_with(min(30, budget))

    def test_socketpair_to_exact_shipping_bytes(self):
        g = Guest().scenario()
        stub = Stub(g)
        stub.start()
        try:
            with stub.host:
                history = trace_guest.Trace(RSP(stub.host), symbols.validate(g.m)).run()
                self.assertEqual(record.encode(history), GOLDEN)
        finally:
            stub.join(3)
            if stub.error:
                raise stub.error
        self.assertFalse(stub.is_alive())
        self.assertTrue(stub.detached)

    def test_packet_errors_poison_session(self):
        for fault in (lambda p: p[:-2]+b"zz", lambda p: p[:-1], lambda p: b"-",
                      lambda p: b"+$" + b"a"*8193 + b"#00", lambda p: b"$",
                      lambda p: b"+$broken", lambda p: p+p):
            with self.subTest(fault=fault):
                stub = Stub(Guest(), fault)
                stub.start()
                with stub.host:
                    remote = RSP(stub.host)
                    with self.assertRaises((OSError, Refused)):
                        remote.start()
                    with self.assertRaises(Refused):
                        remote.start()
                stub.join(3)

    def test_stop_fields_and_signals(self):
        self.assertEqual(stop(b"T05thread:p1.01;watch:1234;").address, 0x1234)
        self.assertEqual(stop(b"T05thread:1;swbreak:;").reason, "swbreak")
        for bad in (b"T0bthread:1;", b"T05", b"S05", b"T05thread:0;",
                    b"T05thread:1;thread:2;", b"T05thread:1;watch:;"):
            with self.assertRaises(Refused):
                stop(bad)

    # Exact first replies: QEMU 11.1.2 names a core at reset and a thread afterwards.
    RESET_WIRE = b"+$T05core:01;#38"
    STOP_WIRE = b"+$T05thread:01;#07"
    TARGET = "qXfer:features:read:target.xml:0,800"

    @staticmethod
    def wire(reply):
        """Frame a body; pass a captured packet through unchanged."""
        return reply if reply.startswith(b"+$") else b"+$%s#%02x" % (reply, sum(reply) & 255)

    def scripted(self, *replies):
        sock = Mock(spec=socket.socket)
        sock.recv.side_effect = [self.wire(reply) for reply in replies]
        return RSP(sock), sock

    @staticmethod
    def commands(sock):
        sent = [call.args[0] for call in sock.sendall.call_args_list]
        return [packet[1:-3].decode() for packet in sent if packet != b"+"]

    def reset(self, first, cpus=b"m01", more=b"l", xml=b"l<architecture>i386:x86-64</architecture>",
              ip=0xfff0):
        return self.scripted(first, cpus, more, xml, word(ip).hex().encode())

    def test_reset_accepts_core_or_thread_one(self):
        for first in (self.RESET_WIRE, self.STOP_WIRE, b"T05core:01;", b"T05core:1;",
                      b"T05thread:01;", b"T05thread:1;"):
            with self.subTest(first=first):
                remote, sock = self.reset(first)
                remote.start()
                self.assertEqual(self.commands(sock),
                                 ["?", "qfThreadInfo", "qsThreadInfo", self.TARGET, "p10"])

    def test_core_reply_is_refused_after_continue_and_step(self):
        for command in ("c", "s"):
            for core in (self.RESET_WIRE, b"T05core:01;", b"T05core:1;"):
                with self.subTest(command=command, core=core):
                    remote, sock = self.reset(self.RESET_WIRE)
                    remote.start()
                    sock.recv.side_effect = [self.STOP_WIRE, self.wire(core)]
                    remote.resume(command)
                    with self.assertRaisesRegex(Refused, "unexpected stop or signal"):
                        remote.resume(command)
        for core in (b"T05core:01;", b"T05core:1;"):
            with self.assertRaisesRegex(Refused, "unexpected stop or signal"):
                stop(core)

    def test_step_over_refuses_core_reply_before_reading_ip(self):
        remote, sock = self.scripted(b"OK", self.RESET_WIRE)
        with self.assertRaisesRegex(Refused, "unexpected stop or signal"):
            remote.step_over(0x1000)
        self.assertEqual(self.commands(sock), ["z0,1000,1", "s"])

    def test_reset_refuses_every_other_first_reply(self):
        for first in (b"T05core:00;", b"T05core:0;", b"T05core:02;", b"T05core:2;",
                      b"T05core:001;", b"T05core:11;", b"T05core:;", b"T05core:01",
                      b"T05core:p01.01;", b"T05core:p1.1;", b"T05core:01;swbreak:;",
                      b"T05core:01;hwbreak:;", b"T05core:01;watch:1234;",
                      b"T05core:01;thread:01;", b"T05thread:01;core:01;", b"T05core:01;core:01;",
                      b"T05core:01; ", b" T05core:01;", b"T05Core:01;", b"T05",
                      b"T02core:01;", b"T0bcore:01;", b"T00core:01;", b"S05", b"W00", b"OK", b"",
                      b"T05thread:02;", b"T05thread:p01.01;", b"T05thread:01;swbreak:;"):
            with self.subTest(first=first):
                remote, sock = self.reset(first)
                with self.assertRaises(Refused):
                    remote.start()
                self.assertEqual(self.commands(sock), ["?"])

    def test_core_reset_still_requires_one_cpu(self):
        for cpus, more in ((b"m01,02", b"l"), (b"m1,2", b"l"), (b"m02", b"l"), (b"l", b"l"),
                           (b"m01", b"m02"), (b"m1", b"m2")):
            with self.subTest(cpus=cpus, more=more):
                remote, sock = self.reset(self.RESET_WIRE, cpus=cpus, more=more)
                with self.assertRaisesRegex(Refused, "single CPU required"):
                    remote.start()
                self.assertNotIn(self.TARGET, self.commands(sock))

    def test_core_reset_still_requires_target_xml(self):
        for xml in (b"l<architecture>i386</architecture>", b"l", b"", b"E00",
                    b"m<architecture>i386:x86-64</architecture>"):
            with self.subTest(xml=xml):
                remote, sock = self.reset(self.RESET_WIRE, xml=xml)
                with self.assertRaisesRegex(Refused, "QEMU architecture"):
                    remote.start()
                self.assertEqual(self.commands(sock)[-1], self.TARGET)

    def test_core_reset_still_requires_reset_ip(self):
        for ip in (0, 0xffef, 0xfff1, 0xfffffff0, 0xffffffff81000000):
            with self.subTest(ip=ip):
                remote, sock = self.reset(self.RESET_WIRE, ip=ip)
                with self.assertRaisesRegex(Refused, "guest was not stopped at reset"):
                    remote.start()
                self.assertEqual(self.commands(sock)[-1], "p10")

    def test_read_bounds(self):
        remote = RSP(None)
        for addr, size in ((0, 1), (1, 0), (1, 1025), ((1 << 64)-1, 2)):
            with self.assertRaises(Refused):
                remote.read(addr, size)


class Policy(unittest.TestCase):
    def test_pid1_capabilities_narrow_only_at_service_exec(self):
        g = Guest().scenario()
        full = (1 << 41) - 1
        self.assertEqual((g.m["entry_effective"], g.m["entry_permitted"]), (full, full))
        for name in ("do_execveat_common", "cap_bprm_creds_from_file", "commit_creds", "syscall_exit"):
            e = event(g, name)
            addr = service_cred(g, e)
            expected = full if name in ("do_execveat_common", "cap_bprm_creds_from_file") else 0x1c1
            for key in ("cap_effective", "cap_permitted", "cap_bset"):
                value = e.memory[addr + g.m["offsets"]["cred"][key]]
                self.assertEqual(value, word(0x1c1 if key == "cap_bset" else expected))
        self.assertEqual(record.encode(trace_guest.Trace(Replay(g), symbols.validate(g.m)).run()), GOLDEN)

    def test_pid1_pre_exec_masks_are_exact_pins(self):
        # Unequal reviewed masks also work, and cannot be transposed.
        g = Guest().scenario()
        g.m["entry_effective"] ^= 1 << 39
        addr = service_cred(g, event(g, "do_execveat_common")) + g.m["offsets"]["cred"]["cap_effective"]
        for name in ("do_execveat_common", "cap_bprm_creds_from_file", "commit_creds"):
            event(g, name).memory[addr] = word(g.m["entry_effective"])
        self.assertEqual(record.encode(trace_guest.Trace(Replay(g), symbols.validate(g.m)).run()), GOLDEN)

        for field in ("effective", "permitted"):
            for mismatch in ("extra", "missing"):
                with self.subTest(field=field, mismatch=mismatch):
                    g = Guest().scenario()
                    e = event(g, "do_execveat_common")
                    addr = service_cred(g, e) + g.m["offsets"]["cred"]["cap_" + field]
                    # Keep both sides within the supported capability range.
                    if mismatch == "missing":
                        e.memory[addr] = word(g.m["entry_" + field] ^ (1 << 39))
                    else:
                        g.m["entry_" + field] ^= 1 << 39
                    if field == "permitted":
                        g.m["entry_effective"] &= ~(1 << 39)
                        effective = service_cred(g, e) + g.m["offsets"]["cred"]["cap_effective"]
                        e.memory[effective] = word(g.m["entry_effective"])
                    self.refused(g, "initial credentials")

    def test_service_exec_requires_exact_commit_and_return(self):
        for name, reason in (("commit_creds", "credential commit"), ("syscall_exit", "post-state")):
            for key in ("cap_effective", "cap_permitted", "cap_bset"):
                for mask in (0xc1, 0x1ffffffffff):
                    with self.subTest(name=name, key=key, mask=mask):
                        g = Guest().scenario()
                        e = event(g, name)
                        e.memory[service_cred(g, e) + g.m["offsets"]["cred"][key]] = word(mask)
                        self.refused(g, reason)

    def test_pid1_held_fd_service(self):
        g = Guest().scenario(held=True)
        self.assertEqual(record.encode(trace_guest.Trace(Replay(g), g.m).run()), GOLDEN)

    def test_only_daemon_selected_across_packaged_producer_sequence(self):
        units = Path(__file__).resolve().parents[2] / "packaging/linux"
        starts = [(unit.stem, line.removeprefix(b"ExecStart="))
                  for directory in (units, units / "guest-publisher")
                  for unit in directory.glob("*.service") for line in unit.read_bytes().splitlines()
                  if line.startswith(b"ExecStart=")]
        names = ("arxd", "arxcovo-p0-manager", "arxcovo-writer-manager", "arxcovo-writer-provision@",
                 "arxcovo-linux-test-writer@", "arxcovo-linux-test-quota-observer")
        launched = ("arxcovo-linux-test-writer@", "arxcovo-linux-test-quota-observer")
        expected = [(name, (LAUNCH if name in launched else b"") + b" ".join(argv)) for name, argv in
                    zip(names, (record.ARGV[0], *record.PRODUCERS), strict=True)]
        for name in ("arx-lookup", "arxcovo-guest-publisher"):
            expected.append((name, b"/usr/local/libexec/arxcovo/" + name.encode()))
        self.assertCountEqual(starts, expected)
        # Strict parse of the launcher form: one exact prefix, then one daemon argv.
        for name, line in starts:
            if name in launched:
                argv = tuple(line.removeprefix(LAUNCH).split(b" "))
                self.assertTrue(line.startswith(LAUNCH))
                self.assertIn(argv, (WRITER, ACTIVATION))
                self.assertNotIn(argv, record.REEXEC.values())
            else:
                self.assertNotIn(b"setpriv", line)
                self.assertFalse(line.startswith((b"!", b"+", b"-", b"@", b":")))
        units_text = b"".join(unit.read_bytes() for unit in units.glob("*.service"))
        self.assertNotIn(b"SupplementaryGroups", units_text)
        for held in (False, True):
            with self.subTest(held=held):
                g = Guest().scenario(managers=record.MANAGERS, helpers=record.HELPERS, held=held)
                trace = trace_guest.Trace(Replay(g), symbols.validate(g.m))
                history = trace.run()
                self.assertEqual(history.main.task.tid, MAIN)
                self.assertEqual(record.encode(history), GOLDEN)
                self.assertFalse(trace.fd_execs)

    def test_pid1_helpers_after_selection_require_exact_argv_and_single_daemon(self):
        for held in (False, True):
            for argv in ((record.SERVICE, b"linux-test-rogue"),
                         (record.SERVICE, b"linux-test-writer-helper@123"),
                         (record.SERVICE, b"arx-lookup"),
                         (record.SERVICE, b"linux-test-quota-observerx"),
                         (b"arxd", b"linux-test-quota-observer"),
                         *((*cmd, extra) for cmd in (*record.PRODUCERS, *record.REEXEC.values())
                           for extra in (b"", b"%i", b"../bad", b"0"*32))):
                with self.subTest(held=held, argv=argv):
                    self.refused(Guest().scenario(held=held, helpers=(argv,)), "service argv")
            self.refused(Guest().scenario(held=held, helpers=(record.ARGV[0],)), "service origin")

    def test_setpriv_storage_launches_and_same_task_observer_reexec(self):
        # Writer, then two observer units (admission and bound) per the stage
        # manifest. Each storage unit first runs the ignored setpriv image.
        chains = (record.HELPERS[0], (SETPRIV, WRITER),
                  (SETPRIV, ACTIVATION, record.OBSERVER), (SETPRIV, ACTIVATION, record.OBSERVER))
        for held in (False, True):
            with self.subTest(held=held):
                g = Guest().scenario(managers=record.MANAGERS, helpers=chains, held=held)
                trace = trace_guest.Trace(Replay(g), symbols.validate(g.m))
                history = trace.run()
                self.assertEqual(history.main.task.tid, MAIN)
                self.assertEqual(record.encode(history), GOLDEN)
                self.assertCountEqual(trace.producers.values(), (
                    *record.MANAGERS, record.HELPERS[0], WRITER, record.OBSERVER, record.OBSERVER))
                self.assertFalse(trace.fd_execs)
                self.assertEqual(len(history.threads), 3)
        # An activation that never re-execs (its delivery failed) publishes nothing extra.
        g = Guest().scenario(helpers=((SETPRIV, ACTIVATION),))
        self.assertEqual(record.encode(trace_guest.Trace(Replay(g), g.m).run()), GOLDEN)

    def test_observer_reexec_needs_exactly_one_prior_activation_on_the_same_task(self):
        orphan, repeated = "observer re-exec without activation", "repeated producer exec"
        for chain, reason in (
                ((record.OBSERVER,), orphan),
                ((SETPRIV, record.OBSERVER), orphan),
                ((record.OBSERVER, ACTIVATION), orphan),
                ((WRITER, record.OBSERVER), orphan),
                ((record.HELPERS[0], record.OBSERVER), orphan),
                ((record.MANAGERS[0], record.OBSERVER), orphan),
                ((ACTIVATION, record.OBSERVER, record.OBSERVER), orphan),
                ((ACTIVATION, ACTIVATION), repeated),
                ((ACTIVATION, ACTIVATION, record.OBSERVER), repeated),
                ((ACTIVATION, WRITER), repeated),
                ((ACTIVATION, record.OBSERVER, ACTIVATION), repeated),
                ((ACTIVATION, record.OBSERVER, WRITER), repeated),
                ((WRITER, WRITER), repeated),
                ((record.HELPERS[0], ACTIVATION), repeated),
                ((ACTIVATION, record.ARGV[0]), "service after producer exec"),
                ((ACTIVATION, (record.SERVICE, b"linux-test-quota-observer", b"0"*32)), "service argv"),
                ((ACTIVATION, (record.SERVICE, b"linux-test-quota-observer", b"")), "service argv"),
                ((ACTIVATION, (record.SERVICE, b"linux-test-quota-observer@1")), "service argv")):
            for held in (False, True):
                with self.subTest(chain=chain, held=held):
                    self.refused(Guest().scenario(held=held, helpers=(chain,)), reason)
        # Another task cannot complete an activation; the PID must be the same.
        self.refused(Guest().scenario(helpers=(ACTIVATION, record.OBSERVER)), orphan)
        # Before the daemon: a producer task can never become the service.
        g = Guest().scenario(managers=((record.MANAGERS[0], record.ARGV[0]),))
        self.refused(g, "service after producer exec")

    def test_held_helper_argc_must_agree_with_null_terminated_argv(self):
        g = Guest().scenario(held=True, helpers=record.HELPERS)
        e = event(g, "cap_bprm_creds_from_file", 1)
        e.memory[e.regs["di"] + g.m["offsets"]["linux_binprm"]["argc"]] = word(3, 4)
        self.refused(g, "service argc")

    def test_managers_alone_and_unknown_commands_cannot_publish(self):
        for held in (False, True):
            g = Guest().scenario(managers=record.MANAGERS, held=held)
            g.events = g.events[:g.events.index(event(g, "wake_up_new_task", 3))]
            self.refused(g, "EOF")
            for argv in ((b"arxd", *record.ARGV[0][1:]), record.ARGV[0][:-1],
                         (*record.ARGV[0], b""), (record.SERVICE, b"service", b"stop-cleanup", record.FLAG),
                         (record.SERVICE, b"service", b"run", record.FLAG + b"x"),
                         (*record.MANAGERS[0], b"extra"), (record.SERVICE, b"linux-test-writer-managerx")):
                with self.subTest(held=held, argv=argv):
                    self.refused(Guest().scenario(held=held, argv=argv), "service argv")

    def test_initial_argv_pointers_and_post_exec_vector_are_independently_checked(self):
        for held in (False, True):
            hook = "cap_bprm_creds_from_file" if held else "do_execveat_common"
            for ptr in (0, symbols.USER_END - 1, K):
                g = Guest().scenario(held=held)
                event(g, hook).memory[0x5000] = word(ptr)
                self.refused(g, "service arg")
            g = Guest().scenario(held=held)
            e = event(g, "syscall_exit")
            e.memory[0x3000] = e.memory[0x3000].replace(b"run", b"bad")
            self.refused(g, "exec argv")

    def refused(self, guest, reason, remote=None):
        # Exercise the publication boundary, not just individual predicates.
        with tempfile.TemporaryDirectory() as tmp, patch.object(trace_guest.sys, "platform", "linux"), \
                patch.object(symbols, "load", side_effect=lambda _: symbols.validate(guest.m)), \
                patch.object(trace_guest, "connect"), \
                patch.object(trace_guest, "RSP", return_value=remote or Replay(guest)), \
                redirect_stderr(StringIO()) as err, redirect_stdout(StringIO()) as out:
            args = ["--output", tmp]
            for name in ("manifest", "manifest-sha256", "vmlinux", "arxd", "arxcovo-b1", "socket"):
                args += ["--" + name, "fixture"]
            self.assertEqual(trace_guest.main(args), 1)
            self.assertEqual(out.getvalue(), "")
            report = json.loads(err.getvalue())
            self.assertEqual(report["status"], "refused")
            self.assertIn(reason, report["reason"])
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_transport_failure_cannot_publish(self):
        for fault in (lambda p: p[:-1], lambda p: p[:-2]+b"zz"):
            g = Guest().scenario()
            stub = Stub(g, fault)
            stub.start()
            with stub.host:
                self.refused(g, "", RSP(stub.host))
            stub.join(3)

    def test_stop_budget_exhaustion_cannot_publish(self):
        self.assertEqual(trace_guest.STOP_BUDGET, 5_000_000)
        with patch.object(trace_guest, "STOP_BUDGET", 1):
            self.refused(Guest().scenario(), "stop budget")

    def test_invalid_kernel_and_live_credentials(self):
        for key, value in (("cap_effective", 449), ("cap_permitted", 449),
                           ("cap_ambient", 1), ("cap_inheritable", 1),
                           ("cap_bset", 193), ("securebits", 1)):
            g = Guest().scenario()
            e = event(g, "commit_creds", 2)  # ordinary self-drop
            field = e.regs["di"] + g.m["offsets"]["cred"][key]
            e.memory[field] = word(value, symbols.LAYOUT["cred"][key])
            self.refused(g, "credential commit")
        g = Guest().scenario()
        event(g, "start_kernel").memory[g.m["symbols"]["build_id"]] = bytes(20)
        self.refused(g, "build ID")

    def test_capset_two_raw_words_and_lsm(self):
        for offset in (0, 4, 8, 12, 16, 20):
            with self.subTest(offset=offset):
                g = Guest().scenario()
                event(g, "capset_copy").memory[K+0x8000+offset] = word(0x80000000, 4)
                self.refused(g, "capability words")
        g = Guest().scenario()
        event(g, "security_capset").memory[K+0x9000] = word(1 << 48)
        self.refused(g, "capability words")

    def test_capability_header_and_target(self):
        for address in (0x1000, 0x1004):
            g = Guest().scenario()
            syscall(g, 126).memory[address] = word(1, 4)
            self.refused(g, "target or version")
        g = Guest().scenario()
        event(g, "capset_target").regs["ax"] = 1
        self.refused(g, "kernel capset target")

    def test_reviewed_instruction_and_filter_length(self):
        g = Guest().scenario()
        g.m["sites"]["b1"]["126"] = [106]
        self.refused(g, "unreviewed syscall site")
        g = Guest().scenario()
        event(g, "seccomp_copy").memory[K+0x8000+9*64] = word(27, 2)
        self.refused(g, "filter count")

    def test_forbidden_even_with_unchanged_final_state(self):
        for args, reason in (((8, 1), "KEEP_CAPS"), ((28, 0), "prctl"), ((47, 2, 7), "ambient"),
                             ((22, 2), "prctl"), ((38, 0), "NNP"), ((24, 7), "bounding bit"),
                             ((28 + (1 << 32), 0), "prctl")):
            with self.subTest(args=args):
                g = Guest().scenario()
                change_call(g, syscall(g, 157), 157, *args)
                self.refused(g, reason)

    def test_compat_x32_and_legacy(self):
        for nr in (0x40000000 | 157, 512, 547):
            g = Guest().scenario()
            change_call(g, syscall(g, 157), nr)
            self.refused(g, "ABI")
        g = Guest().scenario()
        syscall(g, 157).memory[frame(CHILD)+g.m["offsets"]["pt_regs"]["cs"]] = word(0x23)
        self.refused(g, "ABI")
        for name in ("int80", "fast32"):
            g = Guest().scenario()
            syscall(g, 157).regs["ip"] = g.m["symbols"][name]
            self.refused(g, "compat")

    def test_extra_thread_second_launch_fork_and_exec(self):
        for nr, reason in ((56, "unaccounted birth"), (435, "unaccounted birth"),
                           (57, "fork"), (58, "fork"), (59, "exec"), (322, "exec")):
            g = Guest().scenario()
            e = syscall(g, 126, 2)  # main immediately after the one B1 birth
            self.assertEqual(e.tid, MAIN)
            change_call(g, e, nr)
            self.refused(g, reason)

    def test_uid_drop_order_and_held_fd(self):
        for nr, args, reason in ((119, (1000, 1000, 1000), "ID order"),
                                 (117, (1000, 0, 1000), "ID order"),
                                 (116, (1,), "ID order"), (322, (3, 0, 0, 0, 0), "held-fd")):
            g = Guest().scenario()
            change_call(g, syscall(g, nr, -1), nr, *args)
            self.refused(g, reason)
        g = Guest().scenario()
        change_call(g, syscall(g, 157), 42)
        self.refused(g, "traffic")

    def test_lost_event_and_failed_syscall(self):
        for name in ("capset_copy", "security_capset", "commit_creds", "cap_bprm_creds_from_file",
                     "seccomp_copy", "wake_up_new_task", "registered"):
            with self.subTest(name=name):
                g = Guest().scenario()
                g.events.remove(event(g, name, -1))
                self.refused(g, "P3 order" if name == "registered" else
                             "unexpected kernel" if name in ("capset_copy", "security_capset",
                                                             "cap_bprm_creds_from_file") else "incomplete")
        g = Guest().scenario()
        event(g, "syscall_exit", -1).memory[frame(CHILD)+g.m["offsets"]["pt_regs"]["ax"]] = word(1)
        self.refused(g, "result")

    def test_identity_and_roster(self):
        g = Guest().scenario()
        event(g, "p3").memory[task(ORD)+g.m["offsets"]["task_struct"]["start_time"]] = word(333)
        self.refused(g, "identity")
        g = Guest().scenario()
        event(g, "registered").memory[0x10000+128] = word(ORD, 4)
        self.refused(g, "registration")
        for field, value in (("seccomp_mode", word(2, 4)), ("atomic_flags", word(0))):
            g = Guest().scenario()
            event(g, "do_execveat_common").memory[task(MAIN)+g.m["offsets"]["task_struct"][field]] = value
            self.refused(g, "NNP or seccomp")

    def test_seccomp_must_start_disabled_and_install_before_any_birth(self):
        g = Guest().scenario()
        filter_state(g, event(g, "do_execveat_common"), 2, K+2)
        self.refused(g, "initial seccomp")
        g = Guest().scenario()
        filter_state(g, event(g, "capset_copy"), 2, K+2)
        self.refused(g, "live profile")
        self.refused(Guest().scenario(install=False), "clone before seccomp")
        g = Guest().scenario(install=False)
        # Attempt the release edge before any clone or filter load.
        syscall(g, 56).regs["ip"] = event(g, "handoff").regs["ip"]
        self.refused(g, "marker before seccomp")

    def test_filter_install_result_and_persistence(self):
        for mode, address, reason in ((0, 0, "missing seccomp transition"),
                                      (2, 0, "NNP or seccomp"), (0, K+2, "NNP or seccomp")):
            g = Guest().scenario()
            result = g.events[g.events.index(event(g, "seccomp_copy"))+1]
            filter_state(g, result, mode, address)
            self.refused(g, reason)
        g = Guest().scenario()
        result = g.events[g.events.index(event(g, "seccomp_copy"))+1]
        result.memory[frame(MAIN)+g.m["offsets"]["pt_regs"]["ax"]] = word(1)
        self.refused(g, "syscall result")
        for mode, address in ((0, 0), (2, K+3)):
            g = Guest().scenario()
            filter_state(g, event(g, "handoff"), mode, address)
            self.refused(g, "live profile")
            g = Guest().scenario()
            filter_state(g, event(g, "wake_up_new_task", -1), mode, address, CHILD)
            self.refused(g, "child filter")
            g = Guest().scenario()
            filter_state(g, event(g, "syscall_exit", -1), mode, address, CHILD)
            self.refused(g, "filter changed")

    def test_dumpable_only_changes_at_id_and_exec_fixups(self):
        g = Guest()
        g.m.update(entry_dumpable=0, suid_dumpable=2)
        g.scenario()
        self.assertEqual(record.encode(trace_guest.Trace(Replay(g), g.m).run()), GOLDEN)
        g = Guest().scenario()
        change_call(g, syscall(g, 157), 157, 4, 0)
        self.refused(g, "forbidden dumpability")
        for nr, value, label in ((119, 1, "post-state"), (117, 2, "post-state"),
                                 (322, 0, "post-state")):
            g = Guest().scenario()
            start = g.events.index(syscall(g, nr, -1))
            result = next(e for e in g.events[start:] if e.name == "syscall_exit")
            result.memory[mm(CHILD)+g.m["offsets"]["mm_struct"]["flags"]] = word(value)
            self.refused(g, label)
        g = Guest().scenario()
        event(g, "handoff").memory[mm(MAIN)+g.m["offsets"]["mm_struct"]["flags"]] = word(0)
        self.refused(g, "live profile")

    def test_bounding_sweep_order_and_results(self):
        for mutation, reason in (("skip", "bounding read order"), ("result", "syscall result"),
                                 ("missing", "missing bounding read"), ("early", "bounding read order"),
                                 ("delayed", "expected immediate bounding drop")):
            g = Guest().scenario()
            regs = g.m["offsets"]["pt_regs"]
            reads = [e for e in g.events if e.name == "do_syscall_64" and e.regs["si"] == 157
                     and e.memory[frame(CHILD)+regs["di"]] == word(23)]
            self.assertEqual([int.from_bytes(e.memory[frame(CHILD)+regs["si"]], "little")
                              for e in reads], [*range(8), *range(9, 41), 8])
            at = g.events.index(reads[6 if mutation == "missing" else 0])
            if mutation in ("skip", "missing"):
                del g.events[at:at+2]
            elif mutation == "result":
                g.events[at+1].memory[frame(CHILD)+regs["ax"]] = word(1)
            elif mutation == "delayed":
                change_call(g, g.events[g.events.index(reads[6])+2], 157, 23, 7)
            else:
                change_call(g, reads[0], 157, 23, 8)
            self.refused(g, reason)

    def test_reviewed_worker_birth_and_final_roster(self):
        g = Guest().scenario(worker=True)
        h = trace_guest.Trace(Replay(g), symbols.validate(g.m)).run()
        self.assertEqual(h.threads[task(WORKER)].state, h.ordinary.state)
        self.assertEqual(record.encode(h), GOLDEN)
        g.m["sites"]["ordinary"]["56"] = [105]
        self.refused(g, "unreviewed syscall site")
        g = Guest().scenario()
        g.m["worker_births"] = dict(min=1, max=1)
        self.refused(g, "incomplete trace")
        g = Guest().scenario(worker=True)
        filter_state(g, event(g, "p3"), 0, 0, WORKER)
        self.refused(g, "P3 roster")

    def test_reviewed_worker_retires_cleanly_with_history_retained(self):
        # Bounded owner lookup returns right after delivery; the cold-idle case
        # returns later, between registration and P3. Both keep their records.
        for retire, late, survivors in (((WORKER,), (), ()), ((), (WORKER,), ()),
                                        ((WORKER,), (), (WORKER2,)), ((WORKER,), (WORKER2,), ())):
            with self.subTest(retire=retire, late=late):
                g = Guest().scenario(worker=len(survivors + retire + late), retire=retire, late=late)
                h = trace_guest.Trace(Replay(g), symbols.validate(g.m)).run()
                self.assertEqual(record.encode(h), GOLDEN)
                retired = {t.task.tid: t for t in h.retired}
                self.assertCountEqual(retired, (*retire, *late))
                for tid, thread in retired.items():
                    self.assertNotIn(task(tid), h.threads)
                    self.assertEqual((thread.role, thread.phase, thread.pending), ("worker", "retired", None))
                    self.assertEqual(thread.state, h.ordinary.state)
                self.assertEqual({t.task.tid for t in h.threads.values()}, {MAIN, ORD, CHILD, *survivors})
                self.assertEqual(h.births, len(retired) + len(survivors))

    def test_worker_retirement_is_only_a_clean_reviewed_exit(self):
        for code in (1, 255, 256, -1 & (1 << 64) - 1):
            with self.subTest(code=code):
                g = Guest().scenario(worker=True, retire=(WORKER,))
                change_call(g, syscall(g, 60), 60, code)
                self.refused(g, "worker retirement")
        g = Guest().scenario(worker=True, retire=(WORKER,))
        change_call(g, syscall(g, 60), 231, 0)  # exit_group is never approved
        self.refused(g, "unexpected syscall")
        g = Guest().scenario(worker=True, retire=(WORKER,))
        g.m["sites"]["worker"] = {}
        self.refused(g, "unreviewed syscall site")
        g = Guest().scenario(worker=True, retire=(WORKER,))
        event(g, "do_exit").regs["di"] = 1 << 8
        self.refused(g, "premature task exit")
        # Termination without SYS_exit (a signal or a fault) is premature.
        g = Guest().scenario(worker=True, retire=(WORKER,))
        g.events.remove(syscall(g, 60))
        self.refused(g, "premature task exit")
        # A retired task never acts again.
        g = Guest().scenario(worker=True, retire=(WORKER,))
        at = g.events.index(event(g, "do_exit"))
        g.events.insert(at + 1, g.events[at - 1])
        self.refused(g, "unmapped service task")

    def test_required_roles_never_retire(self):
        # Main, the first ordinary thread and the B1 actor are the required roster.
        for kwargs in (dict(retire=(ORD,)), dict(late=(ORD,)), dict(late=(MAIN,)), dict(late=(CHILD,)),
                       dict(worker=True, retire=(ORD,))):
            with self.subTest(**{k: v for k, v in kwargs.items() if k != "worker"}):
                self.refused(Guest().scenario(**kwargs), "worker retirement")
                g = Guest().scenario(**kwargs)
                g.events.remove(syscall(g, 60))
                self.refused(g, "premature task exit")

    def test_final_roster_and_retired_history_cannot_be_tampered(self):
        def run():
            g = Guest().scenario(worker=2, retire=(WORKER,))
            return trace_guest.Trace(Replay(g), symbols.validate(g.m)).run()

        for tamper, reason in (
                (lambda h: h.threads.pop(task(ORD)), "required roster"),
                (lambda h: h.threads.pop(task(CHILD)), "required roster"),
                (lambda h: h.threads.pop(task(MAIN)), "required roster"),
                (lambda h: h.threads.pop(task(WORKER2)), "retired worker history"),
                (lambda h: h.retired.clear(), "retired worker history"),
                (lambda h: h.retired.append(h.retired[0]), "retired worker history"),
                (lambda h: setattr(h.retired[0], "role", "ordinary"), "retired worker history"),
                (lambda h: setattr(h.retired[0], "phase", "stripped"), "retired worker history"),
                (lambda h: setattr(h.retired[0], "pending", h.retired[0]), "retired worker history"),
                (lambda h: setattr(h.retired[0], "state", h.actor.state), "retired worker history")):
            with self.subTest(reason=reason):
                h = run()
                tamper(h)
                with self.assertRaisesRegex(trace_guest.Refused, reason):
                    record.encode(h)

    def test_profile_image_and_environment(self):
        g = Guest().scenario()
        event(g, "syscall_exit").memory[0x4000] = event(g, "syscall_exit").memory[0x4000].replace(
            b"LANG=", b"LD_X=")
        self.refused(g, "environment")
        g = Guest().scenario()
        g.m["files"]["arxd"]["ino"] += 10
        self.refused(g, "executable")
        g = Guest().scenario()
        event(g, "seccomp_copy").memory[K+0x8040] = bytes(208)
        self.refused(g, "supervisor filter")

    def test_incomplete_p3_restart_or_unreadable(self):
        g = Guest().scenario()
        g.events.pop()
        self.refused(g, "EOF")
        g = Guest().scenario()
        g.events.insert(1, g.events[0])
        self.refused(g, "restart")
        g = Guest().scenario()
        del event(g, "capset_copy").memory[K+0x8000]
        self.refused(g, "unreadable")
        for key in symbols.OPERANDS[4:-1]:
            g = Guest().scenario()
            event(g, "p3").memory[0x10000+g.m["operands"][key][1]] = bytes(32)
            self.refused(g, "P3")


def run(g):
    return trace_guest.Trace(Replay(g), symbols.validate(g.m)).run()


def entries(history, **match):
    events = [json.loads(line) for line in history.events]
    return [e for e in events if all(e.get(k) == v for k, v in match.items())]


class ListenerAcl(unittest.TestCase):
    """X01: setxattr (188) and fsetxattr (190) for the listener and P2 enrollment ACLs."""
    refused = Policy.refused

    def test_listener_creation_and_enrollment_publication(self):
        # ListenerCustody::bind (setxattr on the held socket's /proc name) on the ordinary
        # thread, and P2 publication (fsetxattr on the record) on a runtime worker.
        g = Guest().scenario(worker=True, xattr=((ORD, 188), (WORKER, 190), (ORD, 190)))
        h = run(g)
        self.assertEqual(record.encode(h), GOLDEN)
        calls = [(e["tid"], e["role"], e["nr"], e["site"]) for e in entries(h, event="enter")
                 if e["nr"] in verifier.XATTR]
        self.assertEqual(calls, [(ORD, "ordinary", 188, 104), (WORKER, "worker", 190, 104),
                                 (ORD, "ordinary", 190, 104)])
        self.assertEqual(len(entries(h, event="return", nr=190)), 2)

    def test_wrong_role_or_before_handoff(self):
        # Every non-runtime role refuses, and so does the first ordinary thread before the
        # handoff barrier, with the site reviewed for every role.
        def first(g, tid, nr=None):
            return next(e for e in g.events if e.name == "do_syscall_64" and e.tid == tid
                        and (nr is None or e.regs["si"] == nr))

        picks = {
            "main after B1": lambda g: syscall(g, 126, 2),
            "child before its first exec": lambda g: first(g, CHILD, 322),
            "B1 between the execs": lambda g: syscall(g, 157),
            "final actor": lambda g: first(g, CHILD, 39),
            "ordinary before handoff": lambda g: first(g, ORD),
        }
        for case, pick in picks.items():
            for nr in verifier.XATTR:
                with self.subTest(case=case, nr=nr):
                    g = Guest().scenario(worker=True, xattr=((ORD, 188),), actor_calls=(39,))
                    for role in g.m["sites"]:
                        g.m["sites"][role][str(nr)] = [104]
                    e = pick(g)
                    if case == "child before its first exec":
                        self.assertLess(g.events.index(e), g.events.index(event(g, "do_execveat_common", 1)))
                    if case == "final actor":
                        self.assertGreater(g.events.index(e), g.events.index(syscall(g, 322, -1)))
                    change_call(g, e, nr)
                    self.refused(g, "xattr role or phase")
        # The unmodified actor call is accepted.
        self.assertEqual(record.encode(run(Guest().scenario(actor_calls=(39,)))), GOLDEN)

    def test_unreturned_acl_write_refuses_at_p3(self):
        # A worker still inside 188/190 at P3 never had its credential check on return.
        for nr in verifier.XATTR:
            for tid in (WORKER, WORKER2):
                with self.subTest(nr=nr, tid=tid):
                    self.refused(Guest().scenario(worker=2, unreturned=((tid, nr),)),
                                 "outstanding ACL write")
            h = run(Guest().scenario(worker=2, unreturned=((WORKER, 7),)))
            h.threads[task(WORKER)].plain_nr = nr  # the record path checks it as well
            with self.assertRaisesRegex(Refused, "outstanding ACL write"):
                record.encode(h)
        # An unrelated blocking runtime wait (poll) may still be outstanding.
        h = run(Guest().scenario(worker=2, unreturned=((WORKER, 7), (WORKER2, 232))))
        self.assertEqual(record.encode(h), GOLDEN)

    def test_unexpected_site_or_credential_change(self):
        for sites in ([106], None):
            with self.subTest(sites=sites):
                g = Guest().scenario(worker=True, xattr=((WORKER, 190),))
                if sites is None:
                    del g.m["sites"]["worker"]["190"]
                else:
                    g.m["sites"]["worker"]["190"] = sites
                self.refused(g, "unreviewed syscall site")
        g = Guest().scenario(xattr=((ORD, 188),))
        at = g.events.index(syscall(g, 188))
        result = g.events[at + 1]
        cred = int.from_bytes(result.memory[task(ORD) + g.m["offsets"]["task_struct"]["cred"]], "little")
        result.memory[cred + g.m["offsets"]["cred"]["cap_effective"]] = word(1)
        self.refused(g, "unobserved mutation")


class PrctlArguments(unittest.TestCase):
    """B1 (X09): prctl arguments are kept per option, never a name buffer or unused register."""

    def test_name_operations_keep_no_pointer(self):
        pointers = (0x7ffd12345678, 0x55aabbccdd00)
        g = Guest().scenario(worker=True, prctls=((ORD, 15, pointers[0]), (WORKER, 16, pointers[1]),
                                                  (ORD, 39, pointers[0]), (WORKER, 21, pointers[1])))
        h = run(g)
        data = evidence.bundle(h, SHA)
        for pointer in pointers:
            for value in (pointer, pointer + 8):
                self.assertNotIn(str(value).encode(), data)
        calls = [(e["tid"], e["args"]) for e in entries(h, event="enter", nr=157) if e["tid"] != CHILD]
        self.assertEqual(calls, [(ORD, [15]), (WORKER, [16]), (ORD, [39]), (WORKER, [21])])
        b1 = [e["args"] for e in entries(h, event="enter", nr=157, tid=CHILD)]
        self.assertIn([24, 0], b1)
        self.assertIn([38, 1], b1)
        self.assertIn([23, 40], b1)
        self.assertEqual(b1[-1], [47, 4])

    def test_option_selection(self):
        for args, kept in (((24, 7, 9, 9, 9, 9), [24, 7]), ((23, 40, 9, 9, 9, 9), [23, 40]),
                           ((38, 1, 0, 0, 0, 9), [38, 1]), ((8, 0, 9, 9, 9, 9), [8, 0]),
                           ((47, 4, 0, 0, 0, 9), [47, 4]), ((47, 1, 12, 0, 0, 9), [47, 1, 12]),
                           ((15, 1 << 46, 9, 9, 9, 9), [15]), ((16, 1 << 46, 9, 9, 9, 9), [16]),
                           ((7, 1 << 46, 9, 9, 9, 9), [7]), ((27, 1 << 46, 9, 9, 9, 9), [27])):
            self.assertEqual(verifier.prctl_args(args), kept)


class WorkerBirths(unittest.TestCase):
    """X10A: a bounded count of births at reviewed `__clone` sites with pthread flags."""
    refused = Policy.refused

    def test_varying_births_within_bound(self):
        for births, low, high in ((1, 0, 1), (1, 0, 8), (2, 2, 2), (2, 1, 256)):
            with self.subTest(births=births, low=low, high=high):
                g = Guest().scenario(worker=births)
                g.m["worker_births"] = dict(min=low, max=high)
                h = run(g)
                self.assertEqual((h.births, h.claims), (births, births))
                self.assertEqual(record.encode(h), GOLDEN)
        h = run(Guest().scenario())
        self.assertEqual(h.births, 0)

    def test_births_beyond_bound_or_short_of_minimum(self):
        for births, low, high, reason in ((2, 0, 1, "unaccounted birth"), (1, 0, 0, "unaccounted birth"),
                                          (1, 2, 4, "incomplete trace"), (0, 1, 1, "incomplete trace")):
            with self.subTest(births=births, low=low, high=high):
                g = Guest().scenario(worker=births)
                g.m["worker_births"] = dict(min=low, max=high)
                self.refused(g, reason)

    def test_unreviewed_clone_site(self):
        g = Guest().scenario(worker=True)
        clone = syscall(g, 56, 1)  # the first ordinary worker clone
        self.assertEqual(clone.tid, ORD)
        clone.memory[frame(ORD) + g.m["offsets"]["pt_regs"]["ip"]] = word(BASE + 120)
        self.refused(g, "unreviewed syscall site")
        g = Guest().scenario(worker=True)
        del g.m["sites"]["ordinary"]["56"]
        self.refused(g, "unreviewed syscall site")

    def test_disallowed_clone_flags(self):
        for flags in (0x7d0f00 | 0x10000000, 0x7d0f00 | 0x20000, 0x3d0f00 & ~0x100, 0x11, 0):
            with self.subTest(flags=hex(flags)):
                g = Guest().scenario(worker=True)
                change_call(g, syscall(g, 56, 1), 56, flags, 88)
                self.refused(g, "thread flags")
        g = Guest().scenario(worker=True)
        change_call(g, syscall(g, 56, 1), 435, 0x9000, 88)
        self.refused(g, "thread flags")
        # The second pthread flag variant is accepted when the kernel copy agrees.
        g = Guest().scenario(worker=True)
        change_call(g, syscall(g, 56, 1), 56, 0x3d0f00, 88)
        event(g, "kernel_clone", 1).memory[K + 0xa000 + g.m["offsets"]["kernel_clone_args"]["flags"]] = \
            word(0x3d0f00)
        self.assertEqual(record.encode(run(g)), GOLDEN)

    def test_both_musl_exit_sites(self):
        # `__unmapself` (detached) and `pthread_exit` (joinable) each end in their own SYS_exit.
        g = Guest().scenario(worker=2, retire=(WORKER,), late=(WORKER2,), exits={WORKER: 104, WORKER2: 120})
        self.assertEqual(g.m["sites"]["worker"]["60"], [104, 120])
        h = run(g)
        self.assertEqual(record.encode(h), GOLDEN)
        self.assertEqual([(e["tid"], e["site"]) for e in entries(h, event="enter", nr=60)],
                         [(WORKER, 104), (WORKER2, 120)])
        self.assertEqual({e["tid"] for e in entries(h, event="exit")}, {WORKER, WORKER2})
        for kept in ([104], [120]):
            with self.subTest(kept=kept):
                g = Guest().scenario(worker=2, retire=(WORKER,), late=(WORKER2,),
                                     exits={WORKER: 104, WORKER2: 120})
                g.m["sites"]["worker"]["60"] = kept
                self.refused(g, "unreviewed syscall site")

    def test_membarrier_is_not_approved(self):
        # Left unapproved on purpose: add it only if the pinned release disassembly needs it.
        self.assertNotIn(324, verifier.PLAIN)
        g = Guest().scenario()
        change_call(g, syscall(g, 56), 324, 16, 0)
        self.refused(g, "unexpected syscall")


SHA = "ab" * 32


def approval(data, **changes):
    a = dict(version=1, kind=evidence.APPROVAL, decision="approved", bundle_sha256=record.digest(data),
             manifest_sha256=SHA, events=data.count(b"\n") - 1)
    a.update(changes)
    return json.dumps(a).encode()


def rebuild(header, lines):
    body = b"".join(line + b"\n" for line in lines)
    header = dict(header, events=len(lines), events_sha256=record.digest(body))
    return evidence.canonical(header) + b"\n" + body


def split(data):
    head, body = data.split(b"\n", 1)
    return json.loads(head), body[:-1].split(b"\n")


def auxv_event(g, name="do_syscall_64", role="main"):
    """The PR_GET_AUXV entry of `role`, or its return."""
    calls = [i for i, e in enumerate(g.events) if e.name == "do_syscall_64" and
             e.memory[frame(e.tid) + g.m["offsets"]["pt_regs"]["di"]] == word(verifier.PR_GET_AUXV)
             and e.regs["si"] == 157]
    at = calls[("main", "b1", "actor").index(role)]
    return g.events[at + (name == "syscall_exit")]


class Auxv(unittest.TestCase):
    """prctl(PR_GET_AUXV): the one reviewed startup read of main, B1 and the actor."""
    refused = Policy.refused
    ROLES = ("main", "b1", "actor")

    def scenario(self, **kwargs):
        return Guest().scenario(auxv=self.ROLES, **kwargs)

    def test_reviewed_callers(self):
        for result in (1, 416, 512):
            with self.subTest(result=result):
                g = self.scenario()
                for role in self.ROLES:
                    e = auxv_event(g, "syscall_exit", role)
                    e.memory[frame(e.tid) + g.m["offsets"]["pt_regs"]["ax"]] = word(result)
                h = run(g)
                self.assertEqual(record.encode(h), GOLDEN)
                calls = [(e["tid"], e["role"], e["args"]) for e in entries(h, event="enter", nr=157)
                         if e["args"][0] == verifier.PR_GET_AUXV]
                option = [0x41555856, 512]
                self.assertEqual(calls, [(MAIN, "main", option), (CHILD, "b1", option),
                                         (CHILD, "actor", option)])
                self.assertEqual([e["result"] for e in entries(h, event="return", nr=157)].count(result),
                                 3 + (3 if result == 1 else 0))  # three positive bounding reads
                self.assertNotIn(str(0x7000).encode(), evidence.bundle(h, SHA))

    def test_unreviewed_site(self):
        for role in self.ROLES:
            with self.subTest(role=role):
                g = self.scenario()
                e = auxv_event(g, role=role)
                e.memory[frame(e.tid) + g.m["offsets"]["pt_regs"]["ip"]] = word(BASE + 106)
                self.refused(g, "unreviewed syscall site")
        g = self.scenario()
        del g.m["sites"]["main"]["157"]
        self.refused(g, "unreviewed syscall site")

    def test_other_role_or_phase(self):
        def entry(g, tid, nr, index=0):
            return [e for e in g.events if e.name == "do_syscall_64" and e.tid == tid
                    and e.regs["si"] == nr][index]

        picks = {"main eligible": lambda g: entry(g, MAIN, 317),
                 "main waiting": lambda g: entry(g, MAIN, 435),
                 "main launched": lambda g: entry(g, MAIN, 126, 1),
                 "ordinary bootstrap": lambda g: entry(g, ORD, 125),
                 "ordinary": lambda g: entry(g, ORD, 157), "worker": lambda g: entry(g, WORKER, 157),
                 "b1 root": lambda g: entry(g, CHILD, 157), "b1 nnp": lambda g: entry(g, CHILD, 116),
                 "actor uids": lambda g: entry(g, CHILD, 126, -1),
                 "actor zero": lambda g: entry(g, CHILD, 322, -1)}
        for case, pick in picks.items():
            with self.subTest(case=case):
                g = Guest().scenario(worker=True, prctls=((ORD, 15, 0x7000), (WORKER, 15, 0x7000)))
                for role in g.m["sites"]:
                    g.m["sites"][role]["157"] = [104]
                change_call(g, pick(g), 157, verifier.PR_GET_AUXV, 0x7000, 512, 0, 0)
                self.refused(g, "PR_GET_AUXV")

    def test_size_and_trailing_arguments(self):
        for role in self.ROLES:
            for args in ((0, 0, 0), (511, 0, 0), (513, 0, 0), (1024, 0, 0), (512 + (1 << 32), 0, 0),
                         (512, 1, 0), (512, 0, 1), (512, 0x7000, 0x7000)):
                with self.subTest(role=role, args=args):
                    g = self.scenario()
                    change_call(g, auxv_event(g, role=role), 157, verifier.PR_GET_AUXV, 0x7000, *args)
                    self.refused(g, "PR_GET_AUXV")

    def test_result(self):
        for role in self.ROLES:
            for result in (0, -22, -1, 513, 1 << 32, 1 << 63):
                with self.subTest(role=role, result=result):
                    g = self.scenario()
                    e = auxv_event(g, "syscall_exit", role)
                    e.memory[frame(e.tid) + g.m["offsets"]["pt_regs"]["ax"]] = word(result & (1 << 64) - 1)
                    self.refused(g, "syscall result")

    def test_changed_credentials_filter_or_kernel_event(self):
        for role in self.ROLES:
            for key, value in (("cap_effective", 0x80), ("cap_inheritable", 1), ("securebits", 1)):
                with self.subTest(role=role, key=key):
                    g = self.scenario()
                    e = auxv_event(g, "syscall_exit", role)
                    slot = task(e.tid) + g.m["offsets"]["task_struct"]["cred"]
                    cred = int.from_bytes(e.memory[slot], "little")
                    e.memory[cred + g.m["offsets"]["cred"][key]] = word(value, symbols.LAYOUT["cred"][key])
                    self.refused(g, "post-state")
            for mode, address in ((0, 0), (2, K + 3)):
                with self.subTest(role=role, filter=mode):
                    g = self.scenario()
                    e = auxv_event(g, "syscall_exit", role)
                    filter_state(g, e, mode, address, e.tid)
                    self.refused(g, "filter changed")
            with self.subTest(role=role, commit=True):
                g = self.scenario()
                e = auxv_event(g, "syscall_exit", role)
                commit = event(g, "commit_creds", 1)
                slot = task(e.tid) + g.m["offsets"]["task_struct"]["cred"]
                regs = dict(commit.regs, di=int.from_bytes(e.memory[slot], "little"))
                g.events.insert(g.events.index(e), type(e)("commit_creds", e.tid, regs, e.memory.copy()))
                self.refused(g, "missing or unexpected kernel event")

    def test_other_unknown_options(self):
        for option in (0x41555855, 0x41555857, 0x41555856 | 1 << 32, 1, 3, 28, 53, 0x59616d61):
            with self.subTest(option=hex(option)):
                g = self.scenario()
                change_call(g, auxv_event(g), 157, option, 0x7000, 512, 0, 0)
                self.refused(g, "forbidden prctl")


class ExecPath(unittest.TestCase):
    """The empty execveat path is judged on the kernel's own copy at `do_execveat_common`."""
    refused = Policy.refused

    def test_unmapped_user_path_at_entry(self):
        for index in (0, 1):  # B1, then the actor
            with self.subTest(index=index):
                g = Guest().scenario()
                del syscall(g, 322, index).memory[0x2000]
                self.assertEqual(record.encode(run(g)), GOLDEN)

    def test_nonempty_kernel_filename(self):
        for index in (1, 2):
            with self.subTest(index=index):
                g = Guest().scenario()
                event(g, "do_execveat_common", index).memory[K + 0x3500] = b"/"
                self.refused(g, "exec filename")

    def test_missing_kernel_filename_event(self):
        for index in (1, 2):
            with self.subTest(index=index):
                g = Guest().scenario()
                g.events.remove(event(g, "do_execveat_common", index))
                self.refused(g, "unexpected kernel event")  # the bprm step cannot come first
                # An exec that reaches no kernel step at all refuses at its return.
                g = Guest().scenario()
                start = g.events.index(event(g, "do_execveat_common", index))
                end = next(i for i in range(start, len(g.events)) if g.events[i].name == "syscall_exit")
                self.assertEqual([e.name for e in g.events[start:end]],
                                 ["do_execveat_common", "cap_bprm_creds_from_file", "commit_creds"])
                del g.events[start:end]
                self.refused(g, "incomplete evidence")

    def test_unreadable_kernel_filename(self):
        for index in (1, 2):
            for address in (K + 0x3000, K + 0x3500):
                with self.subTest(index=index, address=hex(address)):
                    g = Guest().scenario()
                    del event(g, "do_execveat_common", index).memory[address]
                    self.refused(g, "unreadable")

    def test_held_descriptor_checks_remain(self):
        for args in ((2, 0x2000, 0x5000, 0, 4096), (1 << 31, 0x2000, 0x5000, 0, 4096),
                     (9, 0x2000, 0x5000, 0, 0), (9, 0x2000, 0x5000, 0, 0x1100)):
            with self.subTest(args=args):
                g = Guest().scenario()
                change_call(g, syscall(g, 322), 322, *args)
                self.refused(g, "held-fd")
        g = Guest().scenario()
        event(g, "do_execveat_common", 1).regs["di"] = 10  # not the entered descriptor
        self.refused(g, "exec filename")


class Evidence(unittest.TestCase):
    """X09: bounded, sanitized ordered history; observation separate from publication."""
    refused = Policy.refused

    def observed(self, **kwargs):
        h = run(Guest().scenario(**kwargs))
        return h, evidence.bundle(h, SHA)

    def test_bundle_keeps_ordered_sanitized_complete_history(self):
        h, data = self.observed(worker=2, retire=(WORKER,), xattr=((ORD, 188), (WORKER2, 190)))
        header, lines = split(data)
        self.assertEqual((header["complete"], header["events"], header["manifest_sha256"]),
                         (True, len(h.events), SHA))
        self.assertEqual(header["record"].encode(), GOLDEN)
        self.assertEqual(lines, h.events)
        events = [json.loads(line) for line in lines]
        self.assertEqual([e["seq"] for e in events], list(range(len(events))))
        self.assertEqual((events[0]["event"], events[0]["tid"]), ("service", MAIN))
        self.assertEqual([e["label"] for e in events if e["event"] == "marker"],
                         ["handoff", "closed", "registered", "p3"])
        self.assertEqual(events[-1], dict(seq=len(events) - 1, tid=ORD, role="ordinary", event="marker",
                                          label="p3", actor=CHILD))
        # Per task, every entered syscall returns (or exits) before the next one.
        for tid in (MAIN, ORD, CHILD, WORKER, WORKER2):
            open_call = None
            for e in events:
                if e["tid"] != tid or e["event"] not in ("service", "enter", "return", "exit"):
                    continue
                if e["event"] in ("service", "enter"):
                    self.assertIsNone(open_call)
                    open_call = e["nr"]
                else:
                    self.assertEqual(e.get("nr", 60), open_call)
                    open_call = None
            self.assertIsNone(open_call, tid)
        # No pointer, address or buffer byte: capability and exec calls keep no arguments.
        for e in events:
            for value in e.values():
                for v in value if type(value) is list else [value]:
                    self.assertTrue(type(v) is str or -4096 < v < 1 << 40, e)
        self.assertFalse([e for e in events if e.get("nr") in (125, 126, 188, 190) and "args" in e])
        commit = entries(h, event="kernel", step="commit", tid=CHILD)[-1]
        self.assertEqual(commit["cred"][:2], [1000, 1001])
        self.assertEqual(evidence.verify(data, approval(data), SHA), GOLDEN)

    def test_event_bound_refuses_instead_of_dropping(self):
        g = Guest().scenario()
        total = len(run(g).events)
        with patch.object(verifier, "EVENT_LIMIT", total):
            self.assertEqual(len(run(Guest().scenario()).events), total)
        with patch.object(verifier, "EVENT_LIMIT", total - 1):
            self.refused(Guest().scenario(), "event history bound")
        with patch.object(verifier, "LINE_LIMIT", 40):
            self.refused(Guest().scenario(), "event line bound")

    def test_observation_writes_only_the_private_bundle(self):
        g = Guest().scenario()
        with tempfile.TemporaryDirectory() as tmp, patch.object(trace_guest.sys, "platform", "linux"), \
                patch.object(symbols, "load", side_effect=lambda _: symbols.validate(g.m)), \
                patch.object(trace_guest, "connect"), patch.object(trace_guest, "RSP", return_value=Replay(g)), \
                redirect_stderr(StringIO()) as err, redirect_stdout(StringIO()) as out:
            path = Path(tmp).resolve()
            args = ["--output", str(path), "--manifest-sha256", SHA]
            for name in ("manifest", "vmlinux", "arxd", "arxcovo-b1", "socket"):
                args += ["--" + name, "fixture"]
            code = trace_guest.main(args)
            if os.name == "posix":
                self.assertEqual(code, 0, err.getvalue())
                bundle = path / evidence.NAME
                self.assertEqual(list(path.iterdir()), [bundle])
                self.assertEqual(bundle.stat().st_mode & 0o777, 0o600)
                self.assertEqual(json.loads(out.getvalue()),
                                 dict(status="observed", bundle_sha256=record.digest(bundle.read_bytes())))
                self.assertFalse((path / record.NAME).exists())
            else:
                self.assertEqual(code, 1)
                self.assertEqual(list(path.iterdir()), [])

    def test_publication_checks_approval_completeness_and_provenance(self):
        _, data = self.observed(worker=True)
        header, lines = split(data)
        cases = [
            (data, approval(data, bundle_sha256="cd" * 32), SHA, "approval does not name this bundle"),
            (data, approval(data, decision="rejected"), SHA, "reviewer approval"),
            (data, approval(data, manifest_sha256="cd" * 32), SHA, "approval does not name this bundle"),
            (data, approval(data), "cd" * 32, "approval does not name this bundle"),
            (data, approval(data, events=1), SHA, "event count"),
            (data, approval(data, extra=1), SHA, "manifest field"),
            (data, b"not json", SHA, "approval encoding"),
        ]
        tampered = data.replace(b'"event":"birth"', b'"event":"birtx"', 1)
        cases.append((tampered, approval(tampered), SHA, "event history digest"))
        truncated = data[:-1]
        cases.append((truncated, approval(truncated), SHA, "event history digest"))
        for mutate, reason in (
                (lambda h, ls: (h, ls[:-1]), "incomplete event history"),
                (lambda h, ls: (h, ls[:5] + ls[6:]), "event sequence"),
                (lambda h, ls: (h, ls + [ls[-1]]), "event sequence"),
                (lambda h, ls: (h, [ls[0].replace(b'"event"', b'"path":"etc","event"')] + ls[1:]),
                 "event sequence"),
                (lambda h, ls: (dict(h, complete=False), ls), "bundle provenance"),
                (lambda h, ls: (dict(h, event_limit=1), ls), "bundle provenance"),
                (lambda h, ls: (dict(h, scope="replay"), ls), "bundle provenance"),
                (lambda h, ls: (dict(h, manifest_sha256="cd" * 32), ls), "bundle manifest"),
                (lambda h, ls: (dict(h, record=h["record"].replace("7}", "8}")), ls), "bundle record"),
                (lambda h, ls: (dict(h, pins=dict(h["pins"], policy_generation=8)), ls), "bundle record"),
                (lambda h, ls: (dict(h, pins=dict(h["pins"], workload_policy="c4" * 32)), ls), "bundle record")):
            rebuilt = rebuild(*mutate(dict(header), list(lines)))
            if "manifest" in reason:
                cases.append((rebuilt, approval(rebuilt), SHA, reason))
            else:
                cases.append((rebuilt, approval(rebuilt, events=rebuilt.count(b"\n") - 1), SHA, reason))
        for bundle, reviewed, pin, reason in cases:
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(Refused, reason):
                    evidence.verify(bundle, reviewed, pin)
        with patch.object(verifier, "EVENT_LIMIT", 1):
            with self.assertRaisesRegex(Refused, "bundle size"):
                evidence.verify(data, approval(data), SHA)

    def test_cli_modes_are_exclusive(self):
        for extra in (["--socket", "s"], ["--manifest", "m"], ["--dry-run"], []):
            with self.subTest(extra=extra), redirect_stderr(StringIO()) as err, redirect_stdout(StringIO()):
                args = ["--publish", "--output", "/o", "--manifest-sha256", SHA, *extra]
                if extra:
                    args += ["--approval", "/a", "--approval-sha256", SHA]
                self.assertEqual(trace_guest.main(args), 1)
                self.assertIn("conflicting", json.loads(err.getvalue())["reason"])
        with redirect_stderr(StringIO()) as err, redirect_stdout(StringIO()):
            args = ["--output", "/o", "--socket", "/s", "--manifest-sha256", SHA, "--approval", "/a"]
            for name in ("manifest", "vmlinux", "arxd", "arxcovo-b1"):
                args += ["--" + name, "/x"]
            self.assertEqual(trace_guest.main(args), 1)
            self.assertIn("conflicting", json.loads(err.getvalue())["reason"])
        inputs = ["--manifest-sha256", SHA]
        for name in ("manifest", "vmlinux", "arxd", "arxcovo-b1"):
            inputs += ["--" + name, "/x"]
        plugin = ["--plugin", "/p", "--plugin-pins", "/j", "--plugin-pins-sha256", SHA, "--qemu", "/q"]
        guest = ["--", "-kernel", "/k"]
        for args in (["--output", "/o", *plugin], ["--output", "/o", *plugin[2:], *guest],
                     ["--output", "/o", "--socket", "/s", *plugin, *guest],
                     ["--output", "/o", "--socket", "/s", *guest], [*plugin, *guest],
                     ["--dry-run", *plugin, *guest], ["--output", "/o"]):
            with self.subTest(args=args), redirect_stderr(StringIO()) as err, redirect_stdout(StringIO()):
                self.assertEqual(trace_guest.main([*inputs, *args]), 1)
                self.assertIn("conflicting", json.loads(err.getvalue())["reason"])
        # No option names a recorded stream.
        with redirect_stderr(StringIO()) as err, redirect_stdout(StringIO()):
            self.assertEqual(trace_guest.main([*inputs, "--output", "/o", "--stream", "/s"]), 1)
            self.assertIn("invalid arguments", json.loads(err.getvalue())["reason"])

    @unittest.skipUnless(os.name == "posix" and trace_guest.sys.platform == "linux", "Linux publication")
    def test_reviewed_publication_from_the_private_bundle(self):
        _, data = self.observed()
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as review:
            path, review = Path(tmp).resolve(), Path(review).resolve()
            evidence.write(path, data)
            reviewed = approval(data)
            fd = os.open(review / "approval", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as out:
                out.write(reviewed)
            args = ["--publish", "--output", str(path), "--manifest-sha256", SHA,
                    "--approval", str(review / "approval")]
            with redirect_stderr(StringIO()) as err, redirect_stdout(StringIO()) as out:
                self.assertEqual(trace_guest.main([*args, "--approval-sha256", "cd" * 32]), 1)
                self.assertFalse((path / record.NAME).exists())
                self.assertEqual(trace_guest.main([*args, "--approval-sha256", record.digest(reviewed)]), 0,
                                 err.getvalue())
                self.assertEqual(json.loads(out.getvalue().splitlines()[-1]), dict(status="published"))
                self.assertEqual((path / record.NAME).read_bytes(), GOLDEN)
                self.assertEqual((path / record.NAME).stat().st_mode & 0o777, 0o400)
                self.assertEqual((path / evidence.NAME).read_bytes(), data)
                self.assertEqual(trace_guest.main([*args, "--approval-sha256", record.digest(reviewed)]), 1)
            (path / record.NAME).unlink()
            # B6: anything but exactly 0600 (group/world bits, owner execute, special bits)
            # or a second link refuses, and the record stays absent.
            exercised = set()
            for mode in (0o640, 0o604, 0o620, 0o700, 0o4600, 0o2600, 0o1600, 0o400):
                (review / "approval").chmod(mode)
                if stat.S_IMODE((review / "approval").stat().st_mode) != mode:
                    continue  # a filesystem that drops a special bit leaves nothing to test
                exercised.add(mode)
                with redirect_stderr(StringIO()) as err, redirect_stdout(StringIO()):
                    self.assertEqual(trace_guest.main([*args, "--approval-sha256", record.digest(reviewed)]), 1)
                self.assertIn("input privacy", json.loads(err.getvalue())["reason"])
                self.assertFalse((path / record.NAME).exists())
            self.assertLessEqual({0o640, 0o604, 0o620, 0o700, 0o4600, 0o400}, exercised)
            (review / "approval").chmod(0o600)
            os.link(review / "approval", review / "second")
            with redirect_stderr(StringIO()) as err, redirect_stdout(StringIO()):
                self.assertEqual(trace_guest.main([*args, "--approval-sha256", record.digest(reviewed)]), 1)
            self.assertIn("input privacy", json.loads(err.getvalue())["reason"])
            self.assertFalse((path / record.NAME).exists())
            (review / "second").unlink()
            (path / evidence.NAME).chmod(0o640)
            with self.assertRaisesRegex(Refused, "bundle privacy"):
                evidence.publish(path, reviewed, SHA)
            self.assertFalse((path / record.NAME).exists())


class Manifest(unittest.TestCase):
    def test_required_pre_exec_capability_pair(self):
        for field in ("entry_effective", "entry_permitted"):
            for value in (None, False, -1, 1 << 41):
                m = manifest()
                if value is None:
                    del m[field]
                else:
                    m[field] = value
                with self.assertRaises(Refused):
                    symbols.validate(m)
        for effective, permitted in ((0x1c3, 0x1c1), (0xc1, 0xc1)):
            m = manifest()
            m.update(entry_effective=effective, entry_permitted=permitted)
            with self.assertRaisesRegex(Refused, "pre-exec capability pair"):
                symbols.validate(m)

    def test_required_layout(self):
        for kind, fields in symbols.LAYOUT.items():
            for key in fields:
                m = manifest()
                del m["offsets"][kind][key]
                with self.assertRaises(Refused):
                    symbols.validate(m)
        for key in manifest()["symbols"]:
            m = manifest()
            del m["symbols"][key]
            with self.assertRaises(Refused):
                symbols.validate(m)

    def test_bad_pins_and_provenance(self):
        for field, value in (("provenance", "ci_fixture"), ("build_id", "0"*40),
                             ("vmlinux", "AA"*32), ("worker_births", [False]),
                             ("worker_births", dict(min=2, max=1)), ("worker_births", dict(max=1)),
                             ("worker_births", dict(min=0, max=257)), ("workers", []),
                             ("entry_dumpable", True), ("suid_dumpable", 3)):
            m = manifest()
            m[field] = value
            with self.assertRaises(Refused):
                symbols.validate(m)
        for key in (*record.FIELDS, "policy_generation"):
            m = manifest()
            m["pins"][key] = 0 if key == "policy_generation" else "00"*32
            with self.assertRaises(Refused):
                symbols.validate(m)
        for key in ("launch_closure", "environment"):
            m = manifest()
            m["pins"][key] = "aa"*32
            with self.assertRaises(Refused):
                symbols.validate(m)
        with self.assertRaises(Refused):
            json.loads('{"a":1,"a":2}', object_pairs_hook=symbols.unique)


def elf(kind, second):
    data = bytearray(4096)
    struct.pack_into("<16sHHIQQQIHHHHHH", data, 0, b"\x7fELF\x02\x01\x01",
                     kind, 62, 1, 0, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    base = K if kind == 2 else 0
    struct.pack_into("<II6Q", data, 64, 1, 5, 0, base, 0, len(data), len(data), 4096)
    note = manifest()["symbols"]["build_id"]-K-16
    struct.pack_into("<II6Q", data, 120, second, 4, note, base+note, 0, 36, 36, 4)
    struct.pack_into("<III4s20s", data, note, 4, 20, 3, b"GNU\0", b"\x01"*20)
    return data


class KernelHookELF(unittest.TestCase):
    DATA_OFFSET = 4096
    INIT_OFFSET = DATA_OFFSET + 256
    INIT_SIZE = 64
    NAMES_OFFSET = 8192
    SECTION_TABLE = NAMES_OFFSET + 64
    NAMES = b"\0.init.text\0.init.data\0.init.text.extra\0.shstrtab\0"

    def setUp(self):
        self.m = manifest()
        self.m["symbols"]["start_kernel"] = K + self.INIT_OFFSET
        self.data = elf(2, 4)
        self.data.extend(bytes(self.SECTION_TABLE + 3 * 64 - len(self.data)))
        struct.pack_into("<Q", self.data, 40, self.SECTION_TABLE)
        struct.pack_into("<4H", self.data, 56, 3, 64, 3, 2)
        self.set_data_segment(4096)
        self.data[self.NAMES_OFFSET:self.NAMES_OFFSET + len(self.NAMES)] = self.NAMES
        self.set_init_section()
        struct.pack_into("<IIQQQQIIQQ", self.data, self.SECTION_TABLE + 2 * 64,
                         self.NAMES.index(b".shstrtab"), 3, 0, 0, self.NAMES_OFFSET,
                         len(self.NAMES), 0, 0, 1, 0)

    def set_data_segment(self, file_size, address=K + DATA_OFFSET):
        struct.pack_into("<II6Q", self.data, 64 + 2 * 56, 1, 6, self.DATA_OFFSET,
                         address, 0, file_size, 4096, 4096)

    def set_init_section(self, name=1, kind=1, flags=0x6, address=K + INIT_OFFSET,
                         offset=INIT_OFFSET, size=INIT_SIZE):
        struct.pack_into("<IIQQQQIIQQ", self.data, self.SECTION_TABLE + 64,
                         name, kind, flags, address, offset, size, 0, 0, 16, 0)

    def inspect_kernel(self):
        with tempfile.TemporaryFile() as stream:
            stream.write(self.data)
            stream.seek(0)
            symbols.inspect_elf(stream, self.m, "vmlinux")

    def test_linux_618_start_kernel_in_rw_load(self):
        for offset in (0, self.INIT_SIZE - 1):
            with self.subTest(offset=offset):
                self.m["symbols"]["start_kernel"] = K + self.INIT_OFFSET + offset
                self.inspect_kernel()

    def test_runtime_hooks_still_require_executable_load(self):
        for hook in symbols.HOOKS:
            if hook != "start_kernel":
                with self.subTest(hook=hook), patch.dict(self.m["symbols"], {hook: K + self.INIT_OFFSET + 1}):
                    with self.assertRaisesRegex(Refused, "hook address"):
                        self.inspect_kernel()

    def test_start_kernel_requires_qualifying_init_section(self):
        for section_fields in ({"name": self.NAMES.index(b".init.data")},
                               {"name": self.NAMES.index(b".init.text.extra")}, {"flags": 0x2},
                               {"flags": 0x4}, {"kind": 8}, {"size": 0},
                               {"offset": len(self.data) - self.INIT_SIZE + 1}):
            with self.subTest(section_fields=section_fields):
                self.set_init_section(**section_fields)
                with self.assertRaisesRegex(Refused, "hook address"):
                    self.inspect_kernel()

    def test_init_section_outside_every_load_segment(self):
        outside = K + self.NAMES_OFFSET
        self.m["symbols"]["start_kernel"] = outside
        self.set_init_section(address=outside)
        with self.assertRaisesRegex(Refused, "hook address"):
            self.inspect_kernel()

    def test_init_section_accepts_matching_file_and_virtual_displacements(self):
        load_address = K + self.NAMES_OFFSET
        init_address = load_address + self.INIT_OFFSET - self.DATA_OFFSET
        self.set_data_segment(4096, address=load_address)
        self.set_init_section(address=init_address)
        self.m["symbols"]["start_kernel"] = init_address
        self.inspect_kernel()

    def test_init_section_rejects_wrong_file_mapping(self):
        for offset in (0, self.INIT_OFFSET + 1):
            with self.subTest(offset=offset):
                self.set_init_section(offset=offset)
                with self.assertRaisesRegex(Refused, "hook address"):
                    self.inspect_kernel()

    def test_init_section_starts_below_its_load_segment(self):
        self.set_init_section(address=K + self.DATA_OFFSET - 1, offset=self.DATA_OFFSET - 1)
        self.m["symbols"]["start_kernel"] = K + self.DATA_OFFSET
        with self.assertRaisesRegex(Refused, "hook address"):
            self.inspect_kernel()

    def test_init_section_partly_in_zero_filled_segment_tail(self):
        self.set_data_segment(self.INIT_OFFSET - self.DATA_OFFSET + self.INIT_SIZE - 1)
        with self.assertRaisesRegex(Refused, "hook address"):
            self.inspect_kernel()

    def test_start_kernel_just_outside_init_section(self):
        for offset in (-1, self.INIT_SIZE):
            with self.subTest(offset=offset):
                self.m["symbols"]["start_kernel"] = K + self.INIT_OFFSET + offset
                with self.assertRaisesRegex(Refused, "hook address"):
                    self.inspect_kernel()

    def test_start_kernel_outside_executable_load_with_no_sections(self):
        struct.pack_into("<Q", self.data, 40, 0)
        struct.pack_into("<3H", self.data, 58, 0, 0, 0)
        with self.assertRaisesRegex(Refused, "hook address"):
            self.inspect_kernel()

    def test_malformed_section_table(self):
        original = self.data[:]
        for field, fmt, offset, value in (("stride", "<H", 58, 63), ("empty", "<H", 60, 0),
                                          ("name index", "<H", 62, 3),
                                          ("missing offset", "<Q", 40, 0),
                                          ("past EOF", "<Q", 40, self.SECTION_TABLE + 1)):
            with self.subTest(field=field):
                self.data[:] = original
                struct.pack_into(fmt, self.data, offset, value)
                with self.assertRaisesRegex(Refused, "ELF section table"):
                    self.inspect_kernel()

    def test_malformed_section_names(self):
        original = self.data[:]
        names_header = self.SECTION_TABLE + 2 * 64
        for field, fmt, offset, value in (("type", "<I", names_header + 4, 1),
                                          ("past EOF", "<Q", names_header + 24, len(self.data)),
                                          ("missing leading NUL", "B", self.NAMES_OFFSET, 65),
                                          ("missing trailing NUL", "B", self.NAMES_OFFSET + len(self.NAMES) - 1, 65),
                                          ("name offset", "<I", self.SECTION_TABLE + 64, len(self.NAMES))):
            with self.subTest(field=field):
                self.data[:] = original
                struct.pack_into(fmt, self.data, offset, value)
                with self.assertRaisesRegex(Refused, "ELF section name"):
                    self.inspect_kernel()

    def test_section_count_limit_with_table_inside_file(self):
        count = 4097
        self.data.extend(bytes((count - 3) * 64))
        struct.pack_into("<H", self.data, 60, count)
        with self.assertRaisesRegex(Refused, "ELF section table"):
            self.inspect_kernel()

    def test_section_names_limit_with_strings_inside_file(self):
        offset = len(self.data)
        length = (1 << 20) + 1
        self.data.extend(self.NAMES + bytes(length - len(self.NAMES)))
        struct.pack_into("<QQ", self.data, self.SECTION_TABLE + 2 * 64 + 24, offset, length)
        with self.assertRaisesRegex(Refused, "ELF section names"):
            self.inspect_kernel()


class Files(unittest.TestCase):
    def test_socket_privacy_and_single_use(self):
        with self.assertRaises(Refused):
            connect(Path("relative/socket"))
        if trace_guest.sys.platform == "linux":
            with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX) as server:
                path = Path(tmp).resolve() / "guest"
                server.bind(str(path))
                server.listen(1)
                path.chmod(0o660)
                with self.assertRaises(Refused):
                    connect(path)
                path.chmod(0o600)
                with connect(path) as client, server.accept()[0] as peer:
                    client.sendall(b"x")
                    self.assertEqual(peer.recv(1), b"x")
                with self.assertRaises(FileExistsError):
                    connect(path)
                alias = path.with_name("alias")
                alias.symlink_to(path)
                with self.assertRaises(Refused):
                    connect(alias)

    def test_reviewed_build_id_and_loader_refusals(self):
        for kind, tag, invalid in ((2, 4, False), (2, 4, True), (3, 3, True), (3, 0, False)):
            with tempfile.TemporaryFile() as stream:
                data = elf(kind, tag)
                if kind == 2 and invalid:
                    data[manifest()["symbols"]["build_id"]-K] ^= 1
                stream.write(data)
                stream.seek(0)
                args = stream, manifest(), "vmlinux" if kind == 2 else "arxd"
                if invalid:
                    with self.assertRaises(Refused):
                        symbols.inspect_elf(*args)
                else:
                    symbols.inspect_elf(*args)

    def test_private_output_or_unsupported_host(self):
        g = Guest().scenario()
        history = trace_guest.Trace(Replay(g), g.m).run()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp).resolve()
            if os.name == "posix":
                record.publish(path, record.encode(history))
                self.assertEqual((path/record.NAME).read_bytes(), GOLDEN)
                self.assertEqual((path/record.NAME).stat().st_mode & 0o777, 0o400)
                with self.assertRaises(FileExistsError):
                    record.publish(path, record.encode(history))
                self.assertEqual(list(path.iterdir()), [path/record.NAME])
                (path/record.NAME).unlink()
                with patch.object(os, "fsync", side_effect=OSError):
                    with self.assertRaises(OSError):
                        record.publish(path, record.encode(history))
            else:
                with self.assertRaises(Refused):
                    record.publish(path, record.encode(history))
            history.p3 = False
            with self.assertRaises(Refused):
                record.publish(path, record.encode(history))
            self.assertEqual(list(path.iterdir()), [])

    def test_manifest_pin_and_dry_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp).resolve()
            m = manifest()
            args = ["--dry-run"]
            for key, data in (("vmlinux", elf(2, 4)), ("arxd", elf(3, 0)),
                              ("arxcovo_b1", elf(3, 0) + b"x")):
                (path/key).write_bytes(data)
                args.extend(["--" + key.replace("_", "-"), str(path/key)])
                if key == "vmlinux":
                    m[key] = record.digest(data)
                else:
                    m["files"][key]["size"] = len(data)
                    m["pins"][key] = record.digest(data)
            pins = m["pins"]
            pins["launch_closure"] = record.closure(pins["arxcovo_b1"], pins["arxd"])
            raw = json.dumps(m).encode()
            (path/"manifest").write_bytes(raw)
            args.extend(["--manifest", str(path/"manifest"), "--manifest-sha256", record.digest(raw)])
            with redirect_stderr(StringIO()) as err, redirect_stdout(StringIO()) as out:
                if trace_guest.sys.platform == "linux":
                    self.assertEqual(trace_guest.main(args), 0, err.getvalue())
                    self.assertEqual(json.loads(out.getvalue())["status"], "inputs_checked")
                    (path/"manifest").write_bytes(raw + b" ")
                self.assertEqual(trace_guest.main(args), 1)
                self.assertEqual(json.loads(err.getvalue())["status"], "refused")
                self.assertFalse((path/record.NAME).exists())
