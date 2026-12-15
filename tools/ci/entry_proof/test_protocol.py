"""QEMU argv and the raw-port exchange, offline. Never launches QEMU."""

from pathlib import Path
import socket
import sys
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pinned  # noqa: E402
import protocol  # noqa: E402

boots = pinned.boots


def inputs():
    blobs = [boots.Blob(fd, 4096, bytes([fd]) * 32) for fd in (11, 12, 13, 14, 15)]
    return protocol.Inputs(*blobs, Path("/run/rt"), lambda root, deadline: None)


class Argv(unittest.TestCase):
    def setUp(self):
        self.inputs = inputs()
        self.argv, self.fds = protocol.command(self.inputs, self.inputs.control, 9)
        self.text = [str(a) for a in self.argv]

    def value(self, flag):
        return [self.text[i + 1] for i, a in enumerate(self.text) if a == flag]

    def test_tcg_only_no_network_or_kvm(self):
        self.assertEqual(self.value("-accel"), ["tcg,thread=single"])
        self.assertEqual(protocol.ACCEL, "tcg,thread=single")
        for forbidden in ("-enable-kvm", "-net", "-netdev", "-virtfs", "-fsdev", "-snapshot"):
            self.assertNotIn(forbidden, self.text)
        self.assertEqual(self.value("-nic"), ["none"])
        self.assertFalse(any("kvm" in a for a in self.text))
        self.assertEqual(self.value("-machine"), ["pc"])
        self.assertIn("-nodefaults", self.text)
        self.assertIn("-no-user-config", self.text)

    def test_virtio_serial_controller_precedes_the_named_port(self):
        devices = self.value("-device")
        self.assertEqual(devices[:2], ["virtio-serial-pci,addr=0x4",
                                       "virtserialport,chardev=proof,name=org.arxcovo.entry_proof,nr=1"])
        self.assertLess(self.text.index("virtio-serial-pci,addr=0x4"),
                        self.text.index("virtserialport,chardev=proof,name=org.arxcovo.entry_proof,nr=1"))
        self.assertEqual(self.value("-chardev"), ["socket,id=proof,fd=9,server=off"])
        # Both disks sit in later PCI slots, so the port is /dev/vport0p1.
        self.assertEqual(devices[2:], ["virtio-blk-pci,drive=d1,addr=0x5", "virtio-blk-pci,drive=d2,addr=0x6"])

    def test_read_only_sealed_disks_and_boot_files(self):
        self.assertEqual(self.value("-drive"), [
            "if=none,id=d1,file=/dev/fdset/1,format=raw,readonly=on",
            "if=none,id=d2,file=/dev/fdset/2,format=raw,readonly=on"])
        self.assertEqual(self.value("-add-fd"), ["fd=13,set=1", "fd=14,set=2"])
        self.assertEqual(self.value("-kernel"), ["/proc/self/fd/11"])
        self.assertEqual(self.value("-initrd"), ["/proc/self/fd/12"])
        self.assertEqual(self.fds, (11, 12, 13, 14, 9))

    def test_kernel_command_line_has_no_locale_or_setenv(self):
        append, = self.value("-append")
        self.assertEqual(append, protocol.APPEND)
        for forbidden in ("LANG", "LC_", "setenv", "init=", "rw", "systemd.unit", "debug"):
            self.assertNotIn(forbidden, append.split("systemd.log_level=")[0].replace("loglevel", ""))
        self.assertIn("ro root=/dev/vda", append)

    def test_budget_and_accelerator_are_the_frozen_proof_2_values(self):
        self.assertEqual(protocol.BUDGET_NS, 780_000_000_000)
        self.assertEqual(protocol.REAP_NS, boots.REAP_NS)
        self.assertIs(protocol.BUDGET_NS, boots.BUDGET_NS)


class Guest(threading.Thread):
    """Play the driver side over a socket pair."""

    def __init__(self, sock, *, echo=lambda n: n, size=None, summary=b"{}", done=protocol.DONE,
                 trailing=b"", ready=protocol.READY, stop_after=None):
        super().__init__(daemon=True)
        self.sock, self.echo, self.size, self.summary = sock, echo, size, summary
        self.done, self.trailing, self.ready, self.stop_after = done, trailing, ready, stop_after
        self.ack = None

    def run(self):
        with self.sock:
            try:
                self.sock.sendall(self.ready)
                nonce = self._exact(protocol.NONCE)
                if self.stop_after == "nonce":
                    return
                size = len(self.summary) if self.size is None else self.size
                frame = self.echo(nonce) + size.to_bytes(4, "big") + self.summary + self.done
                if self.stop_after == "summary":
                    self.sock.sendall(frame[:-len(self.done) - 3])
                    return
                self.sock.sendall(frame)
                self.ack = self._exact(len(protocol.ACK))
                self.sock.sendall(self.trailing)
            except OSError:
                pass

    def _exact(self, count):
        data = b""
        while len(data) < count:
            chunk = self.sock.recv(count - len(data))
            if not chunk:
                break
            data += chunk
        return data


class Exchange(unittest.TestCase):
    def run_exchange(self, **guest):
        host, other = socket.socketpair()
        peer = Guest(other, **guest)
        peer.start()
        try:
            with host:
                host.setblocking(False)
                transport = boots._Transport(time.monotonic_ns() + 10_000_000_000)
                return protocol.exchange(host, transport), peer
        finally:
            peer.join(5)  # Closing the host end releases a blocked guest.

    def refuse(self, label, **guest):
        with self.assertRaises((protocol.ProofError, boots.BootError)) as caught:
            self.run_exchange(**guest)
        self.assertEqual(caught.exception.args[0], label)

    def test_clean_exchange_returns_the_nonce_and_raw_summary(self):
        (nonce, raw), peer = self.run_exchange(summary=b'{"a":1}')
        self.assertEqual(len(nonce), 32)
        self.assertEqual(raw, b'{"a":1}')
        self.assertEqual(peer.ack, protocol.ACK)

    def test_tampered_nonce(self):
        self.refuse("challenge", echo=lambda n: bytes(b ^ 1 for b in n))

    def test_wrong_ready(self):
        self.refuse("ready", ready=b"ARXNSS1 READY\n\x00\x00")

    def test_truncated_after_ready_and_inside_summary(self):
        self.refuse("truncated", stop_after="nonce")
        self.refuse("truncated", stop_after="summary")

    def test_size_bounds(self):
        self.refuse("summary size", size=0, summary=b"")
        self.refuse("summary size", size=protocol.MAX_SUMMARY + 1)

    def test_missing_done(self):
        self.refuse("done", done=b"ARXENTRY1 DONX\n")

    def test_trailing_data_after_ack(self):
        self.refuse("trailing data", trailing=b"x")

    def test_failure_labels_are_fixed(self):
        # A hostile guest string never reaches the label, only fixed names.
        self.refuse("done", done=b"PASS!!!!!!!!!!!", summary=b"FAIL injected")


class Run(unittest.TestCase):
    def test_one_deadline_two_checked_launches_only_vdb_changes(self):
        pair = inputs()
        start = time.monotonic_ns()
        end = start + protocol.BUDGET_NS
        events = []
        def boot(staged, accounts, deadline, transport):
            self.assertIs(staged, pair)
            self.assertEqual((end, end-boots.REAP_NS), (deadline, transport.stop))
            events.append(("boot", accounts.fd))
            return accounts.sha256, b"{}"
        def verify(blob, deadline, disk):
            self.assertEqual(deadline, end-boots.REAP_NS)
            events.append((disk, blob.fd))
        token = protocol._active.set((pair, start, end))
        try:
            with patch.object(boots, "_host"), patch.object(boots, "_runtime"), \
                    patch.object(boots, "_verify", side_effect=verify), patch.object(protocol, "_boot", boot):
                results = protocol.run(pair, started_ns=start, deadline_ns=end)
                self.assertEqual(list(results), ["A", "B"])
        finally:
            protocol._active.reset(token)
        checks = [(False, 11), (False, 12), (True, 13), (True, 14), (True, 15)]
        self.assertEqual(events, checks + [("boot", 14)] + checks + [("boot", 15)])
        a, b = (protocol.command(pair, accounts, 8)[0] for accounts in (pair.control, pair.changed))
        self.assertEqual([(x, y) for x, y in zip(a, b) if x != y], [("fd=14,set=2", "fd=15,set=2")])

    def test_unstaged_inputs_refuse_before_any_launch(self):
        start = time.monotonic_ns()
        with self.assertRaises(protocol.ProofError) as caught:
            protocol.run(inputs(), started_ns=start, deadline_ns=start + protocol.BUDGET_NS + 1)
        self.assertTrue(caught.exception.label.startswith("boot A budget"))
        if sys.platform != "linux":
            with self.assertRaises(protocol.ProofError) as caught:
                protocol.run(inputs(), started_ns=start, deadline_ns=start + 60_000_000_000)
            self.assertTrue(caught.exception.label.startswith("boot A platform"))

    def test_console_diagnostics_are_fixed_names(self):
        transport = boots._Transport(time.monotonic_ns() + 1_000_000_000)
        transport.step = "attacker"
        transport.console.events.update({"panic", "evil\n"})
        self.assertEqual(protocol._console(transport), " step=other console=panic")


if __name__ == "__main__":
    unittest.main()
