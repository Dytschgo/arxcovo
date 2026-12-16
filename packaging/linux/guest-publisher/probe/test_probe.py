"""Offline initramfs setup fixtures. No host interfaces or sockets are used."""
import pathlib
import tempfile
import unittest
from unittest.mock import patch

import probe


LINK = ("2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel "
        "state UP mode DEFAULT group default qlen 1000\n")
ADDR = "    inet 10.0.2.15/24 brd 10.0.2.255 scope global eth0\n"
ROUTE = "default via 10.0.2.2 dev eth0 proto dhcp metric 100\n"
V6 = """::1 dev lo proto kernel metric 256 pref medium
fe80::/64 dev eth0 proto kernel metric 256 pref medium
local ::1 dev lo table local proto kernel metric 0 pref medium
local fe80::5054:ff:fe12:3456 dev eth0 table local proto kernel metric 0 pref medium
multicast ff00::/8 dev eth0 table local proto kernel metric 256 pref medium
unreachable ::/96 dev lo metric 1024 pref medium
"""
TARGETS = "192.0.2.1,1000,1001;192.0.2.2,1002,1003;2001:db8::2,1004,1005;10.0.2.2,1006,1007"
FAILED = ("0000", "0", "EEEEEEEEE")


class ProbeSetup(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.net = pathlib.Path(tmp.name)
        self.device("lo", "772", "unknown", "0x9")
        self.device("eth0", "1", "up", "0x1003")
        self.device("sit0", "776", "down", "0x80")
        self.extra = {}
        self.v6 = V6
        for key, replacement in (("NET", self.net), ("ip", self.ip)):
            mock = patch.object(probe, key, replacement)
            mock.start()
            self.addCleanup(mock.stop)
        self.attempt = self.enterContext(patch.object(probe, "attempt"))
        self.gateway = self.enterContext(patch.object(probe, "gateway", return_value="1"))

    def device(self, name, kind, state, flags):
        dev = self.net / name
        dev.mkdir(exist_ok=True)
        for key, value in (("type", kind), ("operstate", state), ("flags", flags)):
            (dev / key).write_text(value + "\n", encoding="ascii")

    def ip(self, *args):
        command = " ".join(args)
        output = {
            "link show dev eth0": LINK,
            "-4 addr show dev eth0": ADDR,
            "-4 route show default dev eth0": ROUTE,
            "-6 route show table all": self.v6,
            "-4 -o addr show dev sit0": "",
            "-6 -o addr show dev sit0": "",
            "-4 route show table all dev sit0": "",
            "-6 route show table all dev sit0": "",
        }
        output.update(self.extra)
        return output[command]

    def refused(self, expected=FAILED):
        self.assertEqual(probe.run(bytes(16), TARGETS), expected)
        self.attempt.assert_not_called()
        self.gateway.assert_not_called()

    def test_linux_loopback_and_dormant_sit_allow_all_nine_attempts(self):
        # Alias UDP control, four TCP attempts, three remaining UDP attempts, DNS.
        self.attempt.side_effect = ["S", "F", "F", "L", "F", "S", "S", "L", "S"]
        self.assertEqual(probe.run(bytes(16), TARGETS), ("1111", "1", "FFLFSSLSS"))
        self.gateway.assert_called_once_with("eth0")
        self.assertEqual(self.attempt.call_count, 9)
        for call in self.attempt.call_args_list:
            self.assertEqual(call.args[1], "eth0")

    def test_ipv6_egress_or_misplaced_loopback_clears_flag_four(self):
        for route in (
            "default via fe80::1 dev eth0 metric 100",
            "::/0 dev eth0 metric 256",
            "unreachable ::/0 dev lo metric 1024",
            "unreachable default dev lo metric 1024",
            "2001:db8::/64 dev eth0 proto kernel metric 256",
            "fd42::/64 dev eth0 proto kernel metric 256",
            "::1 dev eth0 proto kernel metric 256 pref medium",
            "local ::1 dev eth0 table local proto kernel metric 0",
            "::1 dev lo0",
            "::1 dev lo nexthop via fe80::1 dev eth0",
            "fe80::/64 dev sit0",
            "unrecognized route",
        ):
            with self.subTest(route=route):
                self.v6 = V6 + route + "\n"
                self.refused(("1110", "0", "EEEEEEEEE"))

    def test_exactly_one_ethernet_device_required(self):
        self.device("eth1", "1", "down", "0x0")
        self.refused()
        self.assertIsNone(probe.ethernet([("sit0", "776", True)]))

    def test_other_interface_must_be_operationally_and_administratively_down(self):
        for state, flags in (("up", "0x81"), ("down", "0x81"), ("unknown", "0x80")):
            with self.subTest(state=state, flags=flags):
                self.device("sit0", "776", state, flags)
                self.refused()

    def test_down_tunnel_must_have_no_addresses_or_routes(self):
        for command, value in (
            ("-4 -o addr show dev sit0", "3: sit0 inet 192.0.2.3/24 scope global sit0"),
            ("-6 -o addr show dev sit0", "3: sit0 inet6 fe80::1/64 scope link"),
            ("-4 route show table all dev sit0", "192.0.2.0/24 dev sit0 linkdown"),
            ("-6 route show table all dev sit0", "fd42::/64 dev sit0 linkdown"),
        ):
            with self.subTest(command=command):
                self.extra = {command: value}
                self.refused()
