"""Offline service and sealed-root checks. No systemd or guest execution."""

import configparser
import io
from pathlib import Path
import sys
import tarfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import base_stage as base
from guest_units import units
sys.path.pop(0)


SYSTEM = "etc/systemd/system/"
BIN = "usr/libexec/arxcovo/"
ROLES = {"candidate": "candidate", "lookup": "gnu", "observer": "gnu"}
BINARIES = {BIN + name: name.encode() for name in ROLES.values()}
SOCKET = SYSTEM + "arx-candidate.socket"
SERVICES = {role: SYSTEM + f"arx-{role}.service" for role in ROLES}


def parse(data):
    # Case-sensitive, no interpolation, reject duplicate keys (including
    # duplicate ExecStart lines) in these single-command definitions.
    parser = configparser.ConfigParser(interpolation=None, delimiters=("=",))
    parser.optionxform = str
    parser.read_string(data.decode("ascii"))
    return {section: dict(parser[section]) for section in parser.sections()}


class GuestUnits(unittest.TestCase):
    def test_fixed_roles_direct_launch_and_limits(self):
        bundle = units()
        self.assertEqual(set(bundle), {SOCKET, *SERVICES.values()})
        for role, binary in ROLES.items():
            with self.subTest(role=role):
                parsed = parse(bundle[SERVICES[role]])
                self.assertEqual(set(parsed), {"Unit", "Service"})
                unit, service = parsed["Unit"], parsed["Service"]
                self.assertEqual(unit["StartLimitBurst"], "1")
                self.assertEqual(unit["StartLimitIntervalSec"], "infinity")
                self.assertEqual(service["ExecStart"].split(), [
                    "/" + BIN + binary, "--exact",
                    "service::owner_agreement::account_exchange::guest_custody::live::" + role,
                    "--ignored", "--test-threads=1", "--nocapture",
                ])
                for key, value in {
                    "Type": "exec", "Restart": "no", "RuntimeMaxSec": "100s",
                    "TimeoutStopSec": "1s", "NoNewPrivileges": "yes",
                    "CapabilityBoundingSet": "", "AmbientCapabilities": "",
                    "User": "arx-" + role, "Group": "arx-" + role,
                    "RestrictNamespaces": "yes", "RestrictSUIDSGID": "yes",
                    "LimitCORE": "0", "StandardOutput": "null", "StandardError": "null",
                }.items():
                    self.assertEqual(service[key], value, key)
                self.assertEqual({k for k in service if k.startswith("Exec")}, {"ExecStart"})
                self.assertFalse({"Environment", "EnvironmentFile", "PassEnvironment",
                                  "SupplementaryGroups", "SystemCallFilter"} & service.keys())
        bundle[SERVICES["lookup"]] = b"User=root\n"
        self.assertNotEqual(bundle, units())
        self.assertEqual(units(), units())

    def test_only_candidate_has_the_bidirectional_port_and_poweroff(self):
        bundle = units()
        self.assertEqual(parse(bundle[SOCKET]), {"Socket": {
            "ListenSpecial": "/dev/vport0p1", "Writable": "yes",
            "Service": "arx-candidate.service",
        }})
        for role, name in SERVICES.items():
            parsed = parse(bundle[name])
            unit, service = parsed["Unit"], parsed["Service"]
            self.assertNotIn(b"/dev/", bundle[name])
            if role == "candidate":
                self.assertEqual(unit["Requires"], "arx-candidate.socket")
                self.assertEqual(set(unit["After"].split()), {
                    "arx-candidate.socket", "arx-lookup.service", "arx-observer.service",
                })
                self.assertEqual(unit["SuccessAction"], "poweroff-force")
                self.assertNotIn("FailureAction", unit)
                self.assertEqual(service["StandardInput"], "socket")
            else:
                self.assertNotIn(b".socket", bundle[name])
                self.assertNotIn(b"Action=", bundle[name])
                self.assertEqual(service["StandardInput"], "null")

    def test_fixed_and_dynamic_identities_and_cross_uid_listeners(self):
        bundle = units()
        passwd, group = base.account_images.PASSWD, base.account_images.GROUP
        for role, uid in (("candidate", 980), ("observer", 981)):
            self.assertIn(f"arx-{role}:x:{uid}:{uid}:".encode(), passwd)
            self.assertIn(f"arx-{role}:x:{uid}:\n".encode(), group)
            self.assertNotIn(b"DynamicUser=", bundle[SERVICES[role]])
        self.assertNotIn(b"arx-lookup", passwd + group)
        lookup = parse(bundle[SERVICES["lookup"]])
        self.assertEqual(lookup["Service"]["DynamicUser"], "yes")
        self.assertEqual(lookup["Unit"]["After"], "arx-observer.service")
        self.assertNotIn(b"RuntimeDirectory", bundle[SERVICES["candidate"]])
        for role, directory in (("lookup", "arxcovo-account-proof"), ("observer", "arxcovo-observer")):
            service = parse(bundle[SERVICES[role]])["Service"]
            self.assertEqual(service["RuntimeDirectory"], directory)
            self.assertEqual(service["RuntimeDirectoryMode"], "0755")
            self.assertEqual(service["UMask"], "0000")

    def test_live_root_starts_socket_and_services_inert_root_starts_neither(self):
        bundle = units() | BINARIES
        live = base._roles(bundle)
        # Use only checkout names as stand-ins. No vendor data is executed.
        packages = {n: n.encode() for _, _, files in base.PACKAGES.values() for n in files}
        for entries in (live, base._INPUT_ONLY):
            stream = io.BytesIO()
            base._root_tar(stream, packages, entries, time.monotonic_ns() + 10**9)
            stream.seek(0)
            with tarfile.open(fileobj=stream) as root:
                target = parse(root.extractfile(SYSTEM + "default.target").read())["Unit"]
                if entries is base._INPUT_ONLY:
                    self.assertNotIn("Requires", target)
                    self.assertNotIn("Wants", target)
                    self.assertFalse(set(live).difference({SYSTEM + "default.target"}) & set(root.getnames()))
                    continue
                # Explicit startup avoids deadlock with the host waiting for READY.
                self.assertEqual(set(target["Requires"].split()), {
                    "arx-candidate.socket", "arx-candidate.service",
                    "arx-lookup.service", "arx-observer.service",
                })
                for name, data in bundle.items():
                    member = root.getmember(name)
                    self.assertEqual((member.uid, member.gid), (0, 0))
                    self.assertEqual(member.mode, 0o555 if name in BINARIES else 0o444)
                    self.assertEqual(root.extractfile(member).read(), data)
                for name in SERVICES.values():
                    dropin = root.extractfile(name + ".d/10-paired.conf").read()
                    self.assertEqual(parse(dropin), {"Unit": {
                        "Requires": "dbus.service systemd-userdbd.service",
                        "After": "dbus.service systemd-userdbd.service",
                    }})

    def test_bundle_cannot_replace_policy_or_add_drop_ins(self):
        bundle = units() | BINARIES
        for name in (SOCKET + ".d/override.conf", SERVICES["lookup"] + ".d/10-paired.conf",
                     SYSTEM + "dbus.socket", SYSTEM + "systemd-userdbd.socket",
                     "usr/share/dbus-1/system.d/org.freedesktop.systemd1.conf",
                     "etc/dbus-1/system-local.conf", "etc/userdb/arx-lookup.user"):
            with self.subTest(name=name):
                self.assertRaises(ValueError, base._roles, bundle | {name: b"override"})


if __name__ == "__main__":
    unittest.main()
