"""ADR 0101 option 1 regression. Offline only: no systemd, guest or host accounts.

dbus-daemon resolves every connecting UID through NSS. PID 1 exports
SYSTEMD_NSS_DYNAMIC_BYPASS to dbus.service, so a DynamicUser= allocation has no
record there and the bus drops the client after Hello. Every unit that needs
the bus must therefore run as a dedicated static, locked non-login account.
"""

import configparser
import io
import json
from pathlib import Path
import re
import sys
import tarfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import account_images
import base_stage
import guest_units
sys.path.pop(0)


SYSTEM = "etc/systemd/system/"
GUEST = Path(__file__).resolve().parents[3] / "crates/arxd/src/service/owner_agreement"
BINARIES = {"usr/libexec/arxcovo/candidate": b"candidate", "usr/libexec/arxcovo/gnu": b"gnu"}
NOLOGIN = "/usr/sbin/nologin"
# Root, daemon, the stock bus/network accounts, the other proof identities,
# the fixture login and nobody. The lookup identity must collide with none.
RESERVED = {0, 1, 100, 101, 102, 103, 980, 981, 1061, 65534}
_TRUE = {"1", "yes", "y", "true", "t", "on"}
_DEPENDENCIES = ("Requires", "Wants", "BindsTo", "Requisite", "After", "PartOf", "Upholds")


def _parse(data):
    parser = configparser.ConfigParser(interpolation=None, delimiters=("=",), strict=True)
    parser.optionxform = str
    parser.read_string(data.decode("ascii"))
    return {section: dict(parser[section]) for section in parser.sections()}


def _rows(data, fields):
    rows = {}
    for line in data.decode("ascii").splitlines():
        name, *rest = line.split(":")
        assert len(rest) == fields - 1 and name not in rows, line
        rows[name] = rest
    return rows


def _members(data):
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        return {entry.name: archive.extractfile(entry).read() for entry in archive if entry.isfile()}


def _accounts():
    overlay = _members(account_images.base_overlay())
    return {
        "passwd": overlay["etc/passwd"], "group": overlay["etc/group"],
        "shadow": overlay["etc/shadow"], "gshadow": overlay["etc/gshadow"],
        "userdb": _members(account_images._userdb_tar(changed=False)),
        "system": {u.name: u for u in account_images._SYSTEM},
    }


def _identity_violations(unit, service, accounts):
    found = []
    user, group = service.get("User"), service.get("Group")
    if not user or group != user:
        return [f"{unit}: needs User= and an equal Group="]
    passwd = _rows(accounts["passwd"], 7)
    groups = _rows(accounts["group"], 4)
    shadow = _rows(accounts["shadow"], 9)
    gshadow = _rows(accounts["gshadow"], 4)
    fixed = accounts["system"].get(user)
    row = passwd.get(user)
    if fixed is None or row is None:
        return [f"{unit}: {user} is not a fixed system account"]
    uid, gid = int(row[1]), int(row[2])
    if (uid, gid) != (fixed.uid, fixed.gid) or uid != gid or uid == 0:
        found.append(f"{unit}: {user} needs equal, non-root static IDs")
    if row[4:] != ["/nonexistent", NOLOGIN] or fixed.shell != NOLOGIN:
        found.append(f"{unit}: {user} must have no home and a nologin shell")
    if [int(r[1]) for r in passwd.values()].count(uid) != 1:
        found.append(f"{unit}: {user} shares its UID")
    if groups.get(user, [None, None])[1] != str(gid) or [int(r[1]) for r in groups.values()].count(gid) != 1:
        found.append(f"{unit}: {user} needs a dedicated primary group")
    if any(user in r[2].split(",") for r in groups.values()):
        found.append(f"{unit}: {user} has supplementary groups")
    if shadow.get(user, [""])[0] != "!" or gshadow.get(user, [""])[0] != "!":
        found.append(f"{unit}: {user} is not locked")
    expected = {"userName": user, "uid": uid, "gid": gid, "homeDirectory": "/nonexistent",
                "shell": NOLOGIN, "locked": True}
    for key in (f"{user}.user", f"{uid}.user"):
        record = accounts["userdb"].get(key)
        if record is None or json.loads(record) != expected:
            found.append(f"{unit}: /etc/userdb/{key} is missing or not locked nologin")
    return found


def violations(bundle, accounts=None):
    """Return every bus-client identity violation in a guest unit bundle."""
    accounts = accounts or _accounts()
    staged = base_stage._roles(bundle | BINARIES)
    found = []
    users = set()
    for name in sorted(n for n in bundle if n.endswith(".service")):
        unit = name.removeprefix(SYSTEM)
        parsed = _parse(staged[name])
        dropin = _parse(staged.get(name + ".d/10-paired.conf", b""))
        sections = [parsed.get("Unit", {}), dropin.get("Unit", {})]
        bus = any("dbus.service" in s.get(key, "").split() for s in sections for key in _DEPENDENCIES)
        service = parsed.get("Service", {})
        if bus and service.get("DynamicUser", "no").strip().lower() in _TRUE:
            found.append(f"{unit}: DynamicUser= on a dbus.service client")
        found.extend(_identity_violations(unit, service, accounts))
        if service.get("User") in users:
            found.append(f"{unit}: shares its User= with another service")
        users.add(service.get("User"))
    return found


def _with(bundle, role, extra):
    name = SYSTEM + f"arx-{role}.service"
    return bundle | {name: bundle[name].replace(b"[Service]\n", b"[Service]\n" + extra, 1)}


class BusIdentity(unittest.TestCase):
    def test_every_service_is_a_bus_client_without_a_dynamic_identity(self):
        bundle = guest_units.units()
        staged = base_stage._roles(bundle | BINARIES)
        services = [n for n in bundle if n.endswith(".service")]
        self.assertEqual(len(services), 3)
        for name in services:
            self.assertNotIn(b"DynamicUser", bundle[name])
            self.assertIn("dbus.service", _parse(staged[name + ".d/10-paired.conf"])["Unit"]["Requires"].split())
        self.assertEqual(violations(bundle), [])

    def test_every_service_identity_is_a_dedicated_locked_system_user(self):
        accounts = _accounts()
        seen = set()
        for name, data in guest_units.units().items():
            if not name.endswith(".service"):
                continue
            service = _parse(data)["Service"]
            self.assertEqual(service["User"], service["Group"])
            self.assertNotIn(service["User"], seen)
            seen.add(service["User"])
            self.assertIn(service["User"], accounts["system"])
            self.assertEqual(_identity_violations(name, service, accounts), [])
        self.assertEqual(seen, {"arx-candidate", "arx-lookup", "arx-observer"})

    def test_lookup_is_a_distinct_static_locked_identity_without_groups(self):
        accounts = _accounts()
        passwd = _rows(accounts["passwd"], 7)
        self.assertEqual(passwd["arx-lookup"], ["x", "982", "982", "", "/nonexistent", NOLOGIN])
        self.assertNotIn(982, RESERVED)
        others = {int(r[1]) for n, r in passwd.items() if n != "arx-lookup"}
        self.assertTrue(RESERVED <= others)
        self.assertNotIn(982, others)
        groups = _rows(accounts["group"], 4)
        self.assertEqual(groups["arx-lookup"], ["x", "982", ""])
        self.assertNotIn(982, {int(r[1]) for n, r in groups.items() if n != "arx-lookup"})
        self.assertFalse([n for n, r in groups.items() if "arx-lookup" in r[2].split(",")])
        self.assertEqual(_rows(accounts["shadow"], 9)["arx-lookup"][0], "!")
        self.assertEqual(_rows(accounts["gshadow"], 4)["arx-lookup"][0], "!")
        record = json.loads(accounts["userdb"]["arx-lookup.user"])
        self.assertEqual(record, json.loads(accounts["userdb"]["982.user"]))
        self.assertEqual(record, {"userName": "arx-lookup", "uid": 982, "gid": 982,
                                  "homeDirectory": "/nonexistent", "shell": NOLOGIN, "locked": True})

    def test_injected_dynamic_user_on_a_bus_client_is_refused(self):
        bundle = guest_units.units()
        for role in ("lookup", "candidate", "observer"):
            for value in (b"yes", b"true", b"on", b"1"):
                with self.subTest(role=role, value=value):
                    found = violations(_with(bundle, role, b"DynamicUser=" + value + b"\n"))
                    self.assertEqual(found, [f"arx-{role}.service: DynamicUser= on a dbus.service client"])
        self.assertEqual(violations(_with(bundle, "lookup", b"DynamicUser=no\n")), [])

    def test_unresolved_or_shared_identities_are_refused(self):
        units = guest_units.units()
        lookup = SYSTEM + "arx-lookup.service"
        for old, new in ((b"User=arx-lookup\n", b"User=root\n"), (b"User=arx-lookup\n", b"User=nobody\n"),
                         (b"User=arx-lookup\n", b"User=arx-other\n"), (b"Group=arx-lookup\n", b"Group=root\n"),
                         (b"User=arx-lookup\nGroup=arx-lookup\n", b""),
                         (b"arx-lookup", b"arx-observer")):
            with self.subTest(new=new):
                self.assertNotEqual(violations(units | {lookup: units[lookup].replace(old, new)}), [])

    def test_unlocked_login_or_grouped_accounts_are_refused(self):
        units = guest_units.units()
        base = _accounts()
        for key, old, new in (
            ("shadow", b"arx-lookup:!:", b"arx-lookup:*:"),
            ("gshadow", b"arx-lookup:!:", b"arx-lookup::"),
            ("passwd", b"982::/nonexistent:/usr/sbin/nologin", b"982::/nonexistent:/bin/sh"),
            ("passwd", b"arx-lookup:x:982:982:", b"arx-lookup:x:981:982:"),
            ("group", b"extra:x:1074:fixture", b"extra:x:1074:fixture,arx-lookup"),
            ("group", b"arx-lookup:x:982:", b"arx-lookup:x:983:"),
        ):
            with self.subTest(key=key, new=new):
                accounts = base | {key: base[key].replace(old, new)}
                self.assertNotEqual(accounts[key], base[key])
                self.assertNotEqual(violations(units, accounts), [])
        for name in ("arx-lookup.user", "982.user"):
            with self.subTest(name=name):
                userdb = dict(base["userdb"])
                del userdb[name]
                self.assertNotEqual(violations(units, base | {"userdb": userdb}), [])
                record = json.loads(base["userdb"][name]) | {"locked": False}
                userdb[name] = json.dumps(record).encode()
                self.assertNotEqual(violations(units, base | {"userdb": userdb}), [])


class GuestSource(unittest.TestCase):
    def read(self, name):
        return (GUEST / name).read_text(encoding="utf-8")

    def test_guest_checks_pin_the_same_static_lookup_identity(self):
        # guest_view.rs compares the mounted account files byte-for-byte.
        table = self.read("guest_view.rs").split("const SYSTEM: [(&str, u32); ", 1)[1].split("];", 1)[0]
        rows = [(n, int(i)) for n, i in re.findall(r'\("([a-z0-9-]+)", (\d+)\)', table)]
        self.assertEqual(table.split("]", 1)[0], str(len(rows)))
        self.assertEqual(rows, [(u.name, u.uid) for u in account_images._SYSTEM])
        self.assertTrue(all(u.uid == u.gid for u in account_images._SYSTEM))
        enroll = self.read("guest_manager_enroll.rs")
        self.assertIn('id: "arx-lookup.service",\n'
                      '    object: "/org/freedesktop/systemd1/unit/arx_2dlookup_2eservice",\n'
                      '    fixed: (982, 982),', enroll)
        self.assertIn('get(SERVICE, "DynamicUser", wire::variant_bool(false))?;', enroll)
        self.assertIn('get(SERVICE, "User", wire::variant_string("arx-lookup"))?;', enroll)
        self.assertNotIn("61184", enroll)
        live = self.read("guest_live.rs")
        self.assertIn("const LOOKUP: u32 = 982;", live)
        self.assertIn('sealed("/usr/libexec/arxcovo/gnu", LOOKUP,', live)
        self.assertIn("Self::Subject(Role::Service) => uid == 982,", self.read("guest_witness.rs"))
        self.assertIn('"arx-lookup.service", Some(982), until)', self.read("guest_sync.rs"))


if __name__ == "__main__":
    unittest.main()
