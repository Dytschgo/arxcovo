"""The guest driver source agrees with the host decisions, offline.

The driver is compiled on the sizing and live runners (`binaries.driver_command`);
this checks the shared constants so a drift fails here, not in the guest.
"""

import json
from pathlib import Path
import re
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import binaries  # noqa: E402
import evidence  # noqa: E402
import protocol  # noqa: E402
import rootfs  # noqa: E402

DRIVER = binaries.DRIVER_SOURCE.read_text("utf-8") + (binaries.DRIVER_DIR / "sys.rs").read_text("utf-8")
WITNESS = (binaries.DRIVER_DIR / "witness.rs").read_text("utf-8")
SOURCE = DRIVER + WITNESS


def flat(text):
    """rustfmt wraps long items and adds trailing commas; compare token text
    with all whitespace and those commas removed (no checked literal carries
    a space or a comma before a closing bracket)."""
    return re.sub(r",(?=[)\]}])", "", re.sub(r"\s+", "", text))


FLAT = flat(SOURCE)


def const(name):
    match = re.search(rf'^const {name}: &(?:str|\[u8\]) = b?"((?:[^"\\]|\\.)*)";$', SOURCE, re.M)
    assert match, name
    return match[1].encode("ascii").decode("unicode_escape")


def _split(text, opener, closer):
    """Split `text` at top-level commas, keeping nested groups and strings whole."""
    items, depth, start, quoted, i = [], 0, 0, False, 0
    while i < len(text):
        c = text[i]
        if quoted:
            if c == "\\":
                i += 1
            elif c == '"':
                quoted = False
        elif c == '"':
            quoted = True
        elif c in opener:
            depth += 1
        elif c in closer:
            depth -= 1
        elif c == "," and depth == 0:
            items.append(text[start:i])
            start = i + 1
        i += 1
    assert depth == 0 and not quoted
    tail = text[start:]
    return items + ([tail] if tail else [])


def table(name):
    """[(label, [field, ...]), ...] for one `const NAME: [...] = [ (...), ... ];` table."""
    body = FLAT.split(f"const{name}:")[1].split("=[", 1)[1].split("];", 1)[0]
    rows = []
    for row in _split(body, "([", ")]"):
        assert row.startswith("(") and row.endswith(")"), row
        label, *fields = _split(row[1:-1], "([", ")]")
        rows.append((json.loads(label), fields))
    return rows


class Driver(unittest.TestCase):
    def has(self, code, present=True):
        self.assertEqual(flat(code) in FLAT, present, code)

    def test_protocol_frames_and_schema(self):
        self.assertEqual(const("READY").encode("ascii"), protocol.READY)
        self.assertEqual(const("DONE").encode("ascii"), protocol.DONE)
        self.assertEqual(const("ACK").encode("ascii"), protocol.ACK)
        self.assertEqual(const("SCHEMA"), evidence.SCHEMA)
        exchange = flat(WITNESS).split('jobj(&[("candidate",')[1].split("])")[0]
        self.assertEqual(["candidate", *re.findall(r'\("([a-z_]+)",', exchange)], list(evidence.EXCHANGE_KEYS))

    def test_guest_paths_and_vectors(self):
        self.assertEqual(const("ARXD"), "/" + rootfs.ARXD)
        self.assertEqual(const("B1"), "/" + rootfs.B1)
        self.assertEqual(const("TAG"), evidence.TAG)
        self.assertEqual(const("UNIT"), "arxd.service")
        self.assertEqual(const("UNIT_OBJECT"), evidence.UNIT_OBJECT)
        self.assertIn(f"ExecStart=/{rootfs.DRIVER}\n".encode("ascii"), rootfs.DRIVER_SERVICE)

    def test_table_parser_tolerates_rustfmt_wrapping(self):
        wrapped = (
            'const T: [(&str, &str, &[&str], Envp); 2] = [\n'
            '    ("a", ARXD, &["x", TAG], Envp::Empty),\n'
            '    (\n        "b",\n        ARXD,\n        &[\n            "service",\n            TAG,\n        ],\n'
            '        Envp::InheritPlus("K=v"),\n    ),\n];\n')
        global FLAT
        saved, FLAT = FLAT, flat(wrapped)
        try:
            self.assertEqual(table("T"), [("a", ["ARXD", '&["x",TAG]', "Envp::Empty"]),
                                          ("b", ["ARXD", '&["service",TAG]', 'Envp::InheritPlus("K=v")'])])
        finally:
            FLAT = saved

    def test_environment_vectors_match(self):
        rows = table("ENVIRONMENT")
        self.assertEqual([label for label, _ in rows], list(evidence.ENVIRONMENT))
        for label, fields in rows:
            entry, key = (json.loads(field) for field in fields)
            self.assertEqual(entry, evidence.ENVIRONMENT[label])
            self.assertEqual(entry.split("=", 1)[0], key)
            self.assertNotIn(entry, evidence.BASELINE)

    def test_filtered_entries_are_never_started(self):
        # systemd 259.5 SetEnvironment strips MAINPID itself; the driver
        # starts the unit only for an entry PID 1 kept.
        self.assertEqual(evidence.FILTERED, frozenset({"mainpid"}))
        self.has("""
        let injected = bus.environment()?;
        // Start only when PID 1 kept the entry. A filtered entry would start
        // an ordinary service that reaches READY, so report no activation.
        let run = if injected.iter().any(|entry| entry == set) {
            Some(activation(bus, obs, After::SelfExit, false, false)?)
        } else {
            None
        };""")
        self.has('("activation", jopt(run))')

    def test_direct_vectors_match_and_cover_every_role(self):
        rows = table("DIRECT")
        self.assertEqual([label for label, _ in rows], list(evidence.DIRECT))
        vectors = {label: fields for label, fields in rows}
        self.assertTrue(all(len(fields) == 4 for fields in vectors.values()))
        self.assertEqual(vectors["role3_exact"], ["B1", '"arxcovo-b1"', "&[TAG]", "Envp::Empty"])
        self.assertEqual(vectors["role4_exact"], ["ARXD", '"arxd"', '&["b1-actor",TAG]', "Envp::Empty"])
        self.assertEqual(vectors["role1_outside_unit"], ["ARXD", "ARXD", '&["service","run",TAG]', "Envp::Inherit"])
        self.assertEqual(vectors["role2_outside_post_stop"][:3], ["ARXD", "ARXD", '&["service","stop-cleanup",TAG]'])
        self.assertEqual(vectors["ordinary_dispatch"], ["ARXD", '"arxd"', '&["service","bogus"]', "Envp::Empty"])
        self.assertEqual([k for k, v in evidence.DIRECT.items() if v == evidence.ACCEPT], [])
        self.assertEqual([k for k, v in evidence.DIRECT.items() if v == evidence.BODY_REFUSED],
                         ["role4_exact", "role3_exact"])
        self.assertEqual([k for k, v in evidence.DIRECT.items() if v == evidence.ORDINARY], ["ordinary_dispatch"])

    def test_lifecycle_order_and_cases(self):
        order = re.findall(r'lifecycle\.push\(\("([a-z_]+)"', FLAT)
        self.assertEqual(order, list(evidence.LIFECYCLE))
        self.has('"KillUnit", |w| { w.string("main"); w.i32(9) }, "ssi"')
        for member in ("UnsetEnvironment", "SetEnvironment", "Reload", "ResetFailedUnit", "StartUnit", "StopUnit"):
            self.assertIn(f'"{member}"', SOURCE)

    def test_activation_begins_only_on_a_new_nonempty_invocation_after_reload(self):
        reload_at = FLAT.index(flat("let reload_before = !reload || reload_manager(bus).is_ok();"))
        baseline_at = FLAT.index(flat("let before_invocation = bus.invocation()?;"))
        start_at = FLAT.index(flat('let job = bus.start(UNIT)'))
        self.assertLess(reload_at, baseline_at)
        self.assertLess(baseline_at, start_at)
        self.has("if !invocation.is_empty() && invocation != before_invocation {")

    def test_ready_is_active_running_and_recorded_by_pid1(self):
        self.has('fn ready(active: &str, sub: &str) -> bool { active == "active" && sub == "running" }')
        self.has("if ready(&active, &sub) { watch.seen_running = true; }")
        self.has('if sub == "running"', False)
        self.has('bus.state()?.1 == "running"', False)
        self.has('("active_enter", bus.unit("ActiveEnterTimestampMonotonic")?.u()?.to_string())')
        body = FLAT.split("fnsnapshot(bus:&mutBus)")[1].split("fnterminal(")[0]
        keys = re.findall(r'\("([a-z_]+)",', body.split("Ok(jobj(&[")[1])
        self.assertEqual(keys, list(evidence.SNAPSHOT_KEYS))

    def test_final_read_waits_out_pid1_gc(self):
        self.assertIn("const SETTLE: Duration = Duration::from_millis(300);", SOURCE)
        self.has("obs.pump(SETTLE)?; let last = snapshot(bus)?;")
        self.assertIn(b"Before=arxd.service\n", rootfs.DRIVER_SERVICE)

    def test_observation_errors_are_not_absence(self):
        self.has("Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),")
        for name in ("endpoint_present", "activation_dirs", "state_fingerprint"):
            self.assertRegex(FLAT, rf"fn{name}\(\)->io::Result<")
        self.assertNotIn("filter_map(Result::ok)", SOURCE)
        self.assertNotIn("map_or(0", SOURCE)
        self.has("m.dev(), m.ino(), m.size(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec())")

    def test_ptrace_setup_is_checked(self):
        self.has('if ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL) < 0 '
                 '{ return fail("setoptions"); }')

    def test_observer_clears_groups_before_dropping_privilege(self):
        self.has("""(sys::SYS_SETGROUPS, 0, 0),
                    (sys::SYS_SETGID, OBSERVER_ID, 0),
                    (sys::SYS_SETUID, OBSERVER_ID, 0),
                    (sys::SYS_PRCTL, sys::PR_SET_NO_NEW_PRIVS, 1)""")
        self.has(".uid(OBSERVER_ID)", False)
        self.has(".gid(OBSERVER_ID)", False)

    def test_begin_is_pipelined_with_auth(self):
        # One write carries AUTH and BEGIN before `OK` is read, and no lone
        # BEGIN follows: a separate BEGIN can share a PID 1 read with the first
        # call and strand it (systemd v259.5 bus-socket.c:432-447).
        connect = FLAT.split("fnconnect()->io::Result<Bus>{")[1].split("fncall(")[0]
        pipelined = flat('s.write_all(b"\\0AUTH EXTERNAL 30\\r\\nBEGIN\\r\\n")?;')
        self.assertEqual(connect.count(pipelined), 1, connect)
        self.assertLess(connect.index(pipelined), connect.index(flat("read_line(&mut s)?")))
        self.assertEqual(connect.count("write_all("), 1, connect)
        self.assertEqual(SOURCE.count("BEGIN\\r\\n"), 1)

    def test_std_only_and_bounded(self):
        self.assertNotIn("extern crate", SOURCE)
        uses = re.findall(r"^use ([a-z_]+)::", SOURCE, re.M)
        self.assertTrue(uses and set(uses) <= {"std", "core", "sys", "witness", "crate"}, uses)
        self.assertIn("/run/systemd/private", SOURCE)
        self.assertIn("const WAIT: Duration", SOURCE)
        self.assertLess(len(DRIVER), 80 * 1024)
        self.assertLess(len(WITNESS), 32 * 1024)


if __name__ == "__main__":
    unittest.main()
