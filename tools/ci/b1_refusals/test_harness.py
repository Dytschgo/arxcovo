"""Offline checks of the privileged B1 transition harness: its disposable-runner
guards, its namespace and fresh-tree predicates and exact mount syscalls, its case
table, its record 5 verdict and the byte-exact wire it speaks. No case runs here; the
same D-Bus vectors are parsed by `arxcovo_b1::manager`'s own tests."""

import hashlib
import os
import re
import signal
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import harness  # noqa: E402
import wire  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def source(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as f:
        return f.read()

RUNNER = {
    "CI": "true",
    "GITHUB_ACTIONS": "true",
    "RUNNER_ENVIRONMENT": "github-hosted",
    "RUNNER_OS": "Linux",
    "RUNNER_ARCH": "X64",
    "GITHUB_REPOSITORY": "Dytschgo/arxcovo",
    "GITHUB_JOB": "rust",
    "GITHUB_WORKFLOW_REF": "Dytschgo/arxcovo/.github/workflows/ci.yml@refs/pull/1/merge",
    "GITHUB_RUN_ID": "123456",
    "ImageOS": "ubuntu24",
}
PRIVATE = "25 1 8:1 / / rw,relatime - ext4 /dev/root rw\n"
SHARED = "25 1 8:1 / / rw,relatime shared:1 - ext4 /dev/root rw\n"


class Guards(unittest.TestCase):
    def test_the_disposable_runner_passes(self):
        self.assertEqual(harness.guard_problems(RUNNER, 0, PRIVATE), [])
        self.assertEqual(harness.guard_problems(RUNNER, 0, None), [])

    def test_every_missing_guard_refuses(self):
        for key in RUNNER:
            env = dict(RUNNER)
            del env[key]
            self.assertTrue(harness.guard_problems(env, 0, None), key)

    def test_every_spoofed_guard_refuses(self):
        spoofs = {
            "CI": "1", "GITHUB_ACTIONS": "false", "RUNNER_ENVIRONMENT": "self-hosted",
            "RUNNER_OS": "macOS", "RUNNER_ARCH": "ARM64", "GITHUB_REPOSITORY": "someone/arxcovo",
            "GITHUB_JOB": "lint", "ImageOS": "ubuntu22", "GITHUB_RUN_ID": "abc",
            "GITHUB_WORKFLOW_REF": "Dytschgo/arxcovo/.github/workflows/other.yml@refs/heads/main",
        }
        for key, value in spoofs.items():
            env = dict(RUNNER, **{key: value})
            self.assertTrue(harness.guard_problems(env, 0, None), key)
        forked = dict(RUNNER, GITHUB_WORKFLOW_REF="someone/arxcovo/.github/workflows/ci.yml@refs/heads/x")
        self.assertTrue(harness.guard_problems(forked, 0, None))

    def test_non_root_secrets_and_shared_propagation_refuse(self):
        self.assertTrue(harness.guard_problems(RUNNER, 1000, None))
        for key in ("GITHUB_TOKEN", "ACTIONS_RUNTIME_TOKEN", "MY_SECRET", "DB_PASSWORD"):
            self.assertTrue(harness.guard_problems(dict(RUNNER, **{key: "x"}), 0, None), key)
        self.assertTrue(harness.guard_problems(RUNNER, 0, SHARED))
        self.assertTrue(harness.guard_problems(RUNNER, 0, "25 1 8:1 / / rw master:3 - ext4 x rw\n"))
        self.assertTrue(harness.guard_problems(RUNNER, 0, ""), "no root entry")

    def test_seccomp_mode_is_exact(self):
        self.assertEqual(harness.seccomp_mode("Name:\tx\nSeccomp:\t0\n"), "0")
        self.assertEqual(harness.seccomp_mode("Seccomp:\t2\n"), "2")
        self.assertIsNone(harness.seccomp_mode("Name:\tx\n"))
        self.assertIsNone(harness.seccomp_mode("Seccomp:\t0\nSeccomp:\t2\n"))


class FreshTrees(unittest.TestCase):
    INFO = ("25 1 8:1 / / rw - ext4 /dev/root rw\n"
            "30 25 0:5 / /run rw shared:7 - tmpfs tmpfs rw\n"
            "90 30 0:50 / /run rw,nosuid - tmpfs tmpfs rw\n"
            "91 25 0:51 / /usr/local rw - tmpfs tmpfs rw\n"
            "92 25 0:52 / /sys/fs/cgroup rw master:9 - cgroup2 cgroup2 rw\n")

    def test_only_the_topmost_private_mount_of_the_type_counts(self):
        self.assertTrue(harness.fresh_private(self.INFO, "/run", "tmpfs"), "the new tmpfs covers the shared one")
        self.assertTrue(harness.fresh_private(self.INFO, "/usr/local", "tmpfs"))
        self.assertFalse(harness.fresh_private(self.INFO, "/sys/fs/cgroup", "cgroup2"), "slave propagation")
        self.assertFalse(harness.fresh_private(self.INFO, "/usr/local", "ext4"))
        self.assertFalse(harness.fresh_private(self.INFO, "/etc/systemd/system", "tmpfs"), "never mounted")
        self.assertTrue(harness.private_root(self.INFO))

    def test_mount_points_are_never_created_on_the_host(self):
        existing = {"/usr/local", "/etc/systemd"}
        self.assertEqual(harness.mount_target(("/usr/local/libexec", "/usr/local"), existing.__contains__), "/usr/local")
        self.assertEqual(harness.mount_target(("/usr/local/libexec", "/usr/local"), {"/usr/local/libexec"}.__contains__),
                         "/usr/local/libexec", "a pre-existing (even empty) libexec is covered, not refused")
        self.assertIsNone(harness.mount_target(("/etc/systemd/system", "/etc/systemd"), set().__contains__))
        for candidates in harness.FRESH_MOUNTS:
            self.assertNotIn("/", candidates)
            self.assertTrue(all(c.count("/") >= 2 or c == "/run" for c in candidates), candidates)

    def test_the_inherited_cgroup2_is_detached_before_the_fresh_mount(self):
        calls = harness.isolation_calls(["/run", "/usr/local", "/etc/systemd"])
        fresh = harness.MS_NOSUID | harness.MS_NODEV | harness.MS_NOEXEC
        mount, umount2 = harness.mount, harness.umount2
        self.assertEqual(calls[:4], [
            (mount, (None, "/", None, harness.MS_REC | harness.MS_PRIVATE, None)),
            (mount, ("proc", "/proc", "proc", fresh, None)),
            (umount2, ("/sys/fs/cgroup", harness.MNT_DETACH)),
            (mount, ("cgroup2", "/sys/fs/cgroup", "cgroup2", fresh, None)),
        ])
        self.assertEqual((harness.MS_REC, harness.MS_PRIVATE, harness.MNT_DETACH), (0x4000, 0x40000, 2))
        self.assertEqual(calls[4:], [(mount, ("tmpfs", t, "tmpfs", harness.MS_NOSUID | harness.MS_NODEV,
                                              "mode=0755")) for t in ("/run", "/usr/local", "/etc/systemd")])
        # Nothing touches a mount before `/` is private, and the cgroup2 mount point is
        # mounted exactly once, after its detach.
        cgroup = [i for i, (_, args) in enumerate(calls) if "/sys/fs/cgroup" in args]
        self.assertEqual([calls[i][0] for i in cgroup], [umount2, mount])
        self.assertEqual(calls[0][1][1], "/")

    def test_the_mountinfo_after_the_detach_is_a_fresh_private_cgroup2(self):
        before = ("25 1 8:1 / / rw - ext4 /dev/root rw\n"
                  "40 25 0:26 / /sys rw - sysfs sysfs rw\n"
                  "41 40 0:27 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n")
        after = before.replace("41 40 0:27 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n",
                               "95 40 0:27 / /sys/fs/cgroup rw,nosuid,nodev,noexec - cgroup2 cgroup2 rw\n")
        self.assertTrue(harness.fresh_private(after, "/sys/fs/cgroup", "cgroup2"))
        self.assertFalse(harness.fresh_private(before.replace(" rw - cgroup2", " rw master:9 - cgroup2"),
                                               "/sys/fs/cgroup", "cgroup2"))

    def test_the_harness_uses_syscalls_not_mount8(self):
        text = source("harness.py")
        self.assertNotIn("/usr/bin/unshare", text)
        self.assertNotIn('"mount"', text)
        self.assertNotIn("subprocess", text)


class Cases(unittest.TestCase):
    def test_exactly_one_positive_control_completes_the_transition(self):
        names = [case.name for case in harness.CASES]
        self.assertEqual(len(names), len(set(names)))
        control = [case for case in harness.CASES if case.registration == "registered"]
        self.assertEqual(len(control), 1)
        c = control[0]
        self.assertTrue(c.name.startswith("positive control"))
        self.assertEqual((c.reached, c.status, c.exited), ("go", 0, harness.DROPPED))
        default = harness.Case("x", reached="go")
        for knob in KNOBS:
            self.assertEqual(getattr(c, knob), getattr(default, knob), knob)

    def test_every_other_case_breaks_exactly_one_fact_and_ends_refused(self):
        default = harness.Case("x", reached="go")
        for case in harness.CASES:
            self.assertIn(case.bus, (0, harness.BUS_ANSWERS), case.name)
            changed = [k for k in KNOBS if getattr(case, k) != getattr(default, k)]
            if case.registration == "registered":
                continue
            self.assertEqual(len(changed), 1, f"{case.name}: {changed}")
            self.assertIn(case.status, (harness.BODY_REFUSED, harness.EXEC_FAILED, 0), case.name)
            if case.status == 0:
                self.assertEqual(changed, ["probe"], f"{case.name}: only the probe may exit 0")
                self.assertNotEqual(case.registration, "registered")
            if case.reached == "go":
                self.assertIsNotNone(case.exited, f"{case.name}: a post-go refusal proves its stage")

    def test_the_required_refusals_are_present(self):
        names = " ".join(case.name for case in harness.CASES)
        for needle in ("missing CAP_SETPCAP", "extra capability", "failed CAP_CHOWN drop", "failed bounding drop",
                       "bad final UID 0", "sentinel owner", "root owner", "supplementary groups",
                       "wrong arxd", "replaced", "writable arxd", "loader ELF arxd", "execveat fails",
                       "registration absent", "registration from another task", "MainPID", "another unit",
                       "no registration socket", "garbage record 2", "not the parent", "no NoNewPrivs",
                       "no inherited filter", "bad GIDs", "bad real UID"):
            self.assertIn(needle, names)
        held = [c for c in harness.CASES if c.deny == (("execveat", {}, 13),)]
        self.assertEqual([(c.status, c.reached) for c in held], [(harness.EXEC_FAILED, "go")])

    def test_the_manager_answers_prove_how_far_b1_got(self):
        by_name = {case.name: case for case in harness.CASES}
        for case in harness.CASES:
            if case.reached == "none":
                self.assertEqual(case.bus, 0, case.name)
            if case.reached == "go":
                self.assertEqual(case.bus, harness.BUS_ANSWERS, case.name)
        for name in ("garbage record 2", "root owner in the activation", "sentinel owner in the activation"):
            self.assertEqual(by_name[name].bus, 0, name)
        for name in ("manager names B1 as MainPID", "manager puts B1 in another unit", "wrong arxd image",
                     "group-writable arxd", "dynamic loader ELF arxd"):
            self.assertEqual(by_name[name].bus, harness.BUS_ANSWERS, f"{name}: past record 2")

    def test_the_loader_case_keeps_the_supervisor_evidence_valid(self):
        loader = next(c for c in harness.CASES if c.arxd == "loader")
        self.assertEqual((loader.reached, loader.bus, loader.exited), ("hello", harness.BUS_ANSWERS, harness.ROOT))
        world = {"probe": b"probe", "loader": b"loader", "b1_image": __file__}
        self.assertEqual(harness.held_image(loader, world), b"loader")
        for case in harness.CASES:
            if case.arxd != "loader":
                self.assertNotEqual(harness.held_image(case, world), b"loader", case.name)
        install = source("harness.py").split("def install_world_case", 1)[1].split("\ndef ", 1)[0]
        self.assertIn('world["arxd"] = wire.sha256(world["probe"])', install)
        self.assertIn('place(SUPERVISOR_IMAGE, world["probe"], 0o755)', install)
        self.assertNotIn("loader", install, "only held_image knows the loader")

    def test_the_loader_fixture_check_reads_program_headers(self):
        def elf(types):
            header = bytearray(64)
            header[:6] = b"\x7fELF\x02\x01"
            struct.pack_into("<Q", header, 32, 64)
            struct.pack_into("<HH", header, 54, 56, len(types))
            return bytes(header) + b"".join(struct.pack("<I", t) + bytes(52) for t in types)
        self.assertTrue(wire.dynamic_loader_elf(elf([6, wire.PT_INTERP, 1])))
        self.assertFalse(wire.dynamic_loader_elf(elf([6, wire.PT_DYNAMIC, 1])), "a static PIE")
        self.assertFalse(wire.dynamic_loader_elf(b"#!/bin/sh\n" + bytes(64)))
        self.assertIsNone(wire.program_headers(elf([3])[:100]), "truncated")
        self.assertIsNone(wire.program_headers(b"\x7fELF\x01\x01" + bytes(58)), "ELF32")

    def test_exit_credential_predicates_are_exact(self):
        dropped = {"Uid": (4242,) * 4, "Gid": (4243,) * 4, "Groups": (), "CapBnd": 0, "CapEff": 0, "CapPrm": 0,
                   "CapInh": 0, "CapAmb": 0, "NoNewPrivs": 1}
        self.assertTrue(harness.DROPPED(dropped))
        for key, value in (("Uid", (4242, 4242, 4242, 0)), ("Gid", (0,) * 4), ("Groups", (4,)),
                           ("CapBnd", 0x100), ("CapEff", 1), ("CapAmb", 1), ("NoNewPrivs", 0)):
            self.assertFalse(harness.DROPPED(dict(dropped, **{key: value})), key)
        self.assertFalse(harness.DROPPED({}))

    def test_the_final_registration_is_the_supervisors_record_5_check(self):
        hello = b"h" * 32
        five = wire.actor_hello(b"n" * 32)
        good = (five, (77, *harness.OWNER))
        verdict = lambda messages: harness.registration_verdict(messages, 77, harness.OWNER, hello)  # noqa: E731
        self.assertEqual(verdict([good]), "registered")
        self.assertEqual(verdict([]), "absent", "no record 5 before Role 4 hung up")
        self.assertEqual(verdict([good, good]), "repeated")
        self.assertEqual(verdict([(five, (78, *harness.OWNER))]), "wrong-task", "another task's record 5")
        self.assertEqual(verdict([(five, None)]), "wrong-task", "unauthenticated")
        self.assertEqual(verdict([(five, (77, 0, 0))]), "wrong-ids", "root sends record 5")
        self.assertEqual(verdict([(wire.actor_hello(bytes(32)), (77, *harness.OWNER))]), "wrong-bytes", "zero nonce")
        self.assertEqual(verdict([(wire.actor_hello(hello), (77, *harness.OWNER))]), "wrong-bytes",
                         "stage one's nonce reused")
        self.assertEqual(verdict([(wire.header(1) + b"n" * 32, (77, *harness.OWNER))]), "wrong-bytes", "record 1")
        absent = [c for c in harness.CASES if c.probe == "silent"]
        forked = [c for c in harness.CASES if c.probe == "fork"]
        self.assertEqual([(c.registration, c.reached) for c in absent], [("absent", "go")])
        self.assertEqual([(c.registration, c.reached) for c in forked], [("wrong-task", "go")])

    def test_record_5_matches_the_rust_wire(self):
        # `Kind::ActorHello`: kind 5, an 8-byte header and a 32-byte nonce.
        self.assertEqual(wire.LENGTHS[5], 40)
        self.assertEqual(wire.actor_hello(b"\1" * 32), b"ARXL\x01\x05\x00\x00" + b"\1" * 32)
        self.assertEqual(wire.actor_hello_nonce(wire.actor_hello(b"\1" * 32)), b"\1" * 32)
        self.assertIsNone(wire.actor_hello_nonce(wire.actor_hello(b"\1" * 31)))
        with open(os.path.join(HERE, "..", "..", "..", "crates", "arxcovo-b1", "src", "protocol.rs"),
                  encoding="utf-8") as f:
            protocol = f.read()
        self.assertIn("ActorHello = 5,", protocol)
        self.assertIn("Self::B1Hello | Self::ActorHello => 32,", protocol)

    def test_the_probe_and_the_harness_agree(self):
        probe = source("probe.rs")
        self.assertIn('const ACTOR_HELLO: [u8; 8] = *b"ARXL\\x01\\x05\\x00\\x00";', probe)
        self.assertEqual(b"ARXL\x01\x05\x00\x00", wire.header(5))
        self.assertIn(f"const OWNER: (u32, u32) = ({harness.OWNER[0]}, {harness.OWNER[1]});", probe)
        self.assertIn(f'const MODE: &str = "{harness.PROBE_MODE}";', probe)
        self.assertIn('["arxd", "b1-actor", "--unit-abi=d2-2"]', probe)
        modes = set(re.findall(r'^\s+"(\w+)" =>', probe, re.M))
        self.assertEqual(modes, {c.probe for c in harness.CASES})

    def test_paths_are_the_installed_ones(self):
        self.assertEqual(harness.LAUNCH_SOCKET, "/run/arxcovo/installed/registration/launch.sock")
        self.assertEqual(harness.ARXD_PATH, "/usr/local/libexec/arxcovo/arxd")
        self.assertEqual(harness.ARGV, ["arxcovo-b1", "--unit-abi=d2-2"])
        self.assertEqual(harness.PRIVATE_BUS, "/run/systemd/private")


KNOBS = ("bound", "nnp", "filtered", "b1_uids", "b1_gids", "listener", "relay", "garbage", "owner", "arxd",
         "replace_after_attest", "deny", "manager", "probe")


def facts(uid, gid, groups, bound, caps):
    return {"Uid": (uid,) * 4, "Gid": (gid,) * 4, "Groups": tuple(groups), "CapBnd": bound, "CapEff": caps,
            "CapPrm": caps, "CapInh": 0, "CapAmb": 0, "NoNewPrivs": 1}


class ExitCredentials(unittest.TestCase):
    """`kernel::Live`'s post-go order: NNP, setgroups([]), setresgid, the bounding drop
    (ascending, CAP_CHOWN already gone, so CAP_SETGID is the first bit it drops), setresuid
    (the kernel clears E/P for a nonroot UID), capset to zero, read back."""

    OWNER = harness.OWNER
    START, REG = wire.B1_START, wire.B1_REGISTERING
    # The task exactly as each failing (or faked) step leaves it.
    STAGES = {
        "arxd replaced after record 3": facts(0, 0, harness.SUPERVISOR_GROUPS, REG, REG),
        "wrong arxd image": facts(0, 0, harness.SUPERVISOR_GROUPS, REG, REG),
        "group-writable arxd": facts(0, 0, harness.SUPERVISOR_GROUPS, REG, REG),
        "dynamic loader ELF arxd": facts(0, 0, harness.SUPERVISOR_GROUPS, REG, REG),
        "failed setgroups": facts(0, 0, harness.SUPERVISOR_GROUPS, REG, REG),
        "failed setresgid": facts(0, 0, (), REG, REG),
        "failed bounding drop": facts(0, OWNER[1], (), REG, REG),
        "supplementary groups survive": facts(OWNER[0], OWNER[1], harness.SUPERVISOR_GROUPS, 0, 0),
        "bad final UID 0": facts(0, OWNER[1], (), 0, 0),
        "held execveat fails": facts(OWNER[0], OWNER[1], (), 0, 0),
        "final registration absent": facts(OWNER[0], OWNER[1], (), 0, 0),
        "final registration from another task": facts(OWNER[0], OWNER[1], (), 0, 0),
        "positive control: zero-set owner registration through the held exec": facts(OWNER[0], OWNER[1], (), 0, 0),
    }

    def test_every_exited_predicate_is_the_failing_steps_state(self):
        with_exit = {c.name: c for c in harness.CASES if c.exited is not None}
        self.assertEqual(set(with_exit), set(self.STAGES))
        for name, want in self.STAGES.items():
            self.assertTrue(with_exit[name].exited(want), name)
            for other, state in self.STAGES.items():
                if state != want:
                    self.assertFalse(with_exit[name].exited(state), f"{name} accepts {other}'s state")

    def test_the_denied_steps_are_the_ones_b1_calls_in_that_order(self):
        by_name = {c.name: c for c in harness.CASES}
        self.assertEqual(by_name["failed setgroups"].deny, (("setgroups", {}, 1),))
        self.assertEqual(by_name["failed setresgid"].deny, (("setresgid", {}, 1),))
        self.assertEqual(by_name["failed bounding drop"].deny, (("prctl", {0: 24, 1: 6}, 1),),
                         "PR_CAPBSET_DROP of CAP_SETGID, the first bit left after CAP_CHOWN")
        self.assertEqual(by_name["failed CAP_CHOWN drop"].deny, (("capset", {}, 1),))
        self.assertEqual(wire.SYS, {"setgroups": 116, "setresuid": 117, "setresgid": 119, "capset": 126,
                                    "prctl": 157, "execveat": 322})
        with open(os.path.join(HERE, "..", "..", "..", "crates", "arxcovo-b1", "src", "transition.rs"),
                  encoding="utf-8") as f:
            transition = f.read()
        order = ["k.set_no_new_privs()", "k.clear_groups()", "k.set_gids(", "k.drop_bounding()", "k.set_uids(",
                 "k.clear_capabilities()", "need(dropped_profile("]
        at = [transition.index(step) for step in order]
        self.assertEqual(at, sorted(at))

    def test_the_bus_count_is_all_or_nothing(self):
        # `manager_facts` asks all eight calls before `facts_match` judges any answer, so a
        # manager refusal still answers eight; a record 2 refusal answers none.
        with open(os.path.join(HERE, "..", "..", "..", "crates", "arxcovo-b1", "src", "kernel.rs"),
                  encoding="utf-8") as f:
            kernel = f.read()
        facts_fn = kernel.split("fn manager_facts", 1)[1].split("\n}\n", 1)[0]
        self.assertEqual(facts_fn.count("bus.unit_of(") + facts_fn.count("bus.property("), harness.BUS_ANSWERS)
        self.assertIn("manager::facts_match(&f, a, own, &unit)", kernel)


@unittest.skipUnless(hasattr(os, "fork") and os.path.exists("/bin/sh"), "POSIX fork")
class Spawn(unittest.TestCase):
    """The relay is a plain fork: the executed task's parent is the relay, never the caller."""

    def run_task(self, script, relay):
        pid = harness.spawn("/bin/sh", ["sh", "-c", script], lambda: None, relay=relay)
        _, status = os.waitpid(pid, 0)
        return os.waitstatus_to_exitcode(status)

    def test_the_relay_parents_the_task_and_relays_its_status(self):
        me = os.getpid()
        not_mine = f'[ "$PPID" != "{me}" ] && exit 7; exit 3'
        self.assertEqual(self.run_task(not_mine, relay=True), 7)
        self.assertEqual(self.run_task(not_mine, relay=False), 3, "without a relay the caller is the parent")

    def test_a_signalled_task_is_reported(self):
        self.assertEqual(self.run_task("kill -9 $$", relay=True), 128 + 9)
        self.assertEqual(self.run_task("kill -9 $$", relay=False), -9)


class Reporting(unittest.TestCase):
    def test_the_relay_executes_no_second_interpreter(self):
        # A re-executed interpreter would hold only 0x1c1 and could not reach the B1 image.
        text = source("harness.py")
        self.assertNotIn("sys.executable", text)
        self.assertNotIn("RELAY", text)
        self.assertIn("pid = spawn(world[\"b1_image\"], ARGV, prepare_b1(case), relay=case.relay)", text)

    def test_a_signal_is_named(self):
        case = harness.CASES[0]
        observed = {"status": -9, "reached": case.reached, "registration": case.registration,
                    "facts": facts(*harness.OWNER, (), 0, 0)}
        self.assertEqual(harness.judge(case, observed), [f"killed by {harness.signal_name(9)}, want 0"])
        if hasattr(signal, "SIGKILL"):
            self.assertEqual(harness.signal_name(9), "SIGKILL")
        self.assertEqual(harness.relayed_status(7 << 8), 7)

    def test_every_case_runs_and_all_failures_are_reported(self):
        failing = {harness.CASES[3].name, harness.CASES[9].name}
        ran = []

        def run_case(case, world, manager):
            ran.append(case.name)
            if case.name in failing:
                raise harness.CaseFailed(f"{case.name}: exited 1, want 7")
            return case.name

        saved = harness.build_world, harness.Manager, harness.run_case
        harness.build_world, harness.Manager, harness.run_case = (lambda *a: {}), (lambda w: None), run_case
        try:
            with self.assertRaises(harness.Refused) as raised:
                harness.init_main("b1", "probe")
        finally:
            harness.build_world, harness.Manager, harness.run_case = saved
        self.assertEqual(ran, [c.name for c in harness.CASES])
        self.assertIn(f"2 of {len(harness.CASES)} cases failed", str(raised.exception))
        for name in failing:
            self.assertIn(name, str(raised.exception))

    def test_a_broken_world_still_aborts(self):
        ran = []

        def run_case(case, world, manager):
            ran.append(case.name)
            raise harness.Refused("the unit subtree did not empty")

        saved = harness.build_world, harness.Manager, harness.run_case
        harness.build_world, harness.Manager, harness.run_case = (lambda *a: {}), (lambda w: None), run_case
        try:
            with self.assertRaises(harness.Refused):
                harness.init_main("b1", "probe")
        finally:
            harness.build_world, harness.Manager, harness.run_case = saved
        self.assertEqual(len(ran), 1)


class Records(unittest.TestCase):
    def activation(self, **changes):
        fields = dict(launch_id=b"\1" * 16, invocation=b"\2" * 16, boot=b"\3" * 16, installation=b"\4" * 16,
                      release=b"\5" * 32, unit_definition=b"\6" * 32, arxd=b"\7" * 32, b1=b"\x08" * 32,
                      closure=b"\x09" * 32, owner=(1000, 1001), supervisor_pid=50, child_pid=100, clock=1,
                      supervisor_start=77, deadline_ms=9000, supervisor_image=(3, 33),
                      namespaces=[(4, 40), (4, 41), (4, 42), (4, 43)], leaf=(5, 6, 60))
        fields.update(changes)
        return wire.Activation(**fields)

    def test_records_have_the_protocol_lengths_and_headers(self):
        self.assertEqual(wire.LENGTHS, {1: 40, 2: 436, 3: 120, 4: 64, 5: 40})
        r2 = wire.supervisor_attest(b"e" * 32, b"c" * 32, self.activation())
        self.assertEqual((len(r2), r2[:8]), (436, b"ARXL\x01\x02\x00\x00"))
        offset = 8 + 64 + 16 * 4 + 32 * 5
        self.assertEqual(struct.unpack_from("<5I", r2, offset), (1000, 1001, 50, 100, 1))
        self.assertEqual(r2[-24:], struct.pack("<3Q", 5, 6, 60))
        go = wire.go(b"t" * 32, b"\1" * 16, 4242)
        self.assertEqual((len(go), go[:8], go[-8:]), (64, b"ARXL\x01\x04\x00\x00", struct.pack("<Q", 4242)))
        r3 = wire.header(3) + b"e" * 32 + b"\1" * 16 + b"t" * 32 + b"a" * 32
        self.assertEqual(wire.b1_attest(r3), (b"e" * 32, b"\1" * 16, b"t" * 32, b"a" * 32))
        self.assertIsNone(wire.b1_attest(r3[:-1]))
        self.assertIsNone(wire.b1_attest(wire.header(4) + r3[8:]))
        with self.assertRaises(struct.error):
            self.activation(leaf=(5, 6)).encode()
        with self.assertRaises(ValueError):
            wire.Activation(launch_id=b"")

    def test_the_transcript_is_length_prefixed_from_the_stage_one_domain(self):
        t = wire.Transcript()
        t.absorb(b"one")
        first = t.digest()
        t.absorb(b"two")
        want = hashlib.sha256(b"arxcovo/launch-registration/stage-one/v1\0" + struct.pack("<Q", 3) + b"one"
                              + struct.pack("<Q", 3) + b"two").digest()
        self.assertEqual(t.digest(), want)
        self.assertNotEqual(first, want)

    def test_the_closure_is_the_astra_golden_vector(self):
        self.assertEqual(wire.launch_closure(bytes(range(32)), bytes(range(32, 64))).hex(),
                         "5f40233a51788cda09da5cf8acc47d5bf50644dfa32825a7eb915340533373e5")

    def test_release_unit_boot_and_stat_helpers(self):
        text = wire.manifest(b"\1" * 32, b"\2" * 32, b"\3" * 32)
        self.assertEqual(text.decode().splitlines(),
                         [("01" * 32) + "  arxcovo-b1", ("02" * 32) + "  arx-lookup", ("03" * 32) + "  arxd"])
        h = hashlib.sha256()
        for part in (b"unit", b"arxd.service", b"U", wire.DROPIN_PATH.encode(), b"D"):
            h.update(struct.pack("<Q", len(part)) + part)
        self.assertEqual(wire.unit_definition(b"U", b"D"), h.digest())
        self.assertEqual(wire.boot_id("0123abcd-0000-1111-2222-333344445555\n").hex(), "0123abcd000011112222333344445555")
        with self.assertRaises(ValueError):
            wire.boot_id("0123ABCD-0000-1111-2222-333344445555\n")
        stat = "42 (a) b) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 8888 20\n"
        self.assertEqual(wire.start_ticks(stat), 8888)

    def test_status_facts(self):
        facts = wire.status_facts("Uid:\t1\t2\t3\t4\nGroups:\t\nCapBnd:\t00000000000001c1\nNoNewPrivs:\t1\n")
        self.assertEqual(facts, {"Uid": (1, 2, 3, 4), "Groups": (), "CapBnd": 0x1C1, "NoNewPrivs": 1})


# The same vectors are parsed by `arxcovo_b1::manager`'s
# `the_harness_manager_wire_is_byte_compatible`.
CALL_H = ("6c01000104000000030000008000000001016f00190000002f6f72672f667265656465736b746f702f73797374656d6431000000"
          "0000000002017300200000006f72672e667265656465736b746f702e73797374656d64312e4d616e616765720000000000000000"
          "030173000e000000476574556e69744279504944464400000801670001680000090175000100000000000000")
CALL_SS = ("6c01000135000000040000007800000001016f002d0000002f6f72672f667265656465736b746f702f73797374656d64312f756e69"
           "742f617278645f326573657276696365000000020173001f0000006f72672e667265656465736b746f702e444275732e50726f70"
           "657274696573000301730003000000476574000000000008016700027373001d0000006f72672e667265656465736b746f702e73"
           "797374656d64312e556e69740000000c000000496e766f636174696f6e494400")
RET_OSAY = ("6c0200015c000000e903000012000000050175000100000008016700046f736179000000000000002d0000002f6f72672f66726565"
            "6465736b746f702f73797374656d64312f756e69742f617278645f3265736572766963650000000c000000617278642e7365727669"
            "63650000000010000000000102030405060708090a0b0c0d0e0f")


class Bus(unittest.TestCase):
    def test_calls_mirror_the_rust_encoder_and_parse_back(self):
        data = wire.call(3, "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager", "GetUnitByPIDFD", [("h", 0)])
        self.assertEqual(data.hex(), CALL_H)
        self.assertEqual(wire.message_len(data), len(data))
        kind, serial, fields, body = wire.parse(data)
        self.assertEqual((kind, serial, fields[3], fields[8], fields[9]), (1, 3, "GetUnitByPIDFD", "h", 1))
        self.assertEqual(wire.call_args("h", body), [0])
        get = wire.call(4, wire.UNIT_OBJECT, "org.freedesktop.DBus.Properties", "Get",
                        [("s", "org.freedesktop.systemd1.Unit"), ("s", "InvocationID")])
        self.assertEqual(get.hex(), CALL_SS)
        kind, serial, fields, body = wire.parse(get)
        self.assertEqual((fields[1], fields[8]), (wire.UNIT_OBJECT, "ss"))
        self.assertEqual(wire.call_args("ss", body), ["org.freedesktop.systemd1.Unit", "InvocationID"])

    def test_replies_are_the_golden_vectors(self):
        data = wire.method_return(1001, 1, "osay", wire.osay(wire.UNIT_OBJECT, "arxd.service", bytes(range(16))))
        self.assertEqual(data.hex(), RET_OSAY)
        kind, serial, fields, _ = wire.parse(data)
        self.assertEqual((kind, serial, fields[5], fields[8]), (2, 1001, 1, "osay"))
        self.assertEqual(wire.variant("u", 77).hex(), "017500004d000000")
        self.assertEqual(wire.variant("b", False).hex(), "0162000000000000")
        kind, _, fields, body = wire.parse(wire.error(1005, 5))
        self.assertEqual((kind, fields[5], body), (3, 5, b""))
        with self.assertRaises(ValueError):
            wire.message_len(b"B" + data[1:16])

    def test_the_sasl_reply_shape_is_what_b1_accepts(self):
        self.assertTrue(re.fullmatch(rb"OK [0-9a-f]{32}\r\n", b"OK " + b"0" * 32 + b"\r\n"))


class Seccomp(unittest.TestCase):
    """A tiny classic-BPF evaluator over the exact programs the harness loads."""

    @staticmethod
    def run_program(insns, nr, args=(0,) * 6, arch=wire.AUDIT_ARCH_X86_64):
        data = struct.pack("<iI", nr, arch) + struct.pack("<Q", 0) + b"".join(struct.pack("<Q", a) for a in args)
        pc, acc = 0, 0
        while True:
            code, jt, jf, k = struct.unpack("<HBBI", insns[pc])
            if code == wire.LD_ABS:
                (acc,) = struct.unpack_from("<I", data, k)
                pc += 1
            elif code == wire.JEQ:
                pc += 1 + (jt if acc == k else jf)
            elif code == wire.RET:
                return k
            else:
                raise AssertionError(code)

    def test_rules_match_only_their_syscall_and_arguments(self):
        p = wire.program([("prctl", {0: 24, 1: 6}, 1), ("setgroups", {}, 0), ("execveat", {}, 13)])
        run = self.run_program
        self.assertEqual(run(p, 157, (24, 6, 0, 0, 0, 0)), wire.ERRNO | 1)
        self.assertEqual(run(p, 157, (24, 0, 0, 0, 0, 0)), wire.ALLOW, "the CAP_CHOWN drop passes")
        self.assertEqual(run(p, 157, (23, 6, 0, 0, 0, 0)), wire.ALLOW, "PR_CAPBSET_READ passes")
        self.assertEqual(run(p, 116), wire.ERRNO, "errno 0 fakes success")
        self.assertEqual(run(p, 322), wire.ERRNO | 13)
        self.assertEqual(run(p, 59), wire.ALLOW)
        self.assertEqual(run(p, 117), wire.ALLOW)
        self.assertEqual(run(p, 116, arch=0x40000003), wire.KILL_PROCESS)
        self.assertEqual(run(wire.program([]), 1), wire.ALLOW)


if __name__ == "__main__":
    unittest.main()
