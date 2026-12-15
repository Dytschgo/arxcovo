"""Offline Proof 3 verdicts: one synthetic passing transcript and its mutations."""

import copy
import hashlib
import struct
import itertools
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evidence  # noqa: E402
from protocol import ProofError  # noqa: E402

NONCE = bytes(range(32))
SECOND = bytes(reversed(NONCE))
SHA = "ab" * 32
# Independently spell the classic BPF bytes, including both branch offsets.
FILTER = b"".join(struct.pack("<HBBI", *row) for row in (
    (32, 0, 0, 4), (21, 1, 0, 0xc000003e), (6, 0, 0, 0x80000000), (32, 0, 0, 0),
    (53, 2, 0, 0x40000000), (53, 0, 2, 512), (53, 1, 0, 548), (6, 0, 0, 0x80000000),
    (21, 0, 10, 157), (32, 0, 0, 16), (21, 13, 0, 28), (21, 0, 4, 8),
    (32, 0, 0, 24), (21, 0, 10, 0), (32, 0, 0, 28), (21, 9, 8, 0),
    (21, 0, 8, 47), (32, 0, 0, 24), (21, 5, 6, 2), (21, 4, 0, 272),
    (21, 3, 0, 308), (21, 0, 3, 56), (32, 0, 0, 16), (69, 0, 1, 0x7e020080),
    (6, 0, 0, 0x50001), (6, 0, 0, 0x7fff0000)))


def serving(pid):
    tids = [pid, pid + 500]
    return dict(attempts=1, census=tids, census_after=tids.copy(),
                threads=[dict(tid=t, seccomp=2, filters=1, nnp=1, cap_inh=0, cap_amb=0,
                              cap_prm=193, cap_eff=65, cap_bnd=449, filter_len=26,
                              filter=FILTER.hex(), next=-2) for t in tids])


def common(phase):
    gid = 1072 if phase == "A" else 1073
    lookup = dict(active="active", sub="running", result="success", main_pid=150,
                  exec_main_start=5000, inactive_exit=4000, active_enter=6000,
                  invocation="ab" * 16, n_restarts=0, restart="no")
    manager = dict(baseline_environment=list(evidence.BASELINE), unit_object=evidence.UNIT_OBJECT)
    manager.update(secure_bits=0, no_new_privileges=1, capability_bounding_set=449,
                       ambient_capabilities=0)
    nss = dict(forward=dict(uid=1061, gid=gid), reverse=dict(uid=1061, gid=gid, same_login=True),
               primary_group=dict(gid=gid, members=0, member=False), groups=[gid, 1074],
               sudo=dict(gid=27, members=0, member=False), wheel=None,
               credentials=dict(uid=[981]*4, gid=[981]*4, groups=[], nnp=1, cap_eff="0"*16))
    return dict(schema=evidence.SCHEMA, phase=phase, nonce=(NONCE if phase == "A" else SECOND).hex(),
                boot_id=phase.lower()*32, manager=manager, nss=json.dumps(nss),
                lookup=dict(first=lookup, last=lookup.copy()),
                tracer=dict(seccomp=0, nnp=0, cap_eff=0x280000, securebits=0, ptrace_scope=1,
                            seccomp_filter=True, checkpoint_restore=True))


def disagreement():
    b = common("B")
    a = refused_case(Clock(), snap(), 3)
    f = a["final"]
    f["stop_post"][0]["status"] = 0
    a["receipt"] = evidence.done_receipt(b["boot_id"], f["invocation"], SHA)
    start = f["exec_main_start"]
    conn = dict(fd=6, accepted=start+100, recv=114, recv_calls=1, request_eof=start+200,
                sent=224, send_calls=1, sent_at=start+300, shutdown_at=start+400, closed_at=0,
                client_tid=201, client_fd=8, received=224, received_at=start+500, eof_at=start+600, rechecks=2, client_closed_at=start+700)
    b.update(activation=a, exchange=dict(candidate=f["exec_main_pid"], census=[150], attempts=1,
             threads_seen=3, stops=400, unknown=0, client_teardown_esrch=0,
             lost=False, overflow=False, detached=True,
             connections=[conn]))
    return b


def evaluate(a, b=None):
    return evidence.evaluate(evidence.parse(raw(a), NONCE, "A"),
                             evidence.parse(raw(disagreement() if b is None else b), SECOND, "B"), SHA)


class Clock:
    def __init__(self):
        self.now = 1_000_000
        self.pids = itertools.count(200)
        self.ids = itertools.count(1)

    def tick(self):
        self.now += 1_000
        return self.now

    def pid(self):
        return next(self.pids)

    def invocation(self):
        return f"{next(self.ids):032x}"


def post(pid=0, start=0, exit=0, code=0, status=0):
    return {"path": evidence.ARXD, "argv": list(evidence.POST_ARGV), "pid": pid, "start": start,
            "exit": exit, "code": code, "status": status}


def snap(**fields):
    base = {"active": "inactive", "sub": "dead", "result": "success", "main_pid": 0, "control_pid": 0,
            "exec_main_pid": 0, "exec_main_code": 0, "exec_main_status": 0, "exec_main_start": 0,
            "exec_main_exit": 0, "inactive_exit": 0, "active_enter": 0, "invocation": "", "restart_mode": "normal",
            "n_restarts": 0, "stop_post": [post()]}
    assert fields.keys() <= base.keys()
    return base | fields


def activation(pre, final, **fields):
    base = {"start_job": True, "complete": True, "reload_before": True, "reload_mid": None,
            "seen_running": True, "endpoint_live": True, "endpoint_at_crash": None, "pre": pre,
            "running": None, "crash": None, "restart": None, "final": final,
            "endpoint_after": False, "activation_dirs_after": 0, "state_changed": True}
    active = fields.get("running")
    restarted = fields.get("restart")
    base.update(watch=True, published=bool(active), runtime_entries=0, committing=False,
                job="done" if active else "failed", receipt_before=None, receipt=None, crash_receipt=None,
                serving=serving(active["main_pid"]) if active else None,
                restarted_serving=serving(restarted["main_pid"]) if restarted else None)
    return base | fields


def running(clock, n_restarts=0, inactive_exit=None):
    # I (left inactive) < L (main spawned) < A (READY: entered active).
    i = inactive_exit if inactive_exit is not None else clock.tick()
    main = clock.pid()
    start = clock.tick()
    return snap(active="active", sub="running", main_pid=main, exec_main_pid=main,
                exec_main_start=start, inactive_exit=i, active_enter=clock.tick(),
                invocation=clock.invocation(), n_restarts=n_restarts)


def stopped(clock, r, status=0, post_status=0, **fields):
    x = clock.tick()
    u = clock.tick()
    return snap(exec_main_pid=r["exec_main_pid"], exec_main_code=1, exec_main_status=status,
                exec_main_start=r["exec_main_start"], exec_main_exit=x, inactive_exit=r["inactive_exit"],
                active_enter=r["active_enter"], invocation=r["invocation"], n_restarts=r["n_restarts"],
                stop_post=[post(clock.pid(), u, clock.tick(), 1, post_status)]) | fields


def stop_case(clock, pre, **fields):
    r = running(clock)
    return activation(pre, stopped(clock, r), running=r, **fields)


def refused_case(clock, pre, status, **fields):
    i = clock.tick()
    l = clock.tick()
    x = clock.tick()
    u = clock.tick()
    final = snap(active="failed", sub="failed", result="exit-code", exec_main_pid=clock.pid(),
                 exec_main_code=1, exec_main_status=status, exec_main_start=l, exec_main_exit=x,
                 inactive_exit=i, active_enter=pre["active_enter"], invocation=clock.invocation(),
                 n_restarts=pre["n_restarts"],
                 stop_post=[post(clock.pid(), u, clock.tick(), 1, status)])
    return activation(pre, final, seen_running=False, endpoint_live=False, state_changed=False, **fields)


def crash_case(clock, pre):
    r = running(clock)
    x = clock.tick()
    u = clock.tick()
    p = post(clock.pid(), u, clock.tick(), 1, 0)
    c = snap(active="activating", sub="auto-restart", result="signal", exec_main_pid=r["main_pid"],
             exec_main_code=2, exec_main_status=9, exec_main_start=r["exec_main_start"], exec_main_exit=x,
             inactive_exit=clock.tick(), active_enter=r["active_enter"], invocation=r["invocation"],
             n_restarts=r["n_restarts"], stop_post=[p])
    n = running(clock, n_restarts=1, inactive_exit=c["inactive_exit"])
    return activation(pre, stopped(clock, n), running=r, crash=c, restart=n, endpoint_at_crash=False)


def trace(kind):
    if kind == evidence.REFUSE:
        return {"exit": 3, "signal": None, "count": 9, "syscalls": [0, 39, 41, 42, 231], "last": 231,
                "exit_group_arg": 3}
    if kind == evidence.BODY_REFUSED:
        return {"exit": 7, "signal": None, "count": 140, "syscalls": [0, 1, 3, 9, 13, 158, 218, 231, 257],
                "last": 231, "exit_group_arg": 7}
    status = 0 if kind == evidence.ACCEPT else 2
    return {"exit": status, "signal": None, "count": 120, "syscalls": [0, 1, 9, 13, 39, 158, 218, 231],
            "last": 231, "exit_group_arg": status}


def after(a):
    # The driver samples the next `pre` before ResetFailedUnit/Reload/StartUnit:
    # PID 1 still reports exactly the previous activation's settled record.
    return copy.deepcopy(a["final"])


def passing():
    clock = Clock()
    life = {}
    life["cold_start"] = stop_case(clock, snap(stop_post=[post()]))
    life["failed_start"] = refused_case(clock, after(life["cold_start"]), evidence.LAYOUT)
    life["clean_stop"] = stop_case(clock, after(life["failed_start"]))
    life["crash_restart"] = crash_case(clock, after(life["clean_stop"]))
    life["daemon_reload"] = stop_case(clock, after(life["crash_restart"]), reload_mid=True)
    environment = {}
    pre = after(life["daemon_reload"])
    for name, entry in evidence.ENVIRONMENT.items():
        if name in evidence.FILTERED:
            # PID 1 strips the entry in SetEnvironment; nothing is started.
            environment[name] = {"manager_environment": list(evidence.BASELINE), "activation": None,
                                 "restored_environment": list(evidence.BASELINE)}
            continue
        a = refused_case(clock, pre, 3)
        environment[name] = {"manager_environment": evidence._merge(evidence.BASELINE, entry),
                             "activation": a, "restored_environment": list(evidence.BASELINE)}
        pre = after(a)
    common_a = common("A")
    receipt = None
    for name, row in life.items():
        if name != "failed_start":
            if name == "crash_restart":
                row["crash_receipt"] = evidence.done_receipt(common_a["boot_id"], row["crash"]["invocation"], SHA)
            row["receipt_before"] = receipt
            receipt = evidence.done_receipt(common_a["boot_id"], row["final"]["invocation"], SHA)
            row["receipt"] = receipt
    for row in environment.values():
        if row["activation"]:
            row["activation"].update(receipt_before=receipt, receipt=receipt)
    return {
        **common_a,
        "lifecycle": life, "environment": environment,
        "direct": {name: trace(kind) for name, kind in evidence.DIRECT.items()},
    }


def evidence_snap():
    return snap()


def raw(summary):
    return json.dumps(summary).encode("ascii")


class Verdicts(unittest.TestCase):
    def check(self, mutate, label):
        summary = passing()
        mutate(summary)
        with self.assertRaises(ProofError) as caught:
            evaluate(summary)
        self.assertEqual(caught.exception.label, label)
        self.assertRegex(caught.exception.label, r"^[a-zA-Z0-9_ -]+$")

    def test_synthetic_transcript_passes_every_case(self):
        verdict = evaluate(passing())
        self.assertEqual(set(verdict["lifecycle"]), {"cold_start", "failed_start", "clean_stop", "crash",
                                                     "auto_restart", "daemon_reload"})
        self.assertEqual(len(verdict["environment"]), 10)
        self.assertEqual(len(verdict["direct"]), 20)
        self.assertEqual(json.loads(json.dumps(verdict)), verdict)

    def test_six_cases_map_to_five_activations(self):
        self.assertEqual(set(evidence.CASES.values()), set(evidence.LIFECYCLE))
        self.assertEqual(len(evidence.CASES), 6)

    def test_exit_three_alone_never_passes_a_refusal(self):
        # ExitCode::Config is also 3: a refusal with post-entry runtime fails.
        def mutate(s):
            s["direct"]["b1_wrong_tag"]["syscalls"] = [0, 39, 158, 218, 231]
        self.check(mutate, "direct b1_wrong_tag post-entry-effects")

        def environment(s):
            s["environment"]["lc_all"]["activation"]["state_changed"] = True
        self.check(environment, "environment lc_all post-entry-effects")

        def ready(s):
            s["environment"]["term"]["activation"]["seen_running"] = True
        self.check(ready, "environment term role1-effects")

    def test_refusal_requires_exit_group_three_last(self):
        def mutate(s):
            s["direct"]["run_wrong_tag"]["last"] = 60
        self.check(mutate, "direct run_wrong_tag exit-group")

        def status(s):
            t = s["direct"]["run_extra_argument"]
            t["exit"] = t["exit_group_arg"] = 1
        self.check(status, "direct run_extra_argument refusal-status")

        def signal(s):
            t = s["direct"]["b1_environment"]
            t["signal"], t["exit"] = 4, None
        self.check(signal, "direct b1_environment exit")

    def test_body_refusals_need_startup_exit_seven_and_no_effects(self):
        def mutate(s):
            s["direct"]["role3_exact"]["syscalls"] = [0, 39, 231]
        self.check(mutate, "direct role3_exact post-entry-startup")

        # Both documented startup markers are required: omitting either one alone refuses.
        for name in ("role3_exact", "role4_exact"):
            for marker in sorted(evidence.STARTUP_SYSCALLS):
                def omitted(s, name=name, marker=marker):
                    t = s["direct"][name]
                    t["syscalls"] = [n for n in t["syscalls"] if n != marker]
                self.check(omitted, f"direct {name} post-entry-startup")

        for name in ("role3_exact", "role4_exact"):
            for status in (0, 3, 101, 126):
                def wrong(s, status=status, name=name):
                    t = s["direct"][name]
                    t["exit"] = t["exit_group_arg"] = status
                self.check(wrong, f"direct {name} body-refused-status")

            def panic(s, name=name):
                t = s["direct"][name]
                t["signal"], t["exit"] = 6, None
            self.check(panic, f"direct {name} exit")

            def terminal(s, name=name):
                s["direct"][name]["exit_group_arg"] = 3
            self.check(terminal, f"direct {name} exit-group")

            for effect in (59, 322, 56, 435, 57, 58, 41, 42, 298, 126, 117, 87):
                def effects(s, effect=effect, name=name):
                    t = s["direct"][name]
                    t["syscalls"] = sorted(set(t["syscalls"]) | {effect})
                self.check(effects, f"direct {name} body-effects")

            def saturated(s, name=name):
                t = s["direct"][name]
                # Exactly the driver's cap of distinct numbers, none of them an effect.
                quiet = [n for n in range(1024) if n not in evidence.BODY_FORBIDDEN | {158, 218, 231}]
                t["syscalls"] = sorted([158, 218, 231] + quiet[:253])
                t["count"] = 4096
            self.check(saturated, f"direct {name} saturated-syscalls")

        def ordinary(s):
            t = s["direct"]["ordinary_dispatch"]
            t["exit"] = t["exit_group_arg"] = 3
        self.check(ordinary, "direct ordinary_dispatch ordinary-status")

    def test_unexpected_lifecycle_exit_codes(self):
        def failed(s):
            s["lifecycle"]["failed_start"]["final"]["exec_main_status"] = 3
        self.check(failed, "lifecycle failed_start role1-exit")

        def post_status(s):
            s["lifecycle"]["clean_stop"]["final"]["stop_post"][0]["status"] = 3
        self.check(post_status, "lifecycle clean_stop role2-exit")

        def killed(s):
            s["lifecycle"]["crash_restart"]["crash"]["exec_main_status"] = 15
        self.check(killed, "lifecycle crash role1-killed")

        def env_status(s):
            s["environment"]["mainpidfdid"]["activation"]["final"]["exec_main_status"] = 7
        self.check(env_status, "environment mainpidfdid role1-exit")

    def test_freshness_and_activation_floor(self):
        def stale(s):
            f = s["lifecycle"]["cold_start"]["final"]
            f["stop_post"][0]["start"] = f["exec_main_exit"]
        self.check(stale, "lifecycle cold_start role2-freshness")

        def floor(s):
            s["lifecycle"]["clean_stop"]["running"]["inactive_exit"] = 1
        self.check(floor, "lifecycle clean_stop activation-floor")

        def unrefreshed(s):
            a = s["lifecycle"]["crash_restart"]
            a["crash"]["inactive_exit"] = a["running"]["inactive_exit"]
            a["restart"]["inactive_exit"] = a["final"]["inactive_exit"] = a["running"]["inactive_exit"]
        self.check(unrefreshed, "lifecycle crash refreshed-floor")

        def mode(s):
            s["lifecycle"]["daemon_reload"]["running"]["restart_mode"] = "direct"
        self.check(mode, "lifecycle daemon_reload restart-mode")

    def test_lifecycle_effects_and_reload(self):
        def cleanup(s):
            s["lifecycle"]["clean_stop"]["endpoint_after"] = True
        self.check(cleanup, "lifecycle clean_stop role2-cleanup")

        def reload(s):
            s["lifecycle"]["daemon_reload"]["reload_mid"] = None
        self.check(reload, "lifecycle daemon_reload reload")

        def restart(s):
            s["lifecycle"]["crash_restart"]["restart"]["n_restarts"] = 0
        self.check(restart, "lifecycle auto_restart restart-count")

        def first(s):
            s["lifecycle"]["cold_start"]["pre"]["inactive_exit"] = 5
        self.check(first, "lifecycle cold_start first-activation")

        def unsettled(s):
            s["lifecycle"]["failed_start"]["complete"] = False
        self.check(unsettled, "lifecycle failed_start settled")

        def prevented(s):
            s["lifecycle"]["failed_start"]["final"]["n_restarts"] = 1
        self.check(prevented, "lifecycle failed_start restart-prevented")

    def test_missing_observer_evidence(self):
        def no_post(s):
            s["lifecycle"]["cold_start"]["final"]["stop_post"] = []
        self.check(no_post, "lifecycle cold_start role2-record")

        def no_running(s):
            s["lifecycle"]["clean_stop"]["running"] = None
        self.check(no_running, "lifecycle clean_stop role1-ready")

        def no_endpoint(s):
            s["lifecycle"]["daemon_reload"]["endpoint_live"] = False
        self.check(no_endpoint, "lifecycle daemon_reload post-entry-effects")

        def no_crash(s):
            s["lifecycle"]["crash_restart"]["crash"] = None
        self.check(no_crash, "lifecycle crash auto-restart-state")

        def vector(s):
            s["lifecycle"]["cold_start"]["final"]["stop_post"][0]["argv"][0] = "arxd"
        self.check(vector, "lifecycle cold_start role2-vector")

    def test_environment_injection_and_restore(self):
        def injected(s):
            s["environment"]["language"]["manager_environment"] = list(evidence.BASELINE)
        self.check(injected, "environment language injected")

        def restored(s):
            s["environment"]["no_color"]["restored_environment"].append("NO_COLOR=1")
        self.check(restored, "environment no_color restored")

        def baseline(s):
            s["manager"]["baseline_environment"] = list(reversed(evidence.BASELINE))
        self.check(baseline, "boot A manager baseline-environment")

    def test_every_snapshot_requires_normal_restart_mode(self):
        for path in (("lifecycle", "crash_restart", "crash"), ("lifecycle", "crash_restart", "restart"),
                     ("lifecycle", "clean_stop", "final"), ("lifecycle", "cold_start", "pre")):
            def mutate(s, path=path):
                s[path[0]][path[1]][path[2]]["restart_mode"] = "direct"
            label = {"crash_restart": "crash", "clean_stop": "clean_stop", "cold_start": "cold_start"}[path[1]]
            with self.subTest(path=path):
                self.check(mutate, f"lifecycle {label} restart-mode")

        def environment(s):
            s["environment"]["term"]["activation"]["final"]["restart_mode"] = "debug"
        self.check(environment, "environment term restart-mode")

    def test_final_is_bound_to_the_running_main_record(self):
        for key, value in (("exec_main_start", 1), ("exec_main_pid", 4242), ("invocation", "f" * 32),
                           ("active_enter", 1), ("inactive_exit", 2), ("n_restarts", 1)):
            def mutate(s, key=key, value=value):
                s["lifecycle"]["clean_stop"]["final"][key] = value
            with self.subTest(key=key):
                self.check(mutate, "lifecycle clean_stop same-activation")

        def restart_final(s):
            a = s["lifecycle"]["crash_restart"]
            a["final"]["exec_main_pid"] = a["running"]["exec_main_pid"]
        self.check(restart_final, "lifecycle auto_restart same-activation")

        def exit_before_ready(s):
            f = s["lifecycle"]["daemon_reload"]["final"]
            f["exec_main_exit"] = f["active_enter"]
        self.check(exit_before_ready, "lifecycle daemon_reload role1-exit")

    def test_collected_unit_reloaded_blank_fails(self):
        # PID 1 collected an unreferenced inactive unit and a property read
        # loaded a fresh object: inactive/dead/success with no record at all.
        for name in ("cold_start", "clean_stop", "daemon_reload"):
            def mutate(s, name=name):
                s["lifecycle"][name]["final"] = evidence_snap()
            with self.subTest(name=name):
                self.check(mutate, f"lifecycle {name} same-activation")

        def crash(s):
            s["lifecycle"]["crash_restart"]["final"] = evidence_snap()
        self.check(crash, "lifecycle auto_restart same-activation")

    def test_crash_is_bound_to_the_running_main_record(self):
        for key, value in (("exec_main_start", 1), ("exec_main_pid", 4242), ("invocation", "e" * 32),
                           ("active_enter", 3), ("control_pid", 5)):
            def mutate(s, key=key, value=value):
                s["lifecycle"]["crash_restart"]["crash"][key] = value
            with self.subTest(key=key):
                self.check(mutate, "lifecycle crash same-activation")

        def state(s):
            s["lifecycle"]["crash_restart"]["crash"]["active"] = "failed"
        self.check(state, "lifecycle crash auto-restart-state")

        def early(s):
            a = s["lifecycle"]["crash_restart"]
            # Spawned no later than Role 2's exit: not the restart's own main.
            a["restart"]["exec_main_start"] = a["crash"]["stop_post"][0]["exit"]
        self.check(early, "lifecycle auto_restart new-main")

    def test_running_needs_pid1_ready_record_and_flushed_restarts(self):
        def ready(s):
            r = s["lifecycle"]["clean_stop"]["running"]
            r["active_enter"] = r["exec_main_start"]
        self.check(ready, "lifecycle clean_stop role1-ready")

        def exited(s):
            s["lifecycle"]["cold_start"]["running"]["exec_main_code"] = 1
        self.check(exited, "lifecycle cold_start role1-main")

        def count(s):
            a = s["lifecycle"]["daemon_reload"]
            a["running"]["n_restarts"] = a["final"]["n_restarts"] = 2
        self.check(count, "lifecycle daemon_reload restart-count")

    def test_ready_between_polls_still_fails_a_refusal(self):
        # The polls missed active/running, but PID 1 recorded READY.
        def environment(s):
            a = s["environment"]["extra_entry"]["activation"]
            a["final"]["active_enter"] = a["final"]["exec_main_exit"] - 1
        self.check(environment, "environment extra_entry role1-effects")

        def failed(s):
            a = s["lifecycle"]["failed_start"]
            a["final"]["active_enter"] = a["final"]["exec_main_exit"] - 1
        self.check(failed, "lifecycle failed_start pre-ready")

    def test_ordinary_dispatch_requires_usage_status_two(self):
        summary = passing()
        self.assertEqual(summary["direct"]["ordinary_dispatch"]["exit"], evidence.USAGE)
        self.assertEqual(summary["direct"]["ordinary_dispatch"]["exit_group_arg"], 2)
        evaluate(summary)
        for status in (101, 1, 0, 3):
            def mutate(s, status=status):
                t = s["direct"]["ordinary_dispatch"]
                t["exit"] = t["exit_group_arg"] = status
            with self.subTest(status=status):
                self.check(mutate, "direct ordinary_dispatch ordinary-status")

        def group(s):
            s["direct"]["ordinary_dispatch"]["exit_group_arg"] = 101
        self.check(group, "direct ordinary_dispatch exit-group")

    def test_mainpid_is_filtered_and_mainpidfdid_injected(self):
        verdict = evaluate(passing())
        self.assertEqual(verdict["environment"]["mainpid"], "filtered")
        self.assertEqual(verdict["environment"]["mainpidfdid"], "refused")
        self.assertEqual(evidence.FILTERED, frozenset({"mainpid"}))

        def kept(s):
            s["environment"]["mainpid"]["manager_environment"] = evidence._merge(evidence.BASELINE, "MAINPID=1")
        self.check(kept, "environment mainpid filtered")

        def started(s):
            s["environment"]["mainpid"]["activation"] = copy.deepcopy(
                s["environment"]["mainpidfdid"]["activation"])
        self.check(started, "environment mainpid not-started")

        def unrestored(s):
            s["environment"]["mainpid"]["restored_environment"] = []
        self.check(unrestored, "environment mainpid restored")

        def dropped(s):
            s["environment"]["mainpidfdid"]["manager_environment"] = list(evidence.BASELINE)
        self.check(dropped, "environment mainpidfdid injected")

        def skipped(s):
            s["environment"]["mainpidfdid"]["activation"] = None
        self.check(skipped, "environment mainpidfdid activation")

    def test_fixture_is_continuous_with_fifteen_distinct_invocations(self):
        summary = passing()
        chain = evidence._chain(summary)
        self.assertEqual([label for label, _, _ in chain][:6], [
            "lifecycle cold_start", "lifecycle failed_start", "lifecycle clean_stop",
            "lifecycle crash_restart", "lifecycle daemon_reload", "environment lang_altered"])
        self.assertEqual(len(chain), 14)
        self.assertNotIn("environment mainpid", [label for label, _, _ in chain])
        for (_, _, previous), (_, _, current) in zip(chain, chain[1:]):
            self.assertEqual(current["pre"], previous["final"])
        ids = [a[key]["invocation"] for _, _, a in chain for key in ("running", "crash", "restart", "final")
               if a[key] is not None]
        self.assertEqual(len(set(ids)), 15)

    def test_copied_lifecycle_case_fails(self):
        # Each case passes alone; only the order of the transcript exposes it.
        def mutate(s):
            s["lifecycle"]["clean_stop"] = copy.deepcopy(s["lifecycle"]["cold_start"])
        self.check(mutate, "lifecycle clean_stop continuity")

        def rebased(s):
            # Re-based on the previous record, the copy's main record is stale.
            life = s["lifecycle"]
            life["clean_stop"] = copy.deepcopy(life["cold_start"])
            life["clean_stop"]["pre"] = copy.deepcopy(life["failed_start"]["final"])
        self.check(rebased, "lifecycle clean_stop activation-floor")

    def test_duplicated_environment_activation_fails(self):
        def mutate(s):
            a = s["environment"]["lang_altered"]["activation"]
            for name in evidence.ENVIRONMENT:
                if name not in evidence.FILTERED:
                    s["environment"][name]["activation"] = copy.deepcopy(a)
        self.check(mutate, "environment language continuity")

    def test_broken_unit_continuity_fails(self):
        chain = [(label, name) for label, name, _ in evidence._chain(passing())]
        for label, name in chain[1:]:
            def mutate(s, name=name):
                row = s["lifecycle"][name] if name in s["lifecycle"] else s["environment"][name]["activation"]
                row["pre"]["sub"] = "reloading"
            with self.subTest(case=label):
                self.check(mutate, f"{label} continuity")
        # Every PID 1 field the cases do not already bind on `pre`.
        for key, change in (("active", "failed"), ("sub", "failed"), ("result", "exit-code"), ("main_pid", 7),
                            ("control_pid", 7), ("exec_main_pid", 4242), ("exec_main_code", 2),
                            ("exec_main_status", 9), ("exec_main_start", -1), ("exec_main_exit", -1),
                            ("inactive_exit", -1), ("active_enter", -1), ("invocation", "d" * 32),
                            ("n_restarts", 0), ("stop_post", [])):
            def field(s, key=key, change=change):
                pre = s["lifecycle"]["daemon_reload"]["pre"]
                pre[key] = pre[key] + change if type(change) is int and change < 0 else change
            with self.subTest(key=key):
                self.check(field, "lifecycle daemon_reload continuity")

        def post(s):
            s["environment"]["lc_ctype"]["activation"]["pre"]["stop_post"][0]["pid"] += 1
        self.check(post, "environment lc_ctype continuity")

    def test_reused_invocation_fails(self):
        def restart(s):
            # The automatic restart kept the crashed run's ID.
            a = s["lifecycle"]["crash_restart"]
            a["restart"]["invocation"] = a["final"]["invocation"] = a["running"]["invocation"]
            s["lifecycle"]["daemon_reload"]["pre"]["invocation"] = a["running"]["invocation"]
        self.check(restart, "lifecycle auto_restart invocation")

        def across(source, target, then):
            def mutate(s):
                reused = source(s)["final"]["invocation"]
                a = target(s)
                for row in ("running", "crash", "restart", "final"):
                    if a[row] is not None:
                        a[row]["invocation"] = reused
                then(s)["pre"]["invocation"] = reused
            return mutate

        life = lambda name: lambda s: s["lifecycle"][name]  # noqa: E731
        env = lambda name: lambda s: s["environment"][name]["activation"]  # noqa: E731
        for label, mutate in (
                ("lifecycle to environment", across(life("cold_start"), env("lc_ctype"), env("term"))),
                ("environment to environment", across(env("language"), env("colorterm"), env("no_color"))),
                ("lifecycle to lifecycle", across(life("cold_start"), life("daemon_reload"), env("lang_altered"))),
                ("failed start to environment", across(life("failed_start"), env("extra_entry"),
                                                       env("mainpidfdid")))):
            with self.subTest(case=label):
                self.check(mutate, "activations invocation-distinct")

        def crash_id(s):
            # The crashed run's ID reused by a later environment activation.
            reused = s["lifecycle"]["crash_restart"]["crash"]["invocation"]
            s["environment"]["no_color"]["activation"]["final"]["invocation"] = reused
            s["environment"]["extra_entry"]["activation"]["pre"]["invocation"] = reused
        self.check(crash_id, "activations invocation-distinct")

    def test_altered_lang_replaces_the_baseline_entry(self):
        merged = evidence._merge(evidence.BASELINE, "LANG=C")
        self.assertEqual(merged, ["LANG=C", evidence.BASELINE[1]])


class Differential(unittest.TestCase):
    def mutations(self, pick, bad):
        for key, value in bad.items():
            a, b = passing(), disagreement()
            row = pick(a, b)
            with self.subTest(field=key):
                self.assertNotEqual(row[key], value)
                row[key] = value
                with self.assertRaises(ProofError):
                    evaluate(a, b)

    def test_stable_all_thread_census_and_exact_policy(self):
        self.assertEqual(hashlib.sha256(FILTER).hexdigest(), evidence.FILTER_SHA256)
        for name in evidence.SERVING:
            def selected(a, b):
                return a["lifecycle"][name]["serving"]
            self.mutations(selected, dict(attempts=0, census=[500], census_after=[], threads=[]))
            self.mutations(lambda a, b: selected(a, b)["threads"][1],
                           dict(tid=1, seccomp=0, filters=2, nnp=0, cap_bnd=193, cap_inh=1, cap_amb=1,
                                cap_prm=449, cap_eff=2, filter="00"*208, filter_len=25, next=-1))
        self.mutations(lambda a, b: a["lifecycle"]["crash_restart"]["restarted_serving"]["threads"][0],
                       dict(cap_prm=0x100, cap_eff=0x100, cap_bnd=0))
        self.mutations(lambda a, b: a["manager"], dict(secure_bits=1, no_new_privileges=0,
                                                       capability_bounding_set=193, ambient_capabilities=1))

    def test_both_tracers_and_lookup_identity(self):
        for i in (0, 1):
            self.mutations(lambda *boots: boots[i]["manager"], dict(secure_bits=1, no_new_privileges=0,
                           capability_bounding_set=193, ambient_capabilities=1))
            self.mutations(lambda *boots: boots[i]["tracer"],
                           dict(nnp=1, securebits=1, seccomp=2, cap_eff=1 << 19, ptrace_scope=3,
                                seccomp_filter=False, checkpoint_restore=False))
            self.mutations(lambda *boots: boots[i]["lookup"]["last"],
                           dict(main_pid=151, invocation="ef"*16, n_restarts=1, restart="always",
                                active="failed", sub="exited", active_enter=6001, exec_main_start=5001,
                                inactive_exit=4001, result="signal"))
            a, b = passing(), disagreement()
            for row in (a, b)[i]["lookup"].values():
                row["active_enter"] = 2_000_000
            with self.assertRaises(ProofError):
                evaluate(a, b)

    def test_receipts_are_fresh_and_canonical(self):
        for name in evidence.SERVING:
            self.mutations(lambda a, b: a["lifecycle"][name], dict(receipt=None, committing=True))
        self.mutations(lambda a, b: a["lifecycle"]["crash_restart"], dict(crash_receipt="stale"))
        self.mutations(lambda a, b: b["activation"]["pre"], dict(active="active", main_pid=2, exec_main_exit=1))
        self.mutations(lambda a, b: b["activation"], dict(endpoint_at_crash=True, receipt_before="stale", committing=True,
                       receipt=None, job="done", endpoint_after=True, seen_running=True, endpoint_live=True,
                       activation_dirs_after=1, published=True, watch=False, runtime_entries=1, state_changed=True))
        self.mutations(lambda a, b: b["activation"]["final"], dict(active_enter=1, exec_main_status=7,
                       exec_main_code=2, n_restarts=1, invocation=""))
        self.mutations(lambda a, b: b["activation"]["final"]["stop_post"][0],
                       dict(status=3, code=2, start=1, pid=0))
        for old, new in (("done", "open"), ("b"*32, "a"*32), ("0"*31+"1", "0"*31+"2"),
                         (SHA, "cd"*32), ("v1", "v1 "), ("generation", "generation ")):
            b = disagreement()
            receipt = b["activation"]["receipt"]
            b["activation"]["receipt"] = receipt.replace(old, new)
            with self.assertRaises(ProofError):
                evaluate(passing(), b)

    def test_teardown_count_is_a_required_u64(self):
        for value in (None, True, -1, 1 << 64, "1"):
            b = disagreement()
            if value is None:
                del b["exchange"]["client_teardown_esrch"]
            else:
                b["exchange"]["client_teardown_esrch"] = value
            with self.subTest(value=value), self.assertRaisesRegex(ProofError, "^summary exchange$"):
                evidence.parse(raw(b), SECOND, "B")

    def test_teardown_never_excuses_a_witness_failure(self):
        b = disagreement()
        b["exchange"].update(client_teardown_esrch=1, stops=12)
        self.assertEqual(evaluate(passing(), b), evaluate(passing()))
        for key, value in dict(detached=False, lost=True, overflow=True, unknown=1, stops=11).items():
            bad = copy.deepcopy(b)
            bad["exchange"][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ProofError, f"^boot B exchange {key}$"):
                evaluate(passing(), bad)
        for key, value in dict(received=223, eof_at=0, rechecks=1, client_closed_at=0).items():
            bad = copy.deepcopy(b)
            bad["exchange"]["connections"][0][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ProofError, "^boot B exchange completed$"):
                evaluate(passing(), bad)

    def test_exchange_timeout_precedes_fixed_lookup_loss_diagnostics(self):
        self.assertEqual(evidence.CHECK_BUDGET_US, 30_000_000)
        for result, label in (("exit-code", "lost-exit"), ("signal", "lost-signal"),
                              ("other-result", "lost")):
            for offset in (-1, 0, 1):
                b = disagreement()
                b["exchange"]["lost"] = True
                b["lookup"]["last"]["result"] = result
                final = b["activation"]["final"]
                end = final["exec_main_start"] + evidence.CHECK_BUDGET_US + offset
                final["exec_main_exit"] = end
                final["stop_post"][0].update(start=end+1, exit=end+2)
                expected = label if offset < 0 else "not-timeout"
                with self.subTest(result=result, offset=offset), self.assertRaisesRegex(
                        ProofError, f"^boot B exchange {expected}$"):
                    evaluate(passing(), b)

    def test_exchange_requires_matching_reply_eof_within_activation(self):
        self.mutations(lambda a, b: b["exchange"], dict(candidate=10, connections=[], stops=0,
                       unknown=1, overflow=True, lost=True, detached=False, census=[1], attempts=4, threads_seen=1))
        self.mutations(lambda a, b: b["exchange"]["connections"][0],
                       dict(fd=0, accepted=1, recv=113, recv_calls=2, sent=223, send_calls=2, request_eof=0,
                            shutdown_at=0, sent_at=0, closed_at=1, received=223, received_at=0,
                            client_fd=0, client_tid=0, eof_at=0, rechecks=1, client_closed_at=0))
        b = disagreement()
        final = b["activation"]["final"]
        for record, keys in ((final, ["exec_main_exit"]), (final["stop_post"][0], ["start", "exit"])):
            for key in keys:
                record[key] += evidence.CHECK_BUDGET_US
        with self.assertRaisesRegex(ProofError, "not-timeout"):
            evaluate(passing(), b)

    def test_views_phase_and_nonce_are_bound(self):
        for phase in ("A", "B"):
            a, b = passing(), disagreement()
            s = a if phase == "A" else b
            for key, value in (("groups", [1074]), ("primary_group", None), ("reverse", None), ("sudo", None)):
                s["nss"] = json.dumps(json.loads(s["nss"]) | {key: value})
                with self.assertRaises(ProofError):
                    evaluate(a, b)
                s["nss"] = common(phase)["nss"]
            view = json.loads(s["nss"])
            view["credentials"]["uid"] = [0]*4
            s["nss"] = json.dumps(view)
            with self.assertRaises(ProofError):
                evaluate(a, b)
        self.mutations(lambda a, b: b, dict(nonce=NONCE.hex(), phase="A", boot_id="a"*32, nss=common("A")["nss"]))
        with self.assertRaises(ProofError):
            evaluate(disagreement(), passing())


class Schema(unittest.TestCase):
    def refuse(self, data, label, nonce=NONCE):
        with self.assertRaises(ProofError) as caught:
            evidence.parse(data, nonce, "A")
        self.assertEqual(caught.exception.label, label)

    def test_tampered_nonce(self):
        self.refuse(raw(passing()), "summary nonce", bytes(32))

    def test_missing_case_and_extra_key(self):
        s = passing()
        del s["lifecycle"]["daemon_reload"]
        self.refuse(raw(s), "summary lifecycle")
        s = passing()
        s["direct"]["extra"] = trace(evidence.REFUSE)
        self.refuse(raw(s), "summary direct")
        s = passing()
        del s["environment"]["mainpidfdid"]
        self.refuse(raw(s), "summary environment")
        s = passing()
        s["unexpected"] = 1
        self.refuse(raw(s), "summary A keys")

    def test_truncated_trailing_and_encoding(self):
        data = raw(passing())
        self.refuse(data[:-1], "summary json")
        self.refuse(data + b"x", "summary json")
        self.refuse(data.replace(b'"schema"', b'"sch\xc3\xa9ma"'), "summary encoding")
        self.refuse(data[:-1] + b',"schema":"x"}', "summary duplicate key")
        self.refuse(data.replace(b'"count": 9', b'"count": NaN', 1), "summary constant")

    def test_types_are_exact(self):
        s = passing()
        s["direct"]["role3_exact"]["exit"] = True
        self.refuse(raw(s), "summary direct role3_exact")
        s = passing()
        s["lifecycle"]["cold_start"]["final"]["invocation"] = "X" * 32
        self.refuse(raw(s), "summary lifecycle cold_start")
        s = passing()
        s["direct"]["b1_wrong_tag"]["syscalls"] = [231, 0]
        self.refuse(raw(s), "summary direct b1_wrong_tag")
        s = passing()
        s["lifecycle"]["clean_stop"]["final"]["result"] = "\x1b[31m"
        self.refuse(raw(s), "summary lifecycle clean_stop")

    def test_labels_never_carry_guest_strings(self):
        hostile = "evil\nFAIL injected"
        s = passing()
        s["lifecycle"]["cold_start"]["final"]["result"] = "PASS injected"
        s["lifecycle"]["cold_start"]["running"]["sub"] = hostile[:4]
        try:
            evaluate(s)
        except ProofError as error:
            self.assertNotIn("injected", error.label)
            self.assertNotIn("evil", error.label)
        else:
            self.fail("hostile summary passed")
        mutated = copy.deepcopy(passing())
        mutated["schema"] = hostile
        with self.assertRaises(ProofError) as caught:
            evidence.parse(json.dumps(mutated).encode("ascii"), NONCE, "A")
        self.assertEqual(caught.exception.label, "summary schema")


if __name__ == "__main__":
    unittest.main()
