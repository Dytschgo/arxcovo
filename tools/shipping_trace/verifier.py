"""One qualification, one activation. State advances only on matching syscall returns."""

from dataclasses import dataclass, replace
import json
import re

import record
from rsp import require
from symbols import Call, Credentials, LAST_CAP, SERVICE_BOUND, Task

FULL, ORDINARY, TRANSITION = SERVICE_BOUND, 0xc1, 0x1c0
CAPGET, CAPSET, PRCTL, SECCOMP = 125, 126, 157, 317
CLONE, FORK, VFORK, CLONE3 = 56, 57, 58, 435
EXEC, EXECAT = 59, 322
EXIT = 60  # SYS_exit of one thread. SYS_exit_group (231) is never approved.
BIRTH = (CLONE, FORK, VFORK, CLONE3)
# setxattr(2)/fsetxattr(2): the POSIX access ACL of the actor listener (`ListenerCustody::bind`)
# and of the P2 enrollment record (`publish`). Ordinary runtime threads only, after the
# handoff, at reviewed sites, with unchanged credentials. Never PLAIN: always site-checked.
XATTR = (188, 190)
# The retained ordered history is bounded. Exceeding either bound refuses the run; no event
# is dropped. Only fixed labels and small integers are kept: no pointer, path or payload.
EVENT_LIMIT = 1 << 20
LINE_LIMIT = 512
# prctl(PR_GET_AUXV): Rust's startup reads its own auxiliary vector into a fixed buffer.
# (role, phase) pairs of the one reviewed first call; its size retry is never approved.
PR_GET_AUXV, AUXV_SIZE = 0x41555856, 512
AUXV_CALLERS = (("main", "filtered"), ("b1", "registering"), ("actor", "actor"))
LABEL = re.compile("[a-z0-9]{1,16}|[a-f0-9]{64}")
# Which syscall arguments are checked integers worth keeping. Pointers are never kept;
# prctl arguments are chosen per option (`prctl_args`).
LOGGED_ARGS = {317: (0, 1), 116: (0,), 117: (0, 1, 2), 119: (0, 1, 2),
               56: (0,), 435: (1,), 60: (0,), 322: (0, 4)}
B1_FLAGS = 0x200001000
THREAD_FLAGS = (0x7d0f00, 0x3d0f00)  # pthread variants, never new namespaces
FILTER = "ffd637ed5acc84ff3b3e3214b7a58cffeb11711092fe929b1d470b2de32ab756"
BOUND_SWEEP = tuple(i for i in range(LAST_CAP + 1) if i != 8) + (8,)
# Reviewed non-credential syscalls of the fixed entries and ordinary runtime.
# All others (including set*id variants, setns, unshare, ptrace and keyctl) refuse.
PLAIN = frozenset((
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
    23, 24, 25, 26, 27, 28, 32, 33, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46,
    47, 48, 49, 50, 51, 52, 53, 54, 55, 61, 62, 63, 72, 73, 74, 75, 76, 77, 78, 79,
    80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99,
    100, 102, 104, 107, 108, 110, 111, 115, 118, 120, 121, 124, 127, 128, 129, 130,
    131, 137, 138, 140, 143, 145, 146, 147, 148, 149, 158, 160, 186, 187, 191, 192,
    193, 194, 195, 196, 202, 204, 217, 218, 219, 228, 229, 230, 232, 233, 234, 247,
    257, 258, 260, 262, 263, 264, 265, 266, 267, 268, 269, 270, 271, 273, 275, 277,
    278, 280, 281, 283, 285, 286, 287, 288, 289, 290, 291, 292, 293, 295, 296, 298,
    299, 302, 306, 307, 309, 316, 318, 319, 325, 326, 327, 328, 332, 334, 424, 434,
    436, 437, 438, 439, 441, 449,
))


@dataclass
class Pending:
    call: Call
    steps: list
    after: Credentials
    phase: str
    result: int = 0
    image: int | None = None
    child: str | None = None
    proposed: int | None = None
    bounded: int | None = None  # accept any result in 1..=bounded instead of `result`


@dataclass
class Thread:
    task: Task
    role: str
    state: Credentials
    phase: str
    pending: Pending | None = None
    readback: bool = False
    plain: bool = False
    plain_nr: int = -1
    base: int = 0


class History:
    def __init__(self, manifest):
        self.pins = manifest["pins"]
        self.root = Credentials(0, 0, tuple(manifest["groups"]), FULL, FULL, FULL)
        # systemd has narrowed B here. Only the exec commit narrows E and P.
        self.entry = replace(self.root, effective=manifest["entry_effective"],
                             permitted=manifest["entry_permitted"],
                             dumpable=manifest["entry_dumpable"])
        self.suid_dumpable = manifest["suid_dumpable"]
        self.sweep_index = 0
        self.next_drop = None
        self.owner = tuple(manifest["owner"])
        # Ordinary worker births are counted, not listed (Tokio's blocking pool and the
        # per-resolve owner check make the exact sequence unknowable before the run).
        self.births_min = manifest["worker_births"]["min"]
        self.births_max = manifest["worker_births"]["max"]
        self.claims = 0
        self.sites = manifest["sites"]
        self.threads = {}
        # Approved ordinary workers that returned with SYS_exit(0). Each keeps its
        # complete history; it is never live evidence at P3.
        self.retired = []
        self.births = 0
        self.main = self.ordinary = self.actor = None
        self.base = None
        self.handoff = self.closed = self.registered = self.p3 = False
        self.filter = 0
        # Ordered, sanitized kernel observations of every tracked task, as compact JSON lines.
        self.events = []

    def log(self, t, event, **detail):
        require(len(self.events) < EVENT_LIMIT, "event history bound")
        for value in detail.values():
            items = value if type(value) is list else [value]
            require(all(type(v) is int or type(v) is str and LABEL.fullmatch(v) for v in items),
                    "unsanitized event field")
        entry = dict(seq=len(self.events), tid=t.task.tid, role=t.role, event=event, **detail)
        line = json.dumps(entry, separators=(",", ":"), sort_keys=True).encode("ascii")
        require(len(line) <= LINE_LIMIT, "event line bound")
        self.events.append(line)

    def entered(self, t, call, site=True):
        a = call.args
        detail = dict(nr=call.nr)
        if site:
            detail["site"] = call.ip - t.base
        if call.nr == PRCTL:
            detail["args"] = prctl_args(a)
        elif call.nr in LOGGED_ARGS:
            detail["args"] = [a[i] for i in LOGGED_ARGS[call.nr]]
        self.log(t, "enter", **detail)

    def acl_open(self):
        # An ACL write that has not returned has not had its credential check.
        return any(t.plain and t.plain_nr in XATTR for t in self.threads.values())

    def add(self, task, role, state, phase):
        require(task.start and task.tid > 1 and task.address not in self.threads
                and all(t.task.tid != task.tid for t in self.threads.values()), "duplicate task")
        thread = Thread(task, role, state, phase)
        if self.base is not None:
            thread.base = self.base
        self.threads[task.address] = thread
        return thread

    def service(self, task, call, argv, state, filter_address):
        require(argv == record.ARGV[0], "service argv")
        require(not self.main and task.tid == task.tgid and call.nr in (EXEC, EXECAT)
                and state == self.entry, "service origin or initial credentials")
        if call.nr == EXECAT:
            held(call)
        require(filter_address == 0, "unexpected initial seccomp filter")
        self.main = self.add(task, "main", state, "service")
        self.log(self.main, "service", nr=call.nr)
        self.exec(self.main, call, 0, self.root, "initial")

    def exec(self, thread, call, image, state, phase):
        steps = (["filename"] if image else []) + ["bprm", "commit"]
        thread.pending = Pending(call, steps, state, phase, image=image)

    def enter(self, t, call):
        require(not t.pending and not t.plain and not self.p3, "lost syscall exit")
        nr, a = call.nr, call.args
        c = t.state
        if t is self.actor and self.next_drop is not None:
            require(nr == PRCTL and a[:2] == (24, self.next_drop), "expected immediate bounding drop")
        pending = Pending(call, [], c, t.phase)
        if nr in XATTR:
            require(t.role in ("ordinary", "worker") and self.handoff, "xattr role or phase")
            self.site(t, call)
            self.entered(t, call)
            t.plain, t.plain_nr = True, nr
            return
        if nr in PLAIN:
            if (t is self.actor and t.phase in ("child", "root", "chown")
                    or t is self.ordinary and not self.handoff):
                require(nr not in (1, 18, 20, 40, 42, 44, 46, 49, 50, 275, 296, 307, 328),
                        "traffic before CHOWN drop")
            self.entered(t, call, site=False)
            t.plain, t.plain_nr = True, nr
            return
        if nr in (EXEC, EXECAT):
            require(t is self.actor and t.phase in ("child", "zero"), "unexpected exec")
            held(call)
            self.site(t, call)
            self.entered(t, call)
            if t.phase == "child":
                self.exec(t, call, 1, self.root, "root")
            else:
                actor = Credentials(*self.owner, (), 0, 0, 0)
                require(c == replace(actor, dumpable=self.suid_dumpable), "pre-exec profile")
                self.exec(t, call, 2, actor, "actor")
            return
        if nr == CAPSET:
            require(t is self.actor or t.readback, "missing pre-drop capability readback")
            if t is self.main and t.phase == "initial":
                pending.after, pending.phase = replace(c, effective=ORDINARY), "eligible"
            elif (t is self.ordinary and t.phase == "bootstrap" or
                  t is self.main and t.phase == "launched" and self.actor):
                pending.after, pending.phase = replace(c, permitted=ORDINARY), "stripped"
            elif t is self.actor and t.phase == "chown":
                pending.after = replace(c, effective=TRANSITION, permitted=TRANSITION)
                pending.phase = "registering"
            elif t is self.actor and t.phase == "uids":
                pending.phase = "residual"
            else:
                require(False, "unapproved capset")
            pending.steps = ["target", "copy", "security", "commit"]
            t.readback = False
        elif nr == CAPGET:
            pending.steps = ["readback"]
        elif nr == SECCOMP:
            require(t is self.main and t.phase == "eligible" and t.readback, "seccomp order")
            if a[:2] == (1, 1):
                pending.steps = ["filter"]
                pending.phase = "filtered"
            else:
                require(a[:2] == (2, 0), "seccomp action")
        elif nr in BIRTH:
            require(self.filter, "clone before seccomp install")
            require(nr in (CLONE, CLONE3), "unapproved fork")
            if t is self.main and t.phase == "filtered" and not self.ordinary:
                pending.child, pending.phase = "ordinary", "waiting"
            elif t is self.main and t.phase == "waiting" and self.handoff and not self.actor:
                require(nr == CLONE3 and a[1] == 88, "B1 clone3")
                pending.child, pending.phase = "child", "launched"
            else:
                # Each ordinary worker birth is one more within the bound, at a reviewed
                # `__clone` site of its parent's role, with the pthread flags below.
                require(t.role in ("ordinary", "worker") and self.handoff
                        and self.claims < self.births_max, "unaccounted birth")
                self.claims += 1
                pending.child = "worker"
            if pending.child != "child":
                require(nr == CLONE and a[0] in THREAD_FLAGS, "thread flags")
            pending.steps = ["clone", "birth"]
        elif nr == EXIT:
            # Only an accounted ordinary worker may return, cleanly and unchanged.
            require(t.role == "worker" and t.phase == "stripped" and self.handoff
                    and a[0] == 0 and t.state == self.ordinary_final(), "worker retirement")
            pending.phase, pending.steps = "retired", ["exit"]
        elif nr == PRCTL:
            self.prctl(t, pending)
        elif nr in (116, 119, 117):
            require(t is self.actor, "supervisor ID change")
            uid, gid = self.owner
            if nr == 116 and t.phase == "nnp" and a[0] == 0:
                pending.after, pending.phase = replace(c, groups=()), "groups"
            elif nr == 119 and t.phase == "groups" and a[:3] == (gid,) * 3:
                pending.after = replace(c, gid=gid, dumpable=self.suid_dumpable)
                pending.phase = "gids"
            elif nr == 117 and t.phase == "unbound" and a[:3] == (uid,) * 3:
                pending.after = replace(c, uid=uid, effective=0, permitted=0, dumpable=self.suid_dumpable)
                pending.phase = "uids"
            else:
                require(False, "ID order or argument")
            pending.steps = ["commit"]
        else:
            require(False, "unexpected syscall")
        self.site(t, call)
        self.entered(t, call)
        t.pending = pending

    def site(self, thread, call):
        offsets = self.sites[thread.role].get(str(call.nr), ())
        require(call.ip - thread.base in offsets, "unreviewed syscall site")

    def prctl(self, t, pending):
        option, value, bit, fourth, fifth, _ = pending.call.args
        c = t.state
        if option == 24:  # PR_CAPBSET_DROP
            transitions = {"root": (0, "chown"), "gids": (6, "setgid"),
                           "setgid": (7, "setuid"), "setuid": (8, "unbound")}
            require(t is self.actor and t.phase in transitions, "bounding order")
            expected, pending.phase = transitions[t.phase]
            require(value == expected, "bounding bit")
            if value:
                require(self.next_drop == value, "missing bounding read")
                self.next_drop = None
            pending.after = replace(c, bound=c.bound & ~(1 << value))
            pending.steps = ["commit"]
        elif option == 38:  # PR_SET_NO_NEW_PRIVS
            require(t is self.actor and t.phase == "registering" and
                    (value, bit, fourth, fifth) == (1, 0, 0, 0), "NNP argument")
            pending.phase = "nnp"
        elif option == 47 and value == 4:  # PR_CAP_AMBIENT_CLEAR_ALL
            require(t is self.actor and t.phase == "residual" and not (bit or fourth or fifth),
                    "ambient clear order")
            pending.phase, pending.steps = "zero", ["commit"]
        elif option == 8:  # ordinary idempotent KEEP_CAPS clear
            require(t.role in ("ordinary", "worker") and self.handoff and value == 0, "KEEP_CAPS")
            pending.steps = ["commit"]
        elif option in (23, 47):  # PR_CAPBSET_READ / PR_CAP_AMBIENT_IS_SET
            require(option == 23 or value == 1 and not (fourth or fifth), "ambient mutation")
            index = value if option == 23 else bit
            require(index < 64, "capability index")
            pending.result = -22 if index > LAST_CAP else int(option == 23 and bool(c.bound & (1 << index)))
            if option == 23 and t is self.actor and t.phase in ("gids", "setgid", "setuid"):
                require(self.next_drop is None and self.sweep_index < len(BOUND_SWEEP)
                        and index == BOUND_SWEEP[self.sweep_index], "bounding read order")
                self.sweep_index += 1
                if pending.result == 1:
                    self.next_drop = index
        elif option == 4:  # PR_SET_DUMPABLE, including idempotent calls
            require(False, "forbidden dumpability change")
        elif option in (7, 15, 16, 21, 27, 39):
            pending.result = {21: 2 if self.filter else 0, 39: 1}.get(option, 0)
        elif option == PR_GET_AUXV:
            require((t.role, t.phase) in AUXV_CALLERS
                    and (bit, fourth, fifth) == (AUXV_SIZE, 0, 0), "PR_GET_AUXV")
            # No kernel step is approved, so any credential event during the call refuses.
            pending.bounded = AUXV_SIZE
        else:
            # Includes PR_SET_SECUREBITS and PR_SET_SECCOMP. The release uses seccomp(2).
            require(False, "forbidden prctl")

    def evidence(self, t, step, value=None):
        p = t.pending
        require(p and p.steps and p.steps.pop(0) == step, "missing or unexpected kernel event")
        if step in ("copy", "security", "readback"):
            require(value == (p.after.effective, p.after.permitted, 0), "capability words")
        elif step == "commit":
            # At commit_creds entry exec has switched mm already. ID changes
            # reset dumpability inside commit_creds, before the syscall returns.
            expected = p.after if p.image is not None else replace(p.after, dumpable=t.state.dumpable)
            require(value == expected, "credential commit")
        elif step == "clone":
            expected = (B1_FLAGS, 17) if p.child == "child" else (p.call.args[0], 0)
            require(value == expected, "kernel clone arguments")
        elif step == "filter":
            require(value == FILTER, "supervisor filter")
        detail = {}
        if step in ("copy", "security", "readback", "clone"):
            detail["values"] = list(value)
        elif step == "commit":
            detail["cred"] = [value.uid, value.gid, value.effective, value.permitted, value.bound,
                              value.inheritable, value.ambient, value.securebits, value.dumpable]
            detail["groups"] = list(value.groups)
        elif step == "filter":
            detail["filter"] = value
        self.log(t, "kernel", step=step, **detail)

    def birth(self, parent, task, state):
        self.evidence(parent, "birth")
        p = parent.pending
        require(state == parent.state and task.tgid == (task.tid if p.child == "child"
                else self.main.task.tgid), "birth inheritance")
        p.result = task.tid
        if p.child == "child":
            parent.readback = False
            self.actor = self.add(task, "child", state, "child")
        elif p.child == "ordinary":
            self.ordinary = self.add(task, "ordinary", state, "bootstrap")
        else:
            self.births += 1
            self.add(task, "worker", state, "stripped")
        self.log(parent, "birth", child=task.tid, kind=p.child)

    def returned(self, t, result, state):
        if t.plain:
            require(state == t.state, "unobserved mutation")
            self.log(t, "return", nr=t.plain_nr)
            t.plain, t.plain_nr = False, -1
            return
        p = t.pending
        require(p and not p.steps and state == p.after
                and (result == p.result if p.bounded is None else 0 < result <= p.bounded),
                "incomplete evidence, syscall result or post-state")
        if p.call.nr == CAPGET:
            t.readback = True
        t.pending = None
        t.state, t.phase = p.after, p.phase
        self.log(t, "return", nr=p.call.nr, result=result, phase=p.phase)

    def retire(self, t):
        p = t.pending
        require(p and p.call.nr == EXIT and not p.steps and p.phase == "retired"
                and self.threads.get(t.task.address) is t, "worker retirement evidence")
        # do_exit never returns to user mode. Keep the full record, but release
        # the task address so the kernel may reuse it for a later accounted birth.
        t.pending, t.phase = None, p.phase
        del self.threads[t.task.address]
        self.retired.append(t)
        self.log(t, "exit", code=0)

    def ordinary_final(self):
        return replace(self.root, effective=ORDINARY, permitted=ORDINARY)

    def required(self):
        # Retirement can never remove a required role from the live roster.
        return all(r is not None and self.threads.get(r.task.address) is r
                   for r in (self.main, self.ordinary, self.actor))

    def marker(self, t, label, actor_pid=None):
        require(self.filter, "marker before seccomp install")
        require(not t.pending and not t.plain, "marker during syscall")
        if label == "handoff":
            require(t is self.main and t.phase == "waiting" and not self.handoff
                    and self.ordinary.phase == "stripped" and self.ordinary.readback
                    and len(self.threads) == 2, "bootstrap barrier")
            self.handoff = True
        elif label == "closed":
            require(t is self.main and t.phase == "stripped" and t.readback and not self.closed
                    and self.actor, "launch closure")
            self.closed = True
        else:
            require(self.closed and self.actor.phase == "actor" and actor_pid == self.actor.task.tid
                    and t.role in ("ordinary", "worker"), "actor registration")
            if label == "registered" and not self.registered:
                self.registered = True
            else:
                require(label == "p3" and self.registered and not self.p3, "P3 order")
                require(self.required(), "required roster")
                require(not self.acl_open(), "outstanding ACL write")
                self.p3 = True
        self.log(t, "marker", label=label, actor=actor_pid or 0)

    def finish(self):
        require(self.filter and self.handoff and self.closed and self.registered and self.p3
                and self.births_min <= self.births == self.claims <= self.births_max
                and self.sweep_index == len(BOUND_SWEEP) and self.next_drop is None,
                "incomplete trace")
        require(self.required(), "required roster")
        require(not self.acl_open(), "outstanding ACL write")
        workers = [t for t in self.threads.values() if t.role == "worker"]
        require(len(workers) + len(self.retired) == self.births, "retired worker history")
        for thread in self.threads.values():
            final = Credentials(*self.owner, (), 0, 0, 0) if thread is self.actor else self.ordinary_final()
            require(not thread.pending and thread.state == final, "incomplete final roster")
        for thread in self.retired:
            reused = self.threads.get(thread.task.address)
            require(thread.role == "worker" and thread.phase == "retired" and not thread.pending
                    and not thread.plain and thread.state == self.ordinary_final()
                    and (reused is None or reused.task != thread.task), "retired worker history")


def prctl_args(a):
    """Only the checked scalars of an accepted option. Names (15/16) and getters keep none."""
    option = a[0]
    if option in (8, 23, 24, 38):  # KEEP_CAPS clear, bounding read/drop, NNP
        return [option, a[1]]
    if option == 47:  # ambient: CLEAR_ALL, or IS_SET with its capability
        return [option, a[1], a[2]] if a[1] == 1 else [option, a[1]]
    if option == PR_GET_AUXV:  # the checked size, never the buffer
        return [option, a[2]]
    return [option]


def held(call):
    require(call.nr == EXECAT and 3 <= call.args[0] < 1 << 31 and call.args[4] == 0x1000,
            "held-fd execveat")
