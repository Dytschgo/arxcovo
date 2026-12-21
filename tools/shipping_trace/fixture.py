"""Synthetic single-CPU stops. No guest logs, installed files or real credentials."""

from dataclasses import dataclass, replace
import socket
import threading

import record
from rsp import REGS
from symbols import Credentials, HOOKS, KERNEL, LAYOUT, MARKERS, OPERANDS

K = KERNEL + 0x1000000
BASE = 0x400000
MAIN, ORD, CHILD, WORKER, WORKER2 = 10, 11, 12, 13, 14
ORDINARY_TIDS = (ORD, WORKER, WORKER2)
# The manager-started ADR 0100 launcher. The trace ignores every non-arxd image.
SETPRIV = (b"/usr/bin/setpriv", b"--reuid=1000", b"--regid=1001", b"--groups=1600",
           b"--inh-caps=-all", b"--ambient-caps=-all", b"--bounding-set=-all", b"--no-new-privs",
           b"--", record.SERVICE)
ROOT = Credentials(0, 0, (0,), 449, 449, 449)
PID1_CAPS = 0x1ffffffffff
ENTRY = replace(ROOT, effective=PID1_CAPS, permitted=PID1_CAPS)
PARENT = replace(ROOT, effective=193)
STRIPPED = replace(PARENT, permitted=193)
FILTER = bytes.fromhex("""
2000000004000000 150001003e0000c0 0600000000000080 2000000000000000
3500020000000040 3500000200020000 3500010024020000 0600000000000080
1500000a9d000000 2000000010000000 15000d001c000000 1500000408000000
2000000018000000 1500000a00000000 200000001c000000 1500090800000000
150000082f000000 2000000018000000 1500050602000000 1500040010010000
1500030034010000 1500000338000000 2000000010000000 450000018000027e
0600000001000500 060000000000ff7f
""")


def manifest():
    pins = dict(arxd=bytes(range(32, 64)).hex(), arxcovo_b1=bytes(range(32)).hex(),
                launch_closure="5f40233a51788cda09da5cf8acc47d5bf50644dfa32825a7eb915340533373e5",
                environment=record.digest(b"262.1-1-arch\0LANG=en_US.UTF-8\0PATH=/usr/local/sbin:/usr/local/bin:/usr/bin\0"),
                workload_policy="c1"*32, network_policy="c2"*32, hierarchy_policy="c3"*32,
                policy_generation=7)
    offsets = {}
    for name, fields in LAYOUT.items():
        offsets[name] = {key: i*(4 if name.startswith("__user_cap") else 8)
                         for i, key in enumerate(fields)}
    return dict(version=1, provenance="shipping", pins=pins, build_id="01"*20, vmlinux="02"*32,
                symbols={key: K + i*64 for i, key in enumerate([*HOOKS, "current_task", "build_id"])},
                offsets=offsets, owner=[1000, 1001], worker_births=dict(min=0, max=0), nnp_bit=0,
                regs_offset=1024,
                entry_effective=PID1_CAPS, entry_permitted=PID1_CAPS, entry_dumpable=1, suid_dumpable=0,
                files={"arxd": dict(dev=1, ino=22, size=4096),
                       "arxcovo_b1": dict(dev=1, ino=23, size=4096)},
                markers={name: i*16 for i, name in enumerate(MARKERS)}, capset_pid_reg="ax",
                sites={role: {str(nr): [104] for nr in calls} for role, calls in (
                    ("main", (56, 125, 126, 317, 435)), ("ordinary", (56, 125, 126)),
                    ("child", (322,)), ("b1", (116, 117, 119, 126, 157, 322)),
                    ("worker", ()), ("actor", ()))},
                operands={key: ["sp", i * 64] for i, key in enumerate(OPERANDS)}, groups=[0])


def task(tid):
    return K + 0x10000 + tid * 0x10000


def frame(tid):
    return task(tid) + 0x1400


def mm(tid):
    return task(MAIN if tid in ORDINARY_TIDS else tid) + 0x3000


def word(value, width=8):
    return value.to_bytes(width, "little")


@dataclass
class Stop:
    name: str
    tid: int
    regs: dict
    memory: dict


class Guest:
    def __init__(self):
        self.m = manifest()
        self.events = []
        self.mem = {}
        self.states = {}
        self.filtered = False
        self.next_cred = K + 0x200000
        self.mem[self.m["symbols"]["build_id"]] = b"\x01"*20
        self.mem[0x1000] = word(0x20080522, 4)
        self.mem[0x1004] = word(0, 4)
        self.mem[0x2000] = b"\0"
        self.mem[K+0x8000+64] = FILTER
        self.mem[K+0x8000+9*64] = word(26, 2)

    def put(self, addr, kind, **fields):
        for key, value in fields.items():
            self.mem[addr + self.m["offsets"][kind][key]] = word(value, LAYOUT[kind][key])

    def stop(self, name, tid=MAIN, **regs):
        self.mem[self.m["symbols"]["current_task"]] = word(task(tid))
        data = dict.fromkeys(REGS, 0)
        data.update(regs)
        if name in MARKERS:
            data.update(ip=BASE + self.m["markers"][name], sp=0x10000)
        else:
            data.update(ip=self.m["symbols"][name], sp=K+0x8000)
        self.events.append(Stop(name, tid, data, self.mem.copy()))

    def cred(self, c):
        self.next_cred += 0x1000
        addr = self.next_cred
        self.put(addr, "cred", uid=c.uid, euid=c.uid, suid=c.uid, fsuid=c.uid, gid=c.gid,
                 egid=c.gid, sgid=c.gid, fsgid=c.gid, securebits=0, cap_effective=c.effective,
                 cap_permitted=c.permitted, cap_bset=c.bound, cap_inheritable=0, cap_ambient=0,
                 group_info=addr+512)
        self.put(addr+512, "group_info", ngroups=len(c.groups), gid=0)
        return addr

    def birth(self, parent, tid, state):
        self.states[tid] = state
        self.put(mm(tid), "mm_struct", flags=0x100 | state.dumpable)
        self.put(task(tid), "task_struct", pid=tid, tgid=MAIN if tid in ORDINARY_TIDS else tid,
                 start_time=100+tid, real_parent=task(parent), cred=self.cred(state),
                 mm=mm(tid), stack=task(tid)+0x1000, atomic_flags=1,
                 seccomp_mode=2 if self.filtered else 0, seccomp_filter=K+2 if self.filtered else 0)
        self.stop("wake_up_new_task", parent, di=task(tid))

    def enter(self, tid, nr, *args, site=104):
        self.put(frame(tid), "pt_regs", orig_ax=nr, cs=0x33, ip=BASE+site,
                 **dict(zip(("di", "si", "dx", "r10", "r8", "r9"), [*args, 0, 0, 0, 0, 0, 0])))
        if nr != 59:
            self.stop("do_syscall_64", tid, di=frame(tid), si=nr)

    def leave(self, tid, result=0):
        self.put(frame(tid), "pt_regs", ax=result)
        self.stop("syscall_exit", tid)

    def commit(self, tid, addr, state):
        self.stop("commit_creds", tid, di=addr)
        self.put(task(tid), "task_struct", cred=addr)
        self.put(mm(tid), "mm_struct", flags=0x100 | state.dumpable)
        self.states[tid] = state
        self.leave(tid)

    def execute(self, tid, role, state, *, argv=None, held=False):
        argv = record.ARGV[role] if argv is None else argv
        for index, arg in enumerate(argv):
            ptr = 0x6000 + index * 128
            self.mem[0x5000 + index * 8] = word(ptr)
            self.mem[ptr] = (arg + b"\0").ljust(128, b"\0")
        self.mem[0x5000 + len(argv) * 8] = word(0)
        if role:
            self.enter(tid, 322, 9, 0x2000, 0x5000, 0, 4096)
        elif held:
            self.put(frame(tid), "pt_regs", orig_ax=322, cs=0x33, ip=BASE+104,
                     di=9, si=0x2000, dx=0x5000, r10=0, r8=4096, r9=0)
        else:
            self.enter(tid, 59, 0x2000, 0x5000)
        self.put(K+0x3000, "filename", name=K+0x3500)
        self.mem[K+0x3500] = b"\0" if role or held else record.SERVICE + b"\0"
        self.stop("do_execveat_common", tid, di=9, si=K+0x3000)
        file, inode, sb = K+0x4000, K+0x5000, K+0x6000
        self.put(file, "file", f_inode=inode)
        self.put(inode, "inode", i_ino=23 if role == 1 else 22, i_sb=sb, i_size=4096,
                 i_mode=0o100755, i_uid=0, i_nlink=1)
        self.put(sb, "super_block", s_dev=1)
        addr = self.cred(state)
        args = b"\0".join(argv) + b"\0"
        env = (b"LANG=en_US.UTF-8\0PATH=/usr/local/sbin:/usr/local/bin:/usr/bin\0USER=root\0"
               b"INVOCATION_ID=" + b"1"*32 + b"\0SYSTEMD_EXEC_PID=10\0RUNTIME_DIRECTORY=/run/arxcovo"
               b"\0NOTIFY_SOCKET=/run/systemd/notify\0") if not role else b""
        self.put(K+0x7000, "linux_binprm", file=file, cred=addr, argc=len(argv),
                 envc=env.count(b"\0"))
        self.stop("cap_bprm_creds_from_file", tid, di=K+0x7000, si=file)
        self.mem[0x3000], self.mem[0x4000] = args, env
        self.put(mm(tid), "mm_struct", flags=0x101, start_code=BASE, arg_start=0x3000,
                 arg_end=0x3000+len(args), env_start=0x4000, env_end=0x4000+len(env), exe_file=file)
        self.commit(tid, addr, state)

    def launcher(self, tid, held=False):
        # Only the filename and bprm hooks see setpriv; its argv is never decoded.
        # A systemd executor may launch it from a held fd, like the daemon.
        if held:
            self.put(frame(tid), "pt_regs", orig_ax=322, cs=0x33, ip=BASE+104,
                     di=9, si=0x2000, dx=0x5000, r10=0, r8=4096, r9=0)
        else:
            self.enter(tid, 59, 0x2000, 0x5000)
        self.put(K+0x3000, "filename", name=K+0x3500)
        self.mem[K+0x3500] = b"\0" if held else (SETPRIV[0] + b"\0").ljust(64, b"\0")
        self.stop("do_execveat_common", tid, di=9, si=K+0x3000)
        file, inode = K+0x4800, K+0x5800
        self.put(file, "file", f_inode=inode)
        self.put(inode, "inode", i_ino=77, i_sb=K+0x6000, i_size=4096, i_mode=0o100755,
                 i_uid=0, i_nlink=1)
        self.put(K+0x6000, "super_block", s_dev=1)
        self.put(K+0x7000, "linux_binprm", file=file, cred=0, argc=len(SETPRIV), envc=0)
        self.stop("cap_bprm_creds_from_file", tid, di=K+0x7000, si=file)

    def retire(self, tid, code=0, exit_code=None, site=104):
        # musl returns through `__unmapself` (detached) or `pthread_exit` (joinable).
        self.enter(tid, 60, code, site=site)
        self.stop("do_exit", tid, di=code if exit_code is None else exit_code)

    def capset(self, tid, state):
        if tid != CHILD:
            current = self.states[tid]
            for index, value in enumerate((current.effective, current.permitted, 0, 0, 0, 0)):
                self.mem[0x1100+index*4] = word(value, 4)
            self.enter(tid, 125, 0x1000, 0x1100)
            self.leave(tid)
        self.enter(tid, 126, 0x1000, 0x1100)
        for start in (K+0x8000, 0x1100):
            for index, value in enumerate((state.effective, state.permitted, 0, 0, 0, 0)):
                self.mem[start+index*4] = word(value, 4)
        self.stop("capset_target", tid)
        self.stop("capset_copy", tid)
        for i, value in enumerate((state.effective, state.permitted, 0)):
            self.mem[K+0x9000+i*8] = word(value)
        old = self.next_for(tid)
        new = self.cred(state)
        self.stop("security_capset", tid, di=new, si=old, dx=K+0x9000, r8=K+0x9008, cx=K+0x9010)
        self.commit(tid, new, state)
        if tid != CHILD:
            self.enter(tid, 125, 0x1000, 0x1100)
            self.leave(tid)

    def next_for(self, tid):
        return int.from_bytes(self.mem[task(tid)+self.m["offsets"]["task_struct"]["cred"]], "little")

    def clone(self, tid, parent=MAIN):
        flags = 0x200001000 if tid == CHILD else 0x7d0f00
        self.enter(parent, 435 if tid == CHILD else 56, 0x9000 if tid == CHILD else flags, 88)
        self.put(K+0xa000, "kernel_clone_args", flags=flags, exit_signal=17 if tid == CHILD else 0)
        self.stop("kernel_clone", parent, di=K+0xa000)
        self.birth(parent, tid, self.states[parent])
        self.leave(parent, tid)

    def change(self, state, nr, *args):
        self.enter(CHILD, nr, *args)
        self.commit(CHILD, self.cred(state), state)

    def auxv(self, tid, role):
        # The sixth register is unused by prctl and holds whatever the caller left there.
        self.m["sites"][role].setdefault("157", [104])
        self.enter(tid, 157, 0x41555856, 0x7000, 512, 0, 0, 0xdead)
        self.leave(tid, 416)

    def scenario(self, *, install=True, worker=False, managers=(), helpers=(), held=False, argv=None,
                 retire=(), late=(), exits=None, xattr=(), prctls=(), actor_calls=(), unreturned=(), auxv=()):
        # Each helper is one argv or a chain of execs on the same PID 1 child task.
        # `worker` births WORKER (and WORKER2 when 2). `retire` workers return with
        # SYS_exit(0) right after birth; `late` workers return between the markers.
        # `exits` maps a retiring TID to its reviewed exit site. `xattr` is a sequence of
        # (TID, syscall) listener or enrollment ACL writes after the handoff. `prctls` are
        # (TID, option, pointer) runtime prctl calls after the handoff, `actor_calls` plain
        # syscalls of the final actor, and `unreturned` (TID, syscall) calls still blocked
        # in the kernel at P3. `auxv` names the roles whose startup reads its auxiliary vector.
        self.stop("start_kernel", 0)
        self.put(task(0), "task_struct", pid=0, tgid=0, start_time=0)
        self.birth(0, 1, replace(ENTRY, bound=PID1_CAPS))
        for tid, manager in enumerate(managers, 2):
            self.birth(1, tid, replace(ENTRY, bound=2))
            for step in manager if isinstance(manager[0], tuple) else (manager,):
                self.execute(tid, 0, ROOT, argv=step, held=held)
                # Only the filename and bprm hooks are armed before the service.
                del self.events[-2:]
        self.birth(1, MAIN, replace(ENTRY, dumpable=self.m["entry_dumpable"]))
        self.execute(MAIN, 0, ROOT, argv=argv, held=held)
        # Socket activations remain visible after the service hooks are armed.
        for tid, helper in enumerate(helpers, 2 + len(managers)):
            self.birth(1, tid, ENTRY)
            for index, step in enumerate(helper if isinstance(helper[0], tuple) else (helper,)):
                if step == SETPRIV:
                    self.launcher(tid, held=held)
                else:
                    # The activation re-exec names the path. Only unit launches may hold an fd.
                    self.execute(tid, 0, ROOT, argv=step, held=held and index == 0)
        self.capset(MAIN, PARENT)
        if install:
            self.enter(MAIN, 317, 2, 0)  # SECCOMP_GET_ACTION_AVAIL
            self.leave(MAIN)
            self.enter(MAIN, 317, 1, 1)
            self.stop("seccomp_copy")
            self.filtered = True
            self.put(task(MAIN), "task_struct", seccomp_mode=2, seccomp_filter=K+2)
            self.leave(MAIN)
        if "main" in auxv:
            self.auxv(MAIN, "main")
        self.clone(ORD)
        self.capset(ORD, STRIPPED)
        self.stop("handoff")
        if worker:
            self.m["worker_births"] = dict(min=int(worker), max=int(worker))
            self.clone(WORKER, ORD)
            if worker == 2:
                self.clone(WORKER2, ORD)
        exits = exits or {}
        if retire or late:
            self.m["sites"]["worker"]["60"] = sorted({104, *exits.values()})
        for tid, nr in xattr:
            for role in ("ordinary", "worker"):
                self.m["sites"][role][str(nr)] = [104]
            self.enter(tid, nr, 0x7000, 0x7100, 0x7200, 44, 0)
            self.leave(tid)
        for tid, option, pointer in prctls:
            for role in ("ordinary", "worker"):
                self.m["sites"][role]["157"] = [104]
            self.enter(tid, 157, option, pointer, pointer + 8)
            self.leave(tid, {21: 2, 39: 1}.get(option, 0))  # filtered, NNP set
        for tid in retire:
            self.retire(tid, site=exits.get(tid, 104))
        self.clone(CHILD)
        self.capset(MAIN, STRIPPED)
        self.stop("closed")
        self.execute(CHILD, 1, ROOT)
        self.change(replace(ROOT, bound=448), 157, 24, 0)
        c = replace(ROOT, bound=448, effective=448, permitted=448)
        self.capset(CHILD, c)
        self.enter(CHILD, 42)
        self.leave(CHILD)
        if "b1" in auxv:
            self.auxv(CHILD, "b1")
        self.enter(CHILD, 157, 38, 1)
        self.leave(CHILD)
        c = replace(c, groups=())
        self.change(c, 116, 0)
        c = replace(c, gid=1001, dumpable=self.m["suid_dumpable"])
        self.change(c, 119, 1001, 1001, 1001)
        for bit in [*range(8), *range(9, 41), 8]:
            self.enter(CHILD, 157, 23, bit)
            present = bit in (6, 7, 8)
            self.leave(CHILD, int(present))
            if present:
                c = replace(c, bound=c.bound ^ (1 << bit))
                self.change(c, 157, 24, bit)
        c = replace(c, uid=1000, effective=0, permitted=0)
        self.change(c, 117, 1000, 1000, 1000)
        self.capset(CHILD, c)
        self.change(c, 157, 47, 4)
        self.execute(CHILD, 2, replace(c, dumpable=1))
        for key in OPERANDS[2:-1]:
            addr = 0x10000+self.m["operands"][key][1]
            if key in ("registered", "actor_pid"):
                self.mem[addr] = word(CHILD, 4)
            elif key == "policy_generation":
                self.mem[addr] = word(7)
            else:
                self.mem[addr] = bytes.fromhex(self.m["pins"][key])
        if "actor" in auxv:
            self.auxv(CHILD, "actor")
        for nr in actor_calls:
            self.enter(CHILD, nr)
            self.leave(CHILD)
        self.stop("registered", ORD)
        for tid in late:
            self.retire(tid, site=exits.get(tid, 104))
        for tid, nr in unreturned:
            for role in ("ordinary", "worker"):
                self.m["sites"][role].setdefault(str(nr), [104])
            self.enter(tid, nr, 0x7000, 0x7100, 0x7200, 44, 0)
        self.stop("p3", ORD)
        return self


class Stub(threading.Thread):
    """Byte-level gdbstub. Each continue advances to one fresh synthetic stop."""
    def __init__(self, guest, fault=None):
        super().__init__(daemon=True)
        self.host, self.peer = socket.socketpair()
        self.events = iter(guest.events)
        self.fault = fault
        self.breakpoints = set()
        self.detached = False
        self.error = None

    def answer(self, cmd):
        if cmd == "c":
            self.event = next(self.events)
            assert self.event.regs["ip"] in self.breakpoints
        if cmd in ("c", "s", "?"):
            return b"T05thread:01;"
        if cmd == "qfThreadInfo":
            return b"m01"
        if cmd == "qsThreadInfo":
            return b"l"
        if cmd.startswith("qXfer:"):
            return b"l<architecture>i386:x86-64</architecture>"
        if cmd == "p10":
            return word(self.event.regs["ip"] + 1 if hasattr(self, "event") else 0xfff0).hex().encode()
        if cmd.startswith(("Z", "z")):
            address = int(cmd.split(",")[1], 16)
            if cmd.startswith("Z"):
                self.breakpoints.add(address)
            else:
                self.breakpoints.remove(address)
            return b"OK"
        if cmd == "g":
            return b"".join(word(self.event.regs[k]) for k in REGS).hex().encode()
        if cmd.startswith("m"):
            addr, size = (int(x, 16) for x in cmd[1:].split(","))
            return self.event.memory[addr][:size].hex().encode()
        if cmd == "D":
            assert not self.breakpoints
            self.detached = True
            return b"OK"
        raise AssertionError(cmd)

    def run(self):
        try:
            with self.peer, self.peer.makefile("rb") as stream:
                while stream.read(1) == b"$":
                    command = bytearray()
                    while (ch := stream.read(1)) and ch != b"#":
                        command.extend(ch)
                    assert stream.read(2) == b"%02x" % (sum(command) & 255)
                    reply = self.answer(command.decode())
                    packet = b"+$%s#%02x" % (reply, sum(reply) & 255)
                    if self.fault:
                        self.peer.sendall(self.fault(packet))
                        return
                    self.peer.sendall(packet)
                    assert stream.read(1) == b"+"
        except BaseException as exc:
            self.error = exc
