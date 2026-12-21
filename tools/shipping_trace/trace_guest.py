"""Outside-guest shipping qualification.

Observation input is exclusively the TCG plugin stream of a QEMU that this process starts, or
the QEMU gdbstub socket; a passing run writes only the owner-private evidence bundle.
Publication (`--publish`) takes only that bundle and a pinned, independent reviewer approval
of its exact bytes. No event is ever replayed or imported.
"""

import argparse
from dataclasses import replace
import json
from pathlib import Path
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import evidence
import plugin_stream
import record
import symbols
from rsp import RSP, Refused, require, connect
from verifier import CAPGET, CAPSET, EXEC, EXECAT, EXIT, SECCOMP, History, held

STOP_BUDGET = 5_000_000


class Trace:
    def __init__(self, remote, manifest):
        self.remote = remote
        self.d = symbols.Decoder(remote, manifest)
        self.history = History(manifest)
        self.sites = {}
        self.pid1 = None
        self.children = set()
        self.fd_execs = {}
        self.producers = {}
        self.started = False

    def arm(self, label, address=None):
        addr = self.d.m["symbols"][label] if address is None else address
        require(addr not in self.sites, "duplicate breakpoint")
        self.remote.breakpoint(addr, True)
        self.sites[addr] = label

    def run(self):
        self.remote.start()
        self.arm("start_kernel")
        for _ in range(STOP_BUDGET):
            self.remote.resume()
            regs = self.remote.registers()
            pc = regs["ip"]
            require(pc in self.sites, "unmapped stop")
            self.hit(self.sites[pc], regs)
            if self.history.p3:
                self.history.finish()
                for address in self.sites:
                    self.remote.breakpoint(address, False)
                require(self.remote.request("D") == b"OK", "detach refused")
                return self.history
            require(self.remote.step_over(pc) not in self.sites, "ambiguous single step")
        raise Refused("stop budget")

    def live(self, task):
        return self.d.credentials(task, self.d.attr(task, "cred"))

    def origin(self, event, regs, task):
        d = self.d
        if event == "wake_up_new_task":
            child = d.task(regs["di"])
            if child.tid == 1:
                require(not self.pid1 and child.tgid == 1, "PID 1 restart")
                self.pid1 = child
            elif task == self.pid1:
                require(len(self.children) < 16384, "boot roster bound")
                self.children.add(child)
            return
        require(event in ("do_execveat_common", "cap_bprm_creds_from_file"), "event before service")
        if task not in self.children:
            return
        if event == "cap_bprm_creds_from_file":
            call = self.fd_execs.pop(task, None)
            if call and d.identity(regs["si"]) == d.m["files"]["arxd"]:
                # The old mm is still live at this hook. Avoid decoding argv
                # for unrelated systemd fd launches.
                held(call)
                if self.select_service(task, call, d.field(regs["di"], "linux_binprm", "argc")):
                    self.hit(event, regs)
            return
        self.fd_execs.pop(task, None)
        filename = regs["si"]
        if filename >= (1 << 64) - 4095:  # ERR_PTR, no executable
            return
        name = d.field(filename, "filename", "name")
        if d.uint(name, 1) == 0:
            require(d.task(d.attr(task, "real_parent")) == self.pid1, "service parent")
            self.fd_execs[task] = d.syscall(d.frame(task))
            return
        if d.remote.read(name, len(record.SERVICE) + 1) != record.SERVICE + b"\0":
            return
        require(d.task(d.attr(task, "real_parent")) == self.pid1, "service parent")
        self.select_service(task, d.syscall(d.frame(task)))

    def select_service(self, task, call, argc=None):
        require(call.nr in (EXEC, EXECAT), "service exec syscall")
        argv = self.d.service_argv(call.args[1 if call.nr == EXEC else 2])
        require(argc is None or argc == len(argv), "service argc")
        if argv in record.PRODUCERS or argv in record.REEXEC.values():
            self.producer(task, argv)
            return False
        require(task not in self.producers, "service after producer exec")
        self.history.service(task, call, argv, self.live(task), self.d.security(task))
        self.arm_service()
        return True

    def producer(self, task, argv):
        # One arxd producer entry per PID 1 child task. The single exception
        # is the observer activation's same-task re-exec into the quota
        # observer. An orphan, repeated or reversed transition refuses.
        prior = self.producers.get(task)
        if argv in record.REEXEC.values():
            require(prior is not None and record.REEXEC.get(prior) == argv,
                    "observer re-exec without activation")
        else:
            require(prior is None, "repeated producer exec")
        self.producers[task] = argv

    def arm_service(self):
        for key in symbols.HOOKS:
            if key not in self.sites.values():
                self.arm(key)

    def hit(self, event, regs):
        h, d = self.history, self.d
        if event == "start_kernel":
            require(not self.started and d.remote.read(d.m["symbols"]["build_id"], 20).hex()
                    == d.m["build_id"], "restart or live build ID")
            self.started = True
            self.arm("wake_up_new_task")
            self.arm("do_execveat_common")
            self.arm("cap_bprm_creds_from_file")
            return
        task = d.task()
        if not h.main:
            return self.origin(event, regs, task)
        t = h.threads.get(task.address)
        if t is None:
            require(task.tgid != h.main.task.tgid and
                    (not h.actor or task.tgid != h.actor.task.tgid)
                    and d.attr(task, "real_parent") not in h.threads
                    and event not in symbols.MARKERS, "unmapped service task")
            if event in ("do_execveat_common", "cap_bprm_creds_from_file", "wake_up_new_task"):
                self.origin(event, regs, task)  # a second activation refuses
            return
        require(task == t.task, "task identity changed")
        p = t.pending
        if event == "syscall_exit":
            self.returned(t)
            return
        expected = t.state
        if event == "commit_creds" and p and p.image is not None:
            # begin_new_exec has installed the new mm, but still holds the old cred.
            expected = replace(expected, dumpable=p.after.dumpable)
        require(d.security(task) == h.filter and self.live(task) == expected, "live profile changed")
        if event == "do_syscall_64":
            require(regs["di"] == d.frame(task), "pt_regs location")
            call = d.syscall(regs["di"])
            require(call.nr == regs["si"] & 0xffffffff, "syscall number mismatch")
            h.enter(t, call)
            if call.nr in (CAPGET, CAPSET):
                d.header(call.args[0])
        elif event == "do_execveat_common":
            require(p and p.image in (1, 2) and regs["di"] == p.call.args[0]
                    and not d.uint(d.field(regs["si"], "filename", "name"), 1), "exec filename")
            h.evidence(t, "filename")
        elif event == "kernel_clone":
            h.evidence(t, "clone", tuple(d.field(regs["di"], "kernel_clone_args", field)
                                         for field in ("flags", "exit_signal")))
        elif event == "wake_up_new_task":
            child = d.task(regs["di"])
            require(d.security(child) == h.filter, "child filter")
            h.birth(t, child, self.live(child))
        elif event == "capset_target":
            require(regs[d.m["capset_pid_reg"]] & 0xffffffff == 0, "kernel capset target")
            h.evidence(t, "target")
        elif event == "capset_copy":
            h.evidence(t, "copy", d.caps(d.operand(regs, event)))
        elif event == "security_capset":
            require(p and regs["si"] == d.attr(task, "cred"), "capset source")
            h.evidence(t, "security", tuple(d.uint(regs[k]) for k in ("dx", "r8", "cx")))
            p.proposed = regs["di"]
        elif event == "seccomp_copy":
            require(d.uint(d.operand(regs, "filter_count"), 2) == 26, "filter count")
            h.evidence(t, "filter", record.digest(d.remote.read(d.operand(regs, event), 26 * 8)))
        elif event == "cap_bprm_creds_from_file":
            h.evidence(t, "bprm")
            bprm = regs["di"]
            file = d.field(bprm, "linux_binprm", "file")
            require(file == regs["si"] and d.field(bprm, "linux_binprm", "argc")
                    == len(record.ARGV[p.image]), "exec fixup target")
            envc = d.field(bprm, "linux_binprm", "envc")
            require(7 <= envc <= 10 if p.image == 0 else envc == 0, "exec environment count")
            d.image(file, "arxcovo_b1" if p.image == 1 else "arxd")
            p.proposed = d.field(bprm, "linux_binprm", "cred")
        elif event == "commit_creds":
            require(p and (p.proposed is None or p.proposed == regs["di"]), "unmapped commit")
            h.evidence(t, "commit", d.credentials(task, regs["di"]))
            p.proposed = regs["di"]
        elif event in symbols.MARKERS:
            self.marker(t, event, regs)
        elif event == "do_exit" and p and p.call.nr == EXIT:
            # SYS_exit(0) reaches do_exit(0). Any other code, or an exit
            # without an approved SYS_exit, is premature termination.
            require(regs["di"] == 0, "premature task exit")
            h.evidence(t, "exit")
            h.retire(t)
        else:
            raise Refused("compat entry or premature task exit")

    def returned(self, t):
        h, d = self.history, self.d
        p, task = t.pending, t.task
        result = d.field(d.frame(task), "pt_regs", "ax")
        if result >= 1 << 63:
            result -= 1 << 64
        current = d.security(task)
        installing = p and p.call.nr == SECCOMP and p.phase == "filtered"
        if installing:
            require(h.filter == 0 and current != 0, "missing seccomp transition")
        else:
            require(current == h.filter, "filter changed")
        if p and p.proposed is not None:
            require(d.attr(task, "cred") == p.proposed, "credential publication")
        if p and p.call.nr == CAPGET:
            d.header(p.call.args[0])
            h.evidence(t, "readback", d.caps(p.call.args[1]))
        h.returned(t, result, self.live(task))
        if installing:
            h.filter = current
        if p and p.image is not None:
            base = d.vectors(task, p.image)
            t.base = base
            if p.image:
                t.role = "b1" if p.image == 1 else "actor"
            if p.image == 0:
                h.base = base
                for key, offset in d.m["markers"].items():
                    self.arm(key, base + offset)

    def marker(self, t, event, regs):
        h, d = self.history, self.d
        pid = None
        if event in ("registered", "p3"):
            pid = d.uint(d.operand(regs, "registered" if event == "registered" else "actor_pid"), 4)
        if event == "p3":
            for key in ("launch_closure", "workload_policy", "network_policy", "hierarchy_policy"):
                require(d.remote.read(d.operand(regs, key), 32).hex() == h.pins[key], "P3 digest")
            require(d.uint(d.operand(regs, "policy_generation")) == h.pins["policy_generation"],
                    "P3 generation")
            for thread in h.threads.values():
                task = thread.task
                require(d.task(task.address) == task and d.security(task) == h.filter
                        and self.live(task) == thread.state, "P3 roster")
        h.marker(t, event, pid)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Refused("invalid arguments")


def main(argv=None):
    parser = Parser(allow_abbrev=False)
    for name in ("manifest", "vmlinux", "arxd", "arxcovo-b1", "socket", "output", "approval",
                 "plugin", "plugin-pins", "qemu"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--manifest-sha256")
    parser.add_argument("--plugin-pins-sha256")
    parser.add_argument("--approval-sha256")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--publish", action="store_true")
    try:
        argv = sys.argv[1:] if argv is None else list(argv)
        # Everything after `--` is the audited guest part of the QEMU command line.
        guest = argv[argv.index("--") + 1:] if "--" in argv else None
        args = parser.parse_args(argv if guest is None else argv[:-len(guest) - 1])
        inputs = (args.manifest, args.vmlinux, args.arxd, args.arxcovo_b1)
        approval = (args.approval, args.approval_sha256)
        plugin = (args.plugin, args.plugin_pins, args.plugin_pins_sha256, args.qemu, guest)
        if args.publish:
            require(args.manifest_sha256 and args.output and all(approval) and not any(inputs)
                    and not args.socket and not any(plugin) and not args.dry_run,
                    "missing or conflicting inputs")
        else:
            require(args.manifest_sha256 and all(inputs) and not any(approval)
                    and (not args.socket and not args.output and not any(plugin) if args.dry_run
                         else args.output and (all(plugin) and not args.socket
                                               or args.socket and not any(plugin))),
                    "missing or conflicting inputs")
        require(sys.platform == "linux", "Linux observer required")
        if args.publish:
            record.hex_pin(args.approval_sha256)
            # Caller-owned, mode exactly 0600 and single-link, on the same descriptor.
            reviewed = symbols.checked_file(args.approval, evidence.APPROVAL_LIMIT, args.approval_sha256,
                                            lambda f: f.read(evidence.APPROVAL_LIMIT + 1), private=True)
            evidence.publish(args.output, reviewed, args.manifest_sha256)
            status = {"status": "published"}
        else:
            manifest = symbols.load(args)
            if args.dry_run:
                print('{"status":"inputs_checked"}')
                return 0
            if args.plugin:
                with plugin_stream.launch(args, manifest, guest) as remote:
                    history = Trace(remote, manifest).run()
            else:
                with connect(args.socket) as sock:
                    history = Trace(RSP(sock), manifest).run()
            data = evidence.bundle(history, args.manifest_sha256)
            evidence.write(args.output, data)
            # Observation only. The digest record waits for the reviewed publication step.
            status = {"status": "observed", "bundle_sha256": record.digest(data)}
    except (Exception, KeyboardInterrupt) as exc:
        label = str(exc) if isinstance(exc, Refused) else "input, transport or observer error"
        print(json.dumps({"status": "refused", "reason": label}), file=sys.stderr)
        return 1
    print(json.dumps(status, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
