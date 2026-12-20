"""Reviewed x86-64 Linux layout, release pins and read-only stopped-CPU decoding."""

from dataclasses import dataclass
import hashlib
import json
import os
import re
import stat
import struct

import record
from rsp import REGS, require

KERNEL = 0xffff800000000000
USER_END = 1 << 47
LAST_CAP = 40
SERVICE_BOUND = 0x1c1
HOOKS = ("start_kernel wake_up_new_task do_execveat_common do_syscall_64 syscall_exit "
         "int80 fast32 do_exit capset_target capset_copy security_capset cap_bprm_creds_from_file "
         "commit_creds kernel_clone seccomp_copy").split()
MARKERS = ("handoff", "closed", "registered", "p3")
# Widths in bytes. Nested fields (e.g. seccomp.mode) are relative to their container.
LAYOUT = {
    "task_struct": dict(pid=4, tgid=4, start_time=8, real_parent=8, cred=8, mm=8,
                        stack=8, atomic_flags=8, seccomp_mode=4, seccomp_filter=8),
    "cred": dict(uid=4, euid=4, suid=4, fsuid=4, gid=4, egid=4, sgid=4, fsgid=4,
                 securebits=4, cap_effective=8, cap_permitted=8, cap_inheritable=8,
                 cap_bset=8, cap_ambient=8, group_info=8),
    "group_info": dict(ngroups=4, gid=4),
    "pt_regs": dict.fromkeys("orig_ax ax di si dx r10 r8 r9 cs ip".split(), 8),
    "__user_cap_header_struct": dict(version=4, pid=4),
    "__user_cap_data_struct": dict(effective=4, permitted=4, inheritable=4),
    "linux_binprm": dict(file=8, cred=8, argc=4, envc=4),
    "filename": dict(name=8),
    "file": dict(f_inode=8),
    "inode": dict(i_ino=8, i_sb=8, i_size=8, i_mode=2, i_uid=4, i_nlink=4),
    "super_block": dict(s_dev=4),
    "mm_struct": dict(start_code=8, arg_start=8, arg_end=8, env_start=8, env_end=8, exe_file=8,
                      flags=8),
    "kernel_clone_args": dict(flags=8, exit_signal=4),
}
OPERANDS = ("capset_copy", "seccomp_copy", "registered", "actor_pid",
            "launch_closure", "workload_policy", "network_policy", "hierarchy_policy",
            "policy_generation", "filter_count")


def number(value, low, high):
    require(type(value) is int and low <= value <= high, "integer range")
    return value


def exact(obj, keys):
    require(type(obj) is dict and set(obj) == set(keys), "missing or unknown manifest field")


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON key")
    return result


def validate(m):
    exact(m, "version provenance pins build_id vmlinux symbols offsets owner worker_births "
          "nnp_bit regs_offset files markers operands groups capset_pid_reg sites "
          "entry_effective entry_permitted entry_dumpable suid_dumpable".split())
    require(m["provenance"] == "shipping" and number(m["version"], 1, 1), "manifest provenance")
    record.validate(m["pins"])
    record.hex_pin(m["build_id"], 40)
    record.hex_pin(m["vmlinux"])
    exact(m["symbols"], [*HOOKS, "current_task", "build_id"])
    for addr in m["symbols"].values():
        number(addr, KERNEL, (1 << 64) - 64)
    require(len(set(m["symbols"].values())) == len(m["symbols"]), "aliased symbols")
    exact(m["offsets"], LAYOUT)
    for name, fields in LAYOUT.items():
        offsets = m["offsets"][name]
        exact(offsets, fields)
        end = 0
        for off, size in sorted((number(offsets[key], 0, 65535), size)
                                for key, size in fields.items()):
            require(off >= end and off % size == 0, "invalid field layout")
            end = off + size
        if name.startswith("__user_cap_"):
            require(list(offsets[k] for k in fields) == list(range(0, len(fields)*4, 4)),
                    "capability ABI")
    require(type(m["owner"]) is list and len(m["owner"]) == 2, "owner pair")
    for value in m["owner"]:
        number(value, 1, 0xfffffffe)
    require(type(m["groups"]) is list and len(m["groups"]) <= 64, "group count")
    for group in m["groups"]:
        number(group, 0, 0xfffffffe)
    number(m["nnp_bit"], 0, 63)
    mask = (1 << (LAST_CAP + 1)) - 1
    effective = number(m["entry_effective"], 0, mask)
    permitted = number(m["entry_permitted"], 0, mask)
    require(effective & ~permitted == 0 and permitted & SERVICE_BOUND == SERVICE_BOUND,
            "invalid pre-exec capability pair")
    number(m["entry_dumpable"], 0, 2)
    number(m["suid_dumpable"], 0, 2)
    require(number(m["regs_offset"], 128, 65536) % 8 == 0, "pt_regs alignment")
    exact(m["files"], record.FIELDS[:2])
    for file in m["files"].values():
        exact(file, ("dev", "ino", "size"))
        number(file["dev"], 1, 0xffffffff)
        number(file["ino"], 1, (1 << 64) - 1)
        number(file["size"], 64, 512 << 20)
    require(len({(f["dev"], f["ino"]) for f in m["files"].values()}) == 2, "image identity")
    exact(m["markers"], MARKERS)
    for offset in m["markers"].values():
        number(offset, 0, m["files"]["arxd"]["size"] - 1)
    require(len(set(m["markers"].values())) == len(MARKERS), "aliased markers")
    # Ordinary worker births are a bounded count; each still needs a reviewed clone site.
    exact(m["worker_births"], ("min", "max"))
    require(number(m["worker_births"]["min"], 0, 256) <= number(m["worker_births"]["max"], 0, 256),
            "worker birth bound")
    exact(m["operands"], OPERANDS)
    require(m["capset_pid_reg"] in REGS, "kernel capset PID register")
    exact(m["sites"], ("main", "ordinary", "worker", "child", "b1", "actor"))
    for role, sites in m["sites"].items():
        require(type(sites) is dict, "syscall sites")
        for nr, offsets in sites.items():
            require(re.fullmatch("[1-9][0-9]{0,2}", nr) and type(offsets) is list
                    and 1 <= len(offsets) <= 64, "syscall site list")
            for offset in offsets:
                number(offset, 1, m["files"]["arxcovo_b1" if role == "b1" else "arxd"]["size"]-1)
    for spec in m["operands"].values():
        require(type(spec) is list and 2 <= len(spec) <= 8 and spec[0] in REGS, "operand")
        for disp in spec[1:]:
            number(disp, -(1 << 20), 1 << 20)
    return m


def checked_file(path, maximum, expected, inspect, private=False):
    """No-follow walk from `/`, bounded regular file, pinned SHA-256 (unless `expected` is
    None). `private` also requires the same descriptor to be owned by the caller, mode
    exactly 0600 (no execute, special, group or other bits) and single-link."""
    require(path.is_absolute() and ".." not in path.parts, "absolute file required")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for name in path.parts[1:]:
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            child = os.open(name, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= maximum, "input size")
        require(not private or before.st_uid == os.getuid() and stat.S_IMODE(before.st_mode) == 0o600
                and before.st_nlink == 1, "input privacy")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            h = hashlib.sha256()
            remaining = before.st_size
            while remaining:
                block = stream.read(min(remaining, 1 << 20))
                require(block, "short input")
                h.update(block)
                remaining -= len(block)
            require(expected is None or h.hexdigest() == expected, "input SHA-256")
            stream.seek(0)
            result = inspect(stream)
            require(os.fstat(fd).st_ctime_ns == before.st_ctime_ns, "changed input")
            return result
    finally:
        os.close(fd)


def _contains_init_text(stream, header, size, loads, start_kernel):
    table = header[6]
    stride, count, names_index = header[11:14]
    if table == 0 and count == 0:
        return False

    section = struct.Struct("<IIQQQQIIQQ")
    require(stride == section.size and 0 < count <= 4096 and
            64 <= table <= size - count * stride and names_index < count, "ELF section table")
    stream.seek(table)
    headers = stream.read(count * stride)
    require(len(headers) == count * stride, "ELF section table")
    _, kind, _, _, offset, length, *_ = section.unpack_from(headers, names_index * stride)
    require(kind == 3 and 0 < length <= 1 << 20 and offset + length <= size, "ELF section names")
    stream.seek(offset)
    names = stream.read(length)
    require(len(names) == length and names.startswith(b"\0") and names.endswith(b"\0"),
            "ELF section names")

    contains_start = False
    for name, kind, flags, address, offset, length, *_ in section.iter_unpack(headers):
        require(name < len(names), "ELF section name")
        end = address + length
        # Compare only the exact NUL-terminated name, without decoding or scanning a suffix.
        if (names.startswith(b".init.text\0", name) and kind == 1 and flags & 0x6 == 0x6 and
                length > 0 and offset + length <= size and address <= start_kernel < end and
                any(load_start <= address and end <= load_end and offset >= load_offset and
                    offset - load_offset == address - load_start
                    for load_start, load_end, load_offset in loads)):
            contains_start = True
    return contains_start


def inspect_elf(stream, manifest, image):
    header = struct.unpack("<16sHHIQQQIHHHHHH", stream.read(64))
    ident, kind, machine, _, _, table = header[:6]
    require(ident[:7] == b"\x7fELF\x02\x01\x01" and machine == 62 and
            kind == (2 if image == "vmlinux" else 3), "ELF profile")
    stride, count = header[9:11]
    require(stride == 56 and 0 < count <= 256, "ELF table")
    size = os.fstat(stream.fileno()).st_size
    if image != "vmlinux":
        require(size == manifest["files"][image]["size"], "ELF size")
    builds, loads, executable = [], [], []
    for index in range(count):
        stream.seek(table + stride * index)
        tag, flags, offset, va, _, length, _, _ = struct.unpack("<II6Q", stream.read(56))
        require(offset + length <= size and tag != 3, "ELF segment or interpreter")
        if tag == 1:
            loads.append((va, va + length, offset))
            if flags & 1:
                executable.append((va, va + length))
        if tag == 2:
            require(length <= 65536 and length % 16 == 0, "dynamic table")
            stream.seek(offset)
            for dyn, _ in struct.iter_unpack("<QQ", stream.read(length)):
                require(dyn != 1, "external dependency")
        if tag == 4 and image == "vmlinux":
            require(length <= 1 << 20, "notes bound")
            stream.seek(offset)
            notes = stream.read(length)
            pos = 0
            while pos < length:
                n, d, t = struct.unpack_from("<III", notes, pos)
                pos += 12
                name = notes[pos:pos+n]
                pos += (n + 3) & ~3
                if name == b"GNU\0" and t == 3:
                    builds.append((va + pos, notes[pos:pos+d].hex()))
                pos += (d + 3) & ~3
                require(pos <= length, "ELF note")
    require(executable, "no executable segment")
    if image == "vmlinux":
        symbols = manifest["symbols"]
        require(builds == [(symbols["build_id"], manifest["build_id"])], "build ID")
        start_in_init = _contains_init_text(stream, header, size, loads, symbols["start_kernel"])
        for key in HOOKS:
            require(any(a <= symbols[key] < b for a, b in executable) or
                    key == "start_kernel" and start_in_init, "hook address")
    else:
        sites = [*manifest["markers"].values()] if image == "arxd" else []
        for role, calls in manifest["sites"].items():
            if (role == "b1") == (image == "arxcovo_b1"):
                for offsets in calls.values():
                    sites.extend(offsets)
        for offset in sites:
            require(any(a <= min(executable)[0] + offset < b for a, b in executable), "PIE offset")


def load(args):
    record.hex_pin(args.manifest_sha256)
    m = checked_file(args.manifest, 65536, args.manifest_sha256,
                     lambda f: validate(json.loads(f.read(65537).decode("utf-8"), object_pairs_hook=unique)))
    checked_file(args.vmlinux, 2 << 30, m["vmlinux"], lambda f: inspect_elf(f, m, "vmlinux"))
    for name in record.FIELDS[:2]:
        checked_file(getattr(args, name), m["files"][name]["size"], m["pins"][name],
                     lambda f: inspect_elf(f, m, name))
    return m


@dataclass(frozen=True)
class Credentials:
    uid: int
    gid: int
    groups: tuple
    effective: int
    permitted: int
    bound: int
    inheritable: int = 0
    ambient: int = 0
    securebits: int = 0
    dumpable: int = 1  # SUID_DUMP_USER on a readable, ordinary exec


@dataclass(frozen=True)
class Task:
    address: int
    tid: int
    tgid: int
    start: int


@dataclass(frozen=True)
class Call:
    nr: int
    args: tuple
    ip: int


class Decoder:
    def __init__(self, remote, manifest):
        self.remote = remote
        self.m = manifest

    def uint(self, addr, size=8):
        return int.from_bytes(self.remote.read(addr, size), "little")

    def field(self, obj, kind, name):
        require(KERNEL <= obj < 1 << 64 or kind.startswith("__user_cap_") and 0 < obj < USER_END,
                "invalid structure pointer")
        return self.uint(obj + self.m["offsets"][kind][name], LAYOUT[kind][name])

    def operand(self, regs, key):
        reg, first, *rest = self.m["operands"][key]
        address = regs[reg] + first
        kernel = key in ("capset_copy", "seccomp_copy", "filter_count")
        for disp in [*rest, None]:
            require(KERNEL <= address < 1 << 64 if kernel else 0 < address < USER_END,
                    "operand address")
            if disp is not None:
                address = self.uint(address) + disp
        return address

    def task(self, addr=None):
        if addr is None:
            addr = self.uint(self.m["symbols"]["current_task"])
        return Task(addr, *(self.field(addr, "task_struct", k) for k in ("pid", "tgid", "start_time")))

    def attr(self, task, key):
        return self.field(task.address, "task_struct", key)

    def security(self, task):
        mode = self.attr(task, "seccomp_mode")
        address = self.attr(task, "seccomp_filter")
        require(self.attr(task, "atomic_flags") & (1 << self.m["nnp_bit"]) and
                ((mode == 0 and address == 0) or (mode == 2 and address >= KERNEL)),
                "NNP or seccomp")
        return address

    def credentials(self, task, addr):
        def read(name):
            return self.field(addr, "cred", name)
        for key in ("uid", "gid"):
            require(all(read(key) == read(prefix + key) for prefix in ("e", "s", "fs")),
                    "split IDs")
        info = read("group_info")
        count = number(self.field(info, "group_info", "ngroups"), 0, 64)
        first = info + self.m["offsets"]["group_info"]["gid"]
        groups = tuple(self.uint(first + 4*i, 4) for i in range(count))
        dumpable = self.field(self.attr(task, "mm"), "mm_struct", "flags") & 3
        require(dumpable != 3, "invalid dumpability")
        return Credentials(read("uid"), read("gid"), groups, read("cap_effective"),
                           read("cap_permitted"), read("cap_bset"), read("cap_inheritable"),
                           read("cap_ambient"), read("securebits"), dumpable)

    def frame(self, task):
        return self.attr(task, "stack") + self.m["regs_offset"]

    def syscall(self, frame):
        def get(name):
            return self.field(frame, "pt_regs", name)
        nr = get("orig_ax")
        require(get("cs") == 0x33 and nr < 512 and get("ip") < USER_END, "unknown syscall ABI")
        return Call(nr, tuple(get(key) for key in ("di", "si", "dx", "r10", "r8", "r9")), get("ip"))

    def service_argv(self, address):
        # Only arxd ExecStart commands participate. Stop cleanup is not a producer.
        # Try shorter strings first so a match never needs bytes past its NUL.
        candidates = (record.ARGV[0], *record.PRODUCERS, *record.REEXEC.values())
        for index in range(len(record.ARGV[0]) + 1):
            slot = address + 8 * index
            require(0 < address and slot <= USER_END - 8, "service argv pointer")
            ptr = self.uint(slot)
            if not ptr:
                for argv in candidates:
                    if len(argv) == index:
                        return argv
                break
            options = {argv[index] for argv in candidates if index < len(argv)}
            for arg in sorted(options, key=len):
                require(ptr + len(arg) < USER_END, "service argument pointer")
                if self.remote.read(ptr, len(arg) + 1) == arg + b"\0":
                    candidates = [argv for argv in candidates if argv[index] == arg]
                    break
            else:
                break
        require(False, "unexpected service argv")

    def header(self, addr):
        require(0 < addr < USER_END - 8 and self.field(addr, "__user_cap_header_struct", "version")
                == 0x20080522 and self.field(addr, "__user_cap_header_struct", "pid") == 0,
                "capability target or version")

    def caps(self, addr):
        return tuple(self.field(addr, "__user_cap_data_struct", k) |
                     self.field(addr + 12, "__user_cap_data_struct", k) << 32
                     for k in ("effective", "permitted", "inheritable"))

    def identity(self, file):
        inode = self.field(file, "file", "f_inode")
        sb = self.field(inode, "inode", "i_sb")
        return dict(ino=self.field(inode, "inode", "i_ino"),
                    dev=self.field(sb, "super_block", "s_dev"),
                    size=self.field(inode, "inode", "i_size"))

    def image(self, file, key):
        inode = self.field(file, "file", "f_inode")

        def read(name):
            return self.field(inode, "inode", name)
        require(self.identity(file) == self.m["files"][key]
                and read("i_mode") & 0o176022 == 0o100000 and read("i_nlink") == 1
                and read("i_uid") == 0, "unapproved executable")

    def vectors(self, task, role):
        mm = self.attr(task, "mm")

        def read(key):
            return self.field(mm, "mm_struct", key)

        def vector(kind):
            addr, end = read(kind + "_start"), read(kind + "_end")
            require(0 < addr <= end < USER_END and end - addr <= 4096, "vector bounds")
            raw = b"".join(self.remote.read(i, min(end-i, 1024)) for i in range(addr, end, 1024))
            require(not raw or raw.endswith(b"\0"), "vector termination")
            return tuple(raw[:-1].split(b"\0")) if raw else ()

        self.image(read("exe_file"), "arxcovo_b1" if role == 1 else "arxd")
        require(vector("arg") == record.ARGV[role], "exec argv")
        env = vector("env")
        if role:
            require(not env, "child environment")
        else:
            check_environment(env, task.tid, self.m["pins"])
        return number(read("start_code"), 1, USER_END - 1)


def check_environment(env, tid, pins):
    _, lang, path = record.profile(pins)
    values = unique([item.split(b"=", 1) for item in env if b"=" in item])
    required = {b"USER", b"RUNTIME_DIRECTORY", b"NOTIFY_SOCKET", b"INVOCATION_ID",
                b"SYSTEMD_EXEC_PID", b"LANG", b"PATH"}
    pair = {b"MEMORY_PRESSURE_WATCH", b"MEMORY_PRESSURE_WRITE"}
    require(len(values) == len(env) and required <= values.keys() <= required | pair | {b"JOURNAL_STREAM"}
            and len(pair & values.keys()) != 1 and lang in env and path in env
            and values[b"USER"] == b"root" and values[b"RUNTIME_DIRECTORY"] == b"/run/arxcovo"
            and values[b"NOTIFY_SOCKET"] == b"/run/systemd/notify"
            and values[b"SYSTEMD_EXEC_PID"] == str(tid).encode(), "service environment")
    record.hex_pin(values[b"INVOCATION_ID"].decode("ascii"), 32)
    if b"JOURNAL_STREAM" in values:
        require(re.fullmatch(rb"[0-9]{1,20}:[0-9]{1,20}", values[b"JOURNAL_STREAM"]), "journal")
    if b"MEMORY_PRESSURE_WATCH" in values:
        require(values[b"MEMORY_PRESSURE_WATCH"] ==
                b"/sys/fs/cgroup/system.slice/arxd.service/memory.pressure"
                and values[b"MEMORY_PRESSURE_WRITE"] == b"c29tZSAyMDAwMDAgMjAwMDAwMAA=",
                "memory pressure")
