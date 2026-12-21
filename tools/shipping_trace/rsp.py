"""Bounded ACK-mode RSP for one stopped QEMU TCG CPU. No reconnects or retries."""

from dataclasses import dataclass
import os
import re
import socket
import stat
import time


class Refused(Exception):
    """Only fixed diagnostic labels, never guest bytes or host paths."""


def require(ok, label):
    if not ok:
        raise Refused(label)


def private_directory(path):
    require(os.name == "posix" and path.is_absolute() and ".." not in path.parts,
            "absolute private directory required")
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    fd = os.open("/", flags)
    try:
        for part in path.parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        require(info.st_uid == os.getuid() and not info.st_mode & 0o077, "directory privacy")
        return fd
    except BaseException:
        os.close(fd)
        raise


def connect(path):
    """Linux only. Reserve this socket inode for one boot, including failed runs."""
    directory = private_directory(path.parent)
    try:
        info = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
        require(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid()
                and not info.st_mode & 0o077 and info.st_nlink == 1, "socket privacy")
        os.close(os.open(f".trace-{info.st_dev}-{info.st_ino}", os.O_CREAT | os.O_EXCL |
                         os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=directory))
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(10)
            sock.connect(f"/proc/self/fd/{directory}/{path.name}")
            after = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
            require(os.path.samestat(info, after) and info.st_ctime_ns == after.st_ctime_ns,
                    "socket replaced")
            return sock
        except BaseException:
            sock.close()
            raise
    finally:
        os.close(directory)


@dataclass(frozen=True)
class Stop:
    thread: str
    reason: str
    address: int | None


def stop(packet):
    match = re.fullmatch(rb"T05thread:((?:p[0-9a-f]+\.)?[0-9a-f]+);"
                         rb"(?:(swbreak|hwbreak|watch|rwatch|awatch):([0-9a-f]{0,16});)?", packet)
    require(match, "unexpected stop or signal")
    thread, reason, addr = match.groups()
    require(len(thread) <= 34 and int(thread.split(b".")[-1], 16), "invalid thread")
    require(bool(addr) == bool(reason and reason.endswith(b"watch")), "invalid stop address")
    return Stop(thread.decode(), (reason or b"trap").decode(), int(addr, 16) if addr else None)


def unhex(data, size):
    require(len(data) == 2 * size and re.fullmatch(rb"[a-fA-F0-9]+", data), "RSP hex length")
    return bytes.fromhex(data.decode())


# QEMU 11.1.2 names the CPU by core, not thread, only in its first reply to "?".
RESET_CORE = (b"T05core:01;", b"T05core:1;")

REGS = "ax bx cx dx si di bp sp r8 r9 r10 r11 r12 r13 r14 r15 ip".split()


class RSP:
    def __init__(self, sock, budget=3600):
        self.sock = sock
        self.deadline = time.monotonic() + budget
        self.failed = False

    def request(self, command, wait=30):
        require(not self.failed, "aborted session")
        self.failed = True
        end = self.deadline if wait is None else min(self.deadline, time.monotonic() + wait)

        def timeout():
            left = end - time.monotonic()
            require(left > 0, "RSP timeout")
            self.sock.settimeout(left)

        def receive(size):
            timeout()
            data = self.sock.recv(size)
            require(data, "RSP EOF")
            return data

        payload = command.encode("ascii")
        timeout()
        self.sock.sendall(b"$%s#%02x" % (payload, sum(payload) & 255))
        packet = bytearray(receive(8197))
        require(packet[0] == 43, "RSP missing ACK or NACK")
        while b"#" not in packet:
            require(len(packet) < 8195, "RSP packet bound")
            packet.extend(receive(8197 - len(packet)))
        end_index = packet.index(b"#")
        while len(packet) < end_index + 3:
            packet.extend(receive(end_index + 3 - len(packet)))
        require(packet.startswith(b"+$") and len(packet) == end_index + 3, "RSP framing")
        body = packet[2:end_index]
        require(all(32 <= ch < 127 and ch not in b"$}*" for ch in body), "RSP encoding")
        checksum = packet[-2:]
        timeout()  # The final read may have consumed the remaining ACK budget.
        if checksum.lower() != b"%02x" % (sum(body) & 255):
            self.sock.sendall(b"-")
            raise Refused("RSP checksum")
        self.sock.sendall(b"+")
        self.failed = False
        return bytes(body)

    def registers(self):
        data = self.request("g")
        require(16 * len(REGS) <= len(data) <= 8192 and len(data) % 2 == 0, "register block")
        raw = unhex(data, len(data) // 2)
        return {reg: int.from_bytes(raw[i*8:i*8+8], "little") for i, reg in enumerate(REGS)}

    def register(self, name):
        return int.from_bytes(unhex(self.request(f"p{REGS.index(name):x}"), 8), "little")

    def read(self, address, size):
        require(0 < size <= 1024 and 0 < address <= (1 << 64) - size, "memory range")
        return unhex(self.request(f"m{address:x},{size:x}"), size)

    def breakpoint(self, address, insert, hardware=False):
        require(0 < address < 1 << 64, "breakpoint range")
        command = f"{'Z' if insert else 'z'}{int(hardware)},{address:x},1"
        require(self.request(command) == b"OK", "breakpoint refused")

    def resume(self, command="c"):
        # A running guest can be idle for minutes before the next breakpoint.
        self.check_stop(command, self.request(command, wait=None if command == "c" else 30))

    @staticmethod
    def check_stop(command, packet):
        reply = stop(packet)
        require(reply.thread == "01" or reply.thread == "1", "unexpected CPU")
        require(reply.reason == "trap" or command == "c" and reply.reason == "swbreak",
                "unexpected debug event")

    def start(self):
        reset = self.request("?")
        if reset not in RESET_CORE:
            self.check_stop("?", reset)
        require(self.request("qfThreadInfo") in (b"m1", b"m01")
                and self.request("qsThreadInfo") == b"l", "single CPU required")
        # QEMU enables the individual register packets only after XML negotiation.
        xml = self.request("qXfer:features:read:target.xml:0,800")
        require(xml.startswith(b"l") and b"i386:x86-64" in xml, "QEMU architecture")
        require(self.register("ip") == 0xfff0, "guest was not stopped at reset")

    def step_over(self, pc):
        self.breakpoint(pc, False)
        self.resume("s")
        landed = self.register("ip")
        self.breakpoint(pc, True)
        return landed
