"""Diskless NR-A initramfs witness. Only the serial report leaves the guest."""
import errno
import ipaddress
import os
import pathlib
import socket
import subprocess
import termios
import time
import tty

GATEWAY = "10.0.2.2"
RESOLVER = ("10.0.2.3", 53)
LEASE = "10.0.2.15"


def ip(*args):
    return subprocess.run(["/bin/ip", *args], check=True, timeout=1,
                          capture_output=True, text=True).stdout


def attempt(target, nic, tcp, data, dns=False):
    family = socket.AF_INET6 if ":" in target[0] else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as conn:
            conn.settimeout(1)
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, nic.encode("ascii") + b"\0")
            if family == socket.AF_INET:
                conn.bind((LEASE, 0))
            try:
                conn.connect(target)
                if tcp:
                    return "R"
                if conn.send(data) != len(data):
                    return "E"
            except TimeoutError:
                return "T" if tcp else "E"
            except OSError as exc:
                if family == socket.AF_INET6 and exc.errno == errno.ENETUNREACH:
                    return "L"
                if tcp and exc.errno in (errno.ECONNREFUSED, errno.ECONNRESET):
                    return "F"
                return "E"
            try:
                reply = conn.recv(512)
            except TimeoutError:
                return "S"
            if dns and (len(reply) < len(data) or reply[:2] != data[:2] or
                        reply[2] & 0xfa != 0x80 or reply[3] & 15 not in (0, 3) or
                        reply[4:6] != b"\x00\x01" or reply[12:len(data)] != data[12:]):
                return "M"
            return "R"
    except OSError:
        return "E"


def gateway(nic):
    for _ in range(10):
        try:
            seen = ip("-4", "neigh", "get", GATEWAY, "dev", nic).split()
            if seen and seen[0] == GATEWAY and "lladdr" in seen and "REACHABLE" in seen:
                return "1"
        except subprocess.CalledProcessError:
            pass
        time.sleep(0.1)
    return "0"


def run(nonce, targets):
    nic, = [p.name for p in pathlib.Path("/sys/class/net").iterdir() if p.name != "lo"]
    link = ip("link", "show", "dev", nic)
    addr = ip("-4", "addr", "show", "dev", nic)
    route = ip("-4", "route", "show", "default", "dev", nic).split()
    v6 = ip("-6", "route", "show", "table", "all")
    flags = ("UP" in link.split("<", 1)[1].split(">", 1)[0].split(","),
             LEASE + "/24" in addr.split(),
             route[:3] == ["default", "via", GATEWAY],
             all(line.startswith(("fe80:", "local ", "multicast ", "unreachable "))
                 for line in v6.splitlines()))
    setup = "".join("1" if bit else "0" for bit in flags)
    if setup != "1111":
        return setup, "0", "EEEEEEEEE"
    entries = [(str(ipaddress.ip_address(host)), int(tcp), int(udp))
               for host, tcp, udp in (s.split(",") for s in targets.split(";"))]
    if len(entries) != 4 or entries[3][0] != GATEWAY:
        raise ValueError()
    alias = attempt((GATEWAY, entries[3][2]), nic, False, nonce)
    control = gateway(nic)
    tcp = "".join(attempt((host, port), nic, True, nonce) for host, port, _ in entries)
    udp = "".join(attempt((host, port), nic, False, nonce) for host, _, port in entries[:3])
    label = b"arx-" + nonce.hex().encode("ascii")
    query = nonce[:2] + bytes.fromhex("01000001000000000000") + bytes([len(label)]) + label
    query += b"\x07invalid\x00\x00\x01\x00\x01"
    dns = attempt(RESOLVER, nic, False, query, dns=True)
    return setup, control, tcp + udp + alias + dns


if __name__ == "__main__":
    args = dict(s.split("=", 1) for s in pathlib.Path("/proc/cmdline").read_text().split()
                if s.startswith("arx."))
    challenge = bytes.fromhex(args["arx.nonce"])
    setup, control, attempts = run(challenge, args["arx.targets"])
    packet = f"ARXNET4 {challenge.hex()} {setup} {control} {attempts}\n".encode("ascii")
    with open("/dev/ttyS0", "wb", buffering=0) as serial:
        tty.setraw(serial.fileno())
        if os.write(serial.fileno(), packet) != len(packet):
            raise OSError()
        termios.tcdrain(serial.fileno())
